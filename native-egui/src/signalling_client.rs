//! Explicit, bounded Native identity enrolment and signalling client.
//! OAuth happens in the user's browser and the issuer's callback. The
//! application's Discord session credentials never enter this transport.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use discord_native_media::crypto::{NativeIdentity, PeerBinding};
use discord_native_media::discovery::AuthenticatedVoiceMembership;
use discord_native_media::signalling_wire::MAX_SIGNALLING_WIRE_BYTES;
use ring::{digest, rand::{SecureRandom, SystemRandom}, signature::{self, KeyPair}};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::voice_identity::{AttestedRoom, AuthorityAttestation, IdentityBridge};
use crate::voice_session::VoiceMembershipFacts;

pub const MAX_RELAY_ENVELOPE: usize = 96 * 1024;
pub const MAX_DELIVERIES: usize = 64;
const REQUEST_DEADLINE: Duration = Duration::from_secs(8);
const CLAIM_DOMAIN: &[u8] = b"discord-native-identity-claim-v1";
const RELAY_DOMAIN: &[u8] = b"discord-native-relay-request-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignallingError {
    Config, Network, Http, Decode, Denied, OAuthNotComplete, WrongOAuthAccount,
    InvalidClaim, Expired, Oversized, RateLimited, ProviderRevoked, OAuthContextEnded,
    VoiceMembershipMissing, PeerMembershipMissing,
}
impl SignallingError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config => "signalling_config_invalid",
            Self::Network => "signalling_network_unavailable",
            Self::Http => "signalling_http_failed",
            Self::Decode => "signalling_response_invalid",
            Self::Denied => "signalling_authentication_denied",
            Self::OAuthNotComplete => "signalling_oauth_not_complete",
            Self::WrongOAuthAccount => "signalling_oauth_wrong_account",
            Self::InvalidClaim => "signalling_identity_proof_invalid",
            Self::Expired => "signalling_claim_expired",
            Self::Oversized => "signalling_budget_exceeded",
            Self::RateLimited => "signalling_rate_limited",
            Self::ProviderRevoked => "signalling_provider_revoked",
            Self::OAuthContextEnded => "signalling_oauth_context_ended",
            Self::VoiceMembershipMissing => "signalling_authenticated_voice_missing",
            Self::PeerMembershipMissing => "signalling_peer_dave_or_identity_missing",
        }
    }
}
#[derive(Clone, Debug)]
pub struct SignallingConfig {
    pub base: Url,
    pub issuer_public_key: [u8; 32],
    pub audience: [u8; 32],
}
impl SignallingConfig {
    pub fn from_env() -> Result<Option<Self>, SignallingError> {
        let Ok(base) = std::env::var("DISCORD_NATIVE_SIGNALLING_URL") else {
            return Ok(None);
        };
        let key = std::env::var("DISCORD_NATIVE_ISSUER_PUBLIC_KEY")
            .map_err(|_| SignallingError::Config)?;
        let audience = std::env::var("DISCORD_NATIVE_ISSUER_AUDIENCE")
            .map_err(|_| SignallingError::Config)?;
        let config = Self {
            base: Url::parse(&base).map_err(|_| SignallingError::Config)?,
            issuer_public_key: hex32(&key)?,
            audience: hex32(&audience)?,
        };
        config.validate(true)?;
        Ok(Some(config))
    }
    fn validate(&self, loopback: bool) -> Result<(), SignallingError> {
        let host = self.base.host_str().ok_or(SignallingError::Config)?;
        if self.issuer_public_key == [0; 32] || self.audience == [0; 32]
            || self.base.query().is_some() || self.base.fragment().is_some()
            || !self.base.username().is_empty() || self.base.password().is_some()
            || (self.base.scheme() != "https" && !(loopback && self.base.scheme() == "http"
                && (host == "127.0.0.1" || host == "::1" || host == "localhost")))
        {
            return Err(SignallingError::Config);
        }
        Ok(())
    }
    #[cfg(test)]
    pub fn loopback(base: &str, key: [u8;32], audience: [u8;32])
        -> Result<Self, SignallingError> {
        let config = Self {
            base: Url::parse(base).map_err(|_| SignallingError::Config)?,
            issuer_public_key: key, audience
        };
        config.validate(true)?;
        Ok(config)
    }
    fn endpoint(&self, path: &str) -> Result<Url, SignallingError> {
        let mut base = self.base.clone();
        if base.path() != "/" && !base.path().is_empty() {
            return Err(SignallingError::Config);
        }
        base.set_path(path);
        Ok(base)
    }
}
fn hex32(value: &str) -> Result<[u8;32], SignallingError> {
    if value.len() != 64 { return Err(SignallingError::Config); }
    let mut result = [0;32];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let segment = std::str::from_utf8(chunk).map_err(|_| SignallingError::Config)?;
        result[index] = u8::from_str_radix(segment, 16).map_err(|_| SignallingError::Config)?;
    }
    Ok(result)
}
fn trusted_oauth_authorization_url(service: &Url, authorization_url: &Url) -> bool {
    // A loopback *issuer* may still use Discord's real HTTPS OAuth provider.
    // The service's HTTP exception is limited to loopback; never downgrade
    // the authorization request or accept lookalike OAuth hostnames.
    if authorization_url.scheme() == "https"
        && authorization_url.host_str() == Some("discord.com")
        && authorization_url.path() == "/oauth2/authorize"
        && authorization_url.username().is_empty()
        && authorization_url.password().is_none()
        && authorization_url.port().is_none_or(|port| port == 443)
        && authorization_url.fragment().is_none()
    {
        return true;
    }
    if service.scheme() == "http" {
        // Offline/loopback-only service may use a separate loopback mock
        // provider port. Never permit the browser to leave loopback here.
        return authorization_url.scheme() == "http"
            && matches!(authorization_url.host_str(),
                Some("127.0.0.1" | "localhost" | "::1" | "[::1]"));
    }
    false
}
pub fn now_ms() -> Result<u64, SignallingError> {
    SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| SignallingError::Config)
        .and_then(|d| u64::try_from(d.as_millis()).map_err(|_| SignallingError::Config))
}
fn nonce() -> Result<[u8; 16], SignallingError> {
    let mut result = [0; 16];
    SystemRandom::new().fill(&mut result).map_err(|_| SignallingError::Config)?;
    Ok(result)
}

/// Single Native key shared with native-media for actual peer-to-peer E2EE.
/// Ephemeral by default; rotation/reconnect drops old issuer permissions.
pub struct BoundNativeIdentity {
    signing: signature::Ed25519KeyPair,
    media: NativeIdentity,
}
impl BoundNativeIdentity {
    pub fn new_ephemeral() -> Result<Self, SignallingError> {
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| SignallingError::Config)?;
        Self::from_pkcs8(pkcs8.as_ref())
    }
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, SignallingError> {
        let bytes = Zeroizing::new(pkcs8.to_vec());
        let signing = signature::Ed25519KeyPair::from_pkcs8(&bytes)
            .map_err(|_| SignallingError::Config)?;
        let media = NativeIdentity::from_pkcs8(&bytes).map_err(|_| SignallingError::Config)?;
        if media.binding().signing_public_key != signing.public_key().as_ref() {
            return Err(SignallingError::Config);
        }
        Ok(Self { signing, media })
    }
    pub fn media(&self) -> &NativeIdentity { &self.media }
    pub fn binding(&self) -> PeerBinding { self.media.binding() }
    fn sign(&self, bytes: &[u8]) -> [u8; 64] {
        self.signing.sign(bytes).as_ref().try_into().expect("Ed25519 signature")
    }
}

#[derive(Serialize)]
struct StartRequest {
    peer: [u8; 32],
    signing_public_key: [u8; 32],
    room: AttestedRoom,
    audience: [u8; 32],
}
#[derive(Serialize)]
struct ResolveRequest { guild: u64, channel: u64 }
#[derive(Deserialize)]
struct ResolveResponse { room: AttestedRoom }
#[derive(Clone, Debug, Deserialize)]
pub struct IdentityStart {
    pub flow_id: [u8; 16],
    pub challenge: [u8; 16],
    pub authorization_url: String,
    /// Missing only for older issuers. Bound it locally in start() so an
    /// unknown deadline cannot result in permanently re-offered stale URLs.
    #[serde(default)]
    pub expires_ms: u64,
}
#[derive(Serialize)]
struct ClaimRequest {
    flow_id: [u8;16],
    #[serde(with="crate::voice_identity::array64")]
    signature: [u8;64],
}
#[derive(Deserialize)]
struct ClaimResponse { attestation: AuthorityAttestation }

pub fn claim_message(flow: [u8; 16], challenge: [u8; 16],
    peer: PeerBinding, room: AttestedRoom, audience: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CLAIM_DOMAIN.len() + 220);
    out.extend_from_slice(CLAIM_DOMAIN);
    out.extend_from_slice(&flow);
    out.extend_from_slice(&challenge);
    out.extend_from_slice(&peer.peer);
    out.extend_from_slice(&peer.signing_public_key);
    out.extend_from_slice(&room.guild.to_be_bytes());
    out.extend_from_slice(&room.channel.to_be_bytes());
    out.extend_from_slice(&room.room);
    out.extend_from_slice(&room.call);
    out.extend_from_slice(&room.generation.to_be_bytes());
    out.extend_from_slice(&room.epoch.to_be_bytes());
    out.extend_from_slice(&audience);
    out
}
#[derive(Clone, Copy, Debug, Serialize)]
pub struct RelayProof {
    pub issued_ms: u64,
    pub nonce: [u8;16],
    #[serde(with="crate::voice_identity::array64")]
    pub signature: [u8;64],
}
#[derive(Serialize)]
struct RelayRequest<'a> {
    attestation: &'a AuthorityAttestation,
    proof: RelayProof,
    #[serde(skip_serializing_if="Option::is_none")]
    recipient: Option<[u8;32]>,
    #[serde(skip_serializing_if="Option::is_none")]
    envelope: Option<String>,
}
#[derive(Serialize)]
struct RelaySendRequest<'a> {
    attestation: &'a AuthorityAttestation,
    proof: RelayProof,
    /// Required JSON field: null broadcasts within the authenticated room.
    recipient: Option<[u8;32]>,
    envelope: String,
}
#[derive(Debug, Clone, Deserialize)]
pub struct RelayDelivery {
    pub sender_user_id: u64,
    pub sender_peer: [u8;32],
    pub room: AttestedRoom,
    pub envelope: String,
    pub sender_attestation: AuthorityAttestation,
}
#[derive(Clone, Debug)]
pub struct VerifiedRelayDelivery {
    pub sender_user_id: u64,
    pub sender_peer: PeerBinding,
    pub room: AttestedRoom,
    /// Still signed Native control, never a media authorization by itself.
    /// Media must verify the parsed DNW1 envelope's signatures, scope and
    /// replay against the same fresh membership/ticket/session.
    pub wire: Vec<u8>,
}
#[derive(Deserialize)]
struct PollResponse { deliveries: Vec<RelayDelivery> }
pub fn relay_message(action: u8, grant_nonce: [u8;16], issued_ms: u64,
    request_nonce: [u8;16], recipient: Option<[u8;32]>, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_DOMAIN.len()+130);
    out.extend_from_slice(RELAY_DOMAIN);
    out.push(action);
    out.extend_from_slice(&grant_nonce);
    out.extend_from_slice(&issued_ms.to_be_bytes());
    out.extend_from_slice(&request_nonce);
    out.extend_from_slice(&recipient.unwrap_or([0;32]));
    out.extend_from_slice(digest::digest(&digest::SHA256,payload).as_ref());
    out
}

#[derive(Clone)]
pub struct SignallingClient {
    http: reqwest::Client,
    config: SignallingConfig,
}
impl SignallingClient {
    pub fn new(config: SignallingConfig) -> Result<Self, SignallingError> {
        config.validate(true)?;
        Self::build(config)
    }
    #[cfg(test)]
    pub fn new_loopback(config: SignallingConfig) -> Result<Self, SignallingError> {
        config.validate(true)?;
        Self::build(config)
    }
    fn build(config: SignallingConfig) -> Result<Self, SignallingError> {
        let http = reqwest::Client::builder().timeout(REQUEST_DEADLINE)
            .redirect(reqwest::redirect::Policy::none())
            .build().map_err(|_| SignallingError::Config)?;
        Ok(Self { http, config })
    }
    async fn post<T: Serialize + ?Sized, R: for<'de> Deserialize<'de>>(
        &self, route: &str, body: &T) -> Result<R, SignallingError> {
        let mut response = self.http.post(self.config.endpoint(route)?)
            .json(body).send().await.map_err(|_| SignallingError::Network)?;
        if route == "/v1/identity/claim"
            && response.status() == reqwest::StatusCode::UNAUTHORIZED {
            // The issuer's claim route returns 401 when its one-use OAuth
            // browser flow is not Ready (including an expired flow). Keep
            // this distinct from voice/DAVE permission denial so a human
            // knows to check the browser callback before retrying.
            return Err(SignallingError::OAuthNotComplete);
        }
        if route == "/v1/identity/resume"
            && response.status() == reqwest::StatusCode::UNAUTHORIZED {
            // Only recognize fixed issuer-owned codes; a generic 401 cannot
            // prove browser consent was revoked. Bound the error body read.
            if response.content_length().is_some_and(|len|len > 256) {
                return Err(SignallingError::Denied);
            }
            let body = response.bytes().await.map_err(|_| SignallingError::Network)?;
            if body.len() <= 256 {
                match serde_json::from_slice::<serde_json::Value>(&body).ok()
                    .and_then(|data|data.get("error")?.as_str().map(str::to_owned))
                    .as_deref() {
                    Some("provider_revoked") => return Err(SignallingError::ProviderRevoked),
                    Some("provider_account_changed") => return Err(SignallingError::WrongOAuthAccount),
                    Some("oauth_context_ended") => return Err(SignallingError::OAuthContextEnded),
                    _ => (),
                }
            }
            return Err(SignallingError::Denied);
        }
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            || response.status() == reqwest::StatusCode::FORBIDDEN {
            return Err(SignallingError::Denied);
        }
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(SignallingError::RateLimited);
        }
        if response.status() == reqwest::StatusCode::CONFLICT {
            // Resume's conflict means another provider recheck is in flight,
            // not that the browser authorization has expired.
            return Err(if matches!(route, "/v1/identity/resume" | "/v1/identity/prepare") {
                SignallingError::RateLimited
            } else { SignallingError::Expired });
        }
        if !response.status().is_success() { return Err(SignallingError::Http); }
        // Bound allocation *while* reading chunked/hostile issuer responses,
        // rather than rejecting after an unbounded Response::bytes() read.
        if response.content_length().is_some_and(|size| size > MAX_RELAY_ENVELOPE as u64) {
            return Err(SignallingError::Oversized);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| SignallingError::Network)? {
            if chunk.len() > MAX_RELAY_ENVELOPE.saturating_sub(bytes.len()) {
                return Err(SignallingError::Oversized);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| SignallingError::Decode)
    }
    /// Resolve a shared Native room scope. This is public metadata only:
    /// the caller still needs OAuth, Native PoP and live DAVE membership.
    pub async fn resolve_room(&self, guild: u64, channel: u64)
        -> Result<AttestedRoom, SignallingError> {
        if guild == 0 || channel == 0 { return Err(SignallingError::Config); }
        let response: ResolveResponse = self.post("/v1/rooms/resolve",
            &ResolveRequest { guild, channel }).await?;
        let room = response.room;
        if !room.as_voice_room().valid() || room.guild != guild || room.channel != channel {
            return Err(SignallingError::Decode);
        }
        Ok(room)
    }
    pub async fn start(&self, identity: &BoundNativeIdentity, room: AttestedRoom)
        -> Result<IdentityStart, SignallingError> {
        if !room.as_voice_room().valid() { return Err(SignallingError::Config); }
        let binding = identity.binding();
        let mut flow: IdentityStart = self.post("/v1/identity/start", &StartRequest {
            peer: binding.peer, signing_public_key: binding.signing_public_key,
            room, audience: self.config.audience
        }).await?;
        if flow.flow_id == [0; 16] || flow.challenge == [0; 16] {
            return Err(SignallingError::Decode);
        }
        let now = now_ms()?;
        if flow.expires_ms == 0 {
            // Legacy issuer: assume no more than 165s from receipt (the
            // server currently uses 180s), avoiding an unbounded stale URL.
            flow.expires_ms = now.saturating_add(165_000);
        } else if flow.expires_ms <= now.saturating_add(5_000) {
            return Err(SignallingError::Expired);
        }
        flow.expires_ms = flow.expires_ms.min(now.saturating_add(175_000));
        let url = Url::parse(&flow.authorization_url).map_err(|_| SignallingError::Decode)?;
        if !trusted_oauth_authorization_url(&self.config.base, &url) {
            return Err(SignallingError::Decode);
        }
        Ok(flow)
    }
    pub async fn claim(&self, identity: &BoundNativeIdentity, room: AttestedRoom,
        flow: &IdentityStart, user_id: u64) -> Result<AuthorityAttestation, SignallingError> {
        let signature = identity.sign(&claim_message(flow.flow_id, flow.challenge,
            identity.binding(), room, self.config.audience));
        let response: ClaimResponse = self.post("/v1/identity/claim",
            &ClaimRequest { flow_id: flow.flow_id, signature }).await?;
        let grant = response.attestation;
        grant.verify(self.config.issuer_public_key, self.config.audience,
            room.as_voice_room(), now_ms()?).map_err(|_| SignallingError::InvalidClaim)?;
        if grant.peer != identity.binding().peer {
            return Err(SignallingError::InvalidClaim);
        }
        if grant.user_id != user_id {
            // OAuth consent completed on the wrong browser account.
            // Revoke this legitimately signed, but incorrect, grant before
            // asking the human to restart with the right Discord profile.
            let _ = self.revoke(identity, &grant).await;
            return Err(SignallingError::WrongOAuthAccount);
        }
        Ok(grant)
    }
    /// Resume the issuer's still-valid browser authorization for this exact
    /// key/account/room. An expired previous grant is never media permission.
    /// Non-idempotent: do not automatically retry after an ambiguous response.
    pub async fn resume(&self, identity: &BoundNativeIdentity,
        previous: &AuthorityAttestation, user_id: u64)
        -> Result<AuthorityAttestation, SignallingError> {
        if previous.user_id != user_id { return Err(SignallingError::WrongOAuthAccount); }
        let proof = self.identity_session_proof(identity, previous, 5)?;
        let response: ClaimResponse = self.post("/v1/identity/resume", &RelayRequest {
            attestation: previous, proof, recipient: None, envelope: None,
        }).await?;
        let grant = response.attestation;
        grant.verify(self.config.issuer_public_key, self.config.audience,
            previous.room.as_voice_room(), now_ms()?)
            .map_err(|_| SignallingError::InvalidClaim)?;
        if grant.user_id != user_id || grant.peer != previous.peer
            || grant.signing_public_key != previous.signing_public_key
            || grant.room != previous.room || grant.nonce == previous.nonce {
            return Err(SignallingError::InvalidClaim);
        }
        Ok(grant)
    }

    /// Rotate the relay admission nonce for one fresh Share/Watch attempt.
    /// Never extends the old deadline and never opens/revalidates OAuth.
    pub async fn prepare_attempt(&self, identity: &BoundNativeIdentity,
        previous: &AuthorityAttestation, user_id: u64)
        -> Result<AuthorityAttestation, SignallingError> {
        if previous.user_id != user_id { return Err(SignallingError::WrongOAuthAccount); }
        let proof = self.proof(identity, previous, 6, None, &[])?;
        let response: ClaimResponse = self.post("/v1/identity/prepare", &RelayRequest {
            attestation: previous, proof, recipient: None, envelope: None,
        }).await?;
        let grant = response.attestation;
        grant.verify(self.config.issuer_public_key, self.config.audience,
            previous.room.as_voice_room(), now_ms()?)
            .map_err(|_| SignallingError::InvalidClaim)?;
        if grant.user_id != user_id || grant.peer != previous.peer
            || grant.signing_public_key != previous.signing_public_key
            || grant.room != previous.room || grant.nonce == previous.nonce
            || grant.expires_ms > previous.expires_ms {
            return Err(SignallingError::InvalidClaim);
        }
        Ok(grant)
    }

    fn identity_session_proof(&self, identity: &BoundNativeIdentity,
        grant: &AuthorityAttestation, action: u8) -> Result<RelayProof, SignallingError> {
        // Verify the ORIGINAL issuer-signed, bounded attestation. Only
        // resume/revoke use this path; send/poll still require a live grant.
        let binding = grant.verify(self.config.issuer_public_key, self.config.audience,
            grant.room.as_voice_room(), grant.issued_ms)
            .map_err(|_| SignallingError::InvalidClaim)?;
        if binding != identity.binding() { return Err(SignallingError::InvalidClaim); }
        let issued_ms = now_ms()?;
        let nonce = nonce()?;
        let signature = identity.sign(&relay_message(action, grant.nonce,
            issued_ms, nonce, None, &[]));
        Ok(RelayProof { issued_ms, nonce, signature })
    }

    fn proof(&self, identity: &BoundNativeIdentity, grant: &AuthorityAttestation,
        action: u8, recipient: Option<[u8;32]>, payload: &[u8])
        -> Result<RelayProof, SignallingError> {
        grant.verify(self.config.issuer_public_key, self.config.audience,
            grant.room.as_voice_room(), now_ms()?)
            .map_err(|_| SignallingError::InvalidClaim)?;
        if grant.peer != identity.binding().peer || payload.len() > MAX_RELAY_ENVELOPE {
            return Err(SignallingError::InvalidClaim);
        }
        let issued_ms = now_ms()?;
        let nonce = nonce()?;
        let signature = identity.sign(&relay_message(action, grant.nonce,
            issued_ms, nonce, recipient, payload));
        Ok(RelayProof { issued_ms, nonce, signature })
    }
    /// Non-idempotent: any delivery ambiguity is returned to caller. Never
    /// silently retry, since a replayed control message could duplicate work.
    pub async fn send(&self, identity: &BoundNativeIdentity, grant: &AuthorityAttestation,
        recipient: Option<[u8;32]>, envelope: &[u8]) -> Result<(), SignallingError> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        if envelope.is_empty() || envelope.len() > MAX_SIGNALLING_WIRE_BYTES {
            return Err(SignallingError::Oversized);
        }
        let proof = self.proof(identity, grant, 1, recipient, envelope)?;
        let body = RelaySendRequest { attestation: grant, proof, recipient,
            envelope: URL_SAFE_NO_PAD.encode(envelope) };
        let _: serde_json::Value = self.post("/v1/relay/send", &body).await?;
        Ok(())
    }
    async fn poll(&self, identity: &BoundNativeIdentity,
        grant: &AuthorityAttestation) -> Result<Vec<RelayDelivery>, SignallingError> {
        let proof = self.proof(identity, grant, 2, None, &[])?;
        let reply: PollResponse = self.post("/v1/relay/poll", &RelayRequest {
            attestation: grant, proof, recipient: None, envelope: None
        }).await?;
        if reply.deliveries.len() > MAX_DELIVERIES
            || reply.deliveries.iter().any(|d| d.envelope.len() > MAX_RELAY_ENVELOPE * 2) {
            return Err(SignallingError::Oversized);
        }
        Ok(reply.deliveries)
    }
    /// The relay is a transport, not the trust root. Revalidate its attached
    /// issuer proof and the *current* DAVE membership before exposing signed
    /// control messages to the media decoder.
    pub async fn poll_verified<F>(&self, identity: &BoundNativeIdentity,
        grant: &AuthorityAttestation, bridge: &mut IdentityBridge,
        current_membership: F) -> Result<Vec<VerifiedRelayDelivery>, SignallingError>
    where F: FnOnce() -> Option<VoiceMembershipFacts> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let deliveries = self.poll(identity,grant).await?;
        // MUST read after network I/O: an op13 exit, key transition or
        // account reconnect while awaiting the relay closes this admission.
        let facts = current_membership().ok_or(SignallingError::VoiceMembershipMissing)?;
        bridge.sync_membership(Some(&facts));
        let now = now_ms()?;
        // Check the receiving account before reading any peer claims. An
        // epoch transition retires this local grant even if the server
        // already returned a batch of old envelopes.
        if !bridge.membership(facts.clone(),now).confirms(grant.room.as_voice_room(),
            grant.user_id,identity.binding().peer) {
            return Err(SignallingError::VoiceMembershipMissing);
        }
        // A malformed second delivery must not partially install the first
        // sender's identity into the bridge. Keep revocations from the fresh
        // membership read, but commit new peer claims only for a fully
        // verified response batch.
        let mut staged = bridge.clone();
        let mut verified = Vec::with_capacity(deliveries.len());
        for delivery in deliveries {
            if delivery.sender_attestation.user_id != delivery.sender_user_id
                || delivery.sender_attestation.peer != delivery.sender_peer
                || delivery.sender_attestation.room != delivery.room
                || delivery.room != grant.room {
                return Err(SignallingError::InvalidClaim);
            }
            staged.observe(delivery.sender_attestation.clone(),now)
                .map_err(|_| SignallingError::InvalidClaim)?;
            if !staged.membership(facts.clone(),now).confirms(delivery.room.as_voice_room(),
                delivery.sender_user_id,delivery.sender_peer) {
                return Err(SignallingError::PeerMembershipMissing);
            }
            let wire = URL_SAFE_NO_PAD.decode(delivery.envelope.as_bytes())
                .map_err(|_| SignallingError::Decode)?;
            if wire.is_empty() || wire.len() > MAX_SIGNALLING_WIRE_BYTES {
                return Err(SignallingError::Oversized);
            }
            verified.push(VerifiedRelayDelivery {
                sender_user_id: delivery.sender_user_id,
                sender_peer: PeerBinding {
                    peer: delivery.sender_peer,
                    signing_public_key: delivery.sender_attestation.signing_public_key,
                }, room: delivery.room, wire,
            });
        }
        *bridge = staged;
        Ok(verified)
    }
    pub async fn revoke(&self, identity: &BoundNativeIdentity,
        grant: &AuthorityAttestation) -> Result<(), SignallingError> {
        self.control(identity, grant, 3, "/v1/identity/revoke").await
    }
    // There is deliberately no client API for arbitrary shared room
    // rotation. A browser OAuth identity plus Native PoP cannot establish
    // voice membership or room administration at the issuer. Local DAVE
    // changes must use revoke() for this caller's own grant.
    async fn control(&self, identity: &BoundNativeIdentity,
        grant: &AuthorityAttestation, action: u8, path: &str) -> Result<(), SignallingError> {
        let proof = self.identity_session_proof(identity, grant, action)?;
        let response = self.http.post(self.config.endpoint(path)?)
            .json(&RelayRequest {
            attestation: grant, proof, recipient: None, envelope: None
        }).send().await.map_err(|_| SignallingError::Network)?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            || response.status() == reqwest::StatusCode::FORBIDDEN {
            return Err(SignallingError::Denied);
        }
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(SignallingError::RateLimited);
        }
        if !response.status().is_success() { return Err(SignallingError::Http); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;
    #[test]
    fn client_signatures_match_native_media_binding_and_domains_are_distinct() {
        let id = BoundNativeIdentity::new_ephemeral().unwrap();
        assert_eq!(id.media().binding(), id.binding());
        let room = AttestedRoom { guild: 1, channel: 2, room:[1;16],call:[2;16],
            generation:3,epoch:4 };
        let claim = claim_message([3;16], [4;16], id.binding(), room, [5;32]);
        signature::UnparsedPublicKey::new(&signature::ED25519,id.binding().signing_public_key)
            .verify(&claim,&id.sign(&claim)).unwrap();
        let relay = relay_message(2,[3;16],100,[4;16],None,&[]);
        assert_ne!(claim,relay);
        let mut tampered = relay.clone(); tampered[0] ^= 1;
        assert!(signature::UnparsedPublicKey::new(&signature::ED25519,id.binding().signing_public_key)
            .verify(&tampered,&id.sign(&relay)).is_err());
    }
    #[test]
    fn public_endpoint_config_refuses_http_non_loopback_and_credential_urls() {
        let key=[1;32]; let audience=[2;32];
        assert!(SignallingConfig::loopback("http://127.0.0.1:5000/",key,audience).is_ok());
        assert!(SignallingConfig::loopback("http://example.org/",key,audience).is_err());
        assert!(SignallingConfig::loopback("https://u:p@example.org/",key,audience).is_err());
        assert_eq!(hex32("zz"),Err(SignallingError::Config));
        let config=SignallingConfig::loopback("http://127.0.0.1:5000/",key,audience).unwrap();
        assert!(SignallingClient::new(config.clone()).is_ok());
        assert!(SignallingClient::new_loopback(config).is_ok());
        let production = Url::parse("https://issuer.example/").unwrap();
        assert!(trusted_oauth_authorization_url(&production,
            &Url::parse("https://discord.com/oauth2/authorize?client_id=abc").unwrap()));
        assert!(!trusted_oauth_authorization_url(&production,
            &Url::parse("https://discord-account.example/oauth2/authorize").unwrap()));
        assert!(!trusted_oauth_authorization_url(&production,
            &Url::parse("https://discord.com.evil.test/oauth2/authorize").unwrap()));
        assert!(!trusted_oauth_authorization_url(&production,
            &Url::parse("http://discord.com/oauth2/authorize").unwrap()));
        let loopback_issuer = Url::parse("http://127.0.0.1:39675/").unwrap();
        assert!(trusted_oauth_authorization_url(&loopback_issuer,
            &Url::parse("https://discord.com/oauth2/authorize?scope=identify").unwrap()));
        assert!(trusted_oauth_authorization_url(&loopback_issuer,
            &Url::parse("http://127.0.0.1:5001/oauth2/authorize").unwrap()));
        assert!(!trusted_oauth_authorization_url(&loopback_issuer,
            &Url::parse("https://discord.com.evil.test/oauth2/authorize").unwrap()));
        assert!(!trusted_oauth_authorization_url(&loopback_issuer,
            &Url::parse("https://discord.com:8443/oauth2/authorize").unwrap()));
        assert!(!trusted_oauth_authorization_url(&production,
            &Url::parse("https://discord.com/oauth2/authorize#unexpected").unwrap()));
    }

    #[tokio::test]
    async fn failed_network_and_oversized_issuer_reply_fail_without_retrying_authorization() {
        use axum::{Router, routing::post};
        let unavailable=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=unavailable.local_addr().unwrap();
        drop(unavailable);
        let config=SignallingConfig::loopback(
            &format!("http://{addr}/"),[1;32],[2;32]).unwrap();
        let client=SignallingClient::new_loopback(config).unwrap();
        assert_eq!(client.resolve_room(11,12).await.err(),Some(SignallingError::Network));

        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let router=Router::new().route("/v1/rooms/resolve",post(||async move {
            "x".repeat(MAX_RELAY_ENVELOPE+1)
        })).route("/v1/identity/prepare",post(||async { axum::http::StatusCode::CONFLICT }))
            .route("/v1/identity/resume",post(||async { axum::http::StatusCode::CONFLICT }))
            .route("/v1/identity/start",post(||async { axum::http::StatusCode::CONFLICT }));
        let server=tokio::spawn(async move {
            let _=axum::serve(listener,router).await;
        });
        let client=SignallingClient::new_loopback(SignallingConfig::loopback(
            &format!("http://{addr}/"),[1;32],[2;32]).unwrap()).unwrap();
        assert_eq!(client.resolve_room(11,12).await.err(),Some(SignallingError::Oversized));
        assert_eq!(client.post::<_,serde_json::Value>("/v1/identity/resume",&()).await.err(),
            Some(SignallingError::RateLimited));
        assert_eq!(client.post::<_,serde_json::Value>("/v1/identity/prepare",&()).await.err(),
            Some(SignallingError::RateLimited));
        assert_eq!(client.post::<_,serde_json::Value>("/v1/identity/start",&()).await.err(),
            Some(SignallingError::Expired));
        server.abort();
    }

    #[tokio::test]
    async fn real_client_uses_browser_oauth_service_and_revokes_live_grant() {
        use axum::{Json, Router, extract::Form, routing::{get, post}};
        use serde_json::json;
        use std::collections::HashMap;
        use discord_native_media::crypto::{initiate, SessionScope};
        use discord_native_media::signalling_wire::SignallingMessage;
        use crate::identity_service::{IdentityService, IdentityServiceConfig, ProviderEndpoints};

        async fn oauth_token(Form(body): Form<HashMap<String,String>>) -> Json<serde_json::Value> {
            let code = body.get("code").map(String::as_str);
            assert!(matches!(code,Some("manual-test-7" | "manual-test-9")));
            Json(json!({"token_type":"Bearer","access_token":code.unwrap(),"expires_in":3600}))
        }
        async fn oauth_me(headers: axum::http::HeaderMap) -> Json<serde_json::Value> {
            let id = match headers.get("authorization").and_then(|v|v.to_str().ok()) {
                Some("Bearer manual-test-7")=>"7",
                Some("Bearer manual-test-9")=>"9",
                _=>panic!("invalid synthetic OAuth token"),
            };
            Json(json!({"id":id}))
        }
        let provider_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider = format!("http://{}",provider_listener.local_addr().unwrap());
        let provider_app = Router::new().route("/token",post(oauth_token)).route("/me",get(oauth_me));
        let provider_task = tokio::spawn(async move {
            let _ = axum::serve(provider_listener,provider_app).await;
        });
        let service_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}",service_listener.local_addr().unwrap());
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let issuer = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let key = issuer.public_key().as_ref().try_into().unwrap();
        let audience = [35;32];
        let service = IdentityService::new(IdentityServiceConfig {
            oauth_client_id:"mock-client".into(),oauth_client_secret:"mock-secret".into(),
            callback_uri:format!("{base}/v1/identity/callback"),base_url:format!("{base}/"),
            authority_signing_pkcs8:pkcs8.as_ref().to_vec(),
            provider:ProviderEndpoints {
                authorize:format!("{provider}/authorize"),
                token:format!("{provider}/token"),me:format!("{provider}/me"),
            },
        }).unwrap();
        let service_task = tokio::spawn(async move {
            let _ = axum::serve(service_listener, service.router()).await;
        });
        let config=SignallingConfig::loopback(&format!("{base}/"),key,audience).unwrap();
        let client=SignallingClient::new_loopback(config.clone()).unwrap();
        let identity=BoundNativeIdentity::new_ephemeral().unwrap();
        let room=client.resolve_room(55,66).await.unwrap();
        let flow=client.start(&identity,room).await.unwrap();
        // No code exchange/consent yet; signed possession is not enough.
        assert_eq!(client.claim(&identity,room,&flow,7).await.err(), Some(SignallingError::OAuthNotComplete));
        let oauth_url=Url::parse(&flow.authorization_url).unwrap();
        let state=oauth_url.query_pairs().find(|(key,_)|key=="state").unwrap().1.into_owned();
        let callback = reqwest::Client::new().get(format!("{base}/v1/identity/callback"))
            .query(&[("state",state.as_str()),("code","manual-test-7")])
            .send().await.unwrap();
        assert!(callback.status().is_success());
        // The client cannot assert an arbitrary Discord user ID.
        assert_eq!(client.claim(&identity,room,&flow,8).await.err(),Some(SignallingError::WrongOAuthAccount));
        // OAuth grant is one-time: claiming with same nonce again is denied.
        // The previous client already consumed this flow successfully, despite
        // rejecting account 8 locally.
        assert_eq!(client.claim(&identity,room,&flow,7).await.err(), Some(SignallingError::OAuthNotComplete));
        // A separate explicitly authorized flow can now be consumed correctly.
        let flow2=client.start(&identity,room).await.unwrap();
        let url=Url::parse(&flow2.authorization_url).unwrap();
        let state=url.query_pairs().find(|(k,_)|k=="state").unwrap().1.into_owned();
        assert!(reqwest::Client::new().get(format!("{base}/v1/identity/callback"))
            .query(&[("state",state.as_str()),("code","manual-test-7")])
            .send().await.unwrap().status().is_success());
        let previous=client.claim(&identity,room,&flow2,7).await.unwrap();
        assert_eq!(client.resume(&identity,&previous,8).await.err(),Some(SignallingError::WrongOAuthAccount));
        let resumed=client.resume(&identity,&previous,7).await.unwrap();
        let grant=client.prepare_attempt(&identity,&resumed,7).await.unwrap();
        assert_ne!(grant.nonce,resumed.nonce);
        assert_eq!(grant.expires_ms,resumed.expires_ms);
        assert_eq!(client.poll(&identity,&resumed).await.err(),Some(SignallingError::Denied));
        assert_ne!(grant.nonce,previous.nonce);
        assert_eq!(client.poll(&identity,&previous).await.err(),Some(SignallingError::Denied));
        assert_eq!(client.resume(&identity,&previous,7).await.err(),
            Some(SignallingError::OAuthContextEnded));
        let deliveries=client.poll(&identity,&grant).await.unwrap();
        assert!(deliveries.is_empty());
        // Two independent real Native identities use the same issuer and
        // actual DNW1 key-offer codec, then re-check current DAVE membership
        // after relay I/O before surfacing remote controls.
        let viewer_client = SignallingClient::new_loopback(config).unwrap();
        let viewer = BoundNativeIdentity::new_ephemeral().unwrap();
        assert_eq!(viewer_client.resolve_room(55,66).await.unwrap(),room);
        let viewer_flow = viewer_client.start(&viewer,room).await.unwrap();
        let oauth = Url::parse(&viewer_flow.authorization_url).unwrap();
        let state=oauth.query_pairs().find(|(k,_)|k=="state").unwrap().1.into_owned();
        assert!(reqwest::Client::new().get(format!("{base}/v1/identity/callback"))
            .query(&[("state",state.as_str()),("code","manual-test-9")])
            .send().await.unwrap().status().is_success());
        let viewer_grant=viewer_client.claim(&viewer,room,&viewer_flow,9).await.unwrap();
        let scope=SessionScope {
            room:room.room, call:room.call, generation:room.generation, epoch:room.epoch,
            initiator:identity.binding().peer,responder:viewer.binding().peer,
        };
        let (offer,_)=initiate(identity.media(),viewer.binding(),scope).unwrap();
        let wire=SignallingMessage::KeyOffer(offer).to_wire().unwrap();
        client.send(&identity,&grant,Some(viewer.binding().peer),&wire).await.unwrap();
        let mut bridge=IdentityBridge::new(key,audience);
        bridge.replace_session(crate::voice_identity::BindingSession {
            account_id:9,account_epoch:1,voice_generation:1,dave_revision:1,
            room:room.as_voice_room()
        });
        bridge.observe(viewer_grant.clone(),now_ms().unwrap()).unwrap();
        let facts=VoiceMembershipFacts {
            guild_id:55,channel_id:66,self_id:9,connected:vec![7,9],
            dave_version:Some(crate::dave::DAVE_PROTOCOL_VERSION),revision:1
        };
        let accepted=viewer_client.poll_verified(&viewer,&viewer_grant,&mut bridge,
            ||Some(facts.clone())).await.unwrap();
        assert_eq!(accepted.len(),1);
        assert_eq!(accepted[0].sender_user_id,7);
        assert_eq!(accepted[0].sender_peer,identity.binding());
        assert_eq!(accepted[0].wire,wire);
        client.send(&identity,&grant,Some(viewer.binding().peer),&wire).await.unwrap();
        // An op13 exit arriving while the relay request is pending denies
        // the old sender, even though the issuer grant remains unexpired.
        let departed=VoiceMembershipFacts {
            connected:vec![9],revision:2,..facts.clone()
        };
        assert_eq!(viewer_client.poll_verified(&viewer,&viewer_grant,&mut bridge,
            ||Some(departed)).await.err(),Some(SignallingError::VoiceMembershipMissing));
        assert!(!bridge.membership(facts,now_ms().unwrap())
            .confirms(room.as_voice_room(),7,identity.binding().peer));
        client.revoke(&identity,&grant).await.unwrap();
        assert_eq!(client.poll(&identity,&grant).await.err(),Some(SignallingError::Denied));
        assert_eq!(client.resume(&identity,&grant,7).await.err(),Some(SignallingError::OAuthContextEnded));
        provider_task.abort();
        service_task.abort();
    }
}
