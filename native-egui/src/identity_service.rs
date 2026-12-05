//! Deployable browser OAuth identity issuer and authenticated Native signalling relay.
//! The only Discord credential used here is the short-lived authorization-code
//! token granted explicitly to this *service* by a browser OAuth flow. It is
//! retained only in bounded, expiring server memory for /users/@me revalidation.
//! OAuth tokens are never returned to the Native client or persisted to disk.
//! Host behind TLS in production; the HTTP listener itself can bind any local
//! address chosen by the deployment.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use discord_native_media::{
    crypto::PeerBinding,
    invite::STREAM_INVITE_VERSION,
    signalling_wire::{RoomSignallingMessage, SignallingMessage, MAX_SIGNALLING_WIRE_BYTES},
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{self, KeyPair},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use url::Url;
use zeroize::Zeroizing;

use crate::voice_identity::{
    AUTHORITY_BINDING_VERSION, AuthorityAttestation, AttestedRoom, MAX_BINDING_TTL_MS,
};

const CLAIM_DOMAIN: &[u8] = b"discord-native-identity-claim-v1";
const RELAY_DOMAIN: &[u8] = b"discord-native-relay-request-v1";
const WATCH_LEAVE_DOMAIN: &[u8] = b"discord-native-watch-leave-v1";
const MAX_WATCH_LEAVE_REPLAY: usize = 4_096;
const FLOW_TTL_MS: u64 = 180_000;
const CLAIM_TTL_MS: u64 = 90_000;
const MAX_OAUTH_SESSION_MS: u64 = 60 * 60_000;
const PROOF_SKEW_MS: u64 = 15_000;
const MAX_FLOWS: usize = 128;
const MAX_CLAIMS: usize = 512;
const MAX_PENDING_PER_PEER: usize = 32;
const MAX_PENDING_GLOBAL: usize = 2048;
const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;
const MAX_POLL: usize = 16;
// The client has a 96 KiB bound on the entire JSON HTTP response, not just
// each DNW1 payload. Leave headroom for claim metadata and JSON framing.
const MAX_POLL_RESPONSE_BYTES: usize = 90 * 1024;
const STARTS_PER_MINUTE: usize = 48;
const REQUESTS_PER_SECOND: u32 = 32;
const MAX_REQUEST_BYTES: usize = 100_000;
const ROOM_TTL_MS: u64 = 10 * 60_000;
const MAX_ROOMS: usize = 256;
const RESOLVES_PER_MINUTE: usize = 120;
const MAX_PROVIDER_RESPONSE_BYTES: usize = 16 * 1024;

/// Explicit OAuth authorization-code provider endpoints. Production accepts
/// only Discord's exact HTTPS endpoints; loopback overrides are for offline
/// integration tests and local development only.
#[derive(Clone)]
pub struct ProviderEndpoints {
    pub authorize: String,
    pub token: String,
    pub me: String,
}

impl ProviderEndpoints {
    pub fn discord() -> Self {
        Self {
            authorize: "https://discord.com/oauth2/authorize".into(),
            token: "https://discord.com/api/v10/oauth2/token".into(),
            me: "https://discord.com/api/v10/users/@me".into(),
        }
    }
}

pub struct IdentityServiceConfig {
    pub oauth_client_id: String,
    pub oauth_client_secret: String,
    pub callback_uri: String,
    pub base_url: String,
    pub authority_signing_pkcs8: Vec<u8>,
    pub provider: ProviderEndpoints,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdentityServiceError {
    InvalidConfiguration,
    Crypto,
    Network,
}

#[derive(Clone)]
pub struct IdentityService {
    shared: Arc<Shared>,
}

struct Shared {
    signer: signature::Ed25519KeyPair,
    authority_public: [u8; 32],
    oauth_client_id: String,
    oauth_client_secret: Zeroizing<String>,
    callback_uri: String,
    provider: ProviderEndpoints,
    http: reqwest::Client,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    rooms: HashMap<(u64, u64), RoomRecord>,
    flows: HashMap<[u8; 16], Flow>,
    grants: HashMap<[u8; 16], AuthorityAttestation>,
    oauth_sessions: HashMap<[u8; 32], OAuthSession>,
    claim_recovery: HashMap<[u8; 16], ClaimRecovery>,
    queues: HashMap<[u8; 32], VecDeque<Queued>>,
    replay: HashMap<([u8; 32], [u8; 16]), u64>,
    // A fresh HTTP proof cannot re-deliver an old signed viewer leave.
    watch_leave_replay: HashMap<([u8; 32], [u8; 16], [u8; 16]), u64>,
    rates: HashMap<[u8; 32], Rate>,
    starts: VecDeque<u64>,
    resolves: VecDeque<u64>,
}

struct RoomRecord {
    scope: AttestedRoom,
    expires_ms: u64,
}

struct Flow {
    state: [u8; 16],
    challenge: [u8; 16],
    binding: PeerBinding,
    room: AttestedRoom,
    audience: [u8; 32],
    expires_ms: u64,
    phase: FlowPhase,
    oauth: Option<Arc<OAuthCredential>>,
}

// No Debug/Serialize: the access token stays within the issuer process.
struct OAuthCredential {
    token: Zeroizing<String>,
    expires_ms: u64,
}
struct OAuthSession {
    grant: AuthorityAttestation,
    credential: Arc<OAuthCredential>,
    resuming: Option<[u8; 16]>,
    /// A network response can be lost after the issuer rotated the nonce.
    /// One previous signed snapshot can recover the ALREADY issued grant
    /// using a different, fresh replay-protected PoP; never relay with it.
    recovery: Option<(AuthorityAttestation, u64)>,
}
/// A successful one-use claim's response may be lost. Retain only its
/// already-signed PUBLIC attestation and original possession signature for
/// a short bounded replay, never an OAuth access token or a fresh issuance.
struct ClaimRecovery {
    signature: [u8; 64],
    grant: AuthorityAttestation,
    until_ms: u64,
}
const RESUME_RECOVERY_WINDOW_MS: u64 = 15_000;

// Ensure cancellation of a handler cannot strand a resumable session busy.
struct ResumeGuard {
    state: Arc<Shared>,
    peer: [u8; 32],
    grant_nonce: [u8; 16],
    proof_nonce: [u8; 16],
}
impl Drop for ResumeGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.state.inner.lock() {
            if let Some(session) = inner.oauth_sessions.get_mut(&self.peer) {
                if session.grant.nonce == self.grant_nonce
                    && session.resuming == Some(self.proof_nonce) {
                    session.resuming = None;
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum FlowPhase {
    AwaitingBrowser,
    Exchanging,
    Ready(u64),
}

struct Queued {
    delivery: RelayDelivery,
    recipient_grant: [u8; 16],
    sender_grant: [u8; 16],
    expires_ms: u64,
}

#[derive(Default)]
struct Rate {
    window_ms: u64,
    count: u32,
}

#[derive(Debug, Serialize)]
struct WireError {
    error: &'static str,
}

#[derive(Debug)]
struct Failure(StatusCode, &'static str);

impl Failure {
    fn invalid() -> Self { Self(StatusCode::BAD_REQUEST, "invalid_request") }
    fn unauthenticated() -> Self { Self(StatusCode::UNAUTHORIZED, "unauthenticated") }
    fn oauth_context_ended() -> Self { Self(StatusCode::UNAUTHORIZED, "oauth_context_ended") }
    fn provider_revoked() -> Self { Self(StatusCode::UNAUTHORIZED, "provider_revoked") }
    fn provider_account_changed() -> Self { Self(StatusCode::UNAUTHORIZED, "provider_account_changed") }
    fn forbidden() -> Self { Self(StatusCode::FORBIDDEN, "not_authorized") }
    fn conflict() -> Self { Self(StatusCode::CONFLICT, "already_consumed") }
    fn busy() -> Self { Self(StatusCode::TOO_MANY_REQUESTS, "rate_limited") }
    fn unavailable() -> Self { Self(StatusCode::BAD_GATEWAY, "provider_unavailable") }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response { (self.0, Json(WireError { error: self.1 })).into_response() }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    pub peer: [u8; 32],
    pub signing_public_key: [u8; 32],
    pub room: AttestedRoom,
    pub audience: [u8; 32],
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveRoomRequest {
    pub guild: u64,
    pub channel: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct ResolveRoomResponse {
    pub room: AttestedRoom,
    pub expires_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartResponse {
    pub flow_id: [u8; 16],
    pub challenge: [u8; 16],
    pub authorization_url: String,
    /// Absolute issuer-side deadline; the client must not keep presenting
    /// a browser URL after the claim flow can no longer be completed.
    pub expires_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub flow_id: [u8; 16],
    #[serde(with = "signature_bytes")]
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimResponse {
    pub attestation: AuthorityAttestation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestProof {
    pub issued_ms: u64,
    pub nonce: [u8; 16],
    #[serde(with = "signature_bytes")]
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySend {
    pub attestation: AuthorityAttestation,
    pub proof: RequestProof,
    /// None broadcasts a room message to all *already authenticated* peers
    /// in the same room and audience. Direct control requires Some(peer).
    pub recipient: Option<[u8; 32]>,
    pub envelope: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayPoll {
    pub attestation: AuthorityAttestation,
    pub proof: RequestProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    pub attestation: AuthorityAttestation,
    pub proof: RequestProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayDelivery {
    pub sender_user_id: u64,
    pub sender_peer: [u8; 32],
    /// Verifiable authority claim used by the receiver's IdentityBridge;
    /// the relay's transport metadata is not itself a membership proof.
    pub sender_attestation: AuthorityAttestation,
    pub room: AttestedRoom,
    pub envelope: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PollResponse {
    pub deliveries: Vec<RelayDelivery>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SendResponse {
    pub accepted: usize,
}

mod signature_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
    pub fn serialize<S: Serializer>(data: &[u8; 64], ser: S) -> Result<S::Ok, S::Error> {
        data.as_slice().serialize(ser)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 64], D::Error> {
        let bytes = Vec::<u8>::deserialize(de)?;
        bytes.try_into().map_err(|_| D::Error::custom("signature must be 64 bytes"))
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .unwrap_or_default().as_millis().min(u128::from(u64::MAX)) as u64
}

/// Optional operator-only diagnostics. Emit fixed event labels and never
/// request URLs, authorization codes, OAuth states, Discord IDs, secrets,
/// access tokens or grant signatures. Disabled on ordinary deployments.
fn oauth_diagnostic(event: &'static str) {
    if std::env::var("SERVICE_OAUTH_DIAGNOSTICS").ok().as_deref() == Some("1") {
        eprintln!("native_signalling: oauth={event}");
    }
}

fn random_16() -> Result<[u8; 16], Failure> {
    for _ in 0..3 {
        let mut bytes = [0; 16];
        SystemRandom::new().fill(&mut bytes).map_err(|_| Failure::unavailable())?;
        if bytes != [0; 16] { return Ok(bytes); }
    }
    Err(Failure::unavailable())
}

fn random_nonzero_u64() -> Result<u64, Failure> {
    let mut bytes = [0u8; 8];
    SystemRandom::new().fill(&mut bytes).map_err(|_| Failure::unavailable())?;
    Ok(u64::from_be_bytes(bytes).max(1))
}

fn append_room(out: &mut Vec<u8>, room: AttestedRoom) {
    out.extend_from_slice(&room.guild.to_be_bytes());
    out.extend_from_slice(&room.channel.to_be_bytes());
    out.extend_from_slice(&room.room);
    out.extend_from_slice(&room.call);
    out.extend_from_slice(&room.generation.to_be_bytes());
    out.extend_from_slice(&room.epoch.to_be_bytes());
}

/// Client signs this exact binary transcript with its Native Ed25519 identity.
/// A signature for any other flow, key, room or audience is rejected.
pub fn claim_transcript(
    flow_id: [u8; 16], challenge: [u8; 16], peer: [u8; 32],
    signing_public_key: [u8; 32], room: AttestedRoom, audience: [u8; 32],
) -> Vec<u8> {
    let mut bytes = CLAIM_DOMAIN.to_vec();
    bytes.extend_from_slice(&flow_id);
    bytes.extend_from_slice(&challenge);
    bytes.extend_from_slice(&peer);
    bytes.extend_from_slice(&signing_public_key);
    append_room(&mut bytes, room);
    bytes.extend_from_slice(&audience);
    bytes
}

/// All relay and revocation operations require a *fresh* Native Ed25519
/// signature; the bearer-looking attestation alone is insufficient.
/// Action: send=1, poll=2, revoke=3, rotate=4, resume=5, prepare=6; no recipient => 32 zero bytes.
pub fn request_transcript(
    action: u8, authority_nonce: [u8; 16], issued_ms: u64,
    request_nonce: [u8; 16], recipient: Option<[u8; 32]>, payload: &[u8],
) -> Vec<u8> {
    let mut bytes = RELAY_DOMAIN.to_vec();
    bytes.push(action);
    bytes.extend_from_slice(&authority_nonce);
    bytes.extend_from_slice(&issued_ms.to_be_bytes());
    bytes.extend_from_slice(&request_nonce);
    bytes.extend_from_slice(&recipient.unwrap_or([0; 32]));
    bytes.extend_from_slice(&Sha256::digest(payload));
    bytes
}

fn parse_url(v: &str) -> Result<Url, IdentityServiceError> {
    Url::parse(v).map_err(|_| IdentityServiceError::InvalidConfiguration)
}

fn loopback(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]" | "::1"))
}

impl IdentityService {
    pub fn new(mut config: IdentityServiceConfig) -> Result<Self, IdentityServiceError> {
        // Consume and erase the raw PKCS8 buffer whether configuration
        // validation succeeds or fails. Only ring's private signing key
        // remains live for the lifetime of this issuer instance.
        let pkcs8 = Zeroizing::new(std::mem::take(&mut config.authority_signing_pkcs8));
        let base = parse_url(&config.base_url)?;
        let callback = parse_url(&config.callback_uri)?;
        let auth = parse_url(&config.provider.authorize)?;
        let token = parse_url(&config.provider.token)?;
        let me = parse_url(&config.provider.me)?;
        let local = loopback(&base) && base.scheme() == "http";
        let provider_discord =
            config.provider.authorize == ProviderEndpoints::discord().authorize
            && config.provider.token == ProviderEndpoints::discord().token
            && config.provider.me == ProviderEndpoints::discord().me;
        let provider_local = local && [auth.clone(), token.clone(), me.clone()].iter()
            .all(|v| loopback(v) && v.scheme() == "http");
        if !provider_discord && !provider_local
            || !local && base.scheme() != "https"
            || base.path() != "/" || base.query().is_some() || base.fragment().is_some()
            || callback.scheme() != base.scheme()
            || callback.host_str() != base.host_str() || callback.port() != base.port()
            || callback.path() != "/v1/identity/callback"
            || callback.query().is_some() || callback.fragment().is_some()
            || config.oauth_client_id.trim().is_empty()
            || config.oauth_client_secret.trim().is_empty()
            || config.oauth_client_id.len() > 256
            || config.oauth_client_secret.len() > 1024
        {
            return Err(IdentityServiceError::InvalidConfiguration);
        }
        let signer = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_slice())
            .map_err(|_| IdentityServiceError::Crypto)?;
        let authority_public: [u8; 32] = signer.public_key().as_ref()
            .try_into().map_err(|_| IdentityServiceError::Crypto)?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build().map_err(|_| IdentityServiceError::Network)?;
        Ok(Self { shared: Arc::new(Shared {
            signer, authority_public, oauth_client_id: config.oauth_client_id,
            oauth_client_secret: Zeroizing::new(config.oauth_client_secret),
            callback_uri: config.callback_uri,
            provider: config.provider, http, inner: Mutex::new(Inner::default()),
        }) })
    }

    pub fn authority_public_key(&self) -> [u8; 32] { self.shared.authority_public }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/v1/rooms/resolve", post(resolve_room))
            .route("/v1/identity/start", post(start))
            .route("/v1/identity/callback", get(callback))
            .route("/v1/identity/claim", post(claim))
            .route("/v1/identity/resume", post(resume))
            .route("/v1/identity/prepare", post(prepare_attempt))
            .route("/v1/identity/revoke", post(revoke))
            .route("/v1/rooms/rotate", post(rotate_room))
            .route("/v1/relay/send", post(send))
            .route("/v1/relay/poll", post(poll))
            .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
            .with_state(self.shared.clone())
    }

    /// Bind explicitly in the caller: loopback locally or reverse-proxy/TLS
    /// deployment. The caller controls shutdown and listen address.
    pub async fn serve(
        &self, listener: TcpListener, shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        axum::serve(listener, self.router()).with_graceful_shutdown(shutdown).await
    }
}

impl Inner {
    fn prune(&mut self, now: u64) {
        // Expiry creates a new room/call/generation/epoch on resolve.
        // Authenticated resume may extend only a still-live room deadline.
        self.rooms.retain(|_, r| r.expires_ms > now);
        self.flows.retain(|_, f| f.expires_ms > now);
        self.grants.retain(|_, a| a.expires_ms > now);
        self.claim_recovery.retain(|_, recovered| {
            recovered.until_ms > now
                && self.grants.get(&recovered.grant.nonce) == Some(&recovered.grant)
        });
        self.oauth_sessions.retain(|_, session| session.credential.expires_ms > now
            && self.rooms.get(&(session.grant.room.guild, session.grant.room.channel))
                .is_some_and(|r| r.scope == session.grant.room));
        for session in self.oauth_sessions.values_mut() {
            if session.recovery.as_ref().is_some_and(|(_, until)| *until <= now) {
                session.recovery = None;
            }
        }
        self.flows.retain(|_, f| self.rooms.get(&(f.room.guild, f.room.channel))
            .is_some_and(|r| r.scope == f.room));
        self.grants.retain(|_, a| self.rooms.get(&(a.room.guild, a.room.channel))
            .is_some_and(|r| r.scope == a.room));
        self.replay.retain(|_, expires| *expires > now);
        self.watch_leave_replay.retain(|_, expires| *expires > now);
        self.queues.retain(|peer, messages| {
            messages.retain(|q| q.expires_ms > now && self.grants.contains_key(&q.sender_grant)
                && self.grants.contains_key(&q.recipient_grant));
            !messages.is_empty() && self.grants.values().any(|a| a.peer == *peer)
        });
        self.rates.retain(|_, rate| now.saturating_sub(rate.window_ms) < 2_000);
        while self.starts.front().is_some_and(|t| now.saturating_sub(*t) >= 60_000) {
            self.starts.pop_front();
        }
        while self.resolves.front().is_some_and(|t| now.saturating_sub(*t) >= 60_000) {
            self.resolves.pop_front();
        }
    }

    fn authenticated(
        &self, att: &AuthorityAttestation, authority: [u8; 32], now: u64,
    ) -> Result<(), Failure> {
        att.verify(authority, att.audience, att.room.as_voice_room(), now)
            .map_err(|_| Failure::unauthenticated())?;
        if self.grants.get(&att.nonce) != Some(att) {
            return Err(Failure::unauthenticated());
        }
        Ok(())
    }

    fn proof(
        &mut self, att: &AuthorityAttestation, proof: &RequestProof,
        action: u8, recipient: Option<[u8; 32]>, data: &[u8], now: u64,
    ) -> Result<(), Failure> {
        if proof.nonce == [0; 16]
            || proof.issued_ms > now.saturating_add(PROOF_SKEW_MS)
            || now.saturating_sub(proof.issued_ms) > PROOF_SKEW_MS
            || self.replay.contains_key(&(att.peer, proof.nonce))
        {
            return Err(Failure::unauthenticated());
        }
        let transcript = request_transcript(
            action, att.nonce, proof.issued_ms, proof.nonce, recipient, data,
        );
        signature::UnparsedPublicKey::new(&signature::ED25519, att.signing_public_key)
            .verify(&transcript, &proof.signature).map_err(|_| Failure::unauthenticated())?;
        let rate = self.rates.entry(att.peer).or_default();
        if now.saturating_sub(rate.window_ms) >= 1_000 {
            rate.window_ms = now;
            rate.count = 0;
        }
        if rate.count >= REQUESTS_PER_SECOND { return Err(Failure::busy()); }
        rate.count += 1;
        // Future-dated but in-window proofs can remain valid for up to 30s
        // from first observation. Keep replay evidence through the *last*
        // possible accepted instant, never only 15s from first receipt.
        self.replay.insert(
            (att.peer, proof.nonce),
            proof.issued_ms.saturating_add(PROOF_SKEW_MS).saturating_add(1),
        );
        Ok(())
    }

    fn revoke(&mut self, nonce: [u8; 16]) {
        self.oauth_sessions.retain(|_, session| session.grant.nonce != nonce);
        if self.grants.remove(&nonce).is_some() {
            self.queues.retain(|_, pending| {
                pending.retain(|q| q.sender_grant != nonce && q.recipient_grant != nonce);
                !pending.is_empty()
            });
        }
    }

}

async fn resolve_room(
    State(state): State<Arc<Shared>>, Json(body): Json<ResolveRoomRequest>,
) -> Result<Json<ResolveRoomResponse>, Failure> {
    if body.guild == 0 || body.channel == 0 {
        return Err(Failure::invalid());
    }
    let now = now_ms();
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    inner.prune(now);
    if inner.resolves.len() >= RESOLVES_PER_MINUTE { return Err(Failure::busy()); }
    if !inner.rooms.contains_key(&(body.guild, body.channel)) {
        if inner.rooms.len() >= MAX_ROOMS { return Err(Failure::busy()); }
        let scope = AttestedRoom {
            guild: body.guild, channel: body.channel, room: random_16()?,
            call: random_16()?, generation: random_nonzero_u64()?,
            epoch: random_nonzero_u64()?,
        };
        inner.rooms.insert((body.guild, body.channel),
            RoomRecord { scope, expires_ms: now.saturating_add(ROOM_TTL_MS) });
    }
    inner.resolves.push_back(now);
    let selected = inner.rooms.get(&(body.guild, body.channel)).ok_or_else(Failure::unavailable)?;
    Ok(Json(ResolveRoomResponse { room: selected.scope, expires_ms: selected.expires_ms }))
}

async fn start(
    State(state): State<Arc<Shared>>, Json(body): Json<StartRequest>,
) -> Result<Json<StartResponse>, Failure> {
    let binding = PeerBinding { peer: body.peer, signing_public_key: body.signing_public_key };
    if !binding.verify() || !body.room.as_voice_room().valid()
        || body.audience == [0; 32] { return Err(Failure::invalid()); }
    let now = now_ms();
    let flow_id = random_16()?;
    let oauth_state = random_16()?;
    let challenge = random_16()?;
    let mut url = Url::parse(&state.provider.authorize).map_err(|_| Failure::unavailable())?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &state.oauth_client_id)
        .append_pair("scope", "identify")
        .append_pair("redirect_uri", &state.callback_uri)
        .append_pair("state", &URL_SAFE_NO_PAD.encode(oauth_state))
        .append_pair("prompt", "consent");
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    inner.prune(now);
    if !inner.rooms.get(&(body.room.guild, body.room.channel))
        .is_some_and(|r| r.scope == body.room) { return Err(Failure::forbidden()); }
    if inner.flows.len() >= MAX_FLOWS || inner.starts.len() >= STARTS_PER_MINUTE {
        return Err(Failure::busy());
    }
    if inner.flows.contains_key(&flow_id) || inner.claim_recovery.contains_key(&flow_id)
        || inner.flows.values().any(|flow| flow.state == oauth_state)
    {
        return Err(Failure::busy());
    }
    inner.flows.insert(flow_id, Flow {
        state: oauth_state, challenge, binding, room: body.room,
        audience: body.audience, expires_ms: now.saturating_add(FLOW_TTL_MS),
        phase: FlowPhase::AwaitingBrowser, oauth: None,
    });
    inner.starts.push_back(now);
    Ok(Json(StartResponse {
        flow_id, challenge, authorization_url: url.to_string(),
        expires_ms: now.saturating_add(FLOW_TTL_MS),
    }))
}

#[derive(Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct OAuthToken {
    access_token: String,
    token_type: String,
    // Legacy providers without expiry can still finish a one-use claim, but
    // cannot establish a resumable session with an invented lifetime.
    expires_in: Option<u64>,
}
#[derive(Deserialize)]
struct OAuthUser { id: String }

async fn provider_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, Failure> {
    if response.content_length().is_some_and(|len| len > MAX_PROVIDER_RESPONSE_BYTES as u64) {
        return Err(Failure::unavailable());
    }
    let mut data = Zeroizing::new(Vec::with_capacity(1024));
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::unavailable())? {
        if data.len().saturating_add(chunk.len()) > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(Failure::unavailable());
        }
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).map_err(|_| Failure::unavailable())
}

async fn callback(
    State(state): State<Arc<Shared>>, Query(params): Query<CallbackParams>,
) -> Result<Html<&'static str>, Failure> {
    if params.error.is_some() {
        oauth_diagnostic("browser_denied");
        return Err(Failure::forbidden());
    }
    let bytes = URL_SAFE_NO_PAD.decode(params.state.as_deref().ok_or_else(Failure::invalid)?)
        .map_err(|_| Failure::invalid())?;
    let oauth_state: [u8; 16] = bytes.try_into().map_err(|_| Failure::invalid())?;
    let code = params.code.ok_or_else(Failure::invalid)?;
    if code.is_empty() || code.len() > 2048 { return Err(Failure::invalid()); }
    let now = now_ms();
    let flow_id = {
        let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
        inner.prune(now);
        let (id, flow) = inner.flows.iter_mut()
            .find(|(_, f)| f.state == oauth_state).ok_or_else(|| {
                oauth_diagnostic("callback_missing_or_expired_flow");
                Failure::unauthenticated()
            })?;
        if !matches!(flow.phase, FlowPhase::AwaitingBrowser) {
            return Err(Failure::conflict());
        }
        flow.phase = FlowPhase::Exchanging;
        *id
    };
    oauth_diagnostic("callback_received");
    // A provider-expiring token may remain in bounded server memory, never
    // in logs, client JSON, attestations, disk, or relay queues.
    let profile: Result<(u64, Option<Arc<OAuthCredential>>), Failure> = async {
        let response = state.http.post(&state.provider.token)
            .form(&[
                ("client_id", state.oauth_client_id.as_str()),
                ("client_secret", state.oauth_client_secret.as_str()),
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", state.callback_uri.as_str()),
            ])
            .send().await.map_err(|_| {
                oauth_diagnostic("token_network_error");
                Failure::unavailable()
            })?;
        if !response.status().is_success() {
            oauth_diagnostic("token_rejected");
            return Err(Failure::unauthenticated());
        }
        let token: OAuthToken = provider_json(response).await?;
        let secret = Zeroizing::new(token.access_token);
        if token.token_type.to_ascii_lowercase() != "bearer"
            || secret.is_empty() || secret.len() > 4096 || token.expires_in == Some(0) {
            return Err(Failure::unauthenticated());
        }
        let response = state.http.get(&state.provider.me)
            .bearer_auth(secret.as_str()).send().await.map_err(|_| {
                oauth_diagnostic("profile_network_error");
                Failure::unavailable()
            })?;
        if !response.status().is_success() {
            oauth_diagnostic("profile_rejected");
            return Err(Failure::unauthenticated());
        }
        let user: OAuthUser = provider_json(response).await?;
        let user_id = user.id.parse::<u64>().map_err(|_| Failure::unauthenticated())?;
        if user_id == 0 { return Err(Failure::unauthenticated()); }
        let oauth = token.expires_in.filter(|seconds| *seconds > 0).map(|seconds| {
            Arc::new(OAuthCredential {
                token: secret,
                expires_ms: now.saturating_add(seconds.saturating_mul(1_000).min(MAX_OAUTH_SESSION_MS)),
            })
        });
        Ok((user_id, oauth))
    }.await;
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    match profile {
        Ok((id, oauth)) => {
            if let Some(flow) = inner.flows.get_mut(&flow_id) {
                if flow.expires_ms > now_ms() && matches!(flow.phase, FlowPhase::Exchanging) {
                    flow.phase = FlowPhase::Ready(id);
                    flow.oauth = oauth;
                    oauth_diagnostic("callback_ready");
                    return Ok(Html("<!doctype html><meta charset=utf-8><title>Native identity</title><p>Identity confirmed. Return to Native to finish the signed key claim.</p>"));
                }
            }
            Err(Failure::unauthenticated())
        }
        Err(error) => {
            oauth_diagnostic("callback_failed");
            inner.flows.remove(&flow_id);
            Err(error)
        }
    }
}

async fn claim(
    State(state): State<Arc<Shared>>, Json(body): Json<ClaimRequest>,
) -> Result<Json<ClaimResponse>, Failure> {
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    let now = now_ms();
    inner.prune(now);
    if let Some(recovered) = inner.claim_recovery.get(&body.flow_id) {
        // Only the exact original key-possession signature can recover the
        // same claim. Its issuer nonce must still be live; no subsequent
        // revoke/rotation may be undone by retrying an old browser flow.
        if recovered.signature != body.signature
            || recovered.until_ms <= now
            || inner.grants.get(&recovered.grant.nonce) != Some(&recovered.grant) {
            return Err(Failure::unauthenticated());
        }
        oauth_diagnostic("claim_response_recovered");
        return Ok(Json(ClaimResponse { attestation: recovered.grant.clone() }));
    }
    let flow = inner.flows.get(&body.flow_id).ok_or_else(|| {
        oauth_diagnostic("claim_missing_or_expired_flow");
        Failure::unauthenticated()
    })?;
    let FlowPhase::Ready(user_id) = flow.phase else {
        oauth_diagnostic("claim_before_callback_ready");
        return Err(Failure::unauthenticated());
    };
    if !inner.rooms.get(&(flow.room.guild, flow.room.channel))
        .is_some_and(|record| record.scope == flow.room) {
        return Err(Failure::forbidden());
    }
    let bytes = claim_transcript(body.flow_id, flow.challenge, flow.binding.peer,
        flow.binding.signing_public_key, flow.room, flow.audience);
    signature::UnparsedPublicKey::new(&signature::ED25519, flow.binding.signing_public_key)
        .verify(&bytes, &body.signature).map_err(|_| Failure::unauthenticated())?;
    // One active user/scope grant per Native signing key. Account or epoch
    // changes invalidate the previous grant and its queued deliveries.
    let stale: Vec<_> = inner.grants.iter()
        .filter(|(_, att)| att.peer == flow.binding.peer)
        .map(|(nonce, _)| *nonce).collect();
    if inner.grants.len().saturating_sub(stale.len()) >= MAX_CLAIMS
        || (!inner.oauth_sessions.contains_key(&flow.binding.peer)
            && inner.oauth_sessions.len() >= MAX_CLAIMS) {
        return Err(Failure::busy());
    }
    if flow.oauth.as_ref().is_some_and(|oauth| oauth.expires_ms <= now) {
        return Err(Failure::unauthenticated());
    }
    let nonce = random_16()?;
    if inner.grants.contains_key(&nonce) { return Err(Failure::busy()); }
    for old in stale { inner.revoke(old); }
    let flow = inner.flows.remove(&body.flow_id).ok_or_else(Failure::unauthenticated)?;
    let mut attestation = AuthorityAttestation {
        version: AUTHORITY_BINDING_VERSION, user_id,
        peer: flow.binding.peer, signing_public_key: flow.binding.signing_public_key,
        room: flow.room, audience: flow.audience, issued_ms: now,
        expires_ms: now.saturating_add(CLAIM_TTL_MS.min(MAX_BINDING_TTL_MS))
            .min(flow.oauth.as_ref().map_or(u64::MAX, |oauth| oauth.expires_ms))
            .min(inner.rooms.get(&(flow.room.guild, flow.room.channel)).unwrap().expires_ms),
        nonce, signature: [0; 64],
    };
    let message = attestation.signing_message();
    attestation.signature.copy_from_slice(state.signer.sign(&message).as_ref());
    inner.grants.insert(nonce, attestation.clone());
    inner.claim_recovery.insert(body.flow_id, ClaimRecovery {
        signature: body.signature, grant: attestation.clone(),
        until_ms: now.saturating_add(RESUME_RECOVERY_WINDOW_MS)
            .min(attestation.expires_ms),
    });
    inner.oauth_sessions.remove(&attestation.peer);
    if let Some(credential) = flow.oauth {
        inner.oauth_sessions.insert(attestation.peer, OAuthSession {
            grant: attestation.clone(), credential, resuming: None, recovery: None,
        });
    }
    oauth_diagnostic("claim_issued");
    Ok(Json(ClaimResponse { attestation }))
}

/// Revalidate the existing browser authorization and key possession, then mint
/// a NEW short-lived grant. An expired grant never authorizes relay/media.
async fn resume(
    State(state): State<Arc<Shared>>, Json(body): Json<RevokeRequest>,
) -> Result<Json<ClaimResponse>, Failure> {
    let credential = {
        let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
        let now = now_ms();
        inner.prune(now);
        // If a signed HTTP response was lost after the issuer finished, a
        // second fresh PoP can retrieve the current short-lived claim for
        // precisely the same Native key/account/room. No new provider call
        // or media admission is conferred by the retired snapshot.
        let recovered = inner.oauth_sessions.get(&body.attestation.peer)
            .filter(|session|session.resuming.is_none())
            .and_then(|session|session.recovery.as_ref().and_then(|(previous, until)|
                (previous == &body.attestation && now < *until)
                    .then(||session.grant.clone())));
        if let Some(attestation) = recovered {
            inner.proof(&body.attestation, &body.proof, 5, None, &[], now)?;
            oauth_diagnostic("resume_response_recovered");
            return Ok(Json(ClaimResponse { attestation }));
        }
        let session = inner.oauth_sessions.get(&body.attestation.peer)
            .filter(|session| session.grant == body.attestation)
            .ok_or_else(Failure::oauth_context_ended)?;
        if session.resuming.is_some() { return Err(Failure::conflict()); }
        let credential = session.credential.clone();
        // Equality with the issuer-owned snapshot above is deliberate: the
        // expired attestation can identify this session, not grant access.
        inner.proof(&body.attestation, &body.proof, 5, None, &[], now)?;
        inner.oauth_sessions.get_mut(&body.attestation.peer).unwrap().resuming = Some(body.proof.nonce);
        credential
    };
    let _guard = ResumeGuard { state: state.clone(), peer: body.attestation.peer,
        grant_nonce: body.attestation.nonce, proof_nonce: body.proof.nonce };
    let profile: Result<u64, Failure> = async {
        let response = state.http.get(&state.provider.me)
            .bearer_auth(credential.token.as_str()).send().await
            .map_err(|_| Failure::unavailable())?;
        if !response.status().is_success() {
            return Err(if response.status() == StatusCode::UNAUTHORIZED
                || response.status() == StatusCode::FORBIDDEN {
                Failure::provider_revoked()
            } else { Failure::unavailable() });
        }
        let user: OAuthUser = provider_json(response).await?;
        let id = user.id.parse::<u64>().map_err(|_| Failure::provider_account_changed())?;
        if id == 0 || id != body.attestation.user_id { return Err(Failure::provider_account_changed()); }
        Ok(id)
    }.await;
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    let now = now_ms();
    inner.prune(now);
    // Logout, a replacement flow, room expiry, or revocation during HTTP may
    // remove/replace the session. Never restore it from the in-flight clone.
    let current = inner.oauth_sessions.get_mut(&body.attestation.peer)
        .filter(|session| session.grant == body.attestation
            && session.resuming == Some(body.proof.nonce))
        .ok_or_else(Failure::oauth_context_ended)?;
    current.resuming = None;
    if let Err(error) = profile {
        if error.0 == StatusCode::UNAUTHORIZED || error.0 == StatusCode::FORBIDDEN {
            inner.revoke(body.attestation.nonce);
        }
        return Err(error);
    }
    if inner.grants.len() >= MAX_CLAIMS && !inner.grants.contains_key(&body.attestation.nonce) {
        return Err(Failure::busy());
    }
    let nonce = random_16()?;
    if inner.grants.contains_key(&nonce) || nonce == body.attestation.nonce { return Err(Failure::busy()); }
    // Only a completed provider recheck plus fresh Native PoP can renew the
    // SAME still-live room scope. This extends neither the per-grant TTL nor
    // the room's generation/epoch; expired/replaced rooms remain terminal.
    // Unauthenticated room resolve, stale claim and prepare_attempt cannot
    // extend this deadline. The Worker independently fences actual DAVE.
    let room = inner.rooms.get_mut(&(body.attestation.room.guild,
        body.attestation.room.channel))
        .filter(|room|room.scope == body.attestation.room)
        .ok_or_else(Failure::oauth_context_ended)?;
    room.expires_ms = room.expires_ms.max(now.saturating_add(ROOM_TTL_MS));
    let mut attestation = body.attestation.clone();
    attestation.nonce = nonce;
    attestation.issued_ms = now;
    attestation.expires_ms = now.saturating_add(CLAIM_TTL_MS.min(MAX_BINDING_TTL_MS))
        .min(credential.expires_ms).min(room.expires_ms);
    let message = attestation.signing_message();
    attestation.signature.copy_from_slice(state.signer.sign(&message).as_ref());
    // Keep neither old queued controls nor old authority after replacement.
    inner.revoke(body.attestation.nonce);
    inner.grants.insert(nonce, attestation.clone());
    inner.oauth_sessions.insert(attestation.peer, OAuthSession {
        grant: attestation.clone(), credential, resuming: None,
        recovery: Some((body.attestation.clone(), now.saturating_add(RESUME_RECOVERY_WINDOW_MS))),
    });
    oauth_diagnostic("session_resumed");
    Ok(Json(ClaimResponse { attestation }))
}

/// Fence a new media attempt without extending the current OAuth grant.
/// Stable Native keys must not make an old relay mailbox a fresh handshake.
async fn prepare_attempt(
    State(state): State<Arc<Shared>>, Json(body): Json<RevokeRequest>,
) -> Result<Json<ClaimResponse>, Failure> {
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    let now = now_ms();
    inner.prune(now);
    inner.authenticated(&body.attestation, state.authority_public, now)?;
    if inner.oauth_sessions.get(&body.attestation.peer)
        .is_some_and(|session| session.resuming.is_some()) {
        return Err(Failure::conflict());
    }
    inner.proof(&body.attestation, &body.proof, 6, None, &[], now)?;
    let nonce = random_16()?;
    if nonce == body.attestation.nonce || inner.grants.contains_key(&nonce) {
        return Err(Failure::busy());
    }
    let mut attestation = body.attestation.clone();
    attestation.nonce = nonce;
    attestation.issued_ms = now;
    // Deliberately preserve the original deadline, not now+CLAIM_TTL_MS.
    let message = attestation.signing_message();
    attestation.signature.copy_from_slice(state.signer.sign(&message).as_ref());
    let oauth = inner.oauth_sessions.remove(&attestation.peer);
    inner.revoke(body.attestation.nonce);
    inner.grants.insert(nonce, attestation.clone());
    if let Some(mut session) = oauth {
        session.grant = attestation.clone();
        // prepare_attempt starts a NEW media attempt; it cannot recover a
        // previous session's mailbox or stale renewal.
        session.recovery = None;
        inner.oauth_sessions.insert(attestation.peer, session);
    }
    oauth_diagnostic("attempt_prepared");
    Ok(Json(ClaimResponse { attestation }))
}

fn route_wire(
    wire: &[u8], sender: &AuthorityAttestation, recipient: Option<[u8; 32]>,
) -> Result<Option<u64>, Failure> {
    if wire.len() > MAX_SIGNALLING_WIRE_BYTES || wire.len() < 11 {
        return Err(Failure::invalid());
    }
    if let Ok(message) = SignallingMessage::from_wire(wire) {
        let (sender_peer, scope) = match &message {
            SignallingMessage::KeyOffer(v) => (v.scope.initiator, v.scope),
            SignallingMessage::KeyAnswer(v) => (v.scope.responder, v.scope),
            SignallingMessage::SignedSdp(v) => (v.sender, v.scope),
        };
        let room = sender.room;
        if sender_peer != sender.peer || recipient != Some(message.recipient())
            || scope.room != room.room || scope.call != room.call
            || scope.generation != room.generation || scope.epoch != room.epoch
        { return Err(Failure::forbidden()); }
        return Ok(None);
    }
    let message = RoomSignallingMessage::from_wire(wire).map_err(|_| Failure::invalid())?;
    match message {
        RoomSignallingMessage::StreamAnnounce(v)
            if recipient.is_none() && v.host.peer == sender.peer
                && v.streamer_user == sender.user_id && AttestedRoom::from(v.room) == sender.room => Ok(None),
        RoomSignallingMessage::StreamStop(v)
            if recipient.is_none() && v.host == sender.peer
                && AttestedRoom::from(v.room) == sender.room => Ok(None),
        RoomSignallingMessage::WatchRequest(v)
            if recipient == Some(v.host_peer) && v.viewer.peer == sender.peer
                && v.viewer_user == sender.user_id => Ok(None),
        RoomSignallingMessage::WatchLeave(v) => {
            // OAuth-attested issuer route is one-to-one only; a viewer never
            // gains room-wide StreamStop authority from this control.
            if recipient != Some(v.host_peer)
                || v.viewer_user != sender.user_id
                || v.viewer.peer != sender.peer
                || v.viewer.signing_public_key != sender.signing_public_key
                || AttestedRoom::from(v.room) != sender.room
                || v.stream.epoch != sender.room.epoch
            { return Err(Failure::forbidden()); }
            let now = now_ms();
            if v.issued > now.saturating_add(15_000)
                || now.saturating_sub(v.issued) > 15_000
            { return Err(Failure::forbidden()); }
            let encoded = v.to_wire().map_err(|_| Failure::invalid())?;
            let mut transcript = Vec::with_capacity(WATCH_LEAVE_DOMAIN.len() + encoded.len() - 64);
            transcript.extend_from_slice(WATCH_LEAVE_DOMAIN);
            transcript.extend_from_slice(&encoded[..encoded.len() - 64]);
            signature::UnparsedPublicKey::new(&signature::ED25519, sender.signing_public_key)
                .verify(&transcript, &v.signature).map_err(|_| Failure::forbidden())?;
            Ok(None)
        }
        RoomSignallingMessage::TargetedTicket(v)
            if recipient.is_some() && recipient == v.expected_guest
                && v.version == STREAM_INVITE_VERSION
                && v.viewer_user.is_some_and(|user| user != 0)
                && v.stream.is_some_and(|stream|
                    stream.epoch == sender.room.epoch
                        && stream.stream_id != [0; 16]
                        && stream.announcement_digest != [0; 32])
                && v.host.peer == sender.peer
                && v.host.signing_public_key == sender.signing_public_key
                && v.room == sender.room.room && v.call == sender.room.call
                && v.generation == sender.room.generation => Ok(v.viewer_user),
        _ => Err(Failure::forbidden()),
    }
}

async fn send(
    State(state): State<Arc<Shared>>, Json(body): Json<RelaySend>,
) -> Result<Json<SendResponse>, Failure> {
    if body.envelope.len() > MAX_REQUEST_BYTES { return Err(Failure::invalid()); }
    let wire = URL_SAFE_NO_PAD.decode(body.envelope.as_bytes()).map_err(|_| Failure::invalid())?;
    let ticket_viewer = route_wire(&wire, &body.attestation, body.recipient)?;
    let now = now_ms();
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    inner.prune(now);
    inner.authenticated(&body.attestation, state.authority_public, now)?;
    inner.proof(&body.attestation, &body.proof, 1, body.recipient, &wire, now)?;
    let targets: Vec<([u8; 32], [u8; 16])> = inner.grants.values().filter(|att| {
        att.nonce != body.attestation.nonce
            && att.room == body.attestation.room && att.audience == body.attestation.audience
            && body.recipient.is_none_or(|target| att.peer == target)
    }).map(|att| (att.peer, att.nonce)).collect();
    if body.recipient.is_some() && targets.is_empty() { return Err(Failure::forbidden()); }
    // A stream ticket's account must be the actual OAuth-verified target, not
    // a user number asserted by the host. Other messages remain opaque relay.
    if let Some(expected_user) = ticket_viewer {
        if targets.len() != 1
            || !inner.grants.get(&targets[0].1)
                .is_some_and(|target| target.user_id == expected_user)
        { return Err(Failure::forbidden()); }
    }
    if targets.len() > MAX_CLAIMS { return Err(Failure::busy()); }
    let total: usize = inner.queues.values().map(VecDeque::len).sum();
    let used_bytes: usize = inner.queues.values()
        .flat_map(|q| q.iter()).map(|q| q.delivery.envelope.len()).sum();
    let incoming_bytes = body.envelope.len().saturating_mul(targets.len());
    if total.saturating_add(targets.len()) > MAX_PENDING_GLOBAL
        || used_bytes.saturating_add(incoming_bytes) > MAX_PENDING_BYTES
        || targets.iter().any(|(peer, _)| inner.queues.get(peer).is_some_and(|q| q.len() >= MAX_PENDING_PER_PEER))
    { return Err(Failure::busy()); }
    if let Ok(RoomSignallingMessage::WatchLeave(leave)) = RoomSignallingMessage::from_wire(&wire) {
        let replay_key = (body.attestation.peer, leave.stream.stream_id, leave.nonce);
        if inner.watch_leave_replay.contains_key(&replay_key) {
            return Err(Failure::conflict());
        }
        if inner.watch_leave_replay.len() >= MAX_WATCH_LEAVE_REPLAY {
            return Err(Failure::busy());
        }
        inner.watch_leave_replay.insert(replay_key, leave.issued.saturating_add(15_001));
    }
    for (peer, nonce) in &targets {
        inner.queues.entry(*peer).or_default().push_back(Queued {
            delivery: RelayDelivery {
                sender_user_id: body.attestation.user_id,
                sender_peer: body.attestation.peer,
                sender_attestation: body.attestation.clone(),
                room: body.attestation.room, envelope: body.envelope.clone(),
            },
            sender_grant: body.attestation.nonce, recipient_grant: *nonce,
            expires_ms: now.saturating_add(CLAIM_TTL_MS).min(body.attestation.expires_ms),
        });
    }
    Ok(Json(SendResponse { accepted: targets.len() }))
}

async fn poll(
    State(state): State<Arc<Shared>>, Json(body): Json<RelayPoll>,
) -> Result<Json<PollResponse>, Failure> {
    let now = now_ms();
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    inner.prune(now);
    inner.authenticated(&body.attestation, state.authority_public, now)?;
    inner.proof(&body.attestation, &body.proof, 2, None, &[], now)?;
    let deliveries = inner.queues.get_mut(&body.attestation.peer).map(|q| {
        let mut out = Vec::new();
        let mut response_budget = 0usize;
        while out.len() < MAX_POLL {
            let Some(next) = q.front() else { break };
            // Signed claims and metadata add less than 1 KiB per delivery,
            // reserve extra headroom to stay below the Native client limit.
            let next_bytes = next.delivery.envelope.len().saturating_add(1_024);
            if response_budget.saturating_add(next_bytes) > MAX_POLL_RESPONSE_BYTES {
                break;
            }
            let Some(next) = q.pop_front() else { break };
            if next.recipient_grant == body.attestation.nonce {
                response_budget += next_bytes;
                out.push(next.delivery);
            }
        }
        out
    }).unwrap_or_default();
    Ok(Json(PollResponse { deliveries }))
}

async fn revoke(
    State(state): State<Arc<Shared>>, Json(body): Json<RevokeRequest>,
) -> Result<StatusCode, Failure> {
    let now = now_ms();
    let mut inner = state.inner.lock().map_err(|_| Failure::unavailable())?;
    inner.prune(now);
    if !inner.oauth_sessions.get(&body.attestation.peer)
        .is_some_and(|session| session.grant == body.attestation) {
        inner.authenticated(&body.attestation, state.authority_public, now)?;
    }
    inner.proof(&body.attestation, &body.proof, 3, None, &[], now)?;
    inner.revoke(body.attestation.nonce);
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_room(
    State(_state): State<Arc<Shared>>, Json(_body): Json<RevokeRequest>,
) -> Result<StatusCode, Failure> {
    // The service only proves OAuth identity and Native key possession.
    // Neither proves current DAVE voice membership or room administration.
    // Deny this legacy global operation until an independent, service-side
    // membership/administration oracle can authorize it. Existing room
    // participants continue normally; callers may revoke their own grant.
    Err(Failure::forbidden())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Form,
        http::HeaderMap,
    };
    use discord_native_media::{
        crypto::{NativeIdentity, SessionScope, initiate},
        signalling_wire::SignallingMessage,
    };
    use serde_json::{Value, json};
    use std::collections::HashMap;

    include!("identity_service/resume_tests.rs");

    struct ClientIdentity {
        key: signature::Ed25519KeyPair,
        native: NativeIdentity,
    }

    impl ClientIdentity {
        fn new() -> Self {
            let private = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            Self {
                native: NativeIdentity::from_pkcs8(private.as_ref()).unwrap(),
                key: signature::Ed25519KeyPair::from_pkcs8(private.as_ref()).unwrap(),
            }
        }

        fn start(&self, room: AttestedRoom, audience: [u8; 32]) -> StartRequest {
            let binding = self.native.binding();
            StartRequest { peer: binding.peer, signing_public_key: binding.signing_public_key,
                room, audience }
        }

        fn proof(&self, att: &AuthorityAttestation, action: u8,
            recipient: Option<[u8; 32]>, payload: &[u8]) -> RequestProof {
            let issued_ms = now_ms();
            let nonce = random_16().unwrap();
            let signature = self.key.sign(&request_transcript(
                action, att.nonce, issued_ms, nonce, recipient, payload));
            RequestProof { issued_ms, nonce, signature: signature.as_ref().try_into().unwrap() }
        }
    }

    #[derive(Default)]
    struct MockProvider {
        calls: std::sync::atomic::AtomicUsize,
        token_lifetime: std::sync::atomic::AtomicU64,
        deny: std::sync::atomic::AtomicBool,
        unavailable: std::sync::atomic::AtomicBool,
        override_id: std::sync::atomic::AtomicU64,
        pause: std::sync::atomic::AtomicBool,
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    struct Harness {
        provider: Arc<MockProvider>,
        base: String,
        http: reqwest::Client,
        service: IdentityService,
        room: AttestedRoom,
    }

    async fn harness() -> Harness {
        async fn token(State(control): State<Arc<MockProvider>>, Form(body): Form<HashMap<String, String>>) -> (StatusCode, Json<Value>) {
            let client_ok = body.get("client_id").is_some_and(|v| v == "mock-client")
                && body.get("client_secret").is_some_and(|v| v == "mock-secret")
                && body.get("grant_type").is_some_and(|v| v == "authorization_code");
            let code = body.get("code").map(String::as_str).unwrap_or("");
            if !client_ok || !matches!(code, "code-42" | "code-99") {
                return (StatusCode::UNAUTHORIZED, Json(json!({"error":"invalid_grant"})));
            }
            (StatusCode::OK, Json(json!({"access_token":format!("tok-{}", &code[5..]),"token_type":"Bearer","expires_in":control.token_lifetime.load(std::sync::atomic::Ordering::SeqCst)})))
        }
        async fn me(State(control): State<Arc<MockProvider>>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
            use std::sync::atomic::Ordering::SeqCst;
            control.calls.fetch_add(1, SeqCst);
            if control.pause.load(SeqCst) {
                control.entered.notify_one();
                control.release.notified().await;
            }
            if control.unavailable.load(SeqCst) {
                return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error":"temporary"})));
            }
            if control.deny.load(SeqCst) {
                return (StatusCode::UNAUTHORIZED, Json(json!({"error":"revoked"})));
            }
            let id = control.override_id.load(SeqCst);
            if id != 0 { return (StatusCode::OK, Json(json!({"id":id.to_string()}))); }
            match headers.get("authorization").and_then(|v| v.to_str().ok()) {
                Some("Bearer tok-42") => (StatusCode::OK, Json(json!({"id":"42"}))),
                Some("Bearer tok-99") => (StatusCode::OK, Json(json!({"id":"99"}))),
                _ => (StatusCode::UNAUTHORIZED, Json(json!({"error":"unauthorized"}))),
            }
        }
        let provider_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider = format!("http://{}", provider_listener.local_addr().unwrap());
        let control = Arc::new(MockProvider::default());
        control.token_lifetime.store(3600, std::sync::atomic::Ordering::SeqCst);
        let provider_app = Router::new()
            .route("/token", post(token))
            .route("/me", get(me)).with_state(control.clone());
        tokio::spawn(async move { axum::serve(provider_listener, provider_app).await.unwrap(); });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let service = IdentityService::new(IdentityServiceConfig {
            oauth_client_id: "mock-client".into(),
            oauth_client_secret: "mock-secret".into(),
            callback_uri: format!("{base}/v1/identity/callback"),
            base_url: format!("{base}/"),
            authority_signing_pkcs8: pkcs8.as_ref().to_vec(),
            provider: ProviderEndpoints {
                authorize: format!("{provider}/authorize"),
                token: format!("{provider}/token"),
                me: format!("{provider}/me"),
            },
        }).unwrap();
        let app = service.router();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        let http = reqwest::Client::new();
        let response = http.post(format!("{base}/v1/rooms/resolve"))
            .json(&ResolveRoomRequest { guild: 12, channel: 34 }).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let resolved: ResolveRoomResponse = response.json().await.unwrap();
        assert!(resolved.room.as_voice_room().valid());
        Harness { provider: control, base, http, service, room: resolved.room }
    }

    async fn begin(h: &Harness, client: &ClientIdentity, scope: AttestedRoom) -> StartResponse {
        let response = h.http.post(format!("{}/v1/identity/start", h.base))
            .json(&client.start(scope, [9;32])).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let start: StartResponse = response.json().await.unwrap();
        let url = Url::parse(&start.authorization_url).unwrap();
        assert_eq!(url.query_pairs().find(|(key, _)| key == "scope").unwrap().1, "identify");
        start
    }

    async fn authorize(h: &Harness, start: &StartResponse, code: &str) -> StatusCode {
        let url = Url::parse(&start.authorization_url).unwrap();
        let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned();
        h.http.get(format!("{}/v1/identity/callback", h.base))
            .query(&[("state", state.as_str()), ("code", code)])
            .send().await.unwrap().status()
    }

    async fn finish(h: &Harness, client: &ClientIdentity, start: &StartResponse,
        scope: AttestedRoom) -> reqwest::Response {
        let binding = client.native.binding();
        let signature = client.key.sign(&claim_transcript(
            start.flow_id, start.challenge, binding.peer, binding.signing_public_key,
            scope, [9; 32]));
        h.http.post(format!("{}/v1/identity/claim", h.base))
            .json(&ClaimRequest {
                flow_id: start.flow_id,
                signature: signature.as_ref().try_into().unwrap(),
            }).send().await.unwrap()
    }

    async fn issue(h: &Harness, client: &ClientIdentity, user: u64,
        scope: AttestedRoom) -> AuthorityAttestation {
        let start = begin(h, client, scope).await;
        assert_eq!(authorize(h, &start, &format!("code-{user}")).await, StatusCode::OK);
        let response = finish(h, client, &start, scope).await;
        assert_eq!(response.status(), StatusCode::OK);
        let claim: ClaimResponse = response.json().await.unwrap();
        claim.attestation.verify(
            h.service.authority_public_key(), [9; 32], scope.as_voice_room(), now_ms()).unwrap();
        assert_eq!(claim.attestation.user_id, user);
        claim.attestation
    }

    #[tokio::test]
    async fn browser_oauth_claim_requires_provider_and_key_possession() {
        let h = harness().await;
        let alice = ClientIdentity::new();
        let mallory = ClientIdentity::new();
        let start = begin(&h, &alice, h.room).await;
        assert_eq!(finish(&h, &alice, &start, h.room).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(authorize(&h, &start, "bad-code").await, StatusCode::UNAUTHORIZED);
        // Failed exchanges permanently consume the OAuth flow.
        assert_eq!(authorize(&h, &start, "code-42").await, StatusCode::UNAUTHORIZED);
        let start = begin(&h, &alice, h.room).await;
        assert_eq!(authorize(&h, &start, "code-42").await, StatusCode::OK);
        let wrong = mallory.key.sign(&claim_transcript(
            start.flow_id, start.challenge, alice.native.binding().peer,
            alice.native.binding().signing_public_key, h.room, [9;32]));
        let response = h.http.post(format!("{}/v1/identity/claim", h.base))
            .json(&ClaimRequest { flow_id: start.flow_id,
                signature: wrong.as_ref().try_into().unwrap() }).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = finish(&h, &alice, &start, h.room).await;
        assert_eq!(response.status(), StatusCode::OK);
        let signed: ClaimResponse = response.json().await.unwrap();
        assert_eq!(signed.attestation.user_id, 42);
        let recovered=finish(&h, &alice, &start, h.room).await;
        assert_eq!(recovered.status(), StatusCode::OK,
            "an identical possession signature can recover the same lost claim response");
        assert_eq!(recovered.json::<ClaimResponse>().await.unwrap().attestation,
            signed.attestation);
        let mut tampered = signed.attestation.clone();
        tampered.user_id = 99;
        assert!(tampered.verify(h.service.authority_public_key(),
            [9;32], h.room.as_voice_room(), now_ms()).is_err());
        assert!(signed.attestation.verify(h.service.authority_public_key(),
            [8;32], h.room.as_voice_room(), now_ms()).is_err());
        let mut wrong_epoch = h.room;
        wrong_epoch.epoch += 1;
        assert!(signed.attestation.verify(h.service.authority_public_key(),
            [9;32], wrong_epoch.as_voice_room(), now_ms()).is_err());
        assert!(signed.attestation.verify(h.service.authority_public_key(),
            [9;32], h.room.as_voice_room(), signed.attestation.expires_ms + 1).is_err());
    }

    #[tokio::test]
    async fn authenticated_direct_relay_rejects_spoof_and_replay_and_revocation() {
        let h = harness().await;
        let alice = ClientIdentity::new();
        let bob = ClientIdentity::new();
        let other = ClientIdentity::new();
        let alice_att = issue(&h, &alice, 42, h.room).await;
        let bob_att = issue(&h, &bob, 99, h.room).await;
        let different: ResolveRoomResponse = h.http.post(format!("{}/v1/rooms/resolve", h.base))
            .json(&ResolveRoomRequest {guild:12,channel:35}).send().await.unwrap()
            .json().await.unwrap();
        let other_att = issue(&h, &other, 42, different.room).await;
        let scope = SessionScope {
            room: h.room.room, call: h.room.call,
            generation: h.room.generation, epoch: h.room.epoch,
            initiator: alice.native.binding().peer, responder: bob.native.binding().peer,
        };
        let (offer, _) = initiate(&alice.native, bob.native.binding(), scope).unwrap();
        let envelope_bytes = SignallingMessage::KeyOffer(offer).to_wire().unwrap();
        let envelope = URL_SAFE_NO_PAD.encode(&envelope_bytes);
        let recipient = Some(bob_att.peer);
        let proof = alice.proof(&alice_att, 1, recipient, &envelope_bytes);
        let post = |attestation: AuthorityAttestation, proof: RequestProof, recipient| RelaySend {
            attestation, proof, recipient, envelope: envelope.clone(),
        };
        let endpoint = format!("{}/v1/relay/send", h.base);
        let sent = h.http.post(&endpoint).json(&post(alice_att.clone(), proof.clone(), recipient))
            .send().await.unwrap();
        assert_eq!(sent.status(), StatusCode::OK);
        assert_eq!(sent.json::<SendResponse>().await.unwrap().accepted, 1);
        assert_eq!(h.http.post(&endpoint).json(&post(alice_att.clone(), proof.clone(), recipient))
            .send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(h.http.post(&endpoint).json(&post(
            other_att.clone(), other.proof(&other_att,1,recipient,&envelope_bytes), recipient))
            .send().await.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(h.http.post(&endpoint).json(&post(
            alice_att.clone(), alice.proof(&alice_att,1,Some(other_att.peer),&envelope_bytes),
            Some(other_att.peer)))
            .send().await.unwrap().status(), StatusCode::FORBIDDEN);
        let poll_req = RelayPoll {
            attestation: bob_att.clone(), proof: bob.proof(&bob_att,2,None,&[]),
        };
        let polled = h.http.post(format!("{}/v1/relay/poll",h.base))
            .json(&poll_req).send().await.unwrap();
        assert_eq!(polled.status(), StatusCode::OK);
        let deliveries = polled.json::<PollResponse>().await.unwrap().deliveries;
        assert_eq!(deliveries.len(),1);
        assert_eq!(deliveries[0].sender_user_id,42);
        assert_eq!(deliveries[0].sender_peer,alice_att.peer);
        assert_eq!(deliveries[0].sender_attestation,alice_att);
        assert_eq!(deliveries[0].envelope,envelope);
        // A revocation takes effect immediately, even before signed TTL expiry.
        let revocation = RevokeRequest { attestation: bob_att.clone(),
            proof: bob.proof(&bob_att,3,None,&[]) };
        assert_eq!(h.http.post(format!("{}/v1/identity/revoke",h.base))
            .json(&revocation).send().await.unwrap().status(), StatusCode::NO_CONTENT);
        assert_eq!(h.http.post(format!("{}/v1/relay/poll",h.base))
            .json(&RelayPoll {attestation:bob_att.clone(),
                proof:bob.proof(&bob_att,2,None,&[])}).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED);
        assert_eq!(h.http.post(&endpoint).json(&post(
            alice_att.clone(), alice.proof(&alice_att,1,recipient,&envelope_bytes),recipient))
            .send().await.unwrap().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn room_resolve_shares_scope_and_rotates_epoch_after_expiry() {
        let h = harness().await;
        let resolve = || h.http.post(format!("{}/v1/rooms/resolve", h.base))
            .json(&ResolveRoomRequest {guild:12, channel:34});
        let stable: ResolveRoomResponse = resolve().send().await.unwrap().json().await.unwrap();
        assert_eq!(stable.room, h.room);
        let client = ClientIdentity::new();
        let unregistered = AttestedRoom {epoch: h.room.epoch.wrapping_add(1), ..h.room};
        let res = h.http.post(format!("{}/v1/identity/start",h.base))
            .json(&client.start(unregistered,[9;32])).send().await.unwrap();
        assert_eq!(res.status(),StatusCode::FORBIDDEN);
        let previous = issue(&h,&client,42,h.room).await;
        // Deterministic expiry without waiting for wall-clock time.
        {
            let mut inner = h.service.shared.inner.lock().unwrap();
            inner.rooms.get_mut(&(12,34)).unwrap().expires_ms = now_ms()-1;
        }
        let rotated: ResolveRoomResponse = resolve().send().await.unwrap().json().await.unwrap();
        assert_ne!(rotated.room, h.room);
        assert_ne!(rotated.room.epoch, 0);
        assert_ne!(rotated.room.generation, 0);
        assert_eq!(h.http.post(format!("{}/v1/relay/poll",h.base))
            .json(&RelayPoll {attestation:previous.clone(),
                proof:client.proof(&previous,2,None,&[])})
            .send().await.unwrap().status(),StatusCode::UNAUTHORIZED);
        // A new consented flow with the rotated room can issue a new binding.
        let next = issue(&h,&client,42,rotated.room).await;
        assert_eq!(next.room,rotated.room);
    }

    #[tokio::test]
    async fn unverified_room_rotation_cannot_revoke_other_members_or_pending_flows() {
        let h = harness().await;
        let alice = ClientIdentity::new();
        let bob = ClientIdentity::new();
        let first = issue(&h, &alice, 42, h.room).await;
        let second = issue(&h, &bob, 99, h.room).await;
        let pending = begin(&h, &bob, h.room).await;

        let bad = h.http.post(format!("{}/v1/rooms/rotate", h.base))
            .json(&RevokeRequest {
                attestation: second.clone(),
                proof: alice.proof(&second, 4, None, &[]),
            }).send().await.unwrap();
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);
        let unchanged: ResolveRoomResponse = h.http.post(format!("{}/v1/rooms/resolve", h.base))
            .json(&ResolveRoomRequest {guild: 12, channel: 34})
            .send().await.unwrap().json().await.unwrap();
        assert_eq!(unchanged.room, h.room);

        // A perfectly valid OAuth grant and fresh Native signature are NOT
        // service-verifiable evidence of membership or room administration.
        let denied = h.http.post(format!("{}/v1/rooms/rotate", h.base))
            .json(&RevokeRequest {
                attestation: first.clone(),
                proof: alice.proof(&first, 4, None, &[]),
            }).send().await.unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        for (att, peer) in [(&first, &alice), (&second, &bob)] {
            assert_eq!(
                h.http.post(format!("{}/v1/relay/poll", h.base))
                    .json(&RelayPoll {attestation: att.clone(),
                        proof: peer.proof(att, 2, None, &[])})
                    .send().await.unwrap().status(), StatusCode::OK,
            );
        }
        // A blocked global rotation must not consume another participant's
        // in-flight OAuth consent flow or change the shared discovery scope.
        assert_eq!(authorize(&h, &pending, "code-99").await, StatusCode::OK);
        let renewed: ClaimResponse = finish(&h, &bob, &pending, h.room)
            .await.json().await.unwrap();
        assert_eq!(renewed.attestation.user_id, 99);
        let stable: ResolveRoomResponse = h.http.post(format!("{}/v1/rooms/resolve", h.base))
            .json(&ResolveRoomRequest {guild: 12, channel: 34})
            .send().await.unwrap().json().await.unwrap();
        assert_eq!(stable.room, h.room);
        // Explicit StopShare/leave revokes the caller only, not the other
        // member's renewed grant or room lease.
        assert_eq!(h.http.post(format!("{}/v1/identity/revoke", h.base))
            .json(&RevokeRequest {
                attestation: first.clone(), proof: alice.proof(&first, 3, None, &[]),
            }).send().await.unwrap().status(), StatusCode::NO_CONTENT);
        assert_eq!(h.http.post(format!("{}/v1/relay/poll", h.base))
            .json(&RelayPoll {attestation: first.clone(),
                proof: alice.proof(&first, 2, None, &[])})
            .send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(h.http.post(format!("{}/v1/relay/poll", h.base))
            .json(&RelayPoll {attestation: renewed.attestation.clone(),
                proof: bob.proof(&renewed.attestation, 2, None, &[])})
            .send().await.unwrap().status(), StatusCode::OK);
        let recovered = issue(&h, &alice, 42, h.room).await;
        assert_eq!(recovered.room, h.room);
    }

    #[tokio::test]
    async fn concurrent_rotation_requests_cannot_churn_scope_or_cross_room_grants() {
        let h = harness().await;
        let alice = ClientIdentity::new();
        let bob = ClientIdentity::new();
        let outsider = ClientIdentity::new();
        let other_scope: ResolveRoomResponse = h.http.post(format!("{}/v1/rooms/resolve", h.base))
            .json(&ResolveRoomRequest { guild:12, channel:35 })
            .send().await.unwrap().json().await.unwrap();
        let first = issue(&h, &alice, 42, h.room).await;
        let second = issue(&h, &bob, 99, h.room).await;
        let third = issue(&h, &outsider, 42, other_scope.room).await;
        let url = format!("{}/v1/rooms/rotate", h.base);
        let a = h.http.post(&url).json(&RevokeRequest {
            attestation:first.clone(), proof:alice.proof(&first,4,None,&[]),
        }).send();
        let b = h.http.post(&url).json(&RevokeRequest {
            attestation:second.clone(), proof:bob.proof(&second,4,None,&[]),
        }).send();
        let c = h.http.post(&url).json(&RevokeRequest {
            attestation:third.clone(), proof:outsider.proof(&third,4,None,&[]),
        }).send();
        let (a,b,c) = tokio::join!(a,b,c);
        for reply in [a.unwrap(), b.unwrap(), c.unwrap()] {
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        }
        for (channel,expected) in [(34,h.room),(35,other_scope.room)] {
            let resolved: ResolveRoomResponse = h.http.post(format!("{}/v1/rooms/resolve", h.base))
                .json(&ResolveRoomRequest {guild:12,channel})
                .send().await.unwrap().json().await.unwrap();
            assert_eq!(resolved.room, expected);
        }
        for (claim,owner) in [(&first,&alice),(&second,&bob),(&third,&outsider)] {
            assert_eq!(h.http.post(format!("{}/v1/relay/poll",h.base))
                .json(&RelayPoll {attestation:claim.clone(),proof:owner.proof(claim,2,None,&[])})
                .send().await.unwrap().status(),StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn signed_watch_leave_is_issuer_scoped_to_pinned_viewer_and_unicast_host() {
        use discord_native_media::{
            discovery::{AnnouncementPolicy, StreamAnnounce, WatchLeave},
            invite::TRACK_SCREEN_VIDEO,
        };
        async fn send_leave(h: &Harness, author: &ClientIdentity,
            att: &AuthorityAttestation, recipient: Option<[u8; 32]>,
            wire: &[u8]) -> StatusCode {
            h.http.post(format!("{}/v1/relay/send", h.base))
                .json(&RelaySend { attestation: att.clone(),
                    proof: author.proof(att, 1, recipient, wire),
                    recipient, envelope: URL_SAFE_NO_PAD.encode(wire) })
                .send().await.unwrap().status()
        }
        let h = harness().await;
        let host = ClientIdentity::new();
        let viewer = ClientIdentity::new();
        let host_claim = issue(&h, &host, 42, h.room).await;
        let viewer_claim = issue(&h, &viewer, 99, h.room).await;
        let now = now_ms();
        let announcement = StreamAnnounce::issue(
            &host.native, h.room.as_voice_room(), 42, TRACK_SCREEN_VIDEO,
            now - 2_000, now + 30_000,
        ).unwrap().verify(AnnouncementPolicy {
            room: h.room.as_voice_room(), streamer_user: 42,
            pinned_host: host.native.binding(),
        }, now).unwrap();
        let leave = WatchLeave::issue(&viewer.native, &announcement, 99, now).unwrap();
        let wire = RoomSignallingMessage::WatchLeave(leave.clone()).to_wire().unwrap();
        let dest = Some(host_claim.peer);
        assert_eq!(send_leave(&h, &viewer, &viewer_claim, None, &wire).await,
            StatusCode::FORBIDDEN, "viewer cannot broadcast a leave");
        assert_eq!(send_leave(&h, &viewer, &viewer_claim, Some(viewer_claim.peer), &wire).await,
            StatusCode::FORBIDDEN, "viewer cannot reroute leave to arbitrary peer");
        assert_eq!(send_leave(&h, &host, &host_claim, dest, &wire).await,
            StatusCode::FORBIDDEN, "OAuth host grant cannot impersonate viewer");
        let mut wrong_user = leave.clone();
        wrong_user.viewer_user = 42;
        assert_eq!(send_leave(&h, &viewer, &viewer_claim, dest,
            &RoomSignallingMessage::WatchLeave(wrong_user).to_wire().unwrap()).await,
            StatusCode::FORBIDDEN);
        let mut tampered = leave.clone();
        tampered.stream.announcement_digest = [7; 32];
        assert_eq!(send_leave(&h, &viewer, &viewer_claim, dest,
            &RoomSignallingMessage::WatchLeave(tampered).to_wire().unwrap()).await,
            StatusCode::FORBIDDEN, "signed stream digest cannot be mutated");
        let mut stale = leave.clone();
        stale.room.epoch += 1;
        stale.stream.epoch += 1;
        assert_eq!(send_leave(&h, &viewer, &viewer_claim, dest,
            &RoomSignallingMessage::WatchLeave(stale).to_wire().unwrap()).await,
            StatusCode::FORBIDDEN, "changed epoch cannot cross relay scope");
        assert_eq!(send_leave(&h, &viewer, &viewer_claim, dest, &wire).await,
            StatusCode::OK);
        assert_eq!(send_leave(&h, &viewer, &viewer_claim, dest, &wire).await,
            StatusCode::CONFLICT, "a new HTTP PoP cannot replay the signed leave nonce");
        let receipt: PollResponse = h.http.post(format!("{}/v1/relay/poll", h.base))
            .json(&RelayPoll { attestation: host_claim.clone(),
                proof: host.proof(&host_claim, 2, None, &[]) })
            .send().await.unwrap().json().await.unwrap();
        assert_eq!(receipt.deliveries.len(), 1);
        assert_eq!(receipt.deliveries[0].sender_user_id, 99);
        assert_eq!(receipt.deliveries[0].sender_peer, viewer_claim.peer);
        assert_eq!(URL_SAFE_NO_PAD.decode(&receipt.deliveries[0].envelope).unwrap(), wire);
        assert_eq!(h.http.post(format!("{}/v1/identity/revoke", h.base))
            .json(&RevokeRequest {attestation:viewer_claim.clone(),
                proof:viewer.proof(&viewer_claim, 3, None, &[])})
            .send().await.unwrap().status(), StatusCode::NO_CONTENT);
        assert_eq!(send_leave(&h, &viewer, &viewer_claim, dest, &wire).await,
            StatusCode::UNAUTHORIZED, "a revoked viewer cannot send controls");
    }

    #[tokio::test]
    async fn stream_ticket_v2_is_routed_only_to_matching_authenticated_viewer() {
        use discord_native_media::invite::{
            SignedInvite, StreamBinding, TRACK_SCREEN_VIDEO,
        };
        async fn send_ticket(h:&Harness, owner:&ClientIdentity,
            grant:&AuthorityAttestation, target:[u8;32], wire:Vec<u8>) -> StatusCode {
            h.http.post(format!("{}/v1/relay/send",h.base))
                .json(&RelaySend {
                    attestation: grant.clone(),
                    proof: owner.proof(grant,1,Some(target),&wire),
                    recipient:Some(target), envelope:URL_SAFE_NO_PAD.encode(wire),
                }).send().await.unwrap().status()
        }
        let h = harness().await;
        let host = ClientIdentity::new();
        let viewer = ClientIdentity::new();
        let host_grant = issue(&h,&host,42,h.room).await;
        let guest_grant = issue(&h,&viewer,99,h.room).await;
        let guest = viewer.native.binding().peer;
        let binding = StreamBinding {
            stream_id:[8;16], announcement_digest:[9;32],epoch:h.room.epoch,
        };
        let now = now_ms();
        let make = |stream: StreamBinding, viewer_user: u64| {
            SignedInvite::issue_for_stream(
                &host.native, h.room.room,h.room.call,h.room.generation,
                now,now+30_000,guest,TRACK_SCREEN_VIDEO,stream,viewer_user,
            ).unwrap()
        };
        let old = SignedInvite::issue(&host.native,
            h.room.room,h.room.call,h.room.generation,now,now+30_000,
            Some(guest), TRACK_SCREEN_VIDEO).unwrap();
        assert_eq!(send_ticket(&h,&host,&host_grant,guest,
            RoomSignallingMessage::TargetedTicket(old).to_wire().unwrap()).await,
            StatusCode::FORBIDDEN, "v1 ticket must never enter production relay");
        assert_eq!(send_ticket(&h,&host,&host_grant,guest,
            RoomSignallingMessage::TargetedTicket(make(binding,42)).to_wire().unwrap()).await,
            StatusCode::FORBIDDEN, "signed ticket for a different OAuth viewer must fail");
        let wrong_epoch = StreamBinding {
            epoch:h.room.epoch.wrapping_add(1).max(1), ..binding
        };
        assert_eq!(send_ticket(&h,&host,&host_grant,guest,
            RoomSignallingMessage::TargetedTicket(make(wrong_epoch,99)).to_wire().unwrap()).await,
            StatusCode::FORBIDDEN, "a stale Native epoch must fail");
        let wire = RoomSignallingMessage::TargetedTicket(make(binding,99))
            .to_wire().unwrap();
        let request = RelaySend {
            attestation:host_grant.clone(),
            proof:host.proof(&host_grant,1,Some(guest),&wire),
            recipient:Some(guest),
            envelope:URL_SAFE_NO_PAD.encode(&wire),
        };
        assert_eq!(h.http.post(format!("{}/v1/relay/send",h.base))
            .json(&request).send().await.unwrap().status(), StatusCode::OK);
        assert_eq!(h.http.post(format!("{}/v1/relay/send",h.base))
            .json(&request).send().await.unwrap().status(), StatusCode::UNAUTHORIZED,
            "a valid targeted ticket proof may only be sent once");
        let response: PollResponse = h.http.post(format!("{}/v1/relay/poll",h.base))
            .json(&RelayPoll {
                attestation:guest_grant.clone(),
                proof:viewer.proof(&guest_grant,2,None,&[]),
            }).send().await.unwrap().json().await.unwrap();
        assert_eq!(response.deliveries.len(),1);
        assert_eq!(response.deliveries[0].sender_user_id,42);
        let delivered = URL_SAFE_NO_PAD.decode(&response.deliveries[0].envelope).unwrap();
        let RoomSignallingMessage::TargetedTicket(ticket) =
            RoomSignallingMessage::from_wire(&delivered).unwrap()
        else { panic!("expected exact stream ticket"); };
        assert_eq!(ticket.viewer_user,Some(99));
        assert_eq!(ticket.stream,Some(binding));
        assert_eq!(ticket.version,STREAM_INVITE_VERSION);
    }

    #[tokio::test]
    async fn revoking_sender_drops_delivery_before_recipient_polls() {
        let h = harness().await;
        let alice = ClientIdentity::new();
        let bob = ClientIdentity::new();
        let sender = issue(&h, &alice, 42, h.room).await;
        let receiver = issue(&h, &bob, 99, h.room).await;
        let scope = SessionScope {
            room: h.room.room, call: h.room.call,
            generation: h.room.generation, epoch: h.room.epoch,
            initiator: sender.peer, responder: receiver.peer,
        };
        let (offer, _) = initiate(&alice.native, bob.native.binding(), scope).unwrap();
        let wire = SignallingMessage::KeyOffer(offer).to_wire().unwrap();
        let queued = h.http.post(format!("{}/v1/relay/send", h.base)).json(&RelaySend {
            attestation: sender.clone(), proof: alice.proof(&sender, 1, Some(receiver.peer), &wire),
            recipient: Some(receiver.peer), envelope: URL_SAFE_NO_PAD.encode(&wire),
        }).send().await.unwrap();
        assert_eq!(queued.status(), StatusCode::OK);
        let revoked = h.http.post(format!("{}/v1/identity/revoke", h.base))
            .json(&RevokeRequest {
                attestation: sender.clone(), proof: alice.proof(&sender, 3, None, &[]),
            }).send().await.unwrap();
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
        let result: PollResponse = h.http.post(format!("{}/v1/relay/poll", h.base))
            .json(&RelayPoll {attestation: receiver.clone(),
                proof: bob.proof(&receiver, 2, None, &[])})
            .send().await.unwrap().json().await.unwrap();
        assert!(result.deliveries.is_empty(), "revoked sender must leave no pending deliveries");
    }

    #[tokio::test]
    async fn future_dated_nonce_cannot_be_replayed_after_original_cache_window() {
        let h = harness().await;
        let client = ClientIdentity::new();
        let att = issue(&h, &client, 42, h.room).await;
        let now = now_ms();
        let future_issued = now + PROOF_SKEW_MS - 1_000;
        let nonce = random_16().unwrap();
        let bytes = request_transcript(2, att.nonce, future_issued, nonce, None, &[]);
        let proof = RequestProof {
            issued_ms: future_issued, nonce,
            signature: client.key.sign(&bytes).as_ref().try_into().unwrap(),
        };
        let mut inner = h.service.shared.inner.lock().unwrap();
        inner.proof(&att, &proof, 2, None, &[], now).unwrap();
        let later = now + PROOF_SKEW_MS + 1_000;
        assert!(later > now + PROOF_SKEW_MS);
        assert!(later < future_issued + PROOF_SKEW_MS);
        inner.prune(later);
        assert!(matches!(
            inner.proof(&att, &proof, 2, None, &[], later),
            Err(Failure(StatusCode::UNAUTHORIZED, "unauthenticated"))
        ));
    }

    #[tokio::test]
    async fn invalid_config_and_rate_limit_fail_closed() {
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let config = IdentityServiceConfig {
            oauth_client_id:"id".into(), oauth_client_secret:"secret".into(),
            callback_uri:"https://issuer.example/v1/identity/callback".into(),
            base_url:"https://issuer.example/".into(), authority_signing_pkcs8:pkcs8.as_ref().to_vec(),
            provider:ProviderEndpoints {authorize:"http://127.0.0.1/oauth".into(),
                token:"http://127.0.0.1/token".into(), me:"http://127.0.0.1/me".into()},
        };
        assert!(IdentityService::new(config).is_err(), "non-HTTPS provider disallowed in hosted production");
        let h = harness().await;
        let alice = ClientIdentity::new();
        let att = issue(&h, &alice,42,h.room).await;
        // Keep logical time fixed; a real-time HTTP loop over 33 requests
        // would flake if the machine is busy with other build owners.
        let now = now_ms();
        let mut inner = h.service.shared.inner.lock().unwrap();
        for _ in 0..REQUESTS_PER_SECOND {
            let nonce = random_16().unwrap();
            let signature = alice.key.sign(&request_transcript(2, att.nonce, now, nonce, None, &[]));
            let proof = RequestProof {
                issued_ms: now, nonce,
                signature: signature.as_ref().try_into().unwrap(),
            };
            inner.proof(&att, &proof, 2, None, &[], now).unwrap();
        }
        let nonce = random_16().unwrap();
        let signature = alice.key.sign(&request_transcript(2, att.nonce, now, nonce, None, &[]));
        let proof = RequestProof {
            issued_ms: now, nonce, signature: signature.as_ref().try_into().unwrap(),
        };
        assert!(matches!(inner.proof(&att, &proof, 2, None, &[], now),
            Err(Failure(StatusCode::TOO_MANY_REQUESTS, "rate_limited"))));
    }
}
