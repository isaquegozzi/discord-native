//! Discord user ↔ Native Ed25519 public key bridge. Authenticated voice WS
//! op11/op13 proves membership in an E2EE room, while a *separately trusted*
//! OAuth identity issuer attests that the same user proved possession of this
//! Native signing key. Neither proof is sufficient without the other.
//! The issuer key and audience MUST be pinned by configuration, never from the
//! relay, the display roster, a peer's self-assertion or a hash of the epoch.
//! The attestation is valid only for one room/generation/epoch and short TTL.
//! A change of account, voice owner or epoch destroys the current bindings.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        RwLock,
    },
};
use discord_native_media::contract::PeerId;
use discord_native_media::crypto::PeerBinding;
use discord_native_media::discovery::{AuthenticatedVoiceMembership, VoiceRoom};
use ring::signature;
use serde::{Deserialize, Serialize};

use crate::voice_session::VoiceMembershipFacts;

pub const AUTHORITY_BINDING_VERSION: u16 = 1;
pub const MAX_BINDING_TTL_MS: u64 = 120_000;
/// Tolerate a small positive issuer clock skew. This cannot extend expiry.
pub const MAX_ISSUER_CLOCK_SKEW_MS: u64 = 5_000;
pub const MAX_BINDINGS: usize = 128;
pub const MAX_RETIRED_NONCES: usize = 2048;
const DOMAIN: &[u8] = b"discord-native-authority-binding-v1";

/// Serde's fixed-array impl is not available for 64-byte Ed25519 signatures
/// on every locked toolchain. Keep wire encoding as bounded JSON byte arrays.
pub mod array64 {
    use serde::{Deserialize, Serialize, de::Error};
    pub fn serialize<S: serde::Serializer>(value: &[u8; 64], serializer: S)
        -> Result<S::Ok, S::Error> {
        value.as_slice().serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D)
        -> Result<[u8;64], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        let len = bytes.len();
        bytes.try_into().map_err(|_| D::Error::invalid_length(len, &"64 signature bytes"))
    }
}

/// Wire representation of the media room, without changing media's API.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttestedRoom {
    pub guild: u64,
    pub channel: u64,
    pub room: [u8; 16],
    pub call: [u8; 16],
    pub generation: u64,
    pub epoch: u64,
}
impl From<VoiceRoom> for AttestedRoom {
    fn from(v: VoiceRoom) -> Self {
        Self { guild: v.guild, channel: v.channel, room: v.room, call: v.call,
            generation: v.generation, epoch: v.epoch }
    }
}
impl AttestedRoom {
    pub fn as_voice_room(self) -> VoiceRoom {
        VoiceRoom { guild: self.guild, channel: self.channel,
            room: self.room, call: self.call, generation: self.generation, epoch: self.epoch }
    }
}

/// OAuth-verified issuer signature, with Native key possession verified by
/// the issuer *before* signing. `user_id` is supplied by the OAuth provider,
/// never by the requesting Native client.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorityAttestation {
    pub version: u16,
    pub user_id: u64,
    pub peer: PeerId,
    pub signing_public_key: [u8; 32],
    pub room: AttestedRoom,
    pub audience: [u8; 32],
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub nonce: [u8; 16],
    #[serde(with = "array64")]
    pub signature: [u8; 64],
}
impl AuthorityAttestation {
    /// Deterministic, length-safe, domain separated byte transcript for the
    /// authority to sign. All fields except signature are covered.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DOMAIN.len() + 256);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.user_id.to_be_bytes());
        out.extend_from_slice(&self.peer);
        out.extend_from_slice(&self.signing_public_key);
        let room = self.room;
        out.extend_from_slice(&room.guild.to_be_bytes());
        out.extend_from_slice(&room.channel.to_be_bytes());
        out.extend_from_slice(&room.room);
        out.extend_from_slice(&room.call);
        out.extend_from_slice(&room.generation.to_be_bytes());
        out.extend_from_slice(&room.epoch.to_be_bytes());
        out.extend_from_slice(&self.audience);
        out.extend_from_slice(&self.issued_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_ms.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }
    pub fn verify(&self, authority: [u8; 32], audience: [u8; 32],
        room: VoiceRoom, now_ms: u64) -> Result<PeerBinding, BindingDenyReason> {
        if self.version != AUTHORITY_BINDING_VERSION
            || self.user_id == 0 || !room.valid()
            || self.room != room.into() || self.audience != audience
            || audience == [0; 32] || authority == [0; 32]
            || self.nonce == [0; 16] || self.expires_ms <= self.issued_ms
            || self.expires_ms - self.issued_ms > MAX_BINDING_TTL_MS
            || now_ms.saturating_add(MAX_ISSUER_CLOCK_SKEW_MS) < self.issued_ms
            || now_ms >= self.expires_ms
        {
            return Err(BindingDenyReason::InvalidBindingProof);
        }
        let binding = PeerBinding { peer: self.peer, signing_public_key: self.signing_public_key };
        if self.peer == [0; 32] || !binding.verify() {
            return Err(BindingDenyReason::InvalidBindingProof);
        }
        signature::UnparsedPublicKey::new(&signature::ED25519, authority)
            .verify(&self.signing_message(), &self.signature)
            .map_err(|_| BindingDenyReason::InvalidBindingProof)?;
        Ok(binding)
    }
}

/// The current locally authenticated account/voice-owner fence. Never
/// construct from a UI roster or an epoch-derived pseudo-identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindingSession {
    pub account_id: u64,
    pub account_epoch: u64,
    pub voice_generation: u64,
    /// Local DAVE state change fence. It is intentionally independent of the
    /// media room epoch shared by Native peers.
    pub dave_revision: u64,
    pub room: VoiceRoom,
}
impl BindingSession {
    pub fn valid(&self) -> bool {
        self.account_id != 0 && self.account_epoch != 0
            && self.voice_generation != 0 && self.dave_revision != 0 && self.room.valid()
    }
}

/// Revocable cache of issuer-verified public claims. No private keys or
/// Discord credentials are stored. A fresh voice snapshot is still required
/// at every admission; the cache never authorizes media by itself.
#[derive(Clone, Debug)]
pub struct IdentityBridge {
    authority: [u8; 32],
    audience: [u8; 32],
    session: Option<BindingSession>,
    claims: BTreeMap<u64, AuthorityAttestation>,
    retired: BTreeMap<[u8;16], u64>,
    /// If the tombstone budget fills during mass leave/reconnect, suppress
    /// admission until all potentially replayable claims have expired.
    fail_closed_until_ms: u64,
}
impl IdentityBridge {
    pub fn new(authority: [u8; 32], audience: [u8; 32]) -> Self {
        Self { authority, audience, session: None, claims: BTreeMap::new(),
            retired: BTreeMap::new(), fail_closed_until_ms: 0 }
    }
    pub fn replace_session(&mut self, session: BindingSession) {
        if !session.valid() || self.session != Some(session) {
            self.retire_claims();
        }
        self.session = session.valid().then_some(session);
    }
    pub fn revoke_all(&mut self) {
        self.retire_claims();
        self.session = None;
    }
    fn retire_claims(&mut self) {
        let departed = self.claims.values().map(|claim| (claim.nonce,claim.expires_ms))
            .collect::<Vec<_>>();
        for (nonce,expires_ms) in departed {
            self.retire_nonce(nonce,expires_ms);
        }
        self.claims.clear();
    }
    fn retire_nonce(&mut self, nonce: [u8;16], expires_ms: u64) {
        if self.retired.len() >= MAX_RETIRED_NONCES {
            self.fail_closed_until_ms = self.fail_closed_until_ms.max(expires_ms)
                .max(self.retired.values().copied().max().unwrap_or(0));
            self.retired.clear();
        } else {
            self.retired.insert(nonce, expires_ms);
        }
    }
    pub fn revoke_user(&mut self, user_id: u64) {
        if let Some(claim) = self.claims.remove(&user_id) {
            self.retire_nonce(claim.nonce, claim.expires_ms);
        }
    }
    pub fn observe(&mut self, claim: AuthorityAttestation, now_ms: u64)
        -> Result<(), BindingDenyReason> {
        let session = self.session.ok_or(BindingDenyReason::SessionInactive)?;
        claim.verify(self.authority, self.audience, session.room, now_ms)?;
        if now_ms <= self.fail_closed_until_ms {
            return Err(BindingDenyReason::InvalidBindingProof);
        }
        self.retired.retain(|_, expiry| *expiry >= now_ms);
        if self.retired.contains_key(&claim.nonce) {
            return Err(BindingDenyReason::InvalidBindingProof);
        }
        if self.claims.len() >= MAX_BINDINGS && !self.claims.contains_key(&claim.user_id) {
            return Err(BindingDenyReason::InvalidBindingProof);
        }
        if let Some(old) = self.claims.get(&claim.user_id) {
            if old == &claim {
                return Ok(());
            }
            if old.issued_ms >= claim.issued_ms {
                return Err(BindingDenyReason::InvalidBindingProof);
            }
            self.retire_nonce(old.nonce,old.expires_ms);
        }
        self.claims.insert(claim.user_id, claim);
        Ok(())
    }
    /// Called after every authenticated op11/op13 snapshot; evicts departed
    /// users and the entire cache when the owner, room or DAVE state is invalid.
    pub fn sync_membership(&mut self, facts: Option<&VoiceMembershipFacts>) {
        match (self.session, facts) {
            (Some(session), Some(f)) if f.alive()
                && f.self_id == session.account_id
                && f.guild_id == session.room.guild
                && f.channel_id == session.room.channel
                && f.revision == session.dave_revision => {
                let departed: Vec<_> = self.claims.keys().filter(|user|
                    !f.connected.contains(user)).copied().collect();
                for user in departed { self.revoke_user(user); }
            }
            _ => self.revoke_all(),
        }
    }
    pub fn membership(&self, facts: VoiceMembershipFacts, now_ms: u64) -> MembershipAdapter {
        let mut result = MembershipAdapter::live(facts);
        if let Some(session) = self.session.filter(|session| {
            result.facts.as_ref().is_some_and(|facts| {
                facts.alive() && facts.self_id == session.account_id
                    && facts.revision == session.dave_revision
            })
        }) {
            result.room = Some(session.room);
            result.authority = self.authority;
            result.audience = self.audience;
            result.now_ms = now_ms;
            result.claims = self.claims.clone();
        }
        result
    }
    /// Install a session-owner accessor. The callback MUST read both the
    /// current account/voice-generation fence and the authenticated DAVE
    /// owner snapshot on each invocation (including after network awaits).
    /// Native media may query this adapter during WatchRequest verification,
    /// ticket issue and receipt without retaining authorization snapshots.
    pub fn authority<'a, F>(&'a self, current: F) -> LiveNativeBindingAuthority<'a, F>
    where F: Fn() -> Option<(BindingSession, VoiceMembershipFacts)> + Send + Sync {
        LiveNativeBindingAuthority { bridge: self, current }
    }
}

/// Typed integration boundary for native-media v2. Verification takes the
/// full native PeerBinding and rejects a peer-ID/public-key mismatch.
/// Consumers MUST re-query at media admission after any async network read.
pub trait NativeBindingAuthority: Send + Sync {
    fn still_current(&self, scope: &BindingSession) -> bool;
    fn confirms(&self, scope: &BindingSession, user_id: u64,
        peer: PeerBinding, now_ms: u64) -> bool;
}

pub struct LiveNativeBindingAuthority<'a, F> {
    bridge: &'a IdentityBridge,
    current: F,
}

/// Thread-safe, owner-scoped authority for a running MediaOwner.
///
/// The callback must read the authenticated voice watch receiver *now*, not
/// capture a pre-admission snapshot. The Worker revokes this handle before it
/// drops the Native enrollment on Stop/leave/logout/reconnect. An issuer claim
/// can be refreshed through update_bridge after an authenticated relay poll;
/// a retired handle cannot be reactivated by any later update.
pub struct RevocableNativeBindingAuthority {
    active: AtomicBool,
    revoked: tokio::sync::watch::Sender<bool>,
    bridge: RwLock<IdentityBridge>,
    current: Box<dyn Fn() -> Option<(BindingSession, VoiceMembershipFacts)> + Send + Sync>,
}

impl RevocableNativeBindingAuthority {
    pub fn new(
        bridge: IdentityBridge,
        current: impl Fn() -> Option<(BindingSession, VoiceMembershipFacts)>
            + Send + Sync + 'static,
    ) -> Self {
        let (revoked, _) = tokio::sync::watch::channel(false);
        Self {
            active: AtomicBool::new(true),
            revoked,
            bridge: RwLock::new(bridge),
            current: Box::new(current),
        }
    }

    /// Monotonic: a revoked handle never becomes usable again.
    pub fn revoke(&self) {
        self.active.store(false, Ordering::Release);
        self.revoked.send_replace(true);
        if let Ok(mut bridge) = self.bridge.write() {
            bridge.revoke_all();
        }
    }

    pub fn subscribe_revocation(&self) -> tokio::sync::watch::Receiver<bool> {
        self.revoked.subscribe()
    }

    pub fn update_bridge(&self, source: &IdentityBridge) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut bridge) = self.bridge.write() {
            if self.active.load(Ordering::Acquire) {
                *bridge = source.clone();
            }
        }
    }

    /// Commit a verified poll only if its issuer nonce still matches the
    /// currently installed lease grant, checked under the same bridge lock
    /// used by grant installation. A late HTTP result cannot replace the
    /// bridge of a newly renewed grant.
    pub fn update_bridge_if(&self, source: &IdentityBridge,
        same_grant: impl FnOnce() -> bool) -> bool {
        if !self.active.load(Ordering::Acquire) { return false; }
        let Ok(mut bridge) = self.bridge.write() else { return false };
        if !self.active.load(Ordering::Acquire) || !same_grant() {
            return false;
        }
        *bridge = source.clone();
        true
    }

    /// Install a signed grant and its verified bridge as one admission change.
    /// Readers checking grant+membership under this bridge lock cannot observe
    /// the transient mixed generation. The supplied callback must be synchronous
    /// and must not await or call back into this authority.
    pub fn install_grant_bridge(&self, source: &IdentityBridge,
        update_grant: impl FnOnce() -> bool) -> bool {
        if !self.active.load(Ordering::Acquire) { return false; }
        let Ok(mut bridge) = self.bridge.write() else { return false };
        if !self.active.load(Ordering::Acquire) || !update_grant() {
            return false;
        }
        *bridge = source.clone();
        self.active.load(Ordering::Acquire)
    }

    /// Read the mutable grant while holding the bridge read lock. This is the
    /// pair to install_grant_bridge and avoids a false permission failure in
    /// a concurrent actor send/poll exactly at issuer nonce rotation.
    pub fn confirms_grant_snapshot(&self, scope: &BindingSession,
        now_ms: u64, grant: impl FnOnce() -> Option<AuthorityAttestation>,
        peer: PeerBinding) -> bool {
        if !self.active.load(Ordering::Acquire) { return false; }
        let Ok(bridge) = self.bridge.read() else { return false };
        let Some(grant) = grant() else { return false; };
        let current = bridge.authority(|| (self.current)());
        current.still_current(scope)
            && current.confirms(scope, grant.user_id, peer, now_ms)
            && self.active.load(Ordering::Acquire)
    }

    /// Copy verified claims for one asynchronous relay poll without keeping
    /// an std::sync lock across an HTTP await.
    pub fn snapshot_bridge(&self) -> Option<IdentityBridge> {
        if !self.active.load(Ordering::Acquire) { return None; }
        let bridge = self.bridge.read().ok()?.clone();
        self.active.load(Ordering::Acquire).then_some(bridge)
    }

    /// A new op11/op13 snapshot retires departed peers even if no HTTP poll
    /// completes; unlike a stale caller's clone, this is the live authority.
    pub fn sync_membership(&self, facts: Option<&VoiceMembershipFacts>) {
        if !self.active.load(Ordering::Acquire) { return; }
        if let Ok(mut bridge) = self.bridge.write() {
            if self.active.load(Ordering::Acquire) {
                bridge.sync_membership(facts);
            }
        }
    }
}

impl NativeBindingAuthority for RevocableNativeBindingAuthority {
    fn still_current(&self, scope: &BindingSession) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        let Ok(bridge) = self.bridge.read() else { return false };
        let current = bridge.authority(|| (self.current)());
        current.still_current(scope) && self.active.load(Ordering::Acquire)
    }

    fn confirms(&self, scope: &BindingSession, user_id: u64,
        peer: PeerBinding, now_ms: u64) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        let Ok(bridge) = self.bridge.read() else { return false };
        let current = bridge.authority(|| (self.current)());
        current.confirms(scope, user_id, peer, now_ms)
            && self.active.load(Ordering::Acquire)
    }
}
impl<F> NativeBindingAuthority for LiveNativeBindingAuthority<'_, F>
where F: Fn() -> Option<(BindingSession, VoiceMembershipFacts)> + Send + Sync {
    fn still_current(&self, scope: &BindingSession) -> bool {
        let Some((owner, facts)) = (self.current)() else { return false };
        self.bridge.session == Some(*scope) && owner == *scope && scope.valid()
            && facts.alive() && facts.self_id == scope.account_id
            && facts.guild_id == scope.room.guild
            && facts.channel_id == scope.room.channel
            && facts.revision == scope.dave_revision
    }
    fn confirms(&self, scope: &BindingSession, user_id: u64,
        peer: PeerBinding, now_ms: u64) -> bool {
        let Some((owner, facts)) = (self.current)() else { return false };
        self.bridge.session == Some(*scope) && owner == *scope && scope.valid()
            && facts.alive() && facts.self_id == scope.account_id
            && facts.revision == scope.dave_revision
            && peer.verify()
            && self.bridge.claims.get(&user_id).is_some_and(|claim|
                claim.signing_public_key == peer.signing_public_key)
            && self.bridge.membership(facts, now_ms).confirms(scope.room,user_id,peer.peer)
    }
}

/// Static, bounded deny classes; no identifiers, keys or payload fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingDenyReason {
    /// No snapshot, or the session is not a live authenticated E2EE epoch
    /// (`VoiceMembershipFacts::alive` failed).
    SessionInactive,
    /// The live session does not cover this (guild, channel) of `VoiceRoom`.
    RoomMismatch,
    /// The session covers this room, but the user is not confirmed by
    /// Clients Connect right now (never connected, or exited via op13).
    UserNotConnected,
    /// Session checks passed, but there is no currently accepted issuer claim
    /// for this user and native peer.
    NoBindingProof,
    /// An authority claim existed, but its signature, scope or TTL failed.
    InvalidBindingProof,
}
impl BindingDenyReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::SessionInactive => "membership_session_inactive",
            Self::RoomMismatch => "membership_room_mismatch",
            Self::UserNotConnected => "membership_user_not_connected",
            Self::NoBindingProof => "membership_binding_proof_missing",
            Self::InvalidBindingProof => "membership_binding_proof_invalid",
        }
    }
}

/// Admission contract for watch admission built from real events only.
#[derive(Clone, Debug, Default)]
pub struct MembershipAdapter {
    facts: Option<VoiceMembershipFacts>,
    room: Option<VoiceRoom>,
    authority: [u8; 32],
    audience: [u8; 32],
    now_ms: u64,
    claims: BTreeMap<u64, AuthorityAttestation>,
}
impl MembershipAdapter {
    /// Live snapshot from the authenticated transport. Build it fresh at every
    /// `VerifiedWatch::issue_ticket`/`WatchRequest::verify` call so ticket-time
    /// revalidation observes the current roster (a user who left between the
    /// watch click and ticket issuance must be denied here).
    pub fn live(facts: VoiceMembershipFacts) -> Self {
        Self { facts: Some(facts), ..Self::default() }
    }
    /// The deny-all form used while no authenticated session exists.
    pub fn deny_all() -> Self {
        Self::default()
    }
    /// Structured evaluation; successful admission requires independent
    /// issuer and DAVE proofs, and fails closed without either one.
    pub fn evaluate(
        &self,
        room: VoiceRoom,
        user_id: u64,
        peer: PeerId,
    ) -> Result<(), BindingDenyReason> {
        let facts = self
            .facts
            .as_ref()
            .filter(|f| f.alive())
            .ok_or(BindingDenyReason::SessionInactive)?;
        if facts.guild_id != room.guild || facts.channel_id != room.channel {
            return Err(BindingDenyReason::RoomMismatch);
        }
        if user_id == 0 || !facts.connected.contains(&user_id) {
            return Err(BindingDenyReason::UserNotConnected);
        }
        if self.room != Some(room) {
            return Err(BindingDenyReason::NoBindingProof);
        }
        let Some(claim) = self.claims.get(&user_id) else {
            return Err(BindingDenyReason::NoBindingProof);
        };
        let binding = claim.verify(self.authority, self.audience, room, self.now_ms)?;
        if claim.user_id != user_id || binding.peer != peer {
            return Err(BindingDenyReason::InvalidBindingProof);
        }
        Ok(())
    }
}
impl AuthenticatedVoiceMembership for MembershipAdapter {
    fn confirms(&self, room: VoiceRoom, user_id: u64, peer: PeerId) -> bool {
        self.evaluate(room, user_id, peer).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dave::DAVE_PROTOCOL_VERSION;
    use discord_native_media::discovery::DenyAllMembership;

    fn live_facts() -> VoiceMembershipFacts {
        VoiceMembershipFacts {
            guild_id: 10,
            channel_id: 11,
            self_id: 1,
            connected: vec![1, 2],
            dave_version: Some(DAVE_PROTOCOL_VERSION),
            revision: 1,
        }
    }
    fn room() -> VoiceRoom {
        VoiceRoom {
            guild: 10,
            channel: 11,
            room: [1; 16],
            call: [1; 16],
            generation: 1,
            epoch: 1,
        }
    }

    #[test]
    fn deny_reason_codes_are_distinct_and_stable() {
        for (reason, code) in [
            (
                BindingDenyReason::SessionInactive,
                "membership_session_inactive",
            ),
            (BindingDenyReason::RoomMismatch, "membership_room_mismatch"),
            (
                BindingDenyReason::UserNotConnected,
                "membership_user_not_connected",
            ),
            (
                BindingDenyReason::NoBindingProof,
                "membership_binding_proof_missing",
            ),
            (
                BindingDenyReason::InvalidBindingProof,
                "membership_binding_proof_invalid",
            ),
        ] {
            assert_eq!(reason.code(), code);
        }
    }

    #[test]
    fn non_e2ee_epoch_and_missing_facts_fail_closed_before_binding_check() {
        // A non-E2EE epoch must never satisfy the session half, so the
        // classification cannot leak past SessionInactive.
        let mut facts = live_facts();
        facts.dave_version = Some(0);
        let adapter = MembershipAdapter::live(facts);
        assert_eq!(
            adapter.evaluate(room(), 2, [7; 32]),
            Err(BindingDenyReason::SessionInactive)
        );
        assert_eq!(
            MembershipAdapter::default().evaluate(room(), 2, [7; 32]),
            Err(BindingDenyReason::SessionInactive)
        );
    }

    #[test]
    fn room_mismatch_is_reported_for_a_live_session() {
        let adapter = MembershipAdapter::live(live_facts());
        let mut foreign = room();
        foreign.guild = 20;
        assert_eq!(
            adapter.evaluate(foreign, 2, [7; 32]),
            Err(BindingDenyReason::RoomMismatch)
        );
    }

    #[test]
    fn users_who_never_connected_or_exited_are_denied_as_not_connected() {
        let adapter = MembershipAdapter::live(live_facts());
        // op13 removed or never-seen user: same class.
        assert_eq!(
            adapter.evaluate(room(), 9, [7; 32]),
            Err(BindingDenyReason::UserNotConnected)
        );
        // zero user is a structurally impossible admission.
        assert_eq!(
            adapter.evaluate(room(), 0, [7; 32]),
            Err(BindingDenyReason::UserNotConnected)
        );
    }

    #[test]
    fn session_half_passes_and_binding_is_the_last_missing_proof() {
        let adapter = MembershipAdapter::live(live_facts());
        // Roster user, matching room, well-formed peer: every provable check
        // passed, and the adapter still refuses. This is the contract seam.
        assert_eq!(
            adapter.evaluate(room(), 2, [7; 32]),
            Err(BindingDenyReason::NoBindingProof)
        );
    }

    #[test]
    fn confirms_is_equivalent_to_deny_all_membership_for_every_input() {
        let adapter = MembershipAdapter::live(live_facts());
        let deny = DenyAllMembership;
        let mut foreign = room();
        foreign.guild = 20;
        for (r, user, peer) in [
            (room(), 2, [7; 32]),
            (room(), 9, [7; 32]),
            (foreign, 2, [7; 32]),
            (room(), 2, [0; 32]),
            (
                VoiceRoom {
                    guild: 0,
                    channel: 0,
                    room: [0; 16],
                    call: [0; 16],
                    generation: 0,
                    epoch: 0,
                },
                1,
                [1; 32],
            ),
        ] {
            assert_eq!(
                adapter.confirms(r, user, peer),
                deny.confirms(r, user, peer)
            );
            assert!(!adapter.confirms(r, user, peer));
        }
    }

    #[test]
    fn zeroed_native_peer_never_grants_admission() {
        let adapter = MembershipAdapter::live(live_facts());
        // Zeroed native peer is a well-formed but unprovable binding.
        assert_eq!(
            adapter.evaluate(room(), 2, [0u8; 32]),
            Err(BindingDenyReason::NoBindingProof)
        );
    }

    #[test]
    fn facts_alive_rejects_missing_self_and_oversized_rosters() {
        let mut facts = live_facts();
        facts.connected.clear();
        assert!(!facts.alive());
        facts = live_facts();
        facts.self_id = 0;
        assert!(!facts.alive());
        facts = live_facts();
        facts.guild_id = 0;
        assert!(!facts.alive());
        assert!(live_facts().alive());
        let mut oversized = live_facts();
        oversized.connected = vec![1; crate::dave::MAX_DAVE_MEMBERS + 1];
        assert!(!oversized.alive());
    }

    fn issued(
        issuer: &ring::signature::Ed25519KeyPair,
        user_id: u64, peer: PeerBinding, room: VoiceRoom, audience: [u8; 32],
        issued_ms: u64,
    ) -> AuthorityAttestation {
        let mut nonce = [8;16];
        nonce[..8].copy_from_slice(&issued_ms.to_be_bytes());
        nonce[8..].copy_from_slice(&user_id.to_be_bytes());
        let mut claim = AuthorityAttestation {
            version: AUTHORITY_BINDING_VERSION,
            user_id, peer: peer.peer, signing_public_key: peer.signing_public_key,
            room: room.into(), audience, issued_ms, expires_ms: issued_ms + 60_000,
            nonce, signature: [0; 64],
        };
        let message = claim.signing_message();
        claim.signature.copy_from_slice(issuer.sign(&message).as_ref());
        claim
    }

    #[test]
    fn issuer_signed_peer_plus_live_dave_membership_allows_only_matching_user_and_peer() {
        use ring::{rand::SystemRandom, signature::KeyPair};
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let issuer = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let authority: [u8; 32] = issuer.public_key().as_ref().try_into().unwrap();
        let audience = [43; 32];
        let peer = discord_native_media::crypto::NativeIdentity::new_ephemeral().unwrap().binding();
        let mut bridge = IdentityBridge::new(authority, audience);
        let session = BindingSession {
            account_id: 1, account_epoch: 40, voice_generation: 7, dave_revision: 1, room: room(),
        };
        bridge.replace_session(session);
        let claim = issued(&issuer, 2, peer, room(), audience, 10_000);
        bridge.observe(claim.clone(), 10_010).unwrap();
        let adapter = bridge.membership(live_facts(), 10_011);
        assert!(adapter.confirms(room(), 2, peer.peer));
        assert_eq!(adapter.evaluate(room(), 1, peer.peer), Err(BindingDenyReason::NoBindingProof));
        assert_eq!(adapter.evaluate(room(), 2, [9; 32]), Err(BindingDenyReason::InvalidBindingProof));
        let mut other_room = room();
        other_room.epoch += 1;
        assert_eq!(adapter.evaluate(other_room, 2, peer.peer), Err(BindingDenyReason::NoBindingProof));
        assert_eq!(bridge.membership(live_facts(), 70_001).evaluate(room(), 2, peer.peer),
            Err(BindingDenyReason::InvalidBindingProof));
        bridge.revoke_user(2);
        assert!(!bridge.membership(live_facts(), 10_011).confirms(room(), 2, peer.peer));
        assert_eq!(bridge.observe(claim, 10_012),
            Err(BindingDenyReason::InvalidBindingProof));
        bridge.observe(issued(&issuer,2,peer,room(),audience,10_020),10_021).unwrap();
        assert!(bridge.membership(live_facts(),10_021).confirms(room(),2,peer.peer));
        let mut exited = live_facts();
        exited.connected.retain(|user| *user != 2);
        bridge.sync_membership(Some(&exited));
        assert!(!bridge.membership(live_facts(), 10_013).confirms(room(), 2, peer.peer));
    }

    #[test]
    fn forged_proofs_foreign_accounts_and_new_epochs_fail_closed() {
        use ring::{rand::SystemRandom, signature::KeyPair};
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let issuer = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let authority: [u8; 32] = issuer.public_key().as_ref().try_into().unwrap();
        let peer = discord_native_media::crypto::NativeIdentity::new_ephemeral().unwrap().binding();
        let mut bridge = IdentityBridge::new(authority, [33; 32]);
        let session = BindingSession { account_id: 1, account_epoch: 2,
            voice_generation: 3, dave_revision: 1, room: room() };
        bridge.replace_session(session);
        let valid = issued(&issuer, 2, peer, room(), [33; 32], 100);
        assert!(valid.verify(authority,[33;32],room(),95).is_ok());
        assert_eq!(valid.verify(authority,[33;32],room(),0),
            Ok(peer)); // accepted within the bounded 5s issuer clock skew
        assert!(valid.verify(authority,[33;32],room(),valid.expires_ms).is_err());
        let future = issued(&issuer, 2, peer, room(), [33; 32], 10_000);
        assert!(future.verify(authority,[33;32],room(),4_999).is_err());
        let mut forgery = valid.clone();
        forgery.user_id = 3;
        assert_eq!(bridge.observe(forgery, 100), Err(BindingDenyReason::InvalidBindingProof));
        let mut wrong_audience = valid.clone();
        wrong_audience.audience = [42; 32];
        assert_eq!(bridge.observe(wrong_audience, 100), Err(BindingDenyReason::InvalidBindingProof));
        bridge.observe(valid.clone(), 100).unwrap();
        bridge.replace_session(BindingSession { account_epoch: 3, ..session });
        assert!(!bridge.membership(live_facts(), 101).confirms(room(), 2, peer.peer));
        bridge.replace_session(session);
        assert_eq!(bridge.observe(valid.clone(), 102),
            Err(BindingDenyReason::InvalidBindingProof));
        bridge.observe(issued(&issuer,2,peer,room(),[33;32],101),102).unwrap();
        bridge.replace_session(BindingSession { account_id: 99, ..session });
        assert!(!bridge.membership(live_facts(), 103).confirms(room(), 2, peer.peer));
        bridge.replace_session(session);
        assert_eq!(bridge.observe(valid, 104), Err(BindingDenyReason::InvalidBindingProof));
        bridge.observe(issued(&issuer,2,peer,room(),[33;32],103),104).unwrap();
        bridge.sync_membership(None);
        assert!(!bridge.membership(live_facts(), 105).confirms(room(), 2, peer.peer));
    }

    #[test]
    fn media_binding_authority_rereads_account_membership_and_revision_each_time() {
        use ring::{rand::SystemRandom, signature::KeyPair};
        use std::sync::atomic::{AtomicU64, Ordering};
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let issuer = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let key: [u8;32] = issuer.public_key().as_ref().try_into().unwrap();
        let peer = discord_native_media::crypto::NativeIdentity::new_ephemeral().unwrap().binding();
        let session = BindingSession { account_id:1,account_epoch:50,
            voice_generation:5,dave_revision:1,room:room() };
        let mut bridge=IdentityBridge::new(key,[13;32]);
        bridge.replace_session(session);
        bridge.observe(issued(&issuer,2,peer,room(),[13;32],500),501).unwrap();
        let epoch=AtomicU64::new(50);
        let revision=AtomicU64::new(1);
        let authority=bridge.authority(|| {
            let mut facts=live_facts();
            facts.revision=revision.load(Ordering::SeqCst);
            Some((BindingSession {account_epoch:epoch.load(Ordering::SeqCst),..session},facts))
        });
        assert!(authority.still_current(&session));
        assert!(authority.confirms(&session,2,peer,502));
        let wrong_key=discord_native_media::crypto::NativeIdentity::new_ephemeral().unwrap().binding();
        assert!(!authority.confirms(&session,2,wrong_key,502));
        assert!(!authority.confirms(&session,2,peer,60_501));
        epoch.store(51,Ordering::SeqCst);
        assert!(!authority.still_current(&session));
        assert!(!authority.confirms(&session,2,peer,502));
        epoch.store(50,Ordering::SeqCst);
        revision.store(2,Ordering::SeqCst);
        assert!(!authority.still_current(&session));
        assert!(!authority.confirms(&session,2,peer,502));
    }

    #[test]
    fn revocable_media_authority_denies_departures_and_cannot_be_reactivated() {
        use ring::{rand::SystemRandom, signature::KeyPair};
        use std::sync::Arc;
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let issuer = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let authority: [u8;32] = issuer.public_key().as_ref().try_into().unwrap();
        let audience = [23;32];
        let peer = discord_native_media::crypto::NativeIdentity::new_ephemeral().unwrap().binding();
        let session = BindingSession { account_id:1,account_epoch:5,
            voice_generation:7,dave_revision:1,room:room() };
        let mut admitted = IdentityBridge::new(authority,audience);
        admitted.replace_session(session);
        admitted.observe(issued(&issuer,2,peer,room(),audience,500),501).unwrap();
        let mut unbound = IdentityBridge::new(authority,audience);
        unbound.replace_session(session);
        let (transmitter,receiver) = tokio::sync::watch::channel(Some(live_facts()));
        let retained = Arc::new(RevocableNativeBindingAuthority::new(
            unbound, move || receiver.has_changed().ok().and_then(|_| receiver.borrow().clone())
                .map(|f| (session,f)),
        ));
        assert!(retained.still_current(&session));
        assert!(!retained.confirms(&session,2,peer,502));
        retained.update_bridge(&admitted);
        assert!(retained.confirms(&session,2,peer,502));
        let mut departed = live_facts();
        departed.connected.retain(|u| *u != 2);
        transmitter.send_replace(Some(departed));
        assert!(!retained.confirms(&session,2,peer,503), "op13 must deny before Worker tick");
        transmitter.send_replace(Some(live_facts()));
        assert!(retained.confirms(&session,2,peer,504));
        let mut new_epoch = live_facts();
        new_epoch.revision = 2;
        transmitter.send_replace(Some(new_epoch));
        assert!(!retained.still_current(&session));
        transmitter.send_replace(Some(live_facts()));
        assert!(retained.confirms(&session,2,peer,505));
        // The Voice Gateway owner may drop while its last watch value still
        // contains a perfectly valid peer. Closing that channel denies now.
        drop(transmitter);
        assert!(!retained.still_current(&session));
        assert!(!retained.confirms(&session,2,peer,505));
        let media_clone = Arc::clone(&retained);
        retained.revoke();
        retained.update_bridge(&admitted);
        assert!(!media_clone.still_current(&session));
        assert!(!media_clone.confirms(&session,2,peer,505));
    }
}
