//! Bounded, signed Native-to-Native invitation format. No Discord credentials,
//! account API, network, capture devices, or trust-on-first-use side effects.
//!
//! The public key embedded in an invitation is NOT a trust anchor. The guest
//! must pass an out-of-band pinned `PeerBinding` after explicit confirmation.
//! Consumption is session-local; persistence/revocation and remote signalling
//! are separate responsibilities of the caller, not implemented here.

use std::collections::{BTreeMap, BTreeSet};

use ring::rand::{SecureRandom, SystemRandom};

use crate::contract::{CallId, MediaError, MediaResult, PeerId, RoomId};
use crate::crypto::{NativeIdentity, PeerBinding};

const INVITE_DOMAIN: &[u8] = b"discord-native-invite-v1";
const STREAM_INVITE_DOMAIN: &[u8] = b"discord-native-stream-ticket-v2";
pub const INVITE_VERSION: u16 = 1;
pub const STREAM_INVITE_VERSION: u16 = 2;
pub const MAX_INVITE_AGE_MS: u64 = 5 * 60 * 1000;
pub const MAX_FUTURE_CLOCK_SKEW_MS: u64 = 15 * 1000;
pub const MAX_CONSUMED_INVITES: usize = 1024;
const LEGACY_INVITE_WIRE_BYTES: usize = 240;
pub const MAX_INVITE_WIRE_BYTES: usize = LEGACY_INVITE_WIRE_BYTES + 16 + 32 + 8 + 8;
pub const TRACK_MICROPHONE: u32 = 1;
pub const TRACK_SYSTEM_AUDIO: u32 = 2;
pub const TRACK_SCREEN_VIDEO: u32 = 4;
pub const TRACK_CAMERA_VIDEO: u32 = 8;
pub const VALID_TRACKS: u32 =
    TRACK_MICROPHONE | TRACK_SYSTEM_AUDIO | TRACK_SCREEN_VIDEO | TRACK_CAMERA_VIDEO;

/// A signed bearer invitation. Its `host` does not become trusted merely
/// because the envelope is well-formed and cryptographically self-consistent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedInvite {
    pub version: u16,
    pub room: RoomId,
    pub call: CallId,
    pub generation: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: [u8; 16],
    pub host: PeerBinding,
    pub expected_guest: Option<PeerId>,
    pub allowed_tracks: u32,
    pub capacity: u8,
    /// v2: pins the exact signed announcement and its key epoch. None is only
    /// valid for legacy invitation v1, which cannot admit a stream viewer.
    pub stream: Option<StreamBinding>,
    /// v2: the account that requested admission, separately from its Native
    /// signing key. One key is not evidence that two account IDs are equal.
    pub viewer_user: Option<u64>,
    pub signature: [u8; 64],
}

/// Immutable scope of one announcement; a refresh changes its digest even
/// when a publisher reuses the same stream ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamBinding {
    pub stream_id: [u8; 16],
    pub announcement_digest: [u8; 32],
    pub epoch: u64,
}

impl StreamBinding {
    fn valid(self) -> bool {
        self.stream_id != [0; 16] && self.announcement_digest != [0; 32]
            && self.epoch != 0
    }
}

/// This explicit caller policy separates *identity pinning* and scope
/// authorization from signature validation. Do not obtain `pinned_host` from
/// the untrusted `SignedInvite` being verified.
#[derive(Clone, Copy, Debug)]
pub struct InvitePolicy {
    pub pinned_host: PeerBinding,
    pub local_guest: PeerId,
    pub room: RoomId,
    pub call: CallId,
    pub generation: u64,
    pub requested_tracks: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InviteId {
    pub host: PeerId,
    pub room: RoomId,
    pub call: CallId,
    pub generation: u64,
    pub nonce: [u8; 16],
}

/// Only returned after external trust pinning, expiry, scope, signature and
/// anti-replay all pass. This is NOT approval to capture a device or screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedInvite {
    pub id: InviteId,
    pub guest: PeerId,
    pub allowed_tracks: u32,
}

#[derive(Default)]
pub struct InviteRegistry {
    consumed: BTreeMap<InviteId, u64>,
    revoked: BTreeSet<InviteId>,
}

impl InviteRegistry {
    pub fn consumed_len(&self) -> usize { self.consumed.len() }

    /// Local-only revocation, invoked by the owning application after an
    /// authenticated local decision. Never expose to unauthenticated RPC.
    pub fn revoke_local(&mut self, id: InviteId) -> MediaResult<()> {
        if self.revoked.contains(&id) { return Ok(()); }
        if self.revoked.len() >= MAX_CONSUMED_INVITES { return Err(MediaError::Budget); }
        self.revoked.insert(id);
        Ok(())
    }

    fn consume(&mut self, id: InviteId, expires_at_ms: u64, now_ms: u64) -> MediaResult<()> {
        // Keep consumed nonces until the invitation is no longer valid, then
        // reclaim storage. Do not evict non-expired entries to accept another
        // invitation and never prune explicit local revocations by guesswork.
        self.consumed.retain(|_, expires| *expires >= now_ms);
        if self.consumed.contains_key(&id) || self.revoked.contains(&id) {
            return Err(MediaError::Replay);
        }
        if self.consumed.len() >= MAX_CONSUMED_INVITES {
            return Err(MediaError::Budget);
        }
        self.consumed.insert(id, expires_at_ms);
        Ok(())
    }
}

impl SignedInvite {
    pub fn issue(
        identity: &NativeIdentity,
        room: RoomId,
        call: CallId,
        generation: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
        expected_guest: Option<PeerId>,
        allowed_tracks: u32,
    ) -> MediaResult<Self> {
        let mut nonce = [0; 16];
        SystemRandom::new().fill(&mut nonce).map_err(|_| MediaError::Unavailable)?;
        let mut invite = Self {
            version: INVITE_VERSION, room, call, generation, issued_at_ms,
            expires_at_ms, nonce, host: identity.binding(), expected_guest,
            allowed_tracks, capacity: 2, stream: None, viewer_user: None,
            signature: [0; 64],
        };
        invite.signature = identity.sign_control(&invite.signing_transcript()?);
        Ok(invite)
    }

    /// The only ticket constructor for remote stream admission. Generic v1
    /// invitations remain parseable for explicit legacy applications but do
    /// not carry enough authority to admit a verified announcement.
    pub fn issue_for_stream(
        identity: &NativeIdentity, room: RoomId, call: CallId, generation: u64,
        issued_at_ms: u64, expires_at_ms: u64, guest: PeerId,
        allowed_tracks: u32, stream: StreamBinding, viewer_user: u64,
    ) -> MediaResult<Self> {
        if !stream.valid() || viewer_user == 0 {
            return Err(MediaError::InvalidFrame);
        }
        let mut ticket = Self::issue(
            identity, room, call, generation, issued_at_ms, expires_at_ms,
            Some(guest), allowed_tracks,
        )?;
        ticket.version = STREAM_INVITE_VERSION;
        ticket.stream = Some(stream);
        ticket.viewer_user = Some(viewer_user);
        ticket.signature = identity.sign_control(&ticket.signing_transcript()?);
        Ok(ticket)
    }

    pub fn id(&self) -> InviteId {
        InviteId {
            host: self.host.peer, room: self.room, call: self.call,
            generation: self.generation, nonce: self.nonce,
        }
    }

    /// Strict, versioned binary format. No ambiguous maps, duplicate keys,
    /// trailing bytes, or attacker-controlled allocations during parsing.
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        let mut wire = self.unsigned_bytes()?;
        wire.extend_from_slice(&self.signature);
        Ok(wire)
    }

    pub fn from_wire(wire: &[u8]) -> MediaResult<Self> {
        if wire.len() > MAX_INVITE_WIRE_BYTES || wire.len() < LEGACY_INVITE_WIRE_BYTES - 32 {
            return Err(MediaError::Budget);
        }
        let mut at = 0;
        let version = u16::from_be_bytes(take::<2>(wire, &mut at)?);
        let room = take::<16>(wire, &mut at)?;
        let call = take::<16>(wire, &mut at)?;
        let generation = u64::from_be_bytes(take::<8>(wire, &mut at)?);
        let issued_at_ms = u64::from_be_bytes(take::<8>(wire, &mut at)?);
        let expires_at_ms = u64::from_be_bytes(take::<8>(wire, &mut at)?);
        let nonce = take::<16>(wire, &mut at)?;
        let peer = take::<32>(wire, &mut at)?;
        let signing_public_key = take::<32>(wire, &mut at)?;
        let guest_present = take::<1>(wire, &mut at)?[0];
        let expected_guest = match guest_present {
            0 => None,
            1 => Some(take::<32>(wire, &mut at)?),
            _ => return Err(MediaError::InvalidFrame),
        };
        let allowed_tracks = u32::from_be_bytes(take::<4>(wire, &mut at)?);
        let capacity = take::<1>(wire, &mut at)?[0];
        let (stream, viewer_user) = match version {
            INVITE_VERSION => (None, None),
            STREAM_INVITE_VERSION => (Some(StreamBinding {
                stream_id: take::<16>(wire, &mut at)?,
                announcement_digest: take::<32>(wire, &mut at)?,
                epoch: u64::from_be_bytes(take::<8>(wire, &mut at)?),
            }), Some(u64::from_be_bytes(take::<8>(wire, &mut at)?))),
            _ => return Err(MediaError::InvalidFrame),
        };
        let signature = take::<64>(wire, &mut at)?;
        if at != wire.len() { return Err(MediaError::InvalidFrame); }
        let invite = Self {
            version, room, call, generation, issued_at_ms, expires_at_ms,
            nonce, host: PeerBinding { peer, signing_public_key },
            expected_guest, allowed_tracks, capacity, stream, viewer_user, signature,
        };
        invite.validate_fields()?;
        Ok(invite)
    }

    pub fn verify(
        &self,
        policy: InvitePolicy,
        now_ms: u64,
        registry: &mut InviteRegistry,
    ) -> MediaResult<VerifiedInvite> {
        // A stream ticket needs an announcement digest and epoch supplied by
        // the receiver, not merely the generic room policy.
        if self.stream.is_some() {
            return Err(MediaError::Unauthenticated);
        }
        self.verify_scoped(policy, now_ms, registry)
    }

    pub fn verify_for_stream(
        &self, policy: InvitePolicy, expected: StreamBinding, viewer_user: u64, now_ms: u64,
        registry: &mut InviteRegistry,
    ) -> MediaResult<VerifiedInvite> {
        if !expected.valid() || self.version != STREAM_INVITE_VERSION
            || self.stream != Some(expected)
            || viewer_user == 0 || self.viewer_user != Some(viewer_user) {
            return Err(MediaError::Unauthenticated);
        }
        self.verify_scoped(policy, now_ms, registry)
    }

    fn verify_scoped(
        &self, policy: InvitePolicy, now_ms: u64, registry: &mut InviteRegistry,
    ) -> MediaResult<VerifiedInvite> {
        self.validate_fields()?;
        if !policy.pinned_host.verify() || policy.pinned_host != self.host
            || policy.local_guest == [0; 32] || policy.local_guest == self.host.peer
            || policy.room != self.room || policy.call != self.call
            || policy.generation != self.generation
            || self.expected_guest.is_some_and(|peer| peer != policy.local_guest)
            || policy.requested_tracks == 0
            || policy.requested_tracks & !self.allowed_tracks != 0
            || now_ms.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS) < self.issued_at_ms
            || now_ms > self.expires_at_ms
        {
            return Err(MediaError::Unauthenticated);
        }
        // Admit only *after* full verification; invalid messages cannot poison
        // the nonce registry, including when the signature is tampered.
        policy.pinned_host.verify_signature(&self.signing_transcript()?, &self.signature)?;
        let id = self.id();
        registry.consume(id, self.expires_at_ms, now_ms)?;
        Ok(VerifiedInvite { id, guest: policy.local_guest, allowed_tracks: self.allowed_tracks })
    }

    fn validate_fields(&self) -> MediaResult<()> {
        if !matches!(
            (self.version, self.stream, self.viewer_user),
            (INVITE_VERSION, None, None) | (STREAM_INVITE_VERSION, Some(_), Some(_))
        ) || self.stream.is_some_and(|stream| !stream.valid())
            || self.viewer_user == Some(0)
            || (self.stream.is_some() && self.expected_guest.is_none())
            || self.room == [0; 16]
            || self.call == [0; 16] || self.generation == 0
            || self.issued_at_ms == 0 || self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > MAX_INVITE_AGE_MS
            || self.nonce == [0; 16] || !self.host.verify()
            || self.host.peer == [0; 32]
            || self.expected_guest.is_some_and(|guest| guest == [0; 32] || guest == self.host.peer)
            || self.allowed_tracks == 0 || self.allowed_tracks & !VALID_TRACKS != 0
            || self.capacity != 2
        {
            return Err(MediaError::InvalidFrame);
        }
        Ok(())
    }

    fn unsigned_bytes(&self) -> MediaResult<Vec<u8>> {
        self.validate_fields()?;
        let mut out = Vec::with_capacity(MAX_INVITE_WIRE_BYTES - 64);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.room);
        out.extend_from_slice(&self.call);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.host.peer);
        out.extend_from_slice(&self.host.signing_public_key);
        match self.expected_guest {
            None => out.push(0),
            Some(guest) => { out.push(1); out.extend_from_slice(&guest); }
        }
        out.extend_from_slice(&self.allowed_tracks.to_be_bytes());
        out.push(self.capacity);
        if let Some(stream) = self.stream {
            out.extend_from_slice(&stream.stream_id);
            out.extend_from_slice(&stream.announcement_digest);
            out.extend_from_slice(&stream.epoch.to_be_bytes());
            out.extend_from_slice(&self.viewer_user.ok_or(MediaError::InvalidFrame)?.to_be_bytes());
        }
        Ok(out)
    }

    fn signing_transcript(&self) -> MediaResult<Vec<u8>> {
        let raw = self.unsigned_bytes()?;
        let domain = if self.version == STREAM_INVITE_VERSION {
            STREAM_INVITE_DOMAIN
        } else {
            INVITE_DOMAIN
        };
        let mut transcript = Vec::with_capacity(domain.len() + 2 + raw.len());
        transcript.extend_from_slice(domain);
        transcript.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        transcript.extend_from_slice(&raw);
        Ok(transcript)
    }
}

fn take<const N: usize>(wire: &[u8], at: &mut usize) -> MediaResult<[u8; N]> {
    let end = at.checked_add(N).ok_or(MediaError::Budget)?;
    let slice = wire.get(*at..end).ok_or(MediaError::InvalidFrame)?;
    *at = end;
    slice.try_into().map_err(|_| MediaError::InvalidFrame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (NativeIdentity, NativeIdentity, SignedInvite, InvitePolicy) {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let guest = NativeIdentity::new_ephemeral().unwrap();
        let invite = SignedInvite::issue(
            &host, [1; 16], [2; 16], 3, 100_000, 200_000,
            Some(guest.binding().peer), TRACK_MICROPHONE | TRACK_SCREEN_VIDEO,
        ).unwrap();
        let policy = InvitePolicy {
            pinned_host: host.binding(), local_guest: guest.binding().peer,
            room: [1; 16], call: [2; 16], generation: 3,
            requested_tracks: TRACK_SCREEN_VIDEO,
        };
        (host, guest, invite, policy)
    }

    #[test]
    fn signed_invite_roundtrip_and_single_consumption() {
        let (_host, _guest, invite, policy) = fixture();
        let wire = invite.to_wire().unwrap();
        assert_eq!(wire.len(), LEGACY_INVITE_WIRE_BYTES);
        assert_eq!(SignedInvite::from_wire(&wire).unwrap(), invite);
        let mut registry = InviteRegistry::default();
        let admitted = SignedInvite::from_wire(&wire).unwrap().verify(policy, 150_000, &mut registry).unwrap();
        assert_eq!(admitted.id, invite.id());
        assert_eq!(registry.consumed_len(), 1);
        assert_eq!(invite.verify(policy, 150_000, &mut registry), Err(MediaError::Replay));
    }

    #[test]
    fn stream_ticket_v2_binds_exact_digest_epoch_and_is_immune_to_cross_stream_replay() {
        let (host, guest, _, policy) = fixture();
        let binding = StreamBinding {
            stream_id: [23; 16], announcement_digest: [42; 32], epoch: 9,
        };
        let ticket = SignedInvite::issue_for_stream(
            &host, [1; 16], [2; 16], 3, 100_000, 200_000,
            guest.binding().peer, TRACK_SCREEN_VIDEO, binding, 600,
        ).unwrap();
        let wire = ticket.to_wire().unwrap();
        assert_eq!(wire.len(), MAX_INVITE_WIRE_BYTES);
        let parsed = SignedInvite::from_wire(&wire).unwrap();
        assert_eq!(parsed, ticket);
        let mut seen = InviteRegistry::default();
        assert_eq!(
            parsed.verify(policy, 150_000, &mut seen),
            Err(MediaError::Unauthenticated),
            "generic v1 verification cannot admit a bound stream ticket"
        );
        for other in [
            StreamBinding { stream_id: [24; 16], ..binding },
            StreamBinding { announcement_digest: [43; 32], ..binding },
            StreamBinding { epoch: 10, ..binding },
        ] {
            assert_eq!(
            parsed.verify_for_stream(policy, other, 600, 150_000, &mut seen),
                Err(MediaError::Unauthenticated)
            );
        }
        assert_eq!(seen.consumed_len(), 0, "invalid scope never consumes nonce");
        let mut tampered = parsed.clone();
        tampered.stream = Some(StreamBinding { epoch: 10, ..binding });
        assert_eq!(
            tampered.verify_for_stream(policy, tampered.stream.unwrap(), 600, 150_000, &mut seen),
            Err(MediaError::Unauthenticated),
            "binding is covered by the Ed25519 signature"
        );
        assert_eq!(
            parsed.verify_for_stream(policy, binding, 601, 150_000, &mut seen),
            Err(MediaError::Unauthenticated),
            "a new account cannot reuse another account's signed ticket"
        );
        parsed.verify_for_stream(policy, binding, 600, 150_000, &mut seen).unwrap();
        assert_eq!(
            parsed.verify_for_stream(policy, binding, 600, 150_000, &mut seen),
            Err(MediaError::Replay)
        );
        let v1 = SignedInvite::issue(
            &host, [1; 16], [2; 16], 3, 100_000, 200_000,
            Some(guest.binding().peer), TRACK_SCREEN_VIDEO,
        ).unwrap();
        assert_eq!(
            v1.verify_for_stream(policy, binding, 600, 150_000, &mut InviteRegistry::default()),
            Err(MediaError::Unauthenticated)
        );
    }

    #[test]
    fn optional_guest_and_local_revocation() {
        let (host, guest, invite, mut policy) = fixture();
        let open_invite = SignedInvite::issue(
            &host, invite.room, invite.call, invite.generation, 100_000,
            200_000, None, TRACK_MICROPHONE,
        ).unwrap();
        policy.requested_tracks = TRACK_MICROPHONE;
        let wire = open_invite.to_wire().unwrap();
        assert_eq!(wire.len(), LEGACY_INVITE_WIRE_BYTES - 32);
        assert_eq!(SignedInvite::from_wire(&wire).unwrap(), open_invite);
        let mut registry = InviteRegistry::default();
        registry.revoke_local(open_invite.id()).unwrap();
        assert_eq!(open_invite.verify(policy, 150_000, &mut registry), Err(MediaError::Replay));
        assert_eq!(registry.consumed_len(), 0);
        let another = NativeIdentity::new_ephemeral().unwrap();
        policy.local_guest = another.binding().peer;
        assert_eq!(invite.verify(policy, 150_000, &mut registry), Err(MediaError::Unauthenticated));
        assert_ne!(guest.binding().peer, another.binding().peer);
    }

    #[test]
    fn tampering_untrusted_host_and_scope_cannot_poison_registry() {
        let (_host, _guest, invite, policy) = fixture();
        let mut registry = InviteRegistry::default();
        let attacker = NativeIdentity::new_ephemeral().unwrap();
        let mut wrong_policy = policy;
        wrong_policy.pinned_host = attacker.binding();
        assert_eq!(invite.verify(wrong_policy, 150_000, &mut registry), Err(MediaError::Unauthenticated));
        wrong_policy = policy;
        wrong_policy.generation += 1;
        assert_eq!(invite.verify(wrong_policy, 150_000, &mut registry), Err(MediaError::Unauthenticated));
        wrong_policy = policy;
        wrong_policy.requested_tracks = TRACK_SYSTEM_AUDIO;
        assert_eq!(invite.verify(wrong_policy, 150_000, &mut registry), Err(MediaError::Unauthenticated));
        let mut tampered = invite.clone();
        tampered.signature[0] ^= 1;
        assert_eq!(tampered.verify(policy, 150_000, &mut registry), Err(MediaError::Unauthenticated));
        tampered = invite.clone();
        tampered.allowed_tracks ^= TRACK_SYSTEM_AUDIO;
        assert_eq!(tampered.verify(policy, 150_000, &mut registry), Err(MediaError::Unauthenticated));
        assert_eq!(registry.consumed_len(), 0);
        assert!(invite.verify(policy, 150_000, &mut registry).is_ok());
    }

    #[test]
    fn expiry_future_skew_and_wire_rejection() {
        let (_host, _guest, invite, policy) = fixture();
        let mut registry = InviteRegistry::default();
        assert_eq!(invite.verify(policy, 200_001, &mut registry), Err(MediaError::Unauthenticated));
        assert_eq!(invite.verify(policy, 84_999, &mut registry), Err(MediaError::Unauthenticated));
        assert!(invite.verify(policy, 85_000, &mut registry).is_ok());
        for mut wire in [invite.to_wire().unwrap(), invite.to_wire().unwrap()] {
            wire.pop();
            assert!(SignedInvite::from_wire(&wire).is_err());
        }
        let wire = invite.to_wire().unwrap();
        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(SignedInvite::from_wire(&trailing).is_err());
        let mut oversized = wire.clone();
        oversized.resize(MAX_INVITE_WIRE_BYTES + 1, 0);
        assert_eq!(SignedInvite::from_wire(&oversized), Err(MediaError::Budget));
        let mut invalid_version = wire.clone();
        invalid_version[1] = 2;
        assert!(SignedInvite::from_wire(&invalid_version).is_err());
        let mut invalid_guest_flag = wire.clone();
        invalid_guest_flag[138] = 3;
        assert!(SignedInvite::from_wire(&invalid_guest_flag).is_err());
    }

    #[test]
    fn expired_consumed_invites_are_pruned_but_revocations_remain() {
        let (host, _guest, early, policy) = fixture();
        let late = SignedInvite::issue(
            &host, early.room, early.call, early.generation,
            250_000, 310_000, early.expected_guest, early.allowed_tracks,
        ).unwrap();
        let mut registry = InviteRegistry::default();
        early.verify(policy, 150_000, &mut registry).unwrap();
        registry.revoke_local(early.id()).unwrap();
        assert_eq!(registry.consumed_len(), 1);
        assert_eq!(early.verify(policy, 250_000, &mut registry), Err(MediaError::Unauthenticated));
        // Invalid input must not be able to evict or poison a replay cache;
        // only valid signed admission can advance its expiry-pruning clock.
        let mut invalid = late.clone();
        invalid.signature[0] ^= 1;
        assert!(invalid.verify(policy, 270_000, &mut registry).is_err());
        assert_eq!(registry.consumed_len(), 1);
        late.verify(policy, 270_000, &mut registry).unwrap();
        assert_eq!(registry.consumed_len(), 1);
        assert_eq!(registry.revoked.len(), 1, "explicit revocation persists");
    }
}
