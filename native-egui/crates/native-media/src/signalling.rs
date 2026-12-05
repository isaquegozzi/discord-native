//! Native-only authenticated SDP envelopes: no Discord account/session tokens.
//!
//! SDP fingerprints MUST be signed and pinned to the same 1:1 membership,
//! generation, epoch and X25519 offer/answer that derive our media AEAD keys.
//! A signalling relay cannot choose either party's Ed25519 trust anchor.
//! This is protocol framing, not a signalling server or real socket adapter.

use std::collections::BTreeMap;

use ring::rand::{SecureRandom, SystemRandom};

use crate::contract::{MediaError, MediaResult, PeerId};
use crate::crypto::{NativeIdentity, PeerBinding, SessionScope};

const DOMAIN: &[u8] = b"discord-native-signed-sdp-v1";
pub const MAX_SDP_BYTES: usize = 64 * 1024;
pub const MAX_CONTROL_AGE_MS: u64 = 5 * 60 * 1000;
pub const MAX_CONSUMED_NONCES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SdpRole {
    Offer,
    Answer,
}

impl SdpRole {
    fn id(self) -> u8 { if self == Self::Offer { 1 } else { 2 } }

    pub(crate) fn signer(self, scope: &SessionScope) -> PeerId {
        match self { Self::Offer => scope.initiator, Self::Answer => scope.responder }
    }

    pub(crate) fn recipient(self, scope: &SessionScope) -> PeerId {
        match self { Self::Offer => scope.responder, Self::Answer => scope.initiator }
    }
}

/// A control message signing all SDP bytes and their certificate fingerprint,
/// together with the *specific* signed E2EE key exchange message. It does not
/// assert that a signalling relay, remote invite, or certificate is trusted:
/// the recipient must supply an independently pinned `PeerBinding`.
#[derive(Clone, Debug)]
pub struct SignedSdp {
    pub role: SdpRole,
    pub scope: SessionScope,
    pub sender: PeerId,
    pub recipient: PeerId,
    pub nonce: [u8; 16],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// SHA256 of the signed Native KeyOffer / KeyAnswer message, not a public
    /// authentication secret. Must match the key exchange being negotiated.
    pub key_exchange_digest: [u8; 32],
    pub sdp: Vec<u8>,
    pub signature: [u8; 64],
}

impl SignedSdp {
    pub fn sign(
        identity: &NativeIdentity,
        scope: SessionScope,
        role: SdpRole,
        sdp: &[u8],
        key_exchange_digest: [u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> MediaResult<Self> {
        if !scope.valid() || identity.binding().peer != role.signer(&scope)
            || key_exchange_digest == [0; 32]
            || !valid_lifetime(issued_at_ms, expires_at_ms)
        {
            return Err(MediaError::Unauthenticated);
        }
        extract_sha256_fingerprint(sdp)?;
        let mut nonce = [0; 16];
        SystemRandom::new().fill(&mut nonce).map_err(|_| MediaError::Unauthenticated)?;
        let mut envelope = Self {
            role, scope, sender: role.signer(&scope), recipient: role.recipient(&scope),
            nonce, issued_at_ms, expires_at_ms, key_exchange_digest,
            sdp: sdp.to_vec(), signature: [0; 64],
        };
        envelope.signature = identity.sign_control(&envelope.canonical_transcript()?);
        Ok(envelope)
    }

    /// A successful verification consumes this message's nonce exactly once.
    /// A failed AEAD/identity/expiry/SDP check must not poison replay state.
    pub fn verify(
        &self,
        expected_role: SdpRole,
        expected_scope: SessionScope,
        pinned_sender: PeerBinding,
        expected_key_exchange_digest: [u8; 32],
        now_ms: u64,
        replay: &mut ControlNonceRegistry,
    ) -> MediaResult<[u8; 32]> {
        if !expected_scope.valid() || self.scope != expected_scope
            || self.role != expected_role
            || self.sender != expected_role.signer(&expected_scope)
            || self.recipient != expected_role.recipient(&expected_scope)
            || pinned_sender.peer != self.sender || !pinned_sender.verify()
            || self.key_exchange_digest != expected_key_exchange_digest
            || self.key_exchange_digest == [0; 32]
            || !valid_lifetime(self.issued_at_ms, self.expires_at_ms)
            || now_ms < self.issued_at_ms || now_ms > self.expires_at_ms
            || self.nonce == [0; 16]
        {
            return Err(MediaError::Unauthenticated);
        }
        let fingerprint = extract_sha256_fingerprint(&self.sdp)?;
        pinned_sender.verify_signature(&self.canonical_transcript()?, &self.signature)?;
        replay.record(self.sender, self.role, self.nonce, self.expires_at_ms, now_ms)?;
        Ok(fingerprint)
    }

    /// Contains literal SDP bytes, so every candidate, ICE credential,
    /// fingerprint, media line and extension is signed without reparsing.
    fn canonical_transcript(&self) -> MediaResult<Vec<u8>> {
        if self.sdp.len() > MAX_SDP_BYTES || self.sdp.is_empty() {
            return Err(MediaError::Budget);
        }
        let mut out = Vec::with_capacity(DOMAIN.len() + 256 + self.sdp.len());
        out.extend_from_slice(DOMAIN);
        out.push(self.role.id());
        out.extend_from_slice(&self.scope.room);
        out.extend_from_slice(&self.scope.call);
        out.extend_from_slice(&self.scope.generation.to_be_bytes());
        out.extend_from_slice(&self.scope.epoch.to_be_bytes());
        out.extend_from_slice(&self.scope.initiator);
        out.extend_from_slice(&self.scope.responder);
        out.extend_from_slice(&self.sender);
        out.extend_from_slice(&self.recipient);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out.extend_from_slice(&self.key_exchange_digest);
        out.extend_from_slice(&(self.sdp.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.sdp);
        Ok(out)
    }
}

fn valid_lifetime(issued: u64, expires: u64) -> bool {
    expires > issued && expires - issued <= MAX_CONTROL_AGE_MS
}

/// Parses an `a=fingerprint:sha-256 XX:..` SDP attribute with exactly
/// 32 hex octets. Multiple media lines may repeat one DTLS certificate
/// fingerprint; they are allowed ONLY when byte-identical. Distinct values
/// fail closed instead of guessing which DTLS certificate to pin.
pub fn extract_sha256_fingerprint(sdp: &[u8]) -> MediaResult<[u8; 32]> {
    if sdp.len() > MAX_SDP_BYTES || sdp.is_empty() {
        return Err(MediaError::Budget);
    }
    let s = std::str::from_utf8(sdp).map_err(|_| MediaError::InvalidFrame)?;
    let mut found = None;
    for line in s.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some(rest) = line.strip_prefix("a=fingerprint:") else { continue };
        let Some(encoded) = rest.strip_prefix("sha-256 ") else {
            return Err(MediaError::InvalidFrame);
        };
        let mut bytes = [0u8; 32];
        let mut octets = encoded.split(':');
        for byte in &mut bytes {
            let segment = octets.next().ok_or(MediaError::InvalidFrame)?;
            if segment.len() != 2 { return Err(MediaError::InvalidFrame); }
            *byte = u8::from_str_radix(segment, 16).map_err(|_| MediaError::InvalidFrame)?;
        }
        if octets.next().is_some() || bytes == [0; 32] {
            return Err(MediaError::InvalidFrame);
        }
        match found {
            Some(previous) if previous != bytes => return Err(MediaError::InvalidFrame),
            _ => found = Some(bytes),
        }
    }
    found.ok_or(MediaError::InvalidFrame)
}

/// Bounded, time-aware anti-replay cache. Retains valid nonces even when a
/// session is stopped, because a signed SDP can still be within its TTL and
/// would otherwise be accepted after a quick stop/rejoin on the same scope.
/// In-memory only: a process restart MUST create a fresh call/generation/epoch
/// and re-establish trust, not attempt to reuse an old authenticated session.
#[derive(Default)]
pub struct ControlNonceRegistry {
    consumed: BTreeMap<(PeerId, u8, [u8; 16]), u64>,
}

impl ControlNonceRegistry {
    pub fn len(&self) -> usize { self.consumed.len() }

    fn record(&mut self, sender: PeerId, role: SdpRole, nonce: [u8; 16], expires_at_ms: u64, now_ms: u64) -> MediaResult<()> {
        // Prune only when the signed message is already too old to pass the
        // caller's strict expiry check. Do not evict live entries just to
        // admit another control message: hitting the cap fails closed.
        self.consumed.retain(|_, expires| *expires >= now_ms);
        let id = (sender, role.id(), nonce);
        if self.consumed.contains_key(&id) { return Err(MediaError::Replay); }
        if self.consumed.len() >= MAX_CONSUMED_NONCES { return Err(MediaError::Budget); }
        self.consumed.insert(id, expires_at_ms);
        Ok(())
    }

    /// Stop a call without reviving recently consumed control messages. This
    /// intentionally keeps only nonce metadata (no secrets/SDP/media). The
    /// next verified message will evict entries after expiry.
    pub fn stop(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{answer, initiate};

    fn sdp(fp: u8) -> Vec<u8> {
        let bytes = [fp; 32]
            .iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":");
        format!("v=0\r\no=- 42 1 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 {bytes}\r\n").into_bytes()
    }

    #[test]
    fn both_signed_sdp_roles_are_bound_to_actual_ecdh_messages() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [1; 16], call: [2; 16], generation: 3, epoch: 4,
            initiator: alice.binding().peer, responder: bob.binding().peer,
        };
        let (offer, pending) = initiate(&alice, bob.binding(), scope).unwrap();
        let (reply, _) = answer(&bob, alice.binding(), scope, &offer).unwrap();
        pending.finish(&reply).unwrap();
        let signed_offer = SignedSdp::sign(
            &alice, scope, SdpRole::Offer, &sdp(0xAB), offer.binding_digest(), 100, 200
        ).unwrap();
        let signed_answer = SignedSdp::sign(
            &bob, scope, SdpRole::Answer, &sdp(0xCD), reply.binding_digest(), 100, 200
        ).unwrap();
        let mut replay = ControlNonceRegistry::default();
        assert_eq!(
            signed_offer.verify(SdpRole::Offer, scope, alice.binding(), offer.binding_digest(), 150, &mut replay).unwrap(),
            [0xAB; 32]
        );
        assert_eq!(
            signed_answer.verify(SdpRole::Answer, scope, bob.binding(), reply.binding_digest(), 150, &mut replay).unwrap(),
            [0xCD; 32]
        );
        assert_eq!(replay.len(), 2);
        assert_eq!(
            signed_offer.verify(SdpRole::Offer, scope, alice.binding(), offer.binding_digest(), 150, &mut replay),
            Err(MediaError::Replay)
        );
    }

    #[test]
    fn tampering_fingerprint_expiry_ecdh_or_sender_fails_before_nonce_admission() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [1; 16], call: [2; 16], generation: 3, epoch: 4,
            initiator: alice.binding().peer, responder: bob.binding().peer,
        };
        let digest = [0xBB; 32];
        let signed = SignedSdp::sign(
            &alice, scope, SdpRole::Offer, &sdp(0xAA), digest, 100, 200
        ).unwrap();
        let mut seen = ControlNonceRegistry::default();
        let mut mutated = signed.clone();
        mutated.sdp[6] ^= 1;
        assert!(mutated.verify(SdpRole::Offer, scope, alice.binding(), digest, 150, &mut seen).is_err());
        assert_eq!(seen.len(), 0);
        assert!(signed.verify(SdpRole::Offer, scope, alice.binding(), [9; 32], 150, &mut seen).is_err());
        assert!(signed.verify(SdpRole::Offer, scope, bob.binding(), digest, 150, &mut seen).is_err());
        assert!(signed.verify(SdpRole::Offer, scope, alice.binding(), digest, 201, &mut seen).is_err());
        let mut other_scope = scope;
        other_scope.epoch += 1;
        assert!(signed.verify(SdpRole::Offer, other_scope, alice.binding(), digest, 150, &mut seen).is_err());
        assert_eq!(seen.len(), 0);
        assert!(signed.verify(SdpRole::Offer, scope, alice.binding(), digest, 150, &mut seen).is_ok());
    }

    #[test]
    fn stopped_call_cannot_replay_still_valid_signed_sdp() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [1; 16], call: [2; 16], generation: 3, epoch: 4,
            initiator: alice.binding().peer, responder: bob.binding().peer,
        };
        let digest = [0xCC; 32];
        let signed = SignedSdp::sign(
            &alice, scope, SdpRole::Offer, &sdp(0xFE), digest, 100, 200,
        ).unwrap();
        let mut replay = ControlNonceRegistry::default();
        assert!(signed.verify(SdpRole::Offer, scope, alice.binding(), digest, 150, &mut replay).is_ok());
        replay.stop();
        assert_eq!(replay.len(), 1, "stop must preserve live replay evidence");
        assert_eq!(
            signed.verify(SdpRole::Offer, scope, alice.binding(), digest, 155, &mut replay),
            Err(MediaError::Replay),
        );
    }

    #[test]
    fn expired_replay_entries_are_pruned_without_bypassing_signature_verification() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [1; 16], call: [2; 16], generation: 3, epoch: 4,
            initiator: alice.binding().peer, responder: bob.binding().peer,
        };
        let digest = [0xEE; 32];
        let one = SignedSdp::sign(
            &alice, scope, SdpRole::Offer, &sdp(0xDD), digest, 100, 200,
        ).unwrap();
        let two = SignedSdp::sign(
            &alice, scope, SdpRole::Offer, &sdp(0xEE), digest, 201, 300,
        ).unwrap();
        let mut seen = ControlNonceRegistry::default();
        one.verify(SdpRole::Offer, scope, alice.binding(), digest, 150, &mut seen).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(one.verify(SdpRole::Offer, scope, alice.binding(), digest, 201, &mut seen), Err(MediaError::Unauthenticated));
        let mut tampered = two.clone();
        tampered.signature[0] ^= 1;
        assert!(tampered.verify(SdpRole::Offer, scope, alice.binding(), digest, 250, &mut seen).is_err());
        assert_eq!(seen.len(), 1, "invalid signature never touches replay cache");
        two.verify(SdpRole::Offer, scope, alice.binding(), digest, 250, &mut seen).unwrap();
        assert_eq!(seen.len(), 1, "only the live nonce remains");
    }

    #[test]
    fn malformed_or_ambiguous_sdp_fingerprints_fail_closed() {
        assert!(extract_sha256_fingerprint(b"v=0\r\n").is_err());
        assert!(extract_sha256_fingerprint(b"a=fingerprint:sha-512 00:01\r\n").is_err());
        let mut ambiguous = sdp(0x11);
        ambiguous.extend_from_slice(&sdp(0x22));
        assert_eq!(extract_sha256_fingerprint(&ambiguous), Err(MediaError::InvalidFrame));
        let mut repeated = sdp(0xAB);
        repeated.extend_from_slice(&sdp(0xAB));
        assert_eq!(extract_sha256_fingerprint(&repeated), Ok([0xAB; 32]));
        assert_eq!(extract_sha256_fingerprint(&sdp(0xFE)), Ok([0xFE; 32]));
    }
}
