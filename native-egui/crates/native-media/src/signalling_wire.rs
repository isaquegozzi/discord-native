//! Canonical, bounded, versioned wire serialization for Native signalling
//! control messages: `KeyOffer`, `KeyAnswer` and `SignedSdp`.
//!
//! This module is protocol *framing* only. It performs no I/O, opens no socket,
//! contacts no server and never writes to disk. A relay, a file/FIFO or any
//! caller-owned channel between two Native processes may carry these bytes.
//!
//! # A decoded message is not trust
//!
//! `SignedSdp` and the X25519 key messages carry their own Ed25519 signature
//! but **not** the signer's public key. A self-consistent signature proves only
//! that whoever held the private key authored the transcript. Verification
//! always requires an independently pinned [`crate::crypto::PeerBinding`]
//! supplied by the caller (`SignedSdp::verify`, `crypto::answer`,
//! `PendingInitiator::finish`). `SignallingMessage::from_wire` pins nothing,
//! records no peer identity and performs no trust-on-first-use.
//!
//! # Layout (all integers big endian, no padding, no maps, no duplicates)
//!
//! ```text
//! magic[4] = b"DNW1" | version u16 | kind u8 | body_len u32 | body[body_len]
//! ```
//!
//! `body_len` MUST equal the remaining byte count exactly, and every body field
//! is fixed width except the SDP, whose own `u32` length must consume the body
//! exactly. Truncated, trailing, oversized, wrong-version, wrong-kind and
//! role/scope-inconsistent frames fail closed before any allocation.
//!
//! Every `body` begins with the same 65-byte party block
//! (`role u8 | sender[32] | recipient[32]`), followed by the 112-byte scope:
//!
//! `KeyOffer` body:  parties[65] | scope[112]
//!                 | ephemeral_public[32] | nonce[16] | signature[64]
//! `KeyAnswer` body: parties[65] | scope[112]
//!                 | ephemeral_public[32] | nonce[16] | offer_hash[32] | signature[64]
//! `SignedSdp` body: parties[65] | scope[112]
//!                 | nonce[16] | issued_at_ms u64 | expires_at_ms u64
//!                 | key_exchange_digest[32] | sdp_len u32 | sdp[sdp_len] | signature[64]
//!
//! `scope` is room[16] | call[16] | generation u64 | epoch u64
//!           | initiator[32] | responder[32].
//!
//! `sender`/`recipient` are redundant with (role, scope); they are transmitted
//! for self-description and relay routing, and are REQUIRED to equal
//! `role.signer(scope)` / `role.recipient(scope)` on decode. They never grant
//! trust: the Ed25519 signature covers the scope inside the message's own
//! canonical transcript, so a relay cannot flip roles or scopes undetected.

use crate::contract::{MediaError, MediaResult, PeerId};
use crate::crypto::{KeyAnswer, KeyOffer, SessionScope};
use crate::discovery::{
    ANNOUNCE_LEN, STOP_LEN, StreamAnnounce, StreamStop, WATCH_LEN, WatchRequest,
    WATCH_LEAVE_LEN, WatchLeave,
};
use crate::invite::{MAX_INVITE_WIRE_BYTES, INVITE_VERSION, STREAM_INVITE_VERSION, SignedInvite};
use crate::signalling::{MAX_SDP_BYTES, SdpRole, SignedSdp};

/// Wire protocol version for the signalling envelope.
pub const SIGNALLING_WIRE_VERSION: u16 = 1;
/// Domain/version magic separating this envelope from invites and media frames.
pub const SIGNALLING_WIRE_MAGIC: &[u8] = b"DNW1";

const HEADER_BYTES: usize = 4 + 2 + 1 + 4;
const SCOPE_BYTES: usize = 16 + 16 + 8 + 8 + 32 + 32;
const SIGNATURE_BYTES: usize = 64;
const KEY_OFFER_BODY_BYTES: usize = SCOPE_BYTES + 1 + 32 + 32 + 32 + 16 + SIGNATURE_BYTES;
const KEY_ANSWER_BODY_BYTES: usize = SCOPE_BYTES + 1 + 32 + 32 + 32 + 16 + 32 + SIGNATURE_BYTES;
const SIGNED_SDP_FIXED_BYTES: usize =
    1 + SCOPE_BYTES + 32 + 32 + 16 + 8 + 8 + 32 + 4 + SIGNATURE_BYTES;
/// Maximum accepted signalling envelope, header included. Anything larger is
/// rejected before a single body byte is copied.
pub const MAX_SIGNALLING_WIRE_BYTES: usize = HEADER_BYTES + SIGNED_SDP_FIXED_BYTES + MAX_SDP_BYTES;

/// Size in bytes of the fixed `magic | version | kind | body_len` prefix that
/// precedes every envelope body. A byte-stream transport needs this to read
/// exactly one envelope without inventing a second framing layer; the body
/// length inside the prefix still governs the body, and
/// [`SignallingMessage::from_wire`] re-checks the total length.
pub const SIGNALLING_WIRE_HEADER_BYTES: usize = HEADER_BYTES;

const KIND_KEY_OFFER: u8 = 1;
const KIND_KEY_ANSWER: u8 = 2;
const KIND_SIGNED_SDP: u8 = 3;
const KIND_STREAM_ANNOUNCE: u8 = 4;
const KIND_WATCH_REQUEST: u8 = 5;
const KIND_STREAM_STOP: u8 = 6;
const KIND_TARGETED_TICKET: u8 = 7;
/// Viewer -> pinned host only, after issuer authentication. Never broadcast.
pub const KIND_WATCH_LEAVE: u8 = 8;

/// Maximum/standard room body lengths. Ticket v1 (240 bytes, one guest) is
/// structurally accepted during wire migration but can NEVER authorize stream
/// admission: TicketChannel verifies stream ticket v2 only.
pub fn room_body_len(kind: u8) -> Option<usize> {
    match kind {
        KIND_STREAM_ANNOUNCE => Some(ANNOUNCE_LEN),
        KIND_WATCH_REQUEST => Some(WATCH_LEN),
        KIND_STREAM_STOP => Some(STOP_LEN),
        KIND_WATCH_LEAVE => Some(WATCH_LEAVE_LEN),
        KIND_TARGETED_TICKET => Some(MAX_INVITE_WIRE_BYTES),
        _ => None,
    }
}

/// Validate a declared body length before allocating it. Only the two
/// documented targeted-ticket versions are accepted for migration.
pub fn room_body_len_valid(kind: u8, len: usize) -> bool {
    if kind == KIND_TARGETED_TICKET {
        return len == 240 || len == MAX_INVITE_WIRE_BYTES;
    }
    room_body_len(kind) == Some(len)
}

/// Room discovery and targeted watch admission. A targeted ticket MUST NOT be
/// broadcast to a room; it is only for a separately authenticated one-to-one
/// control transport after the sender has authorized the requesting viewer.
///
/// Room-wide announcements have no single recipient. Keep them separate from
/// the point-to-point SignallingMessage::recipient API (which must stay valid
/// for KeyOffer/KeyAnswer/SDP). Decoding alone does NOT authorize watching.
#[derive(Clone, Debug)]
pub enum RoomSignallingMessage {
    StreamAnnounce(StreamAnnounce),
    WatchRequest(WatchRequest),
    StreamStop(StreamStop),
    /// A viewer's authenticated request to close only their admitted watch.
    WatchLeave(WatchLeave),
    /// Internal per-viewer signed admission ticket (not an invitation UI).
    TargetedTicket(SignedInvite),
}
impl RoomSignallingMessage {
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        let (kind, body) = match self {
            Self::StreamAnnounce(msg) => (KIND_STREAM_ANNOUNCE, msg.to_wire()?),
            Self::WatchRequest(msg) => (KIND_WATCH_REQUEST, msg.to_wire()?),
            Self::StreamStop(msg) => (KIND_STREAM_STOP, msg.to_wire()?),
            Self::WatchLeave(msg) => (KIND_WATCH_LEAVE, msg.to_wire()?),
            Self::TargetedTicket(ticket) => {
                if ticket.expected_guest.is_none()
                    || !matches!(ticket.version, INVITE_VERSION | STREAM_INVITE_VERSION)
                {
                    return Err(MediaError::Unauthenticated);
                }
                (KIND_TARGETED_TICKET, ticket.to_wire()?)
            }
        };
        let mut wire = Vec::with_capacity(HEADER_BYTES + body.len());
        wire.extend_from_slice(SIGNALLING_WIRE_MAGIC);
        wire.extend_from_slice(&SIGNALLING_WIRE_VERSION.to_be_bytes());
        wire.push(kind);
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.extend_from_slice(&body);
        Ok(wire)
    }
    pub fn from_wire(wire: &[u8]) -> MediaResult<Self> {
        if wire.len() > MAX_SIGNALLING_WIRE_BYTES || wire.len() < HEADER_BYTES {
            return Err(MediaError::InvalidFrame);
        }
        if wire.get(..4) != Some(SIGNALLING_WIRE_MAGIC)
            || wire.get(4..6) != Some(SIGNALLING_WIRE_VERSION.to_be_bytes().as_slice())
        {
            return Err(MediaError::InvalidFrame);
        }
        let kind = wire[6];
        let body_len = u32::from_be_bytes(
            wire[7..11]
                .try_into()
                .map_err(|_| MediaError::InvalidFrame)?,
        ) as usize;
        if !room_body_len_valid(kind, body_len)
            || HEADER_BYTES.checked_add(body_len) != Some(wire.len()) {
            return Err(MediaError::InvalidFrame);
        }
        match kind {
            KIND_STREAM_ANNOUNCE => Ok(Self::StreamAnnounce(StreamAnnounce::from_wire(
                &wire[HEADER_BYTES..],
            )?)),
            KIND_WATCH_REQUEST => Ok(Self::WatchRequest(WatchRequest::from_wire(
                &wire[HEADER_BYTES..],
            )?)),
            KIND_STREAM_STOP => Ok(Self::StreamStop(StreamStop::from_wire(
                &wire[HEADER_BYTES..],
            )?)),
            KIND_WATCH_LEAVE => Ok(Self::WatchLeave(WatchLeave::from_wire(
                &wire[HEADER_BYTES..],
            )?)),
            KIND_TARGETED_TICKET => {
                let ticket = SignedInvite::from_wire(&wire[HEADER_BYTES..])?;
                if ticket.expected_guest.is_none() {
                    return Err(MediaError::Unauthenticated);
                }
                Ok(Self::TargetedTicket(ticket))
            }
            _ => Err(MediaError::InvalidFrame),
        }
    }
}

/// Which control message an envelope carries, without touching its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignallingKind {
    KeyOffer,
    KeyAnswer,
    SignedSdp,
}

impl SignallingKind {
    fn code(self) -> u8 {
        match self {
            Self::KeyOffer => KIND_KEY_OFFER,
            Self::KeyAnswer => KIND_KEY_ANSWER,
            Self::SignedSdp => KIND_SIGNED_SDP,
        }
    }

    fn from_code(code: u8) -> MediaResult<Self> {
        match code {
            KIND_KEY_OFFER => Ok(Self::KeyOffer),
            KIND_KEY_ANSWER => Ok(Self::KeyAnswer),
            KIND_SIGNED_SDP => Ok(Self::SignedSdp),
            _ => Err(MediaError::InvalidFrame),
        }
    }
}

/// One decodable signalling control message. Constructing or decoding a value
/// of this type grants no authority; callers must still verify it against an
/// independently pinned identity.
#[derive(Clone, Debug)]
pub enum SignallingMessage {
    KeyOffer(KeyOffer),
    KeyAnswer(KeyAnswer),
    SignedSdp(SignedSdp),
}

impl SignallingMessage {
    pub fn kind(&self) -> SignallingKind {
        match self {
            Self::KeyOffer(_) => SignallingKind::KeyOffer,
            Self::KeyAnswer(_) => SignallingKind::KeyAnswer,
            Self::SignedSdp(_) => SignallingKind::SignedSdp,
        }
    }

    /// The one peer that must receive this message, derived strictly from the
    /// signed scope and role. Use it to route a relayed message; it is not an
    /// authentication result.
    pub fn recipient(&self) -> PeerId {
        match self {
            Self::KeyOffer(offer) => SdpRole::Offer.recipient(&offer.scope),
            Self::KeyAnswer(answer) => SdpRole::Answer.recipient(&answer.scope),
            Self::SignedSdp(message) => message.recipient,
        }
    }

    /// Canonical bytes. Deterministic for a given message; no serde, no
    /// optional ambiguity, no trailing slack.
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        match self {
            Self::KeyOffer(offer) => envelope(SignallingKind::KeyOffer, key_offer_body(offer)?),
            Self::KeyAnswer(answer) => {
                envelope(SignallingKind::KeyAnswer, key_answer_body(answer)?)
            }
            Self::SignedSdp(message) => {
                envelope(SignallingKind::SignedSdp, signed_sdp_body(message)?)
            }
        }
    }

    /// Decode an envelope. This is structural parsing only: it never pins a
    /// peer, never consults a registry and never performs trust-on-first-use.
    pub fn from_wire(wire: &[u8]) -> MediaResult<Self> {
        if wire.len() > MAX_SIGNALLING_WIRE_BYTES {
            return Err(MediaError::Budget);
        }
        if wire.len() < HEADER_BYTES {
            return Err(MediaError::InvalidFrame);
        }
        let mut at = 0usize;
        if take(wire, &mut at, SIGNALLING_WIRE_MAGIC.len())? != SIGNALLING_WIRE_MAGIC {
            return Err(MediaError::InvalidFrame);
        }
        if u16::from_be_bytes(take_array::<2>(wire, &mut at)?) != SIGNALLING_WIRE_VERSION {
            return Err(MediaError::InvalidFrame);
        }
        let kind = SignallingKind::from_code(take(wire, &mut at, 1)?[0])?;
        let body_len = u32::from_be_bytes(take_array::<4>(wire, &mut at)?) as usize;
        if at.checked_add(body_len) != Some(wire.len()) {
            return Err(MediaError::InvalidFrame);
        }
        let body = wire.get(at..).ok_or(MediaError::InvalidFrame)?;
        match kind {
            SignallingKind::KeyOffer => Ok(Self::KeyOffer(decode_key_offer(body)?)),
            SignallingKind::KeyAnswer => Ok(Self::KeyAnswer(decode_key_answer(body)?)),
            SignallingKind::SignedSdp => Ok(Self::SignedSdp(decode_signed_sdp(body)?)),
        }
    }
}

fn role_byte(role: SdpRole) -> u8 {
    match role {
        SdpRole::Offer => 1,
        SdpRole::Answer => 2,
    }
}

fn role_from_byte(byte: u8) -> MediaResult<SdpRole> {
    match byte {
        1 => Ok(SdpRole::Offer),
        2 => Ok(SdpRole::Answer),
        _ => Err(MediaError::InvalidFrame),
    }
}

fn envelope(kind: SignallingKind, body: Vec<u8>) -> MediaResult<Vec<u8>> {
    let body_len = u32::try_from(body.len()).map_err(|_| MediaError::Budget)?;
    let mut out = Vec::with_capacity(HEADER_BYTES + body.len());
    out.extend_from_slice(SIGNALLING_WIRE_MAGIC);
    out.extend_from_slice(&SIGNALLING_WIRE_VERSION.to_be_bytes());
    out.push(kind.code());
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn put_scope(out: &mut Vec<u8>, scope: &SessionScope) {
    out.extend_from_slice(&scope.room);
    out.extend_from_slice(&scope.call);
    out.extend_from_slice(&scope.generation.to_be_bytes());
    out.extend_from_slice(&scope.epoch.to_be_bytes());
    out.extend_from_slice(&scope.initiator);
    out.extend_from_slice(&scope.responder);
}

fn put_parties(out: &mut Vec<u8>, role: SdpRole, scope: &SessionScope) {
    out.push(role_byte(role));
    out.extend_from_slice(&role.signer(scope));
    out.extend_from_slice(&role.recipient(scope));
}

fn key_offer_body(offer: &KeyOffer) -> MediaResult<Vec<u8>> {
    if !offer.scope.valid() {
        return Err(MediaError::InvalidFrame);
    }
    let mut out = Vec::with_capacity(KEY_OFFER_BODY_BYTES);
    put_parties(&mut out, SdpRole::Offer, &offer.scope);
    put_scope(&mut out, &offer.scope);
    out.extend_from_slice(&offer.ephemeral_public);
    out.extend_from_slice(&offer.nonce);
    out.extend_from_slice(&offer.signature);
    Ok(out)
}

fn key_answer_body(answer: &KeyAnswer) -> MediaResult<Vec<u8>> {
    if !answer.scope.valid() {
        return Err(MediaError::InvalidFrame);
    }
    let mut out = Vec::with_capacity(KEY_ANSWER_BODY_BYTES);
    put_parties(&mut out, SdpRole::Answer, &answer.scope);
    put_scope(&mut out, &answer.scope);
    out.extend_from_slice(&answer.ephemeral_public);
    out.extend_from_slice(&answer.nonce);
    out.extend_from_slice(&answer.offer_hash);
    out.extend_from_slice(&answer.signature);
    Ok(out)
}

fn signed_sdp_body(message: &SignedSdp) -> MediaResult<Vec<u8>> {
    if !message.scope.valid() || message.sdp.is_empty() || message.sdp.len() > MAX_SDP_BYTES {
        return Err(MediaError::Budget);
    }
    if message.sender != message.role.signer(&message.scope)
        || message.recipient != message.role.recipient(&message.scope)
    {
        return Err(MediaError::InvalidFrame);
    }
    let mut out = Vec::with_capacity(SIGNED_SDP_FIXED_BYTES + message.sdp.len());
    put_parties(&mut out, message.role, &message.scope);
    put_scope(&mut out, &message.scope);
    out.extend_from_slice(&message.nonce);
    out.extend_from_slice(&message.issued_at_ms.to_be_bytes());
    out.extend_from_slice(&message.expires_at_ms.to_be_bytes());
    out.extend_from_slice(&message.key_exchange_digest);
    out.extend_from_slice(&(message.sdp.len() as u32).to_be_bytes());
    out.extend_from_slice(&message.sdp);
    out.extend_from_slice(&message.signature);
    Ok(out)
}

fn take_scope(bytes: &[u8], at: &mut usize) -> MediaResult<SessionScope> {
    let scope = SessionScope {
        room: take_array::<16>(bytes, at)?,
        call: take_array::<16>(bytes, at)?,
        generation: u64::from_be_bytes(take_array::<8>(bytes, at)?),
        epoch: u64::from_be_bytes(take_array::<8>(bytes, at)?),
        initiator: take_array::<32>(bytes, at)?,
        responder: take_array::<32>(bytes, at)?,
    };
    if !scope.valid() {
        return Err(MediaError::InvalidFrame);
    }
    Ok(scope)
}

/// Reads the role/sender/recipient trio. Callers then enforce that they are the
/// exact function of `scope`, so a relay cannot silently reroute or invert a
/// message.
fn take_parties(bytes: &[u8], at: &mut usize) -> MediaResult<(SdpRole, PeerId, PeerId)> {
    let role = role_from_byte(take(bytes, at, 1)?[0])?;
    let sender = take_array::<32>(bytes, at)?;
    let recipient = take_array::<32>(bytes, at)?;
    Ok((role, sender, recipient))
}

fn decode_key_offer(body: &[u8]) -> MediaResult<KeyOffer> {
    if body.len() != KEY_OFFER_BODY_BYTES {
        return Err(MediaError::InvalidFrame);
    }
    let mut at = 0usize;
    let (role, sender, recipient) = take_parties(body, &mut at)?;
    let scope = take_scope(body, &mut at)?;
    if role != SdpRole::Offer
        || sender != role.signer(&scope)
        || recipient != role.recipient(&scope)
    {
        return Err(MediaError::InvalidFrame);
    }
    let offer = KeyOffer {
        scope,
        ephemeral_public: take_array::<32>(body, &mut at)?,
        nonce: take_array::<16>(body, &mut at)?,
        signature: take_array::<64>(body, &mut at)?,
    };
    if at != body.len() {
        return Err(MediaError::InvalidFrame);
    }
    Ok(offer)
}

fn decode_key_answer(body: &[u8]) -> MediaResult<KeyAnswer> {
    if body.len() != KEY_ANSWER_BODY_BYTES {
        return Err(MediaError::InvalidFrame);
    }
    let mut at = 0usize;
    let (role, sender, recipient) = take_parties(body, &mut at)?;
    let scope = take_scope(body, &mut at)?;
    if role != SdpRole::Answer
        || sender != role.signer(&scope)
        || recipient != role.recipient(&scope)
    {
        return Err(MediaError::InvalidFrame);
    }
    let answer = KeyAnswer {
        scope,
        ephemeral_public: take_array::<32>(body, &mut at)?,
        nonce: take_array::<16>(body, &mut at)?,
        offer_hash: take_array::<32>(body, &mut at)?,
        signature: take_array::<64>(body, &mut at)?,
    };
    if at != body.len() {
        return Err(MediaError::InvalidFrame);
    }
    Ok(answer)
}

fn decode_signed_sdp(body: &[u8]) -> MediaResult<SignedSdp> {
    if body.len() < SIGNED_SDP_FIXED_BYTES {
        return Err(MediaError::Budget);
    }
    let mut at = 0usize;
    let (role, sender, recipient) = take_parties(body, &mut at)?;
    let scope = take_scope(body, &mut at)?;
    if sender != role.signer(&scope) || recipient != role.recipient(&scope) {
        return Err(MediaError::InvalidFrame);
    }
    let nonce = take_array::<16>(body, &mut at)?;
    let issued_at_ms = u64::from_be_bytes(take_array::<8>(body, &mut at)?);
    let expires_at_ms = u64::from_be_bytes(take_array::<8>(body, &mut at)?);
    let key_exchange_digest = take_array::<32>(body, &mut at)?;
    let sdp_len = u32::from_be_bytes(take_array::<4>(body, &mut at)?) as usize;
    if sdp_len == 0 || sdp_len > MAX_SDP_BYTES {
        return Err(MediaError::Budget);
    }
    let sdp = take(body, &mut at, sdp_len)?.to_vec();
    let signature = take_array::<64>(body, &mut at)?;
    if at != body.len() {
        return Err(MediaError::InvalidFrame);
    }
    Ok(SignedSdp {
        role,
        scope,
        sender,
        recipient,
        nonce,
        issued_at_ms,
        expires_at_ms,
        key_exchange_digest,
        sdp,
        signature,
    })
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, count: usize) -> MediaResult<&'a [u8]> {
    let end = at.checked_add(count).ok_or(MediaError::Budget)?;
    let slice = bytes.get(*at..end).ok_or(MediaError::InvalidFrame)?;
    *at = end;
    Ok(slice)
}

fn take_array<const N: usize>(bytes: &[u8], at: &mut usize) -> MediaResult<[u8; N]> {
    take(bytes, at, N)?
        .try_into()
        .map_err(|_| MediaError::InvalidFrame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{EncodedVideo, MediaKey, Stamp, TrackKind, VideoFormat};
    use crate::crypto::{NativeIdentity, answer, initiate};
    use crate::signalling::ControlNonceRegistry;

    fn scope_of(alice: &NativeIdentity, bob: &NativeIdentity) -> SessionScope {
        SessionScope {
            room: [7; 16],
            call: [8; 16],
            generation: 9,
            epoch: 10,
            initiator: alice.binding().peer,
            responder: bob.binding().peer,
        }
    }

    fn sdp(fp: u8) -> Vec<u8> {
        let bytes = [fp; 32]
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        format!("v=0\r\no=- 42 1 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 {bytes}\r\n")
            .into_bytes()
    }

    fn sample_frame(sender: PeerId) -> EncodedVideo {
        EncodedVideo {
            key: MediaKey {
                room: [7; 16],
                call: [8; 16],
                generation: 9,
                epoch: 10,
                sender,
                track: TrackKind::ScreenVideo,
            },
            stamp: Stamp {
                sequence: 0,
                pts_us: 0,
                duration_us: 33_333,
            },
            format: VideoFormat {
                width: 64,
                height: 64,
            },
            keyframe: true,
            data: vec![0, 0, 0, 1, 0x65, 0x10, 0x20, 0x30],
        }
    }

    #[test]
    fn all_three_messages_round_trip_byte_exactly() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = scope_of(&alice, &bob);
        let (offer, _pending) = initiate(&alice, bob.binding(), scope).unwrap();
        let (reply, _keys) = answer(&bob, alice.binding(), scope, &offer).unwrap();
        let signed_offer = SignedSdp::sign(
            &alice,
            scope,
            SdpRole::Offer,
            &sdp(0xAB),
            offer.binding_digest(),
            1_000,
            2_000,
        )
        .unwrap();
        let signed_answer = SignedSdp::sign(
            &bob,
            scope,
            SdpRole::Answer,
            &sdp(0xCD),
            reply.binding_digest(),
            1_000,
            2_000,
        )
        .unwrap();

        let offer_wire = SignallingMessage::KeyOffer(offer.clone())
            .to_wire()
            .unwrap();
        assert_eq!(offer_wire.len(), HEADER_BYTES + KEY_OFFER_BODY_BYTES);
        let decoded = SignallingMessage::from_wire(&offer_wire).unwrap();
        assert_eq!(decoded.kind(), SignallingKind::KeyOffer);
        assert_eq!(decoded.recipient(), bob.binding().peer);
        match decoded {
            SignallingMessage::KeyOffer(back) => {
                assert_eq!(back.scope, offer.scope);
                assert_eq!(back.ephemeral_public, offer.ephemeral_public);
                assert_eq!(back.nonce, offer.nonce);
                assert_eq!(back.signature, offer.signature);
            }
            _ => panic!("wrong kind"),
        }

        let answer_wire = SignallingMessage::KeyAnswer(reply.clone())
            .to_wire()
            .unwrap();
        assert_eq!(answer_wire.len(), HEADER_BYTES + KEY_ANSWER_BODY_BYTES);
        let decoded = SignallingMessage::from_wire(&answer_wire).unwrap();
        assert_eq!(decoded.kind(), SignallingKind::KeyAnswer);
        assert_eq!(decoded.recipient(), alice.binding().peer);
        match decoded {
            SignallingMessage::KeyAnswer(back) => {
                assert_eq!(back.scope, reply.scope);
                assert_eq!(back.ephemeral_public, reply.ephemeral_public);
                assert_eq!(back.nonce, reply.nonce);
                assert_eq!(back.offer_hash, reply.offer_hash);
                assert_eq!(back.signature, reply.signature);
            }
            _ => panic!("wrong kind"),
        }

        let sdp_wire = SignallingMessage::SignedSdp(signed_offer.clone())
            .to_wire()
            .unwrap();
        assert_eq!(
            sdp_wire.len(),
            HEADER_BYTES + SIGNED_SDP_FIXED_BYTES + signed_offer.sdp.len()
        );
        let decoded = SignallingMessage::from_wire(&sdp_wire).unwrap();
        assert_eq!(decoded.kind(), SignallingKind::SignedSdp);
        assert_eq!(decoded.recipient(), bob.binding().peer);
        match decoded {
            SignallingMessage::SignedSdp(back) => {
                assert_eq!(back.role, signed_offer.role);
                assert_eq!(back.scope, signed_offer.scope);
                assert_eq!(back.sender, signed_offer.sender);
                assert_eq!(back.recipient, signed_offer.recipient);
                assert_eq!(back.nonce, signed_offer.nonce);
                assert_eq!(back.issued_at_ms, signed_offer.issued_at_ms);
                assert_eq!(back.expires_at_ms, signed_offer.expires_at_ms);
                assert_eq!(back.key_exchange_digest, signed_offer.key_exchange_digest);
                assert_eq!(back.sdp, signed_offer.sdp);
                assert_eq!(back.signature, signed_offer.signature);
            }
            _ => panic!("wrong kind"),
        }

        let sdp_wire = SignallingMessage::SignedSdp(signed_answer.clone())
            .to_wire()
            .unwrap();
        let decoded = SignallingMessage::from_wire(&sdp_wire).unwrap();
        assert_eq!(decoded.recipient(), alice.binding().peer);
    }

    #[test]
    fn serialized_handoff_in_one_process_derives_interoperable_e2ee() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = scope_of(&alice, &bob);

        // Two roles exchange serialized bytes in this test process.
        let (offer, pending) = initiate(&alice, bob.binding(), scope).unwrap();
        let offer_wire = SignallingMessage::KeyOffer(offer).to_wire().unwrap();

        // Process B decodes and answers using its own pinned Alice.
        let decoded = SignallingMessage::from_wire(&offer_wire).unwrap();
        assert_eq!(decoded.kind(), SignallingKind::KeyOffer);
        assert_eq!(decoded.recipient(), bob.binding().peer);
        let decoded_offer = match decoded {
            SignallingMessage::KeyOffer(offer) => offer,
            _ => unreachable!(),
        };
        let (reply, mut keys_bob) = answer(&bob, alice.binding(), scope, &decoded_offer).unwrap();
        let answer_wire = SignallingMessage::KeyAnswer(reply).to_wire().unwrap();

        // Process A decodes the answer and finishes with the pinned Bob.
        let decoded = SignallingMessage::from_wire(&answer_wire).unwrap();
        assert_eq!(decoded.kind(), SignallingKind::KeyAnswer);
        assert_eq!(decoded.recipient(), alice.binding().peer);
        let decoded_answer = match decoded {
            SignallingMessage::KeyAnswer(answer) => answer,
            _ => unreachable!(),
        };
        let mut keys_alice = pending.finish(&decoded_answer).unwrap();

        // Independent role state machines derived interoperable AEAD keys.
        let frame = sample_frame(alice.binding().peer);
        let sealed = keys_alice.seal(&frame).unwrap();
        let opened = keys_bob.open(&sealed).unwrap();
        assert_eq!(opened.frame().data, frame.data);
    }

    #[test]
    fn truncated_trailing_oversized_or_zero_length_fail_closed() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = scope_of(&alice, &bob);
        let signed = SignedSdp::sign(
            &alice,
            scope,
            SdpRole::Offer,
            &sdp(0xAB),
            [0x11; 32],
            1_000,
            2_000,
        )
        .unwrap();
        let wire = SignallingMessage::SignedSdp(signed).to_wire().unwrap();

        assert!(SignallingMessage::from_wire(&[]).is_err());
        let mut truncated = wire.clone();
        truncated.pop();
        assert!(SignallingMessage::from_wire(&truncated).is_err());
        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(SignallingMessage::from_wire(&trailing).is_err());
        let mut oversize = wire.clone();
        oversize.resize(MAX_SIGNALLING_WIRE_BYTES + 1, 0);
        assert!(matches!(
            SignallingMessage::from_wire(&oversize),
            Err(MediaError::Budget)
        ));

        // Zero the declared SDP length so the body no longer consumes exactly.
        let sdp_len_at = HEADER_BYTES + 1 + SCOPE_BYTES + 32 + 32 + 16 + 8 + 8 + 32;
        let mut zero_len = wire.clone();
        for byte in &mut zero_len[sdp_len_at..sdp_len_at + 4] {
            *byte = 0;
        }
        assert!(SignallingMessage::from_wire(&zero_len).is_err());
    }

    #[test]
    fn version_kind_role_parties_and_scope_tampering_fail_closed() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = scope_of(&alice, &bob);
        let (offer, _pending) = initiate(&alice, bob.binding(), scope).unwrap();
        let wire = SignallingMessage::KeyOffer(offer).to_wire().unwrap();

        let mut bad = wire.clone();
        bad[5] ^= 1; // version
        assert!(SignallingMessage::from_wire(&bad).is_err());

        let mut bad = wire.clone();
        bad[6] = 9; // kind
        assert!(SignallingMessage::from_wire(&bad).is_err());

        let mut bad = wire.clone();
        bad[HEADER_BYTES] = 2; // role Offer -> Answer
        assert!(SignallingMessage::from_wire(&bad).is_err());

        let mut bad = wire.clone();
        bad[HEADER_BYTES + 1] ^= 1; // sender
        assert!(SignallingMessage::from_wire(&bad).is_err());

        let mut bad = wire.clone();
        bad[HEADER_BYTES + 1 + 32] ^= 1; // recipient
        assert!(SignallingMessage::from_wire(&bad).is_err());

        // A zero generation in the scope must be rejected as structurally invalid.
        // Scope starts after the 65-byte party block; generation is its 5th field.
        let generation_at = HEADER_BYTES + (1 + 32 + 32) + 16 + 16;
        let mut bad = wire.clone();
        for byte in &mut bad[generation_at..generation_at + 8] {
            *byte = 0;
        }
        assert!(SignallingMessage::from_wire(&bad).is_err());
    }

    #[test]
    fn self_signature_is_not_a_trusted_pin() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let mallory = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [7; 16],
            call: [8; 16],
            generation: 9,
            epoch: 10,
            initiator: mallory.binding().peer,
            responder: bob.binding().peer,
        };

        // Mallory's offer is perfectly self-consistent and decodes cleanly.
        let (forged, _pending) = initiate(&mallory, bob.binding(), scope).unwrap();
        let wire = SignallingMessage::KeyOffer(forged).to_wire().unwrap();
        let decoded = match SignallingMessage::from_wire(&wire).unwrap() {
            SignallingMessage::KeyOffer(offer) => offer,
            _ => unreachable!(),
        };

        // Decoding pinned nothing: the caller's pin alone decides trust.
        assert!(answer(&bob, alice.binding(), scope, &decoded).is_err());
        assert!(answer(&bob, mallory.binding(), scope, &decoded).is_ok());

        // The same holds for SignedSdp verification.
        let signed = SignedSdp::sign(
            &mallory,
            scope,
            SdpRole::Offer,
            &sdp(0xAB),
            [0x22; 32],
            1_000,
            2_000,
        )
        .unwrap();
        let wire = SignallingMessage::SignedSdp(signed).to_wire().unwrap();
        let decoded = match SignallingMessage::from_wire(&wire).unwrap() {
            SignallingMessage::SignedSdp(message) => message,
            _ => unreachable!(),
        };
        let mut replay = ControlNonceRegistry::default();
        assert!(
            decoded
                .verify(
                    SdpRole::Offer,
                    scope,
                    alice.binding(),
                    [0x22; 32],
                    1_500,
                    &mut replay,
                )
                .is_err()
        );
        assert_eq!(replay.len(), 0);
        let mut other_scope = scope;
        other_scope.epoch += 1;
        assert!(
            decoded
                .verify(
                    SdpRole::Offer,
                    other_scope,
                    mallory.binding(),
                    [0x22; 32],
                    1_500,
                    &mut replay,
                )
                .is_err()
        );
        assert_eq!(replay.len(), 0);
        assert!(
            decoded
                .verify(
                    SdpRole::Offer,
                    scope,
                    mallory.binding(),
                    [0x22; 32],
                    1_500,
                    &mut replay,
                )
                .is_ok()
        );
        assert_eq!(replay.len(), 1);
    }
}
