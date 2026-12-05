//! Native-only per-peer E2EE for **complete encoded frames**, before RTP packetization.
//!
//! The caller MUST acquire and pin `PeerBinding` out of band with an authenticated
//! native invitation. A key advertised by an untrusted signalling server is not
//! a verified identity. This module does not perform room admission or signalling.
//! DTLS/SRTP is an independent transport layer; it does not replace this layer.
//! Each membership/epoch change requires a new authenticated handshake. A receiver
//! may only construct `AuthenticatedVideo` after the AEAD tag and scope pass.

use std::collections::BTreeMap;

use ring::{aead, agreement, digest, hkdf, rand::{SecureRandom, SystemRandom}, signature::{self, KeyPair}};
use zeroize::Zeroize;

use crate::contract::{AuthenticatedVideo, CallId, EncodedVideo, MediaError, MediaKey, MediaResult, PeerId, RoomId, Stamp, TrackKind, VideoFormat, MAX_ENCODED_BYTES};
use crate::transport::{EncodedAudio, MAX_ENCODED_AUDIO_BYTES};

const OFFER_TAG: &[u8] = b"native-media-offer-v1";
const ANSWER_TAG: &[u8] = b"native-media-answer-v1";
const FRAME_TAG: &[u8] = b"native-media-frame-v1";
const AUDIO_TAG: &[u8] = b"native-media-opus-v1";
const KDF_INFO: &[u8] = b"native-media-e2ee-v1:tx-rx";
const AUTH_TAG_SIZE: usize = 16;
/// Limit for one complete Annex-B access unit before per-peer E2EE.
/// The outer carrier is *not* a directly decodable H.264 picture.
pub const MAX_TUNNELED_AU_BYTES: usize = 1_572_864;
/// Maximum byte-stuffed carrier accepted from str0m before any allocation.
pub const MAX_TUNNELED_WIRE_BYTES: usize = 1_650_000;

fn crypto_err(_: ring::error::Unspecified) -> MediaError { MediaError::Unauthenticated }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionScope {
    pub room: RoomId,
    pub call: CallId,
    pub generation: u64,
    pub epoch: u64,
    pub initiator: PeerId,
    pub responder: PeerId,
}

impl SessionScope {
    pub fn valid(&self) -> bool {
        self.room != [0;16] && self.call != [0;16] && self.generation != 0 &&
        self.epoch != 0 && self.initiator != [0;32] && self.responder != [0;32] &&
        self.initiator != self.responder
    }

    fn transcript(&self, output: &mut Vec<u8>) {
        output.extend_from_slice(&self.room);
        output.extend_from_slice(&self.call);
        output.extend_from_slice(&self.generation.to_be_bytes());
        output.extend_from_slice(&self.epoch.to_be_bytes());
        output.extend_from_slice(&self.initiator);
        output.extend_from_slice(&self.responder);
    }

    fn includes(&self, key: &MediaKey) -> bool {
        key.room == self.room && key.call == self.call &&
        key.generation == self.generation && key.epoch == self.epoch &&
        (key.sender == self.initiator || key.sender == self.responder)
    }
}

/// Ed25519 long-term *public* identity binding. Must be pinned via a trusted channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerBinding {
    pub peer: PeerId,
    pub signing_public_key: [u8; 32],
}

impl PeerBinding {
    pub fn from_pinned_public_key(signing_public_key: [u8;32]) -> Self {
        let peer = digest::digest(&digest::SHA256, &signing_public_key);
        Self { peer: peer.as_ref().try_into().expect("SHA256 length"), signing_public_key }
    }

    pub fn verify(&self) -> bool {
        Self::from_pinned_public_key(self.signing_public_key).peer == self.peer
    }

    pub(crate) fn verify_signature(&self, transcript: &[u8], signature_bytes: &[u8;64]) -> MediaResult<()> {
        if !self.verify() { return Err(MediaError::Unauthenticated); }
        signature::UnparsedPublicKey::new(&signature::ED25519, self.signing_public_key)
            .verify(transcript, signature_bytes)
            .map_err(crypto_err)
    }
}

pub struct NativeIdentity { signing: signature::Ed25519KeyPair, binding: PeerBinding }

impl NativeIdentity {
    /// Ephemeral test/development identity. Deployment needs a protected persistent
    /// PKCS8 identity and independent peer trust bootstrap before inviting users.
    pub fn new_ephemeral() -> MediaResult<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(crypto_err)?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> MediaResult<Self> {
        let signing = signature::Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| MediaError::Unauthenticated)?;
        let public: [u8;32] = signing.public_key().as_ref().try_into()
            .map_err(|_| MediaError::Unauthenticated)?;
        Ok(Self { signing, binding: PeerBinding::from_pinned_public_key(public) })
    }

    pub fn binding(&self) -> PeerBinding { self.binding }

    /// Ed25519 signature for a separate canonical, domain-separated control
    /// transcript. Signalling owns the transcript and verification policy.
    pub(crate) fn sign_control(&self, transcript: &[u8]) -> [u8; 64] {
        self.signing.sign(transcript).as_ref().try_into().expect("Ed25519 signature length")
    }
}

#[derive(Clone, Debug)]
pub struct KeyOffer {
    pub scope: SessionScope,
    pub ephemeral_public: [u8; 32],
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

impl KeyOffer {
    fn signed_bytes(&self) -> Vec<u8> {
        let mut out = OFFER_TAG.to_vec();
        self.scope.transcript(&mut out);
        out.extend_from_slice(&self.ephemeral_public);
        out.extend_from_slice(&self.nonce);
        out
    }

    /// Bind this exact X25519 public key, scope, nonce and its Ed25519
    /// signature to a separately signed SDP offer.
    pub fn binding_digest(&self) -> [u8; 32] { signed_hash(self) }
}

#[derive(Clone, Debug)]
pub struct KeyAnswer {
    pub scope: SessionScope,
    pub ephemeral_public: [u8; 32],
    pub nonce: [u8; 16],
    pub offer_hash: [u8; 32],
    pub signature: [u8; 64],
}

impl KeyAnswer {
    fn signed_bytes(&self) -> Vec<u8> {
        let mut out = ANSWER_TAG.to_vec();
        self.scope.transcript(&mut out);
        out.extend_from_slice(&self.ephemeral_public);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.offer_hash);
        out
    }

    /// Bind the responder's exact ephemeral public key and signed transcript
    /// to an SDP answer to prevent signalling/handshake mix-and-match.
    pub fn binding_digest(&self) -> [u8; 32] {
        let mut data = self.signed_bytes();
        data.extend_from_slice(&self.signature);
        digest::digest(&digest::SHA256, &data).as_ref().try_into().expect("SHA256 length")
    }
}

fn signed_hash(offer: &KeyOffer) -> [u8;32] {
    let mut signed = offer.signed_bytes();
    signed.extend_from_slice(&offer.signature);
    digest::digest(&digest::SHA256, &signed).as_ref().try_into().expect("SHA256 length")
}

pub struct PendingInitiator {
    offer: KeyOffer,
    ephemeral: agreement::EphemeralPrivateKey,
    expected_remote: PeerBinding,
}

fn new_ephemeral() -> MediaResult<(agreement::EphemeralPrivateKey, [u8;32], [u8;16])> {
    let rng = SystemRandom::new();
    let private = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(crypto_err)?;
    let public = private.compute_public_key().map_err(crypto_err)?;
    let public = public.as_ref().try_into().map_err(|_| MediaError::Unauthenticated)?;
    let mut nonce = [0;16];
    rng.fill(&mut nonce).map_err(crypto_err)?;
    Ok((private, public, nonce))
}

pub fn initiate(
    identity: &NativeIdentity,
    trusted_remote: PeerBinding,
    scope: SessionScope,
) -> MediaResult<(KeyOffer, PendingInitiator)> {
    if !scope.valid() || !trusted_remote.verify() ||
        scope.initiator != identity.binding.peer || scope.responder != trusted_remote.peer {
        return Err(MediaError::Unauthenticated);
    }
    let (ephemeral, ephemeral_public, nonce) = new_ephemeral()?;
    let mut offer = KeyOffer { scope, ephemeral_public, nonce, signature: [0;64] };
    let bytes = offer.signed_bytes();
    offer.signature.copy_from_slice(identity.signing.sign(&bytes).as_ref());
    Ok((offer.clone(), PendingInitiator { offer, ephemeral, expected_remote: trusted_remote }))
}

pub fn answer(
    identity: &NativeIdentity,
    trusted_remote: PeerBinding,
    expected_scope: SessionScope,
    offer: &KeyOffer,
) -> MediaResult<(KeyAnswer, FrameCrypto)> {
    if !expected_scope.valid() || expected_scope != offer.scope ||
        !trusted_remote.verify() || trusted_remote.peer != expected_scope.initiator ||
        identity.binding.peer != expected_scope.responder {
        return Err(MediaError::Unauthenticated);
    }
    trusted_remote.verify_signature(&offer.signed_bytes(), &offer.signature)?;
    let (private, ephemeral_public, nonce) = new_ephemeral()?;
    let mut reply = KeyAnswer {
        scope: expected_scope, ephemeral_public, nonce,
        offer_hash: signed_hash(offer), signature: [0;64],
    };
    let bytes = reply.signed_bytes();
    reply.signature.copy_from_slice(identity.signing.sign(&bytes).as_ref());
    let keys = derive_keys(private, &offer.ephemeral_public, offer, &reply, false)?;
    Ok((reply, keys))
}

impl PendingInitiator {
    pub fn finish(self, reply: &KeyAnswer) -> MediaResult<FrameCrypto> {
        if reply.scope != self.offer.scope || reply.offer_hash != signed_hash(&self.offer) {
            return Err(MediaError::Unauthenticated);
        }
        self.expected_remote.verify_signature(&reply.signed_bytes(), &reply.signature)?;
        derive_keys(self.ephemeral, &reply.ephemeral_public, &self.offer, reply, true)
    }
}

struct OutputLength(usize);
impl hkdf::KeyType for OutputLength { fn len(&self) -> usize { self.0 } }

fn derive_keys(
    private: agreement::EphemeralPrivateKey,
    remote_public: &[u8;32],
    offer: &KeyOffer,
    answer: &KeyAnswer,
    initiator: bool,
) -> MediaResult<FrameCrypto> {
    let unparsed = agreement::UnparsedPublicKey::new(&agreement::X25519, remote_public);
    let mut shared = agreement::agree_ephemeral(private, &unparsed, |bytes| bytes.to_vec())
        .map_err(crypto_err)?;
    let mut transcript = offer.signed_bytes();
    transcript.extend_from_slice(&offer.signature);
    transcript.extend_from_slice(&answer.signed_bytes());
    transcript.extend_from_slice(&answer.signature);
    let transcript_hash = digest::digest(&digest::SHA256, &transcript);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, transcript_hash.as_ref());
    let prk = salt.extract(&shared);
    shared.zeroize();
    let info = [KDF_INFO, transcript_hash.as_ref()];
    let mut material = [0u8;64];
    prk.expand(&info, OutputLength(64)).map_err(crypto_err)?
        .fill(&mut material).map_err(crypto_err)?;
    let (send_key, receive_key) = if initiator {
        (&material[..32], &material[32..])
    } else {
        (&material[32..], &material[..32])
    };
    let send_key = aead::UnboundKey::new(&aead::AES_256_GCM, send_key).map_err(crypto_err)?;
    let receive_key = aead::UnboundKey::new(&aead::AES_256_GCM, receive_key).map_err(crypto_err)?;
    material.zeroize();
    Ok(FrameCrypto {
        scope: offer.scope,
        local_peer: if initiator { offer.scope.initiator } else { offer.scope.responder },
        remote_peer: if initiator { offer.scope.responder } else { offer.scope.initiator },
        keys: Some((aead::LessSafeKey::new(send_key), aead::LessSafeKey::new(receive_key))),
        sent: BTreeMap::new(), received: BTreeMap::new(),
    })
}

/// Frame metadata is transmitted in the clear, but cryptographically bound to
/// the sealed H.264 payload. No caller can change room/epoch/sender/PTS.
#[derive(Clone, Debug)]
pub struct SealedVideo {
    pub key: MediaKey,
    pub stamp: Stamp,
    pub format: VideoFormat,
    pub keyframe: bool,
    pub ciphertext: Vec<u8>,
}

impl SealedVideo {
    /// Encode a complete encrypted Annex-B access unit into one synthetic
    /// H.264 NALU for the str0m 0.24.1 packetizer. The packetizer scans for
    /// Annex-B start codes *inside* its input: the escaping below is mandatory
    /// to avoid accidental extra NALUs in a ciphertext.
    ///
    /// This is a private Native-to-Native tunnel, NOT standards-compliant
    /// decodable H.264 and NOT SFrame. Only the Native E2EE receiver may
    /// unwrap it; never feed it directly to a video decoder.
    pub fn to_rtp_carrier(&self) -> MediaResult<EncodedVideo> {
        if self.ciphertext.len() > MAX_TUNNELED_AU_BYTES + AUTH_TAG_SIZE {
            return Err(MediaError::Budget);
        }
        let serialized = self.to_wire()?;
        let mut output = Vec::new();
        output.try_reserve_exact(serialized.len().min(MAX_TUNNELED_WIRE_BYTES) + 5)
            .map_err(|_| MediaError::Budget)?;
        output.extend_from_slice(&[0, 0, 0, 1, if self.keyframe { 0x65 } else { 0x41 }]);
        rbsp_to_ebsp_append(&serialized, &mut output)?;
        let carrier = EncodedVideo {
            key: self.key, stamp: self.stamp, format: self.format,
            keyframe: self.keyframe, data: output,
        };
        carrier.validate()?;
        Ok(carrier)
    }

    /// Reconstruct the complete sealed frame from a depacketized one-NALU
    /// str0m H.264 access unit. Structural values remain UNTRUSTED until
    /// `FrameCrypto::open` verifies the tag and commits anti-replay.
    pub fn from_rtp_carrier(data: &[u8]) -> MediaResult<Self> {
        if data.len() > MAX_TUNNELED_WIRE_BYTES {
            return Err(MediaError::Budget);
        }
        let prefix = if data.starts_with(&[0, 0, 0, 1]) {
            4
        } else if data.starts_with(&[0, 0, 1]) {
            3
        } else {
            return Err(MediaError::InvalidFrame);
        };
        let outer = *data.get(prefix).ok_or(MediaError::InvalidFrame)?;
        if outer != 0x41 && outer != 0x65 {
            return Err(MediaError::InvalidFrame);
        }
        let mut raw = Vec::new();
        raw.try_reserve_exact(data.len().saturating_sub(prefix + 1))
            .map_err(|_| MediaError::Budget)?;
        ebsp_to_rbsp_append(&data[prefix + 1..], &mut raw)?;
        let sealed = Self::from_wire(&raw)?;
        if sealed.ciphertext.len() > MAX_TUNNELED_AU_BYTES + AUTH_TAG_SIZE {
            return Err(MediaError::Budget);
        }
        if sealed.keyframe != (outer == 0x65) {
            return Err(MediaError::Unauthenticated);
        }
        Ok(sealed)
    }

    /// Internal versioned AEAD envelope, before H.264 emulation-prevention
    /// escaping. RTP users must call `to_rtp_carrier` instead. Never feed this
    /// envelope directly to a video decoder or to str0m's H.264 packetizer.
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        if !self.key.valid() || self.format.pixels().is_err() ||
            self.ciphertext.len() < AUTH_TAG_SIZE + 1 ||
            self.ciphertext.len() > MAX_ENCODED_BYTES + AUTH_TAG_SIZE {
            return Err(MediaError::InvalidFrame);
        }
        let mut output = metadata(self)?;
        output.extend_from_slice(&self.ciphertext);
        Ok(output)
    }

    pub fn from_wire(input: &[u8]) -> MediaResult<Self> {
        // Never copy or allocate an unbounded network-provided length.
        if input.len() > FRAME_TAG.len() + 128 + MAX_ENCODED_BYTES + AUTH_TAG_SIZE {
            return Err(MediaError::Budget);
        }
        let mut at = 0usize;
        if take(input, &mut at, FRAME_TAG.len())? != FRAME_TAG {
            return Err(MediaError::InvalidFrame);
        }
        let room = take_array::<16>(input, &mut at)?;
        let call = take_array::<16>(input, &mut at)?;
        let generation = u64::from_be_bytes(take_array(input, &mut at)?);
        let sender = take_array::<32>(input, &mut at)?;
        let epoch = u64::from_be_bytes(take_array(input, &mut at)?);
        let track = match u32::from_be_bytes(take_array(input, &mut at)?) {
            1 => TrackKind::ScreenVideo,
            2 => TrackKind::CameraVideo,
            _ => return Err(MediaError::InvalidFrame),
        };
        let sequence = u64::from_be_bytes(take_array(input, &mut at)?);
        let pts_us = u64::from_be_bytes(take_array(input, &mut at)?);
        let duration_us = u32::from_be_bytes(take_array(input, &mut at)?);
        let width = u32::from_be_bytes(take_array(input, &mut at)?);
        let height = u32::from_be_bytes(take_array(input, &mut at)?);
        let keyframe = match take(input, &mut at, 1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(MediaError::InvalidFrame),
        };
        let rest = input.get(at..).ok_or(MediaError::InvalidFrame)?;
        if rest.len() < AUTH_TAG_SIZE + 1 || rest.len() > MAX_ENCODED_BYTES + AUTH_TAG_SIZE {
            return Err(MediaError::InvalidFrame);
        }
        let key = MediaKey { room, call, generation, sender, epoch, track };
        let format = VideoFormat { width, height };
        if !key.valid() || format.pixels().is_err() { return Err(MediaError::InvalidFrame); }
        Ok(Self { key, stamp: Stamp { sequence, pts_us, duration_us }, format, keyframe,
            ciphertext: rest.to_vec() })
    }
}

/// Encode opaque encrypted bytes inside a *single* Annex-B NALU body.
/// As required by H.264 Annex B framing, every `00 00 {00,01,02,03}`
/// sequence is escaped with a `03` after the two zeros. Insertion happens
/// AFTER AEAD encryption, never to the plaintext before authentication.
fn rbsp_to_ebsp_append(input: &[u8], out: &mut Vec<u8>) -> MediaResult<()> {
    let mut zero_run = 0usize;
    for &byte in input {
        if zero_run >= 2 && byte <= 3 {
            if out.len() >= MAX_TUNNELED_WIRE_BYTES { return Err(MediaError::Budget); }
            out.push(3);
            zero_run = 0;
        }
        if out.len() >= MAX_TUNNELED_WIRE_BYTES { return Err(MediaError::Budget); }
        out.push(byte);
        zero_run = if byte == 0 { (zero_run + 1).min(2) } else { 0 };
    }
    Ok(())
}

/// Undo only canonical emulation-prevention escapes; reject embedded start
/// codes and invalid/truncated `00 00 03 xx` sequences before AEAD.
fn ebsp_to_rbsp_append(input: &[u8], out: &mut Vec<u8>) -> MediaResult<()> {
    let mut zero_run = 0usize;
    let mut index = 0usize;
    while index < input.len() {
        let byte = input[index];
        if zero_run >= 2 {
            if byte == 3 {
                let next = *input.get(index + 1).ok_or(MediaError::InvalidFrame)?;
                if next > 3 { return Err(MediaError::InvalidFrame); }
                zero_run = 0;
                index += 1;
                continue;
            }
            if byte <= 2 { return Err(MediaError::InvalidFrame); }
        }
        if out.len() >= MAX_TUNNELED_WIRE_BYTES { return Err(MediaError::Budget); }
        out.push(byte);
        zero_run = if byte == 0 { (zero_run + 1).min(2) } else { 0 };
        index += 1;
    }
    Ok(())
}

fn take<'a>(bytes: &'a [u8], position: &mut usize, count: usize) -> MediaResult<&'a [u8]> {
    let end = position.checked_add(count).ok_or(MediaError::InvalidFrame)?;
    let slice = bytes.get(*position..end).ok_or(MediaError::InvalidFrame)?;
    *position = end;
    Ok(slice)
}

fn take_array<const N: usize>(bytes: &[u8], position: &mut usize) -> MediaResult<[u8; N]> {
    take(bytes, position, N)?.try_into().map_err(|_| MediaError::InvalidFrame)
}

fn track_code(track: TrackKind) -> MediaResult<u32> {
    match track {
        TrackKind::ScreenVideo => Ok(1),
        TrackKind::CameraVideo => Ok(2),
        TrackKind::Microphone => Ok(3),
        TrackKind::SystemAudio => Ok(4),
    }
}

/// Verified Opus bytes: only FrameCrypto::open_audio_wire may construct this.
/// Do not pass unverified transport media directly to the Opus decoder.
#[derive(Debug)]
pub struct VerifiedOpus {
    packet: EncodedAudio,
}

impl VerifiedOpus {
    pub fn packet(&self) -> &EncodedAudio { &self.packet }
}

#[derive(Clone, Debug)]
pub struct SealedAudio {
    pub key: MediaKey,
    pub stamp: Stamp,
    pub channels: u8,
    pub ciphertext: Vec<u8>,
}

impl SealedAudio {
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        if !matches!(self.key.track, TrackKind::Microphone | TrackKind::SystemAudio)
            || !self.key.valid() || !(1..=2).contains(&self.channels)
            || self.stamp.duration_us != 20_000
            || self.ciphertext.len() < AUTH_TAG_SIZE + 1
        {
            return Err(MediaError::InvalidFrame);
        }
        let mut result = audio_metadata(self)?;
        if result.len().saturating_add(self.ciphertext.len()) > MAX_ENCODED_AUDIO_BYTES {
            return Err(MediaError::Budget);
        }
        result.extend_from_slice(&self.ciphertext);
        Ok(result)
    }

    pub fn from_wire(wire: &[u8]) -> MediaResult<Self> {
        if wire.len() > MAX_ENCODED_AUDIO_BYTES { return Err(MediaError::Budget); }
        let mut at = 0usize;
        if take(wire, &mut at, AUDIO_TAG.len())? != AUDIO_TAG {
            return Err(MediaError::InvalidFrame);
        }
        let key = MediaKey {
            room: take_array::<16>(wire, &mut at)?,
            call: take_array::<16>(wire, &mut at)?,
            generation: u64::from_be_bytes(take_array(wire, &mut at)?),
            sender: take_array::<32>(wire, &mut at)?,
            epoch: u64::from_be_bytes(take_array(wire, &mut at)?),
            track: match u32::from_be_bytes(take_array(wire, &mut at)?) {
                3 => TrackKind::Microphone,
                4 => TrackKind::SystemAudio,
                _ => return Err(MediaError::InvalidFrame),
            },
        };
        let stamp = Stamp {
            sequence: u64::from_be_bytes(take_array(wire, &mut at)?),
            pts_us: u64::from_be_bytes(take_array(wire, &mut at)?),
            duration_us: u32::from_be_bytes(take_array(wire, &mut at)?),
        };
        let channels = take(wire, &mut at, 1)?[0];
        let rest = wire.get(at..).ok_or(MediaError::InvalidFrame)?;
        if !key.valid() || stamp.duration_us != 20_000
            || !(1..=2).contains(&channels)
            || rest.len() < AUTH_TAG_SIZE + 1
        {
            return Err(MediaError::InvalidFrame);
        }
        Ok(Self { key, stamp, channels, ciphertext: rest.to_vec() })
    }
}

fn audio_metadata(frame: &SealedAudio) -> MediaResult<Vec<u8>> {
    if !matches!(frame.key.track, TrackKind::Microphone | TrackKind::SystemAudio) {
        return Err(MediaError::InvalidFrame);
    }
    let mut out = AUDIO_TAG.to_vec();
    out.extend_from_slice(&frame.key.room);
    out.extend_from_slice(&frame.key.call);
    out.extend_from_slice(&frame.key.generation.to_be_bytes());
    out.extend_from_slice(&frame.key.sender);
    out.extend_from_slice(&frame.key.epoch.to_be_bytes());
    out.extend_from_slice(&track_code(frame.key.track)?.to_be_bytes());
    out.extend_from_slice(&frame.stamp.sequence.to_be_bytes());
    out.extend_from_slice(&frame.stamp.pts_us.to_be_bytes());
    out.extend_from_slice(&frame.stamp.duration_us.to_be_bytes());
    out.push(frame.channels);
    Ok(out)
}

fn audio_nonce(frame: &SealedAudio) -> MediaResult<aead::Nonce> {
    let mut nonce = [0u8;12];
    nonce[..4].copy_from_slice(&track_code(frame.key.track)?.to_be_bytes());
    nonce[4..].copy_from_slice(&frame.stamp.sequence.to_be_bytes());
    Ok(aead::Nonce::assume_unique_for_key(nonce))
}

fn metadata(frame: &SealedVideo) -> MediaResult<Vec<u8>> {
    let kind = track_code(frame.key.track)?;
    let mut bytes = FRAME_TAG.to_vec();
    bytes.extend_from_slice(&frame.key.room);
    bytes.extend_from_slice(&frame.key.call);
    bytes.extend_from_slice(&frame.key.generation.to_be_bytes());
    bytes.extend_from_slice(&frame.key.sender);
    bytes.extend_from_slice(&frame.key.epoch.to_be_bytes());
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&frame.stamp.sequence.to_be_bytes());
    bytes.extend_from_slice(&frame.stamp.pts_us.to_be_bytes());
    bytes.extend_from_slice(&frame.stamp.duration_us.to_be_bytes());
    bytes.extend_from_slice(&frame.format.width.to_be_bytes());
    bytes.extend_from_slice(&frame.format.height.to_be_bytes());
    bytes.push(u8::from(frame.keyframe));
    Ok(bytes)
}

fn frame_nonce(frame: &SealedVideo) -> MediaResult<aead::Nonce> {
    let mut nonce = [0u8;12];
    nonce[..4].copy_from_slice(&track_code(frame.key.track)?.to_be_bytes());
    nonce[4..].copy_from_slice(&frame.stamp.sequence.to_be_bytes());
    Ok(aead::Nonce::assume_unique_for_key(nonce))
}

#[derive(Clone, Copy, Debug, Default)]
struct ReplayWindow { highest: Option<u64>, seen: u128 }

impl ReplayWindow {
    fn can_accept(&self, sequence: u64) -> bool {
        match self.highest {
            None => true,
            Some(high) if sequence > high => true,
            Some(high) if high - sequence < 128 => (self.seen & (1u128 << (high-sequence))) == 0,
            _ => false,
        }
    }

    fn record(&mut self, sequence: u64) {
        self.seen = match self.highest {
            None => 1,
            Some(high) if sequence > high && sequence - high >= 128 => 1,
            Some(high) if sequence > high => (self.seen << (sequence-high)) | 1,
            Some(high) => self.seen | (1u128 << (high-sequence)),
        };
        self.highest = Some(self.highest.map_or(sequence, |high| high.max(sequence)));
    }
}

/// Session keys live only for this specific room/call/member pair and epoch.
/// One `FrameCrypto` is required for each peer. Caller tears down on removal.
pub struct FrameCrypto {
    scope: SessionScope,
    local_peer: PeerId,
    remote_peer: PeerId,
    keys: Option<(aead::LessSafeKey, aead::LessSafeKey)>,
    sent: BTreeMap<TrackKind,u64>,
    received: BTreeMap<TrackKind,ReplayWindow>,
}

impl FrameCrypto {
    pub fn scope(&self) -> SessionScope { self.scope }
    pub fn active(&self) -> bool { self.keys.is_some() }

    /// One bounded Native E2EE carrier ready to feed to str0m's H.264 writer.
    pub fn seal_for_rtp(&mut self, frame: &EncodedVideo) -> MediaResult<EncodedVideo> {
        if frame.data.len() > MAX_TUNNELED_AU_BYTES {
            return Err(MediaError::Budget);
        }
        // Check plaintext capacity before consuming a sequence number. An
        // exceptionally zero-rich encrypted envelope may still hit the wire
        // cap; that failure consumes its sequence, which must not be reused.
        self.seal(frame)?.to_rtp_carrier()
    }

    /// Open after str0m FU-A reassembly; no unverified frame is admitted to
    /// the decoder and auth failures do not advance the replay window.
    pub fn open_from_rtp(&mut self, data: &[u8]) -> MediaResult<AuthenticatedVideo> {
        let sealed = SealedVideo::from_rtp_carrier(data)?;
        self.open(&sealed)
    }

    /// Encrypt one real Opus packet before str0m RTP/SRTP. The opaque
    /// application AEAD envelope is carried as the complete Opus RTP payload.
    /// Only Native peers with the matching signed E2EE session can open it.
    pub fn seal_audio(&mut self, frame: &EncodedAudio) -> MediaResult<EncodedAudio> {
        frame.validate()?;
        if !self.scope.includes(&frame.key) || frame.key.sender != self.local_peer {
            return Err(MediaError::Unauthenticated);
        }
        if self.sent.get(&frame.key.track).is_some_and(|last| *last >= frame.stamp.sequence) {
            return Err(MediaError::Replay);
        }
        let keys = self.keys.as_ref().ok_or(MediaError::Disconnected)?;
        let mut sealed = SealedAudio {
            key: frame.key, stamp: frame.stamp, channels: frame.channels,
            ciphertext: frame.data.clone(),
        };
        let aad = audio_metadata(&sealed)?;
        if aad.len().saturating_add(sealed.ciphertext.len()).saturating_add(AUTH_TAG_SIZE)
            > MAX_ENCODED_AUDIO_BYTES
        {
            return Err(MediaError::Budget);
        }
        keys.0.seal_in_place_append_tag(
            audio_nonce(&sealed)?, aead::Aad::from(aad), &mut sealed.ciphertext,
        ).map_err(crypto_err)?;
        self.sent.insert(frame.key.track, frame.stamp.sequence);
        let encrypted = EncodedAudio {
            key: frame.key, stamp: frame.stamp, channels: frame.channels,
            data: sealed.to_wire()?,
        };
        encrypted.validate()?;
        Ok(encrypted)
    }

    /// Unwrap and authenticate an opaque incoming Opus RTP payload. The
    /// replay window is committed ONLY after AES-GCM succeeds.
    pub fn open_audio_wire(&mut self, wire: &[u8]) -> MediaResult<VerifiedOpus> {
        let sealed = SealedAudio::from_wire(wire)?;
        if !self.scope.includes(&sealed.key) || sealed.key.sender != self.remote_peer {
            return Err(MediaError::Unauthenticated);
        }
        if !self.received.entry(sealed.key.track).or_default().can_accept(sealed.stamp.sequence) {
            return Err(MediaError::Replay);
        }
        let keys = self.keys.as_ref().ok_or(MediaError::Disconnected)?;
        let nonce = audio_nonce(&sealed)?;
        let aad = audio_metadata(&sealed)?;
        let mut ciphertext = sealed.ciphertext;
        let auth = keys.1.open_in_place(
            nonce, aead::Aad::from(aad),
            &mut ciphertext,
        ).map_err(crypto_err)?;
        let packet = EncodedAudio {
            key: sealed.key, stamp: sealed.stamp, channels: sealed.channels,
            data: auth.to_vec(),
        };
        ciphertext.zeroize();
        packet.validate()?;
        self.received.entry(packet.key.track).or_default().record(packet.stamp.sequence);
        Ok(VerifiedOpus { packet })
    }

    pub fn seal(&mut self, frame: &EncodedVideo) -> MediaResult<SealedVideo> {
        frame.validate()?;
        if !self.scope.includes(&frame.key) || frame.key.sender != self.local_peer {
            return Err(MediaError::Unauthenticated);
        }
        let last = self.sent.get(&frame.key.track).copied();
        if last.is_some_and(|sequence| sequence >= frame.stamp.sequence) {
            return Err(MediaError::Replay);
        }
        let keys = self.keys.as_ref().ok_or(MediaError::Disconnected)?;
        let mut sealed = SealedVideo {
            key: frame.key, stamp: frame.stamp, format: frame.format,
            keyframe: frame.keyframe, ciphertext: frame.data.clone(),
        };
        let aad = metadata(&sealed)?;
        keys.0.seal_in_place_append_tag(frame_nonce(&sealed)?, aead::Aad::from(aad), &mut sealed.ciphertext)
            .map_err(crypto_err)?;
        self.sent.insert(frame.key.track, frame.stamp.sequence);
        Ok(sealed)
    }

    /// AuthenticatedVideo is inaccessible to network callers until signature,
    /// key agreement, session fields and this AEAD check have all succeeded.
    pub fn open(&mut self, sealed: &SealedVideo) -> MediaResult<AuthenticatedVideo> {
        if !self.scope.includes(&sealed.key) || sealed.key.sender != self.remote_peer ||
            !sealed.key.valid() || sealed.format.pixels().is_err() ||
            sealed.ciphertext.len() < AUTH_TAG_SIZE + 1 ||
            sealed.ciphertext.len() > MAX_ENCODED_BYTES + AUTH_TAG_SIZE {
            return Err(MediaError::Unauthenticated);
        }
        if !self.received.entry(sealed.key.track).or_default().can_accept(sealed.stamp.sequence) {
            return Err(MediaError::Replay);
        }
        let keys = self.keys.as_ref().ok_or(MediaError::Disconnected)?;
        let aad = metadata(sealed)?;
        let mut bytes = sealed.ciphertext.clone();
        let plaintext = keys.1.open_in_place(frame_nonce(sealed)?, aead::Aad::from(aad), &mut bytes)
            .map_err(crypto_err)?;
        let frame = EncodedVideo {
            key: sealed.key, stamp: sealed.stamp, format: sealed.format,
            keyframe: sealed.keyframe, data: plaintext.to_vec(),
        };
        bytes.zeroize();
        frame.validate()?;
        self.received.entry(frame.key.track).or_default().record(frame.stamp.sequence);
        Ok(AuthenticatedVideo::from_verified_crypto(frame))
    }

    pub fn stop(&mut self) {
        self.keys.take();
        self.sent.clear();
        self.received.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (FrameCrypto, FrameCrypto, SessionScope) {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope { room:[11;16], call:[12;16], generation:3, epoch:5,
            initiator:alice.binding().peer, responder:bob.binding().peer };
        let (offer, pending) = initiate(&alice,bob.binding(),scope).unwrap();
        let (reply, receiver) = answer(&bob,alice.binding(),scope,&offer).unwrap();
        (pending.finish(&reply).unwrap(),receiver,scope)
    }

    fn sample(scope:SessionScope, sender:PeerId, sequence:u64) -> EncodedVideo {
        EncodedVideo { key: MediaKey { room:scope.room, call:scope.call,
            generation:scope.generation, sender, epoch:scope.epoch,
            track:TrackKind::ScreenVideo }, stamp:Stamp { sequence, pts_us:sequence*33_333,
            duration_us:33_333 }, format:VideoFormat {width:320,height:240},
            keyframe:sequence==0, data:vec![0,0,0,1,0x65,1,2,3,4] }
    }

    #[test]
    fn signed_handshake_and_authenticated_frames_bidirectional() {
        let (mut alice,mut bob,scope)=setup();
        let f=sample(scope,scope.initiator,0);
        let wire=alice.seal(&f).unwrap();
        assert_ne!(wire.ciphertext,f.data);
        let encoded=wire.to_wire().unwrap();
        let decoded=SealedVideo::from_wire(&encoded).unwrap();
        assert_eq!(decoded.to_wire().unwrap(),encoded);
        assert_eq!(bob.open(&decoded).unwrap().frame().data,f.data);
        assert!(matches!(bob.open(&wire),Err(MediaError::Replay)));
        let f2=sample(scope,scope.responder,1);
        assert_eq!(alice.open(&bob.seal(&f2).unwrap()).unwrap().frame().data,f2.data);
    }

    #[test]
    fn emulation_prevention_is_lossless_and_never_creates_an_extra_nalu() {
        let rbsp = [
            0, 0, 0, 1, 0, 0, 1, 2, 0, 0, 2, 3, 0, 0, 3, 3, 0, 0, 4,
            0, 0, 0, 0, 0, 3, 0, 0, 1, 0, 7,
        ];
        let mut escaped = vec![0, 0, 0, 1, 0x65];
        rbsp_to_ebsp_append(&rbsp, &mut escaped).unwrap();
        assert!(!escaped[5..].windows(3).any(|w| w == [0, 0, 1]));
        assert!(!escaped[5..].windows(4).any(|w| w == [0, 0, 0, 1]));
        let mut unescaped = Vec::new();
        ebsp_to_rbsp_append(&escaped[5..], &mut unescaped).unwrap();
        assert_eq!(unescaped, rbsp);
        assert_eq!(
            ebsp_to_rbsp_append(&[0, 0, 3], &mut Vec::new()),
            Err(MediaError::InvalidFrame)
        );
        assert_eq!(
            ebsp_to_rbsp_append(&[0, 0, 3, 4], &mut Vec::new()),
            Err(MediaError::InvalidFrame)
        );
        assert_eq!(
            ebsp_to_rbsp_append(&[0, 0, 1], &mut Vec::new()),
            Err(MediaError::InvalidFrame)
        );
    }

    #[test]
    fn native_rtp_envelope_verifies_aead_scope_outer_nal_and_replay() {
        let (mut alice, mut bob, scope) = setup();
        let mut frame = sample(scope, scope.initiator, 0);
        frame.data.extend_from_slice(&[0, 0, 0, 1, 0x41, 0, 0, 2, 0, 0, 3]);
        let carrier = alice.seal_for_rtp(&frame).unwrap();
        assert!(carrier.data.starts_with(&[0, 0, 0, 1, 0x65]));
        assert!(!carrier.data[5..].windows(3).any(|w| w == [0, 0, 1]));
        let unsealed = SealedVideo::from_rtp_carrier(&carrier.data).unwrap();
        assert_eq!(unsealed.key, frame.key);
        let mut tampered = carrier.data.clone();
        let at = tampered.len() - 5;
        tampered[at] ^= 0x40;
        assert!(bob.open_from_rtp(&tampered).is_err());
        let mut swapped_outer = carrier.data.clone();
        swapped_outer[4] = 0x41;
        assert!(bob.open_from_rtp(&swapped_outer).is_err());
        assert_eq!(bob.open_from_rtp(&carrier.data).unwrap().frame().data, frame.data);
        assert_eq!(bob.open_from_rtp(&carrier.data).unwrap_err(), MediaError::Replay);

        let mut too_large = carrier.data;
        too_large.resize(MAX_TUNNELED_WIRE_BYTES + 1, 0);
        assert_eq!(SealedVideo::from_rtp_carrier(&too_large).unwrap_err(), MediaError::Budget);
    }

    #[test]
    fn tamper_stale_scope_bad_signer_and_replay_window() {
        let (mut alice,mut bob,scope)=setup();
        let f=sample(scope,scope.initiator,7);
        let sealed=alice.seal(&f).unwrap();
        let mut broken=sealed.clone();
        broken.ciphertext[0]^=0x01;
        assert!(matches!(bob.open(&broken),Err(MediaError::Unauthenticated)));
        broken=sealed.clone();
        broken.stamp.pts_us+=1;
        assert!(matches!(bob.open(&broken),Err(MediaError::Unauthenticated)));
        broken=sealed.clone();
        broken.key.epoch+=1;
        assert!(matches!(bob.open(&broken),Err(MediaError::Unauthenticated)));
        assert_eq!(bob.open(&sealed).unwrap().frame().data,f.data);
        assert!(matches!(alice.seal(&f),Err(MediaError::Replay)));
        for sequence in 8..80 { let w=alice.seal(&sample(scope,scope.initiator,sequence)).unwrap(); bob.open(&w).unwrap(); }
        assert!(matches!(bob.open(&sealed),Err(MediaError::Replay)));
        bob.stop();
        assert!(!bob.active());
        assert!(matches!(bob.open(&alice.seal(&sample(scope,scope.initiator,80)).unwrap()), Err(MediaError::Disconnected)));
    }

    #[test]
    fn offer_and_answer_do_not_cross_peer_or_call() {
        let alice=NativeIdentity::new_ephemeral().unwrap();
        let bob=NativeIdentity::new_ephemeral().unwrap();
        let mallory=NativeIdentity::new_ephemeral().unwrap();
        let scope=SessionScope {room:[1;16],call:[2;16],generation:1,epoch:1,
            initiator:alice.binding().peer,responder:bob.binding().peer};
        let (offer,pending)=initiate(&alice,bob.binding(),scope).unwrap();
        assert!(matches!(answer(&bob,mallory.binding(),scope,&offer),Err(MediaError::Unauthenticated)));
        let mut wrong_scope=scope; wrong_scope.epoch=2;
        assert!(matches!(answer(&bob,alice.binding(),wrong_scope,&offer),Err(MediaError::Unauthenticated)));
        let (mut reply,_) = answer(&bob,alice.binding(),scope,&offer).unwrap();
        reply.signature[0]^=0xff;
        assert!(matches!(pending.finish(&reply),Err(MediaError::Unauthenticated)));
    }

    #[test]
    fn wire_parser_rejects_truncation_trailing_garbage_and_invalid_fields() {
        let (mut alice,_,scope)=setup();
        let wire=alice.seal(&sample(scope,scope.initiator,0)).unwrap().to_wire().unwrap();
        for size in 0..wire.len() {
            // A truncated ciphertext with >=17 bytes is syntactically well-
            // formed but will be rejected cryptographically, not by the parser.
            if size < wire.len()-AUTH_TAG_SIZE-1 {
                assert!(SealedVideo::from_wire(&wire[..size]).is_err());
            }
        }
        let mut tampered=wire.clone();
        tampered[0]^=1;
        assert!(SealedVideo::from_wire(&tampered).is_err());
        let mut enormous=wire;
        enormous.resize(FRAME_TAG.len()+129+MAX_ENCODED_BYTES+AUTH_TAG_SIZE,0);
        assert!(matches!(SealedVideo::from_wire(&enormous),Err(MediaError::Budget)));
    }
}
