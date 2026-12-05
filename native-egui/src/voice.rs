//! Independent, loopback-only voice research implementation. No Discord account access.
//!
//! Public contract: https://docs.discord.com/developers/topics/voice-connections
//! (checked 2026-10-14), RFC 3550 sections 5.1/5.3.1, RFC 5285 section 4.
//! Discord RTP Size leaves ONLY the 12-byte base, CSRC list and optional four-byte
//! extension preamble clear. Those exact wire bytes are transport AEAD AAD;
//! extension CONTENTS are ciphertext, authenticated by AEAD, never plaintext AAD.
//! After authentication, encrypted extension contents and RFC RTP padding are
//! stripped before the resulting media frame is passed to DAVE (or legacy Opus).
//! Implementation policies: <=256 extension bytes, one receive SSRC per cipher,
//! stereo 48 kHz Opus. Nonce expansion retains four big-endian suffix bytes then
//! twenty zeros; public docs do not fully specify expansion/byte order. Independent
//! local fixtures validate this convention, not official server compatibility.
//! This legacy loopback transport does not negotiate DAVE; the separate DAVE/session
//! modules own E2EE. Live account/voice/hardware compatibility remains unverified.
//! No proprietary source or official runtime capture is used here.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
        Arc,
    },
    time::Duration,
};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::{sleep_until, timeout, Instant},
};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{protocol::WebSocketConfig, Message},
    WebSocketStream,
};

pub const VOICE_MODE: &str = "aead_xchacha20_poly1305_rtpsize";
pub const LIVE_VOICE_SUPPORTED: bool = false;
pub const LIVE_VOICE_UNSUPPORTED_REASON: &str =
    "legacy loopback transport does not negotiate DAVE; live voice compatibility is unverified";
pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: usize = 2;
pub const FRAME_SAMPLES: usize = 960; // 20 ms, per channel; RTP timestamps count these.
pub const PCM_FRAME_LEN: usize = FRAME_SAMPLES * CHANNELS;
/// Opus packet duration can be up to 120 ms; transmit/callback chunks stay 20 ms.
pub const MAX_DECODED_SAMPLES: usize = 5_760;
pub const MAX_DECODED_PCM_LEN: usize = MAX_DECODED_SAMPLES * CHANNELS;
pub const MAX_OPUS_PACKET: usize = 1_275;
pub const RTP_HEADER_LEN: usize = 12;
pub const DISCOVERY_PACKET_LEN: usize = 74;
pub const MAX_MEDIA_FRAME: usize = 1_536; // Bounded DAVE overhead; Opus remains capped separately.
/// Resource policy, not a Discord protocol limit: 64 32-bit extension words.
pub const MAX_RTP_EXTENSION_BYTES: usize = 256;
pub const MAX_RTP_AAD_LEN: usize = RTP_HEADER_LEN + 15 * 4 + 4;
pub const MAX_RTP_PADDING: usize = 255;
pub const MAX_VOICE_PACKET: usize =
    MAX_RTP_AAD_LEN + MAX_RTP_EXTENSION_BYTES + MAX_MEDIA_FRAME + MAX_RTP_PADDING + 16 + 4;
pub const MAX_VOICE_WS_MESSAGE: usize = 8_192;

#[derive(Debug, thiserror::Error)]
pub enum VoiceError {
    #[error("invalid or unsupported RTP header")]
    UnsupportedHeader,
    #[error("invalid voice packet length")]
    PacketLength,
    #[error("voice authentication failed")]
    Authentication,
    #[error("replayed or expired voice nonce")]
    Replay,
    #[error("voice nonce exhausted; a new negotiated key is required")]
    NonceExhausted,
    #[error("unexpected voice SSRC")]
    UnexpectedSsrc,
    #[error("invalid IP discovery response")]
    Discovery,
    #[error("research endpoints must use literal loopback addresses and nonzero ports")]
    NonLocalEndpoint,
    #[error("invalid research deadline (must be positive and at most 30 seconds)")]
    InvalidDeadline,
    #[error("voice operation timed out")]
    Timeout,
    #[error("voice network I/O failed")]
    Io,
    #[error("voice WebSocket I/O failed")]
    WebSocket,
    #[error("invalid voice WebSocket payload")]
    InvalidPayload,
    #[error("invalid voice state transition")]
    InvalidState,
    #[error("unsupported voice opcode")]
    UnsupportedOpcode,
    #[error("unsupported voice encryption mode")]
    UnsupportedMode,
    #[error(
        "legacy loopback transport does not negotiate DAVE; live voice compatibility is unverified"
    )]
    LiveVoiceUnsupported,
    #[error("voice connection closed")]
    Closed,
    #[error("invalid PCM layout or duration")]
    InvalidPcm,
    #[error("Opus operation failed")]
    Opus,
    #[error("audio was already started")]
    AudioAlreadyStarted,
    #[error("explicit start requires capture and/or output")]
    AudioNotRequested,
    #[error("no supported stereo 48 kHz I16/F32 audio device")]
    AudioUnavailable,
    #[error("native audio stream failed")]
    AudioStream,
    #[error("{cause}; cleanup also failed: {cleanup}")]
    Cleanup {
        cause: Box<VoiceError>,
        cleanup: Box<VoiceError>,
    },
}

pub type VoiceResult<T> = Result<T, VoiceError>;

impl VoiceError {
    /// Closed vocabulary only, without codec text, packet bytes or identifiers.
    pub fn diagnostic_code(&self) -> &'static str {
        match self {
            Self::Authentication => "transport_authentication_failed",
            Self::Replay => "transport_nonce_replay",
            Self::PacketLength => "media_packet_length_invalid",
            Self::InvalidPcm => "pcm_duration_invalid",
            Self::Opus => "opus_codec_failed",
            Self::UnexpectedSsrc => "transport_ssrc_mismatch",
            Self::NonceExhausted => "transport_nonce_exhausted",
            Self::AudioStream => "audio_stream_failed",
            Self::AudioUnavailable => "audio_device_unavailable",
            Self::Cleanup { cause, .. } => cause.diagnostic_code(),
            _ => "media_or_device",
        }
    }
}

fn checked_deadline(duration: Duration) -> VoiceResult<Duration> {
    if duration.is_zero() || duration > Duration::from_secs(30) {
        return Err(VoiceError::InvalidDeadline);
    }
    Ok(duration)
}

fn require_loopback(address: SocketAddr) -> VoiceResult<()> {
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(VoiceError::NonLocalEndpoint);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RtpHeader {
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
}

impl RtpHeader {
    pub fn to_bytes(self) -> [u8; RTP_HEADER_LEN] {
        let mut bytes = [0; RTP_HEADER_LEN];
        bytes[0] = 0x80;
        bytes[1] = 0x78;
        bytes[2..4].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.ssrc.to_be_bytes());
        bytes
    }

    /// Parse a clear RTP Size header; flags/CSRC/extension metadata remain separate.
    /// The result is an untrusted routing hint until transport AEAD succeeds.
    pub fn from_bytes(bytes: &[u8]) -> VoiceResult<Self> {
        Ok(parse_rtp_layout(bytes)?.header)
    }
}

/// Structural metadata only: parsing does not authenticate this header.
/// `base_header_len` includes CSRCs; `aad_len` also includes the extension preamble.
/// Extension contents are NOT included in either clear-header length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpLayout {
    pub header: RtpHeader,
    pub base_header_len: usize,
    pub aad_len: usize,
    pub csrc_count: u8,
    pub marker: bool,
    pub padding: bool,
    pub extension_profile: Option<u16>,
    pub extension_words: Option<u16>,
}

impl RtpLayout {
    pub fn extension_len(self) -> usize {
        usize::from(self.extension_words.unwrap_or(0)) * 4
    }
}

/// Accept RTP v2, PT 120 (independent of M), all 0..15 CSRCs and bounded extensions.
/// Only clear-header bytes are required; encrypted metadata is checked after AEAD.
pub fn parse_rtp_layout(bytes: &[u8]) -> VoiceResult<RtpLayout> {
    if bytes.len() < RTP_HEADER_LEN {
        return Err(VoiceError::PacketLength);
    }
    if bytes[0] >> 6 != 2 || bytes[1] & 0x7f != 120 {
        return Err(VoiceError::UnsupportedHeader);
    }
    let csrc_count = bytes[0] & 0x0f;
    let base_header_len = RTP_HEADER_LEN + usize::from(csrc_count) * 4;
    let extension = bytes[0] & 0x10 != 0;
    let aad_len = base_header_len + if extension { 4 } else { 0 };
    if bytes.len() < aad_len {
        return Err(VoiceError::PacketLength);
    }
    let (extension_profile, extension_words) = if extension {
        let preamble = &bytes[base_header_len..aad_len];
        let profile = u16::from_be_bytes([preamble[0], preamble[1]]);
        let words = u16::from_be_bytes([preamble[2], preamble[3]]);
        if usize::from(words) * 4 > MAX_RTP_EXTENSION_BYTES {
            return Err(VoiceError::PacketLength);
        }
        (Some(profile), Some(words))
    } else {
        (None, None)
    };
    Ok(RtpLayout {
        header: RtpHeader {
            sequence: u16::from_be_bytes([bytes[2], bytes[3]]),
            timestamp: u32::from_be_bytes(bytes[4..8].try_into().unwrap()),
            ssrc: u32::from_be_bytes(bytes[8..12].try_into().unwrap()),
        },
        base_header_len,
        aad_len,
        csrc_count,
        marker: bytes[1] & 0x80 != 0,
        padding: bytes[0] & 0x20 != 0,
        extension_profile,
        extension_words,
    })
}

/// Bounds-check RFC 5285 elements without interpreting IDs or retaining contents.
/// Other profiles are opaque RFC 3550 extensions, stripped by their word length.
fn validate_extension(profile: Option<u16>, extension: &[u8]) -> VoiceResult<()> {
    let one_byte = profile == Some(0xbede);
    let two_byte = profile.is_some_and(|profile| profile & 0xfff0 == 0x1000);
    if !one_byte && !two_byte {
        return Ok(());
    }
    let mut cursor = 0;
    while cursor < extension.len() {
        let first = extension[cursor];
        cursor += 1;
        if first == 0 {
            continue; // RFC 5285 zero-byte padding, including between elements.
        }
        let length = if one_byte {
            let id = first >> 4;
            if id == 15 {
                break; // Reserved ID terminates parsing; ignore its length.
            }
            if id == 0 {
                return Err(VoiceError::UnsupportedHeader);
            }
            usize::from(first & 0x0f) + 1
        } else {
            let length = *extension.get(cursor).ok_or(VoiceError::PacketLength)?;
            cursor += 1;
            usize::from(length) // Two-byte elements may have zero data bytes.
        };
        if length > extension.len() - cursor {
            return Err(VoiceError::PacketLength);
        }
        cursor += length;
    }
    Ok(())
}

/// Must only be called for authenticated receive plaintext (or local TX input).
/// Returns the media interval, excluding extension contents and terminal padding.
fn media_range(
    layout: RtpLayout,
    plaintext: &[u8],
    max_payload: usize,
) -> VoiceResult<std::ops::Range<usize>> {
    let start = layout.extension_len();
    let mut end = plaintext.len();
    if layout.padding {
        let padding = usize::from(*plaintext.last().ok_or(VoiceError::PacketLength)?);
        // RFC padding must not consume extension contents or the whole media frame.
        if padding == 0 || padding > end.saturating_sub(start) {
            return Err(VoiceError::PacketLength);
        }
        end -= padding;
    }
    if start >= end || end - start > max_payload {
        return Err(VoiceError::PacketLength);
    }
    validate_extension(layout.extension_profile, &plaintext[..start])?;
    Ok(start..end)
}

// Deliberately not Debug: packet and key material must not appear in logs.
pub struct VoicePacket {
    pub header: RtpHeader,
    /// After transport decryption: media only; a DAVE frame when DAVE is enabled.
    pub opus: Vec<u8>,
}

/// Authenticated packet plus original clear-header bytes, without changing literals
/// of the legacy `VoicePacket` or `RtpHeader`. Deliberately not Debug.
pub struct VoicePacketMetadata {
    pub packet: VoicePacket,
    pub layout: RtpLayout,
    pub aad: Vec<u8>,
    pub padding_len: usize,
}

#[derive(Default)]
struct ReplayWindow {
    highest: Option<u32>,
    seen: u128,
}

impl ReplayWindow {
    fn check(&self, nonce: u32) -> VoiceResult<()> {
        if let Some(highest) = self.highest {
            if nonce <= highest {
                let age = highest - nonce;
                if age >= 128 || self.seen & (1u128 << age) != 0 {
                    return Err(VoiceError::Replay);
                }
            }
        }
        Ok(())
    }

    fn accept(&mut self, nonce: u32) {
        match self.highest {
            None => {
                self.highest = Some(nonce);
                self.seen = 1;
            }
            Some(highest) if nonce > highest => {
                let advance = nonce - highest;
                self.seen = if advance >= 128 {
                    1
                } else {
                    (self.seen << advance) | 1
                };
                self.highest = Some(nonce);
            }
            Some(highest) => self.seen |= 1u128 << (highest - nonce),
        }
    }
}

/// The nonce suffix is opaque AEAD input. Incoming peers need not share our
/// transmitter's integer byte order. Keep both bounded counter readings without
/// selecting/resetting one based on an unauthenticated hint.
/// After success each reading either records the nonce or already rejects it.
/// Both windows are monotonic: an accepted nonce can never pass either again.
#[derive(Default)]
struct ReceiveReplay {
    big: ReplayWindow,
    little: ReplayWindow,
}
impl ReceiveReplay {
    fn check(&self, suffix: [u8; 4]) -> VoiceResult<()> {
        if self.big.check(u32::from_be_bytes(suffix)).is_ok()
            || self.little.check(u32::from_le_bytes(suffix)).is_ok()
        {
            Ok(())
        } else {
            Err(VoiceError::Replay)
        }
    }
    fn accept(&mut self, suffix: [u8; 4]) {
        for (window, counter) in [
            (&mut self.big, u32::from_be_bytes(suffix)),
            (&mut self.little, u32::from_le_bytes(suffix)),
        ] {
            if window.check(counter).is_ok() {
                window.accept(counter);
            }
        }
    }
}

/// One fresh negotiated key, one transmit counter, and one receive SSRC.
/// Never reconstruct this object with the same transmit key to reset its nonce.
/// A multi-speaker implementation would need separate per-SSRC replay windows.
pub struct VoiceCipher {
    cipher: XChaCha20Poly1305,
    next_nonce: Option<u32>,
    replay: ReceiveReplay,
    received_ssrc: Option<u32>,
    max_payload: usize,
}

impl VoiceCipher {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new((&key).into()),
            next_nonce: Some(0),
            replay: ReceiveReplay::default(),
            received_ssrc: None,
            max_payload: MAX_OPUS_PACKET,
        }
    }

    /// DAVE media is encrypted Opus with bounded frame overhead. This does not
    /// change Opus codec limits or the legacy loopback transport contract.
    pub fn new_dave(key: [u8; 32]) -> Self {
        Self {
            max_payload: MAX_MEDIA_FRAME,
            ..Self::new(key)
        }
    }

    pub fn encrypt(&mut self, packet: &VoicePacket) -> VoiceResult<Vec<u8>> {
        self.encrypt_with_header(&packet.header.to_bytes(), &packet.opus)
    }

    /// `aad` must be EXACTLY base + CSRCs + optional four-byte extension preamble.
    /// `plaintext` is extension contents + media (DAVE frame/Opus) + RTP padding.
    /// Extension contents must never be appended to clear AAD. Their word count
    /// excludes the preamble; the P count is the last plaintext byte, not wire byte.
    pub fn encrypt_with_header(&mut self, aad: &[u8], plaintext: &[u8]) -> VoiceResult<Vec<u8>> {
        let layout = parse_rtp_layout(aad)?;
        if aad.len() != layout.aad_len {
            return Err(VoiceError::PacketLength);
        }
        media_range(layout, plaintext, self.max_payload)?;
        let counter = self.next_nonce.ok_or(VoiceError::NonceExhausted)?;
        // Consume before encryption; an error or cancelled send must not reuse a nonce.
        self.next_nonce = counter.checked_add(1);
        let suffix = counter.to_be_bytes();
        let mut nonce = [0; 24];
        nonce[..4].copy_from_slice(&suffix);
        let ciphertext = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| VoiceError::Authentication)?;
        let mut wire = Vec::with_capacity(aad.len() + ciphertext.len() + suffix.len());
        wire.extend_from_slice(aad);
        wire.extend_from_slice(&ciphertext);
        wire.extend_from_slice(&suffix);
        Ok(wire)
    }

    /// Legacy return shape, with encrypted metadata/padding removed before DAVE.
    pub fn decrypt(&mut self, wire: &[u8]) -> VoiceResult<VoicePacket> {
        Ok(self.decrypt_with_metadata(wire)?.packet)
    }

    /// Authenticate exact received AAD, then validate/strip encrypted RTP metadata.
    /// Neither failed AEAD nor malformed authenticated metadata commits receive state.
    pub fn decrypt_with_metadata(&mut self, wire: &[u8]) -> VoiceResult<VoicePacketMetadata> {
        if wire.len() < RTP_HEADER_LEN + 16 + 4 + 1 || wire.len() > MAX_VOICE_PACKET {
            return Err(VoiceError::PacketLength);
        }
        let layout = parse_rtp_layout(wire)?;
        if wire.len() < layout.aad_len + 16 + 4 + 1
            || wire.len()
                > layout.aad_len
                    + layout.extension_len()
                    + self.max_payload
                    + (if layout.padding { MAX_RTP_PADDING } else { 0 })
                    + 16
                    + 4
        {
            return Err(VoiceError::PacketLength);
        }
        let end = wire.len() - 4;
        let suffix: [u8; 4] = wire[end..].try_into().unwrap();
        self.replay.check(suffix)?;
        let mut nonce = [0; 24];
        nonce[..4].copy_from_slice(&suffix);
        let mut plaintext = self
            .cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &wire[layout.aad_len..end],
                    aad: &wire[..layout.aad_len],
                },
            )
            .map_err(|_| VoiceError::Authentication)?;
        let media = media_range(layout, &plaintext, self.max_payload)?;
        let padding_len = plaintext.len() - media.end;
        if self
            .received_ssrc
            .is_some_and(|ssrc| ssrc != layout.header.ssrc)
        {
            return Err(VoiceError::UnexpectedSsrc);
        }
        plaintext.truncate(media.end);
        plaintext.drain(..media.start);
        // Commit only after authentication, metadata validation and SSRC checking.
        self.received_ssrc = Some(layout.header.ssrc);
        self.replay.accept(suffix);
        Ok(VoicePacketMetadata {
            packet: VoicePacket {
                header: layout.header,
                opus: plaintext,
            },
            layout,
            aad: wire[..layout.aad_len].to_vec(),
            padding_len,
        })
    }
}

pub fn discovery_request(ssrc: u32) -> [u8; DISCOVERY_PACKET_LEN] {
    let mut bytes = [0; DISCOVERY_PACKET_LEN];
    bytes[..2].copy_from_slice(&1u16.to_be_bytes());
    bytes[2..4].copy_from_slice(&70u16.to_be_bytes());
    bytes[4..8].copy_from_slice(&ssrc.to_be_bytes());
    bytes
}

pub fn parse_discovery_response(bytes: &[u8], expected_ssrc: u32) -> VoiceResult<SocketAddr> {
    if bytes.len() != DISCOVERY_PACKET_LEN
        || bytes[..2] != 2u16.to_be_bytes()
        || bytes[2..4] != 70u16.to_be_bytes()
        || bytes[4..8] != expected_ssrc.to_be_bytes()
    {
        return Err(VoiceError::Discovery);
    }
    let field = &bytes[8..72];
    let nul = field
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(VoiceError::Discovery)?;
    if field[nul..].iter().any(|byte| *byte != 0) {
        return Err(VoiceError::Discovery);
    }
    let ip: IpAddr = std::str::from_utf8(&field[..nul])
        .map_err(|_| VoiceError::Discovery)?
        .parse()
        .map_err(|_| VoiceError::Discovery)?;
    let port = u16::from_be_bytes([bytes[72], bytes[73]]);
    if port == 0 {
        return Err(VoiceError::Discovery);
    }
    Ok(SocketAddr::new(ip, port))
}

pub struct OpusCodec {
    encoder: opus::Encoder,
    decoder: opus::Decoder,
}

impl OpusCodec {
    pub(crate) fn reset_encoder(&mut self) -> VoiceResult<()> {
        self.encoder.reset_state().map_err(|_| VoiceError::Opus)
    }
    pub fn new() -> VoiceResult<Self> {
        Ok(Self {
            encoder: opus::Encoder::new(
                SAMPLE_RATE,
                opus::Channels::Stereo,
                opus::Application::Voip,
            )
            .map_err(|_| VoiceError::Opus)?,
            decoder: opus::Decoder::new(SAMPLE_RATE, opus::Channels::Stereo)
                .map_err(|_| VoiceError::Opus)?,
        })
    }

    pub fn encode(&mut self, pcm: &[i16]) -> VoiceResult<Vec<u8>> {
        if pcm.len() != PCM_FRAME_LEN {
            return Err(VoiceError::InvalidPcm);
        }
        let mut encoded = vec![0; MAX_OPUS_PACKET];
        let length = self
            .encoder
            .encode(pcm, &mut encoded)
            .map_err(|_| VoiceError::Opus)?;
        encoded.truncate(length);
        Ok(encoded)
    }

    pub fn decode(&mut self, encoded: &[u8]) -> VoiceResult<Vec<i16>> {
        if encoded.is_empty() || encoded.len() > MAX_OPUS_PACKET {
            return Err(VoiceError::PacketLength);
        }
        // Query authenticated Opus packet duration before allocating. Receive
        // supports 2.5..120 ms while capture/transmit remain exactly 20 ms.
        let expected = self
            .decoder
            .get_nb_samples(encoded)
            .map_err(|_| VoiceError::Opus)?;
        if !(120..=MAX_DECODED_SAMPLES).contains(&expected) || expected % 120 != 0 {
            return Err(VoiceError::InvalidPcm);
        }
        let mut pcm = vec![0; expected * CHANNELS];
        let samples = self
            .decoder
            .decode(encoded, &mut pcm, false)
            .map_err(|_| VoiceError::Opus)?;
        if samples != expected {
            return Err(VoiceError::InvalidPcm);
        }
        pcm.truncate(samples * CHANNELS);
        Ok(pcm)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VoiceOpcode {
    Identify = 0,
    SelectProtocol = 1,
    Ready = 2,
    Heartbeat = 3,
    SessionDescription = 4,
    Speaking = 5,
    HeartbeatAck = 6,
    Resume = 7,
    Hello = 8,
    Resumed = 9,
    ClientDisconnect = 13,
}

impl TryFrom<u8> for VoiceOpcode {
    type Error = VoiceError;
    fn try_from(value: u8) -> VoiceResult<Self> {
        Ok(match value {
            0 => Self::Identify,
            1 => Self::SelectProtocol,
            2 => Self::Ready,
            3 => Self::Heartbeat,
            4 => Self::SessionDescription,
            5 => Self::Speaking,
            6 => Self::HeartbeatAck,
            7 => Self::Resume,
            8 => Self::Hello,
            9 => Self::Resumed,
            13 => Self::ClientDisconnect,
            21..=31 => return Err(VoiceError::LiveVoiceUnsupported),
            _ => return Err(VoiceError::UnsupportedOpcode),
        })
    }
}

#[derive(Serialize, Deserialize)]
pub struct VoiceEnvelope {
    pub op: u8,
    pub d: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u16>,
}

impl VoiceEnvelope {
    fn new(op: VoiceOpcode, d: Value) -> Self {
        Self {
            op: op as u8,
            d,
            seq: None,
        }
    }
    pub fn parse(text: &str) -> VoiceResult<Self> {
        if text.len() > MAX_VOICE_WS_MESSAGE {
            return Err(VoiceError::InvalidPayload);
        }
        serde_json::from_str(text).map_err(|_| VoiceError::InvalidPayload)
    }
    pub fn to_text(&self) -> VoiceResult<String> {
        let text = serde_json::to_string(self).map_err(|_| VoiceError::InvalidPayload)?;
        if text.len() > MAX_VOICE_WS_MESSAGE {
            return Err(VoiceError::InvalidPayload);
        }
        Ok(text)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct VoiceReady {
    pub ssrc: u32,
    pub ip: IpAddr,
    pub port: u16,
    pub modes: Vec<String>,
}

#[derive(Deserialize)]
pub struct VoiceSessionDescription {
    pub mode: String,
    pub secret_key: [u8; 32],
    #[serde(default)]
    pub dave_protocol_version: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoicePhase {
    Disconnected,
    Identified,
    UdpReady,
    ProtocolSelected,
    Established,
    Closed,
}

pub enum VoiceWsEvent {
    Hello(Duration),
    Ready(VoiceReady),
    SessionDescription(VoiceSessionDescription),
    HeartbeatAck,
    Speaking,
    ClientDisconnect,
}

pub struct VoiceWsState {
    phase: VoicePhase,
    hello_interval: Option<Duration>,
    seq_ack: Option<u16>,
    heartbeat_pending: Option<u64>,
    ssrc: Option<u32>,
}

impl Default for VoiceWsState {
    fn default() -> Self {
        Self {
            phase: VoicePhase::Disconnected,
            hello_interval: None,
            seq_ack: None,
            heartbeat_pending: None,
            ssrc: None,
        }
    }
}

impl VoiceWsState {
    pub fn phase(&self) -> VoicePhase {
        self.phase
    }
    pub fn heartbeat_interval(&self) -> Option<Duration> {
        self.hello_interval
    }

    /// Fixed, non-credential mock identity; this module cannot identify a live account.
    pub fn identify_mock(&mut self) -> VoiceResult<VoiceEnvelope> {
        if self.phase != VoicePhase::Disconnected {
            return Err(VoiceError::InvalidState);
        }
        self.phase = VoicePhase::Identified;
        Ok(VoiceEnvelope::new(
            VoiceOpcode::Identify,
            json!({
                "server_id": "mock-server", "user_id": "mock-user", "session_id": "mock-session",
                "token": "local-research-not-a-credential", "max_dave_protocol_version": 0
            }),
        ))
    }

    pub fn select_protocol(&mut self, discovered: SocketAddr) -> VoiceResult<VoiceEnvelope> {
        require_loopback(discovered)?;
        if self.phase != VoicePhase::UdpReady || self.hello_interval.is_none() {
            return Err(VoiceError::InvalidState);
        }
        self.phase = VoicePhase::ProtocolSelected;
        Ok(VoiceEnvelope::new(
            VoiceOpcode::SelectProtocol,
            json!({
                "protocol": "udp", "data": { "address": discovered.ip().to_string(),
                    "port": discovered.port(), "mode": VOICE_MODE }
            }),
        ))
    }

    pub fn heartbeat(&mut self, nonce: u64) -> VoiceResult<VoiceEnvelope> {
        if self.hello_interval.is_none()
            || matches!(self.phase, VoicePhase::Disconnected | VoicePhase::Closed)
        {
            return Err(VoiceError::InvalidState);
        }
        if self.heartbeat_pending.is_some() {
            return Err(VoiceError::Timeout);
        }
        self.heartbeat_pending = Some(nonce);
        Ok(VoiceEnvelope::new(
            VoiceOpcode::Heartbeat,
            json!({
                "t": nonce, "seq_ack": self.seq_ack.map(i32::from).unwrap_or(-1)
            }),
        ))
    }

    pub fn speaking(&self, enabled: bool) -> VoiceResult<VoiceEnvelope> {
        if self.phase != VoicePhase::Established {
            return Err(VoiceError::InvalidState);
        }
        Ok(VoiceEnvelope::new(
            VoiceOpcode::Speaking,
            json!({
                "speaking": u8::from(enabled), "delay": 0, "ssrc": self.ssrc
            }),
        ))
    }

    pub fn close(&mut self) {
        self.phase = VoicePhase::Closed;
        self.heartbeat_pending = None;
    }

    pub fn receive(&mut self, text: &str) -> VoiceResult<VoiceWsEvent> {
        if matches!(self.phase, VoicePhase::Disconnected | VoicePhase::Closed) {
            return Err(VoiceError::InvalidState);
        }
        let envelope = VoiceEnvelope::parse(text)?;
        let opcode = VoiceOpcode::try_from(envelope.op)?;
        let event = match opcode {
            VoiceOpcode::Hello => {
                let ms = envelope
                    .d
                    .get("heartbeat_interval")
                    .and_then(Value::as_f64)
                    .ok_or(VoiceError::InvalidPayload)?;
                if !ms.is_finite()
                    || !(10.0..=60_000.0).contains(&ms)
                    || self.hello_interval.is_some()
                {
                    return Err(VoiceError::InvalidPayload);
                }
                let interval = Duration::from_secs_f64(ms / 1_000.0);
                self.hello_interval = Some(interval);
                VoiceWsEvent::Hello(interval)
            }
            VoiceOpcode::Ready => {
                if self.phase != VoicePhase::Identified {
                    return Err(VoiceError::InvalidState);
                }
                let ready: VoiceReady =
                    serde_json::from_value(envelope.d).map_err(|_| VoiceError::InvalidPayload)?;
                require_loopback(SocketAddr::new(ready.ip, ready.port))?;
                if ready.modes.len() > 16 || !ready.modes.iter().any(|mode| mode == VOICE_MODE) {
                    return Err(VoiceError::UnsupportedMode);
                }
                self.ssrc = Some(ready.ssrc);
                self.phase = VoicePhase::UdpReady;
                VoiceWsEvent::Ready(ready)
            }
            VoiceOpcode::SessionDescription => {
                if self.phase != VoicePhase::ProtocolSelected {
                    return Err(VoiceError::InvalidState);
                }
                let description: VoiceSessionDescription =
                    serde_json::from_value(envelope.d).map_err(|_| VoiceError::InvalidPayload)?;
                if description.mode != VOICE_MODE {
                    return Err(VoiceError::UnsupportedMode);
                }
                if description.dave_protocol_version != 0 {
                    return Err(VoiceError::LiveVoiceUnsupported);
                }
                self.phase = VoicePhase::Established;
                VoiceWsEvent::SessionDescription(description)
            }
            VoiceOpcode::HeartbeatAck => {
                let nonce = envelope
                    .d
                    .get("t")
                    .and_then(Value::as_u64)
                    .ok_or(VoiceError::InvalidPayload)?;
                if self.heartbeat_pending != Some(nonce) {
                    return Err(VoiceError::InvalidState);
                }
                self.heartbeat_pending = None;
                VoiceWsEvent::HeartbeatAck
            }
            VoiceOpcode::Speaking => {
                if self.phase != VoicePhase::Established {
                    return Err(VoiceError::InvalidState);
                }
                #[derive(Deserialize)]
                struct Speaking {
                    speaking: u8,
                    delay: u32,
                    ssrc: u32,
                }
                let speaking: Speaking =
                    serde_json::from_value(envelope.d).map_err(|_| VoiceError::InvalidPayload)?;
                if speaking.speaking > 7 {
                    return Err(VoiceError::InvalidPayload);
                }
                let _ = (speaking.delay, speaking.ssrc);
                VoiceWsEvent::Speaking
            }
            VoiceOpcode::ClientDisconnect => {
                if self.phase != VoicePhase::Established
                    || envelope.d.get("user_id").and_then(Value::as_str).is_none()
                {
                    return Err(VoiceError::InvalidPayload);
                }
                VoiceWsEvent::ClientDisconnect
            }
            // Resume is deliberately unsupported: research connections are fresh sessions.
            _ => return Err(VoiceError::UnsupportedOpcode),
        };
        if let Some(seq) = envelope.seq {
            self.seq_ack = Some(seq);
        }
        Ok(event)
    }
}

struct VoiceWsClient {
    stream: WebSocketStream<TcpStream>,
    state: VoiceWsState,
    heartbeat_due: Option<Instant>,
    nonce: u64,
}

impl VoiceWsClient {
    async fn connect_loopback(endpoint: &str) -> VoiceResult<Self> {
        let mut url = url::Url::parse(endpoint).map_err(|_| VoiceError::NonLocalEndpoint)?;
        if url.scheme() != "ws"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(VoiceError::NonLocalEndpoint);
        }
        let ip = match url.host() {
            Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
            Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
            _ => return Err(VoiceError::NonLocalEndpoint),
        };
        let remote = SocketAddr::new(
            ip,
            url.port_or_known_default()
                .ok_or(VoiceError::NonLocalEndpoint)?,
        );
        require_loopback(remote)?;
        if url
            .query_pairs()
            .any(|(key, value)| key != "v" || value != "8")
        {
            return Err(VoiceError::InvalidPayload);
        }
        url.set_query(Some("v=8"));
        // Connect directly to the validated literal; no DNS lookup or redirects.
        let tcp = TcpStream::connect(remote)
            .await
            .map_err(|_| VoiceError::Io)?;
        let config = WebSocketConfig::default()
            .read_buffer_size(4_096)
            .write_buffer_size(0)
            .max_write_buffer_size(32_768)
            .max_message_size(Some(MAX_VOICE_WS_MESSAGE))
            .max_frame_size(Some(MAX_VOICE_WS_MESSAGE));
        let (stream, _) = client_async_with_config(url.as_str(), tcp, Some(config))
            .await
            .map_err(|_| VoiceError::WebSocket)?;
        let mut client = Self {
            stream,
            state: VoiceWsState::default(),
            heartbeat_due: None,
            nonce: 0,
        };
        let identify = client.state.identify_mock()?;
        client.send(identify).await?;
        Ok(client)
    }

    async fn send(&mut self, envelope: VoiceEnvelope) -> VoiceResult<()> {
        self.stream
            .send(Message::Text(envelope.to_text()?.into()))
            .await
            .map_err(|_| VoiceError::WebSocket)
    }

    fn next_heartbeat_due(&self) -> Instant {
        self.heartbeat_due
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(30))
    }

    async fn heartbeat_if_due(&mut self) -> VoiceResult<()> {
        if self.heartbeat_due.is_some_and(|due| due <= Instant::now()) {
            let heartbeat = self.state.heartbeat(self.nonce)?;
            self.nonce = self
                .nonce
                .checked_add(1)
                .ok_or(VoiceError::NonceExhausted)?;
            self.send(heartbeat).await?;
            self.heartbeat_due = Some(
                Instant::now()
                    + self
                        .state
                        .heartbeat_interval()
                        .ok_or(VoiceError::InvalidState)?,
            );
        }
        Ok(())
    }

    async fn handle_message(&mut self, message: Message) -> VoiceResult<Option<VoiceWsEvent>> {
        match message {
            Message::Text(text) => {
                let event = self.state.receive(text.as_str())?;
                if let VoiceWsEvent::Hello(_) = event {
                    self.heartbeat_due = Some(Instant::now());
                }
                return Ok(Some(event));
            }
            Message::Ping(_) => self
                .stream
                .flush()
                .await
                .map_err(|_| VoiceError::WebSocket)?,
            Message::Pong(_) => {}
            Message::Close(_) => {
                self.state.close();
                return Err(VoiceError::Closed);
            }
            Message::Binary(_) => return Err(VoiceError::LiveVoiceUnsupported),
            _ => return Err(VoiceError::InvalidPayload),
        }
        Ok(None)
    }

    async fn next_event(&mut self) -> VoiceResult<VoiceWsEvent> {
        loop {
            self.heartbeat_if_due().await?;
            let due = self.next_heartbeat_due();
            let next = tokio::select! {
                message = self.stream.next() => message,
                _ = sleep_until(due) => continue,
            };
            let message = next
                .ok_or(VoiceError::Closed)?
                .map_err(|_| VoiceError::WebSocket)?;
            if let Some(event) = self.handle_message(message).await? {
                return Ok(event);
            }
        }
    }
}

async fn discover_loopback(remote: SocketAddr, ssrc: u32) -> VoiceResult<(UdpSocket, SocketAddr)> {
    require_loopback(remote)?;
    let bind_ip = match remote.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(|_| VoiceError::Io)?;
    socket.connect(remote).await.map_err(|_| VoiceError::Io)?;
    socket
        .send(&discovery_request(ssrc))
        .await
        .map_err(|_| VoiceError::Io)?;
    let mut buffer = [0; DISCOVERY_PACKET_LEN + 1];
    let length = socket.recv(&mut buffer).await.map_err(|_| VoiceError::Io)?;
    let discovered = parse_discovery_response(&buffer[..length], ssrc)?;
    require_loopback(discovered)?;
    Ok((socket, discovered))
}

pub struct ReceivedVoiceFrame {
    pub header: RtpHeader,
    pub pcm: Vec<i16>,
}

/// Async research worker; connected UDP filters unexpected source addresses.
/// All waits have a deadline. Call receive_pcm while idle to service WS heartbeats.
/// No device is enumerated or opened by any transport method.
pub struct VoiceTransport {
    socket: UdpSocket,
    discovered: SocketAddr,
    cipher: VoiceCipher,
    codec: OpusCodec,
    header: RtpHeader,
    deadline: Duration,
    ws: Option<VoiceWsClient>,
    speaking: bool,
    closed: bool,
}

impl VoiceTransport {
    /// Raw UDP fixture connection. The caller supplies a fresh, local test key.
    pub async fn connect_loopback(
        remote: SocketAddr,
        ssrc: u32,
        key: [u8; 32],
        deadline: Duration,
    ) -> VoiceResult<Self> {
        let deadline = checked_deadline(deadline)?;
        let (socket, discovered) = timeout(deadline, discover_loopback(remote, ssrc))
            .await
            .map_err(|_| VoiceError::Timeout)??;
        Self::from_parts(socket, discovered, ssrc, key, deadline, None)
    }

    fn from_parts(
        socket: UdpSocket,
        discovered: SocketAddr,
        ssrc: u32,
        key: [u8; 32],
        deadline: Duration,
        ws: Option<VoiceWsClient>,
    ) -> VoiceResult<Self> {
        Ok(Self {
            socket,
            discovered,
            cipher: VoiceCipher::new(key),
            codec: OpusCodec::new()?,
            header: RtpHeader {
                sequence: 0,
                timestamp: 0,
                ssrc,
            },
            deadline,
            ws,
            speaking: false,
            closed: false,
        })
    }

    /// Real WS Identify -> Hello/Ready -> UDP discovery -> Select Protocol ->
    /// Session Description, restricted to literal loopback and mock identity.
    pub async fn negotiate_loopback(endpoint: &str, deadline: Duration) -> VoiceResult<Self> {
        let deadline = checked_deadline(deadline)?;
        timeout(deadline, async {
            let mut ws = VoiceWsClient::connect_loopback(endpoint).await?;
            let mut ready = None;
            while ready.is_none() || ws.state.heartbeat_interval().is_none() {
                match ws.next_event().await? {
                    VoiceWsEvent::Ready(value) => ready = Some(value),
                    VoiceWsEvent::Hello(_) | VoiceWsEvent::HeartbeatAck => {}
                    _ => return Err(VoiceError::InvalidState),
                }
            }
            let ready = ready.ok_or(VoiceError::InvalidState)?;
            let (socket, discovered) =
                discover_loopback(SocketAddr::new(ready.ip, ready.port), ready.ssrc).await?;
            let select = ws.state.select_protocol(discovered)?;
            ws.send(select).await?;
            let description = loop {
                match ws.next_event().await? {
                    VoiceWsEvent::SessionDescription(value) => break value,
                    VoiceWsEvent::HeartbeatAck => {}
                    _ => return Err(VoiceError::InvalidState),
                }
            };
            Self::from_parts(
                socket,
                discovered,
                ready.ssrc,
                description.secret_key,
                deadline,
                Some(ws),
            )
        })
        .await
        .map_err(|_| VoiceError::Timeout)?
    }

    pub fn discovered_addr(&self) -> SocketAddr {
        self.discovered
    }
    pub fn local_addr(&self) -> VoiceResult<SocketAddr> {
        self.socket.local_addr().map_err(|_| VoiceError::Io)
    }

    pub async fn send_pcm(&mut self, pcm: &[i16]) -> VoiceResult<usize> {
        if self.closed {
            return Err(VoiceError::Closed);
        }
        let encoded = self.codec.encode(pcm)?;
        self.send_opus(&encoded).await
    }

    pub async fn send_opus(&mut self, opus: &[u8]) -> VoiceResult<usize> {
        if self.closed {
            return Err(VoiceError::Closed);
        }
        if opus.is_empty() || opus.len() > MAX_OPUS_PACKET {
            return Err(VoiceError::PacketLength);
        }
        timeout(self.deadline, async {
            if !self.speaking {
                if let Some(ws) = &mut self.ws {
                    ws.send(ws.state.speaking(true)?).await?;
                }
                self.speaking = true;
            }
            let wire = self.cipher.encrypt(&VoicePacket {
                header: self.header,
                opus: opus.to_vec(),
            })?;
            self.header.sequence = self.header.sequence.wrapping_add(1);
            self.header.timestamp = self.header.timestamp.wrapping_add(FRAME_SAMPLES as u32);
            let sent = self.socket.send(&wire).await.map_err(|_| VoiceError::Io)?;
            if sent != wire.len() {
                return Err(VoiceError::Io);
            }
            Ok(sent)
        })
        .await
        .map_err(|_| VoiceError::Timeout)?
    }

    pub async fn receive_pcm(&mut self) -> VoiceResult<ReceivedVoiceFrame> {
        if self.closed {
            return Err(VoiceError::Closed);
        }
        timeout(self.deadline, async {
            let mut buffer = [0; MAX_VOICE_PACKET + 1];
            let length = loop {
                if let Some(ws) = &mut self.ws {
                    // Complete control writes outside select: receiving a datagram
                    // must not cancel a partly sent heartbeat or queued Pong.
                    ws.heartbeat_if_due().await?;
                    let due = ws.next_heartbeat_due();
                    tokio::select! {
                        result = self.socket.recv(&mut buffer) => break result.map_err(|_| VoiceError::Io)?,
                        message = ws.stream.next() => {
                            let message = message.ok_or(VoiceError::Closed)?.map_err(|_| VoiceError::WebSocket)?;
                            match ws.handle_message(message).await? {
                                Some(VoiceWsEvent::HeartbeatAck | VoiceWsEvent::Speaking | VoiceWsEvent::ClientDisconnect) | None => {},
                                _ => return Err(VoiceError::InvalidState),
                            }
                        }
                        _ = sleep_until(due) => {},
                    }
                } else { break self.socket.recv(&mut buffer).await.map_err(|_| VoiceError::Io)?; }
            };
            let packet = self.cipher.decrypt(&buffer[..length])?;
            let pcm = self.codec.decode(&packet.opus)?;
            Ok(ReceivedVoiceFrame { header: packet.header, pcm })
        }).await.map_err(|_| VoiceError::Timeout)?
    }

    pub async fn close(&mut self) -> VoiceResult<()> {
        if self.closed {
            return Ok(());
        }
        let result = timeout(self.deadline, async {
            if self.speaking {
                for _ in 0..5 {
                    self.send_opus(&[0xf8, 0xff, 0xfe]).await?;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            if let Some(ws) = &mut self.ws {
                if self.speaking {
                    ws.send(ws.state.speaking(false)?).await?;
                }
                ws.state.close();
                ws.stream
                    .close(None)
                    .await
                    .map_err(|_| VoiceError::WebSocket)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| VoiceError::Timeout)
        .and_then(|result| result);
        self.closed = true;
        self.ws = None;
        result
    }
}

#[derive(Debug, Serialize)]
pub struct VoiceProbeReport {
    pub workload: &'static str,
    pub sent_packet_bytes: usize,
    pub decoded_samples: usize,
    pub decoded_peak: u16,
    pub live_voice_supported: bool,
}

/// CLI-suitable, bounded, hardware-free local worker. PCM is provided by the caller.
/// Reports counts/amplitude only, never audio content or keys.
pub async fn run_loopback_voice_probe(
    endpoint: &str,
    pcm: &[i16],
    deadline: Duration,
) -> VoiceResult<VoiceProbeReport> {
    let mut transport = VoiceTransport::negotiate_loopback(endpoint, deadline).await?;
    let sent_packet_bytes = transport.send_pcm(pcm).await?;
    let received = transport.receive_pcm().await?;
    let report = VoiceProbeReport {
        workload: "local-mock-voice",
        sent_packet_bytes,
        decoded_samples: received.pcm.len(),
        decoded_peak: received
            .pcm
            .iter()
            .map(|sample| sample.unsigned_abs())
            .max()
            .unwrap_or(0),
        live_voice_supported: LIVE_VOICE_SUPPORTED,
    };
    transport.close().await?;
    Ok(report)
}

pub type PcmFrame = [i16; PCM_FRAME_LEN];

#[derive(Debug, Clone, Copy)]
pub struct AudioStart {
    pub capture: bool,
    pub output: bool,
}

/// Nonsecret DAVE progress. It contains no keys, identities or account data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaveWait {
    /// Authenticated transport is connected, but only this member is present.
    Alone,
    ExternalSender,
    Members,
    Group,
    Transition,
    VersionZero,
    CommitRecovery,
    WelcomeRecovery,
}
impl DaveWait {
    pub fn message(self) -> &'static str {
        match self {
            Self::Alone=>"Canal de voz conectado; aguardando outros participantes.",
            Self::ExternalSender=>"DAVE: KeyPackage enviado; aguardando emissor externo (op 25). Mídia bloqueada.",
            Self::Members=>"DAVE: KeyPackage enviado; aguardando outros membros no WS de voz (op 11). Mídia bloqueada.",
            Self::Group=>"DAVE: membros anunciados; aguardando propostas ou Welcome de grupo (op 27/30). Mídia bloqueada.",
            Self::Transition=>"DAVE: chaves preparadas; aguardando execução da transição (op 22). Mídia bloqueada.",
            Self::VersionZero=>"DAVE: servidor negociou versão 0; aguardando upgrade. Mídia bloqueada.",
            Self::CommitRecovery=>"DAVE: Commit rejeitado; recuperação solicitada, aguardando novo grupo. Mídia bloqueada.",
            Self::WelcomeRecovery=>"DAVE: Welcome rejeitado; recuperação solicitada, aguardando novo grupo. Mídia bloqueada.",
        }
    }
}

/// Fixed-size, connection-local counters. No identities, key bytes, payloads,
/// endpoints or arbitrary native error text cross the audio-owner boundary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaveProgress {
    pub key_packages_sent: u16,
    pub external_senders_received: u16,
    pub proposals_received: u16,
    pub commits_received: u16,
    pub welcomes_received: u16,
    pub commits_sent: u16,
    pub ready_sent: u16,
    pub recoveries: u16,
    pub last_rejected_opcode: Option<u8>,
    pub last_recovery_code: Option<&'static str>,
}
impl DaveProgress {
    pub fn ui_message(self) -> String {
        format!(
            "DAVE: tx26={} rx25={} rx27={} rx29={} rx30={} tx28={} tx23={} recuperacoes={}{}",
            self.key_packages_sent,
            self.external_senders_received,
            self.proposals_received,
            self.commits_received,
            self.welcomes_received,
            self.commits_sent,
            self.ready_sent,
            self.recoveries,
            self.last_rejected_opcode
                .map(|op| format!(
                    " | rejeitado_op={op} codigo={}",
                    self.last_recovery_code.unwrap_or("dave_mls_invalid")
                ))
                .unwrap_or_default()
        )
    }
}

/// Local audio lifecycle only; Active does not imply Discord/DAVE compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioSessionPhase {
    Idle,
    Negotiating,
    /// Transport connected, with an honest device state and a nonsecret wait reason.
    AwaitingKeys {
        stage: DaveWait,
        devices_open: bool,
        progress: DaveProgress,
    },
    Active,
    Stopped,
    Failed,
}

/// Explicit, local-only CPAL <-> Opus/AEAD/UDP session. Run and await the entire
/// future on the dedicated audio owner thread's current-thread Tokio runtime;
/// do not move live CPAL streams into a Tokio task on a multithread runtime.
///
/// Both flags false is an inert no-op (no sockets, codecs, timers or hardware).
/// An initially true stop value or a dropped watch sender is also an inert no-op.
/// Otherwise negotiate the local mock before opening requested devices, then
/// capture/send and/or receive/play according to the explicit request. Capture
/// uses the existing eight-frame bounded queue; output backpressure is an error.
/// Incoming packets are authenticated and decoded even when output is disabled.
///
/// Stop is observed during negotiation and between bounded control/data writes.
/// Writes are completed outside select to avoid cancelling a partly written WS
/// message; each write is bounded by two seconds. Media silence is normal: no
/// artificial UDP receive timeout is swallowed. Missing WS heartbeat ACKs, bad
/// packets, codec/device/queue failures terminate the session and are returned.
/// Streams stop on the owner thread before graceful network shutdown. On error,
/// network objects are dropped immediately instead of reusing a failed session.
/// This legacy loopback path does not negotiate DAVE; separate session code owns E2EE.
/// It never connects to an external endpoint; live compatibility remains unverified.
pub async fn run_loopback_audio_session(
    endpoint: &str,
    request: AudioStart,
    stop: tokio::sync::watch::Receiver<bool>,
) -> VoiceResult<()> {
    run_loopback_audio_session_observed(endpoint, request, stop, |_| {}).await
}

/// Observed variant of [`run_loopback_audio_session`], on the same owner thread.
/// `report` runs synchronously there and must be quick and non-panicking; it can
/// update a watch sender and request a GUI repaint without moving CPAL streams.
///
/// Idle is emitted on first poll. An inert request emits Idle -> Stopped only.
/// Negotiating precedes the local WS/UDP handshake. Active is emitted only after
/// `NativeAudio::start_explicit` succeeds, with no known stream error or pending
/// stop. Stopped/Failed is emitted after normal cleanup, according to the result.
/// Dropping the future cancels the session, releases owned streams/sockets via
/// RAII, and emits Stopped (Failed during panic unwinding). Cancellation must
/// also occur on the audio owner thread. No background task retains the devices.
pub async fn run_loopback_audio_session_observed(
    endpoint: &str,
    request: AudioStart,
    stop: tokio::sync::watch::Receiver<bool>,
    report: impl Fn(AudioSessionPhase),
) -> VoiceResult<()> {
    let mut observer = AudioSessionObserver::new(report);
    let result = run_loopback_audio_session_inner(endpoint, request, stop, &observer.report).await;
    observer.finish(&result);
    result
}

// Own the callback across the inner future so cancellation has a terminal report
// even while awaiting negotiation, a bounded send, or graceful network shutdown.
struct AudioSessionObserver<F: Fn(AudioSessionPhase)> {
    report: F,
    terminal: bool,
}

impl<F: Fn(AudioSessionPhase)> AudioSessionObserver<F> {
    fn new(report: F) -> Self {
        let observer = Self {
            report,
            terminal: false,
        };
        (observer.report)(AudioSessionPhase::Idle);
        observer
    }

    fn finish(&mut self, result: &VoiceResult<()>) {
        self.terminal = true;
        (self.report)(if result.is_ok() {
            AudioSessionPhase::Stopped
        } else {
            AudioSessionPhase::Failed
        });
    }
}

impl<F: Fn(AudioSessionPhase)> Drop for AudioSessionObserver<F> {
    fn drop(&mut self) {
        if !self.terminal {
            (self.report)(if std::thread::panicking() {
                AudioSessionPhase::Failed
            } else {
                AudioSessionPhase::Stopped
            });
        }
    }
}

async fn run_loopback_audio_session_inner(
    endpoint: &str,
    request: AudioStart,
    mut stop: tokio::sync::watch::Receiver<bool>,
    report: &impl Fn(AudioSessionPhase),
) -> VoiceResult<()> {
    if (!request.capture && !request.output) || audio_stop_requested(&stop) {
        return Ok(());
    }
    let deadline = Duration::from_secs(2);
    report(AudioSessionPhase::Negotiating);
    let mut transport = tokio::select! {
        biased;
        _ = wait_audio_stop(&mut stop) => return Ok(()),
        result = VoiceTransport::negotiate_loopback(endpoint, deadline) => result?,
    };
    let mut audio = NativeAudio::default();
    let result = if audio_stop_requested(&stop) {
        Ok(())
    } else {
        match audio.start_explicit(request) {
            Ok(()) if audio_stop_requested(&stop) => Ok(()),
            Ok(()) if audio.has_stream_error() => Err(VoiceError::AudioStream),
            Ok(()) => {
                report(AudioSessionPhase::Active);
                pump_loopback_audio(&mut transport, &audio, request, &mut stop).await
            }
            Err(error) => Err(error),
        }
    };
    // Stop both hardware streams even if negotiation finished just as stop arrived
    // or a partially completed device start failed. No async move of the owner.
    let result = with_cleanup_result(result, audio.stop());
    let result = if result.is_ok() {
        with_cleanup_result(result, transport.close().await)
    } else {
        result
    };
    // VoiceTransport::close marks the object closed; drop releases the UDP socket
    // too. Error paths drop the WS/UDP sockets without any further media writes.
    drop(transport);
    drop(audio);
    result
}

fn audio_stop_requested(stop: &tokio::sync::watch::Receiver<bool>) -> bool {
    *stop.borrow() || stop.has_changed().is_err()
}

async fn wait_audio_stop(stop: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        // Drop the watch borrow before awaiting; a held read guard can block
        // the GUI's sender and must never cross an await point.
        if stop.changed().await.is_err() {
            return;
        }
    }
}

fn with_cleanup_result(result: VoiceResult<()>, cleanup: VoiceResult<()>) -> VoiceResult<()> {
    match (result, cleanup) {
        (Ok(()), cleanup) => cleanup,
        (Err(error), Ok(())) => Err(error),
        (Err(cause), Err(cleanup)) => Err(VoiceError::Cleanup {
            cause: Box::new(cause),
            cleanup: Box::new(cleanup),
        }),
    }
}

async fn pump_loopback_audio(
    transport: &mut VoiceTransport,
    audio: &NativeAudio,
    request: AudioStart,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> VoiceResult<()> {
    // Poll the nonblocking CPAL queue on its owner thread; no detached audio/network
    // tasks. Skip missed ticks so delayed I/O cannot create an unbounded catch-up.
    let mut audio_tick = tokio::time::interval(Duration::from_millis(5));
    audio_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut buffer = [0; MAX_VOICE_PACKET + 1];
    loop {
        if audio_stop_requested(stop) {
            return Ok(());
        }
        if audio.has_stream_error() {
            return Err(VoiceError::AudioStream);
        }
        if let Some(ws) = &mut transport.ws {
            timeout(transport.deadline, ws.heartbeat_if_due())
                .await
                .map_err(|_| VoiceError::Timeout)??;
        }
        let heartbeat_due = transport
            .ws
            .as_ref()
            .map(VoiceWsClient::next_heartbeat_due)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(30));
        tokio::select! {
            _ = wait_audio_stop(stop) => return Ok(()),
            message = async {
                match &mut transport.ws {
                    Some(ws) => ws.stream.next().await,
                    None => std::future::pending().await,
                }
            } => {
                let message = message.ok_or(VoiceError::Closed)?.map_err(|_| VoiceError::WebSocket)?;
                let ws = transport.ws.as_mut().ok_or(VoiceError::InvalidState)?;
                let event = timeout(transport.deadline, ws.handle_message(message)).await
                    .map_err(|_| VoiceError::Timeout)??;
                match event {
                    Some(VoiceWsEvent::HeartbeatAck | VoiceWsEvent::Speaking | VoiceWsEvent::ClientDisconnect) | None => {},
                    _ => return Err(VoiceError::InvalidState),
                }
            }
            _ = sleep_until(heartbeat_due) => {},
            received = transport.socket.recv(&mut buffer) => {
                let length = received.map_err(|_| VoiceError::Io)?;
                let packet = transport.cipher.decrypt(&buffer[..length])?;
                let pcm = transport.codec.decode(&packet.opus)?;
                if request.output { audio.queue_output(&pcm)?; }
            }
            _ = audio_tick.tick() => {
                if request.capture && audio.capture_available() {
                    if let Some(frame) = audio.try_capture_frame()? {
                        // Complete the bounded send outside select. Cancellation
                        // only occurs when terminating and dropping this session.
                        transport.send_pcm(&frame).await?;
                    }
                }
            }
        }
    }
}

// Owner-thread accumulator only; the CPAL callback still consumes fixed chunks
// from the existing bounded channel and never borrows or locks this object.
struct PlaybackFrames {
    frame: PcmFrame,
    length: usize,
}
impl Default for PlaybackFrames {
    fn default() -> Self {
        Self {
            frame: [0; PCM_FRAME_LEN],
            length: 0,
        }
    }
}
impl PlaybackFrames {
    fn clear(&mut self) {
        self.frame.fill(0);
        self.length = 0;
    }
}
impl Drop for PlaybackFrames {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Submission to the software FIFO, not proof of physical playback. Full drops
/// a new complete 20 ms block; it is ordinary realtime loss, not a device error.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PlaybackOutcome {
    pub queued_frames: usize,
    pub dropped_frames: usize,
}

#[derive(Clone, Copy)]
struct CaptureFrame {
    pcm: PcmFrame,
    epoch: u64,
}
impl From<PcmFrame> for CaptureFrame {
    fn from(pcm: PcmFrame) -> Self {
        Self { pcm, epoch: 0 }
    }
}

/// Inert by default; only `start_explicit` enumerates devices and opens hardware.
/// The UI/worker must call it exclusively in response to an explicit user start.
#[derive(Default)]
pub struct NativeAudio {
    input_stream: Option<cpal::Stream>,
    output_stream: Option<cpal::Stream>,
    capture: Option<Receiver<CaptureFrame>>,
    output: Option<SyncSender<PcmFrame>>,
    playback: std::cell::RefCell<PlaybackFrames>,
    failed: Arc<AtomicBool>,
    control: Option<Arc<crate::audio_control::Control>>,
    monitor: bool,
    revision: u64,
    telemetry_lease: Option<TelemetryLease>,
    applied_request: Option<AudioStart>,
    processor: std::cell::RefCell<crate::audio_process::Processor>,
    processor_epoch: std::cell::Cell<u64>,
}

impl NativeAudio {
    pub fn is_running(&self) -> bool {
        self.input_stream.is_some() || self.output_stream.is_some()
    }
    pub fn has_stream_error(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    pub fn with_controls(control: Arc<crate::audio_control::Control>, monitor: bool) -> Self {
        Self {
            control: Some(control),
            monitor,
            ..Default::default()
        }
    }
    pub(crate) fn capture_enabled(&self) -> bool {
        self.capture_available()
            && self.control.as_ref().is_none_or(|c| {
                let p = c.parameters();
                self.monitor || (!p.muted && !p.deafened)
            })
    }
    pub fn capture_available(&self) -> bool {
        self.capture.is_some()
    }
    pub fn transmitting(&self) -> bool {
        self.control.is_none() || self.processor.borrow().transmitting()
    }
    fn requested(&self, request: AudioStart) -> AudioStart {
        if self.monitor {
            return AudioStart {
                capture: true,
                output: true,
            };
        }
        if let Some(control) = &self.control {
            let p = control.parameters();
            AudioStart {
                capture: !p.muted && !p.deafened,
                output: request.output,
            }
        } else {
            request
        }
    }
    pub fn start_explicit(&mut self, request: AudioStart) -> VoiceResult<()> {
        if self.is_running() {
            return Err(VoiceError::AudioAlreadyStarted);
        }
        let request = self.requested(request);
        let mut pending = Self::open(request, self.control.clone(), self.monitor)?;
        std::mem::swap(self, &mut pending);
        drop(pending);
        self.telemetry_lease = self.control.clone().map(TelemetryLease);
        if let Some(c) = &self.control {
            c.set_error(None);
            c.opened(self.capture.is_some(), self.output.is_some());
        }
        Ok(())
    }
    /// Device changes are applied once on this owner. Build the replacement
    /// first: failure preserves old streams and never retries on every tick.
    pub fn refresh_controls(&mut self, request: AudioStart) {
        self.refresh_controls_using(request, Self::open)
    }
    fn refresh_controls_using(
        &mut self,
        request: AudioStart,
        open: impl FnOnce(
            AudioStart,
            Option<Arc<crate::audio_control::Control>>,
            bool,
        ) -> VoiceResult<Self>,
    ) {
        let Some(control) = self.control.clone() else {
            return;
        };
        let next = self.requested(request);
        let revision = control.revision();
        if self.revision == revision
            && self
                .applied_request
                .is_some_and(|r| r.capture == next.capture && r.output == next.output)
        {
            return;
        }
        self.revision = revision;
        self.applied_request = Some(next);
        match open(next, Some(control.clone()), self.monitor) {
            Ok(mut pending) => {
                // Both owners remain on the same thread. No MLS/socket reset.
                let _ = self.stop();
                std::mem::swap(self, &mut pending);
                drop(pending);
                self.telemetry_lease = self.control.clone().map(TelemetryLease);
                control.set_error(None);
                control.opened(self.capture.is_some(), self.output.is_some());
            }
            Err(_) => control.set_error(Some(crate::audio_control::AudioError::ApplyFailed)),
        }
    }
    fn open(
        request: AudioStart,
        control: Option<Arc<crate::audio_control::Control>>,
        monitor: bool,
    ) -> VoiceResult<Self> {
        if !request.capture && !request.output {
            return Err(VoiceError::AudioNotRequested);
        }
        let host = cpal::default_host();
        let failed = Arc::new(AtomicBool::new(false));
        let snapshot = control.as_ref().map(|c| c.device_snapshot());
        let settings = snapshot.as_ref().map(|(s, _)| s);
        let mut pending = Self {
            failed: failed.clone(),
            revision: snapshot.as_ref().map_or(0, |(_, revision)| *revision),
            control: control.clone(),
            monitor,
            applied_request: Some(request),
            ..Default::default()
        };
        if request.capture {
            let device = select_audio_device(
                &host,
                true,
                settings.as_ref().and_then(|s| s.input_device.as_deref()),
            )?;
            let config = supported_audio_config(&device, true)?;
            let (sender, receiver) = mpsc::sync_channel(8);
            let stream = match config.sample_format() {
                cpal::SampleFormat::I16 => build_capture::<i16>(
                    &device,
                    &config.config(),
                    sender,
                    failed.clone(),
                    control.clone(),
                    monitor,
                )?,
                cpal::SampleFormat::F32 => build_capture::<f32>(
                    &device,
                    &config.config(),
                    sender,
                    failed.clone(),
                    control.clone(),
                    monitor,
                )?,
                _ => return Err(VoiceError::AudioUnavailable),
            };
            pending.input_stream = Some(stream);
            pending.capture = Some(receiver);
        }
        if request.output {
            let device = select_audio_device(
                &host,
                false,
                settings.as_ref().and_then(|s| s.output_device.as_deref()),
            )?;
            let config = supported_audio_config(&device, false)?;
            let (sender, receiver) = mpsc::sync_channel(8);
            let stream = match config.sample_format() {
                cpal::SampleFormat::I16 => build_output::<i16>(
                    &device,
                    &config.config(),
                    receiver,
                    failed.clone(),
                    control.clone(),
                    monitor,
                )?,
                cpal::SampleFormat::F32 => build_output::<f32>(
                    &device,
                    &config.config(),
                    receiver,
                    failed.clone(),
                    control.clone(),
                    monitor,
                )?,
                _ => return Err(VoiceError::AudioUnavailable),
            };
            pending.output_stream = Some(stream);
            pending.output = Some(sender);
        }
        for stream in [
            pending.input_stream.as_ref(),
            pending.output_stream.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            stream.play().map_err(|_| VoiceError::AudioStream)?;
        }
        Ok(pending)
    }

    pub fn try_capture_frame(&self) -> VoiceResult<Option<PcmFrame>> {
        self.try_controlled_capture()
            .map(|v| v.map(|(frame, _)| frame))
    }
    pub(crate) fn capture_valid(&self, epoch: u64) -> bool {
        self.control.as_ref().is_none_or(|c| {
            let current = c.capture_epoch();
            let p = c.parameters();
            current == epoch && current % 2 == 0 && (self.monitor || (!p.muted && !p.deafened))
        })
    }
    pub(crate) fn discard_capture(&self) {
        self.drain_capture_queue();
        self.processor.borrow_mut().reset();
    }
    /// Drop waiting-room samples without destroying filter/gate warm-up.
    /// Full discard_capture still resets DSP at privacy/recovery boundaries.
    pub(crate) fn drain_capture_queue(&self) {
        if let Some(receiver) = &self.capture {
            for _ in 0..8 {
                if receiver.try_recv().is_err() {
                    break;
                }
            }
        }
    }
    pub(crate) fn try_controlled_capture(&self) -> VoiceResult<Option<(PcmFrame, u64)>> {
        if self.has_stream_error() {
            return Err(VoiceError::AudioStream);
        }
        let receiver = self.capture.as_ref().ok_or(VoiceError::AudioNotRequested)?;
        // Discard obsolete capture epochs, bounded by the eight-frame queue.
        // A mute/device transition cannot expose a queued earlier frame later.
        let epoch = self.control.as_ref().map_or(0, |c| c.capture_epoch());
        if self.processor_epoch.replace(epoch) != epoch {
            self.processor.borrow_mut().reset();
        }
        for _ in 0..8 {
            match receiver.try_recv() {
                Ok(mut frame) => {
                    if frame.epoch != epoch || epoch % 2 != 0 {
                        continue;
                    }
                    if let Some(control) = &self.control {
                        self.processor.borrow_mut().process(
                            &mut frame.pcm,
                            control,
                            self.monitor,
                        )?;
                    }
                    if !self.capture_valid(epoch) {
                        continue;
                    }
                    return Ok(Some((frame.pcm, epoch)));
                }
                Err(TryRecvError::Empty) => return Ok(None),
                Err(TryRecvError::Disconnected) => return Err(VoiceError::AudioStream),
            }
        }
        Ok(None)
    }

    /// Keep the existing eight-block FIFO (160 ms of PCM) and one fixed partial
    /// block. On overload, drop each NEW complete block without waiting/retrying;
    /// keep only the trailing partial for the next call. Never requeue a rejected
    /// block or report it as submitted. Receiver/CPAL failure remains fatal.
    pub fn queue_output(&self, pcm: &[i16]) -> VoiceResult<PlaybackOutcome> {
        if self.has_stream_error() {
            return Err(VoiceError::AudioStream);
        }
        if pcm.is_empty() || pcm.len() > MAX_DECODED_PCM_LEN || pcm.len() % CHANNELS != 0 {
            return Err(VoiceError::InvalidPcm);
        }
        let sender = self.output.as_ref().ok_or(VoiceError::AudioNotRequested)?;
        let mut pending = self.playback.borrow_mut();
        let mut remaining = pcm;
        let mut outcome = PlaybackOutcome::default();
        while !remaining.is_empty() {
            let start = pending.length;
            let count = (PCM_FRAME_LEN - start).min(remaining.len());
            pending.frame[start..start + count].copy_from_slice(&remaining[..count]);
            pending.length += count;
            remaining = &remaining[count..];
            if pending.length == PCM_FRAME_LEN {
                let frame = pending.frame;
                pending.length = 0;
                match sender.try_send(frame) {
                    Ok(()) => outcome.queued_frames += 1,
                    Err(TrySendError::Full(_)) => outcome.dropped_frames += 1,
                    Err(TrySendError::Disconnected(_)) => {
                        pending.clear();
                        return Err(VoiceError::AudioStream);
                    }
                }
            }
        }
        Ok(outcome)
    }

    /// Pause and drop both streams and all queued audio, including on pause failure.
    pub fn stop(&mut self) -> VoiceResult<()> {
        let mut result = Ok(());
        for stream in [self.input_stream.take(), self.output_stream.take()]
            .into_iter()
            .flatten()
        {
            if stream.pause().is_err() {
                result = Err(VoiceError::AudioStream);
            }
        }
        self.capture = None;
        self.playback.get_mut().clear();
        self.output = None;
        self.processor.get_mut().reset();
        self.telemetry_lease = None;
        result
    }
}

struct TelemetryLease(Arc<crate::audio_control::Control>);
impl Drop for TelemetryLease {
    fn drop(&mut self) {
        self.0.closed();
    }
}

fn select_audio_device(
    host: &cpal::Host,
    input: bool,
    id: Option<&str>,
) -> VoiceResult<cpal::Device> {
    let Some(id) = id else {
        return if input {
            host.default_input_device()
        } else {
            host.default_output_device()
        }
        .ok_or(VoiceError::AudioUnavailable);
    };
    let devices = if input {
        host.input_devices()
    } else {
        host.output_devices()
    }
    .map_err(|_| VoiceError::AudioUnavailable)?;
    devices
        .take(256)
        .find(|d| d.id().is_ok_and(|key| key.to_string() == id))
        .ok_or(VoiceError::AudioUnavailable)
}
fn supported_audio_config(
    device: &cpal::Device,
    capture: bool,
) -> VoiceResult<cpal::SupportedStreamConfig> {
    let configs: Vec<_> = if capture {
        device
            .supported_input_configs()
            .map_err(|_| VoiceError::AudioUnavailable)?
            .take(128)
            .collect()
    } else {
        device
            .supported_output_configs()
            .map_err(|_| VoiceError::AudioUnavailable)?
            .take(128)
            .collect()
    };
    configs
        .into_iter()
        .filter(|config| {
            matches!(config.channels(), 1 | 2)
                && matches!(
                    config.sample_format(),
                    cpal::SampleFormat::I16 | cpal::SampleFormat::F32
                )
        })
        .find_map(|config| config.try_with_sample_rate(SAMPLE_RATE))
        .ok_or(VoiceError::AudioUnavailable)
}

fn build_capture<T>(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    sender: SyncSender<CaptureFrame>,
    failed: Arc<AtomicBool>,
    control: Option<Arc<crate::audio_control::Control>>,
    monitor: bool,
) -> VoiceResult<cpal::Stream>
where
    T: cpal::SizedSample,
    i16: cpal::FromSample<T>,
{
    let mut frame = [0; PCM_FRAME_LEN];
    let mut position = 0;
    let channels = config.channels as usize;
    let mut epoch = control.as_ref().map_or(0, |c| c.capture_epoch());
    device
        .build_input_stream::<T, _, _>(
            config,
            move |data, _| {
                let current = control.as_ref().map_or(0, |c| c.capture_epoch());
                if current != epoch {
                    frame.fill(0);
                    position = 0;
                    epoch = current;
                }
                let muted = control.as_ref().is_some_and(|c| {
                    let p = c.parameters();
                    (p.muted || p.deafened) && !monitor
                });
                for input in data.chunks_exact(channels) {
                    let left = if muted {
                        0
                    } else {
                        input[0].to_sample::<i16>()
                    };
                    let right = if muted {
                        0
                    } else if channels == 1 {
                        left
                    } else {
                        input[1].to_sample::<i16>()
                    };
                    frame[position] = left;
                    frame[position + 1] = right;
                    position += 2;
                    if position == PCM_FRAME_LEN {
                        let _ = sender.try_send(CaptureFrame { pcm: frame, epoch });
                        position = 0;
                    }
                }
            },
            move |_| {
                failed.store(true, Ordering::Relaxed);
            },
            Some(Duration::from_secs(2)),
        )
        .map_err(|_| VoiceError::AudioStream)
}

fn build_output<T>(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    receiver: Receiver<PcmFrame>,
    failed: Arc<AtomicBool>,
    control: Option<Arc<crate::audio_control::Control>>,
    monitor: bool,
) -> VoiceResult<cpal::Stream>
where
    T: cpal::SizedSample + cpal::FromSample<i16>,
{
    let mut frame = [0; PCM_FRAME_LEN];
    let mut position = PCM_FRAME_LEN;
    let channels = config.channels as usize;
    device
        .build_output_stream::<T, _, _>(
            config,
            move |data, _| {
                let volume = control.as_ref().map_or(1., |c| c.output_gain(monitor));
                for output in data.chunks_exact_mut(channels) {
                    if position == PCM_FRAME_LEN {
                        match receiver.try_recv() {
                            Ok(next) => {
                                frame = next;
                                position = 0;
                            }
                            Err(_) => {
                                output.fill(T::from_sample(0_i16));
                                continue;
                            }
                        }
                    }
                    if channels == 1 {
                        let mixed =
                            ((frame[position] as i32 + frame[position + 1] as i32) / 2) as i16;
                        output[0] = T::from_sample(crate::audio_process::gain(mixed, volume));
                    } else {
                        output[0] =
                            T::from_sample(crate::audio_process::gain(frame[position], volume));
                        output[1] =
                            T::from_sample(crate::audio_process::gain(frame[position + 1], volume));
                    }
                    position += 2;
                }
            },
            move |_| {
                failed.store(true, Ordering::Relaxed);
            },
            Some(Duration::from_secs(2)),
        )
        .map_err(|_| VoiceError::AudioStream)
}

#[cfg(test)]
mod tests {
    #[test]
    fn solo_queue_drain_preserves_voice_gate_until_explicit_privacy_reset() {
        use crate::audio_control::{Control,Settings,InputProfile,NoiseSuppression};
        let control=Arc::new(Control::new(Settings{muted:false,profile:InputProfile::Custom,suppression:NoiseSuppression::Off,sensitivity:0.7,..Default::default()}));
        let (tx,rx)=mpsc::sync_channel(8);
        let audio=NativeAudio{capture:Some(rx),control:Some(control.clone()),..Default::default()};
        let push=|value|tx.send(CaptureFrame{pcm:[value;PCM_FRAME_LEN],epoch:control.capture_epoch()}).unwrap();
        push(6000);audio.try_controlled_capture().unwrap();assert!(audio.transmitting());
        push(1234);audio.drain_capture_queue();assert!(audio.transmitting());
        assert!(audio.try_controlled_capture().unwrap().is_none(),"waiting audio must not survive queue drain");
        // Below opening threshold, above hysteresis threshold: an ordinary solo
        // tick must retain the gate history rather than treating it as a reset.
        push(700);audio.try_controlled_capture().unwrap();assert!(audio.transmitting(),"solo drain must preserve DSP history");
        audio.discard_capture();assert!(!audio.transmitting(),"privacy discard must still reset DSP");
        push(700);let(pcm,_)=audio.try_controlled_capture().unwrap().unwrap();assert!(pcm.iter().all(|s|*s==0));
    }
    #[test]
    fn audio_controls_encoder_reset_removes_cancelled_frame_memory() {
        let mut codec = OpusCodec::new().unwrap();
        let old:PcmFrame = std::array::from_fn(|i| ((i as f32 * 0.11).sin() * 12000.) as i16);
        let _ = codec.encode(&old).unwrap();
        codec.reset_encoder().unwrap();
        let current = codec.encode(&[0; PCM_FRAME_LEN]).unwrap();
        let mut fresh = OpusCodec::new().unwrap();
        assert_eq!(current, fresh.encode(&[0; PCM_FRAME_LEN]).unwrap());
    }
    #[test]
    fn audio_controls_new_selection_during_open_remains_pending_and_dsp_resets_after_privacy_change(
    ) {
        use crate::audio_control::{Control, InputProfile, NoiseSuppression, Settings};
        let control = Arc::new(Control::new(Settings {
            muted: false,
            profile: InputProfile::Studio,
            ..Default::default()
        }));
        let request = AudioStart {
            capture: true,
            output: true,
        };
        let mut audio = NativeAudio {
            control: Some(control.clone()),
            revision: control.revision(),
            applied_request: Some(request),
            ..Default::default()
        };
        let mut settings = control.settings();
        settings.input_device = Some("synthetic-B".into());
        control.update(&settings).unwrap();
        audio.refresh_controls_using(request, |request, control, monitor| {
            let c = control.as_ref().unwrap();
            let (_, version) = c.device_snapshot();
            let mut latest = c.settings();
            latest.input_device = Some("synthetic-C".into());
            c.update(&latest).unwrap();
            Ok(NativeAudio {
                control,
                monitor,
                revision: version,
                applied_request: Some(request),
                ..Default::default()
            })
        });
        assert!(audio.revision < control.revision());
        let mut retried = false;
        audio.refresh_controls_using(request, |_, _, _| {
            retried = true;
            Err(VoiceError::AudioUnavailable)
        });
        assert!(retried);
        // Reset clears filter overlap and gate even if mute/unmute fit between ticks.
        let (tx, rx) = mpsc::sync_channel(8);
        audio.capture = Some(rx);
        settings = control.settings();
        settings.input_device = None;
        settings.suppression = NoiseSuppression::Speex;
        settings.profile = InputProfile::Custom;
        settings.sensitivity = 0.;
        control.update(&settings).unwrap();
        tx.send(CaptureFrame {
            pcm: [5000; PCM_FRAME_LEN],
            epoch: control.capture_epoch(),
        })
        .unwrap();
        let _ = audio.try_capture_frame().unwrap();
        settings.muted = true;
        control.update(&settings).unwrap();
        settings.muted = false;
        settings.profile = InputProfile::Studio;
        control.update(&settings).unwrap();
        tx.send(CaptureFrame {
            pcm: [0; PCM_FRAME_LEN],
            epoch: control.capture_epoch(),
        })
        .unwrap();
        assert_eq!(
            audio.try_capture_frame().unwrap().unwrap(),
            [0; PCM_FRAME_LEN]
        );
    }
    #[test]
    fn audio_controls_capture_epochs_discard_old_pcm_across_mute_and_device_switch() {
        use crate::audio_control::{Control, InputProfile, Settings};
        let control = Arc::new(Control::new(Settings {
            muted: false,
            profile: InputProfile::Studio,
            ..Default::default()
        }));
        let (tx, rx) = mpsc::sync_channel(8);
        let audio = NativeAudio {
            capture: Some(rx),
            control: Some(control.clone()),
            ..Default::default()
        };
        tx.send(CaptureFrame {
            pcm: [111; PCM_FRAME_LEN],
            epoch: control.capture_epoch(),
        })
        .unwrap();
        let mut settings = control.settings();
        settings.muted = true;
        control.update(&settings).unwrap();
        settings.muted = false;
        control.update(&settings).unwrap();
        tx.send(CaptureFrame {
            pcm: [222; PCM_FRAME_LEN],
            epoch: control.capture_epoch(),
        })
        .unwrap();
        assert_eq!(
            audio.try_capture_frame().unwrap().unwrap(),
            [222; PCM_FRAME_LEN]
        );
        let stale = control.capture_epoch();
        settings.input_device = Some("synthetic-new-id".into());
        control.update(&settings).unwrap();
        tx.send(CaptureFrame {
            pcm: [333; PCM_FRAME_LEN],
            epoch: stale,
        })
        .unwrap();
        assert!(audio.try_capture_frame().unwrap().is_none());
    }
    #[test]
    fn audio_controls_failed_device_replacement_keeps_queue_and_is_not_retried_per_tick() {
        use crate::audio_control::{AudioError, Control, Settings};
        let control = Arc::new(Control::new(Settings::default()));
        let request = AudioStart {
            capture: false,
            output: true,
        };
        let (tx, rx) = mpsc::sync_channel(8);
        let mut audio = NativeAudio {
            output: Some(tx),
            control: Some(control.clone()),
            revision: control.revision(),
            applied_request: Some(request),
            ..Default::default()
        };
        let mut settings = control.settings();
        settings.output_device = Some("synthetic-missing".into());
        control.update(&settings).unwrap();
        let mut attempts = 0;
        audio.refresh_controls_using(request, |_, _, _| {
            attempts += 1;
            Err(VoiceError::AudioUnavailable)
        });
        for _ in 0..10 {
            audio.refresh_controls_using(request, |_, _, _| {
                attempts += 1;
                panic!("must not reopen every tick")
            });
        }
        assert_eq!(attempts, 1);
        assert_eq!(control.telemetry().error, Some(AudioError::ApplyFailed));
        audio.queue_output(&[999; PCM_FRAME_LEN]).unwrap();
        assert_eq!(rx.try_recv().unwrap(), [999; PCM_FRAME_LEN]);
    }
    use super::*;
    #[test]
    fn receive_nonce_byte_orders_cross_256_without_accepting_replays_or_bad_tags() {
        for little in [false, true] {
            let key = [29; 32];
            let reference = XChaCha20Poly1305::new((&key).into());
            let seal = |counter: u32| {
                let header = RtpHeader {
                    sequence: counter as u16,
                    timestamp: counter.wrapping_mul(960),
                    ssrc: 42,
                }
                .to_bytes();
                let suffix = if little {
                    counter.to_le_bytes()
                } else {
                    counter.to_be_bytes()
                };
                let mut nonce = [0; 24];
                nonce[..4].copy_from_slice(&suffix);
                let mut wire = header.to_vec();
                wire.extend_from_slice(
                    &reference
                        .encrypt(
                            XNonce::from_slice(&nonce),
                            Payload {
                                msg: &[0x78, 1, 2],
                                aad: &header,
                            },
                        )
                        .unwrap(),
                );
                wire.extend_from_slice(&suffix);
                wire
            };
            let mut receiver = VoiceCipher::new_dave(key);
            for counter in 0..768u32 {
                let wire = seal(counter);
                assert_eq!(
                    receiver
                        .decrypt(&wire)
                        .unwrap_or_else(|error| panic!(
                            "little={little}, counter={counter}: {error}"
                        ))
                        .opus,
                    [0x78, 1, 2]
                );
            }
            for counter in [0, 1, 127, 255, 256, 511, 767] {
                assert!(matches!(
                    receiver.decrypt(&seal(counter)),
                    Err(VoiceError::Replay)
                ));
            }
            let valid = seal(768);
            let mut corrupt = valid.clone();
            corrupt[12] ^= 1;
            assert!(matches!(
                receiver.decrypt(&corrupt),
                Err(VoiceError::Authentication)
            ));
            assert!(
                receiver.decrypt(&valid).is_ok(),
                "failed tag must not consume either replay window"
            );
        }
    }
    #[test]
    fn opus_receive_accepts_valid_packet_durations_beyond_twenty_ms() {
        for samples in [120, 240, 480, 960, 1920, 2880] {
            let mut encoder =
                opus::Encoder::new(SAMPLE_RATE, opus::Channels::Mono, opus::Application::Voip)
                    .unwrap();
            let input: Vec<i16> = (0..samples)
                .map(|n| ((n as f32 * 0.06).sin() * 10000.) as i16)
                .collect();
            let mut encoded = vec![0; MAX_OPUS_PACKET];
            let length = encoder.encode(&input, &mut encoded).unwrap();
            encoded.truncate(length);
            let pcm = OpusCodec::new()
                .unwrap()
                .decode(&encoded)
                .unwrap_or_else(|error| {
                    panic!("valid {samples}-sample Opus packet rejected: {error}")
                });
            assert_eq!(pcm.len(), samples * CHANNELS);
        }
        let mut encoder =
            opus::Encoder::new(SAMPLE_RATE, opus::Channels::Mono, opus::Application::Voip).unwrap();
        let mut packet = vec![0; MAX_OPUS_PACKET];
        let length = encoder.encode(&[1000; FRAME_SAMPLES], &mut packet).unwrap();
        packet.truncate(length);
        let mut combined = vec![0; MAX_OPUS_PACKET];
        let length = opus::Repacketizer::new()
            .unwrap()
            .combine(&[packet.as_slice(); 6], &mut combined)
            .unwrap();
        combined.truncate(length);
        assert_eq!(
            OpusCodec::new().unwrap().decode(&combined).unwrap().len(),
            MAX_DECODED_PCM_LEN
        );
    }
    #[test]
    fn playback_accumulates_short_packets_and_splits_long_without_padding_or_loss() {
        let (tx, rx) = mpsc::sync_channel(8);
        let mut audio = NativeAudio {
            output: Some(tx),
            ..Default::default()
        };
        audio.queue_output(&vec![11; PCM_FRAME_LEN / 2]).unwrap();
        assert!(rx.try_recv().is_err());
        audio.queue_output(&vec![22; PCM_FRAME_LEN / 2]).unwrap();
        let frame = rx.try_recv().unwrap();
        assert!(frame[..PCM_FRAME_LEN / 2].iter().all(|x| *x == 11));
        assert!(frame[PCM_FRAME_LEN / 2..].iter().all(|x| *x == 22));
        audio.queue_output(&vec![33; PCM_FRAME_LEN * 3]).unwrap();
        for _ in 0..3 {
            assert!(rx.try_recv().unwrap().iter().all(|x| *x == 33));
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn playback_backpressure_drops_only_complete_new_frames_and_keeps_tail() {
        let (tx, rx) = mpsc::sync_channel(8);
        let mut audio = NativeAudio {
            output: Some(tx),
            ..Default::default()
        };
        for value in 1..=8 {
            audio.queue_output(&[value; PCM_FRAME_LEN]).unwrap();
        }
        audio.queue_output(&[90; PCM_FRAME_LEN / 2]).unwrap();
        assert_eq!(
            audio.queue_output(&[91; MAX_DECODED_PCM_LEN]).unwrap(),
            PlaybackOutcome {
                queued_frames: 0,
                dropped_frames: 6
            }
        );
        assert_eq!(audio.playback.borrow().length, PCM_FRAME_LEN / 2);
        for value in 1..=8 {
            assert_eq!(rx.try_recv().unwrap(), [value; PCM_FRAME_LEN]);
        }
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        audio.queue_output(&[92; PCM_FRAME_LEN / 2]).unwrap();
        let resumed = rx.try_recv().unwrap();
        assert_eq!(&resumed[..PCM_FRAME_LEN / 2], &[91; PCM_FRAME_LEN / 2]);
        assert_eq!(&resumed[PCM_FRAME_LEN / 2..], &[92; PCM_FRAME_LEN / 2]);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        audio.queue_output(&[93; PCM_FRAME_LEN / 2]).unwrap();
        audio.stop().unwrap();
        let pending = audio.playback.borrow();
        assert_eq!(pending.length, 0);
        assert!(pending.frame.iter().all(|sample| *sample == 0));
    }

    #[test]
    fn playback_sustained_overload_is_bounded_and_keeps_stream_errors_fatal() {
        let (tx, rx) = mpsc::sync_channel(8);
        let audio = NativeAudio {
            output: Some(tx),
            ..Default::default()
        };
        for value in 1..=8 {
            assert_eq!(
                audio.queue_output(&[value; PCM_FRAME_LEN]).unwrap(),
                PlaybackOutcome {
                    queued_frames: 1,
                    dropped_frames: 0
                }
            );
        }
        // Over two minutes of synthetic bursts without a consumer: no waiting,
        // growing buffer, retries or stale partials. The same eight blocks stay.
        for _ in 0..1024 {
            assert_eq!(
                audio.queue_output(&[99; MAX_DECODED_PCM_LEN]).unwrap(),
                PlaybackOutcome {
                    queued_frames: 0,
                    dropped_frames: 6
                }
            );
            assert_eq!(audio.playback.borrow().length, 0);
        }
        for value in 1..=8 {
            assert_eq!(rx.try_recv().unwrap(), [value; PCM_FRAME_LEN]);
        }
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(
            audio.queue_output(&[]),
            Err(VoiceError::InvalidPcm)
        ));
        assert!(matches!(
            audio.queue_output(&[0; 1]),
            Err(VoiceError::InvalidPcm)
        ));
        assert!(matches!(
            audio.queue_output(&[0; MAX_DECODED_PCM_LEN + CHANNELS]),
            Err(VoiceError::InvalidPcm)
        ));
        audio.failed.store(true, Ordering::Relaxed);
        assert!(matches!(
            audio.queue_output(&[0; PCM_FRAME_LEN]),
            Err(VoiceError::AudioStream)
        ));
        audio.failed.store(false, Ordering::Relaxed);
        audio.queue_output(&[7; PCM_FRAME_LEN / 2]).unwrap();
        drop(rx);
        assert!(matches!(
            audio.queue_output(&[8; PCM_FRAME_LEN / 2]),
            Err(VoiceError::AudioStream)
        ));
        assert_eq!(audio.playback.borrow().length, 0);
        assert!(audio
            .playback
            .borrow()
            .frame
            .iter()
            .all(|sample| *sample == 0));
    }

    fn packet(sequence: u16) -> VoicePacket {
        VoicePacket {
            header: RtpHeader {
                sequence,
                timestamp: 960,
                ssrc: 42,
            },
            opus: vec![0xf8, 0xff, 0xfe],
        }
    }

    #[tokio::test]
    async fn observed_audio_noop_reports_idle_stopped_without_active_or_hardware() {
        let phases = std::cell::RefCell::new(Vec::new());
        let (_sender, stop) = tokio::sync::watch::channel(false);
        run_loopback_audio_session_observed(
            "no-network-or-hardware",
            AudioStart {
                capture: false,
                output: false,
            },
            stop,
            |phase| phases.borrow_mut().push(phase),
        )
        .await
        .unwrap();
        assert_eq!(
            *phases.borrow(),
            [AudioSessionPhase::Idle, AudioSessionPhase::Stopped]
        );

        phases.borrow_mut().clear();
        let (_sender, stop) = tokio::sync::watch::channel(true);
        run_loopback_audio_session_observed(
            "no-network-or-hardware",
            AudioStart {
                capture: true,
                output: true,
            },
            stop,
            |phase| phases.borrow_mut().push(phase),
        )
        .await
        .unwrap();
        assert_eq!(
            *phases.borrow(),
            [AudioSessionPhase::Idle, AudioSessionPhase::Stopped]
        );
    }

    #[tokio::test]
    async fn observed_audio_invalid_endpoint_reports_failed_before_hardware() {
        let phases = std::cell::RefCell::new(Vec::new());
        let (_sender, stop) = tokio::sync::watch::channel(false);
        let result = run_loopback_audio_session_observed(
            "ws://192.0.2.1:5000",
            AudioStart {
                capture: true,
                output: true,
            },
            stop,
            |phase| phases.borrow_mut().push(phase),
        )
        .await;
        assert!(matches!(result, Err(VoiceError::NonLocalEndpoint)));
        assert_eq!(
            *phases.borrow(),
            [
                AudioSessionPhase::Idle,
                AudioSessionPhase::Negotiating,
                AudioSessionPhase::Failed
            ]
        );
    }

    #[tokio::test]
    async fn observed_audio_future_cancellation_reports_stopped_before_hardware() {
        timeout(Duration::from_secs(1), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("ws://{}", listener.local_addr().unwrap());
            let phases = std::cell::RefCell::new(Vec::new());
            let (_sender, stop) = tokio::sync::watch::channel(false);
            let mut session = Box::pin(run_loopback_audio_session_observed(
                &endpoint,
                AudioStart {
                    capture: true,
                    output: true,
                },
                stop,
                |phase| phases.borrow_mut().push(phase),
            ));
            let (socket, _) = tokio::select! {
                result = &mut session => panic!("session exited before cancellation: {result:?}"),
                accepted = listener.accept() => accepted.unwrap(),
            };
            assert_eq!(
                *phases.borrow(),
                [AudioSessionPhase::Idle, AudioSessionPhase::Negotiating]
            );
            // The peer has not completed a WS upgrade, so cancellation cannot
            // initialize hardware. Dropping is distinct from the stop-watch path.
            drop(session);
            assert_eq!(
                *phases.borrow(),
                [
                    AudioSessionPhase::Idle,
                    AudioSessionPhase::Negotiating,
                    AudioSessionPhase::Stopped
                ]
            );
            drop(socket);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn audio_session_initially_idle_is_inert_without_hardware() {
        let (sender, stop) = tokio::sync::watch::channel(false);
        // An invalid endpoint would fail if this no-op touched the network.
        run_loopback_audio_session(
            "no-network-or-hardware",
            AudioStart {
                capture: false,
                output: false,
            },
            stop,
        )
        .await
        .unwrap();
        drop(sender);

        let (_sender, stop) = tokio::sync::watch::channel(true);
        run_loopback_audio_session(
            "no-network-or-hardware",
            AudioStart {
                capture: true,
                output: true,
            },
            stop,
        )
        .await
        .unwrap();

        let (sender, stop) = tokio::sync::watch::channel(false);
        drop(sender);
        run_loopback_audio_session(
            "no-network-or-hardware",
            AudioStart {
                capture: true,
                output: true,
            },
            stop,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn audio_session_stop_cancels_negotiation_before_opening_hardware() {
        timeout(Duration::from_secs(1), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("ws://{}", listener.local_addr().unwrap());
            let (sender, stop) = tokio::sync::watch::channel(false);
            let phases = std::cell::RefCell::new(Vec::new());
            let session = run_loopback_audio_session_observed(
                &endpoint,
                AudioStart {
                    capture: true,
                    output: true,
                },
                stop,
                |phase| phases.borrow_mut().push(phase),
            );
            let interrupt = async {
                let (socket, _) = listener.accept().await.unwrap();
                // Stall the WS upgrade, then stop: hardware must never be opened.
                sender.send(true).unwrap();
                drop(socket);
            };
            let (result, ()) = tokio::join!(session, interrupt);
            result.unwrap();
            assert_eq!(
                *phases.borrow(),
                [
                    AudioSessionPhase::Idle,
                    AudioSessionPhase::Negotiating,
                    AudioSessionPhase::Stopped
                ]
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn audio_pump_couples_software_frame_queues_to_real_udp_and_opus() {
        // Exercise the actual pump using bounded software queues. No CPAL streams
        // exist in this fixture; this establishes queue/network/codec coupling,
        // explicitly not hardware capture/playback compatibility.
        timeout(Duration::from_secs(1), async {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(server.local_addr().unwrap()).await.unwrap();
            let local = socket.local_addr().unwrap();
            let mut transport = VoiceTransport::from_parts(
                socket,
                local,
                42,
                [17; 32],
                Duration::from_millis(200),
                None,
            )
            .unwrap();
            let (capture_tx, capture_rx) = mpsc::sync_channel(8);
            let (output_tx, output_rx) = mpsc::sync_channel(8);
            let audio = NativeAudio {
                capture: Some(capture_rx),
                output: Some(output_tx),
                ..NativeAudio::default()
            };
            assert!(!audio.is_running());
            let frame: PcmFrame = std::array::from_fn(|index| {
                (((index / 2) as f64 * 440.0 * std::f64::consts::TAU / 48_000.0).sin() * 12_000.0)
                    as i16
            });
            capture_tx.send(frame.into()).unwrap();
            let (sender, mut stop) = tokio::sync::watch::channel(false);
            let pump = pump_loopback_audio(
                &mut transport,
                &audio,
                AudioStart {
                    capture: true,
                    output: true,
                },
                &mut stop,
            );
            let peer = async {
                let mut wire = [0; MAX_VOICE_PACKET + 1];
                let (length, address) = server.recv_from(&mut wire).await.unwrap();
                assert_eq!(address, local);
                let mut cipher = VoiceCipher::new([17; 32]);
                let packet = cipher.decrypt(&wire[..length]).unwrap();
                assert_eq!(
                    packet.header,
                    RtpHeader {
                        sequence: 0,
                        timestamp: 0,
                        ssrc: 42
                    }
                );
                let mut codec = OpusCodec::new().unwrap();
                let decoded = codec.decode(&packet.opus).unwrap();
                assert!(decoded.iter().any(|sample| sample.unsigned_abs() > 100));
                // Fresh peer nonce range, independently of the client's counter.
                cipher.next_nonce = Some(100);
                let response = cipher
                    .encrypt(&VoicePacket {
                        header: RtpHeader {
                            sequence: 1,
                            timestamp: 960,
                            ssrc: 43,
                        },
                        opus: codec.encode(&frame).unwrap(),
                    })
                    .unwrap();
                server.send_to(&response, address).await.unwrap();
                let queued = loop {
                    match output_rx.try_recv() {
                        Ok(frame) => break frame,
                        Err(TryRecvError::Empty) => {
                            tokio::time::sleep(Duration::from_millis(1)).await
                        }
                        Err(error) => panic!("software output queue disconnected: {error}"),
                    }
                };
                assert!(queued.iter().any(|sample| sample.unsigned_abs() > 100));
                sender.send(true).unwrap();
            };
            let (result, ()) = tokio::join!(pump, peer);
            result.unwrap();
            assert!(!audio.is_running());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn audio_pump_survives_output_backpressure_and_preserves_cleanup_errors() {
        timeout(Duration::from_secs(1), async {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(server.local_addr().unwrap()).await.unwrap();
            let local = socket.local_addr().unwrap();
            let mut transport = VoiceTransport::from_parts(
                socket,
                local,
                42,
                [17; 32],
                Duration::from_millis(200),
                None,
            )
            .unwrap();
            let (sender, output_rx) = mpsc::sync_channel(8);
            for _ in 0..8 {
                sender.try_send([0; PCM_FRAME_LEN]).unwrap();
            }
            let (capture_tx, capture_rx) = mpsc::sync_channel(8);
            let audio = NativeAudio {
                capture: Some(capture_rx),
                output: Some(sender),
                ..NativeAudio::default()
            };
            let mut codec = OpusCodec::new().unwrap();
            let mut cipher = VoiceCipher::new([17; 32]);
            let wire = cipher
                .encrypt(&VoicePacket {
                    header: RtpHeader {
                        sequence: 0,
                        timestamp: 0,
                        ssrc: 43,
                    },
                    opus: codec.encode(&[0; PCM_FRAME_LEN]).unwrap(),
                })
                .unwrap();
            let (stop_tx, mut stop) = tokio::sync::watch::channel(false);
            let pump = pump_loopback_audio(
                &mut transport,
                &audio,
                AudioStart {
                    capture: true,
                    output: true,
                },
                &mut stop,
            );
            let peer = async {
                server.send_to(&wire, local).await.unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
                // Capture/send must still progress while playback is saturated.
                capture_tx.try_send([1200; PCM_FRAME_LEN].into()).unwrap();
                let mut sent = [0; MAX_VOICE_PACKET + 1];
                let (length, _) = server.recv_from(&mut sent).await.unwrap();
                let packet = cipher.decrypt(&sent[..length]).unwrap();
                assert_eq!(packet.header.ssrc, 42);
                assert!(codec
                    .decode(&packet.opus)
                    .unwrap()
                    .iter()
                    .any(|x| x.unsigned_abs() > 100));
                for _ in 0..8 {
                    output_rx.try_recv().unwrap();
                }
                assert!(matches!(output_rx.try_recv(), Err(TryRecvError::Empty)));
                let fresh = cipher
                    .encrypt(&VoicePacket {
                        header: RtpHeader {
                            sequence: 1,
                            timestamp: 960,
                            ssrc: 43,
                        },
                        opus: codec.encode(&[2400; PCM_FRAME_LEN]).unwrap(),
                    })
                    .unwrap();
                server.send_to(&fresh, local).await.unwrap();
                loop {
                    match output_rx.try_recv() {
                        Ok(frame) => {
                            assert!(frame.iter().any(|x| x.unsigned_abs() > 100));
                            break;
                        }
                        Err(TryRecvError::Empty) => {
                            tokio::time::sleep(Duration::from_millis(1)).await
                        }
                        Err(error) => panic!("software playback disconnected: {error}"),
                    }
                }
                stop_tx.send(true).unwrap();
            };
            let (result, ()) = tokio::join!(pump, peer);
            result.unwrap();
            assert!(!audio.is_running());
        })
        .await
        .unwrap();
        let result = with_cleanup_result(
            Err(VoiceError::Authentication),
            Err(VoiceError::AudioStream),
        );
        assert!(matches!(result, Err(VoiceError::Cleanup { cause, cleanup })
            if matches!(*cause, VoiceError::Authentication) && matches!(*cleanup, VoiceError::AudioStream)));
    }

    #[test]
    fn rtp_wire_fields_and_unsupported_headers() {
        let header = RtpHeader {
            sequence: 0x1234,
            timestamp: 0x12345678,
            ssrc: 0x90abcdef,
        };
        let bytes = header.to_bytes();
        assert_eq!(
            bytes,
            [0x80, 0x78, 0x12, 0x34, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef]
        );
        assert_eq!(RtpHeader::from_bytes(&bytes).unwrap(), header);
        for flags in [0x00, 0x40, 0xc0] {
            let mut invalid = bytes;
            invalid[0] = flags;
            assert!(matches!(
                RtpHeader::from_bytes(&invalid),
                Err(VoiceError::UnsupportedHeader)
            ));
        }
        let mut marker = bytes;
        marker[1] = 0xf8;
        assert_eq!(RtpHeader::from_bytes(&marker).unwrap(), header);
        assert!(parse_rtp_layout(&marker).unwrap().marker);
        let mut padding = bytes;
        padding[0] |= 0x20;
        assert!(parse_rtp_layout(&padding).unwrap().padding);
        for flags in [0x81, 0x90] {
            let mut truncated = bytes;
            truncated[0] = flags;
            assert!(matches!(
                parse_rtp_layout(&truncated),
                Err(VoiceError::PacketLength)
            ));
        }
        assert!(matches!(
            RtpHeader::from_bytes(&bytes[..11]),
            Err(VoiceError::PacketLength)
        ));
    }

    #[test]
    fn auth_replay_out_of_order_and_overflow() {
        let mut sender = VoiceCipher::new([7; 32]);
        let first = sender.encrypt(&packet(0)).unwrap();
        let second = sender.encrypt(&packet(1)).unwrap();
        let mut receiver = VoiceCipher::new([7; 32]);
        for offset in [2, 4, 8, 12, first.len() - 5, first.len() - 1] {
            let mut damaged = first.clone();
            damaged[offset] ^= 1;
            assert!(matches!(
                receiver.decrypt(&damaged),
                Err(VoiceError::Authentication)
            ));
        }
        assert_eq!(receiver.decrypt(&second).unwrap().header.sequence, 1);
        assert_eq!(receiver.decrypt(&first).unwrap().opus, [0xf8, 0xff, 0xfe]);
        assert!(matches!(receiver.decrypt(&first), Err(VoiceError::Replay)));
        sender.next_nonce = Some(u32::MAX);
        let last = sender.encrypt(&packet(2)).unwrap();
        assert_eq!(&last[last.len() - 4..], &u32::MAX.to_be_bytes());
        receiver.decrypt(&last).unwrap();
        assert!(matches!(receiver.decrypt(&second), Err(VoiceError::Replay)));
        assert!(matches!(
            sender.encrypt(&packet(3)),
            Err(VoiceError::NonceExhausted)
        ));
        assert!(matches!(
            receiver.decrypt(&vec![0; MAX_VOICE_PACKET + 1]),
            Err(VoiceError::PacketLength)
        ));
    }

    #[test]
    fn discovery_layout_and_validation() {
        let request = discovery_request(0x12345678);
        assert_eq!(&request[..8], &[0, 1, 0, 70, 0x12, 0x34, 0x56, 0x78]);
        assert!(request[8..].iter().all(|byte| *byte == 0));
        let mut response = request;
        response[1] = 2;
        response[8..17].copy_from_slice(b"127.0.0.1");
        response[72..74].copy_from_slice(&54321u16.to_be_bytes());
        assert_eq!(
            parse_discovery_response(&response, 0x12345678).unwrap(),
            "127.0.0.1:54321".parse().unwrap()
        );
        assert!(parse_discovery_response(&request, 0x12345678).is_err());
        assert!(parse_discovery_response(&response, 9).is_err());
        assert!(parse_discovery_response(&response[..73], 0x12345678).is_err());
        response[20] = 1;
        assert!(parse_discovery_response(&response, 0x12345678).is_err());
    }

    #[test]
    fn ws_state_serialization_heartbeat_and_dave_refusal() {
        let mut state = VoiceWsState::default();
        assert!(state.heartbeat(1).is_err());
        let identify = state.identify_mock().unwrap();
        assert_eq!(identify.op, 0);
        assert_eq!(identify.d["max_dave_protocol_version"], 0);
        assert!(state.identify_mock().is_err());
        state
            .receive(r#"{"op":8,"d":{"heartbeat_interval":1000}}"#)
            .unwrap();
        state.receive(&json!({"op":2,"seq":65535,"d":{"ssrc":42,"ip":"127.0.0.1","port":5555,"modes":[VOICE_MODE]}}).to_string()).unwrap();
        let heartbeat = state.heartbeat(99).unwrap();
        assert_eq!(heartbeat.d["seq_ack"], 65535);
        assert!(matches!(state.heartbeat(100), Err(VoiceError::Timeout)));
        assert!(state.receive(r#"{"op":6,"d":{"t":98}}"#).is_err());
        state.receive(r#"{"op":6,"d":{"t":99}}"#).unwrap();
        let select = state
            .select_protocol("127.0.0.1:5556".parse().unwrap())
            .unwrap();
        assert_eq!(
            VoiceEnvelope::parse(&select.to_text().unwrap()).unwrap().d["data"]["mode"],
            VOICE_MODE
        );
        assert_eq!(state.phase(), VoicePhase::ProtocolSelected);
        let mut description = json!({"op":4,"d":{"mode":VOICE_MODE,"secret_key":([7u8;32].to_vec()),"dave_protocol_version":1}});
        assert!(matches!(
            state.receive(&description.to_string()),
            Err(VoiceError::LiveVoiceUnsupported)
        ));
        description["d"]["dave_protocol_version"] = json!(0);
        state.receive(&description.to_string()).unwrap();
        assert_eq!(state.phase(), VoicePhase::Established);
        assert_eq!(state.speaking(true).unwrap().d["ssrc"], 42);
        assert!(matches!(
            state.receive(r#"{"op":21,"d":{}}"#),
            Err(VoiceError::LiveVoiceUnsupported)
        ));
        state.close();
        assert!(state.speaking(true).is_err());
    }

    #[test]
    fn payload_and_hardware_start_bounds_without_opening_devices() {
        assert!(VoiceEnvelope::parse(&" ".repeat(MAX_VOICE_WS_MESSAGE + 1)).is_err());
        let mut state = VoiceWsState::default();
        state.identify_mock().unwrap();
        for interval in [0, 9, 60001] {
            assert!(state
                .receive(&json!({"op":8,"d":{"heartbeat_interval":interval}}).to_string())
                .is_err());
        }
        assert!(state.receive(r#"{"op":4,"d":{}}"#).is_err());
        assert!(state
            .select_protocol("127.0.0.1:1".parse().unwrap())
            .is_err());
        assert!(checked_deadline(Duration::ZERO).is_err());
        assert!(checked_deadline(Duration::from_secs(31)).is_err());
        let mut audio = NativeAudio::default();
        assert!(!audio.is_running());
        assert!(matches!(
            audio.start_explicit(AudioStart {
                capture: false,
                output: false
            }),
            Err(VoiceError::AudioNotRequested)
        ));
        audio.stop().unwrap();
        assert!(!audio.is_running());
        let mut codec = OpusCodec::new().unwrap();
        assert!(matches!(codec.encode(&[0; 2]), Err(VoiceError::InvalidPcm)));
        assert!(codec.decode(&[]).is_err());
    }
}
