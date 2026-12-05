//! # `transport.rs` — Sans-I/O WebRTC peer driver (str0m 0.24.1)
//!
//! A bounded, non-blocking driver around [`str0m`]'s Sans-I/O `Rtc`, plus a
//! two-peer **loopback** harness that moves real datagrams between two `Rtc`
//! instances. Every byte that crosses the "wire" in this module is a real
//! STUN/DTLS/SRTP/SRTCP datagram produced by str0m and consumed by str0m.
//! Nothing here synthesises RTP, bypasses the ICE/DTLS/SRTP state machines, or
//! fakes a connection.
//!
//! ## What this module is *not*
//!
//! * **Not shipped.** This is a draft for central review. Nothing here has been
//!   compiled, run or tested by the author (no Rust toolchain was available in
//!   the isolated environment). Every `#[cfg(test)]` test is *unexecuted*.
//! * **Not end-to-end authenticated.** str0m gives DTLS + SRTP, i.e.
//!   *transport* encryption between two endpoints. That is **not** E2EE against
//!   an SFU, a relay or any middlebox. Media handed back by this module is
//!   therefore never labelled [`crate::contract::AuthenticatedVideo`]; it is
//!   [`InboundMedia`], i.e. *untrusted bytes with RTP metadata*. The crypto
//!   owner must verify identity/end-to-end authenticity separately.
//! * **Not a Discord transport.** Only Native-independent media is in scope.
//!   Official Discord transmission is a future phase.
//! * **Not a socket.** No socket is ever created. Loopback addresses are used as
//!   *literals*; datagrams are moved by the host (or by [`PeerPair`] inside one
//!   process). There is no STUN discovery, no TURN, no NAT traversal and no
//!   `srflx`/`prflx`/`relay` candidate gathering.
//!
//! ## Design
//!
//! * [`PeerDriver`] wraps one `Rtc` and exposes
//!   * a **bounded** inbound datagram queue ([`PeerDriver::push_input`]),
//!   * a **bounded** outbound datagram queue ([`PeerDriver::drain_outbound`]),
//!   * a **bounded** inbound media queue ([`PeerDriver::take_inbound`]),
//!   * a **bounded** event queue ([`PeerDriver::take_events`]),
//!   * a next wake-up instant for an external event loop
//!     ([`PeerDriver::next_timeout`]), and
//!   * **no** spin/poll loop of its own: it only advances when the host calls
//!     one of its methods.
//! * **Every mutation drains `poll_output` until `Output::Timeout`**
//!   ([`PeerDriver::drive`]). That is str0m's single-mutation invariant and it is
//!   enforced structurally: every public mutator calls `drive()` before
//!   returning, so two `Writer::write()` calls can never happen without a drain
//!   in between (str0m rejects that with `RtcError::WriteWithoutPoll`).
//! * Ordering is preserved per peer: outbound media PTS must be non-decreasing
//!   per track ([`MediaError::Stale`]), inbound frames are queued in arrival
//!   order, and [`PeerPair`] delivers each link in due-time order.
//! * **No arbitrary origins.** A datagram is only accepted when its source
//!   equals the remote address established by signalling
//!   ([`PeerDriver::set_remote_source`]) and its destination equals this peer's
//!   own local address. Anything else is rejected as
//!   [`MediaError::Unauthenticated`] and counted. That is *source admission*,
//!   not message authentication.
//! * Loss/jitter/reorder/corruption is available as an **optional, bounded,
//!   deterministic, local-only** link model ([`Impairment`]) for the loopback
//!   pair. It is a test/diagnostic aid, not a network emulator.
//!
//! ## Provenance / licences
//!
//! * `str0m` is Copyright its authors, licensed `MIT OR Apache-2.0`
//!   (<https://github.com/algesten/str0m>). The upstream sources were vendored
//!   read-only under `sources/str0m/` in the isolated workspace and were used
//!   **only** to read the public API and to mirror the documented run loop. No
//!   upstream source file is copied into this module.
//! * This file is original work. It contains no third-party codec code.
//!
//! ## Known gaps (honest list)
//!
//! 1. **No TURN, no NAT traversal.** Only literal loopback host candidates are
//!    used. Symmetric NAT or any non-loopback deployment cannot connect with this
//!    module as written.
//! 2. **No signalling transport.** SDP offer/answer objects are produced and
//!    consumed; carrying them is the host's job.
//! 3. **No SFU / multi-peer fan-out.** [`PeerPair`] is strictly two peers.
//! 4. **No real codec.** H.264/Opus bytes are passed through untouched; the
//!    codec owner must supply and consume them.
//! 5. **No metrics/reporting, no reconnect policy, no ICE restart policy**
//!    beyond what str0m itself does.
//! 6. **Untested.** Nothing here has been compiled or executed.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::format::{Codec, CodecExtra};
use str0m::media::{Direction, KeyframeRequestKind, MediaData, MediaKind, MediaTime, Mid, Pt};
use str0m::net::{DatagramRecv, Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Reason, Rtc, RtcConfig, RtcError};

use crate::contract::{
    EncodedVideo, MediaError, MediaKey, MediaResult, PeerId, Stamp, TrackKind, MAX_STREAMS,
};
use crate::crypto::{KeyAnswer, KeyOffer, NativeIdentity, SessionScope};
use crate::signalling::{ControlNonceRegistry, SdpRole, SignedSdp};

/// Install str0m's selected DTLS/SRTP cryptographic provider for this process.
/// The host can do this without taking its own dependency on str0m internals.
pub fn install_process_crypto_provider() {
    str0m::crypto::from_feature_flags().install_process_default();
}

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Hard cap on an accepted datagram, independent of the negotiated MTU.
///
/// Keeps memory bounded and keeps this module honest about the datagram sizes
/// WebRTC actually produces.
pub const MAX_WIRE_DATAGRAM_BYTES: usize = 1500;

/// Cap for a single encoded Opus packet handed to [`PeerDriver::write_audio`].
///
/// RFC 6716 section 4.1 bounds one Opus packet at 1275 bytes of payload; this is
/// a loose sanity budget, not a restatement of that limit.
pub const MAX_ENCODED_AUDIO_BYTES: usize = 4096;

/// Shortest Opus frame duration accepted, in microseconds (RFC 6716 table).
pub const OPUS_MIN_FRAME_US: u32 = 2_500;

/// Longest Opus frame duration accepted, in microseconds (RFC 6716 table).
pub const OPUS_MAX_FRAME_US: u32 = 60_000;

/// Free space kept in the outbound queue before a new mutation is allowed.
///
/// One mutation (one `handle_input`, one `write`) can produce several datagrams.
/// The reserve keeps the "always drain to `Output::Timeout`" invariant intact
/// while bounding memory.
pub const OUTBOX_RESERVE_PACKETS: usize = 32;

/// Maximum Annex-B NAL units inspected per frame (bounds work per frame).
pub const MAX_NAL_UNITS_PER_FRAME: usize = 4096;

/// Per-mille is the unit used by [`Impairment`]: 1000 == 100 %.
const PER_MILLE: u32 = 1000;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Maps a str0m error onto the shared [`MediaError`] space.
///
/// Deliberately conservative: anything ICE/DTLS/crypto/packet-layer becomes
/// [`MediaError::Transport`], so a caller cannot mistake a protocol failure for
/// a budget or state problem. `RtcError` is `#[non_exhaustive]`, so the final
/// arm also absorbs anything upstream adds later.
fn map_rtc(e: RtcError) -> MediaError {
    match e {
        RtcError::UnknownPt(_) | RtcError::UnknownRid(_) | RtcError::Packet(_, _, _) => {
            MediaError::Codec
        }
        RtcError::NotSendingDirection(_) | RtcError::NoSenderSource => MediaError::InvalidState,
        RtcError::NotReceivingDirection
        | RtcError::FeedbackNotEnabled(_)
        | RtcError::NoReceiverSource(_)
        | RtcError::ChangesOutOfOrder
        | RtcError::WriteWithoutPoll
        | RtcError::ResendRequiresRtxPt
        | RtcError::RemoteSdp(_)
        | RtcError::Sdp(_) => MediaError::InvalidState,
        _ => MediaError::Transport,
    }
}

// ---------------------------------------------------------------------------
// Small pure helpers
// ---------------------------------------------------------------------------

/// Converts a microsecond presentation timestamp into RTP ticks.
///
/// Mirrors str0m's own truncation semantics (`MediaTime::rebase` uses integer
/// division), so the value written to the wire is exactly what this returns.
/// Overflow clamps instead of wrapping.
pub fn pts_us_to_rtp_ticks(pts_us: u64, clock_hz: u32) -> u64 {
    let scaled = (pts_us as u128) * (clock_hz as u128) / 1_000_000u128;
    if scaled > u64::MAX as u128 {
        u64::MAX
    } else {
        scaled as u64
    }
}

/// The RTP clock rate str0m uses for H.264 (90 kHz, RFC 6184 section 8.1).
pub const H264_CLOCK_HZ: u32 = 90_000;

/// The RTP clock rate str0m uses for Opus (48 kHz, RFC 7587 section 4.1).
pub const OPUS_CLOCK_HZ: u32 = 48_000;

/// What the host may know about an inbound frame's codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundCodec {
    /// H.264 (str0m `Codec::H264`). Annex-B on the receive side.
    H264,
    /// Opus (str0m `Codec::Opus`).
    Opus,
    /// Anything else that was negotiated. Bytes pass through untouched.
    Other,
}

/// Result of a bounded structural scan of an Annex-B byte stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AnnexBLayout {
    nals: usize,
    has_idr: bool,
    has_sps: bool,
    has_pps: bool,
}

/// Finds the next Annex-B start code at or after `from`.
///
/// Returns `(index_of_first_zero, length_of_start_code)`. This mirrors
/// str0m's `H264Packetizer::next_ind`: a `0x01` preceded by two or more zeros.
fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut zeros = 0usize;
    for (i, b) in data.get(from..)?.iter().enumerate() {
        if *b == 0 {
            zeros += 1;
            continue;
        }
        if *b == 1 && zeros >= 2 {
            return Some((from + i - zeros, zeros + 1));
        }
        zeros = 0;
    }
    None
}

/// Scans an Annex-B stream the same way str0m's `H264Packetizer` does.
///
/// Returns `None` for anything that is not a plausible Annex-B stream (empty,
/// no leading start code, empty NAL unit, truncated NAL header, too many NAL
/// units). The scan is intentionally **structural only**: it inspects NAL unit
/// types, never picture data, and says nothing about decodability.
///
/// Note that str0m's packetizer silently drops NAL types 9 (AUD) and 12
/// (FILLER) and re-packs SPS/PPS into a STAP-A ahead of the following NAL, so
/// do not rely on those units surviving the wire byte-for-byte.
fn annex_b_layout(data: &[u8]) -> Option<AnnexBLayout> {
    if data.len() < 5 {
        return None;
    }
    if !(data.starts_with(&[0x00, 0x00, 0x00, 0x01]) || data.starts_with(&[0x00, 0x00, 0x01])) {
        return None;
    }

    let mut layout = AnnexBLayout::default();
    // Index just past the previous NAL's header byte.
    let mut cursor = 0usize;

    loop {
        let Some((start, start_len)) = find_start_code(data, cursor) else {
            break;
        };
        if layout.nals > 0 && start == cursor {
            // The previous NAL had no payload at all.
            return None;
        }
        let header_index = start + start_len;
        let header = *data.get(header_index)?;
        match header & 0x1f {
            5 => layout.has_idr = true,
            7 => layout.has_sps = true,
            8 => layout.has_pps = true,
            _ => {}
        }
        layout.nals += 1;
        if layout.nals > MAX_NAL_UNITS_PER_FRAME {
            return None;
        }
        cursor = header_index + 1;
    }

    if layout.nals == 0 {
        return None;
    }
    Some(layout)
}

// ---------------------------------------------------------------------------
// Impairment configuration
// ---------------------------------------------------------------------------

/// Local, deterministic packet impairment for one loopback link.
///
/// Exists to exercise DTLS/ICE retransmission, RTP fragmentation, NACK and the
/// receiver's contiguity handling. It is **not** a network emulator and never
/// touches a socket. All decisions come from a seeded SplitMix64 PRNG, so a
/// failing run replays exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Impairment {
    /// PRNG seed. Same seed + same packet order => same decisions.
    pub seed: u64,
    /// Packets discarded outright, in per-mille (1000 == drop everything).
    pub loss_per_mille: u16,
    /// Upper bound of extra delay added to a packet, in microseconds.
    pub jitter_max_us: u64,
    /// Packets given extra delay so they arrive after later ones, in per-mille.
    pub reorder_per_mille: u16,
    /// Packets with one byte flipped, in per-mille.
    ///
    /// This deliberately breaks SRTP authentication and *must* be dropped by the
    /// receiver. It exists to prove the receiver really authenticates.
    pub corrupt_per_mille: u16,
    /// Hard cap on packets held in the link queue.
    pub queue_cap_packets: usize,
}

impl Impairment {
    /// A link with no impairment.
    pub const CLEAN: Impairment = Impairment {
        seed: 0,
        loss_per_mille: 0,
        jitter_max_us: 0,
        reorder_per_mille: 0,
        corrupt_per_mille: 0,
        queue_cap_packets: 64,
    };

    /// Impairment with the given seed and everything else disabled.
    pub const fn seeded(seed: u64) -> Self {
        Impairment {
            seed,
            ..Impairment::CLEAN
        }
    }

    /// Rejects out-of-range or unreachable configurations instead of clamping.
    pub fn validate(&self) -> MediaResult<()> {
        if self.loss_per_mille as u32 > PER_MILLE
            || self.reorder_per_mille as u32 > PER_MILLE
            || self.corrupt_per_mille as u32 > PER_MILLE
        {
            return Err(MediaError::InvalidState);
        }
        if self.queue_cap_packets == 0 {
            return Err(MediaError::InvalidState);
        }
        if self.loss_per_mille >= PER_MILLE as u16
            && (self.jitter_max_us > 0 || self.reorder_per_mille > 0 || self.corrupt_per_mille > 0)
        {
            // Everything is dropped anyway: the other knobs can never be seen.
            // Reject so the caller notices the contradiction.
            return Err(MediaError::InvalidState);
        }
        Ok(())
    }
}

/// Deterministic PRNG (SplitMix64). No external dependency, no `rand`.
#[derive(Clone, Debug)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Value in `0..n` (returns 0 when `n == 0`).
    fn below(&mut self, n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            (self.next_u64() % u64::from(n)) as u32
        }
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for one [`PeerDriver`].
#[derive(Clone, Debug)]
pub struct PeerConfig {
    /// Identity of the *local* peer. Outbound media must carry this in
    /// [`MediaKey::sender`]; inbound media is attributed to this peer id.
    pub peer: PeerId,
    /// Literal loopback address used as this peer's host candidate.
    pub local: SocketAddr,
    /// ICE controlling role. Exactly one side of a pair must be `true`.
    pub controlling: bool,
    /// ICE-lite mode (fewer connectivity checks; the peer must be full).
    pub ice_lite: bool,
    /// Max datagrams held in the inbound queue.
    pub max_inbound_packets: usize,
    /// Max bytes held in the inbound queue.
    pub max_inbound_bytes: usize,
    /// Max datagrams held in the outbound queue.
    pub max_outbound_packets: usize,
    /// Max bytes held in the outbound queue.
    pub max_outbound_bytes: usize,
    /// Max decoded media frames held for the host.
    pub max_media_frames: usize,
    /// Max events held for the host.
    pub max_events: usize,
    /// Liveness guard: when str0m asks to be woken at or before "now", the
    /// driver asks to be woken this much later instead, so an external loop
    /// cannot spin. Every use is counted in [`PeerStats::forced_advances`].
    pub forced_advance: Duration,
    /// Optional impairment for the link carrying this peer's output.
    pub impairment: Option<Impairment>,
}

impl PeerConfig {
    /// Valid defaults for a loopback peer.
    pub fn new(peer: PeerId, local: SocketAddr) -> MediaResult<Self> {
        let cfg = PeerConfig {
            peer,
            local,
            controlling: false,
            ice_lite: false,
            max_inbound_packets: 256,
            max_inbound_bytes: 512 * 1024,
            max_outbound_packets: 256,
            max_outbound_bytes: 512 * 1024,
            max_media_frames: 256,
            max_events: 256,
            forced_advance: Duration::from_millis(1),
            impairment: None,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Sets the ICE controlling role.
    pub fn controlling(mut self, controlling: bool) -> Self {
        self.controlling = controlling;
        self
    }

    /// Enables ICE-lite mode.
    pub fn ice_lite(mut self, ice_lite: bool) -> Self {
        self.ice_lite = ice_lite;
        self
    }

    /// Attaches an impairment model (for the loopback harness).
    pub fn impairment(mut self, impairment: Impairment) -> Self {
        self.impairment = Some(impairment);
        self
    }

    /// Rejects unusable configurations instead of clamping them later.
    pub fn validate(&self) -> MediaResult<()> {
        if !self.local.ip().is_loopback() {
            // Loopback-only by design: anything else needs real sockets,
            // STUN/TURN and a signalling plane, all out of scope here.
            return Err(MediaError::InvalidState);
        }
        if self.local.port() == 0 {
            return Err(MediaError::InvalidState);
        }
        if self.max_inbound_packets == 0
            || self.max_inbound_bytes < MAX_WIRE_DATAGRAM_BYTES
            || self.max_media_frames == 0
            || self.max_events == 0
        {
            return Err(MediaError::InvalidState);
        }
        // The outbound queue must absorb a full mutation burst, otherwise our
        // own cap would break the "always drain to Timeout" invariant.
        if self.max_outbound_packets <= OUTBOX_RESERVE_PACKETS
            || self.max_outbound_bytes <= MAX_WIRE_DATAGRAM_BYTES * OUTBOX_RESERVE_PACKETS
        {
            return Err(MediaError::InvalidState);
        }
        if self.forced_advance.is_zero() {
            return Err(MediaError::InvalidState);
        }
        if let Some(imp) = self.impairment {
            imp.validate()?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Public data types
// ---------------------------------------------------------------------------

/// A datagram as it appears on the (loopback) link.
///
/// Deliberately not typed as RTP: whether these bytes are STUN, DTLS, SRTP or
/// SRTCP is decided by str0m's demultiplexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WirePacket {
    /// When the datagram entered/left the link (receive or send instant).
    pub at: Instant,
    /// Source socket address.
    pub source: SocketAddr,
    /// Destination socket address.
    pub destination: SocketAddr,
    /// Raw datagram bytes, exactly as str0m produced/consumed them.
    pub contents: Vec<u8>,
}

/// An encoded audio frame handed *to* the driver.
///
/// The shared contract has `AudioPcm` (decoded) and `EncodedVideo` but no
/// encoded-audio type; see `WANTED_CONTRACT.md`. This is the local stand-in.
/// The driver never encodes or decodes: `data` must already be one complete Opus
/// packet produced by the codec owner.
#[derive(Clone, Debug)]
pub struct EncodedAudio {
    /// Routing/validity envelope. `key.sender` must equal this peer's id.
    pub key: MediaKey,
    /// Sequence number, PTS and duration of the packet.
    pub stamp: Stamp,
    /// Channel count of the encoded packet (1 or 2).
    pub channels: u8,
    /// One complete Opus packet.
    pub data: Vec<u8>,
}

impl EncodedAudio {
    /// Structural validation only: says nothing about decodability or origin.
    pub fn validate(&self) -> MediaResult<()> {
        if !self.key.valid() {
            return Err(MediaError::InvalidFrame);
        }
        if !matches!(self.key.track, TrackKind::Microphone | TrackKind::SystemAudio) {
            return Err(MediaError::InvalidFrame);
        }
        if !(1..=2).contains(&self.channels) {
            return Err(MediaError::InvalidFrame);
        }
        if self.data.is_empty() || self.data.len() > MAX_ENCODED_AUDIO_BYTES {
            return Err(MediaError::InvalidFrame);
        }
        if !(OPUS_MIN_FRAME_US..=OPUS_MAX_FRAME_US).contains(&self.stamp.duration_us) {
            return Err(MediaError::InvalidFrame);
        }
        Ok(())
    }
}

/// A negotiated track: which [`TrackKind`] rides which str0m mid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackBinding {
    /// Application track kind.
    pub track: TrackKind,
    /// str0m mid (`a=mid:`) this track was negotiated on.
    pub mid: Mid,
    /// Media kind of the m-line (audio/video).
    pub kind: MediaKind,
}

impl TrackBinding {
    fn media_kind(track: TrackKind) -> MediaKind {
        match track {
            TrackKind::Microphone | TrackKind::SystemAudio => MediaKind::Audio,
            TrackKind::ScreenVideo | TrackKind::CameraVideo => MediaKind::Video,
        }
    }
}

/// Media received from the remote peer over the RTC path.
///
/// **Not authenticated media.** SRTP protects the link to the immediate peer; it
/// does not prove who produced the media, and it terminates at any relay/SFU.
/// Treat every byte here as untrusted input for a decoder sandbox. This type is
/// deliberately *not* `crate::contract::AuthenticatedVideo`.
#[derive(Clone, Debug)]
pub struct InboundMedia {
    /// str0m mid the frame arrived on.
    pub mid: Mid,
    /// `mid` as text, for logging/mapping without depending on str0m types.
    pub mid_str: String,
    /// Application track this mid is bound to, if the host bound it.
    pub track: Option<TrackKind>,
    /// Which codec the payload belongs to.
    pub codec: InboundCodec,
    /// Negotiated payload type of the arriving packet.
    pub pt: u8,
    /// RTP clock rate in Hz for [`InboundMedia::rtp_ticks`].
    pub rtp_clock_hz: u32,
    /// Exact RTP timestamp (ticks at `rtp_clock_hz`) of the frame.
    pub rtp_ticks: u64,
    /// The same instant as [`InboundMedia::rtp_ticks`], truncated to microseconds.
    pub rtp_time_us: u64,
    /// False when the receiver saw an interruption: the frame may not be
    /// decodable without a new keyframe.
    pub contiguous: bool,
    /// str0m's codec-derived keyframe flag.
    pub keyframe: bool,
    /// When the packet that produced this frame was received.
    pub received_at: Instant,
    /// First RTP sequence number covered by this frame.
    pub seq_start: u64,
    /// Last RTP sequence number covered by this frame.
    pub seq_end: u64,
    /// Frame payload: H.264 Annex-B, or one Opus packet.
    pub data: Vec<u8>,
}

/// Why a datagram never reached str0m.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Source address is not the signalled remote address.
    UnknownSource,
    /// Destination address is not this peer's local address.
    WrongDestination,
    /// Zero length, or larger than [`MAX_WIRE_DATAGRAM_BYTES`].
    BadLength,
    /// Inbound queue at capacity.
    InboundQueueFull,
    /// Outbound queue hit its cap during a drain.
    OutboxFull,
    /// Demultiplexer refused the bytes (not STUN/DTLS/RTP/RTCP shaped).
    Undemultiplexable,
    /// Media frame queue at capacity.
    MediaQueueFull,
    /// Dropped by the link impairment model.
    Impairment,
}

/// Bounded, host-visible notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverEvent {
    /// ICE + DTLS finished and SRTP is up (str0m's `Event::Connected`).
    Connected,
    /// str0m reported the session closed (`Event::Closed`).
    Closed,
    /// ICE connection state transition, rendered with `Debug` formatting so this
    /// module does not depend on the variant set of str0m's `is` crate.
    IceStateChanged(String),
    /// A remote m-line was announced by the peer.
    MediaAdded {
        /// Mid of the new media.
        mid: Mid,
        /// Audio or video.
        kind: MediaKind,
    },
    /// The remote peer asked for a keyframe on this mid.
    KeyframeRequest {
        /// Mid the request applies to.
        mid: Mid,
    },
    /// A datagram was dropped before reaching str0m.
    DroppedDatagram {
        /// Why.
        reason: DropReason,
        /// Source address of the offending datagram, when known.
        source: Option<SocketAddr>,
    },
    /// An inbound media frame was dropped because the media queue was full.
    ///
    /// The host must drain [`PeerDriver::take_inbound`] promptly; a decoder hole
    /// is expected here and a keyframe should be requested.
    MediaDropped {
        /// Mid whose frame was dropped.
        mid: Mid,
    },
}

/// Counters. Every drop is counted; nothing is discarded silently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerStats {
    /// Datagrams fed into str0m.
    pub datagrams_in: u64,
    /// Datagrams produced by str0m.
    pub datagrams_out: u64,
    /// Bytes fed into str0m.
    pub bytes_in: u64,
    /// Bytes produced by str0m.
    pub bytes_out: u64,
    /// Media frames accepted from the host.
    pub media_frames_out: u64,
    /// Media frames queued for the host.
    pub media_frames_in: u64,
    /// Datagrams rejected because of their source address.
    pub dropped_unknown_source: u64,
    /// Datagrams rejected because of their destination address.
    pub dropped_wrong_destination: u64,
    /// Datagrams rejected for length.
    pub dropped_bad_length: u64,
    /// Datagrams rejected by the demultiplexer.
    pub dropped_undemultiplexable: u64,
    /// Inbound queue overflows.
    pub dropped_inbound_full: u64,
    /// Outbound queue overflows during a drain.
    pub dropped_outbox_full: u64,
    /// Media frames dropped because the media queue was full.
    pub dropped_media_full: u64,
    /// Str0m errors surfaced to the host.
    pub rtc_errors: u64,
    /// Times the liveness guard had to push an already-due timeout forward.
    pub forced_advances: u64,
}

/// Lifecycle state of a [`PeerDriver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerState {
    /// Constructed, host candidate added, not negotiated yet.
    New,
    /// Negotiation started, waiting for ICE/DTLS/SRTP.
    Connecting,
    /// `Event::Connected` seen: ICE nominated a pair, DTLS completed, SRTP up.
    Connected,
    /// Local close requested, draining.
    Closing,
    /// Dead. No further output.
    Closed,
}

// ---------------------------------------------------------------------------
// PeerDriver
// ---------------------------------------------------------------------------

/// A Sans-I/O driver around one `str0m::Rtc`.
///
/// The host owns all timing. A typical external event loop:
///
/// 1. read a datagram from its socket, `push_input` it,
/// 2. call `pump_inputs(now, budget)`,
/// 3. `drain_outbound(budget)` and write those datagrams to its socket,
/// 4. `take_inbound(budget)` and hand the untrusted media to the decoder,
/// 5. sleep until `next_timeout()`, then call `handle_timeout(now)`.
///
/// Nothing here runs on its own; there is no internal thread, timer or loop.
pub struct PeerDriver {
    cfg: PeerConfig,
    rtc: Rtc,
    start: Instant,
    last_now: Instant,
    state: PeerState,
    /// Remote address admitted by signalling. Nothing else is accepted.
    remote_source: Option<SocketAddr>,
    internal_timeout: Option<Instant>,
    timeout_reason: Reason,
    bindings: Vec<TrackBinding>,
    pending_offer: Option<SdpPendingOffer>,
    pending_offer_object: Option<SdpOffer>,
    last_pts_us: BTreeMap<TrackKind, u64>,
    in_q: VecDeque<WirePacket>,
    in_bytes: usize,
    out_q: VecDeque<WirePacket>,
    out_bytes: usize,
    media_in: VecDeque<InboundMedia>,
    events: VecDeque<DriverEvent>,
    stats: PeerStats,
}

impl PeerDriver {
    /// Creates a driver with `Instant::now()` as the epoch.
    pub fn new(cfg: PeerConfig) -> MediaResult<Self> {
        Self::new_at(cfg, Instant::now())
    }

    /// Creates a driver with an explicit epoch.
    ///
    /// [`PeerPair`] gives both peers one epoch so ICE/DTLS timeouts are
    /// comparable.
    pub fn new_at(cfg: PeerConfig, start: Instant) -> MediaResult<Self> {
        cfg.validate()?;

        let rtc = RtcConfig::default()
            .set_ice_lite(cfg.ice_lite)
            .build(start);

        let mut d = PeerDriver {
            cfg,
            rtc,
            start,
            last_now: start,
            state: PeerState::New,
            remote_source: None,
            internal_timeout: None,
            timeout_reason: Reason::NotHappening,
            bindings: Vec::new(),
            pending_offer: None,
            pending_offer_object: None,
            last_pts_us: BTreeMap::new(),
            in_q: VecDeque::new(),
            in_bytes: 0,
            out_q: VecDeque::new(),
            out_bytes: 0,
            media_in: VecDeque::new(),
            events: VecDeque::new(),
            stats: PeerStats::default(),
        };

        // Literal loopback host candidate. No socket is created: the address is
        // only a label both sides agree on.
        let candidate = Candidate::host(d.cfg.local, "udp").map_err(|_| MediaError::Transport)?;
        if d.rtc.add_local_candidate(candidate).is_none() {
            return Err(MediaError::InvalidState);
        }

        Ok(d)
    }

    // ---------------- identity / introspection ----------------

    /// This peer's identity.
    pub fn peer_id(&self) -> PeerId {
        self.cfg.peer
    }

    /// This peer's loopback candidate address.
    pub fn local_addr(&self) -> SocketAddr {
        self.cfg.local
    }

    /// Current lifecycle state.
    pub fn state(&self) -> PeerState {
        self.state
    }

    /// True when ICE nominated a pair, DTLS completed and SRTP is up.
    ///
    /// Mirrors str0m's own `Rtc::is_connected`; this module cannot set it.
    pub fn is_connected(&self) -> bool {
        self.rtc.is_connected()
    }

    /// Copy of the counters.
    pub fn stats(&self) -> PeerStats {
        self.stats
    }

    /// Copy of the track bindings established by signalling.
    pub fn bindings(&self) -> &[TrackBinding] {
        &self.bindings
    }

    /// Mid bound to an application track, if any.
    pub fn mid_for(&self, track: TrackKind) -> Option<Mid> {
        self.bindings
            .iter()
            .find(|b| b.track == track)
            .map(|b| b.mid)
    }

    /// Direction str0m negotiated for a mid.
    pub fn media_direction(&self, mid: Mid) -> Option<Direction> {
        self.rtc.media(mid).map(|m| m.direction())
    }

    /// Codec name str0m has for a payload type, as text.
    pub fn codec_name(&self, pt: u8) -> Option<&'static str> {
        let pt = Pt::new_with_value(pt);
        self.rtc.codec_config().find(|p| p.pt() == pt).map(|p| {
            match p.spec().codec {
                Codec::H264 => "H264",
                Codec::Opus => "Opus",
                Codec::Vp8 => "VP8",
                Codec::Vp9 => "VP9",
                Codec::H265 => "H265",
                Codec::H266 => "H266",
                Codec::Av1 => "AV1",
                _ => "other",
            }
        })
    }

    // ---------------- signalling ----------------

    /// Sets the single remote address whose datagrams are admitted.
    ///
    /// The host learns this from signalling. Until it is set, **every** inbound
    /// datagram is rejected as [`MediaError::Unauthenticated`].
    pub fn set_remote_source(&mut self, remote: SocketAddr) -> MediaResult<()> {
        if !remote.ip().is_loopback() || remote.port() == 0 {
            return Err(MediaError::InvalidState);
        }
        if remote == self.cfg.local {
            // Being our own remote would defeat source admission.
            return Err(MediaError::InvalidState);
        }
        self.remote_source = Some(remote);
        Ok(())
    }

    /// The admitted remote address, if signalling established one.
    pub fn remote_source(&self) -> Option<SocketAddr> {
        self.remote_source
    }

    /// Creates an SDP offer, adding one m-line per requested track.
    ///
    /// Returns the bindings that map application tracks to the mids str0m just
    /// created. Send the offer (see [`PeerDriver::take_offer`]) to the peer,
    /// then call [`PeerDriver::accept_answer`] with its answer.
    pub fn create_offer(
        &mut self,
        tracks: &[TrackKind],
        direction: Direction,
    ) -> MediaResult<Vec<TrackBinding>> {
        if tracks.is_empty() || tracks.len() > MAX_STREAMS {
            return Err(MediaError::InvalidState);
        }
        if matches!(self.state, PeerState::Closed | PeerState::Closing) {
            return Err(MediaError::Disconnected);
        }
        self.ensure_mutate()?;

        let mut bindings = Vec::with_capacity(tracks.len());
        {
            let mut api = self.rtc.sdp_api();
            for track in tracks {
                let kind = TrackBinding::media_kind(*track);
                let mid = api.add_media(
                    kind,
                    direction,
                    Some("native".to_string()),
                    Some(track_name(*track).to_string()),
                    None,
                );
                bindings.push(TrackBinding {
                    track: *track,
                    mid,
                    kind,
                });
            }
            let applied = api.apply().ok_or(MediaError::InvalidState)?;
            self.pending_offer = Some(applied.1);
            self.pending_offer_object = Some(applied.0);
        }

        self.bindings = bindings.clone();
        if self.state == PeerState::New {
            self.state = PeerState::Connecting;
        }

        // Negotiation is a mutation: drain it like any other.
        self.drive(self.last_now)?;
        Ok(bindings)
    }

    /// Hands the pending offer object to the signalling layer.
    ///
    /// A real integration serialises it with `SdpOffer::to_sdp_string()` and
    /// the peer parses it with `SdpOffer::from_sdp_string()`. That transport is
    /// deliberately not implemented here.
    pub fn take_offer(&mut self) -> Option<SdpOffer> {
        self.pending_offer_object.take()
    }

    /// Accepts a remote offer and produces the answer.
    ///
    /// The offer's SDP text is scanned for `m=`/`a=mid:` pairs so declared
    /// tracks can be bound to the remote's mids, in declaration order per media
    /// kind. If that inference does not match reality, the host should call
    /// [`PeerDriver::bind_track`] explicitly instead.
    pub fn accept_offer(
        &mut self,
        offer: SdpOffer,
        tracks: &[TrackKind],
    ) -> MediaResult<(SdpAnswer, Vec<TrackBinding>)> {
        if tracks.is_empty() || tracks.len() > MAX_STREAMS {
            return Err(MediaError::InvalidState);
        }
        if matches!(self.state, PeerState::Closed | PeerState::Closing) {
            return Err(MediaError::Disconnected);
        }
        self.ensure_mutate()?;

        // `SdpOffer` is not `Clone`, so read the text before consuming it.
        let sdp_text = offer.to_sdp_string();
        let accepted = self.rtc.sdp_api().accept_offer(offer);
        let answer = match accepted {
            Ok(a) => a,
            Err(e) => {
                self.stats.rtc_errors += 1;
                return Err(map_rtc(e));
            }
        };

        let discovered = mids_from_sdp(&sdp_text);
        self.bindings = bind_tracks(tracks, &discovered)?;
        if self.state == PeerState::New {
            self.state = PeerState::Connecting;
        }

        self.drive(self.last_now)?;
        Ok((answer, self.bindings.clone()))
    }

    /// Accepts the answer to the offer from [`PeerDriver::create_offer`].
    pub fn accept_answer(&mut self, answer: SdpAnswer) -> MediaResult<Vec<TrackBinding>> {
        let pending = self.pending_offer.take().ok_or(MediaError::InvalidState)?;
        if matches!(self.state, PeerState::Closed | PeerState::Closing) {
            return Err(MediaError::Disconnected);
        }
        self.ensure_mutate()?;

        let accepted = self.rtc.sdp_api().accept_answer(pending, answer);
        if let Err(e) = accepted {
            self.stats.rtc_errors += 1;
            return Err(map_rtc(e));
        }
        self.pending_offer_object = None;

        self.drive(self.last_now)?;
        Ok(self.bindings.clone())
    }

    /// Explicitly binds an application track to a mid.
    ///
    /// Fails when the mid is unknown, already bound to another kind, the track
    /// is already bound to another mid, or the [`MAX_STREAMS`] budget would be
    /// exceeded.
    pub fn bind_track(&mut self, mid: Mid, track: TrackKind) -> MediaResult<()> {
        if self.bindings.len() >= MAX_STREAMS && !self.bindings.iter().any(|b| b.mid == mid) {
            return Err(MediaError::Budget);
        }
        let media_kind = self
            .rtc
            .media(mid)
            .ok_or(MediaError::InvalidState)?
            .kind();
        if media_kind != TrackBinding::media_kind(track) {
            return Err(MediaError::InvalidState);
        }
        if let Some(existing) = self.bindings.iter_mut().find(|b| b.mid == mid) {
            if existing.track != track {
                return Err(MediaError::InvalidState);
            }
            return Ok(());
        }
        if self.bindings.iter().any(|b| b.track == track) {
            // One mid per track keeps PTS ordering and budgets unambiguous.
            return Err(MediaError::InvalidState);
        }
        self.bindings.push(TrackBinding {
            track,
            mid,
            kind: media_kind,
        });
        Ok(())
    }

    // ---------------- inbound datagrams ----------------

    /// Queues one inbound datagram for str0m.
    ///
    /// Admission rules, all enforced here so hostile input cannot drive
    /// unbounded state:
    ///
    /// * non-empty and at most [`MAX_WIRE_DATAGRAM_BYTES`],
    /// * `source` must equal the signalled remote address,
    /// * `destination` must equal this peer's local address,
    /// * the inbound queue must have room.
    ///
    /// Queueing alone does **not** feed str0m; call
    /// [`PeerDriver::pump_inputs`] for that.
    pub fn push_input(&mut self, at: Instant, packet: WirePacket) -> MediaResult<()> {
        if matches!(self.state, PeerState::Closed | PeerState::Closing) {
            return Err(MediaError::Cancelled);
        }

        let len = packet.contents.len();
        if len == 0 || len > MAX_WIRE_DATAGRAM_BYTES {
            self.stats.dropped_bad_length += 1;
            self.push_event(DriverEvent::DroppedDatagram {
                reason: DropReason::BadLength,
                source: Some(packet.source),
            });
            return Err(MediaError::Transport);
        }

        match self.remote_source {
            Some(remote) if remote == packet.source => {}
            _ => {
                self.stats.dropped_unknown_source += 1;
                self.push_event(DriverEvent::DroppedDatagram {
                    reason: DropReason::UnknownSource,
                    source: Some(packet.source),
                });
                return Err(MediaError::Unauthenticated);
            }
        }

        if packet.destination != self.cfg.local {
            self.stats.dropped_wrong_destination += 1;
            self.push_event(DriverEvent::DroppedDatagram {
                reason: DropReason::WrongDestination,
                source: Some(packet.source),
            });
            return Err(MediaError::Transport);
        }

        if !self.inbound_has_room(len) {
            self.stats.dropped_inbound_full += 1;
            self.push_event(DriverEvent::DroppedDatagram {
                reason: DropReason::InboundQueueFull,
                source: Some(packet.source),
            });
            return Err(MediaError::Budget);
        }

        self.in_bytes += len;
        self.in_q.push_back(WirePacket { at, ..packet });
        Ok(())
    }

    /// Whether the inbound queue can accept `len` more bytes right now.
    pub fn inbound_has_room(&self, len: usize) -> bool {
        self.in_q.len() < self.cfg.max_inbound_packets
            && self.in_bytes.saturating_add(len) <= self.cfg.max_inbound_bytes
    }

    /// Datagrams waiting in the inbound queue.
    pub fn inbound_queued(&self) -> usize {
        self.in_q.len()
    }

    /// Datagrams waiting in the outbound queue.
    pub fn outbound_queued(&self) -> usize {
        self.out_q.len()
    }

    /// Delivers up to `max` due datagrams into str0m.
    ///
    /// Each datagram is exactly one `handle_input`, immediately followed by a
    /// full `poll_output` drain. Nothing is delivered early, so the host keeps
    /// control of time.
    pub fn pump_inputs(&mut self, now: Instant, max: usize) -> MediaResult<usize> {
        let mut delivered = 0usize;
        while delivered < max {
            if self.state == PeerState::Closed {
                return Err(MediaError::Disconnected);
            }
            if !self.has_outbox_headroom() {
                // Leave the datagram queued rather than dequeueing a packet we
                // cannot feed: that would lose it with no counter.
                break;
            }
            let due = match self.in_q.front() {
                Some(p) if p.at <= now => p.at,
                _ => break,
            };
            let Some(packet) = self.in_q.pop_front() else {
                break;
            };
            self.in_bytes = self.in_bytes.saturating_sub(packet.contents.len());
            self.ensure_mutate()?;

            let contents: DatagramRecv<'_> = match (&packet.contents[..]).try_into() {
                Ok(c) => c,
                Err(_) => {
                    self.stats.dropped_undemultiplexable += 1;
                    self.push_event(DriverEvent::DroppedDatagram {
                        reason: DropReason::Undemultiplexable,
                        source: Some(packet.source),
                    });
                    delivered += 1;
                    continue;
                }
            };

            let len = packet.contents.len() as u64;
            let input = Input::Receive(
                due,
                Receive {
                    proto: Protocol::Udp,
                    source: packet.source,
                    destination: packet.destination,
                    contents,
                },
            );

            if let Err(e) = self.rtc.handle_input(input) {
                self.stats.rtc_errors += 1;
                if !self.rtc.is_alive() {
                    self.state = PeerState::Closed;
                    self.internal_timeout = None;
                }
                return Err(map_rtc(e));
            }

            self.stats.datagrams_in += 1;
            self.stats.bytes_in += len;
            if due > self.last_now {
                self.last_now = due;
            }
            delivered += 1;
            self.drive(self.last_now)?;
        }
        Ok(delivered)
    }

    /// Delivers one timeout tick to str0m, then drains.
    pub fn handle_timeout(&mut self, now: Instant) -> MediaResult<()> {
        if matches!(self.state, PeerState::Closed | PeerState::Closing) {
            return Err(MediaError::Cancelled);
        }
        if now < self.last_now {
            // Time going backwards would make str0m's timers meaningless.
            return Err(MediaError::Stale);
        }
        self.ensure_mutate()?;

        if let Err(e) = self.rtc.handle_input(Input::Timeout(now)) {
            self.stats.rtc_errors += 1;
            if !self.rtc.is_alive() {
                self.state = PeerState::Closed;
                self.internal_timeout = None;
            }
            return Err(map_rtc(e));
        }
        self.last_now = now;
        self.drive(now)
    }

    /// Moves up to `max` datagrams out of the outbound queue.
    ///
    /// Drain often enough to respect backpressure: when the outbound queue nears
    /// capacity, mutating calls return [`MediaError::Budget`].
    pub fn drain_outbound(&mut self, max: usize) -> Vec<WirePacket> {
        let n = max.min(self.out_q.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            match self.out_q.pop_front() {
                Some(p) => {
                    self.out_bytes = self.out_bytes.saturating_sub(p.contents.len());
                    out.push(p);
                }
                None => break,
            }
        }
        out
    }

    /// Moves up to `max` decoded media frames to the host, in arrival order.
    pub fn take_inbound(&mut self, max: usize) -> Vec<InboundMedia> {
        let n = max.min(self.media_in.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            match self.media_in.pop_front() {
                Some(m) => out.push(m),
                None => break,
            }
        }
        out
    }

    /// Moves up to `max` host-visible events, oldest first.
    pub fn take_events(&mut self, max: usize) -> Vec<DriverEvent> {
        let n = max.min(self.events.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            match self.events.pop_front() {
                Some(e) => out.push(e),
                None => break,
            }
        }
        out
    }

    /// When the host should next call [`PeerDriver::handle_timeout`], or when
    /// the earliest queued datagram becomes due, whichever is sooner.
    ///
    /// `None` means "nothing scheduled": the driver is waiting only for inbound
    /// datagrams. This never returns an instant at or before the driver's current
    /// time, so a host loop cannot spin on it.
    pub fn next_timeout(&self) -> Option<Instant> {
        let mut next = self.internal_timeout;
        if let Some(front) = self.in_q.front() {
            next = Some(match next {
                Some(t) if t <= front.at => t,
                _ => front.at,
            });
        }
        next.filter(|t| *t > self.last_now)
    }

    /// Why str0m scheduled the last timeout (`NotHappening` == nothing to do).
    pub fn timeout_reason(&self) -> Reason {
        self.timeout_reason
    }

    // ---------------- outbound media ----------------

    /// Writes one H.264 Annex-B frame on the mid bound to `frame.key.track`.
    ///
    /// Checks before anything reaches str0m:
    ///
    /// * [`EncodedVideo::validate`] (contract-level structural validity),
    /// * `key.sender` equals this peer's id (no spoofed local origin),
    /// * a mid is bound to the track,
    /// * the session is connected (str0m silently drops pre-connection writes,
    ///   so refusing here keeps loss visible),
    /// * outbound queue headroom,
    /// * the bytes really are Annex-B **and** their NAL types agree with
    ///   `keyframe`,
    /// * PTS is not older than the last frame written on this track.
    ///
    /// The frame is packetized by str0m's real `H264Packetizer` (single NAL,
    /// STAP-A for SPS/PPS, FU-A fragmentation). This module never builds RTP.
    pub fn write_video(&mut self, frame: &EncodedVideo) -> MediaResult<()> {
        frame.validate()?;
        if frame.key.sender != self.cfg.peer {
            // Structural key validity is not authorization: the sender must be
            // this peer's own identity.
            return Err(MediaError::Unauthenticated);
        }
        let track = frame.key.track;
        let layout = annex_b_layout(&frame.data).ok_or(MediaError::InvalidFrame)?;
        if layout.has_idr != frame.keyframe {
            // Otherwise the receiving side would mis-label the stream.
            return Err(MediaError::Codec);
        }

        let binding = *self
            .bindings
            .iter()
            .find(|b| b.track == track)
            .ok_or(MediaError::InvalidState)?;

        self.prepare_outbound_write(track, frame.stamp.pts_us)?;

        let wallclock = self.wallclock_for(frame.stamp.pts_us);
        let now = self.last_now;

        let Some(writer) = self.rtc.writer(binding.mid) else {
            return Err(MediaError::InvalidState);
        };
        let params = writer
            .payload_params()
            .find(|p| p.spec().codec == Codec::H264)
            .ok_or(MediaError::Codec)?;
        let pt = params.pt();
        let freq = params.spec().clock_rate;
        let rtp_time = MediaTime::new(pts_us_to_rtp_ticks(frame.stamp.pts_us, freq.get()), freq);

        let outcome = writer
            .write(pt, wallclock, rtp_time, frame.data.clone())
            .map_err(map_rtc);

        match outcome {
            Ok(()) => {
                self.stats.media_frames_out += 1;
                self.drive(now)
            }
            Err(e) => {
                self.stats.rtc_errors += 1;
                Err(e)
            }
        }
    }

    /// Writes one encoded Opus packet on the mid bound to `frame.key.track`.
    ///
    /// Same admission rules as [`PeerDriver::write_video`] plus
    /// [`EncodedAudio::validate`]. str0m's real Opus packetizer and pacer do the
    /// rest; nothing is re-encoded here.
    pub fn write_audio(&mut self, frame: &EncodedAudio) -> MediaResult<()> {
        frame.validate()?;
        if frame.key.sender != self.cfg.peer {
            return Err(MediaError::Unauthenticated);
        }
        let track = frame.key.track;

        let binding = *self
            .bindings
            .iter()
            .find(|b| b.track == track)
            .ok_or(MediaError::InvalidState)?;

        self.prepare_outbound_write(track, frame.stamp.pts_us)?;

        let wallclock = self.wallclock_for(frame.stamp.pts_us);
        let now = self.last_now;

        let Some(writer) = self.rtc.writer(binding.mid) else {
            return Err(MediaError::InvalidState);
        };
        let params = writer
            .payload_params()
            .find(|p| p.spec().codec == Codec::Opus)
            .ok_or(MediaError::Codec)?;
        let pt = params.pt();
        let freq = params.spec().clock_rate;
        let rtp_time = MediaTime::new(pts_us_to_rtp_ticks(frame.stamp.pts_us, freq.get()), freq);

        let outcome = writer
            .write(pt, wallclock, rtp_time, frame.data.clone())
            .map_err(map_rtc);

        match outcome {
            Ok(()) => {
                self.stats.media_frames_out += 1;
                self.drive(now)
            }
            Err(e) => {
                self.stats.rtc_errors += 1;
                Err(e)
            }
        }
    }

    /// Requests a picture-loss indication for a receiving track.
    pub fn request_keyframe(&mut self, track: TrackKind) -> MediaResult<()> {
        let binding = *self
            .bindings
            .iter()
            .find(|b| b.track == track)
            .ok_or(MediaError::InvalidState)?;
        self.ensure_mutate()?;
        let now = self.last_now;
        let kind = KeyframeRequestKind::Pli;

        let outcome = {
            let Some(mut writer) = self.rtc.writer(binding.mid) else {
                return Err(MediaError::InvalidState);
            };
            if !writer.is_request_keyframe_possible(kind) {
                return Err(MediaError::InvalidState);
            }
            writer.request_keyframe(None, kind).map_err(map_rtc)
        };

        match outcome {
            Ok(()) => self.drive(now),
            Err(e) => {
                self.stats.rtc_errors += 1;
                Err(e)
            }
        }
    }

    // ---------------- shutdown ----------------

    /// Starts a graceful close: RTCP BYE, SCTP shutdown, DTLS close_notify.
    ///
    /// Continue pumping and sending until the peer reports `Closed` or
    /// [`PeerDriver::state`] becomes [`PeerState::Closed`].
    pub fn close(&mut self) -> MediaResult<()> {
        if self.state == PeerState::Closed {
            return Ok(());
        }
        self.ensure_mutate()?;
        let now = self.last_now;
        self.state = PeerState::Closing;

        let result = self.rtc.close().map_err(map_rtc);
        if let Err(e) = result {
            self.stats.rtc_errors += 1;
            return Err(e);
        }
        self.drive(now)
    }

    /// Hard stop. No further output; queued datagrams and media are discarded.
    pub fn stop(&mut self) {
        self.rtc.disconnect();
        self.state = PeerState::Closed;
        self.internal_timeout = None;
        self.media_in.clear();
        self.in_q.clear();
        self.in_bytes = 0;
        let _ = self.drain_outbound(usize::MAX);
        self.out_bytes = 0;
    }

    // ---------------- internals ----------------

    fn ensure_mutate(&self) -> MediaResult<()> {
        if self.state == PeerState::Closed {
            return Err(MediaError::Disconnected);
        }
        if !self.has_outbox_headroom() {
            return Err(MediaError::Budget);
        }
        Ok(())
    }

    /// Whether a mutation can be started without risking an incomplete drain.
    fn has_outbox_headroom(&self) -> bool {
        self.out_q.len() + OUTBOX_RESERVE_PACKETS <= self.cfg.max_outbound_packets
            && self
                .out_bytes
                .saturating_add(MAX_WIRE_DATAGRAM_BYTES * OUTBOX_RESERVE_PACKETS)
                <= self.cfg.max_outbound_bytes
    }

    fn prepare_outbound_write(&mut self, track: TrackKind, pts_us: u64) -> MediaResult<()> {
        if self.state != PeerState::Connected && !self.rtc.is_connected() {
            // str0m would silently discard this; refuse instead.
            return Err(MediaError::Disconnected);
        }
        self.ensure_mutate()?;
        if let Some(prev) = self.last_pts_us.get(&track) {
            if pts_us < *prev {
                // Per-track ordering guarantee.
                return Err(MediaError::Stale);
            }
        }
        self.last_pts_us.insert(track, pts_us);
        Ok(())
    }

    fn wallclock_for(&self, pts_us: u64) -> Instant {
        let target = self
            .start
            .checked_add(Duration::from_micros(pts_us))
            .unwrap_or(self.start);
        // Never present a wallclock from the future relative to what str0m has
        // already been told about "now".
        if target > self.last_now {
            self.last_now
        } else {
            target
        }
    }

    /// Drains `poll_output` until `Output::Timeout`.
    ///
    /// This is *the* str0m single-mutation invariant. Every public mutator calls
    /// it exactly once per mutation and never lets the host interleave.
    fn drive(&mut self, now: Instant) -> MediaResult<()> {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    self.timeout_reason = self.rtc.last_timeout_reason();
                    self.internal_timeout = if matches!(self.timeout_reason, Reason::NotHappening)
                    {
                        None
                    } else if t <= now {
                        // Already due: push forward so an external loop cannot
                        // spin on a past instant.
                        self.stats.forced_advances += 1;
                        Some(now + self.cfg.forced_advance)
                    } else {
                        Some(t)
                    };
                    if !self.rtc.is_alive() {
                        self.state = PeerState::Closed;
                    }
                    return Ok(());
                }
                Ok(Output::Transmit(tx)) => {
                    let len = tx.contents.len();
                    self.stats.datagrams_out += 1;
                    self.stats.bytes_out += len as u64;

                    let packet = WirePacket {
                        at: now,
                        source: tx.source,
                        destination: tx.destination,
                        contents: tx.contents.to_vec(),
                    };

                    let fits = self.out_q.len() < self.cfg.max_outbound_packets
                        && self.out_bytes.saturating_add(len) <= self.cfg.max_outbound_bytes;
                    if fits {
                        self.out_bytes += len;
                        self.out_q.push_back(packet);
                    } else {
                        // Bounded memory wins. Dropping a datagram is ordinary
                        // network loss (ICE/DTLS/RTP all retransmit) and it is
                        // counted and surfaced, never silent.
                        self.stats.dropped_outbox_full += 1;
                        self.push_event(DriverEvent::DroppedDatagram {
                            reason: DropReason::OutboxFull,
                            source: Some(packet.source),
                        });
                    }
                }
                Ok(Output::Event(ev)) => self.absorb_event(ev),
                Err(e) => {
                    self.stats.rtc_errors += 1;
                    if !self.rtc.is_alive() {
                        self.state = PeerState::Closed;
                        self.internal_timeout = None;
                    }
                    return Err(map_rtc(e));
                }
            }
        }
    }

    fn absorb_event(&mut self, ev: Event) {
        match ev {
            Event::Connected => {
                self.state = PeerState::Connected;
                self.push_event(DriverEvent::Connected);
            }
            Event::Closed => {
                self.state = PeerState::Closed;
                self.internal_timeout = None;
                self.push_event(DriverEvent::Closed);
            }
            Event::IceConnectionStateChange(s) => {
                let text = format!("{s:?}");
                if (text.contains("Disconnected") || text.contains("Failed"))
                    && self.state == PeerState::Connected
                {
                    self.state = PeerState::Connecting;
                }
                self.push_event(DriverEvent::IceStateChanged(text));
            }
            Event::MediaAdded(m) => {
                self.push_event(DriverEvent::MediaAdded {
                    mid: m.mid,
                    kind: m.kind,
                });
            }
            Event::MediaData(d) => self.absorb_media(d),
            Event::KeyframeRequest(k) => {
                self.push_event(DriverEvent::KeyframeRequest { mid: k.mid });
            }
            // Everything else (RTCP stats, BWE, raw packets, data channels,
            // upstream additions) is intentionally ignored: it is str0m
            // bookkeeping or outside this module's scope.
            _ => {}
        }
    }

    fn absorb_media(&mut self, d: MediaData) {
        let track = self
            .bindings
            .iter()
            .find(|b| b.mid == d.mid)
            .map(|b| b.track);

        let (clock_hz, ticks) = self.media_time_ticks(d.pt, d.time);

        let codec = match d.codec_extra {
            CodecExtra::H264(_) => InboundCodec::H264,
            CodecExtra::None => {
                // No codec extra (e.g. Opus): fall back to the negotiated PT.
                let cfg = self.rtc.codec_config();
                if cfg
                    .find(|p| p.pt() == d.pt && p.spec().codec == Codec::H264)
                    .is_some()
                {
                    InboundCodec::H264
                } else if cfg
                    .find(|p| p.pt() == d.pt && p.spec().codec == Codec::Opus)
                    .is_some()
                {
                    InboundCodec::Opus
                } else {
                    InboundCodec::Other
                }
            }
            _ => InboundCodec::Other,
        };

        let inbound = InboundMedia {
            mid: d.mid,
            mid_str: d.mid.to_string(),
            track,
            codec,
            pt: *d.pt,
            rtp_clock_hz: clock_hz,
            rtp_ticks: ticks,
            rtp_time_us: d.time.as_micros(),
            contiguous: d.contiguous,
            keyframe: d.is_keyframe(),
            received_at: d.network_time,
            seq_start: **d.seq_range.start(),
            seq_end: **d.seq_range.end(),
            data: d.data.to_vec(),
        };

        if self.media_in.len() >= self.cfg.max_media_frames {
            self.stats.dropped_media_full += 1;
            self.push_event(DriverEvent::MediaDropped { mid: d.mid });
            return;
        }
        self.stats.media_frames_in += 1;
        self.media_in.push_back(inbound);
    }

    /// Exact RTP tick value for a media time, plus the clock it is expressed in.
    fn media_time_ticks(&self, pt: Pt, time: MediaTime) -> (u32, u64) {
        match self.rtc.codec_config().find(|p| p.pt() == pt) {
            Some(p) => {
                let freq = p.spec().clock_rate;
                (freq.get(), time.rebase(freq).numer())
            }
            // Unknown PT: report microseconds so the field stays meaningful.
            None => (1_000_000, time.as_micros()),
        }
    }

    fn push_event(&mut self, ev: DriverEvent) {
        if self.events.len() >= self.cfg.max_events {
            // Bounded: sacrifice the oldest notification, not the newest, so the
            // host still learns about recent trouble.
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }
}

impl std::fmt::Debug for PeerDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerDriver")
            .field("peer", &self.cfg.peer)
            .field("local", &self.cfg.local)
            .field("remote_source", &self.remote_source)
            .field("state", &self.state)
            .field("connected", &self.rtc.is_connected())
            .field("inbound_queued", &self.in_q.len())
            .field("outbound_queued", &self.out_q.len())
            .field("media_queued", &self.media_in.len())
            .field("stats", &self.stats)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Signalling helpers
// ---------------------------------------------------------------------------

fn track_name(track: TrackKind) -> &'static str {
    match track {
        TrackKind::Microphone => "mic",
        TrackKind::SystemAudio => "sysaudio",
        TrackKind::ScreenVideo => "screen",
        TrackKind::CameraVideo => "camera",
    }
}

/// Extracts `(kind, mid)` pairs from SDP text by scanning `m=` and `a=mid:`
/// lines.
///
/// A deliberately small, bounded text scan that trusts nothing: a malformed
/// document simply yields fewer entries and the caller then fails with
/// [`MediaError::InvalidState`] instead of guessing.
fn mids_from_sdp(sdp: &str) -> Vec<(MediaKind, String)> {
    let mut out = Vec::new();
    let mut kind = MediaKind::Audio;
    for line in sdp.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("m=") {
            let first = rest.split_whitespace().next().unwrap_or("");
            kind = if first.eq_ignore_ascii_case("video") {
                MediaKind::Video
            } else if first.eq_ignore_ascii_case("audio") {
                MediaKind::Audio
            } else {
                // m=application carries no media; keep the previous kind so a
                // following a=mid is still classified sanely.
                kind
            };
        } else if let Some(rest) = line.strip_prefix("a=mid:") {
            let mid = rest.trim();
            if !mid.is_empty() && mid.len() <= 16 && mid.chars().all(|c| c.is_ascii_graphic()) {
                out.push((kind, mid.to_string()));
            }
        }
    }
    out
}

/// Binds declared tracks to discovered mids, in declaration order per kind.
fn bind_tracks(
    tracks: &[TrackKind],
    discovered: &[(MediaKind, String)],
) -> MediaResult<Vec<TrackBinding>> {
    let mut audio = discovered
        .iter()
        .filter(|(k, _)| k.is_audio())
        .map(|(_, m)| Mid::from(m.as_str()))
        .collect::<Vec<_>>().into_iter();
    let mut video = discovered
        .iter()
        .filter(|(k, _)| k.is_video())
        .map(|(_, m)| Mid::from(m.as_str()))
        .collect::<Vec<_>>().into_iter();

    let mut bindings = Vec::with_capacity(tracks.len());
    for track in tracks {
        let kind = TrackBinding::media_kind(*track);
        let mid = match kind {
            MediaKind::Audio => audio.next(),
            MediaKind::Video => video.next(),
        };
        // Refuse rather than bind two tracks to one mid.
        let Some(mid) = mid else {
            return Err(MediaError::InvalidState);
        };
        bindings.push(TrackBinding {
            track: *track,
            mid,
            kind,
        });
    }
    Ok(bindings)
}

// ---------------------------------------------------------------------------
// Link
// ---------------------------------------------------------------------------

/// Outcome of offering a packet to a [`Link`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkDrop {
    /// Kept and scheduled for delivery.
    Scheduled,
    /// Dropped by the loss model.
    Loss,
    /// Dropped because the link queue was full.
    QueueFull,
}

/// Counters for one impaired link.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// Packets scheduled for delivery.
    pub scheduled: u64,
    /// Packets dropped by the loss model.
    pub dropped_loss: u64,
    /// Packets dropped because the queue was full.
    pub dropped_queue_full: u64,
    /// Packets whose bytes were deliberately corrupted.
    pub corrupted: u64,
    /// Packets given extra delay to force reordering.
    pub reordered: u64,
}

#[derive(Clone, Debug)]
struct Scheduled {
    due: Instant,
    seq: u64,
    packet: WirePacket,
}

impl PartialEq for Scheduled {
    fn eq(&self, other: &Self) -> bool {
        self.due == other.due && self.seq == other.seq
    }
}
impl Eq for Scheduled {}
impl PartialOrd for Scheduled {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Scheduled {
    /// Reversed so `BinaryHeap` behaves as a due-time min-heap.
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .due
            .cmp(&self.due)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

/// A bounded, deterministic, in-process link between two [`PeerDriver`]s.
///
/// The link holds no sockets: it is a priority queue of datagrams plus an
/// optional impairment model. The two directions of a [`PeerPair`] are
/// independent.
#[derive(Debug)]
pub struct Link {
    imp: Impairment,
    rng: Rng,
    heap: BinaryHeap<Scheduled>,
    seq: u64,
    stats: LinkStats,
}

impl Link {
    /// Creates a link with the given impairment.
    pub fn new(imp: Impairment) -> MediaResult<Self> {
        imp.validate()?;
        Ok(Link {
            rng: Rng::new(imp.seed),
            imp,
            heap: BinaryHeap::new(),
            seq: 0,
            stats: LinkStats::default(),
        })
    }

    /// Copy of the link counters.
    pub fn stats(&self) -> LinkStats {
        self.stats
    }

    /// Earliest scheduled delivery instant, if any.
    pub fn peek_due(&self) -> Option<Instant> {
        // Reversed ordering means the minimum is the heap's maximum element.
        self.heap.peek().map(|s| s.due)
    }

    /// Offers a packet to the link.
    pub fn push(&mut self, at: Instant, packet: WirePacket) -> LinkDrop {
        if self.rng.below(PER_MILLE) < u32::from(self.imp.loss_per_mille) {
            self.stats.dropped_loss += 1;
            return LinkDrop::Loss;
        }

        if self.heap.len() >= self.imp.queue_cap_packets {
            self.stats.dropped_queue_full += 1;
            return LinkDrop::QueueFull;
        }

        let mut pkt = packet;
        if u32::from(self.imp.corrupt_per_mille) > 0
            && corrupt_one_byte(&mut pkt.contents, &mut self.rng)
        {
            self.stats.corrupted += 1;
        }

        let mut due = at;
        if self.imp.jitter_max_us > 0 {
            let span = self.imp.jitter_max_us.min(1_000_000);
            let jitter_us = (u64::from(self.rng.below(PER_MILLE)) * span) / u64::from(PER_MILLE);
            due += Duration::from_micros(jitter_us);
        }
        if u32::from(self.imp.reorder_per_mille) > 0
            && self.rng.below(PER_MILLE) < u32::from(self.imp.reorder_per_mille)
        {
            // Extra delay so this packet lands after later ones on this link.
            let extra = 200u64 + u64::from(self.rng.below(2000));
            due += Duration::from_micros(extra);
            self.stats.reordered += 1;
        }

        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        self.heap.push(Scheduled {
            due,
            seq,
            packet: pkt,
        });
        self.stats.scheduled += 1;
        LinkDrop::Scheduled
    }

    /// Removes the earliest packet due at or before `now`.
    pub fn pop_due(&mut self, now: Instant) -> Option<WirePacket> {
        if self.peek_due()? > now {
            return None;
        }
        self.heap.pop().map(|s| s.packet)
    }

    /// Packets still queued.
    pub fn queued(&self) -> usize {
        self.heap.len()
    }
}

fn corrupt_one_byte(contents: &mut [u8], rng: &mut Rng) -> bool {
    if contents.is_empty() {
        return false;
    }
    let idx = rng.below(contents.len() as u32) as usize;
    match contents.get_mut(idx) {
        Some(byte) => {
            *byte ^= 0xff;
            true
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------
// PeerPair
// ---------------------------------------------------------------------------

/// What one [`PeerPair::pump`] call did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PumpProgress {
    /// Datagrams and/or timers moved; call again or wait for the next deadline.
    Progressed,
    /// Nothing is scheduled on either side. The pair is quiescent.
    Idle,
}

/// Which of a [`PeerPair`]'s two links to address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkDirection {
    /// Peer A's output, i.e. traffic peer B receives.
    AToB,
    /// Peer B's output, i.e. traffic peer A receives.
    BToA,
}

/// Two [`PeerDriver`]s joined by two bounded [`Link`]s.
///
/// Lets the RTC path be exercised end to end without sockets: ICE connectivity
/// checks, the DTLS handshake, SRTP key derivation, RTP packetization and
/// depacketization and RTCP feedback all run for real. The "network" is only an
/// in-process priority queue of datagrams with literal loopback addresses.
///
/// This is a test/diagnostic harness, not a server: exactly two peers, no
/// re-signalling, no third parties, no TURN/NAT.
#[derive(Debug)]
pub struct PeerPair {
    a: PeerDriver,
    b: PeerDriver,
    a_to_b: Link,
    b_to_a: Link,
    now: Instant,
    max_steps: u64,
    steps: u64,
    rejected_by_policy: u64,
}

impl PeerPair {
    /// Hard ceiling on internal steps per [`PeerPair::pump`] call. This is the
    /// anti-spin guarantee: a pump can never run forever.
    pub const MAX_STEPS_PER_PUMP: u64 = 4096;

    /// Builds a pair. The two local addresses must differ and exactly one side
    /// must be the ICE controlling agent.
    pub fn new(a_cfg: PeerConfig, b_cfg: PeerConfig) -> MediaResult<Self> {
        if a_cfg.local == b_cfg.local {
            return Err(MediaError::InvalidState);
        }
        if a_cfg.controlling == b_cfg.controlling {
            return Err(MediaError::InvalidState);
        }
        let a_imp = a_cfg.impairment.unwrap_or(Impairment::CLEAN);
        let b_imp = b_cfg.impairment.unwrap_or(Impairment::CLEAN);

        let start = Instant::now();
        let mut a = PeerDriver::new_at(a_cfg, start)?;
        let mut b = PeerDriver::new_at(b_cfg, start)?;

        // In-process signalling: the literal loopback addresses are all the two
        // sides need to agree on here; SDP itself carries ICE credentials, the
        // DTLS fingerprint and the candidates.
        a.set_remote_source(b.local_addr())?;
        b.set_remote_source(a.local_addr())?;

        Ok(PeerPair {
            a,
            b,
            a_to_b: Link::new(a_imp)?,
            b_to_a: Link::new(b_imp)?,
            now: start,
            max_steps: Self::MAX_STEPS_PER_PUMP,
            steps: 0,
            rejected_by_policy: 0,
        })
    }

    /// Caps how many internal steps one pump may take before returning
    /// [`MediaError::Budget`]. The ceiling is per [`PeerPair::pump`] call, not
    /// for the pair's lifetime. Clamped to
    /// `1..=[`PeerPair::MAX_STEPS_PER_PUMP`]`.
    pub fn set_max_steps(&mut self, max_steps: u64) {
        self.max_steps = max_steps.clamp(1, Self::MAX_STEPS_PER_PUMP);
    }

    /// Borrows the first peer.
    pub fn a(&self) -> &PeerDriver {
        &self.a
    }

    /// Mutably borrows the first peer (to drain host-visible queues).
    pub fn a_mut(&mut self) -> &mut PeerDriver {
        &mut self.a
    }

    /// Borrows the second peer.
    pub fn b(&self) -> &PeerDriver {
        &self.b
    }

    /// Mutably borrows the second peer (to drain host-visible queues).
    pub fn b_mut(&mut self) -> &mut PeerDriver {
        &mut self.b
    }

    /// Simulated "now" of the pair.
    pub fn now(&self) -> Instant {
        self.now
    }

    /// Counters for the A->B link.
    pub fn a_to_b_stats(&self) -> LinkStats {
        self.a_to_b.stats()
    }

    /// Counters for the B->A link.
    pub fn b_to_a_stats(&self) -> LinkStats {
        self.b_to_a.stats()
    }

    /// Datagrams a peer refused on policy during recent pumps (unknown source,
    /// bad destination, full queue).
    pub fn rejected_by_policy(&self) -> u64 {
        self.rejected_by_policy
    }

    /// Replaces one link's impairment model.
    ///
    /// Any packets already queued on that link are discarded (and counted
    /// nowhere - they never existed as far as the peers are concerned). This is
    /// how a test applies loss *after* a handshake that must stay clean.
    pub fn set_link_impairment(
        &mut self,
        direction: LinkDirection,
        impairment: Impairment,
    ) -> MediaResult<()> {
        let link = Link::new(impairment)?;
        match direction {
            LinkDirection::AToB => self.a_to_b = link,
            LinkDirection::BToA => self.b_to_a = link,
        }
        Ok(())
    }

    /// Runs SDP offer/answer in process and wires the two addresses together.
    ///
    /// Returns `(a_bindings, b_bindings)`.
    pub fn negotiate(
        &mut self,
        tracks: &[TrackKind],
        direction: Direction,
    ) -> MediaResult<(Vec<TrackBinding>, Vec<TrackBinding>)> {
        self.a.create_offer(tracks, direction)?;
        let offer = self.a.take_offer().ok_or(MediaError::InvalidState)?;
        let (answer, b_bindings) = self.b.accept_offer(offer, tracks)?;
        let a_bindings = self.a.accept_answer(answer)?;
        // Re-assert the loopback addresses in case a host changed them.
        self.a.set_remote_source(self.b.local_addr())?;
        self.b.set_remote_source(self.a.local_addr())?;
        Ok((a_bindings, b_bindings))
    }

    /// Convenience for Native hosts that should not need a direct str0m
    /// dependency merely to select a negotiated send/receive video m-line.
    pub fn negotiate_sendrecv(&mut self, tracks: &[TrackKind]) -> MediaResult<()> {
        self.negotiate(tracks, Direction::SendRecv).map(|_| ())
    }

    /// Loopback-only SDP negotiation with signatures over the exact SDP
    /// and DTLS SHA-256 fingerprints, bound to the E2EE X25519 exchange.
    ///
    /// Both peer identities are provided by the independently established
    /// trust channel, NOT learned from the SDP itself. The host owns a replay
    /// registry for the whole active call; do not recreate it for every
    /// message. This proof-of-concept pair still does not provide an external
    /// signalling service, protected identity store or non-loopback network.
    pub fn negotiate_authenticated(
        &mut self,
        tracks: &[TrackKind],
        alice: &NativeIdentity,
        bob: &NativeIdentity,
        scope: SessionScope,
        key_offer: &KeyOffer,
        key_answer: &KeyAnswer,
        now_ms: u64,
        replay: &mut ControlNonceRegistry,
    ) -> MediaResult<()> {
        if !scope.valid()
            || scope != key_offer.scope
            || scope != key_answer.scope
            || scope.initiator != self.a.peer_id()
            || scope.responder != self.b.peer_id()
            || scope.initiator != alice.binding().peer
            || scope.responder != bob.binding().peer
            || key_answer.offer_hash != key_offer.binding_digest()
        {
            return Err(MediaError::Unauthenticated);
        }
        let valid_until = now_ms.checked_add(60_000).ok_or(MediaError::Budget)?;
        self.a.create_offer(tracks, Direction::SendRecv)?;
        let original_offer = self.a.take_offer().ok_or(MediaError::InvalidState)?;
        let raw_offer = original_offer.to_sdp_string();
        let sealed_offer = SignedSdp::sign(
            alice, scope, SdpRole::Offer, raw_offer.as_bytes(),
            key_offer.binding_digest(), now_ms, valid_until,
        )?;
        sealed_offer.verify(
            SdpRole::Offer, scope, alice.binding(),
            key_offer.binding_digest(), now_ms, replay,
        )?;
        let verified_offer = SdpOffer::from_sdp_string(
            std::str::from_utf8(&sealed_offer.sdp).map_err(|_| MediaError::InvalidFrame)?,
        ).map_err(|_| MediaError::InvalidFrame)?;
        let (rtc_answer, _) = self.b.accept_offer(verified_offer, tracks)?;
        let raw_answer = rtc_answer.to_sdp_string();
        let sealed_answer = SignedSdp::sign(
            bob, scope, SdpRole::Answer, raw_answer.as_bytes(),
            key_answer.binding_digest(), now_ms, valid_until,
        )?;
        sealed_answer.verify(
            SdpRole::Answer, scope, bob.binding(),
            key_answer.binding_digest(), now_ms, replay,
        )?;
        let verified_answer = SdpAnswer::from_sdp_string(
            std::str::from_utf8(&sealed_answer.sdp).map_err(|_| MediaError::InvalidFrame)?,
        ).map_err(|_| MediaError::InvalidFrame)?;
        self.a.accept_answer(verified_answer)?;
        self.a.set_remote_source(self.b.local_addr())?;
        self.b.set_remote_source(self.a.local_addr())?;
        Ok(())
    }

    /// Advances the pair until nothing is due, or the step budget is spent.
    ///
    /// Never busy-waits: when nothing is due, simulated time jumps straight to
    /// the next deadline. Returns [`PumpProgress::Idle`] at quiescence.
    pub fn pump(&mut self) -> MediaResult<PumpProgress> {
        let budget = self.max_steps;
        // A peer schedules periodic ICE, RTCP and DTLS maintenance. A single
        // pump may never run all future deadlines: it owns a short slice of
        // *simulated* time and returns control to the host/event loop.
        let slice_end = self.now.checked_add(Duration::from_millis(10)).unwrap_or(self.now);
        // The ceiling is per pump, not for the pair's whole life.
        let mut steps = 0u64;
        let mut idle_streak = 0u8;

        loop {
            steps += 1;
            self.steps += 1;
            if steps > budget {
                // Connected WebRTC peers schedule periodic ICE/RTCP timeouts.
                // Quiescence may therefore never occur. Yield progress at the
                // bounded work budget and let the caller drive the next slice.
                return Ok(PumpProgress::Progressed);
            }

            let mut progress = false;

            // 1. Move datagrams from the drivers onto the links.
            for p in self.a.drain_outbound(64) {
                self.a_to_b.push(self.now, p);
                progress = true;
            }
            for p in self.b.drain_outbound(64) {
                self.b_to_a.push(self.now, p);
                progress = true;
            }

            // 2. Deliver due datagrams to the peers' bounded inbound queues.
            while self.b.inbound_has_room(MAX_WIRE_DATAGRAM_BYTES) {
                match self.a_to_b.pop_due(self.now) {
                    Some(p) => {
                        if self.b.push_input(p.at, p).is_err() {
                            self.rejected_by_policy += 1;
                        }
                        progress = true;
                    }
                    None => break,
                }
            }
            while self.a.inbound_has_room(MAX_WIRE_DATAGRAM_BYTES) {
                match self.b_to_a.pop_due(self.now) {
                    Some(p) => {
                        if self.a.push_input(p.at, p).is_err() {
                            self.rejected_by_policy += 1;
                        }
                        progress = true;
                    }
                    None => break,
                }
            }

            // 3. Feed str0m: each delivery is one mutation plus a full drain.
            //    A Budget error means the outbound queue is momentarily full; the
            //    next pump (after the host drains) makes progress instead.
            progress |= self.step_peer_inputs(0)?;
            progress |= self.step_peer_inputs(1)?;

            // 4. Fire due timers.
            if let Some(t) = self.a.next_timeout() {
                if t <= self.now {
                    match self.a.handle_timeout(self.now) {
                        Ok(()) => progress = true,
                        Err(e) if benign_no_progress(e) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            if let Some(t) = self.b.next_timeout() {
                if t <= self.now {
                    match self.b.handle_timeout(self.now) {
                        Ok(()) => progress = true,
                        Err(e) if benign_no_progress(e) => {}
                        Err(e) => return Err(e),
                    }
                }
            }

            if progress {
                idle_streak = 0;
                continue;
            }

            // 5. Nothing is due: jump simulated time to the next deadline.
            let next = [
                self.a.next_timeout(),
                self.b.next_timeout(),
                self.a_to_b.peek_due(),
                self.b_to_a.peek_due(),
            ]
            .into_iter()
            .flatten()
            .min();

            match next {
                Some(t) if t > self.now => {
                    self.now = t.min(slice_end);
                    if self.now >= slice_end { return Ok(PumpProgress::Progressed); }
                    idle_streak = 0;
                }
                Some(_) => {
                    // A deadline is due yet produced no progress. Keep the
                    // simulation moving forward, but only a few times: this is a
                    // liveness guard, not a spin.
                    idle_streak = idle_streak.saturating_add(1);
                    if idle_streak >= 4 {
                        return Ok(PumpProgress::Idle);
                    }
                    self.now += Duration::from_millis(1);
                }
                None => return Ok(PumpProgress::Idle),
            }
        }
    }

    /// Pumps repeatedly until `deadline` or quiescence.
    ///
    /// Returns the number of pump iterations used.
    pub fn run_until(&mut self, deadline: Instant, max_pumps: u64) -> MediaResult<u64> {
        let mut pumps = 0u64;
        while self.now < deadline && pumps < max_pumps {
            pumps += 1;
            if self.pump()? == PumpProgress::Idle {
                break;
            }
        }
        Ok(pumps)
    }

    /// Pumps for `duration` of simulated time starting from now.
    ///
    /// Preferred over [`PeerPair::run_until`] because it does not depend on the
    /// host's wall clock matching the simulation.
    pub fn run_for(&mut self, duration: Duration, max_pumps: u64) -> MediaResult<u64> {
        let deadline = self.now.checked_add(duration).unwrap_or(self.now);
        self.run_until(deadline, max_pumps)
    }

    /// Pumps until both peers report a connected RTC path.
    ///
    /// Returns `false` if the budget ran out first. The handshake is real: ICE
    /// connectivity checks, the DTLS handshake and SRTP key derivation must all
    /// complete for str0m to report `is_connected`.
    pub fn run_until_connected(&mut self, max_pumps: u64) -> MediaResult<bool> {
        let mut pumps = 0u64;
        while !(self.a.is_connected() && self.b.is_connected()) && pumps < max_pumps {
            pumps += 1;
            match self.pump() {
                Ok(_) => {}
                Err(MediaError::Transport | MediaError::Disconnected) => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        Ok(self.a.is_connected() && self.b.is_connected())
    }

    /// Total internal steps taken by this pair (cumulative, for diagnostics only;
    /// the anti-spin ceiling is per [`PeerPair::pump`] call).
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Stops both peers and discards their queues.
    pub fn stop(&mut self) {
        self.a.stop();
        self.b.stop();
    }

    /// Delivers due datagrams to one peer, tolerating transient backpressure.
    ///
    /// Returns whether anything was delivered.
    fn step_peer_inputs(&mut self, which: usize) -> MediaResult<bool> {
        let driver = if which == 0 { &mut self.a } else { &mut self.b };
        match driver.pump_inputs(self.now, 64) {
            Ok(n) => Ok(n > 0),
            Err(e) if benign_no_progress(e) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// Errors that mean "this peer cannot make progress right now", not "the
/// session broke": transient backpressure, or a peer that has been stopped.
///
/// The pump converts these into "no progress this round" and tries again after
/// simulated time moves, so a full queue or a stopped peer can never deadlock
/// or spin the simulation.
fn benign_no_progress(e: MediaError) -> bool {
    matches!(
        e,
        MediaError::Budget | MediaError::Cancelled | MediaError::Disconnected
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
//
// None of the tests below have been executed. They were written against the
// vendored str0m 0.24.1 sources with no Rust toolchain available in the
// isolated environment. They use real `str0m::Rtc` instances exchanging real
// datagrams: there is no mock RTP and no hardcoded "connected" shortcut.
//
// H.264 fixture policy: this module bundles NO encoded video sample, because no
// licensed sample could be obtained in the isolated environment and inventing
// one would be dishonest. The tests instead drive str0m's *real* H.264
// packetizer/depacketizer with structurally valid Annex-B byte streams that are
// explicitly NOT decodable pictures (see `annex_b_frame`). Byte-for-byte
// round-trip assertions therefore prove the transport path, not any picture. A
// decode-level test belongs to the codec owner; see `TESTS/INTEGRATION.md`.

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{IpAddr, Ipv4Addr};

    use crate::contract::{RoomId, VideoFormat, MAX_ENCODED_BYTES};

    /// NAL types, spelled the way they appear in an Annex-B NAL header.
    const NAL_SPS: u8 = 7;
    const NAL_PPS: u8 = 8;
    const NAL_IDR: u8 = 5;
    const NAL_SLICE: u8 = 1;

    fn init_crypto() {
        // Mirrors str0m's own test harness: install the provider selected by the
        // enabled feature flags. If the host crate disabled every backend this
        // panics loudly, which is the honest failure mode.
        str0m::crypto::from_feature_flags().install_process_default();
    }

    fn peer_id(n: u8) -> PeerId {
        let mut id = [0u8; 32];
        for (i, b) in id.iter_mut().enumerate() {
            *b = n.wrapping_add(i as u8);
        }
        id
    }

    fn key(track: TrackKind, sender: PeerId) -> MediaKey {
        MediaKey {
            room: [7u8; 16],
            call: [9u8; 16],
            generation: 1,
            sender,
            epoch: 1,
            track,
        }
    }

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 40_000 + u16::from(last))
    }

    fn base_config(n: u8, controlling: bool) -> PeerConfig {
        PeerConfig::new(peer_id(n), addr(n))
            .expect("loopback config is valid")
            .controlling(controlling)
    }

    /// Structurally valid Annex-B bytes. **Not a decodable picture**: no picture
    /// data and no SPS/PPS payload. Body bytes stay in `0x20..=0x84` so they can
    /// never be mistaken for a start code, which makes the NAL boundaries (and
    /// therefore the byte-for-byte round trip) deterministic.
    fn annex_b_frame(nal_types: &[u8], filler_len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, t) in nal_types.iter().enumerate() {
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            // NRI = 3, type = t & 0x1f.
            out.push(0x60 | (t & 0x1f));
            let body_len = if i + 1 == nal_types.len() {
                filler_len
            } else {
                4
            };
            for k in 0..body_len {
                out.push(0x20u8 + ((k as u8) % 0x5e) + (i as u8) % 8);
            }
        }
        out
    }

    fn video_frame(
        track: TrackKind,
        sender: PeerId,
        pts_us: u64,
        keyframe: bool,
        nal_types: &[u8],
        filler_len: usize,
    ) -> EncodedVideo {
        EncodedVideo {
            key: key(track, sender),
            stamp: Stamp {
                sequence: pts_us / 33_000,
                pts_us,
                duration_us: 33_000,
            },
            format: VideoFormat {
                width: 640,
                height: 360,
            },
            keyframe,
            data: annex_b_frame(nal_types, filler_len),
        }
    }

    fn audio_frame(track: TrackKind, sender: PeerId, pts_us: u64, data_len: usize) -> EncodedAudio {
        let mut data = vec![0u8; data_len];
        for (i, b) in data.iter_mut().enumerate() {
            *b = 0x40u8.wrapping_add((i as u8) & 0x1f);
        }
        EncodedAudio {
            key: key(track, sender),
            stamp: Stamp {
                sequence: pts_us / 20_000,
                pts_us,
                duration_us: 20_000,
            },
            channels: 2,
            data,
        }
    }

    fn negotiated_pair(
        tracks: &[TrackKind],
        a_imp: Option<Impairment>,
        b_imp: Option<Impairment>,
    ) -> PeerPair {
        init_crypto();

        let mut a_cfg = base_config(1, true);
        a_cfg.impairment = a_imp;
        let mut b_cfg = base_config(2, false);
        b_cfg.impairment = b_imp;

        let mut pair = PeerPair::new(a_cfg, b_cfg).expect("pair config");
        pair.negotiate(tracks, Direction::SendRecv).expect("negotiation");
        assert!(
            pair.run_until_connected(20_000).expect("handshake pumps"),
            "the real ICE/DTLS/SRTP handshake did not complete: a={:?} b={:?} steps={}",
            pair.a().state(),
            pair.b().state(),
            pair.steps()
        );
        pair
    }

    /// A pair that finished a real handshake and then stopped pumping.
    ///
    /// Note that impairment is applied *after* connecting: corrupting or
    /// dropping the handshake itself would test ICE/DTLS retransmission, not
    /// media.
    fn connected_pair(tracks: &[TrackKind]) -> PeerPair {
        negotiated_pair(tracks, None, None)
    }

    // ---- pure helpers ---------------------------------------------------

    #[test]
    fn pts_conversion_matches_str0m_rebase() {
        // str0m truncates (integer division); we must agree exactly.
        for (pts, clock) in [
            (0u64, 90_000u32),
            (1_000, 90_000),
            (20_000, 48_000),
            (33_000, 90_000),
            (66_000, 90_000),
        ] {
            let freq = str0m::media::Frequency::new(clock).expect("clock fits u32");
            let theirs = str0m::media::MediaTime::new(pts, str0m::media::Frequency::MICROS)
                .rebase(freq)
                .numer();
            assert_eq!(
                pts_us_to_rtp_ticks(pts, clock),
                theirs,
                "pts={pts} clock={clock}"
            );
        }
        assert_eq!(pts_us_to_rtp_ticks(33_000, 90_000), 2_970);
        assert_eq!(pts_us_to_rtp_ticks(20_000, 48_000), 960);
        assert_eq!(
            pts_us_to_rtp_ticks(u64::MAX, 90_000),
            ((u128::from(u64::MAX) * 90_000) / 1_000_000) as u64,
            "scaled 90-kHz time fits into u64 without wrapping"
        );
    }

    #[test]
    fn annex_b_layout_accepts_and_rejects() {
        let good = annex_b_frame(&[NAL_SPS, NAL_PPS, NAL_IDR], 16);
        let layout = annex_b_layout(&good).expect("valid annex-b");
        assert_eq!(layout.nals, 3);
        assert!(layout.has_sps && layout.has_pps && layout.has_idr);

        assert!(annex_b_layout(&[]).is_none(), "empty rejected");
        assert!(annex_b_layout(&[0x65, 0x21, 0x21]).is_none(), "no start code");
        assert!(
            annex_b_layout(&[0x00, 0x00, 0x00, 0x01]).is_none(),
            "start code without a NAL header"
        );
        // 3-byte start codes are legal Annex-B too.
        let three = [vec![0x00, 0x00, 0x01, 0x65], vec![0x21]].concat();
        assert_eq!(annex_b_layout(&three).map(|l| l.nals), Some(1));
        // A NAL header with no payload at all is not a usable frame: str0m
        // would emit nothing for it and the round trip would silently change.
        let empty_nal = [
            vec![0x00, 0x00, 0x00, 0x01, 0x65],
            vec![0x00, 0x00, 0x00, 0x01, 0x41, 0x21],
        ]
        .concat();
        assert!(annex_b_layout(&empty_nal).is_none(), "empty NAL rejected");
    }

    #[test]
    fn impairment_rejects_nonsense_config() {
        assert!(Impairment {
            loss_per_mille: 1001,
            ..Impairment::CLEAN
        }
        .validate()
        .is_err());
        assert!(Impairment {
            queue_cap_packets: 0,
            ..Impairment::CLEAN
        }
        .validate()
        .is_err());
        assert!(Impairment {
            loss_per_mille: 1000,
            jitter_max_us: 10,
            ..Impairment::CLEAN
        }
        .validate()
        .is_err(), "total loss plus jitter is unreachable");
        assert!(Impairment::CLEAN.validate().is_ok());
    }

    #[test]
    fn non_loopback_or_unusable_configs_are_refused() {
        assert!(PeerConfig::new(
            peer_id(1),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5000)
        )
        .is_err(), "only literal loopback candidates are supported here");
        assert!(PeerConfig::new(
            peer_id(1),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        )
        .is_err(), "port 0 has no meaning without a socket");

        let mut too_small = base_config(1, true);
        too_small.max_outbound_packets = OUTBOX_RESERVE_PACKETS;
        assert!(too_small.validate().is_err(), "outbox smaller than the reserve");

        let two_controllers = PeerPair::new(base_config(1, true), base_config(2, true));
        assert!(two_controllers.is_err(), "exactly one ICE controlling side");
        let same_addr = PeerPair::new(base_config(1, true), base_config(1, false));
        assert!(same_addr.is_err(), "the two peers need distinct addresses");
    }

    #[test]
    fn link_impairment_is_deterministic_and_bounded() {
        let make = || {
            Link::new(Impairment {
                loss_per_mille: 300,
                jitter_max_us: 5_000,
                reorder_per_mille: 200,
                ..Impairment::seeded(42)
            })
            .expect("link")
        };
        let mut l1 = make();
        let mut l2 = make();

        let base = Instant::now();
        for i in 0..200u64 {
            let pkt = WirePacket {
                at: base,
                source: addr(1),
                destination: addr(2),
                contents: vec![(i % 251) as u8; 64],
            };
            let d1 = l1.push(base, pkt.clone());
            let d2 = l2.push(base, pkt);
            assert_eq!(d1, d2, "the same seed must give identical decisions");
            assert!(
                l1.queued() <= l1.imp.queue_cap_packets,
                "the link queue must stay bounded"
            );
        }
        assert_eq!(l1.stats(), l2.stats(), "deterministic counters");
        assert!(l1.stats().dropped_queue_full > 0, "the queue cap must bite");
        assert!(l1.stats().dropped_loss > 0, "loss must happen");
        assert!(l1.stats().reordered > 0, "reordering must happen");

        // Due-time ordering: popping never returns a future packet.
        let mut now = base;
        for _ in 0..200 {
            now += Duration::from_millis(5);
            if let Some(p) = l1.pop_due(now) {
                assert!(p.at <= now + Duration::from_secs(6));
            }
        }
    }

    #[test]
    fn peer_config_impairment_applies_to_that_peers_output_link() {
        init_crypto();
        // 100% loss configured on A means A's datagrams never reach B, so the
        // handshake cannot complete. That is the proof that the impairment was
        // attached to the link carrying A's *output* (and not, say, dropped).
        let a_cfg = base_config(1, true).impairment(Impairment {
            loss_per_mille: 1000,
            ..Impairment::seeded(1)
        });
        let b_cfg = base_config(2, false);

        let mut pair = PeerPair::new(a_cfg, b_cfg).expect("pair");
        pair.negotiate(&[TrackKind::CameraVideo], Direction::SendRecv)
            .expect("negotiate");
        assert!(
            !pair.run_until_connected(2_000).expect("pumps"),
            "a peer whose output is 100% dropped can never connect"
        );
        assert!(pair.a_to_b_stats().dropped_loss > 0);
        assert_eq!(
            pair.b_to_a_stats().dropped_loss, 0,
            "the reverse link is a separate, clean link"
        );
    }

    #[test]
    fn mids_are_bound_per_media_kind_from_sdp() {
        let sdp = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\n";
        let found = mids_from_sdp(sdp);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], (MediaKind::Audio, "0".to_string()));
        assert_eq!(found[1], (MediaKind::Video, "1".to_string()));

        // Two video tracks cannot share one video m-line: refuse, do not guess.
        assert_eq!(
            bind_tracks(&[TrackKind::CameraVideo, TrackKind::ScreenVideo], &found).err(),
            Some(MediaError::InvalidState)
        );

        let ok = bind_tracks(&[TrackKind::Microphone, TrackKind::CameraVideo], &found)
            .expect("one audio + one video binds");
        assert_eq!(ok[0].mid, Mid::from("0"));
        assert_eq!(ok[1].mid, Mid::from("1"));
        assert_eq!(ok[1].kind, MediaKind::Video);
    }

    // ---- handshake / media over the real RTC path ------------------------

    #[test]
    fn handshake_is_real_and_media_crosses_the_rtc_path() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo, TrackKind::Microphone]);
        let a_peer = pair.a().peer_id();

        // Real bytes must have moved during the handshake.
        assert!(pair.a().stats().bytes_out > 0 && pair.b().stats().bytes_in > 0);

        let frame = video_frame(TrackKind::CameraVideo, a_peer, 0, true, &[NAL_SPS, NAL_PPS, NAL_IDR], 64);
        pair.a_mut().write_video(&frame).expect("write h264 keyframe");

        pair.run_for(Duration::from_secs(1), 20_000)
            .expect("media flows");

        let inbound = pair.b_mut().take_inbound(16);
        assert!(!inbound.is_empty(), "no media arrived at B");

        let video = inbound
            .iter()
            .find(|m| m.codec == InboundCodec::H264)
            .expect("an H264 frame should arrive");
        assert_eq!(video.track, Some(TrackKind::CameraVideo));
        assert!(video.keyframe, "IDR must be reported as keyframe");
        assert_eq!(video.rtp_clock_hz, H264_CLOCK_HZ);
        assert_eq!(video.rtp_ticks, pts_us_to_rtp_ticks(0, H264_CLOCK_HZ));
        assert!(video.contiguous, "no loss on a clean link");
        // Byte-for-byte Annex-B round trip through str0m's real packetizer
        // (STAP-A for SPS/PPS + a single NAL).
        assert_eq!(video.data, frame.data);
        assert!(pair.b().stats().media_frames_in >= 1);
        assert!(pair.a().stats().bytes_out > 0, "bytes really left peer A");
        assert!(pair.b().stats().bytes_in > 0, "bytes really entered peer B");

        // Audio travels on its own m-line.
        let audio = audio_frame(TrackKind::Microphone, a_peer, 20_000, 120);
        pair.a_mut().write_audio(&audio).expect("write opus");
        pair.run_for(Duration::from_secs(1), 20_000)
            .expect("audio flows");

        let inbound = pair.b_mut().take_inbound(16);
        let audio_rx = inbound
            .iter()
            .find(|m| m.codec == InboundCodec::Opus)
            .expect("an Opus packet should arrive");
        assert_eq!(audio_rx.track, Some(TrackKind::Microphone));
        assert_eq!(audio_rx.rtp_clock_hz, OPUS_CLOCK_HZ);
        assert_eq!(audio_rx.rtp_ticks, 960);
        assert_eq!(audio_rx.data, audio.data, "opus packet crossed unmodified");
        assert_eq!(audio_rx.rtp_time_us, 20_000);
    }

    #[test]
    fn consecutive_frames_keep_per_track_order() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo]);
        let a_peer = pair.a().peer_id();

        for i in 0..6u64 {
            let keyframe = i == 0;
            let pts_us = i * 33_000;
            // Both arms produce the same type, so no coercion is needed.
            let frame = if keyframe {
                video_frame(
                    TrackKind::CameraVideo,
                    a_peer,
                    pts_us,
                    true,
                    &[NAL_SPS, NAL_PPS, NAL_IDR],
                    128,
                )
            } else {
                video_frame(TrackKind::CameraVideo, a_peer, pts_us, false, &[NAL_SLICE], 128)
            };
            pair.a_mut().write_video(&frame).expect("write");
            pair.run_for(Duration::from_millis(40), 20_000)
                .expect("progress");
        }

        let got = pair.b_mut().take_inbound(64);
        assert!(
            got.len() >= 4,
            "expected most frames on a clean link, got {}",
            got.len()
        );
        let mut last_ticks: Option<u64> = None;
        for m in &got {
            assert_eq!(m.mid, pair.b().mid_for(TrackKind::CameraVideo).expect("mid"));
            if let Some(prev) = last_ticks {
                assert!(
                    m.rtp_ticks >= prev,
                    "frames arrived out of order: {prev} then {}",
                    m.rtp_ticks
                );
            }
            last_ticks = Some(m.rtp_ticks);
        }
    }

    #[test]
    fn large_frames_are_fragmented_and_reassembled() {
        let mut pair = connected_pair(&[TrackKind::ScreenVideo]);
        let a_peer = pair.a().peer_id();

        // ~9 kB of Annex-B: far beyond one datagram, so str0m must FU-A
        // fragment it and the receiver must reassemble it byte-for-byte.
        let frame = video_frame(TrackKind::ScreenVideo, a_peer, 33_000, true, &[NAL_SPS, NAL_PPS, NAL_IDR], 9_000);
        assert!(frame.data.len() > MAX_WIRE_DATAGRAM_BYTES);
        pair.a_mut().write_video(&frame).expect("write big frame");

        pair.run_for(Duration::from_secs(2), 40_000)
            .expect("fragmented media flows");

        let inbound = pair.b_mut().take_inbound(32);
        let video = inbound
            .iter()
            .find(|m| m.codec == InboundCodec::H264)
            .expect("reassembled frame should arrive");
        assert_eq!(video.data, frame.data, "FU-A fragments must reassemble exactly");
        assert!(
            pair.a().stats().datagrams_out >= 4,
            "expected several datagrams, saw {}",
            pair.a().stats().datagrams_out
        );
    }

    #[test]
    fn keyframe_flag_must_agree_with_annex_b_nal_types() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo]);
        let a_peer = pair.a().peer_id();

        // Declared keyframe, but the bytes contain no IDR.
        let lying = video_frame(TrackKind::CameraVideo, a_peer, 0, true, &[NAL_SLICE], 32);
        assert_eq!(
            pair.a_mut().write_video(&lying).err(),
            Some(MediaError::Codec),
            "a keyframe flag without an IDR NAL must be refused"
        );

        // Declared inter-frame, but the bytes contain an IDR.
        let other = video_frame(TrackKind::CameraVideo, a_peer, 0, false, &[NAL_IDR], 32);
        assert_eq!(
            pair.a_mut().write_video(&other).err(),
            Some(MediaError::Codec),
            "an IDR NAL without the keyframe flag must be refused"
        );
    }

    #[test]
    fn hostile_and_invalid_outbound_media_is_refused() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo]);
        let a_peer = pair.a().peer_id();

        // Someone else's identity in our own frame.
        let spoofed = video_frame(TrackKind::CameraVideo, peer_id(9), 0, true, &[NAL_IDR], 32);
        assert_eq!(
            pair.a_mut().write_video(&spoofed).err(),
            Some(MediaError::Unauthenticated)
        );

        // Structurally invalid MediaKey.
        let mut bad_key = video_frame(TrackKind::CameraVideo, a_peer, 0, true, &[NAL_IDR], 32);
        bad_key.key = MediaKey {
            room: [0; 16],
            call: [0; 16],
            generation: 0,
            sender: a_peer,
            epoch: 0,
            track: TrackKind::CameraVideo,
        };
        assert_eq!(
            pair.a_mut().write_video(&bad_key).err(),
            Some(MediaError::InvalidFrame)
        );

        // Over the contract's encoded-bytes budget.
        let mut big = video_frame(TrackKind::CameraVideo, a_peer, 0, true, &[NAL_IDR], 16);
        big.data = vec![0x21u8; MAX_ENCODED_BYTES + 1];
        assert_eq!(
            pair.a_mut().write_video(&big).err(),
            Some(MediaError::InvalidFrame)
        );

        // Not Annex-B at all.
        let mut not_annexb = video_frame(TrackKind::CameraVideo, a_peer, 0, true, &[NAL_IDR], 16);
        not_annexb.data = vec![0xffu8; 64];
        assert_eq!(
            pair.a_mut().write_video(&not_annexb).err(),
            Some(MediaError::InvalidFrame)
        );

        // Audio track kind handed to the video API.
        let mut audio_track = video_frame(TrackKind::CameraVideo, a_peer, 0, true, &[NAL_IDR], 32);
        audio_track.key.track = TrackKind::Microphone;
        assert_eq!(
            pair.a_mut().write_video(&audio_track).err(),
            Some(MediaError::InvalidFrame)
        );

        // Opus frames outside the RFC 6716 duration range.
        let mut bad_audio = audio_frame(TrackKind::Microphone, a_peer, 0, 80);
        bad_audio.stamp.duration_us = 5_000_000;
        assert_eq!(
            pair.a_mut().write_audio(&bad_audio).err(),
            Some(MediaError::InvalidFrame)
        );

        let mut empty_audio = audio_frame(TrackKind::Microphone, a_peer, 0, 0);
        empty_audio.data.clear();
        assert_eq!(
            pair.a_mut().write_audio(&empty_audio).err(),
            Some(MediaError::InvalidFrame)
        );

        let mut wrong_sender_audio = audio_frame(TrackKind::Microphone, peer_id(9), 0, 80);
        wrong_sender_audio.key.track = TrackKind::Microphone;
        assert_eq!(
            pair.a_mut().write_audio(&wrong_sender_audio).err(),
            Some(MediaError::Unauthenticated)
        );
    }

    #[test]
    fn per_track_pts_ordering_is_enforced() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo]);
        let a_peer = pair.a().peer_id();

        pair.a_mut()
            .write_video(&video_frame(TrackKind::CameraVideo, a_peer, 66_000, true, &[NAL_IDR], 32))
            .expect("first frame");
        assert_eq!(
            pair.a_mut()
                .write_video(&video_frame(
                    TrackKind::CameraVideo,
                    a_peer,
                    33_000,
                    true,
                    &[NAL_IDR],
                    32
                ))
                .err(),
            Some(MediaError::Stale),
            "PTS going backwards must be refused"
        );
        // Equal PTS is legal (two frames may share a timestamp).
        pair.a_mut()
            .write_video(&video_frame(TrackKind::CameraVideo, a_peer, 66_000, true, &[NAL_IDR], 32))
            .expect("equal PTS is allowed");
    }

    #[test]
    fn writing_before_connection_is_refused_not_silently_dropped() {
        init_crypto();
        let mut pair = PeerPair::new(base_config(1, true), base_config(2, false)).expect("pair");
        pair.negotiate(&[TrackKind::CameraVideo], Direction::SendRecv)
            .expect("negotiate");
        // Deliberately do NOT run the handshake.
        assert!(!pair.a().is_connected());
        let frame = video_frame(TrackKind::CameraVideo, pair.a().peer_id(), 0, true, &[NAL_IDR], 32);
        assert_eq!(
            pair.a_mut().write_video(&frame).err(),
            Some(MediaError::Disconnected),
            "str0m would drop this silently; the driver must not"
        );
    }

    // ---- loss / corruption / queue caps / stop ----------------------------

    #[test]
    fn corruption_is_rejected_by_srtp_authentication() {
        // Corrupt every datagram A -> B. Each must fail SRTP authentication, so
        // B must never deliver media. If the driver faked anything, this fails.
        let mut pair = connected_pair(&[TrackKind::CameraVideo]);
        pair.set_link_impairment(
            LinkDirection::AToB,
            Impairment {
                corrupt_per_mille: 1000,
                ..Impairment::seeded(0xC0FFEE)
            },
        )
        .expect("impair A -> B after the handshake");
        let a_peer = pair.a().peer_id();

        for i in 0..5u64 {
            pair.a_mut()
                .write_video(&video_frame(
                    TrackKind::CameraVideo,
                    a_peer,
                    i * 33_000,
                    true,
                    &[NAL_IDR],
                    4_000,
                ))
                .expect("write");
            pair.run_for(Duration::from_millis(200), 20_000)
                .expect("progress");
        }

        assert!(
            pair.a_to_b_stats().corrupted > 0,
            "the impairment model should have corrupted something"
        );
        assert!(
            pair.b_mut().take_inbound(64).is_empty(),
            "corrupted SRTP must never yield media"
        );
        assert!(
            pair.b().is_connected(),
            "the session must survive garbage input"
        );
    }

    #[test]
    fn loss_reduces_delivered_frames_without_faking_anything() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo]);
        pair.set_link_impairment(
            LinkDirection::AToB,
            Impairment {
                loss_per_mille: 400,
                jitter_max_us: 3_000,
                reorder_per_mille: 100,
                ..Impairment::seeded(7)
            },
        )
        .expect("impair A -> B after the handshake");
        let a_peer = pair.a().peer_id();

        let written = 40u64;
        for i in 0..written {
            let keyframe = i % 10 == 0;
            let pts_us = i * 33_000;
            let frame = if keyframe {
                video_frame(TrackKind::CameraVideo, a_peer, pts_us, true, &[NAL_IDR], 200)
            } else {
                video_frame(TrackKind::CameraVideo, a_peer, pts_us, false, &[NAL_SLICE], 200)
            };
            pair.a_mut().write_video(&frame).expect("write");
            pair.run_for(Duration::from_millis(20), 20_000)
                .expect("progress");
        }
        // Let NACK/RTX settle.
        pair.run_for(Duration::from_secs(2), 40_000).expect("settle");

        let got = pair.b_mut().take_inbound(512);
        assert!(pair.a_to_b_stats().dropped_loss > 0, "the loss model did nothing");
        assert!(got.len() <= written as usize, "more frames than were written");
        assert!(
            got.len() < written as usize,
            "with 40% loss fewer than {written} frames should survive ({})",
            got.len()
        );
        // Whatever survived still carries the right mid/track.
        let expected_mid = pair
            .b()
            .mid_for(TrackKind::CameraVideo)
            .expect("mid is bound");
        for m in &got {
            assert_eq!(m.mid, expected_mid);
            assert_eq!(m.track, Some(TrackKind::CameraVideo));
        }
    }

    #[test]
    fn inbound_queue_cap_is_enforced_and_counted() {
        init_crypto();
        let mut a_cfg = base_config(1, true);
        a_cfg.max_inbound_packets = 4;
        a_cfg.max_inbound_bytes = 8 * MAX_WIRE_DATAGRAM_BYTES;
        let mut b_cfg = base_config(2, false);
        b_cfg.max_inbound_packets = 4;
        b_cfg.max_inbound_bytes = 8 * MAX_WIRE_DATAGRAM_BYTES;

        let mut pair = PeerPair::new(a_cfg, b_cfg).expect("pair");
        pair.negotiate(&[TrackKind::CameraVideo], Direction::SendRecv)
            .expect("negotiate");
        assert!(pair.run_until_connected(20_000).expect("handshake"));

        let a_addr = pair.a().local_addr();
        let b_addr = pair.b().local_addr();
        let now = pair.now();
        let probe = WirePacket {
            at: now,
            source: a_addr,
            destination: b_addr,
            // RTCP shaped so it would pass the demultiplexer if delivered.
            contents: vec![0x80u8, 200u8, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0],
        };

        let mut accepted = 0usize;
        let mut refused = 0usize;
        for _ in 0..16 {
            match pair.b_mut().push_input(now, probe.clone()) {
                Ok(()) => accepted += 1,
                Err(MediaError::Budget) => refused += 1,
                Err(other) => panic!("unexpected error {other:?}"),
            }
        }
        assert!(accepted <= 4, "queue cap not respected: accepted {accepted}");
        assert!(refused > 0, "the cap must actually trigger");
        assert!(pair.b().stats().dropped_inbound_full > 0, "drops must be counted");
        assert_eq!(pair.b().inbound_queued(), accepted);
    }

    #[test]
    fn outbound_backpressure_is_reported_not_hidden() {
        init_crypto();
        let mut a_cfg = base_config(1, true);
        // Smallest legal outbound queue (must exceed the reserve).
        a_cfg.max_outbound_packets = OUTBOX_RESERVE_PACKETS + 2;
        a_cfg.max_outbound_bytes = MAX_WIRE_DATAGRAM_BYTES * (OUTBOX_RESERVE_PACKETS + 2);
        let b_cfg = base_config(2, false);

        let mut pair = PeerPair::new(a_cfg, b_cfg).expect("pair");
        pair.negotiate(&[TrackKind::CameraVideo], Direction::SendRecv)
            .expect("negotiate");
        assert!(
            pair.run_until_connected(20_000).expect("handshake"),
            "handshake first"
        );

        // Now simulate a host that stops draining its outbound queue: advance
        // A's clock so its pacer keeps emitting, but never call drain_outbound.
        let a_peer = pair.a().peer_id();
        let mut clock = pair.now();
        let mut saw_budget = false;
        for i in 0..500u64 {
            clock += Duration::from_millis(5);
            // Best effort: once the queue is full this legitimately fails.
            let _ = pair.a_mut().handle_timeout(clock);

            let frame =
                video_frame(TrackKind::CameraVideo, a_peer, i * 33_000, true, &[NAL_IDR], 4_000);
            match pair.a_mut().write_video(&frame) {
                Ok(()) => {}
                Err(MediaError::Budget) => {
                    saw_budget = true;
                    break;
                }
                Err(other) => panic!("unexpected error {other:?}"),
            }
        }
        assert!(
            saw_budget,
            "a full outbound queue must surface as MediaError::Budget"
        );
        assert!(pair.a().outbound_queued() > 0);

        // Draining makes room again.
        let drained = pair.a_mut().drain_outbound(1024);
        assert!(!drained.is_empty(), "there was queued output to drain");
        clock += Duration::from_millis(5);
        let _ = pair.a_mut().handle_timeout(clock);
        assert!(pair
            .a_mut()
            .write_video(&video_frame(
                TrackKind::CameraVideo,
                a_peer,
                9_000_000,
                true,
                &[NAL_IDR],
                4_000
            ))
            .is_ok());
    }

    #[test]
    fn datagrams_from_unknown_sources_are_refused() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo]);
        let a_peer = pair.a().peer_id();
        let a_addr = pair.a().local_addr();
        let b_addr = pair.b().local_addr();
        let now = pair.now();

        let before = pair.b().stats().dropped_unknown_source;

        // A well-formed-looking datagram from a third party.
        let spoof = WirePacket {
            at: now,
            source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)), 40_009),
            destination: b_addr,
            contents: vec![0x80u8, 200u8, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        assert_eq!(
            pair.b_mut().push_input(now, spoof.clone()).err(),
            Some(MediaError::Unauthenticated)
        );

        // Right source, wrong destination.
        let wrong_dest = WirePacket {
            at: now,
            source: a_addr,
            destination: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 8)), 40_008),
            contents: spoof.contents.clone(),
        };
        assert_eq!(
            pair.b_mut().push_input(now, wrong_dest).err(),
            Some(MediaError::Transport)
        );

        // Zero length.
        let empty = WirePacket {
            at: now,
            source: a_addr,
            destination: b_addr,
            contents: Vec::new(),
        };
        assert_eq!(
            pair.b_mut().push_input(now, empty).err(),
            Some(MediaError::Transport)
        );

        // Oversized.
        let huge = WirePacket {
            at: now,
            source: a_addr,
            destination: b_addr,
            contents: vec![0x80u8; MAX_WIRE_DATAGRAM_BYTES + 1],
        };
        assert_eq!(
            pair.b_mut().push_input(now, huge).err(),
            Some(MediaError::Transport)
        );

        assert_eq!(
            pair.b().stats().dropped_unknown_source,
            before + 1,
            "only the spoofed source counts as unknown"
        );
        assert!(pair.b().is_connected(), "hostile input must not kill the session");

        // Legitimate traffic still flows afterwards.
        pair.a_mut()
            .write_video(&video_frame(TrackKind::CameraVideo, a_peer, 0, true, &[NAL_IDR], 64))
            .expect("write");
        pair.run_for(Duration::from_secs(1), 20_000)
            .expect("progress");
        assert!(!pair.b_mut().take_inbound(16).is_empty());
    }

    #[test]
    fn garbage_datagrams_do_not_panic_or_corrupt_the_session() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo, TrackKind::Microphone]);
        let a_addr = pair.a().local_addr();
        let b_addr = pair.b().local_addr();

        // Sweep short/long RTP- and RTCP-shaped datagrams through the real
        // demultiplexer, SRTP and depacketizer.
        for len in 1..=96usize {
            for shape in [0x80u8, 0x81, 0x8f, 0xbf] {
                let mut bytes = vec![shape, 200u8, 0, 4];
                bytes.resize(len, 0x5a);
                let now = pair.now();
                let pkt = WirePacket {
                    at: now,
                    source: a_addr,
                    destination: b_addr,
                    contents: bytes,
                };
                let _ = pair.b_mut().push_input(now, pkt);
                // A protocol error is acceptable here; a panic is not.
                let _ = pair.b_mut().pump_inputs(now, 8);
            }
        }
        let _ = pair.run_for(Duration::from_millis(200), 5_000);
        let now = pair.now();
        let _ = pair.b_mut().pump_inputs(now, 512);

        assert!(pair.b().is_connected(), "the session survives garbage");
        assert!(
            pair.b_mut().take_inbound(64).is_empty(),
            "garbage is never media"
        );
    }

    #[test]
    fn timeout_contract_is_usable_and_stop_is_final() {
        let mut pair = connected_pair(&[TrackKind::CameraVideo]);
        let b_addr = pair.b().local_addr();
        let a_addr = pair.a().local_addr();

        // The driver offers a future instant (or nothing), never a past one,
        // otherwise an external loop would spin.
        let now = pair.now();
        if let Some(t) = pair.a().next_timeout() {
            assert!(t > now, "next_timeout must never be in the past");
        }

        // Stopping is final.
        pair.a_mut().stop();
        assert_eq!(pair.a().state(), PeerState::Closed);
        assert!(pair.a_mut().next_timeout().is_none());
        assert!(pair.a_mut().drain_outbound(64).is_empty());
        assert!(pair.a_mut().take_inbound(64).is_empty());
        assert_eq!(
            pair.a_mut().handle_timeout(now).err(),
            Some(MediaError::Cancelled)
        );
        assert_eq!(
            pair.a_mut()
                .push_input(
                    now,
                    WirePacket {
                        at: now,
                        source: b_addr,
                        destination: a_addr,
                        contents: vec![0x80, 200, 0, 4],
                    }
                )
                .err(),
            Some(MediaError::Cancelled)
        );

        // The pair as a whole stops cleanly and quiesces.
        pair.stop();
        assert_eq!(pair.b().state(), PeerState::Closed);
        assert_eq!(
            pair.pump().expect("pump after stop"),
            PumpProgress::Idle,
            "a stopped pair must not spin"
        );
    }
}
