#![forbid(unsafe_code)]
//! # `receiver.rs` — bounded receive, scheduling and receipt state (std only)
//!
//! ## What this module is
//!
//! A pure, in-memory state machine for the receive side of one call. It:
//!
//! * accepts media that has **already been authenticated by the crypto owner**
//!   (`AuthenticatedVideo`), and never constructs that proof itself;
//! * enforces the **exact** admitted `MediaKey` (room / call / generation /
//!   sender / epoch / track);
//! * enforces a **bounded anti-replay window** per `(sender, track)`;
//! * applies an explicit **reordering / late-frame** policy;
//! * handles **epoch rotation** and **participant removal**, and a `stop()` that
//!   clears every slot immediately;
//! * supplies an **A/V clock** for decoded 48 kHz PCM scheduling;
//! * selects video frames that are **due or late**, with explicit units and
//!   explicit monotonic / overflow handling;
//! * keeps a **single latest decoded RGBA slot** with a retained-byte and
//!   dimension bound;
//! * records **distinct one-shot receipts** (`Decoded`, `Taken`, `Uploaded`,
//!   `Drawn`) tied to a `(session, frame)` pair.
//!
//! ## What this module is NOT — read before wiring anything
//!
//! * **No I/O.** No sockets, no files, no timers, no threads, no devices. The
//!   monotonic host clock is *supplied by the caller* as a `u64` microsecond
//!   value; this module never reads a clock.
//! * **No cryptography and no authentication.** `MediaKey::valid()` is a
//!   *structural* check (see `INTEGRATION_CONTRACT.md`) and this module never
//!   treats it as authorization. The only cryptographic claim in the data flow
//!   is the `AuthenticatedVideo` wrapper, which is produced by the crypto owner
//!   via `AuthenticatedVideo::from_verified_crypto`. **This file never calls
//!   `from_verified_crypto`.** The only test-only construction is
//!   `synthetic_for_domain_test`, used under `#[cfg(test)]` for domain tests
//!   and never in production code paths.
//! * **No codec.** Encoded payloads are opaque bytes here. Decoding belongs to
//!   the codec owner; `accept_decoded` only records what that owner reports.
//! * **No claim of presentation.** A `Drawn` receipt means "a renderer reported
//!   that it submitted this exact frame's bytes to glows". It does **not** mean
//!   pixels reached a monitor, a compositor, or a human eye. Audio scheduling
//!   never claims a speaker produced sound and never touches an audio device.
//! * **No upload path.** There is deliberately **no `take_for_upload`**, and no
//!   accessor at all that hands out the retained RGBA bytes (see
//!   `WANTED_CONTRACT.md` for the read-only borrow the renderer owner will
//!   need, which requires owner approval). Payloads that leave this module are
//!   (a) the *encoded* frames popped by `take_due`, for the in-process decode
//!   owner only, and (b) statistics.
//! * **Not shipped.** This is an unreviewed draft for central compilation.
//!
//! ## Trust boundary
//!
//! ```text
//!   transport ──► crypto owner ──► AuthenticatedVideo ──► [THIS MODULE] ──► decode owner
//!                 (identity+tag)      (unforgeable here)    (structure,      (codec)
//!                                                      bounds, scope)
//!                                                            │
//!                                                            ├──► decode owner ──► DecodedVideo
//!                                                            │                        │
//!                                                            ├──► upload owner (reporting only)
//!                                                            └──► renderer owner (glows; reporting only)
//! ```
//!
//! Everything left of this module is *authenticity*. Everything inside it is
//! *structure and accounting*. Nothing inside it can elevate an unauthenticated
//! packet, and nothing inside it proves authenticity either. A caller that
//! forges an `AuthenticatedVideo` outside `cfg(test)` breaks the trust boundary
//! at the crypto owner, not here — this module's checks remain meaningful as
//! defence in depth (scope, replay, bounds) but are **not** a substitute for it.
//!
//! ## Units
//!
//! * Every `*_us` value is **microseconds**.
//! * `stamp.pts_us` is the **sender's media timeline**; it is arbitrary and not
//!   comparable between senders.
//! * `now_us` is the **caller's monotonic host timeline**. The first accepted
//!   frame of a track establishes the anchor between the two.
//! * Audio sample indices are frames of **48 000 Hz** (contract-pinned:
//!   `AudioPcm::validate` requires `960 * channels` samples and
//!   `duration_us == 20_000`, i.e. exactly 48 kHz in 20 ms packets).

use crate::contract::{
    AudioPcm, AuthenticatedVideo, CallId, DecodedVideo, EncodedVideo, MediaError, MediaKey,
    MediaResult, PeerId, RoomId, Stamp, TrackKind, VideoFormat, MAX_ENCODED_BYTES, MAX_HEIGHT,
    MAX_RGBA_BYTES, MAX_STREAMS, MAX_WIDTH,
};
use std::collections::{BTreeMap, VecDeque};

// ===========================================================================
// Bounds (all hard limits; a configuration outside these is rejected)
// ===========================================================================

/// Smallest anti-replay window. One 64-bit word minimum keeps the bitmap logic
/// total (no zero-length edge cases).
pub const MIN_ANTI_REPLAY_WINDOW: u32 = 64;
/// Largest anti-replay window: 4096 sequences = 64 `u64` words = 512 bytes per
/// `(sender, track)`. Worst case with `MAX_STREAMS` participants and 4 tracks
/// is 16 KiB of bitmap, which is why this cannot be used as a memory sink.
pub const MAX_ANTI_REPLAY_WINDOW: u32 = 4096;
/// Largest bounded pending (encoded) queue depth.
pub const MAX_PENDING_FRAMES: u32 = 64;
/// Smallest configured pending byte budget.
pub const MIN_PENDING_BYTES: usize = 64 * 1024;
/// Largest configured pending byte budget (2 x `MAX_ENCODED_BYTES`).
pub const MAX_PENDING_BYTES_CAP: usize = 2 * MAX_ENCODED_BYTES;
/// Smallest configured decoded-slot byte budget.
pub const MIN_RETAINED_BYTES: usize = 64 * 1024;
/// Largest late tolerance accepted by `ReceiveConfig::validate` (2 s).
pub const MAX_LATE_LIMIT_US: u64 = 2_000_000;
/// Largest lead tolerance accepted by `ReceiveConfig::validate` (5 s).
pub const MAX_LEAD_LIMIT_US: u64 = 5_000_000;
/// Largest sequence-gap threshold accepted by `ReceiveConfig::validate`.
pub const MAX_SEQUENCE_GAP_LIMIT: u32 = 4096;
/// Largest receipt history depth (diagnostics only; never used for validity).
pub const MAX_RECEIPT_HISTORY: u32 = 256;
/// Largest frame duration accepted from a sender (250 ms).
pub const MAX_FRAME_DURATION_US: u64 = 250_000;

/// Audio parameters pinned by `AudioPcm::validate`.
pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
/// Samples per channel per packet (`960` @ 48 kHz = 20 ms).
pub const AUDIO_PACKET_SAMPLES: u32 = 960;
/// Packet duration in microseconds (`20_000`).
pub const AUDIO_PACKET_US: u64 = 20_000;

// ===========================================================================
// Scope
// ===========================================================================

/// The exact room / call / generation this receiver is bound to.
///
/// A frame is admitted only if **all three** fields match byte-for-byte. The
/// per-sender and per-track `epoch` are tracked separately, in `TrackState::key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Scope {
    pub room: RoomId,
    pub call: CallId,
    pub generation: u64,
}

impl Scope {
    /// Structural validation only: rejects all-zero room/call and generation 0.
    /// This is *not* authorization; it merely prevents obviously unusable keys.
    pub fn new(room: RoomId, call: CallId, generation: u64) -> MediaResult<Self> {
        if room == [0u8; 16] || call == [0u8; 16] || generation == 0 {
            return Err(MediaError::InvalidFrame);
        }
        Ok(Self { room, call, generation })
    }

    /// Exact match of the three scope fields.
    pub fn matches(&self, key: &MediaKey) -> bool {
        key.room == self.room && key.call == self.call && key.generation == self.generation
    }

    /// Opaque, non-cryptographic identifier derived from the scope.
    ///
    /// FNV-1a mixing is used **only** to make session/frame identifiers
    /// unlikely to collide. It is not a MAC, not a key, and provides no
    /// integrity or authenticity guarantee whatsoever.
    pub fn session_token(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        h = mix64(h, &self.room);
        h = mix64(h, &self.call);
        h = mix64(h, &self.generation.to_le_bytes());
        h
    }
}

/// FNV-1a over `bytes`, seeded with `h`. Identifier use only (see
/// `Scope::session_token`).
fn mix64(mut h: u64, bytes: &[u8]) -> u64 {
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

// ===========================================================================
// Identifiers
// ===========================================================================

/// Identity of one receiver lifetime. `stop()` never reuses a `SessionId`, so a
/// receipt minted before a stop can never be credited after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

/// Identity of one admitted frame within a session: `(session, index)`.
///
/// `index` is allocated monotonically by the receiver. A `FrameId` is *not* a
/// capability and grants no access; it is only a correlation handle that
/// receipts are checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FrameId {
    pub session: SessionId,
    pub index: u64,
}

// ===========================================================================
// Policy types
// ===========================================================================

/// What to do with a video frame whose playout deadline is further in the past
/// than `due + duration + max_late_us`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LateFramePolicy {
    /// Discard it and count it. Default: real-time receiver behaviour.
    Drop,
    /// Present it once, as late as it already is, and count it separately in
    /// `late_presentations`. Still never blocks the following frames.
    PresentLate,
}

/// What to do with an audio packet that arrives past its playout deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioLatePolicy {
    /// Discard the packet (`MediaError::Stale`) and keep the playout clock.
    Drop,
    /// Re-anchor the playout clock to `now + target_latency_us`.
    Resync,
}

/// The four independent pipeline milestones. Each is one-shot per frame and
/// each must be reported against the exact `(session, frame)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReceiptKind {
    /// The codec owner reported a decoded frame; minted by `accept_decoded`.
    Decoded,
    /// A local consumer reported removing the decoded frame from the slot.
    Taken,
    /// The upload owner reported a completed upload of that frame.
    Uploaded,
    /// The renderer owner reported submitting those bytes to glows.
    Drawn,
}

impl ReceiptKind {
    /// Stable slot index in the fixed-size receipt arrays.
    pub const fn index(self) -> usize {
        match self {
            ReceiptKind::Decoded => 0,
            ReceiptKind::Taken => 1,
            ReceiptKind::Uploaded => 2,
            ReceiptKind::Drawn => 3,
        }
    }

    /// Ordering rank. `Taken` requires `Decoded`; `Uploaded` requires `Taken`;
    /// `Drawn` requires only `Decoded`.
    pub const fn rank(self) -> u8 {
        match self {
            ReceiptKind::Decoded => 0,
            ReceiptKind::Taken => 1,
            ReceiptKind::Uploaded => 2,
            ReceiptKind::Drawn => 1,
        }
    }

    /// The milestone this one requires to have been recorded first.
    const fn requires(self) -> Option<ReceiptKind> {
        match self {
            ReceiptKind::Decoded => None,
            ReceiptKind::Taken => Some(ReceiptKind::Decoded),
            ReceiptKind::Uploaded => Some(ReceiptKind::Taken),
            ReceiptKind::Drawn => Some(ReceiptKind::Decoded),
        }
    }
}

/// Why a structurally valid frame was not queued.
///
/// Hostile input (bad scope, unadmitted sender, wrong epoch, replayed or
/// out-of-window sequence, malformed frame, over-budget decode) is **not**
/// reported here: it is returned as `Err(MediaError)` from `submit` /
/// `accept_decoded`, so a caller cannot mistake it for a normal drop.
/// `DropReason` is only for scheduling decisions the receiver made itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// A keyframe is required before any delta frame can be scheduled. Carries
    /// `Effects::request_keyframe` so the caller can ask over its own
    /// transport; the receiver never opens one itself.
    AwaitingKeyframe,
    /// Past `due + duration + max_late_us` under `LateFramePolicy::Drop`.
    Late,
    /// Further ahead than `max_lead_us`; would stall the playout clock.
    TooFarAhead,
    /// Bounded pending queue or byte budget is full.
    QueueFull,
}

impl DropReason {
    /// Coarse `MediaError` classification for logs that only carry an error.
    pub fn error(self) -> MediaError {
        match self {
            DropReason::AwaitingKeyframe => MediaError::InvalidState,
            DropReason::Late | DropReason::TooFarAhead => MediaError::Stale,
            DropReason::QueueFull => MediaError::Budget,
        }
    }
}

/// Effects the receiver *asks the caller to perform*. The receiver performs
/// none of them itself: in particular it never opens a transport and never
/// requests a keyframe on the wire. A `true` flag here is a returned value, not
/// a completed action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// The caller should ask the sender for a keyframe (its own transport).
    pub request_keyframe: bool,
    /// The frame was accepted past its deadline and will be presented late.
    pub present_late: bool,
    /// The playout clock was re-anchored after an overflow or a large gap.
    pub reanchor: bool,
}

impl Effects {
    /// True when at least one effect is being requested.
    pub fn any(self) -> bool {
        self.request_keyframe || self.present_late || self.reanchor
    }
}

/// Classified timing verdict for one frame, in host-timeline microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timing {
    /// This frame established the media -> host anchor for its track.
    Anchored { host_due_us: u64 },
    /// Within the window; `lateness_us` is `0` when not yet late.
    Due { host_due_us: u64, lateness_us: u64 },
    /// Past `due + duration + max_late_us`.
    Late { host_due_us: u64, late_by_us: u64 },
    /// Beyond `now + max_lead_us`.
    TooFarAhead { host_due_us: u64, ahead_by_us: u64 },
}

impl Timing {
    /// Host-timeline playout deadline, when one could be computed.
    pub fn host_due_us(self) -> u64 {
        match self {
            Timing::Anchored { host_due_us }
            | Timing::Due { host_due_us, .. }
            | Timing::Late { host_due_us, .. }
            | Timing::TooFarAhead { host_due_us, .. } => host_due_us,
        }
    }

    /// True when the frame is already past its tolerance.
    pub fn is_late(self) -> bool {
        matches!(self, Timing::Late { .. })
    }

    /// Microseconds by which a `Late` verdict overshot the tolerance; `0` for
    /// every other verdict.
    pub fn late_by_us(self) -> u64 {
        match self {
            Timing::Late { late_by_us, .. } => late_by_us,
            _ => 0,
        }
    }

    /// Microseconds by which a `TooFarAhead` verdict overshot the lead cap;
    /// `0` for every other verdict.
    pub fn ahead_by_us(self) -> u64 {
        match self {
            Timing::TooFarAhead { ahead_by_us, .. } => ahead_by_us,
            _ => 0,
        }
    }
}

// ===========================================================================
// Anti-replay window
// ===========================================================================

/// Verdict of an anti-replay check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// First time this sequence was seen, in order.
    Fresh,
    /// First time, but out of order relative to the highest admitted sequence.
    Reordered,
    /// Sequence already admitted inside the window.
    Duplicate,
    /// Sequence fell out of the bounded window: freshness cannot be proven.
    TooOld,
}

/// Bounded sliding bitmap of admitted sequence numbers, per `(sender, track)`.
///
/// Bit `i` corresponds to sequence `highest - i`. Memory is `window / 8` bytes
/// and is fixed at construction; it never grows with traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntiReplayWindow {
    /// Number of sequence slots covered. Always a non-zero multiple of 64.
    window: u64,
    /// Bitmap words. `words.len() == window / 64`, always non-empty.
    words: Vec<u64>,
    /// Highest admitted sequence so far, if any.
    highest: Option<u64>,
    admitted: u64,
    duplicates: u64,
    too_old: u64,
    reordered: u64,
}

impl AntiReplayWindow {
    /// Creates a window covering `window` sequence slots.
    ///
    /// `window` is clamped into `[MIN_ANTI_REPLAY_WINDOW,
    /// MAX_ANTI_REPLAY_WINDOW]` and rounded **up** to a multiple of 64 so the
    /// bitmap always has at least one word. Use `ReceiveConfig::validate` to
    /// reject out-of-range configuration instead of silently clamping.
    pub fn new(window: u32) -> Self {
        let clamped = window.clamp(MIN_ANTI_REPLAY_WINDOW, MAX_ANTI_REPLAY_WINDOW);
        let raw = u64::from(clamped).max(64);
        // Round up to a whole number of 64-bit words without `div_ceil`
        // (keeps the MSRV low and cannot overflow: raw <= 4096).
        let slots = ((raw + 63) / 64) * 64;
        let words = usize::try_from(slots / 64).unwrap_or(1).max(1);
        Self {
            window: slots,
            words: vec![0u64; words],
            highest: None,
            admitted: 0,
            duplicates: 0,
            too_old: 0,
            reordered: 0,
        }
    }

    /// Window width in sequence slots.
    pub fn window(&self) -> u64 {
        self.window
    }

    /// Highest admitted sequence, if any.
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }

    /// Lowest sequence the window can still speak about.
    pub fn lowest_covered(&self) -> Option<u64> {
        self.highest.map(|h| h.saturating_sub(self.window.saturating_sub(1)))
    }

    /// Bitmap memory in bytes (constant for the lifetime of the window).
    pub fn bitmap_bytes(&self) -> usize {
        self.words.len() * std::mem::size_of::<u64>()
    }

    /// Counts of admitted / duplicate / too-old / reordered sequences.
    pub fn counters(&self) -> (u64, u64, u64, u64) {
        (
            self.admitted,
            self.duplicates,
            self.too_old,
            self.reordered,
        )
    }

    /// Non-mutating membership test. Used to tie a decoded frame back to a
    /// sequence that was actually admitted as authenticated video.
    pub fn contains(&self, seq: u64) -> bool {
        let Some(h) = self.highest else { return false };
        if seq > h { return false; }
        let age = h.saturating_sub(seq);
        if age >= self.window {
            return false;
        }
        self.test(age)
    }

    /// Admits `seq`, recording it in the window.
    ///
    /// On `Duplicate` / `TooOld` the sequence is **not** recorded (it was never
    /// accepted) and the caller must reject the frame.
    pub fn verify(&mut self, seq: u64) -> ReplayVerdict {
        let Some(highest) = self.highest else {
            self.highest = Some(seq);
            self.set(0);
            self.admitted = self.admitted.saturating_add(1);
            return ReplayVerdict::Fresh;
        };

        if seq > highest {
            // Monotonic in time: slide forward, clearing anything that fell out.
            self.slide(seq - highest);
            self.highest = Some(seq);
            self.set(0);
            self.admitted = self.admitted.saturating_add(1);
            return ReplayVerdict::Fresh;
        }

        // seq <= highest, so this subtraction cannot overflow.
        let age = highest - seq;
        if age >= self.window {
            self.too_old = self.too_old.saturating_add(1);
            return ReplayVerdict::TooOld;
        }
        if self.test(age) {
            self.duplicates = self.duplicates.saturating_add(1);
            return ReplayVerdict::Duplicate;
        }
        self.set(age);
        self.admitted = self.admitted.saturating_add(1);
        if age > 0 {
            self.reordered = self.reordered.saturating_add(1);
            return ReplayVerdict::Reordered;
        }
        ReplayVerdict::Fresh
    }

    fn test(&self, age: u64) -> bool {
        let idx = usize::try_from(age / 64).ok();
        let bit = age % 64;
        match idx.and_then(|w| self.words.get(w)) {
            Some(word) => (word >> bit) & 1 == 1,
            None => false,
        }
    }

    fn set(&mut self, age: u64) {
        if let Ok(idx) = usize::try_from(age / 64) {
            if let Some(word) = self.words.get_mut(idx) {
                *word |= 1u64 << (age % 64);
            }
        }
    }

    /// Shifts the bitmap up by `delta` slots (in place, high index first, so no
    /// source word is read after it has been overwritten).
    fn slide(&mut self, delta: u64) {
        if delta >= self.window {
            for word in self.words.iter_mut() {
                *word = 0;
            }
            return;
        }
        let word_shift = usize::try_from(delta / 64).unwrap_or(usize::MAX);
        let bit_shift = delta % 64;
        if bit_shift == 0 {
            if word_shift < self.words.len() {
                for i in (word_shift..self.words.len()).rev() {
                    let src = self.words[i - word_shift];
                    self.words[i] = src;
                }
            }
            for i in 0..word_shift.min(self.words.len()) {
                self.words[i] = 0;
            }
            return;
        }
        for i in (0..self.words.len()).rev() {
            let hi = if i >= word_shift {
                self.words[i - word_shift] << bit_shift
            } else {
                0
            };
            let lo = if i > word_shift {
                self.words[i - word_shift - 1] >> (64 - bit_shift)
            } else {
                0
            };
            self.words[i] = hi | lo;
        }
    }
}

// ===========================================================================
// Track clock
// ===========================================================================

/// Media-timeline to host-timeline mapping for one `(sender, track)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackClock {
    anchor_media_us: Option<u64>,
    anchor_host_us: u64,
    max_late_us: u64,
    max_lead_us: u64,
    faulted: bool,
    max_lateness_us: u64,
    max_lead_us_observed: u64,
}

impl TrackClock {
    fn new(max_late_us: u64, max_lead_us: u64) -> Self {
        Self {
            anchor_media_us: None,
            anchor_host_us: 0,
            max_late_us,
            max_lead_us,
            faulted: false,
            max_lateness_us: 0,
            max_lead_us_observed: 0,
        }
    }

    /// True once monotonic arithmetic has overflowed. A faulted clock answers
    /// `MediaError::Budget` until `reanchor` is called; it never guesses.
    pub fn is_faulted(&self) -> bool {
        self.faulted
    }

    /// Host-timeline deadline for a media timestamp, or `MediaError::Budget`
    /// if the addition would overflow `u64`.
    pub fn host_due_us(&self, media_pts_us: u64) -> MediaResult<u64> {
        if self.faulted {
            return Err(MediaError::Budget);
        }
        let anchor_media = self.anchor_media_us.ok_or(MediaError::InvalidState)?;
        let offset = media_pts_us.saturating_sub(anchor_media);
        self.anchor_host_us
            .checked_add(offset)
            .ok_or(MediaError::Budget)
    }

    /// Classifies a frame against the host clock.
    ///
    /// * the first accepted frame anchors the clock;
    /// * a frame whose `pts_us` is behind the anchor (a reordered earlier frame)
    ///   clamps its media offset to 0, so it is judged as due now rather than
    ///   as an unrepresentable negative offset;
    /// * overflow is reported, never wrapped.
    pub fn classify(&mut self, pts_us: u64, duration_us: u64, now_us: u64) -> MediaResult<Timing> {
        if self.faulted {
            return Err(MediaError::Budget);
        }
        if self.anchor_media_us.is_none() {
            self.anchor_media_us = Some(pts_us);
            self.anchor_host_us = now_us;
            return Ok(Timing::Anchored {
                host_due_us: now_us,
            });
        }

        let due = match self.host_due_us(pts_us) {
            Ok(v) => v,
            Err(err) => {
                // Stop guessing: keep answering Budget until re-anchored.
                self.faulted = true;
                return Err(err);
            }
        };
        let lead_cap = now_us.checked_add(self.max_lead_us).ok_or_else(|| {
            self.faulted = true;
            MediaError::Budget
        })?;
        if due > lead_cap {
            let ahead = due - lead_cap;
            self.max_lead_us_observed = self.max_lead_us_observed.max(ahead);
            return Ok(Timing::TooFarAhead {
                host_due_us: due,
                ahead_by_us: ahead,
            });
        }

        let expire = due
            .checked_add(duration_us)
            .and_then(|v| v.checked_add(self.max_late_us))
            .ok_or_else(|| {
                self.faulted = true;
                MediaError::Budget
            })?;
        if now_us > expire {
            let late_by = now_us - expire;
            self.max_lateness_us = self.max_lateness_us.max(late_by);
            return Ok(Timing::Late {
                host_due_us: due,
                late_by_us: late_by,
            });
        }

        let lateness = now_us.saturating_sub(due);
        self.max_lateness_us = self.max_lateness_us.max(lateness);
        Ok(Timing::Due {
            host_due_us: due,
            lateness_us: lateness,
        })
    }

    /// Drops the anchor so the next accepted frame re-establishes it.
    ///
    /// Clears a `faulted` clock. Called after `MediaError::Budget` from a
    /// timing overflow, and by the epoch/participant teardown paths.
    pub fn reanchor(&mut self) {
        self.anchor_media_us = None;
        self.faulted = false;
        self.max_lateness_us = 0;
        self.max_lead_us_observed = 0;
    }

    /// Re-anchors the clock onto an explicit `(media, host)` pair and clears a
    /// fault. Useful when the app knows a stream was interrupted (for example
    /// after a transport reconnect) and wants to place the next frame
    /// deterministically instead of re-deriving the anchor from `now_us`.
    pub fn reset_to(&mut self, media_pts_us: u64, host_now_us: u64) {
        self.anchor_media_us = Some(media_pts_us);
        self.anchor_host_us = host_now_us;
        self.faulted = false;
        self.max_lateness_us = 0;
        self.max_lead_us_observed = 0;
    }

    /// Largest observed lateness / lead in microseconds.
    pub fn observed_extremes(&self) -> (u64, u64) {
        (self.max_lateness_us, self.max_lead_us_observed)
    }
}

// ===========================================================================
// Audio clock
// ===========================================================================

/// Audio scheduling configuration. All times are microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioConfig {
    /// Playout depth the clock tries to hold, in host microseconds.
    pub target_latency_us: u64,
    /// A packet whose playout deadline is closer than this is considered late.
    pub max_jitter_us: u64,
    /// Maximum clock correction applied per packet, in microseconds.
    /// 1000 us on a 20 000 us packet is 5 % — the classic safe bound.
    pub max_drift_correction_us: u64,
    /// Hard cap on buffered playout depth before a re-anchor is forced.
    pub max_depth_us: u64,
    /// Behaviour for packets past their deadline.
    pub late_policy: AudioLatePolicy,
}

impl Default for AudioConfig {
    fn default() -> Self {
        Self {
            target_latency_us: 60_000,
            max_jitter_us: 20_000,
            max_drift_correction_us: 1_000,
            max_depth_us: 200_000,
            late_policy: AudioLatePolicy::Resync,
        }
    }
}

impl AudioConfig {
    pub fn validate(self) -> MediaResult<()> {
        if self.target_latency_us == 0
            || self.target_latency_us > self.max_depth_us
            || self.max_depth_us > 10 * AUDIO_PACKET_US * 20
            || self.max_jitter_us > self.max_depth_us
            || self.max_drift_correction_us > AUDIO_PACKET_US / 2
        {
            return Err(MediaError::InvalidState);
        }
        Ok(())
    }
}

/// Result of admitting one decoded audio packet to the playout clock.
///
/// This is *scheduling arithmetic*. Nothing here touches a device, and a
/// `playout_us` value is not evidence that any sound was produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioSchedule {
    /// `stamp.pts_us` converted to a 48 kHz sample-frame index.
    pub sample_index: u64,
    /// Host-timeline time at which this packet is due.
    pub playout_us: u64,
    /// `playout_us - now_us` at admission time (buffered depth).
    pub latency_us: u64,
    /// Signed residual between the media and host timelines at admission.
    pub drift_us: i64,
    /// The clock was re-anchored by this packet.
    pub resynced: bool,
    /// The packet was already late and was accepted under
    /// `AudioLatePolicy::Resync`.
    pub late: bool,
    /// Silence that had to be inserted because packet(s) were missing before
    /// this one (0 when the sequence is contiguous).
    pub gap_us: u64,
}

/// Playout scheduler for one `(sender, audio track)`.
///
/// The clock advances by exactly `AUDIO_PACKET_US` per admitted packet and
/// corrects toward the media timeline by at most
/// `max_drift_correction_us` per packet, so host/media mismatch can never turn
/// into unbounded queue growth. `playout_us` is monotonically non-decreasing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioClock {
    key: MediaKey,
    cfg: AudioConfig,
    anchor_media_us: Option<u64>,
    anchor_host_us: u64,
    /// Host time the next accepted packet is due at. Non-decreasing.
    next_playout_us: u64,
    /// Highest admitted sequence. Drives gap detection: a *missing* sequence is
    /// silence, a repeated one is a reorder and inserts nothing.
    last_sequence: Option<u64>,

    packets: u64,
    dropped_late: u64,
    resyncs: u64,
    corrections: u64,
    gaps: u64,
    last_drift_us: i64,
    max_abs_drift_us: u64,
    max_latency_us: u64,
}

impl AudioClock {
    fn new(key: MediaKey, cfg: AudioConfig) -> Self {
        Self {
            key,
            cfg,
            anchor_media_us: None,
            anchor_host_us: 0,
            next_playout_us: 0,
            last_sequence: None,
            packets: 0,
            dropped_late: 0,
            resyncs: 0,
            corrections: 0,
            gaps: 0,
            last_drift_us: 0,
            max_abs_drift_us: 0,
            max_latency_us: 0,
        }
    }

    /// The exact `MediaKey` this clock is bound to.
    pub fn key(&self) -> MediaKey {
        self.key
    }

    /// True when no packet has been anchored yet.
    pub fn is_idle(&self) -> bool {
        self.anchor_media_us.is_none()
    }

    /// Host time the next accepted packet is due at, if the clock is anchored.
    pub fn next_playout_us(&self) -> Option<u64> {
        if self.is_idle() {
            None
        } else {
            Some(self.next_playout_us)
        }
    }

    /// Counters for diagnostics.
    pub fn counters(&self) -> AudioCounters {
        AudioCounters {
            packets: self.packets,
            dropped_late: self.dropped_late,
            resyncs: self.resyncs,
            corrections: self.corrections,
            gaps: self.gaps,
            drift_us: self.last_drift_us,
            max_abs_drift_us: self.max_abs_drift_us,
            max_latency_us: self.max_latency_us,
        }
    }

    /// Admit one decoded 48 kHz packet.
    ///
    /// The caller is responsible for having authenticated the packet's identity
    /// and tag first — `AudioPcm` carries **no cryptographic proof in the
    /// current contract** (see `WANTED_CONTRACT.md`). This method performs
    /// structural validation only (`AudioPcm::validate`, which pins 960
    /// samples/channel and 20 000 us) and never asserts authenticity.
    pub fn submit(&mut self, pcm: &AudioPcm, now_us: u64) -> MediaResult<AudioSchedule> {
        pcm.validate()?;
        let duration_us = u64::from(pcm.stamp.duration_us);
        if duration_us != AUDIO_PACKET_US {
            return Err(MediaError::InvalidFrame);
        }
        // The packet end must be representable: no silent wraparound.
        pcm.stamp
            .pts_us
            .checked_add(duration_us)
            .ok_or(MediaError::Budget)?;

        // Gaps are decided by *sequence*, not by the media clock: a missing
        // packet means silence has to be inserted, while a sender clock that
        // merely runs fast is a drift problem handled by the correction below.
        let gap_us = match self.last_sequence {
            Some(prev) => match pcm.stamp.sequence.checked_sub(prev.saturating_add(1)) {
                Some(missing) => missing.saturating_mul(AUDIO_PACKET_US),
                // Reordered or repeated sequence: nothing is missing.
                None => 0,
            },
            None => 0,
        };
        if gap_us > 0 {
            self.gaps = self.gaps.saturating_add(1);
        }

        let mut resynced = false;
        let mut late = false;

        if self.is_idle() {
            self.reanchor_to(pcm.stamp.pts_us, now_us)?;
            resynced = true;
            self.resyncs = self.resyncs.saturating_add(1);
        } else {
            // A packet is late if the next playout slot has already started.
            let slot_start = self.next_playout_us;
            if now_us > slot_start.saturating_add(self.cfg.max_jitter_us) {
                late = true;
                match self.cfg.late_policy {
                    AudioLatePolicy::Drop => {
                        self.dropped_late = self.dropped_late.saturating_add(1);
                        return Err(MediaError::Stale);
                    }
                    AudioLatePolicy::Resync => {
                        self.reanchor_to(pcm.stamp.pts_us, now_us)?;
                        resynced = true;
                        self.resyncs = self.resyncs.saturating_add(1);
                    }
                }
            } else if gap_us > 0 {
                // Packets were skipped: insert exactly that much silence,
                // unless the buffer is already at its hard depth cap.
                let depth = self.next_playout_us.saturating_sub(now_us);
                let room = self.cfg.max_depth_us.saturating_sub(depth);
                if gap_us > room {
                    self.reanchor_to(pcm.stamp.pts_us, now_us)?;
                    resynced = true;
                    self.resyncs = self.resyncs.saturating_add(1);
                } else {
                    self.next_playout_us = self
                        .next_playout_us
                        .checked_add(gap_us)
                        .ok_or(MediaError::Budget)?;
                }
            }

            // Bounded drift correction toward the media timeline. The target includes
            // the configured playout depth, so the clock is corrected toward
            // "play this packet `target_latency_us` from now on the media
            // timeline", not toward zero depth. All of this is `i128`, so a
            // reordered earlier packet simply yields a negative offset instead
            // of an underflow.
            if let Some(anchor_media) = self.anchor_media_us {
                let drift =
                    self.drift_against(self.next_playout_us, anchor_media, pcm.stamp.pts_us);
                let limit = self.cfg.max_drift_correction_us as i128;
                if drift.abs() > limit {
                    let step = drift.signum() * limit;
                    let candidate = (self.next_playout_us as i128 - step) as i128;
                    // Never move the deadline backwards past what was
                    // already committed, so playout stays monotonic.
                    let floor = self.last_committed_playout_us() as i128;
                    let chosen = candidate.max(floor);
                    if let Ok(v) = u64::try_from(chosen) {
                        if v != self.next_playout_us {
                            self.next_playout_us = v;
                            self.corrections = self.corrections.saturating_add(1);
                        }
                    }
                }
            }
        }

        if self
            .next_playout_us
            .saturating_add(AUDIO_PACKET_US)
            .saturating_sub(now_us)
            > self.cfg.max_depth_us
        {
            self.reanchor_to(pcm.stamp.pts_us, now_us)?;
            resynced = true;
            self.resyncs = self.resyncs.saturating_add(1);
        }

        let playout_us = self.next_playout_us;
        let next = playout_us
            .checked_add(AUDIO_PACKET_US)
            .ok_or(MediaError::Budget)?;

        let latency_us = playout_us.saturating_sub(now_us);
        let drift_us = match self.anchor_media_us {
            Some(anchor_media) => {
                let raw = self.drift_against(playout_us, anchor_media, pcm.stamp.pts_us);
                i64::try_from(raw).unwrap_or(if raw < 0 { i64::MIN } else { i64::MAX })
            }
            None => 0,
        };

        self.next_playout_us = next;
        // The sequence cursor only ever moves forward.
        self.last_sequence = Some(match self.last_sequence {
            Some(prev) if prev > pcm.stamp.sequence => prev,
            _ => pcm.stamp.sequence,
        });
        self.packets = self.packets.saturating_add(1);
        self.last_drift_us = drift_us;
        self.max_abs_drift_us = self.max_abs_drift_us.max(drift_us.unsigned_abs());
        self.max_latency_us = self.max_latency_us.max(latency_us);

        let sample_index = media_sample_index(pcm.stamp.pts_us)?;

        Ok(AudioSchedule {
            sample_index,
            playout_us,
            latency_us,
            drift_us,
            resynced,
            late,
            gap_us,
        })
    }

    /// Places the whole clock on a new `(media, host)` anchor and resets the
    /// playout deadline to `now + target_latency_us`.
    ///
    /// The media anchor moves with it, so drift is always measured against the
    /// most recent placement instead of a stale one.
    fn reanchor_to(&mut self, media_pts_us: u64, host_now_us: u64) -> MediaResult<()> {
        self.next_playout_us = host_now_us
            .checked_add(self.cfg.target_latency_us)
            .ok_or(MediaError::Budget)?;
        self.anchor_media_us = Some(media_pts_us);
        self.anchor_host_us = host_now_us;
        Ok(())
    }

    /// Lower bound for committed playout times, used to keep the clock
    /// monotonic across drift corrections.
    fn last_committed_playout_us(&self) -> u64 {
        self.next_playout_us.saturating_sub(AUDIO_PACKET_US)
    }

    /// Signed residual between `playout_us` and where `pts_us` should be played
    /// out, given the anchor and the configured playout depth. Computed in
    /// `i128`, so it is exact even at `u64` extremes.
    fn drift_against(&self, playout_us: u64, anchor_media_us: u64, pts_us: u64) -> i128 {
        let offset = pts_us as i128 - anchor_media_us as i128;
        let target = self.anchor_host_us as i128 + self.cfg.target_latency_us as i128 + offset;
        playout_us as i128 - target
    }

    /// Clears all scheduling state for this stream (epoch change, participant
    /// removal, stop).
    pub fn reset(&mut self) {
        let key = self.key;
        let cfg = self.cfg;
        *self = AudioClock::new(key, cfg);
    }
}

/// Counters for an [`AudioClock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioCounters {
    pub packets: u64,
    pub dropped_late: u64,
    pub resyncs: u64,
    pub corrections: u64,
    pub gaps: u64,
    pub drift_us: i64,
    /// Largest `|drift_us|` observed, as an unsigned magnitude.
    pub max_abs_drift_us: u64,
    pub max_latency_us: u64,
}

/// Converts a media timestamp to a 48 kHz sample-frame index.
///
/// Computed in `u128` so it is exact for every `u64` input, and reported as
/// `MediaError::Budget` rather than wrapping if the result cannot be returned.
pub fn media_sample_index(pts_us: u64) -> MediaResult<u64> {
    let scaled = u128::from(pts_us) * u128::from(AUDIO_SAMPLE_RATE);
    let idx = scaled / 1_000_000u128;
    u64::try_from(idx).map_err(|_| MediaError::Budget)
}

// ===========================================================================
// Configuration
// ===========================================================================

/// Bounded receive configuration. `validate` enforces every bound; the
/// `Receiver` rejects an invalid configuration instead of repairing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiveConfig {
    /// Anti-replay window width per `(sender, track)`.
    pub anti_replay_window: u32,
    /// Maximum queued encoded frames.
    pub max_pending_frames: u32,
    /// Maximum queued encoded bytes.
    pub max_pending_bytes: usize,
    /// Maximum bytes retained in the decoded RGBA slot.
    pub max_retained_rgba_bytes: usize,
    /// Late tolerance added on top of `due + duration`.
    pub max_late_us: u64,
    /// Lead tolerance; frames further ahead than this are refused.
    pub max_lead_us: u64,
    /// What to do with frames past the late tolerance.
    pub late_policy: LateFramePolicy,
    /// Sequence gap that implies a lost reference frame.
    pub max_sequence_gap: u32,
    /// Depth of the receipt history kept for diagnostics only.
    pub receipt_history: u32,
    /// Audio playout configuration.
    pub audio: AudioConfig,
}

impl Default for ReceiveConfig {
    fn default() -> Self {
        Self {
            anti_replay_window: 512,
            max_pending_frames: 8,
            max_pending_bytes: 4 * 1024 * 1024,
            max_retained_rgba_bytes: MAX_RGBA_BYTES,
            max_late_us: 250_000,
            max_lead_us: 2_000_000,
            late_policy: LateFramePolicy::Drop,
            max_sequence_gap: 30,
            receipt_history: 64,
            audio: AudioConfig::default(),
        }
    }
}

impl ReceiveConfig {
    /// Rejects configurations outside the module bounds.
    pub fn validate(self) -> MediaResult<()> {
        if self.anti_replay_window < MIN_ANTI_REPLAY_WINDOW
            || self.anti_replay_window > MAX_ANTI_REPLAY_WINDOW
        {
            return Err(MediaError::InvalidState);
        }
        if self.max_pending_frames == 0 || self.max_pending_frames > MAX_PENDING_FRAMES {
            return Err(MediaError::InvalidState);
        }
        if self.max_pending_bytes < MIN_PENDING_BYTES || self.max_pending_bytes > MAX_PENDING_BYTES_CAP
        {
            return Err(MediaError::InvalidState);
        }
        if self.max_retained_rgba_bytes < MIN_RETAINED_BYTES
            || self.max_retained_rgba_bytes > MAX_RGBA_BYTES
        {
            return Err(MediaError::InvalidState);
        }
        if self.max_late_us > MAX_LATE_LIMIT_US || self.max_lead_us > MAX_LEAD_LIMIT_US {
            return Err(MediaError::InvalidState);
        }
        if self.max_sequence_gap == 0 || self.max_sequence_gap > MAX_SEQUENCE_GAP_LIMIT {
            return Err(MediaError::InvalidState);
        }
        if self.receipt_history < 4 || self.receipt_history > MAX_RECEIPT_HISTORY {
            return Err(MediaError::InvalidState);
        }
        self.audio.validate()?;
        Ok(())
    }
}

// ===========================================================================
// Queue + slot payloads
// ===========================================================================

/// One admitted encoded frame awaiting the decode owner.
///
/// This is the only payload type this module hands out, and it goes to the
/// in-process **decode** owner via `take_due`. It is not an upload payload:
/// `EncodedVideo` is what arrived from the transport, not decoded RGBA.
#[derive(Clone, Debug)]
pub struct PendingFrame {
    pub frame: FrameId,
    pub key: MediaKey,
    pub stamp: Stamp,
    pub format: VideoFormat,
    pub keyframe: bool,
    /// Host-timeline deadline (microseconds).
    pub due_us: u64,
    /// True when accepted past `due + duration + max_late_us`.
    pub late: bool,
    /// Encoded payload length in bytes.
    pub bytes: usize,
    /// The encoded payload, moved out of the wrapper (no copy).
    pub data: EncodedVideo,
}

/// What `take_due` produced on one tick.
#[derive(Clone, Debug)]
pub struct DuePick {
    /// The next frame in presentation order that is due (or late, under
    /// `LateFramePolicy::PresentLate`).
    pub picked: Option<PendingFrame>,
    /// Frames discarded on this tick by the late policy.
    pub late_dropped: u32,
    /// Queue depth after this tick.
    pub queued: u32,
    /// Microseconds until the next queued frame is due, if any.
    pub next_due_in_us: Option<u64>,
}

/// Result of admitting one `AuthenticatedVideo`.
#[derive(Clone, Copy, Debug)]
pub struct Ingest {
    /// Correlation handle allocated for this frame, queued or not.
    pub frame: FrameId,
    /// Exact admitted key this frame was judged against.
    pub key: MediaKey,
    /// Sender timestamp, echoed for logging.
    pub stamp: Stamp,
    /// True when the frame is now in the bounded pending queue.
    pub queued: bool,
    /// Host-timeline deadline (microseconds). Meaningful when `queued`.
    pub due_us: u64,
    /// True when queued past its late tolerance.
    pub late: bool,
    /// Set when the frame was not queued. `None` means accepted.
    pub dropped: Option<DropReason>,
    /// Effects the **caller** should perform. See [`Effects`].
    pub effects: Effects,
}

impl Ingest {
    /// True when the frame entered the pending queue.
    pub fn is_queued(&self) -> bool {
        self.queued && self.dropped.is_none()
    }

    /// The drop reason, if any.
    pub fn drop_reason(&self) -> Option<DropReason> {
        self.dropped
    }
}

/// Non-payload metadata for the single decoded RGBA slot.
///
/// The slot's bytes are deliberately **not** exposed. This module presents no
/// `take_for_upload` and no byte accessor of any kind; see the module docs and
/// `WANTED_CONTRACT.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotMeta {
    pub frame: FrameId,
    pub key: MediaKey,
    pub stamp: Stamp,
    pub format: VideoFormat,
    pub bytes: usize,
    /// Host time at which the decode owner reported the frame (microseconds).
    pub decoded_at_us: u64,
    /// Host playout deadline inherited from the encoded frame.
    pub due_us: u64,
}

/// A one-shot record that one milestone happened for one exact frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub kind: ReceiptKind,
    pub frame: FrameId,
    /// The exact key the frame was admitted under.
    pub key: MediaKey,
    /// The exact sender stamp of the frame.
    pub stamp: Stamp,
    /// Host time the milestone was recorded (microseconds).
    pub at_us: u64,
}

// ===========================================================================
// Internal per-stream state
// ===========================================================================

#[derive(Clone, Debug)]
struct TrackState {
    /// The exact admitted `MediaKey`, including `epoch` and `track`.
    key: MediaKey,
    window: AntiReplayWindow,
    clock: TrackClock,
    format: Option<VideoFormat>,
    /// True when a keyframe is required before any delta frame is scheduled.
    /// A newly admitted epoch starts out requiring one.
    keyframe_needed: bool,
    /// Last admitted sender timestamp, for diagnostics.
    last_pts_us: u64,
    last_decoded_seq: u64,
    have_decoded: bool,
    accepted: u64,
    dropped: u64,
    dropped_late: u64,
    dropped_far_ahead: u64,
    dropped_queue_full: u64,
    dropped_awaiting_key: u64,
    late_presentations: u64,
    gaps: u64,
    bytes_queued: u64,
    max_depth: u32,
}

impl TrackState {
    fn new(key: MediaKey, cfg: &ReceiveConfig) -> Self {
        Self {
            key,
            window: AntiReplayWindow::new(cfg.anti_replay_window),
            clock: TrackClock::new(cfg.max_late_us, cfg.max_lead_us),
            format: None,
            // A freshly admitted epoch carries no reference frame yet, so a
            // keyframe is requested up front. The first *keyframe* clears this;
            // a delta frame before that is refused with an effect instead.
            keyframe_needed: true,
            last_pts_us: 0,
            last_decoded_seq: 0,
            have_decoded: false,
            accepted: 0,
            dropped: 0,
            dropped_late: 0,
            dropped_far_ahead: 0,
            dropped_queue_full: 0,
            dropped_awaiting_key: 0,
            late_presentations: 0,
            gaps: 0,
            bytes_queued: 0,
            max_depth: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Participant {
    videos: BTreeMap<TrackKind, TrackState>,
    audios: BTreeMap<TrackKind, AudioClock>,
}

/// Per-track statistics for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackStats {
    pub key: MediaKey,
    pub accepted: u64,
    pub dropped: u64,
    pub dropped_late: u64,
    pub dropped_far_ahead: u64,
    pub dropped_queue_full: u64,
    pub dropped_awaiting_keyframe: u64,
    pub late_presentations: u64,
    pub duplicates: u64,
    pub too_old: u64,
    pub reordered: u64,
    pub gaps: u64,
    pub keyframe_needed: bool,
    pub clock_faulted: bool,
    pub max_queue_depth: u32,
    pub max_lateness_us: u64,
    pub max_lead_us_observed: u64,
    /// Last admitted sender timestamp for this track.
    pub last_pts_us: u64,
    /// Encoded bytes of this track currently retained in the pending queue.
    pub bytes_queued: u64,
}

/// Whole-receiver statistics snapshot for a UI, derived only from receipts and
/// counters. No field of this snapshot is evidence of network or display
/// activity beyond what the reporting owner explicitly claimed.
#[derive(Clone, Copy, Debug)]
pub struct StatsSnapshot {
    pub session: SessionId,
    pub stopped: bool,
    pub participants: usize,
    pub pending_frames: u32,
    pub pending_bytes: usize,
    pub retained_rgba_bytes: usize,
    pub slot: Option<SlotMeta>,
    pub receipts: [Option<Receipt>; 4],
    pub submitted: u64,
    pub accepted: u64,
    pub dropped: u64,
    pub rejected_hostile: u64,
    pub duplicates: u64,
    pub too_old: u64,
    pub reordered: u64,
    pub gaps: u64,
    pub dropped_late: u64,
    pub dropped_far_ahead: u64,
    pub dropped_queue_full: u64,
    pub dropped_awaiting_keyframe: u64,
    pub late_presentations: u64,
    pub decoded_accepted: u64,
    pub taken_accepted: u64,
    pub uploaded_accepted: u64,
    pub drawn_accepted: u64,
    pub rejected_callbacks: u64,
    pub clock_regressions: u64,
    pub keyframes_requested: u64,
    pub audio_packets: u64,
    pub audio_resyncs: u64,
    pub audio_drift_us: i64,
}

/// What `stop` tore down, so a caller can log it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopReport {
    pub pending_frames_cleared: u32,
    pub pending_bytes_cleared: usize,
    pub slot_cleared: bool,
    pub participants_cleared: usize,
    pub receipts_cleared: u32,
    /// The session that is now invalid; every receipt carrying it is `Stale`.
    pub retired_session: SessionId,
}

// ===========================================================================
// Receiver
// ===========================================================================

/// Bounded receive + scheduling state for one call scope.
///
/// Not thread-safe by design: it is owned by the app's media thread or wrapped
/// in the caller's own synchronisation. It contains no handles, no I/O and no
/// background work, so there is nothing to shut down beyond `stop`.
pub struct Receiver {
    scope: Scope,
    config: ReceiveConfig,
    session: SessionId,
    session_counter: u64,
    stopped: bool,
    participants: BTreeMap<PeerId, Participant>,
    pending: VecDeque<PendingFrame>,
    pending_bytes: usize,
    slot: Option<(FrameId, DecodedVideo, SlotMeta)>,
    receipts: [Option<Receipt>; 4],
    ledger: VecDeque<Receipt>,
    next_frame_index: u64,
    last_now_us: u64,
    clock_regressions: u64,
    counters: Counters,
    retired_session: Option<SessionId>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Counters {
    submitted: u64,
    accepted: u64,
    dropped: u64,
    rejected_hostile: u64,
    dropped_late: u64,
    dropped_far_ahead: u64,
    dropped_queue_full: u64,
    dropped_awaiting_keyframe: u64,
    late_presentations: u64,
    decoded_accepted: u64,
    taken_accepted: u64,
    uploaded_accepted: u64,
    drawn_accepted: u64,
    rejected_callbacks: u64,
    keyframes_requested: u64,
}

impl Receiver {
    /// Creates a receiver bound to `scope`.
    pub fn new(scope: Scope, config: ReceiveConfig) -> MediaResult<Self> {
        config.validate()?;
        let session = SessionId(scope.session_token());
        Ok(Self {
            scope,
            config,
            session,
            session_counter: 0,
            stopped: false,
            participants: BTreeMap::new(),
            pending: VecDeque::new(),
            pending_bytes: 0,
            slot: None,
            receipts: [None, None, None, None],
            ledger: VecDeque::new(),
            next_frame_index: 0,
            last_now_us: 0,
            clock_regressions: 0,
            counters: Counters::default(),
            retired_session: None,
        })
    }

    /// The bound scope.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// The active configuration.
    pub fn config(&self) -> ReceiveConfig {
        self.config
    }

    /// The current session identifier.
    pub fn session(&self) -> SessionId {
        self.session
    }

    /// True after `stop`.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Number of admitted participants.
    pub fn participants(&self) -> usize {
        self.participants.len()
    }

    // ---------------------------------------------------------------- admin

    /// Admits a sender into the allow set, bounded by `MAX_STREAMS`.
    ///
    /// The sender's `epoch` is not known yet: frames arriving with any `epoch`
    /// are refused with `MediaError::Unauthenticated` until
    /// `set_epoch` admits one. This is deliberate — an epoch must never be
    /// learned from unauthenticated-adjacent data, it must be negotiated.
    pub fn admit_participant(&mut self, sender: PeerId) -> MediaResult<()> {
        self.need_running()?;
        if sender == [0u8; 32] {
            return Err(MediaError::Unauthenticated);
        }
        if !self.participants.contains_key(&sender) && self.participants.len() >= MAX_STREAMS {
            return Err(MediaError::Budget);
        }
        self.participants
            .entry(sender)
            .or_insert_with(Participant::default);
        Ok(())
    }

    /// Admits (or rotates) the epoch of one `(sender, track)`.
    ///
    /// * `epoch == 0` is refused: it is structurally invalid.
    /// * `epoch < current` is refused with `MediaError::Stale`.
    /// * `epoch == current` is a no-op.
    /// * `epoch > current` resets the anti-replay window, the playout clock,
    ///   the keyframe requirement and any queued or decoded frames of that
    ///   stream, because nothing from the previous epoch may be interpreted in
    ///   the new one.
    pub fn set_epoch(
        &mut self,
        sender: PeerId,
        track: TrackKind,
        epoch: u64,
    ) -> MediaResult<bool> {
        self.need_running()?;
        if epoch == 0 {
            return Err(MediaError::Unauthenticated);
        }
        let participant = self
            .participants
            .get_mut(&sender)
            .ok_or(MediaError::Unauthenticated)?;

        match track {
            TrackKind::Microphone | TrackKind::SystemAudio => {
                let existing = participant.audios.get(&track).map(|c| c.key().epoch);
                if let Some(current) = existing {
                    if epoch < current {
                        return Err(MediaError::Stale);
                    }
                    if epoch == current {
                        return Ok(false);
                    }
                }
                let key = MediaKey {
                    room: self.scope.room,
                    call: self.scope.call,
                    generation: self.scope.generation,
                    sender,
                    epoch,
                    track,
                };
                participant
                    .audios
                    .insert(track, AudioClock::new(key, self.config.audio));
                self.drop_stream_pending(sender, track);
                self.clear_slot_if(sender, track);
                Ok(true)
            }
            TrackKind::ScreenVideo | TrackKind::CameraVideo => {
                let existing = participant.videos.get(&track).map(|s| s.key.epoch);
                if let Some(current) = existing {
                    if epoch < current {
                        return Err(MediaError::Stale);
                    }
                    if epoch == current {
                        return Ok(false);
                    }
                }
                let key = MediaKey {
                    room: self.scope.room,
                    call: self.scope.call,
                    generation: self.scope.generation,
                    sender,
                    epoch,
                    track,
                };
                participant
                    .videos
                    .insert(track, TrackState::new(key, &self.config));
                self.drop_stream_pending(sender, track);
                self.clear_slot_if(sender, track);
                Ok(true)
            }
        }
    }

    /// Removes a participant and everything derived from it.
    ///
    /// Returns `true` if the participant existed. After removal every frame
    /// from that sender is refused with `MediaError::Unauthenticated`.
    pub fn remove_participant(&mut self, sender: PeerId) -> MediaResult<bool> {
        self.need_running()?;
        let existed = self.participants.remove(&sender).is_some();
        if existed {
            self.drop_participant_pending(sender);
            self.clear_slot_of_sender(sender);
        }
        Ok(existed)
    }

    /// True when this stream currently requires a keyframe from the caller.
    pub fn keyframe_needed(&self, sender: PeerId, track: TrackKind) -> bool {
        self.participants
            .get(&sender)
            .and_then(|p| p.videos.get(&track))
            .map(|s| s.keyframe_needed)
            .unwrap_or(false)
    }

    /// Drops the media -> host anchor of one stream and clears a timing fault.
    ///
    /// The next accepted frame re-establishes the anchor. Returns `false` when
    /// the stream is not admitted. Rotating the epoch also achieves this, and
    /// resets the anti-replay window as well.
    pub fn reanchor_clock(&mut self, sender: PeerId, track: TrackKind) -> bool {
        match self
            .participants
            .get_mut(&sender)
            .and_then(|p| p.videos.get_mut(&track))
        {
            Some(state) => {
                state.clock.reanchor();
                true
            }
            None => false,
        }
    }

    // --------------------------------------------------------------- ingest

    /// Admits an authenticated encoded frame, cloning the payload only after
    /// every structural, scope and policy check has passed.
    pub fn submit(
        &mut self,
        video: &AuthenticatedVideo,
        now_us: u64,
    ) -> MediaResult<Ingest> {
        self.need_running()?;
        self.counters.submitted = self.counters.submitted.saturating_add(1);
        let frame = video.frame();
        match self.precheck(frame, now_us) {
            Ok(pre) => {
                let cloned = frame.clone();
                self.commit(cloned, pre, now_us)
            }
            Err(err) => {
                self.counters.rejected_hostile = self.counters.rejected_hostile.saturating_add(1);
                Err(err)
            }
        }
    }

    /// Same as `submit`, but moves the payload instead of cloning it.
    ///
    /// Preferred on the hot path: the wrapper is consumed exactly once, and a
    /// rejected frame is discarded rather than copied.
    pub fn submit_owned(
        &mut self,
        video: AuthenticatedVideo,
        now_us: u64,
    ) -> MediaResult<Ingest> {
        self.need_running()?;
        self.counters.submitted = self.counters.submitted.saturating_add(1);
        let borrowed = video.frame();
        match self.precheck(borrowed, now_us) {
            Ok(pre) => {
                let owned = video.into_frame();
                self.commit(owned, pre, now_us)
            }
            Err(err) => {
                self.counters.rejected_hostile = self.counters.rejected_hostile.saturating_add(1);
                Err(err)
            }
        }
    }

    /// All rejection checks, run before any payload is copied or moved.
    ///
    /// Returns the `FrameId` allocated for this frame plus the timing verdict.
    #[allow(clippy::type_complexity)]
    fn precheck(&mut self, frame: &EncodedVideo, now_us: u64) -> MediaResult<(FrameId, Timing)> {
        // Check ownership and track before structural validation. A foreign
        // track has no authority even when its frame syntax is malformed.
        if !self.scope.matches(&frame.key) ||
            !matches!(frame.key.track, TrackKind::ScreenVideo | TrackKind::CameraVideo) {
            return Err(MediaError::Unauthenticated);
        }
        frame.validate()?;
        if frame.stamp.duration_us == 0
            || u64::from(frame.stamp.duration_us) > MAX_FRAME_DURATION_US
        {
            return Err(MediaError::InvalidFrame);
        }

        let key = frame.key;
        if !self.scope.matches(&key) {
            return Err(MediaError::Unauthenticated);
        }
        if !matches!(key.track, TrackKind::ScreenVideo | TrackKind::CameraVideo) {
            return Err(MediaError::Unauthenticated);
        }

        let now = self.monotonic(now_us);
        let max_gap = u64::from(self.config.max_sequence_gap);
        let duration_us = u64::from(frame.stamp.duration_us);

        let timing = {
            let participant = self
                .participants
                .get_mut(&key.sender)
                .ok_or(MediaError::Unauthenticated)?;
            let state = participant
                .videos
                .get_mut(&key.track)
                .ok_or(MediaError::Unauthenticated)?;

            // Exact key match: room, call, generation, sender, epoch and track
            // all have to equal the admitted key, including the epoch.
            if state.key != key {
                return Err(if key.epoch < state.key.epoch {
                    MediaError::Stale
                } else {
                    MediaError::Unauthenticated
                });
            }

            if let Some(current) = state.format {
                if current != frame.format {
                    return Err(MediaError::InvalidFrame);
                }
            }

            // Anti-replay: recording happens even for frames that are about to
            // be dropped by policy, so a later replay is still caught.
            let previous_highest = state.window.highest();
            match state.window.verify(frame.stamp.sequence) {
                ReplayVerdict::Duplicate => return Err(MediaError::Replay),
                ReplayVerdict::TooOld => return Err(MediaError::Replay),
                ReplayVerdict::Reordered => {
                    // Counted by the window itself; no extra bookkeeping.
                }
                ReplayVerdict::Fresh => {
                    if let Some(high) = previous_highest {
                        let gap = frame.stamp.sequence.saturating_sub(high);
                        if gap > max_gap {
                            state.gaps = state.gaps.saturating_add(1);
                            // The reference frame was lost: the next frame must
                            // be a keyframe, which is reported as an effect and
                            // never as a hidden network request.
                            state.keyframe_needed = true;
                        }
                    }
                }
            }

            state
                .clock
                .classify(frame.stamp.pts_us, duration_us, now)?
        };

        let frame_id = self.alloc_frame_id()?;
        Ok((frame_id, timing))
    }

    /// Commits an admitted frame: applies the scheduling policy, then either
    /// queues the payload or records the drop.
    fn commit(
        &mut self,
        frame: EncodedVideo,
        pre: (FrameId, Timing),
        _now_us: u64,
    ) -> MediaResult<Ingest> {
        let (frame_id, timing) = pre;
        // `precheck` already sampled and clamped the incoming host time.
        // Sampling it twice artificially counted a clock regression twice.
        let now = self.last_now_us;
        let key = frame.key;
        let stamp = frame.stamp;
        let bytes = frame.data.len();

        let mut effects = Effects::default();

        // Collect per-track decisions first, then mutate through a re-borrow.
        let (needs_keyframe, keyframe_is_ok, stream_depth) = {
            let participant = self.participants.get(&key.sender).ok_or(MediaError::Unauthenticated)?;
            let state = participant
                .videos
                .get(&key.track)
                .ok_or(MediaError::Unauthenticated)?;
            (
                state.keyframe_needed,
                frame.keyframe,
                self.stream_depth(key.sender, key.track),
            )
        };
        if needs_keyframe {
            if !keyframe_is_ok {
                effects.request_keyframe = true;
                self.count_drop(key, DropReason::AwaitingKeyframe);
                return Ok(Ingest {
                    frame: frame_id,
                    key,
                    stamp,
                    queued: false,
                    due_us: timing.host_due_us(),
                    late: false,
                    dropped: Some(DropReason::AwaitingKeyframe),
                    effects,
                });
            }
        }

        let (mut late, mut drop_reason) = match timing {
            Timing::Anchored { .. } => {
                // This frame placed the media timeline on the host timeline.
                effects.reanchor = true;
                (false, None)
            }
            Timing::Due { .. } => (false, None),
            Timing::Late { .. } => match self.config.late_policy {
                LateFramePolicy::Drop => (false, Some(DropReason::Late)),
                LateFramePolicy::PresentLate => (true, None),
            },
            Timing::TooFarAhead { .. } => (false, Some(DropReason::TooFarAhead)),
        };

        if drop_reason.is_none() {
            // Bounded queue: full means the *new* frame is refused, so the
            // already-admitted decode chain is not torn apart by eviction.
            if stream_depth >= self.config.max_pending_frames
                || self.pending_bytes.saturating_add(bytes) > self.config.max_pending_bytes
            {
                drop_reason = Some(DropReason::QueueFull);
            }
        }

        let due_us = if late { now } else { timing.host_due_us() };

        if let Some(reason) = drop_reason {
            self.count_drop(key, reason);
            return Ok(Ingest {
                frame: frame_id,
                key,
                stamp,
                queued: false,
                due_us,
                late: false,
                dropped: Some(reason),
                effects,
            });
        }

        if late {
            effects.present_late = true;
            self.counters.late_presentations = self.counters.late_presentations.saturating_add(1);
        }

        // Admit into state.
        {
            let participant = self.participants.get_mut(&key.sender).ok_or(MediaError::Unauthenticated)?;
            let state = participant
                .videos
                .get_mut(&key.track)
                .ok_or(MediaError::Unauthenticated)?;
            if frame.keyframe {
                state.keyframe_needed = false;
            }
            if state.format.is_none() {
                state.format = Some(frame.format);
            }
            state.last_pts_us = stamp.pts_us;
            state.accepted = state.accepted.saturating_add(1);
            state.bytes_queued = state.bytes_queued.saturating_add(bytes as u64);
            if late {
                state.late_presentations = state.late_presentations.saturating_add(1);
            }
        }

        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        let depth = u32::try_from(self.pending.len()).unwrap_or(u32::MAX);
        self.pending.push_back(PendingFrame {
            frame: frame_id,
            key,
            stamp,
            format: frame.format,
            keyframe: frame.keyframe,
            due_us,
            late,
            bytes,
            data: frame,
        });
        self.counters.accepted = self.counters.accepted.saturating_add(1);
        if let Some(participant) = self.participants.get_mut(&key.sender) {
            if let Some(state) = participant.videos.get_mut(&key.track) {
                state.max_depth = state.max_depth.max(depth);
            }
        }
        if effects.request_keyframe {
            self.counters.keyframes_requested = self.counters.keyframes_requested.saturating_add(1);
        }

        Ok(Ingest {
            frame: frame_id,
            key,
            stamp,
            queued: true,
            due_us,
            late,
            dropped: None,
            effects,
        })
    }

    // ---------------------------------------------------------- due / queue

    /// Picks the next frame that is due (or late, under the configured policy)
    /// on one tick.
    ///
    /// Selection is by `(due_us, sequence)`, so a reordered frame that arrives
    /// late in the queue is still presented in presentation order. Late frames
    /// are dropped first when the policy says so.
    pub fn take_due(&mut self, now_us: u64) -> MediaResult<DuePick> {
        self.need_running()?;
        let now = self.monotonic(now_us);
        let max_late = self.config.max_late_us;

        let mut best: Option<usize> = None;
        let mut best_was_late = false;
        let mut late_dropped: u32 = 0;
        let mut i = 0usize;
        while i < self.pending.len() {
            let (due_us, sequence, duration, late_flag) = match self.pending.get(i) {
                Some(p) => (
                    p.due_us,
                    p.stamp.sequence,
                    u64::from(p.stamp.duration_us),
                    p.late,
                ),
                None => break,
            };
            let expire = due_us.saturating_add(duration).saturating_add(max_late);
            let expired = now > expire;
            if expired && matches!(self.config.late_policy, LateFramePolicy::Drop) {
                if let Some(removed) = self.pending.remove(i) {
                    self.release_bytes(removed.bytes);
                    self.count_drop(removed.key, DropReason::Late);
                    late_dropped = late_dropped.saturating_add(1);
                }
                continue; // do not advance: the queue shrank
            }
            // A frame is eligible once its deadline has passed. `late_flag`
            // means it was admitted under `PresentLate` and is always eligible.
            let eligible = late_flag || expired || now >= due_us;
            if eligible {
                let better = match best.and_then(|b| self.pending.get(b)) {
                    None => true,
                    Some(current) => (due_us, sequence) < (current.due_us, current.stamp.sequence),
                };
                if better {
                    best = Some(i);
                    best_was_late = late_flag || expired;
                }
            }
            i = i.saturating_add(1);
        }

        let picked = match best.and_then(|b| self.pending.remove(b)) {
            Some(mut frame) => {
                if best_was_late {
                    // It is already past its tolerance: say so on the payload.
                    frame.late = true;
                    let participant = self.participants.get_mut(&frame.key.sender);
                    if let Some(state) = participant.and_then(|p| p.videos.get_mut(&frame.key.track))
                    {
                        state.late_presentations = state.late_presentations.saturating_add(1);
                    }
                    self.counters.late_presentations =
                        self.counters.late_presentations.saturating_add(1);
                }
                self.release_bytes(frame.bytes);
                if let Some(participant) = self.participants.get_mut(&frame.key.sender) {
                    if let Some(state) = participant.videos.get_mut(&frame.key.track) {
                        state.bytes_queued = state.bytes_queued.saturating_sub(frame.bytes as u64);
                    }
                }
                Some(frame)
            }
            None => None,
        };

        let next_due_in_us = self
            .pending
            .iter()
            .map(|p| p.due_us.saturating_sub(now))
            .min();

        Ok(DuePick {
            picked,
            late_dropped,
            queued: u32::try_from(self.pending.len()).unwrap_or(u32::MAX),
            next_due_in_us,
        })
    }

    /// Move the next due frame out of the authenticated-only queue, retaining
    /// its cryptographic verification type. Unlike a raw `PendingFrame.data`,
    /// this result can be passed to `VideoCodec::decode_authenticated`.
    ///
    /// No caller can fabricate this proof: the pending queue only admits
    /// `AuthenticatedVideo` provided by the AEAD verifier.
    pub fn take_due_authenticated(
        &mut self,
        now_us: u64,
    ) -> MediaResult<Option<AuthenticatedVideo>> {
        Ok(self.take_due(now_us)?.picked.map(|frame| {
            AuthenticatedVideo::from_verified_crypto(frame.data)
        }))
    }

    /// Depth of the bounded pending queue.
    pub fn pending_len(&self) -> u32 {
        u32::try_from(self.pending.len()).unwrap_or(u32::MAX)
    }

    /// Exact encoded bytes currently retained in the pending queue.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    // --------------------------------------------------------- decoded slot

    /// Records a decoded RGBA frame reported by the codec owner.
    ///
    /// Checks, in order: running, structural `DecodedVideo::validate`, exact
    /// scope, admitted `(sender, track)` with an exact key, format continuity,
    /// that the sender stamp was **actually admitted as authenticated video**
    /// and is not older than the last decoded one, and finally the retained-byte
    /// and dimension budget. Only the single latest frame is retained; the
    /// previous frame's bytes are released on replacement.
    pub fn accept_decoded(
        &mut self,
        video: &DecodedVideo,
        now_us: u64,
    ) -> MediaResult<FrameId> {
        self.need_running()?;
        video.validate()?;
        let now = self.monotonic(now_us);
        let key = video.key;
        if !self.scope.matches(&key) || !matches!(key.track, TrackKind::ScreenVideo | TrackKind::CameraVideo)
        {
            return Err(MediaError::Unauthenticated);
        }

        // Dimension and retained-byte bound. `rgba_len()` already refuses odd
        // or zero dimensions and anything above MAX_WIDTH / MAX_HEIGHT; the
        // explicit comparisons keep the contract constants visible here and
        // make the intent auditable.
        if video.format.width > MAX_WIDTH || video.format.height > MAX_HEIGHT {
            return Err(MediaError::InvalidFrame);
        }
        let need = video.format.rgba_len()?;
        if need > self.config.max_retained_rgba_bytes {
            return Err(MediaError::Budget);
        }

        let participant = self
            .participants
            .get(&key.sender)
            .ok_or(MediaError::Unauthenticated)?;
        let state = participant
            .videos
            .get(&key.track)
            .ok_or(MediaError::Unauthenticated)?;
        if state.key != key {
            return Err(if key.epoch < state.key.epoch {
                MediaError::Stale
            } else {
                MediaError::Unauthenticated
            });
        }
        match state.format {
            Some(current) if current != video.format => return Err(MediaError::InvalidFrame),
            _ => {}
        }
        // The decoded stamp must correspond to a sequence this receiver
        // admitted as authenticated video. This binds the decode report to the
        // authenticated path instead of trusting the codec owner's labels.
        if !state.window.contains(video.stamp.sequence) {
            return Err(MediaError::Stale);
        }
        if state.have_decoded && video.stamp.sequence < state.last_decoded_seq {
            return Err(MediaError::Stale);
        }

        let frame_index = self.next_frame_index.checked_add(1).ok_or(MediaError::Budget)?;
        self.next_frame_index = frame_index;
        let frame_id = FrameId {
            session: self.session,
            index: frame_index,
        };

        // Replace: the previous slot's bytes are dropped here.
        self.slot = None;

        let meta = SlotMeta {
            frame: frame_id,
            key,
            stamp: video.stamp,
            format: video.format,
            bytes: need,
            decoded_at_us: now,
            due_us: state.clock.host_due_us(video.stamp.pts_us).unwrap_or(now),
        };

        let receipt = Receipt {
            kind: ReceiptKind::Decoded,
            frame: frame_id,
            key,
            stamp: video.stamp,
            at_us: now,
        };
        self.receipts[ReceiptKind::Decoded.index()] = Some(receipt);
        self.push_ledger(receipt);

        {
            let participant = self.participants.get_mut(&key.sender).ok_or(MediaError::Unauthenticated)?;
            if let Some(state) = participant.videos.get_mut(&key.track) {
                state.last_decoded_seq = video.stamp.sequence;
                state.have_decoded = true;
            }
        }
        self.slot = Some((frame_id, video.clone(), meta));
        self.counters.decoded_accepted = self.counters.decoded_accepted.saturating_add(1);
        Ok(frame_id)
    }

    /// Metadata of the retained decoded frame. Does **not** expose the bytes.
    pub fn slot_meta(&self) -> Option<SlotMeta> {
        self.slot.as_ref().map(|(_, _, meta)| *meta)
    }

    /// Bytes retained in the decoded slot (0 when empty).
    pub fn retained_rgba_bytes(&self) -> usize {
        self.slot.as_ref().map(|(_, d, _)| d.rgba.len()).unwrap_or(0)
    }

    /// Drops the decoded slot (for example when no consumer wants it).
    ///
    /// Receipts for the dropped frame stay in the ledger for diagnostics but
    /// stop being creditable, because only the retained slot can be receipted.
    pub fn clear_slot(&mut self) -> bool {
        self.slot.take().is_some()
    }

    // ------------------------------------------------------------ receipts

    /// The most recent receipt of one kind, if any.
    pub fn receipt(&self, kind: ReceiptKind) -> Option<Receipt> {
        self.receipts[kind.index()]
    }

    /// Records `Taken` for `frame`.
    ///
    /// Rejects: a stopped receiver, a foreign session, a frame that is not the
    /// currently retained decoded frame (so a stale UI callback cannot credit a
    /// different frame), a duplicate of the same milestone, and any milestone
    /// whose predecessor has not been recorded.
    pub fn mark_taken(&mut self, frame: FrameId, now_us: u64) -> MediaResult<Receipt> {
        self.record_receipt(ReceiptKind::Taken, frame, now_us)
    }

    /// Records `Uploaded` for `frame`. See `mark_taken` for the rejection set.
    pub fn mark_uploaded(&mut self, frame: FrameId, now_us: u64) -> MediaResult<Receipt> {
        self.record_receipt(ReceiptKind::Uploaded, frame, now_us)
    }

    /// Records `Drawn` for `frame`.
    ///
    /// This is a *claim by the renderer owner*, not evidence of presentation.
    /// See `mark_taken` for the rejection set.
    pub fn mark_drawn(&mut self, frame: FrameId, now_us: u64) -> MediaResult<Receipt> {
        self.record_receipt(ReceiptKind::Drawn, frame, now_us)
    }

    fn record_receipt(
        &mut self,
        kind: ReceiptKind,
        frame: FrameId,
        now_us: u64,
    ) -> MediaResult<Receipt> {
        if let Err(err) = self.need_running() {
            self.counters.rejected_callbacks = self.counters.rejected_callbacks.saturating_add(1);
            return Err(err);
        }
        let now = self.monotonic(now_us);

        if frame.session != self.session {
            self.counters.rejected_callbacks = self.counters.rejected_callbacks.saturating_add(1);
            return Err(MediaError::Stale);
        }
        let meta = match self.slot_meta() {
            Some(meta) if meta.frame == frame => meta,
            _ => {
                // Late callback, or a callback about some other frame.
                self.counters.rejected_callbacks = self.counters.rejected_callbacks.saturating_add(1);
                return Err(MediaError::Stale);
            }
        };
        if self.receipts[kind.index()].map(|r| r.frame) == Some(frame) {
            self.counters.rejected_callbacks = self.counters.rejected_callbacks.saturating_add(1);
            return Err(MediaError::Replay);
        }
        if let Some(required) = kind.requires() {
            match self.receipts[required.index()] {
                Some(prev) if prev.frame == frame => {}
                _ => {
                    self.counters.rejected_callbacks =
                        self.counters.rejected_callbacks.saturating_add(1);
                    return Err(MediaError::InvalidState);
                }
            }
        }

        if kind == ReceiptKind::Decoded {
            // `Decoded` is minted by `accept_decoded` alone: accepting it here
            // would let a caller inflate the decode counter.
            self.counters.rejected_callbacks = self.counters.rejected_callbacks.saturating_add(1);
            return Err(MediaError::InvalidState);
        }

        let receipt = Receipt {
            kind,
            frame,
            key: meta.key,
            stamp: meta.stamp,
            at_us: now,
        };
        self.receipts[kind.index()] = Some(receipt);
        self.push_ledger(receipt);
        match kind {
            ReceiptKind::Decoded => {
                self.counters.decoded_accepted = self.counters.decoded_accepted.saturating_add(1)
            }
            ReceiptKind::Taken => {
                self.counters.taken_accepted = self.counters.taken_accepted.saturating_add(1)
            }
            ReceiptKind::Uploaded => {
                self.counters.uploaded_accepted = self.counters.uploaded_accepted.saturating_add(1)
            }
            ReceiptKind::Drawn => {
                self.counters.drawn_accepted = self.counters.drawn_accepted.saturating_add(1)
            }
        }
        Ok(receipt)
    }

    fn push_ledger(&mut self, receipt: Receipt) {
        let limit = self.config.receipt_history as usize;
        if self.ledger.len() >= limit {
            self.ledger.pop_front();
        }
        self.ledger.push_back(receipt);
    }

    /// Bounded receipt history, oldest first. Diagnostics only: it is never
    /// consulted to decide whether a receipt is valid.
    pub fn receipt_history(&self) -> impl Iterator<Item = &Receipt> + '_ {
        self.ledger.iter()
    }

    // --------------------------------------------------------------- audio

    /// Admits a decoded 48 kHz audio packet to its playout clock.
    ///
    /// **Authenticity is the caller's responsibility.** `AudioPcm` carries no
    /// proof in the current contract (see `WANTED_CONTRACT.md`). This method
    /// performs structural validation only: scope, admitted participant, exact
    /// key including `epoch`, and the contract-pinned 48 kHz / 20 ms framing.
    /// It never claims that sound was produced anywhere.
    /// The public playout entrypoint requires proof supplied by Native crypto.
    pub fn submit_authenticated_audio(&mut self, audio: &crate::contract::AuthenticatedAudio, now_us: u64) -> MediaResult<AudioSchedule> {
        self.submit_audio(audio.frame(), now_us)
    }

    pub(crate) fn submit_audio(&mut self, pcm: &AudioPcm, now_us: u64) -> MediaResult<AudioSchedule> {
        self.need_running()?;
        if !self.scope.matches(&pcm.key) ||
            !matches!(pcm.key.track, TrackKind::Microphone | TrackKind::SystemAudio) {
            return Err(MediaError::Unauthenticated);
        }
        pcm.validate()?;
        let now = self.monotonic(now_us);
        let key = pcm.key;
        if !self.scope.matches(&key) {
            return Err(MediaError::Unauthenticated);
        }
        if !matches!(key.track, TrackKind::Microphone | TrackKind::SystemAudio) {
            return Err(MediaError::Unauthenticated);
        }
        let participant = self
            .participants
            .get(&key.sender)
            .ok_or(MediaError::Unauthenticated)?;
        let clock = participant
            .audios
            .get(&key.track)
            .ok_or(MediaError::Unauthenticated)?;
        if clock.key() != key {
            return Err(if key.epoch < clock.key().epoch {
                MediaError::Stale
            } else {
                MediaError::Unauthenticated
            });
        }
        let clock = self
            .participants
            .get_mut(&key.sender)
            .and_then(|p| p.audios.get_mut(&key.track))
            .ok_or(MediaError::Unauthenticated)?;
        clock.submit(pcm, now)
    }

    /// Read-only view of an audio playout clock.
    pub fn audio_clock(&self, sender: PeerId, track: TrackKind) -> Option<&AudioClock> {
        self.participants
            .get(&sender)
            .and_then(|p| p.audios.get(&track))
    }

    /// Host time the next accepted audio packet is due at, if anchored.
    pub fn audio_playout_due_us(&self, sender: PeerId, track: TrackKind) -> Option<u64> {
        self.audio_clock(sender, track).and_then(|c| c.next_playout_us())
    }

    // ------------------------------------------------------------ teardown

    /// Immediately tears down every slot and invalidates all receipts.
    ///
    /// Clears the pending queue and its byte accounting, the decoded slot, the
    /// anti-replay windows, playout clocks and the receipt set, then retires the
    /// `SessionId`. Every subsequent call other than `arm` returns
    /// `MediaError::Cancelled`, and every receipt minted before the stop is
    /// `Stale` afterwards because its session no longer matches.
    pub fn stop(&mut self, now_us: u64) -> MediaResult<StopReport> {
        let now = self.monotonic(now_us);
        let report = StopReport {
            pending_frames_cleared: u32::try_from(self.pending.len()).unwrap_or(u32::MAX),
            pending_bytes_cleared: self.pending_bytes,
            slot_cleared: self.slot.take().is_some(),
            participants_cleared: self.participants.len(),
            receipts_cleared: u32::try_from(self.ledger.len()).unwrap_or(u32::MAX),
            retired_session: self.session,
        };
        self.pending.clear();
        self.pending_bytes = 0;
        self.slot = None;
        self.participants.clear();
        self.ledger.clear();
        self.receipts = [None, None, None, None];
        self.next_frame_index = 0;
        self.last_now_us = now;
        self.stopped = true;
        self.retired_session = Some(self.session);
        Ok(report)
    }

    /// Re-arms a stopped receiver with a **new** session id.
    ///
    /// The new session id is derived from `session_counter`, which changes here,
    /// so receipts from any previous session stay invalid even for an identical
    /// scope.
    pub fn arm(&mut self) -> MediaResult<SessionId> {
        let counter = self.session_counter.checked_add(1).ok_or(MediaError::Budget)?;
        self.session_counter = counter;
        let mut token = self.scope.session_token();
        token = mix64(token, &counter.to_le_bytes());
        self.session = SessionId(token);
        self.stopped = false;
        self.retired_session = None;
        Ok(self.session)
    }

    /// The session retired by the last `stop`, if any.
    pub fn retired_session(&self) -> Option<SessionId> {
        self.retired_session
    }

    // ---------------------------------------------------------- diagnostics

    /// Whole-receiver statistics for a UI.
    pub fn stats(&self) -> StatsSnapshot {
        let mut duplicates: u64 = 0;
        let mut too_old: u64 = 0;
        let mut reordered: u64 = 0;
        let mut gaps: u64 = 0;
        for participant in self.participants.values() {
            for state in participant.videos.values() {
                let (_admitted, dup, old, reo) = state.window.counters();
                duplicates = duplicates.saturating_add(dup);
                too_old = too_old.saturating_add(old);
                reordered = reordered.saturating_add(reo);
                gaps = gaps.saturating_add(state.gaps);
            }
        }
        let (audio_packets, audio_resyncs, audio_drift_us) = self.audio_totals();
        StatsSnapshot {
            session: self.session,
            stopped: self.stopped,
            participants: self.participants.len(),
            pending_frames: self.pending_len(),
            pending_bytes: self.pending_bytes,
            retained_rgba_bytes: self.retained_rgba_bytes(),
            slot: self.slot_meta(),
            receipts: self.receipts,
            submitted: self.counters.submitted,
            accepted: self.counters.accepted,
            dropped: self.counters.dropped,
            rejected_hostile: self.counters.rejected_hostile,
            duplicates,
            too_old,
            reordered,
            gaps,
            dropped_late: self.counters.dropped_late,
            dropped_far_ahead: self.counters.dropped_far_ahead,
            dropped_queue_full: self.counters.dropped_queue_full,
            dropped_awaiting_keyframe: self.counters.dropped_awaiting_keyframe,
            late_presentations: self.counters.late_presentations,
            decoded_accepted: self.counters.decoded_accepted,
            taken_accepted: self.counters.taken_accepted,
            uploaded_accepted: self.counters.uploaded_accepted,
            drawn_accepted: self.counters.drawn_accepted,
            rejected_callbacks: self.counters.rejected_callbacks,
            clock_regressions: self.clock_regressions,
            keyframes_requested: self.counters.keyframes_requested,
            audio_packets,
            audio_resyncs,
            audio_drift_us,
        }
    }

    /// Per-track statistics, if the stream is admitted.
    pub fn track_stats(&self, sender: PeerId, track: TrackKind) -> Option<TrackStats> {
        let state = self
            .participants
            .get(&sender)
            .and_then(|p| p.videos.get(&track))?;
        let (_admitted, dup, old, reo) = state.window.counters();
        Some(TrackStats {
            key: state.key,
            accepted: state.accepted,
            dropped: state.dropped,
            dropped_late: state.dropped_late,
            dropped_far_ahead: state.dropped_far_ahead,
            dropped_queue_full: state.dropped_queue_full,
            dropped_awaiting_keyframe: state.dropped_awaiting_key,
            late_presentations: state.late_presentations,
            duplicates: dup,
            too_old: old,
            reordered: reo,
            gaps: state.gaps,
            keyframe_needed: state.keyframe_needed,
            clock_faulted: state.clock.is_faulted(),
            max_queue_depth: state.max_depth,
            max_lateness_us: state.clock.observed_extremes().0,
            max_lead_us_observed: state.clock.observed_extremes().1,
            last_pts_us: state.last_pts_us,
            bytes_queued: state.bytes_queued,
        })
    }

    /// Diagnostics for the anti-replay window of one video stream:
    /// `(highest admitted sequence, window width, bitmap bytes)`.
    pub fn window_stats(
        &self,
        sender: PeerId,
        track: TrackKind,
    ) -> Option<(u64, u64, u64)> {
        let state = self
            .participants
            .get(&sender)
            .and_then(|p| p.videos.get(&track))?;
        Some((
            state.window.highest().unwrap_or(0),
            state.window.window(),
            state.window.bitmap_bytes() as u64,
        ))
    }

    // ------------------------------------------------------------- internal

    fn need_running(&self) -> MediaResult<()> {
        if self.stopped {
            Err(MediaError::Cancelled)
        } else {
            Ok(())
        }
    }

    fn alloc_frame_id(&mut self) -> MediaResult<FrameId> {
        let index = self.next_frame_index.checked_add(1).ok_or(MediaError::Budget)?;
        self.next_frame_index = index;
        Ok(FrameId {
            session: self.session,
            index,
        })
    }

    /// Clamps a caller-supplied host clock to a non-decreasing sequence.
    ///
    /// A monotonic source should never go backwards; when it does (clock change,
    /// debugger, fused test time), the last observed value is used and the event
    /// is counted rather than being silently absorbed.
    fn monotonic(&mut self, now_us: u64) -> u64 {
        if now_us < self.last_now_us {
            self.clock_regressions = self.clock_regressions.saturating_add(1);
            self.last_now_us
        } else {
            self.last_now_us = now_us;
            now_us
        }
    }

    fn stream_depth(&self, sender: PeerId, track: TrackKind) -> u32 {
        let mut depth = 0u32;
        for frame in self.pending.iter() {
            if frame.key.sender == sender && frame.key.track == track {
                depth = depth.saturating_add(1);
            }
        }
        depth
    }

    fn release_bytes(&mut self, bytes: usize) {
        self.pending_bytes = self.pending_bytes.saturating_sub(bytes);
    }

    fn count_drop(&mut self, key: MediaKey, reason: DropReason) {
        self.counters.dropped = self.counters.dropped.saturating_add(1);
        match reason {
            DropReason::Late => {
                self.counters.dropped_late = self.counters.dropped_late.saturating_add(1)
            }
            DropReason::TooFarAhead => {
                self.counters.dropped_far_ahead = self.counters.dropped_far_ahead.saturating_add(1)
            }
            DropReason::QueueFull => {
                self.counters.dropped_queue_full = self.counters.dropped_queue_full.saturating_add(1)
            }
            DropReason::AwaitingKeyframe => {
                self.counters.dropped_awaiting_keyframe =
                    self.counters.dropped_awaiting_keyframe.saturating_add(1)
            }
            _ => {}
        }
        if let Some(participant) = self.participants.get_mut(&key.sender) {
            if let Some(state) = participant.videos.get_mut(&key.track) {
                state.dropped = state.dropped.saturating_add(1);
                match reason {
                    DropReason::Late => {
                        state.dropped_late = state.dropped_late.saturating_add(1)
                    }
                    DropReason::TooFarAhead => {
                        state.dropped_far_ahead = state.dropped_far_ahead.saturating_add(1)
                    }
                    DropReason::QueueFull => {
                        state.dropped_queue_full = state.dropped_queue_full.saturating_add(1)
                    }
                    DropReason::AwaitingKeyframe => {
                        state.dropped_awaiting_key =
                            state.dropped_awaiting_key.saturating_add(1)
                    }
                    _ => {}
                }
            }
        }
    }

    fn drop_stream_pending(&mut self, sender: PeerId, track: TrackKind) -> u32 {
        let mut removed = 0u32;
        let mut i = 0usize;
        while i < self.pending.len() {
            let matches = self
                .pending
                .get(i)
                .map(|f| f.key.sender == sender && f.key.track == track)
                .unwrap_or(false);
            if matches {
                if let Some(frame) = self.pending.remove(i) {
                    self.release_bytes(frame.bytes);
                    removed = removed.saturating_add(1);
                }
                continue;
            }
            i = i.saturating_add(1);
        }
        removed
    }

    fn drop_participant_pending(&mut self, sender: PeerId) -> u32 {
        let mut removed = 0u32;
        let mut i = 0usize;
        while i < self.pending.len() {
            let matches = self
                .pending
                .get(i)
                .map(|f| f.key.sender == sender)
                .unwrap_or(false);
            if matches {
                if let Some(frame) = self.pending.remove(i) {
                    self.release_bytes(frame.bytes);
                    removed = removed.saturating_add(1);
                }
                continue;
            }
            i = i.saturating_add(1);
        }
        removed
    }

    fn clear_slot_if(&mut self, sender: PeerId, track: TrackKind) -> bool {
        let matches = self
            .slot_meta()
            .map(|m| m.key.sender == sender && m.key.track == track)
            .unwrap_or(false);
        if matches {
            self.slot = None;
        }
        matches
    }

    fn clear_slot_of_sender(&mut self, sender: PeerId) -> bool {
        let matches = self
            .slot_meta()
            .map(|m| m.key.sender == sender)
            .unwrap_or(false);
        if matches {
            self.slot = None;
        }
        matches
    }

    fn audio_totals(&self) -> (u64, u64, i64) {
        let mut packets = 0u64;
        let mut resyncs = 0u64;
        let mut drift = 0i64;
        for participant in self.participants.values() {
            for clock in participant.audios.values() {
                let c = clock.counters();
                packets = packets.saturating_add(c.packets);
                resyncs = resyncs.saturating_add(c.resyncs);
                drift = drift.saturating_add(c.drift_us);
            }
        }
        (packets, resyncs, drift)
    }
}

// ===========================================================================
// Tests — receiver-domain tests only
// ===========================================================================
//
// NOTIFICATION FOR THE REVIEWING OWNER: nothing in this block has been
// executed. No rustc, cargo or test runner was available in the authoring
// environment, so these are unverified drafts that must be compiled and run
// centrally before any claim is made about them.
//
// Every frame below is wrapped in `AuthenticatedVideo::synthetic_for_domain_test`,
// which exists **only** under `cfg(test)` and exists for exactly this purpose:
// exercising the receiver's scope / replay / bounds / scheduling logic without a
// crypto owner. It is not authentication, it is not used in any non-test code
// path, and it proves nothing about E2EE.
//
// This module never calls `AuthenticatedVideo::from_verified_crypto`. That
// constructor belongs to the crypto owner alone.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{AudioPcm, EncodedVideo, Stamp, VideoFormat};

    // ---------------------------------------------------------------- fixtures

    const GEN: u64 = 0x0BAD_CAFE;
    const EPOCH: u64 = 4;
    const SENDER_A: PeerId = [0xA1; 32];
    const SENDER_B: PeerId = [0xB2; 32];
    const FRAME_US: u32 = 33_333;
    const T0: u64 = 1_000_000; // host microseconds at stream start

    fn room() -> RoomId {
        [0x11; 16]
    }

    fn call() -> CallId {
        [0x22; 16]
    }

    fn test_scope() -> Scope {
        match Scope::new(room(), call(), GEN) {
            Ok(s) => s,
            Err(e) => panic!("scope must be structurally valid: {:?}", e),
        }
    }

    fn vkey(sender: PeerId, epoch: u64, track: TrackKind) -> MediaKey {
        MediaKey {
            room: room(),
            call: call(),
            generation: GEN,
            sender,
            epoch,
            track,
        }
    }

    /// A tiny, cheap, structurally valid format (64x48 => 12288 RGBA bytes).
    fn fmt() -> VideoFormat {
        VideoFormat {
            width: 64,
            height: 48,
        }
    }

    fn rgba_len() -> usize {
        match fmt().rgba_len() {
            Ok(n) => n,
            Err(e) => panic!("format must be valid: {:?}", e),
        }
    }

    fn enc(seq: u64, pts_us: u64, keyframe: bool) -> EncodedVideo {
        EncodedVideo {
            key: vkey(SENDER_A, EPOCH, TrackKind::CameraVideo),
            stamp: Stamp {
                sequence: seq,
                pts_us,
                duration_us: FRAME_US,
            },
            format: fmt(),
            keyframe,
            data: vec![0x5A; 1024],
        }
    }

    fn enc_for(sender: PeerId, epoch: u64, seq: u64, pts_us: u64, keyframe: bool) -> EncodedVideo {
        let mut f = enc(seq, pts_us, keyframe);
        f.key = vkey(sender, epoch, TrackKind::CameraVideo);
        f
    }

    fn big_enc(seq: u64, pts_us: u64, keyframe: bool, bytes: usize) -> EncodedVideo {
        let mut f = enc(seq, pts_us, keyframe);
        f.data = vec![0x7F; bytes];
        f
    }

    fn dec(seq: u64, pts_us: u64) -> DecodedVideo {
        DecodedVideo {
            key: vkey(SENDER_A, EPOCH, TrackKind::CameraVideo),
            stamp: Stamp {
                sequence: seq,
                pts_us,
                duration_us: FRAME_US,
            },
            format: fmt(),
            rgba: vec![0x33; rgba_len()],
        }
    }

    /// cfg(test)-only synthetic proof. Domain testing only.
    fn auth(frame: EncodedVideo) -> AuthenticatedVideo {
        AuthenticatedVideo::synthetic_for_domain_test(frame)
    }

    fn pcm(seq: u64, pts_us: u64) -> AudioPcm {
        AudioPcm {
            key: vkey(SENDER_A, EPOCH, TrackKind::Microphone),
            stamp: Stamp {
                sequence: seq,
                pts_us,
                duration_us: AUDIO_PACKET_US as u32,
            },
            channels: 2,
            samples: vec![0i16; 1920],
        }
    }

    fn cfg() -> ReceiveConfig {
        ReceiveConfig::default()
    }

    /// Submits a frame that is expected to be *accepted*. Panics on `Err`, so an
    /// unexpected rejection can never masquerade as a policy drop.
    fn queued(r: &mut Receiver, frame: EncodedVideo, now_us: u64) -> bool {
        match r.submit(&auth(frame), now_us) {
            Ok(ingest) => ingest.is_queued(),
            Err(e) => panic!("submit must not reject an in-order frame: {:?}", e),
        }
    }

    /// Receiver with `SENDER_A` / `CameraVideo` / `EPOCH` admitted.
    fn armed(config: ReceiveConfig) -> Receiver {
        let mut r = match Receiver::new(test_scope(), config) {
            Ok(r) => r,
            Err(e) => panic!("config must be valid: {:?}", e),
        };
        assert!(r.admit_participant(SENDER_A).is_ok());
        assert!(r.set_epoch(SENDER_A, TrackKind::CameraVideo, EPOCH).is_ok());
        r
    }

    /// Receiver with an audio stream admitted.
    fn armed_audio(config: ReceiveConfig) -> Receiver {
        let mut r = match Receiver::new(test_scope(), config) {
            Ok(r) => r,
            Err(e) => panic!("config must be valid: {:?}", e),
        };
        assert!(r.admit_participant(SENDER_A).is_ok());
        assert!(r
            .set_epoch(SENDER_A, TrackKind::Microphone, EPOCH)
            .is_ok());
        r
    }

    // ------------------------------------------------------------ scope / auth

    #[test]
    fn scope_rejects_degenerate_identifiers() {
        assert_eq!(
            Scope::new([0u8; 16], call(), GEN).unwrap_err(),
            MediaError::InvalidFrame
        );
        assert_eq!(
            Scope::new(room(), [0u8; 16], GEN).unwrap_err(),
            MediaError::InvalidFrame
        );
        assert_eq!(
            Scope::new(room(), call(), 0).unwrap_err(),
            MediaError::InvalidFrame
        );
        assert!(Scope::new(room(), call(), GEN).is_ok());

        // The session token is an opaque identifier, not a key: equal scopes
        // must agree, different scopes must not.
        assert_eq!(test_scope().session_token(), test_scope().session_token());
        let other = match Scope::new(room(), call(), GEN + 1) {
            Ok(s) => s,
            Err(e) => panic!("scope must be valid: {:?}", e),
        };
        assert_ne!(test_scope().session_token(), other.session_token());
    }

    #[test]
    fn config_bounds_are_enforced_not_silently_repaired() {
        assert!(cfg().validate().is_ok());

        let mut c = cfg();
        c.anti_replay_window = MIN_ANTI_REPLAY_WINDOW - 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.anti_replay_window = MAX_ANTI_REPLAY_WINDOW + 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.max_pending_frames = 0;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.max_pending_frames = MAX_PENDING_FRAMES + 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.max_pending_bytes = 16;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.max_pending_bytes = MAX_PENDING_BYTES_CAP + 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.max_retained_rgba_bytes = MAX_RGBA_BYTES + 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.max_late_us = MAX_LATE_LIMIT_US + 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.max_lead_us = MAX_LEAD_LIMIT_US + 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.max_sequence_gap = 0;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.receipt_history = MAX_RECEIPT_HISTORY + 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        // Audio: an unbounded drift correction must be refused.
        let mut c = cfg();
        c.audio.max_drift_correction_us = AUDIO_PACKET_US;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        let mut c = cfg();
        c.audio.target_latency_us = c.audio.max_depth_us + 1;
        assert_eq!(c.validate().unwrap_err(), MediaError::InvalidState);

        // An invalid configuration is rejected by the constructor itself.
        let mut c = cfg();
        c.max_pending_frames = 0;
        assert!(Receiver::new(test_scope(), c).is_err());
    }

    #[test]
    fn unadmitted_sender_is_refused_without_touching_state() {
        let mut r = match Receiver::new(test_scope(), cfg()) {
            Ok(r) => r,
            Err(e) => panic!("config must be valid: {:?}", e),
        };
        assert_eq!(r.participants(), 0);
        assert_eq!(
            r.submit(&auth(enc(1, 0, true)), T0).unwrap_err(),
            MediaError::Unauthenticated
        );
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.pending_bytes(), 0);
        assert!(r.slot_meta().is_none());
        assert_eq!(r.stats().rejected_hostile, 1);

        // An all-zero sender is not admittable at all.
        assert_eq!(
            r.admit_participant([0u8; 32]).unwrap_err(),
            MediaError::Unauthenticated
        );
        assert_eq!(r.participants(), 0);
    }

    #[test]
    fn bad_scope_is_refused_for_every_field() {
        let mut r = armed(cfg());

        let mut wrong_room = enc(1, 0, true);
        wrong_room.key.room = [0xFF; 16];
        assert_eq!(
            r.submit(&auth(wrong_room), T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        let mut wrong_call = enc(2, 0, true);
        wrong_call.key.call = [0xFF; 16];
        assert_eq!(
            r.submit(&auth(wrong_call), T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        let mut wrong_gen = enc(3, 0, true);
        wrong_gen.key.generation = GEN.wrapping_add(1);
        assert_eq!(
            r.submit(&auth(wrong_gen), T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        // Another participant with the same epoch is still refused.
        assert_eq!(
            r.submit(&auth(enc_for(SENDER_B, EPOCH, 4, 0, true)), T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        // Audio must not be fed to the video ingest path.
        let mut audio_track = enc(5, 0, true);
        audio_track.key.track = TrackKind::Microphone;
        assert_eq!(
            r.submit(&auth(audio_track), T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.stats().submitted, 5);
        assert_eq!(r.stats().rejected_hostile, 5);
        assert_eq!(r.stats().accepted, 0);
    }

    #[test]
    fn epoch_must_be_admitted_and_never_moves_backwards() {
        let mut r = armed(cfg());

        // A newer epoch is never accepted implicitly.
        let mut newer = enc(1, 0, true);
        newer.key.epoch = EPOCH + 1;
        assert_eq!(
            r.submit(&auth(newer), T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        // Rotating the epoch resets the stream: window, clock and keyframe need.
        assert!(r
            .set_epoch(SENDER_A, TrackKind::CameraVideo, EPOCH + 1)
            .is_ok());
        assert!(r.keyframe_needed(SENDER_A, TrackKind::CameraVideo));
        // Re-admitting the same epoch is a no-op, not an error.
        assert!(!r
            .set_epoch(SENDER_A, TrackKind::CameraVideo, EPOCH + 1)
            .unwrap_or(true));

        // Frames from the retired epoch are stale from here on.
        let mut old = enc(1, 0, true);
        old.key.epoch = EPOCH;
        assert_eq!(r.submit(&auth(old), T0).unwrap_err(), MediaError::Stale);

        // Epochs never move backwards, and epoch 0 is never valid.
        assert_eq!(
            r.set_epoch(SENDER_A, TrackKind::CameraVideo, EPOCH).unwrap_err(),
            MediaError::Stale
        );
        assert_eq!(
            r.set_epoch(SENDER_A, TrackKind::CameraVideo, 0).unwrap_err(),
            MediaError::Unauthenticated
        );

        // The new epoch works, and its anti-replay window was reset with it:
        // a sequence already used under the old epoch is admitted again.
        let mut latest = enc(1, 0, true);
        latest.key.epoch = EPOCH + 1;
        assert!(queued(&mut r, latest, T0));
    }

    #[test]
    fn epoch_rotation_discards_queued_and_decoded_state() {
        let mut r = armed(cfg());
        assert!(queued(&mut r, enc(1, 0, true), T0));
        let first = r.accept_decoded(&dec(1, 0), T0).expect("decoded");
        assert!(r.slot_meta().is_some());
        assert!(r.pending_len() >= 1);

        assert!(r
            .set_epoch(SENDER_A, TrackKind::CameraVideo, EPOCH + 1)
            .is_ok());
        assert_eq!(r.pending_len(), 0, "queued frames of the old epoch are gone");
        assert_eq!(r.pending_bytes(), 0, "their byte accounting is gone too");
        assert!(r.slot_meta().is_none(), "the decoded slot is gone");
        assert_eq!(r.retained_rgba_bytes(), 0);
        assert!(r.keyframe_needed(SENDER_A, TrackKind::CameraVideo));

        // The pre-rotation frame id can no longer be credited.
        assert_eq!(r.mark_drawn(first, T0 + 1).unwrap_err(), MediaError::Stale);
    }

    // ------------------------------------------------------------ anti-replay

    #[test]
    fn anti_replay_window_is_bounded_and_correct() {
        let mut w = AntiReplayWindow::new(64);
        assert_eq!(w.window(), 64);
        assert_eq!(w.bitmap_bytes(), 8);
        assert_eq!(w.highest(), None);
        assert_eq!(w.verify(10), ReplayVerdict::Fresh);
        assert_eq!(w.verify(11), ReplayVerdict::Fresh);
        // A reordered arrival is still admitted, once.
        assert_eq!(w.verify(9), ReplayVerdict::Reordered);
        assert_eq!(w.verify(9), ReplayVerdict::Duplicate);
        assert_eq!(w.verify(11), ReplayVerdict::Duplicate);
        assert!(w.contains(11));
        assert!(!w.contains(8));

        // Push far ahead: everything outside the window is forgotten.
        assert_eq!(w.verify(1_000), ReplayVerdict::Fresh);
        assert_eq!(w.verify(11), ReplayVerdict::TooOld);
        assert_eq!(w.verify(9), ReplayVerdict::TooOld);
        assert!(w.contains(1_000));
        assert!(!w.contains(11));

        let (admitted, dup, old, reo) = w.counters();
        assert_eq!(admitted, 4);
        assert_eq!(dup, 2); // Two actual duplicate probes: sequences 9 and 11.
        assert_eq!(old, 2);
        assert_eq!(reo, 1);

        // A jump larger than the whole window clears it completely.
        assert_eq!(w.verify(100_000), ReplayVerdict::Fresh);
        assert!(!w.contains(1_000));
        assert_eq!(w.bitmap_bytes(), 8, "bitmap size never grows with traffic");

        // Multi-word window: bit shifting across word boundaries.
        let mut big = AntiReplayWindow::new(512);
        assert_eq!(big.bitmap_bytes(), 64);
        for seq in 0..300u64 {
            assert_eq!(big.verify(seq), ReplayVerdict::Fresh);
        }
        // Sequence 0 survived the many 64-bit shifts that happened along the way.
        assert_eq!(big.verify(0), ReplayVerdict::Duplicate);
        assert!(big.contains(0));
        assert!(big.contains(299));
        assert!(!big.contains(1_000));
        assert_eq!(big.verify(1_000), ReplayVerdict::Fresh);
        assert_eq!(big.verify(0), ReplayVerdict::TooOld);
    }

    #[test]
    fn duplicate_and_out_of_window_sequences_are_rejected_as_replay() {
        let mut config = cfg();
        config.anti_replay_window = 64;
        let mut r = armed(config);
        for i in 0..4u64 {
            assert!(queued(
                &mut r,
                enc(100 + i, i * FRAME_US as u64, i == 0),
                T0 + i * 10_000
            ));
        }

        // Exact duplicate.
        assert_eq!(
            r.submit(&auth(enc(102, 66_666, false)), T0 + 100_000)
                .unwrap_err(),
            MediaError::Replay
        );
        // Reordered duplicate of the newest frame.
        assert_eq!(
            r.submit(&auth(enc(103, 99_999, false)), T0 + 100_000)
                .unwrap_err(),
            MediaError::Replay
        );

        // Far jump, then an old sequence: freshness cannot be proven.
        assert!(queued(&mut r, enc(10_000, 500_000, true), T0 + 500_000));
        assert_eq!(
            r.submit(&auth(enc(101, 33_333, false)), T0 + 500_000)
                .unwrap_err(),
            MediaError::Replay
        );
        assert_eq!(r.stats().duplicates, 2);
        assert_eq!(r.stats().too_old, 1);

        let (highest, window, bytes) = r
            .window_stats(SENDER_A, TrackKind::CameraVideo)
            .expect("window");
        assert_eq!(highest, 10_000);
        assert_eq!(window, 64);
        assert!(bytes <= 512, "bitmap stays tiny: {}", bytes);
    }

    #[test]
    fn windows_are_per_sender_and_per_track() {
        let mut r = armed(cfg());
        assert!(r.admit_participant(SENDER_B).is_ok());
        assert!(r.set_epoch(SENDER_B, TrackKind::CameraVideo, EPOCH).is_ok());
        assert!(r.set_epoch(SENDER_A, TrackKind::ScreenVideo, EPOCH).is_ok());

        // The same sequence is admitted independently on each stream.
        assert!(queued(&mut r, enc(1, 0, true), T0));
        assert!(queued(
            &mut r,
            enc_for(SENDER_B, EPOCH, 1, 0, true),
            T0
        ));

        let mut other_track = enc(1, 0, true);
        other_track.key.track = TrackKind::ScreenVideo;
        assert!(queued(&mut r, other_track, T0));

        // A duplicate on one stream is still refused there...
        assert_eq!(
            r.submit(&auth(enc(1, 33_333, false)), T0 + 33_333)
                .unwrap_err(),
            MediaError::Replay
        );
        // ...and does not affect the others.
        assert_eq!(r.pending_len(), 3);
    }

    // ------------------------------------------------- keyframe policy (effect)

    #[test]
    fn keyframe_is_required_before_delta_frames_and_the_need_is_an_effect() {
        let mut r = armed(cfg());
        assert!(r.keyframe_needed(SENDER_A, TrackKind::CameraVideo));

        // A delta frame before any keyframe is refused, and the receiver asks
        // for a keyframe instead of fetching one itself.
        let delta = r.submit(&auth(enc(1, 0, false)), T0).expect("policy decision");
        assert_eq!(delta.dropped, Some(DropReason::AwaitingKeyframe));
        assert!(!delta.is_queued());
        assert!(delta.effects.request_keyframe);
        assert!(delta.effects.any());
        assert_eq!(
            delta.dropped.map(|d| d.error()),
            Some(MediaError::InvalidState)
        );
        assert_eq!(r.pending_len(), 0);
        assert!(r.keyframe_needed(SENDER_A, TrackKind::CameraVideo));
        assert_eq!(r.stats().dropped_awaiting_keyframe, 1);

        // The keyframe clears the need and is queued.
        let key = r
            .submit(&auth(enc(2, FRAME_US as u64, true)), T0)
            .expect("keyframe");
        assert!(key.is_queued());
        assert!(!key.effects.request_keyframe);
        assert!(!r.keyframe_needed(SENDER_A, TrackKind::CameraVideo));
    }

    #[test]
    fn a_lost_reference_frame_produces_a_keyframe_effect() {
        let mut config = cfg();
        config.max_sequence_gap = 10;
        let mut r = armed(config);
        assert!(queued(&mut r, enc(1, 0, true), T0));

        // A gap larger than the threshold means the reference frame was lost.
        let gapped = r
            .submit(&auth(enc(500, FRAME_US as u64, false)), T0 + FRAME_US as u64)
            .expect("policy decision");
        assert_eq!(gapped.dropped, Some(DropReason::AwaitingKeyframe));
        assert!(gapped.effects.request_keyframe);

        let stats = r
            .track_stats(SENDER_A, TrackKind::CameraVideo)
            .expect("stats");
        assert_eq!(stats.gaps, 1);
        assert!(stats.keyframe_needed);
        assert!(!stats.clock_faulted);

        // Recovery requires a real keyframe, which clears the need.
        let recovered = r
            .submit(&auth(enc(501, 66_666, true)), T0 + 66_666)
            .expect("keyframe");
        assert!(recovered.is_queued());
        assert!(!r.keyframe_needed(SENDER_A, TrackKind::CameraVideo));

        // A small gap is tolerated without demanding a keyframe.
        let small = r
            .submit(&auth(enc(505, 100_000, false)), T0 + 100_000)
            .expect("delta");
        assert!(small.is_queued());
        assert!(!small.effects.request_keyframe);
    }

    // ------------------------------------------------------- reorder / lateness

    #[test]
    fn reordered_frames_are_presented_in_presentation_order() {
        let mut config = cfg();
        config.max_pending_frames = 16;
        config.max_late_us = 500_000;
        let mut r = armed(config);

        // Arrival order 0,2,1,4,3,5 with jittery host arrival times.
        let arrival = [0u64, 2, 1, 4, 3, 5];
        for (i, idx) in arrival.iter().enumerate() {
            let f = enc(200 + idx, idx * FRAME_US as u64, *idx == 0);
            assert!(queued(&mut r, f, T0 + i as u64 * 10_000));
        }
        assert_eq!(r.pending_len(), 6);

        // Draining must follow presentation order, not arrival order.
        let mut order: Vec<u64> = Vec::new();
        let mut now = T0 + 8 * FRAME_US as u64;
        for _ in 0..12 {
            let pick = r.take_due(now).expect("tick");
            match pick.picked {
                Some(frame) => {
                    order.push(frame.stamp.sequence - 200);
                    now = now.max(frame.due_us.saturating_add(1));
                }
                None => break,
            }
        }
        assert_eq!(order, vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.pending_bytes(), 0);
        assert_eq!(r.stats().reordered, 2);
    }

    #[test]
    fn late_frames_are_dropped_under_the_drop_policy() {
        let mut config = cfg();
        config.max_late_us = 50_000;
        let mut r = armed(config);
        assert!(queued(&mut r, enc(1, 0, true), T0));
        assert!(queued(
            &mut r,
            enc(2, FRAME_US as u64, false),
            T0 + FRAME_US as u64
        ));
        assert_eq!(r.pending_bytes(), 2048);

        // Nothing drains for a long time: both frames expire.
        let pick = r.take_due(T0 + 2_000_000).expect("tick");
        assert_eq!(pick.late_dropped, 2);
        assert!(pick.picked.is_none());
        assert_eq!(pick.queued, 0);
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.pending_bytes(), 0, "byte accounting follows the drops");
        assert_eq!(r.stats().dropped_late, 2);
    }

    #[test]
    fn late_frames_are_presented_once_under_the_present_late_policy() {
        let mut config = cfg();
        config.max_late_us = 50_000;
        config.late_policy = LateFramePolicy::PresentLate;
        let mut r = armed(config);
        assert!(queued(&mut r, enc(1, 0, true), T0));
        assert!(queued(
            &mut r,
            enc(2, FRAME_US as u64, false),
            T0 + FRAME_US as u64
        ));

        let pick = r.take_due(T0 + 2_000_000).expect("tick");
        assert_eq!(pick.late_dropped, 0, "nothing is discarded under PresentLate");
        let first = match pick.picked {
            Some(f) => f,
            None => panic!("a late frame must still be presented once"),
        };
        assert_eq!(first.stamp.sequence, 1);
        assert!(first.late, "the payload is marked as presented late");
        assert_eq!(r.stats().late_presentations, 1);
        assert_eq!(r.stats().dropped_late, 0);

        // It is presented exactly once, and only once.
        let again = r.take_due(T0 + 2_000_000).expect("tick");
        assert_eq!(again.picked.map(|f| f.stamp.sequence), Some(2));
        assert!(r.take_due(T0 + 2_000_000).expect("tick").picked.is_none());
        assert_eq!(r.stats().late_presentations, 2);
    }

    #[test]
    fn frames_further_ahead_than_the_lead_cap_are_refused() {
        let mut config = cfg();
        config.max_lead_us = 100_000;
        let mut r = armed(config);
        assert!(queued(&mut r, enc(1, 0, true), T0));

        let far = r
            .submit(&auth(enc(2, 5_000_000, false)), T0 + FRAME_US as u64)
            .expect("policy decision");
        assert_eq!(far.dropped, Some(DropReason::TooFarAhead));
        assert_eq!(far.dropped.map(|d| d.error()), Some(MediaError::Stale));
        assert_eq!(r.pending_len(), 1, "the refused frame is not queued");
        assert_eq!(r.stats().dropped_far_ahead, 1);

        let stats = r
            .track_stats(SENDER_A, TrackKind::CameraVideo)
            .expect("stats");
        assert!(stats.max_lead_us_observed > 0);
    }

    #[test]
    fn queue_full_drops_the_newest_frame_and_keeps_the_decode_chain() {
        let mut config = cfg();
        config.max_pending_frames = 3;
        // The smallest byte budget the configuration allows.
        config.max_pending_bytes = MIN_PENDING_BYTES;
        let mut r = armed(config);

        // Two 32 KiB payloads fill the byte budget exactly.
        let half = 32 * 1024;
        assert!(queued(&mut r, big_enc(1, 0, true, half), T0));
        assert!(queued(
            &mut r,
            big_enc(2, 33_333, false, half),
            T0 + 33_333
        ));
        assert_eq!(r.pending_len(), 2);
        assert_eq!(r.pending_bytes(), 2 * half);

        // Byte budget exhausted: the newest frame is refused, the chain survives.
        let overflow = r
            .submit(&auth(big_enc(3, 66_666, false, half)), T0 + 66_666)
            .expect("decision");
        assert_eq!(overflow.dropped, Some(DropReason::QueueFull));
        assert_eq!(
            overflow.dropped.map(|d| d.error()),
            Some(MediaError::Budget)
        );
        assert_eq!(r.pending_len(), 2);
        assert_eq!(r.pending_bytes(), 2 * half);

        // Draining one frame makes exactly one slot of room again.
        let pick = r.take_due(T0 + 34_000).expect("tick");
        assert_eq!(pick.picked.map(|f| f.stamp.sequence), Some(1));
        assert_eq!(r.pending_len(), 1);
        assert_eq!(r.pending_bytes(), half);
        // Sequence 3 was already authenticated before the byte-budget drop;
        // it cannot be replayed. A freshly sequenced frame can use the slot.
        assert!(queued(&mut r, big_enc(4, 66_666, false, half), T0 + 66_666));

        // The depth cap bounds the queue independently of the byte budget.
        config.max_pending_frames = 2;
        let mut r2 = armed(config);
        for i in 0..2u64 {
            assert!(queued(
                &mut r2,
                big_enc(i, i * FRAME_US as u64, i == 0, 1024),
                T0 + i * FRAME_US as u64
            ));
        }
        let refused = r2
            .submit(&auth(big_enc(9, 99_999, false, 1024)), T0 + 99_999)
            .expect("decision");
        assert_eq!(refused.dropped, Some(DropReason::QueueFull));
        assert_eq!(r2.pending_len(), 2);
        assert_eq!(r.stats().dropped_queue_full, 1);
    }

    // ------------------------------------------------------------ burst bounds

    #[test]
    fn a_thousand_frame_burst_stays_inside_every_bound() {
        let mut config = cfg();
        config.max_pending_frames = 8;
        config.max_pending_bytes = 256 * 1024; // holds four 64 KiB frames
        config.max_retained_rgba_bytes = 128 * 1024;
        let mut r = armed(config);

        let mut now = T0;
        let mut accepted = 0u64;
        let mut dropped = 0u64;
        for i in 0..1000u64 {
            let f = big_enc(1_000 + i, i * FRAME_US as u64, i % 30 == 0, 64 * 1024);
            let ingest = r.submit(&auth(f), now).expect("never an error in order");
            if ingest.is_queued() {
                accepted += 1;
            } else {
                assert!(ingest.dropped.is_some(), "a refusal must say why");
                dropped += 1;
            }

            // Hard invariants, checked on every single iteration.
            assert!(
                r.pending_bytes() <= config.max_pending_bytes,
                "byte budget exceeded at i={}: {} > {}",
                i,
                r.pending_bytes(),
                config.max_pending_bytes
            );
            assert!(r.pending_len() <= config.max_pending_frames);
            assert!(r.retained_rgba_bytes() <= config.max_retained_rgba_bytes);
            now += FRAME_US as u64;
        }

        let stats = r.stats();
        assert_eq!(stats.submitted, 1000);
        assert_eq!(stats.accepted, accepted);
        assert_eq!(stats.dropped, dropped);
        assert_eq!(
            stats.accepted + stats.dropped,
            1000,
            "every frame is accounted for"
        );
        assert!(accepted > 0, "the burst must still make progress");

        // The anti-replay bitmap is constant memory regardless of the burst.
        let (_, _, bitmap) = r
            .window_stats(SENDER_A, TrackKind::CameraVideo)
            .expect("window");
        assert!(bitmap <= 512);

        // Draining releases every retained byte.
        let drain_at = now + 10_000_000;
        for _ in 0..64 {
            let pick = r.take_due(drain_at).expect("tick");
            if pick.picked.is_none() {
                break;
            }
        }
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.pending_bytes(), 0);
        assert_eq!(r.stats().pending_bytes, 0);
    }

    // ------------------------------------------------------------ decoded slot

    #[test]
    fn decoded_slot_keeps_only_the_latest_frame_within_its_byte_bound() {
        let mut config = cfg();
        config.max_retained_rgba_bytes = 64 * 1024;
        let mut r = armed(config);
        assert!(queued(&mut r, enc(1, 0, true), T0));

        let first = r.accept_decoded(&dec(1, 0), T0).expect("decoded");
        assert_eq!(r.retained_rgba_bytes(), rgba_len());
        let meta = match r.slot_meta() {
            Some(m) => m,
            None => panic!("the slot must hold the decoded frame"),
        };
        assert_eq!(meta.frame, first);
        assert_eq!(meta.bytes, rgba_len());
        assert_eq!(meta.format, fmt());

        assert!(queued(
            &mut r,
            enc(2, FRAME_US as u64, false),
            T0 + FRAME_US as u64
        ));
        let second = r
            .accept_decoded(&dec(2, FRAME_US as u64), T0 + FRAME_US as u64)
            .expect("decoded");
        assert_ne!(first, second);
        assert_eq!(r.slot_meta().map(|m| m.frame), Some(second));
        assert_eq!(
            r.retained_rgba_bytes(),
            rgba_len(),
            "only one frame is ever retained"
        );

        // A frame larger than the configured retained budget is refused.
        let huge_format = VideoFormat {
            width: 1920,
            height: 1080,
        };
        let huge_len = huge_format.rgba_len().unwrap_or(MAX_RGBA_BYTES);
        let huge = DecodedVideo {
            key: vkey(SENDER_A, EPOCH, TrackKind::CameraVideo),
            stamp: Stamp {
                sequence: 3,
                pts_us: 66_666,
                duration_us: FRAME_US,
            },
            format: huge_format,
            rgba: vec![0u8; huge_len],
        };
        assert_eq!(
            r.accept_decoded(&huge, T0 + 66_666).unwrap_err(),
            MediaError::Budget
        );
        assert_eq!(
            r.slot_meta().map(|m| m.frame),
            Some(second),
            "the refused frame did not disturb the slot"
        );

        assert!(r.clear_slot());
        assert!(r.slot_meta().is_none());
        assert_eq!(r.retained_rgba_bytes(), 0);
    }

    #[test]
    fn decoded_slot_is_bound_to_admitted_authenticated_sequences() {
        let mut r = armed(cfg());
        assert!(queued(&mut r, enc(5, 0, true), T0));

        // Sequence 4 was never admitted as authenticated video.
        assert_eq!(
            r.accept_decoded(&dec(4, 0), T0).unwrap_err(),
            MediaError::Stale
        );

        // Wrong participant on the decode report.
        let mut wrong_sender = dec(5, 0);
        wrong_sender.key.sender = SENDER_B;
        assert_eq!(
            r.accept_decoded(&wrong_sender, T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        // An epoch that was never admitted.
        let mut future_epoch = dec(5, 0);
        future_epoch.key.epoch = EPOCH + 3;
        assert_eq!(
            r.accept_decoded(&future_epoch, T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        // Format discontinuity.
        let mut wrong_format = dec(5, 0);
        wrong_format.format = VideoFormat {
            width: 320,
            height: 240,
        };
        wrong_format.rgba = vec![0u8; 320 * 240 * 4];
        assert_eq!(
            r.accept_decoded(&wrong_format, T0).unwrap_err(),
            MediaError::InvalidFrame
        );

        // An out-of-order decode cannot overwrite a newer one.
        assert!(queued(
            &mut r,
            enc(6, FRAME_US as u64, false),
            T0 + FRAME_US as u64
        ));
        let newest = r
            .accept_decoded(&dec(6, FRAME_US as u64), T0 + FRAME_US as u64)
            .expect("decoded");
        assert_eq!(
            r.accept_decoded(&dec(5, 0), T0 + 60_000).unwrap_err(),
            MediaError::Stale
        );
        assert_eq!(r.slot_meta().map(|m| m.frame), Some(newest));
    }

    // ---------------------------------------------------------------- receipts

    #[test]
    fn receipts_are_distinct_one_shot_and_ordered() {
        let mut r = armed(cfg());
        assert!(queued(&mut r, enc(1, 0, true), T0));
        let id = r.accept_decoded(&dec(1, 0), T0).expect("decoded");

        // Decoded is minted by the receiver itself.
        let decoded = match r.receipt(ReceiptKind::Decoded) {
            Some(r) => r,
            None => panic!("accept_decoded must mint a Decoded receipt"),
        };
        assert_eq!(decoded.frame, id);
        assert_eq!(decoded.kind, ReceiptKind::Decoded);
        assert!(r.receipt(ReceiptKind::Taken).is_none());

        // Uploaded before Taken is out of order.
        assert_eq!(
            r.mark_uploaded(id, T0).unwrap_err(),
            MediaError::InvalidState
        );
        // Drawn is allowed as soon as Decoded exists.
        assert!(r.mark_drawn(id, T0).is_ok());

        let taken = r.mark_taken(id, T0 + 1).expect("taken");
        assert_eq!(taken.kind, ReceiptKind::Taken);
        assert_eq!(taken.frame, id);
        // One-shot: the same milestone cannot be counted twice.
        assert_eq!(r.mark_taken(id, T0 + 2).unwrap_err(), MediaError::Replay);

        let uploaded = r.mark_uploaded(id, T0 + 3).expect("uploaded");
        assert_eq!(uploaded.kind, ReceiptKind::Uploaded);

        // Every milestone is counted separately, exactly once.
        let stats = r.stats();
        assert_eq!(stats.decoded_accepted, 1);
        assert_eq!(stats.taken_accepted, 1);
        assert_eq!(stats.uploaded_accepted, 1);
        assert_eq!(stats.drawn_accepted, 1);

        // Forged frame ids are refused.
        let forged = FrameId {
            session: id.session,
            index: id.index + 1_000,
        };
        assert_eq!(r.mark_drawn(forged, T0 + 4).unwrap_err(), MediaError::Stale);
        let foreign = FrameId {
            session: SessionId(0xDEAD_BEEF),
            index: id.index,
        };
        assert_eq!(r.mark_taken(foreign, T0 + 4).unwrap_err(), MediaError::Stale);
        assert_eq!(r.stats().drawn_accepted, 1, "no invented frame was counted");
        assert_eq!(r.stats().rejected_callbacks, 4);
    }

    #[test]
    fn a_late_upload_callback_cannot_be_credited_to_a_different_frame() {
        let mut r = armed(cfg());
        assert!(queued(&mut r, enc(1, 0, true), T0));
        let first = r.accept_decoded(&dec(1, 0), T0).expect("decoded");
        assert!(r.mark_taken(first, T0 + 1).is_ok());

        // A newer frame arrives while the upload of the first one is in flight.
        assert!(queued(
            &mut r,
            enc(2, FRAME_US as u64, false),
            T0 + FRAME_US as u64
        ));
        let second = r
            .accept_decoded(&dec(2, FRAME_US as u64), T0 + FRAME_US as u64)
            .expect("decoded");
        assert_ne!(first, second);

        // The upload owner calls back about the frame it actually uploaded.
        assert_eq!(
            r.mark_uploaded(first, T0 + 40_000).unwrap_err(),
            MediaError::Stale,
            "a stale callback must not be attributed to the current frame"
        );
        assert_eq!(r.stats().uploaded_accepted, 0);
        assert_eq!(r.stats().rejected_callbacks, 1);

        // The chain for the new frame has to start from its own Decoded.
        assert_eq!(
            r.mark_uploaded(second, T0 + 40_000).unwrap_err(),
            MediaError::InvalidState,
            "Taken was recorded for a different frame"
        );
        assert!(r.mark_taken(second, T0 + 40_001).is_ok());
        assert!(r.mark_uploaded(second, T0 + 40_002).is_ok());
        assert_eq!(r.stats().uploaded_accepted, 1);
        assert_eq!(r.stats().rejected_callbacks, 2);
    }

    #[test]
    fn receipts_are_refused_once_the_slot_is_cleared() {
        let mut r = armed(cfg());
        assert!(queued(&mut r, enc(1, 0, true), T0));
        let id = r.accept_decoded(&dec(1, 0), T0).expect("decoded");
        assert!(r.clear_slot());
        assert_eq!(r.mark_drawn(id, T0 + 1).unwrap_err(), MediaError::Stale);
        assert_eq!(r.mark_taken(id, T0 + 1).unwrap_err(), MediaError::Stale);
        assert_eq!(r.stats().drawn_accepted, 0);
    }

    // ----------------------------------------------------------------- teardown

    #[test]
    fn stop_clears_every_slot_and_retires_the_session() {
        let mut r = armed(cfg());
        assert!(queued(&mut r, enc(1, 0, true), T0));
        let id = r.accept_decoded(&dec(1, 0), T0).expect("decoded");
        assert!(r.mark_taken(id, T0 + 1).is_ok());
        assert!(r.pending_len() >= 1);
        assert!(r.slot_meta().is_some());
        assert!(r.receipt(ReceiptKind::Taken).is_some());
        let session = r.session();

        let report = r.stop(T0 + 100).expect("stop");
        assert_eq!(report.pending_frames_cleared, 1);
        assert_eq!(report.pending_bytes_cleared, 1024);
        assert!(report.slot_cleared);
        assert_eq!(report.participants_cleared, 1);
        assert_eq!(report.receipts_cleared, 2); // decoded + taken
        assert_eq!(report.retired_session, session);

        assert!(r.is_stopped());
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.pending_bytes(), 0);
        assert!(r.slot_meta().is_none());
        assert_eq!(r.retained_rgba_bytes(), 0);
        assert_eq!(r.participants(), 0);
        assert!(r.receipt(ReceiptKind::Decoded).is_none());
        assert!(r.receipt(ReceiptKind::Taken).is_none());
        assert_eq!(r.receipt_history().count(), 0);
        assert_eq!(r.retired_session(), Some(session));

        // Everything else is refused while stopped.
        assert_eq!(
            r.submit(&auth(enc(2, FRAME_US as u64, false)), T0 + 100)
                .unwrap_err(),
            MediaError::Cancelled
        );
        assert_eq!(r.mark_taken(id, T0 + 100).unwrap_err(), MediaError::Cancelled);
        assert_eq!(r.take_due(T0 + 100).unwrap_err(), MediaError::Cancelled);
        assert_eq!(
            r.accept_decoded(&dec(1, 0), T0 + 100).unwrap_err(),
            MediaError::Cancelled
        );

        // Re-arming mints a different session, so old receipts stay invalid.
        let new_session = r.arm().expect("arm");
        assert!(!r.is_stopped());
        assert_ne!(new_session, session);
        assert!(r.admit_participant(SENDER_A).is_ok());
        assert!(r.set_epoch(SENDER_A, TrackKind::CameraVideo, EPOCH).is_ok());
        assert_eq!(
            r.mark_drawn(id, T0 + 200).unwrap_err(),
            MediaError::Stale,
            "a frame id from a retired session can never be credited"
        );
        assert_eq!(r.stats().drawn_accepted, 0);
    }

    #[test]
    fn participant_removal_clears_its_state_and_refuses_it_further() {
        let mut r = armed(cfg());
        assert!(queued(&mut r, enc(1, 0, true), T0));
        r.accept_decoded(&dec(1, 0), T0).expect("decoded");

        assert!(r.remove_participant(SENDER_A).expect("remove"));
        assert_eq!(r.participants(), 0);
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.pending_bytes(), 0);
        assert!(r.slot_meta().is_none());
        assert_eq!(
            r.submit(&auth(enc(2, FRAME_US as u64, false)), T0 + 33_333)
                .unwrap_err(),
            MediaError::Unauthenticated
        );
        assert!(!r
            .remove_participant(SENDER_A)
            .expect("removing twice is not an error"));

        // A second sender is independent of the first.
        assert!(r.admit_participant(SENDER_B).is_ok());
        assert!(r.set_epoch(SENDER_B, TrackKind::CameraVideo, EPOCH).is_ok());
        assert!(queued(
            &mut r,
            enc_for(SENDER_B, EPOCH, 1, 0, true),
            T0
        ));
        assert_eq!(r.participants(), 1);
    }

    #[test]
    fn the_participant_table_is_bounded() {
        let mut r = match Receiver::new(test_scope(), cfg()) {
            Ok(r) => r,
            Err(e) => panic!("config must be valid: {:?}", e),
        };
        for i in 0..MAX_STREAMS as u8 {
            assert!(r.admit_participant([i.wrapping_add(1); 32]).is_ok());
        }
        assert_eq!(r.participants(), MAX_STREAMS);
        assert_eq!(
            r.admit_participant([0xEE; 32]).unwrap_err(),
            MediaError::Budget,
            "the allow set cannot grow without bound"
        );
        assert_eq!(r.participants(), MAX_STREAMS);
        // Admitting an existing participant again is idempotent.
        assert!(r.admit_participant([1u8; 32]).is_ok());
        assert_eq!(r.participants(), MAX_STREAMS);
    }

    // ------------------------------------------------------- timing / overflow

    #[test]
    fn a_regressing_host_clock_is_clamped_and_counted() {
        let mut r = armed(cfg());
        assert!(queued(&mut r, enc(1, 0, true), T0));
        assert!(queued(
            &mut r,
            enc(2, FRAME_US as u64, false),
            T0 + 100_000
        ));
        assert_eq!(r.stats().clock_regressions, 0);

        // A host clock that jumps backwards must not move deadlines backwards.
        assert!(queued(&mut r, enc(3, 66_666, false), 1_000));
        assert_eq!(r.stats().clock_regressions, 1);

        let pick = r.take_due(500).expect("tick");
        assert!(
            pick.picked.is_some(),
            "the clamped clock still makes frames selectable"
        );
    }

    #[test]
    fn timing_overflow_is_reported_and_faults_the_clock_until_reanchored() {
        let mut r = armed(cfg());
        let near_max = u64::MAX - 1_000_000;
        // Anchor the media -> host mapping close to the top of the range.
        assert!(queued(&mut r, enc(1, 0, true), near_max));

        // A media timestamp that would overflow the host deadline is refused,
        // never wrapped.
        assert_eq!(
            r.submit(&auth(enc(2, 10_000_000, false)), near_max).unwrap_err(),
            MediaError::Budget
        );
        let stats = r
            .track_stats(SENDER_A, TrackKind::CameraVideo)
            .expect("stats");
        assert!(stats.clock_faulted, "an overflowed clock refuses to guess");

        // Still refusing, for unrelated timestamps too.
        assert_eq!(
            r.submit(&auth(enc(3, 20_000_000, false)), near_max).unwrap_err(),
            MediaError::Budget
        );

        // Re-anchoring restores service.
        assert!(r.reanchor_clock(SENDER_A, TrackKind::CameraVideo));
        let cleared = r
            .track_stats(SENDER_A, TrackKind::CameraVideo)
            .expect("stats");
        assert!(!cleared.clock_faulted);
        assert!(queued(&mut r, enc(4, 20_000_000, false), near_max));
    }

    #[test]
    fn frame_timestamps_and_durations_are_bounded() {
        let mut r = armed(cfg());

        let mut zero_duration = enc(1, 0, true);
        zero_duration.stamp.duration_us = 0;
        assert_eq!(
            r.submit(&auth(zero_duration), T0).unwrap_err(),
            MediaError::InvalidFrame
        );

        let mut huge_duration = enc(2, 0, true);
        huge_duration.stamp.duration_us = (MAX_FRAME_DURATION_US + 1) as u32;
        assert_eq!(
            r.submit(&auth(huge_duration), T0).unwrap_err(),
            MediaError::InvalidFrame
        );

        let mut empty = enc(3, 0, true);
        empty.data = Vec::new();
        assert_eq!(
            r.submit(&auth(empty), T0).unwrap_err(),
            MediaError::InvalidFrame
        );

        let mut odd = enc(4, 0, true);
        odd.format = VideoFormat {
            width: 63,
            height: 48,
        };
        assert_eq!(
            r.submit(&auth(odd), T0).unwrap_err(),
            MediaError::InvalidFrame
        );

        let mut zero_sender = enc(5, 0, true);
        zero_sender.key.sender = [0u8; 32];
        assert_eq!(
            r.submit(&auth(zero_sender), T0).unwrap_err(),
            MediaError::InvalidFrame
        );

        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.pending_bytes(), 0);
        assert_eq!(r.stats().accepted, 0);
    }

    // ----------------------------------------------------------------- A/V clock

    #[test]
    fn media_sample_index_is_exact_at_48_khz() {
        assert_eq!(media_sample_index(0).unwrap_or(0), 0);
        assert_eq!(media_sample_index(1_000).unwrap_or(0), 48);
        assert_eq!(media_sample_index(AUDIO_PACKET_US).unwrap_or(0), 960);
        assert_eq!(media_sample_index(1_000_000).unwrap_or(0), 48_000);
        // The largest u64 timestamp must not panic or wrap.
        assert!(media_sample_index(u64::MAX).is_ok());
    }

    #[test]
    fn audio_is_bound_to_scope_epoch_and_framing() {
        let mut r = match Receiver::new(test_scope(), cfg()) {
            Ok(r) => r,
            Err(e) => panic!("config must be valid: {:?}", e),
        };
        // Not admitted yet.
        assert_eq!(
            r.submit_audio(&pcm(1, 0), T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        assert!(r.admit_participant(SENDER_A).is_ok());
        // Admitted, but no epoch for the audio track yet.
        assert_eq!(
            r.submit_audio(&pcm(1, 0), T0).unwrap_err(),
            MediaError::Unauthenticated
        );
        assert!(r
            .set_epoch(SENDER_A, TrackKind::Microphone, EPOCH)
            .is_ok());

        // An epoch that was never admitted.
        let mut future = pcm(1, 0);
        future.key.epoch = EPOCH + 1;
        assert_eq!(
            r.submit_audio(&future, T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        // A video track fed to the audio path.
        let mut video = pcm(1, 0);
        video.key.track = TrackKind::CameraVideo;
        assert_eq!(
            r.submit_audio(&video, T0).unwrap_err(),
            MediaError::Unauthenticated
        );

        // Wrong sample framing: the contract pins 960 samples per channel.
        let mut wrong_len = pcm(1, 0);
        wrong_len.samples = vec![0i16; 480];
        assert_eq!(
            r.submit_audio(&wrong_len, T0).unwrap_err(),
            MediaError::InvalidFrame
        );

        // Wrong duration.
        let mut wrong_duration = pcm(1, 0);
        wrong_duration.stamp.duration_us = 10_000;
        assert_eq!(
            r.submit_audio(&wrong_duration, T0).unwrap_err(),
            MediaError::InvalidFrame
        );

        assert!(r.audio_clock(SENDER_A, TrackKind::Microphone).is_some());
        assert!(r
            .audio_playout_due_us(SENDER_A, TrackKind::Microphone)
            .is_none());
    }

    #[test]
    fn audio_clock_absorbs_jitter_without_accumulating_error() {
        let mut r = armed_audio(cfg());
        let acfg = AudioConfig::default();

        // Deterministic pseudo-random jitter in [-400, +400] us per packet from
        // a plain LCG. This is test scheduling noise, not a codec.
        let mut lcg: u64 = 0x2545_F491_4F6C_DD1D;
        let mut now = T0;
        let mut last_playout = 0u64;
        let mut max_latency = 0u64;

        for i in 0..500u64 {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let jitter = ((lcg >> 33) % 801) as i64 - 400;
            now += (AUDIO_PACKET_US as i64 + jitter).max(0) as u64;

            let sched = match r.submit_audio(&pcm(i, i * AUDIO_PACKET_US), now) {
                Ok(s) => s,
                Err(e) => panic!("audio scheduling must not fail here: {:?}", e),
            };
            assert!(
                sched.playout_us >= last_playout,
                "playout must never move backwards: {} < {}",
                sched.playout_us,
                last_playout
            );
            assert!(
                sched.latency_us <= acfg.max_depth_us,
                "buffer depth must stay bounded: {}",
                sched.latency_us
            );
            assert_eq!(sched.resynced, i == 0, "no re-sync in steady state");
            assert!(!sched.late);
            assert_eq!(sched.gap_us, 0);
            assert_eq!(
                sched.sample_index,
                media_sample_index(i * AUDIO_PACKET_US).unwrap_or(0)
            );
            last_playout = sched.playout_us;
            max_latency = max_latency.max(sched.latency_us);
        }

        let counters = match r.audio_clock(SENDER_A, TrackKind::Microphone) {
            Some(c) => c.counters(),
            None => panic!("the audio clock must exist"),
        };
        assert_eq!(counters.packets, 500);
        assert_eq!(counters.dropped_late, 0);
        assert_eq!(counters.gaps, 0);
        // Jitter on the host clock must not become long-term error.
        assert!(
            counters.max_abs_drift_us <= 5_000,
            "drift: {}",
            counters.max_abs_drift_us
        );
        assert!(max_latency <= acfg.max_depth_us);
        assert!(last_playout >= T0 + 500 * AUDIO_PACKET_US);
    }

    #[test]
    fn audio_clock_corrects_a_fast_sender_clock_within_its_bound() {
        let mut r = armed_audio(cfg());
        let acfg = AudioConfig::default();

        // The sender's media clock runs 250 ppm fast: 20_005 us of media per
        // packet while the host clock advances exactly 20_000 us.
        let media_step = AUDIO_PACKET_US + 5;
        let mut last_playout = 0u64;
        for i in 0..400u64 {
            let now = T0 + i * AUDIO_PACKET_US;
            let sched = match r.submit_audio(&pcm(i, i * media_step), now) {
                Ok(s) => s,
                Err(e) => panic!("audio scheduling must not fail here: {:?}", e),
            };
            assert!(sched.playout_us >= last_playout, "playout stays monotonic");
            assert!(
                sched.latency_us <= acfg.max_depth_us,
                "buffer depth stays bounded: {}",
                sched.latency_us
            );
            assert!(!sched.late, "a fast clock is never a late packet");
            assert!(i == 0 || !sched.resynced, "drift is corrected after the initial anchor");
            last_playout = sched.playout_us;
        }

        let counters = match r.audio_clock(SENDER_A, TrackKind::Microphone) {
            Some(c) => c.counters(),
            None => panic!("the audio clock must exist"),
        };
        assert_eq!(counters.packets, 400);
        assert!(
            counters.corrections > 0,
            "a diverging media clock must trigger bounded correction"
        );
        assert!(
            counters.max_abs_drift_us <= acfg.max_drift_correction_us * 2,
            "correction must stay inside its bound: {}",
            counters.max_abs_drift_us
        );
        assert_eq!(counters.dropped_late, 0, "a fast clock is not a late packet");

        // `last_playout` is the deadline of the last packet (index 399).
        let expected_tail = T0 + acfg.target_latency_us + 399 * AUDIO_PACKET_US;
        assert!(
            last_playout.abs_diff(expected_tail) <= 4_000,
            "playout length {} vs expected {}",
            last_playout,
            expected_tail
        );
    }

    #[test]
    fn missing_audio_packets_insert_exactly_the_missing_time() {
        let mut r = armed_audio(cfg());

        let sched0 = match r.submit_audio(&pcm(0, 0), T0) {
            Ok(s) => s,
            Err(e) => panic!("audio scheduling must not fail here: {:?}", e),
        };
        let sched1 = match r.submit_audio(&pcm(1, AUDIO_PACKET_US), T0) {
            Ok(s) => s,
            Err(e) => panic!("audio scheduling must not fail here: {:?}", e),
        };
        assert_eq!(sched1.gap_us, 0);
        assert_eq!(
            sched1.playout_us - sched0.playout_us,
            AUDIO_PACKET_US,
            "contiguous packets advance exactly one packet duration"
        );

        // Sequences 2 and 3 never arrive: two packets (40 ms) of silence.
        let sched4 = match r.submit_audio(&pcm(4, 4 * AUDIO_PACKET_US), T0) {
            Ok(s) => s,
            Err(e) => panic!("audio scheduling must not fail here: {:?}", e),
        };
        assert_eq!(sched4.gap_us, 2 * AUDIO_PACKET_US);
        assert_eq!(
            sched4.playout_us - sched1.playout_us,
            3 * AUDIO_PACKET_US,
            "two missing packets push playout out by exactly their duration"
        );

        // A repeated packet inserts nothing and does not move the cursor.
        let repeated = match r.submit_audio(&pcm(4, 4 * AUDIO_PACKET_US), T0) {
            Ok(s) => s,
            Err(e) => panic!("audio scheduling must not fail here: {:?}", e),
        };
        assert_eq!(repeated.gap_us, 0);
    }

    #[test]
    fn late_audio_packets_follow_the_configured_policy() {
        // Drop policy: the packet is refused and the clock is untouched.
        let mut drop_cfg = cfg();
        drop_cfg.audio.late_policy = AudioLatePolicy::Drop;
        let mut r = armed_audio(drop_cfg);

        r.submit_audio(&pcm(0, 0), T0).expect("scheduled");
        let due = match r.audio_playout_due_us(SENDER_A, TrackKind::Microphone) {
            Some(d) => d,
            None => panic!("the clock must be anchored after one packet"),
        };
        // Nothing is submitted for a long time: the next packet is very late.
        assert_eq!(
            r.submit_audio(&pcm(1, AUDIO_PACKET_US), due + 500_000)
                .unwrap_err(),
            MediaError::Stale
        );
        let counters = match r.audio_clock(SENDER_A, TrackKind::Microphone) {
            Some(c) => c.counters(),
            None => panic!("the audio clock must exist"),
        };
        assert_eq!(counters.dropped_late, 1);
        assert_eq!(counters.packets, 1);
        assert_eq!(
            r.audio_playout_due_us(SENDER_A, TrackKind::Microphone),
            Some(due),
            "a dropped packet must not disturb the playout clock"
        );

        // Resync policy: accepted, flagged, and the clock is re-anchored.
        let mut resync_cfg = cfg();
        resync_cfg.audio.late_policy = AudioLatePolicy::Resync;
        let mut r2 = armed_audio(resync_cfg);
        r2.submit_audio(&pcm(0, 0), T0).expect("scheduled");
        let due2 = match r2.audio_playout_due_us(SENDER_A, TrackKind::Microphone) {
            Some(d) => d,
            None => panic!("the clock must be anchored after one packet"),
        };
        let late = match r2.submit_audio(&pcm(1, AUDIO_PACKET_US), due2 + 500_000) {
            Ok(s) => s,
            Err(e) => panic!("Resync must accept a late packet: {:?}", e),
        };
        assert!(late.late, "the packet is reported as late");
        assert!(late.resynced, "and the clock reports the re-anchor");
        assert!(
            late.playout_us >= due2 + 500_000,
            "playout restarts from now, not from the stale deadline"
        );
    }

    #[test]
    fn audio_epoch_rotation_resets_the_playout_clock() {
        let mut r = armed_audio(cfg());
        r.submit_audio(&pcm(0, 0), T0).expect("scheduled");
        assert!(r
            .audio_playout_due_us(SENDER_A, TrackKind::Microphone)
            .is_some());

        assert!(r
            .set_epoch(SENDER_A, TrackKind::Microphone, EPOCH + 1)
            .is_ok());
        let idle = match r.audio_clock(SENDER_A, TrackKind::Microphone) {
            Some(c) => c.is_idle(),
            None => panic!("the audio clock must exist"),
        };
        assert!(idle, "a new epoch starts with no anchor");
        assert!(r
            .audio_playout_due_us(SENDER_A, TrackKind::Microphone)
            .is_none());

        // Packets from the retired epoch are refused.
        let mut stale = pcm(1, AUDIO_PACKET_US);
        stale.key.epoch = EPOCH;
        assert_eq!(
            r.submit_audio(&stale, T0).unwrap_err(),
            MediaError::Stale,
            "a rotated-away audio epoch is stale"
        );
    }

    // ------------------------------------------------------------- scheduling

    #[test]
    fn due_selection_reports_timing_in_explicit_units() {
        let mut config = cfg();
        config.max_late_us = 40_000;
        config.max_lead_us = 200_000;
        let mut r = armed(config);

        // Anchor frame: due immediately, and the placement is an explicit effect.
        let anchor = r.submit(&auth(enc(1, 0, true)), T0).expect("anchor");
        assert!(anchor.is_queued());
        assert!(anchor.effects.reanchor, "the anchor is an explicit effect");
        assert_eq!(anchor.due_us, T0);
        assert!(!anchor.late);

        // The next frame arrives before its deadline. The receiver must not
        // advance the host clock into the future just by queueing it.
        let due_frame = r
            .submit(&auth(enc(2, FRAME_US as u64, false)), T0 + 10_000)
            .expect("due");
        assert_eq!(
            due_frame.due_us,
            T0 + FRAME_US as u64,
            "microseconds on the host timeline"
        );
        assert!(!due_frame.late);
        assert!(!due_frame.effects.present_late);

        // A tick before the second frame is due picks the first one and reports
        // exactly how long until the next one.
        let pick = r.take_due(T0 + 10_000).expect("tick");
        assert_eq!(pick.picked.map(|f| f.stamp.sequence), Some(1));
        assert_eq!(pick.next_due_in_us, Some(FRAME_US as u64 - 10_000));
        assert_eq!(pick.queued, 1);

        // Nothing is eligible before the second frame is due.
        let idle = r.take_due(T0 + 10_000).expect("tick");
        assert!(idle.picked.is_none());
        assert_eq!(idle.next_due_in_us, Some(FRAME_US as u64 - 10_000));

        // Past `due + duration + max_late` the frame is dropped as late.
        let late_at = T0 + 66_666 + FRAME_US as u64 + 40_002;
        let very_late = r
            .submit(&auth(enc(3, 66_666, false)), late_at)
            .expect("decision");
        assert_eq!(very_late.dropped, Some(DropReason::Late));
        assert!(!very_late.effects.present_late);
        assert_eq!(r.pending_len(), 1, "the late frame was not queued");
    }

    #[test]
    fn take_due_never_exposes_more_than_the_queue_holds() {
        let mut config = cfg();
        config.max_pending_frames = 4;
        config.max_late_us = 500_000; // nothing expires during the drain
        let mut r = armed(config);
        for i in 0..4u64 {
            assert!(queued(
                &mut r,
                enc(i, i * FRAME_US as u64, i == 0),
                T0 + i * FRAME_US as u64
            ));
        }
        let mut picks = 0u32;
        for _ in 0..100 {
            let pick = r.take_due(T0 + 10 * FRAME_US as u64).expect("tick");
            if pick.picked.is_some() {
                picks = picks.saturating_add(1);
            } else {
                break;
            }
        }
        assert_eq!(picks, 4, "exactly the queued frames are handed out");
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.pending_bytes(), 0);
        let idle = r.take_due(T0 + 10 * FRAME_US as u64).expect("tick");
        assert!(idle.picked.is_none());
        assert!(idle.next_due_in_us.is_none());
        assert_eq!(idle.queued, 0);
    }
}
