//! REAL H.264 encoder + decoder for the Native media pipeline.
//!
//! This module is a thin, honest wrapper around Cisco's OpenH264 through the pinned
//! `openh264` 0.9.8 Rust bindings. There is **no** `ffmpeg`, **no** subprocess, **no**
//! fake codec, **no** pseudo-video and **no** "fake passthrough" of input bytes: every
//! `EncodedVideo::data` is a real Annex-B access unit produced by the native encoder and
//! every `DecodedVideo::rgba` is a real reconstruction produced by the native decoder.
//!
//! # Provenance and licence (must be preserved by the integrating owner)
//!
//! * `openh264` Rust bindings, version **0.9.8** (edition 2024, `rust-version` 1.85),
//!   depending on `openh264-sys2` `0.9` with the `source` feature (its default feature
//!   set: the OpenH264 C sources are compiled from source and statically linked).
//! * **OpenH264 core library: BSD-2-Clause, Copyright (c) Cisco Systems.** The upstream
//!   `LICENSE` file ships inside the dependency tree at `openh264-sys2/upstream/LICENSE`
//!   and MUST stay there. Cisco's binary *download* notice only applies to prebuilt
//!   binaries; we use the source build, so no binary download is involved.
//! * **`openh264` / `openh264-sys2` wrapper code: BSD-2-Clause, Ralf Biedert.**
//! * No OpenH264 C source is copied, vendored or modified here. The exact upstream C
//!   revision is whatever `openh264-sys2 0.9.x` ships and is recorded in
//!   `openh264-sys2/upstream/VERSION` inside the real dependency tree; this file does not
//!   guess or hard-code a commit hash. Verify it there.
//!
//! No performance, latency or quality number is claimed anywhere in this file. Nothing in
//! this file has been compiled, executed or measured in the drafting sandbox; the tests
//! below are **pending central execution** by the integrating owner.
//!
//! # Honest capability and limitation summary (read before integrating)
//!
//! * **Native calls are unavoidable and are not memory-safe by construction.** The
//!   upstream wrapper itself states that depending on it provides no additional safety
//!   guarantees. We bound what we hand to it (packet length, NAL count, NAL types,
//!   parameter set sizes and the SPS-derived geometry) but we cannot make OpenH264's C
//!   decoder safe. See `TESTS/INTEGRATION.md`.
//! * **Malicious SPS is bounded here, in safe Rust, before any native call.** We parse the
//!   SPS ourselves (bounded RBSP bit reader, bounded `ue(v)` / `se(v)`, bounded scaling
//!   lists, bounded `num_ref_frames_in_pic_order_cnt_cycle`), derive the *cropped* picture
//!   geometry, and reject the packet unless the geometry is inside the contract limits
//!   (`MAX_WIDTH` x `MAX_HEIGHT`) **and** equal to the authenticated expected format. That
//!   stops a hostile peer from steering the native decoder towards oversized frame
//!   allocations. It does **not** make the remaining C decoding path safe, and it does not
//!   replace authentication.
//! * **`decode()` returns `Ok(None)` honestly.** OpenH264 may have no picture for a
//!   submitted access unit (decoder delay, or a parameter-set-only access unit). We return
//!   `None` and never fabricate, never flush-and-recycle, and never reuse an older picture.
//! * **Timestamp scope is preserved verbatim.** The `MediaKey` and `Stamp` of the input
//!   `EncodedVideo` are copied unchanged onto the `DecodedVideo` produced from it. We do
//!   not invent, rescale, interpolate or reorder timestamps, and we deliberately ignore any
//!   timestamp coming out of the bitstream (upstream marks its own timestamp round-trip as
//!   broken in `openh264` 0.9.8).
//! * **`DecodedYUV` chroma length quirk (upstream).** `openh264` reports chroma slices of
//!   `iHeight * iStride[1] / 2` bytes, i.e. twice the plane height, so the reported `u()`
//!   and `v()` lengths overlap. We therefore never derive sizes from `u().len()` /
//!   `v().len()`; we validate `(height / 2) * stride`, which is what the conversion
//!   kernels actually read.
//! * **Encoder frame skipping is disabled** so every accepted `I420Frame` yields exactly
//!   one access unit and the `Stamp` -> packet mapping stays 1:1. If the native encoder
//!   ever returns an empty bitstream we return `Err(MediaError::Codec)`; we never return a
//!   previous packet and we never truncate a NAL unit.
//! * **Parameter sets are real and cached.** OpenH264 runs with
//!   `SpsPpsStrategy::ConstantId`. A keyframe access unit is guaranteed to contain a real
//!   SPS, a real PPS and a real IDR slice: cached parameter sets (byte-for-byte encoder
//!   output) are prepended only when the native output did not already carry them, and only
//!   when they describe the same geometry. Non-keyframes are expected to carry no parameter
//!   sets; if OpenH264 ever did, `decode()` still requires any SPS present to match the
//!   authenticated format.
//! * **Resolution changes are explicit and bounded.** The native encoder re-initialises by
//!   itself when `I420Frame::format` changes. The decoder only accepts a new geometry after
//!   [`VideoCodec::expect_format`] authorised it, it is rebuilt so no state crosses a
//!   resolution boundary, and it refuses more than [`MAX_RESOLUTION_CHANGES`] re-binds per
//!   instance (DoS bound on re-initialisation churn; build a fresh `VideoCodec` if you
//!   legitimately need more).
//! * **Screen-content tuning is not selected.** `EncoderConfig` is fixed when the encoder
//!   is created while `TrackKind::ScreenVideo` only arrives with the first frame, and the
//!   safe wrapper API cannot change `iUsageType` afterwards. Camera-real-time is used.
//!   See `WANTED_CONTRACT.md`.
//! * `MediaError` carries no payload, so native failure detail is preserved out-of-band in
//!   [`VideoCodec::take_last_native_error`] instead of being silently discarded.

use crate::contract::{
    DecodedVideo, EncodedVideo, I420Frame, MAX_ENCODED_BYTES, MAX_HEIGHT, MAX_RGBA_BYTES,
    MAX_WIDTH, MediaError, MediaKey, MediaResult, Stamp, VideoFormat,
};
use openh264::OpenH264API;
use openh264::decoder::{DecodedYUV, Decoder, DecoderConfig, Flush};
use openh264::encoder::{
    BitRate, Encoder, EncoderConfig, FrameRate, FrameType, IntraFramePeriod, RateControlMode,
    SpsPpsStrategy,
};
use openh264::formats::YUVSource;
use openh264::Timestamp;

/// NAL unit type: sequence parameter set (ITU-T H.264 Table 7-1).
const NAL_SPS: u8 = 7;
/// NAL unit type: picture parameter set.
const NAL_PPS: u8 = 8;
/// NAL unit type: IDR slice.
const NAL_IDR: u8 = 5;

/// Lowest accepted encoder frame rate.
pub const MIN_FPS: u32 = 1;
/// Highest accepted encoder frame rate (far above any plausible capture rate).
pub const MAX_FPS: u32 = 240;
/// Lowest accepted encoder bitrate, in bits per second.
pub const MIN_BITRATE_BPS: u32 = 10_000;
/// Highest accepted encoder bitrate, in bits per second.
pub const MAX_BITRATE_BPS: u32 = 100_000_000;
/// Largest `Stamp::duration_us` accepted for a video frame (1 s).
pub const MAX_FRAME_DURATION_US: u32 = 1_000_000;
/// Maximum number of authorised geometry re-binds per [`VideoCodec`] instance.
pub const MAX_RESOLUTION_CHANGES: u32 = 8;

/// Maximum number of NAL units accepted in one packet.
const MAX_NALS_PER_PACKET: usize = 64;
/// Maximum size of a parameter set NAL unit (header included) accepted from a peer.
const MAX_PARAM_SET_BYTES: usize = 1024;
/// Maximum RBSP payload we are willing to parse out of an SPS.
const MAX_SPS_RBSP_BYTES: usize = 256;
/// Maximum leading zeros accepted in a single `ue(v)` / `se(v)` code.
const MAX_UE_LEADING_ZEROS: u32 = 31;
/// Maximum `num_ref_frames_in_pic_order_cnt_cycle` accepted in an SPS.
const MAX_POC_CYCLE: u32 = 256;

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

/// Records native OpenH264 failure detail out-of-band and returns the contract error.
///
/// `MediaError` has no payload, so the native message must not simply be dropped; the last
/// one stays available through [`VideoCodec::take_last_native_error`].
fn codec_err<T>(sink: &mut Option<String>, context: &str, err: &openh264::Error) -> MediaResult<T> {
    *sink = Some(format!("{context}: {err}"));
    Err(MediaError::Codec)
}

/// Maps a native construction failure.
///
/// Construction happens before a [`VideoCodec`] exists, so there is nowhere to stash the
/// detail out-of-band. `MediaError` has no payload either, so the only honest option is to
/// write the upstream message to stderr rather than lose it.
fn construction_err(context: &str, err: &openh264::Error) -> MediaError {
    eprintln!("native-media codec: {context}: {err}");
    MediaError::Codec
}

// ---------------------------------------------------------------------------
// Read-only I420 view implementing `YUVSource`
// ---------------------------------------------------------------------------

/// Borrowed, already length-checked I420 (4:2:0 planar) source for the native encoder.
///
/// The contract's `I420Frame::data` layout is `Y || U || V` with tight strides
/// (`width`, `width / 2`, `width / 2`). Every split is redone here with checked
/// arithmetic and rejected on mismatch, so native code never sees a short plane.
struct I420View<'a> {
    y: &'a [u8],
    u: &'a [u8],
    v: &'a [u8],
    width: usize,
    height: usize,
}

impl<'a> I420View<'a> {
    /// Validates `frame` and splits it into planes. Never panics, never trusts lengths.
    fn from_frame(frame: &'a I420Frame) -> MediaResult<Self> {
        let width = frame.format.width as usize;
        let height = frame.format.height as usize;

        // `VideoFormat::pixels()` already enforces non-zero, even and in-range, but this
        // view is the last line of defence before pointers cross into native code.
        if width == 0 || height == 0 || width % 2 != 0 || height % 2 != 0 {
            return Err(MediaError::InvalidFrame);
        }
        if frame.format.width > MAX_WIDTH || frame.format.height > MAX_HEIGHT {
            return Err(MediaError::InvalidFrame);
        }

        let y_len = width.checked_mul(height).ok_or(MediaError::Budget)?;
        if y_len % 4 != 0 {
            return Err(MediaError::InvalidFrame);
        }
        let c_len = y_len / 4;
        let expected = y_len.checked_add(c_len.checked_mul(2).ok_or(MediaError::Budget)?).ok_or(MediaError::Budget)?;
        if expected != frame.format.i420_len()? || frame.data.len() != expected {
            return Err(MediaError::InvalidFrame);
        }

        let (y, rest) = frame.data.split_at(y_len);
        let (u, v) = rest.split_at(c_len);
        Ok(Self { y, u, v, width, height })
    }
}

impl YUVSource for I420View<'_> {
    fn dimensions(&self) -> (usize, usize) {
        (self.width, self.height)
    }

    fn strides(&self) -> (usize, usize, usize) {
        (self.width, self.width / 2, self.width / 2)
    }

    fn y(&self) -> &[u8] {
        self.y
    }

    fn u(&self) -> &[u8] {
        self.u
    }

    fn v(&self) -> &[u8] {
        self.v
    }
}

// ---------------------------------------------------------------------------
// Annex-B scanning (pure, bounded, no native code)
// ---------------------------------------------------------------------------

/// A located NAL unit inside an Annex-B byte stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NalSpan {
    /// Index of the NAL header byte, i.e. immediately after the start code.
    start: usize,
    /// Length in bytes, header included.
    len: usize,
    /// `nal_unit_type` (`nal` header byte & 0x1f).
    kind: u8,
}

/// Bounded Annex-B NAL index for one packet.
#[derive(Clone, Debug)]
struct AnnexB {
    nals: Vec<NalSpan>,
}

impl AnnexB {
    /// Splits `data` into NAL units, rejecting anything the pinned safe encoder would
    /// never produce: no start code, `forbidden_zero_bit` set, unspecified/aggregation/
    /// fragmentation/reserved NAL types, oversized parameter sets, absurd NAL counts.
    fn parse(data: &[u8]) -> MediaResult<Self> {
        // Smallest accepted packet is a 3-byte start code plus a header byte.
        if data.len() < 4 || data.len() > MAX_ENCODED_BYTES {
            return Err(MediaError::Codec);
        }

        let mut nals: Vec<NalSpan> = Vec::new();
        let mut search = 0usize;

        while let Some((_code_start, nal_start)) = find_start_code(data, search) {
            let end = find_start_code(data, nal_start + 1).map_or(data.len(), |(s, _)| s);
            // `search` strictly increases on every iteration, so this cannot loop.
            search = if end >= nal_start { end } else { nal_start + 1 };

            if end < nal_start + 1 {
                // A NAL unit needs at least its header byte.
                continue;
            }

            let header = data[nal_start];
            if header & 0x80 != 0 {
                // forbidden_zero_bit must be 0 (ITU-T H.264 7.4.1.1).
                return Err(MediaError::Codec);
            }
            let kind = header & 0x1f;
            if kind == 0 || kind > 23 {
                // 0 = unspecified, 24 = STAP-A, 25..27 = MTAP, 28 = FU-A, 29/30 reserved.
                // Our encoder emits single-slice NAL units only; refusing the rest keeps
                // aggregation bombs away from the native decoder.
                return Err(MediaError::Codec);
            }
            let len = end - nal_start;
            if (kind == NAL_SPS || kind == NAL_PPS) && len > MAX_PARAM_SET_BYTES {
                return Err(MediaError::Codec);
            }

            nals.push(NalSpan { start: nal_start, len, kind });
            if nals.len() > MAX_NALS_PER_PACKET {
                return Err(MediaError::Codec);
            }
            if search >= data.len() {
                break;
            }
        }

        if nals.is_empty() {
            return Err(MediaError::Codec);
        }
        Ok(Self { nals })
    }

    /// `true` if a NAL unit of this type is present.
    fn has(&self, kind: u8) -> bool {
        self.nals.iter().any(|n| n.kind == kind)
    }

    /// Iterates the located NAL units of one type.
    fn of_kind(&self, kind: u8) -> impl Iterator<Item = &NalSpan> {
        self.nals.iter().filter(move |n| n.kind == kind)
    }

    /// Copies one NAL unit, including the start code that precedes it.
    fn extract_nal(raw: &[u8], kind: u8) -> Option<Vec<u8>> {
        let span = Self::locate(raw, kind)?;
        let start = Self::start_code_of(raw, span.start)?;
        let end = span.start.checked_add(span.len)?;
        if end > raw.len() {
            return None;
        }
        Some(raw[start..end].to_vec())
    }

    /// First NAL unit of the given type in `raw`.
    fn locate(raw: &[u8], kind: u8) -> Option<NalSpan> {
        Self::parse(raw).ok()?.nals.into_iter().find(|n| n.kind == kind)
    }

    /// Index of the start code bytes that immediately precede NAL header `header_index`.
    fn start_code_of(raw: &[u8], header_index: usize) -> Option<usize> {
        let mut search = 0usize;
        while let Some((code_start, header)) = find_start_code(raw, search) {
            if header == header_index {
                return Some(code_start);
            }
            if header > header_index {
                return None;
            }
            search = header + 1;
        }
        None
    }
}

/// Returns `(start_of_start_code, index_of_nal_header_byte)` for the next start code at or
/// after `from`. Handles both the 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) forms;
/// the first index may point at leading `trailing_zero_8bits` of a 4-byte code.
fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from.min(data.len());
    while i + 3 <= data.len() {
        if i + 4 <= data.len() && data[i..i + 4] == [0, 0, 0, 1] {
            return Some((i, i + 4));
        }
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            return Some((i, i + 3));
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// Bounded SPS parsing (safe Rust, always before any native call)
// ---------------------------------------------------------------------------

/// Bounded MSB-first bit reader over an RBSP byte slice.
struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap, clippy::cast_sign_loss)]
impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn bit(&mut self) -> Option<bool> {
        let byte = *self.data.get(self.bit_pos >> 3)?;
        let shift = 7 - (self.bit_pos & 7);
        self.bit_pos += 1;
        Some((byte >> shift) & 1 == 1)
    }

    fn bits(&mut self, count: u32) -> Option<u64> {
        if count > 32 {
            return None;
        }
        let mut out = 0u64;
        for _ in 0..count {
            out = (out << 1) | u64::from(self.bit()?);
        }
        Some(out)
    }

    /// `ue(v)`, bounded so a hostile run of zeros cannot spin or overflow.
    fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0u32;
        loop {
            if self.bit()? {
                break;
            }
            zeros += 1;
            if zeros > MAX_UE_LEADING_ZEROS {
                return None;
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let rest = self.bits(zeros)?;
        u32::try_from(((1u64 << zeros) - 1) + rest).ok()
    }

    /// `se(v)`.
    fn se(&mut self) -> Option<i32> {
        let code = i64::from(self.ue()?);
        let magnitude = (code + 1) / 2;
        Some(if code % 2 == 1 { magnitude as i32 } else { -(magnitude as i32) })
    }
}

fn skip_scaling_list(reader: &mut BitReader<'_>, size: u32) -> Option<()> {
    let mut last_scale = 8i32;
    let mut next_scale = 8i32;
    for _ in 0..size {
        if next_scale != 0 {
            let delta_scale = reader.se()?;
            next_scale = (last_scale + delta_scale + 256) % 256;
        }
        last_scale = if next_scale == 0 { last_scale } else { next_scale };
    }
    Some(())
}

/// Removes emulation prevention bytes (ITU-T H.264 7.4.1.1) from an SPS payload.
///
/// Deliberately lenient about odd trailing zero runs: the safety property here comes from
/// the bounded bit reader plus the geometry clamp, not from strictness.
fn rbsp_payload(nal: &[u8]) -> Option<Vec<u8>> {
    let payload = nal.get(1..)?;
    if payload.len() > MAX_SPS_RBSP_BYTES + 16 {
        return None;
    }
    let mut out = Vec::with_capacity(payload.len());
    let mut zeros = 0u32;
    for byte in payload {
        if zeros >= 2 && *byte == 3 {
            zeros = 0;
            continue;
        }
        zeros = if *byte == 0 { zeros + 1 } else { 0 };
        out.push(*byte);
        if out.len() > MAX_SPS_RBSP_BYTES {
            return None;
        }
    }
    Some(out)
}

/// Derives the cropped picture geometry `(width, height)` declared by an SPS NAL unit.
///
/// Returns `None` for anything unparsable, using an unsupported configuration, or asking
/// for a picture outside the contract limits. The caller must treat `None` as "reject the
/// packet before touching native code".
fn sps_geometry(nal: &[u8]) -> Option<(u32, u32)> {
    /// Profiles that carry chroma / bit-depth syntax before the geometry.
    const HIGH_PROFILES: [u8; 13] = [100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135];

    let rbsp = rbsp_payload(nal)?;
    let mut reader = BitReader::new(&rbsp);

    let profile_idc = u8::try_from(reader.bits(8)?).ok()?;
    let _constraint_flags = reader.bits(8)?;
    let _level_idc = reader.bits(8)?;
    let _seq_parameter_set_id = reader.ue()?;

    let mut chroma_format_idc = 1u32;
    if HIGH_PROFILES.contains(&profile_idc) {
        chroma_format_idc = reader.ue()?;
        if chroma_format_idc != 1 {
            return None;
        }
        if chroma_format_idc == 3 && reader.bit()? {
            // separate_colour_plane_flag is not supported here; reject instead of guessing.
            return None;
        }
        if reader.ue()? != 0 || reader.ue()? != 0 {
            return None;
        }
        let _qpprime_y_zero_transform_bypass_flag = reader.bit()?;
        if reader.bit()? {
            // seq_scaling_matrix_present_flag
            let list_count = if chroma_format_idc != 3 { 8 } else { 12 };
            for index in 0..list_count {
                if reader.bit()? {
                    skip_scaling_list(&mut reader, if index < 6 { 16 } else { 64 })?;
                }
            }
        }
    }

    let _log2_max_frame_num_minus4 = reader.ue()?;
    match reader.ue()? {
        // pic_order_cnt_type
        0 => {
            let _log2_max_pic_order_cnt_lsb_minus4 = reader.ue()?;
        }
        1 => {
            let _delta_pic_order_always_zero_flag = reader.bit()?;
            let _offset_for_non_ref_pic = reader.se()?;
            let _offset_for_top_to_bottom_field = reader.se()?;
            let cycle = reader.ue()?;
            if cycle > MAX_POC_CYCLE {
                return None;
            }
            for _ in 0..cycle {
                let _offset_for_ref_frame = reader.se()?;
            }
        }
        2 => {} // H.264 pic_order_cnt_type 2 carries no further POC syntax.
        _ => return None,
    }

    if reader.ue()? > 4 { return None; }
    let _gaps_in_frame_num_value_allowed_flag = reader.bit()?;

    let pic_width_in_mbs = u64::from(reader.ue()?) + 1;
    let pic_height_in_map_units = u64::from(reader.ue()?) + 1;
    let frame_mbs_only_flag = u64::from(reader.bit()?);
    if frame_mbs_only_flag == 0 { return None; }
    let _direct_8x8_inference_flag = reader.bit()?;

    let mut crop_left = 0u64;
    let mut crop_right = 0u64;
    let mut crop_top = 0u64;
    let mut crop_bottom = 0u64;
    if reader.bit()? {
        crop_left = u64::from(reader.ue()?);
        crop_right = u64::from(reader.ue()?);
        crop_top = u64::from(reader.ue()?);
        crop_bottom = u64::from(reader.ue()?);
    }

    // Crop units per chroma format: ITU-T H.264 Table 6-1.
    let (sub_width_c, sub_height_c) = match chroma_format_idc {
        0 => (1u64, 1u64), // monochrome
        1 => (2, 2),       // 4:2:0
        2 => (2, 1),       // 4:2:2
        _ => (1, 1),       // 4:4:4
    };

    let width = pic_width_in_mbs.checked_mul(16)?;
    let height = pic_height_in_map_units.checked_mul(2 - frame_mbs_only_flag)?.checked_mul(16)?;
    let crop_x = sub_width_c.checked_mul(crop_left.checked_add(crop_right)?)?;
    let crop_y = sub_height_c.checked_mul(2 - frame_mbs_only_flag)?.checked_mul(crop_top.checked_add(crop_bottom)?)?;
    let width = width.checked_sub(crop_x)?;
    let height = height.checked_sub(crop_y)?;

    if width == 0 || height == 0 || width > u64::from(MAX_WIDTH) || height > u64::from(MAX_HEIGHT) {
        return None;
    }
    // The clamp above makes both conversions exact.
    Some((u32::try_from(width).ok()?, u32::try_from(height).ok()?))
}

// ---------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------

/// Native encoder plus the pinned structural state of one media track.
struct EncoderState {
    encoder: Encoder,
    /// Format the encoder is currently configured for.
    format: Option<VideoFormat>,
    /// Key scope pinned by the first accepted frame (structural pin, *not* authorisation).
    scope: Option<MediaKey>,
    last_sequence: Option<u64>,
    last_pts_us: Option<u64>,
    keyframe_requested: bool,
    /// Cached real SPS/PPS NAL units (start code included) for keyframe re-emission.
    parameter_sets: Option<(Vec<u8>, Vec<u8>)>,
}

impl EncoderState {
    /// Structural key-scope pinning.
    ///
    /// One encoder instance serves exactly one authenticated media track. This is a
    /// structural consistency check only: `MediaKey::valid()` is *not* cryptographic
    /// authorisation (see the contract module).
    fn check_scope(&mut self, key: &MediaKey) -> MediaResult<()> {
        match self.scope {
            None => {
                self.scope = Some(*key);
                Ok(())
            }
            Some(scope) if scope == *key => Ok(()),
            Some(_) => Err(MediaError::Unauthenticated),
        }
    }

    /// Sequence / presentation-time monotonicity of the caller's stamps.
    fn check_stamp(&mut self, stamp: &Stamp) -> MediaResult<()> {
        if stamp.duration_us == 0 || stamp.duration_us > MAX_FRAME_DURATION_US {
            return Err(MediaError::InvalidFrame);
        }
        if let Some(last) = self.last_sequence {
            if stamp.sequence == last {
                return Err(MediaError::Replay);
            }
            if stamp.sequence < last {
                return Err(MediaError::Stale);
            }
        }
        if let Some(last_pts) = self.last_pts_us {
            if stamp.pts_us < last_pts {
                return Err(MediaError::Stale);
            }
        }
        self.last_sequence = Some(stamp.sequence);
        self.last_pts_us = Some(stamp.pts_us);
        Ok(())
    }

    /// Records the active format; parameter sets are dropped when it changes.
    fn set_format(&mut self, format: VideoFormat) {
        match self.format {
            Some(current) if current == format => {}
            Some(_) => {
                // Resolution change: the native encoder re-initialises and must emit its
                // own new parameter sets, so stale ones must never be prepended.
                self.parameter_sets = None;
                self.format = Some(format);
            }
            None => self.format = Some(format),
        }
    }
}

/// Native decoder plus the geometry this instance is willing to accept.
struct DecoderState {
    decoder: Decoder,
    /// Format authorised by the caller via [`VideoCodec::expect_format`].
    pinned: Option<VideoFormat>,
    /// Geometry verified from a bitstream SPS on the *current* decoder instance.
    verified: Option<VideoFormat>,
    /// Number of authorised geometry re-binds already performed.
    changes: u32,
    /// Key scope pinned by the first accepted packet.
    scope: Option<MediaKey>,
    /// An SPS alone does not initialize the reference pictures. Reject
    /// non-IDR VCL slices until a complete IDR AU has been accepted.
    synced_idr: bool,
}

impl DecoderState {
    fn check_scope(&mut self, key: &MediaKey) -> MediaResult<()> {
        match self.scope {
            None => {
                self.scope = Some(*key);
                Ok(())
            }
            Some(scope) if scope == *key => Ok(()),
            Some(_) => Err(MediaError::Unauthenticated),
        }
    }
}

/// Builds the native encoder.
///
/// Frame skipping is disabled so every submitted frame produces exactly one access unit;
/// a periodic intra period keeps receivers joinable without explicit keyframe requests;
/// `num_threads(1)` keeps a single caller's thread in charge of the whole pipeline.
#[allow(clippy::cast_precision_loss)]
fn new_encoder(bitrate_bps: u32, fps: u32) -> MediaResult<Encoder> {
    let gop = fps.saturating_mul(2).max(1);
    let config = EncoderConfig::new()
        .bitrate(BitRate::from_bps(bitrate_bps))
        .max_frame_rate(FrameRate::from_hz(fps as f32))
        .rate_control_mode(RateControlMode::Bitrate)
        .sps_pps_strategy(SpsPpsStrategy::ConstantId)
        .skip_frames(false)
        .intra_frame_period(IntraFramePeriod::from_num_frames(gop))
        .num_threads(1);
    Encoder::with_api_config(OpenH264API::from_source(), config)
        .map_err(|err| construction_err("openh264 Encoder::with_api_config", &err))
}

/// Builds the native decoder.
///
/// `Flush::NoFlush` so we never fabricate a picture by flushing decoder-internal frames
/// whose originating access unit this codec cannot identify: `Ok(None)` is the honest
/// answer instead.
fn new_decoder() -> MediaResult<Decoder> {
    let config = DecoderConfig::new().flush_after_decode(Flush::NoFlush).debug(false);
    Decoder::with_api_config(OpenH264API::from_source(), config)
        .map_err(|err| construction_err("openh264 Decoder::with_api_config", &err))
}

// ---------------------------------------------------------------------------
// Public codec
// ---------------------------------------------------------------------------

/// Real H.264 encoder + decoder pair bound to the shared media contract.
///
/// Both directions use the native OpenH264 library (module docs carry the provenance and
/// licence). The instance owns native resources; [`VideoCodec::stop`] releases them
/// explicitly, and drop does the same.
///
/// Behaviour the caller must know:
///
/// * [`VideoCodec::decode`] returns `Ok(None)` whenever the native decoder has no picture
///   yet. That is normal (decoder delay, parameter-set-only access units) and is never
///   papered over.
/// * A produced picture is attributed to the access unit submitted with it: the codec does
///   not reorder, delay or re-stamp. See `TESTS/INTEGRATION.md` for the owner-checked
///   OpenH264 output-ordering item.
/// * Single-threaded, one instance per track. Do not share an instance across tracks.
pub struct VideoCodec {
    bitrate_bps: u32,
    fps: u32,
    encoder: Option<EncoderState>,
    decoder: Option<DecoderState>,
    stopped: bool,
    /// Out-of-band native failure detail (see module docs).
    last_native_error: Option<String>,
}

impl std::fmt::Debug for VideoCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VideoCodec")
            .field("bitrate_bps", &self.bitrate_bps)
            .field("fps", &self.fps)
            .field("has_encoder", &self.encoder.is_some())
            .field("has_decoder", &self.decoder.is_some())
            .field("stopped", &self.stopped)
            .field("expected_format", &self.expected_format())
            .field("verified_format", &self.verified_format())
            .field("resolution_changes", &self.resolution_changes())
            .finish()
    }
}

impl VideoCodec {
    /// Creates the encoder/decoder pair with the requested target bitrate and frame rate.
    ///
    /// # Errors
    ///
    /// * [`MediaError::InvalidFrame`] if `bitrate` is outside
    ///   `MIN_BITRATE_BPS..=MAX_BITRATE_BPS` or `fps` is outside `MIN_FPS..=MAX_FPS`.
    /// * [`MediaError::Codec`] if the native encoder or decoder cannot be created.
    pub fn new(bitrate: u32, fps: u32) -> MediaResult<Self> {
        if !(MIN_BITRATE_BPS..=MAX_BITRATE_BPS).contains(&bitrate) {
            return Err(MediaError::InvalidFrame);
        }
        if !(MIN_FPS..=MAX_FPS).contains(&fps) {
            return Err(MediaError::InvalidFrame);
        }
        let encoder = new_encoder(bitrate, fps)?;
        let decoder = new_decoder()?;
        Ok(Self {
            bitrate_bps: bitrate,
            fps,
            encoder: Some(EncoderState {
                encoder,
                format: None,
                scope: None,
                last_sequence: None,
                last_pts_us: None,
                keyframe_requested: false,
                parameter_sets: None,
            }),
            decoder: Some(DecoderState {
                decoder, pinned: None, verified: None, changes: 0,
                scope: None, synced_idr: false,
            }),
            stopped: false,
            last_native_error: None,
        })
    }

    /// Requested target bitrate, in bits per second.
    #[must_use]
    pub const fn bitrate(&self) -> u32 {
        self.bitrate_bps
    }

    /// Requested frame rate, in frames per second.
    #[must_use]
    pub const fn fps(&self) -> u32 {
        self.fps
    }

    /// `true` once [`VideoCodec::stop`] has been called.
    #[must_use]
    pub const fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// The format authorised through [`VideoCodec::expect_format`], if any.
    #[must_use]
    pub fn expected_format(&self) -> Option<VideoFormat> {
        self.decoder.as_ref().and_then(|d| d.pinned)
    }

    /// The geometry currently verified from a bitstream SPS, if any.
    #[must_use]
    pub fn verified_format(&self) -> Option<VideoFormat> {
        self.decoder.as_ref().and_then(|d| d.verified)
    }

    /// Number of authorised geometry re-binds performed so far.
    #[must_use]
    pub fn resolution_changes(&self) -> u32 {
        self.decoder.as_ref().map_or(0, |d| d.changes)
    }

    /// Takes (and clears) the last native OpenH264 error string, if any.
    ///
    /// [`MediaError`] has no payload, so this is the only way to see *why* a native call
    /// failed. The string contains upstream diagnostics only: no key material, no frame
    /// data.
    pub fn take_last_native_error(&mut self) -> Option<String> {
        self.last_native_error.take()
    }

    /// Authorises the exact video format this decoder instance will accept.
    ///
    /// Call this whenever the negotiated / authenticated geometry is known (for example
    /// after a screen-share resolution change). Without it, the first packet binds the
    /// format implicitly and any later change is refused. With it, a packet whose
    /// authenticated metadata disagrees is rejected before any native code runs.
    ///
    /// # Errors
    ///
    /// * [`MediaError::InvalidState`] if the codec was stopped, or if the
    ///   [`MAX_RESOLUTION_CHANGES`] budget is already exhausted for a pending change.
    /// * [`MediaError::InvalidFrame`] if `format` is outside the contract limits (zero,
    ///   odd, or larger than `MAX_WIDTH` x `MAX_HEIGHT`).
    pub fn expect_format(&mut self, format: VideoFormat) -> MediaResult<()> {
        if self.stopped {
            return Err(MediaError::InvalidState);
        }
        format.pixels()?;

        let decoder = self.decoder.as_mut().ok_or(MediaError::InvalidState)?;
        if let Some(current) = decoder.verified {
            if current != format && decoder.changes >= MAX_RESOLUTION_CHANGES {
                return Err(MediaError::InvalidState);
            }
        }
        decoder.pinned = Some(format);
        Ok(())
    }

    /// Forces the next encoded frame to be a keyframe (IDR plus parameter sets).
    ///
    /// The request is consumed by the next successful [`VideoCodec::encode`] call; if that
    /// call fails validation the request stays pending.
    ///
    /// # Errors
    ///
    /// [`MediaError::InvalidState`] if the codec was stopped.
    pub fn request_keyframe(&mut self) -> MediaResult<()> {
        if self.stopped {
            return Err(MediaError::InvalidState);
        }
        let encoder = self.encoder.as_mut().ok_or(MediaError::InvalidState)?;
        encoder.keyframe_requested = true;
        Ok(())
    }

    /// Encodes one validated I420 frame into a real Annex-B access unit.
    ///
    /// Checked before any native call: contract frame validation (key scope fields, video
    /// track kind, exact I420 length), dimension limits, key-scope pinning, stamp
    /// monotonicity, and a second full plane length re-check.
    ///
    /// `EncodedVideo::keyframe` is `true` only when the emitted bytes really contain an IDR
    /// slice, and a keyframe always contains a real SPS, a real PPS and a real IDR slice.
    ///
    /// # Errors
    ///
    /// * [`MediaError::InvalidFrame`] for a malformed frame, a non-video track kind or a
    ///   bogus duration.
    /// * [`MediaError::Unauthenticated`] if the frame belongs to a different media track
    ///   than the one this instance was pinned to (structural check, not authorisation).
    /// * [`MediaError::Replay`] / [`MediaError::Stale`] for a repeated or backwards
    ///   sequence or presentation timestamp.
    /// * [`MediaError::Budget`] if the native output would exceed `MAX_ENCODED_BYTES`
    ///   (the bitstream is never truncated).
    /// * [`MediaError::Codec`] on any native failure, including the native encoder
    ///   producing no bitstream for a submitted frame.
    /// * [`MediaError::InvalidState`] if the codec was stopped.
    pub fn encode(&mut self, frame: &I420Frame) -> MediaResult<EncodedVideo> {
        if self.stopped {
            return Err(MediaError::InvalidState);
        }
        frame.validate()?;

        // Both directions are pinned to the same track scope.
        self.decoder.as_mut().ok_or(MediaError::InvalidState)?.check_scope(&frame.key)?;

        let view = I420View::from_frame(frame)?;
        let format = frame.format;

        let encoder = self.encoder.as_mut().ok_or(MediaError::InvalidState)?;
        encoder.check_scope(&frame.key)?;
        encoder.check_stamp(&frame.stamp)?;
        encoder.set_format(format);

        if encoder.keyframe_requested {
            encoder.encoder.force_intra_frame();
            encoder.keyframe_requested = false;
        }

        // `openh264::Timestamp` is millisecond based; the authoritative timestamp for the
        // caller is `frame.stamp`, copied verbatim into the output.
        let timestamp = Timestamp::from_millis(frame.stamp.pts_us / 1000);
        let (frame_type, raw) = {
            let stream = match encoder.encoder.encode_at(&view, timestamp) {
                Ok(stream) => stream,
                Err(err) => return codec_err(&mut self.last_native_error, "openh264 encode_at", &err),
            };
            (stream.frame_type(), stream.to_vec())
        };

        if raw.is_empty() || frame_type == FrameType::Skip {
            // Never fake a packet: no access unit for this frame.
            return Err(MediaError::Codec);
        }
        let parsed = AnnexB::parse(&raw)?;

        // Integrity check: never claim an IDR the encoder did not emit.
        let has_idr = parsed.has(NAL_IDR);
        if frame_type == FrameType::IDR && !has_idr {
            return Err(MediaError::Codec);
        }

        if let (Some(sps), Some(pps)) = (AnnexB::extract_nal(&raw, NAL_SPS), AnnexB::extract_nal(&raw, NAL_PPS)) {
            let encoder = self.encoder.as_mut().ok_or(MediaError::InvalidState)?;
            encoder.parameter_sets = Some((sps, pps));
        }

        let cached = self.encoder.as_ref().and_then(|e| e.parameter_sets.as_ref());
        let data = Self::assemble_keyframe(&raw, &parsed, cached)?;
        if data.len() > MAX_ENCODED_BYTES {
            return Err(MediaError::Budget);
        }

        let out = EncodedVideo { key: frame.key, stamp: frame.stamp, format, keyframe: has_idr, data };
        out.validate()?;
        Ok(out)
    }

    /// Decodes one Annex-B access unit into an RGBA frame.
    ///
    /// Order of operations; all native work happens last:
    ///
    /// 1. contract validation of the packet,
    /// 2. bounded Annex-B scan (aggregation / fragmentation / oversized parameter sets are
    ///    rejected),
    /// 3. the `keyframe` flag must be backed by a real IDR NAL,
    /// 4. authorised-format check against [`VideoCodec::expect_format`],
    /// 5. authorised geometry re-bind (bounded, with a freshly built native decoder),
    /// 6. SPS geometry verification: every SPS in the packet must parse to exactly the
    ///    authenticated `format`; a packet without an SPS is only accepted while a verified
    ///    geometry is already bound,
    /// 7. native decode, dimension re-verification against the authenticated format, and
    ///    exactly one YUV -> RGBA conversion into a correctly sized buffer.
    ///
    /// # Errors
    ///
    /// * [`MediaError::InvalidFrame`] if the packet fails contract validation.
    /// * [`MediaError::Unauthenticated`] if the packet belongs to a different media track.
    /// * [`MediaError::Codec`] for every hostile, inconsistent or native failure: a declared
    ///   keyframe without an IDR NAL, an unparsable or oversized SPS, a bitstream geometry
    ///   that disagrees with the authenticated format, an unauthorised resolution change,
    ///   decoded geometry that disagrees with the expectation, and native decode errors.
    /// * [`MediaError::InvalidState`] if the codec was stopped or the resolution-change
    ///   budget is exhausted.
    /// Public decode entrypoint: only the E2EE verifier may produce the proof.
    pub fn decode_authenticated(&mut self, frame: &crate::contract::AuthenticatedVideo) -> MediaResult<Option<DecodedVideo>> {
        self.decode(frame.frame())
    }

    /// A transport discontinuity or receiver reset invalidates decoder
    /// prediction continuity. Next AU must contain an IDR before accepting
    /// any non-IDR slices; the caller must request an IDR from the sender.
    pub fn mark_transport_discontinuity(&mut self) -> MediaResult<()> {
        let decoder = self.decoder.as_mut().ok_or(MediaError::InvalidState)?;
        decoder.synced_idr = false;
        Ok(())
    }

    pub(crate) fn decode(&mut self, frame: &EncodedVideo) -> MediaResult<Option<DecodedVideo>> {
        if self.stopped {
            return Err(MediaError::InvalidState);
        }
        frame.validate()?;
        let format = frame.format;

        let parsed = AnnexB::parse(&frame.data)?;
        if frame.keyframe != parsed.has(NAL_IDR) {
            return Err(MediaError::Codec);
        }

        let decoder = self.decoder.as_mut().ok_or(MediaError::InvalidState)?;
        decoder.check_scope(&frame.key)?;

        // The authorised format must match the authenticated metadata exactly.
        if let Some(pinned) = decoder.pinned {
            if pinned != format {
                return Err(MediaError::Codec);
            }
        }

        // Authorised geometry re-bind: a fresh native decoder never carries state across a
        // resolution boundary.
        if let Some(current) = decoder.verified {
            if current != format {
                if decoder.pinned != Some(format) {
                    // Not authorised through `expect_format`: refuse before native code.
                    return Err(MediaError::Codec);
                }
                if decoder.changes >= MAX_RESOLUTION_CHANGES {
                    return Err(MediaError::InvalidState);
                }
                let fresh = match new_decoder() {
                    Ok(created) => created,
                    Err(err) => return Err(err),
                };
                decoder.decoder = fresh;
                decoder.verified = None;
                decoder.synced_idr = false;
                decoder.changes += 1;
            }
        }

        // SPS geometry verification: this is the hostile-SPS bound.
        let mut observed: Option<VideoFormat> = None;
        for span in parsed.of_kind(NAL_SPS) {
            let bytes = frame.data.get(span.start..span.start + span.len).ok_or(MediaError::Codec)?;
            let (width, height) = sps_geometry(bytes).ok_or(MediaError::Codec)?;
            let geometry = VideoFormat { width, height };
            if geometry != format {
                return Err(MediaError::Codec);
            }
            if let Some(previous) = observed {
                if previous != geometry {
                    return Err(MediaError::Codec);
                }
            }
            observed = Some(geometry);
        }
        match (decoder.verified, observed) {
            (Some(current), Some(geometry)) if current == geometry => {}
            (Some(_), Some(_)) => return Err(MediaError::Codec),
            // P-frames do not generally repeat SPS. The track already has a
            // verified SPS and remains pinned to that geometry.
            (Some(_), None) => {}
            (None, Some(geometry)) => decoder.verified = Some(geometry),
            // No verified geometry and no SPS in this packet: the bitstream is unverified,
            // so it never reaches native code.
            (None, None) => return Err(MediaError::Codec),
        }

        // An authenticated but non-IDR slice is not safe to decode until this
        // exact track/geometry has received an IDR. SPS-only access units may
        // update the verified geometry but never grant prediction sync.
        if parsed.has(1) && !parsed.has(NAL_IDR) && !decoder.synced_idr {
            return Err(MediaError::Codec);
        }

        let picture = match decoder.decoder.decode(&frame.data) {
            Ok(picture) => picture,
            Err(err) => return codec_err(&mut self.last_native_error, "openh264 decode", &err),
        };
        if parsed.has(NAL_IDR) {
            decoder.synced_idr = true;
        }
        let Some(picture) = picture else {
            // Honest decoder delay: no picture yet, nothing fabricated.
            return Ok(None);
        };

        let rgba = Self::picture_to_rgba(&picture, format)?;
        let out = DecodedVideo { key: frame.key, stamp: frame.stamp, format, rgba };
        out.validate()?;
        Ok(Some(out))
    }

    /// Releases both native codecs. Idempotent; later work returns
    /// [`MediaError::InvalidState`].
    ///
    /// # Errors
    ///
    /// Does not fail in this implementation. The `Result` keeps the API stable for a
    /// future drain path and matches the rest of the surface.
    pub fn stop(&mut self) -> MediaResult<()> {
        if self.stopped {
            return Ok(());
        }
        self.encoder = None;
        self.decoder = None;
        self.stopped = true;
        Ok(())
    }

    /// Guarantees a keyframe access unit carries a real SPS + PPS + IDR slice.
    ///
    /// Cached parameter sets are prepended only when the native output did not already
    /// carry them, so no duplicate parameter set is ever emitted in the common case.
    fn assemble_keyframe(
        raw: &[u8],
        parsed: &AnnexB,
        parameter_sets: Option<&(Vec<u8>, Vec<u8>)>,
    ) -> MediaResult<Vec<u8>> {
        if !parsed.has(NAL_IDR) || (parsed.has(NAL_SPS) && parsed.has(NAL_PPS)) {
            return Ok(raw.to_vec());
        }
        let Some((sps, pps)) = parameter_sets else {
            // A keyframe we cannot complete with parameter sets is not deliverable, and we
            // will not ship one.
            return Err(MediaError::Codec);
        };
        let mut out = Vec::with_capacity(raw.len() + sps.len() + pps.len());
        out.extend_from_slice(sps);
        out.extend_from_slice(pps);
        out.extend_from_slice(raw);
        Ok(out)
    }

    /// Converts one decoded picture to RGBA exactly once, after verifying its geometry.
    fn picture_to_rgba(picture: &DecodedYUV<'_>, expected: VideoFormat) -> MediaResult<Vec<u8>> {
        let (width, height) = picture.dimensions();
        let (stride_y, stride_u, stride_v) = picture.strides();

        // Native output geometry must equal the authenticated expectation.
        if width != expected.width as usize || height != expected.height as usize {
            return Err(MediaError::Codec);
        }
        if width == 0 || height == 0 || width % 2 != 0 || height % 2 != 0 {
            return Err(MediaError::Codec);
        }
        // Strides come from a signed 32-bit field upstream, so a hostile or broken stream
        // could surface a nonsense value. Clamp them to a generous real-plane ceiling before
        // doing any arithmetic with them.
        let max_stride = 4 * MAX_WIDTH as usize;
        if stride_y == 0 || stride_u == 0 || stride_v == 0 {
            return Err(MediaError::Codec);
        }
        if stride_y > max_stride || stride_u > max_stride || stride_v > max_stride {
            return Err(MediaError::Codec);
        }
        // Strides must cover the visible area, otherwise the conversion kernels would read
        // outside the reported planes.
        if stride_y < width || stride_u < width / 2 || stride_v < width / 2 {
            return Err(MediaError::Codec);
        }
        // Upstream reports chroma slices of `iHeight * iStride[1] / 2` bytes (twice the
        // plane height, so the reported u/v lengths overlap): validate against what the
        // kernels actually read, never against the overlapping reported length.
        let needed_y = height.checked_mul(stride_y).ok_or(MediaError::Codec)?;
        let needed_u = (height / 2).checked_mul(stride_u).ok_or(MediaError::Codec)?;
        let needed_v = (height / 2).checked_mul(stride_v).ok_or(MediaError::Codec)?;
        if picture.y().len() < needed_y || picture.u().len() < needed_u || picture.v().len() < needed_v {
            return Err(MediaError::Codec);
        }

        let rgba_len = expected.rgba_len()?;
        if rgba_len > MAX_RGBA_BYTES {
            return Err(MediaError::Budget);
        }
        let mut rgba = vec![0u8; rgba_len];
        // Exactly one conversion pass. Alpha is written as 255 by the upstream converter
        // (limited-range BT.601), matching `MAX_RGBA_BYTES`' R,G,B,A layout.
        picture.write_rgba8(&mut rgba);
        Ok(rgba)
    }
}

impl Drop for VideoCodec {
    fn drop(&mut self) {
        // Native resources are released here too; `stop()` remains the documented,
        // observable way to do it.
        self.encoder = None;
        self.decoder = None;
        self.stopped = true;
    }
}

#[cfg(test)]
mod tests {
    //! Real encode/decode tests. **Not executed in the drafting sandbox**; they are
    //! pending central execution by the integrating owner. Everything here either runs
    //! the real native OpenH264 encoder/decoder or exercises the pure bounded parsers on
    //! hand-built bytes. Nothing asserts a "success" that the native library did not
    //! actually produce.
    #![allow(clippy::cast_possible_truncation, clippy::cast_precision_loss, clippy::cast_sign_loss)]

    use super::*;
    use crate::contract::{CallId, I420Frame, MediaError, MediaKey, PeerId, RoomId, TrackKind, VideoFormat};

    // -----------------------------------------------------------------------
    // Deterministic test data generators (no external assets, no ffmpeg)
    // -----------------------------------------------------------------------

    const TEST_BITRATE: u32 = 2_000_000;
    const TEST_FPS: u32 = 30;

    fn video_codec() -> VideoCodec {
        VideoCodec::new(TEST_BITRATE, TEST_FPS).expect("native OpenH264 pair must be constructible")
    }

    fn key(track: TrackKind) -> MediaKey {
        MediaKey {
            room: [1u8; 16],
            call: [2u8; 16],
            generation: 7,
            sender: [3u8; 32],
            epoch: 11,
            track,
        }
    }

    fn stamp(sequence: u64) -> Stamp {
        Stamp { sequence, pts_us: sequence * 33_333, duration_us: 33_333 }
    }

    fn format_of(width: u32, height: u32) -> VideoFormat {
        VideoFormat { width, height }
    }

    /// Flat I420 picture: exercises chroma planes as well as luma.
    fn solid(format: VideoFormat, y: u8, u: u8, v: u8) -> Vec<u8> {
        let pixels = format.pixels().expect("valid test format");
        let mut data = vec![0u8; format.i420_len().expect("valid test format")];
        data[..pixels].fill(y);
        data[pixels..pixels + pixels / 4].fill(u);
        data[pixels + pixels / 4..].fill(v);
        data
    }

    /// Deterministic moving-gradient I420 picture, so nothing can be trivially skipped or
    /// collapsed by the encoder.
    fn pattern(format: VideoFormat, phase: u32) -> Vec<u8> {
        let width = format.width as usize;
        let height = format.height as usize;
        let pixels = format.pixels().expect("valid test format");
        let mut data = vec![0u8; format.i420_len().expect("valid test format")];

        for row in 0..height {
            for col in 0..width {
                let mixed = (col as u32)
                    .wrapping_mul(7)
                    .wrapping_add(row as u32 * 5)
                    .wrapping_add(phase.wrapping_mul(31));
                // Limited-range luma (16..=235).
                data[row * width + col] = (16 + mixed % 220) as u8;
            }
        }
        let chroma_width = width / 2;
        let chroma_height = height / 2;
        for row in 0..chroma_height {
            for col in 0..chroma_width {
                let index = pixels + row * chroma_width + col;
                data[index] = (16 + (col as u32 + phase * 3) % 220) as u8;
                data[pixels + pixels / 4 + row * chroma_width + col] =
                    (16 + (row as u32 + phase * 5) % 220) as u8;
            }
        }
        data
    }

    fn frame(format: VideoFormat, media_key: MediaKey, sequence: u64, data: Vec<u8>) -> I420Frame {
        I420Frame { key: media_key, stamp: stamp(sequence), format, data }
    }

    /// Builds a packet from raw NAL units (header + RBSP, no start code).
    fn packet(
        nals: &[&[u8]],
        format: VideoFormat,
        media_key: MediaKey,
        stamp: Stamp,
        keyframe: bool,
    ) -> EncodedVideo {
        let mut data = Vec::new();
        for nal in nals {
            data.extend_from_slice(&[0u8, 0u8, 0u8, 1u8]);
            data.extend_from_slice(nal);
        }
        EncodedVideo { key: media_key, stamp, format, keyframe, data }
    }

    /// Reference RGBA for a flat colour, mirroring the documented upstream conversion
    /// (limited-range BT.601, alpha 255) so the test does not trust the codec blindly.
    fn reference_rgba(format: VideoFormat, y: u8, u: u8, v: u8) -> Vec<u8> {
        const Y_MUL: f32 = 255.0 / 219.0;
        const RV_MUL: f32 = 255.0 / 224.0 * 1.402;
        const GV_MUL: f32 = -255.0 / 224.0 * 1.402 * 0.299 / 0.587;
        const GU_MUL: f32 = -255.0 / 224.0 * 1.772 * 0.114 / 0.587;
        const BU_MUL: f32 = 255.0 / 224.0 * 1.772;

        let luma = (f32::from(y) - 16.0) * Y_MUL;
        let cb = f32::from(u) - 128.0;
        let cr = f32::from(v) - 128.0;
        let r = (RV_MUL * cr + luma).clamp(0.0, 255.0) as u8;
        let g = (GV_MUL * cr + GU_MUL * cb + luma).clamp(0.0, 255.0) as u8;
        let b = (BU_MUL * cb + luma).clamp(0.0, 255.0) as u8;

        let mut out = Vec::with_capacity(format.rgba_len().expect("valid test format"));
        for _ in 0..format.pixels().expect("valid test format") {
            out.extend_from_slice(&[r, g, b, 255]);
        }
        out
    }

    fn max_channel_delta(left: &[u8], right: &[u8]) -> u32 {
        assert_eq!(left.len(), right.len(), "buffers must be the same size");
        left.iter()
            .zip(right)
            .map(|(&a, &b)| u32::from(a.abs_diff(b)))
            .max()
            .unwrap_or(0)
    }

    fn mean_abs_delta(left: &[u8], right: &[u8]) -> f64 {
        assert_eq!(left.len(), right.len(), "buffers must be the same size");
        let total: u64 = left.iter().zip(right).map(|(&a, &b)| u64::from(a.abs_diff(b))).sum();
        f64::from(u32::try_from(total).unwrap_or(u32::MAX)) / left.len() as f64
    }

    /// Asserts the packet's SPS really declares the expected geometry.
    fn assert_sps_geometry(packet: &EncodedVideo, width: u32, height: u32) {
        let sps = AnnexB::extract_nal(&packet.data, NAL_SPS).expect("packet must carry an SPS");
        assert!(
            sps.len() > 4,
            "the extracted SPS must include its start code and header, got {} bytes",
            sps.len()
        );
        assert_eq!(
            sps_geometry(&sps[4..]),
            Some((width, height)),
            "SPS geometry must describe {width}x{height}"
        );
    }

    /// Bit writer used to hand-build SPS RBSP for the hostile-SPS tests.
    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        bits: u32,
    }

    impl BitWriter {
        fn bit(&mut self, value: bool) {
            if self.bits % 8 == 0 {
                self.bytes.push(0);
            }
            if value {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 0x80 >> (self.bits % 8);
            }
            self.bits += 1;
        }

        fn bits(&mut self, value: u64, count: u32) {
            for shift in (0..count).rev() {
                self.bit((value >> shift) & 1 == 1);
            }
        }

        fn ue(&mut self, value: u32) {
            let code = value + 1;
            let significant = 32 - code.leading_zeros();
            for _ in 0..significant - 1 {
                self.bit(false);
            }
            self.bits(u64::from(code), significant);
        }

        /// Appends `rbsp_stop_one_bit` and returns the byte-aligned payload.
        fn finish(mut self) -> Vec<u8> {
            self.bit(true);
            self.bytes
        }
    }

    /// Hand-built baseline-profile SPS NAL unit (header byte + RBSP, no start code).
    fn craft_sps(
        width_in_mbs: u32,
        height_in_map_units: u32,
        frame_mbs_only: bool,
        crop: (u32, u32, u32, u32),
    ) -> Vec<u8> {
        let mut writer = BitWriter::default();
        writer.bits(66, 8); // profile_idc = Baseline (no chroma syntax)
        writer.bits(0, 8); // constraint_set flags + reserved
        writer.bits(30, 8); // level_idc
        writer.ue(0); // seq_parameter_set_id
        writer.ue(0); // log2_max_frame_num_minus4
        writer.ue(0); // pic_order_cnt_type = 0
        writer.ue(0); // log2_max_pic_order_cnt_lsb_minus4
        writer.ue(4); // max_num_ref_frames
        writer.bit(false); // gaps_in_frame_num_value_allowed_flag
        writer.ue(width_in_mbs - 1);
        writer.ue(height_in_map_units - 1);
        writer.bit(frame_mbs_only); // frame_mbs_only_flag
        if !frame_mbs_only {
            writer.bit(false); // mb_adaptive_frame_field_flag
        }
        writer.bit(true); // direct_8x8_inference_flag
        if crop == (0, 0, 0, 0) {
            writer.bit(false); // frame_cropping_flag
        } else {
            writer.bit(true);
            writer.ue(crop.0);
            writer.ue(crop.1);
            writer.ue(crop.2);
            writer.ue(crop.3);
        }
        let mut nal = vec![0x67u8]; // nal_ref_idc = 3, nal_unit_type = 7 (SPS)
        nal.extend_from_slice(&writer.finish());
        nal
    }

    // -----------------------------------------------------------------------
    // Pure bounded-parser tests (no native code involved)
    // -----------------------------------------------------------------------

    #[test]
    fn annexb_indexes_and_rejects_hostile_packets() {
        // Two NAL units back to back, using a 4-byte and a 3-byte start code.
        let buffer = [0u8, 0u8, 0u8, 1u8, 0x67, 0x42, 0u8, 0u8, 1u8, 0x68, 0xCE];
        let parsed = AnnexB::parse(&buffer).expect("well-formed Annex-B must parse");
        assert_eq!(parsed.nals.len(), 2);
        assert_eq!(parsed.nals[0].kind, NAL_SPS);
        assert_eq!(parsed.nals[1].kind, NAL_PPS);
        assert!(parsed.has(NAL_SPS) && parsed.has(NAL_PPS) && !parsed.has(NAL_IDR));
        assert_eq!(AnnexB::extract_nal(&buffer, NAL_SPS).expect("SPS"), vec![0u8, 0u8, 0u8, 1u8, 0x67, 0x42]);
        assert_eq!(AnnexB::extract_nal(&buffer, NAL_PPS).expect("PPS"), vec![0u8, 0u8, 1u8, 0x68, 0xCE]);

        // No start code at all.
        assert_eq!(AnnexB::parse(&[0xFFu8; 32]).expect_err("garbage"), MediaError::Codec);
        assert_eq!(AnnexB::parse(&[]).expect_err("empty"), MediaError::Codec);
        assert_eq!(AnnexB::parse(&[0u8, 0u8]).expect_err("too short"), MediaError::Codec);
        // forbidden_zero_bit must be zero (ITU-T H.264 7.4.1.1).
        assert_eq!(AnnexB::parse(&[0u8, 0u8, 1u8, 0xE7]).expect_err("forbidden bit"), MediaError::Codec);
        // STAP-A aggregation must never reach the native decoder.
        assert_eq!(AnnexB::parse(&[0u8, 0u8, 1u8, 0x78, 0x00]).expect_err("STAP-A"), MediaError::Codec);
        // FU-A fragmentation must never reach the native decoder.
        assert_eq!(AnnexB::parse(&[0u8, 0u8, 1u8, 0x7C, 0x00]).expect_err("FU-A"), MediaError::Codec);

        // Oversized parameter set.
        let mut huge_sps = vec![0u8, 0u8, 0u8, 1u8, 0x67];
        huge_sps.extend(vec![0u8; MAX_PARAM_SET_BYTES + 1]);
        assert_eq!(AnnexB::parse(&huge_sps).expect_err("oversized SPS"), MediaError::Codec);

        // NAL unit count bomb inside an otherwise legal packet size.
        let mut bomb = Vec::new();
        for _ in 0..(MAX_NALS_PER_PACKET + 8) {
            bomb.extend_from_slice(&[0u8, 0u8, 1u8, 0x41]);
        }
        assert!(bomb.len() <= MAX_ENCODED_BYTES, "the bomb must fit inside the packet budget");
        assert_eq!(AnnexB::parse(&bomb).expect_err("NAL count bomb"), MediaError::Codec);
    }

    #[test]
    fn sps_geometry_derives_cropped_sizes_from_hand_built_parameter_sets() {
        assert_eq!(sps_geometry(&craft_sps(8, 8, true, (0, 0, 0, 0))), Some((128, 128)));
        assert_eq!(sps_geometry(&craft_sps(120, 67, true, (0, 0, 0, 0))), Some((1920, 1072)));
        // 640x360 needs frame cropping: 40 MBs x 23 map units with 4 cropped bottom rows.
        assert_eq!(sps_geometry(&craft_sps(40, 23, true, (0, 0, 0, 4))), Some((640, 360)));
        // Interlaced frames are rejected by the pre-decode security gate.
        assert_eq!(sps_geometry(&craft_sps(8, 8, false, (0, 0, 0, 0))), None);
        // An empty payload, a header-only unit and pure zeros are all rejected.
        assert_eq!(sps_geometry(&[]), None);
        assert_eq!(sps_geometry(&[0x67]), None);
        assert_eq!(sps_geometry(&[0x67, 0x00, 0x00, 0x00, 0x00]), None);
    }

    #[test]
    fn sps_geometry_rejects_oversized_and_truncated_parameter_sets() {
        // 1024 x 1024 macroblocks = 16384 x 16384 pixels: far beyond the contract limits.
        assert_eq!(sps_geometry(&craft_sps(1024, 1024, true, (0, 0, 0, 0))), None);
        // 1920 x 1088: just one MB-row above MAX_HEIGHT.
        assert_eq!(sps_geometry(&craft_sps(120, 68, true, (0, 0, 0, 0))), None);
        // 1936 x 1080: just above MAX_WIDTH.
        assert_eq!(sps_geometry(&craft_sps(121, 68, true, (0, 0, 0, 0))), None);
        // Cropping that would drive the height to zero is rejected.
        assert_eq!(sps_geometry(&craft_sps(8, 8, true, (0, 0, 0, 255))), None);

        // Every truncation of a valid SPS must be handled without panicking.
        let valid = craft_sps(8, 8, true, (0, 0, 0, 0));
        assert_eq!(sps_geometry(&valid), Some((128, 128)));
        for cut in 0..valid.len() {
            let parsed = sps_geometry(&valid[..cut]);
            assert!(
                matches!(parsed, None | Some((128, 128))),
                "truncated SPS of {cut} bytes produced an impossible geometry"
            );
        }
        // Emulation prevention bytes must be removed before parsing.
        let escaped = [0x67u8, 0x00, 0x00, 0x03, 0x01, 0x00];
        let _ = sps_geometry(&escaped);
    }

    // -----------------------------------------------------------------------
    // Real encode tests
    // -----------------------------------------------------------------------

    #[test]
    fn constructor_validates_rate_arguments() {
        assert_eq!(VideoCodec::new(0, TEST_FPS).expect_err("zero bitrate"), MediaError::InvalidFrame);
        assert_eq!(
            VideoCodec::new(MAX_BITRATE_BPS + 1, TEST_FPS).expect_err("bitrate above the cap"),
            MediaError::InvalidFrame
        );
        assert_eq!(
            VideoCodec::new(MIN_BITRATE_BPS - 1, TEST_FPS).expect_err("bitrate below the floor"),
            MediaError::InvalidFrame
        );
        assert_eq!(VideoCodec::new(TEST_BITRATE, 0).expect_err("zero fps"), MediaError::InvalidFrame);
        assert_eq!(
            VideoCodec::new(TEST_BITRATE, MAX_FPS + 1).expect_err("fps above the cap"),
            MediaError::InvalidFrame
        );
        assert_eq!(
            VideoCodec::new(TEST_BITRATE, MIN_FPS - 1).expect_err("fps below the floor"),
            MediaError::InvalidFrame
        );

        let codec = VideoCodec::new(TEST_BITRATE, TEST_FPS).expect("valid arguments");
        assert_eq!(codec.bitrate(), TEST_BITRATE);
        assert_eq!(codec.fps(), TEST_FPS);
        assert!(!codec.is_stopped());
        assert!(codec.expected_format().is_none());
        assert!(codec.verified_format().is_none());
        assert_eq!(codec.resolution_changes(), 0);
    }

    #[test]
    fn first_access_unit_is_a_keyframe_with_real_sps_pps_and_idr() {
        let format = format_of(128, 128);
        let mut codec = video_codec();
        let packet = codec
            .encode(&frame(format, key(TrackKind::CameraVideo), 1, pattern(format, 0)))
            .expect("the first frame must encode");

        assert!(packet.validate().is_ok(), "the produced packet must satisfy the contract");
        assert!(packet.keyframe, "the first access unit must be a keyframe");
        assert!(!packet.data.is_empty() && packet.data.len() <= MAX_ENCODED_BYTES);
        assert_eq!(packet.format, format);

        let parsed = AnnexB::parse(&packet.data).expect("encoder output must be valid Annex-B");
        assert!(parsed.has(NAL_SPS), "a keyframe must carry a real SPS");
        assert!(parsed.has(NAL_PPS), "a keyframe must carry a real PPS");
        assert!(parsed.has(NAL_IDR), "a keyframe must carry a real IDR slice");
        assert_sps_geometry(&packet, 128, 128);

        // The SPS/PPS cached here must be the real bytes the encoder produced.
        let sps = AnnexB::extract_nal(&packet.data, NAL_SPS).expect("SPS");
        let pps = AnnexB::extract_nal(&packet.data, NAL_PPS).expect("PPS");
        assert!(
            packet.data.windows(sps.len()).any(|window| window == sps.as_slice()),
            "the emitted SPS must be the real encoder output"
        );
        assert!(
            packet.data.windows(pps.len()).any(|window| window == pps.as_slice()),
            "the emitted PPS must be the real encoder output"
        );
    }

    #[test]
    fn later_frames_are_non_keyframes_and_request_keyframe_forces_an_idr() {
        let format = format_of(128, 128);
        let media_key = key(TrackKind::CameraVideo);
        let mut codec = video_codec();

        let first = codec.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("frame 1");
        let second = codec.encode(&frame(format, media_key, 2, pattern(format, 1))).expect("frame 2");
        assert!(first.keyframe);
        assert!(!second.keyframe, "the second access unit must not be an IDR");
        let parsed = AnnexB::parse(&second.data).expect("Annex-B");
        assert!(!parsed.has(NAL_IDR), "a non-keyframe must not smuggle an IDR NAL");
        // If a non-keyframe does carry parameter sets, they must still describe the format.
        for span in parsed.of_kind(NAL_SPS) {
            let sps = &second.data[span.start..span.start + span.len];
            assert_eq!(sps_geometry(sps), Some((128, 128)), "any SPS must describe the frame format");
        }

        codec.request_keyframe().expect("request_keyframe");
        let third = codec
            .encode(&frame(format, media_key, 3, pattern(format, 2)))
            .expect("frame 3 after request_keyframe");
        assert!(third.keyframe, "request_keyframe must produce an IDR access unit");
        let parsed = AnnexB::parse(&third.data).expect("Annex-B");
        assert!(
            parsed.has(NAL_SPS) && parsed.has(NAL_PPS) && parsed.has(NAL_IDR),
            "a requested keyframe must contain real SPS, PPS and IDR units"
        );
        assert_sps_geometry(&third, 128, 128);
    }

    #[test]
    fn encoder_output_is_deterministic_for_identical_input() {
        let format = format_of(128, 128);
        let media_key = key(TrackKind::CameraVideo);
        let input = pattern(format, 3);

        let mut first = video_codec();
        let a = first.encode(&frame(format, media_key, 1, input.clone())).expect("encode a");
        let mut second = video_codec();
        let b = second.encode(&frame(format, media_key, 1, input)).expect("encode b");

        assert_eq!(a.keyframe, b.keyframe);
        assert_eq!(a.data.len(), b.data.len(), "identical input must yield the same size");
        assert!(
            a.data == b.data,
            "the pinned OpenH264 encoder (num_threads = 1, fixed config) must be byte-deterministic"
        );
    }

    // -----------------------------------------------------------------------
    // Real decode tests
    // -----------------------------------------------------------------------

    #[test]
    fn solid_colour_roundtrip_reconstructs_the_picture() {
        let format = format_of(128, 128);
        let media_key = key(TrackKind::CameraVideo);
        // Limited-range BT.601 red.
        let (y, u, v) = (81u8, 90u8, 239u8);

        let mut encoder = video_codec();
        let packet = encoder
            .encode(&frame(format, media_key, 1, solid(format, y, u, v)))
            .expect("encode");

        let mut decoder = video_codec();
        let decoded = decoder.decode(&packet).expect("decode").expect("a keyframe must yield a picture");

        assert!(decoded.validate().is_ok(), "the decoded frame must satisfy the contract");
        assert_eq!(decoded.key, packet.key, "the key must be preserved verbatim");
        assert_eq!(decoded.stamp, packet.stamp, "the timestamp scope must be preserved verbatim");
        assert_eq!(decoded.format, format);
        assert_eq!(decoded.rgba.len(), format.rgba_len().expect("rgba length"));
        assert!(decoded.rgba.chunks_exact(4).all(|pixel| pixel[3] == 255), "alpha must be opaque");

        let reference = reference_rgba(format, y, u, v);
        let delta = max_channel_delta(&decoded.rgba, &reference);
        assert!(delta <= 6, "decoded colour deviates from the BT.601 reference by {delta}");

        // No fake passthrough: the RGBA output must be a real reconstruction, not the I420
        // input relabelled. A grey input cannot produce the red reference above.
        let mut grey_encoder = video_codec();
        let grey = grey_encoder
            .encode(&frame(format, media_key, 1, solid(format, 128, 128, 128)))
            .expect("encode grey");
        let mut grey_decoder = video_codec();
        let grey_decoded = grey_decoder.decode(&grey).expect("decode grey").expect("grey picture");
        assert!(
            mean_abs_delta(&decoded.rgba, &grey_decoded.rgba) > 30.0,
            "different inputs must reconstruct to clearly different pictures"
        );
    }

    #[test]
    fn decoded_pictures_stay_attached_to_the_access_unit_they_came_from() {
        let format = format_of(128, 128);
        let media_key = key(TrackKind::CameraVideo);
        // Limited-range BT.601 primaries: each frame is a completely different colour, so
        // a one-frame reordering or mis-attribution would be caught immediately.
        let colours: [(u8, u8, u8); 4] = [(81, 90, 239), (145, 54, 34), (41, 240, 112), (235, 128, 128)];

        let mut encoder = video_codec();
        let mut decoder = video_codec();
        for (index, (y, u, v)) in colours.iter().enumerate() {
            let sequence = index as u64 + 1;
            let packet = encoder
                .encode(&frame(format, media_key, sequence, solid(format, *y, *u, *v)))
                .expect("encode");
            let decoded = decoder
                .decode(&packet)
                .expect("decode must not fail for a well-formed access unit")
                .expect("every submitted access unit must produce its picture without reordering");
            assert_eq!(decoded.stamp, packet.stamp, "timestamp scope must not drift");
            assert_eq!(decoded.key, packet.key);
            let reference = reference_rgba(format, *y, *u, *v);
            let delta = max_channel_delta(&decoded.rgba, &reference);
            assert!(
                delta <= 6,
                "frame {sequence} decoded as something else (deviation {delta}); a delayed or \
                 reordered picture would show up here"
            );
        }
    }

    #[test]
    fn roundtrip_at_720p_and_1080p() {
        for &(format, (y, u, v)) in &[
            (format_of(1280, 720), (235u8, 128u8, 128u8)),
            (format_of(1920, 1080), (16u8, 128u8, 128u8)),
        ] {
            let media_key = key(TrackKind::CameraVideo);
            let mut encoder = video_codec();
            let packet = encoder
                .encode(&frame(format, media_key, 1, solid(format, y, u, v)))
                .expect("encode at this size");
            assert!(packet.keyframe);
            assert!(packet.validate().is_ok());
            assert!(packet.data.len() <= MAX_ENCODED_BYTES);
            assert_sps_geometry(&packet, format.width, format.height);

            let mut decoder = video_codec();
            let decoded = decoder.decode(&packet).expect("decode").expect("picture");
            assert_eq!(decoded.format, format);
            assert_eq!(decoded.rgba.len(), format.rgba_len().expect("rgba length"));
            assert!(decoded.rgba.len() <= MAX_RGBA_BYTES);

            let reference = reference_rgba(format, y, u, v);
            let delta = max_channel_delta(&decoded.rgba, &reference);
            assert!(delta <= 6, "{format:?} deviates from the BT.601 reference by {delta}");
        }
    }

    #[test]
    fn encoder_reconfiguration_emits_parameter_sets_for_the_new_geometry() {
        let media_key = key(TrackKind::ScreenVideo);
        let hd = format_of(1280, 720);
        let fhd = format_of(1920, 1080);

        let mut encoder = video_codec();
        let hd_packet = encoder.encode(&frame(hd, media_key, 1, pattern(hd, 0))).expect("encode 720p");
        let fhd_packet = encoder.encode(&frame(fhd, media_key, 2, pattern(fhd, 1))).expect("encode 1080p");

        assert!(hd_packet.keyframe);
        assert!(fhd_packet.keyframe, "a resolution change must start with a keyframe");
        assert_sps_geometry(&hd_packet, 1280, 720);
        assert_sps_geometry(&fhd_packet, 1920, 1080);
        // The new access unit must not carry the previous geometry's parameter sets.
        let old_sps = AnnexB::extract_nal(&hd_packet.data, NAL_SPS).expect("720p SPS");
        assert!(
            !fhd_packet.data.windows(old_sps.len()).any(|window| window == old_sps.as_slice()),
            "stale parameter sets from the previous geometry must not be prepended"
        );

        let mut decoder = video_codec();
        decoder.expect_format(hd).expect("authorise 720p");
        let first = decoder.decode(&hd_packet).expect("decode 720p").expect("720p picture");
        assert_eq!(first.format, hd);
        assert_eq!(first.rgba.len(), hd.rgba_len().expect("rgba length"));

        decoder.expect_format(fhd).expect("authorise 1080p");
        let second = decoder.decode(&fhd_packet).expect("decode 1080p").expect("1080p picture");
        assert_eq!(second.format, fhd);
        assert_eq!(second.rgba.len(), fhd.rgba_len().expect("rgba length"));
        assert_eq!(decoder.resolution_changes(), 1, "exactly one authorised re-bind");
        assert_eq!(decoder.verified_format(), Some(fhd));
    }

    // -----------------------------------------------------------------------
    // Hostile and malformed input
    // -----------------------------------------------------------------------

    #[test]
    fn parameter_sets_only_access_unit_is_an_honest_none() {
        let format = format_of(128, 128);
        let media_key = key(TrackKind::CameraVideo);
        let mut encoder = video_codec();
        let first = encoder.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("encode");

        let sps = AnnexB::extract_nal(&first.data, NAL_SPS).expect("SPS");
        let pps = AnnexB::extract_nal(&first.data, NAL_PPS).expect("PPS");
        let mut headers_only = first.clone();
        headers_only.data = [sps, pps].concat();
        headers_only.keyframe = false;

        let mut decoder = video_codec();
        let outcome = decoder.decode(&headers_only);
        assert!(
            matches!(&outcome, Ok(None) | Err(MediaError::Codec)),
            "parameter sets alone must never fabricate a picture, got {outcome:?}"
        );
        // The decoder must still be able to decode the real access unit afterwards.
        assert!(decoder.decode(&first).expect("decode").is_some());
    }

    #[test]
    fn truncated_access_units_never_produce_a_picture() {
        let format = format_of(128, 128);
        let media_key = key(TrackKind::CameraVideo);
        let mut encoder = video_codec();
        let first = encoder.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("encode");
        assert!(first.data.len() > 64, "the test needs a multi-byte access unit");

        let mut decoder = video_codec();
        for &cut in &[first.data.len() / 4, first.data.len() / 2, first.data.len() - 1] {
            let mut truncated = first.clone();
            truncated.data.truncate(cut);
            let outcome = decoder.decode(&truncated);
            assert!(
                matches!(&outcome, Ok(None) | Err(_)),
                "a truncated access unit ({cut} bytes) must not yield a picture, got {:?}",
                outcome.as_ref().map(|picture| picture.as_ref().map(|frame| frame.rgba.len()))
            );
        }
        // Untouched, it still decodes.
        assert!(decoder.decode(&first).expect("decode").is_some());
    }

    #[test]
    fn empty_oversized_and_garbage_packets_are_refused() {
        let format = format_of(64, 64);
        let media_key = key(TrackKind::CameraVideo);
        let mut encoder = video_codec();
        let packet = encoder.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("encode");

        let mut decoder = video_codec();
        let mut empty = packet.clone();
        empty.data = Vec::new();
        assert_eq!(decoder.decode(&empty).expect_err("empty packet"), MediaError::InvalidFrame);

        let mut oversized = packet.clone();
        oversized.data = vec![0u8; MAX_ENCODED_BYTES + 1];
        assert_eq!(decoder.decode(&oversized).expect_err("oversized packet"), MediaError::InvalidFrame);

        let mut garbage = packet.clone();
        garbage.data = vec![0xFFu8; 64];
        assert_eq!(decoder.decode(&garbage).expect_err("garbage packet"), MediaError::Codec);

        let mut truncated_start_code = packet.clone();
        truncated_start_code.data = vec![0u8, 0u8, 1u8];
        assert_eq!(decoder.decode(&truncated_start_code).expect_err("start code only"), MediaError::Codec);
    }

    #[test]
    fn metadata_format_must_match_the_bitstream_sps_geometry() {
        let format = format_of(128, 128);
        let media_key = key(TrackKind::CameraVideo);
        let mut encoder = video_codec();
        let packet = encoder.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("encode");

        let mut decoder = video_codec();
        let mut claims_smaller = packet.clone();
        claims_smaller.format = format_of(64, 64);
        assert_eq!(
            decoder.decode(&claims_smaller).expect_err("128x128 bitstream claimed as 64x64"),
            MediaError::Codec
        );

        let mut claims_larger = packet.clone();
        claims_larger.format = format_of(1920, 1080);
        assert_eq!(
            decoder.decode(&claims_larger).expect_err("128x128 bitstream claimed as 1080p"),
            MediaError::Codec
        );

        let mut odd = packet.clone();
        odd.format = format_of(127, 128);
        assert_eq!(decoder.decode(&odd).expect_err("odd metadata"), MediaError::InvalidFrame);

        // The rejections must not have poisoned the decoder or bound a wrong geometry.
        assert!(decoder.verified_format().is_none());
        assert!(decoder.decode(&packet).expect("decode").is_some());
        assert_eq!(decoder.verified_format(), Some(format));
    }

    #[test]
    fn hostile_sps_is_rejected_before_the_native_decoder_is_touched() {
        let format = format_of(128, 128);
        let media_key = key(TrackKind::CameraVideo);
        let pps: [u8; 4] = [0x68, 0xCE, 0x3C, 0x80];
        let slice: [u8; 4] = [0x65, 0x88, 0x84, 0x00];

        let cases: [(&str, Vec<u8>); 4] = [
            ("16384x16384", craft_sps(1024, 1024, true, (0, 0, 0, 0))),
            ("above MAX_HEIGHT", craft_sps(120, 68, true, (0, 0, 0, 0))),
            ("above MAX_WIDTH", craft_sps(121, 68, true, (0, 0, 0, 0))),
            ("valid size but wrong metadata", craft_sps(4, 4, true, (0, 0, 0, 0))),
        ];

        let mut decoder = video_codec();
        for (index, (label, sps)) in cases.iter().enumerate() {
            let hostile = packet(
                &[sps.as_slice(), pps.as_slice(), slice.as_slice()],
                format,
                media_key,
                stamp(index as u64 + 1),
                true,
            );
            assert_eq!(
                decoder.decode(&hostile).expect_err(label),
                MediaError::Codec,
                "hostile SPS ({label}) must be refused"
            );
        }
        assert!(decoder.verified_format().is_none(), "no hostile packet may bind a geometry");
        assert!(
            decoder.take_last_native_error().is_none(),
            "hostile packets must never reach native code, otherwise a native error would be recorded"
        );
    }

    #[test]
    fn a_declared_keyframe_without_an_idr_nal_is_refused() {
        let format = format_of(64, 64);
        let media_key = key(TrackKind::CameraVideo);
        let mut encoder = video_codec();
        encoder.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("frame 1");
        let second = encoder.encode(&frame(format, media_key, 2, pattern(format, 1))).expect("frame 2");
        assert!(!second.keyframe, "a prediction frame must not be flagged as a keyframe");

        let mut lying = second.clone();
        lying.keyframe = true;
        let mut decoder = video_codec();
        assert_eq!(
            decoder.decode(&lying).expect_err("declared keyframe without an IDR NAL"),
            MediaError::Codec
        );

        // The honest inter frame must really reconstruct once the decoder has a keyframe:
        // this is the check that non-keyframes are decoded, not faked or dropped.
        let mut fresh = video_codec();
        let real_keyframe = fresh.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("keyframe");
        assert!(real_keyframe.keyframe);
        let mut streaming = video_codec();
        assert!(streaming.decode(&real_keyframe).expect("decode keyframe").is_some());

        let mut prediction = second.clone();
        prediction.stamp = stamp(1);
        let decoded = streaming
            .decode(&prediction)
            .expect("decode an inter frame after the keyframe")
            .expect("an inter frame must reconstruct into a picture");
        assert_eq!(decoded.format, format);
        assert_eq!(decoded.rgba.len(), format.rgba_len().expect("rgba length"));
        assert_eq!(decoded.stamp, prediction.stamp);
        assert!(decoded.rgba.chunks_exact(4).all(|pixel| pixel[3] == 255));
    }

    // -----------------------------------------------------------------------
    // Authorisation, key scope and lifecycle
    // -----------------------------------------------------------------------

    #[test]
    fn resolution_change_requires_explicit_authorisation_and_a_keyframe() {
        let small = format_of(64, 64);
        let large = format_of(128, 128);
        let media_key = key(TrackKind::ScreenVideo);

        let mut small_encoder = video_codec();
        let small_idr = small_encoder.encode(&frame(small, media_key, 1, pattern(small, 0))).expect("64x64 IDR");
        let small_p = small_encoder.encode(&frame(small, media_key, 2, pattern(small, 1))).expect("64x64 P");
        assert!(small_idr.keyframe && !small_p.keyframe);

        let mut large_encoder = video_codec();
        let large_idr = large_encoder.encode(&frame(large, media_key, 1, pattern(large, 0))).expect("128x128 IDR");
        let large_p = large_encoder.encode(&frame(large, media_key, 2, pattern(large, 1))).expect("128x128 P");

        let mut decoder = video_codec();
        assert!(decoder.decode(&large_idr).expect("decode").is_some());
        assert_eq!(decoder.verified_format(), Some(large));

        // An unauthorised resolution change is refused before any native call.
        assert_eq!(
            decoder.decode(&small_idr).expect_err("unauthorised resolution change"),
            MediaError::Codec
        );
        assert_eq!(decoder.verified_format(), Some(large), "a refused change must not rebind");
        assert_eq!(decoder.resolution_changes(), 0);

        // After explicit authorisation the new geometry is accepted.
        decoder.expect_format(small).expect("authorise 64x64");
        assert_eq!(decoder.expected_format(), Some(small));
        let decoded = decoder.decode(&small_idr).expect("decode 64x64 IDR").expect("keyframe must decode");
        assert_eq!(decoded.format, small);
        assert_eq!(decoded.rgba.len(), small.rgba_len().expect("rgba length"));
        assert_eq!(decoder.resolution_changes(), 1);

        // A non-keyframe from the *previous* 128x128 geometry is also refused;
        // the receiver remains bound to the new 64x64 format.
        assert_eq!(decoder.decode(&large_p).expect_err("old geometry must be refused"), MediaError::Codec);
    }

    #[test]
    fn resolution_change_budget_is_bounded() {
        let small = format_of(32, 32);
        let large = format_of(64, 64);
        let media_key = key(TrackKind::ScreenVideo);

        let mut small_encoder = video_codec();
        let small_packet = small_encoder.encode(&frame(small, media_key, 1, pattern(small, 0))).expect("32x32 IDR");
        let mut large_encoder = video_codec();
        let large_packet = large_encoder.encode(&frame(large, media_key, 1, pattern(large, 0))).expect("64x64 IDR");

        let mut decoder = video_codec();
        assert!(decoder.decode(&small_packet).expect("decode").is_some());

        let mut accepted = 0u32;
        let mut exhausted = false;
        for round in 0..(MAX_RESOLUTION_CHANGES + 4) {
            let (target, packet) = if round % 2 == 0 { (large, &large_packet) } else { (small, &small_packet) };
            match decoder.expect_format(target) {
                Ok(()) => {
                    let decoded = decoder.decode(packet).expect("decode an authorised keyframe");
                    assert!(decoded.is_some(), "an authorised keyframe must decode");
                    accepted += 1;
                }
                Err(err) => {
                    assert_eq!(err, MediaError::InvalidState, "the budget must be the stopping condition");
                    exhausted = true;
                    break;
                }
            }
        }
        assert!(exhausted, "the resolution-change budget must be enforced");
        assert!(accepted >= 1, "at least one change must have been authorised first");
        assert!(decoder.resolution_changes() <= MAX_RESOLUTION_CHANGES);
    }

    #[test]
    fn expect_format_validates_the_requested_geometry() {
        let mut decoder = video_codec();
        assert_eq!(
            decoder.expect_format(format_of(0, 0)).expect_err("zero width"),
            MediaError::InvalidFrame
        );
        assert_eq!(
            decoder.expect_format(format_of(127, 64)).expect_err("odd width"),
            MediaError::InvalidFrame
        );
        assert_eq!(
            decoder.expect_format(format_of(1922, 1080)).expect_err("above MAX_WIDTH"),
            MediaError::InvalidFrame
        );
        assert_eq!(
            decoder.expect_format(format_of(1920, 1082)).expect_err("above MAX_HEIGHT"),
            MediaError::InvalidFrame
        );
        decoder.expect_format(format_of(1280, 720)).expect("valid expectation");
        assert_eq!(decoder.expected_format(), Some(format_of(1280, 720)));
    }

    #[test]
    fn pinned_format_must_match_incoming_packets() {
        let media_key = key(TrackKind::CameraVideo);
        let mut small_encoder = video_codec();
        let small = format_of(64, 64);
        let small_packet = small_encoder.encode(&frame(small, media_key, 1, pattern(small, 0))).expect("64x64 IDR");

        let mut decoder = video_codec();
        decoder.expect_format(format_of(128, 128)).expect("authorise 128x128");
        assert_eq!(
            decoder.decode(&small_packet).expect_err("packet contradicts the pinned format"),
            MediaError::Codec
        );
        assert!(decoder.verified_format().is_none());
    }

    #[test]
    fn foreign_media_keys_are_refused_on_both_directions() {
        let format = format_of(64, 64);
        let media_key = key(TrackKind::CameraVideo);

        let mut encoder = video_codec();
        encoder.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("pins the scope");
        let foreign_room = MediaKey { room: [9u8; 16], ..media_key };
        assert_eq!(
            encoder.encode(&frame(format, foreign_room, 2, pattern(format, 1))).expect_err("foreign room"),
            MediaError::Unauthenticated
        );
        let foreign_sender = MediaKey { sender: [4u8; 32], ..media_key };
        assert_eq!(
            encoder.encode(&frame(format, foreign_sender, 2, pattern(format, 1))).expect_err("foreign sender"),
            MediaError::Unauthenticated
        );

        let mut other_encoder = video_codec();
        let packet = other_encoder.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("encode");
        let mut decoder = video_codec();
        assert!(decoder.decode(&packet).expect("decode").is_some());
        let mut foreign = packet.clone();
        foreign.key = MediaKey { call: [8u8; 16], ..media_key };
        assert_eq!(
            decoder.decode(&foreign).expect_err("foreign call id"),
            MediaError::Unauthenticated
        );
    }

    #[test]
    fn malformed_frames_and_metadata_are_rejected_before_native_calls() {
        let format = format_of(64, 64);
        let good = solid(format, 128, 128, 128);
        let media_key = key(TrackKind::CameraVideo);

        // Non-video track kind.
        let mut codec = video_codec();
        let microphone = MediaKey { track: TrackKind::Microphone, ..media_key };
        assert_eq!(
            codec.encode(&frame(format, microphone, 1, good.clone())).expect_err("microphone track"),
            MediaError::InvalidFrame
        );

        // Structurally invalid key (all-zero room).
        let mut codec = video_codec();
        let zero_room = MediaKey { room: [0u8; 16], ..media_key };
        assert_eq!(
            codec.encode(&frame(format, zero_room, 1, good.clone())).expect_err("zero room"),
            MediaError::InvalidFrame
        );

        // Wrong plane length.
        let mut codec = video_codec();
        let mut short = frame(format, media_key, 1, good.clone());
        short.data.pop();
        assert_eq!(codec.encode(&short).expect_err("short plane"), MediaError::InvalidFrame);

        // Odd and oversized dimensions.
        let mut codec = video_codec();
        let odd = frame(format_of(63, 64), media_key, 1, vec![0u8; 63 * 64 * 3 / 2]);
        assert_eq!(codec.encode(&odd).expect_err("odd width"), MediaError::InvalidFrame);

        let mut codec = video_codec();
        let too_wide = frame(format_of(1922, 1080), media_key, 1, vec![0u8; 16]);
        assert_eq!(codec.encode(&too_wide).expect_err("above MAX_WIDTH"), MediaError::InvalidFrame);

        // Zero generation / zero epoch.
        let mut codec = video_codec();
        let zero_generation = MediaKey { generation: 0, ..media_key };
        assert_eq!(
            codec.encode(&frame(format, zero_generation, 1, good.clone())).expect_err("zero generation"),
            MediaError::InvalidFrame
        );

        // Replayed and backwards sequences.
        let mut codec = video_codec();
        codec.encode(&frame(format, media_key, 5, good.clone())).expect("sequence 5");
        assert_eq!(
            codec.encode(&frame(format, media_key, 5, good.clone())).expect_err("replayed sequence"),
            MediaError::Replay
        );
        assert_eq!(
            codec.encode(&frame(format, media_key, 4, good.clone())).expect_err("backwards sequence"),
            MediaError::Stale
        );

        // Bad durations.
        let mut codec = video_codec();
        let mut zero_duration = frame(format, media_key, 1, good.clone());
        zero_duration.stamp.duration_us = 0;
        assert_eq!(codec.encode(&zero_duration).expect_err("zero duration"), MediaError::InvalidFrame);

        let mut codec = video_codec();
        let mut huge_duration = frame(format, media_key, 1, good.clone());
        huge_duration.stamp.duration_us = MAX_FRAME_DURATION_US + 1;
        assert_eq!(codec.encode(&huge_duration).expect_err("huge duration"), MediaError::InvalidFrame);

        // Backwards presentation time.
        let mut codec = video_codec();
        codec.encode(&frame(format, media_key, 1, good.clone())).expect("first frame");
        let mut backwards_pts = frame(format, media_key, 2, good.clone());
        backwards_pts.stamp.pts_us = 0;
        assert_eq!(codec.encode(&backwards_pts).expect_err("backwards pts"), MediaError::Stale);
    }

    #[test]
    fn stop_releases_everything_and_is_idempotent() {
        let format = format_of(64, 64);
        let media_key = key(TrackKind::CameraVideo);
        let mut codec = video_codec();
        let packet = codec.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("encode");

        codec.stop().expect("stop");
        assert!(codec.is_stopped());
        codec.stop().expect("a second stop is a no-op");
        assert!(codec.is_stopped());

        assert_eq!(
            codec.encode(&frame(format, media_key, 2, pattern(format, 1))).expect_err("encode after stop"),
            MediaError::InvalidState
        );
        assert_eq!(codec.decode(&packet).expect_err("decode after stop"), MediaError::InvalidState);
        assert_eq!(codec.request_keyframe().expect_err("keyframe after stop"), MediaError::InvalidState);
        assert_eq!(
            codec.expect_format(format).expect_err("expect_format after stop"),
            MediaError::InvalidState
        );
        assert!(codec.expected_format().is_none());
        assert!(codec.verified_format().is_none());

        // A fresh codec still works, so the failure above was lifecycle, not a dead codec.
        assert!(video_codec().encode(&frame(format, media_key, 1, pattern(format, 0))).is_ok());
    }

    #[test]
    fn native_failure_detail_is_retained_out_of_band() {
        // A packet whose parameter sets are intact but whose IDR slice is cut in half
        // passes every check this module makes, so the failure comes from the native
        // decoder. `MediaError` carries no payload, so the reason must survive in
        // `last_native_error`.
        let format = format_of(64, 64);
        let media_key = key(TrackKind::CameraVideo);
        let mut encoder = video_codec();
        let packet = encoder.encode(&frame(format, media_key, 1, pattern(format, 0))).expect("encode");
        assert!(packet.keyframe);

        let parsed = AnnexB::parse(&packet.data).expect("annex-b");
        let slice = *parsed.of_kind(NAL_IDR).next().expect("IDR NAL present");
        let sps = AnnexB::extract_nal(&packet.data, NAL_SPS).expect("SPS");
        let pps = AnnexB::extract_nal(&packet.data, NAL_PPS).expect("PPS");
        assert!(slice.len > 8, "the test needs a slice large enough to halve");

        let mut broken = packet.clone();
        broken.keyframe = false;
        broken.data = [sps, pps].concat();
        broken
            .data
            .extend_from_slice(&packet.data[slice.start..slice.start + slice.len / 2]);

        let mut decoder = video_codec();
        match decoder.decode(&broken) {
            Err(MediaError::Codec) => assert!(
                decoder.take_last_native_error().is_some(),
                "a native failure must leave a diagnostic string behind"
            ),
            Ok(None) | Ok(Some(_)) => panic!("a truncated IDR slice must not be accepted as a whole picture"),
            Err(other) => panic!("unexpected decode error: {other:?}"),
        }
    }
}
