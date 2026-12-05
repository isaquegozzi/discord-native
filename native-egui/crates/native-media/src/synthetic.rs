//! `synthetic.rs` — deterministic, offline media generators used to exercise
//! the media pipeline (timing, budgeting, decode/marker round-trips) without a
//! camera, microphone, screen capture, codec or network.
//!
//! Provenance: original code written for this project. No third-party code, no
//! copied tables, no network, no OS capture, no credentials, no codec. `std`
//! only.
//!
//! # What this is, and what it is NOT
//!
//! * `SyntheticVideo` renders a raw I420 test pattern (SMPTE-style luma bars, a
//!   bouncing motion box, and a robust 64-bit `sequence` + `pts_us` marker
//!   band) at a requested frame rate. It is a *pattern generator*, not a
//!   transmitter: nothing here encodes, sends, signs or authenticates anything.
//! * `SyntheticAudio` renders deterministic 48 kHz / 20 ms PCM with a 1 kHz
//!   pulse at the start of every second.
//! * No FPS, latency or throughput measurement is claimed or implied anywhere
//!   in this file. Pattern rendering is straightforward per-pixel work; treat it
//!   as test scaffolding, not as a performance path.
//!
//! # Marker robustness
//!
//! The marker band carries `sequence` (64 bits) and `pts_us` (64 bits), each as
//! 17 blocks of 8x8 luma: 1 block of magic, 8 blocks of sequence, 8 blocks of
//! pts. Each bit is a *full 8-pixel row* of the block at luma 235 (bit 1) or
//! 16 (bit 0), so every bit is an average of 64 pixels. Both endpoints of the
//! decision map to values that survive full-range *and* limited-range (TV
//! range 16..235) luma expansion, which is why [`read_rgba_marker`] can decide
//! with a fixed threshold on decoded RGBA. Blocks that land inside the
//! threshold dead band are reported as an error rather than guessed.
//!
//! # Timestamps
//!
//! * `pts_us = floor(1_000_000 * sequence / fps)` — drift-free, no
//!   accumulation error.
//! * `pts_us` is **strictly increasing**. A frame may never reuse the previous
//!   timestamp, so after `reconfigure` the source keeps its sequence counter and
//!   clamps `pts_us` to at least `previous_pts + 1`. The declared `duration_us`
//!   always follows the current frame rate; the only visible consequence is that
//!   the first frame after a frame-rate *increase* can sit as little as 1 us
//!   after its predecessor (every later frame is back on the new time grid).
//!   Rewinding or duplicating a timestamp is never an option.
//! * `stop()` is terminal: further `next_frame` / `reconfigure` calls return
//!   `MediaError::Cancelled`. `stop()` itself is idempotent.

use crate::contract::{
    AudioPcm, DecodedVideo, I420Frame, MediaError, MediaKey, MediaResult, Stamp, TrackKind, VideoFormat,
};

// ---------------------------------------------------------------------------
// Marker band geometry and encoding constants
// ---------------------------------------------------------------------------

/// Edge length of one marker block in pixels.
pub const MARKER_BLOCK: u32 = 8;
/// Distance between the left edges of two consecutive marker blocks.
/// The 8-pixel gap keeps neighbouring bits from bleeding into each other.
pub const MARKER_PITCH: u32 = MARKER_BLOCK * 2;
/// Left edge of the marker band.
pub const MARKER_X0: u32 = 8;
/// Top edge of the marker band.
pub const MARKER_Y0: u32 = 8;
/// Safety margin kept clear to the right/below of the band.
pub const MARKER_MARGIN: u32 = 8;
/// Magic byte that identifies the band as ours (8 bits).
pub const MARKER_MAGIC: u8 = 0xA5;
/// Luma written for a marker bit that decodes to 1 (studio white).
pub const MARKER_LUMA_ON: u8 = 235;
/// Luma written for a marker bit that decodes to 0 (studio black).
pub const MARKER_LUMA_OFF: u8 = 16;
/// Neutral chroma written under the marker band.
pub const MARKER_CHROMA: u8 = 128;
/// 1 magic block + 8 sequence blocks + 8 pts blocks.
pub const MARKER_BLOCK_COUNT: usize = 1 + 8 + 8;
/// Minimum width that can hold the whole marker band plus margins.
pub const MARKER_BAND_WIDTH: u32 =
    MARKER_X0 + MARKER_PITCH * (MARKER_BLOCK_COUNT as u32 - 1) + MARKER_BLOCK + MARKER_MARGIN;
/// Minimum height that can hold the marker band plus margins.
pub const MARKER_BAND_HEIGHT: u32 = MARKER_Y0 + MARKER_BLOCK + MARKER_MARGIN;
/// Decision threshold on decoded luma (mid grey).
pub const MARKER_THRESHOLD: u8 = 128;
/// Values within +/- this distance of the threshold are refused, not guessed.
pub const MARKER_DEADBAND: u8 = 24;

/// True when `format` is large enough to carry the marker band.
///
/// The contract requires even, non-zero dimensions no larger than
/// `MAX_WIDTH`/`MAX_HEIGHT`; this only adds the extra room the marker band
/// needs.
pub fn marker_capable(format: &VideoFormat) -> bool {
    format.width >= MARKER_BAND_WIDTH && format.height >= MARKER_BAND_HEIGHT
}

/// Left/top pixel of marker block `index`.
fn marker_block_origin(index: usize) -> Option<(usize, usize)> {
    if index >= MARKER_BLOCK_COUNT {
        return None;
    }
    Some((
        MARKER_X0 as usize + index * MARKER_PITCH as usize,
        MARKER_Y0 as usize,
    ))
}

/// Packs `(magic, sequence, pts_us)` into one byte of marker bits, MSB first.
pub fn encode_marker_bits(sequence: u64, pts_us: u64) -> [u8; MARKER_BLOCK_COUNT] {
    let mut bits = [0u8; MARKER_BLOCK_COUNT];
    let mut cursor = 0usize;
    write_marker_bits(&mut bits, &mut cursor, MARKER_MAGIC as u64, 8);
    write_marker_bits(&mut bits, &mut cursor, sequence, 64);
    write_marker_bits(&mut bits, &mut cursor, pts_us, 64);
    bits
}

/// Inverse of [`encode_marker_bits`]. Refuses a wrong magic value or a short
/// slice instead of returning plausible-looking garbage.
pub fn decode_marker_bits(bits: &[u8]) -> MediaResult<(u64, u64)> {
    if bits.len() < MARKER_BLOCK_COUNT {
        return Err(MediaError::InvalidFrame);
    }
    let mut cursor = 0usize;
    let magic = read_marker_bits(bits, &mut cursor, 8)?;
    if magic != MARKER_MAGIC as u64 {
        return Err(MediaError::InvalidFrame);
    }
    let sequence = read_marker_bits(bits, &mut cursor, 64)?;
    let pts_us = read_marker_bits(bits, &mut cursor, 64)?;
    Ok((sequence, pts_us))
}

fn write_marker_bits(bits: &mut [u8; MARKER_BLOCK_COUNT], cursor: &mut usize, value: u64, count: usize) {
    for offset in 0..count {
        let shift = count - 1 - offset; // MSB first
        let bit = (value >> shift) & 1;
        let index = *cursor / 8;
        let in_block = 7 - (*cursor % 8);
        if let Some(slot) = bits.get_mut(index) {
            if bit == 1 {
                *slot |= 1u8 << in_block;
            }
        }
        *cursor = cursor.saturating_add(1);
    }
}

fn read_marker_bits(bits: &[u8], cursor: &mut usize, count: usize) -> MediaResult<u64> {
    let mut value = 0u64;
    for _ in 0..count {
        let index = *cursor / 8;
        let in_block = 7 - (*cursor % 8);
        let byte = match bits.get(index) {
            Some(byte) => *byte,
            None => return Err(MediaError::InvalidFrame),
        };
        let bit = (byte >> in_block) & 1;
        value = (value << 1) | bit as u64;
        *cursor = cursor.saturating_add(1);
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// I420 plane helper (bounds-checked, no unchecked indexing)
// ---------------------------------------------------------------------------

/// Borrowed view of a validated I420 buffer.
struct Planes<'a> {
    y: &'a mut [u8],
    u: &'a mut [u8],
    v: &'a mut [u8],
    width: usize,
    height: usize,
    chroma_width: usize,
    chroma_height: usize,
}

impl<'a> Planes<'a> {
    /// Splits `buffer` into Y/U/V planes and verifies the length independently
    /// of `VideoFormat::i420_len` (defence in depth against a bad buffer).
    fn split(buffer: &'a mut [u8], width: u32, height: u32) -> MediaResult<Planes<'a>> {
        let width = width as usize;
        let height = height as usize;
        if width == 0 || height == 0 || width % 2 != 0 || height % 2 != 0 {
            return Err(MediaError::InvalidFrame);
        }
        let chroma_width = width / 2;
        let chroma_height = height / 2;
        let luma_len = width.checked_mul(height).ok_or(MediaError::Budget)?;
        let chroma_len = chroma_width
            .checked_mul(chroma_height)
            .ok_or(MediaError::Budget)?;
        let total = luma_len
            .checked_add(chroma_len)
            .and_then(|value| value.checked_add(chroma_len))
            .ok_or(MediaError::Budget)?;
        if buffer.len() != total {
            return Err(MediaError::InvalidFrame);
        }
        let (y, rest) = buffer.split_at_mut(luma_len);
        let (u, v) = rest.split_at_mut(chroma_len);
        Ok(Planes {
            y,
            u,
            v,
            width,
            height,
            chroma_width,
            chroma_height,
        })
    }

    /// Fills columns `[x0, x1)` of all three planes.
    fn fill_columns(&mut self, x0: usize, x1: usize, ly: u8, lu: u8, lv: u8) -> MediaResult<()> {
        if x0 > x1 || self.width == 0 || self.chroma_width == 0 {
            return Err(MediaError::InvalidFrame);
        }
        if x1 > self.width {
            return Err(MediaError::InvalidFrame);
        }
        let width = self.width;
        for row in self.y.chunks_exact_mut(width) {
            match row.get_mut(x0..x1) {
                Some(part) => part.fill(ly),
                None => return Err(MediaError::InvalidFrame),
            }
        }
        let chroma_width = self.chroma_width;
        let cx0 = x0 / 2;
        let cx1 = (x1 + 1) / 2;
        if cx1 > chroma_width {
            return Err(MediaError::InvalidFrame);
        }
        for (u_row, v_row) in self
            .u
            .chunks_exact_mut(chroma_width)
            .zip(self.v.chunks_exact_mut(chroma_width))
        {
            match u_row.get_mut(cx0..cx1) {
                Some(part) => part.fill(lu),
                None => return Err(MediaError::InvalidFrame),
            }
            match v_row.get_mut(cx0..cx1) {
                Some(part) => part.fill(lv),
                None => return Err(MediaError::InvalidFrame),
            }
        }
        Ok(())
    }

    /// Fills an axis-aligned rectangle of all three planes.
    fn fill_rect(
        &mut self,
        x0: usize,
        y0: usize,
        rect_w: usize,
        rect_h: usize,
        ly: u8,
        lu: u8,
        lv: u8,
    ) -> MediaResult<()> {
        if rect_w == 0 || rect_h == 0 {
            return Err(MediaError::InvalidFrame);
        }
        let x1 = x0.checked_add(rect_w).ok_or(MediaError::Budget)?;
        let y1 = y0.checked_add(rect_h).ok_or(MediaError::Budget)?;
        if x1 > self.width || y1 > self.height {
            return Err(MediaError::InvalidFrame);
        }
        let width = self.width;
        let mut row_index = 0usize;
        for row in self.y.chunks_exact_mut(width) {
            if row_index >= y0 && row_index < y1 {
                match row.get_mut(x0..x1) {
                    Some(part) => part.fill(ly),
                    None => return Err(MediaError::InvalidFrame),
                }
            }
            if row_index >= y1 {
                break;
            }
            row_index = row_index.saturating_add(1);
        }
        let chroma_width = self.chroma_width;
        let cx0 = x0 / 2;
        let cx1 = (x1 + 1) / 2;
        let cy0 = y0 / 2;
        let cy1 = (y1 + 1) / 2;
        if cx1 > chroma_width || cy1 > self.chroma_height {
            return Err(MediaError::InvalidFrame);
        }
        let mut chroma_row = 0usize;
        for (u_row, v_row) in self
            .u
            .chunks_exact_mut(chroma_width)
            .zip(self.v.chunks_exact_mut(chroma_width))
        {
            if chroma_row >= cy0 && chroma_row < cy1 {
                match u_row.get_mut(cx0..cx1) {
                    Some(part) => part.fill(lu),
                    None => return Err(MediaError::InvalidFrame),
                }
                match v_row.get_mut(cx0..cx1) {
                    Some(part) => part.fill(lv),
                    None => return Err(MediaError::InvalidFrame),
                }
            }
            if chroma_row >= cy1 {
                break;
            }
            chroma_row = chroma_row.saturating_add(1);
        }
        Ok(())
    }

    /// Fills one luma row segment; used by the marker band.
    fn fill_luma_row(&mut self, x0: usize, y: usize, len: usize, value: u8) -> MediaResult<()> {
        if y >= self.height || len == 0 || x0 >= self.width {
            return Err(MediaError::InvalidFrame);
        }
        let start = y
            .checked_mul(self.width)
            .and_then(|value| value.checked_add(x0))
            .ok_or(MediaError::Budget)?;
        let end = start.checked_add(len).ok_or(MediaError::Budget)?;
        match self.y.get_mut(start..end) {
            Some(part) => {
                part.fill(value);
                Ok(())
            }
            None => Err(MediaError::InvalidFrame),
        }
    }

    /// Changes marker chroma without overwriting its 8 independent luma rows.
    fn neutral_chroma_rect(&mut self, x0: usize, y0: usize, size: usize) -> MediaResult<()> {
        let x1 = x0.checked_add(size).ok_or(MediaError::Budget)?;
        let y1 = y0.checked_add(size).ok_or(MediaError::Budget)?;
        if size == 0 || x1 > self.width || y1 > self.height {
            return Err(MediaError::InvalidFrame);
        }
        let cx0 = x0 / 2;
        let cx1 = (x1 + 1) / 2;
        let cy0 = y0 / 2;
        let cy1 = (y1 + 1) / 2;
        for (row, (u_row, v_row)) in self
            .u
            .chunks_exact_mut(self.chroma_width)
            .zip(self.v.chunks_exact_mut(self.chroma_width))
            .enumerate()
        {
            if row >= cy0 && row < cy1 {
                u_row.get_mut(cx0..cx1).ok_or(MediaError::InvalidFrame)?.fill(MARKER_CHROMA);
                v_row.get_mut(cx0..cx1).ok_or(MediaError::InvalidFrame)?.fill(MARKER_CHROMA);
            }
        }
        Ok(())
    }
}

/// SMPTE-style luma bars as `(Y, U, V)`, luma/chroma in studio (limited) range.
const BARS: [(u8, u8, u8); 8] = [
    (235, 128, 128), // white
    (210, 16, 146),  // yellow
    (170, 188, 16),  // cyan
    (145, 54, 34),   // green
    (106, 221, 154), // magenta
    (81, 90, 240),   // red
    (41, 240, 110),  // blue
    (16, 128, 128),  // black
];

fn draw_bars(planes: &mut Planes<'_>) -> MediaResult<()> {
    let width = planes.width;
    if width == 0 {
        return Err(MediaError::InvalidFrame);
    }
    for (index, &(ly, lu, lv)) in BARS.iter().enumerate() {
        let x0 = (index * width) / BARS.len();
        let x1 = ((index + 1) * width) / BARS.len();
        planes.fill_columns(x0, x1, ly, lu, lv)?;
    }
    Ok(())
}

/// Triangular (bouncing) sweep so motion is visible and perfectly deterministic.
fn triangle(sequence: u64, span: usize) -> usize {
    if span == 0 {
        return 0;
    }
    let span_u64 = span as u64;
    let period = span_u64.saturating_mul(2);
    if period == 0 {
        return 0;
    }
    let phase = sequence % period;
    if phase <= span_u64 {
        phase as usize
    } else {
        (period - phase) as usize
    }
}

fn draw_motion(planes: &mut Planes<'_>, sequence: u64) -> MediaResult<()> {
    let width = planes.width;
    let height = planes.height;
    let top = MARKER_BAND_HEIGHT as usize;
    if width == 0 || height == 0 {
        return Err(MediaError::InvalidFrame);
    }
    // Keep the box strictly below the marker band so it can never corrupt a
    // marker block, whatever the geometry turns out to be.
    let available_h = height.saturating_sub(top);
    if available_h == 0 {
        // Exactly the marker band's height: bars and markers only. Legal for a
        // marker-capable format of MARKER_BAND_HEIGHT rows.
        return Ok(());
    }
    let box_w = (width / 4).clamp(1, 64).min(width);
    let box_h = box_w.min(available_h).max(1);
    let max_x = width - box_w;
    let max_y = available_h - box_h;
    let x = triangle(sequence, max_x);
    let y = top + triangle(sequence, max_y);
    // Invert whatever bar the box sits on so the box stays visible.
    let centre_x = x + box_w / 2;
    let band = (centre_x.saturating_mul(BARS.len()) / width).min(BARS.len() - 1);
    let (bar_luma, _, _) = BARS[band];
    let box_luma = if bar_luma >= 128 {
        MARKER_LUMA_OFF
    } else {
        MARKER_LUMA_ON
    };
    planes.fill_rect(x, y, box_w, box_h, box_luma, MARKER_CHROMA, MARKER_CHROMA)
}

fn draw_markers(planes: &mut Planes<'_>, bits: &[u8; MARKER_BLOCK_COUNT]) -> MediaResult<()> {
    let block = MARKER_BLOCK as usize;
    for (index, byte) in bits.iter().enumerate() {
        let (x0, y0) = match marker_block_origin(index) {
            Some(origin) => origin,
            None => return Err(MediaError::InvalidFrame),
        };
        // Bit (7 - row) of the block's byte becomes one full 8-pixel luma row,
        // so each bit is an average over 64 pixels when read back.
        for row in 0..block {
            let bit = (*byte >> (7 - row)) & 1;
            let luma = if bit == 1 {
                MARKER_LUMA_ON
            } else {
                MARKER_LUMA_OFF
            };
            let y = y0.checked_add(row).ok_or(MediaError::Budget)?;
            planes.fill_luma_row(x0, y, block, luma)?;
        }
        planes.neutral_chroma_rect(x0, y0, block)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SyntheticVideo
// ---------------------------------------------------------------------------

/// Accepted frame-rate range. A zero frame rate has no meaning and absurd values
/// would only produce degenerate durations.
pub const MIN_FPS: u32 = 1;
pub const MAX_FPS: u32 = 1000;

/// Deterministic I420 test-pattern source.
///
/// Not a capture device and not an encoder: it produces raw frames only, and
/// every frame is self-describing through its marker band.
pub struct SyntheticVideo {
    key: MediaKey,
    format: VideoFormat,
    fps: u32,
    markers: bool,
    frame_index: u64,
    /// Smallest `pts_us` the next frame may carry (previous pts + 1). This is
    /// what makes a reconfigured stream unable to reuse or rewind a timestamp.
    min_next_pts_us: u64,
    frame_duration_us: u32,
    stopped: bool,
}

impl SyntheticVideo {
    /// Creates a source that embeds the marker band. `format` must be
    /// contract-valid *and* large enough for the band; otherwise
    /// `MediaError::InvalidFrame` (use `new_without_markers` if a tiny test
    /// resolution is genuinely needed).
    pub fn new(key: MediaKey, format: VideoFormat, fps: u32) -> MediaResult<Self> {
        Self::build(key, format, fps, true)
    }

    /// Creates a source whose frames carry no marker band. Used for resolutions
    /// too small to hold the band; [`read_rgba_marker`] will refuse such frames.
    pub fn new_without_markers(key: MediaKey, format: VideoFormat, fps: u32) -> MediaResult<Self> {
        Self::build(key, format, fps, false)
    }

    fn build(key: MediaKey, format: VideoFormat, fps: u32, markers: bool) -> MediaResult<Self> {
        validate_video_key(&key)?;
        validate_fps(fps)?;
        format.pixels()?;
        if markers && !marker_capable(&format) {
            return Err(MediaError::InvalidFrame);
        }
        let duration_us = frame_duration_us(fps)?;
        Ok(Self {
            key,
            format,
            fps,
            markers,
            frame_index: 0,
            min_next_pts_us: 0,
            frame_duration_us: duration_us,
            stopped: false,
        })
    }

    pub fn key(&self) -> MediaKey {
        self.key
    }

    pub fn format(&self) -> VideoFormat {
        self.format
    }

    pub fn fps(&self) -> u32 {
        self.fps
    }

    pub fn markers_enabled(&self) -> bool {
        self.markers
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Frames emitted so far; also the `sequence` the next frame will carry.
    pub fn frames_emitted(&self) -> u64 {
        self.frame_index
    }

    /// Duration the next frame is expected to declare.
    pub fn duration_us(&self) -> u32 {
        self.frame_duration_us
    }

    /// Smallest `pts_us` the next frame may carry.
    pub fn min_next_pts_us(&self) -> u64 {
        self.min_next_pts_us
    }

    /// Renders the next frame.
    pub fn next_frame(&mut self) -> MediaResult<I420Frame> {
        if self.stopped {
            return Err(MediaError::Cancelled);
        }
        let sequence = self.frame_index;
        let nominal_pts_us = pts_for(sequence, self.fps)?;
        // Strictly increasing PTS: never reuse, never rewind. The nominal grid
        // wins whenever it is ahead of the floor, so the stream stays on the
        // current time grid; only a frame right after a frame-rate increase can
        // be pulled forward to `previous_pts + 1`.
        let pts_us = if nominal_pts_us > self.min_next_pts_us {
            nominal_pts_us
        } else {
            self.min_next_pts_us
        };
        let duration_us = self.frame_duration_us;
        // A timeline that has run to u64::MAX is reported as exhausted rather
        // than allowed to wrap or to stall on a repeated value.
        let next_min_pts_us = pts_us.checked_add(1).ok_or(MediaError::Budget)?;

        let total = self.format.i420_len()?;
        let mut data: Vec<u8> = Vec::new();
        data.try_reserve_exact(total).map_err(|_| MediaError::Budget)?;
        data.resize(total, 0u8);
        {
            let mut planes = Planes::split(&mut data, self.format.width, self.format.height)?;
            draw_bars(&mut planes)?;
            draw_motion(&mut planes, sequence)?;
            if self.markers {
                draw_markers(&mut planes, &encode_marker_bits(sequence, pts_us))?;
            }
        }

        let frame = I420Frame {
            key: self.key,
            stamp: Stamp {
                sequence,
                pts_us,
                duration_us,
            },
            format: self.format,
            data,
        };
        frame.validate()?;

        self.frame_index = self.frame_index.checked_add(1).ok_or(MediaError::Budget)?;
        self.min_next_pts_us = next_min_pts_us;
        Ok(frame)
    }

    /// Changes resolution, keeping key, frame rate and counters.
    ///
    /// `sequence` and `pts_us` are never reset: the new stream continues past
    /// everything already emitted.
    pub fn reconfigure(&mut self, format: VideoFormat) -> MediaResult<()> {
        self.reconfigure_with_fps(format, self.fps)
    }

    /// Changes resolution and frame rate, keeping key and counters.
    pub fn reconfigure_with_fps(&mut self, format: VideoFormat, fps: u32) -> MediaResult<()> {
        if self.stopped {
            return Err(MediaError::Cancelled);
        }
        // Validate everything before mutating: a refused reconfigure must leave
        // the source exactly as it was.
        format.pixels()?;
        validate_fps(fps)?;
        if self.markers && !marker_capable(&format) {
            return Err(MediaError::InvalidFrame);
        }
        let duration_us = frame_duration_us(fps)?;
        self.format = format;
        self.fps = fps;
        self.frame_duration_us = duration_us;
        Ok(())
    }

    /// Terminal. Idempotent; after this only `is_stopped`, `frames_emitted`
    /// and the accessors are meaningful.
    pub fn stop(&mut self) {
        self.stopped = true;
    }
}

fn validate_video_key(key: &MediaKey) -> MediaResult<()> {
    if !key.valid() {
        return Err(MediaError::InvalidFrame);
    }
    if !matches!(key.track, TrackKind::ScreenVideo | TrackKind::CameraVideo) {
        return Err(MediaError::InvalidFrame);
    }
    Ok(())
}

fn validate_fps(fps: u32) -> MediaResult<()> {
    if fps < MIN_FPS || fps > MAX_FPS {
        return Err(MediaError::InvalidState);
    }
    Ok(())
}

fn frame_duration_us(fps: u32) -> MediaResult<u32> {
    validate_fps(fps)?;
    let micros = (1_000_000u64 / fps as u64).max(1);
    if micros == 0 || micros > u32::MAX as u64 {
        return Err(MediaError::InvalidState);
    }
    Ok(micros as u32)
}

/// Drift-free presentation timestamp for `sequence` at `fps`.
fn pts_for(sequence: u64, fps: u32) -> MediaResult<u64> {
    validate_fps(fps)?;
    let scaled = 1_000_000u128
        .checked_mul(sequence as u128)
        .ok_or(MediaError::Budget)?;
    let pts = scaled / fps as u128;
    if pts > u64::MAX as u128 {
        return Err(MediaError::Budget);
    }
    Ok(pts as u64)
}

/// Reads `(sequence, pts_us)` back out of a decoded RGBA frame.
///
/// Dimensions and buffer length are validated *before* any pixel is indexed;
/// every sample read is bounds-checked. A marker block whose average luma lands
/// inside the threshold dead band, or a band whose magic byte does not match,
/// is reported as `MediaError::InvalidFrame` rather than guessed at.
pub fn read_rgba_marker(frame: &DecodedVideo) -> MediaResult<(u64, u64)> {
    frame.validate()?;
    if !matches!(frame.key.track, TrackKind::ScreenVideo | TrackKind::CameraVideo) {
        return Err(MediaError::InvalidFrame);
    }
    if !marker_capable(&frame.format) {
        return Err(MediaError::InvalidFrame);
    }
    let width = frame.format.width as usize;
    let block = MARKER_BLOCK as usize;
    let mut block_bits = [0u8; MARKER_BLOCK_COUNT];
    for (index, slot) in block_bits.iter_mut().enumerate() {
        let (x0, y0) = match marker_block_origin(index) {
            Some(origin) => origin,
            None => return Err(MediaError::InvalidFrame),
        };
        // A marker block stores EIGHT independent bits, one per row. Sampling
        // the entire 8x8 block as a single average loses the remaining seven
        // bits and makes the decoded magic/sequence impossible to recover.
        for dy in 0..block {
            let mut sum = 0u64;
            for dx in 0..block {
                let x = x0.checked_add(dx).ok_or(MediaError::Budget)?;
                let y = y0.checked_add(dy).ok_or(MediaError::Budget)?;
                sum = sum.saturating_add(u64::from(sample_rgba_luma(&frame.rgba, width, x, y)?));
            }
            let mean = (sum / block as u64) as i64;
            let distance = mean - MARKER_THRESHOLD as i64;
            if distance.abs() <= MARKER_DEADBAND as i64 {
                // Neither marker state: wrong content, corrupt row, or a frame
                // that was never synthetic to begin with.
                return Err(MediaError::InvalidFrame);
            }
            *slot |= u8::from(distance > 0) << (7 - dy);
        }
    }
    decode_marker_bits(&block_bits)
}

/// BT.601 luma of one RGBA pixel, with a hard bounds check.
fn sample_rgba_luma(rgba: &[u8], width: usize, x: usize, y: usize) -> MediaResult<u32> {
    if width == 0 {
        return Err(MediaError::InvalidFrame);
    }
    let index = y
        .checked_mul(width)
        .and_then(|value| value.checked_add(x))
        .and_then(|value| value.checked_mul(4))
        .ok_or(MediaError::Budget)?;
    let pixel = rgba.get(index..index.saturating_add(4)).ok_or(MediaError::InvalidFrame)?;
    let red = *pixel.first().ok_or(MediaError::InvalidFrame)? as u32;
    let green = *pixel.get(1).ok_or(MediaError::InvalidFrame)? as u32;
    let blue = *pixel.get(2).ok_or(MediaError::InvalidFrame)? as u32;
    Ok((19595 * red + 38470 * green + 7471 * blue) >> 16)
}

// ---------------------------------------------------------------------------
// SyntheticAudio
// ---------------------------------------------------------------------------

/// Sample rate of the synthetic PCM stream.
pub const AUDIO_SAMPLE_RATE_HZ: u32 = 48_000;
/// Duration of one synthetic PCM chunk.
pub const AUDIO_FRAME_US: u32 = 20_000;
/// Samples per chunk per channel (48000 * 0.020).
pub const AUDIO_SAMPLES_PER_FRAME: usize = 960;
/// Highest channel count the contract accepts.
pub const AUDIO_MAX_CHANNELS: u8 = 2;
/// Tone frequency of the per-second pulse.
pub const TONE_HZ: u32 = 1_000;
/// Samples per tone cycle at [`AUDIO_SAMPLE_RATE_HZ`].
pub const TONE_SAMPLES_PER_CYCLE: u64 = AUDIO_SAMPLE_RATE_HZ as u64 / TONE_HZ as u64;
/// Length of the 1 kHz pulse that starts every second.
pub const PULSE_US: u64 = 100_000;
/// Number of 20 ms chunks per pulse.
pub const PULSE_FRAMES_PER_SECOND: u64 = PULSE_US / AUDIO_FRAME_US as u64;
/// Fade length at each end of the pulse, to avoid step discontinuities.
pub const PULSE_RAMP_US: u64 = 10_000;
/// Peak amplitude of the tone (about -10 dBFS, deliberately modest).
pub const AUDIO_AMPLITUDE: i32 = 10_000;

/// True when the chunk starting at `pts_us` carries the pulse.
///
/// The pulse begins exactly on each second boundary and lasts
/// [`PULSE_US`]; the rest of every second is digital silence.
pub fn frame_is_pulsing(pts_us: u64) -> bool {
    (pts_us % 1_000_000) < PULSE_US
}

/// Deterministic 48 kHz / 20 ms PCM source with a 1 kHz pulse each second.
///
/// Not a capture device: this renders samples from a fixed integer formula, it
/// does not open a microphone or read any OS audio stream.
pub struct SyntheticAudio {
    key: MediaKey,
    channels: u8,
    frame_index: u64,
    stopped: bool,
}

impl SyntheticAudio {
    /// `channels` must be 1 or 2 and `key.track` must be
    /// [`TrackKind::Microphone`] or [`TrackKind::SystemAudio`].
    pub fn new(key: MediaKey, channels: u8) -> MediaResult<Self> {
        validate_audio_key(&key)?;
        if channels == 0 || channels > AUDIO_MAX_CHANNELS {
            return Err(MediaError::InvalidFrame);
        }
        Ok(Self {
            key,
            channels,
            frame_index: 0,
            stopped: false,
        })
    }

    pub fn key(&self) -> MediaKey {
        self.key
    }

    pub fn channels(&self) -> u8 {
        self.channels
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    pub fn frames_emitted(&self) -> u64 {
        self.frame_index
    }

    /// Renders the next chunk.
    pub fn next_frame(&mut self) -> MediaResult<AudioPcm> {
        if self.stopped {
            return Err(MediaError::Cancelled);
        }
        let sequence = self.frame_index;
        let pts_us = sequence
            .checked_mul(AUDIO_FRAME_US as u64)
            .ok_or(MediaError::Budget)?;
        let channels = self.channels as usize;
        let total = AUDIO_SAMPLES_PER_FRAME
            .checked_mul(channels)
            .ok_or(MediaError::Budget)?;
        let mut samples: Vec<i16> = Vec::new();
        samples
            .try_reserve_exact(total)
            .map_err(|_| MediaError::Budget)?;
        let base_sample = sequence
            .checked_mul(AUDIO_SAMPLES_PER_FRAME as u64)
            .ok_or(MediaError::Budget)?;

        for index in 0..AUDIO_SAMPLES_PER_FRAME {
            let sample_index = base_sample
                .checked_add(index as u64)
                .ok_or(MediaError::Budget)?;
            let t_us = pts_us
                .checked_add((index as u64 * 1_000_000) / AUDIO_SAMPLE_RATE_HZ as u64)
                .ok_or(MediaError::Budget)?;
            let envelope = pulse_envelope_q16(t_us);
            let phase = tone_phase(sample_index);
            for channel in 0..channels {
                // Channel 1 is a quarter cycle out of phase with channel 0 so
                // the two channels are distinguishable rather than copies.
                let channel_phase = if channel == 0 {
                    phase
                } else {
                    phase.wrapping_add(16_384) & 0xFFFF
                };
                let scaled = (sine_q15(channel_phase) * AUDIO_AMPLITUDE) / 16_384;
                let value = (scaled as i64 * envelope) / 65_536;
                if value > i16::MAX as i64 || value < i16::MIN as i64 {
                    return Err(MediaError::InvalidFrame);
                }
                samples.push(value as i16);
            }
        }

        let chunk = AudioPcm {
            key: self.key,
            stamp: Stamp {
                sequence,
                pts_us,
                duration_us: AUDIO_FRAME_US,
            },
            channels: self.channels,
            samples,
        };
        chunk.validate()?;
        self.frame_index = self.frame_index.checked_add(1).ok_or(MediaError::Budget)?;
        Ok(chunk)
    }

    /// Terminal. Idempotent.
    pub fn stop(&mut self) {
        self.stopped = true;
    }

    /// Derives a microphone or system-audio key from an existing key by setting
    /// the track discriminator.
    ///
    /// This is *structural* plumbing only: `MediaKey::valid()` is not proof of
    /// identity, authorization or authenticity, and nothing here creates or
    /// verifies any credential. Cryptographic binding is the crypto owner's
    /// job.
    pub fn key_for(base: &MediaKey, track: TrackKind) -> MediaResult<MediaKey> {
        if !matches!(track, TrackKind::Microphone | TrackKind::SystemAudio) {
            return Err(MediaError::InvalidFrame);
        }
        if !base.valid() {
            return Err(MediaError::InvalidFrame);
        }
        let mut derived = *base;
        derived.track = track;
        Ok(derived)
    }

    /// Convenience for building two distinct per-track keys (microphone and
    /// system audio) from one base key, so the two sources never share a key.
    pub fn mic_and_system(base: &MediaKey) -> MediaResult<(MediaKey, MediaKey)> {
        let mic = Self::key_for(base, TrackKind::Microphone)?;
        let system = Self::key_for(base, TrackKind::SystemAudio)?;
        Ok((mic, system))
    }
}

fn validate_audio_key(key: &MediaKey) -> MediaResult<()> {
    if !key.valid() {
        return Err(MediaError::InvalidFrame);
    }
    if !matches!(key.track, TrackKind::Microphone | TrackKind::SystemAudio) {
        return Err(MediaError::InvalidFrame);
    }
    Ok(())
}

/// Phase envelope in Q16: 0 outside the pulse, rising to 65536 inside it.
fn pulse_envelope_q16(t_us: u64) -> i64 {
    let within = t_us % 1_000_000;
    if within >= PULSE_US {
        return 0;
    }
    let rise = within.min(PULSE_RAMP_US);
    let fall = PULSE_US.saturating_sub(within).min(PULSE_RAMP_US);
    ((rise.min(fall) * 65_536) / PULSE_RAMP_US) as i64
}

/// Phase of the tone at `sample_index`, in units of 1/65536 of a cycle.
fn tone_phase(sample_index: u64) -> u16 {
    if TONE_SAMPLES_PER_CYCLE == 0 {
        return 0;
    }
    let position = sample_index % TONE_SAMPLES_PER_CYCLE;
    (((position * 65_536) + 24) / TONE_SAMPLES_PER_CYCLE) as u16
}

/// Parabolic sine approximation, pure integer arithmetic.
///
/// Deterministic on every target (no floating point, no libm), which matters
/// because these samples are used for pipeline verification. It is *not*
/// band-limited: a parabolic approximation carries harmonics. That is fine for
/// an identification/test tone and is stated rather than hidden.
fn sine_q15(phase: u16) -> i32 {
    let phase = phase & 0xFFFF;
    let quadrant = (phase >> 14) as i32; // 0..3
    let fraction = (phase & 0x3FFF) as i32; // 0..16383 within the quadrant
    // Peak value 4 * 8192 * 8192 = 2^28, well inside i32.
    let parabola = 4 * fraction * (16_384 - fraction);
    let rise = parabola >> 14; // 0..16384
    match quadrant {
        0 => rise,
        1 => 16_384 - rise,
        2 => -rise,
        _ => rise - 16_384,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{BoundedQueue, OverflowPolicy, QueueConfig, RetainedBytes};
    use crate::contract::{MAX_HEIGHT, MAX_RGBA_BYTES, MAX_WIDTH};

    // Structural fixtures only. NOT keys, NOT credentials, NOT authorization.
    // No `AuthenticatedVideo` is constructed anywhere in this file.
    fn fixture_key(track: TrackKind) -> MediaKey {
        MediaKey {
            room: [9u8; 16],
            call: [4u8; 16],
            generation: 3,
            sender: [5u8; 32],
            epoch: 11,
            track,
        }
    }

    fn video_format(width: u32, height: u32) -> VideoFormat {
        VideoFormat { width, height }
    }

    fn hd_720p() -> VideoFormat {
        video_format(1280, 720)
    }

    fn hd_1080p() -> VideoFormat {
        video_format(1920, 1080)
    }

    /// Converts the luma plane of a synthetic frame to RGBA the way a decoder
    /// would, in either full range (`limited_range == false`) or TV range.
    /// Deliberately crude but deterministic; it is not a codec.
    fn decode_luma_only(frame: &I420Frame, limited_range: bool, noise: i32) -> DecodedVideo {
        let width = frame.format.width as usize;
        let height = frame.format.height as usize;
        let mut rgba = vec![0u8; frame.format.rgba_len().expect("rgba length")];
        for y in 0..height {
            for x in 0..width {
                let luma = frame.data[y * width + x] as i32;
                let mapped = if limited_range {
                    ((luma - 16).max(0) * 255) / 219
                } else {
                    luma
                };
                let value = (mapped + noise).max(0).min(255) as u8;
                let index = (y * width + x) * 4;
                rgba[index] = value;
                rgba[index + 1] = value;
                rgba[index + 2] = value;
                rgba[index + 3] = 255;
            }
        }
        DecodedVideo {
            key: frame.key,
            stamp: frame.stamp,
            format: frame.format,
            rgba,
        }
    }

    #[test]
    fn video_new_rejects_bad_keys_formats_and_rates() {
        let key = fixture_key(TrackKind::CameraVideo);
        assert_eq!(
            SyntheticVideo::new(key, hd_720p(), 0).err(),
            Some(MediaError::InvalidState),
            "zero fps has no meaning"
        );
        assert_eq!(
            SyntheticVideo::new(key, hd_720p(), MAX_FPS + 1).err(),
            Some(MediaError::InvalidState)
        );
        assert_eq!(
            SyntheticVideo::new(fixture_key(TrackKind::Microphone), hd_720p(), 30).err(),
            Some(MediaError::InvalidFrame),
            "audio track cannot produce video"
        );
        let mut zero_key = key;
        zero_key.sender = [0u8; 32];
        assert_eq!(
            SyntheticVideo::new(zero_key, hd_720p(), 30).err(),
            Some(MediaError::InvalidFrame)
        );
        assert_eq!(
            SyntheticVideo::new(key, video_format(1281, 720), 30).err(),
            Some(MediaError::InvalidFrame),
            "odd width is rejected by the contract"
        );
        assert_eq!(
            SyntheticVideo::new(key, video_format(3840, 2160), 30).err(),
            Some(MediaError::InvalidFrame),
            "beyond MAX_WIDTH/MAX_HEIGHT"
        );
        assert_eq!(
            SyntheticVideo::new(key, video_format(0, 720), 30).err(),
            Some(MediaError::InvalidFrame)
        );
        assert!(SyntheticVideo::new(key, hd_1080p(), 30).is_ok());
    }

    #[test]
    fn marker_capability_is_enforced() {
        assert_eq!(MARKER_BAND_WIDTH, 280);
        assert_eq!(MARKER_BAND_HEIGHT, 24);
        assert!(marker_capable(&hd_720p()));
        assert!(marker_capable(&hd_1080p()));
        assert!(marker_capable(&video_format(280, 24)));
        assert!(!marker_capable(&video_format(280 - 2, 24)));
        assert!(!marker_capable(&video_format(280, 24 - 2)));
        assert_eq!(
            SyntheticVideo::new(fixture_key(TrackKind::CameraVideo), video_format(128, 72), 30).err(),
            Some(MediaError::InvalidFrame)
        );
        let mut source =
            SyntheticVideo::new_without_markers(fixture_key(TrackKind::CameraVideo), video_format(128, 72), 30)
                .expect("markerless source");
        let frame = source.next_frame().expect("frame");
        assert_eq!(frame.data.len(), video_format(128, 72).i420_len().expect("len"));
        let decoded = decode_luma_only(&frame, false, 0);
        assert_eq!(read_rgba_marker(&decoded).err(), Some(MediaError::InvalidFrame));
    }

    #[test]
    fn pixel_and_byte_bounds_match_the_contract() {
        let full = video_format(MAX_WIDTH, MAX_HEIGHT);
        assert_eq!(full.pixels().expect("pixels"), 1920 * 1080);
        assert_eq!(full.i420_len().expect("i420"), 1920 * 1080 * 3 / 2);
        assert_eq!(full.rgba_len().expect("rgba"), MAX_RGBA_BYTES);
        assert_eq!(hd_720p().i420_len().expect("i420"), 1280 * 720 * 3 / 2);
        assert_eq!(hd_1080p().i420_len().expect("i420"), 3110400);
    }

    #[test]
    fn every_common_format_produces_exact_frames() {
        for format in [
            video_format(320, 180),
            video_format(640, 480),
            hd_720p(),
            hd_1080p(),
        ] {
            let expected = format.i420_len().expect("i420 length");
            let mut source =
                SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), format, 30).expect("source");
            let frame = source.next_frame().expect("frame");
            assert_eq!(frame.data.len(), expected, "exact i420 length for {:?}", format);
            assert!(frame.data.capacity() >= expected);
            assert!(frame.validate().is_ok(), "contract validation for {:?}", format);
            assert_eq!(frame.stamp.sequence, 0);
            let decoded = decode_luma_only(&frame, false, 0);
            assert_eq!(decoded.rgba.len(), format.rgba_len().expect("rgba"));
            assert_eq!(
                read_rgba_marker(&decoded).expect("marker"),
                (frame.stamp.sequence, frame.stamp.pts_us)
            );
        }
    }

    #[test]
    fn bars_and_motion_are_present_and_change() {
        let format = hd_720p();
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::CameraVideo), format, 30).expect("source");
        let first = source.next_frame().expect("first");
        let second = source.next_frame().expect("second");
        assert_ne!(first.data, second.data, "motion must change the pattern");

        // Row MARKER_BAND_HEIGHT - 4 is above the motion box, so it is pure bars.
        let width = format.width as usize;
        let probe_row = (MARKER_BAND_HEIGHT - 4) as usize;
        for (index, &(luma, u_plane, _v)) in BARS.iter().enumerate() {
            let x = (index * width) / BARS.len() + width / (2 * BARS.len());
            let y_plane = first.data[probe_row * width + x];
            assert_eq!(y_plane, luma, "bar {} luma", index);
            let chroma_row = probe_row / 2;
            let chroma_x = x / 2;
            let u_offset = width * (format.height as usize) + chroma_row * (width / 2) + chroma_x;
            assert_eq!(first.data[u_offset], u_plane, "bar {} U", index);
        }

        // A 1080p frame must not be silently truncated anywhere.
        let mut big = SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), hd_1080p(), 60)
            .expect("1080p source");
        let big_frame = big.next_frame().expect("1080p frame");
        assert_eq!(big_frame.data.len(), 3110400);
    }

    #[test]
    fn marker_band_pixels_are_at_the_extremes() {
        let format = hd_720p();
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), format, 30).expect("source");
        let frame = source.next_frame().expect("frame");
        let bits = encode_marker_bits(frame.stamp.sequence, frame.stamp.pts_us);
        let width = format.width as usize;
        for (index, byte) in bits.iter().enumerate() {
            let (x0, y0) = marker_block_origin(index).expect("origin");
            for row in 0..MARKER_BLOCK as usize {
                let expected = if (*byte >> (7 - row)) & 1 == 1 {
                    MARKER_LUMA_ON
                } else {
                    MARKER_LUMA_OFF
                };
                for dx in 0..MARKER_BLOCK as usize {
                    let value = frame.data[(y0 + row) * width + x0 + dx];
                    assert_eq!(value, expected, "marker block {} row {}", index, row);
                }
            }
        }
    }

    #[test]
    fn marker_bits_round_trip_across_extremes() {
        for (sequence, pts_us) in [
            (0u64, 0u64),
            (1, 33_333),
            (u32::MAX as u64, u32::MAX as u64),
            (u64::MAX, u64::MAX),
            (0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210),
        ] {
            let bits = encode_marker_bits(sequence, pts_us);
            assert_eq!(bits.len(), MARKER_BLOCK_COUNT);
            assert_eq!(decode_marker_bits(&bits).expect("decode"), (sequence, pts_us));
        }
    }

    #[test]
    fn marker_bit_errors_are_detected() {
        let mut bits = encode_marker_bits(42, 1_000);
        assert_eq!(decode_marker_bits(&bits).expect("baseline"), (42, 1_000));
        assert_eq!(
            decode_marker_bits(&bits[..MARKER_BLOCK_COUNT - 1]).err(),
            Some(MediaError::InvalidFrame),
            "short slice must be refused"
        );
        // Corrupt the magic: MSB of block 0 is the magic's top bit.
        bits[0] &= 0x7F;
        assert_eq!(decode_marker_bits(&bits).err(), Some(MediaError::InvalidFrame));
        // A single flipped sequence bit must change the decoded sequence.
        let mut bits = encode_marker_bits(42, 1_000);
        bits[1] ^= 0x08;
        let (sequence, pts_us) = decode_marker_bits(&bits).expect("still decodes");
        assert_ne!(sequence, 42);
        assert_eq!(pts_us, 1_000, "other fields unaffected");
    }

    #[test]
    fn marker_survives_full_and_limited_range_decode_with_noise() {
        let format = hd_720p();
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::CameraVideo), format, 25).expect("source");
        for iteration in 0u64..4 {
            let frame = source.next_frame().expect("frame");
            let want = (frame.stamp.sequence, frame.stamp.pts_us);
            assert_eq!(frame.stamp.sequence, iteration);
            for limited in [false, true] {
                for noise in [0i32, -4, 4] {
                    let decoded = decode_luma_only(&frame, limited, noise);
                    assert_eq!(
                        read_rgba_marker(&decoded).expect("marker"),
                        want,
                        "limited={} noise={} iteration={}",
                        limited,
                        noise,
                        iteration
                    );
                }
            }
        }
    }

    #[test]
    fn read_rgba_marker_validates_dimensions_before_indexing() {
        let key = fixture_key(TrackKind::CameraVideo);
        let format = hd_720p();
        let mut source = SyntheticVideo::new(key, format, 30).expect("source");
        let frame = source.next_frame().expect("frame");

        // Wrong RGBA length.
        let short = DecodedVideo {
            key: frame.key,
            stamp: frame.stamp,
            format,
            rgba: vec![0u8; format.rgba_len().expect("rgba") - 4],
        };
        assert_eq!(read_rgba_marker(&short).err(), Some(MediaError::InvalidFrame));

        // Wrong declared dimensions for the buffer length.
        let mismatched = DecodedVideo {
            key: frame.key,
            stamp: frame.stamp,
            format: video_format(640, 360),
            rgba: vec![0u8; format.rgba_len().expect("rgba")],
        };
        assert_eq!(read_rgba_marker(&mismatched).err(), Some(MediaError::InvalidFrame));

        // Audio track cannot carry a video marker.
        let audio_track = DecodedVideo {
            key: MediaKey {
                track: TrackKind::Microphone,
                ..frame.key
            },
            stamp: frame.stamp,
            format,
            rgba: vec![0u8; format.rgba_len().expect("rgba")],
        };
        assert_eq!(read_rgba_marker(&audio_track).err(), Some(MediaError::InvalidFrame));

        // Structurally invalid key.
        let invalid_key = DecodedVideo {
            key: MediaKey {
                generation: 0,
                ..frame.key
            },
            stamp: frame.stamp,
            format,
            rgba: vec![0u8; format.rgba_len().expect("rgba")],
        };
        assert_eq!(read_rgba_marker(&invalid_key).err(), Some(MediaError::InvalidFrame));

        // Mid-grey content inside the band is ambiguous and must be refused,
        // never guessed at.
        let grey = DecodedVideo {
            key: frame.key,
            stamp: frame.stamp,
            format,
            rgba: vec![128u8; format.rgba_len().expect("rgba")],
        };
        assert_eq!(read_rgba_marker(&grey).err(), Some(MediaError::InvalidFrame));

        // Real content, correct geometry: still refused, because the magic
        // does not match what this generator writes.
        let foreign = DecodedVideo {
            key: frame.key,
            stamp: frame.stamp,
            format,
            rgba: {
                let mut buffer = vec![0u8; format.rgba_len().expect("rgba")];
                for chunk in buffer.chunks_exact_mut(4) {
                    chunk[0] = 255;
                    chunk[1] = 255;
                    chunk[2] = 255;
                    chunk[3] = 255;
                }
                buffer
            },
        };
        assert_eq!(read_rgba_marker(&foreign).err(), Some(MediaError::InvalidFrame));
    }

    #[test]
    fn video_timestamps_follow_the_frame_rate() {
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), hd_720p(), 30).expect("source");
        assert_eq!(source.duration_us(), 33_333);
        let mut previous_pts = None;
        for expected_sequence in 0u64..10 {
            let frame = source.next_frame().expect("frame");
            assert_eq!(frame.stamp.sequence, expected_sequence);
            assert_eq!(frame.stamp.duration_us, 33_333);
            let expected_pts = (1_000_000u128 * expected_sequence as u128 / 30u128) as u64;
            assert_eq!(frame.stamp.pts_us, expected_pts, "drift-free pts");
            if let Some(previous) = previous_pts {
                assert!(frame.stamp.pts_us > previous, "pts must strictly increase");
            }
            previous_pts = Some(frame.stamp.pts_us);
        }
        assert_eq!(source.frames_emitted(), 10);

        // A different rate gives the documented durations.
        let mut sixty = SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), hd_720p(), 60)
            .expect("60 fps source");
        assert_eq!(sixty.next_frame().expect("frame").stamp.duration_us, 16_666);
        let mut one = SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), hd_720p(), 1)
            .expect("1 fps source");
        assert_eq!(one.next_frame().expect("frame").stamp.duration_us, 1_000_000);
    }

    #[test]
    fn reconfigure_never_reuses_sequence_or_pts() {
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), hd_720p(), 30).expect("source");
        let mut last_sequence = None;
        let mut last_pts = None;
        for format in [hd_720p(), video_format(640, 480), hd_1080p(), hd_720p()] {
            source.reconfigure(format).expect("reconfigure");
            for _ in 0..3 {
                let frame = source.next_frame().expect("frame");
                assert_eq!(frame.format, format, "frames follow the new format");
                assert_eq!(frame.data.len(), format.i420_len().expect("len"));
                if let (Some(sequence), Some(pts)) = (last_sequence, last_pts) {
                    assert!(frame.stamp.sequence > sequence, "sequence never reused");
                    assert!(frame.stamp.pts_us > pts, "pts never reused");
                }
                last_sequence = Some(frame.stamp.sequence);
                last_pts = Some(frame.stamp.pts_us);
            }
        }
        // Reconfiguring to the format already in force must not reset anything.
        let before = source.frames_emitted();
        source.reconfigure(hd_720p()).expect("same format");
        assert_eq!(source.frames_emitted(), before);
        let frame = source.next_frame().expect("frame");
        assert_eq!(frame.stamp.sequence, before);
    }

    #[test]
    fn reconfigure_upwards_in_rate_stays_monotonic() {
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::CameraVideo), hd_720p(), 30).expect("source");
        let mut last_pts = source.next_frame().expect("frame").stamp.pts_us;
        source.reconfigure_with_fps(hd_720p(), 60).expect("60 fps");
        for _ in 0..10 {
            let frame = source.next_frame().expect("frame");
            assert!(frame.stamp.pts_us > last_pts, "pts must not rewind on fps increase");
            assert!(frame.stamp.duration_us > 0);
            last_pts = frame.stamp.pts_us;
        }
        // The new frame rate's duration is declared from the very next frame; the
        // timestamp rule never rewinds, it only refuses to reuse.
        source.reconfigure_with_fps(hd_1080p(), 60).expect("60 fps");
        let frame = source.next_frame().expect("frame");
        assert_eq!(frame.stamp.duration_us, 16_666);
    }

    #[test]
    fn refused_reconfigure_leaves_the_source_untouched() {
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::CameraVideo), hd_720p(), 30).expect("source");
        source.next_frame().expect("frame");
        let before_format = source.format();
        let before_index = source.frames_emitted();
        assert_eq!(
            source.reconfigure(video_format(128, 72)).err(),
            Some(MediaError::InvalidFrame),
            "too small for the marker band"
        );
        assert_eq!(
            source.reconfigure_with_fps(hd_720p(), 0).err(),
            Some(MediaError::InvalidState)
        );
        assert_eq!(source.format(), before_format);
        assert_eq!(source.frames_emitted(), before_index);
        assert_eq!(source.fps(), 30);
        let frame = source.next_frame().expect("still usable");
        assert_eq!(frame.stamp.sequence, before_index);
    }

    #[test]
    fn video_stop_is_terminal() {
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), hd_720p(), 30).expect("source");
        source.next_frame().expect("frame");
        assert!(!source.is_stopped());
        source.stop();
        assert!(source.is_stopped());
        source.stop(); // idempotent
        assert_eq!(source.next_frame().err(), Some(MediaError::Cancelled));
        assert_eq!(source.reconfigure(hd_1080p()).err(), Some(MediaError::Cancelled));
        assert_eq!(
            source.reconfigure_with_fps(hd_1080p(), 60).err(),
            Some(MediaError::Cancelled)
        );
    }

    #[test]
    fn audio_new_validates_key_and_channels() {
        let mic = fixture_key(TrackKind::Microphone);
        assert!(SyntheticAudio::new(mic, 1).is_ok());
        assert!(SyntheticAudio::new(mic, 2).is_ok());
        assert_eq!(
            SyntheticAudio::new(mic, 0).err(),
            Some(MediaError::InvalidFrame)
        );
        assert_eq!(
            SyntheticAudio::new(mic, 3).err(),
            Some(MediaError::InvalidFrame)
        );
        assert_eq!(
            SyntheticAudio::new(fixture_key(TrackKind::CameraVideo), 1).err(),
            Some(MediaError::InvalidFrame),
            "video track cannot produce audio"
        );
        let mut invalid = mic;
        invalid.epoch = 0;
        assert_eq!(
            SyntheticAudio::new(invalid, 1).err(),
            Some(MediaError::InvalidFrame)
        );
    }

    #[test]
    fn audio_frame_shape_and_timestamps() {
        for channels in [1u8, 2] {
            let mut source =
                SyntheticAudio::new(fixture_key(TrackKind::Microphone), channels).expect("source");
            assert_eq!(source.channels(), channels);
            for expected_sequence in 0u64..60 {
                let chunk = source.next_frame().expect("chunk");
                assert!(chunk.validate().is_ok());
                assert_eq!(chunk.channels, channels);
                assert_eq!(chunk.samples.len(), 960 * channels as usize);
                assert_eq!(chunk.stamp.sequence, expected_sequence);
                assert_eq!(chunk.stamp.duration_us, AUDIO_FRAME_US);
                assert_eq!(chunk.stamp.pts_us, expected_sequence * 20_000);
            }
            assert_eq!(source.frames_emitted(), 60);
        }
    }

    #[test]
    fn audio_pulse_occurs_once_per_second_and_silence_is_exact() {
        let mut source =
            SyntheticAudio::new(fixture_key(TrackKind::SystemAudio), 1).expect("source");
        let mut pulsing_chunks = 0u64;
        let mut current_second: Option<u64> = None;
        let mut pulsing_in_second = 0u64;
        // 100 chunks * 20 ms = exactly 2 seconds.
        for index in 0u64..100 {
            let chunk = source.next_frame().expect("chunk");
            let second = chunk.stamp.pts_us / 1_000_000;
            if current_second != Some(second) {
                if current_second.is_some() {
                    assert_eq!(
                        pulsing_in_second, PULSE_FRAMES_PER_SECOND,
                        "exactly one pulse per second"
                    );
                }
                current_second = Some(second);
                pulsing_in_second = 0;
            }
            let non_silent = chunk.samples.iter().any(|sample| *sample != 0);
            assert_eq!(
                non_silent,
                frame_is_pulsing(chunk.stamp.pts_us),
                "chunk {} pulse state",
                index
            );
            if non_silent {
                pulsing_chunks += 1;
                pulsing_in_second += 1;
            }
        }
        assert_eq!(
            pulsing_in_second, PULSE_FRAMES_PER_SECOND,
            "trailing second also carries exactly one pulse"
        );
        assert_eq!(pulsing_chunks, PULSE_FRAMES_PER_SECOND * 2);
        // Silence must be digital silence, not dither.
        let mut silent_source =
            SyntheticAudio::new(fixture_key(TrackKind::SystemAudio), 2).expect("stereo source");
        for _ in 0..10 {
            let chunk = silent_source.next_frame().expect("chunk");
            if !frame_is_pulsing(chunk.stamp.pts_us) {
                assert!(
                    chunk.samples.iter().all(|sample| *sample == 0),
                    "non-pulsing chunk must be exactly zero"
                );
            }
        }
    }

    #[test]
    fn audio_first_chunk_fades_in_from_silence() {
        let mut source =
            SyntheticAudio::new(fixture_key(TrackKind::Microphone), 1).expect("source");
        let first = source.next_frame().expect("first chunk");
        assert_eq!(first.samples[0], 0, "envelope starts at zero");
        assert!(first.samples.iter().any(|sample| *sample != 0));
        assert!(first
            .samples
            .iter()
            .all(|sample| sample.abs() <= AUDIO_AMPLITUDE as i16));
    }

    #[test]
    fn audio_is_deterministic_across_instances() {
        let key = fixture_key(TrackKind::Microphone);
        let mut first = SyntheticAudio::new(key, 2).expect("first");
        let mut second = SyntheticAudio::new(key, 2).expect("second");
        for _ in 0..25 {
            let a = first.next_frame().expect("a");
            let b = second.next_frame().expect("b");
            assert_eq!(a.samples, b.samples, "same key must render identical PCM");
            assert_eq!(a.stamp, b.stamp);
        }
    }

    #[test]
    fn stereo_channels_are_not_copies() {
        let mut mono = SyntheticAudio::new(fixture_key(TrackKind::Microphone), 1).expect("mono");
        let mut stereo = SyntheticAudio::new(fixture_key(TrackKind::Microphone), 2).expect("stereo");
        let mono_chunk = mono.next_frame().expect("mono");
        let stereo_chunk = stereo.next_frame().expect("stereo");
        // AudioPcm uses interleaved stereo: L0,R0,L1,R1..., not two
        // consecutive planar arrays.
        let left: Vec<i16> = stereo_chunk.samples.iter().step_by(2).copied().collect();
        let right: Vec<i16> = stereo_chunk.samples.iter().skip(1).step_by(2).copied().collect();
        assert_ne!(left, right, "stereo channels must differ");
        assert_eq!(left, mono_chunk.samples, "channel 0 is the mono signal");
        assert_eq!(stereo_chunk.samples.len(), 1920);
    }

    #[test]
    fn microphone_and_system_keys_are_distinct() {
        let base = fixture_key(TrackKind::Microphone);
        let (mic, system) = SyntheticAudio::mic_and_system(&base).expect("derived keys");
        assert_ne!(mic, system);
        assert_eq!(mic.track, TrackKind::Microphone);
        assert_eq!(system.track, TrackKind::SystemAudio);
        assert!(mic.valid() && system.valid());
        assert_eq!(
            SyntheticAudio::key_for(&base, TrackKind::CameraVideo).err(),
            Some(MediaError::InvalidFrame),
            "video tracks are not audio keys"
        );

        let mut mic_source = SyntheticAudio::new(mic, 1).expect("mic source");
        let mut system_source = SyntheticAudio::new(system, 1).expect("system source");
        let mic_chunk = mic_source.next_frame().expect("mic");
        let system_chunk = system_source.next_frame().expect("system");
        assert_eq!(mic_chunk.key, mic);
        assert_eq!(system_chunk.key, system);
        assert_ne!(mic_chunk.key, system_chunk.key);
        assert!(mic_chunk.validate().is_ok());
        assert!(system_chunk.validate().is_ok());
    }

    #[test]
    fn audio_stop_is_terminal() {
        let mut source =
            SyntheticAudio::new(fixture_key(TrackKind::SystemAudio), 1).expect("source");
        source.next_frame().expect("chunk");
        source.stop();
        source.stop(); // idempotent
        assert!(source.is_stopped());
        assert_eq!(source.next_frame().err(), Some(MediaError::Cancelled));
    }

    #[test]
    fn tone_maths_are_exact_integers() {
        assert_eq!(TONE_SAMPLES_PER_CYCLE, 48);
        assert_eq!(AUDIO_SAMPLES_PER_FRAME, 960);
        assert_eq!(PULSE_FRAMES_PER_SECOND, 5);
        assert_eq!(sine_q15(0), 0);
        assert_eq!(sine_q15(16_384), 16_384, "quarter cycle is the peak");
        assert_eq!(sine_q15(32_768), 0);
        assert_eq!(sine_q15(49_152), -16_384, "three quarter cycle is the trough");
        // The phase argument is a u16; the approximation stays in range for
        // every reachable phase.
        for step in 0u32..1024 {
            let phase = ((step * 61) & 0xFFFF) as u16;
            let value = sine_q15(phase);
            assert!(value >= -16_384 && value <= 16_384, "phase {} value {}", phase, value);
        }
        for step in 0..48u64 {
            let phase = tone_phase(step);
            assert!(
                (phase as u32) < 65_536,
                "phase must stay inside one cycle, got {}",
                phase
            );
        }
        assert_eq!(tone_phase(0), 0);
        assert_eq!(tone_phase(48), 0, "one cycle later, same phase");
        assert_eq!(pulse_envelope_q16(0), 0, "starts silent");
        assert_eq!(pulse_envelope_q16(PULSE_US), 0, "ends silent");
        assert_eq!(pulse_envelope_q16(1_500_000), 0, "silent outside the pulse");
        assert_eq!(pulse_envelope_q16(PULSE_RAMP_US), 65_536, "full level inside the pulse");
    }

    #[test]
    fn synthetic_frames_fit_a_bounded_queue_by_retained_capacity() {
        let cfg = QueueConfig::checked(4, 8 << 20, 0, OverflowPolicy::DropOldest).expect("config");
        let mut queue: BoundedQueue<I420Frame> = BoundedQueue::new(cfg);
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), hd_720p(), 30).expect("source");
        for _ in 0..10 {
            let frame = source.next_frame().expect("frame");
            let expected = frame.retained_bytes();
            assert!(queue.push(frame).expect("admitted").admitted);
            assert!(queue.bytes() >= expected);
            assert!(queue.bytes() <= cfg.limits.max_bytes);
            assert!(queue.len() <= cfg.limits.max_items);
        }
        let stats = queue.stats();
        assert_eq!(stats.admitted, 10);
        assert_eq!(stats.dropped_oldest, 6);
    }

    #[test]
    fn a_single_1080p_frame_can_be_refused_by_the_byte_ceiling() {
        let mut source =
            SyntheticVideo::new(fixture_key(TrackKind::ScreenVideo), hd_1080p(), 30).expect("source");
        let frame = source.next_frame().expect("frame");
        let retained = frame.retained_bytes();
        let cfg = QueueConfig::checked(8, retained - 1, 0, OverflowPolicy::DropOldest).expect("config");
        let mut queue: BoundedQueue<I420Frame> = BoundedQueue::new(cfg);
        assert_eq!(queue.push(frame).err(), Some(MediaError::Budget));
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.stats().rejected, 1);
    }

    #[test]
    fn synthetic_audio_fits_a_bounded_queue() {
        let cfg = QueueConfig::checked(10, 1 << 16, 0, OverflowPolicy::DropOldest).expect("config");
        let mut queue: BoundedQueue<AudioPcm> = BoundedQueue::new(cfg);
        let mut source =
            SyntheticAudio::new(fixture_key(TrackKind::Microphone), 2).expect("source");
        for index in 0u64..50 {
            let chunk = source.next_frame().expect("chunk");
            queue.push(chunk).expect("admitted");
            assert!(queue.len() <= 10);
            assert!(queue.bytes() <= (1 << 16));
        }
        assert_eq!(queue.stats().dropped_oldest, 40);
    }
}
