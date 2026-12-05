//! Explicit, local device diagnostic. Never start from login/demo/bench constructors.
//!
//! Integration: export this module from lib.rs; keep `Option<Diagnostic>` in the UI
//! or worker. Only an explicit UI action (or the authorized --test-audio-devices
//! command) calls `Diagnostic::start(waker)`. Its return acknowledges thread
//! creation, NOT hardware readiness: wait for `Phase::Running` in `subscribe()`.
//! Call `start_test_tone` only after a separate user action, and `request_stop`
//! followed by `try_join` on UI updates (or bounded `stop` off the UI thread).
//!
//! CPAL 0.17.3 primary references, read 2026-10-13:
//! https://docs.rs/cpal/0.17.3/cpal/traits/trait.DeviceTrait.html
//! https://docs.rs/cpal/0.17.3/cpal/traits/trait.StreamTrait.html
//! https://docs.rs/cpal/0.17.3/cpal/enum.SampleFormat.html
//! Also checked the public docs in the locally cached cpal-0.17.3/src/{lib,
//! traits,samples_formats}.rs. Choose native defaults independently; fallback
//! uses advertised ranges and checked sample rates. All PCM sample types are
//! handled, including unsigned equilibrium; DSD/unknown types are rejected.
//!
//! This shares voice::AudioStart and PCM_FRAME_LEN, but deliberately does not
//! instantiate NativeAudio: that transport adapter requires stereo 48 kHz and
//! stores PCM frames. This owner accepts native mono/rates, reduces input to
//! scalar levels inside the callback, and never routes input to output.
//! No network, file logging, subprocesses, raw audio queues or recordings.
//! Device names are bounded UI metadata only (not Debug); never log snapshots.
//! Local mocks establish lifecycle/math only, not physical or Discord voice
//! compatibility. CPAL may create callback threads; this remains one process.
//!
//! CPAL documents that not every backend honors build timeouts. `stop` bounds
//! the caller's wait, not an uncooperative driver: timeout retains the handle
//! for retry, never claims cleanup succeeded. Drop requests stop and waits at
//! most STOP_WAIT; if a backend hangs, its thread can outlive the handle until
//! the backend returns. Streams are always created/dropped on their owner.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, Sample, SampleFormat, SizedSample, SupportedStreamConfig};
use tokio::sync::watch;

use crate::voice::{AudioStart, PCM_FRAME_LEN};

pub const LEVEL_INTERVAL: Duration = Duration::from_millis(100);
pub const STOP_WAIT: Duration = Duration::from_millis(500);
/// Maximum normalized peak (about -30.5 dBFS). Acoustic loudness is device-dependent.
pub const MAX_TONE_AMPLITUDE: f32 = 0.03;
pub const TONE_DURATION: Duration = Duration::from_secs(2);
const DEVICE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Starting,
    Running,
    Stopped,
    Failed,
}

/// Fixed errors only; backend error strings are deliberately discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticError {
    OwnerUnavailable,
    InputUnavailable,
    OutputUnavailable,
    InputConfig,
    OutputConfig,
    InputOpen,
    OutputOpen,
    InputStart,
    OutputStart,
    InputStream,
    OutputStream,
    InvalidTone,
    NotRunning,
    StopTimeout,
}

impl std::fmt::Display for DiagnosticError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OwnerUnavailable => "audio diagnostic owner unavailable",
            Self::InputUnavailable => "default microphone unavailable",
            Self::OutputUnavailable => "default speaker unavailable",
            Self::InputConfig => "microphone PCM configuration unavailable",
            Self::OutputConfig => "speaker PCM configuration unavailable",
            Self::InputOpen => "microphone stream could not be opened",
            Self::OutputOpen => "speaker stream could not be opened",
            Self::InputStart => "microphone stream could not be started",
            Self::OutputStart => "speaker stream could not be started",
            Self::InputStream => "microphone stream failed",
            Self::OutputStream => "speaker stream failed",
            Self::InvalidTone => "tone amplitude must be finite, positive and at most 0.03",
            Self::NotRunning => "audio diagnostic is not running",
            Self::StopTimeout => "audio diagnostic cleanup has not completed",
        })
    }
}
impl std::error::Error for DiagnosticError {}

#[derive(Clone)]
pub struct DeviceInfo {
    /// UI display only; sanitized and limited to 128 characters.
    pub display_name: String,
    pub channels: u16,
    pub sample_rate: u32,
    pub sample_format: SampleFormat,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Level {
    /// Normalized across all input channels, no resampling/downmixing.
    pub rms: f32,
    pub peak: f32,
}

#[derive(Clone)]
pub struct Snapshot {
    pub phase: Phase,
    pub input: Option<DeviceInfo>,
    pub output: Option<DeviceInfo>,
    pub level: Level,
    /// Device frames (one sample per channel), not 20 ms Opus packets.
    pub input_frames: u64,
    pub output_frames: u64,
    pub errors: u64,
    pub error: Option<DiagnosticError>,
    pub tone_active: bool,
}
impl Snapshot {
    fn starting() -> Self {
        Self {
            phase: Phase::Starting,
            input: None,
            output: None,
            level: Level::default(),
            input_frames: 0,
            output_frames: 0,
            errors: 0,
            error: None,
            tone_active: false,
        }
    }
}

#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    input_frames: AtomicU64,
    output_frames: AtomicU64,
    input_errors: AtomicU64,
    output_errors: AtomicU64,
    tone_amplitude: AtomicU32,
    tone_until_ms: AtomicU64,
}
impl Shared {
    fn stream_error(&self) -> Option<DiagnosticError> {
        if self.input_errors.load(Ordering::Relaxed) != 0 {
            Some(DiagnosticError::InputStream)
        } else if self.output_errors.load(Ordering::Relaxed) != 0 {
            Some(DiagnosticError::OutputStream)
        } else {
            None
        }
    }
}

/// No device enumeration, channels or threads exist until explicit `start`.
pub struct Diagnostic {
    shared: Arc<Shared>,
    updates: watch::Receiver<Snapshot>,
    owner: Option<JoinHandle<()>>,
    epoch: Instant,
}
impl Diagnostic {
    /// Asynchronous start on a dedicated std thread. Read the watch for readiness
    /// or failure; Ok here means the owner was spawned, not that devices opened.
    pub fn start(waker: impl Fn() + Send + Sync + 'static) -> Result<Self, DiagnosticError> {
        Self::start_backend(NativeBackend, Arc::new(waker))
    }

    fn start_backend<B: Backend + Send + 'static>(
        backend: B,
        waker: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Self, DiagnosticError> {
        let epoch = Instant::now();
        let shared = Arc::new(Shared::default());
        let (publish, updates) = watch::channel(Snapshot::starting());
        let (levels, receive) = mpsc::sync_channel(1);
        let state = shared.clone();
        let owner = thread::Builder::new()
            .name("audio-diagnostic".into())
            .spawn(move || run_owner(backend, state, publish, receive, levels, epoch, waker))
            .map_err(|_| DiagnosticError::OwnerUnavailable)?;
        Ok(Self {
            shared,
            updates,
            owner: Some(owner),
            epoch,
        })
    }

    pub fn subscribe(&self) -> watch::Receiver<Snapshot> {
        self.updates.clone()
    }
    pub fn snapshot(&self) -> Snapshot {
        self.updates.borrow().clone()
    }

    /// Nonblocking readiness result. Only Some(Ok(())) establishes that both
    /// device streams opened and started; None means startup is still pending.
    pub fn ready(&self) -> Option<Result<(), DiagnosticError>> {
        let snapshot = self.updates.borrow();
        match snapshot.phase {
            Phase::Starting => None,
            Phase::Running if !self.shared.stop.load(Ordering::Acquire) => {
                Some(self.shared.stream_error().map_or(Ok(()), Err))
            }
            Phase::Failed => Some(Err(snapshot
                .error
                .unwrap_or(DiagnosticError::OwnerUnavailable))),
            Phase::Running | Phase::Stopped => Some(Err(DiagnosticError::NotRunning)),
        }
    }

    /// Separate explicit user choice: 440 Hz for at most two seconds, no mic loop.
    pub fn start_test_tone(&self, amplitude: f32) -> Result<(), DiagnosticError> {
        if !amplitude.is_finite() || amplitude <= 0.0 || amplitude > MAX_TONE_AMPLITUDE {
            return Err(DiagnosticError::InvalidTone);
        }
        if self.shared.stop.load(Ordering::Acquire)
            || self.shared.stream_error().is_some()
            || self.updates.borrow().phase != Phase::Running
        {
            return Err(DiagnosticError::NotRunning);
        }
        self.shared
            .tone_amplitude
            .store(amplitude.to_bits(), Ordering::Relaxed);
        self.shared.tone_until_ms.store(
            elapsed_ms(self.epoch).saturating_add(TONE_DURATION.as_millis() as u64),
            Ordering::Release,
        );
        Ok(())
    }
    pub fn stop_test_tone(&self) {
        self.shared.tone_until_ms.store(0, Ordering::Release);
    }

    pub fn request_stop(&self) {
        self.shared.stop.store(true, Ordering::Release);
        self.stop_test_tone();
        if let Some(owner) = &self.owner {
            owner.thread().unpark();
        }
    }

    /// Nonblocking join for the UI; true means streams and telemetry queue dropped.
    pub fn try_join(&mut self) -> Result<bool, DiagnosticError> {
        if self
            .owner
            .as_ref()
            .is_some_and(|owner| !owner.is_finished())
        {
            return Ok(false);
        }
        if let Some(owner) = self.owner.take() {
            owner
                .join()
                .map_err(|_| DiagnosticError::OwnerUnavailable)?;
        }
        Ok(true)
    }

    /// Idempotent, bounded caller wait; retry after StopTimeout. Prefer request_stop
    /// plus try_join from the UI. Failed device startup remains Failed after stop.
    pub fn stop(&mut self) -> Result<(), DiagnosticError> {
        self.stop_with_timeout(STOP_WAIT)
    }
    fn stop_with_timeout(&mut self, wait: Duration) -> Result<(), DiagnosticError> {
        self.request_stop();
        let deadline = Instant::now() + wait;
        loop {
            if self.try_join()? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(DiagnosticError::StopTimeout);
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}
impl Drop for Diagnostic {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn elapsed_ms(epoch: Instant) -> u64 {
    epoch.elapsed().as_millis().min(u64::MAX as u128) as u64
}

/// Scalar accumulator only; raw samples never survive their callback.
#[derive(Default)]
struct Accumulator {
    squares: f64,
    samples: u64,
    peak: f32,
}
impl Accumulator {
    fn add(&mut self, sample: f32) {
        // Defensive normalization for malformed floating-point driver samples.
        let value = if sample.is_finite() {
            sample.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        self.squares += f64::from(value) * f64::from(value);
        self.samples = self.samples.saturating_add(1);
        self.peak = self.peak.max(value.abs());
    }
    fn level(&self) -> Level {
        Level {
            rms: if self.samples == 0 {
                0.0
            } else {
                (self.squares / self.samples as f64).sqrt().clamp(0.0, 1.0) as f32
            },
            peak: self.peak,
        }
    }
}

/// Pure adapter for an existing NativeAudio frame; retains no frame and opens
/// no device. The diagnostic itself never constructs NativeAudio's PCM queues.
pub fn native_frame_level(frame: &[i16; PCM_FRAME_LEN]) -> Level {
    let mut accumulator = Accumulator::default();
    for &sample in frame {
        accumulator.add(sample.to_sample::<f32>());
    }
    accumulator.level()
}

struct InputMeter {
    sum: Accumulator,
    channels: usize,
    remainder: usize,
    next: Instant,
    sender: SyncSender<Level>,
    shared: Arc<Shared>,
}
impl InputMeter {
    fn new(sender: SyncSender<Level>, shared: Arc<Shared>) -> Self {
        Self {
            sum: Accumulator::default(),
            channels: 1,
            remainder: 0,
            next: Instant::now() + LEVEL_INTERVAL,
            sender,
            shared,
        }
    }
    fn input<T>(&mut self, data: &[T], now: Instant)
    where
        T: Sample,
        f32: FromSample<T>,
    {
        for &sample in data {
            self.sum.add(sample.to_sample::<f32>());
        }
        let samples = self.remainder.saturating_add(data.len());
        self.shared
            .input_frames
            .fetch_add((samples / self.channels) as u64, Ordering::Relaxed);
        self.remainder = samples % self.channels;
        if now >= self.next {
            // Capacity one; retain only scalar aggregates when UI/owner lags.
            if self.sender.try_send(self.sum.level()).is_ok() {
                self.sum = Accumulator::default();
            }
            self.next = now + LEVEL_INTERVAL;
        }
    }
}

struct Tone {
    phase: f64,
    channels: usize,
    sample_rate: u32,
    epoch: Instant,
    shared: Arc<Shared>,
}
impl Tone {
    fn fill<T: SizedSample + FromSample<f32>>(&mut self, data: &mut [T]) {
        let until = self.shared.tone_until_ms.load(Ordering::Acquire);
        let now = elapsed_ms(self.epoch);
        let enabled = until > now
            && !self.shared.stop.load(Ordering::Acquire)
            && self.shared.stream_error().is_none();
        let amplitude = if enabled {
            f32::from_bits(self.shared.tone_amplitude.load(Ordering::Relaxed))
        } else {
            0.0
        };
        for (index, frame) in data.chunks_mut(self.channels).enumerate() {
            let inside_duration = enabled
                && now.saturating_add(index as u64 * 1_000 / u64::from(self.sample_rate)) < until;
            let value = if inside_duration {
                self.phase.sin() as f32 * amplitude
            } else {
                0.0
            };
            for sample in frame {
                *sample = if value == 0.0 {
                    T::EQUILIBRIUM
                } else {
                    T::from_sample(value)
                };
            }
            self.phase = (self.phase + std::f64::consts::TAU * 440.0 / f64::from(self.sample_rate))
                % std::f64::consts::TAU;
        }
        self.shared
            .output_frames
            .fetch_add((data.len() / self.channels) as u64, Ordering::Relaxed);
    }
}

trait Backend {
    type Streams;
    /// Success MUST mean both streams were built and play() succeeded. A partial
    /// failure must drop both on this thread. The streams need not implement Send.
    fn open(
        self,
        input: InputMeter,
        shared: Arc<Shared>,
        epoch: Instant,
    ) -> Result<(Self::Streams, DeviceInfo, DeviceInfo), DiagnosticError>;
}

fn run_owner<B: Backend>(
    backend: B,
    shared: Arc<Shared>,
    publish: watch::Sender<Snapshot>,
    receive: Receiver<Level>,
    levels: SyncSender<Level>,
    epoch: Instant,
    waker: Arc<dyn Fn() + Send + Sync>,
) {
    let mut snapshot = Snapshot::starting();
    let mut streams = None;
    if !shared.stop.load(Ordering::Acquire) {
        match backend.open(
            InputMeter::new(levels, shared.clone()),
            shared.clone(),
            epoch,
        ) {
            Ok((opened, input, output)) => {
                streams = Some(opened);
                snapshot.input = Some(input);
                snapshot.output = Some(output);
                if let Some(error) = shared.stream_error() {
                    snapshot.error = Some(error);
                }
            }
            Err(DiagnosticError::NotRunning) if shared.stop.load(Ordering::Acquire) => {}
            Err(error) => {
                snapshot.error = Some(error);
            }
        }
    }
    if snapshot.error.is_none() && !shared.stop.load(Ordering::Acquire) {
        snapshot.phase = Phase::Running;
        update_counters(&mut snapshot, &shared);
        publish.send_replace(snapshot.clone());
        waker();
        let mut next = Instant::now() + LEVEL_INTERVAL;
        while !shared.stop.load(Ordering::Acquire) {
            if let Some(error) = shared.stream_error() {
                snapshot.error = Some(error);
                break;
            }
            let now = Instant::now();
            if now >= next {
                snapshot.level = receive.try_recv().unwrap_or_default();
                update_counters(&mut snapshot, &shared);
                snapshot.tone_active =
                    shared.tone_until_ms.load(Ordering::Acquire) > elapsed_ms(epoch);
                publish.send_replace(snapshot.clone());
                waker();
                next = Instant::now() + LEVEL_INTERVAL;
            }
            thread::park_timeout(next.saturating_duration_since(Instant::now()));
        }
    }
    shared.stop.store(true, Ordering::Release);
    shared.tone_until_ms.store(0, Ordering::Release);
    // Dropping is the stop operation; avoid a backend's potentially blocking pause.
    drop(streams);
    drop(receive);
    update_counters(&mut snapshot, &shared);
    if snapshot.error.is_none() {
        snapshot.error = shared.stream_error();
    }
    snapshot.phase = if snapshot.error.is_some() {
        Phase::Failed
    } else {
        Phase::Stopped
    };
    if snapshot.error.is_some() {
        snapshot.errors = snapshot.errors.max(1);
    }
    snapshot.level = Level::default();
    snapshot.tone_active = false;
    publish.send_replace(snapshot);
    waker();
}

fn update_counters(snapshot: &mut Snapshot, shared: &Shared) {
    snapshot.input_frames = shared.input_frames.load(Ordering::Relaxed);
    snapshot.output_frames = shared.output_frames.load(Ordering::Relaxed);
    snapshot.errors = shared
        .input_errors
        .load(Ordering::Relaxed)
        .saturating_add(shared.output_errors.load(Ordering::Relaxed));
}

fn supported_pcm(format: SampleFormat) -> bool {
    matches!(
        format,
        SampleFormat::I8
            | SampleFormat::I16
            | SampleFormat::I24
            | SampleFormat::I32
            | SampleFormat::I64
            | SampleFormat::U8
            | SampleFormat::U16
            | SampleFormat::U24
            | SampleFormat::U32
            | SampleFormat::U64
            | SampleFormat::F32
            | SampleFormat::F64
    )
}
fn usable(config: &SupportedStreamConfig) -> bool {
    (1..=32).contains(&config.channels())
        && (8_000..=192_000).contains(&config.sample_rate())
        && supported_pcm(config.sample_format())
}
fn choose_config(
    default: Option<SupportedStreamConfig>,
    ranges: impl Iterator<Item = cpal::SupportedStreamConfigRange>,
    capture: bool,
) -> Option<SupportedStreamConfig> {
    if let Some(default) = default.filter(usable) {
        return Some(default);
    }
    ranges
        .filter_map(|range| {
            let low = range.min_sample_rate().max(8_000);
            let high = range.max_sample_rate().min(192_000);
            if low > high {
                return None;
            }
            range
                .try_with_sample_rate(48_000_u32.clamp(low, high))
                .filter(usable)
        })
        .min_by_key(|config| {
            (
                config.channels() != if capture { 1 } else { 2 },
                config.sample_rate() != 48_000,
                config.sample_rate().abs_diff(48_000),
                config.channels(),
            )
        })
}
fn config(device: &cpal::Device, capture: bool) -> Result<SupportedStreamConfig, DiagnosticError> {
    let failure = if capture {
        DiagnosticError::InputConfig
    } else {
        DiagnosticError::OutputConfig
    };
    let default = if capture {
        device.default_input_config()
    } else {
        device.default_output_config()
    }
    .ok();
    if let Some(default) = default.as_ref().filter(|config| usable(config)) {
        return Ok(default.clone());
    }
    if capture {
        choose_config(
            default,
            device.supported_input_configs().map_err(|_| failure)?,
            true,
        )
    } else {
        choose_config(
            default,
            device.supported_output_configs().map_err(|_| failure)?,
            false,
        )
    }
    .ok_or(failure)
}
fn device_info(device: &cpal::Device, config: &SupportedStreamConfig) -> DeviceInfo {
    let display_name = device
        .description()
        .map(|description| {
            description
                .name()
                .chars()
                .filter(|ch| !ch.is_control())
                .take(128)
                .collect()
        })
        .unwrap_or_else(|_| "Default audio device".into());
    DeviceInfo {
        display_name,
        channels: config.channels(),
        sample_rate: config.sample_rate(),
        sample_format: config.sample_format(),
    }
}

struct NativeBackend;
impl Backend for NativeBackend {
    type Streams = (cpal::Stream, cpal::Stream);
    fn open(
        self,
        mut meter: InputMeter,
        shared: Arc<Shared>,
        epoch: Instant,
    ) -> Result<(Self::Streams, DeviceInfo, DeviceInfo), DiagnosticError> {
        let request = AudioStart {
            capture: true,
            output: true,
        };
        debug_assert!(request.capture && request.output);
        let host = cpal::default_host();
        let input = host
            .default_input_device()
            .ok_or(DiagnosticError::InputUnavailable)?;
        let output = host
            .default_output_device()
            .ok_or(DiagnosticError::OutputUnavailable)?;
        let input_config = config(&input, request.capture)?;
        let output_config = config(&output, false)?;
        let input_info = device_info(&input, &input_config);
        let output_info = device_info(&output, &output_config);
        meter.channels = input_config.channels() as usize;
        let tone = Tone {
            phase: 0.0,
            channels: output_config.channels() as usize,
            sample_rate: output_config.sample_rate(),
            epoch,
            shared: shared.clone(),
        };
        if shared.stop.load(Ordering::Acquire) {
            return Err(DiagnosticError::NotRunning);
        }
        let input_stream = dispatch_input(&input, &input_config, meter)?;
        if shared.stop.load(Ordering::Acquire) {
            return Err(DiagnosticError::NotRunning);
        }
        let output_stream = dispatch_output(&output, &output_config, tone)?;
        if shared.stop.load(Ordering::Acquire) {
            return Err(DiagnosticError::NotRunning);
        }
        input_stream
            .play()
            .map_err(|_| DiagnosticError::InputStart)?;
        if shared.stop.load(Ordering::Acquire) {
            return Err(DiagnosticError::NotRunning);
        }
        output_stream
            .play()
            .map_err(|_| DiagnosticError::OutputStart)?;
        Ok(((input_stream, output_stream), input_info, output_info))
    }
}

fn build_input<T: SizedSample>(
    device: &cpal::Device,
    config: &SupportedStreamConfig,
    mut meter: InputMeter,
) -> Result<cpal::Stream, DiagnosticError>
where
    f32: FromSample<T>,
{
    let errors = meter.shared.clone();
    device
        .build_input_stream::<T, _, _>(
            &config.config(),
            move |data, _| {
                meter.input(data, Instant::now());
            },
            move |_| {
                errors.input_errors.fetch_add(1, Ordering::Relaxed);
            },
            Some(DEVICE_TIMEOUT),
        )
        .map_err(|_| DiagnosticError::InputOpen)
}
fn build_output<T: SizedSample + FromSample<f32>>(
    device: &cpal::Device,
    config: &SupportedStreamConfig,
    mut tone: Tone,
) -> Result<cpal::Stream, DiagnosticError> {
    let errors = tone.shared.clone();
    device
        .build_output_stream::<T, _, _>(
            &config.config(),
            move |data, _| {
                tone.fill(data);
            },
            move |_| {
                errors.output_errors.fetch_add(1, Ordering::Relaxed);
            },
            Some(DEVICE_TIMEOUT),
        )
        .map_err(|_| DiagnosticError::OutputOpen)
}

macro_rules! dispatch_pcm {
    ($build:ident, $device:expr, $config:expr, $callback:expr, $error:expr) => {
        match $config.sample_format() {
            SampleFormat::I8 => $build::<i8>($device, $config, $callback),
            SampleFormat::I16 => $build::<i16>($device, $config, $callback),
            SampleFormat::I24 => $build::<cpal::I24>($device, $config, $callback),
            SampleFormat::I32 => $build::<i32>($device, $config, $callback),
            SampleFormat::I64 => $build::<i64>($device, $config, $callback),
            SampleFormat::U8 => $build::<u8>($device, $config, $callback),
            SampleFormat::U16 => $build::<u16>($device, $config, $callback),
            SampleFormat::U24 => $build::<cpal::U24>($device, $config, $callback),
            SampleFormat::U32 => $build::<u32>($device, $config, $callback),
            SampleFormat::U64 => $build::<u64>($device, $config, $callback),
            SampleFormat::F32 => $build::<f32>($device, $config, $callback),
            SampleFormat::F64 => $build::<f64>($device, $config, $callback),
            _ => Err($error),
        }
    };
}
fn dispatch_input(
    device: &cpal::Device,
    config: &SupportedStreamConfig,
    meter: InputMeter,
) -> Result<cpal::Stream, DiagnosticError> {
    dispatch_pcm!(
        build_input,
        device,
        config,
        meter,
        DiagnosticError::InputConfig
    )
}
fn dispatch_output(
    device: &cpal::Device,
    config: &SupportedStreamConfig,
    tone: Tone,
) -> Result<cpal::Stream, DiagnosticError> {
    dispatch_pcm!(
        build_output,
        device,
        config,
        tone,
        DiagnosticError::OutputConfig
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn configuration(channels: u16, rate: u32, format: SampleFormat) -> SupportedStreamConfig {
        SupportedStreamConfig::new(channels, rate, cpal::SupportedBufferSize::Unknown, format)
    }
    fn range(
        channels: u16,
        low: u32,
        high: u32,
        format: SampleFormat,
    ) -> cpal::SupportedStreamConfigRange {
        cpal::SupportedStreamConfigRange::new(
            channels,
            low,
            high,
            cpal::SupportedBufferSize::Unknown,
            format,
        )
    }
    fn info() -> DeviceInfo {
        DeviceInfo {
            display_name: "Mock device".into(),
            channels: 1,
            sample_rate: 48_000,
            sample_format: SampleFormat::F32,
        }
    }
    fn wait_phase(diagnostic: &Diagnostic, wanted: Phase) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while diagnostic.snapshot().phase != wanted {
            assert!(
                Instant::now() < deadline,
                "mock owner did not reach requested state"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn levels_are_normalized_and_no_samples_are_retained() {
        assert_eq!(native_frame_level(&[0; PCM_FRAME_LEN]), Level::default());
        let level = native_frame_level(&[16_384; PCM_FRAME_LEN]);
        assert_eq!(
            level,
            Level {
                rms: 0.5,
                peak: 0.5
            }
        );
        let mut accumulator = Accumulator::default();
        for sample in [f32::NAN, f32::INFINITY, 2.0, -2.0] {
            accumulator.add(sample);
        }
        assert_eq!(accumulator.level().peak, 1.0);
        assert!((accumulator.level().rms - 0.5_f32.sqrt()).abs() < 1e-6);
        assert!(std::mem::size_of::<Accumulator>() <= 32);
    }

    #[test]
    fn callback_telemetry_is_capacity_one_and_rate_limited() {
        let (sender, receive) = mpsc::sync_channel(1);
        let shared = Arc::new(Shared::default());
        let mut meter = InputMeter::new(sender, shared.clone());
        let initial = meter.next - LEVEL_INTERVAL;
        meter.input(&[0.5_f32; 48], initial);
        assert!(receive.try_recv().is_err());
        meter.input(&[0.5_f32; 48], initial + LEVEL_INTERVAL);
        meter.input(&[0.5_f32; 48], initial + LEVEL_INTERVAL * 2);
        assert_eq!(
            receive.try_recv().unwrap(),
            Level {
                rms: 0.5,
                peak: 0.5
            }
        );
        assert!(receive.try_recv().is_err());
        // The full queue retained scalar aggregates, and lost no frame counts.
        meter.input(&[0.5_f32; 48], initial + LEVEL_INTERVAL * 3);
        assert_eq!(
            receive.try_recv().unwrap(),
            Level {
                rms: 0.5,
                peak: 0.5
            }
        );
        assert_eq!(shared.input_frames.load(Ordering::Relaxed), 192);
        meter.channels = 2;
        meter.input(&[0_u16; 3], initial);
        meter.input(&[32_768_u16; 1], initial);
        assert_eq!(shared.input_frames.load(Ordering::Relaxed), 194);
    }

    #[test]
    fn every_pcm_format_has_unsigned_or_signed_silence() {
        fn check<T: SizedSample + FromSample<f32>>() {
            let shared = Arc::new(Shared::default());
            let mut tone = Tone {
                phase: 0.0,
                channels: 1,
                sample_rate: 48_000,
                epoch: Instant::now(),
                shared,
            };
            let mut data = [T::from_sample(0.5); 8];
            tone.fill(&mut data);
            assert!(data.iter().all(|sample| *sample == T::EQUILIBRIUM));
        }
        check::<i8>();
        check::<i16>();
        check::<cpal::I24>();
        check::<i32>();
        check::<i64>();
        check::<u8>();
        check::<u16>();
        check::<cpal::U24>();
        check::<u32>();
        check::<u64>();
        check::<f32>();
        check::<f64>();
    }

    #[test]
    fn config_defaults_are_independent_and_fallback_checks_ranges() {
        let input = choose_config(
            Some(configuration(1, 44_100, SampleFormat::U16)),
            std::iter::empty(),
            true,
        )
        .unwrap();
        let output = choose_config(
            Some(configuration(2, 96_000, SampleFormat::F64)),
            std::iter::empty(),
            false,
        )
        .unwrap();
        assert_eq!((input.channels(), input.sample_rate()), (1, 44_100));
        assert_eq!((output.channels(), output.sample_rate()), (2, 96_000));
        let input = choose_config(
            None,
            [
                range(2, 44_100, 96_000, SampleFormat::F32),
                range(1, 44_100, 48_000, SampleFormat::I24),
            ]
            .into_iter(),
            true,
        )
        .unwrap();
        assert_eq!((input.channels(), input.sample_rate()), (1, 48_000));
        let native = choose_config(
            None,
            [range(1, 44_100, 44_100, SampleFormat::I16)].into_iter(),
            true,
        )
        .unwrap();
        assert_eq!(native.sample_rate(), 44_100);
        assert!(
            choose_config(
                None,
                [
                    range(0, 48_000, 48_000, SampleFormat::F32),
                    range(1, 1, 7_999, SampleFormat::F32),
                    range(1, 48_000, 48_000, SampleFormat::DsdU8)
                ]
                .into_iter(),
                true
            )
            .is_none()
        );
    }

    struct MockStreams {
        drops: Arc<AtomicUsize>,
        owner: thread::ThreadId,
        _meter: InputMeter,
    }
    impl Drop for MockStreams {
        fn drop(&mut self) {
            assert_eq!(thread::current().id(), self.owner);
            self.drops.fetch_add(2, Ordering::Relaxed);
        }
    }
    struct MockBackend {
        drops: Arc<AtomicUsize>,
        failure: Option<DiagnosticError>,
        gate: Option<Receiver<()>>,
    }
    impl Backend for MockBackend {
        type Streams = MockStreams;
        fn open(
            self,
            mut meter: InputMeter,
            shared: Arc<Shared>,
            _: Instant,
        ) -> Result<(Self::Streams, DeviceInfo, DeviceInfo), DiagnosticError> {
            let streams = MockStreams {
                drops: self.drops,
                owner: thread::current().id(),
                _meter: {
                    meter.input(&[0.5_f32; 48], Instant::now() + LEVEL_INTERVAL);
                    meter
                },
            };
            if let Some(gate) = self.gate {
                gate.recv().unwrap();
            }
            if let Some(failure) = self.failure {
                return Err(failure);
            }
            if shared.stop.load(Ordering::Acquire) {
                return Err(DiagnosticError::NotRunning);
            }
            Ok((streams, info(), info()))
        }
    }
    fn mock(
        failure: Option<DiagnosticError>,
        gate: Option<Receiver<()>>,
    ) -> (Diagnostic, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let drops = Arc::new(AtomicUsize::new(0));
        let wakes = Arc::new(AtomicUsize::new(0));
        let count = wakes.clone();
        let diagnostic = Diagnostic::start_backend(
            MockBackend {
                drops: drops.clone(),
                failure,
                gate,
            },
            Arc::new(move || {
                count.fetch_add(1, Ordering::Relaxed);
            }),
        )
        .unwrap();
        (diagnostic, drops, wakes)
    }

    #[test]
    fn ready_only_after_open_and_stop_drops_both_on_owner() {
        let (release, gate) = mpsc::sync_channel(1);
        let (mut diagnostic, drops, _) = mock(None, Some(gate));
        assert_eq!(diagnostic.snapshot().phase, Phase::Starting);
        assert_eq!(diagnostic.ready(), None);
        assert_eq!(
            diagnostic.start_test_tone(0.01),
            Err(DiagnosticError::NotRunning)
        );
        release.send(()).unwrap();
        wait_phase(&diagnostic, Phase::Running);
        assert_eq!(diagnostic.ready(), Some(Ok(())));
        assert_eq!(diagnostic.snapshot().input_frames, 48);
        assert!(!diagnostic.snapshot().tone_active);
        diagnostic.stop().unwrap();
        assert_eq!(diagnostic.snapshot().phase, Phase::Stopped);
        assert_eq!(diagnostic.snapshot().input_frames, 48);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        diagnostic.stop().unwrap();
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn drop_without_explicit_stop_cleans_up_and_closes_watch() {
        let (diagnostic, drops, _) = mock(None, None);
        wait_phase(&diagnostic, Phase::Running);
        let watch = diagnostic.subscribe();
        drop(diagnostic);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        assert_eq!(watch.borrow().phase, Phase::Stopped);
        assert!(watch.has_changed().is_err());
    }

    #[test]
    fn partial_start_and_callback_failure_are_fixed_errors_and_clean_up() {
        let (mut diagnostic, drops, _) = mock(Some(DiagnosticError::OutputStart), None);
        wait_phase(&diagnostic, Phase::Failed);
        diagnostic.stop().unwrap();
        assert_eq!(
            diagnostic.snapshot().error,
            Some(DiagnosticError::OutputStart)
        );
        assert_eq!(diagnostic.snapshot().errors, 1);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        let (mut diagnostic, drops, _) = mock(None, None);
        wait_phase(&diagnostic, Phase::Running);
        diagnostic
            .shared
            .input_errors
            .fetch_add(1, Ordering::Relaxed);
        diagnostic.owner.as_ref().unwrap().thread().unpark();
        wait_phase(&diagnostic, Phase::Failed);
        diagnostic.stop().unwrap();
        assert_eq!(
            diagnostic.snapshot().error,
            Some(DiagnosticError::InputStream)
        );
        assert_eq!(diagnostic.snapshot().errors, 1);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn caller_stop_wait_is_bounded_and_can_be_retried() {
        let (release, gate) = mpsc::sync_channel(1);
        let (mut diagnostic, drops, _) = mock(None, Some(gate));
        // Ensure the mock has entered open before cancelling, without a timing race.
        let deadline = Instant::now() + Duration::from_secs(2);
        while diagnostic.shared.input_frames.load(Ordering::Relaxed) == 0 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            diagnostic.stop_with_timeout(Duration::ZERO),
            Err(DiagnosticError::StopTimeout)
        );
        assert!(diagnostic.owner.is_some());
        release.send(()).unwrap();
        diagnostic.stop().unwrap();
        assert_eq!(diagnostic.snapshot().phase, Phase::Stopped);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn tone_is_explicit_low_amplitude_expires_and_stop_mutes() {
        let (mut diagnostic, _, _) = mock(None, None);
        wait_phase(&diagnostic, Phase::Running);
        for amplitude in [f32::NAN, f32::INFINITY, -0.01, 0.0, 0.031] {
            assert_eq!(
                diagnostic.start_test_tone(amplitude),
                Err(DiagnosticError::InvalidTone)
            );
        }
        let mut tone = Tone {
            phase: 0.0,
            channels: 2,
            sample_rate: 48_000,
            epoch: diagnostic.epoch,
            shared: diagnostic.shared.clone(),
        };
        let mut data = [1.0_f32; 1_920];
        tone.fill(&mut data);
        assert!(data.iter().all(|&value| value == 0.0));
        diagnostic.start_test_tone(MAX_TONE_AMPLITUDE).unwrap();
        tone.fill(&mut data);
        assert!(data.iter().any(|value| value.abs() > 0.01));
        assert!(data.iter().all(|value| value.abs() <= MAX_TONE_AMPLITUDE));
        assert!(data.chunks_exact(2).all(|frame| frame[0] == frame[1]));
        diagnostic
            .shared
            .tone_until_ms
            .store(elapsed_ms(diagnostic.epoch), Ordering::Release);
        tone.fill(&mut data);
        assert!(data.iter().all(|&value| value == 0.0));
        diagnostic.start_test_tone(0.01).unwrap();
        diagnostic.request_stop();
        tone.fill(&mut data);
        assert!(data.iter().all(|&value| value == 0.0));
        diagnostic.stop().unwrap();
    }

    #[test]
    fn watch_coalesces_levels_and_wakes_at_most_ten_hz() {
        let (mut diagnostic, _, wakes) = mock(None, None);
        wait_phase(&diagnostic, Phase::Running);
        let mut watch = diagnostic.subscribe();
        watch.borrow_and_update();
        let baseline = wakes.load(Ordering::Relaxed);
        // Unparks cannot accelerate telemetry publication.
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(230) {
            diagnostic.owner.as_ref().unwrap().thread().unpark();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(wakes.load(Ordering::Relaxed) - baseline <= 3);
        assert!(watch.has_changed().unwrap());
        assert_eq!(watch.borrow().input_frames, 48);
        diagnostic.stop().unwrap();
        assert_eq!(watch.borrow().phase, Phase::Stopped);
    }
}
