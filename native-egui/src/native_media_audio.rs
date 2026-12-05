//! Bounded 48 kHz stereo output for authenticated Native Opus PCM.
//!
//! Instantiation and tests never open devices. The media owner starts CPAL
//! explicitly *after* trust verification and user Watch intent. Decode and
//! authentication happen in native-media; only AuthenticatedAudio may enter.
//! The output callback does no allocation, decoding, filesystem or network IO.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use discord_native_media::contract::{
    AuthenticatedAudio, MediaError, MediaKey, MediaResult, TrackKind,
};

pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const OUTPUT_CHANNELS: u16 = 2;
pub const FRAME_SAMPLES: usize = 960 * OUTPUT_CHANNELS as usize;
/// At most 240 ms of decoded PCM (46,080 bytes), even on a stalled output.
const MAX_QUEUED_SAMPLES: usize = FRAME_SAMPLES * 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputError {
    NoOutputDevice,
    UnsupportedFormat,
    DeviceFailure,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutputStats {
    pub queued_samples: usize,
    pub delivered_samples: u64,
    pub evicted_samples: u64,
    pub underflow_samples: u64,
    pub contentions: u64,
}

#[derive(Default)]
struct Queue {
    samples: VecDeque<i16>,
    delivered_samples: u64,
    evicted_samples: u64,
    underflow_samples: u64,
    closed: bool,
}

impl Queue {
    fn enqueue(&mut self, samples: &[i16]) -> MediaResult<()> {
        if self.closed {
            return Err(MediaError::Disconnected);
        }
        if samples.len() != FRAME_SAMPLES {
            return Err(MediaError::InvalidFrame);
        }
        while self.samples.len() + samples.len() > MAX_QUEUED_SAMPLES {
            // Evict one entire interleaved stereo frame to preserve channel
            // alignment. The latest 240 ms is preferable to seconds of lag.
            for _ in 0..FRAME_SAMPLES {
                self.samples.pop_front();
            }
            self.evicted_samples += FRAME_SAMPLES as u64;
        }
        self.samples.extend(samples.iter().copied());
        Ok(())
    }

    fn render_i16(&mut self, output: &mut [i16]) {
        for sample in output {
            match self.samples.pop_front() {
                Some(value) => {
                    *sample = value;
                    self.delivered_samples = self.delivered_samples.saturating_add(1);
                }
                None => {
                    *sample = 0;
                    self.underflow_samples = self.underflow_samples.saturating_add(1);
                }
            }
        }
    }

    fn stats(&self) -> OutputStats {
        OutputStats {
            queued_samples: self.samples.len(),
            delivered_samples: self.delivered_samples,
            evicted_samples: self.evicted_samples,
            underflow_samples: self.underflow_samples,
            contentions: 0,
        }
    }
}

/// An ephemeral audio output for one verified (room, call, epoch, sender,
/// track). Never move it across account/call transitions; drop/stop instead.
///
/// Hold this owner on the playback thread until stop. Source mixing and
/// resampling are intentionally outside this strict stereo 48 kHz contract.
pub struct NativeAudioPlayback {
    key: MediaKey,
    queue: Arc<Mutex<Queue>>,
    callback_contentions: Arc<AtomicU64>,
    output_failed: Arc<AtomicBool>,
    output: Option<cpal::Stream>,
    last_sequence: Option<u64>,
}

impl NativeAudioPlayback {
    pub fn new(key: MediaKey) -> MediaResult<Self> {
        if !key.valid() || !matches!(key.track, TrackKind::SystemAudio | TrackKind::Microphone) {
            return Err(MediaError::InvalidFrame);
        }
        Ok(Self {
            key,
            queue: Arc::new(Mutex::new(Queue::default())),
            callback_contentions: Arc::new(AtomicU64::new(0)),
            output_failed: Arc::new(AtomicBool::new(false)),
            output: None,
            last_sequence: None,
        })
    }

    /// Opens the selected OS output only following verified user Watch consent.
    /// Success means CPAL accepted the stream, not that sound was audible.
    pub fn start_default_output(&mut self) -> Result<(), OutputError> {
        if self.output.is_some() {
            return Ok(());
        }
        let device = cpal::default_host()
            .default_output_device()
            .ok_or(OutputError::NoOutputDevice)?;
        let supported = device
            .supported_output_configs()
            .map_err(|_| OutputError::DeviceFailure)?
            .find(|range| {
                range.channels() == OUTPUT_CHANNELS
                    && range.min_sample_rate() <= AUDIO_SAMPLE_RATE
                    && range.max_sample_rate() >= AUDIO_SAMPLE_RATE
                    && matches!(range.sample_format(), cpal::SampleFormat::I16 | cpal::SampleFormat::F32)
            })
            .ok_or(OutputError::UnsupportedFormat)?;
        let format = supported.sample_format();
        let stream_config = cpal::StreamConfig {
            channels: OUTPUT_CHANNELS,
            sample_rate: AUDIO_SAMPLE_RATE,
            buffer_size: cpal::BufferSize::Default,
        };
        let stream = match format {
            cpal::SampleFormat::I16 => {
                build_output::<i16>(&device, &stream_config, self.queue.clone(),
                    self.callback_contentions.clone(), self.output_failed.clone())
            }
            cpal::SampleFormat::F32 => {
                build_output::<f32>(&device, &stream_config, self.queue.clone(),
                    self.callback_contentions.clone(), self.output_failed.clone())
            }
            _ => return Err(OutputError::UnsupportedFormat),
        }?;
        self.output_failed.store(false, Ordering::Release);
        stream.play().map_err(|_| OutputError::DeviceFailure)?;
        self.output = Some(stream);
        Ok(())
    }

    /// The type cannot be constructed by callers from RTP/Opus bytes: only
    /// E2EE verification followed by an authenticated Opus decode creates it.
    /// Replays and mismatched epochs/senders are refused before queue mutation.
    pub fn enqueue_authenticated(&mut self, pcm: &AuthenticatedAudio) -> MediaResult<()> {
        let frame = pcm.frame();
        frame.validate()?;
        if frame.key != self.key
            || frame.channels != OUTPUT_CHANNELS as u8
            || frame.stamp.duration_us != 20_000
            || frame.samples.len() != FRAME_SAMPLES
            || self.last_sequence.is_some_and(|last| frame.stamp.sequence <= last)
        {
            return Err(MediaError::Unauthenticated);
        }
        self.queue.lock().map_err(|_| MediaError::Disconnected)?
            .enqueue(&frame.samples)?;
        self.last_sequence = Some(frame.stamp.sequence);
        Ok(())
    }

    pub fn stats(&self) -> OutputStats {
        let mut stats = self.queue.lock().map_or(OutputStats::default(), |queue| queue.stats());
        stats.contentions = self.callback_contentions.load(Ordering::Relaxed);
        stats
    }
    pub fn output_failed(&self) -> bool {
        self.output_failed.load(Ordering::Acquire)
    }

    pub fn stop(&mut self) {
        // Stop CPAL first to ensure callbacks cannot use discarded audio.
        self.output.take();
        if let Ok(mut queue) = self.queue.lock() {
            queue.closed = true;
            queue.samples.clear();
        }
        self.last_sequence = None;
    }
}

impl Drop for NativeAudioPlayback {
    fn drop(&mut self) { self.stop(); }
}

fn build_output<T>(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    queue: Arc<Mutex<Queue>>,
    callback_contentions: Arc<AtomicU64>,
    output_failed: Arc<AtomicBool>,
) -> Result<cpal::Stream, OutputError>
where
    T: cpal::SizedSample + cpal::FromSample<i16>,
{
    device.build_output_stream::<T, _, _>(
        config,
        move |out, _| {
            if let Ok(mut queue) = queue.try_lock() {
                for dst in out.iter_mut() {
                    if let Some(value) = queue.samples.pop_front() {
                        *dst = T::from_sample(value);
                        queue.delivered_samples = queue.delivered_samples.saturating_add(1);
                    } else {
                        *dst = T::from_sample(0);
                        queue.underflow_samples = queue.underflow_samples.saturating_add(1);
                    }
                }
            } else {
                // Callback never waits for the network/media worker.
                callback_contentions.fetch_add(1, Ordering::Relaxed);
                for dst in out.iter_mut() {
                    *dst = T::from_sample(0);
                }
            }
        },
        move |_error| {
            output_failed.store(true, Ordering::Release);
        },
        None,
    ).map_err(|_| OutputError::DeviceFailure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use discord_native_media::contract::Stamp;

    fn key() -> MediaKey {
        MediaKey {
            room: [1; 16], call: [2; 16], generation: 3, epoch: 4,
            sender: [5; 32], track: TrackKind::SystemAudio,
        }
    }

    #[test]
    fn silence_underflow_and_stereo_backpressure_are_bounded_offline() {
        let mut queue = Queue::default();
        let mut empty = [7i16; 48];
        queue.render_i16(&mut empty);
        assert_eq!(empty, [0; 48]);
        assert_eq!(queue.stats().underflow_samples, 48);
        for frame_index in 0..120 {
            queue.enqueue(&vec![frame_index; FRAME_SAMPLES]).unwrap();
        }
        assert_eq!(queue.stats().queued_samples, MAX_QUEUED_SAMPLES);
        assert_eq!(queue.stats().evicted_samples, 108 * FRAME_SAMPLES as u64);
        let mut playing = vec![0; FRAME_SAMPLES];
        queue.render_i16(&mut playing);
        assert_eq!(playing, vec![108; FRAME_SAMPLES]);
        assert_eq!(queue.stats().delivered_samples, FRAME_SAMPLES as u64);
    }

    #[test]
    fn new_does_not_open_devices_and_stop_is_terminal() {
        let mut playback = NativeAudioPlayback::new(key()).unwrap();
        assert_eq!(playback.stats().queued_samples, 0);
        assert_eq!(NativeAudioPlayback::new(MediaKey {
            track: TrackKind::ScreenVideo, ..key()
        }).err(), Some(MediaError::InvalidFrame));
        playback.stop();
        playback.stop();
        let mut queue = playback.queue.lock().unwrap();
        assert_eq!(queue.enqueue(&vec![0; FRAME_SAMPLES]), Err(MediaError::Disconnected));
        let _unused = Stamp { sequence: 1, pts_us: 20_000, duration_us: 20_000 };
    }
}
