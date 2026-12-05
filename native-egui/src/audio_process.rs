//! Independent gain/gate and public SpeexDSP preprocessing on the audio owner.
//! No audio devices, callbacks, networking, samples on disk or new worker queues.
use crate::{
    audio_control::{AudioError, Control, InputProfile, NoiseSuppression},
    voice::{PcmFrame, VoiceError, CHANNELS, FRAME_SAMPLES, SAMPLE_RATE},
};
use std::{ffi::c_void, ptr::NonNull, sync::Arc};

#[link(name = "speexdsp")]
unsafe extern "C" {
    fn speex_preprocess_state_init(frame_size: i32, sampling_rate: i32) -> *mut c_void;
    fn speex_preprocess_state_destroy(state: *mut c_void);
    fn speex_preprocess_ctl(state: *mut c_void, request: i32, value: *mut c_void) -> i32;
    fn speex_preprocess_run(state: *mut c_void, samples: *mut i16) -> i32;
}
struct Denoiser(NonNull<c_void>);
// Speex state is uniquely owned, has no thread-local or callback references,
// and is never processed concurrently. Moving the owner is safe; no Sync impl.
unsafe impl Send for Denoiser {}
impl Denoiser {
    fn new() -> Result<Self, VoiceError> {
        let p = NonNull::new(unsafe {
            speex_preprocess_state_init(FRAME_SAMPLES as i32, SAMPLE_RATE as i32)
        })
        .ok_or(VoiceError::AudioStream)?;
        let state = Self(p);
        for (request, mut value) in [(0, 1_i32), (2, 0), (8, 0), (18, -24)] {
            if unsafe { speex_preprocess_ctl(p.as_ptr(), request, (&mut value as *mut i32).cast()) }
                != 0
            {
                return Err(VoiceError::AudioStream);
            }
        }
        Ok(state)
    }
    fn process(&mut self, frame: &mut [i16; FRAME_SAMPLES]) {
        unsafe {
            speex_preprocess_run(self.0.as_ptr(), frame.as_mut_ptr());
        }
    }
}
impl Drop for Denoiser {
    fn drop(&mut self) {
        unsafe {
            speex_preprocess_state_destroy(self.0.as_ptr());
        }
    }
}

pub(crate) struct Processor {
    denoiser: Option<Denoiser>,
    mono: [i16; FRAME_SAMPLES],
    hangover: u8,
    gate_gain: f32,
    transmitting: bool,
}
impl Default for Processor {
    fn default() -> Self {
        Self {
            denoiser: None,
            mono: [0; FRAME_SAMPLES],
            hangover: 0,
            gate_gain: 0.,
            transmitting: false,
        }
    }
}
impl Processor {
    pub fn process(
        &mut self,
        frame: &mut PcmFrame,
        control: &Arc<Control>,
        monitor: bool,
    ) -> Result<(), VoiceError> {
        let p = control.parameters();
        if (p.muted || p.deafened) && !monitor || p.input == 0. {
            frame.fill(0);
            self.hangover = 0;
            self.gate_gain = 0.;
            self.transmitting = false;
            control.publish(0., 0., false, false);
            return Ok(());
        }
        let (mut sum, mut peak) = (0.0_f64, 0.0_f32);
        for sample in frame.iter_mut() {
            let value = *sample as f32 * p.input;
            peak = peak.max(value.abs() / 32768.);
            *sample = value.clamp(-32768., 32767.).round() as i16;
            let n = *sample as f64 / 32768.;
            sum += n * n;
        }
        let input_rms = (sum / frame.len() as f64).sqrt() as f32;
        if p.profile == InputProfile::Studio {
            self.denoiser = None;
            self.gate_gain = 1.;
            self.hangover = 0;
            self.transmitting = true;
            control.publish(input_rms, peak, true, peak >= 1.);
            return Ok(());
        }
        let denoise = p.suppression == NoiseSuppression::Speex && p.profile != InputProfile::Studio;
        if denoise {
            if self.denoiser.is_none() {
                self.denoiser = Some(Denoiser::new().map_err(|e| {
                    control.set_error(Some(AudioError::Processing));
                    e
                })?);
            }
            for (i, pair) in frame.chunks_exact(CHANNELS).enumerate() {
                self.mono[i] = ((pair[0] as i32 + pair[1] as i32) / 2) as i16;
            }
            self.denoiser.as_mut().unwrap().process(&mut self.mono);
            for (pair, sample) in frame.chunks_exact_mut(CHANNELS).zip(self.mono.iter()) {
                pair.fill(*sample);
            }
        } else {
            self.denoiser = None;
        }
        let rms = (frame
            .iter()
            .map(|s| {
                let n = *s as f64 / 32768.;
                n * n
            })
            .sum::<f64>()
            / frame.len() as f64)
            .sqrt() as f32;
        let threshold = 10_f32.powf((-100. + p.sensitivity * 100.) / 20.);
        let open = if p.profile == InputProfile::Studio || p.sensitivity == 0. {
            true
        } else {
            let threshold = if self.hangover > 0 {
                threshold * 0.5
            } else {
                threshold
            };
            if rms >= threshold {
                self.hangover = 10;
            } else {
                self.hangover = self.hangover.saturating_sub(1);
            }
            self.hangover > 0
        };
        let was_open = self.gate_gain > 0.001;
        let target = if open { 1. } else { 0. };
        for pair in frame.chunks_exact_mut(CHANNELS) {
            self.gate_gain += (target - self.gate_gain) * 0.02;
            for sample in pair {
                *sample = (*sample as f32 * self.gate_gain).round() as i16;
            }
        }
        self.transmitting = open || was_open;
        control.publish(input_rms, peak, open, peak >= 1.);
        Ok(())
    }
    pub fn transmitting(&self) -> bool {
        self.transmitting
    }
    pub fn reset(&mut self) {
        self.denoiser = None;
        self.mono.fill(0);
        self.hangover = 0;
        self.gate_gain = 0.;
        self.transmitting = false;
    }
}
impl Drop for Processor {
    fn drop(&mut self) {
        self.reset();
    }
}
pub(crate) fn gain(sample: i16, volume: f32) -> i16 {
    (sample as f32 * volume).clamp(-32768., 32767.).round() as i16
}

/// Five explicit encoded-silence frames finish a speaking burst; they use the
/// normal authenticated media path and never reset nonce/sequence/MLS state.
#[derive(Default)]
pub(crate) struct SendGate {
    remaining: u8,
}
impl SendGate {
    pub fn frame(&mut self, transmitting: bool) -> (bool, bool) {
        if transmitting {
            self.remaining = 5;
            return (true, false);
        }
        if self.remaining == 0 {
            return (false, false);
        }
        self.remaining -= 1;
        (true, self.remaining == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio_control::Settings;
    #[test]
    fn audio_controls_gain_mute_deafen_and_monitor_use_same_processor() {
        let mut settings = Settings {
            muted: false,
            input: 0.5,
            profile: InputProfile::Studio,
            ..Default::default()
        };
        let control = Arc::new(Control::new(settings.clone()));
        let mut p = Processor::default();
        let mut frame = [10000; crate::voice::PCM_FRAME_LEN];
        p.process(&mut frame, &control, false).unwrap();
        assert!(frame.iter().all(|s| *s == 5000));
        assert!(control.telemetry().gate_open);
        assert!((control.telemetry().rms - 5000. / 32768.).abs() < 0.001);
        settings.muted = true;
        control.update(&settings).unwrap();
        frame.fill(10000);
        p.process(&mut frame, &control, false).unwrap();
        assert!(frame.iter().all(|s| *s == 0));
        assert!(!p.transmitting());
        // An explicit local monitor is intentionally independent of call mute.
        frame.fill(10000);
        p.process(&mut frame, &control, true).unwrap();
        assert!(frame.iter().all(|s| *s == 5000));
        settings.muted = false;
        settings.deafened = true;
        control.update(&settings).unwrap();
        frame.fill(10000);
        p.process(&mut frame, &control, false).unwrap();
        assert!(frame.iter().all(|s| *s == 0));
        assert_eq!(control.output_gain(false), 0.);
        assert_eq!(control.output_gain(true), 1.);
        assert_eq!(gain(20000, 2.), 32767);
        assert_eq!(gain(-20000, 2.), -32768);
        assert_eq!(gain(12345, 0.), 0);
    }
    #[test]
    fn audio_controls_sensitivity_gates_noise_with_hysteresis_and_finite_tail() {
        let control = Arc::new(Control::new(Settings {
            muted: false,
            sensitivity: 0.7,
            ..Default::default()
        }));
        let mut p = Processor::default();
        let mut low = [100; crate::voice::PCM_FRAME_LEN];
        p.process(&mut low, &control, false).unwrap();
        assert!(low.iter().all(|s| *s == 0));
        assert!(!p.transmitting());
        let mut speech = [6000; crate::voice::PCM_FRAME_LEN];
        p.process(&mut speech, &control, false).unwrap();
        assert!(p.transmitting());
        assert!(control.telemetry().gate_open);
        // Gain approaches open smoothly; values never exceed the original.
        assert!(speech[0] > 0 && speech[0] < speech[100]);
        assert_eq!(*speech.last().unwrap(), 6000);
        for _ in 0..15 {
            let mut zero = [0; crate::voice::PCM_FRAME_LEN];
            p.process(&mut zero, &control, false).unwrap();
        }
        assert!(!control.telemetry().gate_open);
        assert!(!p.transmitting());
        let mut send = SendGate::default();
        assert_eq!(send.frame(false), (false, false));
        assert_eq!(send.frame(true), (true, false));
        for _ in 0..4 {
            assert_eq!(send.frame(false), (true, false));
        }
        assert_eq!(send.frame(false), (true, true));
        assert_eq!(send.frame(false), (false, false));
    }
    #[test]
    fn audio_controls_speex_reduces_stationary_synthetic_noise_and_studio_is_exact() {
        let control = Arc::new(Control::new(Settings {
            muted: false,
            sensitivity: 0.,
            suppression: NoiseSuppression::Speex,
            ..Default::default()
        }));
        let mut p = Processor::default();
        let mut seed = 17_u32;
        let (mut input_energy, mut output_energy) = (0.0_f64, 0.0_f64);
        for n in 0..150 {
            let mut pcm = [0; crate::voice::PCM_FRAME_LEN];
            for pair in pcm.chunks_exact_mut(2) {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                pair.fill((((seed >> 16) as i16) as i32 / 12) as i16);
            }
            if n >= 100 {
                input_energy += pcm.iter().map(|x| (*x as f64).powi(2)).sum::<f64>();
            }
            p.process(&mut pcm, &control, false).unwrap();
            if n >= 100 {
                output_energy += pcm.iter().map(|x| (*x as f64).powi(2)).sum::<f64>();
            }
        }
        assert!(
            output_energy < input_energy * 0.5,
            "stationary synthetic noise attenuation ratio={}",
            output_energy / input_energy
        );
        let mut settings = control.settings();
        settings.set_profile(InputProfile::Studio);
        control.update(&settings).unwrap();
        let mut pcm = std::array::from_fn(|i| (i as i16 % 2000) - 1000);
        let original = pcm;
        p.process(&mut pcm, &control, false).unwrap();
        assert_eq!(pcm, original);
        assert!(p.denoiser.is_none());
    }
}
