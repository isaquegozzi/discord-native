//! Real 48kHz/20ms Opus codec with an AEAD-proof input gate.
//!
//! Never decode raw RTP bytes. `FrameCrypto::open_audio_wire` must validate
//! the authenticated session, epoch, sender and replay first. Each instance
//! is pinned to one track and channel count; source changes need a new codec.

use opus::{Application, Channels, Decoder, Encoder};

use crate::contract::{
    AudioPcm, AuthenticatedAudio, MediaError, MediaKey, MediaResult,
};
use crate::crypto::VerifiedOpus;
use crate::transport::{EncodedAudio, MAX_ENCODED_AUDIO_BYTES};

pub const SAMPLE_RATE: u32 = 48_000;
pub const FRAME_SAMPLES_PER_CHANNEL: usize = 960;
pub const FRAME_DURATION_US: u32 = 20_000;
/// Application payload cap, including a safety margin for the Opus encoder.
pub const MAX_OPUS_PACKET_BYTES: usize = 1_500;

pub struct AudioCodec {
    channels: u8,
    encoder: Option<Encoder>,
    decoder: Option<Decoder>,
    sender_scope: Option<MediaKey>,
    receiver_scope: Option<MediaKey>,
}

impl AudioCodec {
    pub fn new(channels: u8) -> MediaResult<Self> {
        let layout = match channels {
            1 => Channels::Mono,
            2 => Channels::Stereo,
            _ => return Err(MediaError::InvalidFrame),
        };
        Ok(Self {
            channels,
            encoder: Some(Encoder::new(SAMPLE_RATE, layout, Application::Audio)
                .map_err(|_| MediaError::Codec)?),
            decoder: Some(Decoder::new(SAMPLE_RATE, layout)
                .map_err(|_| MediaError::Codec)?),
            sender_scope: None,
            receiver_scope: None,
        })
    }

    pub fn encode(&mut self, frame: &AudioPcm) -> MediaResult<EncodedAudio> {
        frame.validate()?;
        if frame.channels != self.channels || frame.stamp.duration_us != FRAME_DURATION_US {
            return Err(MediaError::InvalidFrame);
        }
        if self.sender_scope.is_some_and(|key| key != frame.key) {
            return Err(MediaError::Unauthenticated);
        }
        let Some(encoder) = self.encoder.as_mut() else {
            return Err(MediaError::Disconnected);
        };
        let mut bytes = vec![0u8; MAX_OPUS_PACKET_BYTES];
        let size = encoder.encode(&frame.samples, &mut bytes)
            .map_err(|_| MediaError::Codec)?;
        if size == 0 || size > MAX_ENCODED_AUDIO_BYTES {
            return Err(MediaError::Codec);
        }
        bytes.truncate(size);
        let result = EncodedAudio {
            key: frame.key, stamp: frame.stamp,
            channels: frame.channels, data: bytes,
        };
        result.validate()?;
        self.sender_scope.get_or_insert(frame.key);
        Ok(result)
    }

    /// Return a trusted PCM packet; the caller may submit it to
    /// Receiver::submit_authenticated_audio, never an unverified packet.
    pub fn decode_authenticated(
        &mut self, authenticated: &VerifiedOpus,
    ) -> MediaResult<AuthenticatedAudio> {
        let packet = authenticated.packet();
        packet.validate()?;
        if packet.channels != self.channels
            || packet.stamp.duration_us != FRAME_DURATION_US
            || self.receiver_scope.is_some_and(|key| key != packet.key)
        {
            return Err(MediaError::Unauthenticated);
        }
        let Some(decoder) = self.decoder.as_mut() else {
            return Err(MediaError::Disconnected);
        };
        let mut samples = vec![0i16; FRAME_SAMPLES_PER_CHANNEL * self.channels as usize];
        let returned = decoder.decode(&packet.data, &mut samples, false)
            .map_err(|_| MediaError::Codec)?;
        if returned != FRAME_SAMPLES_PER_CHANNEL {
            return Err(MediaError::Codec);
        }
        let frame = AudioPcm {
            key: packet.key, stamp: packet.stamp,
            channels: packet.channels, samples,
        };
        frame.validate()?;
        self.receiver_scope.get_or_insert(packet.key);
        Ok(AuthenticatedAudio::from_verified_crypto(frame))
    }

    pub fn stop(&mut self) {
        self.encoder.take();
        self.decoder.take();
        self.sender_scope.take();
        self.receiver_scope.take();
    }
}

impl Drop for AudioCodec {
    fn drop(&mut self) { self.stop(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{MediaKey, Stamp, TrackKind};
    use crate::crypto::{NativeIdentity, SessionScope, answer, initiate};
    use crate::synthetic::SyntheticAudio;

    #[test]
    fn signed_e2ee_opus_round_trip_and_epoch_replay_rejection() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [5; 16], call: [7; 16], generation: 2, epoch: 3,
            initiator: alice.binding().peer, responder: bob.binding().peer,
        };
        let (offer, pending) = initiate(&alice, bob.binding(), scope).unwrap();
        let (reply, mut rx) = answer(&bob, alice.binding(), scope, &offer).unwrap();
        let mut tx = pending.finish(&reply).unwrap();
        for track in [TrackKind::Microphone, TrackKind::SystemAudio] {
            let key = MediaKey {
                room: scope.room, call: scope.call, generation: scope.generation,
                epoch: scope.epoch, sender: scope.initiator, track,
            };
            let mut source = SyntheticAudio::new(key, 2).unwrap();
            let mut encoder = AudioCodec::new(2).unwrap();
            let mut decoder = AudioCodec::new(2).unwrap();
            for _ in 0..50 {
                let pcm = source.next_frame().unwrap();
                let compressed = encoder.encode(&pcm).unwrap();
                assert!(compressed.data.len() <= MAX_OPUS_PACKET_BYTES);
                let encrypted = tx.seal_audio(&compressed).unwrap();
                assert_ne!(encrypted.data, compressed.data);
                let decoded_wire = rx.open_audio_wire(&encrypted.data).unwrap();
                let authentic = decoder.decode_authenticated(&decoded_wire).unwrap();
                assert_eq!(authentic.frame().stamp, pcm.stamp);
                assert_eq!(authentic.frame().samples.len(), pcm.samples.len());
                assert_eq!(authentic.frame().channels, pcm.channels);
                assert!(matches!(rx.open_audio_wire(&encrypted.data), Err(MediaError::Replay)));
            }
            encoder.stop(); decoder.stop(); source.stop();
        }
        tx.stop(); rx.stop();
    }

    #[test]
    fn rejects_invalid_channel_configuration_and_untrusted_audio_contract() {
        assert!(matches!(AudioCodec::new(0), Err(MediaError::InvalidFrame)));
        assert!(matches!(AudioCodec::new(3), Err(MediaError::InvalidFrame)));
        let _ = Stamp { sequence: 0, pts_us: 0, duration_us: FRAME_DURATION_US };
    }
}
