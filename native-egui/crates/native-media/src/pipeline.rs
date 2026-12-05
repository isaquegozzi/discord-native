//! Application-facing Native sender/viewer media pipeline.
//!
//! Only the caller may establish peer identity, obtain trusted key bindings,
//! authorise room membership, exchange signed SDP/E2EE keys, and negotiate a
//! SocketPeer. This module deliberately performs NONE of those operations.
//! A connected SocketPeer plus an active FrameCrypto are mandatory inputs, but
//! are not independently sufficient evidence of a trusted account or room.
//! Callers MUST revoke/drop this instance when their external authority changes.
//!
//! Video travels I420 -> H.264 -> Native AEAD -> SRTP, and in reverse passes
//! AEAD -> Receiver admission/jitter -> authenticated H.264 decode. Audio uses
//! Opus, Native AEAD and receiver audio playout admission. Neither path decodes
//! bytes that have not passed the Native E2EE verifier. Nothing here accesses
//! devices, invents identity, generates media, or draws a watermark.

use std::time::Instant;

use crate::audio_codec::AudioCodec;
use crate::codec::VideoCodec;
use crate::contract::{
    AudioPcm, AuthenticatedAudio, DecodedVideo, I420Frame, MediaError, MediaKey,
    MediaResult, TrackKind, VideoFormat,
};
use crate::crypto::{FrameCrypto, SessionScope};
use crate::receiver::{AudioSchedule, FrameId, ReceiveConfig, Receiver, Scope};
use crate::socket_host::SocketPeer;
use crate::transport::{DriverEvent, InboundCodec};

/// Upper bounds for one I/O pass. The receiver and SocketPeer apply additional
/// byte, queue and datagram limits independently.
pub const MAX_INBOUND_PER_TICK: usize = 8;
pub const MAX_VIDEO_OUTPUT_PER_TICK: usize = 2;
pub const MAX_AUDIO_OUTPUT_PER_TICK: usize = 8;
pub const MAX_EVENTS_PER_TICK: usize = 32;

/// Geometry/channels are already negotiated out of band by the trusted caller.
/// Changing either requires a new pipeline and corresponding session admission.
pub struct PipelineConfig {
    pub video_format: VideoFormat,
    pub audio_channels: u8,
    pub video_bitrate_bps: u32,
    pub video_fps: u32,
    pub receive: ReceiveConfig,
}

impl PipelineConfig {
    pub fn new(video_format: VideoFormat, audio_channels: u8, video_bitrate_bps: u32, video_fps: u32) -> Self {
        Self {
            video_format, audio_channels, video_bitrate_bps, video_fps,
            receive: ReceiveConfig::default(),
        }
    }
}

/// Authenticated and decoder-validated RGBA, with a receiver-admitted frame ID.
/// This cannot be constructed by an application using untrusted RTP bytes.
/// frame_id is correlation only: this pipeline clears the receiver's retained
/// RGBA slot, so it does not certify that a separate renderer drew the frame.
#[derive(Debug)]
pub struct VerifiedVideo {
    decoded: DecodedVideo,
    frame_id: FrameId,
}

impl VerifiedVideo {
    pub fn frame(&self) -> &DecodedVideo { &self.decoded }
    pub fn frame_id(&self) -> FrameId { self.frame_id }
    pub fn into_frame(self) -> DecodedVideo { self.decoded }
}

/// Authenticated Opus decoded to PCM and admitted to the audio playout clock.
#[derive(Debug)]
pub struct ScheduledAudio {
    authenticated: AuthenticatedAudio,
    schedule: AudioSchedule,
}

impl ScheduledAudio {
    pub fn frame(&self) -> &AudioPcm { self.authenticated.frame() }
    pub fn schedule(&self) -> AudioSchedule { self.schedule }
    pub fn into_authenticated(self) -> AuthenticatedAudio { self.authenticated }
}

/// No raw InboundMedia, H.264 or Opus packets escape into application playback.
#[derive(Default, Debug)]
pub struct ReceivedMedia {
    pub video: Vec<VerifiedVideo>,
    pub audio: Vec<ScheduledAudio>,
    /// Bad AEAD tags, replay or incorrectly bound media are discarded before
    /// the decoder; this counter is diagnostic, not an identity verdict.
    pub rejected_packets: u32,
    pub dropped_late_audio: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineRole { Sender, Viewer }

/// Single-peer stream owner. Send and receive roles operate in entirely
/// independent processes; no in-process shared crypto or mock transport.
pub struct MediaPipeline {
    scope: SessionScope,
    role: PipelineRole,
    video_key: MediaKey,
    audio_key: MediaKey,
    video_format: VideoFormat,
    socket: SocketPeer,
    crypto: FrameCrypto,
    video: VideoCodec,
    audio: AudioCodec,
    receiver: Option<Receiver>,
    stopped: bool,
}

impl MediaPipeline {
    /// Sender owns MediaKeys for its own authenticated local peer.
    pub fn new_sender(
        scope: SessionScope, socket: SocketPeer, crypto: FrameCrypto,
        video_key: MediaKey, audio_key: MediaKey, config: PipelineConfig,
    ) -> MediaResult<Self> {
        Self::new(PipelineRole::Sender, scope, socket, crypto, video_key, audio_key, config)
    }

    /// Viewer owns MediaKeys of the remote authenticated publisher. A new
    /// instance is needed per publisher; no implicit roster-based admission.
    pub fn new_viewer(
        scope: SessionScope, socket: SocketPeer, crypto: FrameCrypto,
        video_key: MediaKey, audio_key: MediaKey, config: PipelineConfig,
    ) -> MediaResult<Self> {
        Self::new(PipelineRole::Viewer, scope, socket, crypto, video_key, audio_key, config)
    }

    fn new(
        role: PipelineRole, scope: SessionScope, socket: SocketPeer,
        crypto: FrameCrypto, video_key: MediaKey, audio_key: MediaKey,
        config: PipelineConfig,
    ) -> MediaResult<Self> {
        if !scope.valid() || crypto.scope() != scope || !crypto.active() {
            return Err(MediaError::Unauthenticated);
        }
        let local = socket.driver().peer_id();
        let remote = if local == scope.initiator { scope.responder }
            else if local == scope.responder { scope.initiator }
            else { return Err(MediaError::Unauthenticated) };
        let expected = if role == PipelineRole::Sender { local } else { remote };
        if !valid_key(scope, video_key, expected)
            || !valid_key(scope, audio_key, expected)
            || !matches!(video_key.track, TrackKind::ScreenVideo | TrackKind::CameraVideo)
            || !matches!(audio_key.track, TrackKind::Microphone | TrackKind::SystemAudio)
            || socket.driver().mid_for(video_key.track).is_none()
            || socket.driver().mid_for(audio_key.track).is_none()
        {
            return Err(MediaError::Unauthenticated);
        }
        // str0m says connected only after real ICE/DTLS/SRTP. An unnegotiated
        // SocketPeer is NOT promoted into a valid media session by this API.
        if !socket.driver().is_connected() || socket.driver().remote_source().is_none() {
            return Err(MediaError::InvalidState);
        }
        config.video_format.pixels()?;
        config.receive.validate()?;
        let mut video = VideoCodec::new(config.video_bitrate_bps, config.video_fps)?;
        if role == PipelineRole::Viewer {
            video.expect_format(config.video_format)?;
        }
        let audio = AudioCodec::new(config.audio_channels)?;
        let receiver = if role == PipelineRole::Viewer {
            let scope = Scope::new(scope.room, scope.call, scope.generation)?;
            let mut receiver = Receiver::new(scope, config.receive)?;
            receiver.admit_participant(remote)?;
            receiver.set_epoch(remote, video_key.track, video_key.epoch)?;
            receiver.set_epoch(remote, audio_key.track, audio_key.epoch)?;
            Some(receiver)
        } else { None };
        Ok(Self {
            scope, role, video_key, audio_key, socket, crypto, video, audio,
            video_format: config.video_format, receiver, stopped: false,
        })
    }

    pub fn role(&self) -> PipelineRole { self.role }
    pub fn scope(&self) -> SessionScope { self.scope }
    pub fn video_key(&self) -> MediaKey { self.video_key }
    pub fn audio_key(&self) -> MediaKey { self.audio_key }
    pub fn video_format(&self) -> VideoFormat { self.video_format }

    /// Encode and encrypt exactly one caller-provided I420 frame. A failure
    /// after encryption can consume a sequence; do not retry with the same one.
    pub fn send_video(&mut self, frame: I420Frame) -> MediaResult<()> {
        self.need_sender()?;
        if frame.key != self.video_key { return Err(MediaError::Unauthenticated); }
        if frame.format != self.video_format { return Err(MediaError::InvalidFrame); }
        let encoded = self.video.encode(&frame)?;
        let sealed = self.crypto.seal_for_rtp(&encoded)?;
        self.socket.driver_mut().write_video(&sealed)
    }

    /// Encode and encrypt exactly one 20-ms PCM packet.
    pub fn send_audio(&mut self, frame: AudioPcm) -> MediaResult<()> {
        self.need_sender()?;
        if frame.key != self.audio_key { return Err(MediaError::Unauthenticated); }
        let encoded = self.audio.encode(&frame)?;
        let sealed = self.crypto.seal_audio(&encoded)?;
        self.socket.driver_mut().write_audio(&sealed)
    }

    /// One nonblocking, bounded socket and receiver pass. now_us must be from
    /// a monotonic host clock for receiver jitter/audio playout; it is not an
    /// RTP timestamp. Sender must call this to flush UDP and receive PLI.
    ///
    /// Viewer never sends arbitrary audio/video and returns ONLY E2EE-verified,
    /// receiver-admitted video/audio. The application remains responsible for
    /// presentation and sound device ownership.
    pub fn tick_receive(&mut self, now: Instant, now_us: u64) -> MediaResult<ReceivedMedia> {
        self.need_running()?;
        self.socket.tick(now)?;
        if !self.socket.driver().is_connected() { return Err(MediaError::Disconnected); }
        let mut out = ReceivedMedia::default();
        if self.role == PipelineRole::Viewer {
            for packet in self.socket.driver_mut().take_inbound(MAX_INBOUND_PER_TICK) {
                match (packet.track, packet.codec) {
                    (Some(track), InboundCodec::H264) if track == self.video_key.track => {
                        if !packet.contiguous {
                            self.video.mark_transport_discontinuity()?;
                            let _ = self.socket.driver_mut().request_keyframe(self.video_key.track);
                        }
                        let verified = match self.crypto.open_from_rtp(&packet.data) {
                            Ok(frame) if frame.frame().key == self.video_key => frame,
                            _ => {
                                out.rejected_packets += 1;
                                self.video.mark_transport_discontinuity()?;
                                let _ = self.socket.driver_mut().request_keyframe(self.video_key.track);
                                continue;
                            }
                        };
                        self.receiver.as_mut().ok_or(MediaError::InvalidState)?
                            .submit_owned(verified, now_us)?;
                    }
                    (Some(track), InboundCodec::Opus) if track == self.audio_key.track => {
                        if out.audio.len() >= MAX_AUDIO_OUTPUT_PER_TICK { continue; }
                        let verified = match self.crypto.open_audio_wire(&packet.data) {
                            Ok(packet) if packet.packet().key == self.audio_key => packet,
                            _ => { out.rejected_packets += 1; continue; }
                        };
                        let audio = self.audio.decode_authenticated(&verified)?;
                        match self.receiver.as_mut().ok_or(MediaError::InvalidState)?
                            .submit_authenticated_audio(&audio, now_us) {
                            Ok(schedule) => out.audio.push(ScheduledAudio { authenticated: audio, schedule }),
                            Err(MediaError::Stale) => out.dropped_late_audio += 1,
                            Err(error) => return Err(error),
                        }
                    }
                    _ => { /* Unnegotiated/irrelevant tracks never reach a decoder. */ }
                }
            }
            let receiver = self.receiver.as_mut().ok_or(MediaError::InvalidState)?;
            for _ in 0..MAX_VIDEO_OUTPUT_PER_TICK {
                let Some(authenticated) = receiver.take_due_authenticated(now_us)? else { break };
                let Some(decoded) = self.video.decode_authenticated(&authenticated)? else { continue };
                let frame_id = receiver.accept_decoded(&decoded, now_us)?;
                // No duplicate 1080p RGBA retained after the proven result is
                // moved to the UI: receiver bookkeeping retains only receipts.
                receiver.clear_slot();
                out.video.push(VerifiedVideo { decoded, frame_id });
            }
        } else {
            // Draining inbound prevents a sender's media queue from accumulating
            // unboundedly when SDP was negotiated SendRecv.
            let _ = self.socket.driver_mut().take_inbound(MAX_INBOUND_PER_TICK);
        }
        for event in self.socket.driver_mut().take_events(MAX_EVENTS_PER_TICK) {
            if let DriverEvent::KeyframeRequest { mid } = event {
                if self.role == PipelineRole::Sender
                    && self.socket.driver().mid_for(self.video_key.track) == Some(mid)
                {
                    self.video.request_keyframe()?;
                }
            }
        }
        Ok(out)
    }

    /// Terminal, idempotent. Revocation must call this without waiting for
    /// another networking tick. Dropping the pipeline also closes its socket.
    pub fn stop(&mut self) {
        if self.stopped { return; }
        self.stopped = true;
        if let Some(receiver) = &mut self.receiver { let _ = receiver.stop(0); }
        self.receiver = None;
        self.audio.stop();
        let _ = self.video.stop();
        self.crypto.stop();
        self.socket.stop();
    }

    fn need_running(&self) -> MediaResult<()> {
        if self.stopped { Err(MediaError::Cancelled) } else { Ok(()) }
    }
    fn need_sender(&self) -> MediaResult<()> {
        self.need_running()?;
        if self.role != PipelineRole::Sender { return Err(MediaError::InvalidState); }
        if !self.socket.driver().is_connected() { return Err(MediaError::Disconnected); }
        Ok(())
    }
}

fn valid_key(scope: SessionScope, key: MediaKey, sender: crate::contract::PeerId) -> bool {
    key.valid() && key.room == scope.room && key.call == scope.call
        && key.generation == scope.generation && key.epoch == scope.epoch
        && key.sender == sender
}

impl Drop for MediaPipeline {
    fn drop(&mut self) { self.stop(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{NativeIdentity, answer, initiate};
    use crate::signalling::ControlNonceRegistry;
    use crate::socket_host::negotiate_loopback_authenticated;
    use crate::synthetic::{SyntheticAudio, SyntheticVideo};
    use crate::transport::install_process_crypto_provider;
    use std::thread;
    use std::time::Duration;

    fn keys(scope: SessionScope) -> (MediaKey, MediaKey) {
        let video = MediaKey {
            room: scope.room, call: scope.call, generation: scope.generation,
            epoch: scope.epoch, sender: scope.initiator, track: TrackKind::ScreenVideo,
        };
        (video, MediaKey { track: TrackKind::Microphone, ..video })
    }

    #[test]
    fn unnegotiated_peer_and_foreign_media_key_fail_closed() {
        install_process_crypto_provider();
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [81; 16], call: [82; 16], generation: 2, epoch: 3,
            initiator: host.binding().peer, responder: viewer.binding().peer,
        };
        let (offer, _) = initiate(&host, viewer.binding(), scope).unwrap();
        let (_, crypto) = answer(&viewer, host.binding(), scope, &offer).unwrap();
        let socket = SocketPeer::bind_ephemeral(viewer.binding().peer, false).unwrap();
        let (video, audio) = keys(scope);
        let config = PipelineConfig::new(VideoFormat { width: 320, height: 240 }, 2, 500_000, 30);
        // A structurally valid Native AEAD context is insufficient without
        // a genuinely negotiated SocketPeer and both bound RTP tracks.
        assert!(matches!(
            MediaPipeline::new_viewer(scope, socket, crypto, video, audio, config),
            Err(MediaError::Unauthenticated | MediaError::InvalidState)
        ));
    }

    #[test]
    fn real_udp_loopback_authenticated_video_and_audio_no_raw_bypass() {
        install_process_crypto_provider();
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [91; 16], call: [92; 16], generation: 4, epoch: 7,
            initiator: host.binding().peer, responder: viewer.binding().peer,
        };
        let (offer, pending) = initiate(&host, viewer.binding(), scope).unwrap();
        let (answer, receiver_crypto) =
            answer(&viewer, host.binding(), scope, &offer).unwrap();
        let sender_crypto = pending.finish(&answer).unwrap();
        let mut sender_socket =
            SocketPeer::bind_ephemeral(host.binding().peer, true).unwrap();
        let mut viewer_socket =
            SocketPeer::bind_ephemeral(viewer.binding().peer, false).unwrap();
        let mut replay = ControlNonceRegistry::default();
        negotiate_loopback_authenticated(
            &mut sender_socket, &mut viewer_socket,
            &[TrackKind::ScreenVideo, TrackKind::Microphone],
            &host, &viewer, scope, &offer, &answer, 1_000, &mut replay,
        ).unwrap();
        let handshake_deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < handshake_deadline
            && !(sender_socket.driver().is_connected() && viewer_socket.driver().is_connected())
        {
            let now = Instant::now();
            sender_socket.tick(now).unwrap();
            viewer_socket.tick(now).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(sender_socket.driver().is_connected() && viewer_socket.driver().is_connected());

        let (video_key, audio_key) = keys(scope);
        let format = VideoFormat { width: 320, height: 240 };
        let mut sender = MediaPipeline::new_sender(
            scope, sender_socket, sender_crypto, video_key, audio_key,
            PipelineConfig::new(format, 2, 700_000, 30),
        ).unwrap();
        let mut viewer = MediaPipeline::new_viewer(
            scope, viewer_socket, receiver_crypto, video_key, audio_key,
            PipelineConfig::new(format, 2, 700_000, 30),
        ).unwrap();
        let mut video_source = SyntheticVideo::new(video_key, format, 30).unwrap();
        let mut audio_source = SyntheticAudio::new(audio_key, 2).unwrap();
        let unauthorized_video = I420Frame {
            key: MediaKey { sender: scope.responder, ..video_key },
            stamp: crate::contract::Stamp { sequence: 0, pts_us: 0, duration_us: 33_333 },
            format,
            data: vec![0; format.i420_len().unwrap()],
        };
        assert_eq!(sender.send_video(unauthorized_video), Err(MediaError::Unauthenticated));
        let unauthorized_audio = AudioPcm {
            key: audio_key,
            stamp: crate::contract::Stamp { sequence: 0, pts_us: 0, duration_us: 20_000 },
            channels: 2, samples: vec![0; 960 * 2],
        };
        assert_eq!(viewer.send_audio(unauthorized_audio), Err(MediaError::InvalidState));
        // Both sources are only test inputs; the same production encoder,
        // transport, AEAD, receiver and decoders carry the actual samples.
        sender.send_video(video_source.next_frame().unwrap()).unwrap();
        sender.send_audio(audio_source.next_frame().unwrap()).unwrap();
        let start = Instant::now();
        let deadline = start + Duration::from_secs(6);
        let mut seen_video = false;
        let mut seen_audio = false;
        while Instant::now() < deadline && !(seen_video && seen_audio) {
            let now = Instant::now();
            let now_us = u64::try_from(start.elapsed().as_micros()).unwrap();
            sender.tick_receive(now, now_us).unwrap();
            let received = viewer.tick_receive(now, now_us).unwrap();
            for frame in received.video {
                assert_eq!(frame.frame().key, video_key);
                assert_eq!(frame.frame().format, format);
                assert_eq!(frame.frame().stamp.sequence, 0);
                assert_eq!(frame.frame().rgba.len(), format.rgba_len().unwrap());
                seen_video = true;
            }
            for audio in received.audio {
                assert_eq!(audio.frame().key, audio_key);
                assert_eq!(audio.frame().channels, 2);
                assert_eq!(audio.frame().samples.len(), 960 * 2);
                assert!(audio.schedule().playout_us >= now_us);
                seen_audio = true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(seen_video && seen_audio, "both tracks require authenticated production decode");

        viewer.stop();
        viewer.stop();
        sender.stop();
        sender.stop();
        assert!(matches!(
            viewer.tick_receive(Instant::now(), 0), Err(MediaError::Cancelled)
        ));
        let audio = audio_source.next_frame().unwrap();
        assert!(matches!(sender.send_audio(audio), Err(MediaError::Cancelled)));
    }
}
