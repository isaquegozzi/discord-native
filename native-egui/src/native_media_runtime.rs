//! One Native media session owner for the normal application.
//!
//! Only Core can provide a legitimate AuthenticatedCoreMediaAuthority:
//! independently authenticated Discord user_id <-> Native PeerBinding for
//! both endpoints, verified stream announcement, targeted v2 ticket, scope,
//! track permissions and live revocation. DAVE membership, a self-signed
//! Native key, a valid MediaKey, and a connected SocketPeer DO NOT grant this
//! authority. The shipped voice_identity::MembershipAdapter stays deny-all.
//!
//! Construction has zero device side effects. User Share/Watch intent and a
//! fresh authorized capability are required before Portal or CPAL opens.
//! The app handles signalling, signed StreamStop, ticket revocation, mailbox
//! invalidation and a new owner on any account/call/epoch change.

use std::{
    sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering}},
    time::Instant,
};
#[cfg(target_os = "linux")]
use std::sync::{
    Mutex,
    mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
};

use discord_native_media::{
    contract::{AudioPcm, I420Frame, MediaError, MediaKey, MediaResult, TrackKind, VideoFormat},
    crypto::SessionScope,
    discovery::VoiceRoom,
    invite::StreamBinding,
    pipeline::{MediaPipeline, PipelineRole, ScheduledAudio, VerifiedVideo},
};
use crate::native_media_audio::{NativeAudioPlayback, OutputError};
#[cfg(target_os = "linux")]
use crate::native_capture::worker::{CaptureFailure, CaptureHandle, CapturePhase, CaptureWorker, Source};

#[cfg(target_os="linux")]
fn capture_terminal_error(phase:CapturePhase)->Option<MediaError>{
    use crate::native_capture::portal::PortalError;
    match phase {
        CapturePhase::Cancelled|CapturePhase::Stopped|CapturePhase::ConsumerStopped
            |CapturePhase::Failed(CaptureFailure::Portal(PortalError::Cancelled))=>Some(MediaError::Cancelled),
        CapturePhase::Failed(_)=>Some(MediaError::Unavailable),
        _=>None,
    }
}

pub const MAX_ACCOUNT_ID_BYTES: usize = 64;
pub const MAX_CAPABILITY_TTL_MS: u64 = 60_000;
#[cfg(target_os = "linux")]
pub const CAPTURE_QUEUE_CAPACITY: usize = 1;
#[cfg(target_os = "linux")]
pub const MAX_CAPTURE_SENDS_PER_TICK: usize = 2;

/// ScreenCast geometry depends on the monitor/portal, not our fixed encoder
/// configuration. Normalize I420 in the bounded capture thread before it
/// reaches MediaPipeline. Chroma is sampled in its own half-resolution grid;
/// never scale packed I420 bytes as though they were one contiguous image.
/// Fit the full monitor without cropping or stretching its aspect ratio;
/// unused edges use studio-range black (Y=16, U/V=128).
#[cfg(target_os = "linux")]
fn normalize_capture_frame(mut frame: I420Frame, target: VideoFormat) -> MediaResult<I420Frame> {
    frame.validate()?;
    let input = frame.format;
    let src_pixels = input.pixels()?;
    let dst_pixels = target.pixels()?;
    if input == target { return Ok(frame); }
    let mut output = vec![0u8; target.i420_len()?];
    let sw = input.width as usize;
    let sh = input.height as usize;
    let dw = target.width as usize;
    let dh = target.height as usize;
    let (rw, rh) = if sw * dh >= dw * sh {
        (dw, ((sh * dw / sw).max(2) / 2) * 2)
    } else {
        (((sw * dh / sh).max(2) / 2) * 2, dh)
    };
    // Align top and left on even pixels so the chroma offsets remain exact.
    let left = ((dw - rw) / 4) * 2;
    let top = ((dh - rh) / 4) * 2;
    fn plane(
        src: &[u8], dst: &mut [u8], sw: usize, sh: usize,
        dw: usize, left: usize, top: usize, rw: usize, rh: usize,
    ) {
        for row in 0..rh {
            let source = &src[(row * sh / rh) * sw..];
            let begin = (row + top) * dw + left;
            let destination = &mut dst[begin..begin + rw];
            for (col, pixel) in destination.iter_mut().enumerate() {
                *pixel = source[col * sw / rw];
            }
        }
    }
    output[..dst_pixels].fill(16);
    output[dst_pixels..].fill(128);
    plane(&frame.data[..src_pixels], &mut output[..dst_pixels],
        sw, sh, dw, left, top, rw, rh);
    let src_chroma = src_pixels / 4;
    let dst_chroma = dst_pixels / 4;
    for band in 0..2 {
        let src_offset = src_pixels + band * src_chroma;
        let dst_offset = dst_pixels + band * dst_chroma;
        plane(
            &frame.data[src_offset..src_offset + src_chroma],
            &mut output[dst_offset..dst_offset + dst_chroma],
            sw / 2, sh / 2, dw / 2, left / 2, top / 2, rw / 2, rh / 2,
        );
    }
    frame.format = target;
    frame.data = output;
    Ok(frame)
}

/// Correlation for one authenticated local account epoch and UI request.
/// It is not itself authentication or an access-control decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaRequestKey {
    pub account_id: String,
    pub history_epoch: u64,
    pub request_id: u64,
    pub local_user: u64,
}
impl MediaRequestKey {
    pub fn valid(&self) -> bool {
        !self.account_id.is_empty()
            && self.account_id.len() <= MAX_ACCOUNT_ID_BYTES
            && self.account_id == self.local_user.to_string()
            && self.local_user != 0
            && self.history_epoch != 0
            && self.request_id != 0
    }
}

/// Complete scope and signed announcement binding for one publisher/viewer
/// pair. No member or key is ever inferred from the visual voice roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaSessionKey {
    pub request: MediaRequestKey,
    pub room: VoiceRoom,
    pub scope: SessionScope,
    pub stream: StreamBinding,
    pub publisher_user: u64,
    pub viewer_user: u64,
}
impl MediaSessionKey {
    pub fn valid(&self) -> bool {
        self.request.valid()
            && self.room.binds(self.scope)
            && self.stream.epoch == self.room.epoch
            && self.stream.stream_id != [0; 16]
            && self.stream.announcement_digest != [0; 32]
            && self.publisher_user != 0
            && self.viewer_user != 0
    }
}

/// Implement ONLY with an authenticated Core authority. The call must query
/// CURRENT membership and account-key attestations for both endpoints,
/// current stream digest, per-viewer ticket v2, track permissions and expiry.
/// No always-true/roster-based implementation is valid. This trait is a
/// dependency injection seam, NOT a new cryptographic trust root.
pub trait AuthenticatedCoreMediaAuthority: Send + Sync {
    fn confirms_now(
        &self, session: &MediaSessionKey, role: PipelineRole,
        video_key: MediaKey, audio_key: MediaKey, now_ms: u64,
    ) -> bool;
    /// Separate from transport construction: the negotiated Opus MID/key is
    /// not permission to emit or play sound. Only a currently signed ticket
    /// that explicitly grants its audio track can enable it. Deny by default.
    fn permits_audio_now(
        &self, _session: &MediaSessionKey, _audio_key: MediaKey, _now_ms: u64,
    ) -> bool { false }
}

/// Private fields: passing a MediaSessionKey or a boolean is NOT enough.
/// An admitted capability is not an indefinite lease: a local monotonic clock
/// advances its expiry even if the caller repeats or freezes now_ms.
#[derive(Clone)]
pub struct CoreMediaCapability {
    session: MediaSessionKey,
    role: PipelineRole,
    video_key: MediaKey,
    audio_key: MediaKey,
    // Shared with the capture-thread copy so a live, Core-approved renewal
    // cannot cause that thread to stop at a previous lease's deadline.
    expires_at_ms: Arc<AtomicU64>,
    admitted_at_ms: u64,
    admitted_at: Instant,
    authority: Arc<dyn AuthenticatedCoreMediaAuthority>,
}
impl CoreMediaCapability {
    /// Requires a real Core authority; no permissive default is provided.
    /// The owner rechecks this authority on every send/tick/device launch.
    pub fn admit(
        authority: Arc<dyn AuthenticatedCoreMediaAuthority>,
        session: MediaSessionKey, role: PipelineRole,
        video_key: MediaKey, audio_key: MediaKey,
        expires_at_ms: u64, now_ms: u64,
    ) -> MediaResult<Self> {
        if !session.valid()
            || !valid_media_keys(&session, role, video_key, audio_key)
            || expires_at_ms <= now_ms
            || expires_at_ms - now_ms > MAX_CAPABILITY_TTL_MS
            || !authority.confirms_now(&session, role, video_key, audio_key, now_ms)
        {
            return Err(MediaError::Unauthenticated);
        }
        Ok(Self {
            session, role, video_key, audio_key,
            expires_at_ms: Arc::new(AtomicU64::new(expires_at_ms)),
            admitted_at_ms: now_ms, admitted_at: Instant::now(), authority,
        })
    }

    /// Prevents caller-clock rollback or frozen timestamps from extending a
    /// lease. The real Core provider MUST obtain its own fresh trusted facts;
    /// this clock is a local fail-closed TTL fence, not proof of server time.
    fn effective_now_ms(&self, now_ms: u64) -> u64 {
        let elapsed_ms = u64::try_from(self.admitted_at.elapsed().as_millis())
            .unwrap_or(u64::MAX);
        now_ms.max(self.admitted_at_ms.saturating_add(elapsed_ms))
    }

    fn recheck(&self, now_ms: u64) -> MediaResult<()> {
        let now_ms = self.effective_now_ms(now_ms);
        if now_ms >= self.expires_at_ms.load(Ordering::Acquire)
            || !self.authority.confirms_now(
                &self.session, self.role, self.video_key, self.audio_key, now_ms,
            )
        {
            return Err(MediaError::Unauthenticated);
        }
        Ok(())
    }

    /// Extend ONLY a still-live lease after another fresh Core authority check.
    /// Atomic expiry is shared with a running capture callback. Neither a
    /// timeout nor a revoked capability can be resurrected by this method.
    fn renew(&self, now_ms: u64, new_expires_at_ms: u64) -> MediaResult<()> {
        let now_ms = self.effective_now_ms(now_ms);
        self.recheck(now_ms)?;
        let current = self.expires_at_ms.load(Ordering::Acquire);
        if new_expires_at_ms <= current
            || new_expires_at_ms <= now_ms
            || new_expires_at_ms - now_ms > MAX_CAPABILITY_TTL_MS
            || !self.authority.confirms_now(
                &self.session, self.role, self.video_key, self.audio_key, now_ms,
            )
        {
            return Err(MediaError::Unauthenticated);
        }
        self.expires_at_ms.store(new_expires_at_ms, Ordering::Release);
        Ok(())
    }
    pub fn session(&self) -> &MediaSessionKey { &self.session }
    pub fn role(&self) -> PipelineRole { self.role }
    pub(crate) fn audio_authorized(&self, now_ms: u64) -> bool {
        self.recheck(now_ms).is_ok()
            && self.authority.permits_audio_now(
                &self.session, self.audio_key, self.effective_now_ms(now_ms),
            )
    }
}

fn key_in_scope(scope: SessionScope, key: MediaKey) -> bool {
    key.valid() && key.room == scope.room && key.call == scope.call
        && key.generation == scope.generation && key.epoch == scope.epoch
        && (key.sender == scope.initiator || key.sender == scope.responder)
}
fn valid_media_keys(
    session: &MediaSessionKey, role: PipelineRole,
    video: MediaKey, audio: MediaKey,
) -> bool {
    if !key_in_scope(session.scope, video) || !key_in_scope(session.scope, audio)
        || video.sender != audio.sender
        || !matches!(video.track, TrackKind::ScreenVideo | TrackKind::CameraVideo)
        || !matches!(audio.track, TrackKind::Microphone | TrackKind::SystemAudio)
    { return false; }
    match role {
        PipelineRole::Sender => session.request.local_user == session.publisher_user,
        PipelineRole::Viewer => session.request.local_user == session.viewer_user,
    }
}

/// An explicit UI click required to open a device. It does not grant
/// authorization without CoreMediaCapability and its current recheck.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserMediaAction { ShareClicked, WatchClicked }

/// Synchronous, verified-only results. The callback cannot receive raw RTP,
/// arbitrary decoded bytes, unverified Opus or a fabricated live state.
pub enum MediaFrame<'a> {
    /// Transfer the authenticated decode buffer into the bounded UI mailbox.
    /// Borrowing it here forces a second 8 MiB RGBA allocation at 1080p.
    Video(VerifiedVideo),
    Audio(&'a ScheduledAudio),
}
/// Return false to cancel session. For UI, clone only the latest RGBA into its
/// bounded mailbox; audio proof may also be used by native_media_audio.
pub type MediaFrameSink =
    Box<dyn for<'a> FnMut(&MediaSessionKey, MediaFrame<'a>) -> bool + Send + 'static>;

#[derive(Debug)]
pub enum MediaOwnerError {
    Media(MediaError),
    AudioOutput(OutputError),
    #[cfg(target_os = "linux")]
    Capture(std::io::Error),
}
impl From<MediaError> for MediaOwnerError {
    fn from(value: MediaError) -> Self { Self::Media(value) }
}

/// Counts mean locally processed, not remotely displayed or audible.
#[derive(Clone, Copy, Debug, Default)]
pub struct MediaTick {
    pub captured_sent: u32,
    pub video_verified: u32,
    pub audio_verified: u32,
    pub rejected_packets: u32,
    pub dropped_late_audio: u32,
    #[cfg(target_os = "linux")]
    pub capture_dropped: u64,
}

struct CancelState {
    stopped: AtomicBool,
    #[cfg(target_os = "linux")]
    capture: Mutex<Option<CaptureHandle>>,
}
/// Clonable, nonblocking cancellation for a UI even during Portal chooser or
/// a blocked PipeWire read. Owner.stop or its next tick tears down the socket.
#[derive(Clone)]
pub struct MediaCancelHandle(Arc<CancelState>);
impl MediaCancelHandle {
    pub fn stop(&self) {
        self.0.stopped.store(true, Ordering::Release);
        #[cfg(target_os = "linux")]
        if let Ok(slot) = self.0.capture.lock() {
            if let Some(capture) = slot.as_ref() { capture.stop(); }
        }
    }
    pub fn cancelled(&self) -> bool {
        self.0.stopped.load(Ordering::Acquire)
    }
}

/// MediaPipeline is thread-confined to the owner. CaptureWorker crosses the
/// thread boundary only through a bounded one-frame I420 queue.
pub struct MediaOwner {
    capability: CoreMediaCapability,
    pipeline: MediaPipeline,
    sink: MediaFrameSink,
    cancel: MediaCancelHandle,
    last_checked_ms: u64,
    audio_output: Option<NativeAudioPlayback>,
    #[cfg(target_os = "linux")]
    capture: Option<CaptureWorker>,
    #[cfg(target_os="linux")]
    last_capture_terminal:Option<CapturePhase>,
    #[cfg(target_os = "linux")]
    incoming_capture: Option<Receiver<I420Frame>>,
    #[cfg(target_os = "linux")]
    capture_dropped: Arc<AtomicU64>,
    stopped: bool,
}
impl MediaOwner {
    /// Zero device-opening side effects. Both Core authorization and an
    /// independently negotiated SocketPeer are already required.
    pub fn new(
        capability: CoreMediaCapability, pipeline: MediaPipeline,
        sink: MediaFrameSink, now_ms: u64,
    ) -> MediaResult<Self> {
        capability.recheck(now_ms)?;
        if pipeline.role() != capability.role
            || pipeline.scope() != capability.session.scope
            || pipeline.video_key() != capability.video_key
            || pipeline.audio_key() != capability.audio_key
        {
            return Err(MediaError::Unauthenticated);
        }
        Ok(Self {
            capability, pipeline, sink,
            cancel: MediaCancelHandle(Arc::new(CancelState {
                stopped: AtomicBool::new(false),
                #[cfg(target_os = "linux")]
                capture: Mutex::new(None),
            })),
            last_checked_ms: now_ms,
            audio_output: None,
            #[cfg(target_os = "linux")]
            capture: None,
            #[cfg(target_os="linux")]
            last_capture_terminal:None,
            #[cfg(target_os = "linux")]
            incoming_capture: None,
            #[cfg(target_os = "linux")]
            capture_dropped: Arc::new(AtomicU64::new(0)),
            stopped: false,
        })
    }

    pub fn session(&self) -> &MediaSessionKey { self.capability.session() }
    pub fn role(&self) -> PipelineRole { self.capability.role() }
    pub(crate) fn capability_deadline_ms(&self) -> u64 {
        self.capability.expires_at_ms.load(Ordering::Acquire)
    }
    pub fn cancel_handle(&self) -> MediaCancelHandle { self.cancel.clone() }
    pub fn is_stopped(&self) -> bool { self.stopped || self.cancel.cancelled() }

    /// Core-controlled live lease renewal; safe while capture runs because the
    /// capture callback reuses the same atomic expiry and live authority.
    /// Call before expiry. No expired/revoked session can be renewed/restarted.
    pub fn renew_capability(
        &mut self, now_ms: u64, new_expires_at_ms: u64,
    ) -> MediaResult<()> {
        self.check_live(now_ms)?;
        if let Err(error) = self.capability.renew(now_ms, new_expires_at_ms) {
            self.stop();
            return Err(error);
        }
        Ok(())
    }
    /// Stop only this exact stream incarnation, never a newer request/call.
    /// Async StopShare/StopWatch and late failure callbacks must carry the
    /// complete request+scope+announcement key from their original launch.
    pub fn stop_if_matches(&mut self, session: &MediaSessionKey) -> bool {
        if self.session() != session { return false; }
        self.stop();
        true
    }

    fn check_live(&mut self, now_ms: u64) -> MediaResult<()> {
        if self.stopped || self.cancel.cancelled() {
            self.stop();
            return Err(MediaError::Cancelled);
        }
        let now_ms = self.capability.effective_now_ms(now_ms);
        if now_ms < self.last_checked_ms {
            self.stop();
            return Err(MediaError::Stale);
        }
        if let Err(error) = self.capability.recheck(now_ms) {
            self.stop();
            return Err(error);
        }
        self.last_checked_ms = now_ms;
        Ok(())
    }

    pub fn send_video(&mut self, frame: I420Frame, now_ms: u64) -> MediaResult<()> {
        self.check_live(now_ms)?;
        if self.role() != PipelineRole::Sender { return Err(MediaError::InvalidState); }
        if frame.key != self.capability.video_key {
            self.stop();
            return Err(MediaError::Unauthenticated);
        }
        let result = self.pipeline.send_video(frame);
        if result.is_err() { self.stop(); }
        result
    }
    pub fn send_audio(&mut self, frame: AudioPcm, now_ms: u64) -> MediaResult<()> {
        self.check_live(now_ms)?;
        if self.role() != PipelineRole::Sender { return Err(MediaError::InvalidState); }
        if !self.capability.audio_authorized(now_ms) {
            self.stop();
            return Err(MediaError::Unauthenticated);
        }
        if frame.key != self.capability.audio_key {
            self.stop();
            return Err(MediaError::Unauthenticated);
        }
        let result = self.pipeline.send_audio(frame);
        if result.is_err() { self.stop(); }
        result
    }

    /// Starts Portal ONLY after a sender capability and explicit Share click.
    #[cfg(target_os = "linux")]
    pub fn start_screen_capture(
        &mut self, action: UserMediaAction, source: Source, now_ms: u64,
    ) -> Result<(), MediaOwnerError> {
        self.check_live(now_ms)?;
        if action != UserMediaAction::ShareClicked
            || self.role() != PipelineRole::Sender
            || self.capability.video_key.track != TrackKind::ScreenVideo
            || self.capture.is_some()
        {
            return Err(MediaError::InvalidState.into());
        }
        let (sender, receiver): (SyncSender<I420Frame>, Receiver<I420Frame>) =
            mpsc::sync_channel(CAPTURE_QUEUE_CAPACITY);
        let cancel = self.cancel.clone();
        let capability = self.capability.clone();
        let dropped = Arc::clone(&self.capture_dropped);
        let encoder_format = self.pipeline.video_format();
        let capture = CaptureWorker::start(source, self.capability.video_key, move |frame| {
            // A capture can outlive Core's permission while the owner thread
            // is busy: recheck at the capture boundary, never just at launch.
            // The caller MUST also signal cancel_handle on Core revocation to
            // interrupt a chooser which has not produced a frame yet.
            if cancel.cancelled() || capability.recheck(now_ms).is_err() {
                cancel.stop();
                return false;
            }
            let frame = match normalize_capture_frame(frame, encoder_format) {
                Ok(frame) => frame,
                Err(_) => { cancel.stop(); return false; }
            };
            match sender.try_send(frame) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    dropped.fetch_add(1, Ordering::Relaxed);
                    true // drop excess frames without an unbounded queue
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        }).map_err(MediaOwnerError::Capture)?;
        {
            let mut slot = self.cancel.0.capture.lock()
                .map_err(|_| MediaError::Disconnected)?;
            *slot = Some(capture.handle());
        }
        if self.cancel.cancelled() {
            capture.stop();
            return Err(MediaError::Cancelled.into());
        }
        if let Err(error) = self.check_live(now_ms) {
            capture.stop();
            return Err(error.into());
        }
        self.incoming_capture = Some(receiver);
        self.capture = Some(capture);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub fn capture_phase(&self) -> Option<CapturePhase> {
        self.capture.as_ref().map(CaptureWorker::status).or(self.last_capture_terminal)
    }

    /// Optional stereo audio playback. Construction/tick never calls CPAL.
    pub fn start_audio_output(
        &mut self, action: UserMediaAction, now_ms: u64,
    ) -> Result<(), MediaOwnerError> {
        self.check_live(now_ms)?;
        if self.role() != PipelineRole::Viewer || action != UserMediaAction::WatchClicked {
            return Err(MediaError::InvalidState.into());
        }
        if !self.capability.audio_authorized(now_ms) {
            return Err(MediaError::Unauthenticated.into());
        }
        if self.audio_output.is_none() {
            self.audio_output = Some(NativeAudioPlayback::new(self.capability.audio_key)?);
        }
        let result = self.audio_output.as_mut().ok_or(MediaError::InvalidState)?
            .start_default_output().map_err(MediaOwnerError::AudioOutput);
        // CPAL initialization can be slow: if Core revoked permission during
        // device negotiation, shut it down before returning to the caller.
        if let Err(error) = self.check_live(now_ms) {
            return Err(error.into());
        }
        result
    }

    /// Bounded real send/receive. Caller supplies fresh Core-time milliseconds
    /// and monotonic host now_us; these are not media RTP timestamps.
    pub fn tick(&mut self, now: Instant, now_us: u64, now_ms: u64)
        -> MediaResult<MediaTick>
    {
        self.check_live(now_ms)?;
        let mut result = MediaTick::default();
        #[cfg(target_os = "linux")]
        {
            if let Some(error)=self.capture.as_ref().and_then(|worker|capture_terminal_error(worker.status())) {
                // A cancelled chooser, failed capture, or stopped producer
                // ends the entire share: never send a leftover queued frame.
                self.stop();
                return Err(error);
            }
            for _ in 0..MAX_CAPTURE_SENDS_PER_TICK {
                let next = self.incoming_capture.as_ref().map(Receiver::try_recv);
                match next {
                    Some(Ok(frame)) => {
                        self.check_live(now_ms)?;
                        if frame.key != self.capability.video_key {
                            self.stop();
                            return Err(MediaError::Unauthenticated);
                        }
                        if let Err(error) = self.pipeline.send_video(frame) {
                            self.stop();
                            return Err(error);
                        }
                        result.captured_sent += 1;
                    }
                    Some(Err(TryRecvError::Empty | TryRecvError::Disconnected)) | None => break,
                }
            }
            result.capture_dropped = self.capture_dropped.load(Ordering::Relaxed);
            if let Some(error)=self.capture.as_ref().and_then(|worker|capture_terminal_error(worker.status())) {
                self.stop();
                return Err(error);
            }
        }
        let output = match self.pipeline.tick_receive(now, now_us) {
            Ok(output) => output,
            Err(error) => {
                self.stop();
                return Err(error);
            }
        };
        // A receiver tick can take time; its completion does not confer a
        // fresh capability. Re-check before releasing a single decoded pixel.
        self.check_live(now_ms)?;
        result.rejected_packets = output.rejected_packets;
        result.dropped_late_audio = output.dropped_late_audio;
        for frame in output.video {
            self.check_live(now_ms)?;
            if frame.frame().key != self.capability.video_key {
                self.stop();
                return Err(MediaError::Unauthenticated);
            }
            if !(self.sink)(&self.capability.session, MediaFrame::Video(frame)) {
                self.stop();
                return Err(MediaError::Cancelled);
            }
            self.check_live(now_ms)?;
            result.video_verified += 1;
        }
        for audio in output.audio {
            self.check_live(now_ms)?;
            if !self.capability.audio_authorized(now_ms) {
                self.stop();
                return Err(MediaError::Unauthenticated);
            }
            if audio.frame().key != self.capability.audio_key {
                self.stop();
                return Err(MediaError::Unauthenticated);
            }
            if !(self.sink)(&self.capability.session, MediaFrame::Audio(&audio)) {
                self.stop();
                return Err(MediaError::Cancelled);
            }
            self.check_live(now_ms)?;
            if let Some(output) = self.audio_output.as_mut() {
                if let Err(error) = output.enqueue_authenticated(&audio.into_authenticated()) {
                    self.stop();
                    return Err(error);
                }
            }
            result.audio_verified += 1;
        }
        Ok(result)
    }

    /// Terminal, idempotent, RAII-safe during chooser/blocked read.
    pub fn stop(&mut self) {
        if self.stopped { return; }
        self.stopped = true;
        self.cancel.stop();
        #[cfg(target_os = "linux")]
        {
            self.incoming_capture.take();
            if let Some(worker) = self.capture.take() {
                let phase=worker.status();
                if phase.is_terminal(){self.last_capture_terminal=Some(phase);}
                worker.stop();
                drop(worker); // bounded reaper owns an unfinished join
            }
            if let Ok(mut slot) = self.cancel.0.capture.lock() { slot.take(); }
        }
        if let Some(output) = self.audio_output.as_mut() { output.stop(); }
        self.audio_output.take();
        self.pipeline.stop();
    }
}
impl Drop for MediaOwner {
    fn drop(&mut self) { self.stop(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[cfg(target_os="linux")]
    #[test]
    fn capture_failure_is_not_reported_as_user_cancellation(){
        use crate::native_capture::portal::PortalError;
        for failure in [CaptureFailure::Runtime,CaptureFailure::Portal(PortalError::Unavailable),
            CaptureFailure::Portal(PortalError::Protocol),CaptureFailure::Portal(PortalError::Rejected),
            CaptureFailure::PipeWireStart,CaptureFailure::PipeWireRead,
            CaptureFailure::CallbackPanicked,CaptureFailure::WorkerPanicked] {
            assert_eq!(capture_terminal_error(CapturePhase::Failed(failure)),Some(MediaError::Unavailable));
        }
        for phase in [CapturePhase::Cancelled,CapturePhase::Stopped,CapturePhase::ConsumerStopped] {
            assert_eq!(capture_terminal_error(phase),Some(MediaError::Cancelled));
        }
        for phase in [CapturePhase::AwaitingConsent,CapturePhase::StartingPipeWire,CapturePhase::Capturing,CapturePhase::Stopping] {
            assert_eq!(capture_terminal_error(phase),None);
        }
    }

    fn session(local_user: u64) -> MediaSessionKey {
        let scope = SessionScope {
            room: [1; 16], call: [2; 16], generation: 3, epoch: 4,
            initiator: [5; 32], responder: [6; 32],
        };
        MediaSessionKey {
            request: MediaRequestKey {
                account_id: local_user.to_string(), history_epoch: 7,
                request_id: 8, local_user,
            },
            room: VoiceRoom {
                guild: 9, channel: 10, room: scope.room, call: scope.call,
                generation: scope.generation, epoch: scope.epoch,
            },
            scope,
            stream: StreamBinding {
                stream_id: [11; 16], announcement_digest: [12; 32],
                epoch: scope.epoch,
            },
            publisher_user: 42,
            viewer_user: 43,
        }
    }

    fn keys(session: &MediaSessionKey) -> (MediaKey, MediaKey) {
        let scope = session.scope;
        let video = MediaKey {
            room: scope.room, call: scope.call, generation: scope.generation,
            sender: scope.initiator, epoch: scope.epoch, track: TrackKind::ScreenVideo,
        };
        (video, MediaKey { track: TrackKind::Microphone, ..video })
    }

    /// Strictly test-only toggle. Production has NO grant-producing
    /// implementation in this module: Core must provide its actual authority.
    struct TestAuthority {
        enabled: AtomicBool,
        checks: AtomicUsize,
    }
    impl TestAuthority {
        fn new(enabled: bool) -> Self {
            Self { enabled: AtomicBool::new(enabled), checks: AtomicUsize::new(0) }
        }
    }
    impl AuthenticatedCoreMediaAuthority for TestAuthority {
        fn confirms_now(
            &self, _: &MediaSessionKey, _: PipelineRole,
            _: MediaKey, _: MediaKey, _: u64,
        ) -> bool {
            self.checks.fetch_add(1, Ordering::Relaxed);
            self.enabled.load(Ordering::Acquire)
        }
    }

    #[test]
    fn exact_account_room_announcement_and_epoch_required() {
        let valid = session(42);
        assert!(valid.valid());
        let (video, audio) = keys(&valid);
        assert!(valid_media_keys(&valid, PipelineRole::Sender, video, audio));
        assert!(!valid_media_keys(&valid, PipelineRole::Viewer, video, audio));
        assert!(!valid_media_keys(
            &valid, PipelineRole::Sender, MediaKey { epoch: 9, ..video }, audio,
        ));
        assert!(!valid_media_keys(
            &valid, PipelineRole::Sender,
            MediaKey { sender: valid.scope.responder, ..video }, audio,
        ));

        let mut bad = valid.clone();
        bad.request.account_id = "00042".to_owned();
        assert!(!bad.valid());
        bad = valid.clone();
        bad.request.history_epoch = 0;
        assert!(!bad.valid());
        bad = valid.clone();
        bad.room.call = [7; 16];
        assert!(!bad.valid());
        bad = valid.clone();
        bad.stream.announcement_digest = [0; 32];
        assert!(!bad.valid());
        bad = valid.clone();
        bad.stream.epoch += 1;
        assert!(!bad.valid());
    }

    #[test]
    fn deny_all_core_never_grants_even_structurally_valid_keys() {
        let session = session(42);
        let (video, audio) = keys(&session);
        let authority = Arc::new(TestAuthority::new(false));
        assert!(matches!(
            CoreMediaCapability::admit(
                authority.clone(), session, PipelineRole::Sender,
                video, audio, 10_000, 5_000,
            ),
            Err(MediaError::Unauthenticated)
        ));
        assert_eq!(authority.checks.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn revocation_and_expiry_are_checked_after_initial_admission() {
        let session = session(42);
        let (video, audio) = keys(&session);
        let authority = Arc::new(TestAuthority::new(true));
        let cap = CoreMediaCapability::admit(
            authority.clone(), session, PipelineRole::Sender,
            video, audio, 10_000, 9_000,
        ).unwrap();
        assert!(!cap.audio_authorized(9_000),
            "structurally negotiated Opus is not a signed audio-track grant");
        assert!(cap.recheck(9_000).is_ok());
        assert!(cap.recheck(8_000).is_ok()); // rollback cannot extend TTL
        assert!(cap.effective_now_ms(8_000) >= 9_000);
        authority.enabled.store(false, Ordering::Release);
        assert_eq!(cap.recheck(9_001), Err(MediaError::Unauthenticated));
        authority.enabled.store(true, Ordering::Release);
        assert_eq!(cap.recheck(10_000), Err(MediaError::Unauthenticated));
        assert!(authority.checks.load(Ordering::Relaxed) >= 3);
    }

    #[test]
    fn live_renewal_propagates_to_capture_copy_without_resurrecting_expiry() {
        let session = session(42);
        let (video, audio) = keys(&session);
        let authority = Arc::new(TestAuthority::new(true));
        let cap = CoreMediaCapability::admit(
            authority.clone(), session, PipelineRole::Sender,
            video, audio, 10_000, 9_000,
        ).unwrap();
        let capture_copy = cap.clone();
        assert!(cap.renew(9_100, 10_500).is_ok());
        assert!(capture_copy.recheck(10_100).is_ok());
        assert_eq!(cap.renew(10_500, 11_000), Err(MediaError::Unauthenticated));
        assert_eq!(capture_copy.recheck(10_500), Err(MediaError::Unauthenticated));
        authority.enabled.store(false, Ordering::Release);
        assert_eq!(cap.renew(10_000, 11_000), Err(MediaError::Unauthenticated));
    }

    #[test]
    fn old_request_or_signed_refresh_cannot_match_new_session() {
        let original = session(42);
        let mut request_changed = original.clone();
        request_changed.request.request_id += 1;
        let mut epoch_changed = original.clone();
        epoch_changed.room.epoch += 1;
        epoch_changed.scope.epoch += 1;
        epoch_changed.stream.epoch += 1;
        let mut signed_refresh = original.clone();
        signed_refresh.stream.announcement_digest[0] ^= 1;
        assert_ne!(original, request_changed);
        assert_ne!(original, epoch_changed);
        assert_ne!(original, signed_refresh);
        // Caller compares the complete MediaSessionKey before stop/reset,
        // never stream_id or channel alone.
    }

    #[test]
    fn cancellation_is_idempotent_and_opens_no_devices() {
        let cancel = MediaCancelHandle(Arc::new(CancelState {
            stopped: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            capture: Mutex::new(None),
        }));
        assert!(!cancel.cancelled());
        cancel.clone().stop();
        cancel.stop();
        assert!(cancel.cancelled());
        assert_ne!(UserMediaAction::ShareClicked, UserMediaAction::WatchClicked);
        // No SocketPeer, CaptureWorker, portal or CPAL stream is opened.
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn screencast_i420_geometry_normalizes_without_mixing_chroma_planes() {
        let (key, _) = keys(&session(42));
        let target = VideoFormat { width: 640, height: 360 };
        for (format, left, top, fitted_width, fitted_height) in [
            (VideoFormat { width: 1280, height: 720 }, 0, 0, 640, 360),
            (VideoFormat { width: 1920, height: 1080 }, 0, 0, 640, 360),
            (VideoFormat { width: 640, height: 480 }, 80, 0, 480, 360),
            (VideoFormat { width: 1600, height: 1000 }, 32, 0, 576, 360),
            (VideoFormat { width: 600, height: 1000 }, 212, 0, 216, 360),
            (VideoFormat { width: 1920, height: 480 }, 0, 100, 640, 160),
            (target, 0, 0, 640, 360),
        ] {
            let pixels = format.pixels().unwrap();
            let mut data = vec![25; format.i420_len().unwrap()];
            data[pixels..pixels + pixels / 4].fill(101);
            data[pixels + pixels / 4..].fill(202);
            let stamp = discord_native_media::contract::Stamp {
                sequence: 47, pts_us: 1234, duration_us: 33333,
            };
            let normalized = normalize_capture_frame(I420Frame {
                key, stamp, format, data,
            }, target).unwrap();
            let n = target.pixels().unwrap();
            assert_eq!((normalized.key, normalized.stamp), (key, stamp));
            assert_eq!(normalized.format, target);
            let luma = &normalized.data[..n];
            let u = &normalized.data[n..n + n / 4];
            let v = &normalized.data[n + n / 4..];
            for y in 0..360 {
                for x in 0..640 {
                    let inside = x >= left && x < left + fitted_width
                        && y >= top && y < top + fitted_height;
                    assert_eq!(luma[y * 640 + x], if inside { 25 } else { 16 });
                }
            }
            for y in 0..180 {
                for x in 0..320 {
                    let inside = x >= left / 2 && x < (left + fitted_width) / 2
                        && y >= top / 2 && y < (top + fitted_height) / 2;
                    let at = y * 320 + x;
                    assert_eq!(u[at], if inside { 101 } else { 128 });
                    assert_eq!(v[at], if inside { 202 } else { 128 });
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn invalid_or_odd_screencast_frames_are_rejected_before_encoding() {
        let (key, _) = keys(&session(42));
        let target = VideoFormat { width: 640, height: 360 };
        for format in [
            VideoFormat { width: 853, height: 480 },
            VideoFormat { width: 1922, height: 1080 },
            VideoFormat { width: 0, height: 480 },
        ] {
            assert!(normalize_capture_frame(I420Frame {
                key,
                stamp: discord_native_media::contract::Stamp {
                    sequence: 0, pts_us: 0, duration_us: 33333,
                },
                format,
                data: vec![],
            }, target).is_err());
        }
        assert!(normalize_capture_frame(I420Frame {
            key,
            stamp: discord_native_media::contract::Stamp {
                sequence: 0, pts_us: 0, duration_us: 33333,
            },
            format: target,
            data: vec![0; 7],
        }, target).is_err());
    }
}
