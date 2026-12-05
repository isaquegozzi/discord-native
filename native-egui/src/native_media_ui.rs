//! Native video presentation bridge for eframe/egui 0.36 (GLOW backend).
//!
//! The regular GUI now owns the texture/mailbox and clears them on voice,
//! account and view termination. No media jobs, sockets or display capture
//! are launched merely by constructing this view.
//! A codec worker publishes already authenticated/decoded RGBA frames here;
//! the UI thread owns the persistent egui TextureHandle. Texture submission
//! is NOT proof that any pixels physically appeared on screen.

use std::sync::{Arc, Mutex};

use discord_native_media::{
    contract::MediaKey,
    pipeline::VerifiedVideo,
};
use discord_native_egui::native_media_runtime::{MediaFrame, MediaFrameSink, MediaSessionKey};

/// Display-only admission of a *previously verified* Native video event.
/// This never authenticates RTP or grants media access: Core/MediaOwner
/// must already have verified the AEAD, account, pinned peer and capability.
/// Keeping the final GUI fence pure makes stale request/scope regressions
/// testable without opening any account, screen, socket or device.
pub(crate) struct NativeVideoUiScope<'a> {
    pub account: &'a str,
    pub history_scope: Option<(&'a str, u64)>,
    pub watch_request: u64,
    pub channel: &'a str,
    pub voice_channel: Option<&'a str>,
    pub eligible: bool,
    pub bound_session: Option<&'a MediaSessionKey>,
}

pub(crate) fn verified_video_matches_ui(
    session: &MediaSessionKey,
    video_key: MediaKey,
    decoded_key: MediaKey,
    ui: NativeVideoUiScope<'_>,
) -> bool {
    ui.eligible
        && session.valid()
        && session.request.local_user.to_string() == session.request.account_id
        && ui.history_scope.is_some_and(|(account, epoch)|
            account == session.request.account_id && epoch == session.request.history_epoch)
        && session.request.account_id == ui.account
        && session.request.request_id == ui.watch_request
        && session.room.channel.to_string() == ui.channel
        && ui.voice_channel == Some(ui.channel)
        && decoded_key == video_key
        && video_key.sender == session.scope.responder
        && video_key.room == session.room.room
        && video_key.call == session.room.call
        && video_key.generation == session.room.generation
        && video_key.epoch == session.room.epoch
        && ui.bound_session.is_none_or(|bound| bound == session)
}

const MAX_VIDEO_WIDTH: u32 = 1920;
const MAX_VIDEO_HEIGHT: u32 = 1080;
const MAX_RGBA_FRAME_BYTES: usize = 1920 * 1080 * 4;

#[derive(Debug)]
pub(crate) struct NativeDecodedRgba {
    pub session: u64,
    pub sequence: u64,
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl NativeDecodedRgba {
    fn valid(&self) -> bool {
        if self.session == 0
            || self.width == 0
            || self.height == 0
            || self.width % 2 != 0
            || self.height % 2 != 0
            || self.width > MAX_VIDEO_WIDTH
            || self.height > MAX_VIDEO_HEIGHT
        {
            return false;
        }
        let Some(len) = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|pixels| pixels.checked_mul(4))
        else {
            return false;
        };
        len <= MAX_RGBA_FRAME_BYTES && self.rgba.len() == len
    }
}

/// A single latest-frame slot. The channel is bounded by construction: a
/// newer frame replaces the previous frame instead of accumulating images.
/// Frames are owned by the codec worker until publication; no framebuffer
/// copies or video decoding occur on the UI thread.
#[derive(Clone)]
pub(crate) struct NativeVideoMailbox {
    ui: egui::Context,
    inner: Arc<Mutex<MailboxState>>,
}

#[derive(Default)]
struct MailboxState {
    latest: Option<NativeDecodedRgba>,
    current_session: Option<u64>,
    last_sequence: Option<u64>,
    dropped_superseded: u64,
}

impl NativeVideoMailbox {
    pub(crate) fn new(ui: egui::Context) -> Self {
        Self { ui, inner: Arc::new(Mutex::new(MailboxState::default())) }
    }

    pub(crate) fn set_presentation_fullscreen(&self, fullscreen: bool) {
        self.ui.send_viewport_cmd(egui::ViewportCommand::Fullscreen(fullscreen));
    }

    /// The application calls this only after Core has admitted a viewer and
    /// MediaOwner has been built for that exact session and video key. The
    /// closure never accepts an arbitrary decoded image: its only video input
    /// is a VerifiedVideo returned by MediaPipeline after Native AEAD and
    /// receiver/decoder admission. Core must still revoke the owner on leave,
    /// Stop, DAVE revision change, reconnect or account switch.
    ///
    /// False is terminal (wrong session, key or retired UI session); a frame
    /// rejected due to an older sequence or bounded-mailbox replacement is
    /// harmless and must not terminate a healthy transport.
    pub(crate) fn verified_frame_sink(
        &self, expected_session: MediaSessionKey,
        ui_session: u64,
        video_key: MediaKey,
    ) -> MediaFrameSink {
        let mailbox = self.clone();
        Box::new(move |current_session, frame| {
            if ui_session == 0
                || current_session != &expected_session
                || !expected_session.valid()
                || mailbox.active_session() != Some(ui_session)
            {
                return false;
            }
            match frame {
                MediaFrame::Audio(_) => true, // Playback is owned by MediaOwner.
                MediaFrame::Video(video) => {
                    if video.frame().key != video_key
                        || video.frame().validate().is_err()
                    {
                        return false;
                    }
                    let _ = mailbox.publish_verified(ui_session, video);
                    true
                }
            }
        })
    }

    /// No raw RTP, unverified decoded video or provider-supplied image can be
    /// passed here. All pixels originate from the actual verified pipeline.
    pub(crate) fn publish_verified(&self, session: u64, video: VerifiedVideo) -> bool {
        // Transfer the verified decode buffer directly. This avoids holding
        // an extra 1920×1080 RGBA allocation while the renderer has not yet
        // consumed the mailbox's single newest frame.
        let frame = video.into_frame();
        self.publish(NativeDecodedRgba {
            session,
            sequence: frame.stamp.sequence,
            width: frame.format.width,
            height: frame.format.height,
            rgba: frame.rgba,
        })
    }

    /// Wake only for observable state changes; no interval repaint is used.
    pub(crate) fn wake_ui(&self) { self.ui.request_repaint(); }

    /// Publish a frame already decoded and authenticated by the Native media
    /// worker. The caller must NOT invoke this on raw, untrusted RTP packets.
    /// Rejects malformed geometry and stale sequences, without repaint.
    pub(crate) fn publish(&self, frame: NativeDecodedRgba) -> bool {
        if !frame.valid() {
            return false;
        }
        {
            let Ok(mut slot) = self.inner.lock() else {
                return false;
            };
            // A new session is admitted by the owner, never inferred from a
            // newly received frame. `reset_session` must happen on authorized
            // call transition, which also removes old queued pixels.
            if slot.current_session != Some(frame.session)
                || slot.last_sequence.is_some_and(|previous| frame.sequence <= previous)
            {
                return false;
            }
            if slot.latest.is_some() {
                slot.dropped_superseded = slot.dropped_superseded.saturating_add(1);
            }
            slot.last_sequence = Some(frame.sequence);
            slot.latest = Some(frame);
        }
        self.ui.request_repaint();
        true
    }

    /// Must be called on explicitly authorized call change / media teardown.
    /// An old codec worker cannot resurrect images from a retired session.
    pub(crate) fn reset_session(&self, session: Option<u64>) {
        let Ok(mut slot) = self.inner.lock() else {
            return;
        };
        slot.latest = None;
        slot.current_session = session.filter(|session| *session != 0);
        slot.last_sequence = None;
        self.ui.request_repaint();
    }

    fn take_latest(&self) -> Option<NativeDecodedRgba> {
        self.inner.lock().ok()?.latest.take()
    }

    fn active_session(&self) -> Option<u64> {
        self.inner.lock().ok()?.current_session
    }

    pub(crate) fn dropped_superseded(&self) -> u64 {
        self.inner.lock().map_or(0, |slot| slot.dropped_superseded)
    }
}

#[derive(Default, Clone, Copy, Debug)]
pub(crate) struct VideoUiCounters {
    pub uploaded_to_gpu_submitted: u64,
    pub draw_submitted: u64,
    pub last_uploaded_sequence: Option<u64>,
}

/// What the watch surface actually drew. The caller owns any surrounding
/// chrome, so an honest placeholder can never be mistaken for a picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SurfaceState {
    /// No session was admitted by the owner: nothing was drawn.
    Idle,
    /// A session is admitted but no verified frame arrived yet.
    AwaitingFrame,
    /// A verified frame was drawn into the UI command list.
    Frame,
}

/// Aspect-preserving fit of `source` inside `bounds`, centered.
///
/// Expands small sources for presentation without changing the capture size.
/// Invalid inputs cannot escape the allocated player or affect chat layout.
pub(crate) fn fit_within(source: egui::Vec2, bounds: egui::Rect) -> egui::Rect {
    if !source.is_finite() || !bounds.is_finite()
        || source.x <= 0. || source.y <= 0. || bounds.width() <= 0. || bounds.height() <= 0. {
        return egui::Rect::from_min_size(bounds.min, egui::Vec2::ZERO);
    }
    let scale = (bounds.width() / source.x)
        .min(bounds.height() / source.y);
    let size = egui::vec2(
        (source.x * scale).floor().max(1.),
        (source.y * scale).floor().max(1.),
    );
    egui::Rect::from_center_size(bounds.center(), size)
}

/// Owned only by the egui thread, with one persistent texture per receiving
/// session and no continuous timer/repaint on idle frames.
#[derive(Default)]
pub(crate) struct NativeVideoTexture {
    texture: Option<egui::TextureHandle>,
    session: Option<u64>,
    dimensions: [usize; 2],
    counters: VideoUiCounters,
    first_draw_reported_for_session: Option<u64>,
}

impl NativeVideoTexture {
    pub(crate) fn counters(&self) -> VideoUiCounters { self.counters }

    pub(crate) fn clear(&mut self) {
        self.texture = None;
        self.session = None;
        self.dimensions = [0, 0];
        self.counters.last_uploaded_sequence = None;
        self.first_draw_reported_for_session = None;
    }

    /// True only while a texture from an explicitly admitted non-zero session
    /// is held. This is the strongest local claim this bridge can make, and
    /// even it is not proof that any pixel reached the display.
    pub(crate) fn claims_live(&self) -> bool {
        self.texture.is_some() && self.session.is_some_and(|session| session != 0)
    }

    fn size(&self) -> egui::Vec2 {
        egui::vec2(self.dimensions[0] as f32, self.dimensions[1] as f32)
    }

    /// This marks submission to egui's paint list, NOT GPU scanout or
    /// physical display. Emitted at most once per admitted video session.
    fn report_first_draw(&mut self) {
        if let Some(session) = self.session {
            if self.first_draw_reported_for_session != Some(session) {
                self.first_draw_reported_for_session = Some(session);
                discord_native_egui::worker::native_media_checkpoint(
                    discord_native_egui::worker::NativeMediaCheckpoint::FirstVerifiedFrameDrawSubmitted,
                );
            }
        }
    }

    /// Session and frame bookkeeping shared by both draw paths. A session is
    /// only admitted through `NativeVideoMailbox::reset_session`.
    fn admit(&mut self, ui: &mut egui::Ui, mailbox: &NativeVideoMailbox) -> SurfaceState {
        // Never keep displaying the retired session's last texture while no
        // new frames arrive. On revoke/logout, reset_session(None) wakes the
        // UI, and this clears pixels even if the codec worker has stopped.
        let active = mailbox.active_session();
        if self.session != active {
            self.clear();
        }
        let Some(active) = active else {
            return SurfaceState::Idle;
        };
        if let Some(frame) = mailbox.take_latest() {
            if frame.valid() && frame.session == active {
                let dims = [frame.width as usize, frame.height as usize];
                let new_session = self.session != Some(frame.session);
                let geometry_changed = self.dimensions != dims;
                let image = egui::ColorImage::from_rgba_unmultiplied(dims, &frame.rgba);
                if new_session || geometry_changed {
                    self.texture = None;
                }
                if let Some(handle) = &mut self.texture {
                    handle.set(image, egui::TextureOptions::LINEAR);
                } else {
                    self.texture = Some(ui.ctx().load_texture(
                        "native-media-frame",
                        image,
                        egui::TextureOptions::LINEAR,
                    ));
                }
                self.session = Some(frame.session);
                self.dimensions = dims;
                self.counters.uploaded_to_gpu_submitted =
                    self.counters.uploaded_to_gpu_submitted.saturating_add(1);
                self.counters.last_uploaded_sequence = Some(frame.sequence);
            }
        }
        if self.claims_live() {
            SurfaceState::Frame
        } else {
            SurfaceState::AwaitingFrame
        }
    }

    /// Called inside a normal egui frame. Returns true if a picture is
    /// currently drawn into the UI command list, not if it reached scanout.
    pub(crate) fn show(&mut self, ui: &mut egui::Ui, mailbox: &NativeVideoMailbox) -> bool {
        if self.admit(ui, mailbox) != SurfaceState::Frame {
            return false;
        }
        let size = self.size();
        ui.image((self.texture.as_ref().expect("frame implies texture").id(), size));
        self.counters.draw_submitted = self.counters.draw_submitted.saturating_add(1);
        self.report_first_draw();
        true
    }

    /// Draw the verified frame fitted inside `bounds`, for the watching
    /// surface of a chat view. Draws nothing and reports `Idle`/`AwaitingFrame`
    /// when there is no admitted session or no verified frame yet, so the
    /// caller can render an honest placeholder instead of a black box that
    /// looks like a live stream.
    pub(crate) fn show_within(
        &mut self,
        ui: &mut egui::Ui,
        mailbox: &NativeVideoMailbox,
        bounds: egui::Rect,
    ) -> SurfaceState {
        let state = self.admit(ui, mailbox);
        if state != SurfaceState::Frame {
            return state;
        }
        let rect = fit_within(self.size(), bounds);
        let id = self.texture.as_ref().expect("frame implies texture").id();
        ui.new_child(egui::UiBuilder::new().max_rect(rect))
            .image((id, rect.size()));
        self.counters.draw_submitted = self.counters.draw_submitted.saturating_add(1);
        self.report_first_draw();
        SurfaceState::Frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use discord_native_egui::native_media_runtime::MediaRequestKey;
    use discord_native_media::{
        contract::TrackKind,
        crypto::SessionScope,
        discovery::VoiceRoom,
        invite::StreamBinding,
    };

    fn admitted_ui_session() -> (MediaSessionKey, MediaKey) {
        let scope = SessionScope {
            room: [1; 16], call: [2; 16], generation: 3, epoch: 4,
            initiator: [5; 32], responder: [6; 32],
        };
        let session = MediaSessionKey {
            request: MediaRequestKey {
                account_id: "43".into(), history_epoch: 7,
                request_id: 8, local_user: 43,
            },
            room: VoiceRoom {
                guild: 9, channel: 10, room: scope.room,
                call: scope.call, generation: scope.generation, epoch: scope.epoch,
            },
            scope,
            stream: StreamBinding {
                stream_id: [11; 16], announcement_digest: [12; 32],
                epoch: scope.epoch,
            },
            publisher_user: 42,
            viewer_user: 43,
        };
        let video = MediaKey {
            room: scope.room, call: scope.call,
            generation: scope.generation, epoch: scope.epoch,
            sender: scope.responder, track: TrackKind::ScreenVideo,
        };
        (session, video)
    }

    fn ui_accepts(session: &MediaSessionKey, video: MediaKey,
        decoded: MediaKey, request: u64, eligible: bool) -> bool {
        verified_video_matches_ui(session, video, decoded, NativeVideoUiScope {
            account: "43", history_scope: Some(("43", 7)),
            watch_request: request, channel: "10", voice_channel: Some("10"),
            eligible, bound_session: None,
        })
    }

    #[test]
    fn first_verified_frame_ui_gate_accepts_only_exact_current_scope() {
        let (session, video) = admitted_ui_session();
        assert!(session.valid());
        assert!(ui_accepts(&session, video, video, 8, true));
        assert!(!ui_accepts(&session, video, video, 9, true), "stale watch request");
        assert!(!ui_accepts(&session, video, video, 8, false), "no authorized UI intent");
        assert!(!ui_accepts(&session, video, MediaKey { epoch: 9, ..video }, 8, true));
        assert!(!ui_accepts(&session, MediaKey {sender:session.scope.initiator,..video},
            video, 8, true), "viewer cannot replace authenticated sender");
        let mut stale = session.clone();
        stale.request.history_epoch = 6;
        assert!(!ui_accepts(&stale, video, video, 8, true));
        let mut invalid = session.clone();
        invalid.stream.announcement_digest = [0; 32];
        assert!(!ui_accepts(&invalid, video, video, 8, true));
        let other = MediaSessionKey {
            request: MediaRequestKey { request_id: 17, ..session.request.clone() },
            ..session.clone()
        };
        assert!(!verified_video_matches_ui(&session, video, video, NativeVideoUiScope {
            account: "43", history_scope: Some(("43", 7)),
            watch_request: 8, channel: "10", voice_channel: Some("10"),
            eligible: true, bound_session: Some(&other),
        }), "previously admitted session cannot switch silently");
    }

    fn frame(session: u64, seq: u64) -> NativeDecodedRgba {
        NativeDecodedRgba {
            session, sequence: seq, width: 2, height: 2,
            rgba: vec![127; 2 * 2 * 4],
        }
    }

    #[test]
    fn latest_frame_is_bounded_and_previous_sessions_cannot_resurrect() {
        let mailbox = NativeVideoMailbox::new(egui::Context::default());
        assert!(!mailbox.publish(frame(1, 1)), "call admission must be explicit");
        mailbox.reset_session(Some(1));
        assert!(mailbox.publish(frame(1, 1)));
        assert!(!mailbox.publish(frame(1, 1)));
        assert!(!mailbox.publish(frame(1, 0)));
        assert!(mailbox.publish(frame(1, 2)));
        assert_eq!(mailbox.dropped_superseded(), 1);
        assert_eq!(mailbox.take_latest().unwrap().sequence, 2);
        mailbox.reset_session(Some(2));
        assert!(!mailbox.publish(frame(1, 3)), "retired session rejected");
        assert!(mailbox.publish(frame(2, 0)));
        mailbox.reset_session(None);
        assert!(mailbox.take_latest().is_none());
    }

    #[test]
    fn invalid_frame_shape_is_rejected_before_any_ui_upload() {
        let mailbox = NativeVideoMailbox::new(egui::Context::default());
        mailbox.reset_session(Some(1));
        let mut invalid = frame(1, 0);
        invalid.rgba.truncate(4);
        assert!(!mailbox.publish(invalid));
        let mut invalid = frame(1, 0);
        invalid.width = MAX_VIDEO_WIDTH + 2;
        assert!(!mailbox.publish(invalid));
        assert!(mailbox.take_latest().is_none());
    }

    fn bounds() -> egui::Rect {
        egui::Rect::from_min_size(egui::pos2(10., 20.), egui::vec2(300., 160.))
    }

    fn show_within(
        ctx: &egui::Context,
        texture: &mut NativeVideoTexture,
        mailbox: &NativeVideoMailbox,
        bounds: egui::Rect,
    ) -> SurfaceState {
        let mut state = SurfaceState::Idle;
        let mut output = ctx.run_ui(
            egui::RawInput { screen_rect: Some(bounds), ..Default::default() },
            |ui| state = texture.show_within(ui, mailbox, bounds),
        );
        // Headless tests have no renderer to consume the submitted atlas delta.
        output.textures_delta.clear();
        state
    }

    #[test]
    fn fit_preserves_aspect_ratio_and_never_leaves_the_surface() {
        let area = bounds();
        let wide = fit_within(egui::vec2(1920., 1080.), area);
        assert_eq!(wide.width(), 284.);
        assert_eq!(wide.height(), 160.);
        assert!(area.contains_rect(wide), "{wide:?} escaped {area:?}");
        let small = fit_within(egui::vec2(64., 64.), area);
        assert_eq!(small.size(), egui::vec2(160., 160.), "presentation expands a small source");
        assert!(area.contains_rect(small));
        let fullscreen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1920.,1080.));
        assert_eq!(fit_within(egui::vec2(640.,360.),fullscreen),fullscreen);
        assert_eq!(
            fit_within(egui::vec2(0., 10.), area).size(),
            egui::Vec2::ZERO,
            "degenerate source must not produce an empty-but-valid rect"
        );
    }

    #[test]
    fn presentation_requests_native_fullscreen_and_releases_it() {
        let ctx=egui::Context::default();
        let mailbox=NativeVideoMailbox::new(ctx.clone());
        for fullscreen in [true,false] {
            let output=crate::run_test_ui(&ctx,egui::RawInput::default(),|_|mailbox.set_presentation_fullscreen(fullscreen));
            assert!(output.viewport_output.values().any(|viewport|viewport.commands.iter().any(|cmd|
                matches!(cmd,egui::ViewportCommand::Fullscreen(value) if value==&fullscreen))));
        }
    }

    #[test]
    fn watch_surface_never_shows_a_frame_without_a_verified_one() {
        let ctx = egui::Context::default();
        let mailbox = NativeVideoMailbox::new(ctx.clone());
        let mut texture = NativeVideoTexture::default();
        assert_eq!(show_within(&ctx, &mut texture, &mailbox, bounds()), SurfaceState::Idle);
        assert!(!texture.claims_live(), "no admitted session means no picture");
        assert_eq!(texture.counters().draw_submitted, 0);
        assert_eq!(texture.first_draw_reported_for_session, None);

        mailbox.reset_session(Some(1));
        assert_eq!(
            show_within(&ctx, &mut texture, &mailbox, bounds()),
            SurfaceState::AwaitingFrame,
            "an admitted session is not a verified frame"
        );
        assert!(!texture.claims_live());
        assert_eq!(texture.counters().draw_submitted, 0);

        assert!(mailbox.publish(frame(1, 0)));
        assert_eq!(show_within(&ctx, &mut texture, &mailbox, bounds()), SurfaceState::Frame);
        assert!(texture.claims_live());
        assert_eq!(texture.counters().draw_submitted, 1);
        assert_eq!(texture.first_draw_reported_for_session, Some(1));
        assert_eq!(show_within(&ctx, &mut texture, &mailbox, bounds()), SurfaceState::Frame);
        assert_eq!(texture.first_draw_reported_for_session, Some(1), "once per session");

        mailbox.reset_session(None);
        assert_eq!(show_within(&ctx, &mut texture, &mailbox, bounds()), SurfaceState::Idle);
        assert!(!texture.claims_live(), "a revoked session must not keep claiming a stream");
        assert_eq!(texture.first_draw_reported_for_session, None);
        mailbox.reset_session(Some(2));
        assert!(mailbox.publish(frame(2, 0)));
        assert_eq!(show_within(&ctx, &mut texture, &mailbox, bounds()), SurfaceState::Frame);
        assert_eq!(texture.first_draw_reported_for_session, Some(2));
    }
}
