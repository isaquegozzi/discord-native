//! Opt-in milestones, deliberately incapable of containing account or wire data.
use discord_native_media::{contract::MediaError, pipeline::PipelineRole};
use std::sync::OnceLock;

#[derive(Clone)]
pub(super) enum Stage {
    Started,
    Announced,
    StreamDiscovered,
    ViewerFound,
    V2TicketVerified,
    TransportConnected,
    ScreenCaptureRequested,
    CaptureWorkerStarted,
    CaptureSent,
    FirstAuthenticatedVideo,
    RenewalAnnounced,
    RenewalRequested,
    RenewalAccepted,
    ControlBackpressure,
    Terminated(super::termination::Termination),
    ControlPollFailed(crate::signalling_client::SignallingError),
    Failed(MediaError),
    #[cfg(target_os = "linux")]
    CaptureTerminal(crate::native_capture::worker::CapturePhase),
    #[cfg(target_os = "linux")]
    CaptureProgress(crate::native_capture::worker::CapturePhase),
}
impl Stage {
    fn label(&self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Announced => "announced",
            Self::StreamDiscovered => "stream_discovered",
            Self::ViewerFound => "viewer_found",
            Self::V2TicketVerified => "v2_ticket_verified",
            Self::TransportConnected => "transport_connected",
            Self::ScreenCaptureRequested => "screen_capture_requested",
            Self::CaptureWorkerStarted => "capture_worker_started",
            Self::CaptureSent => "capture_sent",
            Self::FirstAuthenticatedVideo => "first_authenticated_video",
            Self::RenewalAnnounced => "renewal_announced",
            Self::RenewalRequested => "renewal_requested",
            Self::RenewalAccepted => "renewal_accepted",
            Self::Terminated(_) => "terminated",
            Self::ControlBackpressure => "control_backpressure",
            Self::ControlPollFailed(_) => "control_poll_failed",
            Self::Failed(_) => "error",
            #[cfg(target_os = "linux")]
            Self::CaptureTerminal(_) => "capture_terminal",
            #[cfg(target_os = "linux")]
            Self::CaptureProgress(_) => "capture_progress",
        }
    }
    fn error_class(&self) -> &'static str {
        match self {
            #[cfg(target_os = "linux")]
            Self::CaptureTerminal(phase) | Self::CaptureProgress(phase) => {
                use crate::native_capture::{
                    portal::PortalError as E,
                    worker::{CaptureFailure as F, CapturePhase as P},
                };
                match phase {
                    P::AwaitingConsent => "awaiting_consent",
                    P::StartingPipeWire => "starting_pipewire",
                    P::Capturing => "capturing",
                    P::Stopping => "stopping",
                    P::Cancelled => "chooser_cancelled",
                    P::Stopped => "capture_stopped",
                    P::ConsumerStopped => "consumer_stopped",
                    P::Failed(F::Portal(E::Unavailable)) => "portal_unavailable",
                    P::Failed(F::Portal(E::Protocol)) => "portal_protocol",
                    P::Failed(F::Portal(E::Rejected)) => "portal_rejected",
                    P::Failed(F::Portal(E::Cancelled)) => "chooser_cancelled",
                    P::Failed(F::PipeWireStart) => "pipewire_start",
                    P::Failed(F::PipeWireRead) => "pipewire_read",
                    P::Failed(F::Runtime) => "capture_runtime",
                    P::Failed(F::CallbackPanicked) => "capture_callback",
                    P::Failed(F::WorkerPanicked) => "capture_worker",
                }
            }
            Self::Terminated(reason) => reason.label(),
            Self::ControlPollFailed(error) => error.code(),
            Self::Failed(MediaError::Stale) => "expired",
            Self::Failed(MediaError::Cancelled) => "cancelled",
            Self::Failed(MediaError::Transport | MediaError::Disconnected) => "transport",
            Self::Failed(MediaError::Unavailable) => "unavailable",
            Self::Failed(MediaError::Budget) => "budget",
            Self::Failed(MediaError::Codec) => "codec",
            Self::Failed(_) => "authentication_or_protocol",
            _ => "none",
        }
    }
}
pub(super) fn milestone(role: PipelineRole, stage: Stage) {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if *ENABLED.get_or_init(|| {
        matches!(
            std::env::var("DISCORD_NATIVE_MEDIA_DIAGNOSTICS").as_deref(),
            Ok("1")
        )
    }) {
        let role = match role {
            PipelineRole::Sender => "share",
            PipelineRole::Viewer => "watch",
        };
        eprintln!(
            "[native-media actor] role={role} stage={} error_class={}",
            stage.label(),
            stage.error_class()
        );
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn milestones_are_fixed_categories_and_do_not_claim_capture_at_portal_request() {
        assert_eq!(
            Stage::ScreenCaptureRequested.label(),
            "screen_capture_requested"
        );
        assert_eq!(
            Stage::CaptureWorkerStarted.label(),
            "capture_worker_started"
        );
        assert_ne!(
            Stage::CaptureWorkerStarted.label(),
            Stage::CaptureSent.label()
        );
        assert_ne!(
            Stage::TransportConnected.label(),
            Stage::FirstAuthenticatedVideo.label()
        );
        for stage in [
            Stage::Started,
            Stage::Announced,
            Stage::StreamDiscovered,
            Stage::ViewerFound,
            Stage::V2TicketVerified,
            Stage::TransportConnected,
            Stage::ScreenCaptureRequested,
            Stage::CaptureWorkerStarted,
            Stage::CaptureSent,
            Stage::FirstAuthenticatedVideo,
        ] {
            assert!(
                stage
                    .label()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            );
            assert_eq!(stage.error_class(), "none");
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn capture_protocol_and_pipewire_errors_have_distinct_fixed_labels() {
        use crate::native_capture::{
            portal::PortalError as E,
            worker::{CaptureFailure as F, CapturePhase as P},
        };
        assert_eq!(
            Stage::CaptureTerminal(P::Failed(F::Portal(E::Protocol))).error_class(),
            "portal_protocol"
        );
        assert_eq!(
            Stage::CaptureTerminal(P::Failed(F::PipeWireRead)).error_class(),
            "pipewire_read"
        );
        assert_eq!(
            Stage::CaptureTerminal(P::Cancelled).error_class(),
            "chooser_cancelled"
        );
    }
    #[test]
    fn error_mapping_never_formats_a_received_error_or_payload() {
        for error in [
            MediaError::InvalidFrame,
            MediaError::Budget,
            MediaError::Codec,
            MediaError::Transport,
            MediaError::Disconnected,
            MediaError::Unauthenticated,
            MediaError::Stale,
            MediaError::Replay,
            MediaError::InvalidState,
            MediaError::Cancelled,
            MediaError::Unavailable,
        ] {
            assert_eq!(Stage::Failed(error).label(), "error");
            assert_ne!(Stage::Failed(error).error_class(), "none");
            assert!(
                Stage::Failed(error)
                    .error_class()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            );
        }
    }
}
