//! A Native application process has one Core media intent/actor at a time.
//! Keep the visible Share and Watch controls mutually exclusive so the UI
//! never displays a stale viewer while its Worker now owns a sender (or vice
//! versa). These functions operate only on display state, not permissions.

use discord_native_egui::state::{BroadcastPhase, ScreenShare, WatchPhase};
use crate::chat_ui::{ShareControls, SharePhase};

pub(crate) fn entered_share(screen: &mut ScreenShare, watch_request: &mut u64) {
    screen.watch = WatchPhase::Unavailable;
    // A queued frame from the previous watch may never attach to this role.
    *watch_request = watch_request.wrapping_add(1).max(1);
}

pub(crate) fn entered_watch(screen: &mut ScreenShare, local_share: &mut ShareControls,
    next_share_request: &mut u64)
{
    screen.broadcast = BroadcastPhase::Idle;
    local_share.phase = SharePhase::Idle;
    local_share.error = None;
    // Retire all queued sender events from the former request.
    *next_share_request = next_share_request.wrapping_add(1).max(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_to_share_retires_pending_or_active_watch_and_fences_old_frames() {
        for old_watch in [WatchPhase::Joining, WatchPhase::Watching] {
            let mut screen = ScreenShare { channel: "123".into(),
                watch: old_watch, broadcast: BroadcastPhase::Idle };
            let mut watch_request = 8;
            entered_share(&mut screen, &mut watch_request);
            assert_eq!(screen.watch, WatchPhase::Unavailable);
            assert_eq!(watch_request, 9);
            assert_eq!(screen.channel, "123");
        }
    }

    #[test]
    fn changing_to_watch_retires_sender_and_fences_its_late_receipt() {
        for former in [BroadcastPhase::Requested, BroadcastPhase::Live,
            BroadcastPhase::Blocked { reason: "old error" }] {
            let mut screen = ScreenShare {channel:"123".into(), watch:WatchPhase::Unavailable,
                broadcast:former};
            let mut share=ShareControls {request:12, phase:SharePhase::AwaitingConsent,
                error:Some("old error")};
            let mut share_request=12;
            entered_watch(&mut screen,&mut share,&mut share_request);
            assert_eq!(screen.broadcast,BroadcastPhase::Idle);
            assert_eq!(share.phase,SharePhase::Idle);
            assert!(share.error.is_none());
            assert_eq!(share_request,13);
            assert_eq!(screen.channel,"123");
        }
    }
}
