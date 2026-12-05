//! Lazy, bounded native transport worker. Live capabilities require an explicit UI permit.
//! Local fixtures, demo and live sessions remain separate workloads. No secrets are logged.
use crate::{
    gateway::{GatewayClient, GatewayHandle},
    model::{Message, User},
    net_policy::{ManualLivePermit, NetworkPolicy},
    protocol::GatewayEvent,
    remote_auth::{self, AuthEvent, RemoteAuthHandle},
    rest::{AuthSession, MAX_UPLOAD_BYTES, RestClient},
    session_vault::{self, VaultError},
    voice::{self, AudioStart, NativeAudio},
    voice_session::{self, VoiceContext},
    signalling_client::{BoundNativeIdentity, IdentityStart, SignallingClient, SignallingConfig, SignallingError},
    voice_identity::{BindingSession, IdentityBridge, AuthorityAttestation, NativeBindingAuthority, RevocableNativeBindingAuthority},
    signalling_client::VerifiedRelayDelivery,
    native_media_runtime::{MediaFrame, MediaFrameSink, MediaSessionKey},
    native_media_actor::{self, Actor as NativeMediaActor, Mode as NativeMediaMode},
};
use discord_native_media::{
    contract::MediaKey,
    pipeline::VerifiedVideo,
};
use std::{
    collections::VecDeque,
    io::Read,
    path::PathBuf,
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// Opt-in, bounded first-frame checkpoints. The enum deliberately has no
/// free-form text, identifiers, URLs, OAuth state, media bytes or account IDs.
/// These observations are NOT proof of actual on-screen presentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeMediaCheckpoint {
    IdentityBound,
    ActorStarted,
    FirstVerifiedFrameQueued,
    FirstVerifiedFrameUiAccepted,
    FirstVerifiedFrameUiRejected,
    FirstVerifiedFrameDrawSubmitted,
    FrameEventQueueFull,
    FirstSenderFrameSent,
    ActorFailure,
    IdentityInvalidated,
}

impl NativeMediaCheckpoint {
    pub const fn label(self) -> &'static str {
        match self {
            Self::IdentityBound => "identity_bound",
            Self::ActorStarted => "actor_started",
            Self::FirstVerifiedFrameQueued => "first_verified_frame_queued",
            Self::FirstVerifiedFrameUiAccepted => "first_verified_frame_ui_accepted",
            Self::FirstVerifiedFrameUiRejected => "first_verified_frame_ui_rejected",
            Self::FirstVerifiedFrameDrawSubmitted => "first_verified_frame_draw_submitted",
            Self::FrameEventQueueFull => "frame_event_queue_full",
            Self::FirstSenderFrameSent => "first_sender_frame_sent",
            Self::ActorFailure => "actor_failure",
            Self::IdentityInvalidated => "identity_invalidated",
        }
    }
}

/// Only emit explicitly enabled static stage labels. No PII, OAuth grants,
/// pixels or video geometry cross this diagnostic interface.
pub fn native_media_checkpoint(stage: NativeMediaCheckpoint) {
    if std::env::var("DISCORD_NATIVE_MEDIA_DIAGNOSTICS").ok().as_deref() == Some("1") {
        eprintln!("discord-native: native_media_stage={}", stage.label());
    }
}

#[cfg(test)]
mod first_frame_checkpoint_tests {
    use super::NativeMediaCheckpoint as C;

    #[test]
    fn diagnostic_checkpoints_have_unique_bounded_static_labels_only() {
        let labels = [C::IdentityBound, C::ActorStarted,
            C::FirstVerifiedFrameQueued, C::FirstVerifiedFrameUiAccepted,
            C::FirstVerifiedFrameUiRejected, C::FirstVerifiedFrameDrawSubmitted,
            C::FrameEventQueueFull,
            C::FirstSenderFrameSent, C::ActorFailure,
            C::IdentityInvalidated].map(C::label);
        for (i, label) in labels.iter().enumerate() {
            assert!(!label.is_empty() && label.len() <= 40);
            assert!(label.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            assert!(labels.iter().enumerate().all(|(j, other)| i == j || other != label));
        }
    }
}

pub enum Command {
    Logout,
    SyncAudioState,
    ForgetSaved {permit:ManualLivePermit},
    SaveAccountAvatar {id:String,hash:Option<String>,rgba:Vec<u8>},
    Login {
        base: String,
        login: String,
        password: String,
    },
    LiveStart {
        permit: ManualLivePermit,
        persist: bool,
    },
    LiveRestore {
        permit: ManualLivePermit,
    },
    LivePassword {permit:ManualLivePermit,login:Zeroizing<String>,password:Zeroizing<String>},
    SubmitMfa {code:Zeroizing<String>,backup:bool},
    AuthCancel,
    LoginCancel,
    CaptchaOpen,
    Fetch(String),
    MemberList {account:String,epoch:u64,target:Option<crate::member_list::Subscription>},
    /// Correlated alternative to legacy Fetch. The UI must use the worker's
    /// current account and history epoch obtained through HistoryGetScope.
    FetchTracked { ticket: RestTicket },
    InvitePreview{account:String,epoch:u64,request:u64,code:crate::invite_model::InviteCode},
    /// The UI asks for the worker-produced epoch only after a received READY.
    HistoryGetScope,
    HistoryPage{account:String,epoch:u64,request:u64,channel:String,before:String,limit:u8},
    OpenDm(String),
    OpenDmTracked{ticket:DmTicket},
    FetchPinsTracked{ticket:RestTicket,before:Option<String>,generation:u64},
    SetPinTracked{ticket:RestTicket,message:String,pinned:bool,generation:u64},
    MessageActionTracked{ticket:RestTicket,author:String,action:crate::message_actions::MessageAction},
    ChannelAdmin {account:String,epoch:u64,request:u64,operation:crate::channel_admin::Operation},
    ChannelSetting {account:String,epoch:u64,request:u64,edit:crate::channel_settings::Edit},
    FetchPins{channel:String,before:Option<String>,generation:u64},
    SetPin{channel:String,message:String,pinned:bool,generation:u64},
    MessageAction {request:u64,channel:String,author:String,action:crate::message_actions::MessageAction},
    Send {
        channel: String,
        content: String,
    },
    SendTracked { ticket: RestTicket, content: String },
    /// The path must be selected explicitly by the user; no directory scans or retries.
    Upload {
        channel: String,
        path: PathBuf,
        content: String,
    },
    UploadTracked { ticket: RestTicket, path: PathBuf, content: String },
    ForwardTracked { ticket:RestTicket,target:crate::message_actions::ForwardTarget,revision:u64 },
    ForwardTrackedReviewed { ticket:RestTicket,target:crate::message_actions::ForwardTarget,revision:u64,
        expected:crate::rest::ForwardExpectation },
    UploadCaption { account:String, epoch:u64, request:u64, channel:String, path:PathBuf, content:String },
    UploadReplyCaption { account:String, epoch:u64, request:u64, channel:String, path:PathBuf, content:String, target:crate::message_actions::ReplyAttachmentTarget },
    /// A bounded explicit chooser batch; one correlated multipart mutation.
    UploadManyCaption { account:String, epoch:u64, request:u64, channel:String, paths:Vec<PathBuf>, content:String,
        reply:Option<crate::message_actions::ReplyAttachmentTarget> },
    /// Explicit join: local fixtures send opcode 4; manual live pairs fresh voice
    /// events before creating the native audio owner. Only its callback can mark Active.
    VoiceJoin {
        guild: String,
        channel: String,
        capture: bool,
        output: bool,
    },
    VoiceProbe(String),
    VoiceStart {
        endpoint: String,
        capture: bool,
        output: bool,
    },
    VoiceStop,
    /// Viewer admission INTENT. Not an authorization: the worker resolves it
    /// against authenticated voice membership and a pinned peer binding. The
    /// only path to pixels is `discovery::WatchRequest::verify` ->
    /// `VerifiedWatch::issue_ticket` -> `SignedInvite` -> `AuthenticatedVideo`.
    /// `voice_participants` is never consulted. Correlated by
    /// `account`/`epoch`/`request`, like `RestTicket`.
    WatchRequest {
        account: String,
        epoch: u64,
        request: u64,
        channel: String,
    },
    /// User-initiated intent to transmit. Device selection/capture is allowed
    /// only after authenticated Native membership and routing are established.
    ShareRequest {
        account: String,
        epoch: u64,
        request: u64,
        channel: String,
    },
    BeginNativeIdentity { account: String, epoch: u64, request: u64, channel: String },
    /// Continue the browser OAuth flow explicitly after the user has
    /// authorized the separate Native identity service in their browser.
    CompleteNativeIdentity { account: String, epoch: u64, request: u64, channel: String },
    /// Human opened/copied the vetted OAuth URL. Automatically finish this
    /// one-use issuer flow after browser approval; no automatic browser/login.
    EnableNativeOAuthAutoClaim { account: String, epoch: u64, request: u64, channel: String },
    RevokeNativeIdentity { account: String, epoch: u64, request: u64, channel: String },
    /// Scoped cancellation of an in-flight Share/Watch, chooser or active media
    /// session. The request ID fences a late Stop from an earlier attempt.
    StopNativeMedia { account: String, epoch: u64, request: u64, channel: String },
    AudioStart {
        capture: bool,
        output: bool,
    },
    AudioStop,
}
pub enum Event {
    /// Emitted only by the verified MediaOwner pipeline after successful
    /// Native E2EE/receiver/decoder admission. The binary correlates it with
    /// its current request and signed stream before accepting UI pixels.
    NativeVideo {
        session: MediaSessionKey,
        video_key: MediaKey,
        frame: VerifiedVideo,
        /// Exactly one pending RGBA buffer even though the UI's event channel
        /// has capacity for many unrelated messages.
        pending: Arc<AtomicBool>,
    },
    NativeShareLive {
        account:String, epoch:u64, request:u64, channel:String,
    },
    AudioSettingsFailed(&'static str),
    MfaReady {methods:crate::password_auth::Methods,rejected:bool},
    SavedAccount(Option<crate::saved_account::SavedAccount>),
    /// In-memory transports are closed. This does not prove keyring cleanup.
    MemoryClosed,
    /// Persistent session cleanup succeeded (or no live vault obligation existed).
    LoggedOut,
    QrFingerprint(String),
    AuthScanned(User),
    AuthCleared,
    AuthFailed(remote_auth::AuthFailure),
    SessionProgress(remote_auth::AuthPhase),
    QrClosed,
    CaptchaReady,
    Gateway(GatewayEvent),
    History {
        channel: String,
        messages: Vec<Message>,
    },
    FetchTracked { ticket: RestTicket, result: Result<Vec<Message>, &'static str> },
    SendTracked { ticket: RestTicket, result: Result<Message, &'static str> },
    UploadTracked { ticket: RestTicket, result: Result<Message, &'static str> },
    ForwardTracked { ticket:RestTicket,result:Result<crate::message_actions::ForwardReceipt,&'static str> },
    InvitePreview{account:String,epoch:u64,request:u64,result:Result<crate::invite_model::Preview,crate::invite_model::PreviewError>},
    HistoryScope{account:Option<String>,epoch:u64},
    HistoryPage{account:String,epoch:u64,request:u64,channel:String,before:String,result:Result<Vec<Message>,HistoryPageFailure>},
    Message(Message),
    UploadCaption { account:String, epoch:u64, request:u64, channel:String, result:Result<Message,&'static str> },
    ChannelAdmin {account:String,epoch:u64,request:u64,operation:crate::channel_admin::Operation,result:Result<(),&'static str>},
    ChannelSetting {account:String,epoch:u64,request:u64,edit:crate::channel_settings::Edit,result:Result<(),&'static str>},
    DmOpenedTracked{ticket:DmTicket,result:Result<crate::model::Channel,&'static str>},
    PinsTracked{ticket:RestTicket,generation:u64,result:Result<crate::social::PinPage,&'static str>},
    PinChangedTracked{ticket:RestTicket,message:String,pinned:bool,generation:u64,result:Result<(),&'static str>},
    MessageActionTracked{ticket:RestTicket,result:Result<crate::message_actions::MessageActionResult,&'static str>},
    DmOpened{recipient:String,result:Result<crate::model::Channel,&'static str>},
    Pins{channel:String,generation:u64,result:Result<crate::social::PinPage,&'static str>},
    PinChanged{channel:String,message:String,pinned:bool,generation:u64,result:Result<(),&'static str>},
    MessageAction {request:u64,channel:String,result:Result<crate::message_actions::MessageActionResult,&'static str>},
    Failure(&'static str),
    VoiceFailed(voice_session::VoiceFailure),
    VoiceWaitingEndpoint,
    /// Correlated admission reply. `Ok` has no producer while membership is
    /// unverified, so viewers stay `Blocked` rather than pretending to watch.
    Watch {
        account: String,
        epoch: u64,
        request: u64,
        channel: String,
        result: Result<(), &'static str>,
    },
    Share {
        account: String,
        epoch: u64,
        request: u64,
        channel: String,
        result: Result<(), &'static str>,
    },
    NativeIdentity {
        account: String,
        epoch: u64,
        request: u64,
        channel: String,
        result: Result<NativeIdentityEvent, &'static str>,
    },
    NativeIdentityInvalidated { account: String, epoch: u64, channel: String },
    Voice {
        samples: usize,
        peak: u16,
    },
    Audio(bool),
}

/// A transiently full GUI queue cannot invalidate a verified media session.
/// Drop only that newest frame; the next frame may be enqueued after the GUI
/// catches up. A *closed* receiver is terminal because no GUI remains to
/// consume verified pixels. The one-frame pending fence stays bounded.
#[derive(Debug, PartialEq, Eq)]
enum VideoQueueOutcome { Queued, DroppedFull, ReceiverClosed }

fn enqueue_verified_ui_event(
    send: &mpsc::Sender<Event>, event: Event, pending: &AtomicBool,
) -> VideoQueueOutcome {
    match send.try_send(event) {
        Ok(()) => VideoQueueOutcome::Queued,
        Err(mpsc::error::TrySendError::Full(_)) => {
            pending.store(false, Ordering::Release);
            native_media_checkpoint(NativeMediaCheckpoint::FrameEventQueueFull);
            VideoQueueOutcome::DroppedFull
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            pending.store(false, Ordering::Release);
            VideoQueueOutcome::ReceiverClosed
        }
    }
}

/// Bounded, zero-extra-RGBA-copy handoff from the real MediaOwner to the
/// regular GUI. An old request can never fill an unbounded queue while a new
/// call starts. Unauthenticated raw UDP / H.264 cannot reach this sink.
pub fn native_video_event_sink(
    expected: MediaSessionKey,
    video_key: MediaKey,
    send: mpsc::Sender<Event>,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> MediaFrameSink {
    let pending = Arc::new(AtomicBool::new(false));
    let first_frame_reported = AtomicBool::new(false);
    Box::new(move |current, frame| {
        if current != &expected || !expected.valid() {
            return false;
        }
        match frame {
            MediaFrame::Audio(_) => true,
            MediaFrame::Video(frame) => {
                if frame.frame().key != video_key || frame.frame().validate().is_err() {
                    return false;
                }
                // A dropped superseded frame is backpressure, not a new
                // pending notification or another 8 MiB RGBA allocation.
                if pending.compare_exchange(false, true,
                    Ordering::AcqRel, Ordering::Acquire).is_err() {
                    return true;
                }
                match enqueue_verified_ui_event(&send, Event::NativeVideo {
                    session: expected.clone(), video_key, frame,
                    pending: pending.clone(),
                }, &pending) {
                    VideoQueueOutcome::DroppedFull => return true,
                    VideoQueueOutcome::ReceiverClosed => return false,
                    VideoQueueOutcome::Queued => {}
                }
                if !first_frame_reported.swap(true, Ordering::Relaxed) {
                    native_media_checkpoint(NativeMediaCheckpoint::FirstVerifiedFrameQueued);
                }
                wake();
                true
            }
        }
    })
}

#[cfg(test)]
mod native_video_ui_queue_tests {
    use super::*;

    #[test]
    fn temporary_gui_queue_pressure_drops_a_frame_but_allows_the_next_one() {
        let (tx, mut rx) = mpsc::channel(1);
        assert!(tx.try_send(Event::Failure("older GUI event")).is_ok());
        let pending = AtomicBool::new(true);
        assert_eq!(
            enqueue_verified_ui_event(&tx, Event::Failure("video frame"), &pending),
            VideoQueueOutcome::DroppedFull
        );
        assert!(!pending.load(Ordering::Acquire), "a drop releases the frame fence");
        assert!(matches!(rx.try_recv(), Ok(Event::Failure("older GUI event"))));

        pending.store(true, Ordering::Release);
        assert_eq!(
            enqueue_verified_ui_event(&tx, Event::Failure("fresh video frame"), &pending),
            VideoQueueOutcome::Queued
        );
        assert!(pending.load(Ordering::Acquire), "the accepted frame owns its fence");
        assert!(matches!(rx.try_recv(), Ok(Event::Failure("fresh video frame"))));
    }

    #[test]
    fn disconnected_gui_still_terminates_verified_video_production() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let pending = AtomicBool::new(true);
        assert_eq!(
            enqueue_verified_ui_event(&tx, Event::Failure("frame"), &pending),
            VideoQueueOutcome::ReceiverClosed
        );
        assert!(!pending.load(Ordering::Acquire));
    }
}

pub enum NativeIdentityEvent {
    /// User must explicitly open this HTTPS OAuth URL and complete consent.
    ConsentUrl(String),
    /// The issuer claim and the current DAVE membership were both validated.
    Bound,
}

/// Exactly one pending media intent per authenticated worker. A late Stop
/// cannot cancel a newer Share/Watch or a different account session.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MediaIntent {
    account: String,
    epoch: u64,
    request: u64,
    channel: String,
    mode: NativeMediaMode,
}
impl MediaIntent {
    fn matches(&self, account:&str, epoch:u64, request:u64, channel:&str)->bool {
        request != 0 && self.request == request && self.epoch == epoch
            && self.account == account && self.channel == channel
    }
}

struct NativeEnrollment {
    session: BindingSession,
    client: SignallingClient,
    identity: Arc<BoundNativeIdentity>,
    bridge: IdentityBridge,
    authority: Arc<RevocableNativeBindingAuthority>,
    relay_lease: Option<Arc<NativeRelayLease>>,
    flow: IdentityStart,
    grant: Option<Arc<NativeGrantState>>,
    auto_claim_until: Option<Instant>,
    /// Only the current request may consume a rotated mailbox. This is not
    /// an authorization to reuse an old stream, ticket, or chooser.
    prepared_attempt: Option<u64>,
    /// Fresh OAuth claim is already isolated; a grant that has served media
    /// must rotate its mailbox before it is used by another attempt.
    media_ever_started: bool,
}
/// The Worker and its active relay tasks share one issuer-signed grant. The
/// secret signing identity stays in the Worker/lease; observers see only a
/// monotonically increasing renewal generation.
struct NativeGrantState {
    current: std::sync::RwLock<AuthorityAttestation>,
    generation: tokio::sync::watch::Sender<u64>,
    /// Serializes resume with Stop→Share prepare, including HTTP round trips.
    renewal: tokio::sync::Mutex<()>,
}
impl NativeGrantState {
    fn new(grant: AuthorityAttestation) -> Arc<Self> {
        Arc::new(Self {
            current: std::sync::RwLock::new(grant),
            generation: tokio::sync::watch::channel(0).0,
            renewal: tokio::sync::Mutex::new(()),
        })
    }
    fn snapshot(&self) -> Option<AuthorityAttestation> {
        Some(self.current.read().ok()?.clone())
    }
    fn replace(&self, grant: AuthorityAttestation) -> Result<(), SignallingError> {
        let mut current = self.current.write().map_err(|_| SignallingError::InvalidClaim)?;
        if current.nonce == grant.nonce || current.user_id != grant.user_id
            || current.peer != grant.peer || current.signing_public_key != grant.signing_public_key
            || current.room != grant.room || current.audience != grant.audience
            || grant.issued_ms < current.issued_ms
        { return Err(SignallingError::InvalidClaim); }
        *current = grant;
        self.generation.send_modify(|version| *version = version.saturating_add(1));
        Ok(())
    }
}
impl Drop for NativeEnrollment {
    fn drop(&mut self) {
        // Covers cancellation and early-return paths in addition to the
        // explicit Stop/leave/logout teardown; media may hold an Arc clone.
        self.authority.revoke();
    }
}

/// Owned, cancellable Native control transport. Unlike a method borrowing
/// &mut Session over HTTP, this can run in a Tokio task while the Worker still
/// processes Stop/leave/reconnect and revokes `authority` synchronously.
/// It contains no Discord Gateway token; only Native PoP and a scoped claim.
pub(crate) struct NativeRelayLease {
    client: SignallingClient,
    identity: Arc<BoundNativeIdentity>,
    grant: Arc<NativeGrantState>,
    scope: BindingSession,
    authority: Arc<RevocableNativeBindingAuthority>,
    membership: tokio::sync::watch::Receiver<Option<voice_session::VoiceMembershipFacts>>,
    poll_serial: tokio::sync::Mutex<()>,
    /// Scoped to a single Share/Watch request, never to the OAuth identity.
    /// Stop revokes this lease immediately without revoking a valid grant.
    retired: tokio::sync::watch::Sender<bool>,
}

/// One previously authorized stream-specific terminal control. It carries
/// neither a live authority handle nor access to arbitrary Native payloads.
/// It is intentionally valid for one very short best-effort send even when
/// local Stop has already revoked the ordinary signalling lease. The issuer
/// can still refuse it if remote revocation completed first.
pub(crate) struct NativeTerminalStop {
    client: SignallingClient,
    identity: Arc<BoundNativeIdentity>,
    grant: AuthorityAttestation,
    recipient: Option<[u8; 32]>,
    wire: Vec<u8>,
    prepared_at: Instant,
    used: AtomicBool,
}

/// A separate one-shot, issuer-routed viewer leave. Never broadcast and
/// never confers permission to stop the publisher's other viewers.
pub(crate) struct NativeTerminalWatchLeave(NativeTerminalStop);

impl NativeTerminalWatchLeave {
    pub(crate) async fn send_once(&self) -> Result<(), SignallingError> {
        self.0.send_once().await
    }
}

impl NativeTerminalStop {
    pub(crate) async fn send_once(&self) -> Result<(), SignallingError> {
        // Consume first: an expired, failed or cancelled HTTP attempt cannot
        // be replayed as a fresh control, even by another task holding Arc.
        if self.used.swap(true, Ordering::AcqRel) {
            return Err(SignallingError::Denied);
        }
        if self.prepared_at.elapsed() > Duration::from_secs(1)
            || crate::signalling_client::now_ms()? >= self.grant.expires_ms
        {
            return Err(SignallingError::Expired);
        }
        tokio::time::timeout(
            Duration::from_millis(350),
            self.client.send(&self.identity, &self.grant, self.recipient, &self.wire),
        ).await.unwrap_or(Err(SignallingError::Network))
    }
}

impl NativeRelayLease {
    /// Signal an issuer-confirmed grant rotation to the media actor. A version
    /// change means that the old issuer mailbox was revoked, so the actor
    /// must negotiate fresh stream controls and peer proofs.
    pub(crate) fn subscribe_renewals(&self) -> tokio::sync::watch::Receiver<u64> {
        self.grant.generation.subscribe()
    }

    pub(crate) fn renewal_generation(&self) -> u64 {
        *self.grant.generation.borrow()
    }

    fn current_grant(&self) -> Result<AuthorityAttestation, SignallingError> {
        self.grant.snapshot().ok_or(SignallingError::InvalidClaim)
    }

    /// An active Share/Watch renews the existing, provider-checked OAuth
    /// authority before the short-lived grant expires. Every request uses a
    /// fresh Native possession proof. The issuer revokes the old mailbox, so
    /// listeners must explicitly renegotiate stream-specific capabilities.
    async fn renew_while_active(self: Arc<Self>) {
        let mut retry = 0u32;
        let mut ambiguous = false;
        let mut retired = self.retired.subscribe();
        let mut revoked = self.authority.subscribe_revocation();
        loop {
            if *retired.borrow() || *revoked.borrow()
                || !self.authority.still_current(&self.scope)
                || !self.voice_facts_current(self.membership.borrow().as_ref()) {
                return;
            }
            let Ok(grant) = self.current_grant() else { return };
            let Ok(now) = crate::signalling_client::now_ms() else { return };
            let delay = if retry == 0 {
                Duration::from_millis(grant.expires_ms.saturating_sub(now)
                    .saturating_sub(NATIVE_GRANT_PREP_WINDOW_MS))
            } else {
                Duration::from_secs(1u64 << retry.min(3))
            };
            tokio::select! {
                biased;
                _ = retired.changed() => return,
                _ = revoked.changed() => return,
                _ = self.wait_for_voice_loss() => return,
                _ = tokio::time::sleep(delay) => {},
            }
            // Single-flight with a new Share/Watch attempt. Never hold the
            // synchronous bridge/grant lock across provider HTTP.
            let _serial = self.grant.renewal.lock().await;
            if !self.authority.still_current(&self.scope)
                || !self.voice_facts_current(self.membership.borrow().as_ref()) { return; }
            let Ok(previous) = self.current_grant() else { return };
            let Ok(now) = crate::signalling_client::now_ms() else { return };
            if !native_grant_needs_resume(previous.expires_ms, now) {
                retry = 0;
                ambiguous = false;
                continue;
            }
            let resumed = tokio::time::timeout(Duration::from_secs(8),
                self.client.resume(&self.identity, &previous, self.scope.account_id))
                .await.unwrap_or(Err(SignallingError::Network));
            // Stop retires only this media lease. Completing the renewal may
            // still preserve the owner's OAuth for a subsequent Share/Watch.
            // Logout/voice/DAVE loss revokes the owner itself and forbids it.
            if !self.authority.still_current(&self.scope)
                || !self.voice_facts_current(self.membership.borrow().as_ref()) {
                if let Ok(fresh) = resumed {
                    let _ = self.client.revoke(&self.identity, &fresh).await;
                }
                return;
            }
            match resumed {
                Ok(fresh) => {
                    let Some(mut bridge) = self.authority.snapshot_bridge() else { return };
                    let facts = self.membership.borrow().clone();
                    let valid = facts.as_ref().is_some_and(|facts| {
                        use discord_native_media::discovery::AuthenticatedVoiceMembership;
                        fresh.issued_ms >= previous.issued_ms
                            && {
                                bridge.revoke_user(previous.user_id);
                                bridge.observe(fresh.clone(), now).is_ok()
                            }
                            && {
                                bridge.sync_membership(Some(facts));
                                bridge.membership(facts.clone(), now).confirms(
                                    self.scope.room, self.scope.account_id,
                                    self.identity.binding().peer)
                            }
                    });
                    if !valid {
                        self.authority.revoke();
                        let _ = self.client.revoke(&self.identity, &fresh).await;
                        native_media_renewal_diagnostic("invalid_issuer_grant");
                        return;
                    }
                    if !self.authority.install_grant_bridge(&bridge,
                        || self.grant.replace(fresh).is_ok()) {
                        self.authority.revoke();
                        native_media_renewal_diagnostic("grant_rotation_rejected");
                        return;
                    }
                    native_media_renewal_diagnostic("grant_renewed");
                    retry = 0;
                    ambiguous = false;
                }
                Err(SignallingError::ProviderRevoked | SignallingError::WrongOAuthAccount
                    | SignallingError::InvalidClaim) => {
                    native_media_renewal_diagnostic("provider_or_claim_revoked");
                    self.authority.revoke();
                    return;
                }
                Err(SignallingError::Denied | SignallingError::OAuthContextEnded)
                    if !ambiguous => {
                    // A definitive loss of this issuer-side OAuth context is
                    // terminal for media. Never refresh a different scope.
                    native_media_renewal_diagnostic("issuer_context_ended");
                    self.authority.revoke();
                    return;
                }
                Err(_) => {
                    // 409, timeout, 429, HTTP errors and an ambiguous 401
                    // after lost response do not prove revoked consent.
                    ambiguous = true;
                    retry += 1;
                    native_media_renewal_diagnostic("refresh_retry");
                    if retry >= 4 {
                        native_media_renewal_diagnostic("refresh_retry_exhausted");
                        return;
                    }
                }
            }
            if *retired.borrow() { return; }
        }
    }
    fn voice_facts_current(&self, facts: Option<&voice_session::VoiceMembershipFacts>) -> bool {
        facts.is_some_and(|facts| {
            facts.alive()
                && facts.self_id == self.scope.account_id
                && facts.guild_id == self.scope.room.guild
                && facts.channel_id == self.scope.room.channel
                && facts.revision == self.scope.dave_revision
        })
    }

    async fn wait_for_voice_loss(&self) {
        let mut receiver = self.membership.clone();
        loop {
            // An already-closed owner or DAVE revision must also wake a lease
            // whose task was scheduled only after the owner changed.
            if receiver.has_changed().is_err()
                || !self.voice_facts_current(receiver.borrow().as_ref())
            {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }

    fn valid(&self) -> bool {
        if *self.retired.borrow() { return false; }
        let Ok(now) = crate::signalling_client::now_ms() else { return false };
        self.voice_facts_current(self.membership.borrow().as_ref())
            && self.authority.confirms_grant_snapshot(
                &self.scope, now, || self.grant.snapshot(), self.identity.binding())
    }

    fn retire(&self) {
        self.retired.send_replace(true);
    }

    pub(crate) fn authority(&self) -> Arc<RevocableNativeBindingAuthority> {
        self.authority.clone()
    }

    /// Prepare a single signed StreamStop while DAVE/issuer/local account are
    /// still current. Later Stop can retire media synchronously; only this
    /// exact, already signed notice may outlive local revocation. Never prepare
    /// one from an unverified GUI stream ID or after an epoch change.
    pub(crate) fn prepare_terminal_stop(
        &self, verified: &discord_native_media::discovery::VerifiedAnnouncement,
    ) -> Result<NativeTerminalStop, SignallingError> {
        use discord_native_media::{
            discovery::StreamStop,
            signalling_wire::RoomSignallingMessage,
        };
        if !self.valid() { return Err(SignallingError::Denied); }
        let now = crate::signalling_client::now_ms()?;
        let grant = self.current_grant()?;
        if verified.room() != self.scope.room
            || verified.streamer_user() != grant.user_id
            || verified.host() != self.identity.binding()
            || verified.issued() > now || now >= verified.expires()
        {
            return Err(SignallingError::Denied);
        }
        let stop = StreamStop::issue(self.identity.media(), verified, now)
            .map_err(|_| SignallingError::InvalidClaim)?;
        let wire = RoomSignallingMessage::StreamStop(stop)
            .to_wire().map_err(|_| SignallingError::InvalidClaim)?;
        if !self.valid() { return Err(SignallingError::Expired); }
        Ok(NativeTerminalStop {
            client: self.client.clone(), identity: self.identity.clone(),
            grant, recipient: None, wire, prepared_at: Instant::now(),
            used: AtomicBool::new(false),
        })
    }

    /// Prepare WatchLeave while the viewer still holds the current Native
    /// owner and DAVE capability. May be sent once after local cancellation,
    /// but cannot be newly prepared from a revoked lease. The signed payload
    /// is pinned to a verified remote host and a precise stream digest.
    pub(crate) fn prepare_terminal_watch_leave(
        &self, verified: &discord_native_media::discovery::VerifiedAnnouncement,
    ) -> Result<NativeTerminalWatchLeave, SignallingError> {
        use discord_native_media::{
            discovery::WatchLeave,
            signalling_wire::RoomSignallingMessage,
        };
        if !self.valid() { return Err(SignallingError::Denied); }
        let now = crate::signalling_client::now_ms()?;
        let grant = self.current_grant()?;
        if verified.room() != self.scope.room
            || verified.streamer_user() == grant.user_id
            || verified.host() == self.identity.binding()
            || verified.issued() > now || now >= verified.expires()
        { return Err(SignallingError::Denied); }
        let leave = WatchLeave::issue(self.identity.media(), verified, grant.user_id, now)
            .map_err(|_| SignallingError::InvalidClaim)?;
        let wire = RoomSignallingMessage::WatchLeave(leave)
            .to_wire().map_err(|_| SignallingError::InvalidClaim)?;
        if !self.valid() { return Err(SignallingError::Expired); }
        Ok(NativeTerminalWatchLeave(NativeTerminalStop {
            client: self.client.clone(), identity: self.identity.clone(),
            grant, recipient: Some(verified.host().peer),
            wire, prepared_at: Instant::now(), used: AtomicBool::new(false),
        }))
    }

    /// Sign media controls with exactly the same Native Ed25519 identity
    /// proven by the issuer, without handing an unrestricted private-key
    /// handle to a background actor or to the UI. The closure is synchronous
    /// and cannot hold its borrowed signing key across an HTTP await.
    pub(crate) fn with_media_identity<R>(&self,
        operation: impl FnOnce(
            &discord_native_media::crypto::NativeIdentity,
            BindingSession,
            discord_native_media::crypto::PeerBinding,
        ) -> R,
    ) -> Result<R, SignallingError> {
        if !self.valid() { return Err(SignallingError::Denied); }
        let result = operation(self.identity.media(), self.scope, self.identity.binding());
        if !self.valid() { return Err(SignallingError::Expired); }
        Ok(result)
    }

    pub(crate) async fn send(&self, recipient: Option<[u8; 32]>,
        wire: &[u8]) -> Result<(), SignallingError> {
        if !self.valid() { return Err(SignallingError::Denied); }
        let grant = self.current_grant()?;
        let mut revoked = self.authority.subscribe_revocation();
        let mut retired = self.retired.subscribe();
        // Stop may win between valid() and subscribe(). Check the initial
        // observed value as well as changed(), otherwise a retired lease
        // could start HTTP with the terminal value already marked seen.
        if *revoked.borrow() || *retired.borrow() { return Err(SignallingError::Expired); }
        let sent = tokio::select! {
            biased;
            _ = retired.changed() => return Err(SignallingError::Expired),
            _ = revoked.changed() => return Err(SignallingError::Expired),
            _ = self.wait_for_voice_loss() => return Err(SignallingError::Expired),
            sent = self.client.send(&self.identity, &grant, recipient, wire) => sent,
        };
        if !self.valid() { return Err(SignallingError::Expired); }
        sent
    }

    pub(crate) async fn poll(&self) -> Result<Vec<VerifiedRelayDelivery>, SignallingError> {
        let _serialized = self.poll_serial.lock().await;
        for _ in 0..3 {
            if !self.valid() { return Err(SignallingError::Denied); }
            let grant = self.current_grant()?;
            let mut renewed = self.subscribe_renewals();
            let mut revoked = self.authority.subscribe_revocation();
            let mut retired = self.retired.subscribe();
            if *revoked.borrow() || *retired.borrow() { return Err(SignallingError::Expired); }
            let mut bridge = self.authority.snapshot_bridge().ok_or(SignallingError::Denied)?;
            let result = tokio::select! {
                biased;
                _ = retired.changed() => return Err(SignallingError::Expired),
                _ = revoked.changed() => return Err(SignallingError::Expired),
                _ = self.wait_for_voice_loss() => return Err(SignallingError::Expired),
                _ = renewed.changed() => continue,
                result = self.client.poll_verified(
                    &self.identity, &grant, &mut bridge,
                    || self.membership.has_changed().ok()
                        .and_then(|_| self.membership.borrow().clone()),
                ) => result,
            };
            // Old issuer HTTP 401/403 after a valid rotation is expected.
            // Re-poll with the new grant, but never deliver stale bytes.
            if !self.valid() { return Err(SignallingError::Expired); }
            if self.current_grant()?.nonce != grant.nonce { continue; }
            if matches!(&result, Err(SignallingError::Denied | SignallingError::Expired))
                && self.grant.renewal.try_lock().is_err() {
                // The issuer can revoke its old mailbox before the resume
                // HTTP response reaches this client. If the renewal task
                // already owns the single-flight guard, wait for its result
                // before classifying a 403 as terminal media denial.
                // Revocation, Stop and voice loss still preempt immediately.
                let updated = tokio::select! {
                    biased;
                    _ = retired.changed() => return Err(SignallingError::Expired),
                    _ = revoked.changed() => return Err(SignallingError::Expired),
                    _ = self.wait_for_voice_loss() => return Err(SignallingError::Expired),
                    event = tokio::time::timeout(Duration::from_secs(8), renewed.changed()) => event.is_ok(),
                };
                if updated && self.current_grant()?.nonce != grant.nonce {
                    continue;
                }
            }
            if result.is_ok() {
                if !self.authority.update_bridge_if(&bridge,
                    ||self.current_grant().is_ok_and(|current|current.nonce==grant.nonce)) {
                    // Renewal committed between final HTTP nonce check and
                    // bridge installation. Never admit deliveries from old
                    // membership/issuer generation.
                    continue;
                }
            }
            return result;
        }
        Err(SignallingError::RateLimited)
    }
}
pub const NATIVE_OAUTH_NOT_COMPLETE_MESSAGE: &str =
    "O servidor ainda não confirmou este OAuth. Veja se o navegador exibiu 'Identity confirmed'; se não, reinicie a autorização Native. Se confirmou, tente verificar novamente.";

fn native_identity_message(error: SignallingError) -> &'static str {
    match error {
        SignallingError::Config => "Configure o servidor Native e sua chave pública de identidade para transmitir.",
        SignallingError::Network | SignallingError::Http =>
            "O serviço de identidade Native não respondeu. Confira a conexão e tente novamente.",
        SignallingError::Denied =>
            "A autoridade Native recusou esta operação. Verifique se a conta e a sessão de voz autenticada ainda correspondem.",
        SignallingError::ProviderRevoked =>
            "O provedor revogou a autorização OAuth Native. Inicie Compartilhar ou Assistir para autorizar novamente.",
        SignallingError::OAuthContextEnded =>
            "O contexto OAuth Native foi encerrado no serviço. Inicie uma nova autorização para esta sala.",
        SignallingError::VoiceMembershipMissing =>
            "A sessão de voz autenticada e as chaves DAVE desta conta não estão prontas. Reconecte a voz antes de tentar a transmissão.",
        SignallingError::PeerMembershipMissing =>
            "O outro participante não tem presença DAVE e vínculo Native confirmados nesta sala. Verifique entrada no canal e autorização individual.",
        SignallingError::OAuthNotComplete => NATIVE_OAUTH_NOT_COMPLETE_MESSAGE,
        SignallingError::WrongOAuthAccount =>
            "Você autorizou outra conta no navegador. Abra o link OAuth no perfil da mesma conta conectada ao Discord Native.",
        SignallingError::Expired =>
            "A sessão de voz mudou durante a autorização. Solicite uma nova confirmação.",
        SignallingError::Decode | SignallingError::InvalidClaim =>
            "A identidade Native recebida não pôde ser autenticada.",
        SignallingError::Oversized =>
            "O serviço Native excedeu o tamanho de resposta permitido.",
        SignallingError::RateLimited =>
            "O serviço Native atingiu o limite de requisições. Tente novamente mais tarde.",
    }
}

// A new Share/Watch needs time for discovery, ticket and ScreenCast consent.
// Refresh only near expiry; this is preparation headroom, not extended TTL
// or an authority to renew already-issued stream-specific capabilities.
const NATIVE_GRANT_PREP_WINDOW_MS: u64 = 30_000;
fn native_grant_needs_resume(expires_ms:u64, now_ms:u64)->bool {
    expires_ms.saturating_sub(now_ms) <= NATIVE_GRANT_PREP_WINDOW_MS
}

fn native_media_renewal_diagnostic(status: &'static str) {
    if std::env::var("DISCORD_NATIVE_MEDIA_DIAGNOSTICS").ok().as_deref() == Some("1") {
        eprintln!("discord-native: native_authority={status}");
    }
}

/// Correlates a REST attempt across account switches, reconnects and retries.
/// Never expose message contents or credentials in this identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestTicket {
    pub account: String,
    pub epoch: u64,
    pub request: u64,
    pub channel: String,
}

impl RestTicket {
    pub fn matches(&self, account: &str, epoch: u64, request: u64, channel: &str) -> bool {
        self.request != 0 && self.epoch != 0 && !self.channel.is_empty()
            && self.account == account && self.epoch == epoch
            && self.request == request && self.channel == channel
    }
}

/// A new DM has no channel ID yet; correlate its intended recipient explicitly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmTicket {
    pub account:String,pub epoch:u64,pub request:u64,pub recipient:String,
}
impl DmTicket {
    pub fn matches_scope(&self,account:&str,epoch:u64)->bool {
        self.request!=0&&self.epoch!=0&&!self.recipient.is_empty()
            &&self.account==account&&self.epoch==epoch
    }
}
fn tracked_ticket(command:&Command)->Option<&RestTicket>{
    match command{
        Command::FetchTracked{ticket}|Command::SendTracked{ticket,..}|Command::UploadTracked{ticket,..}|Command::ForwardTracked{ticket,..}|Command::ForwardTrackedReviewed{ticket,..}
        |Command::FetchPinsTracked{ticket,..}|Command::SetPinTracked{ticket,..}
        |Command::MessageActionTracked{ticket,..}=>Some(ticket),_=>None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryPageFailure{SessionChanged,Forbidden,NotFound,RateLimited,Network,Malformed}
fn history_failure(err:crate::rest::RestError)->HistoryPageFailure{
    match err{
        crate::rest::RestError::Status(401|403)=>HistoryPageFailure::Forbidden,
        crate::rest::RestError::Status(404)=>HistoryPageFailure::NotFound,
        crate::rest::RestError::Status(429)|crate::rest::RestError::RateLimited{..}=>HistoryPageFailure::RateLimited,
        crate::rest::RestError::InvalidResponse|crate::rest::RestError::InvalidInput|crate::rest::RestError::BodyTooLarge=>HistoryPageFailure::Malformed,
        _=>HistoryPageFailure::Network,
    }
}
// Function pointers allow private tests to exercise storage failures without an OS keyring.
#[derive(Clone, Copy)]
struct Vault {
    save: fn(&NetworkPolicy, &AuthSession) -> Result<(), VaultError>,
    restore: fn(&NetworkPolicy) -> Result<Option<AuthSession>, VaultError>,
    clear: fn(&NetworkPolicy) -> Result<(), VaultError>,
    remember:fn(&NetworkPolicy,&User)->Result<crate::saved_account::SavedAccount,crate::saved_account::DisplayError>,
    avatar:fn(&NetworkPolicy,&crate::saved_account::SavedAccount)->Result<(),crate::saved_account::DisplayError>,
    clear_display:fn(&NetworkPolicy)->Result<(),crate::saved_account::DisplayError>,
}
impl Default for Vault {
    fn default() -> Self {
        Self {
            save: session_vault::save,
            restore: session_vault::restore,
            clear: session_vault::clear,
            remember:crate::saved_account::remember_ready,
            avatar:crate::saved_account::remember_avatar,
            clear_display:crate::saved_account::clear,
        }
    }
}
const VOICE_CONTEXT_WAIT: Duration = Duration::from_secs(10);

type Connected = (RestClient, GatewayHandle, AuthSession);
type Connection = tokio::task::JoinHandle<Result<Connected, remote_auth::AuthFailure>>;

// These credentials are paired only after an explicit VoiceJoin on the current Gateway.
// No Debug/Clone: the Voice Gateway token is moved once to its audio owner.
struct PendingVoice {
    guild: String,
    channel: String,
    user: String,
    request: AudioStart,
    generation: u64,
    credentials: Arc<Mutex<VoiceCredentials>>,
    deadline: tokio::time::Instant,
}
#[derive(Default)]
struct VoiceCredentials {
    session_id: Option<Zeroizing<String>>,
    server: Option<(Zeroizing<String>, String)>,
}
impl PendingVoice {
    fn wipe(&self) {
        if let Ok(mut credentials) = self.credentials.lock() {
            *credentials = VoiceCredentials::default();
        }
    }
    fn expired(&self) -> bool {
        let expired = tokio::time::Instant::now() >= self.deadline;
        if expired {
            self.wipe();
        }
        expired
    }
    fn observe_state(&mut self, state: &crate::model::VoiceState, generation: u64) {
        if !self.expired()
            && self.generation == generation
            && state.user_id == self.user
            && state.guild_id.as_deref() == Some(&self.guild)
            && state.channel_id.as_deref() == Some(&self.channel)
            && !state.session_id.is_empty()
            && state.session_id.len() <= 256
            && !state.session_id.chars().any(char::is_control)
            && let Ok(mut credentials) = self.credentials.lock()
        {
            credentials.session_id = Some(Zeroizing::new(state.session_id.clone()));
        }
    }
    fn expects_server(&self, guild: &str, generation: u64) -> bool {
        !self.expired() && self.generation == generation && self.guild == guild
    }
    fn observe_server(
        &mut self,
        guild: &str,
        generation: u64,
        token: Zeroizing<String>,
        endpoint: String,
    ) {
        if self.expects_server(guild, generation)
            && let Ok(mut credentials) = self.credentials.lock()
        {
            credentials.server = Some((token, endpoint));
        }
    }
    fn take_context(&mut self, generation: u64) -> Option<VoiceContext> {
        if self.expired() || self.generation != generation {
            return None;
        }
        let user = self.user.parse::<u64>().ok().filter(|id| *id != 0)?;
        let mut credentials = self.credentials.lock().ok()?;
        // Check both before consuming either: server-first and state-first share
        // one attempt. A server dispatch cannot prove channel membership.
        if credentials.session_id.is_none() || credentials.server.is_none() {
            return None;
        }
        let session_id = credentials.session_id.take()?;
        let (token, endpoint) = credentials.server.take()?;
        Some(VoiceContext {
            guild_id: self.guild.clone(),
            channel_id: self.channel.clone(),
            user_id: self.user.clone(),
            session_id: session_id.to_string(),
            token,
            endpoint,
            recognized_members: vec![user],
        })
    }
}
impl Drop for PendingVoice {
    fn drop(&mut self) {
        self.wipe();
    }
}

// Unit fixtures consume matched contexts without granting live access or opening
// CPAL. This hook is absent from the production Worker API and binary.
#[cfg(test)]
type MatchedVoiceObserver = Box<dyn FnMut(VoiceContext, AudioStart) + Send>;

struct Session {
    rest: Option<RestClient>,
    gateway: Option<GatewayHandle>,
    auth: Option<RemoteAuthHandle>,
    connecting: Option<Connection>,
    login_progress: Option<mpsc::Receiver<remote_auth::AuthPhase>>,
    policy: Option<NetworkPolicy>,
    // Retain the cleanup obligation across cancellation, network failure and local login.
    vault_policy: Option<NetworkPolicy>,
    persist: bool,
    // A connected socket is not authenticated READY. Keep this secret only until
    // that Gateway dispatch; cancellation/failure drops it without a vault write.
    pending_persist: Option<AuthSession>,
    ready_failure: Option<&'static str>,
    remember_on_ready:bool,
    saved_account:Option<crate::saved_account::SavedAccount>,
    saved_update:bool,
    vault: Vault,
    audio: NativeAudio,
    audio_control:Arc<crate::audio_control::Control>,
    voice_stop: Option<tokio::sync::watch::Sender<bool>>,
    voice_thread: Option<JoinHandle<()>>,
    user_id: Option<String>,
    history_epoch:u64,
    history_ready:bool,
    pending_voice: Option<PendingVoice>,
    voice_guild: Option<String>,
    voice_channel:Option<String>,
    voice_generation: u64,
    voice_done: Option<tokio::sync::oneshot::Receiver<(u64, Result<(), voice_session::VoiceFailure>)>>,
    voice_expiry: Option<tokio::task::JoinHandle<()>>,
    voice_activity: Option<tokio::sync::watch::Sender<crate::voice_activity::SpeechActivity>>,
    /// Snapshots are produced solely by this instance's authenticated DAVE
    /// voice owner. They are retired on leave and cannot themselves authorize
    /// a Native signing key.
    voice_membership: Option<tokio::sync::watch::Receiver<Option<voice_session::VoiceMembershipFacts>>>,
    native_identity: Option<NativeEnrollment>,
    media_intent: Option<MediaIntent>,
    media_actor: Option<NativeMediaActor>,
    #[cfg(test)]
    matched_voice_observer: Option<MatchedVoiceObserver>,
    #[cfg(test)]
    rest_panic_next:bool,
}
impl Session {
    fn new(vault: Vault) -> Self {
        Self {
            rest: None,
            gateway: None,
            auth: None,
            connecting: None,
            login_progress: None,
            policy: None,
            vault_policy: None,
            persist: false,
            pending_persist: None,
            ready_failure: None,
            remember_on_ready:false,saved_account:None,saved_update:false,
            vault,
            audio: NativeAudio::default(),
            audio_control:Arc::new(Default::default()),
            voice_stop: None,
            voice_thread: None,
            user_id: None,
            history_epoch:1,history_ready:false,
            pending_voice: None,
            voice_guild: None,voice_channel:None,
            voice_generation: 0,
            voice_done: None,
            voice_expiry: None,
            voice_activity: None,
            voice_membership: None,
            native_identity: None,
            media_intent: None,
            media_actor: None,
            #[cfg(test)]
            matched_voice_observer: None,
            #[cfg(test)]
            rest_panic_next:false,
        }
    }
    fn pairs_manual_voice(&self) -> bool {
        if self.policy.as_ref().is_some_and(NetworkPolicy::is_live) {
            return true;
        }
        #[cfg(test)]
        if matches!(self.policy, Some(NetworkPolicy::Loopback(_)))
            && self.matched_voice_observer.is_some()
        {
            return true;
        }
        false
    }
    async fn cancel_auth(&mut self) {
        self.login_progress = None;
        let _ = self.leave_voice().await;
        self.pending_persist = None;
        self.ready_failure = None;
        self.remember_on_ready=false;self.saved_update=false;
        if let Some(auth) = self.auth.take() {
            auth.cancel();
            drop(auth);
            // Let the cancelled Remote Auth owner release its in-memory secrets.
            tokio::task::yield_now().await;
        }
        if let Some(task) = self.connecting.take() {
            task.abort();
            // Also drop a completed task result, including any connected handle.
            let _ = task.await;
        }
        self.persist = false;
    }
    fn arm_voice_context(
        &mut self,
        pending: PendingVoice,
        voice_status: tokio::sync::watch::Sender<voice::AudioSessionPhase>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) {
        if let Some(expiry) = self.voice_expiry.take() {
            expiry.abort();
        }
        let deadline = pending.deadline;
        let credentials = pending.credentials.clone();
        self.pending_voice = Some(pending);
        // This timer opens no CPAL or DAVE. It wakes the UI even if
        // the worker is awaiting separate HTTP I/O at the 10-second cutoff.
        // Shared storage lets this watchdog wipe secrets at the deadline too.
        self.voice_expiry = Some(tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Ok(mut credentials) = credentials.lock() {
                *credentials = VoiceCredentials::default();
            }
            voice_status.send_replace(voice::AudioSessionPhase::Failed);
            wake();
        }));
    }
    fn stop_voice(&mut self) {
        self.media_intent = None;
        self.stop_native_identity_for_epoch_change();
        self.voice_generation = self.voice_generation.wrapping_add(1);
        self.voice_membership = None;
        self.pending_voice = None;
        self.voice_guild = None;self.voice_channel=None;
        self.voice_done = None;
        if let Some(expiry) = self.voice_expiry.take() {
            expiry.abort();
        }
        if let Some(stop) = self.voice_stop.take() {
            let _ = stop.send(true);
        }
        if let Some(thread) = self.voice_thread.take() {
            let _ = thread.join();
        }
        if let Some(activity) = &self.voice_activity { activity.send_replace(Default::default()); }
    }
    fn authenticated_voice_membership(&self) -> Option<voice_session::VoiceMembershipFacts> {
        let receiver = self.voice_membership.as_ref()?;
        // A dropped authenticated voice owner leaves a last cached watch
        // snapshot. That stale value must never authorize new media while
        // the Worker is waiting to observe the terminal changed() error.
        receiver.has_changed().ok()?;
        let facts = receiver.borrow().clone()?;
        let guild=self.voice_guild.as_deref()?.parse::<u64>().ok()?;
        let channel=self.voice_channel.as_deref()?.parse::<u64>().ok()?;
        let user=self.user_id.as_deref()?.parse::<u64>().ok()?;
        (facts.self_id == user && facts.session_confirms(guild, channel, user)).then_some(facts)
    }
    fn register_media_intent(&mut self, account:&str, epoch:u64, request:u64, channel:&str) {
        self.register_media_intent_mode(account,epoch,request,channel,NativeMediaMode::Watch);
    }
    fn register_media_intent_mode(&mut self, account:&str, epoch:u64,
        request:u64, channel:&str, mode:NativeMediaMode) {
        if request != 0 && epoch != 0 && self.history_ready
            && self.history_epoch == epoch
            && self.user_id.as_deref() == Some(account)
            && self.voice_channel.as_deref() == Some(channel)
            && channel.parse::<u64>().is_ok_and(|id|id!=0) {
            if self.media_intent.as_ref().is_some_and(|existing|
                !existing.matches(account,epoch,request,channel)
                    || existing.mode != mode) {
                // Always retire the previous stream, chooser, ticket and
                // request-specific relay. Reuse only the OAuth enrollment
                // when this *same* voice/identity authority remains valid.
                self.stop_native_media();
            }
            self.media_intent=Some(MediaIntent {
                account:account.to_owned(), epoch, request, channel:channel.to_owned(),
                mode,
            });
        }
    }
    fn has_media_intent(&self, account:&str, epoch:u64, channel:&str)->bool {
        self.media_intent.as_ref().is_some_and(|intent|
            intent.account == account && intent.epoch == epoch && intent.channel == channel)
    }
    fn has_exact_media_intent(&self, account:&str, epoch:u64, request:u64, channel:&str)->bool {
        self.media_intent.as_ref().is_some_and(|intent|
            intent.matches(account,epoch,request,channel))
    }
    fn cancel_media_intent(&mut self, account:&str, epoch:u64, request:u64, channel:&str)->bool {
        if !self.media_intent.as_ref().is_some_and(|intent|
            intent.matches(account,epoch,request,channel)) {
            return false;
        }
        self.media_intent=None;
        self.stop_native_media();
        true
    }
    fn start_media_actor(&mut self,send:&mpsc::Sender<Event>,
        wake:&Arc<dyn Fn()+Send+Sync>) -> Result<(), &'static str> {
        let intent=self.media_intent.as_ref()
            .cloned().ok_or("A solicitação de mídia expirou.")?;
        if self.media_actor.is_some()
            && self.native_identity.as_ref().is_some_and(|owner|
                owner.prepared_attempt == Some(intent.request)
                    && owner.relay_lease.as_ref().is_some_and(|lease|lease.valid())) {
            // An identical Begin/Complete response is idempotent, not a
            // second stream using an already-populated mailbox.
            return Ok(());
        }
        let lease=self.native_relay_lease(&intent.account,intent.epoch,&intent.channel)
            .ok_or("A identidade Native não está mais vinculada à sessão de voz.")?;
        if let Some(mut previous)=self.media_actor.take() { previous.stop(); }
        self.media_actor=Some(NativeMediaActor::launch(
            native_media_actor::Request {
                account:intent.account,epoch:intent.epoch,request:intent.request,
                channel:intent.channel,mode:intent.mode,
            },lease.clone(),send.clone(),wake.clone(),
        ).map_err(|_|"Não foi possível iniciar o responsável pela transmissão Native.")?);
        if let Some(owner)=self.native_identity.as_mut() {
            owner.media_ever_started=true;
            owner.prepared_attempt=Some(intent.request);
        }
        tokio::spawn(lease.renew_while_active());
        native_media_checkpoint(NativeMediaCheckpoint::ActorStarted);
        Ok(())
    }
    fn native_self_verified(&self) -> bool {
        let Some(facts) = self.authenticated_voice_membership() else { return false };
        let Some(enrollment) = self.native_identity.as_ref() else { return false };
        let Some(grant) = enrollment.grant.as_ref() else { return false };
        enrollment.session.account_epoch == self.history_epoch
            && enrollment.session.voice_generation == self.voice_generation
            && enrollment.session.dave_revision == facts.revision
            && enrollment.authority.confirms_grant_snapshot(
                &enrollment.session, crate::signalling_client::now_ms().unwrap_or(0),
                || grant.snapshot(), enrollment.identity.binding())
    }
    fn stop_native_identity(&mut self) {
        self.retire_media_owner();
        self.retire_native_identity();
    }
    /// Media Stop must never revoke still-authorized OAuth. The next request
    /// must negotiate a fresh announcement/ticket/chooser with a new lease.
    /// A pending *ungranted* browser flow is request-specific and is dropped.
    fn stop_native_media(&mut self) {
        self.retire_media_owner();
        self.reconcile_native_membership();
        if self.native_identity.as_ref().is_some_and(|owner| owner.grant.is_none()) {
            self.retire_native_identity();
        }
    }
    fn retire_media_owner(&mut self) {
        // Actor::stop prepares its one-shot terminal notice while the old
        // lease is still current. Afterwards the lease cannot poll or send.
        if let Some(mut actor)=self.media_actor.take() { actor.stop(); }
        if let Some(lease)=self.native_identity.as_mut()
            .and_then(|owner| owner.relay_lease.take()) {
            lease.retire();
        }
        if let Some(owner)=self.native_identity.as_mut() {
            owner.prepared_attempt=None;
        }
    }
    fn stop_native_identity_for_epoch_change(&mut self) {
        // The issuer cannot prove who is entitled to retire a shared voice
        // room. A DAVE epoch change revokes only this owner's Native grant.
        // Drop MediaOwner synchronously as well: a revoked identity alone
        // cannot interrupt a pending ScreenCast chooser or CPAL stream.
        self.retire_media_owner();
        self.retire_native_identity();
    }
    fn retire_native_identity(&mut self) {
        let Some(mut enrollment) = self.native_identity.take() else { return; };
        enrollment.authority.revoke();
        enrollment.bridge.revoke_all();
        // Withdraw local media authority synchronously. The remote invalidation
        // is best-effort because the network may be down during logout.
        let revoke = enrollment.grant.take().and_then(|grant| grant.snapshot())
            .map(|grant| (enrollment.client.clone(), enrollment.identity.clone(), grant));
        // Do not retain the old bridge, relay lease or live voice watchers for
        // the duration of an eight-second best-effort HTTP revoke.
        drop(enrollment);
        if let Some((client, identity, grant)) = revoke {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = client.revoke(&identity, &grant).await;
                });
            }
        }
    }
    fn retire_expired_pending_native_flow(&mut self, now_ms: u64) -> bool {
        let stale = self.native_identity.as_ref().is_some_and(|current|
            current.grant.is_none()
                && current.flow.expires_ms <= now_ms.saturating_add(5_000));
        if stale {
            self.retire_native_identity();
        }
        stale
    }
    fn reconcile_native_membership(&mut self) {
        let facts = self.authenticated_voice_membership();
        let stale = self.native_identity.as_ref().is_some_and(|enrollment| {
            facts.as_ref().is_none_or(|facts| {
                facts.revision != enrollment.session.dave_revision
                    || facts.self_id != enrollment.session.account_id
                    || facts.guild_id != enrollment.session.room.guild
                    || facts.channel_id != enrollment.session.room.channel
                    || self.history_epoch != enrollment.session.account_epoch
                    || self.voice_generation != enrollment.session.voice_generation
            })
        });
        if stale {
            self.stop_native_identity_for_epoch_change();
        } else if let Some(enrollment) = self.native_identity.as_mut() {
            enrollment.bridge.sync_membership(facts.as_ref());
            enrollment.authority.sync_membership(facts.as_ref());
        }
    }
    /// Current owner-scoped Native binding. Intended for Media's worker
    /// integration; the callback cannot retain a borrowed signing key across
    /// a Stop/leave/reconnect. It must recheck authority after network I/O.
    pub(crate) fn with_native_owner<R>(&mut self, account: &str, epoch: u64,
        channel: &str, use_owner: impl FnOnce(
            &BoundNativeIdentity, &AuthorityAttestation, &IdentityBridge,
            BindingSession, voice_session::VoiceMembershipFacts,
        ) -> R) -> Option<R> {
        self.reconcile_native_membership();
        if self.user_id.as_deref() != Some(account)
            || self.history_epoch != epoch
            || !self.history_ready
            || self.voice_channel.as_deref() != Some(channel)
            || !self.native_self_verified()
        { return None; }
        let facts = self.authenticated_voice_membership()?;
        let owner = self.native_identity.as_ref()?;
        let grant = owner.grant.as_ref()?.snapshot()?;
        let bridge = owner.authority.snapshot_bridge()?;
        Some(use_owner(&owner.identity, &grant, &bridge, owner.session, facts))
    }

    /// A separately held MediaOwner may retain this handle for periodic
    /// authorizations; unlike borrowed snapshots it becomes false immediately
    /// when the Worker retires this Native enrollment. The media layer still
    /// checks signed announcement/ticket, exact stream and track permissions.
    pub(crate) fn native_media_authority(&mut self, account: &str,
        epoch: u64, channel: &str) -> Option<Arc<RevocableNativeBindingAuthority>> {
        self.with_native_owner(account, epoch, channel, |_, _, _, _, _| ())?;
        Some(self.native_identity.as_ref()?.authority.clone())
    }

    /// Retain one owner-scoped relay lease per enrollment, safe for task
    /// spawning without blocking the session's Command/Stop event loop.
    pub(crate) fn native_relay_lease(&mut self, account: &str, epoch: u64,
        channel: &str) -> Option<Arc<NativeRelayLease>> {
        self.with_native_owner(account, epoch, channel, |_, _, _, _, _| ())?;
        let receiver = self.voice_membership.as_ref()?.clone();
        let enrollment = self.native_identity.as_mut()?;
        if let Some(existing) = &enrollment.relay_lease {
            return Some(existing.clone());
        }
        let lease = Arc::new(NativeRelayLease {
            client: enrollment.client.clone(),
            identity: enrollment.identity.clone(),
            grant: enrollment.grant.clone()?,
            scope: enrollment.session,
            authority: enrollment.authority.clone(),
            membership: receiver,
            poll_serial: tokio::sync::Mutex::new(()),
            retired: tokio::sync::watch::channel(false).0,
        });
        enrollment.relay_lease = Some(lease.clone());
        Some(lease)
    }

    /// Production DNW1 control egress (announce/watch/ticket/stop/ICE/key
    /// exchange). The service enforces routing and destination, while Media
    /// must verify signed wire controls/tickets and peer membership separately.
    /// A network success cannot promote a stream to Live.
    pub(crate) async fn send_native_control(&mut self, account: &str, epoch: u64,
        channel: &str, recipient: Option<[u8; 32]>, wire: &[u8],
    ) -> Result<(), SignallingError> {
        self.reconcile_native_membership();
        if self.with_native_owner(account, epoch, channel, |_, _, _, _, _| ()).is_none() {
            return Err(SignallingError::Denied);
        }
        let owner = self.native_identity.as_ref().ok_or(SignallingError::Denied)?;
        let grant = owner.grant.as_ref().and_then(|grant|grant.snapshot())
            .ok_or(SignallingError::Denied)?;
        let sent = owner.client.send(&owner.identity, &grant, recipient, wire).await;
        self.reconcile_native_membership();
        if !self.native_self_verified() {
            self.stop_native_identity();
            return Err(SignallingError::Expired);
        }
        sent
    }

    /// Production DNW1 ingress. Read DAVE facts again *after* the HTTP poll,
    /// before any sender's bytes can be handed to Media. The receiver still
    /// verifies the signed DNW1 message and replay/ticket/stream scope.
    pub(crate) async fn poll_native_control(&mut self, account: &str, epoch: u64,
        channel: &str,
    ) -> Result<Vec<VerifiedRelayDelivery>, SignallingError> {
        if self.with_native_owner(account, epoch, channel, |_, _, _, _, _| ()).is_none() {
            return Err(SignallingError::Denied);
        }
        let mut owner = self.native_identity.take().ok_or(SignallingError::Denied)?;
        let result = match owner.grant.as_ref().and_then(|grant|grant.snapshot()) {
            Some(grant) => owner.client.poll_verified(
                &owner.identity, &grant, &mut owner.bridge,
                || self.authenticated_voice_membership(),
            ).await,
            None => Err(SignallingError::Denied),
        };
        owner.authority.update_bridge(&owner.bridge);
        self.native_identity = Some(owner);
        self.reconcile_native_membership();
        if self.with_native_owner(account, epoch, channel, |_, _, _, _, _| ()).is_none() {
            self.stop_native_identity();
            return Err(SignallingError::Expired);
        }
        result
    }
    async fn begin_native_identity(&mut self, account: &str, epoch: u64, channel: &str)
        -> Result<NativeIdentityEvent, SignallingError> {
        self.reconcile_native_membership();
        if self.history_epoch != epoch || !self.history_ready || self.user_id.as_deref() != Some(account)
            || self.voice_channel.as_deref() != Some(channel) {
            return Err(SignallingError::Denied);
        }
        let facts = self.authenticated_voice_membership().ok_or(SignallingError::VoiceMembershipMissing)?;
        let request=self.media_intent.as_ref()
            .filter(|intent|intent.account==account
                && intent.epoch==epoch && intent.channel==channel
                && intent.request!=0)
            .map(|intent|intent.request).ok_or(SignallingError::Denied)?;
        if self.native_self_verified()
            && self.native_identity.as_ref().is_some_and(|owner|
                owner.prepared_attempt==Some(request)
                    && owner.relay_lease.as_ref().is_some_and(|lease|lease.valid())) {
            // A duplicate Begin within the same active media request must
            // neither rotate its mailbox nor refresh an in-use grant.
            return Ok(NativeIdentityEvent::Bound);
        }
        let now=crate::signalling_client::now_ms()?;
        let preparing_near_expiry=self.native_identity.as_ref()
            .and_then(|current|current.grant.as_ref().and_then(|grant|grant.snapshot()))
            .is_some_and(|grant|native_grant_needs_resume(grant.expires_ms,now));
        let needs_attempt_prepare=self.native_identity.as_ref().is_some_and(|owner|
            owner.media_ever_started && owner.prepared_attempt!=Some(request));
        if self.native_self_verified()
            && !preparing_near_expiry && !needs_attempt_prepare {
            return Ok(NativeIdentityEvent::Bound);
        }
        if self.native_identity.as_ref().is_some_and(|current| current.grant.is_some()) {
            // Media Stop retains only the owner-bound OAuth enrollment.
            // A previous *expired* attestation cannot authorize media. It
            // merely identifies the provider authorization for exactly one
            // PoP-proven server resume, with a fresh short-lived attestation.
            use crate::voice_identity::NativeBindingAuthority;
            let same_scope=self.native_identity.as_ref().is_some_and(|current|
                current.session.account_id==facts.self_id
                    && current.session.account_epoch==epoch
                    && current.session.voice_generation==self.voice_generation
                    && current.session.dave_revision==facts.revision
                    && current.session.room.guild==facts.guild_id
                    && current.session.room.channel==facts.channel_id
                    && current.authority.still_current(&current.session));
            if !same_scope {
                self.stop_native_identity_for_epoch_change();
                return Err(SignallingError::Expired);
            }
            // A new attempt never inherits a previous actor/lease while
            // waiting for the issuer to purge the old mailbox.
            self.retire_media_owner();
            let do_resume=preparing_near_expiry || !self.native_self_verified();
            let grant_slot=self.native_identity.as_ref()
                .and_then(|owner|owner.grant.clone()).ok_or(SignallingError::Denied)?;
            // An in-flight background renewal and a fresh Share/Watch cannot
            // rotate the same issuer nonce concurrently.
            let _serial=grant_slot.renewal.lock().await;
            let rotated={
                let current=self.native_identity.as_ref().ok_or(SignallingError::Denied)?;
                let previous=grant_slot.snapshot().ok_or(SignallingError::Denied)?;
                // Do not retry an ambiguous response (the server might have
                // rotated its nonce). Preserve the previous grant on timeout
                // so a transient problem doesn't silently request OAuth.
                tokio::time::timeout(Duration::from_secs(8),
                    async {
                        if do_resume {
                            current.client.resume(&current.identity,&previous,facts.self_id).await
                        } else {
                            // No provider GET or TTL extension: rotate only
                            // the grant nonce and purge controls from the
                            // previous Share/Watch mailbox.
                            current.client.prepare_attempt(
                                &current.identity,&previous,facts.self_id).await
                        }
                    })
                    .await.unwrap_or(Err(SignallingError::Network))
            };
            if !self.has_exact_media_intent(account,epoch,request,channel)
                || self.authenticated_voice_membership().as_ref()!=Some(&facts)
                || self.history_epoch!=epoch || !self.history_ready
                || self.user_id.as_deref()!=Some(account)
                || self.voice_channel.as_deref()!=Some(channel)
                || self.native_identity.as_ref().is_none_or(|current|
                    !current.authority.still_current(&current.session)) {
                // A response obtained after the authenticated voice owner
                // changed must never resurrect the old account/epoch.
                if let Ok(ref grant)=rotated {
                    if let Some(current)=self.native_identity.as_ref() {
                        let _=tokio::time::timeout(Duration::from_secs(1),
                            current.client.revoke(&current.identity,grant)).await;
                    }
                }
                self.stop_native_identity_for_epoch_change();
                return Err(SignallingError::Expired);
            }
            match rotated {
                Ok(grant)=>{
                    let now=crate::signalling_client::now_ms()?;
                    let current=self.native_identity.as_mut().ok_or(SignallingError::Denied)?;
                    let mut bridge=current.authority.snapshot_bridge()
                        .ok_or(SignallingError::Expired)?;
                    // A prepare performed in the same millisecond as the
                    // previous claim can have the same issued_ms. The issuer
                    // has already rotated and signed a distinct nonce: retire
                    // the OLD claim in a clone before verifying the new one.
                    // Tombstoning prevents accepting late old mailbox proof.
                    let issuance_forward=grant_slot.snapshot()
                        .is_some_and(|old|grant.issued_ms>=old.issued_ms);
                    if issuance_forward { bridge.revoke_user(grant.user_id); }
                    let valid=issuance_forward
                        && bridge.observe(grant.clone(),now).is_ok()
                        && {
                            bridge.sync_membership(Some(&facts));
                            use discord_native_media::discovery::AuthenticatedVoiceMembership;
                            bridge.membership(facts.clone(),now).confirms(
                                current.session.room, grant.user_id,
                                current.identity.binding().peer)
                        };
                    if !valid {
                        self.stop_native_identity();
                        return Err(SignallingError::InvalidClaim);
                    }
                    if !current.authority.install_grant_bridge(&bridge,
                        || grant_slot.replace(grant).is_ok()) {
                        self.stop_native_identity();
                        return Err(SignallingError::InvalidClaim);
                    }
                    current.bridge=bridge;
                    // No transport, viewer ticket, chooser, or stream state
                    // may survive grant rotation, even for this same user.
                    if let Some(lease)=current.relay_lease.take(){lease.retire();}
                    current.prepared_attempt=Some(request);
                    current.auto_claim_until=None;
                    native_media_checkpoint(NativeMediaCheckpoint::IdentityBound);
                    return Ok(NativeIdentityEvent::Bound);
                },
                Err(SignallingError::ProviderRevoked | SignallingError::OAuthContextEnded
                    | SignallingError::WrongOAuthAccount)=>{
                    // Server explicitly rejected continuation: only then
                    // retire the old key/grant and show a *new* consent URL.
                    // Never open a browser automatically.
                    self.stop_native_identity();
                },
                Err(error @ (SignallingError::Network | SignallingError::Http
                    | SignallingError::RateLimited | SignallingError::Denied
                    | SignallingError::Expired))=>{
                    // Network/HTTP/429/ambiguous replies are not proof that
                    // OAuth was revoked. Never loop or force a new login.
                    return Err(error);
                },
                Err(error)=>{
                    // Invalid signed data or a malformed answer is not safe
                    // material for any further proof. Retire locally first.
                    self.stop_native_identity();
                    return Err(error);
                },
            }
        }
        if self.retire_expired_pending_native_flow(crate::signalling_client::now_ms()?) {
            // A pending browser URL is neither an OAuth enrollment nor
            // renewable media permission. Retire only the expired flow;
            // a live grant is always handled by the resume path above.
        }
        if let Some(current) = self.native_identity.as_ref() {
            return Ok(NativeIdentityEvent::ConsentUrl(current.flow.authorization_url.clone()));
        }
        let config = SignallingConfig::from_env()?.ok_or(SignallingError::Config)?;
        let client = SignallingClient::new(config.clone())?;
        let identity = Arc::new(BoundNativeIdentity::new_ephemeral()?);
        let room = client.resolve_room(facts.guild_id, facts.channel_id).await?;
        // Re-read the independent voice owner's current facts after the HTTP
        // round trip. An op13/DAVE transition during I/O invalidates this flow.
        if self.authenticated_voice_membership().as_ref() != Some(&facts) {
            return Err(SignallingError::Expired);
        }
        let session = BindingSession {
            account_id: facts.self_id,
            account_epoch: epoch,
            voice_generation: self.voice_generation,
            dave_revision: facts.revision,
            room: room.as_voice_room(),
        };
        if !session.valid() {
            return Err(SignallingError::Denied);
        }
        let mut bridge = IdentityBridge::new(config.issuer_public_key, config.audience);
        bridge.replace_session(session);
        bridge.sync_membership(Some(&facts));
        let flow = client.start(&identity, room).await?;
        if self.authenticated_voice_membership().as_ref() != Some(&facts) {
            return Err(SignallingError::Expired);
        }
        let url = flow.authorization_url.clone();
        let receiver = self.voice_membership.as_ref().ok_or(SignallingError::Denied)?.clone();
        let authority = Arc::new(RevocableNativeBindingAuthority::new(
            bridge.clone(),
            move || receiver.has_changed().ok().and_then(|_| receiver.borrow().clone())
                .map(|facts| (session, facts)),
        ));
        self.native_identity = Some(NativeEnrollment {
            session, client, identity, bridge, authority, relay_lease: None,
            flow, grant: None, auto_claim_until: None,
            prepared_attempt: None, media_ever_started: false,
        });
        Ok(NativeIdentityEvent::ConsentUrl(url))
    }
    async fn finish_native_identity(&mut self, account: &str, epoch: u64, channel: &str)
        -> Result<NativeIdentityEvent, SignallingError> {
        self.reconcile_native_membership();
        if self.history_epoch != epoch || !self.history_ready
            || self.user_id.as_deref() != Some(account)
            || self.voice_channel.as_deref() != Some(channel) {
            return Err(SignallingError::Denied);
        }
        let facts = self.authenticated_voice_membership().ok_or(SignallingError::Denied)?;
        if self.native_self_verified()
            && self.native_identity.as_ref().is_some_and(|enrollment|
                enrollment.session.account_id == facts.self_id
                    && enrollment.session.account_epoch == epoch
                    && enrollment.session.room.channel.to_string() == channel) {
            // Duplicate Complete after a successful claim is idempotent
            // only for the exact same authenticated account/room/epoch.
            return Ok(NativeIdentityEvent::Bound);
        }
        let mut current = self.native_identity.take().ok_or(SignallingError::Denied)?;
        let granted = current.client.claim(&current.identity, current.session.room.into(),
            &current.flow, facts.self_id).await;
        if self.authenticated_voice_membership().as_ref() != Some(&facts) {
            current.authority.revoke();
            if let Ok(grant) = granted {
                let _ = current.client.revoke(&current.identity, &grant).await;
            }
            return Err(SignallingError::Expired);
        }
        let grant = match granted {
            Ok(grant) => grant,
            Err(error) => {
                // Browser flow may not yet have finished. Keep its original
                // bound challenge so the user can explicitly retry.
                self.native_identity = Some(current);
                return Err(error);
            }
        };
        if current.bridge.observe(grant.clone(), crate::signalling_client::now_ms()?)
            .is_err() {
            current.authority.revoke();
            let _ = current.client.revoke(&current.identity, &grant).await;
            return Err(SignallingError::InvalidClaim);
        }
        current.bridge.sync_membership(Some(&facts));
        current.authority.update_bridge(&current.bridge);
        use discord_native_media::discovery::AuthenticatedVoiceMembership;
        if !current.bridge.membership(facts, crate::signalling_client::now_ms()?)
            .confirms(current.session.room, grant.user_id, current.identity.binding().peer) {
            current.authority.revoke();
            let _ = current.client.revoke(&current.identity, &grant).await;
            return Err(SignallingError::InvalidClaim);
        }
        current.grant = Some(NativeGrantState::new(grant));
        self.native_identity = Some(current);
        native_media_checkpoint(NativeMediaCheckpoint::IdentityBound);
        Ok(NativeIdentityEvent::Bound)
    }
    async fn leave_voice(&mut self) -> Result<(), &'static str> {
        let guild = self.voice_guild.clone();
        self.stop_voice();
        if let (Some(guild), Some(handle)) = (guild, self.gateway.as_ref()) {
            handle
                .update_voice_state(guild, None, true, true)
                .await
                .map_err(|_| "Áudio fechado; pedido de saída de voz não enviado.")?;
        }
        Ok(())
    }
    async fn close_memory(&mut self) {
        self.cancel_auth().await;
        self.rest = None;
        if let Some(mut previous) = self.gateway.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), previous.shutdown()).await;
        }
        let _ = self.audio.stop();
        self.user_id = None;
        self.history_epoch=self.history_epoch.wrapping_add(1).max(1);
        self.history_ready=false;
        self.saved_account=None;
        self.policy = None;
    }
    fn clear_saved_session(&mut self) -> Event {
        if let Some(policy) = self.vault_policy.as_ref() {
            if (self.vault.clear)(policy).is_err() {
                return Event::Failure(
                    "Sessão em memória fechada; não foi possível apagar a sessão do keyring. Tente sair novamente.",
                );
            }
            if (self.vault.clear_display)(policy).is_err(){
                return Event::Failure("Credencial removida; não foi possível remover a identificação da conta neste dispositivo. Tente remover novamente.");
            }
        }
        self.saved_account=None;self.saved_update=false;
        self.vault_policy = None;
        Event::LoggedOut
    }
    fn connect(&mut self, session: AuthSession) {
        if let Some(policy) = self.policy.clone() {
            let (progress, receive) = mpsc::channel(64);
            self.login_progress = Some(receive);
            self.connecting = Some(tokio::spawn(connect_session(policy, session, progress)));
        }
    }
}

async fn connect_session(
    policy: NetworkPolicy,
    session: AuthSession,
    progress: mpsc::Sender<remote_auth::AuthPhase>,
) -> Result<Connected, remote_auth::AuthFailure> {
    use remote_auth::{AuthError, AuthFailure, AuthPhase};
    let phase = AuthPhase::GatewayDiscover;
    let _ = progress.try_send(phase);
    let client = RestClient::with_policy(policy.clone())
        .map_err(|_| AuthFailure {
            phase,
            error: AuthError::Transport,
        })?
        .with_session(session.clone());
    let url = client.fetch_gateway().await.map_err(|error| AuthFailure {
        phase,
        error: match error {
            crate::rest::RestError::Status(n) => AuthError::HttpStatus(n),
            crate::rest::RestError::InvalidOrigin => AuthError::Origin,
            crate::rest::RestError::Timeout => AuthError::Timeout,
            crate::rest::RestError::InvalidResponse => AuthError::ParseData,
            crate::rest::RestError::BodyTooLarge => AuthError::PayloadTooLarge,
            _ => AuthError::Transport,
        },
    })?;
    let handle =
        GatewayClient::connect_with_policy_traced(&url, session.clone(), 0, policy, progress)
            .await
            .map_err(|error| AuthFailure {
                phase: AuthPhase::GatewayWsConnect,
                error: error.auth_error(),
            })?;
    Ok((client, handle, session))
}

/// A second read ceiling catches files that grow after metadata inspection.
fn read_upload_batch(paths:Vec<PathBuf>) -> Result<Vec<(String,Vec<u8>)>, &'static str> {
    if paths.is_empty() || paths.len()>crate::rest::MAX_UPLOAD_FILES {
        return Err("A fila de anexos excede o limite de 4 arquivos.");
    }
    let mut files=Vec::with_capacity(paths.len());
    let mut total=0usize;
    for path in paths {
        // Bound each read by the *remaining* batch budget. A late-growing
        // third file must not allocate another full 8 MiB over a 16 MiB batch.
        let remaining=crate::rest::MAX_UPLOAD_TOTAL_BYTES.saturating_sub(total);
        let (name,bytes)=read_upload_with_budget(path,remaining)?;
        total=total.checked_add(bytes.len()).ok_or("Os anexos excedem o limite total de 16 MiB.")?;
        if total>crate::rest::MAX_UPLOAD_TOTAL_BYTES {
            return Err("Os anexos excedem o limite total de 16 MiB.");
        }
        files.push((name,bytes));
    }
    Ok(files)
}

fn read_upload(path: PathBuf) -> Result<(String, Vec<u8>), &'static str> {
    read_upload_with_budget(path,MAX_UPLOAD_BYTES)
}

fn read_upload_with_budget(path:PathBuf,remaining:usize)->Result<(String,Vec<u8>),&'static str>{
    let limit=MAX_UPLOAD_BYTES.min(remaining);
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 255
                && !name
                    .chars()
                    .any(|c| c.is_control() || c == '/' || c == '\\')
        })
        .ok_or("Nome do arquivo selecionado inválido.")?
        .to_owned();
    let metadata =
        std::fs::metadata(&path).map_err(|_| "Não foi possível ler o arquivo selecionado.")?;
    if !metadata.is_file() {
        return Err("Selecione um arquivo regular para enviar.");
    }
    if metadata.len() > limit as u64 {
        return Err("O anexo excede 8 MiB ou a fila excede 16 MiB.");
    }
    let file =
        std::fs::File::open(path).map_err(|_| "Não foi possível ler o arquivo selecionado.")?;
    let metadata = file
        .metadata()
        .map_err(|_| "Não foi possível ler o arquivo selecionado.")?;
    if !metadata.is_file() {
        return Err("Selecione um arquivo regular para enviar.");
    }
    if metadata.len() > limit as u64 {
        return Err("O anexo excede 8 MiB ou a fila excede 16 MiB.");
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Não foi possível ler o arquivo selecionado.")?;
    if bytes.len() > limit {
        return Err("O anexo excede 8 MiB ou a fila excede 16 MiB.");
    }
    Ok((filename, bytes))
}

async fn emit(
    send: &mpsc::Sender<Event>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    event: Event,
) -> bool {
    if send.send(event).await.is_err() {
        return false;
    }
    wake();
    true
}

async fn emit_session_event(
    state: &mut Session,
    send: &mpsc::Sender<Event>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    event: Event,
) -> bool {
    if !emit(send,wake,event).await{return false;}
    if std::mem::take(&mut state.saved_update){
        if !emit(send,wake,Event::SavedAccount(state.saved_account.clone())).await{return false;}
    }
    // READY reaches the UI first. Its connected status cannot overwrite this
    // persistence failure, and the authenticated in-memory session stays alive.
    if let Some(message) = state.ready_failure.take() {
        return emit(send, wake, Event::Failure(message)).await;
    }
    true
}

pub struct Worker {
    commands: mpsc::Sender<Command>,
    pub events: mpsc::Receiver<Event>,
    pub voice_phase: tokio::sync::watch::Receiver<voice::AudioSessionPhase>,
    pub voice_activity: tokio::sync::watch::Receiver<crate::voice_activity::SpeechActivity>,
    thread: Option<JoinHandle<()>>,
}
impl Worker {
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self::with_audio_control(Arc::new(Default::default()),wake)
    }
    pub fn with_audio_control(audio_control:Arc<crate::audio_control::Control>,wake:impl Fn()+Send+Sync+'static)->Self{
        let (commands, receive) = mpsc::channel(16);
        let (send, events) = mpsc::channel(64);
        let (voice_status, voice_phase) =
            tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let (activity_status, voice_activity) = tokio::sync::watch::channel(Default::default());
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let thread = std::thread::Builder::new()
            .name("native-network".into())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let mut state = Session::new(Vault::default());
                state.voice_activity = Some(activity_status);
                state.audio_control=audio_control;
                runtime.block_on(run(
                    receive,
                    send,
                    voice_status,
                    wake,
                    state,
                ));
            })
            .expect("create native worker");
        Self {
            commands,
            events,
            voice_phase,
            voice_activity,
            thread: Some(thread),
        }
    }
    pub fn submit(&self, command: Command) -> bool {
        self.commands.try_send(command).is_ok()
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.events.close();
        self.thread.take();
    }
}

// Manual audio is created and awaited wholly on its owner thread. DaveSession/CPAL
// are never constructed on this worker or moved into a Send Tokio task.
async fn handle_gateway_event(
    state: &mut Session,
    event: GatewayEvent,
    voice_status: &tokio::sync::watch::Sender<voice::AudioSessionPhase>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Option<Event> {
    if matches!(
        &event,
        GatewayEvent::VoiceStateUpdate(_) | GatewayEvent::VoiceServerUpdate(_)
    ) && state
        .pending_voice
        .as_ref()
        .is_some_and(PendingVoice::expired)
    {
        return Some(fail_voice_context(state, voice_status, wake).await);
    }
    match event {
        GatewayEvent::Ready(ready) => {
            state.login_progress = None;
            if state.voice_guild.is_some() {
                let _ = state.leave_voice().await;
            }
            state.user_id = Some(ready.user.id.clone());
            state.history_epoch=state.history_epoch.wrapping_add(1).max(1);
            state.history_ready=true;
            if let Some(session) = state.pending_persist.take() {
                // Production can stage pending_persist only from manual live.
                // Vault also independently rejects a non-live policy.
                state.ready_failure = match state.policy.as_ref() {
                    Some(policy)=>{
                        // Never leave the previous person's label attached to a
                        // newly replaced credential if a metadata write fails.
                        if (state.vault.clear_display)(policy).is_err(){
                            Some("A sessão anterior foi preservada; não foi possível preparar a identificação da nova conta neste dispositivo.")
                        }else{
                            state.saved_account=None;state.saved_update=true;
                            if (state.vault.save)(policy,&session).is_ok(){state.remember_on_ready=true;None}
                            else{Some("Sessão conectada apenas em memória; não foi possível salvá-la no keyring.")}
                        }
                    }
                    None=>Some("Sessão conectada apenas em memória; não foi possível salvá-la no keyring."),
                };
            }
            if std::mem::take(&mut state.remember_on_ready){
                match state.policy.as_ref().ok_or(crate::saved_account::DisplayError::NotLive).and_then(|policy|(state.vault.remember)(policy,&ready.user)){
                    Ok(profile)=>{state.saved_account=Some(profile);state.saved_update=true;}
                    Err(_)=>state.ready_failure=Some("Sessão salva no chaveiro; a identificação da conta não pôde ser lembrada neste dispositivo."),
                }
            }
            Some(Event::Gateway(GatewayEvent::Ready(ready)))
        }
        GatewayEvent::Resumed => {
            state.history_ready=state.user_id.is_some()&&state.rest.is_some();
            Some(Event::Gateway(GatewayEvent::Resumed))
        }
        GatewayEvent::Reconnecting => {
            state.history_epoch=state.history_epoch.wrapping_add(1).max(1);
            state.history_ready=false;
            state.pending_persist = None;
            let _ = state.leave_voice().await;
            voice_status.send_replace(voice::AudioSessionPhase::Stopped);
            Some(Event::Gateway(GatewayEvent::Reconnecting))
        }
        GatewayEvent::VoiceStateUpdate(update) => {
            // An authoritative self leave/move invalidates this attempt even
            // when only its server credential has arrived so far.
            let left_attempt = state.pending_voice.as_ref().is_some_and(|pending| {
                pending.user == update.user_id
                    && update.guild_id.as_deref() == Some(pending.guild.as_str())
                    && update.channel_id.as_deref() != Some(pending.channel.as_str())
            });
            if left_attempt {
                let _ = state.leave_voice().await;
                voice_status.send_replace(voice::AudioSessionPhase::Stopped);
            } else if let Some(pending) = state.pending_voice.as_mut() {
                pending.observe_state(&update, state.voice_generation);
            } else if state.voice_guild.as_deref() == update.guild_id.as_deref()
                && state.user_id.as_deref() == Some(update.user_id.as_str())
                && update.channel_id.is_none()
            {
                let _ = state.leave_voice().await;
                voice_status.send_replace(voice::AudioSessionPhase::Stopped);
            }
            if let Some(failure) = start_paired_voice(state, voice_status, wake).await {
                return Some(failure);
            }
            Some(Event::Gateway(GatewayEvent::VoiceStateUpdate(update)))
        }
        GatewayEvent::VoiceServerUpdate(update) => {
            // Unpaired credentials are dropped, never retained or forwarded to the UI.
            let token = Zeroizing::new(update.token);
            if !state.pairs_manual_voice() {
                return None;
            }
            let generation = state.voice_generation;
            let Some(pending) = state.pending_voice.as_mut() else {
                if state.voice_guild.as_deref() == Some(update.guild_id.as_str()) {
                    let _ = state.leave_voice().await;
                    voice_status.send_replace(voice::AudioSessionPhase::Failed);
                    return Some(Event::Failure(
                        "Alocação de voz mudou; solicite a entrada no canal novamente.",
                    ));
                }
                return None;
            };
            // The wire has guild/token/endpoint, no channel or request ID.
            // Buffer only inside this current post-join attempt/generation;
            // matching self-state is still required before starting an owner.
            if !pending.expects_server(&update.guild_id, generation) {
                return None;
            }
            if update.endpoint.is_none() {
                // An allocation-in-progress marker is not an endpoint policy
                // failure. Invalidate any prior server token and keep the same
                // explicit join/generation and original deadline while waiting.
                if let Ok(mut credentials) = pending.credentials.lock() {
                    credentials.server = None;
                }
                return Some(Event::VoiceWaitingEndpoint);
            }
            if let Err(error) = voice_session::validate_voice_server(update.endpoint.as_deref(), &token) {
                let _ = state.leave_voice().await;
                voice_status.send_replace(voice::AudioSessionPhase::Failed);
                return Some(Event::VoiceFailed(error.diagnostic()));
            }
            // The successful shared validator above guarantees Some, but keep
            // extraction fallible without logging the received endpoint.
            let endpoint = update.endpoint?;
            pending.observe_server(&update.guild_id, generation, token, endpoint);
            start_paired_voice(state, voice_status, wake).await
        }

        GatewayEvent::HeartbeatAck => None,
        event => Some(Event::Gateway(event)),
    }
}

async fn start_paired_voice(
    state: &mut Session,
    voice_status: &tokio::sync::watch::Sender<voice::AudioSessionPhase>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Option<Event> {
    if !state.pairs_manual_voice() {
        return None;
    }
    let generation = state.voice_generation;
    let pending = state.pending_voice.as_mut()?;
    if state.user_id.as_deref() != Some(pending.user.as_str()) {
        return None;
    }
    let request = pending.request;
    let context = pending.take_context(generation)?;
    state.pending_voice = None;
    if let Some(expiry) = state.voice_expiry.take() {
        expiry.abort();
    }
    #[cfg(test)]
    if let Some(observer) = state.matched_voice_observer.as_mut() {
        observer(context, request);
        return None;
    }
    let Some(NetworkPolicy::ManualLive(permit)) = state.policy.as_ref() else {
        return None;
    };
    let permit = *permit;
    let (stop, receive_stop) = tokio::sync::watch::channel(false);
    let (membership_report, membership_status) = tokio::sync::watch::channel(None);
    let (finished, voice_done) = tokio::sync::oneshot::channel();
    let report = voice_status.clone();
    let wake_voice = wake.clone();
    let audio_control=state.audio_control.clone();
    let activity_report = state.voice_activity.clone();
    let wake_activity = wake.clone();
    let wake_membership = wake.clone();
    let thread = std::thread::Builder::new()
        .name("native-voice".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                report.send_replace(voice::AudioSessionPhase::Failed);
                wake_voice();
                let _ = finished.send((generation, Err(voice_session::VoiceFailure::owner())));
                return;
            };
            let result = runtime.block_on(voice_session::run_manual_audio_session_with_membership(
                permit,
                context,
                request,
                receive_stop,
                move |phase| {
                    report.send_replace(phase);
                    wake_voice();
                },
                move |activity| {
                    if let Some(report) = &activity_report {
                        if report.send_if_modified(|old| {
                            if *old == activity { false } else { *old = activity; true }
                        }) { wake_activity(); }
                    }
                },
                Some(audio_control),
                move |facts| {
                    if membership_report.send_if_modified(|old| {
                        if *old == facts { false } else { *old = facts; true }
                    }) {
                        wake_membership();
                    }
                },
            ));
            let _ = finished.send((generation, result.map_err(|e| e.diagnostic())));
        });
    match thread {
        Ok(thread) => {
            state.voice_stop = Some(stop);
            state.voice_membership = Some(membership_status);
            state.voice_thread = Some(thread);
            state.voice_done = Some(voice_done);
            None
        }
        Err(_) => {
            let _ = state.leave_voice().await;
            voice_status.send_replace(voice::AudioSessionPhase::Failed);
            Some(Event::VoiceFailed(voice_session::VoiceFailure::owner()))
        }
    }
}

async fn fail_voice_context(
    state: &mut Session,
    voice_status: &tokio::sync::watch::Sender<voice::AudioSessionPhase>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Event {
    // Report the deadline first. Gateway leave may itself await a bounded write.
    voice_status.send_replace(voice::AudioSessionPhase::Failed);
    wake();
    let _ = state.leave_voice().await;
    Event::VoiceFailed(voice_session::VoiceFailure {
        phase: voice_session::VoiceStage::Context, class: "voice_context_timeout", code: None,
    })
}

fn social_rest_failure(error:crate::rest::RestError)->&'static str{
    use crate::rest::RestError;
    match error{
        RestError::Status(403)=>"Você não tem permissão para esta ação.",
        RestError::Status(404)=>"Canal ou mensagem não está mais disponível.",
        RestError::Status(429)|RestError::RateLimited{..}=>"Limite de requisições atingido. Aguarde antes de tentar novamente.",
        RestError::AuthenticationChallenge=>"A conta exige verificação. Use o cliente oficial e tente novamente manualmente.",
        RestError::MissingSession|RestError::Status(401)=>"Sessão expirada ou indisponível. Entre novamente.",
        RestError::InvalidInput=>"O pedido contém um identificador ou cursor inválido.",
        RestError::InvalidResponse=>"Resposta indisponível ou incompatível; nenhuma alteração local foi confirmada.",
        _=>"Não foi possível concluir. Tente novamente quando a conexão estiver disponível.",
    }
}

fn channel_admin_failure(error:crate::rest::RestError)->&'static str {
    use crate::rest::RestError;
    match error {
        RestError::Timeout|RestError::Transport|RestError::InvalidResponse|RestError::BodyTooLarge|RestError::Status(500..=599)=>"Não foi possível confirmar a alteração. Confira a lista de canais antes de tentar novamente.",
        RestError::Status(400)=>"O servidor recusou os dados do canal. Revise o nome e a categoria.",
        RestError::Status(404)=>"Este servidor, canal ou categoria não está mais disponível.",
        _=>social_rest_failure(error),
    }
}

fn channel_setting_failure(error:crate::rest::RestError)->&'static str{
    if matches!(error,crate::rest::RestError::Status(400)){
        "O servidor recusou o valor. Revise os limites e as configurações disponíveis."
    }else{channel_admin_failure(error)}
}

async fn message_action(rest:&RestClient,user:Option<&str>,channel:&str,author:&str,action:crate::message_actions::MessageAction)->Result<crate::message_actions::MessageActionResult,&'static str>{
    use crate::message_actions::{MessageAction as A,MessageActionResult as R};
    let user=user.ok_or("Aguarde sua conta conectar para alterar mensagens.")?;
    if matches!(action,A::Edit{..}|A::Delete{..})&&author!=user{return Err("Você só pode editar ou excluir suas próprias mensagens.");}
    let result=match action {
        A::Reply{message,content}=>rest.reply_message(channel,&message,&content).await.map(R::Message),
        A::Edit{message,content}=>rest.edit_message(channel,&message,&content).await.map(R::Message),
        A::Delete{message}=>rest.delete_message(channel,&message).await.map(|()|R::Deleted),
        A::React{message,emoji,add}=>rest.set_reaction(channel,&message,&emoji,add).await.map(|()|R::Reacted),
    }.map_err(|error|match error {
        crate::rest::RestError::InvalidInput=>"A mensagem ou reação não está disponível. Revise o pedido e tente novamente.",
        crate::rest::RestError::InvalidResponse=>"Não foi possível confirmar a alteração. Confira a conversa antes de tentar novamente.",
        crate::rest::RestError::Timeout=>"O pedido demorou a responder. Confira a conversa antes de tentar novamente.",
        error=>social_rest_failure(error),
    })?;
    if let R::Message(message)=&result {
        if message.author.id!=user{return Err("Não foi possível confirmar a alteração. Seu texto foi mantido.");}
    }
    Ok(result)
}

// There is one authenticated REST owner per worker. The bounded FIFO holds
// commands, not running HTTP futures: even a task waiting for RestClient's
// shared mutex can never suspend the central Gateway/logout/voice loop.
const REST_PENDING_LIMIT:usize=16;
struct RestJob{
    account:Option<String>,
    epoch:u64,
    generation:u64,
    client:RestClient,
    command:Command,
}
struct RestCompletion{
    account:Option<String>,
    epoch:u64,
    generation:u64,
    event:Event,
}
enum LocalLoginResult{
    Authenticated(NetworkPolicy,AuthSession),
    Failed(&'static str),
}
async fn local_login(base:String,login:String,password:String)->LocalLoginResult{
    let policy=match NetworkPolicy::loopback(&base){
        Ok(policy)=>policy,
        Err(_)=>return LocalLoginResult::Failed("Use um servidor HTTP no endereço literal de loopback."),
    };
    let client=match RestClient::with_policy(policy.clone()){
        Ok(client)=>client,
        Err(_)=>return LocalLoginResult::Failed("Cliente REST local indisponível."),
    };
    match client.login(&login,&password).await{
        Ok(session)=>LocalLoginResult::Authenticated(policy,session),
        Err(_)=>LocalLoginResult::Failed("Autenticação local falhou ou exige outra etapa."),
    }
}
fn rest_rejected(command:Command,reason:&'static str)->Event{
    rest_failure_for(&command,reason)
}
fn rest_failure_for(command:&Command,reason:&'static str)->Event{
    match command{
        Command::FetchTracked{ticket}=>Event::FetchTracked{ticket:ticket.clone(),result:Err(reason)},
        Command::SendTracked{ticket,..}=>Event::SendTracked{ticket:ticket.clone(),result:Err(reason)},
        Command::UploadTracked{ticket,..}=>Event::UploadTracked{ticket:ticket.clone(),result:Err(reason)},
        Command::ForwardTracked{ticket,..}|Command::ForwardTrackedReviewed{ticket,..}=>Event::ForwardTracked{ticket:ticket.clone(),result:Err(reason)},
        Command::OpenDmTracked{ticket}=>Event::DmOpenedTracked{ticket:ticket.clone(),result:Err(reason)},
        Command::FetchPinsTracked{ticket,generation,..}=>Event::PinsTracked{ticket:ticket.clone(),generation:*generation,result:Err(reason)},
        Command::SetPinTracked{ticket,message,pinned,generation}=>Event::PinChangedTracked{ticket:ticket.clone(),message:message.clone(),pinned:*pinned,generation:*generation,result:Err(reason)},
        Command::MessageActionTracked{ticket,..}=>Event::MessageActionTracked{ticket:ticket.clone(),result:Err(reason)},
        Command::ChannelAdmin{account,epoch,request,operation}=>Event::ChannelAdmin{account:account.clone(),epoch:*epoch,request:*request,operation:operation.clone(),result:Err(reason)},
        Command::ChannelSetting{account,epoch,request,edit}=>Event::ChannelSetting{account:account.clone(),epoch:*epoch,request:*request,edit:edit.clone(),result:Err(reason)},
        Command::HistoryPage{account,epoch,request,channel,before,..}=>Event::HistoryPage{
            account:account.clone(),epoch:*epoch,request:*request,channel:channel.clone(),before:before.clone(),result:Err(HistoryPageFailure::SessionChanged)},
        Command::UploadCaption{account,epoch,request,channel,..}|Command::UploadReplyCaption{account,epoch,request,channel,..}
        |Command::UploadManyCaption{account,epoch,request,channel,..}=>Event::UploadCaption{
            account:account.clone(),epoch:*epoch,request:*request,channel:channel.clone(),result:Err(reason)},
        Command::OpenDm(recipient)=>Event::DmOpened{recipient:recipient.clone(),result:Err(reason)},
        Command::FetchPins{channel,generation,..}=>Event::Pins{channel:channel.clone(),generation:*generation,result:Err(reason)},
        Command::SetPin{channel,message,pinned,generation}=>Event::PinChanged{channel:channel.clone(),message:message.clone(),pinned:*pinned,generation:*generation,result:Err(reason)},
        Command::MessageAction{request,channel,..}=>Event::MessageAction{request:*request,channel:channel.clone(),result:Err(reason)},
        Command::Fetch(_)|Command::Send{..}|Command::Upload{..}=>Event::Failure(reason),
        _=>unreachable!("only authenticated REST commands enter the queue"),
    }
}
fn prepare_rest_job(state:&Session,command:Command)->Result<RestJob,Event>{
    // A reconnect leaves the last REST client in memory temporarily. It is not
    // authority to dispatch new authenticated operations until RESUMED/READY.
    if !state.history_ready||state.user_id.is_none(){
        return Err(rest_rejected(command,"A conexão está sendo restabelecida. Aguarde para continuar."));
    }
    if tracked_ticket(&command).is_some_and(|ticket|
        !ticket.matches(state.user_id.as_deref().unwrap_or(""),state.history_epoch,ticket.request,&ticket.channel)){
        return Err(rest_rejected(command,"A sessão mudou. Abra a conversa novamente."));
    }
    let error=match &command{
        Command::ForwardTracked{ticket,target,..}|Command::ForwardTrackedReviewed{ticket,target,..}
            if !target.valid_for(&ticket.channel)=>Some("Origem ou destino inválido para encaminhar."),
        Command::UploadTracked{content,..} if !content.is_empty()=>
            Some("Texto junto ao anexo ainda não é suportado; envie o texto separadamente."),
        Command::OpenDmTracked{ticket}=>{
            (!ticket.matches_scope(state.user_id.as_deref().unwrap_or(""),state.history_epoch))
                .then_some("A sessão mudou. Solicite a conversa novamente.")
        },
        Command::ChannelAdmin{account,epoch,request,operation}=>{
            if *request==0||!state.history_ready||state.history_epoch!=*epoch
                ||state.user_id.as_deref()!=Some(account.as_str()){
                Some("A sessão mudou. Reabra a edição do canal.")
            }else if !operation.validate(){Some("Operação de canal inválida.")}
            else{None}
        },
        Command::ChannelSetting{account,epoch,request,edit}=>{
            if *request==0||!state.history_ready||state.history_epoch!=*epoch
                ||state.user_id.as_deref()!=Some(account.as_str()){
                Some("A sessão mudou. Reabra as configurações do canal.")
            }else if !edit.validate(){Some("Configuração de canal inválida.")}
            else{None}
        },
        Command::HistoryPage{account,epoch,request,..}=>{
            if *request==0||!state.history_ready||state.history_epoch!=*epoch
                ||state.user_id.as_deref()!=Some(account.as_str()){
                Some("A sessão mudou. Reabra a conversa antes de continuar.")
            }else{None}
        },
        Command::UploadReplyCaption{channel,target,..} if !target.valid_for(channel)=>Some("O alvo da resposta mudou. Confira a conversa antes de enviar."),
        Command::UploadManyCaption{channel,reply:Some(target),..} if !target.valid_for(channel)=>Some("O alvo da resposta mudou. Confira a conversa antes de enviar."),
        Command::UploadManyCaption{paths,..} if paths.is_empty()||paths.len()>crate::rest::MAX_UPLOAD_FILES=>Some("A fila de anexos deve conter de 1 a 4 arquivos."),
        Command::UploadCaption{account,epoch,request,content,..}|Command::UploadReplyCaption{account,epoch,request,content,..}
        |Command::UploadManyCaption{account,epoch,request,content,..}=>{
            if *request==0||!state.history_ready||state.history_epoch!=*epoch
                ||state.user_id.as_deref()!=Some(account.as_str()){
                Some("A sessão mudou. Confira a conversa antes de tentar outro envio.")
            }else if content.chars().count()>2000
                ||content.len()>crate::protocol::MAX_CONTENT_BYTES||content.contains('\0'){
                Some("A legenda excede os limites permitidos.")
            }else{None}
        },
        Command::OpenDm(_)=>state.user_id.is_none().then_some("Aguarde a sessão ficar pronta antes de abrir uma DM."),
        Command::MessageAction{author,action,..}|Command::MessageActionTracked{author,action,..}=>{
            use crate::message_actions::MessageAction as A;
            if state.user_id.is_none(){Some("Aguarde sua conta conectar para alterar mensagens.")}
            else if matches!(action,A::Edit{..}|A::Delete{..})
                &&state.user_id.as_deref()!=Some(author.as_str()){
                Some("Você só pode editar ou excluir suas próprias mensagens.")
            }else{None}
        },
        Command::Upload{content,..} if !content.is_empty()=>
            Some("Texto junto ao anexo ainda não é suportado; envie o texto separadamente."),
        _=>None,
    };
    if let Some(error)=error{return Err(rest_rejected(command,error));}
    let Some(client)=state.rest.clone() else{
        return Err(rest_rejected(command,"Sessão autenticada necessária."));
    };
    Ok(RestJob{account:state.user_id.clone(),epoch:state.history_epoch,generation:0,client,command})
}
async fn execute_rest_job(job:RestJob)->RestCompletion{
    let RestJob{account,epoch,generation,client,command}=job;
    let event=match command{
        Command::ForwardTrackedReviewed{ticket,target,expected,..}=>{
            let result=client.forward_message_checked(&ticket.channel,&target,Some(&expected)).await
                .map_err(|_|"A origem mudou ou o encaminhamento não foi confirmado. Confira a conversa de destino antes de tentar novamente.");
            Event::ForwardTracked{ticket,result}
        },
        Command::ForwardTracked{ticket,target,..}=>{
            let result=client.forward_message(&ticket.channel,&target).await
                .map_err(|_|"Encaminhamento não confirmado. Confira a conversa de destino antes de tentar novamente.");
            Event::ForwardTracked{ticket,result}
        },
        Command::FetchTracked{ticket}=>{
            let result=client.fetch_messages(&ticket.channel).await.map_err(|_|"Histórico indisponível.");
            Event::FetchTracked{ticket,result}
        },
        Command::SendTracked{ticket,content}=>{
            let result=client.send_message(&ticket.channel,&content).await
                .map_err(|_|"Não foi possível confirmar o envio. Confira a conversa antes de tentar novamente.");
            Event::SendTracked{ticket,result}
        },
        Command::UploadTracked{ticket,path,..}=>{
            let result=match tokio::task::spawn_blocking(move||read_upload(path)).await{
                Ok(Ok((filename,bytes)))=>client.upload(&ticket.channel,&filename,bytes).await
                    .map_err(|_|"Não foi possível confirmar o anexo. Confira a conversa antes de tentar novamente."),
                Ok(Err(error))=>Err(error),
                Err(_)=>Err("Não foi possível ler o arquivo selecionado."),
            };
            Event::UploadTracked{ticket,result}
        },
        Command::ChannelAdmin{account,epoch,request,operation}=>{
            let result=client.channel_admin(&operation).await.map(|_|()).map_err(channel_admin_failure);
            Event::ChannelAdmin{account,epoch,request,operation,result}
        },
        Command::ChannelSetting{account,epoch,request,edit}=>{
            let result=client.channel_setting(&edit).await.map(|_|()).map_err(channel_setting_failure);
            Event::ChannelSetting{account,epoch,request,edit,result}
        },
        Command::OpenDmTracked{ticket}=>{
            let result=client.open_dm(&ticket.recipient).await.map_err(social_rest_failure);
            Event::DmOpenedTracked{ticket,result}
        },
        Command::FetchPinsTracked{ticket,before,generation}=>{
            let result=client.fetch_pins(&ticket.channel,before.as_deref()).await.map_err(social_rest_failure);
            Event::PinsTracked{ticket,generation,result}
        },
        Command::SetPinTracked{ticket,message,pinned,generation}=>{
            let result=client.set_pin(&ticket.channel,&message,pinned).await.map_err(social_rest_failure);
            Event::PinChangedTracked{ticket,message,pinned,generation,result}
        },
        Command::MessageActionTracked{ticket,author,action}=>{
            let result=message_action(&client,account.as_deref(),&ticket.channel,&author,action).await;
            Event::MessageActionTracked{ticket,result}
        },
        Command::OpenDm(recipient)=>{
            let result=client.open_dm(&recipient).await.map_err(social_rest_failure);
            Event::DmOpened{recipient,result}
        },
        Command::FetchPins{channel,before,generation}=>{
            let result=client.fetch_pins(&channel,before.as_deref()).await.map_err(social_rest_failure);
            Event::Pins{channel,generation,result}
        },
        Command::SetPin{channel,message,pinned,generation}=>{
            let result=client.set_pin(&channel,&message,pinned).await.map_err(social_rest_failure);
            Event::PinChanged{channel,message,pinned,generation,result}
        },
        Command::MessageAction{request,channel,author,action}=>{
            let result=message_action(&client,account.as_deref(),&channel,&author,action).await;
            Event::MessageAction{request,channel,result}
        },
        Command::HistoryPage{account,epoch,request,channel,before,limit}=>{
            let result=client.fetch_messages_before(&channel,if before.is_empty(){None}else{Some(&before)},limit)
                .await.map_err(history_failure);
            Event::HistoryPage{account,epoch,request,channel,before,result}
        },
        Command::Fetch(channel)=>match client.fetch_messages(&channel).await{
            Ok(messages)=>Event::History{channel,messages},
            Err(_)=>Event::Failure("Histórico indisponível."),
        },
        Command::Send{channel,content}=>match client.send_message(&channel,&content).await{
            Ok(message)=>Event::Message(message),
            Err(_)=>Event::Failure("Não foi possível confirmar o envio. Confira a conversa antes de tentar novamente."),
        },
        Command::Upload{channel,path,..}=>{
            match tokio::task::spawn_blocking(move||read_upload(path)).await{
                Ok(Ok((filename,bytes)))=>match client.upload(&channel,&filename,bytes).await{
                    Ok(message)=>Event::Message(message),
                    Err(_)=>Event::Failure("Não foi possível confirmar o anexo. Confira a conversa antes de tentar novamente."),
                },
                Ok(Err(error))=>Event::Failure(error),
                Err(_)=>Event::Failure("Não foi possível ler o arquivo selecionado."),
            }
        },
        Command::UploadReplyCaption{account,epoch,request,channel,path,content,target}=>{
            let result=if !target.valid_for(&channel){
                Err("O alvo da resposta mudou. Confira a conversa antes de enviar.")
            }else{
                match tokio::task::spawn_blocking(move||read_upload(path)).await{
                    Ok(Ok((filename,bytes)))=>client.upload_reply(&channel,&filename,bytes,&content,&target).await
                        .map_err(|_|"O envio não pôde ser confirmado. Confira a conversa antes de tentar novamente."),
                    Ok(Err(error))=>Err(error),
                    Err(_)=>Err("Não foi possível ler o arquivo selecionado."),
                }
            };
            Event::UploadCaption{account,epoch,request,channel,result}
        },
        Command::UploadManyCaption{account,epoch,request,channel,paths,content,reply}=>{
            let result=if reply.as_ref().is_some_and(|target|!target.valid_for(&channel)) {
                Err("O alvo da resposta mudou. Confira a conversa antes de enviar.")
            }else{
                match tokio::task::spawn_blocking(move||read_upload_batch(paths)).await {
                    Ok(Ok(files))=>client.upload_many_with_reference(&channel,files,&content,reply.as_ref()).await
                        .map_err(|_|"O envio não pôde ser confirmado. Confira a conversa antes de tentar novamente."),
                    Ok(Err(error))=>Err(error),
                    Err(_)=>Err("Não foi possível ler os arquivos selecionados."),
                }
            };
            Event::UploadCaption{account,epoch,request,channel,result}
        },
        Command::UploadCaption{account,epoch,request,channel,path,content}=>{
            let result=if content.chars().count()>2000||content.len()>crate::protocol::MAX_CONTENT_BYTES
                ||content.contains('\0'){
                Err("A legenda excede os limites permitidos.")
            }else{
                match tokio::task::spawn_blocking(move||read_upload(path)).await{
                    Ok(Ok((filename,bytes)))=>client.upload_with_caption(&channel,&filename,bytes,&content).await
                        .map_err(|_|"O envio não pôde ser confirmado. Confira a conversa antes de tentar novamente."),
                    Ok(Err(error))=>Err(error),
                    Err(_)=>Err("Não foi possível ler o arquivo selecionado."),
                }
            };
            Event::UploadCaption{account,epoch,request,channel,result}
        },
        _=>unreachable!("only authenticated REST commands enter the queue"),
    };
    RestCompletion{account,epoch,generation,event}
}

/// Admission fail-closed until a trusted DAVE membership ↔ Native PeerBinding
/// mapping and authenticated channel announcement transport exist. A matching
/// REST epoch and gateway voice channel alone must never enable media.
fn screen_share_denial(
    user: Option<&str>, current_epoch: u64, ready: bool,
    joined_channel: Option<&str>, voice_verified: bool,
    account: &str, epoch: u64,
    request: u64, channel: &str,
) -> Result<(), &'static str> {
    if request == 0 || account.is_empty() || user != Some(account)
        || current_epoch != epoch || epoch == 0 || !ready {
        return Err("A sessão mudou. Abra o canal novamente.");
    }
    if channel.parse::<u64>().ok().is_none_or(|id| id == 0)
        || joined_channel != Some(channel) {
        return Err("Entre no canal de voz antes de assistir.");
    }
    if !voice_verified {
        return Err("Transmissão indisponível: a participação na sessão de voz não foi verificada.");
    }
    Err("Transmissão indisponível: vínculo da identidade Native do participante não comprovado.")
}

fn share_screen_denial(
    user: Option<&str>, current_epoch: u64, ready: bool,
    joined_channel: Option<&str>, voice_phase: voice::AudioSessionPhase,
    voice_verified: bool, native_verified: bool,
    account: &str, epoch: u64, request: u64, channel: &str,
) -> Result<(), &'static str> {
    // The caller receives the same strict account/channel/epoch fences as Watch.
    // A ready voice session alone cannot authenticate a remote Native identity.
    if request == 0 || account.is_empty() || user != Some(account)
        || current_epoch != epoch || epoch == 0 || !ready {
        return Err("A sessão mudou. Abra o canal novamente.");
    }
    if channel.parse::<u64>().ok().is_none_or(|id| id == 0)
        || joined_channel != Some(channel) {
        return Err("Entre no canal de voz antes de transmitir.");
    }
    if !matches!(voice_phase, voice::AudioSessionPhase::Active) {
        return Err("Aguarde a autenticação DAVE e a conexão de voz.");
    }
    if !voice_verified {
        return Err("Transmissão indisponível: a participação na sessão de voz não foi verificada.");
    }
    if native_verified {
        Ok(()) // Admission only; media still must prove capture + RTP frames.
    } else {
        Err("Transmissão indisponível: identidade Native dos participantes ainda não autenticada.")
    }
}

async fn run(
    mut receive: mpsc::Receiver<Command>,
    send: mpsc::Sender<Event>,
    voice_status: tokio::sync::watch::Sender<voice::AudioSessionPhase>,
    wake: Arc<dyn Fn() + Send + Sync>,
    mut state: Session,
) {
    // JoinSet aborts remaining anonymous work when the worker closes. One request
    // at a time, independently of Gateway/voice heartbeats and logout commands.
    let mut invite_tasks = tokio::task::JoinSet::new();
    let mut rest_tasks = tokio::task::JoinSet::new();
    let mut rest_active:Option<(tokio::task::Id,RestCompletion)>=None;
    let mut rest_queue:VecDeque<RestJob>=VecDeque::new();
    let mut rest_generation=1u64;
    let mut local_login_tasks=tokio::task::JoinSet::new();
    let mut login_generation=1u64;
    let mut oauth_claim_tick=tokio::time::interval_at(
        tokio::time::Instant::now()+Duration::from_secs(3),
        Duration::from_secs(3),
    );
    oauth_claim_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if rest_tasks.is_empty() {
            if let Some(job)=rest_queue.pop_front() {
                let mut event=rest_failure_for(&job.command,"Não foi possível confirmar a operação. Confira a conversa antes de tentar novamente.");
                if let Event::HistoryPage{result,..}=&mut event{*result=Err(HistoryPageFailure::Network);}
                let failure=RestCompletion{account:job.account.clone(),epoch:job.epoch,generation:job.generation,event};
                #[cfg(test)]
                let panic_for_test=std::mem::take(&mut state.rest_panic_next);
                let handle=rest_tasks.spawn(async move{
                    #[cfg(test)]
                    if panic_for_test{panic!("synthetic REST task failure");}
                    execute_rest_job(job).await
                });
                rest_active=Some((handle.id(),failure));
            }
        }
        // Give expiration priority over queued commands/dispatches. The phase
        // watchdog already notified the UI if an earlier HTTP await crossed it.
        if state
            .pending_voice
            .as_ref()
            .is_some_and(PendingVoice::expired)
        {
            let event = fail_voice_context(&mut state, &voice_status, &wake).await;
            if !emit_session_event(&mut state, &send, &wake, event).await {
                break;
            }
            continue;
        }
        let event = tokio::select! {
            // Closing the UI must also stop pending authentication and connections.
            _ = send.closed() => break,
            _ = oauth_claim_tick.tick(), if state.native_identity.as_ref()
                .is_some_and(|enrollment| enrollment.auto_claim_until.is_some()
                    && enrollment.grant.is_none()) => {
                let pending=state.media_intent.clone();
                match pending {
                    Some(intent) if state.has_media_intent(&intent.account,
                        intent.epoch,&intent.channel) => {
                        let timed_out=state.native_identity.as_ref()
                            .and_then(|enrollment| enrollment.auto_claim_until)
                            .is_some_and(|deadline| Instant::now()>=deadline);
                        let result=if timed_out {
                            Err(SignallingError::Expired)
                        } else {
                            state.finish_native_identity(
                                &intent.account,intent.epoch,&intent.channel).await
                        };
                        match result {
                            Ok(NativeIdentityEvent::Bound) => {
                                let result=state.start_media_actor(&send,&wake)
                                    .map(|_| NativeIdentityEvent::Bound);
                                Some(Event::NativeIdentity {
                                    account:intent.account,epoch:intent.epoch,
                                    request:intent.request,
                                    channel:intent.channel,result,
                                })
                            },
                            Err(SignallingError::OAuthNotComplete)
                                if !timed_out => None,
                            Err(SignallingError::Network | SignallingError::Http)
                                if !timed_out => None,
                            Err(err) => {
                                let message=if timed_out {
                                    "A autorização Native expirou. Inicie Compartilhar ou Assistir novamente para gerar um link novo."
                                } else { native_identity_message(err) };
                                state.stop_native_identity();
                                Some(Event::NativeIdentity {
                                    account:intent.account,epoch:intent.epoch,
                                    request:intent.request,
                                    channel:intent.channel,result:Err(message),
                                })
                            },
                            Ok(NativeIdentityEvent::ConsentUrl(_)) => None,
                        }
                    },
                    _ => { state.stop_native_identity(); None },
                }
            },
            result = local_login_tasks.join_next(), if !local_login_tasks.is_empty() => {
                match result.and_then(Result::ok){
                    Some((generation,LocalLoginResult::Authenticated(policy,session))) if generation==login_generation=>{
                        state.policy=Some(policy);state.connect(session);None
                    },
                    Some((generation,LocalLoginResult::Failed(message))) if generation==login_generation=>
                        Some(Event::Failure(message)),
                    _=>None,
                }
            },
            result = invite_tasks.join_next(), if !invite_tasks.is_empty() => {
                match result.and_then(Result::ok) {
                    Some(event @ Event::InvitePreview{..})=>{
                        let current=match &event {
                            Event::InvitePreview{account,epoch,..}=>state.history_ready&&state.history_epoch==*epoch
                                &&state.user_id.as_deref()==Some(account.as_str()),
                            _=>false,
                        };
                        if current{Some(event)}else{None}
                    },
                    _=>None,
                }
            },
            result = rest_tasks.join_next_with_id(), if !rest_tasks.is_empty() => {
                let completion=match result {
                    Some(Ok((id,completion)))=>{
                        if rest_active.as_ref().is_some_and(|(active,_)|*active==id){rest_active=None;}
                        Some(completion)
                    },
                    Some(Err(_error))=>{
                        // REST jobs are strictly single-flight. A failed JoinSet
                        // task belongs to the only active request; avoid losing
                        // its correlated failure if the join error cannot be
                        // matched by task ID. Canceled generations clear
                        // rest_active before any stale join is observed.
                        rest_active.take().map(|(_,failure)|failure)
                    },
                    None=>None,
                };
                completion.and_then(|RestCompletion{account,epoch,generation,event}|{
                    (generation==rest_generation&&state.history_ready&&state.history_epoch==epoch
                        &&state.user_id==account&&state.rest.is_some()).then_some(event)
                })
            },
            command = receive.recv() => {
                let Some(command) = command else { break; };
                if matches!(&command,Command::Logout|Command::LoginCancel|Command::AuthCancel|Command::ForgetSaved{..}
                    |Command::Login{..}|Command::LiveStart{..}|Command::LiveRestore{..}|Command::LivePassword{..}) {
                    invite_tasks.abort_all();
                    rest_tasks.abort_all();rest_active=None;rest_queue.clear();
                    rest_generation=rest_generation.wrapping_add(1).max(1);
                    local_login_tasks.abort_all();
                    login_generation=login_generation.wrapping_add(1).max(1);
                }
                match command {
                    Command::SyncAudioState=>{
                        let settings=state.audio_control.settings();
                        if let (Some(guild),Some(gateway))=(&state.voice_guild,&state.gateway){
                            let channel=state.pending_voice.as_ref().map(|p|p.channel.clone()).or_else(||state.voice_channel.clone());
                            if let Some(channel)=channel{
                                gateway.update_voice_state(guild.clone(),Some(channel),settings.muted||settings.deafened,settings.deafened).await.err().map(|_|Event::AudioSettingsFailed("Ajuste de áudio aplicado localmente; não foi possível atualizar o estado no Gateway."))
                            }else{None}
                        }else{None}
                    },
                    Command::ForgetSaved {permit}=>{
                        state.close_memory().await;
                        state.vault_policy=Some(NetworkPolicy::manual_live(permit));
                        voice_status.send_replace(voice::AudioSessionPhase::Stopped);
                        if !emit(&send,&wake,Event::MemoryClosed).await{break;}
                        if !emit(&send,&wake,Event::AuthCleared).await{break;}
                        Some(state.clear_saved_session())
                    }
                    Command::SaveAccountAvatar{id,hash,rgba}=>{
                        if state.user_id.as_deref()==Some(id.as_str()) {
                            if let (Some(policy),Some(profile))=(state.policy.as_ref(),state.saved_account.as_ref()){
                                if profile.user.id==id&&profile.user.avatar==hash&&profile.thumbnail.is_none(){
                                    let mut updated=profile.clone();
                                    if updated.set_avatar(&rgba).is_ok()&&(state.vault.avatar)(policy,&updated).is_ok(){
                                        state.saved_account=Some(updated);state.saved_update=true;
                                    }
                                }
                            }
                        }
                        if state.saved_update {state.saved_update=false;Some(Event::SavedAccount(state.saved_account.clone()))}else{None}
                    }
                    Command::Logout => {
                        state.close_memory().await;
                        voice_status.send_replace(voice::AudioSessionPhase::Stopped);
                        if !emit(&send, &wake, Event::MemoryClosed).await { break; }
                        if !emit(&send, &wake, Event::AuthCleared).await { break; }
                        Some(state.clear_saved_session())
                    },
                    Command::Login { base, login, password } => {
                        state.close_memory().await;
                        if !emit(&send, &wake, Event::AuthCleared).await { break; }
                        let generation=login_generation;
                        local_login_tasks.spawn(async move{
                            (generation,local_login(base,login,password).await)
                        });None
                    },
                    Command::LiveStart { permit, persist } => {
                        state.close_memory().await;
                        let policy = NetworkPolicy::manual_live(permit);
                        state.vault_policy = Some(policy.clone());
                        state.policy = Some(policy.clone());
                        state.persist = persist;
                        state.auth = Some(remote_auth::start(policy));
                        None
                    },
                    Command::LivePassword{permit,login,password}=>{
                        state.close_memory().await;
                        let policy=NetworkPolicy::manual_live(permit);
                        state.vault_policy=Some(policy.clone());state.policy=Some(policy.clone());
                        state.persist=true;
                        state.auth=Some(crate::password_auth::start(policy,login,password));
                        None
                    },
                    Command::SubmitMfa{code,backup}=>{
                        if state.auth.as_ref().is_some_and(|auth|auth.submit_mfa(code,backup)){None}
                        else{Some(Event::Failure("A verificação expirou. Entre novamente para continuar."))}
                    },
                    Command::LiveRestore { permit } => {
                        state.close_memory().await;
                        let policy = NetworkPolicy::manual_live(permit);
                        state.vault_policy = Some(policy.clone());
                        state.policy = Some(policy.clone());
                        match (state.vault.restore)(&policy) {
                            Ok(Some(session)) => { state.remember_on_ready=true;state.connect(session); None },
                            Ok(None) => {
                                let _=(state.vault.clear_display)(&policy);
                                if !emit(&send,&wake,Event::SavedAccount(None)).await{break;}
                                Some(Event::Failure("Nenhuma sessão salva neste dispositivo. Adicione uma conta para entrar por QR."))
                            },
                            Err(_) => Some(Event::Failure("Não foi possível restaurar a sessão do keyring.")),
                        }
                    },
                    Command::CaptchaOpen => {
                        if state.auth.as_ref().is_some_and(|auth|auth.open_captcha()) {None}
                        else {Some(Event::Failure("A verificação expirou. Solicite um novo QR."))}
                    },
                    Command::LoginCancel => {
                        state.close_memory().await;
                        voice_status.send_replace(voice::AudioSessionPhase::Stopped);
                        if !emit(&send,&wake,Event::MemoryClosed).await {break;}
                        Some(Event::AuthCleared)
                    },
                    Command::AuthCancel => {
                        state.cancel_auth().await;
                        voice_status.send_replace(voice::AudioSessionPhase::Stopped);
                        if state.rest.is_none() { state.policy = None; }
                        Some(Event::AuthCleared)
                    },
                    Command::InvitePreview{account,epoch,request,code}=>{
                        let policy=state.policy.clone().filter(|_|state.history_ready&&state.history_epoch==epoch
                            &&state.user_id.as_deref()==Some(account.as_str())&&request!=0);
                        invite_tasks.abort_all();
                        if let Some(policy)=policy {
                            invite_tasks.spawn(async move {
                                let result=crate::invite_preview::fetch(policy,code).await;
                                Event::InvitePreview{account,epoch,request,result}
                            });None
                        }else{Some(Event::InvitePreview{account,epoch,request,result:Err(crate::invite_model::PreviewError::NotPermitted)})}
                    }
                    Command::MemberList{account,epoch,target}=>{
                        if state.history_ready&&state.history_epoch==epoch&&state.user_id.as_deref()==Some(account.as_str()) {
                            if let Some(gateway)=&state.gateway {
                                if gateway.member_list(target).await.is_err(){
                                    // A failed optional list request never tears down voice/login.
                                    Some(Event::Failure("Não foi possível atualizar a lista de membros. Reabra o canal para tentar novamente."))
                                }else{None}
                            }else{None}
                        }else{None}
                    }
                    Command::HistoryGetScope=>{
                        Some(Event::HistoryScope{account:if state.history_ready{state.user_id.clone()}else{None},epoch:state.history_epoch})
                    }
                    command @ (Command::OpenDmTracked{..}|Command::FetchPinsTracked{..}|Command::SetPinTracked{..}|Command::MessageActionTracked{..}|Command::ChannelAdmin{..}|Command::ChannelSetting{..}
                        |Command::OpenDm(_)|Command::FetchPins{..}|Command::SetPin{..}
                        |Command::MessageAction{..}|Command::HistoryPage{..}|Command::Fetch(_)
                        |Command::Send{..}|Command::Upload{..}|Command::UploadCaption{..}|Command::UploadReplyCaption{..}|Command::UploadManyCaption{..}
                        |Command::ForwardTracked{..}|Command::ForwardTrackedReviewed{..}|Command::FetchTracked{..}|Command::SendTracked{..}|Command::UploadTracked{..})=>{
                        match prepare_rest_job(&state,command){
                            Err(event)=>Some(event),
                            Ok(job) if rest_queue.len()+usize::from(!rest_tasks.is_empty())>=REST_PENDING_LIMIT=>{
                                Some(rest_rejected(job.command,"Há muitas operações pendentes. Aguarde antes de tentar novamente."))
                            },
                            Ok(mut job)=>{job.generation=rest_generation;rest_queue.push_back(job);None},
                        }
                    },
                    Command::VoiceJoin { guild, channel, capture, output } => {
                        let live = state.pairs_manual_voice();
                        if live && state.user_id.is_none() {
                            Some(Event::Failure("Aguarde READY antes de solicitar voz."))
                        } else {
                            let _ = state.leave_voice().await;
                            // Discard old queued voice credentials before the new opcode request.
                            // Other typed dispatches still reach the shared UI/model adapter.
                            for _ in 0..crate::protocol::EVENT_CAPACITY {
                                let queued = state.gateway.as_mut().and_then(|handle| handle.events.try_recv().ok());
                                let Some(queued) = queued else { break; };
                                if let Some(event) = handle_gateway_event(&mut state, queued, &voice_status, &wake).await {
                                    if !emit_session_event(&mut state, &send, &wake, event).await { break; }
                                }
                            }
                            if let Some(handle) = state.gateway.as_ref() {
                                let settings=state.audio_control.settings();
                                let (muted,deafened)=if live{(settings.muted||settings.deafened,settings.deafened)}else{(!capture,!output)};
                                match handle.update_voice_state(guild.clone(), Some(channel.clone()), muted,deafened).await {
                                    Ok(()) => {
                                        if live {
                                            if let Some(user) = state.user_id.clone() {
                                                let _ = state.audio.stop();
                                                state.voice_guild = Some(guild.clone());state.voice_channel=Some(channel.clone());
                                                voice_status.send_replace(voice::AudioSessionPhase::Negotiating);
                                                state.arm_voice_context(PendingVoice {
                                                    guild, channel, user, request: AudioStart { capture, output },
                                                    generation: state.voice_generation,
                                                    credentials: Arc::new(Mutex::new(VoiceCredentials::default())),
                                                    deadline: tokio::time::Instant::now() + VOICE_CONTEXT_WAIT,
                                                }, voice_status.clone(), wake.clone());
                                            }
                                        }
                                        None
                                    },
                                    Err(_) => Some(Event::Failure("Pedido de entrada em voz não enviado. Aguarde o Gateway estar pronto.")),
                                }
                            } else { Some(Event::Failure("Gateway autenticado necessário para solicitar voz.")) }
                        }
                    },
                    Command::VoiceProbe(endpoint) => {
                        let pcm: Vec<i16> = (0..voice::PCM_FRAME_LEN).map(|i| ((i as f32 * std::f32::consts::TAU * 440. / 48_000.).sin() * 5000.) as i16).collect();
                        match voice::run_loopback_voice_probe(&endpoint, &pcm, Duration::from_secs(3)).await {
                            Ok(report) => Some(Event::Voice { samples: report.decoded_samples, peak: report.decoded_peak }),
                            Err(_) => Some(Event::Failure("Teste de voz local falhou; conexão externa não foi tentada.")),
                        }
                    },
                    Command::VoiceStart { endpoint, capture, output } => {
                        if state.voice_guild.is_some() {
                            Some(Event::Failure("Encerre a solicitação de voz manual antes de iniciar o teste local."))
                        } else if state.voice_thread.as_ref().is_some_and(|thread| !thread.is_finished()) {
                            Some(Event::Failure("Uma sessão de voz local já está em andamento."))
                        } else {
                            if let Some(thread) = state.voice_thread.take() { let _ = thread.join(); }
                            let _ = state.audio.stop();
                            let (stop, receive_stop) = tokio::sync::watch::channel(false);
                            state.voice_stop = Some(stop);
                            let report = voice_status.clone(); let wake_voice = wake.clone();
                            state.voice_thread = Some(std::thread::Builder::new().name("native-voice".into()).spawn(move || {
                                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                                    let _ = runtime.block_on(voice::run_loopback_audio_session_observed(&endpoint, AudioStart { capture, output }, receive_stop, move |phase| { report.send_replace(phase); wake_voice(); }));
                                }
                            }).expect("create explicit voice owner"));
                            Some(Event::Audio(false))
                        }
                    },
                    Command::VoiceStop => {
                        let result = state.leave_voice().await;
                        voice_status.send_replace(voice::AudioSessionPhase::Stopped);
                        result.err().map(Event::Failure)
                    },
                    Command::BeginNativeIdentity { account, epoch, request, channel } => {
                        let mut result = if state.has_exact_media_intent(&account,epoch,request,&channel) {
                            state.begin_native_identity(&account, epoch, &channel)
                                .await.map_err(native_identity_message)
                        } else { Err("A solicitação de transmissão foi cancelada.") };
                        if matches!(result,Ok(NativeIdentityEvent::Bound)) {
                            if let Err(error)=state.start_media_actor(&send,&wake) {
                                result=Err(error);
                            }
                        }
                        Some(Event::NativeIdentity { account, epoch, request, channel, result })
                    },
                    Command::CompleteNativeIdentity { account, epoch, request, channel } => {
                        let mut result = if state.has_exact_media_intent(&account,epoch,request,&channel) {
                            state.finish_native_identity(&account, epoch, &channel)
                                .await.map_err(native_identity_message)
                        } else { Err("A solicitação de transmissão foi cancelada.") };
                        if matches!(result,Ok(NativeIdentityEvent::Bound)) {
                            if let Err(error)=state.start_media_actor(&send,&wake) {
                                result=Err(error);
                            }
                        }
                        Some(Event::NativeIdentity { account, epoch, request, channel, result })
                    },
                    Command::EnableNativeOAuthAutoClaim { account, epoch, request, channel } => {
                        if state.has_exact_media_intent(&account,epoch,request,&channel)
                            && state.user_id.as_deref()==Some(account.as_str())
                            && state.history_epoch==epoch
                            && state.voice_channel.as_deref()==Some(channel.as_str()) {
                            if let Some(enrollment)=state.native_identity.as_mut() {
                                if enrollment.grant.is_none()
                                    && enrollment.session.account_epoch==epoch
                                    && enrollment.session.room.channel.to_string()==channel {
                                    enrollment.auto_claim_until=Some(
                                        Instant::now()+Duration::from_secs(165));
                                }
                            }
                        }
                        None
                    },
                    Command::RevokeNativeIdentity { account, epoch, request, channel } => {
                        // A late dialog-close from the previous request cannot
                        // revoke the new Share/Watch in the same voice channel.
                        state.cancel_media_intent(&account,epoch,request,&channel);
                        None
                    },
                    Command::StopNativeMedia { account, epoch, request, channel } => {
                        // Stop is valid only in the original authenticated
                        // account/channel. In-flight relays and frame callbacks
                        // must separately fence the exact request/stream.
                        state.cancel_media_intent(&account,epoch,request,&channel);
                        None
                    },
                    Command::WatchRequest { account, epoch, request, channel } => {
                        state.register_media_intent_mode(&account,epoch,request,&channel,
                            NativeMediaMode::Watch);
                        let voice_verified=state.authenticated_voice_membership().is_some();
                        let result = screen_share_denial(
                            state.user_id.as_deref(), state.history_epoch, state.history_ready,
                            state.voice_channel.as_deref(), voice_verified, &account, epoch, request, &channel,
                        );
                        // A missing remote Native binding is resolved only
                        // after browser OAuth/issuer + relay discovery, not an
                        // immediate error before that flow can run.
                        if state.has_media_intent(&account,epoch,&channel)
                            && voice_verified
                            && request!=0 {
                            None
                        } else {
                            Some(Event::Watch { account, epoch, request, channel, result })
                        }
                    },
                    Command::ShareRequest { account, epoch, request, channel } => {
                        state.register_media_intent_mode(&account,epoch,request,&channel,
                            NativeMediaMode::Share);
                        state.reconcile_native_membership();
                        let voice_verified=state.authenticated_voice_membership().is_some();
                        let native_verified=state.native_self_verified();
                        let result = share_screen_denial(
                            state.user_id.as_deref(), state.history_epoch, state.history_ready,
                            state.voice_channel.as_deref(), *voice_status.borrow(), voice_verified, native_verified,
                            &account, epoch, request, &channel,
                        );
                        if state.has_media_intent(&account,epoch,&channel)
                            && voice_verified
                            && matches!(*voice_status.borrow(),voice::AudioSessionPhase::Active) {
                            None // awaiting explicit identity consent / owner
                        } else {
                            Some(Event::Share { account, epoch, request, channel, result })
                        }
                    },
                    Command::AudioStart { capture, output } => {
                        match state.audio.start_explicit(AudioStart { capture, output }) {
                            Ok(()) => Some(Event::Audio(state.audio.is_running())),
                            Err(_) => Some(Event::Failure("Não foi possível abrir o dispositivo de áudio solicitado.")),
                        }
                    },
                    Command::AudioStop => { let _ = state.audio.stop(); Some(Event::Audio(false)) },
                }
            },
            incoming = async { match state.auth.as_mut() { Some(auth) => auth.events.recv().await, None => std::future::pending().await } } => {
                match incoming {
                    Some(AuthEvent::MfaReady{methods,rejected})=>Some(Event::MfaReady{methods,rejected}),
                    Some(AuthEvent::CaptchaReady) => Some(Event::CaptchaReady),
                    Some(AuthEvent::Phase(phase)) => Some(Event::SessionProgress(phase)),
                    Some(AuthEvent::QrFingerprint(fingerprint)) => Some(Event::QrFingerprint(fingerprint)),
                    Some(AuthEvent::Scanned(user)) => Some(Event::AuthScanned(user)),
                    Some(AuthEvent::Authenticated(session)) => {
                        local_login_tasks.abort_all();
                        rest_tasks.abort_all();rest_active=None;rest_queue.clear();
                        rest_generation=rest_generation.wrapping_add(1).max(1);
                        login_generation=login_generation.wrapping_add(1).max(1);
                        state.auth = None;
                        state.connect(session);
                        Some(Event::QrClosed)
                    },
                    Some(AuthEvent::Failed(failure)) => {
                        state.cancel_auth().await;
                        state.policy = None;
                        if !emit(&send, &wake, Event::AuthCleared).await { break; }
                        Some(Event::AuthFailed(failure))
                    },
                    Some(AuthEvent::Closed) | None => {
                        state.cancel_auth().await; state.policy = None;
                        Some(Event::AuthCleared)
                    },
                }
            },
            progress = async { match state.login_progress.as_mut() {
                Some(receive) => receive.recv().await, None => std::future::pending().await } } => {
                match progress {Some(phase)=>Some(Event::SessionProgress(phase)),None=>{state.login_progress=None;None}}
            },
            result = async { match state.connecting.as_mut() { Some(task) => task.await, None => std::future::pending().await } } => {
                state.connecting = None;
                let persist = std::mem::take(&mut state.persist);
                match result {
                    Ok(Ok((client, handle, session))) => {
                        state.rest = Some(client); state.gateway = Some(handle);
                        if persist {
                            match state.policy.as_ref() {
                                Some(policy) if policy.is_live() => {
                                    state.pending_persist = Some(session);
                                    None
                                },
                                _ => Some(Event::Failure("Persistência não permitida nesta policy.")),
                            }
                        } else { None }
                    },
                    Ok(Err(failure)) => { state.pending_persist = None; state.policy = None; state.login_progress=None; Some(Event::AuthFailed(failure)) },
                    Err(_) => { state.pending_persist = None; state.policy = None; state.login_progress=None;
                        Some(Event::AuthFailed(remote_auth::AuthFailure{phase:remote_auth::AuthPhase::GatewayWsConnect,error:remote_auth::AuthError::Transport})) },
                }
            },
            result = async {
                match state.voice_done.as_mut() {
                    Some(done) => done.await,
                    None => std::future::pending().await,
                }
            } => {
                state.voice_done = None;
                match result {
                    Ok((generation, result)) if generation == state.voice_generation => {
                        let leave = state.leave_voice().await;
                        match result {
                            Err(failure) => Some(Event::VoiceFailed(failure)),
                            Ok(()) => leave.err().map(Event::Failure),
                        }
                    },
                    Err(_) => {
                        let _ = state.leave_voice().await;
                        voice_status.send_replace(voice::AudioSessionPhase::Failed);
                        Some(Event::VoiceFailed(voice_session::VoiceFailure::owner()))
                    },
                    _ => None,
                }
            },
            _ = async {
                match state.pending_voice.as_ref() {
                    Some(pending) => tokio::time::sleep_until(pending.deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                Some(fail_voice_context(&mut state, &voice_status, &wake).await)
            },
            change = async {
                match state.voice_membership.as_mut() {
                    Some(receiver) => receiver.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                let previous = state.native_identity.as_ref().and_then(|enrollment|
                    Some((state.user_id.clone()?, enrollment.session.account_epoch,
                        state.voice_channel.clone()?)));
                if change.is_err() {
                    // The authenticated voice owner is gone: its final
                    // cached watch value is no longer admissible.
                    state.stop_native_identity_for_epoch_change();
                    state.voice_membership = None;
                } else {
                    state.reconcile_native_membership();
                }
                if state.native_identity.is_none() {
                    previous.map(|(account,epoch,channel)|
                        Event::NativeIdentityInvalidated { account,epoch,channel })
                } else {
                    None
                }
            },
            incoming = async { match state.gateway.as_mut() { Some(handle) => handle.next_event().await, None => std::future::pending().await } } => {
                match incoming {
                    Some(GatewayEvent::HeartbeatAck) => None,
                    Some(event) => {
                        if matches!(&event,GatewayEvent::Ready(_)|GatewayEvent::Reconnecting) {
                            invite_tasks.abort_all();rest_tasks.abort_all();rest_active=None;rest_queue.clear();
                            local_login_tasks.abort_all();
                            rest_generation=rest_generation.wrapping_add(1).max(1);
                            login_generation=login_generation.wrapping_add(1).max(1);
                        }
                        if matches!(&event,GatewayEvent::Ready(_)) {
                            if let Some(progress)=state.login_progress.as_mut() {
                                while let Ok(phase)=progress.try_recv() {
                                    if !emit(&send,&wake,Event::SessionProgress(phase)).await {break;}
                                }
                            }
                        }
                        handle_gateway_event(&mut state, event, &voice_status, &wake).await
                    },
                    None => {
                        rest_tasks.abort_all();rest_active=None;rest_queue.clear();
                        local_login_tasks.abort_all();
                        rest_generation=rest_generation.wrapping_add(1).max(1);
                        login_generation=login_generation.wrapping_add(1).max(1);
                        let failure = if let Some(handle)=state.gateway.as_mut() {
                            let phase=*handle.phase.borrow();
                            handle.finish().await.err().map(|error|remote_auth::AuthFailure{phase,error:error.auth_error()})
                        } else {None};
                        state.close_memory().await;
                        voice_status.send_replace(voice::AudioSessionPhase::Stopped);
                        if !emit(&send, &wake, Event::MemoryClosed).await { break; }
                        Some(if let Some(failure)=failure {Event::AuthFailed(failure)}else{Event::Failure("Gateway encerrou a sessão em memória.")})
                    },
                }
            },
        };
        if let Some(event) = event {
            if !emit_session_event(&mut state, &send, &wake, event).await {
                break;
            }
        }
    }
    rest_tasks.abort_all();drop(rest_active);rest_queue.clear();
    local_login_tasks.abort_all();
    invite_tasks.abort_all();
    state.close_memory().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_share_prepares_near_expiring_grant_without_extending_ttl() {
        let now=1_000_000u64;
        assert!(!native_grant_needs_resume(now+30_001,now));
        assert!(native_grant_needs_resume(now+30_000,now));
        assert!(native_grant_needs_resume(now+1,now));
        assert!(native_grant_needs_resume(now,now));
        assert!(native_grant_needs_resume(now-1,now));
        assert!(native_grant_needs_resume(u64::MAX,u64::MAX-10));
        // Restart only near expiry; the decision never changes the grant.
        assert_eq!(NATIVE_GRANT_PREP_WINDOW_MS,30_000);
    }
    #[test]
    fn media_stop_is_scoped_to_the_exact_request_and_does_not_cancel_a_newer_attempt() {
        let mut state=Session::new(Vault::default());
        state.user_id=Some("10".into());
        state.history_ready=true;
        state.history_epoch=7;
        state.voice_channel=Some("500".into());
        state.register_media_intent("10",7,41,"500");
        assert!(state.has_media_intent("10",7,"500"));
        assert!(state.has_exact_media_intent("10",7,41,"500"));
        // The newer request supersedes the old one before its Stop arrives.
        state.register_media_intent("10",7,42,"500");
        assert!(!state.has_exact_media_intent("10",7,41,"500"),
            "old OAuth begin/claim/revoke cannot touch a newer request");
        assert!(state.has_exact_media_intent("10",7,42,"500"));
        assert!(!state.cancel_media_intent("10",7,41,"500"));
        assert!(!state.cancel_media_intent("11",7,42,"500"));
        assert!(!state.cancel_media_intent("10",8,42,"500"));
        assert!(!state.cancel_media_intent("10",7,42,"501"));
        assert!(!state.cancel_media_intent("10",7,0,"500"));
        assert!(state.has_media_intent("10",7,"500"));
        assert!(state.cancel_media_intent("10",7,42,"500"));
        assert!(!state.has_media_intent("10",7,"500"));
        assert!(!state.cancel_media_intent("10",7,42,"500"));
        // Queued OAuth callbacks after Stop cannot restart identity enrolment.
        state.register_media_intent("10",7,43,"501");
        assert!(!state.has_media_intent("10",7,"501"));
        state.register_media_intent("10",7,43,"500");
        state.stop_voice();
        assert!(!state.has_media_intent("10",7,"500"));
    }
    #[test]
    fn native_oauth_commands_are_fenced_by_request_across_share_watch_switches() {
        let mut state=Session::new(Vault::default());
        state.user_id=Some("10".into());
        state.history_ready=true;
        state.history_epoch=7;
        state.voice_channel=Some("500".into());
        state.register_media_intent_mode("10",7,91,"500",NativeMediaMode::Share);
        assert!(state.has_exact_media_intent("10",7,91,"500"));
        state.register_media_intent_mode("10",7,92,"500",NativeMediaMode::Watch);
        assert!(!state.has_exact_media_intent("10",7,91,"500"),
            "late Share OAuth event must not authenticate or revoke Watch");
        assert!(!state.cancel_media_intent("10",7,91,"500"),
            "closing the previous consent dialog must not cancel Watch");
        assert!(state.has_exact_media_intent("10",7,92,"500"));
        assert!(!state.has_exact_media_intent("10",7,92,"501"));
        assert!(!state.has_exact_media_intent("10",8,92,"500"));
        assert!(state.cancel_media_intent("10",7,92,"500"));
        assert!(!state.has_exact_media_intent("10",7,92,"500"));
    }
    #[tokio::test]
    async fn retired_media_lease_does_not_revoke_valid_oauth_authority() {
        use ring::{rand::SystemRandom, signature::{self, KeyPair}};
        let mut state=Session::new(Vault::default());
        state.user_id=Some("44".into());
        state.history_epoch=8;
        state.history_ready=true;
        state.voice_generation=2;
        state.voice_guild=Some("30".into());
        state.voice_channel=Some("31".into());

        let key=signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let issuer=signature::Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let authority_key: [u8;32]=issuer.public_key().as_ref().try_into().unwrap();
        let audience=[7;32];
        let identity=Arc::new(BoundNativeIdentity::new_ephemeral().unwrap());
        let binding=identity.binding();
        let scope=BindingSession {
            account_id:44,account_epoch:8,voice_generation:2,dave_revision:1,
            room:discord_native_media::discovery::VoiceRoom {
                guild:30,channel:31,room:[2;16],call:[3;16],generation:4,epoch:5,
            },
        };
        let now=crate::signalling_client::now_ms().unwrap();
        let mut grant=AuthorityAttestation {
            version:crate::voice_identity::AUTHORITY_BINDING_VERSION,
            user_id:44,peer:binding.peer,signing_public_key:binding.signing_public_key,
            room:scope.room.into(),audience,issued_ms:now-60_000,
            expires_ms:now+20_000,nonce:[9;16],signature:[0;64],
        };
        let signed=grant.signing_message();
        grant.signature.copy_from_slice(issuer.sign(&signed).as_ref());
        // Fake issuer: one real HTTP loopback resume with a newly issued
        // signed attestation; no Discord OAuth, portal, capture or profile.
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address=listener.local_addr().unwrap();
        let mut renewed=grant.clone();
        renewed.issued_ms=now-3_000;
        renewed.expires_ms=now+90_000;
        renewed.nonce=[10;16];
        let renewed_message=renewed.signing_message();
        renewed.signature.copy_from_slice(issuer.sign(&renewed_message).as_ref());
        let renewed_expiry=renewed.expires_ms;
        let response_resume=serde_json::json!({"attestation": renewed}).to_string();
        let mut prepared=renewed;
        // The issuer may rotate twice within one clock millisecond. Nonce
        // changes must still be accepted and the old claim retired.
        prepared.issued_ms=now-3_000;
        prepared.nonce=[11;16];
        let prepared_message=prepared.signing_message();
        prepared.signature.copy_from_slice(issuer.sign(&prepared_message).as_ref());
        let response_prepare=serde_json::json!({"attestation": prepared}).to_string();
        let server=tokio::spawn(async move {
            use tokio::io::{AsyncReadExt,AsyncWriteExt};
            for (path,response) in [
                ("/v1/identity/resume",response_resume),
                ("/v1/identity/prepare",response_prepare),
            ] {
                let (mut socket,_) = listener.accept().await.unwrap();
                let mut request=[0u8;4096];
                let size=socket.read(&mut request).await.unwrap();
                assert!(String::from_utf8_lossy(&request[..size])
                    .starts_with(format!("POST {path} ").as_str()),
                    "one resume then exactly one prepare for the fresh attempt");
                let wire=format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    response.len(),response);
                socket.write_all(wire.as_bytes()).await.unwrap();
            }
            assert!(tokio::time::timeout(Duration::from_millis(80),listener.accept())
                .await.is_err(),"duplicate Begin must not prepare twice");
        });
        let mut bridge=IdentityBridge::new(authority_key,audience);
        bridge.replace_session(scope);
        bridge.observe(grant.clone(),now).unwrap();
        let facts=voice_session::VoiceMembershipFacts {
            guild_id:30,channel_id:31,self_id:44,connected:vec![44],
            dave_version:Some(crate::dave::DAVE_PROTOCOL_VERSION),revision:1,
        };
        let (voice_owner,receiver)=tokio::sync::watch::channel(Some(facts));
        let snapshot=receiver.clone();
        let authority=Arc::new(RevocableNativeBindingAuthority::new(
            bridge.clone(),move || snapshot.has_changed().ok()
                .and_then(|_|snapshot.borrow().clone()).map(|facts|(scope,facts)),
        ));
        let config=SignallingConfig::loopback(
            &format!("http://{address}/"),authority_key,audience).unwrap();
        state.native_identity=Some(NativeEnrollment {
            session:scope,
            client:SignallingClient::new_loopback(config).unwrap(),
            identity,bridge,authority:authority.clone(),relay_lease:None,
            flow:IdentityStart {
                flow_id:[1;16],challenge:[2;16],authorization_url:"synthetic".into(),
                expires_ms:now+175_000,
            },
            grant:Some(NativeGrantState::new(grant)),auto_claim_until:None,
            prepared_attempt:None,media_ever_started:false,
        });
        state.voice_membership=Some(receiver);
        assert!(state.native_self_verified(),"test grant must be DAVE-bound");

        state.register_media_intent_mode("44",8,91,"31",NativeMediaMode::Share);
        let old=state.native_relay_lease("44",8,"31").unwrap();
        state.native_identity.as_mut().unwrap().media_ever_started=true;
        state.native_identity.as_mut().unwrap().prepared_attempt=Some(91);
        assert!(old.valid());
        assert!(matches!(
            state.begin_native_identity("44",8,"31").await,
            Ok(NativeIdentityEvent::Bound)),
            "same live request must not rotate even near expiry");
        assert!(state.cancel_media_intent("44",8,91,"31"));
        assert!(!old.valid(),"Stop must immediately retire the old signalling lease");
        assert!(state.native_self_verified(),"Stop must not revoke a valid OAuth grant");
        assert!(!*authority.subscribe_revocation().borrow());

        state.register_media_intent_mode("44",8,92,"31",NativeMediaMode::Watch);
        let next=state.native_relay_lease("44",8,"31").unwrap();
        state.native_identity.as_mut().unwrap().prepared_attempt=Some(92);
        assert!(next.valid());
        assert!(!Arc::ptr_eq(&old,&next),"new attempt gets a fresh relay lease");
        assert!(!state.cancel_media_intent("44",8,91,"31"));
        assert!(next.valid(),"stale Stop cannot retire newer Watch");

        state.register_media_intent_mode("44",8,93,"31",NativeMediaMode::Share);
        assert!(!next.valid(),"role switch retires Watch lease synchronously");
        assert!(state.native_self_verified(),"role switch retains only OAuth authorization");
        assert!(matches!(
            state.begin_native_identity("44",8,"31").await,
            Ok(NativeIdentityEvent::Bound)),
            "a grant near expiry must resume once without a fresh OAuth link");
        assert_eq!(state.native_identity.as_ref().unwrap().grant.as_ref().unwrap().snapshot().unwrap().nonce,
            [10;16],"only the newly signed grant can be used after resume");
        let third=state.native_relay_lease("44",8,"31").unwrap();
        assert!(third.valid());
        state.register_media_intent_mode("44",8,94,"31",NativeMediaMode::Watch);
        assert!(!third.valid(),"new Watch must retire the old Share lease");
        assert!(matches!(
            state.begin_native_identity("44",8,"31").await,
            Ok(NativeIdentityEvent::Bound)),
            "a still-valid reused grant must purge the previous mailbox");
        assert!(matches!(
            state.begin_native_identity("44",8,"31").await,
            Ok(NativeIdentityEvent::Bound)),
            "duplicate Begin must not send another prepare request");
        let latest=state.native_identity.as_ref().unwrap().grant.as_ref().unwrap().snapshot().unwrap();
        assert_eq!(latest.nonce,[11;16],"prepare must rotate the grant nonce");
        assert_eq!(latest.expires_ms,renewed_expiry,
            "prepare must not extend the resume grant TTL");
        let fourth=state.native_relay_lease("44",8,"31").unwrap();
        assert!(fourth.valid());
        server.await.unwrap();
        state.native_identity.as_mut().unwrap().flow.expires_ms=now-1;
        assert!(!state.retire_expired_pending_native_flow(now),
            "an expired browser URL must never delete legitimately granted OAuth");
        assert!(state.native_self_verified());

        voice_owner.send_replace(None);
        state.reconcile_native_membership();
        assert!(state.native_identity.is_none(),"voice loss revokes identity");
        assert!(!fourth.valid(),"voice loss also terminates active media lease");
        assert!(!state.has_exact_media_intent("44",8,93,"32"));
    }
    #[test]
    fn expired_and_unowned_intents_cannot_replace_the_active_scope() {
        let mut state=Session::new(Vault::default());
        state.user_id=Some("10".into());
        state.history_ready=true;
        state.history_epoch=7;
        state.voice_channel=Some("500".into());
        state.register_media_intent("10",7,1,"500");
        for (account,epoch,request,channel) in [
            ("11",7,2,"500"),("10",8,2,"500"),("10",7,0,"500"),
            ("10",7,2,"501"),("10",7,2,"abc"),
        ] {
            state.register_media_intent(account,epoch,request,channel);
            assert!(state.media_intent.as_ref().unwrap().matches("10",7,1,"500"));
        }
        assert!(state.cancel_media_intent("10",7,1,"500"));
    }
    #[test]
    fn go_live_watch_intent_is_scoped_and_does_not_grant_media() {
        let check = |account, epoch, request, channel| screen_share_denial(
            Some("10"), 7, true, Some("500"), false, account, epoch, request, channel,
        );
        assert_eq!(check("other",7,1,"500"),Err("A sessão mudou. Abra o canal novamente."));
        assert_eq!(check("10",6,1,"500"),Err("A sessão mudou. Abra o canal novamente."));
        assert_eq!(check("10",7,0,"500"),Err("A sessão mudou. Abra o canal novamente."));
        assert_eq!(check("10",7,1,"501"),Err("Entre no canal de voz antes de assistir."));
        assert_eq!(check("10",7,1,"bad"),Err("Entre no canal de voz antes de assistir."));
        assert_eq!(check("10",7,1,"500"),Err("Transmissão indisponível: a participação na sessão de voz não foi verificada."));
        assert!(screen_share_denial(Some("10"),7,false,Some("500"),false,"10",7,1,"500").is_err());
        assert!(screen_share_denial(Some("10"),7,true,None,false,"10",7,1,"500").is_err());
        assert_eq!(screen_share_denial(Some("10"),7,true,Some("500"),true,"10",7,1,"500"),
            Err("Transmissão indisponível: vínculo da identidade Native do participante não comprovado."));
    }
    #[test]
    fn share_intent_never_starts_capture_from_unverified_voice_membership() {
        let check = |account, epoch, request, channel, phase| share_screen_denial(
            Some("10"),7,true,Some("500"),phase,true,false,account,epoch,request,channel);
        let active=voice::AudioSessionPhase::Active;
        assert_eq!(check("10",7,1,"500",active),
            Err("Transmissão indisponível: identidade Native dos participantes ainda não autenticada."));
        assert_eq!(check("other",7,1,"500",active),Err("A sessão mudou. Abra o canal novamente."));
        assert_eq!(check("10",6,1,"500",active),Err("A sessão mudou. Abra o canal novamente."));
        assert_eq!(check("10",7,0,"500",active),Err("A sessão mudou. Abra o canal novamente."));
        assert_eq!(check("10",7,1,"501",active),Err("Entre no canal de voz antes de transmitir."));
        assert_eq!(check("10",7,1,"500",voice::AudioSessionPhase::Negotiating),
            Err("Aguarde a autenticação DAVE e a conexão de voz."));
        assert_eq!(share_screen_denial(Some("10"),7,true,Some("500"),active,false,false,"10",7,1,"500"),
            Err("Transmissão indisponível: a participação na sessão de voz não foi verificada."));
        // Only a separately verified Native claim can pass the intent fence.
        // Success here never asserts a captured or decoded media frame.
        assert_eq!(share_screen_denial(Some("10"),7,true,Some("500"),active,true,true,"10",7,1,"500"),Ok(()));
        assert!(share_screen_denial(Some("10"),8,true,Some("500"),active,true,true,"10",7,1,"500").is_err());
    }
    #[test]
    fn voice_membership_facts_are_current_session_only_and_never_authorize_native_keys() {
        let mut state=Session::new(fixture_vault(clear_succeeds));
        state.user_id=Some("10".into());
        state.voice_guild=Some("200".into());
        state.voice_channel=Some("500".into());
        let facts=voice_session::VoiceMembershipFacts{
            guild_id:200,channel_id:500,self_id:10,connected:vec![10,11],
            dave_version:Some(crate::dave::DAVE_PROTOCOL_VERSION),
            revision:1,
        };
        let (publisher,receiver)=tokio::sync::watch::channel(Some(facts.clone()));
        state.voice_membership=Some(receiver);
        assert_eq!(state.authenticated_voice_membership(),Some(facts.clone()));
        state.voice_channel=Some("501".into());
        assert!(state.authenticated_voice_membership().is_none());
        state.voice_channel=Some("500".into());
        state.user_id=Some("11".into());
        assert!(state.authenticated_voice_membership().is_none());
        state.user_id=Some("10".into());
        publisher.send_replace(None);
        assert!(state.authenticated_voice_membership().is_none());
        publisher.send_replace(Some(facts));
        state.stop_voice();
        assert!(state.authenticated_voice_membership().is_none());
        // The only authenticated user-ID fact still lacks a Native Ed25519
        // binding; a share request after DAVE becomes active must deny.
        assert!(share_screen_denial(Some("10"),7,true,Some("500"),voice::AudioSessionPhase::Active,
            true,false,"10",7,1,"500").is_err());
    }
    #[tokio::test]
    async fn invite_preview_worker_fences_identity_and_does_not_block_scope_commands() {
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        tokio::task::LocalSet::new().run_until(async {
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut state=Session::new(fixture_vault(clear_succeeds));
        state.policy=Some(NetworkPolicy::loopback(&format!("http://{}/api/v10/",listener.local_addr().unwrap())).unwrap());
        state.user_id=Some("10".into());state.history_epoch=7;state.history_ready=true;
        let (commands,receive)=mpsc::channel(16);let (send,mut events)=mpsc::channel(16);
        let (voice_status,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let worker=tokio::task::spawn_local(run(receive,send,voice_status,Arc::new(||{}),state));
        let code=crate::invite_model::parse_invite("Ab_12").unwrap();
        for (account,epoch,request) in [("other",7,1),("10",6,2),("10",7,0)] {
            commands.send(Command::InvitePreview{account:account.into(),epoch,request,code:code.clone()}).await.unwrap();
            assert!(matches!(events.recv().await,Some(Event::InvitePreview{result:Err(crate::invite_model::PreviewError::NotPermitted),..})));
        }
        assert!(tokio::time::timeout(Duration::from_millis(20),listener.accept()).await.is_err());
        commands.send(Command::InvitePreview{account:"10".into(),epoch:7,request:3,code}).await.unwrap();
        let (mut socket,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
        let mut request=Vec::new();while !request.ends_with(b"\r\n\r\n") {let mut b=[0];socket.read_exact(&mut b).await.unwrap();request.push(b[0]);assert!(request.len()<8192);}
        commands.send(Command::HistoryGetScope).await.unwrap();
        assert!(matches!(tokio::time::timeout(Duration::from_secs(1),events.recv()).await.unwrap(),Some(Event::HistoryScope{epoch:7,..})));
        let body=r#"{"type":0,"code":"Ab_12","guild":{"id":"99","name":"Fixture"}}"#;
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::InvitePreview{account,epoch:7,request:3,result:Ok(_),..})if account=="10"));
        commands.send(Command::InvitePreview{account:"10".into(),epoch:7,request:4,code:crate::invite_model::parse_invite("Ab_12").unwrap()}).await.unwrap();
        let (mut pending,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
        let mut header=Vec::new();while !header.ends_with(b"\r\n\r\n") {let mut b=[0];pending.read_exact(&mut b).await.unwrap();header.push(b[0]);assert!(header.len()<8192);}
        commands.send(Command::Logout).await.unwrap();
        let mut byte=[0];assert_eq!(tokio::time::timeout(Duration::from_secs(1),pending.read(&mut byte)).await.unwrap().unwrap(),0);
        drop(commands);tokio::time::timeout(Duration::from_secs(2),worker).await.unwrap().unwrap();
        }).await;
    }

    #[tokio::test]
    async fn channel_mutations_do_not_block_commands_and_abort_on_logout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::task::LocalSet::new().run_until(async {
            for admin in [false, true] {
                let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let base=format!("http://{}/",listener.local_addr().unwrap());
                let mut state=Session::new(fixture_vault(clear_succeeds));
                state.user_id=Some("10".into());
                state.history_epoch=7;
                state.history_ready=true;
                state.rest=Some(RestClient::new(&base).unwrap().with_session(
                    AuthSession::new("synthetic-channel-token").unwrap()));
                let (commands,receive)=mpsc::channel(16);
                let (send,mut events)=mpsc::channel(16);
                let (voice_status,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
                let worker=tokio::task::spawn_local(run(receive,send,voice_status,Arc::new(||{}),state));
                let mutation=|request| if admin {
                    Command::ChannelAdmin{account:"10".into(),epoch:7,request,
                        operation:crate::channel_admin::Operation::Rename{guild:"10".into(),channel:"100".into(),
                            kind:0,name:"New name".into()}}
                } else {
                    Command::ChannelSetting{account:"10".into(),epoch:7,request,
                        edit:crate::channel_settings::Edit{guild:"10".into(),channel:"100".into(),kind:0,
                            setting:crate::channel_settings::Setting::Slowmode(5)}}
                };
                commands.send(mutation(1)).await.unwrap();
                let (mut socket,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
                let mut request=Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte=[0];socket.read_exact(&mut byte).await.unwrap();request.push(byte[0]);
                    assert!(request.len()<8192);
                }
                assert!(request.starts_with(b"PATCH /channels/100 HTTP/1.1\r\n"));
                commands.send(Command::HistoryGetScope).await.unwrap();
                assert!(matches!(tokio::time::timeout(Duration::from_secs(1),events.recv()).await.unwrap(),
                    Some(Event::HistoryScope{account:Some(account),epoch:7}) if account=="10"));
                let body=if admin {
                    r#"{"id":"100","guild_id":"10","type":0,"name":"New name"}"#
                }else{
                    r#"{"id":"100","guild_id":"10","type":0,"rate_limit_per_user":5}"#
                };
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
                drop(socket);
                let result=tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap();
                assert!(matches!(result.as_ref(),Some(Event::ChannelAdmin{account,epoch:7,request:1,result:Ok(()),..})
                    if admin&&account=="10") || matches!(result.as_ref(),Some(Event::ChannelSetting{account,epoch:7,request:1,result:Ok(()),..})
                    if !admin&&account=="10"));
                commands.send(mutation(2)).await.unwrap();
                let (mut waiting,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
                let mut pending_head=Vec::new();
                while !pending_head.ends_with(b"\r\n\r\n"){
                    let mut byte=[0];waiting.read_exact(&mut byte).await.unwrap();pending_head.push(byte[0]);
                    assert!(pending_head.len()<8192);
                }
                let headers=String::from_utf8_lossy(&pending_head);
                let body_len=headers.lines().find_map(|line|line.to_ascii_lowercase()
                    .strip_prefix("content-length: ").and_then(|n|n.trim().parse::<usize>().ok())).unwrap();
                assert!(body_len<8192);
                let mut body=vec![0;body_len];waiting.read_exact(&mut body).await.unwrap();
                // Regression: the old worker waited on RestClient::serial here.
                // Queue another authenticated REST command while the PATCH is
                // held open, then require scope and logout to stay responsive.
                commands.send(Command::Fetch("100".into())).await.unwrap();
                commands.send(Command::HistoryGetScope).await.unwrap();
                assert!(matches!(tokio::time::timeout(Duration::from_millis(800),events.recv()).await.unwrap(),
                    Some(Event::HistoryScope{account:Some(account),epoch:7}) if account=="10"));
                commands.send(Command::Logout).await.unwrap();
                assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::MemoryClosed)));
                assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::AuthCleared)));
                assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::LoggedOut)));
                let mut byte=[0];
                assert_eq!(tokio::time::timeout(Duration::from_secs(2),waiting.read(&mut byte)).await.unwrap().unwrap(),0,
                    "pending authenticated channel HTTP must close when logging out");
                assert!(events.try_recv().is_err(),"late mutation result after logout");
                assert!(tokio::time::timeout(Duration::from_millis(30),listener.accept()).await.is_err(),
                    "queued REST must never run after logout");
                drop(commands);
                tokio::time::timeout(Duration::from_secs(2),worker).await.unwrap().unwrap();
            }
        }).await;
    }

    #[tokio::test]
    async fn social_tracked_pin_fifo_keeps_tickets_and_order(){
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        async fn read_headers(socket:&mut tokio::net::TcpStream)->Vec<u8>{
            let mut head=Vec::new();
            while !head.ends_with(b"\r\n\r\n"){
                let mut byte=[0];socket.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);assert!(head.len()<8192);
            }
            head
        }
        tokio::task::LocalSet::new().run_until(async{
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut state=Session::new(fixture_vault(clear_succeeds));
            state.history_epoch=7;state.history_ready=true;state.user_id=Some("10".into());
            state.rest=Some(RestClient::new(&format!("http://{}/",listener.local_addr().unwrap())).unwrap()
                .with_session(AuthSession::new("synthetic-pin-token").unwrap()));
            let (commands,receive)=mpsc::channel(16);
            let (send,mut events)=mpsc::channel(16);
            let (status,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
            let worker=tokio::task::spawn_local(run(receive,send,status,Arc::new(||{}),state));
            commands.send(Command::FetchPinsTracked{ticket:RestTicket{account:"10".into(),epoch:7,request:41,channel:"100".into()},before:None,generation:2}).await.unwrap();
            let (mut first,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
            assert!(read_headers(&mut first).await.starts_with(b"GET /channels/100/messages/pins?limit=50 "));
            commands.send(Command::SetPinTracked{ticket:RestTicket{account:"10".into(),epoch:7,request:42,channel:"100".into()},message:"200".into(),pinned:true,generation:2}).await.unwrap();
            commands.send(Command::SetPinTracked{ticket:RestTicket{account:"10".into(),epoch:7,request:43,channel:"100".into()},message:"200".into(),pinned:false,generation:2}).await.unwrap();
            commands.send(Command::HistoryGetScope).await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_millis(800),events.recv()).await.unwrap(),
                Some(Event::HistoryScope{account:Some(account),epoch:7}) if account=="10"));
            assert!(tokio::time::timeout(Duration::from_millis(30),listener.accept()).await.is_err());
            let body=r#"{"items":[],"has_more":false}"#;
            first.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            drop(first);
            assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),
                Some(Event::PinsTracked{ticket,result:Ok(_),generation:2}) if ticket.matches("10",7,41,"100")));
            for (verb,pinned) in [("PUT",true),("DELETE",false)]{
                let (mut next,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
                let head=read_headers(&mut next).await;
                assert!(head.starts_with(format!("{verb} /channels/100/messages/pins/200 ").as_bytes()));
                next.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                drop(next);
                assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),
                    Some(Event::PinChangedTracked{ticket,result:Ok(()),pinned:actual,generation:2,message}) if actual==pinned&&message=="200"&&ticket.matches("10",7,if pinned{42}else{43},"100")));
            }
            commands.send(Command::Logout).await.unwrap();
            for expected in 0..3 {
                let event=tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap();
                assert!(match expected{0=>matches!(event,Some(Event::MemoryClosed)),
                    1=>matches!(event,Some(Event::AuthCleared)),_=>matches!(event,Some(Event::LoggedOut))});
            }
            drop(commands);
            tokio::time::timeout(Duration::from_secs(2),worker).await.unwrap().unwrap();
        }).await;
    }

    #[tokio::test]
    async fn rest_fifo_preserves_pin_order_without_stalling_session_commands(){
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        async fn read_headers(socket:&mut tokio::net::TcpStream)->Vec<u8>{
            let mut head=Vec::new();
            while !head.ends_with(b"\r\n\r\n"){
                let mut byte=[0];socket.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);assert!(head.len()<8192);
            }
            head
        }
        tokio::task::LocalSet::new().run_until(async{
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut state=Session::new(fixture_vault(clear_succeeds));
            state.history_epoch=7;state.history_ready=true;state.user_id=Some("10".into());
            state.rest=Some(RestClient::new(&format!("http://{}/",listener.local_addr().unwrap())).unwrap()
                .with_session(AuthSession::new("synthetic-pin-token").unwrap()));
            let (commands,receive)=mpsc::channel(16);
            let (send,mut events)=mpsc::channel(16);
            let (status,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
            let worker=tokio::task::spawn_local(run(receive,send,status,Arc::new(||{}),state));
            commands.send(Command::FetchPins{channel:"100".into(),before:None,generation:2}).await.unwrap();
            let (mut first,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
            assert!(read_headers(&mut first).await.starts_with(b"GET /channels/100/messages/pins?limit=50 "));
            commands.send(Command::SetPin{channel:"100".into(),message:"200".into(),pinned:true,generation:2}).await.unwrap();
            commands.send(Command::SetPin{channel:"100".into(),message:"200".into(),pinned:false,generation:2}).await.unwrap();
            commands.send(Command::HistoryGetScope).await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_millis(800),events.recv()).await.unwrap(),
                Some(Event::HistoryScope{account:Some(account),epoch:7}) if account=="10"));
            assert!(tokio::time::timeout(Duration::from_millis(30),listener.accept()).await.is_err());
            let body=r#"{"items":[],"has_more":false}"#;
            first.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            drop(first);
            assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),
                Some(Event::Pins{result:Ok(_),generation:2,..})));
            for (verb,pinned) in [("PUT",true),("DELETE",false)]{
                let (mut next,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
                let head=read_headers(&mut next).await;
                assert!(head.starts_with(format!("{verb} /channels/100/messages/pins/200 ").as_bytes()));
                next.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                drop(next);
                assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),
                    Some(Event::PinChanged{result:Ok(()),pinned:actual,generation:2,..}) if actual==pinned));
            }
            commands.send(Command::Logout).await.unwrap();
            for expected in 0..3 {
                let event=tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap();
                assert!(match expected{0=>matches!(event,Some(Event::MemoryClosed)),
                    1=>matches!(event,Some(Event::AuthCleared)),_=>matches!(event,Some(Event::LoggedOut))});
            }
            drop(commands);
            tokio::time::timeout(Duration::from_secs(2),worker).await.unwrap().unwrap();
        }).await;
    }

    #[tokio::test]
    async fn local_login_http_wait_does_not_block_logout(){
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        tokio::task::LocalSet::new().run_until(async{
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (commands,receive)=mpsc::channel(8);
            let (send,mut events)=mpsc::channel(8);
            let (status,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
            let state=Session::new(fixture_vault(clear_succeeds));
            let worker=tokio::task::spawn_local(run(receive,send,status,Arc::new(||{}),state));
            commands.send(Command::Login{base:format!("http://{}/",listener.local_addr().unwrap()),
                login:"synthetic".into(),password:"synthetic-password".into()}).await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_secs(1),events.recv()).await.unwrap(),Some(Event::AuthCleared)));
            let (mut socket,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
            let mut head=Vec::new();
            while !head.ends_with(b"\r\n\r\n"){
                let mut byte=[0];socket.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);assert!(head.len()<8192);
            }
            assert!(head.starts_with(b"POST /auth/login HTTP/1.1\r\n"));
            let headers=String::from_utf8_lossy(&head);
            let len=headers.lines().find_map(|line|line.to_ascii_lowercase()
                .strip_prefix("content-length: ").and_then(|n|n.trim().parse::<usize>().ok())).unwrap();
            assert!(len<8192);
            let mut body=vec![0;len];socket.read_exact(&mut body).await.unwrap();
            commands.send(Command::HistoryGetScope).await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_millis(800),events.recv()).await.unwrap(),
                Some(Event::HistoryScope{account:None,..})));
            commands.send(Command::Logout).await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::MemoryClosed)));
            assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::AuthCleared)));
            assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::LoggedOut)));
            let mut byte=[0];
            assert_eq!(tokio::time::timeout(Duration::from_secs(2),socket.read(&mut byte)).await.unwrap().unwrap(),0);
            drop(commands);
            tokio::time::timeout(Duration::from_secs(2),worker).await.unwrap().unwrap();
        }).await;
    }

    #[test]
    fn social_tracked_rejections_never_lose_operation_account_epoch_or_target(){
        fn commands(epoch:u64)->Vec<Command>{
            let ticket=RestTicket{account:"10".into(),epoch,request:5,channel:"100".into()};
            vec![Command::OpenDmTracked{ticket:DmTicket{account:"10".into(),epoch,request:5,recipient:"20".into()}},
                Command::FetchPinsTracked{ticket:ticket.clone(),before:None,generation:9},
                Command::SetPinTracked{ticket:ticket.clone(),message:"200".into(),pinned:true,generation:9},
                Command::MessageActionTracked{ticket,author:"10".into(),action:crate::message_actions::MessageAction::Delete{message:"200".into()}}]
        }
        fn check(event:Event,epoch:u64){match event{
            Event::DmOpenedTracked{ticket,result:Err(_)}=>assert_eq!(ticket,DmTicket{account:"10".into(),epoch,request:5,recipient:"20".into()}),
            Event::PinsTracked{ticket,generation:9,result:Err(_)}
            |Event::PinChangedTracked{ticket,generation:9,result:Err(_),..}
            |Event::MessageActionTracked{ticket,result:Err(_)}=>assert!(ticket.matches("10",epoch,5,"100")),
            _=>panic!("missing typed rejection"),
        }}
        let mut state=Session::new(fixture_vault(clear_succeeds));
        state.user_id=Some("10".into());state.history_epoch=8;state.history_ready=false;
        state.rest=Some(RestClient::new("http://127.0.0.1:1/").unwrap().with_session(AuthSession::new("fixture-token").unwrap()));
        for command in commands(8){match prepare_rest_job(&state,command){Err(event)=>check(event,8),Ok(_)=>panic!("reconnect admitted")}}
        state.history_ready=true;
        for command in commands(7){match prepare_rest_job(&state,command){Err(event)=>check(event,7),Ok(_)=>panic!("old epoch admitted")}}
        for command in commands(8){assert!(prepare_rest_job(&state,command).is_ok());}
        for command in commands(8){check(rest_rejected(command,"queue full"),8);}
        assert!(!DmTicket{account:"10".into(),epoch:8,request:0,recipient:"20".into()}.matches_scope("10",8));
        assert!(!DmTicket{account:"10".into(),epoch:8,request:5,recipient:"20".into()}.matches_scope("11",8));
    }

    #[tokio::test]
    async fn social_tracked_task_panic_settles_once_and_fifo_recovers_without_retry(){
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        async fn read_request(socket:&mut tokio::net::TcpStream)->Vec<u8>{
            let mut head=Vec::new();while !head.ends_with(b"\r\n\r\n"){
                let mut b=[0];socket.read_exact(&mut b).await.unwrap();head.push(b[0]);assert!(head.len()<8192);
            }
            let length=String::from_utf8_lossy(&head).lines().filter_map(|line|line.split_once(':'))
                .find(|(key,_)|key.eq_ignore_ascii_case("content-length"))
                .map(|(_,v)|v.trim().parse::<usize>().unwrap()).unwrap_or(0);
            assert!(length<8192);let mut body=vec![0;length];socket.read_exact(&mut body).await.unwrap();head.extend(body);head
        }
        tokio::task::LocalSet::new().run_until(async{
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut state=Session::new(fixture_vault(clear_succeeds));
            state.user_id=Some("10".into());state.history_epoch=7;state.history_ready=true;state.rest_panic_next=true;
            state.rest=Some(RestClient::new(&format!("http://{}/",listener.local_addr().unwrap())).unwrap()
                .with_session(AuthSession::new("fixture-token").unwrap()));
            let (commands,receive)=mpsc::channel(16);let (send,mut events)=mpsc::channel(16);
            let (status,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
            let worker=tokio::task::spawn_local(run(receive,send,status,Arc::new(||{}),state));
            let failed=RestTicket{account:"10".into(),epoch:7,request:1,channel:"100".into()};
            let dm=DmTicket{account:"10".into(),epoch:7,request:2,recipient:"20".into()};
            let action=RestTicket{request:3,..failed.clone()};
            commands.send(Command::SendTracked{ticket:failed.clone(),content:"kept draft".into()}).await.unwrap();
            commands.send(Command::OpenDmTracked{ticket:dm.clone()}).await.unwrap();
            commands.send(Command::MessageActionTracked{ticket:action.clone(),author:"10".into(),action:crate::message_actions::MessageAction::Delete{message:"200".into()}}).await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),
                Some(Event::SendTracked{ticket,result:Err(reason)})if ticket==failed&&reason.contains("Confira")));
            let (mut socket,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
            let request=read_request(&mut socket).await;assert!(request.starts_with(b"POST /users/@me/channels "));
            assert!(String::from_utf8_lossy(&request).ends_with(r#"{"recipient_id":"20"}"#));
            commands.send(Command::HistoryGetScope).await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_secs(1),events.recv()).await.unwrap(),Some(Event::HistoryScope{epoch:7,..})));
            let body=r#"{"id":"400","type":1,"recipients":[{"id":"20","username":"Fixture"}]}"#;
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::DmOpenedTracked{ticket,result:Ok(channel)})if ticket==dm&&channel.id=="400"));
            let (mut socket,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
            assert!(read_request(&mut socket).await.starts_with(b"DELETE /channels/100/messages/200 "));
            socket.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap(),Some(Event::MessageActionTracked{ticket,result:Ok(crate::message_actions::MessageActionResult::Deleted)})if ticket==action));
            assert!(tokio::time::timeout(Duration::from_millis(30),listener.accept()).await.is_err(),"no retry after panic");
            commands.send(Command::OpenDmTracked{ticket:DmTicket{request:4,..dm}}).await.unwrap();
            let (mut waiting,_)=tokio::time::timeout(Duration::from_secs(2),listener.accept()).await.unwrap().unwrap();
            read_request(&mut waiting).await;commands.send(Command::Logout).await.unwrap();
            for expected in 0..3{
                let event=tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap();
                assert!(match expected{0=>matches!(event,Some(Event::MemoryClosed)),1=>matches!(event,Some(Event::AuthCleared)),_=>matches!(event,Some(Event::LoggedOut))});
            }
            assert!(tokio::time::timeout(Duration::from_millis(30),events.recv()).await.is_err(),"cancelled old task must not emit failure into a cleared session");
            drop(commands);tokio::time::timeout(Duration::from_secs(2),worker).await.unwrap().unwrap();
        }).await;
    }

    #[test]
    fn forward_failure_preserves_exact_account_epoch_request_and_destination(){
        let ticket=RestTicket{account:"1".into(),epoch:7,request:11,channel:"100".into()};
        let command=Command::ForwardTracked{ticket:ticket.clone(),target:crate::message_actions::ForwardTarget{channel:"101".into(),message:"200".into()},revision:2};
        assert!(matches!(rest_failure_for(&command,"synthetic task failure"),Event::ForwardTracked{ticket:returned,result:Err("synthetic task failure")}if returned==ticket));
        let state=Session::new(fixture_vault(clear_succeeds));
        assert!(matches!(prepare_rest_job(&state,command),Err(Event::ForwardTracked{ticket:returned,result:Err(_)})if returned==ticket));
    }

    #[test]
    fn reply_attachment_rejects_invalid_scope_target_and_caption_before_file_io(){
        let mut state=Session::new(fixture_vault(clear_succeeds));
        state.user_id=Some("10".into());state.history_epoch=8;state.history_ready=true;
        state.rest=Some(RestClient::new("http://127.0.0.1:1/").unwrap()
            .with_session(AuthSession::new("synthetic").unwrap()));
        let command=|account:&str,epoch,request,target_channel:&str,target_message:&str,content:&str|
            Command::UploadReplyCaption{account:account.into(),epoch,request,channel:"100".into(),
                path:"synthetic-absent-file".into(),content:content.into(),
                target:crate::message_actions::ReplyAttachmentTarget{channel:target_channel.into(),message:target_message.into()}};
        assert!(prepare_rest_job(&state,command("10",8,1,"100","200","caption")).is_ok());
        for (account,epoch,request,target_channel,target_message,caption) in [
            ("11",8,1,"100","200","caption"),("10",7,1,"100","200","caption"),
            ("10",8,0,"100","200","caption"),("10",8,1,"101","200","caption"),
            ("10",8,1,"100","0","caption"),("10",8,1,"100","200","bad\0caption"),
        ]{
            let result=prepare_rest_job(&state,command(account,epoch,request,target_channel,target_message,caption));
            assert!(matches!(result,Err(Event::UploadCaption{account:ref returned,epoch:received,request:sequence,channel:ref destination,result:Err(_)})
                if returned==account&&received==epoch&&sequence==request&&destination=="100"));
        }
        assert!(prepare_rest_job(&state,command("10",8,1,"100","200",&"x".repeat(2001))).is_err());
        state.history_ready=false;
        let cmd=command("10",8,19,"100","200","caption");
        assert!(matches!(rest_failure_for(&cmd,"synthetic task failure"),Event::UploadCaption{account,epoch:8,request:19,channel,result:Err("synthetic task failure")}
            if account=="10"&&channel=="100"));
        assert!(prepare_rest_job(&state,cmd).is_err());
    }

    #[test]
    fn multi_attachment_job_requires_exact_session_and_bounded_count_before_io() {
        let mut state=Session::new(fixture_vault(clear_succeeds));
        state.user_id=Some("10".into());state.history_epoch=8;state.history_ready=true;
        state.rest=Some(RestClient::new("http://127.0.0.1:1/").unwrap()
            .with_session(AuthSession::new("synthetic").unwrap()));
        let command=|account:&str,epoch,request,files:usize,reply:Option<crate::message_actions::ReplyAttachmentTarget>|
            Command::UploadManyCaption{account:account.into(),epoch,request,channel:"100".into(),
                paths:vec!["synthetic-absent".into();files],content:"fixture".into(),reply};
        let target=||crate::message_actions::ReplyAttachmentTarget{channel:"100".into(),message:"200".into()};
        assert!(prepare_rest_job(&state,command("10",8,7,2,Some(target()))).is_ok());
        for bad in [command("10",8,7,0,None),command("10",8,7,crate::rest::MAX_UPLOAD_FILES+1,None),
            command("11",8,7,2,None),command("10",7,7,2,None),command("10",8,0,2,None),
            command("10",8,7,2,Some(crate::message_actions::ReplyAttachmentTarget{channel:"101".into(),message:"200".into()}))] {
            assert!(matches!(prepare_rest_job(&state,bad),Err(Event::UploadCaption{result:Err(_),..})));
        }
    }
    #[test]
    fn tracked_rest_rejections_keep_operation_and_session_identity(){
        let ticket=RestTicket{account:"10".into(),epoch:8,request:31,channel:"100".into()};
        assert!(ticket.matches("10",8,31,"100"));
        for (account,epoch,request,channel) in [
            ("11",8,31,"100"),("10",9,31,"100"),
            ("10",8,32,"100"),("10",8,31,"101"),
        ]{
            assert!(!ticket.matches(account,epoch,request,channel));
        }
        let invalid=RestTicket{request:0,..ticket.clone()};
        assert!(!invalid.matches("10",8,0,"100"));

        let mut state=Session::new(fixture_vault(clear_succeeds));
        state.user_id=Some("10".into());
        state.history_epoch=8;
        state.history_ready=false;
        let failure="A conexão está sendo restabelecida. Aguarde para continuar.";
        let jobs=[
            Command::FetchTracked{ticket:ticket.clone()},
            Command::SendTracked{ticket:ticket.clone(),content:"synthetic".into()},
            Command::UploadTracked{ticket:ticket.clone(),path:PathBuf::from("synthetic-file"),content:String::new()},
        ];
        for (index,job) in jobs.into_iter().enumerate(){
            let event=prepare_rest_job(&state,job).err().expect("not ready");
            let returned=match (index,event){
                (0,Event::FetchTracked{ticket,result})=>{assert!(matches!(result,Err(reason) if reason==failure));ticket},
                (1,Event::SendTracked{ticket,result})=>{assert!(matches!(result,Err(reason) if reason==failure));ticket},
                (2,Event::UploadTracked{ticket,result})=>{assert!(matches!(result,Err(reason) if reason==failure));ticket},
                _=>panic!("wrong rejection event for tracked REST command"),
            };
            assert_eq!(returned,ticket);
        }

        state.history_ready=true;
        state.rest=Some(RestClient::new("http://127.0.0.1:1/").unwrap()
            .with_session(AuthSession::new("synthetic").unwrap()));
        let stale=RestTicket{epoch:7,..ticket.clone()};
        assert!(matches!(
            prepare_rest_job(&state,Command::SendTracked{ticket:stale.clone(),content:"x".into()}),
            Err(Event::SendTracked{ticket:returned,result:Err(_)}) if returned==stale
        ));
        assert!(matches!(
            rest_rejected(Command::FetchTracked{ticket:ticket.clone()},"queue full"),
            Event::FetchTracked{ticket:returned,result:Err("queue full")} if returned==ticket
        ));
        assert!(prepare_rest_job(&state,Command::FetchTracked{ticket}).is_ok());
    }
    #[test]
    fn reconnecting_refuses_all_rest_families_before_any_network(){
        let mut state=Session::new(fixture_vault(clear_succeeds));
        state.user_id=Some("10".into());
        state.history_epoch=8;
        state.history_ready=false;
        state.rest=Some(RestClient::new("http://127.0.0.1:1/").unwrap()
            .with_session(AuthSession::new("synthetic").unwrap()));
        let commands=[
            Command::OpenDm("20".into()),
            Command::FetchPins{channel:"100".into(),before:None,generation:1},
            Command::SetPin{channel:"100".into(),message:"200".into(),pinned:true,generation:1},
            Command::Fetch("100".into()),
            Command::Send{channel:"100".into(),content:"synthetic".into()},
            Command::MessageAction{request:1,channel:"100".into(),author:"10".into(),
                action:crate::message_actions::MessageAction::Delete{message:"200".into()}},
            Command::HistoryPage{account:"10".into(),epoch:8,request:1,channel:"100".into(),before:String::new(),limit:20},
            Command::ChannelSetting{account:"10".into(),epoch:8,request:2,
                edit:crate::channel_settings::Edit{guild:"10".into(),channel:"100".into(),kind:0,
                    setting:crate::channel_settings::Setting::Slowmode(5)}},
        ];
        for command in commands {
            assert!(matches!(prepare_rest_job(&state,command),Err(_)));
        }
    }

    #[test]
    fn history_errors_are_sanitized_for_permission_rate_limit_and_transport(){
        assert_eq!(history_failure(crate::rest::RestError::Status(403)),HistoryPageFailure::Forbidden);
        assert_eq!(history_failure(crate::rest::RestError::Status(404)),HistoryPageFailure::NotFound);
        assert_eq!(history_failure(crate::rest::RestError::Status(429)),HistoryPageFailure::RateLimited);
        assert_eq!(history_failure(crate::rest::RestError::RateLimited{retry_after_ms:1000}),HistoryPageFailure::RateLimited);
        assert_eq!(history_failure(crate::rest::RestError::Timeout),HistoryPageFailure::Network);
    }
    #[tokio::test]
    async fn worker_history_epoch_changes_on_ready_reconnect_and_logout(){
        let mut state=Session::new(Vault::default());
        let (phase,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let wake:Arc<dyn Fn()+Send+Sync>=Arc::new(||{});
        assert_eq!(state.history_epoch,1);
        let _=handle_gateway_event(&mut state,fixture_ready(),&phase,&wake).await;
        assert!(state.history_ready);
        let ready=state.history_epoch;
        assert!(ready>1);
        let _=handle_gateway_event(&mut state,GatewayEvent::Reconnecting,&phase,&wake).await;
        assert!(!state.history_ready);
        assert!(state.history_epoch>ready);
        let reconnected=state.history_epoch;
        state.close_memory().await;
        assert!(state.history_epoch>reconnected);
    }
    #[tokio::test]
    async fn message_actions_worker_correlates_results_and_keeps_failures_separate() {
        use crate::message_actions::{MessageAction as A,MessageActionResult as R,Emoji};
        use axum::{Router,response::IntoResponse,extract::{Request,State},http::StatusCode};
        use std::sync::atomic::{AtomicUsize,Ordering};
        async fn endpoint(State(count):State<Arc<AtomicUsize>>,request:Request)->axum::response::Response {
            count.fetch_add(1,Ordering::SeqCst);
            match (request.method().as_str(),request.uri().path()) {
                ("DELETE","/channels/100/messages/201")=>(StatusCode::FORBIDDEN,"{}").into_response(),
                ("PATCH","/channels/100/messages/200")=>axum::Json(serde_json::json!({"id":"200","channel_id":"100","author":{"id":"1","username":"Synthetic self"},"content":"Synthetic edit","edited_timestamp":"2026-10-16T15:00:00Z"})).into_response(),
                ("POST","/channels/100/messages")=>axum::Json(serde_json::json!({"id":"202","channel_id":"100","author":{"id":"1","username":"Synthetic self"},"content":"Synthetic reply","message_reference":{"message_id":"200","channel_id":"100","type":0}})).into_response(),
                ("DELETE","/channels/100/messages/200")=>(StatusCode::NO_CONTENT,"").into_response(),
                ("PUT",path) if path.starts_with("/channels/100/messages/200/reactions/")=>(StatusCode::NO_CONTENT,"").into_response(),
                _=>(StatusCode::BAD_REQUEST,"{}").into_response(),
            }
        }
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let count=Arc::new(AtomicUsize::new(0));
        let base=format!("http://{}/",listener.local_addr().unwrap());
        let router=Router::new().fallback(endpoint).with_state(count.clone());
        let server=tokio::spawn(async move{axum::serve(listener,router).await.unwrap();});
        let mut session=Session::new(fixture_vault(clear_succeeds));
        session.user_id=Some("1".into());
        session.history_ready=true;
        session.rest=Some(RestClient::new(&base).unwrap().with_session(AuthSession::new("synthetic-message-action-token").unwrap()));
        let (commands,receive)=mpsc::channel(8);let (send,mut events)=mpsc::channel(8);
        let (status,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let drive=async {
            let operations=[
                ("1",A::Reply{message:"200".into(),content:"Synthetic reply".into()}),
                ("1",A::Edit{message:"200".into(),content:"Synthetic edit".into()}),
                ("1",A::React{message:"200".into(),emoji:Emoji::unicode("👍"),add:true}),
                ("1",A::Delete{message:"200".into()}),
                ("2",A::Delete{message:"200".into()}),
                ("1",A::Delete{message:"201".into()}),
            ];
            for (index,(author,action)) in operations.into_iter().enumerate() {
                commands.send(Command::MessageAction{request:index as u64+40,channel:"100".into(),author:author.into(),action}).await.unwrap();
                let event=tokio::time::timeout(Duration::from_secs(2),events.recv()).await.unwrap().unwrap();
                match event {
                    Event::MessageAction{request,channel,result}=>{
                        assert_eq!(request,index as u64+40);assert_eq!(channel,"100");
                        match (index,result) {
                            (0|1,Ok(R::Message(_)))|(2,Ok(R::Reacted))|(3,Ok(R::Deleted))=>{},
                            (4,Err(error))=>assert!(error.contains("próprias mensagens")),
                            (5,Err(error))=>assert!(error.contains("permissão")),
                            _=>panic!("unexpected synthetic action result"),
                        }
                    }
                    _=>panic!("message operation must not use generic failure or voice events"),
                }
            }
            drop(commands);
        };
        tokio::time::timeout(Duration::from_secs(6),async {tokio::join!(run(receive,send,status,Arc::new(||{}),session),drive);}).await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst),5,"other-author delete must be rejected before network");
        server.abort();let _=server.await;
    }
    mod post_qr_fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/post_qr.rs"
        ));
    }

    fn forbidden_save(_: &NetworkPolicy, _: &AuthSession) -> Result<(), VaultError> {
        panic!("this test must never save credentials")
    }
    fn forbidden_restore(_: &NetworkPolicy) -> Result<Option<AuthSession>, VaultError> {
        panic!("this test must never restore credentials")
    }
    fn clear_fails(_: &NetworkPolicy) -> Result<(), VaultError> {
        Err(VaultError::Unavailable)
    }
    fn clear_succeeds(_: &NetworkPolicy) -> Result<(), VaultError> {
        Ok(())
    }
    fn fixture_vault(clear: fn(&NetworkPolicy) -> Result<(), VaultError>) -> Vault {
        Vault {
            save: forbidden_save,
            restore: forbidden_restore,
            clear,
            remember:|_,user|crate::saved_account::SavedAccount::from_user(user),
            avatar:|_,_|Ok(()),clear_display:|_|Ok(()),
        }
    }

    fn fixture_ready() -> GatewayEvent {
        GatewayEvent::Ready(crate::protocol::Ready {
            v: 10,
            user: User {
                id: "1".into(),
                username: "Fixture".into(),
                ..Default::default()
            },
            guilds: Vec::new(),
            omitted_guilds: 0,
            omitted_channels: 0,
            private_channels: Vec::new(),
            session_id: "synthetic-gateway-session".into(),
            resume_gateway_url: "ws://127.0.0.1:4000/gateway".into(),
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn saved_account_metadata_requires_ready_and_successful_persistence_or_explicit_restore(){
        use std::sync::atomic::{AtomicUsize,Ordering};
        static REMEMBER:AtomicUsize=AtomicUsize::new(0);
        fn remember(_: &NetworkPolicy,user:&User)->Result<crate::saved_account::SavedAccount,crate::saved_account::DisplayError>{
            REMEMBER.fetch_add(1,Ordering::SeqCst);crate::saved_account::SavedAccount::from_user(user)
        }
        let mut vault=fixture_vault(clear_succeeds);vault.remember=remember;
        let mut state=Session::new(vault);
        state.policy=Some(NetworkPolicy::loopback("http://127.0.0.1:4000/").unwrap());
        let (status,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let wake:Arc<dyn Fn()+Send+Sync>=Arc::new(||{});
        let _=handle_gateway_event(&mut state,fixture_ready(),&status,&wake).await;
        assert_eq!(REMEMBER.load(Ordering::SeqCst),0,"ordinary memory-only READY must not persist a profile");
        state.remember_on_ready=true;
        let _=handle_gateway_event(&mut state,GatewayEvent::HeartbeatAck,&status,&wake).await;
        assert_eq!(REMEMBER.load(Ordering::SeqCst),0);
        let event=handle_gateway_event(&mut state,fixture_ready(),&status,&wake).await.unwrap();
        let (tx,mut rx)=mpsc::channel(4);assert!(emit_session_event(&mut state,&tx,&wake,event).await);
        assert!(matches!(rx.recv().await,Some(Event::Gateway(GatewayEvent::Ready(_)))));
        assert!(matches!(rx.recv().await,Some(Event::SavedAccount(Some(profile)))if profile.user.id=="1"));
        assert_eq!(REMEMBER.load(Ordering::SeqCst),1);
        state.remember_on_ready=true;state.cancel_auth().await;
        assert!(!state.remember_on_ready);
        let _=handle_gateway_event(&mut state,fixture_ready(),&status,&wake).await;
        assert_eq!(REMEMBER.load(Ordering::SeqCst),1,"cancelled login cannot remember a stale profile");
    }
    #[tokio::test]
    async fn saved_account_does_not_replace_credential_if_old_display_cannot_be_cleared(){
        let mut vault=fixture_vault(clear_succeeds);
        vault.clear_display=|_|Err(crate::saved_account::DisplayError::Unavailable);
        // forbidden_save panics if the new secret would be committed with an old label.
        let mut state=Session::new(vault);
        state.policy=Some(NetworkPolicy::loopback("http://127.0.0.1:4000/").unwrap());
        state.pending_persist=Some(AuthSession::new("synthetic-no-save-token").unwrap());
        let (phase,_)=tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);let wake:Arc<dyn Fn()+Send+Sync>=Arc::new(||{});
        assert!(matches!(handle_gateway_event(&mut state,fixture_ready(),&phase,&wake).await,Some(Event::Gateway(GatewayEvent::Ready(_)))));
        assert!(state.ready_failure.is_some()&&!state.remember_on_ready&&state.pending_persist.is_none());
    }
    #[test]
    fn saved_account_removal_keeps_retry_obligation_when_display_cleanup_fails(){
        let mut vault=fixture_vault(clear_succeeds);
        vault.clear_display=|_|Err(crate::saved_account::DisplayError::Unavailable);
        let mut state=Session::new(vault);
        state.vault_policy=Some(NetworkPolicy::loopback("http://127.0.0.1:4000/").unwrap());
        assert!(matches!(state.clear_saved_session(),Event::Failure(_)));
        assert!(state.vault_policy.is_some());
        state.vault.clear_display=|_|Ok(());
        assert!(matches!(state.clear_saved_session(),Event::LoggedOut));
        assert!(state.vault_policy.is_none());
    }

    #[tokio::test]
    async fn remote_auth_failure_phase_survives_worker_and_clears_qr_first() {
        use axum::{Router, http::StatusCode, routing::get};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/remote-auth/",
            get(|| async { (StatusCode::FORBIDDEN, "synthetic-secret-body") }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let policy = NetworkPolicy::loopback(&format!("http://{address}/api/v10/")).unwrap();
        let mut state = Session::new(fixture_vault(clear_fails));
        state.policy = Some(policy.clone());
        state.auth = Some(remote_auth::start(policy));
        let (commands, receive) = mpsc::channel(16);
        let (send, mut events) = mpsc::channel(64);
        let (voice_status, _) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let drive = async move {
            assert!(matches!(events.recv().await, Some(Event::AuthCleared)));
            let Some(Event::AuthFailed(failure)) = events.recv().await else {
                panic!("expected sanitized QR failure")
            };
            assert_eq!(failure.phase, remote_auth::AuthPhase::WsUpgrade);
            assert_eq!(failure.error, remote_auth::AuthError::UpgradeStatus(403));
            assert!(failure.ui_message().contains("fase: ws_upgrade_status_403"));
            assert!(!failure.ui_message().contains("synthetic"));
            drop(commands);
            drop(events);
        };
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(
                run(receive, send, voice_status, Arc::new(|| {}), state),
                drive
            )
        })
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn vault_write_waits_for_ready_and_does_not_repeat_on_another_ready() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SAVES: AtomicUsize = AtomicUsize::new(0);
        fn mock_save(_: &NetworkPolicy, session: &AuthSession) -> Result<(), VaultError> {
            assert!(session.token() == "synthetic-pending-session");
            SAVES.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        let mut vault = fixture_vault(clear_succeeds);
        vault.save = mock_save;
        let mut state = Session::new(vault);
        // The private test injects a synthetic persistence obligation. Loopback
        // production commands cannot stage one; no OS keyring is accessed here.
        state.policy = Some(NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap());
        state.pending_persist = Some(AuthSession::with_token("synthetic-pending-session").unwrap());
        let (status, _) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        assert!(
            handle_gateway_event(&mut state, GatewayEvent::HeartbeatAck, &status, &wake)
                .await
                .is_none()
        );
        assert_eq!(SAVES.load(Ordering::SeqCst), 0);
        assert!(state.pending_persist.is_some());
        assert!(matches!(
            handle_gateway_event(&mut state, fixture_ready(), &status, &wake).await,
            Some(Event::Gateway(GatewayEvent::Ready(_)))
        ));
        assert_eq!(SAVES.load(Ordering::SeqCst), 1);
        assert!(state.pending_persist.is_none() && state.ready_failure.is_none());
        let _ = handle_gateway_event(&mut state, fixture_ready(), &status, &wake).await;
        assert_eq!(SAVES.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_vault_write_emits_ready_before_failure_and_keeps_session_in_memory() {
        fn mock_save(_: &NetworkPolicy, _: &AuthSession) -> Result<(), VaultError> {
            Err(VaultError::Unavailable)
        }
        let mut vault = fixture_vault(clear_succeeds);
        vault.save = mock_save;
        let mut state = Session::new(vault);
        let policy = NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap();
        let session = AuthSession::with_token("synthetic-pending-session").unwrap();
        state.rest = Some(
            RestClient::with_policy(policy.clone())
                .unwrap()
                .with_session(session.clone()),
        );
        state.policy = Some(policy);
        state.pending_persist = Some(session);
        let (status, _) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        let event = handle_gateway_event(&mut state, fixture_ready(), &status, &wake)
            .await
            .unwrap();
        let (send, mut events) = mpsc::channel(4);
        assert!(emit_session_event(&mut state, &send, &wake, event).await);
        assert!(matches!(
            events.recv().await,
            Some(Event::Gateway(GatewayEvent::Ready(_)))
        ));
        assert!(matches!(events.recv().await,Some(Event::SavedAccount(None))));
        assert!(matches!(events.recv().await, Some(Event::Failure(_))));
        assert!(events.try_recv().is_err());
        assert!(
            state.rest.is_some()
                && state.pending_persist.is_none()
                && state.ready_failure.is_none()
        );
        assert_eq!(state.user_id.as_deref(), Some("1"));
    }

    #[tokio::test]
    async fn cancellation_reconnect_and_logout_discard_pending_persistence_before_ready() {
        let (status, _) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        for action in 0..3 {
            let mut state = Session::new(fixture_vault(clear_succeeds));
            state.policy = Some(NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap());
            state.pending_persist =
                Some(AuthSession::with_token("synthetic-pending-session").unwrap());
            match action {
                0 => state.cancel_auth().await,
                1 => {
                    let _ = handle_gateway_event(
                        &mut state,
                        GatewayEvent::Reconnecting,
                        &status,
                        &wake,
                    )
                    .await;
                }
                _ => state.close_memory().await,
            }
            assert!(state.pending_persist.is_none());
            // forbidden_save panics if any later READY accidentally saves it.
            let _ = handle_gateway_event(&mut state, fixture_ready(), &status, &wake).await;
            assert!(state.ready_failure.is_none());
        }
    }

    fn voice_request(generation: u64) -> PendingVoice {
        PendingVoice {
            guild: "10".into(),
            channel: "100".into(),
            user: "1".into(),
            request: AudioStart {
                capture: true,
                output: true,
            },
            generation,
            credentials: Arc::new(Mutex::new(VoiceCredentials::default())),
            deadline: tokio::time::Instant::now() + VOICE_CONTEXT_WAIT,
        }
    }

    #[tokio::test]
    async fn expired_voice_pair_cannot_create_an_audio_owner_from_late_dispatches() {
        let mut pending = voice_request(4);
        pending.credentials.lock().unwrap().session_id =
            Some(Zeroizing::new("synthetic-voice-session".into()));
        pending.credentials.lock().unwrap().server = Some((
            Zeroizing::new("synthetic-voice-token".into()),
            "fixture.discord.media".into(),
        ));
        pending.deadline = tokio::time::Instant::now() - Duration::from_millis(1);
        assert!(!pending.expects_server("10", 4));
        assert!(pending.take_context(4).is_none());
        let mut state = Session::new(fixture_vault(clear_fails));
        state.voice_generation = 4;
        state.pending_voice = Some(pending);
        state.voice_guild = Some("10".into());
        let (status, phase) = tokio::sync::watch::channel(voice::AudioSessionPhase::Negotiating);
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        let event = GatewayEvent::VoiceStateUpdate(crate::model::VoiceState {
            guild_id: Some("10".into()),
            user_id: "1".into(),
            channel_id: Some("100".into()),
            session_id: "synthetic-voice-session".into(),
            ..Default::default()
        });
        assert!(matches!(
            handle_gateway_event(&mut state, event, &status, &wake).await,
            Some(Event::VoiceFailed(failure)) if failure.class == "voice_context_timeout"
        ));
        assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Failed);
        assert!(
            state.pending_voice.is_none()
                && state.voice_thread.is_none()
                && state.voice_stop.is_none()
        );
    }

    #[tokio::test]
    async fn missing_or_dropped_voice_pair_expires_and_wakes_ui_without_audio_hardware() {
        let mut state = Session::new(fixture_vault(clear_fails));
        state.voice_generation = 4;
        state.voice_guild = Some("10".into());
        let mut pending = voice_request(4);
        // Buffer server-first with no self-state. The watchdog must wipe it even
        // while unrelated HTTP I/O prevents the worker loop from being polled.
        pending.observe_server(
            "10",
            4,
            Zeroizing::new("synthetic-voice-token".into()),
            "fixture.discord.media".into(),
        );
        let credentials = pending.credentials.clone();
        pending.deadline = tokio::time::Instant::now() + Duration::from_millis(30);
        let (status, mut phase) =
            tokio::sync::watch::channel(voice::AudioSessionPhase::Negotiating);
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = wakes.clone();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        state.arm_voice_context(pending, status.clone(), wake.clone());
        // The loop is deliberately not driven during this await: an independent
        // watchdog must still expose Failed while the worker awaits another I/O.
        tokio::time::timeout(Duration::from_secs(2), phase.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Failed);
        assert!(wakes.load(std::sync::atomic::Ordering::SeqCst) > 0);
        // Check without calling expired(), which itself also wipes secrets.
        assert!(credentials.lock().unwrap().server.is_none());
        assert!(credentials.lock().unwrap().session_id.is_none());
        assert!(state.pending_voice.as_ref().unwrap().expired());
        assert!(state.voice_thread.is_none() && state.voice_stop.is_none());
        let (commands, receive) = mpsc::channel(16);
        let (send, mut events) = mpsc::channel(64);
        let drive = async move {
            assert!(matches!(events.recv().await, Some(Event::VoiceFailed(failure)) if failure.class == "voice_context_timeout"));
            assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Failed);
            drop(commands);
            drop(events);
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(run(receive, send, status, wake, state), drive);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_voice_pair_prevents_the_old_watchdog_from_changing_phase() {
        let mut state = Session::new(fixture_vault(clear_fails));
        let mut pending = voice_request(4);
        pending.deadline = tokio::time::Instant::now() + Duration::from_millis(20);
        let (status, phase) = tokio::sync::watch::channel(voice::AudioSessionPhase::Negotiating);
        state.arm_voice_context(pending, status.clone(), Arc::new(|| {}));
        state.stop_voice();
        status.send_replace(voice::AudioSessionPhase::Stopped);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Stopped);
        assert!(state.pending_voice.is_none() && state.voice_expiry.is_none());
    }

    #[tokio::test]
    async fn voice_pair_is_bound_to_self_guild_channel_and_request_generation() {
        let mut pending = voice_request(4);
        let self_state = crate::model::VoiceState {
            guild_id: Some("10".into()),
            user_id: "1".into(),
            channel_id: Some("100".into()),
            session_id: "synthetic-voice-session".into(),
            ..Default::default()
        };
        // Server-first can buffer; old generation, peer, wrong guild/channel cannot pair.
        assert!(pending.expects_server("10", 4));
        pending.observe_state(&self_state, 3);
        for state in [
            crate::model::VoiceState {
                user_id: "2".into(),
                ..self_state.clone()
            },
            crate::model::VoiceState {
                guild_id: Some("20".into()),
                ..self_state.clone()
            },
            crate::model::VoiceState {
                channel_id: Some("200".into()),
                ..self_state.clone()
            },
        ] {
            pending.observe_state(&state, 4);
        }
        assert!(pending.credentials.lock().unwrap().session_id.is_none());
        pending.observe_state(&self_state, 4);
        assert!(pending.expects_server("10", 4));
        assert!(!pending.expects_server("20", 4));
        assert!(!pending.expects_server("10", 3));
        pending.credentials.lock().unwrap().server = Some((
            Zeroizing::new("synthetic-voice-token".into()),
            "fixture.discord.media".into(),
        ));
        assert!(pending.take_context(3).is_none());
        let context = pending.take_context(4).unwrap();
        assert_eq!(context.guild_id, "10");
        assert_eq!(context.channel_id, "100");
        assert_eq!(context.user_id, "1");
        assert!(context.session_id == "synthetic-voice-session");
        assert_eq!(context.recognized_members, vec![1]);
        assert!(pending.take_context(4).is_none());
    }

    #[tokio::test]
    async fn voice_stop_discards_pending_credentials_and_invalidates_the_request() {
        let mut state = Session::new(fixture_vault(clear_fails));
        state.voice_generation = 4;
        let mut pending = voice_request(4);
        pending.credentials.lock().unwrap().session_id =
            Some(Zeroizing::new("synthetic-voice-session".into()));
        pending.credentials.lock().unwrap().server = Some((
            Zeroizing::new("synthetic-voice-token".into()),
            "fixture.discord.media".into(),
        ));
        state.pending_voice = Some(pending);
        state.voice_guild = Some("10".into());
        let (stop, receive_stop) = tokio::sync::watch::channel(false);
        state.voice_stop = Some(stop);
        state.leave_voice().await.unwrap(); // No Gateway means no sockets are opened.
        assert!(*receive_stop.borrow());
        assert!(state.pending_voice.is_none() && state.voice_guild.is_none());
        assert_eq!(state.voice_generation, 5);
    }

    fn fixture_voice_state() -> crate::model::VoiceState {
        crate::model::VoiceState {
            guild_id: Some("10".into()),
            user_id: "1".into(),
            channel_id: Some("100".into()),
            session_id: "synthetic-voice-session".into(),
            ..Default::default()
        }
    }

    fn fixture_voice_server() -> crate::protocol::VoiceServerUpdate {
        crate::protocol::VoiceServerUpdate {
            guild_id: "10".into(),
            token: "synthetic-voice-token".into(),
            endpoint: Some("fixture.discord.media".into()),
        }
    }

    #[tokio::test]
    async fn pending_pair_accepts_either_order_once_and_rejects_stale_generations() {
        assert_eq!(VOICE_CONTEXT_WAIT, Duration::from_secs(10));
        for server_first in [false, true] {
            let mut pending = voice_request(4);
            let observe_server = |pending: &mut PendingVoice| {
                pending.observe_server(
                    "10",
                    4,
                    Zeroizing::new("synthetic-voice-token".into()),
                    "fixture.discord.media".into(),
                );
            };
            // There is no attempt ID in a wire server event. This checks our
            // local generation guard, not fabricated server/channel evidence.
            pending.observe_server(
                "10",
                3,
                Zeroizing::new("synthetic-old-token".into()),
                "fixture.discord.media".into(),
            );
            pending.observe_state(&fixture_voice_state(), 3);
            assert!(pending.credentials.lock().unwrap().server.is_none());
            assert!(pending.credentials.lock().unwrap().session_id.is_none());
            if server_first {
                observe_server(&mut pending);
            } else {
                pending.observe_state(&fixture_voice_state(), 4);
            }
            assert!(pending.take_context(4).is_none());
            if server_first {
                pending.observe_state(&fixture_voice_state(), 4);
            } else {
                observe_server(&mut pending);
            }
            assert!(pending.take_context(3).is_none());
            let context = pending.take_context(4).unwrap();
            assert!(context.token.as_str() == "synthetic-voice-token");
            assert!(context.session_id == "synthetic-voice-session");
            assert!(pending.take_context(4).is_none());
        }
    }

    #[tokio::test]
    async fn invalidation_wipes_buffered_credentials_without_waiting_for_the_watchdog() {
        for action in 0..6 {
            let mut state = Session::new(fixture_vault(clear_succeeds));
            state.user_id = Some("1".into());
            state.voice_generation = 4;
            state.voice_guild = Some("10".into());
            let mut pending = voice_request(4);
            pending.observe_server(
                "10",
                4,
                Zeroizing::new("synthetic-voice-token".into()),
                "fixture.discord.media".into(),
            );
            let credentials = pending.credentials.clone();
            let (status, _) = tokio::sync::watch::channel(voice::AudioSessionPhase::Negotiating);
            let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
            state.arm_voice_context(pending, status.clone(), wake.clone());
            match action {
                0 => state.stop_voice(),
                1 => {
                    state.leave_voice().await.unwrap();
                }
                2 => state.cancel_auth().await,
                3 => state.close_memory().await,
                4 => {
                    let _ = handle_gateway_event(
                        &mut state,
                        GatewayEvent::Reconnecting,
                        &status,
                        &wake,
                    )
                    .await;
                }
                _ => {
                    let mut update = fixture_voice_state();
                    update.channel_id = None;
                    let _ = handle_gateway_event(
                        &mut state,
                        GatewayEvent::VoiceStateUpdate(update),
                        &status,
                        &wake,
                    )
                    .await;
                }
            }
            assert!(state.pending_voice.is_none() && state.voice_expiry.is_none());
            assert!(credentials.lock().unwrap().server.is_none());
            assert!(credentials.lock().unwrap().session_id.is_none());
            assert_ne!(state.voice_generation, 4);
        }
    }

    #[tokio::test]
    async fn wrong_guild_peer_or_invalid_session_never_completes_a_buffered_pair() {
        for update in [
            crate::model::VoiceState {
                user_id: "2".into(),
                ..fixture_voice_state()
            },
            crate::model::VoiceState {
                guild_id: Some("20".into()),
                ..fixture_voice_state()
            },
            crate::model::VoiceState {
                channel_id: Some("200".into()),
                ..fixture_voice_state()
            },
            crate::model::VoiceState {
                session_id: String::new(),
                ..fixture_voice_state()
            },
            crate::model::VoiceState {
                session_id: "x".repeat(257),
                ..fixture_voice_state()
            },
            crate::model::VoiceState {
                session_id: "synthetic\ninvalid".into(),
                ..fixture_voice_state()
            },
        ] {
            let mut pending = voice_request(4);
            pending.observe_server(
                "20",
                4,
                Zeroizing::new("synthetic-wrong-guild-token".into()),
                "fixture.discord.media".into(),
            );
            assert!(pending.credentials.lock().unwrap().server.is_none());
            pending.observe_server(
                "10",
                4,
                Zeroizing::new("synthetic-voice-token".into()),
                "fixture.discord.media".into(),
            );
            pending.observe_state(&update, 4);
            assert!(pending.take_context(4).is_none());
        }
    }

    // These fixtures traverse a real loopback WebSocket, Gateway decoding and
    // the worker command/event loop. The private observer records only matched
    // contexts; it never enters run_manual_audio_session, DAVE or CPAL.
    struct PairWire {
        dispatch: mpsc::Sender<GatewayEvent>,
        opcode4: mpsc::Receiver<(String, Option<String>, bool, bool)>,
        server: tokio::task::JoinHandle<()>,
    }
    impl Drop for PairWire {
        fn drop(&mut self) {
            self.server.abort();
        }
    }
    impl PairWire {
        async fn start() -> (
            Session,
            Self,
            mpsc::UnboundedReceiver<(VoiceContext, AudioStart)>,
        ) {
            use futures_util::{SinkExt, StreamExt};
            use serde_json::{Value, json};
            use tokio_tungstenite::tungstenite::Message as WsMessage;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let url = format!("ws://{address}/gateway");
            let gateway_url = url.clone();
            let (dispatch, mut updates) = mpsc::channel::<GatewayEvent>(16);
            let (observed, opcode4) = mpsc::channel(16);
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = tokio_tungstenite::accept_async(socket).await.unwrap();
                socket
                    .send(WsMessage::Text(
                        json!({"op":10,"d":{"heartbeat_interval":1000}})
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
                let identify = socket.next().await.unwrap().unwrap();
                let WsMessage::Text(text) = identify else {
                    panic!("expected fixture Identify");
                };
                let frame: Value = serde_json::from_str(&text).unwrap();
                assert!(frame["op"] == 2);
                assert!(frame["d"]["token"] == "synthetic-pair-gateway-token");
                socket.send(WsMessage::Text(json!({"op":0,"s":1,"t":"READY","d":{
                    "v":10,"user":{"id":"1","username":"Fixture"},"guilds":[],
                    "session_id":"synthetic-gateway-session","resume_gateway_url":gateway_url
                }}).to_string().into())).await.unwrap();
                let mut sequence = 1;
                loop {
                    tokio::select! {
                        update = updates.recv() => {
                            let Some(update) = update else { break; };
                            let (name, data) = match update {
                                GatewayEvent::VoiceStateUpdate(state) => ("VOICE_STATE_UPDATE", json!(state)),
                                GatewayEvent::VoiceServerUpdate(server) => ("VOICE_SERVER_UPDATE", json!({
                                    "guild_id":server.guild_id,"token":server.token,"endpoint":server.endpoint
                                })),
                                _ => panic!("unexpected fixture dispatch type"),
                            };
                            sequence += 1;
                            if socket.send(WsMessage::Text(json!({"op":0,"s":sequence,"t":name,"d":data}).to_string().into())).await.is_err() { break; }
                        },
                        message = socket.next() => {
                            match message {
                                Some(Ok(WsMessage::Text(text))) => {
                                    let frame: Value = serde_json::from_str(&text).unwrap();
                                    match frame["op"].as_u64() {
                                        Some(1) => { if socket.send(WsMessage::Text(json!({"op":11,"d":null}).to_string().into())).await.is_err() { break; } }
                                        Some(4) => {
                                            let data = &frame["d"];
                                            let channel = data["channel_id"].as_str().map(str::to_owned);
                                            if observed.send((data["guild_id"].as_str().unwrap().into(), channel,
                                                data["self_mute"].as_bool().unwrap(), data["self_deaf"].as_bool().unwrap())).await.is_err() { break; }
                                        },
                                        _ => panic!("unexpected fixture worker opcode"),
                                    }
                                },
                                Some(Ok(WsMessage::Ping(bytes))) => { if socket.send(WsMessage::Pong(bytes)).await.is_err() { break; } },
                                Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                                _ => panic!("unexpected fixture frame type"),
                            }
                        }
                    }
                }
            });
            let policy = NetworkPolicy::loopback(&format!("http://{address}/api/v10/")).unwrap();
            let gateway = GatewayClient::connect_with_policy(
                &url,
                AuthSession::with_token("synthetic-pair-gateway-token").unwrap(),
                0,
                policy.clone(),
            )
            .await
            .unwrap();
            let mut state = Session::new(fixture_vault(clear_succeeds));
            state.rest = Some(
                RestClient::with_policy(policy.clone())
                    .unwrap()
                    .with_session(AuthSession::with_token("synthetic-pair-gateway-token").unwrap()),
            );
            state.policy = Some(policy);
            state.gateway = Some(gateway);
            let (matched, contexts) = mpsc::unbounded_channel();
            state.matched_voice_observer = Some(Box::new(move |context, request| {
                assert!(matched.send((context, request)).is_ok());
            }));
            (
                state,
                Self {
                    dispatch,
                    opcode4,
                    server,
                },
                contexts,
            )
        }
        async fn command(&mut self, channel: Option<&str>) {
            // Join uses persisted audio settings (muted by default, not deafened).
            // Leaving explicitly mutes and deafens the disconnected voice state.
            self.command_flags(channel,true,channel.is_none()).await;
        }
        async fn command_flags(&mut self, channel: Option<&str>, expected_mute:bool, expected_deaf:bool) {
            let (guild, observed_channel, mute, deaf) =
                tokio::time::timeout(Duration::from_secs(3), self.opcode4.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(guild, "10");
            assert_eq!(observed_channel.as_deref(), channel);
            assert_eq!((mute,deaf),(expected_mute,expected_deaf));
        }
        async fn fence(&self, events: &mut mpsc::Receiver<Event>, dispatches: Vec<GatewayEvent>) {
            for dispatch in dispatches {
                self.dispatch.send(dispatch).await.unwrap();
            }
            let fence = crate::model::VoiceState {
                user_id: "999".into(),
                guild_id: Some("20".into()),
                channel_id: Some("200".into()),
                ..Default::default()
            };
            self.dispatch
                .send(GatewayEvent::VoiceStateUpdate(fence))
                .await
                .unwrap();
            loop {
                match tokio::time::timeout(Duration::from_secs(3), events.recv())
                    .await
                    .unwrap()
                    .unwrap()
                {
                    Event::Gateway(GatewayEvent::VoiceStateUpdate(state))
                        if state.user_id == "999" =>
                    {
                        break;
                    }
                    Event::Gateway(GatewayEvent::VoiceStateUpdate(_)) => {}
                    _ => panic!("worker leaked server credentials or failed fixture pairing"),
                }
            }
        }
    }

    #[tokio::test]
    async fn loopback_worker_pairs_both_orders_once_only_after_current_join() {
        for (server_first,capture) in [(true,false),(false,false),(true,true),(false,true)] {
            let (state, mut wire, mut contexts) = PairWire::start().await;
            let (commands, receive) = mpsc::channel(16);
            let (send, mut events) = mpsc::channel(64);
            let (status, phase) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
            let server_update = || {
                let mut update=fixture_voice_server();
                update.endpoint=Some("sweetwater-12345.discord.media:2048".into());
                update
            };
            let drive = async {
                assert!(matches!(
                    events.recv().await,
                    Some(Event::Gateway(GatewayEvent::Ready(_)))
                ));
                // Credentials outside an attempt never carry into a later join.
                wire.fence(
                    &mut events,
                    vec![
                        GatewayEvent::VoiceServerUpdate(server_update()),
                        GatewayEvent::VoiceStateUpdate(fixture_voice_state()),
                    ],
                )
                .await;
                assert!(contexts.try_recv().is_err());
                commands
                    .send(Command::VoiceJoin {
                        guild: "10".into(),
                        channel: "100".into(),
                        capture,
                        output: true,
                    })
                    .await
                    .unwrap();
                // Capture controls the local stream; live Gateway flags follow
                // the current audio settings, initially muted/not deafened.
                wire.command_flags(Some("100"),true,false).await;
                let first = if server_first {
                    GatewayEvent::VoiceServerUpdate(server_update())
                } else {
                    GatewayEvent::VoiceStateUpdate(fixture_voice_state())
                };
                wire.fence(&mut events, vec![first]).await;
                assert!(contexts.try_recv().is_err());
                assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Negotiating);
                let second = if server_first {
                    GatewayEvent::VoiceStateUpdate(fixture_voice_state())
                } else {
                    GatewayEvent::VoiceServerUpdate(server_update())
                };
                wire.fence(&mut events, vec![second]).await;
                let (context, request) = contexts.try_recv().unwrap();
                assert_eq!(context.guild_id, "10");
                assert_eq!(context.channel_id, "100");
                assert_eq!(context.user_id, "1");
                assert!(context.token.as_str() == "synthetic-voice-token");
                assert!(context.session_id == "synthetic-voice-session");
                assert_eq!(request.capture,capture);
                assert!(request.output);
                assert_eq!(voice_session::official_voice_url(&context.endpoint).unwrap().port_or_known_default(),Some(2048));
                assert_eq!(context.recognized_members, vec![1]);
                // Duplicate self-state cannot create another owner; this fixture
                // never publishes Active or pretends that audio hardware opened.
                wire.fence(
                    &mut events,
                    vec![GatewayEvent::VoiceStateUpdate(fixture_voice_state())],
                )
                .await;
                assert!(contexts.try_recv().is_err());
                assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Negotiating);
                // A subsequent server allocation retains the existing fail-closed
                // behavior. It cannot launch a second owner without another join.
                wire.dispatch
                    .send(GatewayEvent::VoiceServerUpdate(server_update()))
                    .await
                    .unwrap();
                assert!(matches!(
                    tokio::time::timeout(Duration::from_secs(3), events.recv())
                        .await
                        .unwrap(),
                    Some(Event::Failure(_))
                ));
                wire.command(None).await;
                assert!(contexts.try_recv().is_err());
                assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Failed);
                commands.send(Command::Logout).await.unwrap();
                assert!(matches!(events.recv().await, Some(Event::MemoryClosed)));
                assert!(matches!(events.recv().await, Some(Event::AuthCleared)));
                assert!(matches!(events.recv().await, Some(Event::LoggedOut)));
                drop(commands);
                drop(events);
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(run(receive, send, status, Arc::new(|| {}), state), drive);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn loopback_worker_cancel_leave_and_rejoin_cannot_reuse_server_first_credentials() {
        for cancel in [false, true] {
            let (state, mut wire, mut contexts) = PairWire::start().await;
            let (commands, receive) = mpsc::channel(16);
            let (send, mut events) = mpsc::channel(64);
            let (status, _) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
            let drive = async {
                assert!(matches!(
                    events.recv().await,
                    Some(Event::Gateway(GatewayEvent::Ready(_)))
                ));
                commands
                    .send(Command::VoiceJoin {
                        guild: "10".into(),
                        channel: "100".into(),
                        capture: false,
                        output: false,
                    })
                    .await
                    .unwrap();
                wire.command(Some("100")).await;
                wire.fence(
                    &mut events,
                    vec![GatewayEvent::VoiceServerUpdate(fixture_voice_server())],
                )
                .await;
                commands
                    .send(if cancel {
                        Command::AuthCancel
                    } else {
                        Command::VoiceStop
                    })
                    .await
                    .unwrap();
                wire.command(None).await;
                if cancel {
                    assert!(matches!(events.recv().await, Some(Event::AuthCleared)));
                }
                wire.fence(
                    &mut events,
                    vec![GatewayEvent::VoiceStateUpdate(fixture_voice_state())],
                )
                .await;
                assert!(contexts.try_recv().is_err());
                // Fresh attempt sees a valid self-state first. The old server
                // token must not make it complete; only a new dispatch may do so.
                commands
                    .send(Command::VoiceJoin {
                        guild: "10".into(),
                        channel: "100".into(),
                        capture: false,
                        output: false,
                    })
                    .await
                    .unwrap();
                wire.command(Some("100")).await;
                wire.fence(
                    &mut events,
                    vec![GatewayEvent::VoiceStateUpdate(fixture_voice_state())],
                )
                .await;
                assert!(contexts.try_recv().is_err());
                let mut server = fixture_voice_server();
                server.token = "synthetic-new-voice-token".into();
                wire.fence(&mut events, vec![GatewayEvent::VoiceServerUpdate(server)])
                    .await;
                let (context, _) = contexts.try_recv().unwrap();
                assert!(context.token.as_str() == "synthetic-new-voice-token");
                assert!(contexts.try_recv().is_err());
                commands.send(Command::Logout).await.unwrap();
                wire.command(None).await;
                assert!(matches!(events.recv().await, Some(Event::MemoryClosed)));
                assert!(matches!(events.recv().await, Some(Event::AuthCleared)));
                assert!(matches!(events.recv().await, Some(Event::LoggedOut)));
                drop(commands);
                drop(events);
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(run(receive, send, status, Arc::new(|| {}), state), drive);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn loopback_worker_ignores_peers_and_wrong_guild_then_wipes_on_self_leave_or_move() {
        for channel in [None, Some("200".to_owned())] {
            let (state, mut wire, mut contexts) = PairWire::start().await;
            let (commands, receive) = mpsc::channel(16);
            let (send, mut events) = mpsc::channel(64);
            let (status, phase) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
            let drive = async {
                assert!(matches!(
                    events.recv().await,
                    Some(Event::Gateway(GatewayEvent::Ready(_)))
                ));
                commands
                    .send(Command::VoiceJoin {
                        guild: "10".into(),
                        channel: "100".into(),
                        capture: false,
                        output: false,
                    })
                    .await
                    .unwrap();
                wire.command(Some("100")).await;
                wire.fence(
                    &mut events,
                    vec![
                        GatewayEvent::VoiceServerUpdate(fixture_voice_server()),
                        GatewayEvent::VoiceStateUpdate(crate::model::VoiceState {
                            user_id: "2".into(),
                            ..fixture_voice_state()
                        }),
                        GatewayEvent::VoiceStateUpdate(crate::model::VoiceState {
                            guild_id: Some("20".into()),
                            ..fixture_voice_state()
                        }),
                    ],
                )
                .await;
                assert!(contexts.try_recv().is_err());
                assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Negotiating);
                wire.fence(
                    &mut events,
                    vec![GatewayEvent::VoiceStateUpdate(crate::model::VoiceState {
                        channel_id: channel,
                        ..fixture_voice_state()
                    })],
                )
                .await;
                wire.command(None).await;
                assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Stopped);
                wire.fence(
                    &mut events,
                    vec![
                        GatewayEvent::VoiceStateUpdate(fixture_voice_state()),
                        GatewayEvent::VoiceServerUpdate(fixture_voice_server()),
                    ],
                )
                .await;
                assert!(contexts.try_recv().is_err());
                commands.send(Command::Logout).await.unwrap();
                assert!(matches!(events.recv().await, Some(Event::MemoryClosed)));
                assert!(matches!(events.recv().await, Some(Event::AuthCleared)));
                assert!(matches!(events.recv().await, Some(Event::LoggedOut)));
                drop(commands);
                drop(events);
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(run(receive, send, status, Arc::new(|| {}), state), drive);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn loopback_worker_expires_server_first_after_ten_seconds_and_drops_late_self_state() {
        let (state, mut wire, mut contexts) = PairWire::start().await;
        let (commands, receive) = mpsc::channel(16);
        let (send, mut events) = mpsc::channel(64);
        let (status, phase) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let drive = async {
            assert!(matches!(
                events.recv().await,
                Some(Event::Gateway(GatewayEvent::Ready(_)))
            ));
            commands
                .send(Command::VoiceJoin {
                    guild: "10".into(),
                    channel: "100".into(),
                    capture: false,
                    output: false,
                })
                .await
                .unwrap();
            wire.command(Some("100")).await;
            wire.fence(
                &mut events,
                vec![GatewayEvent::VoiceServerUpdate(fixture_voice_server())],
            )
            .await;
            assert!(contexts.try_recv().is_err());
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(12), events.recv())
                    .await
                    .unwrap(),
                Some(Event::VoiceFailed(failure)) if failure.class == "voice_context_timeout"
            ));
            wire.command(None).await;
            assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Failed);
            wire.fence(
                &mut events,
                vec![
                    GatewayEvent::VoiceStateUpdate(fixture_voice_state()),
                    GatewayEvent::VoiceServerUpdate(fixture_voice_server()),
                ],
            )
            .await;
            assert!(contexts.try_recv().is_err());
            commands.send(Command::Logout).await.unwrap();
            assert!(matches!(events.recv().await, Some(Event::MemoryClosed)));
            assert!(matches!(events.recv().await, Some(Event::AuthCleared)));
            assert!(matches!(events.recv().await, Some(Event::LoggedOut)));
            drop(commands);
            drop(events);
        };
        tokio::time::timeout(Duration::from_secs(16), async {
            tokio::join!(run(receive, send, status, Arc::new(|| {}), state), drive);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn null_endpoint_waits_for_new_allocation_without_leaving_or_reusing_credentials() {
        for capture in [false,true] {
            let mut state = Session::new(fixture_vault(clear_succeeds));
            state.policy=Some(NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap());
            state.user_id=Some("1".into()); state.voice_generation=4; state.voice_guild=Some("10".into());
            let (tx,mut rx)=mpsc::unbounded_channel();
            state.matched_voice_observer=Some(Box::new(move |context,request| {tx.send((context,request)).unwrap();}));
            let mut pending=voice_request(4); pending.request.capture=capture;
            pending.observe_state(&fixture_voice_state(),4);
            pending.observe_server("10",4,Zeroizing::new("synthetic-old-token".into()),"fixture.discord.media".into());
            let deadline=pending.deadline;
            state.pending_voice=Some(pending);
            let (status,phase)=tokio::sync::watch::channel(voice::AudioSessionPhase::Negotiating);
            let wake:Arc<dyn Fn()+Send+Sync>=Arc::new(||{});
            let mut update=fixture_voice_server(); update.endpoint=None;
            let event=handle_gateway_event(&mut state,GatewayEvent::VoiceServerUpdate(update),&status,&wake).await;
            assert!(matches!(event,Some(Event::VoiceWaitingEndpoint)));
            let pending=state.pending_voice.as_ref().unwrap();
            assert_eq!(pending.deadline,deadline); assert_eq!(state.voice_generation,4);
            assert_eq!(state.voice_guild.as_deref(),Some("10"));
            assert!(pending.credentials.lock().unwrap().server.is_none());
            assert!(rx.try_recv().is_err()); assert!(state.voice_thread.is_none());
            assert_eq!(*phase.borrow(),voice::AudioSessionPhase::Negotiating);
            let mut update=fixture_voice_server(); update.endpoint=Some("sweetwater-12345.discord.media:2048".into());
            let event=handle_gateway_event(&mut state,GatewayEvent::VoiceServerUpdate(update),&status,&wake).await;
            assert!(event.is_none());
            let (context,request)=rx.try_recv().unwrap();
            assert_eq!(request.capture,capture); assert!(request.output);
            assert_eq!(voice_session::official_voice_url(&context.endpoint).unwrap().port(),Some(2048));
            assert_eq!(context.token.as_str(),"synthetic-voice-token");
            assert!(rx.try_recv().is_err());
        }
    }
    #[tokio::test]
    async fn worker_rejects_invalid_server_context_and_stale_generation_before_owner_entry() {
        for case in 0..7 {
            let mut state = Session::new(fixture_vault(clear_succeeds));
            state.policy = Some(NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap());
            state.user_id = Some("1".into());
            state.voice_generation = 4;
            state.voice_guild = Some("10".into());
            state.matched_voice_observer = Some(Box::new(|_, _| {
                panic!("invalid context reached owner entry")
            }));
            let mut pending = voice_request(if case == 6 { 3 } else { 4 });
            pending.observe_state(&fixture_voice_state(), pending.generation);
            state.pending_voice = Some(pending);
            let mut server = fixture_voice_server();
            match case {
                0 => server.endpoint = None,
                1 => server.endpoint = Some("ws://127.0.0.1:1/".into()),
                2 => server.token.clear(),
                3 => server.token = "x".repeat(4097),
                4 => server.token = "synthetic\ninvalid".into(),
                5 => server.guild_id = "20".into(),
                _ => {}
            }
            let (status, phase) =
                tokio::sync::watch::channel(voice::AudioSessionPhase::Negotiating);
            let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
            let event = handle_gateway_event(
                &mut state,
                GatewayEvent::VoiceServerUpdate(server),
                &status,
                &wake,
            )
            .await;
            if case == 0 {
                assert!(matches!(event, Some(Event::VoiceWaitingEndpoint)));
                assert!(state.pending_voice.is_some());
                assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Negotiating);
            } else if case < 5 {
                let expected = match case {
                    0 => "endpoint_missing", 1 => "endpoint_authority_invalid",
                    2 => "voice_token_missing", _ => "voice_token_invalid",
                };
                assert!(matches!(event, Some(Event::VoiceFailed(failure)) if failure.class == expected));
                assert!(state.pending_voice.is_none());
                assert_eq!(*phase.borrow(), voice::AudioSessionPhase::Failed);
            } else {
                assert!(event.is_none());
                assert!(
                    state
                        .pending_voice
                        .as_ref()
                        .unwrap()
                        .credentials
                        .lock()
                        .unwrap()
                        .server
                        .is_none()
                );
            }
            assert!(state.voice_thread.is_none() && state.voice_stop.is_none());
            state.stop_voice();
        }
    }

    #[tokio::test]
    async fn failed_vault_cleanup_closes_memory_and_retains_retry_obligation() {
        let policy = NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap();
        let mut state = Session::new(fixture_vault(clear_fails));
        // This private injected obligation never grants a live capability or touches keyring.
        state.policy = Some(policy.clone());
        state.vault_policy = Some(policy.clone());
        state.rest = Some(RestClient::with_policy(policy).unwrap());
        state.persist = true;
        state.close_memory().await;
        assert!(matches!(state.clear_saved_session(), Event::Failure(_)));
        assert!(state.rest.is_none() && state.gateway.is_none() && state.policy.is_none());
        assert!(!state.persist);
        assert!(state.vault_policy.is_some());
        state.vault.clear = clear_succeeds;
        state.close_memory().await;
        assert!(matches!(state.clear_saved_session(), Event::LoggedOut));
        assert!(state.vault_policy.is_none());
    }

    #[tokio::test]
    async fn auth_cancel_aborts_a_pending_connection_without_clearing_saved_session() {
        let policy = NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap();
        let mut state = Session::new(fixture_vault(clear_fails));
        state.policy = Some(policy.clone());
        state.vault_policy = Some(policy);
        state.persist = true;
        state.connecting = Some(tokio::spawn(std::future::pending::<
            Result<Connected, remote_auth::AuthFailure>,
        >()));
        let task = state.connecting.as_ref().unwrap().abort_handle();
        state.cancel_auth().await;
        tokio::task::yield_now().await;
        assert!(task.is_finished());
        assert!(state.connecting.is_none() && state.auth.is_none() && !state.persist);
        assert!(state.vault_policy.is_some());
    }

    #[tokio::test]
    async fn remote_auth_events_and_authenticated_connection_reach_the_worker_over_loopback() {
        use axum::{
            Json, Router,
            extract::{
                State, WebSocketUpgrade,
                ws::{Message as WsMessage, WebSocket},
            },
            routing::{get, post},
        };
        use base64::{
            Engine,
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        };
        use rsa::{Oaep, RsaPublicKey, pkcs8::DecodePublicKey, rand_core::OsRng};
        use serde_json::{Value, json};
        use sha2::{Digest, Sha256};

        #[derive(Clone)]
        struct Fixture {
            public: Arc<tokio::sync::Mutex<Option<RsaPublicKey>>>,
            gateway: String,
        }
        async fn auth_socket(mut socket: WebSocket, fixture: Fixture) {
            let Some(Ok(WsMessage::Text(init))) = socket.recv().await else {
                return;
            };
            let init: Value = serde_json::from_str(&init).unwrap();
            assert!(init["op"] == "init");
            let der = STANDARD
                .decode(init["encoded_public_key"].as_str().unwrap())
                .unwrap();
            let public = RsaPublicKey::from_public_key_der(&der).unwrap();
            let fingerprint = URL_SAFE_NO_PAD.encode(Sha256::digest(&der));
            let user = STANDARD.encode(
                public
                    .encrypt(&mut OsRng, Oaep::new::<Sha256>(), b"1:0:0:Fixture")
                    .unwrap(),
            );
            *fixture.public.lock().await = Some(public);
            for frame in [
                json!({"op":"hello","heartbeat_interval":1000,"timeout_ms":10000}),
                json!({"op":"pending_remote_init","fingerprint":fingerprint}),
                json!({"op":"pending_ticket","encrypted_user_payload":user}),
                json!({"op":"pending_login","ticket":"synthetic-worker-ticket"}),
            ] {
                if socket
                    .send(WsMessage::Text(frame.to_string().into()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            // Official-style lifecycle: QR WS closes immediately after ticket.
            let _ = socket
                .send(WsMessage::Close(Some(axum::extract::ws::CloseFrame {
                    code: 1000,
                    reason: "synthetic normal completion".into(),
                })))
                .await;
        }
        async fn gateway_socket(mut socket: WebSocket, url: String) {
            socket
                .send(WsMessage::Text(
                    json!({"op":10,"d":{"heartbeat_interval":1000}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
            let Some(Ok(WsMessage::Text(text))) = socket.recv().await else {
                return;
            };
            let identify: Value = serde_json::from_str(&text).unwrap();
            // Boolean assertions never print a secret or a complete provider payload.
            assert!(identify["op"] == 2);
            assert!(identify["d"]["token"] == "synthetic-worker-remote-session");
            let frame = post_qr_fixture::large_ready(&url);
            assert!(frame.len() > 8 * 1024 * 1024);
            socket.send(WsMessage::Text(frame.into())).await.unwrap();
            while let Some(Ok(message)) = socket.recv().await {
                if let WsMessage::Text(text) = message {
                    let value: Value = serde_json::from_str(&text).unwrap();
                    if value["op"] == 1 {
                        let _ = socket
                            .send(WsMessage::Text(
                                json!({"op":11,"d":null}).to_string().into(),
                            ))
                            .await;
                    }
                } else if matches!(message, WsMessage::Close(_)) {
                    return;
                }
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fixture = Fixture {
            public: Arc::new(tokio::sync::Mutex::new(None)),
            gateway: format!("ws://{address}/gateway"),
        };
        let router = Router::new()
            .route(
                "/remote-auth/",
                get(
                    |State(fixture): State<Fixture>, upgrade: WebSocketUpgrade| async move {
                        upgrade.on_upgrade(move |socket| auth_socket(socket, fixture))
                    },
                ),
            )
            .route(
                "/api/v10/users/@me/remote-auth/login",
                post(
                    |State(fixture): State<Fixture>, Json(input): Json<Value>| async move {
                        assert!(input["ticket"] == "synthetic-worker-ticket");
                        let public = fixture.public.lock().await;
                        let encrypted = public
                            .as_ref()
                            .unwrap()
                            .encrypt(
                                &mut OsRng,
                                Oaep::new::<Sha256>(),
                                b"synthetic-worker-remote-session",
                            )
                            .unwrap();
                        Json(json!({"encrypted_token":STANDARD.encode(encrypted)}))
                    },
                ),
            )
            .route(
                "/api/v10/gateway",
                get(|State(fixture): State<Fixture>| async move {
                    Json(json!({"url":fixture.gateway}))
                }),
            )
            .route(
                "/gateway",
                get(
                    |State(fixture): State<Fixture>, upgrade: WebSocketUpgrade| async move {
                        upgrade.on_upgrade(move |socket| gateway_socket(socket, fixture.gateway))
                    },
                ),
            )
            .with_state(fixture);
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let policy = NetworkPolicy::loopback(&format!("http://{address}/api/v10/")).unwrap();
        let mut state = Session::new(fixture_vault(clear_fails));
        state.policy = Some(policy.clone());
        state.auth = Some(remote_auth::start(policy));
        let (commands, receive) = mpsc::channel(16);
        let (send, mut events) = mpsc::channel(64);
        let (voice_status, _) = tokio::sync::watch::channel(voice::AudioSessionPhase::Idle);
        let drive = async move {
            let mut qr = false;
            let mut scanned = false;
            let mut cleared = false;
            let mut phases = Vec::new();
            loop {
                match events.recv().await.unwrap() {
                    Event::SessionProgress(phase) => phases.push(phase),
                    Event::QrFingerprint(value) => {
                        assert_eq!(value.len(), 43);
                        qr = true;
                    }
                    Event::AuthScanned(user) => {
                        assert!(qr);
                        assert_eq!(user.id, "1");
                        scanned = true;
                    }
                    Event::QrClosed => {
                        assert!(scanned);
                        cleared = true;
                    }
                    Event::Gateway(GatewayEvent::Ready(ready)) => {
                        assert!(qr && scanned && cleared);
                        let mut ui_state = crate::state::AppState::default();
                        assert!(!crate::presentation::authenticated_view(false, &ui_state));
                        ui_state.apply_gateway(GatewayEvent::Ready(ready));
                        assert!(crate::presentation::authenticated_view(false, &ui_state));
                        assert_eq!(ui_state.guilds.len(), 80);
                        assert_eq!(ui_state.private_channels[0].name, "Peer display");
                        for phase in [
                            remote_auth::AuthPhase::PendingLoginReceived,
                            remote_auth::AuthPhase::TicketExchangeHttp,
                            remote_auth::AuthPhase::TokenDecrypt,
                            remote_auth::AuthPhase::GatewayDiscover,
                            remote_auth::AuthPhase::GatewayWsConnect,
                            remote_auth::AuthPhase::GatewayHelloIdentify,
                            remote_auth::AuthPhase::GatewayReadyFrame,
                            remote_auth::AuthPhase::GatewayReadyParse,
                        ] {
                            assert!(
                                phases.contains(&phase),
                                "sanitized phase must be delivered before READY: {phase:?}"
                            );
                        }
                        break;
                    }
                    Event::Failure(message) => panic!("{message}"),
                    _ => {}
                }
            }
            commands.send(Command::Logout).await.unwrap();
            assert!(matches!(events.recv().await, Some(Event::MemoryClosed)));
            assert!(matches!(events.recv().await, Some(Event::AuthCleared)));
            assert!(matches!(events.recv().await, Some(Event::LoggedOut)));
            drop(events);
            drop(commands);
        };
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(
                run(receive, send, voice_status, Arc::new(|| {}), state),
                drive
            );
        })
        .await
        .unwrap();
        server.abort();
    }
}

#[cfg(test)]
#[tokio::test]
async fn native_relay_lease_stop_cancels_inflight_http_without_waiting_for_deadline() {
    use ring::{rand::SystemRandom, signature::{self, KeyPair}};
    let identity = Arc::new(BoundNativeIdentity::new_ephemeral().unwrap());
    let issuer_key = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let issuer = signature::Ed25519KeyPair::from_pkcs8(issuer_key.as_ref()).unwrap();
    let authority_key: [u8; 32] = issuer.public_key().as_ref().try_into().unwrap();
    let audience = [7; 32];
    let scope = BindingSession {
        account_id: 44, account_epoch: 8, voice_generation: 2,
        dave_revision: 1, room: discord_native_media::discovery::VoiceRoom {
            guild: 30, channel: 31, room: [2;16], call:[3;16],
            generation:4,epoch:5,
        },
    };
    let now = crate::signalling_client::now_ms().unwrap();
    let binding = identity.binding();
    let mut grant = AuthorityAttestation {
        version: crate::voice_identity::AUTHORITY_BINDING_VERSION,
        user_id: 44, peer: binding.peer,
        signing_public_key: binding.signing_public_key,
        room: scope.room.into(), audience, issued_ms: now,
        expires_ms: now + 90_000, nonce:[9;16], signature:[0;64],
    };
    let signed = grant.signing_message();
    grant.signature.copy_from_slice(issuer.sign(&signed).as_ref());
    let mut bridge = IdentityBridge::new(authority_key, audience);
    bridge.replace_session(scope);
    bridge.observe(grant.clone(), now).unwrap();
    let facts = voice_session::VoiceMembershipFacts {
        guild_id:30, channel_id:31, self_id:44, connected:vec![44],
        dave_version:Some(crate::dave::DAVE_PROTOCOL_VERSION), revision:1,
    };
    let (voice_owner, receiver) = tokio::sync::watch::channel(Some(facts));
    let current = receiver.clone();
    let authority = Arc::new(RevocableNativeBindingAuthority::new(
        bridge, move || current.has_changed().ok()
            .and_then(|_| current.borrow().clone()).map(|facts| (scope,facts)),
    ));
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _stream = server.accept().await.unwrap().0;
        let _ = accepted_tx.send(());
        // Leave the first HTTP call unfinished. Only the separately prepared
        // terminal Stop may make a second HTTP request after local revoke.
        let (mut stop_socket, _) = server.accept().await.unwrap();
        let mut request = [0; 8192];
        let size = stop_socket.read(&mut request).await.unwrap();
        assert!(String::from_utf8_lossy(&request[..size]).starts_with("POST /v1/relay/send"));
        stop_socket.write_all(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        ).await.unwrap();
    });
    let config = SignallingConfig::loopback(
        &format!("http://{address}/"), authority_key, audience,
    ).unwrap();
    let lease = Arc::new(NativeRelayLease {
        client: SignallingClient::new_loopback(config).unwrap(),
        identity, grant: NativeGrantState::new(grant), scope, authority: authority.clone(),
        membership: receiver, poll_serial: tokio::sync::Mutex::new(()),
        retired: tokio::sync::watch::channel(false).0,
    });
    // Both futures must be movable to Tokio tasks; std::sync lock guards are
    // never retained through network awaits.
    fn assert_send<T: Send>(_: T) {}
    assert_send(lease.poll());
    assert!(lease.valid());
    let announce = discord_native_media::discovery::StreamAnnounce::issue(
        lease.identity.media(),scope.room,44,
        discord_native_media::invite::TRACK_SCREEN_VIDEO,now,now+60_000,
    ).unwrap().verify(
        discord_native_media::discovery::AnnouncementPolicy {
            room:scope.room, streamer_user:44,pinned_host:binding,
        },now,
    ).unwrap();
    let terminal = lease.prepare_terminal_stop(&announce).unwrap();
    // A viewer has only a directed, separately signed WatchLeave permit.
    // A remote host's verified stream is not a local StreamStop grant.
    let remote_host = discord_native_media::crypto::NativeIdentity::new_ephemeral().unwrap();
    let remote_announce = discord_native_media::discovery::StreamAnnounce::issue(
        &remote_host, scope.room, 99,
        discord_native_media::invite::TRACK_SCREEN_VIDEO, now, now + 60_000,
    ).unwrap().verify(
        discord_native_media::discovery::AnnouncementPolicy {
            room: scope.room, streamer_user: 99,
            pinned_host: remote_host.binding(),
        }, now,
    ).unwrap();
    assert!(matches!(lease.prepare_terminal_watch_leave(&announce),
        Err(SignallingError::Denied)));
    let leave = lease.prepare_terminal_watch_leave(&remote_announce).unwrap();
    assert_eq!(leave.0.recipient, Some(remote_host.binding().peer));
    let discord_native_media::signalling_wire::RoomSignallingMessage::WatchLeave(signed_leave) =
        discord_native_media::signalling_wire::RoomSignallingMessage::from_wire(&leave.0.wire).unwrap()
    else { panic!("viewer terminal permit must carry only a signed WatchLeave"); };
    assert_eq!(signed_leave.viewer_user, 44);
    assert_eq!(signed_leave.viewer, binding);
    assert_eq!(signed_leave.host_peer, remote_host.binding().peer);
    assert_eq!(signed_leave.stream, remote_announce.stream_binding());
    let discord_native_media::signalling_wire::RoomSignallingMessage::StreamStop(stop) =
        discord_native_media::signalling_wire::RoomSignallingMessage::from_wire(&terminal.wire).unwrap()
    else { panic!("terminal permit must carry only a signed Stop"); };
    assert_eq!(stop.stream_id,announce.stream_id());
    assert_eq!(stop.room,scope.room);
    let pending = tokio::spawn({
        let lease = lease.clone();
        async move { lease.send(None,b"DNW1-incomplete").await }
    });
    tokio::time::timeout(Duration::from_secs(2), accepted_rx)
        .await.expect("HTTP did not start").unwrap();
    lease.retire();
    assert_eq!(tokio::time::timeout(Duration::from_millis(400), pending)
        .await.expect("Media Stop must cancel HTTP before the 8-second deadline")
        .unwrap(), Err(SignallingError::Expired));
    assert!(!lease.valid());
    assert!(!*authority.subscribe_revocation().borrow(),
        "per-request retirement must not revoke the OAuth authority");
    assert!(matches!(lease.prepare_terminal_stop(&announce),Err(SignallingError::Denied)));
    assert!(matches!(lease.prepare_terminal_watch_leave(&remote_announce),
        Err(SignallingError::Denied)));
    assert_eq!(terminal.send_once().await,Ok(()),
        "a pre-authorized one-shot Stop may be sent after local revocation");
    assert_eq!(terminal.send_once().await,Err(SignallingError::Denied),
        "the terminal permit must be consumed even after success");
    authority.revoke();
    assert!(*authority.subscribe_revocation().borrow(),
        "logout / voice loss must still revoke the underlying identity");
    drop(voice_owner);
    server_task.abort();
}

#[cfg(test)]
#[test]
fn channel_admin_uncertain_mutations_warn_before_retry() {
    use crate::rest::RestError as R;
    for error in [R::Timeout,R::Transport,R::InvalidResponse,R::BodyTooLarge,R::Status(500),R::Status(503)] {
        assert!(channel_admin_failure(error).contains("Confira a lista de canais antes de tentar novamente"));
    }
    assert!(channel_admin_failure(R::AuthenticationChallenge).contains("verificação"));
    assert!(channel_admin_failure(R::Status(429)).contains("Aguarde"));
    assert!(channel_admin_failure(R::RateLimited{retry_after_ms:1000}).contains("Aguarde"));
}

#[cfg(test)]
mod active_native_renewal_tests {
    use super::*;
    use ring::{rand::SystemRandom, signature::{self, KeyPair}};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn fixture() -> (
        Arc<NativeRelayLease>, signature::Ed25519KeyPair,
        tokio::net::TcpListener,
        tokio::sync::watch::Sender<Option<voice_session::VoiceMembershipFacts>>,
    ) {
        let issuer_bytes=signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let issuer=signature::Ed25519KeyPair::from_pkcs8(issuer_bytes.as_ref()).unwrap();
        let key: [u8;32]=issuer.public_key().as_ref().try_into().unwrap();
        let audience=[7;32];
        let identity=Arc::new(BoundNativeIdentity::new_ephemeral().unwrap());
        let scope=BindingSession {
            account_id:44,account_epoch:8,voice_generation:2,dave_revision:1,
            room:discord_native_media::discovery::VoiceRoom {
                guild:30,channel:31,room:[2;16],call:[3;16],generation:4,epoch:5,
            },
        };
        let now=crate::signalling_client::now_ms().unwrap();
        let mut grant=AuthorityAttestation {
            version:crate::voice_identity::AUTHORITY_BINDING_VERSION,
            user_id:44,peer:identity.binding().peer,
            signing_public_key:identity.binding().signing_public_key,
            room:scope.room.into(),audience,issued_ms:now-60_000,
            expires_ms:now+2_000,nonce:[9;16],signature:[0;64],
        };
        let signed = grant.signing_message();
        grant.signature.copy_from_slice(issuer.sign(&signed).as_ref());
        let mut bridge=IdentityBridge::new(key,audience);
        bridge.replace_session(scope);
        bridge.observe(grant.clone(),now).unwrap();
        let facts=voice_session::VoiceMembershipFacts {
            guild_id:30,channel_id:31,self_id:44,connected:vec![44],
            dave_version:Some(crate::dave::DAVE_PROTOCOL_VERSION),revision:1,
        };
        let (sender,receiver)=tokio::sync::watch::channel(Some(facts));
        let current=receiver.clone();
        let authority=Arc::new(RevocableNativeBindingAuthority::new(
            bridge,move ||current.has_changed().ok()
                .and_then(|_|current.borrow().clone()).map(|facts|(scope,facts)),
        ));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config=SignallingConfig::loopback(
            &format!("http://{}/",listener.local_addr().unwrap()),key,audience).unwrap();
        let lease=Arc::new(NativeRelayLease {
            client:SignallingClient::new_loopback(config).unwrap(),
            identity,grant:NativeGrantState::new(grant),scope,authority,
            membership:receiver,poll_serial:tokio::sync::Mutex::new(()),
            retired:tokio::sync::watch::channel(false).0,
        });
        (lease,issuer,listener,sender)
    }

    #[tokio::test]
    async fn pending_browser_flow_expires_and_cannot_be_reoffered_by_worker() {
        let (lease,_issuer,_listener,_voice)=fixture().await;
        let mut state=Session::new(Vault::default());
        let now=crate::signalling_client::now_ms().unwrap();
        state.native_identity=Some(NativeEnrollment {
            session:lease.scope,client:lease.client.clone(),
            identity:lease.identity.clone(),
            bridge:lease.authority.snapshot_bridge().unwrap(),
            authority:lease.authority.clone(),relay_lease:None,
            flow:IdentityStart {
                flow_id:[1;16],challenge:[2;16],
                authorization_url:"http://127.0.0.1/expired-fixture".into(),
                expires_ms:now-1,
            },
            grant:None,auto_claim_until:None,
            prepared_attempt:None,media_ever_started:false,
        });
        assert!(state.retire_expired_pending_native_flow(now));
        assert!(state.native_identity.is_none(),
            "new Begin must start a fresh issuer flow instead of repeating its stale URL");
        assert!(*lease.authority.subscribe_revocation().borrow());
    }

    fn new_grant(lease:&NativeRelayLease, issuer:&signature::Ed25519KeyPair,
        nonce:[u8;16]) -> AuthorityAttestation {
        let mut grant=lease.current_grant().unwrap();
        let now=crate::signalling_client::now_ms().unwrap();
        grant.issued_ms=now;
        grant.expires_ms=now+90_000;
        grant.nonce=nonce;
        let signed = grant.signing_message();
        grant.signature.copy_from_slice(issuer.sign(&signed).as_ref());
        grant
    }

    async fn serve_one(mut socket:tokio::net::TcpStream,
        status:&str, body:&str) {
        let mut data=[0;8192];
        let n=socket.read(&mut data).await.unwrap();
        assert!(String::from_utf8_lossy(&data[..n]).starts_with("POST /v1/identity/resume"));
        socket.write_all(format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()).as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn active_lease_refreshes_signed_grant_without_changing_scope_or_key() {
        let (lease,issuer,listener,_voice)=fixture().await;
        let binding=lease.identity.binding();
        let scope=lease.scope;
        let fresh=new_grant(&lease,&issuer,[10;16]);
        let response=serde_json::json!({"attestation":fresh}).to_string();
        let server=tokio::spawn(async move {
            serve_one(listener.accept().await.unwrap().0,"200 OK",&response).await;
        });
        let mut generation=lease.subscribe_renewals();
        let task=tokio::spawn(lease.clone().renew_while_active());
        tokio::time::timeout(Duration::from_secs(3),generation.changed())
            .await.unwrap().unwrap();
        assert_eq!(*generation.borrow(),1);
        assert!(lease.valid());
        assert_eq!(lease.current_grant().unwrap().nonce,[10;16]);
        assert_eq!(lease.identity.binding(),binding);
        assert_eq!(lease.scope,scope);
        server.await.unwrap();
        lease.retire();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn explicit_provider_revoke_kills_active_lease_and_oauth_authority() {
        let (lease,_issuer,listener,_voice)=fixture().await;
        let server=tokio::spawn(async move {
            serve_one(listener.accept().await.unwrap().0,"401 Unauthorized",
                r#"{"error":"provider_revoked"}"#).await;
        });
        let task=tokio::spawn(lease.clone().renew_while_active());
        tokio::time::timeout(Duration::from_secs(3),task).await.unwrap().unwrap();
        assert!(!lease.valid());
        assert!(*lease.authority.subscribe_revocation().borrow());
        assert_eq!(lease.renewal_generation(),0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn issuer_signed_wrong_user_room_or_epoch_is_never_installed() {
        for case in 0..3 {
            let (lease,issuer,listener,_voice)=fixture().await;
            let mut wrong=new_grant(&lease,&issuer,[20+case;16]);
            match case {
                0 => wrong.user_id=99,
                1 => wrong.room.channel=999,
                _ => wrong.room.epoch=wrong.room.epoch.saturating_add(1),
            }
            let signed=wrong.signing_message();
            wrong.signature.copy_from_slice(issuer.sign(&signed).as_ref());
            let response=serde_json::json!({"attestation":wrong}).to_string();
            let server=tokio::spawn(async move {
                serve_one(listener.accept().await.unwrap().0,"200 OK",&response).await;
            });
            tokio::time::timeout(Duration::from_secs(3),
                tokio::spawn(lease.clone().renew_while_active())).await
                .unwrap().unwrap();
            assert!(!lease.valid(),"wrong issuer scope must revoke the old lease too");
            assert_eq!(lease.renewal_generation(),0);
            assert!(*lease.authority.subscribe_revocation().borrow());
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn voice_loss_during_issuer_http_revokes_fresh_claim_after_response() {
        let (lease,issuer,listener,voice)=fixture().await;
        let fresh=new_grant(&lease,&issuer,[30;16]);
        let response=serde_json::json!({"attestation":fresh}).to_string();
        let (seen_tx,seen_rx)=tokio::sync::oneshot::channel();
        let (release_tx,release_rx)=tokio::sync::oneshot::channel();
        let server=tokio::spawn(async move {
            let (mut socket,_)=listener.accept().await.unwrap();
            let mut data=[0;8192];
            let n=socket.read(&mut data).await.unwrap();
            assert!(String::from_utf8_lossy(&data[..n])
                .starts_with("POST /v1/identity/resume"));
            seen_tx.send(()).unwrap();
            release_rx.await.unwrap();
            socket.write_all(format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response.len(),response).as_bytes()).await.unwrap();
            let (mut revoke,_)=listener.accept().await.unwrap();
            let n=revoke.read(&mut data).await.unwrap();
            assert!(String::from_utf8_lossy(&data[..n])
                .starts_with("POST /v1/identity/revoke"),
                "a successful resume cannot survive subsequent voice loss");
            revoke.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}"
            ).await.unwrap();
        });
        let task=tokio::spawn(lease.clone().renew_while_active());
        tokio::time::timeout(Duration::from_secs(3),seen_rx).await.unwrap().unwrap();
        voice.send_replace(None);
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3),task).await.unwrap().unwrap();
        assert!(!lease.valid());
        assert_eq!(lease.renewal_generation(),0,
            "HTTP completed after leave must not install a usable grant");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stop_during_provider_http_retains_renewed_oauth_but_retires_media_lease() {
        let (lease,issuer,listener,_voice)=fixture().await;
        let fresh=new_grant(&lease,&issuer,[11;16]);
        let response=serde_json::json!({"attestation":fresh}).to_string();
        let (seen_tx,seen_rx)=tokio::sync::oneshot::channel();
        let (release_tx,release_rx)=tokio::sync::oneshot::channel();
        let server=tokio::spawn(async move {
            let (mut socket,_)=listener.accept().await.unwrap();
            let mut data=[0;8192];
            let n=socket.read(&mut data).await.unwrap();
            assert!(String::from_utf8_lossy(&data[..n]).starts_with("POST /v1/identity/resume"));
            let _=seen_tx.send(());
            release_rx.await.unwrap();
            socket.write_all(format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response.len(),response).as_bytes()).await.unwrap();
        });
        let task=tokio::spawn(lease.clone().renew_while_active());
        tokio::time::timeout(Duration::from_secs(3),seen_rx).await.unwrap().unwrap();
        lease.retire();
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3),task).await.unwrap().unwrap();
        assert_eq!(lease.current_grant().unwrap().nonce,[11;16]);
        assert!(!lease.valid());
        assert!(!*lease.authority.subscribe_revocation().borrow(),
            "Stop retires the media attempt but preserves resumable OAuth");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn outstanding_poll_switches_to_new_signed_grant_without_emitting_old_mailbox() {
        let (lease,issuer,listener,_voice)=fixture().await;
        let fresh=new_grant(&lease,&issuer,[12;16]);
        let (entered_tx,entered_rx)=tokio::sync::oneshot::channel();
        let server=tokio::spawn(async move {
            let (mut old,_)=listener.accept().await.unwrap();
            let mut buffer=[0;8192];
            let n=old.read(&mut buffer).await.unwrap();
            assert!(String::from_utf8_lossy(&buffer[..n]).starts_with("POST /v1/relay/poll"));
            let _=entered_tx.send(());
            // The old issuer mailbox is replaced before it can answer.
            let (mut current,_)=listener.accept().await.unwrap();
            let n=current.read(&mut buffer).await.unwrap();
            assert!(String::from_utf8_lossy(&buffer[..n]).starts_with("POST /v1/relay/poll"));
            current.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 17\r\nconnection: close\r\n\r\n{\"deliveries\":[]}"
            ).await.unwrap();
            // Old denied response is never delivered or installed.
            let _=old.write_all(
                b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}"
            ).await;
        });
        let poll=tokio::spawn({
            let lease=lease.clone();
            async move { lease.poll().await }
        });
        tokio::time::timeout(Duration::from_secs(3),entered_rx).await.unwrap().unwrap();
        let mut bridge=lease.authority.snapshot_bridge().unwrap();
        let now=crate::signalling_client::now_ms().unwrap();
        bridge.revoke_user(fresh.user_id);
        bridge.observe(fresh.clone(),now).unwrap();
        assert!(lease.authority.install_grant_bridge(&bridge,
            ||lease.grant.replace(fresh).is_ok()));
        assert!(tokio::time::timeout(Duration::from_secs(3),poll).await
            .unwrap().unwrap().unwrap().is_empty());
        assert_eq!(lease.renewal_generation(),1);
        server.await.unwrap();
    }
}
