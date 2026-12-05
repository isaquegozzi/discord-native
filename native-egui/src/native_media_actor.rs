//! Normal-app Native media coordinator.
//!
//! Runs outside the Worker command loop so a long HTTP relay poll, browser
//! issuer or ICE negotiation cannot block a queued Stop. The only issuer for
//! identity and signing is Core's owned NativeRelayLease. A signed control
//! packet is not treated as successful capture, and the viewer cannot draw a
//! pixel until MediaOwner has verified AEAD, track, decode and current Core
//! authority. No accounts, devices or portal are used by unit tests.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use discord_native_media::{
    contract::{MediaError, MediaKey, MediaResult, TrackKind, VideoFormat},
    crypto::{PeerBinding, SessionScope},
    discovery::{AuthenticatedVoiceMembership, VerifiedAnnouncement, VoiceRoom, WatchLeaveReplay},
    invite::{InvitePolicy, InviteRegistry, SignedInvite, VerifiedInvite, TRACK_SCREEN_VIDEO},
    negotiation::{AuthenticatedNativeTransport, PendingNativeOffer},
    pipeline::{PipelineConfig, PipelineRole},
    signalling::ControlNonceRegistry,
    signalling_wire::{RoomSignallingMessage, SignallingMessage},
    socket_host::SocketPeer,
};
use tokio::sync::mpsc;

mod control_inbox;
use control_inbox::ControlInbox;
mod diagnostics;
use diagnostics::{milestone, Stage};
mod termination;
use termination::{Termination, authority_end, bounded_renewal};

use crate::{
    native_media_relay::{MediaRelayRoom, PreparedAnnouncement, ScopedMediaAuthority},
    native_media_runtime::{
        AuthenticatedCoreMediaAuthority, MediaCancelHandle, MediaFrame, MediaOwner,
        MediaRequestKey, UserMediaAction,
    },
    signalling_client::{VerifiedRelayDelivery, now_ms},
    voice_identity::{BindingSession, NativeBindingAuthority, RevocableNativeBindingAuthority},
    worker::{Event, NativeRelayLease, native_video_event_sink},
};

/// User intent only. Neither value grants local capture nor remote watch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Share,
    Watch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub account: String,
    pub epoch: u64,
    pub request: u64,
    pub channel: String,
    pub mode: Mode,
}

/// One owned, abortable media actor per authenticated Worker.
/// Abort drops all pending handshakes, ICE sockets, MediaOwner and capture.
pub(crate) struct Actor {
    task: tokio::task::JoinHandle<()>,
    cancel: Arc<Mutex<Option<MediaCancelHandle>>>,
    lease: Arc<NativeRelayLease>,
    terminal_announcement: Arc<Mutex<Option<VerifiedAnnouncement>>>,
    terminal_watch_announcement: Arc<Mutex<Option<VerifiedAnnouncement>>>,
}
impl Actor {
    pub(crate) fn launch(
        request: Request,
        lease: Arc<NativeRelayLease>,
        sender: mpsc::Sender<Event>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> MediaResult<Self> {
        let role = match request.mode {
            Mode::Share => PipelineRole::Sender,
            Mode::Watch => PipelineRole::Viewer,
        };
        let attempt = MediaAttempt {
            request: MediaRequestKey {
                local_user: request
                    .account
                    .parse()
                    .map_err(|_| MediaError::Unauthenticated)?,
                account_id: request.account,
                history_epoch: request.epoch,
                request_id: request.request,
            },
            channel: request.channel,
            role,
        };
        if !attempt.valid() {
            return Err(MediaError::Unauthenticated);
        }
        let cancel = Arc::new(Mutex::new(None));
        let terminal_announcement = Arc::new(Mutex::new(None));
        let terminal_watch_announcement = Arc::new(Mutex::new(None));
        Ok(Self {
            task: tokio::spawn(run(
                lease.clone(), attempt, sender, wake, cancel.clone(),
                terminal_announcement.clone(), terminal_watch_announcement.clone(),
            )),
            cancel,
            lease,
            terminal_announcement,
            terminal_watch_announcement,
        })
    }
    pub(crate) fn stop(&mut self) {
        // A chooser or capture thread must observe cancellation immediately;
        // Tokio abort only drops the MediaOwner on its next runtime turn.
        if let Ok(mut guard) = self.cancel.lock() {
            if let Some(active) = guard.take() {
                active.stop();
            }
        }
        self.task.abort();
        // Local cancellation happens first and is unconditional. Only a
        // previously verified, actually published announcement may authorize
        // the separate *one-shot* remote Stop. Prepare at Stop time, not when
        // initially published: Core's terminal permit intentionally expires
        // after one second, whereas consent/handshake can take much longer.
        dispatch_terminal_stop(&self.lease, &self.terminal_announcement);
        // A viewer has a different, host-directed terminal permit, and never
        // receives the publisher's room-wide StreamStop authority. It is only
        // armed after a v2 ticket and a verified media owner were admitted.
        dispatch_terminal_watch_leave(&self.lease, &self.terminal_watch_announcement);
    }
}

fn dispatch_terminal_stop(
    lease: &Arc<NativeRelayLease>,
    announcement: &Arc<Mutex<Option<VerifiedAnnouncement>>>,
) {
    let Some(verified) = announcement.lock().ok().and_then(|mut slot| slot.take()) else {
        return;
    };
    // Core rechecks the active account, DAVE facts and signed stream at this
    // instant; after revocation this cannot create a fresh send permit.
    let Ok(stop) = lease.prepare_terminal_stop(&verified) else { return };
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            // Best effort, bounded by Core's HTTP timeout. The issuer may
            // reject Stop when remote revocation wins the race.
            let _ = stop.send_once().await;
        });
    }
}

fn dispatch_terminal_watch_leave(
    lease: &Arc<NativeRelayLease>,
    announcement: &Arc<Mutex<Option<VerifiedAnnouncement>>>,
) {
    let Some(verified) = announcement.lock().ok().and_then(|mut slot| slot.take()) else {
        return;
    };
    // The Core lease rechecks OAuth, the current pinned peer and DAVE grant
    // before creating the *single-use* signed unicast WatchLeave. A revoked
    // lease cannot create a terminal permit, including after a reconnect.
    let Ok(leave) = lease.prepare_terminal_watch_leave(&verified) else { return };
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            // No network wait on Stop/Drop and no claim of remote receipt.
            // Core bounds this best-effort terminal request to one attempt.
            let _ = leave.send_once().await;
        });
    }
}
impl Drop for Actor {
    fn drop(&mut self) {
        self.stop();
    }
}

// ScreenCast supplies video frames only. Never advertise Microphone or System
// Audio until a separately consented, real PCM sender is connected. The
// negotiated audio MID remains inert under Core's explicit track permission.
const TRACKS: u32 = TRACK_SCREEN_VIDEO;
const ANNOUNCE_TTL_MS: u64 = 115_000;
const WATCH_TTL_MS: u64 = 90_000;
const TICKET_TTL_MS: u64 = 65_000;
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(35);
const NEGOTIATE_TIMEOUT: Duration = Duration::from_secs(35);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const POLL_INTERVAL: Duration = Duration::from_millis(140);
const VIDEO_TICK: Duration = Duration::from_millis(12);
const REANNOUNCE_INTERVAL: Duration = Duration::from_secs(5);
const REFRESH_ANNOUNCE_BEFORE_MS: u64 = 10_000;
// Begin well before the old signed ticket expires; still fail closed if
// authenticating the refreshed lease, control delivery or viewer proof fails.
const RENEW_TICKET_BEFORE_MS: u64 = 30_000;
const RENEW_RETRY_INTERVAL: Duration = Duration::from_secs(4);
const RENEW_HTTP_BUDGET: Duration = Duration::from_secs(2);

// Renewal is speculative while the previous ticket is still admitted. A
// bounded transport stall is retried with fresh proofs; it must not stop media
// ticks or be mistaken for a source that stopped producing actual frames.
async fn send_renewal(
    lease: &Arc<NativeRelayLease>, target: Option<[u8; 32]>, wire: &[u8],
) -> bool {
    matches!(
        tokio::time::timeout(RENEW_HTTP_BUDGET, lease.send(target, wire)).await,
        Ok(Ok(()))
    )
}

// Retransmission of already signed controls runs separately from the 12ms
// codec/capture tick. Abort on Stop/owner drop; never leave a detached HTTP
// writer that could broadcast from a session the user already cancelled.
struct RenewalSend {
    task: Option<tokio::task::JoinHandle<bool>>,
}
struct PendingRenewedTicket {
    current: VerifiedAnnouncement,
    next: VerifiedAnnouncement,
    ticket: SignedInvite,
    receipt: VerifiedInvite,
    wire: Vec<u8>,
    send: RenewalSend,
}
impl RenewalSend {
    fn launch(lease: Arc<NativeRelayLease>, peer: Option<[u8; 32]>, wire: Vec<u8>) -> Self {
        Self {
            task: Some(tokio::spawn(async move {
                send_renewal(&lease, peer, &wire).await
            })),
        }
    }
    async fn completed(&mut self) -> Option<bool> {
        if !self.task.as_ref().is_some_and(|task| task.is_finished()) {
            return None;
        }
        Some(self.task.take().expect("checked completed").await.unwrap_or(false))
    }
}
impl Drop for RenewalSend {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() { task.abort(); }
    }
}

/// The media tick must never cancel and restart a pending long HTTP poll
/// every 12 ms. Keep one bounded independent poller, whose task is aborted
/// when this session or its MediaOwner is dropped.
struct PollGuard(tokio::task::JoinHandle<()>);
impl Drop for PollGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// The control channel is bounded, but pressure is not a remote Stop. Keep
// the current verified batch until the actor can consume it; never issue a
// new HTTP poll while a full channel still owns this batch.
async fn forward_control_batch<T>(
    sender: &mpsc::Sender<Vec<T>>, batch: Vec<T>, role: PipelineRole,
) -> bool {
    match sender.try_send(batch) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(batch)) => {
            milestone(role, Stage::ControlBackpressure);
            sender.send(batch).await.is_ok()
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

fn spawn_control_poller(
    lease: Arc<NativeRelayLease>,
    pending: Vec<VerifiedRelayDelivery>,
    role: PipelineRole,
) -> (PollGuard, mpsc::Receiver<Vec<VerifiedRelayDelivery>>) {
    let (send, receive) = mpsc::channel(2);
    // Preserve controls following the final handshake message before a fresh
    // HTTP poll can deliver a later batch. This channel is newly empty.
    if !pending.is_empty() && send.try_send(pending).is_err() {
        return (PollGuard(tokio::spawn(async {})), receive);
    }
    let task = tokio::spawn(async move {
        loop {
            match lease.poll().await {
                Ok(deliveries) if !deliveries.is_empty() => {
                    // Preserve order and signed terminal messages across a
                    // temporary stall, with only this one extra batch held.
                    if !forward_control_batch(&send, deliveries, role).await { break; }
                }
                Ok(_) => {}
                Err(error) => {
                    milestone(role, Stage::ControlPollFailed(error));
                    break;
                },
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    });
    (PollGuard(task), receive)
}

/// The identity of the UI attempt is carried through every asynchronous
/// result, including after logout, Stop, a new request or a DAVE transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MediaAttempt {
    pub request: MediaRequestKey,
    pub channel: String,
    pub role: PipelineRole,
}

impl MediaAttempt {
    pub fn valid(&self) -> bool {
        self.request.valid() && self.channel.parse::<u64>().is_ok_and(|id| id != 0)
    }
}

/// Unlike a list from the GUI, these are exact Native PeerBindings already
/// matched to user IDs by the issuer-verified relay and Core's live bridge.
/// Every check, including after HTTP, re-reads the revocable Core authority.
struct LeaseMembers {
    authority: Arc<RevocableNativeBindingAuthority>,
    binding: BindingSession,
    pins: Vec<(u64, PeerBinding)>,
    time_ms: u64,
}

impl LeaseMembers {
    fn new(
        lease: &Arc<NativeRelayLease>,
        binding: BindingSession,
        pins: impl IntoIterator<Item = (u64, PeerBinding)>,
        now: u64,
    ) -> Self {
        Self {
            authority: lease.authority(),
            binding,
            pins: pins.into_iter().collect(),
            time_ms: now,
        }
    }
}

impl AuthenticatedVoiceMembership for LeaseMembers {
    fn confirms(&self, room: VoiceRoom, user: u64, peer: [u8; 32]) -> bool {
        room == self.binding.room
            && self.authority.still_current(&self.binding)
            && self.pins.iter().any(|(candidate, binding)| {
                *candidate == user
                    && binding.peer == peer
                    && self
                        .authority
                        .confirms(&self.binding, user, *binding, self.time_ms)
            })
    }
}

fn time_ms() -> MediaResult<u64> {
    now_ms().map_err(|_| MediaError::Unauthenticated)
}

fn scope(room: VoiceRoom, viewer: PeerBinding, host: PeerBinding) -> SessionScope {
    SessionScope {
        room: room.room,
        call: room.call,
        generation: room.generation,
        epoch: room.epoch,
        initiator: viewer.peer,
        responder: host.peer,
    }
}

fn keys(scope: SessionScope) -> (MediaKey, MediaKey) {
    let video = MediaKey {
        room: scope.room,
        call: scope.call,
        generation: scope.generation,
        epoch: scope.epoch,
        sender: scope.responder,
        track: TrackKind::ScreenVideo,
    };
    (
        video,
        MediaKey {
            track: TrackKind::Microphone,
            ..video
        },
    )
}

fn config() -> PipelineConfig {
    PipelineConfig::new(
        VideoFormat {
            width: 640,
            height: 360,
        },
        2,
        850_000,
        30,
    )
}

fn relay_peers(
    lease: &Arc<NativeRelayLease>,
    binding: BindingSession,
    local: PeerBinding,
    remote_user: u64,
    remote: PeerBinding,
    now: u64,
) -> LeaseMembers {
    LeaseMembers::new(
        lease,
        binding,
        [(binding.account_id, local), (remote_user, remote)],
        now,
    )
}

fn decode_ticket(wire: &[u8]) -> MediaResult<SignedInvite> {
    match RoomSignallingMessage::from_wire(wire)? {
        RoomSignallingMessage::TargetedTicket(ticket) => Ok(ticket),
        _ => Err(MediaError::InvalidFrame),
    }
}

fn verify_host_ticket(
    ticket: &SignedInvite,
    announce: &VerifiedAnnouncement,
    viewer_user: u64,
    viewer: PeerBinding,
    now: u64,
) -> MediaResult<discord_native_media::invite::VerifiedInvite> {
    let mut registry = InviteRegistry::default();
    ticket.verify_for_stream(
        InvitePolicy {
            pinned_host: announce.host(),
            local_guest: viewer.peer,
            room: announce.room().room,
            call: announce.room().call,
            generation: announce.room().generation,
            requested_tracks: TRACKS,
        },
        announce.stream_binding(),
        viewer_user,
        now,
        &mut registry,
    )
}

/// A filtered poll: invalid cross-room packets cannot force any state
/// transition. Bad attestations are already discarded by Core before this
/// point; errors from the relay itself are terminal.
async fn receive_until<T>(
    lease: &Arc<NativeRelayLease>,
    inbox: &mut ControlInbox<VerifiedRelayDelivery>,
    deadline: Instant,
    mut select: impl FnMut(VerifiedRelayDelivery, u64) -> MediaResult<Option<T>>,
) -> MediaResult<T> {
    inbox.receive_until(
        deadline,
        POLL_INTERVAL,
        || async { lease.poll().await.map_err(|_| MediaError::Unauthenticated) },
        |delivery| delivery.wire.len(),
        |delivery| {
            let now = time_ms()?;
            // An unrelated or invalid control is not a state transition.
            // Core time/poll errors above remain terminal for this attempt.
            Ok(select(delivery, now).ok().flatten())
        },
    ).await
}

async fn negotiate_connection(
    mut transport: AuthenticatedNativeTransport,
    deadline: Instant,
) -> MediaResult<AuthenticatedNativeTransport> {
    while Instant::now() < deadline {
        if transport.tick(Instant::now())? {
            return Ok(transport);
        }
        tokio::time::sleep(VIDEO_TICK).await;
    }
    transport.stop();
    Err(MediaError::Transport)
}

/// This function never marks Watching/Live merely because an ACK arrived.
/// Stop is handled by aborting this task and revoking its Native lease in the
/// Worker; all owned sockets, capture workers and decoders then Drop/stop.
pub(crate) async fn run(
    lease: Arc<NativeRelayLease>,
    attempt: MediaAttempt,
    sender: mpsc::Sender<Event>,
    wake: Arc<dyn Fn() + Send + Sync>,
    cancel: Arc<Mutex<Option<MediaCancelHandle>>>,
    terminal_announcement: Arc<Mutex<Option<VerifiedAnnouncement>>>,
    terminal_watch_announcement: Arc<Mutex<Option<VerifiedAnnouncement>>>,
) {
    let role = attempt.role;
    milestone(role, Stage::Started);
    let mut terminal_reason = None;
    let outcome = match role {
        PipelineRole::Sender => run_sender(
            &lease, &attempt, &sender, &wake, &cancel, &terminal_announcement, &mut terminal_reason,
        ).await,
        PipelineRole::Viewer => run_viewer(
            &lease, &attempt, &sender, &wake, &cancel, &terminal_watch_announcement, &mut terminal_reason,
        ).await,
    };
    // Covers terminal failures that happen without a UI Stop click, e.g. a
    // stalled capture or a transport error. A racing explicit Stop consumes
    // the same slot, so at most one signed terminal notice is attempted.
    dispatch_terminal_stop(&lease, &terminal_announcement);
    dispatch_terminal_watch_leave(&lease, &terminal_watch_announcement);
    if let Err(err) = outcome {
        milestone(role, Stage::Failed(err));
        if let Some(reason) = terminal_reason { milestone(role, Stage::Terminated(reason)); }
        let reason = terminal_reason.map_or_else(|| termination::fallback_message(err), Termination::message);
        let event = match role {
            PipelineRole::Sender => Event::Share {
                account: attempt.request.account_id.clone(),
                epoch: attempt.request.history_epoch,
                request: attempt.request.request_id,
                channel: attempt.channel.clone(),
                result: Err(reason),
            },
            PipelineRole::Viewer => Event::Watch {
                account: attempt.request.account_id.clone(),
                epoch: attempt.request.history_epoch,
                request: attempt.request.request_id,
                channel: attempt.channel.clone(),
                result: Err(reason),
            },
        };
        if sender.try_send(event).is_ok() {
            wake();
        }
    }
}

async fn run_viewer(
    lease: &Arc<NativeRelayLease>,
    attempt: &MediaAttempt,
    sender: &mpsc::Sender<Event>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    cancel: &Arc<Mutex<Option<MediaCancelHandle>>>,
    terminal_watch_announcement: &Arc<Mutex<Option<VerifiedAnnouncement>>>,
    terminal_reason: &mut Option<Termination>,
) -> MediaResult<()> {
    let (binding, local) = lease
        .with_media_identity(|_, session, binding| (session, binding))
        .map_err(|_| MediaError::Unauthenticated)?;
    if !attempt.valid()
        || attempt.role != PipelineRole::Viewer
        || binding.account_id != attempt.request.local_user
        || binding.account_epoch != attempt.request.history_epoch
        || binding.room.channel.to_string() != attempt.channel
    {
        return Err(MediaError::Unauthenticated);
    }
    let mut room = MediaRelayRoom::new(binding.room)?;
    let mut inbox = ControlInbox::<VerifiedRelayDelivery>::default();
    let announced = receive_until(lease, &mut inbox, Instant::now() + DISCOVER_TIMEOUT, |delivery, now| {
        let members = relay_peers(
            lease,
            binding,
            local,
            delivery.sender_user_id,
            delivery.sender_peer,
            now,
        );
        room.receive_announce(&delivery, now, &members).map(Some)
    })
    .await?;
    milestone(PipelineRole::Viewer, Stage::StreamDiscovered);
    let host = announced.host();
    let host_user = announced.streamer_user();
    let now = time_ms()?;
    let request = lease
        .with_media_identity(|identity, _, _| {
            let members = relay_peers(lease, binding, local, host_user, host, now);
            room.request_watch(
                identity,
                binding.account_id,
                &announced,
                TRACKS,
                now,
                now.saturating_add(WATCH_TTL_MS),
                &members,
            )
        })
        .map_err(|_| MediaError::Unauthenticated)??;
    lease
        .send(Some(host.peer), &request)
        .await
        .map_err(|_| MediaError::Transport)?;

    let admitted = receive_until(lease, &mut inbox, Instant::now() + DISCOVER_TIMEOUT, |delivery, now| {
        let members = relay_peers(lease, binding, local, host_user, host, now);
        let ticket = decode_ticket(&delivery.wire)?;
        let result = room.receive_ticket(
            &delivery,
            &announced,
            local,
            binding.account_id,
            TRACKS,
            now,
            &members,
        )?;
        Ok(Some((ticket, result)))
    })
    .await?;
    let (ticket, receipt) = admitted;
    let media_scope = scope(binding.room, local, host);
    let room = Arc::new(Mutex::new(room));
    let authority = ScopedMediaAuthority::new(
        lease.authority(),
        binding,
        room.clone(),
        attempt.request.clone(),
        media_scope,
        PipelineRole::Viewer,
        announced.clone(),
        binding.account_id,
        local,
        &ticket,
        receipt,
        time_ms()?,
    )?;

    milestone(PipelineRole::Viewer, Stage::V2TicketVerified);
    // Only loopback sockets are currently supported. The remote address is
    // learned from cryptographically verified signed SDP, not UI input.
    let socket = SocketPeer::bind_ephemeral(local.peer, true)?;
    let (pending, offer) = lease
        .with_media_identity(|identity, _, _| {
            PendingNativeOffer::start_relay(identity, host, media_scope, socket, time_ms()?)
        })
        .map_err(|_| MediaError::Unauthenticated)??;
    let (key, sdp) = offer.to_wire()?;
    lease
        .send(Some(host.peer), &key)
        .await
        .map_err(|_| MediaError::Transport)?;
    lease
        .send(Some(host.peer), &sdp)
        .await
        .map_err(|_| MediaError::Transport)?;

    let mut answer_key = None;
    let mut answer_sdp = None;
    receive_until(
        lease,
        &mut inbox,
        Instant::now() + NEGOTIATE_TIMEOUT,
        |delivery, now| {
            let members = relay_peers(lease, binding, local, host_user, host, now);
            let message = room
                .lock()
                .map_err(|_| MediaError::Disconnected)?
                .receive_negotiation(
                    &delivery,
                    media_scope,
                    host_user,
                    host,
                    binding.account_id,
                    local,
                    &members,
                )?;
            match message {
                SignallingMessage::KeyAnswer(_) => answer_key = Some(message),
                SignallingMessage::SignedSdp(_) => answer_sdp = Some(message),
                _ => return Err(MediaError::InvalidFrame),
            }
            Ok((answer_key.is_some() && answer_sdp.is_some()).then_some(()))
        },
    )
    .await?;
    let transport = pending.finish(
        answer_key.ok_or(MediaError::Stale)?,
        answer_sdp.ok_or(MediaError::Stale)?,
        time_ms()?,
    )?;
    let transport = negotiate_connection(transport, Instant::now() + CONNECT_TIMEOUT).await?;
    milestone(PipelineRole::Viewer, Stage::TransportConnected);
    let (video, audio) = keys(media_scope);
    let now = time_ms()?;
    let cap = authority.admit_capability(video, audio, now)?;
    let pipeline = transport.into_pipeline(PipelineRole::Viewer, video, audio, config())?;
    let sink = native_video_event_sink(
        authority.session().clone(),
        video,
        sender.clone(),
        wake.clone(),
    );
    let mut owner = MediaOwner::new(cap, pipeline, sink, now)?;
    if let Ok(mut guard) = cancel.lock() {
        *guard = Some(owner.cancel_handle());
    }
    // The viewer may now authorize a scoped terminal leave. Before this
    // point a mere announcement, HTTP ticket or SDP exchange is not proof of
    // an admitted media session and must not arm remote teardown. Pin the
    // owner against this exact authenticated announcement once more before
    // retaining the terminal control, so a stale or mismatched stream cannot
    // close a different publisher after a rapid channel/reconnect change.
    if owner.session().room != announced.room()
        || owner.session().stream != announced.stream_binding()
        || owner.session().publisher_user != announced.streamer_user()
        || owner.session().viewer_user != binding.account_id
    {
        owner.stop();
        return Err(MediaError::Unauthenticated);
    }
    if let Ok(mut slot) = terminal_watch_announcement.lock() {
        *slot = Some(announced.clone());
    }
    // Audio device opening is explicitly driven by this Watch click. Failure
    // to open optional speakers must not fabricate audio or hide real video.
    let _ = owner.start_audio_output(UserMediaAction::WatchClicked, now);
    let (_poller, mut controls) = spawn_control_poller(lease.clone(), inbox.take_pending(), PipelineRole::Viewer);
    let playout_clock = Instant::now();
    let mut first_video = false;
    let mut pending_renewal: Option<(VerifiedAnnouncement, Instant)> = None;
    let mut watch_send: Option<RenewalSend> = None;
    while authority.confirms_now(
        authority.session(),
        PipelineRole::Viewer,
        video,
        audio,
        time_ms()?,
    ) {
        loop {
            match controls.try_recv() {
                Ok(deliveries) => {
                    for delivery in deliveries {
                        let now = time_ms()?;
                        // A signed StreamStop from the pinned publisher closes
                        // the already admitted media immediately. Any invalid
                        // relay control is ignored, never applied to this owner.
                        if room
                            .lock()
                            .map_err(|_| MediaError::Disconnected)?
                            .receive_stop(&delivery, now)
                            .is_ok()
                        {
                            *terminal_reason = Some(Termination::RemoteStreamStop);
                            owner.stop();
                            return Err(MediaError::Cancelled);
                        }
                        // The publisher may re-sign the SAME stream ID with
                        // a fresh digest. Stage it without retiring the
                        // currently admitted ticket or changing media keys.
                        let Some(current) = authority.announcement() else {
                            return Err(MediaError::Unauthenticated);
                        };
                        let members = relay_peers(
                            lease, binding, local, host_user, host, now,
                        );
                        let staged = {
                            room.lock().map_err(|_| MediaError::Disconnected)?
                                .stage_renewal(&delivery, &current, now, &members)
                        };
                        if let Ok(next) = staged {
                            let should_request = pending_renewal.as_ref().is_none_or(
                                |(waiting, sent)| {
                                    next.stream_binding() != waiting.stream_binding()
                                        || sent.elapsed() >= RENEW_RETRY_INTERVAL
                                }
                            );
                            if should_request {
                                let watch = lease.with_media_identity(|identity, _, _| {
                                    room.lock().map_err(|_| MediaError::Disconnected)?
                                        .request_renewal(
                                            identity, &current, &next, binding.account_id,
                                            TRACKS, now, &members,
                                        )
                                }).map_err(|_| MediaError::Unauthenticated)??;
                                // Independent bounded HTTP operation: neither
                                // GUI nor decoding waits on control pressure.
                                watch_send = Some(RenewalSend::launch(
                                    lease.clone(), Some(host.peer), watch,
                                ));
                                pending_renewal = Some((next, Instant::now()));
                                milestone(PipelineRole::Viewer, Stage::RenewalRequested);
                            }
                        }
                        if let Some((next, _)) = pending_renewal.as_ref() {
                            let Some(current) = authority.announcement() else {
                                return Err(MediaError::Unauthenticated);
                            };
                            let members = relay_peers(lease, binding, local, host_user, host, now);
                            if let Ok((ticket, receipt)) =
                                room.lock().map_err(|_| MediaError::Disconnected)?
                                    .receive_renewal_ticket(
                                        &delivery, &current, next, local,
                                        binding.account_id, TRACKS, now, &members,
                                    )
                            {
                                let next = next.clone();
                                room.lock().map_err(|_| MediaError::Disconnected)?
                                    .commit_renewal(&current, next.clone(), now, &members)?;
                                authority.install_renewal(next.clone(), &ticket, receipt, now)?;
                                if let Ok(mut slot) = terminal_watch_announcement.lock() {
                                    *slot = Some(next);
                                }
                                pending_renewal = None;
                                milestone(PipelineRole::Viewer, Stage::RenewalAccepted);
                            }
                        }
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    *terminal_reason = Some(Termination::ControlClosed);
                    owner.stop();
                    return Err(MediaError::Transport);
                }
            }
        }
        if let Some(send) = watch_send.as_mut() {
            if send.completed().await.is_some() { watch_send = None; }
        }
        let now = time_ms()?;
        let now_us = u64::try_from(playout_clock.elapsed().as_micros()).unwrap_or(u64::MAX);
        renew_within_ticket(&mut owner, &authority, now)?;
        let tick = owner.tick(Instant::now(), now_us, now).map_err(|error| {
            if matches!(error, MediaError::Unauthenticated | MediaError::Stale) {
                *terminal_reason = Some(authority_end(now, owner.capability_deadline_ms(), authority.ticket_deadline_ms()));
            }
            error
        })?;
        if !first_video && tick.video_verified > 0 {
            first_video = true;
            milestone(PipelineRole::Viewer, Stage::FirstAuthenticatedVideo);
        }
        tokio::time::sleep(VIDEO_TICK).await;
    }
    *terminal_reason = Some(authority_end(time_ms()?, owner.capability_deadline_ms(), authority.ticket_deadline_ms()));
    owner.stop();
    Err(MediaError::Cancelled)
}

async fn run_sender(
    lease: &Arc<NativeRelayLease>,
    attempt: &MediaAttempt,
    sender: &mpsc::Sender<Event>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    cancel: &Arc<Mutex<Option<MediaCancelHandle>>>,
    terminal_announcement: &Arc<Mutex<Option<VerifiedAnnouncement>>>,
    terminal_reason: &mut Option<Termination>,
) -> MediaResult<()> {
    let (binding, local) = lease
        .with_media_identity(|_, s, b| (s, b))
        .map_err(|_| MediaError::Unauthenticated)?;
    if !attempt.valid()
        || attempt.role != PipelineRole::Sender
        || binding.account_id != attempt.request.local_user
        || binding.account_epoch != attempt.request.history_epoch
        || binding.room.channel.to_string() != attempt.channel
    {
        return Err(MediaError::Unauthenticated);
    }
    let mut room = MediaRelayRoom::new(binding.room)?;
    let mut inbox = ControlInbox::<VerifiedRelayDelivery>::default();
    let (mut announce, mut announce_wire) =
        publish_sender_announcement(lease, &mut room, binding, local).await?;
    if let Ok(mut slot) = terminal_announcement.lock() {
        *slot = Some(announce.clone());
    }

    milestone(PipelineRole::Sender, Stage::Announced);
    let mut last_announce = Instant::now();
    let (delivery, watch) = 'admission: loop {
        // A share must remain discoverable without requiring another user to
        // watch within 35 seconds. Refresh the signed announcement before
        // expiry, always creating a new signed stream/digest, never extending
        // an expired signature or claiming that a relay ACK means Live media.
        if time_ms()?.saturating_add(REFRESH_ANNOUNCE_BEFORE_MS) >= announce.expires() {
            let previous = announce;
            (announce, announce_wire) =
                publish_sender_announcement(lease, &mut room, binding, local).await?;
            if let Ok(mut slot) = terminal_announcement.lock() {
                *slot = Some(announce.clone());
            }
            // A refresh issues a *new* stream ID. Tombstone the old signed
            // announcement locally and broadcast its host-signed Stop rather
            // than leaving two discoverable streams for the same share.
            // Network failure never resurrects the old local directory item.
            let old_stop = lease
                .with_media_identity(|identity, _, _| {
                    room.publish_stop(identity, &previous, time_ms()?)
                })
                .map_err(|_| MediaError::Unauthenticated)??;
            let _ = lease.send(None, &old_stop).await; // best-effort remote cleanup
            last_announce = Instant::now();
        }
        inbox.refill(
            || async { lease.poll().await.map_err(|_| MediaError::Unauthenticated) },
            |delivery| delivery.wire.len(),
        ).await?;
        while let Some(delivery) = inbox.pop() {
            let now = time_ms()?;
            let members = relay_peers(
                lease, binding, local, delivery.sender_user_id,
                delivery.sender_peer, now,
            );
            if let Ok(watch) = room.receive_watch(&delivery, &announce, now, &members) {
                break 'admission (delivery, watch);
            }
        }
        if last_announce.elapsed() >= REANNOUNCE_INTERVAL {
            let now = time_ms()?;
            room.current(&announce, now)?;
            lease.send(None, &announce_wire).await.map_err(|_| MediaError::Transport)?;
            last_announce = Instant::now();
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    };
    milestone(PipelineRole::Sender, Stage::ViewerFound);
    let viewer = delivery.sender_peer;
    let viewer_user = delivery.sender_user_id;
    let now = time_ms()?;
    let ticket_wire = lease
        .with_media_identity(|identity, _, _| {
            let members = relay_peers(lease, binding, local, viewer_user, viewer, now);
            room.issue_ticket(
                identity, &announce, &watch, now,
                now.saturating_add(TICKET_TTL_MS).min(announce.expires()), &members,
            )
        })
        .map_err(|_| MediaError::Unauthenticated)??;
    lease.send(Some(viewer.peer), &ticket_wire).await.map_err(|_| MediaError::Transport)?;
    let ticket = decode_ticket(&ticket_wire)?;
    let proof = verify_host_ticket(&ticket, &announce, viewer_user, viewer, time_ms()?)?;
    let media_scope = scope(binding.room, viewer, local);
    let room = Arc::new(Mutex::new(room));
    let authority = ScopedMediaAuthority::new(
        lease.authority(), binding, room.clone(), attempt.request.clone(),
        media_scope, PipelineRole::Sender, announce.clone(),
        viewer_user, viewer, &ticket, proof, time_ms()?,
    )?;

    milestone(PipelineRole::Sender, Stage::V2TicketVerified);
    run_connected_sender(
        lease, attempt, sender, wake, cancel, room, authority,
        media_scope, binding, local, viewer, viewer_user, inbox,
        terminal_announcement, terminal_reason,
    ).await
}

async fn publish_sender_announcement(
    lease: &Arc<NativeRelayLease>, room: &mut MediaRelayRoom,
    binding: BindingSession, local: PeerBinding,
) -> MediaResult<(VerifiedAnnouncement, Vec<u8>)> {
    let now = time_ms()?;
    let prepared = lease
        .with_media_identity(|identity, _, _| {
            let members = LeaseMembers::new(lease, binding, [(binding.account_id, local)], now);
            room.prepare_publish(
                identity,
                binding.account_id,
                TRACKS,
                now,
                now.saturating_add(ANNOUNCE_TTL_MS),
                &members,
            )
        })
        .map_err(|_| MediaError::Unauthenticated)??;
    let announce_wire = prepared.wire().to_vec();
    lease
        .send(None, &announce_wire)
        .await
        .map_err(|_| MediaError::Transport)?;
    let fresh = time_ms()?;
    let current = LeaseMembers::new(lease, binding, [(binding.account_id, local)], fresh);
    let announce = room.commit_published(prepared, fresh, &current)?;
    Ok((announce, announce_wire))
}

#[allow(clippy::too_many_arguments)]
async fn run_connected_sender(
    lease: &Arc<NativeRelayLease>,
    attempt: &MediaAttempt,
    sender: &mpsc::Sender<Event>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    cancel: &Arc<Mutex<Option<MediaCancelHandle>>>,
    room: Arc<Mutex<MediaRelayRoom>>,
    authority: Arc<ScopedMediaAuthority>,
    media_scope: SessionScope,
    binding: BindingSession,
    local: PeerBinding,
    viewer: PeerBinding,
    viewer_user: u64,
    mut inbox: ControlInbox<VerifiedRelayDelivery>,
    terminal_announcement: &Arc<Mutex<Option<VerifiedAnnouncement>>>,
    terminal_reason: &mut Option<Termination>,
) -> MediaResult<()> {
    let mut offer_key = None;
    let mut offer_sdp = None;
    receive_until(
        lease,
        &mut inbox,
        Instant::now() + NEGOTIATE_TIMEOUT,
        |delivery, now| {
            let members = relay_peers(lease, binding, local, viewer_user, viewer, now);
            let msg = room
                .lock()
                .map_err(|_| MediaError::Disconnected)?
                .receive_negotiation(
                    &delivery,
                    media_scope,
                    viewer_user,
                    viewer,
                    binding.account_id,
                    local,
                    &members,
                )?;
            match msg {
                SignallingMessage::KeyOffer(_) => offer_key = Some(msg),
                SignallingMessage::SignedSdp(_) => offer_sdp = Some(msg),
                _ => return Err(MediaError::InvalidFrame),
            }
            Ok((offer_key.is_some() && offer_sdp.is_some()).then_some(()))
        },
    )
    .await?;
    let socket = SocketPeer::bind_ephemeral(local.peer, false)?;
    let mut replay = ControlNonceRegistry::default();
    let (transport, reply) = lease
        .with_media_identity(|identity, _, _| {
            AuthenticatedNativeTransport::answer_relay(
                identity,
                viewer,
                media_scope,
                socket,
                offer_key.ok_or(MediaError::Stale)?,
                offer_sdp.ok_or(MediaError::Stale)?,
                time_ms()?,
                &mut replay,
            )
        })
        .map_err(|_| MediaError::Unauthenticated)??;
    let (key, sdp) = reply.to_wire()?;
    lease
        .send(Some(viewer.peer), &key)
        .await
        .map_err(|_| MediaError::Transport)?;
    lease
        .send(Some(viewer.peer), &sdp)
        .await
        .map_err(|_| MediaError::Transport)?;
    let transport = negotiate_connection(transport, Instant::now() + CONNECT_TIMEOUT).await?;
    milestone(PipelineRole::Sender, Stage::TransportConnected);
    let (video, audio) = keys(media_scope);
    let now = time_ms()?;
    let cap = authority.admit_capability(video, audio, now)?;
    let pipeline = transport.into_pipeline(PipelineRole::Sender, video, audio, config())?;
    let mut owner = MediaOwner::new(
        cap,
        pipeline,
        Box::new(|_, frame| {
            // The publisher does not display its own decoded stream.
            matches!(frame, MediaFrame::Audio(_) | MediaFrame::Video(_))
        }),
        now,
    )?;
    if let Ok(mut guard) = cancel.lock() {
        *guard = Some(owner.cancel_handle());
    }
    #[cfg(target_os = "linux")]
    {
        milestone(PipelineRole::Sender, Stage::ScreenCaptureRequested);
        owner.start_screen_capture(
            UserMediaAction::ShareClicked,
            crate::native_capture::worker::Source::Monitor,
            now,
        ).map_err(|_| {
            *terminal_reason = Some(Termination::CaptureStart);
            MediaError::Unavailable
        })?;
        // This confirms worker creation only, not portal consent or pixels.
        milestone(PipelineRole::Sender, Stage::CaptureWorkerStarted);
    }
    let mut reported = false;
    let mut pending_renewal: Option<(PreparedAnnouncement, Instant)> = None;
    let mut last_renewed_ticket: Option<(Vec<u8>, Instant, u64)> = None;
    let mut last_renewed_announce: Option<(Vec<u8>, Instant, u64)> = None;
    let mut pending_ticket: Option<PendingRenewedTicket> = None;
    let mut previous_watch_announcement: Option<VerifiedAnnouncement> = None;
    let mut announce_send: Option<RenewalSend> = None;
    let mut ticket_resend: Option<RenewalSend> = None;
    let mut last_captured_at=Instant::now();
    #[cfg(target_os="linux")]
    let mut last_capture_phase=None;
    let (_poller, mut controls) = spawn_control_poller(lease.clone(), inbox.take_pending(), PipelineRole::Sender);
    let playout_clock = Instant::now();
    let mut leave_replay = WatchLeaveReplay::default();
    while authority.confirms_now(
        authority.session(),
        PipelineRole::Sender,
        video,
        audio,
        time_ms()?,
    ) {
        loop {
            match controls.try_recv() {
                Ok(deliveries) => {
                    for delivery in deliveries {
                        let now = time_ms()?;
                        let members = relay_peers(
                            lease, binding, local, viewer_user, viewer, now,
                        );
                    // Only the currently v2-ticket-admitted viewer can close
                    // this single-viewer pipeline. Core independently pins
                    // relay sender; signed WatchLeave still proves stream,
                    // epoch, account, nonce and peer here. It is not a room
                    // StreamStop or a grant to alter another viewer's media.
                        let current_announcement = authority.announcement()
                            .ok_or(MediaError::Unauthenticated)?;
                        let admitted_leave = room.lock().map_err(|_| MediaError::Disconnected)?
                            .receive_watch_leave_transition(
                                &delivery, &current_announcement,
                                previous_watch_announcement.as_ref(), viewer_user,
                                viewer, now, &members, &mut leave_replay,
                            ).is_ok();
                        let inflight_leave = if !admitted_leave {
                            if let Some(ref pending) = pending_ticket {
                                room.lock().map_err(|_| MediaError::Disconnected)?
                                    .receive_watch_leave_in_flight(
                                        &delivery, &current_announcement, &pending.next,
                                        viewer_user, viewer, now, &members, &mut leave_replay,
                                    ).is_ok()
                            } else { false }
                        } else { false };
                        if admitted_leave || inflight_leave {
                            *terminal_reason = Some(Termination::RemoteWatchLeave);
                            owner.stop();
                            return Err(MediaError::Cancelled);
                        }
                        if let Some((prepared, _)) = pending_renewal.as_ref() {
                            let Some(current) = authority.announcement() else {
                                return Err(MediaError::Unauthenticated);
                            };
                            let next = prepared.stream().clone();
                            let members = relay_peers(
                                lease, binding, local, viewer_user, viewer, now,
                            );
                            let refreshed_watch = room.lock()
                                .map_err(|_| MediaError::Disconnected)?
                                .receive_renewal_watch(
                                    &delivery, &current, &next,
                                    viewer_user, viewer, now, &members,
                                );
                            if let Ok(watch) = refreshed_watch {
                                let fresh_ticket = lease.with_media_identity(|identity, _, _| {
                                    room.lock().map_err(|_| MediaError::Disconnected)?
                                        .issue_renewal_ticket(
                                            identity, &current, &next, &watch, now,
                                            now.saturating_add(TICKET_TTL_MS).min(next.expires()),
                                            &members,
                                        )
                                }).map_err(|_| MediaError::Unauthenticated)??;
                                let ticket = decode_ticket(&fresh_ticket)?;
                                let proof = verify_host_ticket(
                                    &ticket, &next, viewer_user, viewer, time_ms()?,
                                )?;
                                if pending_ticket.is_none() {
                                    pending_ticket = Some(PendingRenewedTicket {
                                        current, next, ticket, receipt: proof,
                                        send: RenewalSend::launch(
                                            lease.clone(), Some(viewer.peer), fresh_ticket.clone(),
                                        ),
                                        wire: fresh_ticket,
                                    });
                                }
                            }
                        }
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    *terminal_reason = Some(Termination::ControlClosed);
                    owner.stop();
                    return Err(MediaError::Transport);
                }
            }
        }
        let now = time_ms()?;
        if let Some(pending) = pending_ticket.as_mut() {
            if let Some(delivered) = pending.send.completed().await {
                let sent = pending_ticket.take().expect("completed ticket send");
                if delivered {
                    let committed = time_ms()?;
                    let members = relay_peers(
                        lease, binding, local, viewer_user, viewer, committed,
                    );
                    room.lock().map_err(|_| MediaError::Disconnected)?
                        .commit_renewal(&sent.current, sent.next.clone(), committed, &members)?;
                    authority.install_renewal(
                        sent.next.clone(), &sent.ticket, sent.receipt, committed,
                    )?;
                    previous_watch_announcement = Some(sent.current);
                    if let Ok(mut slot) = terminal_announcement.lock() {
                        *slot = Some(sent.next.clone());
                    }
                    last_renewed_ticket = Some((
                        sent.wire, Instant::now(), sent.ticket.expires_at_ms,
                    ));
                    // A grant rotation can clear the peer's inbox just after
                    // the ticket is sent. Keep the identical signed announce
                    // available until next renewal, for resends to the prior
                    // viewer still waiting on this exact digest.
                    if let Some((prepared, _)) = pending_renewal.take() {
                        last_renewed_announce = Some((
                            prepared.wire().to_vec(), Instant::now(),
                            sent.next.expires(),
                        ));
                    }
                    milestone(PipelineRole::Sender, Stage::RenewalAccepted);
                }
            }
        }
        if let Some(job) = announce_send.as_mut() {
            if let Some(sent) = job.completed().await {
                if sent { milestone(PipelineRole::Sender, Stage::RenewalAnnounced); }
                announce_send = None;
            }
        }
        if let Some(job) = ticket_resend.as_mut() {
            if job.completed().await.is_some() {
                ticket_resend = None;
            }
        }
        // The issuer can retire an old mailbox when its authenticated grant
        // rotates. Redelivery of the SAME signed ticket is safe: the viewer's
        // nonce registry accepts it at most once. No extra media authority is
        // minted by these retries, and a Stop aborts this task immediately.
        if let Some((wire, last_sent, expiry)) = last_renewed_ticket.as_mut() {
            if now >= *expiry {
                last_renewed_ticket = None;
            } else if last_sent.elapsed() >= RENEW_RETRY_INTERVAL
                && ticket_resend.is_none()
            {
                ticket_resend = Some(RenewalSend::launch(
                    lease.clone(), Some(viewer.peer), wire.clone(),
                ));
                *last_sent = Instant::now();
            }
        }
        if let Some((wire, last_sent, expires)) = last_renewed_announce.as_mut() {
            if now >= *expires {
                last_renewed_announce = None;
            } else if last_sent.elapsed() >= RENEW_RETRY_INTERVAL
                && announce_send.is_none() && pending_renewal.is_none()
            {
                announce_send = Some(RenewalSend::launch(
                    lease.clone(), None, wire.clone(),
                ));
                *last_sent = Instant::now();
            }
        }
        if authority.ticket_deadline_ms().saturating_sub(now) <= RENEW_TICKET_BEFORE_MS {
            if pending_renewal.is_none() {
                let current = authority.announcement().ok_or(MediaError::Unauthenticated)?;
                let issued = now.max(current.issued().saturating_add(1));
                let members = relay_peers(
                    lease, binding, local, viewer_user, viewer, now,
                );
                let prepared = lease.with_media_identity(|identity, _, _| {
                    room.lock().map_err(|_| MediaError::Disconnected)?
                        .prepare_renewal(
                            identity, &current, issued,
                            issued.saturating_add(ANNOUNCE_TTL_MS), &members,
                        )
                }).map_err(|_| MediaError::Unauthenticated)??;
                pending_renewal = Some((prepared, Instant::now() - RENEW_RETRY_INTERVAL));
            }
            if let Some((prepared, sent)) = pending_renewal.as_mut() {
                if sent.elapsed() >= RENEW_RETRY_INTERVAL && announce_send.is_none() {
                    announce_send = Some(RenewalSend::launch(
                        lease.clone(), None, prepared.wire().to_vec(),
                    ));
                    *sent = Instant::now();
                }
            }
        }
        let now_us = u64::try_from(playout_clock.elapsed().as_micros()).unwrap_or(u64::MAX);
        renew_within_ticket(&mut owner, &authority, now)?;
        #[cfg(target_os="linux")]
        {
            let phase=owner.capture_phase();
            if phase!=last_capture_phase {
                if let Some(phase)=phase {milestone(PipelineRole::Sender,Stage::CaptureProgress(phase));}
                last_capture_phase=phase;
            }
        }
        let tick = match owner.tick(Instant::now(), now_us, now) {
            Ok(tick)=>tick,
            Err(error)=>{
                #[cfg(target_os="linux")]
                if let Some(phase)=owner.capture_phase().filter(|phase|phase.is_terminal()) {
                    *terminal_reason = Some(Termination::CaptureFailed);
                    milestone(PipelineRole::Sender,Stage::CaptureTerminal(phase));
                }
                if terminal_reason.is_none() && matches!(error, MediaError::Unauthenticated | MediaError::Stale) {
                    *terminal_reason = Some(authority_end(now, owner.capability_deadline_ms(), authority.ticket_deadline_ms()));
                }
                return Err(error);
            },
        };
        if tick.captured_sent > 0 {
            last_captured_at=Instant::now();
        }
        if !reported && tick.captured_sent > 0 {
            reported = true;
            milestone(PipelineRole::Sender, Stage::CaptureSent);
            if sender
                .try_send(Event::NativeShareLive {
                    account: attempt.request.account_id.clone(),
                    epoch: attempt.request.history_epoch,
                    request: attempt.request.request_id,
                    channel: attempt.channel.clone(),
                })
                .is_ok()
            {
                wake();
            }
        }
        if reported && last_captured_at.elapsed() >= Duration::from_secs(7) {
            // A once-live publisher may lose the portal source without a
            // terminal PipeWire error. Do not leave an indefinite Live badge.
            *terminal_reason = Some(Termination::SourceQuiet);
            owner.stop();
            return Err(MediaError::Stale);
        }
        tokio::time::sleep(VIDEO_TICK).await;
    }
    *terminal_reason = Some(authority_end(time_ms()?, owner.capability_deadline_ms(), authority.ticket_deadline_ms()));
    owner.stop();
    Err(MediaError::Cancelled)
}

fn renew_within_ticket(owner: &mut MediaOwner, authority: &ScopedMediaAuthority, now: u64) -> MediaResult<()> {
    if let Some(deadline) = bounded_renewal(now, owner.capability_deadline_ms(),
        authority.ticket_deadline_ms(), crate::native_media_runtime::MAX_CAPABILITY_TTL_MS) {
        owner.renew_capability(now, deadline)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn control_backpressure_waits_and_preserves_terminal_order() {
        let (send, mut recv)=mpsc::channel(2);
        send.send(vec![1u8]).await.unwrap();
        send.send(vec![2u8]).await.unwrap();
        let (entered, waiting)=tokio::sync::oneshot::channel();
        let task=tokio::spawn(async move {
            let _=entered.send(());
            forward_control_batch(&send,vec![3u8],PipelineRole::Sender).await
        });
        waiting.await.unwrap();
        assert!(!task.is_finished(), "full control queue must not terminate its poller");
        assert_eq!(recv.recv().await,Some(vec![1]));
        assert!(tokio::time::timeout(Duration::from_secs(1),task).await.unwrap().unwrap());
        assert_eq!(recv.recv().await,Some(vec![2]));
        assert_eq!(recv.recv().await,Some(vec![3]));
    }

    #[tokio::test]
    async fn closing_or_aborting_a_blocked_control_forwarder_is_bounded() {
        for abort in [false,true] {
            let (send,recv)=mpsc::channel(1);
            send.send(vec![1u8]).await.unwrap();
            let (entered, waiting)=tokio::sync::oneshot::channel();
            let task=tokio::spawn(async move {
                let _=entered.send(());
                forward_control_batch(&send,vec![2u8],PipelineRole::Viewer).await
            });
            waiting.await.unwrap();
            if abort { task.abort(); }
            drop(recv);
            let outcome=tokio::time::timeout(Duration::from_secs(1),task).await.unwrap();
            if abort { assert!(matches!(outcome,Err(error) if error.is_cancelled())); }
            else { assert!(!outcome.unwrap()); }
        }
    }

    #[test]
    fn keys_require_exact_publisher_sender_and_initiator_viewer() {
        let s = SessionScope {
            room: [1; 16],
            call: [2; 16],
            generation: 3,
            epoch: 4,
            initiator: [5; 32],
            responder: [6; 32],
        };
        let (video, audio) = keys(s);
        assert_eq!(video.sender, s.responder);
        assert_eq!(audio.sender, s.responder);
        assert_eq!(video.track, TrackKind::ScreenVideo);
        assert_eq!(audio.track, TrackKind::Microphone);
    }
    #[test]
    fn attempt_is_exact_account_channel_epoch_and_request() {
        let attempt = MediaAttempt {
            request: MediaRequestKey {
                account_id: "10".to_owned(),
                history_epoch: 2,
                request_id: 3,
                local_user: 10,
            },
            channel: "99".to_owned(),
            role: PipelineRole::Viewer,
        };
        assert!(attempt.valid());
        let mut changed = attempt.clone();
        changed.request.local_user = 11;
        assert!(!changed.valid());
        changed = attempt.clone();
        changed.request.request_id = 0;
        assert!(!changed.valid());
        changed = attempt.clone();
        changed.channel = "none".to_owned();
        assert!(!changed.valid());
    }
}
