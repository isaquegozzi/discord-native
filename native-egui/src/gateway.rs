//! Gateway v10 JSON transport gated by the caller's explicit NetworkPolicy.
//! Primary contracts: discord/discord-api-docs developers/events/gateway.mdx,
//! gateway-events.mdx and topics/opcodes-and-status-codes.mdx (checked 2026-10-13).
//! No account automation, generic send command, compressed stream or voice socket.
use crate::net_policy::NetworkPolicy;
pub use crate::protocol::GatewayEvent;
use crate::protocol::{self, GatewayEnvelope, Hello, Identify, Ready, Resume};
use crate::remote_auth::{AuthError, AuthPhase, REMOTE_AUTH_USER_AGENT};
use crate::rest::AuthSession;
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{
        Message as WsMessage,
        client::IntoClientRequest,
        http::{
            HeaderValue, Request,
            header::{ORIGIN, USER_AGENT},
        },
        protocol::WebSocketConfig,
    },
};
use url::Url;

pub type Result<T> = std::result::Result<T, GatewayError>;
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GatewayError {
    #[error("Gateway origin is outside the selected network policy or original origin")]
    InvalidOrigin,
    #[error("WebSocket transport failed")]
    Transport,
    #[error("Gateway WS upgrade HTTP status {0}")]
    UpgradeStatus(u16),
    #[error("invalid JSON syntax")]
    ParseSyntax,
    #[error("invalid JSON field/schema")]
    ParseData,
    #[error("incomplete JSON")]
    ParseEof,
    #[error("Gateway handshake or write timed out")]
    Timeout,
    #[error("invalid Gateway payload")]
    InvalidPayload,
    #[error("Gateway payload exceeds the research limit")]
    PayloadTooLarge,
    #[error("invalid Gateway state transition")]
    InvalidState,
    #[error("Gateway consumer is too slow; no events were silently dropped")]
    Backpressure,
    #[error("Gateway consumer closed")]
    ConsumerClosed,
    #[error("Gateway rejected the session (close code {0})")]
    Rejected(u16),
    #[error("Gateway command queue is full")]
    CommandQueueFull,
    #[error("Gateway worker failed")]
    Worker,
}

impl GatewayError {
    pub fn auth_error(self) -> AuthError {
        match self {
            Self::InvalidOrigin => AuthError::Origin,
            Self::Transport | Self::Worker => AuthError::Transport,
            Self::Timeout => AuthError::Timeout,
            Self::UpgradeStatus(n) => AuthError::HttpStatus(n),
            Self::Rejected(n) => AuthError::ClosedCode(n),
            Self::ParseSyntax => AuthError::ParseSyntax,
            Self::ParseData => AuthError::ParseData,
            Self::ParseEof => AuthError::ParseEof,
            Self::PayloadTooLarge => AuthError::PayloadTooLarge,
            Self::InvalidPayload => AuthError::InvalidPayload,
            Self::InvalidState => AuthError::State,
            Self::Backpressure | Self::CommandQueueFull => AuthError::Backpressure,
            Self::ConsumerClosed => AuthError::ConsumerClosed,
        }
    }
}
struct Trace {
    phase: watch::Sender<AuthPhase>,
    sink: Option<mpsc::Sender<AuthPhase>>,
}
impl Trace {
    fn set(&self, phase: AuthPhase) {
        self.phase.send_replace(phase);
        if let Some(sink) = &self.sink {
            let _ = sink.try_send(phase);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayState {
    AwaitHello,
    Identifying,
    Resuming,
    Ready,
}

struct ResumeState {
    session_id: String,
    url: Url,
}

// Presence is replaceable display state, not a reliable control FIFO. Keep at
// most one pending value per identity and one watch notification. Slow REST/UI
// consumers must not reconnect Gateway/voice because presence traffic bursts.
#[derive(Default)]
struct PendingPresence {
    items:std::collections::BTreeMap<(Option<String>,String),crate::social::Presence>,
    reset:bool,omitted:usize,
}
#[derive(Clone)]
struct PresenceFeed {
    pending:Arc<Mutex<PendingPresence>>,changed:watch::Sender<u64>,
}
impl PresenceFeed {
    fn new()->(Self,watch::Receiver<u64>){
        let (changed,rx)=watch::channel(0);
        (Self{pending:Arc::new(Mutex::new(PendingPresence::default())),changed},rx)
    }
    fn publish(&self,value:Option<crate::social::Presence>){
        {
            let mut pending=self.pending.lock().unwrap_or_else(|e|e.into_inner());
            if let Some((id,value))=value.and_then(|v|v.id().map(str::to_owned).map(|id|((v.guild_id.clone(),id),v))){
                if pending.items.len()>=crate::social::SOCIAL_LIMIT&&!pending.items.contains_key(&id){
                    pending.items.clear();pending.reset=true;pending.omitted=pending.omitted.saturating_add(1);
                }
                pending.items.insert(id,value);
            }else{
                pending.items.clear();pending.reset=true;pending.omitted=pending.omitted.saturating_add(1);
            }
        }
        self.changed.send_modify(|v|*v=v.wrapping_add(1));
    }
    fn clear(&self){*self.pending.lock().unwrap_or_else(|e|e.into_inner())=PendingPresence::default();}
    fn drain(&self)->crate::social::Snapshot{
        let pending=std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e|e.into_inner()));
        crate::social::Snapshot{presences:pending.items.into_values().collect(),presence_reset:pending.reset,omitted:pending.omitted,..Default::default()}
    }
}

struct Fsm {
    state: GatewayState,
    sequence: Option<u64>,
    resume: Option<ResumeState>,
    awaiting_ack: bool,
    heartbeat: Option<Duration>,
    policy: Option<NetworkPolicy>,
    trace: Option<Trace>,
    tolerant_ready: bool,
    presence:Option<PresenceFeed>,
}

impl Fsm {
    fn new() -> Self {
        Self {
            state: GatewayState::AwaitHello,
            sequence: None,
            resume: None,
            awaiting_ack: false,
            heartbeat: None,
            policy: None,
            trace: None,
            tolerant_ready: false,
            presence:None,
        }
    }

    fn phase(&self, phase: AuthPhase) {
        if let Some(trace) = &self.trace {
            trace.set(phase);
        }
    }

    fn begin_connection(&mut self) {
        if let Some(feed)=&self.presence{feed.clear();}
        self.state = GatewayState::AwaitHello;
        self.awaiting_ack = false;
        self.heartbeat = None;
    }

    fn clear_session(&mut self) {
        self.resume = None;
        self.sequence = None;
    }

    fn hello(&mut self, hello: Hello) -> Result<()> {
        if self.state != GatewayState::AwaitHello {
            return Err(GatewayError::InvalidState);
        }
        if !(10..=300_000).contains(&hello.heartbeat_interval) {
            return Err(GatewayError::InvalidPayload);
        }
        self.heartbeat = Some(Duration::from_millis(hello.heartbeat_interval));
        self.state = if self.resume.is_some() && self.sequence.is_some() {
            GatewayState::Resuming
        } else {
            GatewayState::Identifying
        };
        Ok(())
    }

    fn scheduled_heartbeat(&mut self) -> bool {
        if self.awaiting_ack {
            return false;
        }
        self.awaiting_ack = true;
        true
    }

    fn ack(&mut self) -> Result<()> {
        if self.state == GatewayState::AwaitHello {
            return Err(GatewayError::InvalidState);
        }
        self.awaiting_ack = false;
        Ok(())
    }

    fn ready(&mut self, ready: &Ready, origin: &Url) -> Result<()> {
        if self.state != GatewayState::Identifying {
            return Err(GatewayError::InvalidState);
        }
        if ready.v != 10 || ready.session_id.is_empty() || ready.session_id.len() > 1024 {
            return Err(GatewayError::InvalidPayload);
        }
        let url = match &self.policy {
            Some(policy) => gateway_url_with_policy(&ready.resume_gateway_url, policy)?,
            None => gateway_url(&ready.resume_gateway_url)?,
        };
        if url.origin() != origin.origin()
            && !self.policy.as_ref().is_some_and(NetworkPolicy::is_live)
        {
            return Err(GatewayError::InvalidOrigin);
        }
        self.resume = Some(ResumeState {
            session_id: ready.session_id.clone(),
            url,
        });
        self.state = GatewayState::Ready;
        Ok(())
    }

    fn resumed(&mut self) -> Result<()> {
        if self.state != GatewayState::Resuming {
            return Err(GatewayError::InvalidState);
        }
        self.state = GatewayState::Ready;
        Ok(())
    }

    fn invalid_session(&mut self, resumable: bool) {
        if !resumable {
            self.clear_session();
        }
    }
}

/// `connect_from_url` performs the first real connection; the worker owns all
/// subsequent handshakes, heartbeats and retries. Drain `events` continuously.
pub struct GatewayClient;

const COMMAND_CAPACITY: usize = 16;

#[derive(Serialize)]
struct VoiceStateCommand {
    guild_id: String,
    channel_id: Option<String>,
    self_mute: bool,
    self_deaf: bool,
}

// No arbitrary JSON, opcode or raw socket command can enter this queue.
enum GatewayCommand {
    MemberList {
        target: Option<crate::member_list::Subscription>,
        generation:u64,
        reply:oneshot::Sender<Result<()>>,
    },
    UpdateVoiceState {
        data: VoiceStateCommand,
        generation: u64,
        reply: oneshot::Sender<Result<()>>,
    },
}

// Even = disconnected/not READY; odd = a specific READY connection generation.
fn mark_disconnected(generation: &AtomicU64) {
    let current = generation.load(Ordering::SeqCst);
    if current % 2 == 1 {
        generation.fetch_add(1, Ordering::SeqCst);
    }
}

pub struct GatewayHandle {
    pub phase: watch::Receiver<AuthPhase>,
    pub events: mpsc::Receiver<GatewayEvent>,
    presence_feed:PresenceFeed,
    presence_signal:watch::Receiver<u64>,
    stop: watch::Sender<bool>,
    commands: mpsc::Sender<GatewayCommand>,
    generation: Arc<AtomicU64>,
    task: Option<JoinHandle<Result<()>>>,
}

impl GatewayHandle {
    /// Core events stay ordered and take priority; presence batches contain the
    /// latest pending state per identity. No payload is copied into the watch.
    pub async fn next_event(&mut self)->Option<GatewayEvent>{
        loop{
            tokio::select!{biased;
                event=self.events.recv()=>return event,
                changed=self.presence_signal.changed()=>{
                    if changed.is_err(){return self.events.recv().await;}
                    let batch=self.presence_feed.drain();
                    if !batch.presences.is_empty()||batch.presence_reset||batch.omitted>0{return Some(GatewayEvent::SocialSnapshot(batch));}
                }
            }
        }
    }
    /// Explicit UI join/move/leave request. Success means opcode 4 was written,
    /// not that voice negotiation completed; await the typed voice dispatches.
    /// Requests are not replayed after reconnect. A full queue fails immediately.
    pub async fn update_voice_state(
        &self,
        guild_id: String,
        channel_id: Option<String>,
        self_mute: bool,
        self_deaf: bool,
    ) -> Result<()> {
        fn valid_id(id: &str) -> bool {
            !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit())
        }
        if !valid_id(&guild_id) || channel_id.as_deref().is_some_and(|id| !valid_id(id)) {
            return Err(GatewayError::InvalidPayload);
        }
        let generation = self.generation.load(Ordering::SeqCst);
        if generation % 2 == 0 || *self.stop.borrow() || self.is_finished() {
            return Err(GatewayError::InvalidState);
        }
        let (reply, result) = oneshot::channel();
        self.commands
            .try_send(GatewayCommand::UpdateVoiceState {
                data: VoiceStateCommand {
                    guild_id,
                    channel_id,
                    self_mute,
                    self_deaf,
                },
                generation,
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => GatewayError::CommandQueueFull,
                mpsc::error::TrySendError::Closed(_) => GatewayError::InvalidState,
            })?;
        result.await.map_err(|_| GatewayError::InvalidState)?
    }

    /// One bounded viewport chosen by an explicit channel navigation. Never
    /// requests a full guild, polls, or replays across a new connection.
    pub async fn member_list(&self,target:Option<crate::member_list::Subscription>)->Result<()> {
        if target.as_ref().is_some_and(|t|!t.valid()){return Err(GatewayError::InvalidPayload);}
        let generation=self.generation.load(Ordering::SeqCst);
        if generation%2==0||*self.stop.borrow()||self.is_finished(){return Err(GatewayError::InvalidState);}
        let (reply,result)=oneshot::channel();
        self.commands.try_send(GatewayCommand::MemberList{target,generation,reply})
            .map_err(|e|match e {mpsc::error::TrySendError::Full(_)=>GatewayError::CommandQueueFull,_=>GatewayError::InvalidState})?;
        result.await.map_err(|_|GatewayError::InvalidState)?
    }

    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(|task| task.is_finished())
    }

    /// After `events.recv()` returns None, call this for the sanitized terminal error.
    pub async fn finish(&mut self) -> Result<()> {
        let result = match self.task.as_mut() {
            Some(task) => task.await.map_err(|_| GatewayError::Worker)?,
            None => return Ok(()),
        };
        self.task.take();
        result
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        let _ = self.stop.send(true);
        self.finish().await
    }
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl GatewayClient {
    /// `intents` is explicit; this method never fetches a public Gateway URL.
    pub async fn connect_from_url(
        url: &str,
        session: AuthSession,
        intents: u64,
    ) -> Result<GatewayHandle> {
        let parsed = protocol::loopback_url(url, "ws").map_err(|_| GatewayError::InvalidOrigin)?;
        let mut base = parsed.clone();
        base.set_scheme("http")
            .map_err(|_| GatewayError::InvalidOrigin)?;
        base.set_query(None);
        let policy =
            NetworkPolicy::loopback(base.as_str()).map_err(|_| GatewayError::InvalidOrigin)?;
        Self::connect_with_policy(url, session, intents, policy).await
    }

    pub async fn connect_with_policy(
        url: &str,
        session: AuthSession,
        intents: u64,
        policy: NetworkPolicy,
    ) -> Result<GatewayHandle> {
        Self::connect_traced(url, session, intents, policy, None).await
    }
    pub(crate) async fn connect_with_policy_traced(
        url: &str,
        session: AuthSession,
        intents: u64,
        policy: NetworkPolicy,
        sink: mpsc::Sender<AuthPhase>,
    ) -> Result<GatewayHandle> {
        Self::connect_traced(url, session, intents, policy, Some(sink)).await
    }
    async fn connect_traced(
        url: &str,
        session: AuthSession,
        intents: u64,
        policy: NetworkPolicy,
        sink: Option<mpsc::Sender<AuthPhase>>,
    ) -> Result<GatewayHandle> {
        let origin = gateway_url_with_policy(url, &policy)?;
        let (phase_send, phase) = watch::channel(AuthPhase::GatewayWsConnect);
        let trace = Trace {
            phase: phase_send,
            sink,
        };
        trace.set(AuthPhase::GatewayWsConnect);
        let socket = connect(&origin).await?;
        let (tx, events) = mpsc::channel(protocol::EVENT_CAPACITY);
        let (stop, rx) = watch::channel(false);
        let (commands, command_rx) = mpsc::channel(COMMAND_CAPACITY);
        let generation = Arc::new(AtomicU64::new(0));
        let (presence_feed,presence_signal)=PresenceFeed::new();
        let task = tokio::spawn(worker(
            origin,
            socket,
            session,
            intents,
            tx,
            rx,
            policy,
            command_rx,
            generation.clone(),
            trace,
            presence_feed.clone(),
        ));
        Ok(GatewayHandle {
            phase,
            events,
            presence_feed,presence_signal,
            stop,
            commands,
            generation,
            task: Some(task),
        })
    }
}

fn gateway_url(raw: &str) -> Result<Url> {
    let mut url = protocol::loopback_url(raw, "ws").map_err(|_| GatewayError::InvalidOrigin)?;
    let mut base = url.clone();
    base.set_scheme("http")
        .map_err(|_| GatewayError::InvalidOrigin)?;
    base.set_query(None);
    let policy = NetworkPolicy::loopback(base.as_str()).map_err(|_| GatewayError::InvalidOrigin)?;
    // Keep this local-only helper for FSM unit tests and backwards compatibility.
    url = gateway_url_with_policy(raw, &policy)?;
    Ok(url)
}

fn gateway_url_with_policy(raw: &str, policy: &NetworkPolicy) -> Result<Url> {
    if raw.len() > 2048 || raw.trim() != raw || raw.contains('\\') {
        return Err(GatewayError::InvalidOrigin);
    }
    let mut url = Url::parse(raw).map_err(|_| GatewayError::InvalidOrigin)?;
    policy
        .validate_gateway_url(&url)
        .map_err(|_| GatewayError::InvalidOrigin)?;
    // Explicit JSON v10; compressed-stream negotiation is not implemented.
    if url.query_pairs().any(|(key, value)| match key.as_ref() {
        "v" => value != "10",
        "encoding" => value != "json",
        _ => true,
    }) {
        return Err(GatewayError::InvalidPayload);
    }
    url.set_query(Some("v=10&encoding=json"));
    Ok(url)
}

fn upgrade_request(url: &Url) -> Result<Request<()>> {
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|_| GatewayError::InvalidOrigin)?;
    request
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("https://discord.com"));
    request
        .headers_mut()
        .insert(USER_AGENT, HeaderValue::from_static(REMOTE_AUTH_USER_AGENT));
    Ok(request)
}
async fn connect(url: &Url) -> Result<Socket> {
    let config = WebSocketConfig::default()
        .max_message_size(Some(protocol::MAX_GATEWAY_BYTES))
        .max_frame_size(Some(protocol::MAX_GATEWAY_BYTES))
        .max_write_buffer_size(256 * 1024);
    timeout(
        Duration::from_secs(5),
        connect_async_with_config(upgrade_request(url)?, Some(config), true),
    )
    .await
    .map_err(|_| GatewayError::Timeout)?
    .map(|(socket, _)| socket)
    .map_err(socket_error)
}

fn socket_error(error: tokio_tungstenite::tungstenite::Error) -> GatewayError {
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            GatewayError::UpgradeStatus(response.status().as_u16())
        }
        tokio_tungstenite::tungstenite::Error::Capacity(_) => GatewayError::PayloadTooLarge,
        _ => GatewayError::Transport,
    }
}

async fn send<T: Serialize>(socket: &mut Socket, op: u8, data: T) -> Result<()> {
    let text = serde_json::to_string(&GatewayEnvelope::command(op, data))
        .map_err(|_| GatewayError::InvalidPayload)?;
    // Discord's documented client Gateway payload ceiling is 4096 bytes.
    if text.len() > 4096 {
        return Err(GatewayError::PayloadTooLarge);
    }
    timeout(
        Duration::from_secs(5),
        socket.send(WsMessage::Text(text.into())),
    )
    .await
    .map_err(|_| GatewayError::Timeout)?
    .map_err(socket_error)
}

fn emit(tx: &mpsc::Sender<GatewayEvent>, event: GatewayEvent) -> Result<()> {
    tx.try_send(event).map_err(|error| match error {
        mpsc::error::TrySendError::Full(_) => GatewayError::Backpressure,
        mpsc::error::TrySendError::Closed(_) => GatewayError::ConsumerClosed,
    })
}

// Non-cryptographic scheduling jitter only; never used for secrets or identity.
fn jitter(max_millis: u64) -> Duration {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;
    Duration::from_millis(n % max_millis.max(1))
}

enum End {
    Stop,
    Retry(Duration),
}

async fn worker(
    origin: Url,
    socket: Socket,
    session: AuthSession,
    intents: u64,
    tx: mpsc::Sender<GatewayEvent>,
    mut stop: watch::Receiver<bool>,
    policy: NetworkPolicy,
    mut commands: mpsc::Receiver<GatewayCommand>,
    generation: Arc<AtomicU64>,
    trace: Trace,
    presence:PresenceFeed,
) -> Result<()> {
    let mut fsm = Fsm::new();
    fsm.presence=Some(presence);
    fsm.tolerant_ready = policy.is_live() || trace.sink.is_some();
    fsm.policy = Some(policy);
    fsm.trace = Some(trace);
    let mut next_socket = Some(socket);
    let mut failures = 0u32;
    loop {
        if *stop.borrow() || tx.is_closed() {
            return Ok(());
        }
        let mut socket = match next_socket.take() {
            Some(socket) => socket,
            None => {
                fsm.phase(AuthPhase::GatewayWsConnect);
                let url = fsm.resume.as_ref().map(|r| &r.url).unwrap_or(&origin);
                tokio::select! {
                    _ = stop.changed() => return Ok(()),
                    _ = tx.closed() => return Ok(()),
                    result = connect(url) => match result {
                        Ok(socket) => socket,
                        Err(GatewayError::Transport | GatewayError::Timeout) => {
                            failures = failures.saturating_add(1);
                            wait_retry(backoff(failures), &tx, &mut stop).await?;
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        };
        mark_disconnected(&generation);
        while let Ok(GatewayCommand::UpdateVoiceState { reply, .. }|GatewayCommand::MemberList{reply,..}) = commands.try_recv() {
            let _ = reply.send(Err(GatewayError::InvalidState));
        }
        fsm.begin_connection();
        fsm.phase(AuthPhase::GatewayHelloIdentify);
        let end = connection(
            &origin,
            &mut socket,
            &session,
            intents,
            &tx,
            &mut stop,
            &mut fsm,
            &mut commands,
            &generation,
        )
        .await;
        mark_disconnected(&generation);
        while let Ok(GatewayCommand::UpdateVoiceState { reply, .. }|GatewayCommand::MemberList{reply,..}) = commands.try_recv() {
            let _ = reply.send(Err(GatewayError::InvalidState));
        }
        match end {
            Ok(End::Stop) => {
                let _ = timeout(Duration::from_millis(250), socket.close(None)).await;
                return Ok(());
            }
            Ok(End::Retry(minimum)) => {
                failures = if fsm.state == GatewayState::Ready {
                    1
                } else {
                    failures.saturating_add(1)
                };
                emit(&tx, GatewayEvent::Reconnecting)?;
                // Drop the old transport, preserving only committed resume state.
                drop(socket);
                wait_retry(minimum.max(backoff(failures)), &tx, &mut stop).await?;
            }
            Err(error @ (GatewayError::Transport | GatewayError::Timeout))
                if fsm.tolerant_ready && fsm.state != GatewayState::Ready =>
            {
                return Err(error);
            }
            Err(GatewayError::Transport | GatewayError::Timeout) => {
                failures = failures.saturating_add(1);
                emit(&tx, GatewayEvent::Reconnecting)?;
                drop(socket);
                wait_retry(backoff(failures), &tx, &mut stop).await?;
            }
            Err(error) => return Err(error),
        }
    }
}

fn backoff(failures: u32) -> Duration {
    Duration::from_millis((250u64 * (1u64 << failures.min(5))).min(10_000)) + jitter(250)
}

async fn wait_retry(
    delay: Duration,
    tx: &mpsc::Sender<GatewayEvent>,
    stop: &mut watch::Receiver<bool>,
) -> Result<()> {
    if *stop.borrow() || tx.is_closed() {
        return Ok(());
    }
    tokio::select! {
        _ = tokio::time::sleep(delay) => {},
        _ = stop.changed() => {},
        _ = tx.closed() => {},
    }
    Ok(())
}

async fn connection(
    origin: &Url,
    socket: &mut Socket,
    session: &AuthSession,
    intents: u64,
    tx: &mpsc::Sender<GatewayEvent>,
    stop: &mut watch::Receiver<bool>,
    fsm: &mut Fsm,
    commands: &mut mpsc::Receiver<GatewayCommand>,
    generation: &AtomicU64,
) -> Result<End> {
    let mut deadline = Instant::now() + Duration::from_secs(10);
    let mut next_heartbeat: Option<Instant> = None;
    let mut member_subscription:Option<crate::member_list::Subscription>=None;
    loop {
        if *stop.borrow() {
            return Ok(End::Stop);
        }
        let heartbeat_at = next_heartbeat.unwrap_or(deadline);
        tokio::select! {
            _ = stop.changed() => return Ok(End::Stop),
            _ = tx.closed() => return Ok(End::Stop),
            command = commands.recv() => {
                let Some(command)=command else{return Ok(End::Stop);};
                let (requested,closed)=match &command {
                    GatewayCommand::UpdateVoiceState{generation,reply,..}|GatewayCommand::MemberList{generation,reply,..}=>(*generation,reply.is_closed()),
                };
                if closed{continue;}
                let valid=fsm.state==GatewayState::Ready&&requested==generation.load(Ordering::SeqCst);
                if !valid {
                    let reply=match command {GatewayCommand::UpdateVoiceState{reply,..}|GatewayCommand::MemberList{reply,..}=>reply};
                    let _=reply.send(Err(GatewayError::InvalidState));continue;
                }
                let (result,reply)=match command {
                    GatewayCommand::UpdateVoiceState{data,reply,..}=>{
                        (if valid{send(socket,4,data).await}else{Err(GatewayError::InvalidState)},reply)
                    },
                    GatewayCommand::MemberList{target,reply,..}=>{
                        let result=if !valid{Err(GatewayError::InvalidState)}
                            else if target==member_subscription{Ok(())}
                            else{send(socket,37,crate::member_list::subscription_payload(member_subscription.as_ref(),target.as_ref())).await};
                        if result.is_ok(){member_subscription=target;}
                        (result,reply)
                    },
                };
                let _=reply.send(result);
                result?;
            }
            _ = tokio::time::sleep_until(deadline), if fsm.state != GatewayState::Ready => {
                if fsm.tolerant_ready { return Err(GatewayError::Timeout); }
                return Ok(End::Retry(Duration::ZERO));
            }
            _ = tokio::time::sleep_until(heartbeat_at), if next_heartbeat.is_some() => {
                if !fsm.scheduled_heartbeat() { return Ok(End::Retry(Duration::ZERO)); }
                send(socket, 1, fsm.sequence).await?;
                next_heartbeat = Some(Instant::now() + fsm.heartbeat.ok_or(GatewayError::InvalidState)?);
            }
            message = socket.next() => {
                let message = match message {
                    Some(message) => message.map_err(socket_error)?,
                    None if fsm.tolerant_ready && fsm.state != GatewayState::Ready => return Err(GatewayError::Transport),
                    None => return Ok(End::Retry(Duration::ZERO)),
                };
                let text = match message {
                    WsMessage::Text(text) => text,
                    WsMessage::Close(frame) => {
                        if let Some(frame) = frame {
                            let code = u16::from(frame.code);
                            if fsm.tolerant_ready && fsm.state != GatewayState::Ready { return Err(GatewayError::Rejected(code)); }
                            match code {
                                4004 | 4010 | 4011 | 4012 | 4013 | 4014 => return Err(GatewayError::Rejected(code)),
                                1000 | 1001 | 4007 | 4009 => fsm.clear_session(),
                                _ => {},
                            }
                        }
                        return Ok(End::Retry(Duration::ZERO));
                    }
                    WsMessage::Ping(_) => {
                        // tungstenite queued the matching Pong when reading Ping.
                        timeout(Duration::from_secs(5), socket.flush()).await
                            .map_err(|_| GatewayError::Timeout)?.map_err(socket_error)?;
                        continue;
                    }
                    WsMessage::Pong(_) => continue,
                    _ => return Err(GatewayError::InvalidPayload),
                };
                if fsm.state == GatewayState::Identifying { fsm.phase(AuthPhase::GatewayReadyParse); }
                if text.len() > protocol::MAX_GATEWAY_BYTES { return Err(GatewayError::PayloadTooLarge); }
                if fsm.tolerant_ready && fsm.state == GatewayState::Identifying {
                    serde_json::from_str::<GatewayEnvelope<serde::de::IgnoredAny>>(text.as_str()).map_err(json_error)?;
                }
                let envelope = wire_envelope(text.as_str())?;
                match envelope.op {
                    10 => {
                        let hello: Hello = decode(envelope.d)?;
                        fsm.hello(hello)?;
                        next_heartbeat = Some(Instant::now() + jitter(hello.heartbeat_interval));
                        deadline = Instant::now() + Duration::from_secs(10);
                        if fsm.state == GatewayState::Resuming {
                            let resume = fsm.resume.as_ref().ok_or(GatewayError::InvalidState)?;
                            send(socket, 6, Resume { token: session.token(), session_id: &resume.session_id,
                                seq: fsm.sequence.ok_or(GatewayError::InvalidState)? }).await?;
                        } else {
                            let identify = if fsm.policy.as_ref().is_some_and(NetworkPolicy::is_live) { Identify::user(session.token()) } else { Identify::new(session.token(), intents) };
                            send(socket, 2, identify).await?;
                            fsm.phase(AuthPhase::GatewayReadyFrame);
                        }
                    }
                    11 => {
                        fsm.ack()?;
                        emit(tx, GatewayEvent::HeartbeatAck)?;
                        if fsm.state == GatewayState::Identifying {fsm.phase(AuthPhase::GatewayReadyFrame);}
                    }
                    1 => {
                        if fsm.state == GatewayState::AwaitHello { return Err(GatewayError::InvalidState); }
                        send(socket, 1, fsm.sequence).await?;
                        fsm.awaiting_ack = true;
                    }
                    7 => return Ok(End::Retry(Duration::ZERO)),
                    9 => {
                        let resumable: bool = decode(envelope.d)?;
                        fsm.invalid_session(resumable);
                        return Ok(End::Retry(Duration::from_secs(1) + jitter(4000)));
                    }
                    0 => {
                        // Publish readiness before enqueueing READY, so a UI that
                        // immediately acts on READY does not race the readiness flag.
                        let becomes_ready = matches!(envelope.t.as_deref(), Some("READY" | "RESUMED"));
                        if becomes_ready && generation.load(Ordering::SeqCst) % 2 == 0 {
                            generation.fetch_add(1, Ordering::SeqCst);
                        }
                        if let Err(error) = dispatch(envelope, origin, tx, fsm) {
                            mark_disconnected(generation);
                            return Err(error);
                        }
                    },
                    _ => return Err(GatewayError::InvalidPayload),
                }
            }
        }
    }
}

// Parse the envelope without materializing d into Value: doing that would retain
// arbitrary unknown objects and collapse duplicate essential fields before the
// typed deserializer could reject them. Header validation also checks all syntax.
fn wire_envelope(text: &str) -> Result<GatewayEnvelope<&str>> {
    use serde::de::IgnoredAny;
    let header: GatewayEnvelope<IgnoredAny> =
        serde_json::from_str(text).map_err(|_| GatewayError::InvalidPayload)?;
    let mut rest = text
        .trim_start()
        .strip_prefix('{')
        .ok_or(GatewayError::InvalidPayload)?;
    loop {
        rest = rest.trim_start();
        let mut keys = serde_json::Deserializer::from_str(rest).into_iter::<String>();
        let key = keys
            .next()
            .ok_or(GatewayError::InvalidPayload)?
            .map_err(|_| GatewayError::InvalidPayload)?;
        rest = rest[keys.byte_offset()..]
            .trim_start()
            .strip_prefix(':')
            .ok_or(GatewayError::InvalidPayload)?;
        // Stream byte offsets provide an exact JSON value slice without a custom
        // string/bracket scanner or RawValue dependency feature changes.
        let mut values = serde_json::Deserializer::from_str(rest).into_iter::<IgnoredAny>();
        values
            .next()
            .ok_or(GatewayError::InvalidPayload)?
            .map_err(|_| GatewayError::InvalidPayload)?;
        let end = values.byte_offset();
        if key == "d" {
            return Ok(GatewayEnvelope {
                op: header.op,
                d: &rest[..end],
                s: header.s,
                t: header.t,
            });
        }
        rest = rest[end..]
            .trim_start()
            .strip_prefix(',')
            .ok_or(GatewayError::InvalidPayload)?;
    }
}

fn json_error(error: serde_json::Error) -> GatewayError {
    match error.classify() {
        serde_json::error::Category::Syntax => GatewayError::ParseSyntax,
        serde_json::error::Category::Data => GatewayError::ParseData,
        serde_json::error::Category::Eof => GatewayError::ParseEof,
        serde_json::error::Category::Io => GatewayError::Transport,
    }
}
fn decode<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|_| GatewayError::InvalidPayload)
}

fn dispatch(
    envelope: GatewayEnvelope<&str>,
    origin: &Url,
    tx: &mpsc::Sender<GatewayEvent>,
    fsm: &mut Fsm,
) -> Result<()> {
    let seq = envelope.s.ok_or(GatewayError::InvalidPayload)?;
    let name = envelope.t.as_deref().ok_or(GatewayError::InvalidPayload)?;
    if name.len() > 128 || fsm.state == GatewayState::AwaitHello {
        return Err(GatewayError::InvalidState);
    }
    // Replayed duplicates are not emitted twice. Commit seq only after enqueue.
    if fsm.sequence.is_some_and(|previous| seq <= previous) {
        return Ok(());
    }
    let event = match name {
        "READY" => {
            fsm.phase(AuthPhase::GatewayReadyParse);
            let ready: Ready = if fsm.tolerant_ready {
                protocol::parse_live_ready(envelope.d).map_err(json_error)?
            } else {
                decode(envelope.d)?
            };
            fsm.ready(&ready, origin)?;
            if let Some(feed)=&fsm.presence{feed.clear();}
            Some(GatewayEvent::Ready(ready))
        }
        "RESUMED" => {
            fsm.resumed()?;
            Some(GatewayEvent::Resumed)
        }
        _ if fsm.state == GatewayState::Identifying => return Err(GatewayError::InvalidState),
        "MESSAGE_ACK" => Some(serde_json::from_str(envelope.d).map(GatewayEvent::ReadAck).unwrap_or(GatewayEvent::ReadInvalidated)),
        "MESSAGE_CREATE" => {
            let message: crate::model::Message = decode(envelope.d)?;
            if !protocol::content_is_bounded(&message.content) {
                return Err(GatewayError::PayloadTooLarge);
            }
            if let Ok(notice)=serde_json::from_str(envelope.d){emit(tx,GatewayEvent::MessageNotice(notice))?;}
            Some(GatewayEvent::MessageCreate(message))
        }
        "MESSAGE_UPDATE" => {
            let patch: protocol::MessageUpdate = decode(envelope.d)?;
            if patch
                .content
                .as_ref()
                .is_some_and(|s| !protocol::content_is_bounded(s))
            {
                return Err(GatewayError::PayloadTooLarge);
            }
            Some(GatewayEvent::MessageUpdate(patch))
        }
        "GUILD_ROLE_CREATE"|"GUILD_ROLE_UPDATE"=>Some(serde_json::from_str(envelope.d).map(GatewayEvent::RoleUpdate).unwrap_or(GatewayEvent::AccessInvalidated(None))),
        "GUILD_ROLE_DELETE"=>Some(serde_json::from_str(envelope.d).map(GatewayEvent::RoleDelete).unwrap_or(GatewayEvent::AccessInvalidated(None))),
        "GUILD_UPDATE"=>Some(serde_json::from_str(envelope.d).map(GatewayEvent::GuildAccessUpdate).unwrap_or(GatewayEvent::AccessInvalidated(None))),
        "GUILD_MEMBER_REMOVE"=>{
            #[derive(serde::Deserialize)]
            struct Removed {#[serde(deserialize_with="crate::model::bounded_id")] guild_id:String,user:crate::social::PresenceUser}
            Some(match serde_json::from_str::<Removed>(envelope.d){
                Ok(data)=>GatewayEvent::GuildMemberRemoved{guild:data.guild_id,user:data.user.id},
                Err(_)=>GatewayEvent::AccessInvalidated(None),
            })
        },
        "GUILD_DELETE"=>Some(match serde_json::from_str::<protocol::ResourceId>(envelope.d){
            Ok(id)=>GatewayEvent::GuildCreate(crate::model::Guild{id:id.id,unavailable:true,..Default::default()}),
            Err(_)=>GatewayEvent::AccessInvalidated(None),
        }),
        "GUILD_CREATE" => {
            let mut guild: crate::model::Guild = decode(envelope.d)?;
            for channel in &mut guild.channels {
                if channel.guild_id.is_none() {
                    channel.guild_id = Some(guild.id.clone());
                }
            }
            Some(GatewayEvent::GuildCreate(guild))
        }
        // Optional display metadata used to be ignored. A new unsupported
        // shape must not tear down the Gateway or the independent voice owner.
        "READY_SUPPLEMENTAL" => Some(match serde_json::from_str::<crate::roster::Supplement>(envelope.d){
            Ok(mut data)=>{
                let friends=std::mem::take(&mut data.merged_presences.friends);
                emit(tx,GatewayEvent::SocialSnapshot(crate::social::Snapshot{complete_friends:friends.valid&&friends.omitted==0,presences:friends.items,omitted:friends.omitted,..Default::default()}))?;
                GatewayEvent::RosterSupplement(data)
            },
            Err(_)=>GatewayEvent::SocialPartial,
        }),
        "SESSIONS_REPLACE"=>Some(match serde_json::from_str::<crate::social::List<crate::social::SessionPresence,16>>(envelope.d) {
            Ok(sessions)=>GatewayEvent::OwnStatus(crate::social::session_status(&sessions,None)),
            Err(_)=>GatewayEvent::OwnStatus(crate::social::Status::Unknown),
        }),
        "GUILD_MEMBER_LIST_UPDATE"=>Some(match serde_json::from_str(envelope.d) {
            Ok(update)=>GatewayEvent::MemberList(update),
            Err(_)=>GatewayEvent::SocialPartial,
        }),
        "GUILD_MEMBER_ADD"|"GUILD_MEMBER_UPDATE"=>Some(match crate::roster::member_update(envelope.d){
            Ok(data)=>GatewayEvent::GuildMembers(data),
            Err(_)=>{emit(tx,GatewayEvent::AccessInvalidated(None))?;GatewayEvent::SocialPartial},
        }),
        "GUILD_MEMBERS_CHUNK"=>Some(match serde_json::from_str(envelope.d){
            Ok(data)=>GatewayEvent::GuildMembers(data),
            Err(_)=>{emit(tx,GatewayEvent::AccessInvalidated(None))?;GatewayEvent::SocialPartial},
        }),
        "RELATIONSHIP_ADD"|"RELATIONSHIP_UPDATE"=>Some(serde_json::from_str(envelope.d).map(GatewayEvent::Relationship).unwrap_or(GatewayEvent::SocialPartial)),
        "RELATIONSHIP_REMOVE"=>Some(serde_json::from_str(envelope.d).map(GatewayEvent::RelationshipRemove).unwrap_or(GatewayEvent::SocialPartial)),
        "PRESENCE_UPDATE"=>{
            let presence=serde_json::from_str::<crate::social::Presence>(envelope.d).ok();
            if let Some(feed)=&fsm.presence{feed.publish(presence);None}
            else{Some(presence.map(GatewayEvent::Presence).unwrap_or(GatewayEvent::SocialPartial))}
        },
        "CHANNEL_CREATE"|"CHANNEL_UPDATE"=>Some(crate::model::parse_live_channel(envelope.d).map(GatewayEvent::ChannelUpsert).unwrap_or(GatewayEvent::AccessInvalidated(None))),
        "CHANNEL_DELETE"=>Some(serde_json::from_str(envelope.d).map(GatewayEvent::ChannelDelete).unwrap_or(GatewayEvent::SocialPartial)),
        "CHANNEL_PINS_UPDATE"=>Some(serde_json::from_str(envelope.d).map(GatewayEvent::PinsUpdate).unwrap_or(GatewayEvent::SocialPartial)),
        "MESSAGE_DELETE"=>Some(serde_json::from_str(envelope.d).map(GatewayEvent::MessageDelete).unwrap_or(GatewayEvent::SocialPartial)),
        "MESSAGE_REACTION_ADD"=>serde_json::from_str(envelope.d).ok().map(GatewayEvent::ReactionAdd),
        "MESSAGE_REACTION_REMOVE"=>serde_json::from_str(envelope.d).ok().map(GatewayEvent::ReactionRemove),
        "MESSAGE_REACTION_REMOVE_ALL"=>serde_json::from_str::<protocol::ReactionsCleared>(envelope.d).ok().map(|mut clear|{clear.emoji=None;GatewayEvent::ReactionsCleared(clear)}),
        "MESSAGE_REACTION_REMOVE_EMOJI"=>serde_json::from_str::<protocol::ReactionsCleared>(envelope.d).ok().filter(|clear|clear.emoji.is_some()).map(GatewayEvent::ReactionsCleared),
        "VOICE_STATE_UPDATE" => Some(GatewayEvent::VoiceStateUpdate(decode(envelope.d)?)),
        "VOICE_SERVER_UPDATE" => Some(GatewayEvent::VoiceServerUpdate(decode(envelope.d)?)),
        // Unknown dispatches can be added later without losing resume sequence.
        _ => None,
    };
    if let Some(event) = event {
        emit(tx, event)?;
    }
    fsm.sequence = Some(seq);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::User;

    #[test]
    fn presence_feed_is_bounded_and_invalidates_missing_state_on_overload() {
        let (feed,mut signal)=PresenceFeed::new();
        for i in 0..crate::social::SOCIAL_LIMIT+2 {
            feed.publish(Some(crate::social::Presence{user_id:Some((100+i).to_string()),status:crate::social::Status::Online,..Default::default()}));
        }
        assert!(signal.has_changed().unwrap());
        signal.borrow_and_update();
        let snapshot=feed.drain();
        assert_eq!(snapshot.presences.len(),2);
        assert!(snapshot.presence_reset&&snapshot.omitted==1);
        let mut state=crate::social::SocialState::default();
        state.upsert_presence(crate::social::Presence{user_id:Some("2".into()),status:crate::social::Status::Online,..Default::default()});
        state.apply_snapshot(snapshot,false);
        assert_eq!(state.presence("2"),crate::social::Status::Unknown);
        for status in [crate::social::Status::Online,crate::social::Status::Offline]{
            feed.publish(Some(crate::social::Presence{user_id:Some("2".into()),status,..Default::default()}));
        }
        let latest=feed.drain();assert_eq!(latest.presences.len(),1);
        assert_eq!(latest.presences[0].status,crate::social::Status::Offline);
        feed.publish(None);feed.clear();
        let empty=feed.drain();assert!(empty.presences.is_empty()&&!empty.presence_reset&&empty.omitted==0);
    }

    #[test]
    fn presence_feed_keeps_same_user_scopes_separate() {
        let (feed,_signal)=PresenceFeed::new();
        for (guild,status) in [(None,crate::social::Status::Online),(Some("10"),crate::social::Status::Idle),(Some("11"),crate::social::Status::Dnd)] {
            feed.publish(Some(crate::social::Presence{guild_id:guild.map(str::to_owned),user_id:Some("2".into()),status,..Default::default()}));
        }
        let snapshot=feed.drain();assert_eq!(snapshot.presences.len(),3);
        let mut s=crate::social::SocialState::default();s.apply_snapshot(snapshot,false);
        assert_eq!(s.presence("2"),crate::social::Status::Online);
        assert_eq!(s.guild_presence("10","2"),crate::social::Status::Idle);
        assert_eq!(s.guild_presence("11","2"),crate::social::Status::Dnd);
        feed.publish(None);s.apply_snapshot(feed.drain(),false);
        assert_eq!(s.presence("2"),crate::social::Status::Unknown);
        assert_eq!(s.guild_presence("10","2"),crate::social::Status::Unknown);
    }

    fn ready(url: &str) -> Ready {
        Ready {
            v: 10,
            user: User::default(),
            guilds: vec![],
            private_channels: vec![],
            session_id: "local-session".into(),
            resume_gateway_url: url.into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn voice_queue_is_bounded_and_generations_invalidate_stale_actions() {
        let (tx, _rx) = mpsc::channel(COMMAND_CAPACITY);
        for _ in 0..COMMAND_CAPACITY {
            let (reply, _result) = oneshot::channel();
            assert!(
                tx.try_send(GatewayCommand::UpdateVoiceState {
                    data: VoiceStateCommand {
                        guild_id: "2".into(),
                        channel_id: None,
                        self_mute: false,
                        self_deaf: false
                    },
                    generation: 1,
                    reply,
                })
                .is_ok()
            );
        }
        let (reply, _result) = oneshot::channel();
        assert!(matches!(
            tx.try_send(GatewayCommand::UpdateVoiceState {
                data: VoiceStateCommand {
                    guild_id: "2".into(),
                    channel_id: None,
                    self_mute: false,
                    self_deaf: false
                },
                generation: 1,
                reply,
            }),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        let generation = AtomicU64::new(1);
        mark_disconnected(&generation);
        assert_eq!(generation.load(Ordering::SeqCst), 2);
        generation.fetch_add(1, Ordering::SeqCst);
        assert_ne!(generation.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn gateway_headers_32mib_receive_ceiling_and_manual_user_identify_shape() {
        let request = upgrade_request(
            &"wss://gateway.discord.gg/?v=10&encoding=json"
                .parse()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(request.headers()[ORIGIN], "https://discord.com");
        assert_eq!(request.headers()[USER_AGENT], REMOTE_AUTH_USER_AGENT);
        assert_eq!(request.headers()["host"], "gateway.discord.gg");
        assert!(!request.headers().contains_key("authorization"));
        assert!(protocol::MAX_GATEWAY_BYTES >= 32 * 1024 * 1024);
        let value = serde_json::to_value(Identify::user("synthetic-session")).unwrap();
        assert!(value["token"] == "synthetic-session");
        assert_eq!(
            value["properties"],
            serde_json::json!({"os":"Linux","browser":"Discord Client","device":""})
        );
        assert_eq!(value["capabilities"], 0);
        assert!(value.get("intents").is_none());
    }

    #[test]
    fn ack_resume_and_invalidation_fsm() {
        let url = gateway_url("ws://127.0.0.1:8090/gateway").unwrap();
        let mut fsm = Fsm::new();
        assert_eq!(fsm.ack(), Err(GatewayError::InvalidState));
        fsm.hello(Hello {
            heartbeat_interval: 100,
        })
        .unwrap();
        assert_eq!(fsm.state, GatewayState::Identifying);
        assert!(fsm.scheduled_heartbeat());
        assert!(!fsm.scheduled_heartbeat()); // missed ACK => reconnect, never another scheduled beat
        fsm.ack().unwrap();
        assert!(fsm.scheduled_heartbeat());
        fsm.ready(&ready(url.as_str()), &url).unwrap();
        fsm.sequence = Some(42);
        fsm.begin_connection();
        fsm.hello(Hello {
            heartbeat_interval: 100,
        })
        .unwrap();
        assert_eq!(fsm.state, GatewayState::Resuming);
        assert!(!fsm.awaiting_ack);
        assert_eq!(fsm.sequence, Some(42));
        fsm.resumed().unwrap();
        fsm.invalid_session(true);
        assert!(fsm.resume.is_some());
        fsm.invalid_session(false);
        assert!(fsm.resume.is_none());
        assert_eq!(fsm.sequence, None);
        fsm.begin_connection();
        fsm.hello(Hello {
            heartbeat_interval: 100,
        })
        .unwrap();
        assert_eq!(fsm.state, GatewayState::Identifying);
    }

    #[test]
    fn ready_cannot_redirect_credentials_or_skip_hello() {
        let url = gateway_url("ws://127.0.0.1:8090/gateway").unwrap();
        let mut fsm = Fsm::new();
        assert_eq!(
            fsm.ready(&ready(url.as_str()), &url),
            Err(GatewayError::InvalidState)
        );
        fsm.hello(Hello {
            heartbeat_interval: 100,
        })
        .unwrap();
        assert_eq!(
            fsm.ready(&ready("wss://gateway.discord.gg"), &url),
            Err(GatewayError::InvalidOrigin)
        );
        assert_eq!(
            fsm.ready(&ready("ws://127.0.0.1:8091/gateway"), &url),
            Err(GatewayError::InvalidOrigin)
        );
        assert!(gateway_url("ws://127.0.0.1:8090/?compress=zlib-stream").is_err());
    }

    #[tokio::test]
    async fn sequence_commit_partial_updates_and_queue_limit() {
        let url = gateway_url("ws://127.0.0.1:8090/gateway").unwrap();
        let mut fsm = Fsm::new();
        fsm.hello(Hello {
            heartbeat_interval: 100,
        })
        .unwrap();
        fsm.ready(&ready(url.as_str()), &url).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let patch = |seq| GatewayEnvelope {
            op: 0,
            d: r#"{"id":"1","channel_id":"2"}"#,
            s: Some(seq),
            t: Some("MESSAGE_UPDATE".into()),
        };
        dispatch(patch(1), &url, &tx, &mut fsm).unwrap();
        dispatch(patch(1), &url, &tx, &mut fsm).unwrap();
        assert_eq!(
            dispatch(patch(2), &url, &tx, &mut fsm),
            Err(GatewayError::Backpressure)
        );
        assert_eq!(fsm.sequence, Some(1));
        assert!(matches!(
            rx.recv().await,
            Some(GatewayEvent::MessageUpdate(_))
        ));
        dispatch(patch(2), &url, &tx, &mut fsm).unwrap();
        assert_eq!(fsm.sequence, Some(2));
    }
}
