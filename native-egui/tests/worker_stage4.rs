//! Stage 4 worker contracts over literal loopback HTTP/WS, with synthetic data.
//! No AppState, official endpoints, credential vault, or audio-device commands.
//! Targets the VoiceJoin/Upload/AuthCancel worker API. These tests
//! establish local transport behavior, not live account or voice compatibility.
use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, State, WebSocketUpgrade,
        ws::{Message as WsMessage, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use discord_native_egui::{
    model::VoiceState,
    protocol::{GatewayEvent, VoiceServerUpdate},
    voice::AudioSessionPhase,
    worker::{Command, Event, Worker},
};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};

const WAIT: Duration = Duration::from_secs(5);
const UPLOAD_LIMIT: u64 = 8 * 1024 * 1024;
const TOKEN: &str = "synthetic-stage4-token";
const UNSUPPORTED_CAPTION: &str = "synthetic selected-file caption";
const FILE_BYTES: &[u8] = b"synthetic-file\x00\xff\r\nbytes";
static TEMP_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

enum Observed {
    Identified,
    Forward(Value),
    Voice(Value),
    Upload { content_type: String, body: Vec<u8> },
    GatewayClosed,
}

#[derive(Clone)]
struct ServerState {
    gateway_url: String,
    requests: Arc<AtomicUsize>,
    uploads: Arc<AtomicUsize>,
    unexpected: Arc<AtomicUsize>,
    observed: mpsc::Sender<Observed>,
    dispatch: Arc<tokio::sync::Mutex<Option<mpsc::Receiver<GatewayEvent>>>>,
}

struct Fixture {
    base: String,
    state: ServerState,
    observed: mpsc::Receiver<Observed>,
    server: JoinHandle<()>,
    dispatch: mpsc::Sender<GatewayEvent>,
}

impl Fixture {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (send, observed) = mpsc::channel(32);
        let (dispatch, dispatch_receive) = mpsc::channel(16);
        let state = ServerState {
            gateway_url: format!("ws://{address}/gateway"),
            requests: Arc::new(AtomicUsize::new(0)),
            uploads: Arc::new(AtomicUsize::new(0)),
            unexpected: Arc::new(AtomicUsize::new(0)),
            observed: send,
            dispatch: Arc::new(tokio::sync::Mutex::new(Some(dispatch_receive))),
        };
        let router = Router::new()
            .route("/api/v10/auth/login", post(login))
            .route("/api/v10/gateway", get(discovery))
            .route("/api/v10/channels/100/messages", post(upload))
            .route("/api/v10/channels/100/messages/201", get(|State(state):State<ServerState>| async move{
                state.requests.fetch_add(1,Ordering::SeqCst);
                Json(json!({"id":"201","channel_id":"100","type":0,"content":"Synthetic source"}))
            }))
            .route("/gateway", get(upgrade))
            .fallback(|State(state): State<ServerState>| async move {
                state.requests.fetch_add(1, Ordering::SeqCst);
                state.unexpected.fetch_add(1, Ordering::SeqCst);
                StatusCode::NOT_FOUND
            })
            .layer(DefaultBodyLimit::max(UPLOAD_LIMIT as usize + 64 * 1024))
            .with_state(state.clone());
        let server = tokio::spawn(async move {
            assert!(
                axum::serve(listener, router).await.is_ok(),
                "mock HTTP server failed"
            );
        });
        Self {
            base: format!("http://{address}/api/v10"),
            state,
            observed,
            server,
            dispatch,
        }
    }

    async fn observation(&mut self) -> Observed {
        timeout(WAIT, self.observed.recv())
            .await
            .expect("mock observation timed out")
            .expect("mock observation channel closed")
    }

    async fn authenticate(&mut self, worker: &mut Worker) {
        assert!(worker.submit(Command::Login {
            base: self.base.clone(),
            login: "fixture@example.invalid".into(),
            password: "synthetic-stage4-password".into(),
        }));
        assert!(matches!(worker_event(worker).await, Event::AuthCleared));
        match worker_event(worker).await {
            Event::Gateway(GatewayEvent::Ready(ready)) => {
                assert_eq!(ready.v, 10);
                assert_eq!(ready.user.id, "1");
                assert!(ready.user.username == "Synthetic");
                assert!(ready.guilds.is_empty());
                assert!(ready.resume_gateway_url == self.state.gateway_url);
            }
            _ => panic!("local login did not yield Gateway READY"),
        }
        assert!(matches!(self.observation().await, Observed::Identified));
        // Login, HTTP discovery, and WS upgrade, all on the same literal loopback.
        assert_eq!(self.state.requests.load(Ordering::SeqCst), 3);
        assert_eq!(*worker.voice_phase.borrow(), AudioSessionPhase::Idle);
    }

    async fn dispatch_and_fence(&self, worker: &mut Worker, updates: Vec<GatewayEvent>) {
        for event in updates {
            self.dispatch.send(event).await.unwrap();
        }
        self.dispatch
            .send(GatewayEvent::VoiceStateUpdate(VoiceState {
                user_id: "999".into(),
                guild_id: Some("20".into()),
                channel_id: Some("200".into()),
                ..Default::default()
            }))
            .await
            .unwrap();
        loop {
            match worker_event(worker).await {
                Event::Gateway(GatewayEvent::VoiceStateUpdate(state)) if state.user_id == "999" => {
                    break;
                }
                Event::Gateway(GatewayEvent::VoiceStateUpdate(_)) => {}
                _ => panic!("local worker leaked voice server data or entered audio"),
            }
        }
        assert_eq!(*worker.voice_phase.borrow(), AudioSessionPhase::Idle);
    }

    async fn logout(&mut self, worker: &mut Worker) {
        assert!(worker.submit(Command::Logout));
        assert!(matches!(worker_event(worker).await, Event::MemoryClosed));
        assert!(matches!(worker_event(worker).await, Event::AuthCleared));
        assert!(matches!(worker_event(worker).await, Event::LoggedOut));
        assert!(matches!(self.observation().await, Observed::GatewayClosed));
        assert_eq!(self.state.unexpected.load(Ordering::SeqCst), 0);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn login(State(state): State<ServerState>, Json(input): Json<Value>) -> Json<Value> {
    state.requests.fetch_add(1, Ordering::SeqCst);
    // Boolean assertions avoid printing credential-shaped fixtures on failure.
    assert!(input["login"] == "fixture@example.invalid");
    assert!(input["password"] == "synthetic-stage4-password");
    Json(json!({"token": TOKEN}))
}

async fn discovery(State(state): State<ServerState>) -> Json<Value> {
    state.requests.fetch_add(1, Ordering::SeqCst);
    Json(json!({"url": state.gateway_url}))
}

async fn upgrade(State(state): State<ServerState>, upgrade: WebSocketUpgrade) -> impl IntoResponse {
    state.requests.fetch_add(1, Ordering::SeqCst);
    upgrade.on_upgrade(move |socket| async move {
        // Also bounds the entire upgraded mock task if a test panics or abandons it.
        let _ = timeout(Duration::from_secs(30), gateway(socket, state)).await;
    })
}

async fn gateway(mut socket: WebSocket, state: ServerState) {
    socket
        .send(WsMessage::Text(
            json!({"op":10,"d":{"heartbeat_interval":1000}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let identify = timeout(WAIT, socket.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let WsMessage::Text(text) = identify else {
        panic!("expected synthetic Identify");
    };
    let frame: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(frame["op"], 2);
    assert!(frame["d"]["token"] == TOKEN);
    state.observed.send(Observed::Identified).await.unwrap();
    socket
        .send(WsMessage::Text(
            json!({
                "op":0,"s":1,"t":"READY","d":{
                    "v":10,"user":{"id":"1","username":"Synthetic"},"guilds":[],
                    "session_id":"synthetic-stage4-session","resume_gateway_url":state.gateway_url
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let mut dispatch = state.dispatch.lock().await.take().unwrap();
    let mut sequence = 1;
    loop {
        let incoming = tokio::select! {
            event = dispatch.recv() => {
                let Some(event) = event else { break; };
                let (name, data) = match event {
                    GatewayEvent::VoiceStateUpdate(state) => ("VOICE_STATE_UPDATE", json!(state)),
                    GatewayEvent::VoiceServerUpdate(server) => ("VOICE_SERVER_UPDATE", json!({
                        "guild_id":server.guild_id,"endpoint":server.endpoint,"token":server.token
                    })),
                    _ => panic!("unexpected typed mock dispatch"),
                };
                sequence += 1;
                if socket.send(WsMessage::Text(json!({"op":0,"s":sequence,"t":name,"d":data}).to_string().into())).await.is_err() { break; }
                continue;
            },
            incoming = timeout(WAIT, socket.recv()) => incoming,
        };
        match incoming {
            Ok(Some(Ok(WsMessage::Text(text)))) => {
                let frame: Value = serde_json::from_str(&text).unwrap();
                match frame["op"].as_u64() {
                    Some(1) => {
                        if socket
                            .send(WsMessage::Text(
                                json!({"op":11,"d":null}).to_string().into(),
                            ))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Some(4) => {
                        if state.observed.send(Observed::Voice(frame)).await.is_err() {
                            break;
                        }
                    }
                    _ => panic!("unexpected opcode from worker"),
                }
            }
            Ok(Some(Ok(WsMessage::Ping(bytes)))) => {
                if socket.send(WsMessage::Pong(bytes)).await.is_err() {
                    break;
                }
            }
            Ok(Some(Ok(WsMessage::Close(_)))) | Ok(None) => break,
            Ok(Some(Ok(_))) => panic!("unexpected binary/Pong Gateway frame"),
            Ok(Some(Err(_))) => break,
            Err(_) => panic!("mock Gateway receive timed out"),
        }
    }
    let _ = state.observed.send(Observed::GatewayClosed).await;
}

async fn upload(State(state): State<ServerState>, headers: HeaderMap, body: Bytes) -> Json<Value> {
    state.requests.fetch_add(1, Ordering::SeqCst);
    state.uploads.fetch_add(1, Ordering::SeqCst);
    assert!(
        headers
            .get("authorization")
            .is_some_and(|value| value.as_bytes() == TOKEN.as_bytes())
    );
    let content_type = headers
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    if content_type=="application/json"{
        let payload:Value=serde_json::from_slice(&body).unwrap();
        state.observed.send(Observed::Forward(payload)).await.unwrap();
        return Json(json!({"id":"202","channel_id":"100","author":{"id":"1","username":"Synthetic"},"content":"",
            "message_reference":{"type":1,"channel_id":"100","message_id":"201"},
            "message_snapshots":[{"message":{"type":0,"content":"Synthetic source","timestamp":"2026-10-18T00:00:00Z"}}]}));
    }
    state
        .observed
        .send(Observed::Upload {
            content_type,
            body: body.to_vec(),
        })
        .await
        .unwrap();
    let mut receipt=json!({
        "id":"200","channel_id":"100","author":{"id":"1","username":"Synthetic"},
        "content":if body.windows(UNSUPPORTED_CAPTION.len()).any(|s|s==UNSUPPORTED_CAPTION.as_bytes()){UNSUPPORTED_CAPTION}else{""},"attachments":[{"id":"300","filename":"selected.bin","size":FILE_BYTES.len()}]
    });
    if body.windows(b"\"message_reference\"".len()).any(|part|part==b"\"message_reference\""){
        receipt["type"]=json!(19);
        receipt["message_reference"]=json!({"type":0,"channel_id":"100","message_id":"201"});
    }
    Json(receipt)
}

async fn worker_event(worker: &mut Worker) -> Event {
    loop {
        let event = timeout(WAIT, worker.events.recv())
            .await
            .expect("worker event timed out")
            .expect("worker event stream closed");
        if !matches!(event, Event::SessionProgress(_)) {
            return event;
        }
    }
}

async fn failure(worker: &mut Worker) {
    // Error wording is intentionally not part of this integration contract.
    assert!(
        matches!(worker_event(worker).await, Event::Failure(_)),
        "expected worker failure"
    );
}

struct SelectedFiles {
    directory: PathBuf,
}

impl SelectedFiles {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../work/native-egui");
        fs::create_dir_all(&root).unwrap();
        let serial = TEMP_SEQUENCE.fetch_add(1, Ordering::SeqCst);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = root.join(format!(
            "worker-stage4-{}-{stamp}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        Self { directory }
    }

    fn selected(&self) -> PathBuf {
        let path = self.directory.join("selected.bin");
        fs::write(&path, FILE_BYTES).unwrap();
        path
    }

    fn oversized(&self) -> PathBuf {
        let path = self.directory.join("oversized.bin");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        // A sparse regular file tests metadata rejection without allocating 8 MiB.
        file.set_len(UPLOAD_LIMIT + 1).unwrap();
        assert!(file.metadata().unwrap().is_file());
        path
    }
}

impl Drop for SelectedFiles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn position(bytes: &[u8], needle: &[u8]) -> usize {
    bytes
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("multipart delimiter missing")
}

fn check_multipart(content_type: &str, body: &[u8]) {
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .expect("expected multipart form data")
        .trim_matches('"');
    assert!(!boundary.is_empty());
    let marker = format!("--{boundary}\r\n");
    let next_marker = format!("\r\n--{boundary}");
    let mut rest = body
        .strip_prefix(marker.as_bytes())
        .expect("multipart opening missing");
    let mut payloads = 0;
    let mut files = 0;
    loop {
        let header_end = position(rest, b"\r\n\r\n");
        let headers = std::str::from_utf8(&rest[..header_end]).unwrap();
        rest = &rest[header_end + 4..];
        let end = position(rest, next_marker.as_bytes());
        let part = &rest[..end];
        if headers.contains("name=\"payload_json\"") {
            payloads += 1;
            let payload: Value = serde_json::from_slice(part).unwrap();
            assert!(
                payload.get("content").is_none(),
                "upload unexpectedly included content"
            );
            assert_eq!(
                payload["attachments"],
                json!([{"id":0,"filename":"selected.bin"}])
            );
            assert_eq!(payload["allowed_mentions"]["parse"], json!([]));
        } else {
            files += 1;
            assert!(headers.contains("name=\"files[0]\"; filename=\"selected.bin\""));
            assert!(
                headers
                    .to_ascii_lowercase()
                    .contains("content-type: application/octet-stream")
            );
            assert!(part == FILE_BYTES, "selected file bytes changed");
        }
        rest = &rest[end + next_marker.len()..];
        if rest == b"--\r\n" {
            break;
        }
        rest = rest
            .strip_prefix(b"\r\n")
            .expect("multipart separator missing");
    }
    assert_eq!((payloads, files), (1, 1));
}

async fn successful_upload(fixture: &mut Fixture, worker: &mut Worker, path: PathBuf) {
    assert!(worker.submit(Command::Upload {
        channel: "100".into(),
        path,
        content: String::new()
    }));
    match worker_event(worker).await {
        Event::Message(message) => {
            assert_eq!(message.id, "200");
            assert_eq!(message.channel_id, "100");
            assert!(
                message.content.is_empty(),
                "returned attachment message content changed"
            );
            assert_eq!(message.attachments.len(), 1);
            assert_eq!(message.attachments[0].filename, "selected.bin");
            assert_eq!(message.attachments[0].size, FILE_BYTES.len() as u64);
        }
        _ => panic!("upload did not emit the REST Message"),
    }
    match fixture.observation().await {
        Observed::Upload { content_type, body } => check_multipart(&content_type, &body),
        _ => panic!("expected selected-file HTTP observation"),
    }
}

async fn voice_join(fixture: &mut Fixture, worker: &mut Worker, capture: bool, output: bool) {
    assert!(worker.submit(Command::VoiceJoin {
        guild: "10".into(),
        channel: "101".into(),
        capture,
        output,
    }));
    match fixture.observation().await {
        Observed::Voice(frame) => {
            assert_eq!(
                frame,
                json!({"op":4,"d":{
                    "guild_id":"10","channel_id":"101","self_mute":!capture,"self_deaf":!output
                }})
            );
        }
        _ => panic!("expected opcode 4 observation"),
    }
    assert_eq!(*worker.voice_phase.borrow(), AudioSessionPhase::Idle);
    assert!(
        matches!(
            worker.events.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "voice join emitted an unexpected worker/audio event"
    );
}

#[tokio::test]
async fn local_ready_voice_join_maps_all_flags_and_rejects_invalid_ids() {
    let mut fixture = Fixture::start().await;
    let mut worker = Worker::new(|| {});
    fixture.authenticate(&mut worker).await;
    for (capture, output) in [(false, false), (false, true), (true, false), (true, true)] {
        voice_join(&mut fixture, &mut worker, capture, output).await;
    }
    for (guild, channel) in [
        ("invalid/guild", "101"),
        ("10", "invalid/channel"),
        ("", "101"),
        ("10", "123456789012345678901"),
    ] {
        assert!(worker.submit(Command::VoiceJoin {
            guild: guild.into(),
            channel: channel.into(),
            capture: true,
            output: true,
        }));
        failure(&mut worker).await;
    }
    // A valid frame fences the ordered WS stream: no rejected command may be
    // queued before it, and the session remains usable after validation errors.
    voice_join(&mut fixture, &mut worker, false, true).await;
    assert_eq!(fixture.state.requests.load(Ordering::SeqCst), 3);
    fixture.logout(&mut worker).await;
}

#[tokio::test]
async fn selected_upload_emits_message_and_oversized_regular_file_never_calls_http() {
    let files = SelectedFiles::new();
    let selected = files.selected();
    let oversized = files.oversized();
    let mut fixture = Fixture::start().await;
    let mut worker = Worker::new(|| {});
    fixture.authenticate(&mut worker).await;
    successful_upload(&mut fixture, &mut worker, selected.clone()).await;
    let before = fixture.state.requests.load(Ordering::SeqCst);
    assert!(worker.submit(Command::Upload {
        channel: "100".into(),
        path: oversized,
        content: String::new(),
    }));
    failure(&mut worker).await;
    assert_eq!(fixture.state.requests.load(Ordering::SeqCst), before);
    assert_eq!(fixture.state.uploads.load(Ordering::SeqCst), 1);
    successful_upload(&mut fixture, &mut worker, selected).await;
    assert_eq!(fixture.state.requests.load(Ordering::SeqCst), before + 1);
    assert_eq!(fixture.state.uploads.load(Ordering::SeqCst), 2);
    fixture.logout(&mut worker).await;
}

#[tokio::test]
async fn upload_caption_is_rejected_before_reading_selected_path_or_calling_http() {
    let files = SelectedFiles::new();
    let nonexistent = files.directory.join("not-created.bin");
    assert!(!nonexistent.exists());
    let mut fixture = Fixture::start().await;
    let mut worker = Worker::new(|| {});
    fixture.authenticate(&mut worker).await;
    let before = fixture.state.requests.load(Ordering::SeqCst);
    assert!(worker.submit(Command::Upload {
        channel: "100".into(),
        path: nonexistent,
        content: UNSUPPORTED_CAPTION.into(),
    }));
    match worker_event(&mut worker).await {
        // The public API supplies only text errors. Check this one discriminator
        // to distinguish early caption rejection from a missing-file read error.
        Event::Failure(message) => assert!(
            message == "Texto junto ao anexo ainda não é suportado; envie o texto separadamente.",
            "expected unsupported-caption failure before file validation"
        ),
        _ => panic!("nonempty upload content did not fail"),
    }
    assert_eq!(fixture.state.requests.load(Ordering::SeqCst), before);
    assert_eq!(fixture.state.uploads.load(Ordering::SeqCst), 0);
    successful_upload(&mut fixture, &mut worker, files.selected()).await;
    assert_eq!(fixture.state.requests.load(Ordering::SeqCst), before + 1);
    assert_eq!(fixture.state.uploads.load(Ordering::SeqCst), 1);
    fixture.logout(&mut worker).await;
}

#[tokio::test]
async fn selected_upload_without_session_fails_without_http() {
    let files = SelectedFiles::new();
    let fixture = Fixture::start().await;
    let mut worker = Worker::new(|| {});
    assert!(worker.submit(Command::Upload {
        channel: "100".into(),
        path: files.selected(),
        content: String::new(),
    }));
    failure(&mut worker).await;
    assert!(worker.submit(Command::Logout));
    assert!(matches!(
        worker_event(&mut worker).await,
        Event::MemoryClosed
    ));
    assert!(matches!(
        worker_event(&mut worker).await,
        Event::AuthCleared
    ));
    assert!(matches!(worker_event(&mut worker).await, Event::LoggedOut));
    assert_eq!(fixture.state.requests.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.state.unexpected.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn auth_cancel_then_logout_preserves_event_order_and_clears_memory_session() {
    let files = SelectedFiles::new();
    let mut fixture = Fixture::start().await;
    let mut worker = Worker::new(|| {});
    fixture.authenticate(&mut worker).await;
    assert!(worker.submit(Command::AuthCancel));
    assert!(worker.submit(Command::Logout));
    assert!(matches!(
        worker_event(&mut worker).await,
        Event::AuthCleared
    ));
    // Logout reports memory shutdown, then its own AuthCleared, then completion.
    assert!(matches!(
        worker_event(&mut worker).await,
        Event::MemoryClosed
    ));
    assert!(matches!(
        worker_event(&mut worker).await,
        Event::AuthCleared
    ));
    assert!(matches!(worker_event(&mut worker).await, Event::LoggedOut));
    assert!(matches!(
        fixture.observation().await,
        Observed::GatewayClosed
    ));
    let before = fixture.state.requests.load(Ordering::SeqCst);
    assert!(worker.submit(Command::Upload {
        channel: "100".into(),
        path: files.selected(),
        content: String::new(),
    }));
    failure(&mut worker).await;
    assert!(worker.submit(Command::VoiceJoin {
        guild: "10".into(),
        channel: "101".into(),
        capture: true,
        output: true,
    }));
    failure(&mut worker).await;
    assert!(worker.submit(Command::Fetch("100".into())));
    failure(&mut worker).await;
    assert_eq!(fixture.state.requests.load(Ordering::SeqCst), before);
    assert_eq!(fixture.state.unexpected.load(Ordering::SeqCst), 0);
    assert_eq!(*worker.voice_phase.borrow(), AudioSessionPhase::Stopped);
    // A second shutdown must retain its own completion event too.
    assert!(worker.submit(Command::Logout));
    assert!(matches!(
        worker_event(&mut worker).await,
        Event::MemoryClosed
    ));
    assert!(matches!(
        worker_event(&mut worker).await,
        Event::AuthCleared
    ));
    assert!(matches!(worker_event(&mut worker).await, Event::LoggedOut));
}

#[tokio::test]
async fn local_typed_voice_dispatches_in_both_orders_never_grant_manual_audio_or_expose_server_tokens()
 {
    for server_first in [true, false] {
        let mut fixture = Fixture::start().await;
        let mut worker = Worker::new(|| {});
        fixture.authenticate(&mut worker).await;
        let voice_state = || {
            GatewayEvent::VoiceStateUpdate(VoiceState {
                user_id: "1".into(),
                guild_id: Some("10".into()),
                channel_id: Some("101".into()),
                session_id: "synthetic-stage5-voice-session".into(),
                ..Default::default()
            })
        };
        let voice_server = || {
            GatewayEvent::VoiceServerUpdate(VoiceServerUpdate {
                guild_id: "10".into(),
                endpoint: Some("fixture.discord.media".into()),
                token: "synthetic-stage5-voice-token".into(),
            })
        };
        // An unsolicited server dispatch cannot escape through the public UI API.
        fixture
            .dispatch_and_fence(&mut worker, vec![voice_server()])
            .await;
        voice_join(&mut fixture, &mut worker, false, false).await;
        let first = if server_first {
            voice_server()
        } else {
            voice_state()
        };
        fixture.dispatch_and_fence(&mut worker, vec![first]).await;
        let second = if server_first {
            voice_state()
        } else {
            voice_server()
        };
        fixture.dispatch_and_fence(&mut worker, vec![second]).await;
        fixture.logout(&mut worker).await;
    }
}

#[tokio::test]
async fn caption_upload_is_bound_to_worker_scope_and_carries_one_file_with_one_post() {
    let mut fixture=Fixture::start().await;
    let files=SelectedFiles::new();let mut worker=Worker::new(||{});
    fixture.authenticate(&mut worker).await;
    assert!(worker.submit(Command::HistoryGetScope));
    let epoch=match worker_event(&mut worker).await {
        Event::HistoryScope{account:Some(account),epoch}=>{assert_eq!(account,"1");assert_ne!(epoch,0);epoch},
        _=>panic!("scope missing"),
    };
    assert!(worker.submit(Command::UploadCaption{account:"1".into(),epoch,request:7,channel:"100".into(),path:files.selected(),content:UNSUPPORTED_CAPTION.into()}));
    match worker_event(&mut worker).await {
        Event::UploadCaption{account,epoch:received,request,channel,result:Ok(message)}=>{
            assert_eq!((account.as_str(),received,request,channel.as_str()),("1",epoch,7,"100"));
            assert_eq!(message.content,UNSUPPORTED_CAPTION);assert_eq!(message.attachments.len(),1);
        }
        _=>panic!("captioned upload not confirmed"),
    }
    match fixture.observation().await {
        Observed::Upload{body,..}=>{assert!(body.windows(UNSUPPORTED_CAPTION.len()).any(|s|s==UNSUPPORTED_CAPTION.as_bytes()));assert!(body.windows(FILE_BYTES.len()).any(|s|s==FILE_BYTES));},
        _=>panic!("upload missing"),
    }
    assert_eq!(fixture.state.uploads.load(Ordering::SeqCst),1);
    for (account,old_epoch) in [("2",epoch),("1",epoch+1)] {
        assert!(worker.submit(Command::UploadCaption{account:account.into(),epoch:old_epoch,request:8,channel:"100".into(),path:files.directory.join("absent-file"),content:"test".into()}));
        assert!(matches!(worker_event(&mut worker).await,Event::UploadCaption{result:Err(_),..}));
    }
    assert_eq!(fixture.state.uploads.load(Ordering::SeqCst),1);
    fixture.logout(&mut worker).await;
}

#[tokio::test]
async fn reply_attachment_worker_uses_one_multipart_and_rejects_stale_scope_before_reading(){
    use discord_native_egui::message_actions::ReplyAttachmentTarget;
    let mut fixture=Fixture::start().await;
    let files=SelectedFiles::new();let mut worker=Worker::new(||{});
    fixture.authenticate(&mut worker).await;
    assert!(worker.submit(Command::HistoryGetScope));
    let epoch=match worker_event(&mut worker).await{
        Event::HistoryScope{account:Some(account),epoch}=>{assert_eq!(account,"1");epoch},
        _=>panic!("scope missing"),
    };
    assert!(worker.submit(Command::UploadReplyCaption{account:"1".into(),epoch,request:91,channel:"100".into(),
        path:files.selected(),content:UNSUPPORTED_CAPTION.into(),target:ReplyAttachmentTarget{channel:"100".into(),message:"201".into()}}));
    match worker_event(&mut worker).await{
        Event::UploadCaption{account,epoch:received,request:91,channel,result:Ok(message)}=>{
            assert_eq!((account.as_str(),received,channel.as_str()),("1",epoch,"100"));
            assert_eq!(message.content,UNSUPPORTED_CAPTION);
            let reference=message.interaction.message_reference.unwrap();
            assert_eq!(reference.kind,0);assert_eq!(reference.message_id.as_deref(),Some("201"));
        },
        _=>panic!("reply upload not confirmed"),
    }
    match fixture.observation().await{
        Observed::Upload{content_type,body}=>{
            let boundary=content_type.strip_prefix("multipart/form-data; boundary=").unwrap();
            let marker=b"name=\"payload_json\"";
            let start=body.windows(marker.len()).position(|part|part==marker).unwrap();
            let value=start+body[start..].windows(4).position(|part|part==b"\r\n\r\n").unwrap()+4;
            let end_marker=format!("\r\n--{boundary}");
            let end=value+body[value..].windows(end_marker.len()).position(|part|part==end_marker.as_bytes()).unwrap();
            let payload:Value=serde_json::from_slice(&body[value..end]).unwrap();
            assert_eq!(payload["message_reference"],json!({"type":0,"channel_id":"100","message_id":"201","fail_if_not_exists":true}));
            assert_eq!(payload["allowed_mentions"],json!({"parse":[],"replied_user":false}));
            assert_eq!(payload["content"],UNSUPPORTED_CAPTION);
            assert!(body.windows(FILE_BYTES.len()).any(|part|part==FILE_BYTES));
        },
        _=>panic!("multipart missing"),
    }
    for (account,received,request,target_channel,target_message) in [
        ("2",epoch,92,"100","201"),("1",epoch+1,93,"100","201"),
        ("1",epoch,94,"101","201"),("1",epoch,95,"100","0"),
    ]{
        assert!(worker.submit(Command::UploadReplyCaption{account:account.into(),epoch:received,request,channel:"100".into(),
            path:files.directory.join("absent-file"),content:"caption".into(),
            target:ReplyAttachmentTarget{channel:target_channel.into(),message:target_message.into()}}));
        assert!(matches!(worker_event(&mut worker).await,Event::UploadCaption{account:returned,epoch:received_epoch,request:received_request,channel,result:Err(_)}
            if returned==account&&received_epoch==received&&received_request==request&&channel=="100"));
    }
    assert_eq!(fixture.state.uploads.load(Ordering::SeqCst),1);
    fixture.logout(&mut worker).await;
}

#[tokio::test]
async fn forward_worker_correlates_one_post_and_rejects_stale_scope_before_http(){
    use discord_native_egui::{message_actions::ForwardTarget,worker::RestTicket};
    let mut fixture=Fixture::start().await;let mut worker=Worker::new(||{});
    fixture.authenticate(&mut worker).await;
    assert!(worker.submit(Command::HistoryGetScope));
    let epoch=match worker_event(&mut worker).await{Event::HistoryScope{account:Some(account),epoch}=>{assert_eq!(account,"1");epoch},_=>panic!("scope missing")};
    let ticket=RestTicket{account:"1".into(),epoch,request:111,channel:"100".into()};
    let target=||ForwardTarget{channel:"100".into(),message:"201".into()};
    assert!(worker.submit(Command::ForwardTracked{ticket:ticket.clone(),target:target(),revision:1}));
    match worker_event(&mut worker).await{
        Event::ForwardTracked{ticket:returned,result:Ok(receipt)}=>{
            assert_eq!(returned,ticket);assert_eq!(receipt.message.id,"202");
            assert_eq!(receipt.snapshot.content,"Synthetic source");
            assert_eq!(receipt.message.interaction.message_snapshots.len(),1);
        },_=>panic!("forward receipt missing"),
    }
    match fixture.observation().await{Observed::Forward(payload)=>{
        assert_eq!(payload,json!({"message_reference":{"type":1,"channel_id":"100","message_id":"201"},"allowed_mentions":{"parse":[]}}));
    },_=>panic!("forward POST missing")}
    let requests=fixture.state.requests.load(Ordering::SeqCst);
    for bad in [RestTicket{account:"2".into(),..ticket.clone()},RestTicket{epoch:epoch+1,..ticket.clone()},RestTicket{request:0,..ticket.clone()}]{
        assert!(worker.submit(Command::ForwardTracked{ticket:bad.clone(),target:target(),revision:1}));
        assert!(matches!(worker_event(&mut worker).await,Event::ForwardTracked{ticket:returned,result:Err(_)} if returned==bad));
    }
    assert!(worker.submit(Command::ForwardTracked{ticket:ticket.clone(),target:ForwardTarget{channel:"../100".into(),message:"201".into()},revision:1}));
    assert!(matches!(worker_event(&mut worker).await,Event::ForwardTracked{ticket:returned,result:Err(_)} if returned==ticket));
    assert_eq!(fixture.state.requests.load(Ordering::SeqCst),requests);
    assert_eq!(fixture.state.uploads.load(Ordering::SeqCst),1);
    fixture.logout(&mut worker).await;
}
