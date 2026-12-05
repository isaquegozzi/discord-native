//! These tests bind actual TCP sockets. All tokens/passwords are synthetic.
//! The fixture login endpoint is not a supported public Discord login API.
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{
        Path, State, WebSocketUpgrade,
        ws::{Message as WsMessage, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use discord_native_egui::{
    gateway::{GatewayClient, GatewayError},
    protocol::{GatewayEvent, MAX_BODY_BYTES, MAX_GATEWAY_BYTES},
    rest::{AuthSession, RestClient, RestError},
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle, time::timeout};

const TOKEN: &str = "synthetic-local-token";

#[derive(Clone, Copy)]
enum Mode {
    Happy,
    Reconnect,
    MissAck,
    BadPayload,
    Oversized,
    ComplexReady,
    DelayedHello,
    DiscoveryExternal,
    DiscoveryTooLong,
    DiscoveryHostname,
    DiscoveryWrongType,
}

#[derive(Debug)]
enum Observed {
    Login,
    List,
    Send,
    Gateway,
    Upload,
    GuildChannels,
    DmChannels,
    Identify,
    Resume(u64),
    Heartbeat(Option<u64>),
    VoiceState {
        guild_id: String,
        channel_id: Option<String>,
        self_mute: bool,
        self_deaf: bool,
    },
}

#[derive(Clone)]
struct FixtureState {
    mode: Mode,
    gateway_url: String,
    connections: Arc<AtomicUsize>,
    observed: mpsc::Sender<Observed>,
}

struct Fixture {
    base: String,
    gateway_url: String,
    observed: mpsc::Receiver<Observed>,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fixture {
    async fn start(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let gateway_url = format!("ws://{address}/gateway");
        let (tx, observed) = mpsc::channel(64);
        let state = FixtureState {
            mode,
            gateway_url: gateway_url.clone(),
            connections: Arc::new(AtomicUsize::new(0)),
            observed: tx,
        };
        let router = Router::new()
            .route("/api/v10/auth/login", post(login))
            .route("/api/v10/gateway", get(discover_gateway))
            .route("/api/v10/guilds/{id}/channels", get(guild_channels))
            .route("/api/v10/users/@me/channels", get(dm_channels))
            .route(
                "/api/v10/channels/{id}/messages",
                get(list).post(send_message),
            )
            .route("/gateway", get(gateway))
            .with_state(state)
            .layer(axum::extract::DefaultBodyLimit::max(9 * 1024 * 1024));
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            base: format!("http://{address}/api/v10"),
            gateway_url,
            observed,
            task,
        }
    }

    async fn observation(&mut self) -> Observed {
        timeout(Duration::from_secs(5), self.observed.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

fn message(content: &str) -> Value {
    json!({"id":"20", "channel_id":"10", "author":{"id":"1","username":"local"},
        "content":content, "timestamp":"2026-10-13T00:00:00Z",
        "attachments":[{"id":"30","filename":"fixture.txt","size":12,
            "url":"https://never-fetched.invalid/fixture.txt"}]})
}

async fn login(State(state): State<FixtureState>, Json(body): Json<Value>) -> Response {
    if body.get("login").and_then(Value::as_str) != Some("fixture")
        || body.get("password").and_then(Value::as_str) != Some("local-password")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.observed.send(Observed::Login).await.unwrap();
    Json(json!({"token":TOKEN,"user":{"id":"1","username":"local"}})).into_response()
}

async fn discover_gateway(State(state): State<FixtureState>, headers: HeaderMap) -> Response {
    // Discovery is public metadata, even when the client already has a session.
    assert!(headers.get("authorization").is_none());
    let reply = match state.mode {
        Mode::DiscoveryExternal => json!({"url":"wss://gateway.discord.gg"}),
        Mode::DiscoveryTooLong => json!({"url":format!("ws://127.0.0.1/{}", "x".repeat(256))}),
        Mode::DiscoveryHostname => json!({"url":"ws://localhost:8080/gateway"}),
        Mode::DiscoveryWrongType => json!({"url":123}),
        _ => json!({"url":state.gateway_url}),
    };
    state.observed.send(Observed::Gateway).await.unwrap();
    Json(reply).into_response()
}

fn authenticated(headers: &HeaderMap) -> bool {
    headers.get("authorization").and_then(|h| h.to_str().ok()) == Some(TOKEN)
}

async fn list(
    State(state): State<FixtureState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !authenticated(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match id.as_str() {
        "99" => {
            // No Content-Length: exercises the cumulative chunk limit.
            let chunks = futures_util::stream::iter(vec![
                Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b'x'; MAX_BODY_BYTES / 2])),
                Ok(axum::body::Bytes::from(vec![b'x'; MAX_BODY_BYTES / 2 + 1])),
            ]);
            return Response::new(Body::from_stream(chunks));
        }
        "98" => return (StatusCode::OK, "invalid-json-synthetic-secret").into_response(),
        "97" => return (StatusCode::UNAUTHORIZED, "synthetic-secret-error-body").into_response(),
        "95" => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"captcha_key":["challenge-required"],
            "captcha_sitekey":"fixture-hcaptcha-secret"})),
            )
                .into_response();
        }
        "94" => return (StatusCode::UNAUTHORIZED, Json(json!({"mfa":true}))).into_response(),
        "96" => {
            return (
                StatusCode::FOUND,
                [("location", "https://discord.com/api/v10")],
                "",
            )
                .into_response();
        }
        _ => {}
    }
    state.observed.send(Observed::List).await.unwrap();
    Json(json!([message("initial")])).into_response()
}

async fn send_message(
    State(state): State<FixtureState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !authenticated(&headers) || id != "10" {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if headers
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.starts_with("multipart/form-data; boundary="))
    {
        let wire = std::str::from_utf8(&bytes).unwrap();
        assert!(wire.contains("name=\"payload_json\""));
        assert!(wire.contains("name=\"files[0]\"; filename=\"selected.txt\""));
        assert!(wire.contains("application/octet-stream"));
        assert!(wire.contains("fixture-upload-bytes"));
        assert!(wire.contains("\"attachments\":[{\"filename\":\"selected.txt\",\"id\":0}]"));
        assert!(wire.contains("\"allowed_mentions\":{\"parse\":[]}"));
        let caption = if wire.contains("\"content\":\"test-caption-2026\"") {
            "test-caption-2026"
        } else {
            ""
        };
        state.observed.send(Observed::Upload).await.unwrap();
        let mut response=message(caption);
        response["attachments"]=json!([{"id":"30","filename":"selected.txt","size":b"fixture-upload-bytes".len()}]);
        return Json(response).into_response();
    }
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    if body["allowed_mentions"]["parse"] != json!([]) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(content) = body["content"].as_str() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    state.observed.send(Observed::Send).await.unwrap();
    Json(message(content)).into_response()
}

async fn guild_channels(
    State(state): State<FixtureState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !authenticated(&headers) || id != "2" {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.observed.send(Observed::GuildChannels).await.unwrap();
    Json(json!([{"id":"10","type":0,"name":"general"}])).into_response()
}

async fn dm_channels(State(state): State<FixtureState>, headers: HeaderMap) -> Response {
    if !authenticated(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.observed.send(Observed::DmChannels).await.unwrap();
    Json(json!([{"id":"11","type":1,"name":null,"recipients":[{"id":"3","username":"peer","avatar":"hash"}]}])).into_response()
}

async fn gateway(State(state): State<FixtureState>, upgrade: WebSocketUpgrade) -> Response {
    upgrade
        .on_upgrade(move |socket| serve_gateway(socket, state))
        .into_response()
}

async fn ws_json(socket: &mut WebSocket, value: Value) -> bool {
    socket
        .send(WsMessage::Text(value.to_string().into()))
        .await
        .is_ok()
}

async fn serve_gateway(mut socket: WebSocket, state: FixtureState) {
    let connection = state.connections.fetch_add(1, Ordering::SeqCst);
    if matches!(state.mode, Mode::DelayedHello) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if !ws_json(&mut socket, json!({"op":10,"d":{"heartbeat_interval":80}})).await {
        return;
    }
    let mut identified = false;
    let mut heartbeat_seen = false;
    while let Some(Ok(frame)) = socket.recv().await {
        let WsMessage::Text(text) = frame else {
            continue;
        };
        let payload: Value = serde_json::from_str(text.as_str()).unwrap();
        match payload["op"].as_u64() {
            Some(2) => {
                assert!(!identified);
                assert!(payload["d"]["token"].as_str() == Some(TOKEN));
                assert!(
                    payload["d"]["properties"]["browser"].as_str() == Some("discord_native_egui")
                );
                assert!(payload["d"]["compress"] == false);
                let expected_intents = if matches!(state.mode, Mode::Happy) {
                    0
                } else {
                    513
                };
                assert!(payload["d"]["intents"] == expected_intents);
                identified = true;
                state.observed.send(Observed::Identify).await.unwrap();
                if matches!(state.mode, Mode::BadPayload) {
                    let _ = socket
                        .send(WsMessage::Text("invalid-json-synthetic-secret".into()))
                        .await;
                    return;
                }
                if matches!(state.mode, Mode::Oversized) {
                    let _ = socket
                        .send(WsMessage::Text("x".repeat(MAX_GATEWAY_BYTES + 1).into()))
                        .await;
                    return;
                }
                if matches!(state.mode, Mode::ComplexReady) {
                    let guilds: Vec<Value> = (0..60).map(|i| json!({"id":(100+i).to_string(),"name":format!("guild-{i}"),
                        "channels":(0..4).map(|j|json!({"id":(1000+i*4+j).to_string(),"type":0,"name":"channel"})).collect::<Vec<_>>(),
                        "unknown":{"deep":[{"not_retained":"fixture-secret"}]}})).collect();
                    if !ws_json(&mut socket, json!({"op":0,"s":1,"t":"READY","d":{
                        "v":10,"user":{"id":"1","username":"local","avatar":"avatar-hash"},"guilds":guilds,
                        "private_channels":[{"id":"11","type":1,"name":null,"recipients":[{"id":"3","username":"peer"}]}],
                        "session_id":"local-session","resume_gateway_url":state.gateway_url}})).await { return; }
                } else if !ws_json(&mut socket, json!({"op":0,"s":1,"t":"READY","d":{
                    "v":10,"user":{"id":"1","username":"local"},"guilds":[{"id":"2","unavailable":true}],
                    "session_id":"local-session","resume_gateway_url":state.gateway_url}})).await { return; }
                if !ws_json(
                    &mut socket,
                    json!({"op":0,"s":2,"t":"MESSAGE_CREATE","d":message("gateway message")}),
                )
                .await
                {
                    return;
                }
            }
            Some(6) => {
                assert!(!identified);
                assert!(connection > 0);
                assert!(payload["d"]["token"].as_str() == Some(TOKEN));
                assert!(payload["d"]["session_id"].as_str() == Some("local-session"));
                let seq = payload["d"]["seq"].as_u64().unwrap();
                assert_eq!(seq, 2);
                identified = true;
                state.observed.send(Observed::Resume(seq)).await.unwrap();
                if !ws_json(&mut socket, json!({"op":0,"s":3,"t":"RESUMED","d":{}})).await {
                    return;
                }
                if !ws_json(
                    &mut socket,
                    json!({"op":0,"s":4,"t":"MESSAGE_UPDATE","d":{
                    "id":"20","channel_id":"10","content":"updated"}}),
                )
                .await
                {
                    return;
                }
            }
            Some(1) => {
                assert!(identified);
                let sequence = payload["d"].as_u64();
                state
                    .observed
                    .send(Observed::Heartbeat(sequence))
                    .await
                    .unwrap();
                if matches!(state.mode, Mode::MissAck) && connection == 0 {
                    // Stay connected without ACK. Client must detect the zombie.
                    assert!(!heartbeat_seen);
                    heartbeat_seen = true;
                    continue;
                }
                if !ws_json(&mut socket, json!({"op":11,"d":null})).await {
                    return;
                }
                if matches!(state.mode, Mode::Reconnect) && connection == 0 {
                    let _ = ws_json(&mut socket, json!({"op":7,"d":null})).await;
                    return;
                }
            }
            Some(4) => {
                assert!(identified);
                let data = payload["d"].as_object().unwrap();
                assert_eq!(data.len(), 4);
                assert!(data.contains_key("channel_id")); // null is explicit on leave
                let channel_id = match &data["channel_id"] {
                    Value::Null => None,
                    Value::String(id) => Some(id.clone()),
                    _ => panic!("invalid channel_id wire type"),
                };
                state
                    .observed
                    .send(Observed::VoiceState {
                        guild_id: data["guild_id"].as_str().unwrap().to_owned(),
                        channel_id,
                        self_mute: data["self_mute"].as_bool().unwrap(),
                        self_deaf: data["self_deaf"].as_bool().unwrap(),
                    })
                    .await
                    .unwrap();
            }
            _ => panic!("unexpected local client opcode"),
        }
    }
}

async fn event(handle: &mut discord_native_egui::gateway::GatewayHandle) -> GatewayEvent {
    timeout(Duration::from_secs(5), handle.events.recv())
        .await
        .unwrap()
        .expect("gateway stopped early")
}

#[tokio::test]
async fn real_http_auth_messages_then_websocket_identify_dispatch_and_ack() {
    let mut fixture = Fixture::start(Mode::Happy).await;
    let mut rest = RestClient::new(&fixture.base).unwrap();
    let session = rest.login("fixture", "local-password").await.unwrap();
    assert!(!format!("{session:?}").contains(TOKEN));
    assert!(matches!(fixture.observation().await, Observed::Login));
    rest.set_session(session.clone());
    let gateway_url = rest.fetch_gateway().await.unwrap();
    assert_eq!(gateway_url, fixture.gateway_url);
    assert!(matches!(fixture.observation().await, Observed::Gateway));
    let messages = rest.fetch_messages("10").await.unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].attachments[0].filename, "fixture.txt");
    assert_eq!(messages[0].attachments[0].size, 12);
    assert!(matches!(fixture.observation().await, Observed::List));
    let sent = rest
        .send_message("10", "sent over actual HTTP")
        .await
        .unwrap();
    assert_eq!(sent.content, "sent over actual HTTP");
    assert!(matches!(fixture.observation().await, Observed::Send));
    let mut gateway = GatewayClient::connect_from_url(&gateway_url, session, 0)
        .await
        .unwrap();
    assert!(matches!(fixture.observation().await, Observed::Identify));
    match event(&mut gateway).await {
        GatewayEvent::Ready(ready) => {
            assert_eq!(ready.v, 10);
            assert!(ready.guilds[0].unavailable);
        }
        _ => panic!("expected Ready"),
    }
    match event(&mut gateway).await {
        GatewayEvent::MessageNotice(notice) => {
            assert_eq!(notice.id, "20");
        }
        _ => panic!("expected reading metadata before MessageCreate"),
    }
    match event(&mut gateway).await {
        GatewayEvent::MessageCreate(message) => assert_eq!(message.content, "gateway message"),
        _ => panic!("expected MessageCreate"),
    }
    assert!(matches!(
        event(&mut gateway).await,
        GatewayEvent::HeartbeatAck
    ));
    // Hello deliberately jitters the first heartbeat. It may be sent before
    // MESSAGE_CREATE is consumed, so an initial null/READY sequence is valid.
    // Require eventual progress to sequence 2 instead of assuming scheduling.
    loop {
        match fixture.observation().await {
            Observed::Heartbeat(Some(2)) => break,
            Observed::Heartbeat(None | Some(1)) => {}
            _ => panic!("expected heartbeat with a committed sequence"),
        }
    }
    gateway.shutdown().await.unwrap();
}

async fn verify_resume(mode: Mode) {
    let mut fixture = Fixture::start(mode).await;
    let mut gateway = GatewayClient::connect_from_url(
        &fixture.gateway_url,
        AuthSession::new(TOKEN).unwrap(),
        513,
    )
    .await
    .unwrap();
    let mut resumed = false;
    let mut updated = false;
    for _ in 0..12 {
        match event(&mut gateway).await {
            GatewayEvent::Resumed => resumed = true,
            GatewayEvent::MessageUpdate(patch) => {
                assert!(resumed);
                assert_eq!(patch.content.as_deref(), Some("updated"));
                assert!(patch.author.is_none());
                updated = true;
                break;
            }
            _ => {}
        }
    }
    assert!(updated);
    let mut observed_resume = false;
    for _ in 0..8 {
        if let Observed::Resume(seq) = fixture.observation().await {
            assert_eq!(seq, 2);
            observed_resume = true;
            break;
        }
    }
    assert!(observed_resume);
    gateway.shutdown().await.unwrap();
}

#[tokio::test]
async fn opcode_reconnect_preserves_resume_sequence_over_real_sockets() {
    verify_resume(Mode::Reconnect).await;
}

#[tokio::test]
async fn missing_ack_reconnects_and_resumes_instead_of_repeating_heartbeats() {
    verify_resume(Mode::MissAck).await;
}

#[tokio::test]
async fn http_bounds_parse_errors_redirects_and_content_guards() {
    let fixture = Fixture::start(Mode::Happy).await;
    let rest = RestClient::new(&fixture.base)
        .unwrap()
        .with_session(AuthSession::new(TOKEN).unwrap());
    assert!(matches!(
        rest.fetch_messages("99").await,
        Err(RestError::BodyTooLarge)
    ));
    assert!(matches!(
        rest.fetch_messages("98").await,
        Err(RestError::InvalidResponse)
    ));
    assert!(matches!(
        rest.fetch_messages("97").await,
        Err(RestError::Status(401))
    ));
    assert!(matches!(
        rest.fetch_messages("96").await,
        Err(RestError::Status(302))
    ));
    for id in ["95", "94"] {
        let error = rest.fetch_messages(id).await.unwrap_err();
        assert!(matches!(error, RestError::AuthenticationChallenge));
        assert!(!format!("{error:?}").contains("fixture-hcaptcha-secret"));
    }

    assert!(matches!(
        rest.send_message("10", &"x".repeat(4097)).await,
        Err(RestError::InvalidInput)
    ));
    assert!(matches!(
        rest.send_message("10", &"x".repeat(2001)).await,
        Err(RestError::InvalidInput)
    ));
    assert!(matches!(
        rest.fetch_messages("../auth/login").await,
        Err(RestError::InvalidInput)
    ));
    assert!(RestClient::new("http://localhost:1234/").is_err());
    assert!(
        GatewayClient::connect_from_url(
            "wss://gateway.discord.gg",
            AuthSession::new(TOKEN).unwrap(),
            0
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn discovery_rejects_external_hostname_oversized_and_wrong_type_urls() {
    for mode in [
        Mode::DiscoveryExternal,
        Mode::DiscoveryTooLong,
        Mode::DiscoveryHostname,
        Mode::DiscoveryWrongType,
    ] {
        let mut fixture = Fixture::start(mode).await;
        let rest = RestClient::new(&fixture.base)
            .unwrap()
            .with_session(AuthSession::new(TOKEN).unwrap());
        let error = rest.fetch_gateway().await.unwrap_err();
        match mode {
            Mode::DiscoveryExternal | Mode::DiscoveryHostname => {
                assert!(matches!(error, RestError::InvalidOrigin))
            }
            _ => assert!(matches!(error, RestError::InvalidResponse)),
        }
        assert!(matches!(fixture.observation().await, Observed::Gateway));
    }
}

#[tokio::test]
async fn websocket_parse_errors_are_sanitized_and_frames_are_bounded() {
    for (mode, expected) in [
        (Mode::BadPayload, GatewayError::InvalidPayload),
        (Mode::Oversized, GatewayError::PayloadTooLarge),
    ] {
        let fixture = Fixture::start(mode).await;
        let mut gateway = GatewayClient::connect_from_url(
            &fixture.gateway_url,
            AuthSession::new(TOKEN).unwrap(),
            513,
        )
        .await
        .unwrap();
        assert!(
            timeout(Duration::from_secs(5), gateway.events.recv())
                .await
                .unwrap()
                .is_none()
        );
        let error = gateway.finish().await.unwrap_err();
        assert_eq!(error, expected);
        assert!(!format!("{error:?}").contains("synthetic-secret"));
    }
}

#[tokio::test]
async fn policy_local_complex_ready_metadata_and_selected_file_multipart() {
    let mut fixture = Fixture::start(Mode::ComplexReady).await;
    let policy = discord_native_egui::net_policy::NetworkPolicy::loopback(&fixture.base).unwrap();
    let rest = RestClient::with_policy(policy.clone())
        .unwrap()
        .with_session(AuthSession::with_token(TOKEN).unwrap());
    let channels = rest.fetch_guild_channels("2").await.unwrap();
    assert_eq!(channels[0].guild_id.as_deref(), Some("2"));
    assert!(matches!(
        fixture.observation().await,
        Observed::GuildChannels
    ));
    let dms = rest.fetch_dm_channels().await.unwrap();
    assert_eq!(dms[0].recipients[0].avatar.as_deref(), Some("hash"));
    assert!(matches!(fixture.observation().await, Observed::DmChannels));
    let uploaded = rest
        .upload("10", "selected.txt", b"fixture-upload-bytes".to_vec())
        .await
        .unwrap();
    assert_eq!(uploaded.attachments.len(), 1);
    assert!(matches!(fixture.observation().await, Observed::Upload));
    assert!(matches!(
        rest.upload("10", "../selected.txt", vec![]).await,
        Err(RestError::InvalidInput)
    ));
    assert!(matches!(
        rest.upload("10", "big.bin", vec![0; 8 * 1024 * 1024 + 1])
            .await,
        Err(RestError::InvalidInput)
    ));
    assert!(matches!(
        rest.fetch_attachment(&uploaded.attachments[0]).await,
        Err(RestError::InvalidOrigin)
    ));
    let discovered = rest.fetch_gateway().await.unwrap();
    assert!(matches!(fixture.observation().await, Observed::Gateway));
    let mut gateway = GatewayClient::connect_with_policy(
        &discovered,
        AuthSession::with_token(TOKEN).unwrap(),
        513,
        policy,
    )
    .await
    .unwrap();
    match event(&mut gateway).await {
        GatewayEvent::Ready(ready) => {
            assert_eq!(ready.guilds.len(), 60);
            assert_eq!(
                ready.guilds.iter().map(|g| g.channels.len()).sum::<usize>(),
                240
            );
            assert_eq!(ready.private_channels[0].recipients[0].username, "peer");
            assert_eq!(ready.user.avatar.as_deref(), Some("avatar-hash"));
            assert_eq!(ready.guilds[0].channels[0].guild_id.as_deref(), Some("100"));
        }
        _ => panic!("expected complex READY"),
    }
    gateway.shutdown().await.unwrap();
}

#[tokio::test]
async fn caption_and_selected_file_share_a_single_authenticated_create_message() {
    let mut fixture = Fixture::start(Mode::ComplexReady).await;
    let policy = discord_native_egui::net_policy::NetworkPolicy::loopback(&fixture.base).unwrap();
    let rest = RestClient::with_policy(policy).unwrap()
        .with_session(AuthSession::with_token(TOKEN).unwrap());
    let uploaded = rest.upload_with_caption(
        "10", "selected.txt", b"fixture-upload-bytes".to_vec(), "test-caption-2026"
    ).await.unwrap();
    assert_eq!(uploaded.content, "test-caption-2026");
    assert_eq!(uploaded.attachments.len(), 1);
    assert!(matches!(fixture.observation().await, Observed::Upload));
}

#[tokio::test]
async fn typed_voice_opcode_four_after_ready_and_explicit_null_leave() {
    let mut fixture = Fixture::start(Mode::DelayedHello).await;
    let mut gateway = GatewayClient::connect_from_url(
        &fixture.gateway_url,
        AuthSession::new(TOKEN).unwrap(),
        513,
    )
    .await
    .unwrap();
    assert_eq!(
        gateway
            .update_voice_state("2".into(), Some("10".into()), false, false)
            .await,
        Err(GatewayError::InvalidState)
    );
    assert!(matches!(event(&mut gateway).await, GatewayEvent::Ready(_)));
    assert!(matches!(fixture.observation().await, Observed::Identify));
    assert_eq!(
        gateway
            .update_voice_state("invalid/guild".into(), None, false, false)
            .await,
        Err(GatewayError::InvalidPayload)
    );
    for (channel, mute, deaf) in [(Some("10".to_owned()), true, false), (None, false, true)] {
        gateway
            .update_voice_state("2".into(), channel.clone(), mute, deaf)
            .await
            .unwrap();
        loop {
            match fixture.observation().await {
                Observed::VoiceState {
                    guild_id,
                    channel_id,
                    self_mute,
                    self_deaf,
                } => {
                    assert_eq!(guild_id, "2");
                    assert_eq!(channel_id, channel);
                    assert_eq!(self_mute, mute);
                    assert_eq!(self_deaf, deaf);
                    break;
                }
                Observed::Heartbeat(_) => {}
                _ => panic!("unexpected fixture observation"),
            }
        }
    }
    gateway.shutdown().await.unwrap();
    assert_eq!(
        gateway
            .update_voice_state("2".into(), None, false, false)
            .await,
        Err(GatewayError::InvalidState)
    );
}
