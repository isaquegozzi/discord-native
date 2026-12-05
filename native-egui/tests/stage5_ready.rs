//! Independent synthetic schemas and real loopback HTTP/WebSocket transport.
//! No official network, credentials, audio devices or compatibility claim.
use axum::{
    Json, Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message as WsMessage, WebSocket},
    },
    response::Response,
    routing::get,
};
use discord_native_egui::{
    gateway::{GatewayClient, GatewayError},
    model::{Channel, Guild, MAX_NAME_BYTES, Message},
    protocol::{GatewayEvent, MAX_CHANNELS, MAX_CONTENT_BYTES, MAX_GUILDS, MessageUpdate, Ready},
    rest::{AuthSession, RestClient, RestError},
    state::AppState,
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinHandle, time::timeout};

fn channel(id: usize) -> Value {
    json!({"id": id.to_string(), "type": 0, "name": "fixture-channel",
        "position": -7, "parent_id": "42", "embeds": [{"description": "discard"}],
        "unknown": {"body": "discard"}})
}

fn guild(index: usize, count: usize) -> Value {
    json!({"id": (100 + index).to_string(), "name": format!("fixture-guild-{index}"),
        "channels": (0..count).map(|i| channel(100_000 + index * 20_000 + i)).collect::<Vec<_>>()})
}

fn ready(guilds: Vec<Value>, dms: Vec<Value>) -> Value {
    json!({"v": 10, "user": {"id": "1", "username": "synthetic"},
        "guilds": guilds, "private_channels": dms, "session_id": "synthetic-stage5-session",
        "resume_gateway_url": "ws://127.0.0.1:9000/gateway",
        "omitted_guilds": 999_999, "omitted_channels": 999_999,
        "unknown_account_fields": {"nested": ["must-not-survive"]}})
}

fn parse(value: &Value) -> Ready {
    serde_json::from_slice(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn message(content: &str) -> Value {
    json!({"id": "7", "channel_id": "100000", "author": {"id":"1", "username":"fixture"},
        "content": content, "embeds": [{"description": "supported display text", "unknown": "must-not-survive"}],
        "unknown": {"body": "must-not-survive"}})
}

#[test]
fn ready_150_guilds_3000_channels_preserves_session_and_compact_fields() {
    let parsed = parse(&ready((0..150).map(|i| guild(i, 20)).collect(), vec![]));
    assert_eq!(parsed.guilds.len(), 150);
    assert_eq!(
        parsed
            .guilds
            .iter()
            .map(|g| g.channels.len())
            .sum::<usize>(),
        3000
    );
    assert_eq!(parsed.session_id, "synthetic-stage5-session");
    assert_eq!(parsed.omitted_guilds, 0); // Incoming counters were ignored.
    assert_eq!(parsed.omitted_channels, 0);
    let first = &parsed.guilds[0].channels[0];
    assert_eq!(first.position, -7);
    assert_eq!(first.parent_id.as_deref(), Some("42"));
    assert_eq!(first.guild_id.as_deref(), Some("100"));
    let wire = serde_json::to_string(&parsed).unwrap();
    assert!(!wire.contains("must-not-survive"));
    assert!(!wire.contains("embeds"));
    assert!(!wire.contains("unknown"));
    assert!(!wire.contains("\"body\""));
    let mut state = AppState::default();
    state.apply_gateway(GatewayEvent::Ready(parsed));
    assert!(state.locally_authenticated);
    assert_eq!(state.retained_channel_count(), 3000);
    assert!(state.omission_warning().is_none());
}

#[test]
fn ready_over_both_caps_and_dm_first_have_exact_omissions() {
    let fixture = ready(
        (0..253).map(|i| guild(i, 41)).collect(),
        vec![channel(3), channel(4)],
    );
    let parsed = parse(&fixture);
    assert_eq!(parsed.guilds.len(), MAX_GUILDS);
    assert_eq!(
        parsed
            .guilds
            .iter()
            .map(|g| g.channels.len())
            .sum::<usize>(),
        MAX_CHANNELS
    );
    assert!(parsed.private_channels.is_empty());
    assert_eq!(parsed.omitted_guilds, 3);
    assert_eq!(parsed.omitted_channels, 253 * 41 + 2 - MAX_CHANNELS);
    assert_eq!(parsed.guilds[243].channels.len(), 37);
    assert_eq!(parsed.guilds[243].omitted_channels, 4);
    assert_eq!(parsed.guilds[244].channels.len(), 0);
    assert_eq!(parsed.guilds[244].omitted_channels, 41);
    let mut state = AppState::default();
    state.apply_gateway(GatewayEvent::Ready(parsed));
    assert!(state.locally_authenticated);
    assert_eq!(state.omitted_guilds, 3);
    assert_eq!(state.omitted_channels, 375);
    let warning = state.omission_warning().unwrap();
    assert!(warning.contains("3 servidores"));
    assert!(warning.contains("375 canais"));
    // Explicit order also exercises channels in ignored guilds and DMs first.
    let stream = format!(
        r#"{{"private_channels":{},"guilds":{},"v":10,"user":{{"id":"1","username":"fixture"}},"session_id":"s","resume_gateway_url":"ws://127.0.0.1:9000/"}}"#,
        fixture["private_channels"], fixture["guilds"]
    );
    let parsed: Ready = serde_json::from_str(&stream).unwrap();
    assert_eq!(parsed.private_channels.len(), 2);
    assert_eq!(
        parsed
            .guilds
            .iter()
            .map(|g| g.channels.len())
            .sum::<usize>(),
        MAX_CHANNELS - 2
    );
    assert_eq!(parsed.omitted_channels, 375);
    assert_eq!(parsed.omitted_guilds, 3);
}

#[test]
fn unavailable_ready_then_async_population_and_updates_share_state_budget() {
    let placeholders = (0..150)
        .map(|i| json!({"id": (100+i).to_string(), "unavailable": true}))
        .collect();
    let mut state = AppState::default();
    state.apply_gateway(GatewayEvent::Ready(parse(&ready(
        placeholders,
        vec![channel(5)],
    ))));
    assert!(state.locally_authenticated);
    assert_eq!(state.retained_channel_count(), 1);
    for i in 0..150 {
        state.apply_gateway(GatewayEvent::GuildCreate(
            serde_json::from_value(guild(i, 20)).unwrap(),
        ));
    }
    assert_eq!(state.guilds.len(), 150);
    assert_eq!(state.retained_channel_count(), 3001);
    assert!(state.omission_warning().is_none());
    // GUILD_CREATE replacements do not count an existing guild twice.
    for i in 150..250 {
        state.apply_gateway(GatewayEvent::GuildCreate(
            serde_json::from_value(guild(i, 80)).unwrap(),
        ));
    }
    assert_eq!(state.guilds.len(), MAX_GUILDS);
    assert_eq!(state.retained_channel_count(), MAX_CHANNELS);
    assert_eq!(state.omitted_channels, 1001);
    state.apply_gateway(GatewayEvent::GuildCreate(
        serde_json::from_value(guild(250, 50)).unwrap(),
    ));
    assert_eq!(state.omitted_guilds, 1);
    assert_eq!(state.omitted_channels, 1051);
    state.apply_gateway(GatewayEvent::GuildCreate(
        serde_json::from_value(guild(0, 60)).unwrap(),
    ));
    assert_eq!(state.guilds[0].channels.len(), 20);
    assert_eq!(state.guilds[0].omitted_channels, 40);
    assert_eq!(state.omitted_channels, 1091);
    state.apply_gateway(GatewayEvent::GuildCreate(
        serde_json::from_value(guild(0, 5)).unwrap(),
    ));
    assert_eq!(state.retained_channel_count(), MAX_CHANNELS - 15);
    assert_eq!(state.omitted_channels, 1051); // Replacement refreshes this guild's count.
    // Fresh READY resets all omission metadata.
    state.apply_gateway(GatewayEvent::Ready(parse(&ready(
        vec![guild(0, 1)],
        vec![],
    ))));
    assert_eq!(state.omitted_guilds, 0);
    assert_eq!(state.omitted_channels, 0);
    assert!(state.omission_warning().is_none());
}

#[test]
fn guild_deserialization_truncates_and_validates_omitted_essentials() {
    let valid = guild(0, MAX_CHANNELS + 3);
    let parsed: Guild = serde_json::from_slice(&serde_json::to_vec(&valid).unwrap()).unwrap();
    assert_eq!(parsed.channels.len(), MAX_CHANNELS);
    assert_eq!(parsed.omitted_channels, 3);
    for invalid in [
        json!({"type": 0}),
        json!({"id": 123}),
        json!({"id": "4", "position": "wrong"}),
        json!({"id": "4", "position": i64::MAX}),
        json!({"id": "4", "parent_id": []}),
    ] {
        let mut bad = valid.clone();
        bad["channels"][MAX_CHANNELS] = invalid;
        assert!(serde_json::from_slice::<Guild>(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let prefix = serde_json::to_string(&guild(0, MAX_CHANNELS)["channels"]).unwrap();
    let duplicate = format!(
        r#"{{"id":"1","channels":[{},{{"id":"2","id":"3"}}]}}"#,
        &prefix[1..prefix.len() - 1]
    );
    assert!(serde_json::from_str::<Guild>(&duplicate).is_err());
    let mut bad = ready((0..=MAX_GUILDS).map(|i| guild(i, 0)).collect(), vec![]);
    bad["guilds"][MAX_GUILDS] = json!({"channels": []});
    assert!(serde_json::from_slice::<Ready>(&serde_json::to_vec(&bad).unwrap()).is_err());
    let duplicate_guild = format!(
        r#"{{"v":10,"user":{{"id":"1","username":"fixture"}},"guilds":[{},{{"id":"1","id":"2"}}],"session_id":"s","resume_gateway_url":"ws://127.0.0.1/"}}"#,
        (0..MAX_GUILDS)
            .map(|i| format!(r#"{{"id":"{i}"}}"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(serde_json::from_str::<Ready>(&duplicate_guild).is_err());
    let bytes = serde_json::to_vec(&valid).unwrap();
    assert!(serde_json::from_slice::<Guild>(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn strings_remain_bounded_and_content_uses_utf8_bytes() {
    let long = "界".repeat(10_000);
    let guild: Guild = serde_json::from_value(json!({"id":"2", "name":long,
        "channels":[{"id":"3", "name":long, "recipients":[{"id":"4", "username":long, "global_name":long}]}]})).unwrap();
    assert!(guild.name.len() <= MAX_NAME_BYTES);
    assert!(guild.channels[0].name.len() <= MAX_NAME_BYTES);
    assert!(guild.channels[0].recipients[0].username.len() <= 128);
    assert!(
        guild.channels[0].recipients[0]
            .global_name
            .as_ref()
            .unwrap()
            .len()
            <= MAX_NAME_BYTES
    );
    assert!(serde_json::from_value::<Channel>(json!({"id":"a".repeat(65)})).is_err());
    for content in [
        "a".repeat(MAX_CONTENT_BYTES),
        "🦀".repeat(MAX_CONTENT_BYTES / 4),
    ] {
        let parsed: Message = serde_json::from_value(message(&content)).unwrap();
        assert_eq!(parsed.content.len(), MAX_CONTENT_BYTES);
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(serialized.contains("supported display text"));
        assert!(parsed.embeds.iter().map(discord_native_egui::message_visual::Embed::retained_bytes).sum::<usize>()<=6000);
        assert!(!serialized.contains("must-not-survive"));
        let mut state = AppState::default();
        state.select_channel("100000".into());
        assert!(state.push_message(parsed));
        let patch: MessageUpdate =
            serde_json::from_value(json!({"id":"7", "channel_id":"100000", "content":content}))
                .unwrap();
        state.apply_gateway(GatewayEvent::MessageUpdate(patch));
        assert_eq!(state.messages[0].content.len(), MAX_CONTENT_BYTES);
    }
    for content in [
        "a".repeat(MAX_CONTENT_BYTES + 1),
        "🦀".repeat(MAX_CONTENT_BYTES / 4 + 1),
    ] {
        assert!(serde_json::from_value::<Message>(message(&content)).is_err());
        assert!(
            serde_json::from_value::<MessageUpdate>(
                json!({"id":"7", "channel_id":"100000", "content":content})
            )
            .is_err()
        );
        let mut state = AppState::default();
        state.select_channel("100000".into());
        assert!(!state.push_message(Message {
            id: "7".into(),
            channel_id: "100000".into(),
            content,
            ..Default::default()
        }));
    }
}

#[derive(Clone)]
struct TransportState {
    resume_url: String,
    frames: Arc<Vec<String>>,
    rest_content: String,
}

struct Fixture {
    base: String,
    gateway: String,
    task: JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    async fn start(frames: Vec<String>, content: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let gateway = format!("ws://{address}/gateway");
        let state = TransportState {
            resume_url: gateway.clone(),
            frames: Arc::new(frames),
            rest_content: content,
        };
        let router = Router::new()
            .route("/gateway", get(websocket))
            .route("/api/v10/channels/{id}/messages", get(history))
            .with_state(state);
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            base: format!("http://{address}/api/v10"),
            gateway,
            task,
        }
    }
}

async fn history(State(state): State<TransportState>) -> Json<Value> {
    Json(json!([message(&state.rest_content)]))
}
async fn websocket(State(state): State<TransportState>, upgrade: WebSocketUpgrade) -> Response {
    upgrade.on_upgrade(move |socket| serve_socket(socket, state))
}
async fn serve_socket(mut socket: WebSocket, state: TransportState) {
    socket
        .send(WsMessage::Text(
            json!({"op":10,"d":{"heartbeat_interval":300_000}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    // The client may send its initial scheduled heartbeat before Identify.
    loop {
        let Some(Ok(WsMessage::Text(text))) = socket.recv().await else {
            return;
        };
        let value: Value = serde_json::from_str(&text).unwrap();
        match value["op"].as_u64() {
            Some(2) => break,
            Some(1) => {
                socket
                    .send(WsMessage::Text(r#"{"op":11,"d":null}"#.into()))
                    .await
                    .unwrap();
            }
            _ => return,
        }
    }
    for frame in state.frames.iter() {
        let frame = frame.replace("ws://127.0.0.1:9000/gateway", &state.resume_url);
        if socket.send(WsMessage::Text(frame.into())).await.is_err() {
            return;
        }
        // Permit consumer drainage; pressure/backpressure is covered separately.
        tokio::task::yield_now().await;
    }
    while let Some(Ok(message)) = socket.recv().await {
        if let WsMessage::Text(text) = message {
            if serde_json::from_str::<Value>(&text).is_ok_and(|v| v["op"] == 1) {
                if socket
                    .send(WsMessage::Text(r#"{"op":11,"d":null}"#.into()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

fn frame(name: &str, seq: u64, data: Value) -> String {
    json!({"op":0,"d":data,"s":seq,"t":name}).to_string()
}

#[tokio::test]
async fn gateway_real_stream_preserves_ready_session_and_async_guilds() {
    let full = ready((0..150).map(|i| guild(i, 20)).collect(), vec![]);
    let mut frames = vec![frame("READY", 1, full)];
    frames.push(frame("GUILD_CREATE", 2, guild(0, 21)));
    frames.push(frame(
        "GUILD_CREATE",
        3,
        json!({"id":"900", "unavailable":true}),
    ));
    frames.push(frame(
        "GUILD_CREATE",
        4,
        json!({"id":"900", "name":"arrived", "channels":[channel(9)]}),
    ));
    frames.push(frame(
        "MESSAGE_CREATE",
        5,
        message(&"🦀".repeat(MAX_CONTENT_BYTES / 4)),
    ));
    let fixture = Fixture::start(frames, "a".repeat(MAX_CONTENT_BYTES)).await;
    let mut gateway = GatewayClient::connect_from_url(
        &fixture.gateway,
        AuthSession::new("synthetic-stage5").unwrap(),
        0,
    )
    .await
    .unwrap();
    let mut state = AppState::default();
    let mut dispatches = 0;
    while dispatches < 5 {
        let event = timeout(Duration::from_secs(5), gateway.events.recv())
            .await
            .unwrap()
            .unwrap();
        if let GatewayEvent::Ready(ready) = &event {
            assert_eq!(ready.session_id, "synthetic-stage5-session");
        }
        // One MESSAGE_CREATE also supplies a bounded reading metadata event.
        // Count the original dispatch only after its actual message arrives.
        if !matches!(event, GatewayEvent::HeartbeatAck | GatewayEvent::MessageNotice(_)) {
            dispatches += 1;
        }
        state.apply_gateway(event);
    }
    assert!(state.locally_authenticated);
    assert_eq!(state.guilds.len(), 151);
    assert_eq!(state.retained_channel_count(), 3002);
    assert_eq!(state.messages[0].content.len(), MAX_CONTENT_BYTES);
    assert!(state.omission_warning().is_none());
    gateway.shutdown().await.unwrap();
    let rest = RestClient::new(&fixture.base)
        .unwrap()
        .with_session(AuthSession::new("synthetic-stage5").unwrap());
    assert_eq!(
        rest.fetch_messages("100000").await.unwrap()[0]
            .content
            .len(),
        MAX_CONTENT_BYTES
    );
}

#[tokio::test]
async fn gateway_full_over_cap_ready_and_async_over_cap_do_not_abort() {
    let frames = vec![
        frame(
            "READY",
            1,
            ready((0..=MAX_GUILDS).map(|i| guild(i, 41)).collect(), vec![]),
        ),
        frame("GUILD_CREATE", 2, guild(0, MAX_CHANNELS + 5)),
    ];
    let fixture = Fixture::start(frames, "fixture".into()).await;
    let mut gateway = GatewayClient::connect_from_url(
        &fixture.gateway,
        AuthSession::new("synthetic-stage5").unwrap(),
        0,
    )
    .await
    .unwrap();
    let mut state = AppState::default();
    let mut dispatches = 0;
    while dispatches < 2 {
        let event = timeout(Duration::from_secs(5), gateway.events.recv())
            .await
            .unwrap()
            .unwrap();
        if !matches!(event, GatewayEvent::HeartbeatAck) {
            dispatches += 1;
        }
        state.apply_gateway(event);
    }
    assert!(state.locally_authenticated);
    assert_eq!(state.guilds.len(), MAX_GUILDS);
    assert_eq!(state.retained_channel_count(), MAX_CHANNELS);
    assert_eq!(state.omitted_guilds, 1);
    assert_eq!(state.guilds[0].omitted_channels, MAX_CHANNELS + 5 - 41);
    gateway.shutdown().await.unwrap();
}

#[tokio::test]
async fn gateway_duplicates_and_bad_syntax_survive_envelope_validation() {
    let base = frame("READY", 1, ready(vec![], vec![]));
    for bad in [
        base.replace("\"guilds\":[]", "\"guilds\":[],\"guilds\":[]"),
        base.replace("\"id\":\"1\"", "\"id\":\"1\",\"id\":\"2\""),
        base.replace("\"guilds\":[]", "\"guilds\":[{\"id\":\"1\",\"id\":\"2\"}]"),
        base.replace("\"guilds\":[]", "\"guilds\":[{\"id\":\"1\",\"channels\":[{\"id\":\"2\",\"position\":0,\"position\":1}]}]"),
        base[..base.len()-1].to_string(),
    ] {
        let fixture = Fixture::start(vec![bad], "fixture".into()).await;
        let mut gateway = GatewayClient::connect_from_url(&fixture.gateway, AuthSession::new("synthetic-stage5").unwrap(), 0).await.unwrap();
        while let Some(event) = timeout(Duration::from_secs(5), gateway.events.recv()).await.unwrap() {
            assert!(!matches!(event, GatewayEvent::Ready(_)));
        }
        assert_eq!(gateway.finish().await, Err(GatewayError::InvalidPayload));
    }
}

#[tokio::test]
async fn rest_and_gateway_reject_content_above_utf8_byte_limit() {
    let content = "🦀".repeat(MAX_CONTENT_BYTES / 4 + 1);
    let fixture = Fixture::start(
        vec![
            frame("READY", 1, ready(vec![guild(0, 1)], vec![])),
            frame("MESSAGE_CREATE", 2, message(&content)),
        ],
        content,
    )
    .await;
    let rest = RestClient::new(&fixture.base)
        .unwrap()
        .with_session(AuthSession::new("synthetic-stage5").unwrap());
    assert!(matches!(
        rest.fetch_messages("100000").await,
        Err(RestError::InvalidResponse)
    ));
    let mut gateway = GatewayClient::connect_from_url(
        &fixture.gateway,
        AuthSession::new("synthetic-stage5").unwrap(),
        0,
    )
    .await
    .unwrap();
    let mut saw_ready = false;
    while let Some(event) = timeout(Duration::from_secs(5), gateway.events.recv())
        .await
        .unwrap()
    {
        if matches!(event, GatewayEvent::Ready(_)) {
            saw_ready = true;
        }
        assert!(!matches!(event, GatewayEvent::MessageCreate(_)));
    }
    assert!(saw_ready);
    assert_eq!(gateway.finish().await, Err(GatewayError::InvalidPayload));
}
