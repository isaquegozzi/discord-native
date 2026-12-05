//! Exercise the exact worker/model adapter consumed by the UI, over real sockets.
use axum::{
    Json, Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message as WsMessage, WebSocket},
    },
    response::IntoResponse,
    routing::{get, post},
};
use discord_native_egui::{
    state::AppState,
    worker::{Command, Event, Worker},
};
use serde_json::{Value, json};
use std::time::Duration;

async fn gateway(mut socket: WebSocket, resume_url: String) {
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
    assert_eq!(identify["op"], 2);
    assert_eq!(identify["d"]["token"], "synthetic-worker-token");
    let frames = [
        json!({"op":0,"s":1,"t":"READY","d":{"v":10,"user":{"id":"1","username":"Local"},"guilds":[],"session_id":"synthetic-worker-session","resume_gateway_url":resume_url}}),
        json!({"op":0,"s":2,"t":"GUILD_CREATE","d":{"id":"10","name":"Local","channels":[{"id":"100","guild_id":"10","name":"geral","type":0}]}}),
        json!({"op":0,"s":3,"t":"MESSAGE_CREATE","d":{"id":"200","channel_id":"100","author":{"id":"1","username":"Local"},"content":"synthetic worker fixture"}}),
    ];
    for frame in frames {
        socket
            .send(WsMessage::Text(frame.to_string().into()))
            .await
            .unwrap();
    }
    while let Some(Ok(message)) = socket.recv().await {
        match message {
            WsMessage::Text(text) => {
                let frame: Value = serde_json::from_str(&text).unwrap();
                if frame["op"] == 1 {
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
            }
            WsMessage::Close(_) => break,
            _ => {}
        }
    }
}

#[tokio::test]
async fn ui_worker_authenticates_applies_gateway_and_logs_out_without_demo_shortcuts() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(
            "/api/v10/auth/login",
            post(|Json(input): Json<Value>| async move {
                assert_eq!(input["login"], "fixture@example.invalid");
                assert_eq!(input["password"], "synthetic-password");
                Json(json!({"token":"synthetic-worker-token"}))
            }),
        )
        .route(
            "/api/v10/gateway",
            get(|State(url): State<String>| async move { Json(json!({"url":url})) }),
        )
        .route(
            "/gateway",
            get(
                |State(url): State<String>, upgrade: WebSocketUpgrade| async move {
                    upgrade
                        .on_upgrade(move |socket| gateway(socket, url))
                        .into_response()
                },
            ),
        )
        .with_state(format!("ws://{address}/gateway"));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut worker = Worker::new(|| {});
    let mut state = AppState::default();
    assert!(worker.submit(Command::Login {
        base: format!("http://{address}/api/v10"),
        login: "fixture@example.invalid".into(),
        password: "synthetic-password".into()
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.messages.is_empty() {
            match worker.events.recv().await.unwrap() {
                Event::Gateway(event) => state.apply_gateway(event),
                Event::Failure(message) => panic!("{message}"),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert!(state.locally_authenticated);
    assert_eq!(state.selected_channel_name(), "geral");
    assert_eq!(state.messages.len(), 1);
    assert_eq!(state.user.username, "Local");
    assert!(worker.submit(Command::Logout));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(worker.events.recv().await, Some(Event::LoggedOut)) {}
    })
    .await
    .unwrap();
    drop(worker);
    server.abort();
}
