//! Local visual regression fixture: no external accounts or physical audio.
use axum::{
    Json, Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::StatusCode,
    routing::{get, post},
};
use serde_json::{Value, json};

async fn socket(mut ws: WebSocket, base: String) {
    let _ = ws
        .send(Message::Text(
            json!({"op":10,"d":{"heartbeat_interval":1000}})
                .to_string()
                .into(),
        ))
        .await;
    let Some(Ok(Message::Text(text))) = ws.recv().await else {
        return;
    };
    let Ok(frame) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    if frame["op"] != 2 {
        return;
    }
    for frame in [
        json!({"op":0,"s":1,"t":"READY","d":{"v":10,"user":{"id":"1","username":"Teste local"},"guilds":[],"session_id":"synthetic-ui-session","resume_gateway_url":base}}),
        json!({"op":0,"s":2,"t":"GUILD_CREATE","d":{"id":"10","name":"Verificação local","channels":[{"id":"100","guild_id":"10","name":"geral","type":0},{"id":"101","guild_id":"10","name":"canal-vazio","type":0},{"id":"102","guild_id":"10","name":"voz-local","type":2}]}}),
        json!({"op":0,"s":3,"t":"MESSAGE_CREATE","d":{"id":"200","channel_id":"100","author":{"id":"1","username":"Teste local"},"content":"Mensagem sintética recebida pelo Gateway local."}}),
    ] {
        if ws
            .send(Message::Text(frame.to_string().into()))
            .await
            .is_err()
        {
            return;
        }
    }
    while let Some(Ok(Message::Text(text))) = ws.recv().await {
        let Ok(frame) = serde_json::from_str::<Value>(&text) else {
            return;
        };
        if frame["op"] == 1
            && ws
                .send(Message::Text(json!({"op":11,"d":null}).to_string().into()))
                .await
                .is_err()
        {
            return;
        }
    }
}

#[tokio::main]
async fn main() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new()
        .route(
            "/api/v10/auth/login",
            post(|Json(input): Json<Value>| async move {
                if input["login"] != "fixture@example.invalid"
                    || input["password"] != "synthetic-password"
                {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"code":"LOCAL_FIXTURE_ONLY"})),
                    );
                }
                (StatusCode::OK, Json(json!({"token":"synthetic-ui-token"})))
            }),
        )
        .route(
            "/api/v10/gateway",
            get(|State(base): State<String>| async move { Json(json!({"url":base})) }),
        )
        .route(
            "/api/v10/channels/{channel}/messages",
            get(|| async { StatusCode::SERVICE_UNAVAILABLE })
                .post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        )
        .route(
            "/gateway",
            get(
                |State(base): State<String>, upgrade: WebSocketUpgrade| async move {
                    upgrade.on_upgrade(move |ws| socket(ws, base))
                },
            ),
        )
        .with_state(format!("ws://{addr}/gateway"));
    println!("MOCK_READY=http://{addr}/api/v10");
    axum::serve(listener, router).await.unwrap();
}
