//! Real loopback HTTP/WS verifies terminal phases instead of generic disconnects.
use axum::{
    Json, Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use discord_native_egui::{
    remote_auth::{AuthError, AuthPhase},
    worker::{Command, Event, Worker},
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::timeout;
#[derive(Clone, Copy)]
enum Fault {
    Discover,
    Upgrade,
    Close,
    Schema,
    Syntax,
}
#[derive(Clone)]
struct Fixture {
    url: String,
    fault: Fault,
}
async fn gateway(State(f): State<Fixture>, upgrade: WebSocketUpgrade) -> axum::response::Response {
    if matches!(f.fault, Fault::Upgrade) {
        return (StatusCode::FORBIDDEN, "synthetic-secret-body").into_response();
    }
    upgrade
        .on_upgrade(move |socket| peer(socket, f))
        .into_response()
}
async fn peer(mut socket: WebSocket, f: Fixture) {
    socket
        .send(Message::Text(
            json!({"op":10,"d":{"heartbeat_interval":300000}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    loop {
        let Some(Ok(Message::Text(text))) = socket.recv().await else {
            return;
        };
        let input: Value = serde_json::from_str(&text).unwrap();
        if input["op"] == 2 {
            break;
        }
        if input["op"] == 1 {
            socket
                .send(Message::Text(json!({"op":11,"d":null}).to_string().into()))
                .await
                .unwrap();
        }
    }
    let text=match f.fault {
        Fault::Close=>{socket.send(Message::Close(Some(CloseFrame{code:4004,reason:"synthetic-secret-reason".into()}))).await.unwrap();return},
        Fault::Schema=>json!({"op":0,"s":1,"t":"READY","d":{"v":10,"user":{"id":"1","username":"fixture"},"guilds":[],"session_id":null,"resume_gateway_url":f.url}}).to_string(),
        Fault::Syntax=>"{\"op\":0,\"t\":\"READY\",\"d\":]".to_owned(),
        _=>unreachable!(),
    };
    socket.send(Message::Text(text.into())).await.unwrap();
    while let Some(Ok(_)) = socket.recv().await {}
}
#[tokio::test]
async fn failed_post_ticket_gateway_preserves_phase_http_ws_and_parse_category() {
    for (fault, phase, error) in [
        (
            Fault::Discover,
            AuthPhase::GatewayDiscover,
            AuthError::HttpStatus(404),
        ),
        (
            Fault::Upgrade,
            AuthPhase::GatewayWsConnect,
            AuthError::HttpStatus(403),
        ),
        (
            Fault::Close,
            AuthPhase::GatewayReadyFrame,
            AuthError::ClosedCode(4004),
        ),
        (
            Fault::Schema,
            AuthPhase::GatewayReadyParse,
            AuthError::ParseData,
        ),
        (
            Fault::Syntax,
            AuthPhase::GatewayReadyParse,
            AuthError::ParseSyntax,
        ),
    ] {
        timeout(Duration::from_secs(10), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let fixture = Fixture {
                url: format!("ws://{address}/gateway"),
                fault,
            };
            let router = Router::new()
                .route(
                    "/api/v10/auth/login",
                    post(|| async { Json(json!({"token":"synthetic-post-ticket-session"})) }),
                )
                .route(
                    "/api/v10/gateway",
                    get(|State(f): State<Fixture>| async move {
                        if matches!(f.fault, Fault::Discover) {
                            (StatusCode::NOT_FOUND, Json(json!({"code":1234})))
                        } else {
                            (StatusCode::OK, Json(json!({"url":f.url})))
                        }
                    }),
                )
                .route("/gateway", get(gateway))
                .with_state(fixture);
            let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let mut worker = Worker::new(|| {});
            assert!(worker.submit(Command::Login {
                base: format!("http://{address}/api/v10/"),
                login: "synthetic".into(),
                password: "synthetic".into()
            }));
            loop {
                match worker.events.recv().await.unwrap() {
                    Event::AuthFailed(failure) => {
                        assert_eq!(failure.phase, phase);
                        assert_eq!(failure.error, error);
                        assert!(failure.ui_message().contains(phase.code()));
                        assert!(!failure.ui_message().contains("synthetic"));
                        break;
                    }
                    Event::Gateway(discord_native_egui::protocol::GatewayEvent::Ready(_)) => {
                        panic!("failed handshake must not authenticate")
                    }
                    Event::Failure(_) => {
                        panic!("terminal phase must not collapse to generic failure")
                    }
                    _ => {}
                }
            }
            drop(worker);
            server.abort();
        })
        .await
        .unwrap();
    }
}
