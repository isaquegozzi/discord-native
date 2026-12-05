//! Independent Remote Auth v2 loopback fixture: real WS/HTTP and RSA-OAEP.
//! Contract: ../remote-auth-contract.json (retained artifact SHA-256
//! 5cce0b99bff069ed11dae60b259543ed92918d00068f54090abf4c3352f74e48).
//! Static observation: init is sent on WS open, hello configures heartbeat;
//! neither implies an ordering of server hello versus the client's init.
//! All identities, tickets, nonce bytes and session material below are synthetic.
//! These tests establish local behavior only, not official account compatibility.
use axum::{
    Json, Router,
    extract::{
        OriginalUri, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use discord_native_egui::{
    net_policy::NetworkPolicy,
    remote_auth::{self, AuthError, AuthEvent, AuthPhase, RemoteAuthHandle},
};
use rsa::{Oaep, RsaPublicKey, pkcs8::DecodePublicKey, rand_core::OsRng, traits::PublicKeyParts};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Notify, mpsc},
    task::JoinHandle,
    time::timeout,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(30);
const NONCE: &[u8] = b"\x00synthetic-loopback-nonce\xff";
const USER_PAYLOAD: &[u8] = b"42:1234:mock-avatar:Synthetic: local user";
const TICKET: &str = "synthetic-loopback-ticket";
const TOKEN: &str = "synthetic-session-never-sent-external";
type FixtureResult<T> = Result<T, &'static str>;

#[derive(Clone, Copy)]
enum Scenario {
    Success,
    InvalidFingerprint,
    Captcha,
    Mfa,
    RemoteCancel,
    AwaitLocalCancel,
    Expiry,
    DelayedToken,
    RejectUpgrade,
    TicketRedirect,
    ForeignRedirect,
    CloseBeforeHello,
    CloseAfterTicket,
    EofAfterTicket,
    Fallback400,
    Fallback404,
    V9Reject,
    InvalidEncryptedToken,
    NullChallengeFields,
    EmptyChallengeFields,
    MalformedChallengeFields,
    V9Captcha,
    InteractiveCaptcha,
    InteractiveReject,
    InteractiveInvalidResponse,
}
#[derive(Clone, Copy)]
enum HelloOrder {
    InitFirst,
    HelloFirst,
}

#[derive(Default)]
struct Audit {
    public: Option<RsaPublicKey>,
    fingerprint: Option<String>,
    ws_connections: usize,
    v2_query_valid: bool,
    credentials_absent: bool,
    nonce_verified: bool,
    browser_headers_valid: bool,
    ticket_headers_valid: bool,
    heartbeat_count: usize,
    ticket_requests: usize,
    ticket_body_valid: bool,
}
struct MockState {
    scenario: Scenario,
    order: HelloOrder,
    lifetime_ms: u64,
    audit: Mutex<Audit>,
    rest_started: Notify,
    shutdown: Notify,
    ws_done: mpsc::Sender<FixtureResult<()>>,
}
struct Mock {
    policy: NetworkPolicy,
    state: Arc<MockState>,
    server: JoinHandle<()>,
    ws_done: mpsc::Receiver<FixtureResult<()>>,
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.state.shutdown.notify_waiters();
        self.server.abort();
    }
}
impl Mock {
    async fn start(scenario: Scenario, order: HelloOrder, lifetime_ms: u64) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        assert!(address.ip().is_loopback());
        let (send, ws_done) = mpsc::channel(1);
        let state = Arc::new(MockState {
            scenario,
            order,
            lifetime_ms,
            audit: Mutex::new(Audit {
                credentials_absent: true,
                ..Default::default()
            }),
            rest_started: Notify::new(),
            shutdown: Notify::new(),
            ws_done: send,
        });
        let router = Router::new()
            .route("/remote-auth/", get(upgrade))
            .route("/gateway",get(|headers:HeaderMap,upgrade:WebSocketUpgrade|async move{
                let resume=format!("ws://{}/gateway",headers["host"].to_str().unwrap());
                upgrade.on_upgrade(move|mut socket|async move{
                    let _=socket.send(Message::Text(json!({"op":10,"d":{"heartbeat_interval":300000}}).to_string().into())).await;
                    while let Some(Ok(Message::Text(text)))=socket.recv().await {
                        let input:Value=serde_json::from_str(&text).unwrap();
                        if input["op"]==2 {
                            assert!(input["d"]["token"]==TOKEN);
                            // Resume URL is supplied by the client policy fixture separately.
                            let _=socket.send(Message::Text(json!({"op":0,"s":1,"t":"READY","d":{"v":10,"user":{"id":"42","username":"Synthetic"},"guilds":[],"private_channels":[],"session_id":"synthetic-captcha-ready","resume_gateway_url":resume}}).to_string().into())).await;
                            break;
                        }
                        if input["op"]==1{let _=socket.send(Message::Text(json!({"op":11,"d":null}).to_string().into())).await;}
                    }
                    while let Some(Ok(_))=socket.recv().await{}
                })
            }))
            .route("/api/v10/users/@me/remote-auth/login", post(login))
            .route("/api/v9/users/@me/remote-auth/login", post(login))
            .with_state(state.clone());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let policy = NetworkPolicy::loopback(&format!("http://{address}/api/v10/")).unwrap();
        Self {
            policy,
            state,
            server,
            ws_done,
        }
    }
    async fn finish(&mut self, ticket_requests: usize) {
        // Propagate upgrade-task failures: assertions in a detached WS task alone
        // could otherwise leave a test passing without verifying the protocol.
        timeout(TEST_TIMEOUT, self.ws_done.recv())
            .await
            .expect("mock WS did not terminate")
            .expect("mock WS did not report completion")
            .expect("mock protocol assertion failed");
        let audit = self.state.audit.lock().unwrap();
        assert_eq!(audit.ws_connections, 1, "no connection retry is allowed");
        assert!(audit.v2_query_valid, "WS must request exactly v=2");
        assert!(
            audit.browser_headers_valid,
            "Origin/Host/User-Agent must reach the upgrade"
        );
        assert!(
            audit.credentials_absent,
            "loopback must receive no credentials"
        );
        assert!(
            audit.nonce_verified,
            "raw nonce proof must be verified before advancing"
        );
        assert_eq!(
            audit.ticket_requests, ticket_requests,
            "no REST retry is allowed"
        );
        if ticket_requests > 0 {
            assert!(
                audit.ticket_headers_valid,
                "ticket headers must match the anonymous browser request"
            );
            assert!(
                audit.ticket_body_valid,
                "REST body must contain only the ticket"
            );
        }
    }
}

fn encrypt(public: &RsaPublicKey, bytes: &[u8]) -> String {
    STANDARD.encode(
        public
            .encrypt(&mut OsRng, Oaep::new::<Sha256>(), bytes)
            .unwrap(),
    )
}
async fn send(socket: &mut WebSocket, value: Value) -> FixtureResult<()> {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .map_err(|_| "mock WS send failed")
}
async fn hello(socket: &mut WebSocket, state: &MockState) -> FixtureResult<()> {
    send(
        socket,
        json!({"op":"hello", "heartbeat_interval":250, "timeout_ms":state.lifetime_ms}),
    )
    .await
}
async fn next_json(socket: &mut WebSocket, state: &MockState) -> FixtureResult<Value> {
    loop {
        match socket.recv().await {
            Some(Ok(Message::Text(text))) => {
                let value: Value =
                    serde_json::from_str(&text).map_err(|_| "invalid client JSON")?;
                if value["op"] == "heartbeat" {
                    state.audit.lock().unwrap().heartbeat_count += 1;
                    send(socket, json!({"op":"heartbeat_ack"})).await?;
                    continue;
                }
                return Ok(value);
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return Err("client disconnected before completing handshake"),
        }
    }
}
async fn upgrade(
    State(state): State<Arc<MockState>>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> impl IntoResponse {
    {
        let mut audit = state.audit.lock().unwrap();
        audit.ws_connections += 1;
        audit.browser_headers_valid = headers
            .get("origin")
            .is_some_and(|v| v == "https://discord.com")
            && headers
                .get("host")
                .is_some_and(|v| v.to_str().is_ok_and(|h| h.starts_with("127.0.0.1:")))
            && headers
                .get("user-agent")
                .is_some_and(|v| v.to_str().is_ok_and(|ua| ua.starts_with("Mozilla/5.0")));
        audit.v2_query_valid = query.len() == 1 && query.get("v").is_some_and(|v| v == "2");
        audit.credentials_absent &=
            !headers.contains_key("authorization") && !headers.contains_key("cookie");
    }
    if matches!(state.scenario, Scenario::RejectUpgrade) {
        return (
            StatusCode::FORBIDDEN,
            [("set-cookie", "synthetic-cookie")],
            "synthetic-secret-body",
        )
            .into_response();
    }
    upgrade
        .on_upgrade(move |socket| async move {
            let result = run_socket(socket, &state).await;
            let _ = state.ws_done.send(result).await;
        })
        .into_response()
}
async fn run_socket(mut socket: WebSocket, state: &MockState) -> FixtureResult<()> {
    if matches!(state.order, HelloOrder::HelloFirst) {
        hello(&mut socket, state).await?;
    }
    // InitFirst deliberately withholds hello until init arrives. A client that
    // waits for hello here deadlocks and fails the bounded test.
    let init = next_json(&mut socket, state).await?;
    if init["op"] != "init" {
        return Err("expected init on WS open");
    }
    if matches!(state.scenario, Scenario::CloseBeforeHello) {
        socket
            .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                code: 4000,
                reason: "synthetic-secret-ticket-token".into(),
            })))
            .await
            .map_err(|_| "close fixture failed")?;
        return Ok(());
    }
    let der = STANDARD
        .decode(init["encoded_public_key"].as_str().ok_or("missing SPKI")?)
        .map_err(|_| "invalid base64 SPKI")?;
    let public = RsaPublicKey::from_public_key_der(&der).map_err(|_| "invalid DER SPKI")?;
    if public.n().bits() != 2048 || public.e() != &rsa::BigUint::from(65537_u32) {
        return Err("expected 2048-bit RSA with exponent 65537");
    }
    let fingerprint = URL_SAFE_NO_PAD.encode(Sha256::digest(&der));
    {
        let mut audit = state.audit.lock().unwrap();
        audit.public = Some(public.clone());
        audit.fingerprint = Some(fingerprint.clone());
    }
    if matches!(state.order, HelloOrder::InitFirst) {
        hello(&mut socket, state).await?;
    }
    send(
        &mut socket,
        json!({"op":"nonce_proof", "encrypted_nonce":encrypt(&public, NONCE)}),
    )
    .await?;
    let proof = next_json(&mut socket, state).await?;
    if proof["op"] != "nonce_proof"
        || proof["nonce"].as_str() != Some(URL_SAFE_NO_PAD.encode(NONCE).as_str())
    {
        return Err("expected raw decrypted nonce in base64url without padding");
    }
    state.audit.lock().unwrap().nonce_verified = true;
    let advertised = if matches!(state.scenario, Scenario::InvalidFingerprint) {
        // Well-formed SHA-256-sized base64url, but for a different SPKI.
        URL_SAFE_NO_PAD.encode(Sha256::digest(b"different synthetic public key"))
    } else {
        fingerprint
    };
    send(
        &mut socket,
        json!({"op":"pending_remote_init", "fingerprint":advertised}),
    )
    .await?;
    match state.scenario {
        Scenario::InvalidFingerprint | Scenario::AwaitLocalCancel | Scenario::Expiry => {}
        Scenario::RemoteCancel => send(&mut socket, json!({"op":"cancel"})).await?,
        _ => {
            send(&mut socket, json!({"op":"pending_ticket", "encrypted_user_payload":encrypt(&public, USER_PAYLOAD)})).await?;
            send(&mut socket, json!({"op":"pending_login", "ticket":TICKET})).await?;
            if matches!(state.scenario, Scenario::CloseAfterTicket) {
                socket
                    .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: 1000,
                        reason: "synthetic normal close".into(),
                    })))
                    .await
                    .map_err(|_| "close failed")?;
                return Ok(());
            }
            if matches!(state.scenario, Scenario::EofAfterTicket) {
                return Ok(());
            }
        }
    }
    // A timeout may drop TCP without a WS close frame. Both are terminal; any
    // further protocol action except heartbeat is a fixture failure.
    while let Some(Ok(message)) = socket.recv().await {
        match message {
            Message::Text(text) => {
                let value: Value =
                    serde_json::from_str(&text).map_err(|_| "invalid client JSON")?;
                if value["op"] != "heartbeat" {
                    return Err("unexpected action after terminal fixture frame");
                }
                state.audit.lock().unwrap().heartbeat_count += 1;
                if send(&mut socket, json!({"op":"heartbeat_ack"}))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => {}
            _ => return Err("unexpected binary client frame"),
        }
    }
    Ok(())
}
async fn login(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Json(body): Json<Value>,
) -> axum::response::Response {
    let public = {
        let mut audit = state.audit.lock().unwrap();
        audit.ticket_requests += 1;
        audit.ticket_body_valid = body == json!({"ticket":TICKET});
        audit.ticket_headers_valid = headers
            .get("origin")
            .is_some_and(|h| h == "https://discord.com")
            && headers
                .get("referer")
                .is_some_and(|h| h == "https://discord.com/login")
            && headers
                .get("content-type")
                .is_some_and(|h| h == "application/json")
            && headers.get("user-agent").is_some_and(|h| {
                h.to_str()
                    .is_ok_and(|v| v == discord_native_egui::captcha_protocol::AUTH_USER_AGENT)
            });
        audit.credentials_absent &=
            !headers.contains_key("authorization") && !headers.contains_key("cookie");
        audit
            .public
            .clone()
            .expect("REST must follow the RSA handshake")
    };
    state.rest_started.notify_one();
    if matches!(state.scenario, Scenario::ForeignRedirect) {
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [(
                "location",
                "https://discord.com/api/v10/users/@me/remote-auth/login",
            )],
        )
            .into_response();
    }
    if matches!(state.scenario, Scenario::TicketRedirect) && uri.path().starts_with("/api/v10/") {
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [("location", "/api/v9/users/@me/remote-auth/login")],
        )
            .into_response();
    }
    if uri.path().starts_with("/api/v10/")
        && matches!(
            state.scenario,
            Scenario::Fallback400
                | Scenario::Fallback404
                | Scenario::V9Reject
                | Scenario::V9Captcha
        )
    {
        let status = if matches!(state.scenario, Scenario::Fallback400) {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::NOT_FOUND
        };
        return (status, Json(json!({"code":1234}))).into_response();
    }
    if uri.path().starts_with("/api/v9/") && matches!(state.scenario, Scenario::V9Reject) {
        return (StatusCode::BAD_REQUEST, Json(json!({"code":5678}))).into_response();
    }
    if matches!(
        state.scenario,
        Scenario::InteractiveCaptcha
            | Scenario::InteractiveReject
            | Scenario::InteractiveInvalidResponse
    ) {
        let solved = headers.get("x-captcha-key").is_some();
        if solved {
            assert!(headers["x-captcha-key"] == "synthetic-human-proof");
            assert!(headers["x-captcha-rqtoken"] == "synthetic-rq-token");
            assert!(headers["x-captcha-session-id"] == "synthetic-captcha-session");
            if matches!(state.scenario, Scenario::InteractiveInvalidResponse) {
                return (StatusCode::BAD_REQUEST, Json(json!({"captcha_key":["invalid-response", "synthetic-sensitive-message"],"captcha_sitekey":"synthetic-sitekey","captcha_rqdata":"synthetic-new-challenge-must-not-be-solved-automatically"}))).into_response();
            }
            if matches!(state.scenario, Scenario::InteractiveCaptcha) {
                return (
                    StatusCode::OK,
                    Json(json!({"encrypted_token":encrypt(&public,TOKEN.as_bytes())})),
                )
                    .into_response();
            }
        }
        return (StatusCode::BAD_REQUEST,Json(json!({"captcha_key":["captcha-required"],"captcha_service":"hcaptcha","captcha_sitekey":"synthetic-sitekey","captcha_rqdata":"synthetic-sensitive-rqdata","captcha_rqtoken":"synthetic-rq-token","captcha_session_id":"synthetic-captcha-session","should_serve_invisible":true}))).into_response();
    }
    let encrypted = if matches!(state.scenario, Scenario::InvalidEncryptedToken) {
        STANDARD.encode([0u8; 256])
    } else {
        encrypt(&public, TOKEN.as_bytes())
    };
    match state.scenario {
        // Include an encrypted-token decoy: policy checks must take precedence
        // even if a response also contains otherwise usable session material.
        Scenario::Captcha => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "captcha_key":["synthetic-sensitive-challenge-detail"],
                "captcha_sitekey":"synthetic-sitekey", "encrypted_token":encrypted,
            })),
        ),
        Scenario::NullChallengeFields => (StatusCode::OK,Json(json!({"encrypted_token":encrypted,"captcha_key":null,"captcha_sitekey":null,"mfa":null}))),
        Scenario::EmptyChallengeFields => (StatusCode::OK,Json(json!({"encrypted_token":encrypted,"captcha_key":[],"captcha_sitekey":"","mfa":false}))),
        Scenario::MalformedChallengeFields => (StatusCode::OK,Json(json!({"encrypted_token":encrypted,"captcha_key":{"unexpected":"synthetic"}}))),
        Scenario::V9Captcha => (StatusCode::BAD_REQUEST,Json(json!({"encrypted_token":encrypted,"captcha_key":["synthetic-sensitive-challenge-detail"],"captcha_sitekey":"synthetic-sitekey"}))),
        Scenario::Mfa => (
            StatusCode::OK,
            Json(json!({"mfa":true, "encrypted_token":encrypted})),
        ),
        Scenario::DelayedToken => {
            tokio::select! {
                _ = state.shutdown.notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(3)) => {},
            }
            (StatusCode::OK, Json(json!({"encrypted_token":encrypted})))
        }
        _ => (StatusCode::OK, Json(json!({"encrypted_token":encrypted}))),
    }
    .into_response()
}

async fn next_event(handle: &mut RemoteAuthHandle) -> AuthEvent {
    loop {
        let event = timeout(TEST_TIMEOUT, handle.events.recv())
            .await
            .expect("Remote Auth event timed out")
            .expect("Remote Auth ended before the expected event");
        if !matches!(event, AuthEvent::Phase(_)) {
            return event;
        }
    }
}
async fn remaining_events(handle: &mut RemoteAuthHandle) -> Vec<AuthEvent> {
    timeout(TEST_TIMEOUT, async {
        let mut events = Vec::new();
        while let Some(event) = handle.events.recv().await {
            if !matches!(event, AuthEvent::Phase(_)) {
                events.push(event);
            }
        }
        events
    })
    .await
    .expect("Remote Auth event stream did not terminate")
}
fn expect_failure(events: &[AuthEvent], expected: fn(&AuthError) -> bool) {
    assert!(
        matches!(events, [AuthEvent::Failed(error)] if expected(&error.error)),
        "expected one sanitized failure, no Authenticated event or retry"
    );
}
async fn expect_qr(mock: &Mock, handle: &mut RemoteAuthHandle) {
    let AuthEvent::QrFingerprint(fingerprint) = next_event(handle).await else {
        panic!("expected verified QR fingerprint");
    };
    assert_eq!(fingerprint.len(), 43);
    assert_eq!(
        Some(&fingerprint),
        mock.state.audit.lock().unwrap().fingerprint.as_ref()
    );
}
async fn expect_scan(handle: &mut RemoteAuthHandle) {
    let AuthEvent::Scanned(user) = next_event(handle).await else {
        panic!("expected synthetic scanned user");
    };
    assert!(
        user.id == "42" && user.username == "Synthetic: local user",
        "synthetic user payload must preserve colons in the username"
    );
}
async fn successful_flow(order: HelloOrder) {
    let mut mock = Mock::start(Scenario::Success, order, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    let AuthEvent::Authenticated(session) = next_event(&mut handle).await else {
        panic!("expected AuthSession event");
    };
    // Use boolean comparison so a regression never prints session contents.
    assert!(
        session.token() == TOKEN,
        "RSA-OAEP token decryption must preserve the synthetic token"
    );
    assert!(
        format!("{session:?}") == "AuthSession { token: [REDACTED], .. }",
        "AuthSession Debug must redact the token"
    );
    assert!(
        remaining_events(&mut handle).await.is_empty(),
        "Authenticated must be terminal"
    );
    mock.finish(1).await;
}

#[tokio::test]
async fn rsa_nonce_fingerprint_scan_ticket_and_redacted_session_with_init_before_hello() {
    successful_flow(HelloOrder::InitFirst).await;
}
#[tokio::test]
async fn server_hello_before_init_also_completes_the_v2_handshake() {
    successful_flow(HelloOrder::HelloFirst).await;
}
#[tokio::test]
async fn invalid_fingerprint_fails_before_qr_scan_or_ticket_exchange() {
    let mut mock = Mock::start(Scenario::InvalidFingerprint, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_failure(&remaining_events(&mut handle).await, |e| {
        matches!(e, AuthError::Crypto)
    });
    mock.finish(0).await;
}
async fn verification_fails_closed(scenario: Scenario) {
    let mut mock = Mock::start(scenario, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    let events = remaining_events(&mut handle).await;
    expect_failure(&events, |e| {
        matches!(e, AuthError::CaptchaRequired(_) | AuthError::MfaRequired(_))
    });
    let AuthEvent::Failed(error) = &events[0] else {
        unreachable!()
    };
    assert!(
        !error
            .to_string()
            .contains("synthetic-sensitive-challenge-detail")
    );
    assert!(!format!("{error:?}").contains(TOKEN));
    mock.finish(1).await;
}
#[tokio::test]
async fn captcha_fails_closed_without_token_event_bypass_or_retry() {
    verification_fails_closed(Scenario::Captcha).await;
}
#[tokio::test]
async fn mfa_fails_closed_even_with_http_success_and_encrypted_token() {
    verification_fails_closed(Scenario::Mfa).await;
}
#[tokio::test]
async fn remote_cancel_closes_without_authentication_or_rest() {
    let mut mock = Mock::start(Scenario::RemoteCancel, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    assert!(matches!(
        remaining_events(&mut handle).await.as_slice(),
        [AuthEvent::Closed]
    ));
    mock.finish(0).await;
}
#[tokio::test]
async fn local_cancel_closes_without_authentication_or_rest() {
    let mut mock = Mock::start(Scenario::AwaitLocalCancel, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    handle.cancel();
    assert!(matches!(
        remaining_events(&mut handle).await.as_slice(),
        [AuthEvent::Closed]
    ));
    mock.finish(0).await;
}
#[tokio::test]
async fn expiry_fails_with_timeout_despite_acknowledged_heartbeats() {
    let mut mock = Mock::start(Scenario::Expiry, HelloOrder::InitFirst, 1_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    expect_failure(&remaining_events(&mut handle).await, |e| {
        matches!(e, AuthError::Timeout)
    });
    mock.finish(0).await;
    assert!(
        mock.state.audit.lock().unwrap().heartbeat_count >= 2,
        "expiry must be exercised with functioning heartbeats"
    );
}
#[tokio::test]
async fn local_cancel_during_rest_exchange_cannot_publish_a_late_session() {
    let mut mock = Mock::start(Scenario::DelayedToken, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    timeout(TEST_TIMEOUT, mock.state.rest_started.notified())
        .await
        .expect("expected REST exchange");
    handle.cancel();
    assert!(matches!(
        remaining_events(&mut handle).await.as_slice(),
        [AuthEvent::Closed]
    ));
    mock.finish(1).await;
}
#[tokio::test]
async fn expiry_during_rest_exchange_cannot_publish_a_late_session() {
    let mut mock = Mock::start(Scenario::DelayedToken, HelloOrder::InitFirst, 1_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    timeout(TEST_TIMEOUT, mock.state.rest_started.notified())
        .await
        .expect("expected REST exchange");
    expect_failure(&remaining_events(&mut handle).await, |e| {
        matches!(e, AuthError::Timeout)
    });
    mock.finish(1).await;
}

#[tokio::test]
async fn upgrade_403_reports_exact_sanitized_phase_without_retry_or_body() {
    let mock = Mock::start(Scenario::RejectUpgrade, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    let events = remaining_events(&mut handle).await;
    let [AuthEvent::Failed(failure)] = events.as_slice() else {
        panic!("expected failure before QR")
    };
    assert_eq!(failure.phase, AuthPhase::WsUpgrade);
    assert_eq!(failure.error, AuthError::UpgradeStatus(403));
    assert!(failure.ui_message().contains("fase: ws_upgrade_status_403"));
    assert!(!format!("{failure:?} {}", failure.ui_message()).contains("synthetic"));
    let audit = mock.state.audit.lock().unwrap();
    assert_eq!(audit.ws_connections, 1);
    assert_eq!(audit.ticket_requests, 0);
    assert!(audit.browser_headers_valid && audit.credentials_absent);
}

#[tokio::test]
async fn ticket_307_redirect_keeps_post_and_only_ticket_on_exact_local_route() {
    let mut mock = Mock::start(Scenario::TicketRedirect, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    assert!(matches!(
        next_event(&mut handle).await,
        AuthEvent::Authenticated(_)
    ));
    assert!(remaining_events(&mut handle).await.is_empty());
    mock.finish(2).await;
}

#[tokio::test]
async fn ticket_redirect_to_official_origin_is_denied_before_any_external_request() {
    let mut mock = Mock::start(Scenario::ForeignRedirect, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    let events = remaining_events(&mut handle).await;
    expect_failure(&events, |error| matches!(error, AuthError::Origin));
    let [AuthEvent::Failed(failure)] = events.as_slice() else {
        unreachable!()
    };
    assert_eq!(failure.phase, AuthPhase::TicketExchangeHttp);
    mock.finish(1).await;
}

#[tokio::test]
async fn early_ws_close_exposes_hello_phase_and_numeric_code_only() {
    let mut mock = Mock::start(Scenario::CloseBeforeHello, HelloOrder::InitFirst, 20_000).await;
    let mut handle = remote_auth::start(mock.policy.clone());
    let events = remaining_events(&mut handle).await;
    let [AuthEvent::Failed(failure)] = events.as_slice() else {
        panic!("expected failure before QR")
    };
    assert_eq!(failure.phase, AuthPhase::WsHello);
    assert_eq!(failure.error, AuthError::ClosedCode(4000));
    assert!(failure.ui_message().contains("fase: ws_hello"));
    assert!(failure.ui_message().contains("ws_close_4000"));
    assert!(!format!("{failure:?} {}", failure.ui_message()).contains("synthetic"));
    timeout(TEST_TIMEOUT, mock.ws_done.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let audit = mock.state.audit.lock().unwrap();
    assert_eq!(audit.ws_connections, 1);
    assert_eq!(audit.ticket_requests, 0);
}

#[tokio::test]
async fn close_1000_and_eof_after_pending_login_cannot_cancel_ticket_exchange() {
    for scenario in [Scenario::CloseAfterTicket, Scenario::EofAfterTicket] {
        let mut mock = Mock::start(scenario, HelloOrder::InitFirst, 20000).await;
        let mut handle = remote_auth::start(mock.policy.clone());
        expect_qr(&mock, &mut handle).await;
        expect_scan(&mut handle).await;
        assert!(matches!(
            next_event(&mut handle).await,
            AuthEvent::Authenticated(_)
        ));
        assert!(remaining_events(&mut handle).await.is_empty());
        mock.finish(1).await;
    }
}
#[tokio::test]
async fn ticket_v10_400_or_404_falls_back_once_to_v9_with_same_anonymous_headers() {
    for scenario in [Scenario::Fallback400, Scenario::Fallback404] {
        let mut mock = Mock::start(scenario, HelloOrder::InitFirst, 20000).await;
        let mut handle = remote_auth::start(mock.policy.clone());
        expect_qr(&mock, &mut handle).await;
        expect_scan(&mut handle).await;
        assert!(matches!(
            next_event(&mut handle).await,
            AuthEvent::Authenticated(_)
        ));
        assert!(remaining_events(&mut handle).await.is_empty());
        mock.finish(2).await;
    }
}
#[tokio::test]
async fn ticket_fallback_is_bounded_and_token_decryption_has_distinct_sanitized_phase() {
    for scenario in [Scenario::V9Reject, Scenario::InvalidEncryptedToken] {
        let mut mock = Mock::start(scenario, HelloOrder::InitFirst, 20000).await;
        let mut handle = remote_auth::start(mock.policy.clone());
        expect_qr(&mock, &mut handle).await;
        expect_scan(&mut handle).await;
        let events = remaining_events(&mut handle).await;
        let [AuthEvent::Failed(failure)] = events.as_slice() else {
            panic!("expected post-QR failure")
        };
        if matches!(scenario, Scenario::V9Reject) {
            assert_eq!(failure.phase, AuthPhase::TicketExchangeHttp);
            assert_eq!(failure.error, AuthError::HttpStatus(400));
        } else {
            assert_eq!(failure.phase, AuthPhase::TokenDecrypt);
            assert_eq!(failure.error, AuthError::Crypto);
        }
        mock.finish(if matches!(scenario, Scenario::V9Reject) {
            2
        } else {
            1
        })
        .await;
    }
}

#[tokio::test]
async fn optional_null_or_empty_challenge_fields_allow_real_rsa_token_decryption() {
    for scenario in [
        Scenario::NullChallengeFields,
        Scenario::EmptyChallengeFields,
    ] {
        let mut mock = Mock::start(scenario, HelloOrder::InitFirst, 20000).await;
        let mut handle = remote_auth::start(mock.policy.clone());
        expect_qr(&mock, &mut handle).await;
        expect_scan(&mut handle).await;
        let AuthEvent::Authenticated(session) = next_event(&mut handle).await else {
            panic!("optional fields must not fabricate verification")
        };
        assert!(session.token() == TOKEN);
        assert!(remaining_events(&mut handle).await.is_empty());
        mock.finish(1).await;
    }
}
#[tokio::test]
async fn malformed_markers_and_v9_captcha_keep_authentication_closed() {
    for scenario in [Scenario::MalformedChallengeFields, Scenario::V9Captcha] {
        let mut mock = Mock::start(scenario, HelloOrder::InitFirst, 20000).await;
        let mut handle = remote_auth::start(mock.policy.clone());
        expect_qr(&mock, &mut handle).await;
        expect_scan(&mut handle).await;
        let events = remaining_events(&mut handle).await;
        let [AuthEvent::Failed(failure)] = events.as_slice() else {
            panic!("must fail without authenticated event")
        };
        if matches!(scenario, Scenario::MalformedChallengeFields) {
            assert_eq!(failure.error, AuthError::ParseData);
        } else {
            assert_eq!(failure.error, AuthError::CaptchaRequired(400));
        }
        assert!(!format!("{failure:?} {}", failure.ui_message()).contains("synthetic"));
        mock.finish(if matches!(scenario, Scenario::V9Captcha) {
            2
        } else {
            1
        })
        .await;
    }
}

fn fake_helper(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("work/captcha/fixtures")
        .join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let script = root.join("helper.py");
    let source = format!(
        r#"#!/usr/bin/python3
import json,sys,os,subprocess
from pathlib import Path
root=Path({root:?})
c=json.load(sys.stdin)
assert c['serve_invisible'] is True
assert c['rqdata']=='synthetic-sensitive-rqdata'
(root/'helper.pid').write_text(str(os.getpid()))
child=subprocess.Popen(['/bin/sleep','30'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
(root/'child.pid').write_text(str(child.pid))
print(json.dumps({{'version':1,'nonce':c['nonce'],'token':'synthetic-human-proof','error':None}}),flush=True)
"#,
        root = root.to_string_lossy()
    );
    std::fs::write(&script, source).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    for file in ["helper.pid", "child.pid"] {
        let _ = std::fs::remove_file(root.join(file));
    }
    (script, root)
}
fn active_pid(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| s.rsplit_once(") ").map(|(_, t)| t.starts_with('Z')))
        .is_some_and(|z| !z)
}
#[tokio::test]
async fn manual_captcha_replays_same_ticket_then_real_rsa_gateway_ready_after_helper_exit() {
    use discord_native_egui::{gateway::GatewayClient, protocol::GatewayEvent, state::AppState};
    let mut mock = Mock::start(Scenario::InteractiveCaptcha, HelloOrder::InitFirst, 20000).await;
    let (helper, dir) = fake_helper("success");
    let mut handle = remote_auth::start_interactive_loopback(mock.policy.clone(), helper).unwrap();
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    assert!(matches!(
        next_event(&mut handle).await,
        AuthEvent::CaptchaReady
    ));
    assert!(!dir.join("helper.pid").exists());
    assert_eq!(mock.state.audit.lock().unwrap().ticket_requests, 1);
    assert!(handle.open_captcha());
    let AuthEvent::Authenticated(session) = next_event(&mut handle).await else {
        panic!("expected server-confirmed authentication")
    };
    for file in ["helper.pid", "child.pid"] {
        let pid = std::fs::read_to_string(dir.join(file)).unwrap();
        assert!(
            !active_pid(&pid),
            "helper and detached descendant must end before authenticated event"
        );
    }
    assert!(remaining_events(&mut handle).await.is_empty());
    let base = mock.policy.rest_base();
    let url = format!(
        "ws://{}:{}/gateway",
        base.host_str().unwrap(),
        base.port_or_known_default().unwrap()
    );
    let mut gateway = GatewayClient::connect_from_url(&url, session, 0)
        .await
        .unwrap();
    let mut state = AppState::default();
    loop {
        let event = timeout(TEST_TIMEOUT, gateway.events.recv())
            .await
            .unwrap()
            .unwrap();
        let ready = matches!(&event, GatewayEvent::Ready(_));
        state.apply_gateway(event);
        if ready {
            break;
        }
    }
    assert!(state.locally_authenticated);
    gateway.shutdown().await.unwrap();
    mock.finish(2).await;
    std::fs::remove_dir_all(dir).unwrap();
}
#[tokio::test]
async fn helper_response_never_authorizes_login_when_discord_rejects_the_proof() {
    let mut mock = Mock::start(Scenario::InteractiveReject, HelloOrder::InitFirst, 20000).await;
    let (helper, dir) = fake_helper("rejected");
    let mut handle = remote_auth::start_interactive_loopback(mock.policy.clone(), helper).unwrap();
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    assert!(matches!(
        next_event(&mut handle).await,
        AuthEvent::CaptchaReady
    ));
    assert!(handle.open_captcha());
    let events = remaining_events(&mut handle).await;
    expect_failure(&events, |error| {
        matches!(error, AuthError::CaptchaRejected(400))
    });
    mock.finish(2).await;
    std::fs::remove_dir_all(dir).unwrap();
}
#[tokio::test]
async fn cancelling_pending_manual_captcha_drops_ticket_without_launch_or_retry() {
    let mut mock = Mock::start(Scenario::InteractiveCaptcha, HelloOrder::InitFirst, 20000).await;
    let (helper, dir) = fake_helper("cancelled");
    let mut handle = remote_auth::start_interactive_loopback(mock.policy.clone(), helper).unwrap();
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    assert!(matches!(
        next_event(&mut handle).await,
        AuthEvent::CaptchaReady
    ));
    handle.cancel();
    assert!(matches!(
        remaining_events(&mut handle).await.as_slice(),
        [AuthEvent::Closed]
    ));
    assert!(!dir.join("helper.pid").exists());
    mock.finish(1).await;
    std::fs::remove_dir_all(dir).unwrap();
}
#[tokio::test]
async fn cancelling_running_captcha_helper_reaps_it_before_closing_auth() {
    use std::os::unix::fs::PermissionsExt;
    let mut mock = Mock::start(Scenario::InteractiveCaptcha, HelloOrder::InitFirst, 20000).await;
    let (helper, dir) = fake_helper("cancel-running");
    let source = format!(
        "#!/usr/bin/python3\nimport json,sys,os,time\nfrom pathlib import Path\njson.load(sys.stdin)\nPath({:?}).write_text(str(os.getpid()))\ntime.sleep(30)\n",
        dir.join("helper.pid").to_string_lossy()
    );
    std::fs::write(&helper, source).unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut handle = remote_auth::start_interactive_loopback(mock.policy.clone(), helper).unwrap();
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    assert!(matches!(
        next_event(&mut handle).await,
        AuthEvent::CaptchaReady
    ));
    assert!(handle.open_captcha());
    timeout(TEST_TIMEOUT, async {
        while !dir.join("helper.pid").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await
        }
    })
    .await
    .unwrap();
    let pid = std::fs::read_to_string(dir.join("helper.pid")).unwrap();
    handle.cancel();
    assert!(matches!(
        remaining_events(&mut handle).await.as_slice(),
        [AuthEvent::Closed]
    ));
    timeout(TEST_TIMEOUT, async {
        while active_pid(&pid) {
            tokio::time::sleep(Duration::from_millis(10)).await
        }
    })
    .await
    .unwrap();
    mock.finish(1).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn rejected_manual_proof_reports_allowlisted_reason_without_retrying_or_authenticating() {
    use discord_native_egui::captcha_protocol::CaptchaRejection;
    let mut mock = Mock::start(
        Scenario::InteractiveInvalidResponse,
        HelloOrder::InitFirst,
        20000,
    )
    .await;
    let (helper, dir) = fake_helper("invalid-response");
    let mut handle = remote_auth::start_interactive_loopback(mock.policy.clone(), helper).unwrap();
    expect_qr(&mock, &mut handle).await;
    expect_scan(&mut handle).await;
    assert!(matches!(
        next_event(&mut handle).await,
        AuthEvent::CaptchaReady
    ));
    assert!(handle.open_captcha());
    let events = remaining_events(&mut handle).await;
    expect_failure(&events, |e| {
        matches!(
            e,
            AuthError::CaptchaRejectedReason(400, CaptchaRejection::InvalidResponse)
        )
    });
    let failure = events
        .iter()
        .find_map(|e| {
            if let AuthEvent::Failed(f) = e {
                Some(f)
            } else {
                None
            }
        })
        .unwrap();
    assert!(
        failure
            .ui_message()
            .contains("captcha_rejected_http_400_invalid_response")
    );
    assert!(!failure.ui_message().contains("synthetic"));
    mock.finish(2).await;
    std::fs::remove_dir_all(dir).unwrap();
}
