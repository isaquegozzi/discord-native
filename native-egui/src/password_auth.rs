//! Independent, user-operated password/TOTP/backup login from a static public
//! artifact contract. No account automation, credential import, logs or retries.
//! Network tests use literal loopback only; see email-login-contract.json.
use crate::{
    captcha::{Challenge, Launcher},
    net_policy::NetworkPolicy,
    remote_auth::{AuthError, AuthEvent, AuthFailure, AuthPhase, Control, RemoteAuthHandle},
    rest::AuthSession,
};
use reqwest::{header::HeaderValue, Client};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Methods {
    pub totp: bool,
    pub backup: bool,
}

// Response strings can include credentials, tickets and CAPTCHA payloads.
// Never derive Debug or forward this object to the UI.
struct SecretJson(Value);
impl Drop for SecretJson {
    fn drop(&mut self) {
        fn wipe(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(wipe),
                Value::Object(o) => o.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}
enum Reply {
    Session(AuthSession),
    Mfa {
        ticket: Zeroizing<String>,
        instance: Option<Zeroizing<String>>,
        methods: Methods,
    },
}

pub fn start(
    policy: NetworkPolicy,
    login: Zeroizing<String>,
    password: Zeroizing<String>,
) -> RemoteAuthHandle {
    let launcher = policy.is_live().then(Launcher::installed);
    start_internal(policy, login, password, launcher)
}
fn start_internal(
    policy: NetworkPolicy,
    login: Zeroizing<String>,
    password: Zeroizing<String>,
    launcher: Option<Launcher>,
) -> RemoteAuthHandle {
    let (send, events) = mpsc::channel(8);
    let (stop, mut stopped) = watch::channel(false);
    let (controls, receive) = mpsc::channel(2);
    let task = tokio::spawn(async move {
        let mut phase = AuthPhase::PasswordLogin;
        let result = tokio::select! {
            result=tokio::time::timeout(Duration::from_secs(180),run(&policy,login,password,launcher,send.clone(),receive,&mut phase))=>result.unwrap_or(Err(AuthError::Timeout)),
            _=stopped.changed()=>return,
        };
        if let Err(error) = result {
            let _ = send.try_send(AuthEvent::Failed(AuthFailure { phase, error }));
        }
    });
    RemoteAuthHandle {
        events,
        stop,
        task,
        controls,
    }
}
async fn emit(send: &mpsc::Sender<AuthEvent>, event: AuthEvent) -> Result<(), AuthError> {
    tokio::time::timeout(Duration::from_secs(2), send.send(event))
        .await
        .map_err(|_| AuthError::ConsumerClosed)?
        .map_err(|_| AuthError::ConsumerClosed)
}
fn secret(value: &Value, key: &str, max: usize) -> Result<Option<Zeroizing<String>>, AuthError> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s))
            if !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control) =>
        {
            Ok(Some(Zeroizing::new(s.clone())))
        }
        _ => Err(AuthError::InvalidPayload),
    }
}
fn flag(value: &Value, key: &str) -> Result<bool, AuthError> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(AuthError::InvalidPayload),
    }
}
fn parse_reply(value: &Value) -> Result<Reply, AuthError> {
    if value
        .get("required_actions")
        .is_some_and(|a| !a.is_null() && a.as_array().is_none_or(|a| !a.is_empty()))
        || value
            .get("suspended_user_token")
            .is_some_and(|t| !t.is_null())
    {
        return Err(AuthError::AdditionalVerification);
    }
    if flag(value, "mfa")? {
        if value.get("token").is_some_and(|t| !t.is_null()) {
            return Err(AuthError::InvalidPayload);
        }
        let methods = Methods {
            totp: flag(value, "totp")?,
            backup: flag(value, "backup")?,
        };
        if !methods.totp && !methods.backup {
            return Err(AuthError::UnsupportedMfa);
        }
        return Ok(Reply::Mfa {
            ticket: secret(value, "ticket", 8192)?.ok_or(AuthError::InvalidPayload)?,
            instance: secret(value, "login_instance_id", 1024)?,
            methods,
        });
    }
    let token = secret(value, "token", 8192)?.ok_or(AuthError::InvalidPayload)?;
    AuthSession::with_token(token.to_string())
        .map(Reply::Session)
        .map_err(|_| AuthError::InvalidPayload)
}
fn sensitive(value: &str) -> Result<HeaderValue, AuthError> {
    let mut h = HeaderValue::from_str(value).map_err(|_| AuthError::InvalidPayload)?;
    h.set_sensitive(true);
    Ok(h)
}
fn login_url(policy: &NetworkPolicy, route: &str) -> Result<url::Url, AuthError> {
    if !matches!(route, "auth/login" | "auth/mfa/totp" | "auth/mfa/backup") {
        return Err(AuthError::Origin);
    }
    let url = policy
        .rest_base()
        .join(route)
        .map_err(|_| AuthError::Origin)?;
    policy
        .validate_rest_url(&url)
        .map_err(|_| AuthError::Origin)?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AuthError::Origin);
    }
    Ok(url)
}
async fn exchange(
    policy: &NetworkPolicy,
    http: &Client,
    route: &str,
    body: Zeroizing<Vec<u8>>,
    launcher: Option<&Launcher>,
    send: &mpsc::Sender<AuthEvent>,
    controls: &mut mpsc::Receiver<Control>,
    phase: &mut AuthPhase,
) -> Result<Reply, AuthError> {
    let url = login_url(policy, route)?;
    let original_phase = *phase;
    let mut proof: Option<Zeroizing<String>> = None;
    let mut challenge: Option<Challenge> = None;
    loop {
        let mut request = http
            .post(url.clone())
            .header(reqwest::header::ORIGIN, "https://discord.com")
            .header(reqwest::header::REFERER, "https://discord.com/login")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_vec());
        // No Authorization/cookies/session are accepted by this anonymous client.
        if let Some(p) = proof.as_ref() {
            request = request.header("X-Captcha-Key", sensitive(p)?);
            let c = challenge.as_ref().ok_or(AuthError::State)?;
            if let Some(v) = &c.rqtoken {
                request = request.header("X-Captcha-Rqtoken", sensitive(v)?);
            }
            if let Some(v) = &c.session_id {
                request = request.header("X-Captcha-Session-Id", sensitive(v)?);
            }
        }
        let (status, bytes) = tokio::time::timeout(Duration::from_secs(10), async {
            let mut response = request.send().await.map_err(|_| AuthError::Transport)?;
            let status = response.status();
            let mut bytes = Zeroizing::new(Vec::new());
            while let Some(chunk) = response.chunk().await.map_err(|_| AuthError::Transport)? {
                if bytes.len() + chunk.len() > 16_384 {
                    return Err(AuthError::PayloadTooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok::<_, AuthError>((status, bytes))
        })
        .await
        .map_err(|_| AuthError::Timeout)??;
        if status.is_redirection() {
            return Err(AuthError::Origin);
        }
        let value = SecretJson(serde_json::from_slice::<Value>(&bytes).map_err(|_| {
            if status.is_success() {
                AuthError::InvalidPayload
            } else {
                AuthError::HttpStatus(status.as_u16())
            }
        })?);
        if value.0.get("captcha_key").is_some_and(|v| !v.is_null()) {
            if status.as_u16() != 400 {
                return Err(AuthError::InvalidPayload);
            }
            if proof.is_some() {
                return Err(AuthError::CaptchaRejected(status.as_u16()));
            }
            let c = Challenge::parse(&value.0)?;
            let launcher = launcher.ok_or(AuthError::CaptchaRequired(status.as_u16()))?;
            *phase = AuthPhase::CaptchaWaiting;
            emit(send, AuthEvent::Phase(*phase)).await?;
            emit(send, AuthEvent::CaptchaReady).await?;
            match controls.recv().await {
                Some(Control::OpenCaptcha) => {}
                _ => return Err(AuthError::State),
            }
            *phase = AuthPhase::CaptchaHelper;
            emit(send, AuthEvent::Phase(*phase)).await?;
            // Cleanup is completed by solve() before the sole proof-bearing request.
            proof = Some(launcher.solve(&c).await?);
            challenge = Some(c);
            *phase = AuthPhase::CaptchaSubmit;
            emit(send, AuthEvent::Phase(*phase)).await?;
            continue;
        }
        *phase = original_phase;
        if !status.is_success() {
            if matches!(
                value.0.get("code").and_then(Value::as_u64),
                Some(20011 | 20013 | 40002 | 70007)
            ) {
                return Err(AuthError::AdditionalVerification);
            }
            if matches!(status.as_u16(), 400 | 401) {
                if value.0.get("required_actions").is_some()
                    || value.0.get("suspended_user_token").is_some()
                {
                    return Err(AuthError::AdditionalVerification);
                }
                return Err(if route == "auth/login" {
                    AuthError::InvalidCredentials
                } else {
                    AuthError::InvalidMfaCode
                });
            }
            return Err(AuthError::HttpStatus(status.as_u16()));
        }
        return parse_reply(&value.0);
    }
}
async fn run(
    policy: &NetworkPolicy,
    login: Zeroizing<String>,
    password: Zeroizing<String>,
    launcher: Option<Launcher>,
    send: mpsc::Sender<AuthEvent>,
    mut controls: mpsc::Receiver<Control>,
    phase: &mut AuthPhase,
) -> Result<(), AuthError> {
    if login.trim().is_empty() || login.len() > 1024 || password.is_empty() || password.len() > 4096
    {
        return Err(AuthError::InvalidPayload);
    }
    let http = Client::builder()
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(crate::captcha_protocol::AUTH_USER_AGENT)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| AuthError::Transport)?;
    emit(&send, AuthEvent::Phase(*phase)).await?;
    #[derive(serde::Serialize)]
    struct LoginBody<'a> {
        login: &'a str,
        password: &'a str,
        undelete: bool,
    }
    let body = Zeroizing::new(
        serde_json::to_vec(&LoginBody {
            login: login.trim(),
            password: &password,
            undelete: false,
        })
        .map_err(|_| AuthError::InvalidPayload)?,
    );
    // References serialize once; clear UI inputs and originals as early as possible.
    drop(login);
    drop(password);
    let reply = exchange(
        policy,
        &http,
        "auth/login",
        body,
        launcher.as_ref(),
        &send,
        &mut controls,
        phase,
    )
    .await?;
    match reply {
        Reply::Session(session) => emit(&send, AuthEvent::Authenticated(session)).await,
        Reply::Mfa {
            ticket,
            instance,
            methods,
        } => {
            *phase = AuthPhase::PasswordMfa;
            emit(
                &send,
                AuthEvent::MfaReady {
                    methods,
                    rejected: false,
                },
            )
            .await?;
            loop {
                let Some(Control::SubmitMfa { code, backup }) = controls.recv().await else {
                    return Err(AuthError::State);
                };
                if (backup && !methods.backup) || (!backup && !methods.totp) {
                    return Err(AuthError::UnsupportedMfa);
                }
                let code = code.trim();
                if code.is_empty()
                    || code.len() > 64
                    || code.chars().any(char::is_control)
                    || (!backup && (code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit())))
                {
                    return Err(AuthError::InvalidMfaCode);
                }
                let mut payload = SecretJson(json!({"code":code,"ticket":ticket.as_str()}));
                if let Some(i) = &instance {
                    payload.0["login_instance_id"] = Value::String(i.to_string());
                }
                let body = Zeroizing::new(
                    serde_json::to_vec(&payload.0).map_err(|_| AuthError::InvalidPayload)?,
                );
                drop(payload);
                match exchange(
                    policy,
                    &http,
                    if backup {
                        "auth/mfa/backup"
                    } else {
                        "auth/mfa/totp"
                    },
                    body,
                    launcher.as_ref(),
                    &send,
                    &mut controls,
                    phase,
                )
                .await
                {
                    Ok(Reply::Session(session)) => {
                        return emit(&send, AuthEvent::Authenticated(session)).await
                    }
                    Err(AuthError::InvalidMfaCode) => {
                        emit(
                            &send,
                            AuthEvent::MfaReady {
                                methods,
                                rejected: true,
                            },
                        )
                        .await?
                    }
                    Ok(Reply::Mfa { .. }) => return Err(AuthError::State),
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::{OriginalUri, State},
        http::{HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::post,
        Json, Router,
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    struct Fixture {
        mode: u8,
        login: AtomicUsize,
        totp: AtomicUsize,
        backup: AtomicUsize,
    }
    async fn respond(
        State(f): State<Arc<Fixture>>,
        OriginalUri(uri): OriginalUri,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Response {
        assert!(!headers.contains_key("authorization") && !headers.contains_key("cookie"));
        match uri.path() {
            "/api/v10/auth/login" => {
                let call = f.login.fetch_add(1, Ordering::SeqCst);
                assert_eq!(body["login"], "synthetic@example.invalid");
                assert_eq!(body["password"], "synthetic-password");
                assert_eq!(body["undelete"], false);
                match f.mode {
                    1=>Json(json!({"mfa":true,"ticket":"synthetic-ticket","login_instance_id":"synthetic-instance","totp":true,"backup":true})).into_response(),
                    2=>(StatusCode::BAD_REQUEST,Json(json!({"code":50035,"message":"untrusted-not-for-ui"}))).into_response(),
                    3=>(StatusCode::TOO_MANY_REQUESTS,Json(json!({"retry_after":1.}))).into_response(),
                    4=>(StatusCode::TEMPORARY_REDIRECT,[("location","https://discord.com/api/v10/auth/login")],Json(json!({}))).into_response(),
                    5=>{
                        if call==0{
                            assert!(!headers.contains_key("X-Captcha-Key"));
                            (StatusCode::BAD_REQUEST,Json(json!({"captcha_key":["captcha-required"],"captcha_service":"hcaptcha","captcha_sitekey":"synthetic-sitekey","captcha_rqdata":"synthetic-rqdata","captcha_rqtoken":"synthetic-rqtoken","captcha_session_id":"synthetic-captcha-session"}))).into_response()
                        }else{
                            assert_eq!(call,1,"at most one user-authorized proof submission");
                            assert_eq!(headers.get("X-Captcha-Key").unwrap(),"synthetic-proof");
                            assert_eq!(headers.get("X-Captcha-Rqtoken").unwrap(),"synthetic-rqtoken");
                            assert_eq!(headers.get("X-Captcha-Session-Id").unwrap(),"synthetic-captcha-session");
                            Json(json!({"token":"synthetic-token"})).into_response()
                        }
                    }
                    6=>(StatusCode::OK,"x".repeat(16_385)).into_response(),
                    _=>Json(json!({"token":"synthetic-token"})).into_response(),
                }
            }
            "/api/v10/auth/mfa/totp" => {
                f.totp.fetch_add(1, Ordering::SeqCst);
                assert_eq!(body["ticket"], "synthetic-ticket");
                assert_eq!(body["code"], "000000");
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"code":60008,"message":"untrusted-invalid-code"})),
                )
                    .into_response()
            }
            "/api/v10/auth/mfa/backup" => {
                f.backup.fetch_add(1, Ordering::SeqCst);
                assert_eq!(body["ticket"], "synthetic-ticket");
                assert_eq!(body["code"], "synthetic-backup");
                assert_eq!(body["login_instance_id"], "synthetic-instance");
                Json(json!({"token":"synthetic-token"})).into_response()
            }
            _ => panic!("only the selected loopback routes may be used"),
        }
    }
    async fn server(mode: u8) -> (NetworkPolicy, Arc<Fixture>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(Fixture {
            mode,
            login: AtomicUsize::new(0),
            totp: AtomicUsize::new(0),
            backup: AtomicUsize::new(0),
        });
        let router = Router::new()
            .route("/api/v10/auth/login", post(respond))
            .route("/api/v10/auth/mfa/totp", post(respond))
            .route("/api/v10/auth/mfa/backup", post(respond))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let policy = NetworkPolicy::loopback(&format!(
            "http://{}/api/v10/",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (policy, state, task)
    }
    fn begin(policy: NetworkPolicy) -> RemoteAuthHandle {
        start_internal(
            policy,
            Zeroizing::new("synthetic@example.invalid".into()),
            Zeroizing::new("synthetic-password".into()),
            None,
        )
    }
    async fn next(handle: &mut RemoteAuthHandle) -> AuthEvent {
        loop {
            let e = tokio::time::timeout(Duration::from_secs(3), handle.events.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(e, AuthEvent::Phase(_)) {
                return e;
            }
        }
    }
    #[tokio::test]
    async fn password_loopback_success_has_no_cookie_or_authorization_and_one_request() {
        let (policy, f, server) = server(0).await;
        let mut h = begin(policy);
        let AuthEvent::Authenticated(s) = next(&mut h).await else {
            panic!("expected only synthetic session")
        };
        assert_eq!(s.token(), "synthetic-token");
        assert!(!format!("{s:?}").contains("synthetic-token"));
        assert_eq!(f.login.load(Ordering::SeqCst), 1);
        server.abort();
    }
    #[tokio::test]
    async fn password_loopback_mfa_needs_each_click_and_retains_ticket_for_code_retry() {
        let (policy, f, server) = server(1).await;
        let mut h = begin(policy);
        assert!(matches!(
            next(&mut h).await,
            AuthEvent::MfaReady {
                methods: Methods {
                    totp: true,
                    backup: true
                },
                rejected: false
            }
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), h.events.recv())
                .await
                .is_err()
        );
        assert_eq!(f.totp.load(Ordering::SeqCst), 0);
        assert!(h.submit_mfa(Zeroizing::new("000000".into()), false));
        assert!(matches!(
            next(&mut h).await,
            AuthEvent::MfaReady { rejected: true, .. }
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), h.events.recv())
                .await
                .is_err()
        );
        assert_eq!(f.totp.load(Ordering::SeqCst), 1);
        assert_eq!(f.backup.load(Ordering::SeqCst), 0);
        assert!(h.submit_mfa(Zeroizing::new("synthetic-backup".into()), true));
        assert!(matches!(next(&mut h).await, AuthEvent::Authenticated(_)));
        assert_eq!(f.backup.load(Ordering::SeqCst), 1);
        assert_eq!(f.login.load(Ordering::SeqCst), 1);
        server.abort();
    }
    #[tokio::test]
    async fn password_loopback_rejection_rate_limit_redirect_and_oversize_are_not_retried() {
        for (mode, error) in [
            (2, AuthError::InvalidCredentials),
            (3, AuthError::HttpStatus(429)),
            (4, AuthError::Origin),
            (6, AuthError::PayloadTooLarge),
        ] {
            let (policy, f, server) = server(mode).await;
            let mut h = begin(policy);
            let AuthEvent::Failed(failure) = next(&mut h).await else {
                panic!("expected sanitized rejection")
            };
            assert_eq!(failure.error, error);
            assert!(!failure.ui_message().contains("untrusted-"));
            tokio::time::sleep(Duration::from_millis(15)).await;
            assert_eq!(f.login.load(Ordering::SeqCst), 1);
            server.abort();
        }
    }
    #[tokio::test]
    async fn password_loopback_cancel_drops_waiting_mfa_without_request_or_session() {
        let (policy, f, server) = server(1).await;
        let mut h = begin(policy);
        assert!(matches!(next(&mut h).await, AuthEvent::MfaReady { .. }));
        h.cancel();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), h.events.recv())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            f.totp.load(Ordering::SeqCst) + f.backup.load(Ordering::SeqCst),
            0
        );
        server.abort();
    }
    #[tokio::test]
    async fn password_loopback_captcha_waits_for_manual_open_then_submits_proof_once() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(format!(
                "work/email-login/test-state/{}",
                std::process::id()
            ));
        std::fs::create_dir_all(&root).unwrap();
        let helper = root.join("fixture-helper.py");
        let marker = root.join("opened");
        let script=format!("#!/usr/bin/python3\nimport json,sys\nfrom pathlib import Path\nv=json.loads(sys.stdin.readline())\nassert set(v)=={{'version','nonce','sitekey','rqdata','serve_invisible','timeout_seconds'}}\nassert v['sitekey']=='synthetic-sitekey'\nPath({:?}).write_text('synthetic-helper-opened')\nprint(json.dumps({{'version':1,'nonce':v['nonce'],'token':'synthetic-proof','error':None}}),flush=True)\n",marker.to_str().unwrap());
        std::fs::write(&helper, script).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (policy, f, server) = server(5).await;
        let mut h = start_internal(
            policy,
            Zeroizing::new("synthetic@example.invalid".into()),
            Zeroizing::new("synthetic-password".into()),
            Some(Launcher::loopback_fixture(helper)),
        );
        assert!(matches!(next(&mut h).await, AuthEvent::CaptchaReady));
        assert!(!marker.exists());
        assert_eq!(f.login.load(Ordering::SeqCst), 1);
        assert!(h.open_captcha());
        assert!(matches!(next(&mut h).await, AuthEvent::Authenticated(_)));
        assert!(marker.exists());
        assert_eq!(f.login.load(Ordering::SeqCst), 2);
        drop(h);
        server.abort();
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn password_schema_and_routes_reject_incomplete_or_contradictory_challenges() {
        for value in [
            json!({"mfa":true,"totp":true}),
            json!({"mfa":true,"ticket":"x","webauthn":true}),
            json!({"mfa":true,"ticket":"x","totp":true,"token":"must-not-be-used"}),
            json!({"token":"x","required_actions":["untrusted-action"]}),
            json!({"token":"x","mfa":"yes"}),
        ] {
            assert!(parse_reply(&value).is_err());
        }
        let p = NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap();
        for route in [
            "https://discord.com/api/v10/auth/login",
            "auth/login?x=1",
            "../auth/login",
            "auth/mfa/sms",
            "users/@me",
        ] {
            assert!(login_url(&p, route).is_err());
        }
    }
}
