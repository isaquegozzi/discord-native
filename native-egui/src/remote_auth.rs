//! Independent Remote Auth v2 subset from the retained public login artifact.
//! See remote-auth-contract.json. Internal flow; not a public OAuth2 guarantee.
//! No logs, traces, automatic retries or credential import. Tests use loopback.
use crate::{model::User, net_policy::NetworkPolicy, rest::AuthSession};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use futures_util::{SinkExt, StreamExt};
use rsa::{pkcs8::EncodePublicKey, rand_core::OsRng, Oaep, RsaPrivateKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::{
    sync::{mpsc, watch},
    time::{timeout, Instant},
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{
            header::{HOST, ORIGIN, USER_AGENT},
            HeaderValue, Request,
        },
        protocol::WebSocketConfig,
        Message,
    },
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("authentication transport unavailable")]
    Transport,
    #[error("HTTP request returned status {0}")]
    HttpStatus(u16),
    #[error("JSON syntax error")]
    ParseSyntax,
    #[error("JSON field type/schema error")]
    ParseData,
    #[error("JSON unexpected EOF")]
    ParseEof,
    #[error("Gateway payload exceeds the receive ceiling")]
    PayloadTooLarge,
    #[error("invalid session transition")]
    State,
    #[error("consumer backpressure")]
    Backpressure,
    #[error("WebSocket upgrade rejected with HTTP status {0}")]
    UpgradeStatus(u16),
    #[error("WebSocket closed with status {0}")]
    ClosedCode(u16),
    #[error("authentication expired or heartbeat was not acknowledged")]
    Timeout,
    #[error("invalid authentication state or payload")]
    InvalidPayload,
    #[error("authentication origin is not permitted")]
    Origin,
    #[error("authentication cryptographic verification failed")]
    Crypto,
    #[error("additional official verification is required; no bypass or retry was attempted")]
    AdditionalVerification,
    #[error("official CAPTCHA required (HTTP {0}); manual verification only")]
    CaptchaRequired(u16),
    #[error("official MFA required (HTTP {0}); manual verification only")]
    MfaRequired(u16),
    #[error("CAPTCHA provider unsupported or incomplete")]
    CaptchaUnsupported,
    #[error("CAPTCHA helper unavailable")]
    CaptchaHelperUnavailable,
    #[error("CAPTCHA helper pipe protocol failed")]
    CaptchaHelperProtocol,
    #[error("CAPTCHA helper initialization/runtime failed: {0}")]
    CaptchaHelperFailure(crate::captcha_protocol::HelperFailure),
    #[error("CAPTCHA helper exited with code {0}")]
    CaptchaHelperExit(i32),
    #[error("CAPTCHA helper terminated by signal {0}")]
    CaptchaHelperSignal(i32),
    #[error("CAPTCHA helper processes did not stop")]
    CaptchaHelperCleanup,
    #[error("CAPTCHA cancelled")]
    CaptchaCancelled,
    #[error("CAPTCHA response rejected with HTTP {0}")]
    CaptchaRejected(u16),
    #[error("CAPTCHA response rejected with HTTP {0}: {1}")]
    CaptchaRejectedReason(u16, crate::captcha_protocol::CaptchaRejection),
    #[error("authentication request was rejected")]
    Rejected,
    #[error("authentication consumer stopped")]
    ConsumerClosed,
    #[error("email or password was rejected")]
    InvalidCredentials,
    #[error("MFA code was rejected")]
    InvalidMfaCode,
    #[error("requested MFA method is unsupported")]
    UnsupportedMfa,
}
pub type Result<T> = std::result::Result<T, AuthError>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthPhase {
    PasswordLogin,
    PasswordMfa,
    OriginPolicy,
    WsUpgrade,
    WsHello,
    RsaInit,
    NonceProof,
    PendingRemoteInit,
    PendingTicket,
    PendingLogin,
    TicketExchange,
    PendingLoginReceived,
    TicketExchangeHttp,
    TokenDecrypt,
    GatewayDiscover,
    GatewayWsConnect,
    GatewayHelloIdentify,
    GatewayReadyFrame,
    GatewayReadyParse,
    UiSessionTransition,
    CaptchaWaiting,
    CaptchaHelper,
    CaptchaSubmit,
}
impl AuthPhase {
    pub fn code(self) -> &'static str {
        match self {
            Self::PasswordLogin => "password_login",
            Self::PasswordMfa => "password_mfa",
            Self::OriginPolicy => "origin_policy",
            Self::WsUpgrade => "ws_upgrade",
            Self::WsHello => "ws_hello",
            Self::RsaInit => "rsa_init",
            Self::NonceProof => "nonce_proof",
            Self::PendingRemoteInit => "pending_remote_init",
            Self::PendingTicket => "pending_ticket",
            Self::PendingLogin => "pending_login",
            Self::TicketExchange => "ticket_exchange",
            Self::PendingLoginReceived => "pending_login_received",
            Self::TicketExchangeHttp => "ticket_exchange_http",
            Self::TokenDecrypt => "token_decrypt",
            Self::GatewayDiscover => "gateway_discover",
            Self::GatewayWsConnect => "gateway_ws_connect",
            Self::GatewayHelloIdentify => "gateway_hello_identify",
            Self::GatewayReadyFrame => "gateway_ready_frame",
            Self::GatewayReadyParse => "gateway_ready_parse",
            Self::UiSessionTransition => "ui_session_transition",
            Self::CaptchaWaiting => "captcha_waiting",
            Self::CaptchaHelper => "captcha_helper",
            Self::CaptchaSubmit => "captcha_submit",
        }
    }
}
/// Only enums/numeric protocol statuses cross the worker/UI boundary. No URLs,
/// HTTP body/headers, WS reason, nonce, fingerprint, ticket, token or user data.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("Remote Auth phase {phase:?}: {error}")]
pub struct AuthFailure {
    pub phase: AuthPhase,
    pub error: AuthError,
}
impl AuthFailure {
    pub fn ui_message(self) -> String {
        let phase = match self.error {
            AuthError::UpgradeStatus(status) => format!("ws_upgrade_status_{status}"),
            _ => self.phase.code().to_owned(),
        };
        let error = match self.error {
            AuthError::CaptchaUnsupported => "captcha_provider_unsupported".into(),
            AuthError::CaptchaHelperUnavailable => "captcha_helper_unavailable".into(),
            AuthError::CaptchaHelperProtocol => "captcha_helper_protocol".into(),
            AuthError::CaptchaHelperFailure(code) => format!("captcha_helper_{code}"),
            AuthError::CaptchaHelperExit(code) => format!("captcha_helper_exit_{code}"),
            AuthError::CaptchaHelperSignal(signal) => format!("captcha_helper_signal_{signal}"),
            AuthError::CaptchaHelperCleanup => "captcha_helper_cleanup".into(),
            AuthError::CaptchaCancelled => "captcha_cancelled".into(),
            AuthError::CaptchaRejected(n) => format!("captcha_rejected_http_{n}"),
            AuthError::CaptchaRejectedReason(n, reason) => {
                format!("captcha_rejected_http_{n}_{reason}")
            }
            AuthError::HttpStatus(status) => format!("http_{status}"),
            AuthError::ParseSyntax => "parse_syntax".into(),
            AuthError::ParseData => "parse_data".into(),
            AuthError::ParseEof => "parse_eof".into(),
            AuthError::PayloadTooLarge => "payload_too_large".into(),
            AuthError::State => "invalid_state".into(),
            AuthError::Backpressure => "backpressure".into(),
            AuthError::Transport => "transport".into(),
            AuthError::Timeout => "timeout".into(),
            AuthError::InvalidPayload => "invalid_payload".into(),
            AuthError::Origin => "origin_denied".into(),
            AuthError::Crypto => "crypto".into(),
            AuthError::AdditionalVerification => "additional_verification".into(),
            AuthError::CaptchaRequired(status) => format!("captcha_required_http_{status}"),
            AuthError::MfaRequired(status) => format!("mfa_required_http_{status}"),
            AuthError::Rejected => "rejected".into(),
            AuthError::ConsumerClosed => "consumer_closed".into(),
            AuthError::UpgradeStatus(status) => format!("http_{status}"),
            AuthError::ClosedCode(code) => format!("ws_close_{code}"),
            AuthError::InvalidCredentials => "invalid_credentials".into(),
            AuthError::InvalidMfaCode => "invalid_mfa_code".into(),
            AuthError::UnsupportedMfa => "unsupported_mfa_method".into(),
        };
        if matches!(
            self.phase,
            AuthPhase::PasswordLogin | AuthPhase::PasswordMfa
        ) {
            let message=match self.error{
                AuthError::InvalidCredentials=>"E-mail ou senha não conferem. Verifique e tente novamente.",
                AuthError::InvalidMfaCode=>"Código inválido. Confira o código e tente novamente.",
                AuthError::UnsupportedMfa=>"Esta conta exige outro método de verificação. Entre pelo código QR.",
                AuthError::AdditionalVerification=>"É necessária uma confirmação no aplicativo oficial. Você também pode entrar por QR.",
                AuthError::HttpStatus(429)=>"Muitas tentativas. Aguarde antes de tentar novamente.",
                AuthError::Timeout=>"A tentativa expirou. Entre novamente para continuar.",
                _=>"Não foi possível entrar. Confira sua conexão ou use o código QR.",
            };
            return format!("{message} (fase: {phase}; erro: {error})");
        }
        match self.error {
            AuthError::CaptchaRejected(_) | AuthError::CaptchaRejectedReason(_, _) => format!(
                "O Discord não aceitou a resposta do CAPTCHA (fase: {phase}; erro: {error}). Gere um novo QR para tentar novamente."
            ),
            AuthError::CaptchaRequired(_) => format!(
                "O Discord exigiu CAPTCHA (fase: {phase}; erro: {error}). Este cliente ainda não conclui CAPTCHAs. Use o aplicativo ou site oficial; depois solicite um novo QR."
            ),
            AuthError::MfaRequired(_) => format!(
                "O Discord exigiu autenticação adicional MFA (fase: {phase}; erro: {error}). Conclua a verificação pelo aplicativo ou site oficial; depois solicite um novo QR."
            ),
            AuthError::AdditionalVerification => format!(
                "Login por QR exige verificação oficial adicional (fase: {phase}; erro: {error}). Nenhuma verificação foi contornada."
            ),
            _ => format!(
                "Login por QR falhou (fase: {phase}; erro: {error}). Nenhuma verificação foi contornada."
            ),
        }
    }
}
pub enum AuthEvent {
    MfaReady {
        methods: crate::password_auth::Methods,
        rejected: bool,
    },
    Phase(AuthPhase),
    CaptchaReady,
    QrFingerprint(String),
    Scanned(User),
    Authenticated(AuthSession),
    Failed(AuthFailure),
    Closed,
}

pub struct RemoteAuthHandle {
    pub events: mpsc::Receiver<AuthEvent>,
    pub(crate) stop: watch::Sender<bool>,
    pub(crate) task: tokio::task::JoinHandle<()>,
    pub(crate) controls: mpsc::Sender<Control>,
}
impl RemoteAuthHandle {
    pub fn submit_mfa(&self, code: Zeroizing<String>, backup: bool) -> bool {
        self.controls
            .try_send(Control::SubmitMfa { code, backup })
            .is_ok()
    }
    pub fn open_captcha(&self) -> bool {
        self.controls.try_send(Control::OpenCaptcha).is_ok()
    }
    pub fn cancel(&self) {
        let _ = self.stop.send(true);
    }
}
impl Drop for RemoteAuthHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}

pub(crate) enum Control {
    OpenCaptcha,
    SubmitMfa {
        code: Zeroizing<String>,
        backup: bool,
    },
}
pub fn start(policy: NetworkPolicy) -> RemoteAuthHandle {
    let launcher = policy.is_live().then(crate::captcha::Launcher::installed);
    start_internal(policy, launcher)
}
/// Offline fixture seam: cannot grant live or connect an official account.
pub fn start_interactive_loopback(
    policy: NetworkPolicy,
    helper: std::path::PathBuf,
) -> Result<RemoteAuthHandle> {
    if policy.is_live() {
        return Err(AuthError::Origin);
    }
    Ok(start_internal(
        policy,
        Some(crate::captcha::Launcher::loopback_fixture(helper)),
    ))
}
fn start_internal(
    policy: NetworkPolicy,
    launcher: Option<crate::captcha::Launcher>,
) -> RemoteAuthHandle {
    let (send, events) = mpsc::channel(8);
    let (stop, receive) = watch::channel(false);
    let (controls, control_rx) = mpsc::channel(2);
    let task = tokio::spawn(async move {
        if let Err(error) = run(policy, send.clone(), receive, launcher, control_rx).await {
            let _ = send.try_send(AuthEvent::Failed(error));
        }
    });
    RemoteAuthHandle {
        events,
        stop,
        task,
        controls,
    }
}

pub(crate) use crate::captcha_protocol::AUTH_USER_AGENT as REMOTE_AUTH_USER_AGENT;

/// URL policy remains mandatory before a network connection. IntoClientRequest
/// authors Sec-WebSocket-Key/Version/Upgrade/Connection; keep its Host/port for
/// loopback fixtures, and explicitly set the anonymous browser upgrade headers.
fn upgrade_request(url: &url::Url) -> Result<Request<()>> {
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|_| AuthError::Origin)?;
    request
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("https://discord.com"));
    request
        .headers_mut()
        .insert(USER_AGENT, HeaderValue::from_static(REMOTE_AUTH_USER_AGENT));
    if url.host_str() == Some("remote-auth-gateway.discord.gg") {
        request.headers_mut().insert(
            HOST,
            HeaderValue::from_static("remote-auth-gateway.discord.gg"),
        );
    }
    Ok(request)
}
fn upgrade_error(error: tokio_tungstenite::tungstenite::Error) -> AuthError {
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            AuthError::UpgradeStatus(response.status().as_u16())
        }
        _ => AuthError::Transport,
    }
}

struct Keys {
    private: RsaPrivateKey,
    public_der: Vec<u8>,
    fingerprint: String,
}
impl Keys {
    fn generate() -> Result<Self> {
        let private = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|_| AuthError::Crypto)?;
        let public_der = private
            .to_public_key()
            .to_public_key_der()
            .map_err(|_| AuthError::Crypto)?
            .as_bytes()
            .to_vec();
        let fingerprint = URL_SAFE_NO_PAD.encode(Sha256::digest(&public_der));
        Ok(Self {
            private,
            public_der,
            fingerprint,
        })
    }
    fn decrypt(&self, encoded: &str) -> Result<Zeroizing<Vec<u8>>> {
        if encoded.len() > 4096 {
            return Err(AuthError::InvalidPayload);
        }
        let encrypted = STANDARD.decode(encoded).map_err(|_| AuthError::Crypto)?;
        let clear = self
            .private
            .decrypt(Oaep::new::<Sha256>(), &encrypted)
            .map_err(|_| AuthError::Crypto)?;
        Ok(Zeroizing::new(clear))
    }
    fn nonce_proof(&self, encoded: &str) -> Result<String> {
        // Retained artifact decryptNonce calls O(decrypt(...)); O is base64url
        // only. SHA256 belongs to the SPKI fingerprint, not the nonce proof.
        Ok(URL_SAFE_NO_PAD.encode(&*self.decrypt(encoded)?))
    }
    fn decrypt_text(&self, encoded: &str) -> Result<Zeroizing<String>> {
        let clear = self.decrypt(encoded)?;
        Ok(Zeroizing::new(
            std::str::from_utf8(&clear)
                .map_err(|_| AuthError::InvalidPayload)?
                .to_owned(),
        ))
    }
}

async fn emit(sender: &mpsc::Sender<AuthEvent>, event: AuthEvent) -> Result<()> {
    timeout(Duration::from_secs(2), sender.send(event))
        .await
        .map_err(|_| AuthError::ConsumerClosed)?
        .map_err(|_| AuthError::ConsumerClosed)
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| v.len() <= 4096)
        .ok_or(AuthError::InvalidPayload)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerificationKind {
    Captcha,
    Mfa,
}
/// Optional null/empty fields are not evidence of a challenge. Only explicit
/// nonempty CAPTCHA markers or mfa=true block authentication as verification.
/// Unexpected marker shapes fail closed as schema errors, never as success.
fn verification_kind(value: &Value) -> Result<Option<VerificationKind>> {
    let mfa = match value.get("mfa") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        _ => return Err(AuthError::ParseData),
    };
    let captcha_key = match value.get("captcha_key") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(Value::Array(items)) => {
            if items.iter().any(|v| !v.is_string()) {
                return Err(AuthError::ParseData);
            }
            items.iter().any(|v| !v.as_str().unwrap().trim().is_empty())
        }
        _ => return Err(AuthError::ParseData),
    };
    let sitekey = match value.get("captcha_sitekey") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        _ => return Err(AuthError::ParseData),
    };
    Ok(if mfa {
        Some(VerificationKind::Mfa)
    } else if captcha_key || sitekey {
        Some(VerificationKind::Captcha)
    } else {
        None
    })
}
fn verification_error(value: &Value, status: u16) -> Result<Option<AuthError>> {
    Ok(verification_kind(value)?.map(|kind| match kind {
        VerificationKind::Captcha => AuthError::CaptchaRequired(status),
        VerificationKind::Mfa => AuthError::MfaRequired(status),
    }))
}
fn captcha_rejection(value: &Value, status: u16) -> AuthError {
    use crate::captcha_protocol::CaptchaRejection;
    let key = value.get("captcha_key");
    let reason = match key {
        Some(Value::String(code)) => CaptchaRejection::from_code(code),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .find_map(CaptchaRejection::from_code),
        _ => None,
    };
    reason.map_or(AuthError::CaptchaRejected(status), |reason| {
        AuthError::CaptchaRejectedReason(status, reason)
    })
}
pub(crate) fn parse_error(error: &serde_json::Error) -> AuthError {
    match error.classify() {
        serde_json::error::Category::Syntax => AuthError::ParseSyntax,
        serde_json::error::Category::Data => AuthError::ParseData,
        serde_json::error::Category::Eof => AuthError::ParseEof,
        serde_json::error::Category::Io => AuthError::Transport,
    }
}

async fn exchange(
    policy: &NetworkPolicy,
    ticket: &str,
    keys: &Keys,
    phase: &mut AuthPhase,
    sender: &mpsc::Sender<AuthEvent>,
    launcher: Option<&crate::captcha::Launcher>,
    controls: &mut mpsc::Receiver<Control>,
    initial_expiry: Instant,
) -> Result<AuthSession> {
    use crate::captcha::Challenge;
    *phase = AuthPhase::TicketExchangeHttp;
    emit(sender, AuthEvent::Phase(*phase)).await?;
    let mut base = policy.rest_base();
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let mut current = base
        .join("users/@me/remote-auth/login")
        .map_err(|_| AuthError::Origin)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .user_agent(REMOTE_AUTH_USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| AuthError::Transport)?;
    let (mut redirects, mut tried_v9) = (0, false);
    let mut proof: Option<Zeroizing<String>> = None;
    let mut challenge: Option<Challenge> = None;
    loop {
        policy
            .validate_remote_auth_login_url(&current)
            .map_err(|_| AuthError::Origin)?;
        let mut request = client
            .post(current.clone())
            .header(reqwest::header::ORIGIN, "https://discord.com")
            .header(reqwest::header::REFERER, "https://discord.com/login")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&json!({"ticket":ticket}));
        if let Some(proof) = proof.as_ref() {
            fn header(v: &str) -> Result<reqwest::header::HeaderValue> {
                let mut h =
                    reqwest::header::HeaderValue::from_str(v).map_err(|_| AuthError::ParseData)?;
                h.set_sensitive(true);
                Ok(h)
            }
            request = request.header("X-Captcha-Key", header(proof)?);
            let c = challenge.as_ref().ok_or(AuthError::State)?;
            if let Some(v) = &c.rqtoken {
                request = request.header("X-Captcha-Rqtoken", header(v)?);
            }
            if let Some(v) = &c.session_id {
                request = request.header("X-Captcha-Session-Id", header(v)?);
            }
        }
        let deadline = if proof.is_some() {
            Instant::now() + Duration::from_secs(10)
        } else {
            initial_expiry.min(Instant::now() + Duration::from_secs(10))
        };
        let (status, headers, bytes) = tokio::time::timeout_at(deadline, async {
            let mut response = request.send().await.map_err(|_| AuthError::Transport)?;
            let status = response.status();
            let headers = response.headers().clone();
            let mut bytes = Zeroizing::new(Vec::new());
            while let Some(chunk) = response.chunk().await.map_err(|_| AuthError::Transport)? {
                if bytes.len() + chunk.len() > 16_384 {
                    return Err(AuthError::InvalidPayload);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok::<_, AuthError>((status, headers, bytes))
        })
        .await
        .map_err(|_| AuthError::Timeout)??;
        if status.is_redirection() {
            if proof.is_some() || redirects >= 2 || !matches!(status.as_u16(), 307 | 308) {
                return Err(AuthError::Rejected);
            }
            let location = headers
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(AuthError::Origin)?;
            current = current.join(location).map_err(|_| AuthError::Origin)?;
            redirects += 1;
            continue;
        }
        let parsed = serde_json::from_slice::<Value>(&bytes);
        if let Ok(value) = &parsed {
            if let Some(error) = verification_error(value, status.as_u16())? {
                if matches!(error, AuthError::CaptchaRequired(_)) {
                    if proof.is_some() {
                        return Err(captcha_rejection(value, status.as_u16()));
                    }
                    if let Some(launcher) = launcher {
                        let c = Challenge::parse(value)?;
                        *phase = AuthPhase::CaptchaWaiting;
                        emit(sender, AuthEvent::Phase(*phase)).await?;
                        emit(sender, AuthEvent::CaptchaReady).await?;
                        let token = timeout(Duration::from_secs(180), async {
                            match controls.recv().await {
                                Some(Control::OpenCaptcha) => {}
                                Some(Control::SubmitMfa { .. }) => return Err(AuthError::State),
                                None => return Err(AuthError::ConsumerClosed),
                            }
                            *phase = AuthPhase::CaptchaHelper;
                            emit(sender, AuthEvent::Phase(*phase)).await?;
                            launcher.solve(&c).await
                        })
                        .await
                        .map_err(|_| AuthError::Timeout)??;
                        // solve() only returns after waitpid + all helper-group processes stopped.
                        proof = Some(token);
                        challenge = Some(c);
                        *phase = AuthPhase::CaptchaSubmit;
                        emit(sender, AuthEvent::Phase(*phase)).await?;
                        continue;
                    }
                }
                return Err(error);
            }
        }
        if matches!(status.as_u16(), 400 | 404)
            && current.path() == "/api/v10/users/@me/remote-auth/login"
            && !tried_v9
            && proof.is_none()
        {
            tried_v9 = true;
            current.set_path("/api/v9/users/@me/remote-auth/login");
            continue;
        }
        let value = parsed.map_err(|e| {
            if status.is_success() {
                parse_error(&e)
            } else {
                AuthError::HttpStatus(status.as_u16())
            }
        })?;
        if !status.is_success() {
            return Err(AuthError::HttpStatus(status.as_u16()));
        }
        *phase = AuthPhase::TokenDecrypt;
        emit(sender, AuthEvent::Phase(*phase)).await?;
        let token = keys.decrypt_text(text(&value, "encrypted_token")?)?;
        return AuthSession::with_token(token.to_string()).map_err(|_| AuthError::InvalidPayload);
    }
}

async fn run(
    policy: NetworkPolicy,
    sender: mpsc::Sender<AuthEvent>,
    stop: watch::Receiver<bool>,
    launcher: Option<crate::captcha::Launcher>,
    mut controls: mpsc::Receiver<Control>,
) -> std::result::Result<(), AuthFailure> {
    let mut phase = AuthPhase::OriginPolicy;
    run_inner(
        policy,
        sender,
        stop,
        &mut phase,
        launcher.as_ref(),
        &mut controls,
    )
    .await
    .map_err(|error| AuthFailure { phase, error })
}
async fn run_inner(
    policy: NetworkPolicy,
    sender: mpsc::Sender<AuthEvent>,
    mut stop: watch::Receiver<bool>,
    phase: &mut AuthPhase,
    launcher: Option<&crate::captcha::Launcher>,
    controls: &mut mpsc::Receiver<Control>,
) -> Result<()> {
    let url = if policy.is_live() {
        url::Url::parse("wss://remote-auth-gateway.discord.gg/?v=2").unwrap()
    } else {
        let mut url = policy.rest_base();
        url.set_scheme("ws").map_err(|_| AuthError::Origin)?;
        url.set_path("/remote-auth/");
        url.set_query(Some("v=2"));
        url
    };
    if policy.is_live() {
        policy
            .validate_remote_auth_url(&url)
            .map_err(|_| AuthError::Origin)?;
    } else {
        policy
            .validate_gateway_url(&url)
            .map_err(|_| AuthError::Origin)?;
    }
    *phase = AuthPhase::RsaInit;
    let keys = tokio::task::spawn_blocking(Keys::generate)
        .await
        .map_err(|_| AuthError::Crypto)??;
    if *stop.borrow() {
        return Ok(());
    }
    let request = upgrade_request(&url)?;
    *phase = AuthPhase::WsUpgrade;
    let config = WebSocketConfig::default()
        .max_message_size(Some(16_384))
        .max_frame_size(Some(16_384));
    let (mut socket, _) = timeout(
        Duration::from_secs(10),
        connect_async_with_config(request, Some(config), true),
    )
    .await
    .map_err(|_| AuthError::Timeout)?
    .map_err(upgrade_error)?;
    *phase = AuthPhase::RsaInit;
    // Retained login module: init is sent on WebSocket open, independently of
    // hello (which only configures heartbeat). See the contract's artifact and
    // UTF-16 offsets 7891/8340; do not wait for hello before sending the key.
    socket
        .send(Message::Text(
            json!({"op":"init","encoded_public_key":STANDARD.encode(&keys.public_der)})
                .to_string()
                .into(),
        ))
        .await
        .map_err(|_| AuthError::Transport)?;
    *phase = AuthPhase::WsHello;
    let mut heartbeat = None;
    let mut next = Instant::now() + Duration::from_secs(10);
    let mut expiry = next;
    let mut awaiting_ack = false;
    let mut verified = false;
    let mut scanned = false;
    loop {
        tokio::select! {
            _=stop.changed()=>{let _=socket.close(None).await;emit(&sender,AuthEvent::Closed).await?;return Ok(())},
            _=tokio::time::sleep_until(expiry)=>return Err(AuthError::Timeout),
            _=tokio::time::sleep_until(next),if heartbeat.is_some()=>{
                if awaiting_ack{return Err(AuthError::Timeout)}
                socket.send(Message::Text(json!({"op":"heartbeat"}).to_string().into())).await.map_err(|_|AuthError::Transport)?;
                awaiting_ack=true;next=Instant::now()+heartbeat.unwrap();
            },
            message=socket.next()=>{
                let message=message.ok_or(AuthError::Transport)?.map_err(|_|AuthError::Transport)?;
                let message=match message {Message::Text(t)=>t,Message::Ping(_)=>{socket.flush().await.map_err(|_|AuthError::Transport)?;continue},Message::Pong(_)=>continue,Message::Close(frame)=>return Err(AuthError::ClosedCode(frame.map(|f|u16::from(f.code)).unwrap_or(1005))),_=>return Err(AuthError::InvalidPayload)};
                let value:Value=serde_json::from_str(&message).map_err(|_|AuthError::InvalidPayload)?;
                match text(&value,"op")? {
                    "hello"=>{
                        *phase = AuthPhase::WsHello;
                        if heartbeat.is_some(){return Err(AuthError::InvalidPayload)}
                        let interval=value["heartbeat_interval"].as_u64().filter(|v|(50..=60_000).contains(v)).ok_or(AuthError::InvalidPayload)?;
                        let lifetime=value["timeout_ms"].as_u64().filter(|v|(1000..=600_000).contains(v)).ok_or(AuthError::InvalidPayload)?;
                        heartbeat=Some(Duration::from_millis(interval));next=Instant::now()+Duration::from_millis(interval/2);expiry=Instant::now()+Duration::from_millis(lifetime);
                        *phase = AuthPhase::NonceProof;
                    },
                    "nonce_proof"=>{
                        *phase = AuthPhase::NonceProof;
                        let proof=keys.nonce_proof(text(&value,"encrypted_nonce")?)?;
                        socket.send(Message::Text(json!({"op":"nonce_proof","nonce":proof}).to_string().into())).await.map_err(|_|AuthError::Transport)?;
                        *phase = AuthPhase::PendingRemoteInit;
                    },
                    "pending_remote_init"=>{
                        *phase = AuthPhase::PendingRemoteInit;
                        if text(&value,"fingerprint")?!=keys.fingerprint{return Err(AuthError::Crypto)}verified=true;
                        emit(&sender,AuthEvent::QrFingerprint(keys.fingerprint.clone())).await?;
                        *phase = AuthPhase::PendingTicket;
                    },
                    "pending_ticket"=>{
                        *phase = AuthPhase::PendingTicket;
                        if !verified{return Err(AuthError::InvalidPayload)}
                        let clear=keys.decrypt_text(text(&value,"encrypted_user_payload")?)?;
                        let fields:Vec<_>=clear.splitn(4,':').collect();
                        if fields.len()!=4||fields[0].is_empty()||!fields[0].bytes().all(|b|b.is_ascii_digit())||fields[3].len()>128{return Err(AuthError::InvalidPayload)}
                        scanned=true;emit(&sender,AuthEvent::Scanned(User{id:fields[0].into(),username:fields[3].into(),global_name:None,..Default::default()})).await?;
                        *phase = AuthPhase::PendingLogin;
                    },
                    "pending_login"=>{
                        *phase = AuthPhase::PendingLoginReceived;
                        emit(&sender,AuthEvent::Phase(*phase)).await?;
                        if !verified||!scanned{return Err(AuthError::InvalidPayload)}
                        // The REST request is still part of this expiring,
                        // cancellable handshake; never publish a late session.
                        let ticket=text(&value,"ticket")?;
                        if ticket.is_empty(){return Err(AuthError::InvalidPayload)}
                        // Consume the ticket once and leave the WS read loop now.
                        // A server Close/EOF after pending_login cannot cancel HTTP.
                        drop(socket);
                        *phase = AuthPhase::TicketExchangeHttp;
                        let session=tokio::select! {
                            biased;
                            _=stop.changed()=>{emit(&sender,AuthEvent::Closed).await?;return Ok(())},
                            result=exchange(&policy,ticket,&keys,phase,&sender,launcher,controls,expiry)=>result?,
                        };
                        emit(&sender,AuthEvent::Authenticated(session)).await?;return Ok(())
                    },
                    "heartbeat_ack"=>awaiting_ack=false,
                    "cancel"=>{let _=socket.close(None).await;emit(&sender,AuthEvent::Closed).await?;return Ok(())},
                    _=>return Err(AuthError::InvalidPayload),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::{pkcs8::DecodePublicKey, traits::PublicKeyParts};

    #[test]
    fn captcha_rejection_exposes_only_allowlisted_reason_and_numeric_http() {
        use crate::captcha_protocol::CaptchaRejection;
        for (input, expected) in [
            ("invalid-response", CaptchaRejection::InvalidResponse),
            ("expired-input-response", CaptchaRejection::ExpiredResponse),
            ("response-already-used-error", CaptchaRejection::AlreadyUsed),
            ("captcha-rqdata-invalid", CaptchaRejection::RqdataInvalid),
        ] {
            let error = captcha_rejection(
                &json!({"captcha_key":["synthetic-secret", input], "captcha_rqdata":"synthetic-sensitive"}),
                400,
            );
            assert_eq!(error, AuthError::CaptchaRejectedReason(400, expected));
            let message = AuthFailure {
                phase: AuthPhase::CaptchaSubmit,
                error,
            }
            .ui_message();
            assert!(message.contains(expected.code()));
            assert!(!message.contains("synthetic"));
        }
        assert_eq!(
            captcha_rejection(
                &json!({"captcha_key":["synthetic-secret-with-provider-url"]}),
                400
            ),
            AuthError::CaptchaRejected(400)
        );
    }
    #[test]
    fn absent_null_empty_markers_and_mfa_false_are_not_challenges() {
        for reply in [
            json!({}),
            json!({"captcha_key":null,"captcha_sitekey":null,"mfa":null}),
            json!({"captcha_key":[],"captcha_sitekey":"","mfa":false}),
            json!({"captcha_key":["","  "],"captcha_sitekey":"  "}),
        ] {
            assert_eq!(verification_kind(&reply).unwrap(), None);
        }
    }
    #[test]
    fn genuine_challenges_and_malformed_markers_never_become_success() {
        assert_eq!(
            verification_kind(&json!({"captcha_key":["captcha-required"]})).unwrap(),
            Some(VerificationKind::Captcha)
        );
        assert_eq!(
            verification_kind(&json!({"captcha_sitekey":"synthetic-sitekey"})).unwrap(),
            Some(VerificationKind::Captcha)
        );
        assert_eq!(
            verification_kind(&json!({"mfa":true})).unwrap(),
            Some(VerificationKind::Mfa)
        );
        for bad in [
            json!({"captcha_key":false}),
            json!({"captcha_key":[null]}),
            json!({"captcha_sitekey":42}),
            json!({"mfa":"true"}),
        ] {
            assert!(matches!(verification_kind(&bad), Err(AuthError::ParseData)));
        }
        let failure = AuthFailure {
            phase: AuthPhase::TicketExchangeHttp,
            error: AuthError::CaptchaRequired(400),
        };
        assert!(failure.ui_message().contains("captcha_required_http_400"));
        assert!(!failure.ui_message().contains("synthetic-sitekey"));
    }

    #[test]
    fn anonymous_upgrade_headers_and_query_preserve_websocket_handshake() {
        let request =
            upgrade_request(&"wss://remote-auth-gateway.discord.gg/?v=2".parse().unwrap()).unwrap();
        assert_eq!(
            request.uri().to_string(),
            "wss://remote-auth-gateway.discord.gg/?v=2"
        );
        assert_eq!(request.headers()[ORIGIN], "https://discord.com");
        assert_eq!(request.headers()[HOST], "remote-auth-gateway.discord.gg");
        assert_eq!(request.headers()[USER_AGENT], REMOTE_AUTH_USER_AGENT);
        assert_eq!(request.headers()["sec-websocket-version"], "13");
        assert_eq!(request.headers()["upgrade"], "websocket");
        assert_eq!(request.headers()["connection"], "Upgrade");
        assert_eq!(
            STANDARD
                .decode(request.headers()["sec-websocket-key"].to_str().unwrap())
                .unwrap()
                .len(),
            16
        );
        assert!(!request.headers().contains_key("authorization"));
        assert!(!request.headers().contains_key("cookie"));
        let local =
            upgrade_request(&"ws://127.0.0.1:43210/remote-auth/?v=2".parse().unwrap()).unwrap();
        assert_eq!(local.headers()[HOST], "127.0.0.1:43210");
    }

    #[test]
    fn rsa_spki_standard_base64_and_raw_nonce_proof_match_retained_artifact() {
        let keys = Keys::generate().unwrap();
        let encoded = STANDARD.encode(&keys.public_der);
        assert!(!encoded.contains('\n') && !encoded.contains("BEGIN"));
        let der = STANDARD.decode(&encoded).unwrap();
        let public = rsa::RsaPublicKey::from_public_key_der(&der).unwrap();
        assert_eq!(public.n().bits(), 2048);
        assert_eq!(public.e(), &rsa::BigUint::from(65537u32));
        assert_eq!(public, keys.private.to_public_key());
        assert_eq!(
            keys.fingerprint,
            URL_SAFE_NO_PAD.encode(Sha256::digest(&der))
        );
        let nonce = [0xfb, 0xff, 0x00, 0x80, 0xfe]; // exercises URL-safe alphabet/padding removal
        let encrypted = public
            .encrypt(&mut OsRng, Oaep::new::<Sha256>(), &nonce)
            .unwrap();
        let proof = keys.nonce_proof(&STANDARD.encode(encrypted)).unwrap();
        assert_eq!(proof, "-_8AgP4");
        assert_eq!(URL_SAFE_NO_PAD.decode(&proof).unwrap(), nonce);
        assert_ne!(proof, URL_SAFE_NO_PAD.encode(Sha256::digest(nonce)));
        assert!(!proof.contains('+') && !proof.contains('/') && !proof.contains('='));
    }

    #[test]
    fn upgrade_rejection_and_close_reason_never_cross_error_boundary() {
        use tokio_tungstenite::tungstenite::{http::Response, Error};
        let response = Response::builder()
            .status(403)
            .header("set-cookie", "synthetic-secret")
            .body(Some(b"synthetic-token-ticket-nonce".to_vec()))
            .unwrap();
        let failure = AuthFailure {
            phase: AuthPhase::WsUpgrade,
            error: upgrade_error(Error::Http(Box::new(response))),
        };
        assert_eq!(failure.error, AuthError::UpgradeStatus(403));
        assert!(failure.ui_message().contains("fase: ws_upgrade_status_403"));
        assert!(!format!("{failure:?} {failure} {}", failure.ui_message()).contains("synthetic"));
        for phase in [
            AuthPhase::OriginPolicy,
            AuthPhase::WsHello,
            AuthPhase::RsaInit,
            AuthPhase::NonceProof,
            AuthPhase::PendingRemoteInit,
            AuthPhase::PendingTicket,
            AuthPhase::PendingLogin,
            AuthPhase::TicketExchange,
        ] {
            assert!(AuthFailure {
                phase,
                error: AuthError::InvalidPayload
            }
            .ui_message()
            .contains(phase.code()));
        }
    }
}
