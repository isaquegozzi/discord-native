//! Independent Voice Gateway v8 session, with mandatory native DAVE media.
//!
//! Public contracts: https://docs.discord.com/developers/topics/voice-connections
//! and https://daveprotocol.com/. Historical artifact observations stay in the
//! study ledger; this source is not a reconstruction of proprietary code.
//! Only the UI may supply a manual capability and paired current-session voice
//! events. Loopback fixtures use a separate literal-address capability. Neither
//! successful MLS negotiation nor opening CPAL proves live interoperability.
//!
//! Run on the audio owner's current-thread Tokio runtime, never tokio::spawn:
//! both DaveSession and CPAL streams remain on that thread across every await.

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::watch,
    time::{sleep_until, timeout, Instant},
};
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{
            header::{ORIGIN, USER_AGENT},
            HeaderValue,
        },
        protocol::WebSocketConfig,
        Message,
    },
    MaybeTlsStream, WebSocketStream,
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    dave::{
        DaveError, DaveOutgoingFrame, DaveSession, DAVE_MAX_ADVERTISED_VERSION,
        DAVE_PROTOCOL_VERSION, MAX_DAVE_MEMBERS, MAX_DAVE_MESSAGE,
    },
    net_policy::ManualLivePermit,
    voice::{
        self, AudioSessionPhase, AudioStart, NativeAudio, OpusCodec, RtpHeader, VoiceCipher,
        VoicePacket,
    },
};

const WRITE_DEADLINE: Duration = Duration::from_secs(2);
const NEGOTIATION_DEADLINE: Duration = Duration::from_secs(15);
const MAX_CONTROL_JSON: usize = 8_192;
const MAX_WS: usize = MAX_DAVE_MESSAGE + 3;

// RFC 5761 section 4: the full second octet separates multiplexed RTCP
// (192..223) from our negotiated RTP PT120, including its marker form 248.
// This is an untrusted routing hint only. We do not implement RTCP reports:
// discard them without interpreting/authenticating their opaque body or
// changing membership, keys, replay windows or device state.
fn rtcp_candidate(wire: &[u8]) -> bool {
    wire.len() >= 8 && wire[0] >> 6 == 2 && (192..=223).contains(&wire[1])
}

/// Deliberately no Debug, Clone or Serialize: voice credentials are ephemeral.
pub struct VoiceContext {
    pub guild_id: String,
    pub channel_id: String,
    pub user_id: String,
    pub session_id: String,
    pub token: Zeroizing<String>,
    pub endpoint: String,
    pub recognized_members: Vec<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("voice context is invalid or oversized")]
    Context,
    #[error("voice endpoint is outside the selected capability")]
    Endpoint,
    #[error("voice policy: {0:?}")]
    Policy(VoicePolicyError),
    #[error("manual voice is denied in automated, CI or REA execution")]
    ManualDenied,
    #[error("invalid or oversized voice control payload")]
    Payload,
    #[error("invalid voice session ordering")]
    State,
    #[error("replayed or out-of-order voice gateway sequence")]
    Sequence,
    #[error("unsupported voice opcode or direction ({0})")]
    Opcode(u8),
    #[error("unsupported voice transport encryption mode")]
    Mode,
    #[error("voice session requires native DAVE v1; no plaintext fallback")]
    DaveRequired,
    #[error("external sender changed within the authenticated voice session")]
    ExternalSenderChanged,
    #[error("unknown or ambiguous voice sender")]
    UnknownSender,
    #[error("RTP extension, CSRC, padding or marker is unsupported; no transport fallback")]
    UnsupportedHeader,
    #[error("voice heartbeat acknowledgment is missing or invalid")]
    Heartbeat,
    #[error("voice operation deadline elapsed")]
    Timeout,
    #[error("voice network I/O failed")]
    Io,
    #[error("voice WebSocket failed")]
    WebSocket,
    #[error("voice WebSocket upgrade HTTP status {0}")]
    Upgrade(u16),
    #[error("voice phase {phase}: {cause}")]
    At {
        phase: VoiceStage,
        cause: Box<SessionError>,
    },
    #[error("voice connection closed (code {0:?}); no automatic reconnect")]
    Closed(Option<u16>),
    #[error("DAVE: {0}")]
    Dave(#[from] DaveError),
    #[error("media: {0}")]
    Media(#[from] voice::VoiceError),
    #[error("{cause}; cleanup also failed: {cleanup}")]
    Cleanup {
        cause: Box<SessionError>,
        cleanup: Box<SessionError>,
    },
}
pub type SessionResult<T> = Result<T, SessionError>;

/// Static rejection classes only. No host, address, token or payload is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoicePolicyError {
    EndpointMissing,
    EndpointSyntax,
    EndpointHost,
    EndpointDomain,
    EndpointPort,
    TokenMissing,
    TokenInvalid,
    DnsEmpty,
    DnsLimit,
    DnsAddress,
    UdpAddress,
    DiscoveryAddress,
}
impl VoicePolicyError {
    fn code(self) -> &'static str {
        match self {
            Self::EndpointMissing => "endpoint_missing",
            Self::EndpointSyntax => "endpoint_authority_invalid",
            Self::EndpointHost => "endpoint_hostname_invalid",
            Self::EndpointDomain => "endpoint_domain_denied",
            Self::EndpointPort => "endpoint_port_invalid",
            Self::TokenMissing => "voice_token_missing",
            Self::TokenInvalid => "voice_token_invalid",
            Self::DnsEmpty => "dns_no_addresses",
            Self::DnsLimit => "dns_answer_limit",
            Self::DnsAddress => "dns_nonpublic_address",
            Self::UdpAddress => "udp_nonpublic_address",
            Self::DiscoveryAddress => "discovery_address_denied",
        }
    }
    fn stage(self) -> VoiceStage {
        match self {
            Self::TokenMissing | Self::TokenInvalid => VoiceStage::Context,
            Self::DnsEmpty | Self::DnsLimit | Self::DnsAddress => VoiceStage::Resolve,
            Self::UdpAddress | Self::DiscoveryAddress => VoiceStage::Discovery,
            _ => VoiceStage::Endpoint,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceStage {
    Endpoint,
    Resolve,
    Context,
    Upgrade,
    HelloIdentify,
    Ready,
    Discovery,
    SelectProtocol,
    Description,
    Dave,
    Device,
    Playback,
    Heartbeat,
    Receive,
    Send,
    Owner,
}
impl std::fmt::Display for VoiceStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Endpoint => "endpoint_policy_rejected",
            Self::Resolve => "voice_dns_resolve",
            Self::Context => "voice_server_context",
            Self::Upgrade => "ws_upgrade",
            Self::HelloIdentify => "ws_hello_identify",
            Self::Ready => "ws_ready",
            Self::Discovery => "udp_ip_discovery",
            Self::SelectProtocol => "select_protocol",
            Self::Description => "session_description_op4",
            Self::Dave => "dave_epoch_solo_or_group",
            Self::Device => "cpal_device_open",
            Self::Playback => "audio_output_enqueue",
            Self::Heartbeat => "ws_heartbeat",
            Self::Receive => "udp_media_receive",
            Self::Send => "udp_media_send",
            Self::Owner => "voice_owner",
        })
    }
}
/// Only enums/static classes/numeric codes cross the owner boundary. Never
/// retain a URL, close reason, HTTP body, credential or arbitrary error string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceFailure {
    pub phase: VoiceStage,
    pub class: &'static str,
    pub code: Option<u16>,
}
impl VoiceFailure {
    pub fn owner() -> Self {
        Self {
            phase: VoiceStage::Owner,
            class: "owner_failed",
            code: None,
        }
    }
    pub fn ui_message(self) -> String {
        let phase = match (self.class, self.code) {
            ("http_status", Some(n)) => format!("ws_upgrade_status_{n}"),
            ("ws_closed", Some(n)) => format!("ws_closed_code_{n}"),
            ("timeout", _) if self.phase == VoiceStage::Discovery => {
                "udp_ip_discovery_timeout".into()
            }
            _ => self.phase.to_string(),
        };
        format!(
            "fase_voz: {phase} | codigo: {}{}",
            self.class,
            self.code.map(|n| format!("_{n}")).unwrap_or_default()
        )
    }
}
impl SessionError {
    fn at(self, phase: VoiceStage) -> Self {
        if matches!(self, Self::At { .. }) {
            self
        } else {
            Self::At {
                phase,
                cause: Box::new(self),
            }
        }
    }
    pub fn root(&self) -> &SessionError {
        match self {
            Self::At { cause, .. } | Self::Cleanup { cause, .. } => cause.root(),
            _ => self,
        }
    }
    pub fn diagnostic(&self) -> VoiceFailure {
        fn classify(e: &SessionError, phase: VoiceStage) -> VoiceFailure {
            let (phase, class, code) = match e {
                SessionError::At { phase, cause } => return classify(cause, *phase),
                SessionError::Cleanup { cause, .. } => return classify(cause, phase),
                SessionError::Endpoint => (VoiceStage::Endpoint, "policy", None),
                SessionError::Context => (VoiceStage::Context, "voice_context_invalid", None),
                SessionError::Policy(rule) => (rule.stage(), rule.code(), None),
                SessionError::Upgrade(n) => (VoiceStage::Upgrade, "http_status", Some(*n)),
                SessionError::Closed(n) => (phase, "ws_closed", *n),
                SessionError::Timeout => (phase, "timeout", None),
                SessionError::Payload => (phase, "payload", None),
                SessionError::Heartbeat => (VoiceStage::Heartbeat, "ack_invalid_or_missing", None),
                SessionError::Dave(error) => (
                    VoiceStage::Dave,
                    error.diagnostic_code(),
                    match error {
                        DaveError::Native(n) => u16::try_from(n.unsigned_abs()).ok(),
                        _ => None,
                    },
                ),
                SessionError::DaveRequired => (VoiceStage::Dave, "dave_keys_not_ready", None),
                SessionError::Media(error) => (phase, error.diagnostic_code(), None),
                SessionError::WebSocket => (phase, "websocket", None),
                SessionError::Io => (phase, "io", None),
                SessionError::ManualDenied => (VoiceStage::Context, "manual_voice_denied", None),
                SessionError::State => (phase, "session_order_invalid", None),
                SessionError::Sequence => (phase, "ws_sequence_invalid", None),
                SessionError::Opcode(op) => (phase, "ws_opcode_unsupported", Some(u16::from(*op))),
                SessionError::Mode => (phase, "transport_mode_unsupported", None),
                SessionError::ExternalSenderChanged => {
                    (VoiceStage::Dave, "external_sender_changed", None)
                }
                SessionError::UnknownSender => (VoiceStage::Receive, "rtp_sender_unmapped", None),
                SessionError::UnsupportedHeader => {
                    (VoiceStage::Receive, "rtp_header_unsupported", None)
                }
            };
            VoiceFailure { phase, class, code }
        }
        classify(self, VoiceStage::Owner)
    }
}

fn id(text: &str) -> SessionResult<u64> {
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SessionError::Context);
    }
    let id = text.parse::<u64>().map_err(|_| SessionError::Context)?;
    if id == 0 {
        return Err(SessionError::Context);
    }
    Ok(id)
}
fn wire_id(value: &Value) -> SessionResult<u64> {
    id(value.as_str().ok_or(SessionError::Payload)?).map_err(|_| SessionError::Payload)
}
fn number32(value: &Value) -> SessionResult<u32> {
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(SessionError::Payload)
}
fn validate_context(context: &VoiceContext) -> SessionResult<()> {
    id(&context.guild_id)?;
    id(&context.channel_id)?;
    id(&context.user_id)?;
    if context.session_id.is_empty()
        || context.session_id.len() > 256
        || context.session_id.chars().any(char::is_control)
        || context.token.is_empty()
        || context.token.len() > 4_096
        || context.token.chars().any(char::is_control)
        || context.recognized_members.len() > MAX_DAVE_MEMBERS
        || context.recognized_members.contains(&0)
    {
        return Err(SessionError::Context);
    }
    Ok(())
}

/// Pure Voice WS validation: exact official host families, no caller path,
/// query, fragment, userinfo or IP literal. Preserve a valid explicit TLS port;
/// the legacy :80 form and :443 both normalize to default TLS. Main Gateway
/// and REST policy are deliberately independent of this parser.
pub fn official_voice_url(endpoint: &str) -> SessionResult<Url> {
    use VoicePolicyError as Rule;
    let denied = |rule| SessionError::Policy(rule);
    if endpoint.is_empty() || endpoint.len() > 1024 || endpoint.trim() != endpoint {
        return Err(denied(Rule::EndpointSyntax));
    }
    let authority = endpoint
        .strip_prefix("wss://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .unwrap_or(endpoint);
    if authority
        .bytes()
        .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b'%'))
    {
        return Err(denied(Rule::EndpointSyntax));
    }
    let (host, port) = if let Some((host, port)) = authority.split_once(':') {
        if host.contains(':') || port.contains(':') {
            return Err(denied(Rule::EndpointSyntax));
        }
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(denied(Rule::EndpointPort));
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| denied(Rule::EndpointPort))?;
        (host, if port == 80 { 443 } else { port })
    } else {
        (authority, 443)
    };
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        || host.split('.').any(|label| {
            label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
        })
    {
        return Err(denied(Rule::EndpointHost));
    }
    let host = host.to_ascii_lowercase();
    if ![".discord.media", ".discord.gg"]
        .iter()
        .any(|suffix| host.ends_with(suffix) && host.len() > suffix.len())
    {
        return Err(denied(Rule::EndpointDomain));
    }
    Url::parse(&format!("wss://{host}:{port}/?v=8")).map_err(|_| denied(Rule::EndpointSyntax))
}

/// Separate credential validation from endpoint policy. Only a static class is
/// returned; the borrowed credential is neither cloned nor included in errors.
pub fn validate_voice_server(endpoint: Option<&str>, token: &str) -> SessionResult<Url> {
    if token.is_empty() {
        return Err(SessionError::Policy(VoicePolicyError::TokenMissing));
    }
    if token.len() > 4096 || token.chars().any(char::is_control) {
        return Err(SessionError::Policy(VoicePolicyError::TokenInvalid));
    }
    official_voice_url(endpoint.ok_or(SessionError::Policy(VoicePolicyError::EndpointMissing))?)
}

fn validate_voice_addresses(addresses: &[SocketAddr]) -> SessionResult<SocketAddr> {
    let rule = if addresses.is_empty() {
        Some(VoicePolicyError::DnsEmpty)
    } else if addresses.len() > 16 {
        Some(VoicePolicyError::DnsLimit)
    } else if addresses.iter().any(|a| !public_ip(a.ip())) {
        Some(VoicePolicyError::DnsAddress)
    } else {
        None
    };
    if let Some(rule) = rule {
        return Err(SessionError::Policy(rule));
    }
    Ok(addresses[0])
}

fn voice_upgrade_request(
    url: &Url,
) -> SessionResult<tokio_tungstenite::tungstenite::http::Request<()>> {
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|_| SessionError::Endpoint)?;
    request
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("https://discord.com"));
    request.headers_mut().insert(
        USER_AGENT,
        HeaderValue::from_static(crate::captcha_protocol::AUTH_USER_AGENT),
    );
    Ok(request)
}

fn server_mls_frame(bytes: &[u8]) -> SessionResult<(u16, u8, &[u8])> {
    if bytes.len() < 4 || bytes.len() > MAX_WS {
        return Err(SessionError::Payload);
    }
    let op = bytes[2];
    if !matches!(op, 25 | 27 | 29 | 30) {
        return Err(SessionError::Opcode(op));
    }
    Ok((u16::from_be_bytes([bytes[0], bytes[1]]), op, &bytes[3..]))
}

/// Exact literal loopback WS capability. No DNS, redirects, userinfo or caller
/// query parameters. Kept distinct from a ManualLivePermit even in tests.
fn loopback_url(endpoint: &str) -> SessionResult<(Url, SocketAddr)> {
    let mut url = Url::parse(endpoint).map_err(|_| SessionError::Endpoint)?;
    if url.scheme() != "ws"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || url.path() != "/"
    {
        return Err(SessionError::Endpoint);
    }
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => return Err(SessionError::Endpoint),
    };
    let port = url
        .port()
        .filter(|port| *port != 0)
        .ok_or(SessionError::Endpoint)?;
    if !ip.is_loopback() {
        return Err(SessionError::Endpoint);
    }
    url.set_query(Some("v=8"));
    Ok((url, SocketAddr::new(ip, port)))
}

// Restrict authenticated Ready/DNS addresses as well: no gateway-derived access
// to LAN services, mapped IPv4 loopback, multicast or unspecified addresses.
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, _, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_multicast()
                && !v.is_unspecified()
                && !v.is_broadcast()
                && !v.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 198 && (b == 18 || b == 19))
        }
        IpAddr::V6(v) => v
            .to_ipv4_mapped()
            .map(|v| public_ip(IpAddr::V4(v)))
            .unwrap_or_else(|| {
                let s = v.segments();
                s[0] & 0xe000 == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
            }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPhase {
    Negotiating,
    Discovering,
    AwaitingDescription,
    AwaitingDave,
    MediaReady,
    Blocked,
    Closed,
}

/// Secret-bearing events intentionally have no Debug or Serialize.
pub enum ControlEvent {
    Hello(Duration),
    HeartbeatRequest,
    Ready { ssrc: u32, remote: SocketAddr },
    Description { key: Zeroizing<[u8; 32]> },
    DaveJson { op: u8, d: Value },
    None,
}

/// Ephemeral per-connection UUID, never persisted, logged or used as account
/// identity. Select Protocol carries this alongside the codec capabilities.
fn rtc_connection_id() -> SessionResult<String> {
    use rsa::rand_core::{OsRng, RngCore};
    let mut b = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut b)
        .map_err(|_| SessionError::Context)?;
    b[6] = (b[6] & 15) | 0x40;
    b[8] = (b[8] & 63) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// Membership evidence derived ONLY from the authenticated Voice Gateway
/// session: op11 Clients Connect additions, op13 exits and the negotiated
/// DAVE version. This proves session participation of user IDs; it proves
/// nothing about native-media peer keys. Native-media admission must be
/// fail-closed on top of it (see crate::voice_identity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoiceMembershipFacts {
    pub guild_id: u64,
    pub channel_id: u64,
    pub self_id: u64,
    /// Users confirmed by Clients Connect in this authenticated session,
    /// including self. Users who exited via op13 are already removed.
    /// Bounded by dave::MAX_DAVE_MEMBERS; order follows the internal set.
    pub connected: Vec<u64>,
    /// Negotiated DAVE version: Some(1) E2EE epoch, Some(0) non-E2EE epoch.
    pub dave_version: Option<u16>,
    /// Monotonic, voice-owner-local change fence; NOT an identity proof.
    /// A new DAVE transition or membership change requires fresh Native
    /// issuer claims for a new room epoch.
    pub revision: u64,
}
impl VoiceMembershipFacts {
    /// Session-level validity alone: nonzero ids, self present, bounded size,
    /// and a live DAVE v1 epoch. A Some(0) non-E2EE epoch never passes.
    pub fn alive(&self) -> bool {
        self.guild_id != 0
            && self.channel_id != 0
            && self.self_id != 0
            && self.connected.len() <= MAX_DAVE_MEMBERS
            && self.connected.contains(&self.self_id)
            && self.dave_version == Some(DAVE_PROTOCOL_VERSION)
            && self.revision != 0
    }
    /// The provable half of membership admission: does this authenticated
    /// session confirm `user` in the Discord (guild, channel) of `room`?
    /// The native peer binding is NOT checked here and stays caller-owned
    /// (crate::voice_identity); never grant media from this method alone.
    pub fn session_confirms(&self, guild: u64, channel: u64, user: u64) -> bool {
        self.alive()
            && self.guild_id == guild
            && self.channel_id == channel
            && self.connected.contains(&user)
    }
}

/// Pure local FSM. Constructing it cannot connect or open devices. Member IDs
/// supplied by the UI are candidates only: peer MLS admission requires an
/// authenticated Clients Connect (11) from this voice WS, not Speaking alone.
pub struct VoiceGatewayState {
    phase: SessionPhase,
    self_id: u64,
    guild_id: u64,
    channel_id: u64,
    ssrc: Option<u32>,
    hello: bool,
    selected: bool,
    described: bool,
    dave_version: Option<u16>,
    revision: u64,
    last_seq: Option<u16>,
    pending_heartbeat: Option<u64>,
    members: BTreeSet<u64>,
    ssrc_users: BTreeMap<u32, u64>,
    ssrc_owners: BTreeMap<u32, u64>,
    speaking_sent: bool,
    rtc_connection_id: String,
}
impl VoiceGatewayState {
    pub fn new(context: &VoiceContext) -> SessionResult<Self> {
        validate_context(context)?;
        let self_id = id(&context.user_id)?;
        Ok(Self {
            phase: SessionPhase::Negotiating,
            self_id,
            guild_id: id(&context.guild_id)?,
            channel_id: id(&context.channel_id)?,
            ssrc: None,
            hello: false,
            selected: false,
            described: false,
            dave_version: None,
            revision: 1,
            last_seq: None,
            pending_heartbeat: None,
            members: BTreeSet::from([self_id]),
            ssrc_users: BTreeMap::new(),
            ssrc_owners: BTreeMap::new(),
            speaking_sent: false,
            rtc_connection_id: rtc_connection_id()?,
        })
    }
    pub fn phase(&self) -> SessionPhase {
        self.phase
    }
    pub fn seq_ack(&self) -> Option<u16> {
        self.last_seq
    }
    pub fn user_for_ssrc(&self, ssrc: u32) -> Option<u64> {
        self.ssrc_users.get(&ssrc).copied()
    }
    pub fn recognized_members(&self) -> Vec<u64> {
        self.members.iter().copied().collect()
    }
    /// Evidence snapshot from authenticated events only. No phase, credential,
    /// SSRC hint or transport secret is included. Callers must revalidate
    /// `alive()` (or use the gated Transport variant) before any admission.
    ///
    /// Deliberately NOT derived from AppState.voice_participants, which is
    /// display-only roster data (see state.rs) and never an MLS authorization.
    pub fn membership_facts(&self) -> VoiceMembershipFacts {
        VoiceMembershipFacts {
            guild_id: self.guild_id,
            channel_id: self.channel_id,
            self_id: self.self_id,
            connected: self.members.iter().copied().collect(),
            dave_version: self.dave_version,
            revision: self.revision,
        }
    }
    fn advance_revision(&mut self) {
        self.revision = self.revision.checked_add(1).unwrap_or(0);
    }
    fn sequence(&mut self, next: u16) -> SessionResult<()> {
        if self.last_seq.is_some_and(|previous| {
            let distance = next.wrapping_sub(previous);
            distance == 0 || distance >= 0x8000
        }) {
            return Err(SessionError::Sequence);
        }
        self.last_seq = Some(next);
        Ok(())
    }
    /// Heartbeats are v8 objects; a second outstanding heartbeat is a failure.
    pub fn heartbeat(&mut self, nonce: u64) -> SessionResult<Value> {
        if !self.hello || matches!(self.phase, SessionPhase::Blocked | SessionPhase::Closed) {
            return Err(SessionError::State);
        }
        if self.pending_heartbeat.is_some() {
            return Err(SessionError::Heartbeat);
        }
        self.pending_heartbeat = Some(nonce);
        Ok(json!({"op":3,"d":{"t":nonce,"seq_ack":self.last_seq.map(i64::from).unwrap_or(-1)}}))
    }
    fn mapping(&mut self, user: u64, ssrc: u32) -> SessionResult<()> {
        if ssrc == 0
            || !self.members.contains(&user)
            || self.ssrc_users.get(&ssrc).is_some_and(|old| *old != user)
            || self.ssrc_owners.get(&ssrc).is_some_and(|old| *old != user)
            || (!self.ssrc_owners.contains_key(&ssrc) && self.ssrc_owners.len() >= MAX_DAVE_MEMBERS)
            || (Some(ssrc) == self.ssrc && user != self.self_id)
        {
            return Err(SessionError::UnknownSender);
        }
        // A user may replace its audio SSRC; never let the old binding be guessed.
        self.ssrc_users
            .retain(|old, id| *id != user || *old == ssrc);
        self.ssrc_users.insert(ssrc, user);
        self.ssrc_owners.insert(ssrc, user);
        Ok(())
    }
    pub fn receive_text(&mut self, text: &str) -> SessionResult<ControlEvent> {
        let result = self.receive_text_inner(text);
        if result.is_err() {
            self.phase = SessionPhase::Blocked;
            self.speaking_sent = false;
        }
        result
    }
    fn receive_text_inner(&mut self, text: &str) -> SessionResult<ControlEvent> {
        if matches!(self.phase, SessionPhase::Closed | SessionPhase::Blocked) {
            return Err(SessionError::State);
        }
        if text.len() > MAX_CONTROL_JSON {
            return Err(SessionError::Payload);
        }
        let packet: Value = serde_json::from_str(text).map_err(|_| SessionError::Payload)?;
        let op = packet["op"]
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(SessionError::Payload)?;
        let d = &packet["d"];
        if let Some(seq) = packet.get("seq") {
            self.sequence(
                seq.as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or(SessionError::Payload)?,
            )?;
        }
        match op {
            8 => {
                if self.hello {
                    return Err(SessionError::State);
                }
                let ms = d["heartbeat_interval"]
                    .as_f64()
                    .filter(|n| n.is_finite() && *n >= 10.0 && *n <= 60_000.0)
                    .ok_or(SessionError::Payload)?;
                self.hello = true;
                Ok(ControlEvent::Hello(Duration::from_secs_f64(ms / 1000.0)))
            }
            2 => {
                if self.ssrc.is_some() {
                    return Err(SessionError::State);
                }
                let ssrc = number32(&d["ssrc"])?;
                if ssrc == 0 {
                    return Err(SessionError::Payload);
                }
                let ip: IpAddr = d["ip"]
                    .as_str()
                    .filter(|s| s.len() <= 45)
                    .ok_or(SessionError::Payload)?
                    .parse()
                    .map_err(|_| SessionError::Payload)?;
                let port = d["port"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n != 0)
                    .ok_or(SessionError::Payload)?;
                let modes = d["modes"]
                    .as_array()
                    .filter(|m| m.len() <= 16)
                    .ok_or(SessionError::Payload)?;
                if !modes.iter().any(|v| v.as_str() == Some(voice::VOICE_MODE)) {
                    return Err(SessionError::Mode);
                }
                self.mapping(self.self_id, ssrc)?;
                self.ssrc = Some(ssrc);
                self.phase = SessionPhase::Discovering;
                Ok(ControlEvent::Ready {
                    ssrc,
                    remote: SocketAddr::new(ip, port),
                })
            }
            4 => {
                if !self.selected || self.described {
                    return Err(SessionError::State);
                }
                if d["mode"].as_str() != Some(voice::VOICE_MODE) {
                    return Err(SessionError::Mode);
                }
                let version = d["dave_protocol_version"]
                    .as_u64()
                    .ok_or(SessionError::Payload)?;
                if version > u64::from(DAVE_MAX_ADVERTISED_VERSION) {
                    return Err(SessionError::DaveRequired);
                }
                let values = d["secret_key"]
                    .as_array()
                    .filter(|v| v.len() == 32)
                    .ok_or(SessionError::Payload)?;
                let mut key = Zeroizing::new([0u8; 32]);
                for (byte, value) in key.iter_mut().zip(values) {
                    *byte = value
                        .as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or(SessionError::Payload)?;
                }
                self.described = true;
                self.dave_version = Some(version as u16);
                self.phase = SessionPhase::AwaitingDave;
                Ok(ControlEvent::Description { key })
            }
            6 => {
                if self.pending_heartbeat.is_none() || self.pending_heartbeat != d["t"].as_u64() {
                    return Err(SessionError::Heartbeat);
                }
                self.pending_heartbeat = None;
                Ok(ControlEvent::None)
            }
            11 => {
                let ids = d["user_ids"]
                    .as_array()
                    .filter(|v| v.len() <= MAX_DAVE_MEMBERS)
                    .ok_or(SessionError::Payload)?;
                let mut next = self.members.clone();
                for value in ids {
                    next.insert(wire_id(value)?);
                }
                if next.len() > MAX_DAVE_MEMBERS {
                    return Err(SessionError::Payload);
                }
                if self.members != next {
                    self.advance_revision();
                }
                self.members = next;
                // Some gateways include a single client's audio_ssrc as well.
                if let Some(ssrc) = d.get("audio_ssrc") {
                    let user = wire_id(&d["user_id"])?;
                    self.mapping(user, number32(ssrc)?)?;
                }
                Ok(ControlEvent::DaveJson { op, d: d.clone() })
            }
            13 => {
                let user = wire_id(&d["user_id"])?;
                if user == self.self_id {
                    return Err(SessionError::Closed(None));
                }
                if self.members.remove(&user) {
                    self.advance_revision();
                }
                self.ssrc_users.retain(|_, id| *id != user);
                Ok(ControlEvent::DaveJson { op, d: d.clone() })
            }
            5 => {
                if d["speaking"].as_u64().filter(|n| *n <= 7).is_none() {
                    return Err(SessionError::Payload);
                }
                self.mapping(wire_id(&d["user_id"])?, number32(&d["ssrc"])?)?;
                Ok(ControlEvent::None)
            }
            3 => Ok(ControlEvent::HeartbeatRequest),
            // Bounded metadata for unsupported video/stats/platform features.
            // These do not authorize peers, keys or media and must not abort audio.
            12 | 14 | 15 | 16 | 18 | 20 => Ok(ControlEvent::None),
            21 | 22 | 24 => Ok(ControlEvent::DaveJson { op, d: d.clone() }),
            _ => Err(SessionError::Opcode(op)),
        }
    }
    pub fn select_protocol(&mut self, discovered: SocketAddr) -> SessionResult<Value> {
        if self.phase != SessionPhase::Discovering
            || !self.hello
            || self.ssrc.is_none()
            || self.selected
            || discovered.port() == 0
            || discovered.ip().is_unspecified()
            || discovered.ip().is_multicast()
        {
            return Err(SessionError::State);
        }
        self.selected = true;
        self.phase = SessionPhase::AwaitingDescription;
        Ok(
            json!({"op":1,"d":{"protocol":"udp","data":{"address":discovered.ip().to_string(),
            "port":discovered.port(),"mode":voice::VOICE_MODE},
            "rtc_connection_id":self.rtc_connection_id,
            "codecs":[{"name":"opus","type":"audio","priority":1000,"payload_type":120,"encode":true,"decode":true}]}}),
        )
    }
}

/// Discovery is allowed before DAVE; media is not. The returned NAT address is
/// advertised over WS and is never used as a new UDP destination.
pub fn parse_discovery_response(bytes: &[u8], ssrc: u32) -> SessionResult<SocketAddr> {
    if bytes.len() != voice::DISCOVERY_PACKET_LEN
        || bytes[..2] != 2u16.to_be_bytes()
        || bytes[2..4] != 70u16.to_be_bytes()
        || bytes[4..8] != ssrc.to_be_bytes()
    {
        return Err(SessionError::Payload);
    }
    let address = &bytes[8..72];
    let end = address
        .iter()
        .position(|b| *b == 0)
        .ok_or(SessionError::Payload)?;
    if address[end..].iter().any(|b| *b != 0) {
        return Err(SessionError::Payload);
    }
    let ip: IpAddr = std::str::from_utf8(&address[..end])
        .map_err(|_| SessionError::Payload)?
        .parse()
        .map_err(|_| SessionError::Payload)?;
    let port = u16::from_be_bytes([bytes[72], bytes[73]]);
    if port == 0 || ip.is_unspecified() || ip.is_multicast() {
        return Err(SessionError::Payload);
    }
    Ok(SocketAddr::new(ip, port))
}

enum Authorization {
    Loopback(SocketAddr),
    Manual(ManualLivePermit),
}
type VoiceSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub struct ReceivedFrame {
    pub user_id: u64,
    pub header: RtpHeader,
    pub pcm: Vec<i16>,
}
struct ReceiverState {
    cipher: VoiceCipher,
    codec: OpusCodec,
}

/// Single-thread owner of WS, connected UDP socket, native DAVE and codecs.
/// No devices are opened by either constructor, send_pcm or receive_pcm.
pub struct Transport {
    ws: VoiceSocket,
    auth: Authorization,
    state: VoiceGatewayState,
    group_id: u64,
    self_id: u64,
    udp: Option<UdpSocket>,
    remote: Option<SocketAddr>,
    discovered: Option<SocketAddr>,
    key: Option<Zeroizing<[u8; 32]>>,
    tx_cipher: Option<VoiceCipher>,
    tx_codec: Option<OpusCodec>,
    capture_epoch: Option<u64>,
    receivers: BTreeMap<u32, ReceiverState>,
    dave: Option<DaveSession>,
    dave_progress: voice::DaveProgress,
    external: Option<(u16, Vec<u8>)>,
    pending_dave: Vec<(u8, Value)>,
    heartbeat_interval: Option<Duration>,
    heartbeat_due: Option<Instant>,
    heartbeat_nonce: u64,
    diagnostic_stage: VoiceStage,
    media_established: bool,
    sequence: u16,
    timestamp: u32,
}
impl Transport {
    /// Literal loopback authority, synthetic credentials only in fixtures. A
    /// fixture must perform real MLS exchange; transport-only mocks cannot pass.
    pub async fn connect_loopback_session(context: VoiceContext) -> SessionResult<Self> {
        let (url, remote) = loopback_url(&context.endpoint)?;
        timeout(
            NEGOTIATION_DEADLINE,
            Self::connect(context, url, Authorization::Loopback(remote), true),
        )
        .await
        .map_err(|_| SessionError::Timeout)?
    }
    async fn connect_manual_session(
        permit: ManualLivePermit,
        context: VoiceContext,
    ) -> SessionResult<Self> {
        recheck_manual()?;
        let url = official_voice_url(&context.endpoint)?;
        Self::connect(context, url, Authorization::Manual(permit), false).await
    }
    /// Same transport-only readiness used by manual entry, with a strictly
    /// literal loopback capability and no audio device access.
    pub async fn connect_loopback_waiting_session(context: VoiceContext) -> SessionResult<Self> {
        let (url, remote) = loopback_url(&context.endpoint)?;
        Self::connect(context, url, Authorization::Loopback(remote), false).await
    }
    async fn connect(
        context: VoiceContext,
        url: Url,
        auth: Authorization,
        wait_for_media: bool,
    ) -> SessionResult<Self> {
        let state = VoiceGatewayState::new(&context)?;
        let group_id = id(&context.channel_id)?; // MLS group is the voice channel ID.
        let self_id = id(&context.user_id)?;
        let remote = match &auth {
            Authorization::Loopback(remote) => *remote,
            Authorization::Manual(_) => {
                recheck_manual()?;
                let addresses: Vec<_> = timeout(
                    NEGOTIATION_DEADLINE,
                    tokio::net::lookup_host((
                        url.host_str().ok_or(SessionError::Endpoint)?,
                        url.port_or_known_default()
                            .ok_or(SessionError::Policy(VoicePolicyError::EndpointPort))?,
                    )),
                )
                .await
                .map_err(|_| SessionError::Timeout.at(VoiceStage::Resolve))?
                .map_err(|_| SessionError::Io.at(VoiceStage::Resolve))?
                .take(17)
                .collect();
                // Pin the validated public address/port for this TLS connection.
                // No second resolution, redirect or fallback to another origin.
                validate_voice_addresses(&addresses)?
            }
        };
        let tcp = timeout(NEGOTIATION_DEADLINE, TcpStream::connect(remote))
            .await
            .map_err(|_| SessionError::Timeout.at(VoiceStage::Upgrade))?
            .map_err(|_| SessionError::Io.at(VoiceStage::Upgrade))?;
        let config = WebSocketConfig::default()
            .read_buffer_size(4_096)
            .write_buffer_size(0)
            .max_write_buffer_size(MAX_WS * 2)
            .max_message_size(Some(MAX_WS))
            .max_frame_size(Some(MAX_WS));
        let request = voice_upgrade_request(&url)?;
        let (ws, _) = timeout(
            NEGOTIATION_DEADLINE,
            client_async_tls_with_config(request, tcp, Some(config), None),
        )
        .await
        .map_err(|_| SessionError::Timeout.at(VoiceStage::Upgrade))?
        .map_err(|error| match error {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                SessionError::Upgrade(response.status().as_u16())
            }
            _ => SessionError::WebSocket.at(VoiceStage::Upgrade),
        })?;
        let mut transport = Self {
            ws,
            auth,
            state,
            group_id,
            self_id,
            udp: None,
            remote: None,
            discovered: None,
            key: None,
            tx_cipher: None,
            tx_codec: None,
            capture_epoch: None,
            receivers: BTreeMap::new(),
            dave: None,
            dave_progress: voice::DaveProgress::default(),
            external: None,
            pending_dave: Vec::new(),
            heartbeat_interval: None,
            heartbeat_due: None,
            heartbeat_nonce: 0,
            diagnostic_stage: VoiceStage::HelloIdentify,
            media_established: false,
            sequence: 0,
            timestamp: 0,
        };
        // Serialize once, wipe temporary JSON/token copies after the bounded send.
        let mut identify = json!({"op":0,"d":{"server_id":context.guild_id,"channel_id":context.channel_id,"user_id":context.user_id,
            "session_id":context.session_id,"token":context.token.as_str(),
            "max_dave_protocol_version":DAVE_MAX_ADVERTISED_VERSION}});
        let result = transport.send_json(&identify).await;
        if let Some(Value::String(token)) = identify["d"].get_mut("token") {
            token.zeroize();
        }
        result.map_err(|e| e.at(VoiceStage::HelloIdentify))?;
        drop(context);
        let deadline = Instant::now() + NEGOTIATION_DEADLINE;
        while if wait_for_media {
            !transport.media_ready()
        } else {
            !transport.control_ready()
        } {
            if wait_for_media && transport.state.dave_version == Some(0) {
                return Err(SessionError::DaveRequired);
            }
            tokio::time::timeout_at(deadline, transport.next())
                .await
                .map_err(|_| SessionError::Timeout.at(transport.waiting_stage()))??;
        }
        Ok(transport)
    }
    pub fn phase(&self) -> SessionPhase {
        self.state.phase
    }
    pub fn discovered_addr(&self) -> Option<SocketAddr> {
        self.discovered
    }
    pub fn control_ready(&self) -> bool {
        self.state.hello && self.state.described && self.discovered.is_some() && self.key.is_some()
    }
    fn waiting_stage(&self) -> VoiceStage {
        if !self.state.hello {
            VoiceStage::HelloIdentify
        } else if self.state.ssrc.is_none() {
            VoiceStage::Ready
        } else if self.discovered.is_none() {
            VoiceStage::Discovery
        } else if !self.state.described {
            VoiceStage::Description
        } else {
            VoiceStage::Dave
        }
    }
    /// Local speech indication only; this never authorizes RTP or MLS media.
    /// Reuse only the already-existing initial solo device warm-up, and never
    /// capture activity during recovery or after a previously active group.
    pub fn local_activity_allowed(&self) -> bool {
        !self.media_established && self.control_ready() && self.state.members.len()==1
            && self.state.dave_version==Some(DAVE_PROTOCOL_VERSION)
            && self.dave_progress.recoveries==0
            && !matches!(self.phase(),SessionPhase::Blocked|SessionPhase::Closed)
    }
    fn devices_allowed(&self) -> bool {
        self.media_ready()
            || (!self.media_established
                && self.control_ready()
                && self.state.members.len() == 1
                && !matches!(self.phase(), SessionPhase::Blocked | SessionPhase::Closed))
    }
    /// Wait for a control event while keeping heartbeat/UDP alive. No audio
    /// device is opened and no media is sent merely by this method.
    pub async fn poll_control(&mut self) -> SessionResult<()> {
        self.next().await.map(|_| ())
    }
    pub fn dave_wait(&self) -> voice::DaveWait {
        if self.state.dave_version == Some(0) {
            voice::DaveWait::VersionZero
        } else if self.external.is_none() {
            voice::DaveWait::ExternalSender
        } else if self
            .dave
            .as_ref()
            .is_some_and(|d| d.phase() == crate::dave::DavePhase::AwaitingTransition)
        {
            voice::DaveWait::Transition
        } else if self.dave_progress.last_rejected_opcode == Some(29) {
            voice::DaveWait::CommitRecovery
        } else if self.dave_progress.last_rejected_opcode == Some(30) {
            voice::DaveWait::WelcomeRecovery
        } else if self.state.members.len() <= 1 {
            voice::DaveWait::Members
        } else {
            voice::DaveWait::Group
        }
    }
    pub fn dave_progress(&self) -> voice::DaveProgress {
        self.dave_progress
    }
    /// Membership evidence gated by live DAVE media: Some only while the
    /// authenticated E2EE epoch passes `media_ready()`; None while negotiating,
    /// blocked, non-E2EE (version 0) or closed. Build a `voice_identity`
    /// adapter from a fresh snapshot at every admission/ticket-issuance point;
    /// never reuse a snapshot across epoch changes, op13 exits or logout.
    pub fn membership_facts(&self) -> Option<VoiceMembershipFacts> {
        if !self.media_ready() {
            return None;
        }
        Some(self.state.membership_facts())
    }
    fn audio_phase(&self, devices_open: bool) -> AudioSessionPhase {
        if devices_open && self.media_ready() {
            AudioSessionPhase::Active
        } else {
            AudioSessionPhase::AwaitingKeys {
                stage: if self.local_activity_allowed(){voice::DaveWait::Alone}else{self.dave_wait()},
                devices_open,
                progress: self.dave_progress,
            }
        }
    }
    pub fn media_ready(&self) -> bool {
        self.state.hello
            && self.state.described
            && self.discovered.is_some()
            && self.key.is_some()
            && self.state.dave_version == Some(DAVE_PROTOCOL_VERSION)
            && self.dave.as_ref().is_some_and(DaveSession::is_ready)
            && !matches!(
                self.state.phase,
                SessionPhase::Closed | SessionPhase::Blocked
            )
    }
    async fn send_json(&mut self, packet: &Value) -> SessionResult<()> {
        let text = serde_json::to_string(packet).map_err(|_| SessionError::Payload)?;
        if text.len() > MAX_CONTROL_JSON {
            return Err(SessionError::Payload);
        }
        self.send_message(Message::Text(text.into())).await
    }
    async fn send_message(&mut self, message: Message) -> SessionResult<()> {
        timeout(WRITE_DEADLINE, self.ws.send(message))
            .await
            .map_err(|_| SessionError::Timeout)?
            .map_err(|_| SessionError::WebSocket)
    }
    async fn flush_dave(&mut self) -> SessionResult<()> {
        let frames = self
            .dave
            .as_mut()
            .ok_or(SessionError::State)?
            .drain_outgoing();
        for frame in frames {
            match frame {
                DaveOutgoingFrame::WsJson { op, d } if matches!(op, 23 | 31) => {
                    self.send_json(&json!({"op":op,"d":d})).await?;
                    if op == 23 {
                        self.dave_progress.ready_sent =
                            self.dave_progress.ready_sent.saturating_add(1);
                    }
                }
                DaveOutgoingFrame::WsBinary { op, bytes } if matches!(op, 26 | 28) => {
                    if bytes.is_empty() || bytes.len() > MAX_DAVE_MESSAGE {
                        return Err(SessionError::Payload);
                    }
                    let wire = DaveOutgoingFrame::WsBinary { op, bytes }.into_ws_binary()?;
                    self.send_message(Message::Binary(wire.into())).await?;
                    let counter = if op == 26 {
                        &mut self.dave_progress.key_packages_sent
                    } else {
                        &mut self.dave_progress.commits_sent
                    };
                    *counter = counter.saturating_add(1);
                }
                _ => return Err(SessionError::State),
            }
        }
        self.state.phase = if self.media_ready() {
            SessionPhase::MediaReady
        } else {
            SessionPhase::AwaitingDave
        };
        Ok(())
    }
    async fn initialize_dave(&mut self) -> SessionResult<()> {
        if self.dave.is_some()
            || !self.state.described
            || self.state.dave_version != Some(DAVE_PROTOCOL_VERSION)
        {
            return Ok(());
        }
        let ssrc = self.state.ssrc.ok_or(SessionError::State)?;
        let members = self.state.recognized_members();
        let mut dave = match self.auth {
            Authorization::Loopback(endpoint) => DaveSession::waiting_external_loopback(
                endpoint,
                self.group_id,
                self.self_id,
                ssrc,
                &members,
            )?,
            Authorization::Manual(permit) => DaveSession::waiting_external_manual(
                permit,
                self.group_id,
                self.self_id,
                ssrc,
                &members,
            )?,
        };
        // Opcode4 is the KeyPackage trigger. Do not wait for opcode25 first:
        // the service may itself wait for our KeyPackage before sending more.
        dave.process_ws_json(4, &json!({"dave_protocol_version":1}))?;
        if let Some((seq, pin)) = &self.external {
            dave.process_ws_binary(25, *seq, pin)?;
        }
        self.dave = Some(dave);
        self.apply_pending_dave().await?;
        self.flush_dave().await
    }
    async fn apply_pending_dave(&mut self) -> SessionResult<()> {
        if self.external.is_none() || self.dave.is_none() {
            return Ok(());
        }
        for (op, d) in std::mem::take(&mut self.pending_dave) {
            self.dave
                .as_mut()
                .ok_or(SessionError::State)?
                .process_ws_json(op, &d)?;
        }
        Ok(())
    }
    fn block(&mut self) {
        self.state.phase = SessionPhase::Blocked;
        self.state.speaking_sent = false;
    }
    async fn control(&mut self, message: Message) -> SessionResult<()> {
        self.diagnostic_stage = self.waiting_stage();
        let result = self
            .control_inner(message)
            .await
            .map_err(|e| e.at(self.diagnostic_stage));
        if self.media_ready() {
            self.media_established = true;
        }
        if result.is_err() {
            self.block();
        }
        result
    }
    async fn control_inner(&mut self, message: Message) -> SessionResult<()> {
        match message {
            Message::Text(text) => {
                // Parse only the bounded opcode for diagnostic classification.
                if text.len() <= MAX_CONTROL_JSON {
                    if let Ok(packet) = serde_json::from_str::<Value>(&text) {
                        self.diagnostic_stage = match packet["op"].as_u64() {
                            Some(8) => VoiceStage::HelloIdentify,
                            Some(2) => VoiceStage::Ready,
                            Some(4) => VoiceStage::Description,
                            Some(21..=31) => VoiceStage::Dave,
                            _ => self.waiting_stage(),
                        };
                    }
                }
                match self.state.receive_text(&text)? {
                    ControlEvent::HeartbeatRequest => {
                        if self.state.pending_heartbeat.is_none() {
                            self.heartbeat_due = Some(Instant::now());
                            self.heartbeat_if_due().await?;
                        }
                    }
                    ControlEvent::Hello(interval) => {
                        self.heartbeat_interval = Some(interval);
                        self.heartbeat_due = Some(Instant::now());
                        self.select_if_discovered().await?;
                    }
                    ControlEvent::Ready { ssrc, remote } => {
                        let allowed = match self.auth {
                            Authorization::Loopback(_) => remote.ip().is_loopback(),
                            Authorization::Manual(_) => {
                                recheck_manual()?;
                                public_ip(remote.ip())
                            }
                        };
                        if !allowed {
                            return Err(SessionError::Policy(VoicePolicyError::UdpAddress));
                        }
                        self.diagnostic_stage = VoiceStage::Discovery;
                        let bind = if remote.is_ipv4() {
                            "0.0.0.0:0"
                        } else {
                            "[::]:0"
                        };
                        let udp = UdpSocket::bind(bind).await.map_err(|_| SessionError::Io)?;
                        udp.connect(remote).await.map_err(|_| SessionError::Io)?;
                        timeout(WRITE_DEADLINE, udp.send(&voice::discovery_request(ssrc)))
                            .await
                            .map_err(|_| SessionError::Timeout)?
                            .map_err(|_| SessionError::Io)?;
                        self.remote = Some(remote);
                        self.udp = Some(udp);
                    }
                    ControlEvent::Description { key } => {
                        self.tx_cipher = Some(VoiceCipher::new_dave(*key));
                        self.key = Some(key);
                        self.tx_codec = Some(OpusCodec::new()?);
                        self.initialize_dave().await?;
                    }
                    ControlEvent::DaveJson { op, d } => {
                        if matches!(op, 21 | 24) {
                            self.state.advance_revision();
                        }
                        if op == 21 && d["protocol_version"].as_u64() == Some(0) {
                            // Retain transport on a negotiated non-E2EE epoch,
                            // but never fall back to sending unencrypted media.
                            self.state.dave_version = Some(0);
                            self.dave = None;
                            self.state.phase = SessionPhase::AwaitingDave;
                            let transition = d["transition_id"]
                                .as_u64()
                                .and_then(|n| u16::try_from(n).ok())
                                .ok_or(SessionError::Payload)?;
                            if transition != 0 {
                                self.send_json(&json!({"op":23,"d":{"transition_id":transition}}))
                                    .await?;
                            }
                            return Ok(());
                        }
                        if op == 22 && self.state.dave_version == Some(0) {
                            return Ok(());
                        }
                        if op == 24 && d["protocol_version"].as_u64() == Some(1) {
                            self.state.dave_version = Some(1);
                            self.initialize_dave().await?;
                        }

                        if matches!(op, 21 | 22) && self.external.is_none() {
                            if self.pending_dave.len() >= 16 {
                                return Err(SessionError::Payload);
                            }
                            self.pending_dave.push((op, d));
                        } else if let Some(dave) = self.dave.as_mut() {
                            let result = dave.process_ws_json(op, &d);
                            self.flush_dave().await?;
                            result?;
                        } else if matches!(op, 21 | 22 | 24) {
                            if self.pending_dave.len() >= 16 {
                                return Err(SessionError::Payload);
                            }
                            self.pending_dave.push((op, d));
                        }
                        // Retain per-SSRC replay windows for the lifetime of the
                        // negotiated transport key, even across disconnects.
                    }
                    ControlEvent::None => {}
                }
            }
            Message::Binary(bytes) => {
                self.diagnostic_stage = VoiceStage::Dave;
                let (seq, op, _) = server_mls_frame(&bytes)?;
                self.state.sequence(seq)?;
                if matches!(op, 29 | 30) {
                    self.state.advance_revision();
                }
                let counter = match op {
                    25 => &mut self.dave_progress.external_senders_received,
                    27 => &mut self.dave_progress.proposals_received,
                    29 => &mut self.dave_progress.commits_received,
                    30 => &mut self.dave_progress.welcomes_received,
                    _ => unreachable!(),
                };
                *counter = counter.saturating_add(1);
                if op == 25 {
                    if bytes.len() > 2_051 {
                        return Err(SessionError::Payload);
                    }
                    let initialized = self.dave.is_some();
                    if let Some((_, pin)) = &self.external {
                        if pin.as_slice() != &bytes[3..] {
                            return Err(SessionError::ExternalSenderChanged);
                        }
                    } else {
                        self.external = Some((seq, bytes[3..].to_vec()));
                    }
                    self.initialize_dave().await?;
                    if initialized && self.state.dave_version == Some(1) {
                        self.dave
                            .as_mut()
                            .ok_or(SessionError::State)?
                            .process_ws_binary(25, seq, &bytes[3..])?;
                        self.apply_pending_dave().await?;
                        self.flush_dave().await?;
                    }
                } else if self.state.dave_version == Some(1) {
                    if self.external.is_none() {
                        if op == 27 {
                            return Ok(());
                        }
                        return Err(SessionError::State);
                    }
                    let result = self
                        .dave
                        .as_mut()
                        .ok_or(SessionError::State)?
                        .process_ws_binary(op, seq, &bytes[3..]);
                    self.flush_dave().await?;
                    if matches!(result, Err(DaveError::MlsValidation)) && matches!(op, 29 | 30) {
                        self.dave_progress.recoveries =
                            self.dave_progress.recoveries.saturating_add(1);
                        self.dave_progress.last_rejected_opcode = Some(op);
                        self.dave_progress.last_recovery_code =
                            self.dave.as_ref().and_then(DaveSession::last_recovery_code);
                        if self.state.speaking_sent {
                            self.send_speaking(false).await?;
                            self.state.speaking_sent = false;
                        }
                    } else {
                        result?;
                    }
                }
            }
            Message::Ping(bytes) => self.send_message(Message::Pong(bytes)).await?,
            Message::Pong(_) => {}
            Message::Close(frame) => {
                return Err(SessionError::Closed(frame.map(|f| u16::from(f.code))));
            }
            _ => return Err(SessionError::Payload),
        }
        Ok(())
    }
    async fn select_if_discovered(&mut self) -> SessionResult<()> {
        if self.state.hello && !self.state.selected {
            if let Some(discovered) = self.discovered {
                self.diagnostic_stage = VoiceStage::SelectProtocol;
                let packet = self.state.select_protocol(discovered)?;
                self.send_json(&packet)
                    .await
                    .map_err(|e| e.at(VoiceStage::SelectProtocol))?;
            }
        }
        Ok(())
    }
    async fn heartbeat_if_due(&mut self) -> SessionResult<()> {
        if self.heartbeat_due.is_some_and(|due| Instant::now() >= due) {
            self.heartbeat_nonce = self
                .heartbeat_nonce
                .checked_add(1)
                .ok_or(SessionError::Heartbeat)?;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .min(u64::MAX as u128) as u64;
            self.heartbeat_nonce = self.heartbeat_nonce.max(now_ms);
            let packet = self.state.heartbeat(self.heartbeat_nonce)?;
            self.send_json(&packet).await?;
            self.heartbeat_due =
                Some(Instant::now() + self.heartbeat_interval.ok_or(SessionError::State)?);
        }
        Ok(())
    }
    // One control/UDP step with heartbeat scheduling. Receives are cancellation
    // safe; bounded writes finish outside select. No idle polling/background task.
    async fn next(&mut self) -> SessionResult<Option<ReceivedFrame>> {
        let result = self
            .next_inner()
            .await
            .map_err(|e| e.at(self.waiting_stage()));
        if result.is_err() {
            self.block();
        }
        result
    }
    async fn next_inner(&mut self) -> SessionResult<Option<ReceivedFrame>> {
        self.heartbeat_if_due().await?;
        let due = self
            .heartbeat_due
            .unwrap_or_else(|| Instant::now() + NEGOTIATION_DEADLINE);
        let mut buffer = [0; voice::MAX_VOICE_PACKET + 1];
        enum Incoming {
            Ws(Option<Result<Message, tokio_tungstenite::tungstenite::Error>>),
            Udp(std::io::Result<usize>),
            Tick,
        }
        let incoming = tokio::select! {
            biased;
            message = self.ws.next() => Incoming::Ws(message),
            _ = sleep_until(due) => Incoming::Tick,
            length = async { match self.udp.as_ref() {
                Some(udp) => udp.recv(&mut buffer).await,
                None => std::future::pending().await,
            }} => Incoming::Udp(length),
        };
        let result = match incoming {
            Incoming::Ws(message) => self
                .control(
                    message
                        .ok_or(SessionError::Closed(None))?
                        .map_err(|_| SessionError::WebSocket)?,
                )
                .await
                .map(|_| None),
            Incoming::Tick => self.heartbeat_if_due().await.map(|_| None),
            Incoming::Udp(length) => {
                let length = length.map_err(|_| SessionError::Io)?;
                if self.discovered.is_none() {
                    let discovered = parse_discovery_response(
                        &buffer[..length],
                        self.state.ssrc.ok_or(SessionError::State)?,
                    )?;
                    if matches!(self.auth, Authorization::Loopback(_))
                        && !discovered.ip().is_loopback()
                    {
                        return Err(SessionError::Policy(VoicePolicyError::DiscoveryAddress));
                    }
                    self.discovered = Some(discovered);
                    self.select_if_discovered().await.map(|_| None)
                } else {
                    self.receive_media_datagram(&buffer[..length])
                }
            }
        };
        if result.is_err() {
            self.state.phase = SessionPhase::Blocked;
            self.state.speaking_sent = false;
        }
        result
    }
    // Shared by the live device pump and the loopback receive path. Discard
    // non-audio and unbound routing hints instead of terminating a healthy
    // transport. Unknown RTP is never buffered, decrypted or used to learn an
    // identity: only the authenticated WS may create that binding. Authentication,
    // replay, DAVE and malformed negotiated-audio failures remain errors.
    fn receive_media_datagram(&mut self, wire: &[u8]) -> SessionResult<Option<ReceivedFrame>> {
        if rtcp_candidate(wire)
            || (!self.media_ready() && self.state.phase == SessionPhase::AwaitingDave)
        {
            return Ok(None);
        }
        match self.decode_packet(wire) {
            Err(SessionError::UnknownSender) => Ok(None),
            // A duplicate/expired transport packet is rejected, never decoded
            // or played. Keep the session and replay history for fresh audio.
            Err(SessionError::Media(voice::VoiceError::Replay)) => Ok(None),
            result => result.map(Some).map_err(|e| e.at(VoiceStage::Receive)),
        }
    }
    fn decode_packet(&mut self, wire: &[u8]) -> SessionResult<ReceivedFrame> {
        if !self.media_ready() {
            return Err(SessionError::DaveRequired);
        }
        let header = RtpHeader::from_bytes(wire).map_err(|error| match error {
            voice::VoiceError::UnsupportedHeader => SessionError::UnsupportedHeader,
            error => SessionError::Media(error),
        })?;
        // Header routing is an untrusted hint only. No user is delivered to DAVE
        // until AEAD authentication succeeds. Unknown hints allocate no state.
        let user = self
            .state
            .user_for_ssrc(header.ssrc)
            .ok_or(SessionError::UnknownSender)?;
        if !self.receivers.contains_key(&header.ssrc) {
            if self.receivers.len() >= MAX_DAVE_MEMBERS {
                return Err(SessionError::Payload);
            }
            let key = self.key.as_ref().ok_or(SessionError::State)?;
            self.receivers.insert(
                header.ssrc,
                ReceiverState {
                    cipher: VoiceCipher::new_dave(**key),
                    codec: OpusCodec::new()?,
                },
            );
        }
        let receiver = self
            .receivers
            .get_mut(&header.ssrc)
            .ok_or(SessionError::State)?;
        let packet = receiver.cipher.decrypt(wire)?;
        let opus = self
            .dave
            .as_mut()
            .ok_or(SessionError::DaveRequired)?
            .decrypt_frame(user, &packet.opus)?;
        let pcm = receiver.codec.decode(&opus)?;
        Ok(ReceivedFrame {
            user_id: user,
            header: packet.header,
            pcm,
        })
    }
    pub async fn send_pcm(&mut self, pcm: &[i16]) -> SessionResult<usize> {
        let result = self.send_pcm_inner_guarded(pcm, || true).await;
        if result.is_err() && self.state.phase != SessionPhase::AwaitingDave {
            self.block();
        }
        result
    }
    fn prepare_capture_epoch(&mut self, epoch: u64) -> SessionResult<()> {
        if self.capture_epoch != Some(epoch) {
            self.tx_codec
                .as_mut()
                .ok_or(SessionError::State)?
                .reset_encoder()?;
            self.capture_epoch = Some(epoch);
        }
        Ok(())
    }
    async fn send_pcm_guarded(
        &mut self,
        pcm: &[i16],
        valid: impl Fn() -> bool,
    ) -> SessionResult<usize> {
        let result = self.send_pcm_inner_guarded(pcm, valid).await;
        if result.is_err() && self.state.phase != SessionPhase::AwaitingDave {
            self.block();
        }
        result
    }
    async fn send_pcm_inner_guarded(
        &mut self,
        pcm: &[i16],
        valid: impl Fn() -> bool,
    ) -> SessionResult<usize> {
        if !valid() {
            return Ok(0);
        }
        if !self.media_ready() {
            return Err(SessionError::DaveRequired);
        }
        if !self.state.speaking_sent {
            self.send_speaking(true).await?;
            self.state.speaking_sent = true;
        }
        // A control write may have happened while speaking control was awaited.
        if !valid() {
            return Ok(0);
        }
        let opus = self
            .tx_codec
            .as_mut()
            .ok_or(SessionError::State)?
            .encode(pcm)?;
        let encrypted = self
            .dave
            .as_mut()
            .ok_or(SessionError::DaveRequired)?
            .encrypt_frame(&opus)?;
        // Main owns the protected payload bound in VoiceCipher. OpusCodec keeps
        // its independent MAX_OPUS_PACKET=1275 bound; DAVE media allows 1536.
        let protected_limit = voice::MAX_MEDIA_FRAME;
        if encrypted.len() > protected_limit {
            return Err(SessionError::Media(voice::VoiceError::PacketLength));
        }
        let packet = VoicePacket {
            header: RtpHeader {
                sequence: self.sequence,
                timestamp: self.timestamp,
                ssrc: self.state.ssrc.ok_or(SessionError::State)?,
            },
            opus: encrypted,
        };
        let wire = self
            .tx_cipher
            .as_mut()
            .ok_or(SessionError::State)?
            .encrypt(&packet)?;
        self.sequence = self.sequence.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(voice::FRAME_SAMPLES as u32);
        let udp = self.udp.as_ref().ok_or(SessionError::State)?;
        let sent = send_audio_datagram(udp, &wire, valid).await?;
        if sent == 0 {
            self.tx_codec
                .as_mut()
                .ok_or(SessionError::State)?
                .reset_encoder()?;
        }
        Ok(sent)
    }
    pub async fn receive_pcm(&mut self) -> SessionResult<ReceivedFrame> {
        let result = timeout(NEGOTIATION_DEADLINE, async {
            loop {
                if let Some(frame) = self.next().await? {
                    return Ok(frame);
                }
            }
        })
        .await
        .map_err(|_| SessionError::Timeout)
        .and_then(|result| result);
        if result.is_err() {
            self.block();
        }
        result
    }
    async fn send_speaking(&mut self, enabled: bool) -> SessionResult<()> {
        if enabled && !self.media_ready() {
            return Err(SessionError::DaveRequired);
        }
        self.send_json(&json!({"op":5,"d":{"speaking":u8::from(enabled),"delay":0,
            "ssrc":self.state.ssrc.ok_or(SessionError::State)?}}))
            .await
    }
    pub async fn close(&mut self) -> SessionResult<()> {
        if self.state.phase == SessionPhase::Closed {
            return Ok(());
        }
        let speaking = if self.state.speaking_sent {
            self.send_speaking(false).await
        } else {
            Ok(())
        };
        self.state.speaking_sent = false;
        self.state.phase = SessionPhase::Closed;
        self.dave = None;
        self.key = None;
        self.tx_cipher = None;
        self.tx_codec = None;
        self.receivers.clear();
        self.udp = None;
        let closed = self.send_message(Message::Close(None)).await;
        merge_cleanup(speaking, closed)
    }
}

fn recheck_manual() -> SessionResult<()> {
    ManualLivePermit::from_ui_action(true, false)
        .map(|_| ())
        .map_err(|_| SessionError::ManualDenied)
}
fn stopped(stop: &watch::Receiver<bool>) -> bool {
    *stop.borrow() || stop.has_changed().is_err()
}
async fn wait_stop(stop: &mut watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        if stop.changed().await.is_err() {
            return;
        }
    }
}
fn merge_cleanup(result: SessionResult<()>, cleanup: SessionResult<()>) -> SessionResult<()> {
    match (result, cleanup) {
        (Ok(()), cleanup) => cleanup,
        (Err(error), Ok(())) => Err(error),
        (Err(cause), Err(cleanup)) => Err(SessionError::Cleanup {
            cause: Box::new(cause),
            cleanup: Box::new(cleanup),
        }),
    }
}
struct Observer<F: Fn(AudioSessionPhase)> {
    callback: F,
    done: bool,
}
impl<F: Fn(AudioSessionPhase)> Drop for Observer<F> {
    fn drop(&mut self) {
        if !self.done {
            (self.callback)(if std::thread::panicking() {
                AudioSessionPhase::Failed
            } else {
                AudioSessionPhase::Stopped
            });
        }
    }
}

/// UI-only entry: caller must pair VOICE_STATE_UPDATE/VOICE_SERVER_UPDATE from
/// the same current authenticated session after a manual channel click. Context
/// freshness and account ownership cannot be inferred from these strings.
/// Cancelling/awaiting/dropping this future must happen on the CPAL/DAVE owner
/// thread. Active is emitted only after authenticated DAVE AND actual CPAL start.
pub async fn run_manual_audio_session(
    permit: ManualLivePermit,
    context: VoiceContext,
    request: AudioStart,
    stop: watch::Receiver<bool>,
    callback: impl Fn(AudioSessionPhase),
) -> SessionResult<()> {
    run_manual_audio_session_with_activity(permit, context, request, stop, callback, |_| {}).await
}

pub async fn run_manual_audio_session_with_activity(
    permit: ManualLivePermit,
    context: VoiceContext,
    request: AudioStart,
    stop: watch::Receiver<bool>,
    callback: impl Fn(AudioSessionPhase),
    activity: impl Fn(crate::voice_activity::SpeechActivity),
) -> SessionResult<()> {
    run_manual_audio_session_controlled(permit, context, request, stop, callback, activity, None)
        .await
}

pub async fn run_manual_audio_session_controlled(
    permit: ManualLivePermit,
    context: VoiceContext,
    request: AudioStart,
    stop: watch::Receiver<bool>,
    callback: impl Fn(AudioSessionPhase),
    activity: impl Fn(crate::voice_activity::SpeechActivity),
    control: Option<Arc<crate::audio_control::Control>>,
) -> SessionResult<()> {
    run_manual_audio_session_with_membership(
        permit, context, request, stop, callback, activity, control, |_| {},
    ).await
}

/// Reports a fresh, scoped membership snapshot whenever the authenticated
/// DAVE transport changes. The callback also receives None on teardown.
/// This does not bind a Discord user ID to a Native Ed25519 peer key.
pub async fn run_manual_audio_session_with_membership(
    permit: ManualLivePermit,
    context: VoiceContext,
    request: AudioStart,
    mut stop: watch::Receiver<bool>,
    callback: impl Fn(AudioSessionPhase),
    activity: impl Fn(crate::voice_activity::SpeechActivity),
    control: Option<Arc<crate::audio_control::Control>>,
    membership: impl Fn(Option<VoiceMembershipFacts>),
) -> SessionResult<()> {
    struct ClearActivity<F: Fn(crate::voice_activity::SpeechActivity)>(F);
    impl<F: Fn(crate::voice_activity::SpeechActivity)> Drop for ClearActivity<F> {
        fn drop(&mut self) {
            (self.0)(Default::default());
        }
    }
    let activity = ClearActivity(activity);
    struct ClearMembership<F: Fn(Option<VoiceMembershipFacts>)>(F);
    impl<F: Fn(Option<VoiceMembershipFacts>)> Drop for ClearMembership<F> {
        fn drop(&mut self) {
            (self.0)(None);
        }
    }
    let membership = ClearMembership(membership);
    let mut observer = Observer {
        callback,
        done: false,
    };
    (observer.callback)(AudioSessionPhase::Idle);
    let result = async {
        if (!request.capture && !request.output) || stopped(&stop) {
            return Ok(());
        }
        recheck_manual()?;
        let _device_owner = control
            .as_ref()
            .map(|c| c.reserve(2))
            .transpose()
            .map_err(|_| {
                SessionError::from(voice::VoiceError::AudioAlreadyStarted).at(VoiceStage::Device)
            })?;
        (observer.callback)(AudioSessionPhase::Negotiating);
        let mut transport = tokio::select! { biased;
            _ = wait_stop(&mut stop) => return Ok(()),
            transport = Transport::connect_manual_session(permit, context) => transport?,
        };
        (membership.0)(transport.membership_facts());
        let mut audio = control.map_or_else(NativeAudio::default, |c| {
            NativeAudio::with_controls(c, false)
        });
        let result = if stopped(&stop) {
            Ok(())
        } else {
            match audio
                .start_explicit(request)
                .map_err(|e| SessionError::from(e).at(VoiceStage::Device))
            {
                Ok(()) if stopped(&stop) => Ok(()),
                Ok(()) if !audio.is_running() || audio.has_stream_error() => {
                    Err(SessionError::Media(voice::VoiceError::AudioStream).at(VoiceStage::Device))
                }
                Ok(()) => {
                    (observer.callback)(transport.audio_phase(true));
                    pump_audio(
                        &mut transport,
                        &mut audio,
                        request,
                        &mut stop,
                        &observer.callback,
                        &activity.0,
                        &membership.0,
                    )
                    .await
                }
                Err(error) => Err(error.into()),
            }
        };
        let result = merge_cleanup(
            result,
            audio
                .stop()
                .map_err(|e| SessionError::from(e).at(VoiceStage::Device)),
        );
        if result.is_ok() {
            merge_cleanup(result, transport.close().await)
        } else {
            result
        }
    }
    .await;
    observer.done = true;
    (observer.callback)(if result.is_ok() {
        AudioSessionPhase::Stopped
    } else {
        AudioSessionPhase::Failed
    });
    result
}
async fn pump_audio(
    transport: &mut Transport,
    audio: &mut NativeAudio,
    request: AudioStart,
    stop: &mut watch::Receiver<bool>,
    callback: &impl Fn(AudioSessionPhase),
    activity: &impl Fn(crate::voice_activity::SpeechActivity),
    membership: &impl Fn(Option<VoiceMembershipFacts>),
) -> SessionResult<()> {
    let mut speech = crate::voice_activity::SpeechTracker::new(transport.group_id);
    let mut published = crate::voice_activity::SpeechActivity::default();
    let mut send_gate = crate::audio_process::SendGate::default();
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if stopped(stop) {
            return Ok(());
        }
        if audio.has_stream_error() {
            return Err(SessionError::from(voice::VoiceError::AudioStream).at(VoiceStage::Device));
        }
        let current = speech.snapshot(std::time::Instant::now());
        if current != published {
            activity(current);
            published = current;
        }
        // next() can write control frames. Its bounded writes are not cancelled
        // by a capture tick; only its socket reads belong in the select below.
        transport
            .heartbeat_if_due()
            .await
            .map_err(|e| e.at(VoiceStage::Heartbeat))?;
        let due = transport
            .heartbeat_due
            .ok_or(SessionError::State.at(VoiceStage::Heartbeat))?;
        let mut buffer = [0; voice::MAX_VOICE_PACKET + 1];
        enum Event {
            Stop,
            Tick,
            Heartbeat,
            Ws(Option<Result<Message, tokio_tungstenite::tungstenite::Error>>),
            Udp(std::io::Result<usize>),
        }
        let event = tokio::select! { biased;
            _ = wait_stop(stop) => Event::Stop,
            message = transport.ws.next() => Event::Ws(message),
            _ = sleep_until(due) => Event::Heartbeat,
            length = transport.udp.as_ref().ok_or(SessionError::State.at(VoiceStage::Receive))?.recv(&mut buffer) => Event::Udp(length),
            _ = tick.tick() => Event::Tick,
        };
        match event {
            Event::Stop => return Ok(()),
            Event::Heartbeat => transport
                .heartbeat_if_due()
                .await
                .map_err(|e| e.at(VoiceStage::Heartbeat))?,
            Event::Ws(message) => {
                let media_was_ready=transport.media_ready();
                transport
                    .control(
                        message
                            .ok_or(SessionError::Closed(None))?
                            .map_err(|_| SessionError::WebSocket)?,
                    )
                    .await?;
                membership(transport.membership_facts());
                if !transport.devices_allowed() && audio.is_running() {
                    // Release devices/queued PCM throughout recovery; no stale
                    // capture crosses the new epoch and UI stops saying Active.
                    audio.stop()?;
                } else if transport.devices_allowed() && !audio.is_running() {
                    audio
                        .start_explicit(request)
                        .map_err(|e| SessionError::from(e).at(VoiceStage::Device))?;
                    if !audio.is_running() || audio.has_stream_error() {
                        return Err(SessionError::from(voice::VoiceError::AudioStream)
                            .at(VoiceStage::Device));
                    }
                }
                if !media_was_ready && transport.media_ready(){
                    audio.discard_capture();
                    send_gate=Default::default();
                }
                callback(transport.audio_phase(audio.is_running()));
                if !transport.media_ready() && !transport.local_activity_allowed() {
                    speech.clear();
                }
            }
            Event::Udp(length) => {
                let length = length.map_err(|_| SessionError::Io.at(VoiceStage::Receive))?;
                let Some(frame) = transport.receive_media_datagram(&buffer[..length])? else {
                    continue;
                };
                speech.observe(frame.user_id, &frame.pcm, std::time::Instant::now());
                if request.output {
                    // Full is reported as bounded whole-frame loss by the queue;
                    // stream/layout errors still terminate the session.
                    audio
                        .queue_output(&frame.pcm)
                        .map_err(|e| SessionError::from(e).at(VoiceStage::Playback))?;
                }
            }
            Event::Tick => {
                if transport.devices_allowed() && audio.is_running() {
                    audio.refresh_controls(request);
                }
                if !audio.capture_enabled() && transport.state.speaking_sent {
                    transport.send_speaking(false).await?;
                    transport.state.speaking_sent = false;
                    send_gate = Default::default();
                }
                if !transport.media_ready() {
                    // Observe one processed local frame for the self indicator,
                    // then discard the entire queue. No speaking control, Opus,
                    // DAVE encryption or UDP send is performed in this branch.
                    if transport.local_activity_allowed() && audio.is_running() && audio.capture_enabled() {
                        if let Some((pcm,epoch))=audio.try_controlled_capture()
                            .map_err(|e|SessionError::from(e).at(VoiceStage::Device))? {
                            if audio.capture_valid(epoch) && audio.transmitting(){
                                speech.observe(transport.self_id,&pcm,std::time::Instant::now());
                            }
                        }
                    }else{speech.clear();}
                    if transport.local_activity_allowed(){audio.drain_capture_queue();}else{audio.discard_capture();}
                    send_gate=Default::default();
                } else if audio.capture_available() && audio.is_running() {
                    if let Some((pcm, epoch)) = audio
                        .try_controlled_capture()
                        .map_err(|e| SessionError::from(e).at(VoiceStage::Device))?
                    {
                        // Drop captured waiting-room audio; never replay it when
                        // a peer joins and genuine MLS keys become available.
                        if transport.media_ready() {
                            let (send, end) = send_gate.frame(audio.transmitting());
                            if send {
                                transport.prepare_capture_epoch(epoch)?;
                                transport
                                    .send_pcm_guarded(&pcm, || audio.capture_valid(epoch))
                                    .await
                                    .map_err(|e| e.at(VoiceStage::Send))?;
                                speech.observe(transport.self_id, &pcm, std::time::Instant::now());
                            }
                            if !send {
                                transport.timestamp = transport
                                    .timestamp
                                    .wrapping_add(voice::FRAME_SAMPLES as u32);
                            }
                            if end && transport.state.speaking_sent {
                                transport.send_speaking(false).await?;
                                transport.state.speaking_sent = false;
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn send_audio_datagram(
    udp: &UdpSocket,
    wire: &[u8],
    valid: impl Fn() -> bool,
) -> SessionResult<usize> {
    timeout(WRITE_DEADLINE, async {
        loop {
            if !valid() {
                return Ok(0);
            }
            match udp.try_send(wire) {
                Ok(length) => return Ok(length),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    udp.writable().await.map_err(|_| SessionError::Io)?
                }
                Err(_) => return Err(SessionError::Io),
            }
        }
    })
    .await
    .map_err(|_| SessionError::Timeout)?
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    #[tokio::test]
    async fn audio_controls_muted_epoch_does_not_reach_loopback_udp_after_an_await() {
        use crate::audio_control::{Control, Settings};
        let control = Arc::new(Control::new(Settings {
            muted: false,
            ..Default::default()
        }));
        let receive = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        send.connect(receive.local_addr().unwrap()).await.unwrap();
        let epoch = control.capture_epoch();
        // This models the speaking-control await, which can yield to a UI mute.
        tokio::task::yield_now().await;
        let mut settings = control.settings();
        settings.muted = true;
        control.update(&settings).unwrap();
        settings.muted = false;
        control.update(&settings).unwrap();
        assert_eq!(
            send_audio_datagram(&send, b"synthetic-old-frame", || control.capture_epoch()
                == epoch)
            .await
            .unwrap(),
            0
        );
        let mut buffer = [0; 64];
        assert!(
            timeout(Duration::from_millis(25), receive.recv(&mut buffer))
                .await
                .is_err()
        );
        let current = control.capture_epoch();
        assert!(
            send_audio_datagram(&send, b"synthetic-current-frame", || control
                .capture_epoch()
                == current)
            .await
            .unwrap()
                > 0
        );
        let n = timeout(Duration::from_secs(1), receive.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], b"synthetic-current-frame");
    }
    #[test]
    fn media_routing_and_control_failures_have_specific_sanitized_diagnostics() {
        for (error, expected) in [
            (SessionError::UnknownSender, "rtp_sender_unmapped"),
            (SessionError::UnsupportedHeader, "rtp_header_unsupported"),
            (SessionError::State, "session_order_invalid"),
            (SessionError::Sequence, "ws_sequence_invalid"),
            (SessionError::Opcode(255), "ws_opcode_unsupported"),
            (SessionError::Mode, "transport_mode_unsupported"),
            (
                SessionError::ExternalSenderChanged,
                "external_sender_changed",
            ),
            (SessionError::ManualDenied, "manual_voice_denied"),
        ] {
            assert_eq!(error.diagnostic().class, expected);
        }
        assert_eq!(
            SessionError::UnsupportedHeader.diagnostic().phase,
            VoiceStage::Receive
        );
        let error = SessionError::Media(voice::VoiceError::Authentication).at(VoiceStage::Receive);
        assert_eq!(error.diagnostic().phase, VoiceStage::Receive);
        assert_eq!(error.diagnostic().class, "transport_authentication_failed");
        let playback = SessionError::Media(voice::VoiceError::AudioStream).at(VoiceStage::Playback);
        assert_eq!(
            playback.diagnostic().ui_message(),
            "fase_voz: audio_output_enqueue | codigo: audio_stream_failed"
        );
        assert_eq!(VoiceStage::Device.to_string(), "cpal_device_open");
    }
    #[test]
    fn rtcp_demux_does_not_confuse_marked_audio_or_truncated_headers() {
        for kind in [200, 201, 202, 203, 204, 205, 206, 207] {
            assert!(rtcp_candidate(&[0x80, kind, 0, 1, 0, 0, 0, 1]));
        }
        for kind in [120, 248] {
            assert!(!rtcp_candidate(&[0x80, kind, 0, 1, 0, 0, 0, 1]));
        }
        assert!(!rtcp_candidate(&[0x80, 200, 0, 1]));
        assert!(!rtcp_candidate(&[0x40, 200, 0, 1, 0, 0, 0, 1]));
    }
    #[test]
    fn endpoint_and_credential_rejections_have_distinct_sanitized_classes() {
        for (endpoint, token, expected) in [
            (None, "synthetic", "endpoint_missing"),
            (Some("voice.discord.media"), "", "voice_token_missing"),
            (
                Some("voice.discord.media"),
                "synthetic\n",
                "voice_token_invalid",
            ),
            (
                Some("voice.discord.media:0"),
                "synthetic",
                "endpoint_port_invalid",
            ),
            (
                Some("voice.discord.media:65536"),
                "synthetic",
                "endpoint_port_invalid",
            ),
            (
                Some("voice.discord.media:443:443"),
                "synthetic",
                "endpoint_authority_invalid",
            ),
            (
                Some("voice.discord.media.evil.test"),
                "synthetic",
                "endpoint_domain_denied",
            ),
            (
                Some("voice..discord.media"),
                "synthetic",
                "endpoint_hostname_invalid",
            ),
        ] {
            let e = validate_voice_server(endpoint, token).unwrap_err();
            assert_eq!(e.diagnostic().class, expected);
            let text = e.diagnostic().ui_message();
            assert!(!text.contains("synthetic") && !text.contains("evil.test"));
        }
        assert_eq!(
            validate_voice_server(Some("sweetwater-12345.discord.media:2048"), "synthetic")
                .unwrap()
                .port(),
            Some(2048)
        );
    }
    #[test]
    fn dns_policy_retains_public_only_constraint_with_specific_reasons() {
        let public: SocketAddr = "8.8.8.8:2048".parse().unwrap();
        let private: SocketAddr = "127.0.0.1:2048".parse().unwrap();
        assert_eq!(validate_voice_addresses(&[public]).unwrap(), public);
        for (addresses, expected) in [
            (vec![], "dns_no_addresses"),
            (vec![public; 17], "dns_answer_limit"),
            (vec![public, private], "dns_nonpublic_address"),
        ] {
            let e = validate_voice_addresses(&addresses).unwrap_err();
            assert_eq!(e.diagnostic().class, expected);
            assert_eq!(e.diagnostic().phase, VoiceStage::Resolve);
            assert!(!e.diagnostic().ui_message().contains("8.8.8.8"));
        }
    }
    #[test]
    fn upgrade_headers_and_numeric_failure_survive_cleanup() {
        let request =
            voice_upgrade_request(&official_voice_url("c-gru1-12345.discord.media:80").unwrap())
                .unwrap();
        assert_eq!(
            request.uri().to_string(),
            "wss://c-gru1-12345.discord.media/?v=8"
        );
        assert_eq!(request.headers()[ORIGIN], "https://discord.com");
        assert_eq!(
            request.headers()[USER_AGENT],
            crate::captcha_protocol::AUTH_USER_AGENT
        );
        assert!(!request.headers().contains_key("authorization"));
        let failure = SessionError::Cleanup {
            cause: Box::new(SessionError::Upgrade(403)),
            cleanup: Box::new(SessionError::Closed(Some(1000))),
        }
        .diagnostic();
        assert!(failure.ui_message().contains("ws_upgrade_status_403"));
        assert!(SessionError::Closed(Some(4009))
            .at(VoiceStage::HelloIdentify)
            .diagnostic()
            .ui_message()
            .contains("ws_closed_code_4009"));
        assert!(SessionError::Timeout
            .at(VoiceStage::Discovery)
            .diagnostic()
            .ui_message()
            .contains("udp_ip_discovery_timeout"));
    }
    #[test]
    fn binary_server_mls_frames_use_big_endian_sequence_and_direction() {
        for op in [25, 27, 29, 30] {
            let bytes = [0x12, 0x34, op, 0xaa, 0xbb];
            let (seq, actual, payload) = server_mls_frame(&bytes).unwrap();
            assert_eq!(seq, 0x1234);
            assert_eq!(actual, op);
            assert_eq!(payload, [0xaa, 0xbb]);
        }
        for op in [26, 28] {
            assert!(server_mls_frame(&[0, 1, op, 7]).is_err());
        }
        assert!(server_mls_frame(&[0, 1, 25]).is_err());
    }
    #[test]
    fn binary_client_mls_frames_have_opcode_and_no_server_sequence_prefix() {
        for (op, payload) in [(26, vec![0, 1, 0, 2, 99]), (28, vec![0, 1, 0, 1, 99])] {
            let frame = DaveOutgoingFrame::WsBinary {
                op,
                bytes: payload.clone(),
            }
            .into_ws_binary()
            .unwrap();
            assert_eq!(frame[0], op);
            assert_eq!(&frame[1..], payload.as_slice());
        }
    }
}

#[cfg(test)]
mod membership_evidence_tests {
    use super::*;

    fn synthetic_context() -> VoiceContext {
        VoiceContext {
            guild_id: "10".into(),
            channel_id: "11".into(),
            user_id: "1".into(),
            session_id: "synthetic-gateway-session".into(),
            token: Zeroizing::new("synthetic-voice-token".into()),
            endpoint: "voice.discord.media".into(),
            recognized_members: vec![1],
        }
    }

    #[test]
    fn facts_snapshot_tracks_clients_connect_and_exit_events() {
        let context = synthetic_context();
        let mut state = VoiceGatewayState::new(&context).unwrap();
        // Pre-DAVE negotiation: version unset, session half must stay closed.
        let facts = state.membership_facts();
        assert!(!facts.alive());
        assert_eq!(facts.guild_id, 10);
        assert_eq!(facts.channel_id, 11);
        assert_eq!(facts.self_id, 1);
        assert_eq!(facts.connected, [1]);
        assert_eq!(facts.revision, 1);
        // op11 Clients Connect over this authenticated WS adds members.
        let connect = json!({"op":11,"d":{"user_ids":["2","9"]}});
        state.receive_text(&connect.to_string()).unwrap();
        let facts = state.membership_facts();
        assert!(facts.connected.contains(&2u64) && facts.connected.contains(&9u64));
        assert_eq!(facts.revision, 2);
        // DAVE negotiation has not happened yet, so evidence stays denied.
        assert!(!facts.alive());
        // op13 exit removes exactly that participant from the evidence.
        let exit = json!({"op":13,"d":{"user_id":"9"}});
        state.receive_text(&exit.to_string()).unwrap();
        let facts = state.membership_facts();
        assert_eq!(facts.connected, [1, 2]);
        assert_eq!(facts.revision, 3);
        // A duplicate op13 is not a new epoch; stale controls still cannot
        // revive the departed user.
        state.receive_text(&exit.to_string()).unwrap();
        assert_eq!(state.membership_facts().revision, 3);
        // Without a live E2EE epoch, even the session half stays closed.
        assert!(!facts.session_confirms(10, 11, 2));
        // Wrong room or absent member is never confirmed either.
        let mut active = facts.clone();
        active.dave_version = Some(DAVE_PROTOCOL_VERSION);
        assert!(active.session_confirms(10, 11, 2));
        assert!(!active.session_confirms(20, 11, 2));
        assert!(!active.session_confirms(10, 11, 9));
        assert!(!active.session_confirms(10, 11, 0));
    }

    #[test]
    fn facts_reject_oversized_and_malformed_wire_member_lists() {
        use crate::dave::MAX_DAVE_MEMBERS;
        let mut state = VoiceGatewayState::new(&synthetic_context()).unwrap();
        let ids: Vec<u64> = (0..=MAX_DAVE_MEMBERS).map(|i| i as u64 + 2).collect();
        let oversized = json!({"op":11,"d":{"user_ids": ids}});
        // ControlEvent deliberately has no Debug because some variants carry
        // secret-bearing material; avoid unwrap_err's Debug bound.
        let failure = state.receive_text(&oversized.to_string()).err().expect("oversized members must fail");
        assert_eq!(failure.diagnostic().class, "payload");
        // A malformed member id keeps the phase fail-closed from now on.
        let malformed = json!({"op":11,"d":{"user_ids":["9x"]}});
        assert!(state.receive_text(&malformed.to_string()).is_err());
        assert_eq!(state.phase(), SessionPhase::Blocked);
    }

    #[test]
    fn facts_size_and_non_e2ee_epoch_fail_closed() {
        use crate::dave::MAX_DAVE_MEMBERS;
        let base = VoiceMembershipFacts {
            guild_id: 10,
            channel_id: 11,
            self_id: 1,
            connected: vec![1],
            dave_version: Some(0),
            revision: 1,
        };
        // Non-E2EE epoch: structurally complete, still not admission evidence.
        assert!(!base.alive());
        assert!(!base.session_confirms(10, 11, 1));
        // Full-but-not-oversized roster with an E2EE version is coherent.
        let members: Vec<u64> = (0..MAX_DAVE_MEMBERS).map(|i| i as u64 + 1).collect();
        let full = VoiceMembershipFacts {
            connected: members,
            dave_version: Some(DAVE_PROTOCOL_VERSION),
            ..base
        };
        assert!(full.alive());
        // One member above the DAVE bound fails closed.
        let overfull = VoiceMembershipFacts {
            connected: (0..=MAX_DAVE_MEMBERS).map(|i| i as u64 + 1).collect(),
            ..full
        };
        assert!(!overfull.alive());
    }
}
