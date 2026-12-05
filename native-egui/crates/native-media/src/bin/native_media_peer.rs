//! One **OS process** = one Native peer, for the two-process loopback laboratory.
//!
//! # What this process is
//!
//! A single invocation owns exactly one real UDP socket on `127.0.0.1`, one
//! [`SocketPeer`]/`PeerDriver`, one ephemeral Ed25519 identity and one E2EE
//! [`FrameCrypto`]. Two invocations of this binary therefore exchange signed,
//! E2EE, synthetic video across an actual kernel socket between two actual
//! PIDs. This is deliberately *not* two peers inside one process: there is no
//! shared address space, no shared `ControlNonceRegistry`, no shared clock and
//! no shared event loop between them.
//!
//! # What this process never does
//!
//! * No Discord account, token, gateway, REST or voice path exists here.
//!   `discord-native-media` exposes no account API, and this binary reads no
//!   credential file, environment variable or QR payload.
//! * No capture. Frames come only from [`SyntheticVideo`]. There is no camera,
//!   microphone, monitor, PipeWire, xdg-portal or window code path here, and no
//!   flag that enables one.
//! * No LAN. The only bind is [`SocketPeer::bind_ephemeral`], which uses
//!   `Ipv4Addr::LOCALHOST` and an OS-assigned ephemeral port. A non-loopback
//!   address cannot be configured, so this laboratory cannot be pointed at a
//!   network by accident or on purpose.
//! * No signalling server, no relay, no STUN/TURN. Peers are introduced by
//!   files inside `--ipc-dir`, and the peer identity pin is written there by
//!   the *parent* harness, never by the remote peer.
//!
//! # Explicit CLI/IPC contract
//!
//! ```text
//! native_media_peer --role initiator|responder --ipc-dir <dir>
//!   [--room 41] [--call 42] [--generation 9] [--epoch 11]
//!   [--frames 12] [--fps 30] [--width 320] [--height 240]
//!   [--bitrate 4000000] [--connect-timeout-ms 10000] [--run-timeout-ms 60000]
//! ```
//!
//! Files exchanged in `--ipc-dir` (all atomic, all bounded, mode 0600 on unix):
//!
//! | file | writer | reader | meaning |
//! | --- | --- | --- | --- |
//! | `<role>.binding.json` | each peer | parent harness + peer | ephemeral Ed25519 `PeerBinding` + the bound loopback UDP address |
//! | `<role>.pin.json` | parent harness | that same peer | the **out-of-band** pin: which remote identity and which remote UDP address this peer may talk to |
//! | `offer.json` | initiator | responder | signed `KeyOffer` + `SignedSdp` offer (literal SDP bytes) |
//! | `answer.json` | responder | initiator | signed `KeyAnswer` + `SignedSdp` answer |
//! | `done.<role>` | each peer | the other peer | this peer finished sending *and* verifying all frames |
//! | `report.<role>.json` | each peer | parent harness | counters, and the PID proof |
//!
//! A peer refuses to negotiate until its own pin file exists, and refuses to
//! continue when the pin disagrees with the remote's published binding. That
//! is what keeps `crypto.rs`'s "pin the `PeerBinding` out of band" rule honest:
//! the pin is an operator/harness decision, not trust-on-first-use of bytes
//! that arrived from the remote side.
//!
//! # Scope of the security claim
//!
//! The pin file is an *authorization artifact*, not a protected channel: both
//! peers run as the same OS user and can read the whole directory. This proves
//! two-process exchange and explicit authorization wiring; it is not a defence
//! against a hostile co-tenant with the same UID. A shipped product needs a
//! protected persistent identity, a real peer trust bootstrap, and its own
//! transport for these messages.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use discord_native_media::codec::VideoCodec;
use discord_native_media::audio_codec::AudioCodec;
use discord_native_media::contract::{MediaKey, TrackKind, VideoFormat};
use discord_native_media::crypto::{
    FrameCrypto, KeyAnswer, KeyOffer, NativeIdentity, PeerBinding, SessionScope,
    answer, initiate,
};
use discord_native_media::local_control::{ControlListener, ControlStream};
use discord_native_media::signalling::{ControlNonceRegistry, SdpRole, SignedSdp};
use discord_native_media::signalling_wire::SignallingMessage;
use discord_native_media::socket_host::{SocketPeer, SocketStats};
use discord_native_media::synthetic::{SyntheticAudio, SyntheticVideo, read_rgba_marker};
use discord_native_media::transport::{DriverEvent, InboundCodec, install_process_crypto_provider};
use serde::{Deserialize, Serialize};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::media::Direction;

/// Wire format version for every file this binary writes.
const IPC_VERSION: u32 = 1;
/// No IPC file may exceed this size; a larger file is refused, never read.
const MAX_IPC_BYTES: usize = 256 * 1024;
/// Poll period while waiting for the peer's next file or done marker.
const POLL: Duration = Duration::from_millis(1);
/// Signed SDP lifetime. Bounded by `signalling::MAX_CONTROL_AGE_MS` (5 min).
const CONTROL_LIFETIME_MS: u64 = 60_000;
/// Literal written into the pin file so an auditor can see who issued it.
const PIN_ISSUER: &str = "parent-harness";

#[cfg(unix)]
fn parent_pid() -> u32 { std::os::unix::process::parent_id() }
#[cfg(not(unix))]
fn parent_pid() -> u32 { 0 }

type LabResult<T> = Result<T, String>;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Initiator => "initiator",
            Self::Responder => "responder",
        }
    }

    fn peer_name(self) -> &'static str {
        match self {
            Self::Initiator => "responder",
            Self::Responder => "initiator",
        }
    }

    /// Exactly one peer may be ICE-controlling, or nomination deadlocks.
    fn controlling(self) -> bool {
        self == Self::Initiator
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "initiator" => Some(Self::Initiator),
            "responder" => Some(Self::Responder),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Config {
    role: Role,
    ipc_dir: PathBuf,
    tcp_control: bool,
    room: u8,
    call: u8,
    generation: u64,
    epoch: u64,
    frames: u64,
    fps: u32,
    width: u32,
    height: u32,
    bitrate: u32,
    connect_timeout: Duration,
    run_timeout: Duration,
}

impl Config {
    fn format(&self) -> VideoFormat {
        VideoFormat {
            width: self.width,
            height: self.height,
        }
    }

    fn binding_file(&self) -> String {
        format!("{}.binding.json", self.role.name())
    }

    fn pin_file(&self) -> String {
        format!("{}.pin.json", self.role.name())
    }

    fn report_file(&self) -> String {
        format!("report.{}.json", self.role.name())
    }

    fn done_file(&self) -> String {
        format!("done.{}", self.role.name())
    }

    fn peer_done_file(&self) -> String {
        format!("done.{}", self.role.peer_name())
    }
}

#[derive(Debug)]
enum Parsed {
    Run(Config),
    Help,
}

fn usage() -> String {
    [
        "native_media_peer -- one Native peer in one OS process (loopback laboratory)",
        "",
        "  --role <initiator|responder>   required; the initiator controls ICE and offers",
        "  --ipc-dir <dir>                required; explicit handshake/report directory",
        "  --tcp-control <0|1>            use DNW1 over local TCP instead of offer/answer files",
        "  --room <u8>                    room id fill byte            (default 41)",
        "  --call <u8>                    call id fill byte            (default 42)",
        "  --generation <u64>             membership generation       (default 9)",
        "  --epoch <u64>                  key epoch                   (default 11)",
        "  --frames <u64>                 synthetic frames each side sends and verifies (default 12)",
        "  --fps <u32>                    synthetic frame rate        (default 30)",
        "  --width <u32>                  synthetic width             (default 320)",
        "  --height <u32>                 synthetic height            (default 240)",
        "  --bitrate <u32>                OpenH264 target bitrate     (default 4000000)",
        "  --connect-timeout-ms <u64>     pin + handshake deadline    (default 10000)",
        "  --run-timeout-ms <u64>         media + acknowledgement deadline (default 60000)",
        "",
        "No Discord token, no account, no capture device, no LAN bind exists in this binary.",
    ]
    .join("\n")
}

fn parse_args(args: &[String]) -> LabResult<Parsed> {
    let mut role: Option<Role> = None;
    let mut ipc_dir: Option<PathBuf> = None;
    let mut tcp_control = false;
    let mut room = 41u8;
    let mut call = 42u8;
    let mut generation = 9u64;
    let mut epoch = 11u64;
    let mut frames = 12u64;
    let mut fps = 30u32;
    let mut width = 320u32;
    let mut height = 240u32;
    let mut bitrate = 4_000_000u32;
    let mut connect_timeout_ms = 10_000u64;
    let mut run_timeout_ms = 60_000u64;

    let mut at = 0usize;
    while at < args.len() {
        let flag = args[at].as_str();
        if flag == "-h" || flag == "--help" {
            return Ok(Parsed::Help);
        }
        let value = args
            .get(at + 1)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        match flag {
            "--role" => {
                role = Some(Role::parse(value).ok_or_else(|| {
                    format!("--role must be initiator or responder, got {value:?}")
                })?)
            }
            "--ipc-dir" => ipc_dir = Some(PathBuf::from(value)),
            "--tcp-control" => tcp_control = match value.as_str() {
                "0" => false, "1" => true,
                _ => return Err("--tcp-control must be 0 or 1".to_owned()),
            },
            "--room" => room = parse_number(value)?,
            "--call" => call = parse_number(value)?,
            "--generation" => generation = parse_number(value)?,
            "--epoch" => epoch = parse_number(value)?,
            "--frames" => frames = parse_number(value)?,
            "--fps" => fps = parse_number(value)?,
            "--width" => width = parse_number(value)?,
            "--height" => height = parse_number(value)?,
            "--bitrate" => bitrate = parse_number(value)?,
            "--connect-timeout-ms" => connect_timeout_ms = parse_number(value)?,
            "--run-timeout-ms" => run_timeout_ms = parse_number(value)?,
            other => return Err(format!("unknown argument {other:?}")),
        }
        at += 2;
    }

    let role = role.ok_or("--role is required")?;
    let ipc_dir = ipc_dir.ok_or("--ipc-dir is required")?;
    let config = Config {
        role,
        ipc_dir,
        tcp_control,
        room,
        call,
        generation,
        epoch,
        frames,
        fps,
        width,
        height,
        bitrate,
        connect_timeout: Duration::from_millis(connect_timeout_ms),
        run_timeout: Duration::from_millis(run_timeout_ms),
    };
    if config.frames == 0 {
        return Err("--frames must be at least 1".to_owned());
    }
    if config.fps == 0 || config.fps > 60 {
        return Err("--fps must be between 1 and 60".to_owned());
    }
    if config.generation == 0 || config.epoch == 0 || config.room == 0 || config.call == 0 {
        return Err("--room/--call/--generation/--epoch must not be zero".to_owned());
    }
    // Fail before any socket or file is touched when the geometry is invalid.
    config
        .format()
        .pixels()
        .map_err(|error| format!("invalid --width/--height: {error:?}"))?;
    Ok(Parsed::Run(config))
}

fn parse_number<T: std::str::FromStr>(text: &str) -> LabResult<T> {
    text.parse::<T>()
        .map_err(|_| format!("{text:?} is not a valid number"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(Parsed::Help) => println!("{}", usage()),
        Ok(Parsed::Run(config)) => {
            if let Err(error) = run(&config) {
                eprintln!(
                    "native_media_peer {} failed: {error}",
                    config.role.name()
                );
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("{error}\n\n{}", usage());
            std::process::exit(2);
        }
    }
}

// ---------------------------------------------------------------------------
// IPC: bounded, atomic, unix-private files
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct BindingWire {
    version: u32,
    role: String,
    peer: String,
    signing_public_key: String,
    /// The exact loopback address this process bound, e.g. `127.0.0.1:41234`.
    udp: String,
    #[serde(default)]
    control_tcp: Option<String>,
    pid: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct PinWire {
    version: u32,
    /// Role that is allowed to consume this pin.
    owner: String,
    /// The pinned remote `PeerId`.
    peer: String,
    /// The pinned remote Ed25519 public key.
    signing_public_key: String,
    /// The pinned remote UDP address.
    udp: String,
    #[serde(default)]
    control_tcp: Option<String>,
    issued_by: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ScopeWire {
    room: String,
    call: String,
    generation: u64,
    epoch: u64,
    initiator: String,
    responder: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyOfferWire {
    scope: ScopeWire,
    ephemeral_public: String,
    nonce: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyAnswerWire {
    scope: ScopeWire,
    ephemeral_public: String,
    nonce: String,
    offer_hash: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignedSdpWire {
    role: String,
    scope: ScopeWire,
    sender: String,
    recipient: String,
    nonce: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
    key_exchange_digest: String,
    sdp: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct OfferWire {
    version: u32,
    /// The offerer's own view of its bound address; the answerer checks it
    /// against its pin instead of trusting it.
    remote_udp: String,
    key_offer: KeyOfferWire,
    signed_sdp: SignedSdpWire,
}

#[derive(Debug, Serialize, Deserialize)]
struct AnswerWire {
    version: u32,
    remote_udp: String,
    key_answer: KeyAnswerWire,
    signed_sdp: SignedSdpWire,
}

#[derive(Debug, Serialize, Deserialize)]
struct ReportWire {
    version: u32,
    role: String,
    control_transport: String,
    pid: u32,
    parent_pid: u32,
    connected: bool,
    frames_sent: u64,
    frames_verified: u64,
    audio_sent: u64,
    audio_verified: u64,
    audio_samples_verified: u64,
    audio_peak: u16,
    marker_failures: u64,
    auth_failures: u64,
    control_nonces: usize,
    datagrams_sent: u64,
    datagrams_received: u64,
    hostile_datagrams_rejected: u64,
    queued_send_bytes: usize,
    elapsed_ms: u64,
}

fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> LabResult<()> {
    if bytes.len() > MAX_IPC_BYTES {
        return Err(format!(
            "{name}: refusing to write {} bytes (bound {MAX_IPC_BYTES})",
            bytes.len()
        ));
    }
    // Same directory, so `rename` is atomic: a reader never sees a partial file.
    let temp = dir.join(format!("{name}.{}.tmp", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp)
        .map_err(|error| format!("open {}: {error}", temp.display()))?;
    std::io::Write::write_all(&mut file, bytes)
        .map_err(|error| format!("write {}: {error}", temp.display()))?;
    std::io::Write::flush(&mut file)
        .map_err(|error| format!("flush {}: {error}", temp.display()))?;
    drop(file);
    fs::rename(&temp, dir.join(name))
        .map_err(|error| format!("rename into {name}: {error}"))?;
    Ok(())
}

fn write_json<T: Serialize>(dir: &Path, name: &str, value: &T) -> LabResult<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("serialize {name}: {error}"))?;
    write_atomic(dir, name, &bytes)
}

fn read_when_present(dir: &Path, name: &str, deadline: Instant) -> LabResult<Vec<u8>> {
    use std::io::Read;
    loop {
        match fs::File::open(dir.join(name)) {
            Ok(mut file) => {
                let meta = file.metadata().map_err(|error| format!("{name}: {error}"))?;
                if !meta.is_file() || meta.len() > MAX_IPC_BYTES as u64 {
                    return Err(format!("{name}: not a bounded regular IPC file"));
                }
                // Do not allocate an attacker-declared file size before
                // checking the cap. Also bound the actual read in case a file
                // grows between metadata and the read, or changes beneath us.
                let mut bytes = Vec::new();
                file.by_ref().take((MAX_IPC_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map_err(|error| format!("read {name}: {error}"))?;
                if bytes.len() > MAX_IPC_BYTES {
                    return Err(format!(
                        "{name}: {} bytes exceeds the {MAX_IPC_BYTES} byte bound",
                        bytes.len()
                    ));
                }
                return Ok(bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if Instant::now() >= deadline {
                    return Err(format!("{name} never appeared before the deadline"));
                }
                thread::sleep(POLL);
            }
            Err(error) => return Err(format!("read {name}: {error}")),
        }
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(
    dir: &Path,
    name: &str,
    deadline: Instant,
) -> LabResult<T> {
    let bytes = read_when_present(dir, name, deadline)?;
    serde_json::from_slice(&bytes).map_err(|error| format!("parse {name}: {error}"))
}

fn exists(dir: &Path, name: &str) -> bool {
    dir.join(name).exists()
}

fn now_ms() -> LabResult<u64> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock before the epoch: {error}"))?
        .as_millis();
    u64::try_from(millis).map_err(|_| "system clock out of range".to_owned())
}

// ---------------------------------------------------------------------------
// hex, scopes and wire mapping
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn hex_value(byte: u8) -> LabResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(format!("invalid hex character {:?}", other as char)),
    }
}

fn unhex<const N: usize>(text: &str) -> LabResult<[u8; N]> {
    if text.len() != N * 2 {
        return Err(format!(
            "expected {} hex characters, got {}",
            N * 2,
            text.len()
        ));
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let high = hex_value(bytes[index * 2])?;
        let low = hex_value(bytes[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Ok(out)
}

fn binding_from_hex(peer: &str, signing_public_key: &str) -> LabResult<PeerBinding> {
    let binding = PeerBinding {
        peer: unhex::<32>(peer)?,
        signing_public_key: unhex::<32>(signing_public_key)?,
    };
    if !binding.verify() {
        return Err("PeerBinding is self-inconsistent".to_owned());
    }
    Ok(binding)
}

fn scope_to_wire(scope: SessionScope) -> ScopeWire {
    ScopeWire {
        room: hex(&scope.room),
        call: hex(&scope.call),
        generation: scope.generation,
        epoch: scope.epoch,
        initiator: hex(&scope.initiator),
        responder: hex(&scope.responder),
    }
}

fn scope_from_wire(wire: &ScopeWire) -> LabResult<SessionScope> {
    Ok(SessionScope {
        room: unhex::<16>(&wire.room)?,
        call: unhex::<16>(&wire.call)?,
        generation: wire.generation,
        epoch: wire.epoch,
        initiator: unhex::<32>(&wire.initiator)?,
        responder: unhex::<32>(&wire.responder)?,
    })
}

fn key_offer_to_wire(offer: &KeyOffer) -> KeyOfferWire {
    KeyOfferWire {
        scope: scope_to_wire(offer.scope),
        ephemeral_public: hex(&offer.ephemeral_public),
        nonce: hex(&offer.nonce),
        signature: hex(&offer.signature),
    }
}

fn key_offer_from_wire(wire: &KeyOfferWire) -> LabResult<KeyOffer> {
    let offer = KeyOffer {
        scope: scope_from_wire(&wire.scope)?,
        ephemeral_public: unhex::<32>(&wire.ephemeral_public)?,
        nonce: unhex::<16>(&wire.nonce)?,
        signature: unhex::<64>(&wire.signature)?,
    };
    if !offer.scope.valid() || offer.ephemeral_public == [0; 32] || offer.nonce == [0; 16] {
        return Err("KeyOffer wire fields are structurally invalid".to_owned());
    }
    Ok(offer)
}

fn key_answer_to_wire(reply: &KeyAnswer) -> KeyAnswerWire {
    KeyAnswerWire {
        scope: scope_to_wire(reply.scope),
        ephemeral_public: hex(&reply.ephemeral_public),
        nonce: hex(&reply.nonce),
        offer_hash: hex(&reply.offer_hash),
        signature: hex(&reply.signature),
    }
}

fn key_answer_from_wire(wire: &KeyAnswerWire) -> LabResult<KeyAnswer> {
    let reply = KeyAnswer {
        scope: scope_from_wire(&wire.scope)?,
        ephemeral_public: unhex::<32>(&wire.ephemeral_public)?,
        nonce: unhex::<16>(&wire.nonce)?,
        offer_hash: unhex::<32>(&wire.offer_hash)?,
        signature: unhex::<64>(&wire.signature)?,
    };
    if !reply.scope.valid() || reply.ephemeral_public == [0; 32] || reply.nonce == [0; 16] {
        return Err("KeyAnswer wire fields are structurally invalid".to_owned());
    }
    Ok(reply)
}

fn signed_sdp_to_wire(signed: &SignedSdp) -> LabResult<SignedSdpWire> {
    Ok(SignedSdpWire {
        role: match signed.role {
            SdpRole::Offer => "offer".to_owned(),
            SdpRole::Answer => "answer".to_owned(),
        },
        scope: scope_to_wire(signed.scope),
        sender: hex(&signed.sender),
        recipient: hex(&signed.recipient),
        nonce: hex(&signed.nonce),
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
        key_exchange_digest: hex(&signed.key_exchange_digest),
        // The SDP is produced by str0m as text; a non-UTF-8 body would be a
        // bug, not something to smuggle through a lossy conversion.
        sdp: String::from_utf8(signed.sdp.clone())
            .map_err(|_| "signed SDP is not valid UTF-8".to_owned())?,
        signature: hex(&signed.signature),
    })
}

fn signed_sdp_role(wire: &SignedSdpWire) -> LabResult<SdpRole> {
    match wire.role.as_str() {
        "offer" => Ok(SdpRole::Offer),
        "answer" => Ok(SdpRole::Answer),
        other => Err(format!("unknown SignedSdp role {other:?}")),
    }
}

fn signed_sdp_from_wire(wire: &SignedSdpWire) -> LabResult<SignedSdp> {
    let role = signed_sdp_role(wire)?;
    let scope = scope_from_wire(&wire.scope)?;
    let signed = SignedSdp {
        role,
        scope,
        sender: unhex::<32>(&wire.sender)?,
        recipient: unhex::<32>(&wire.recipient)?,
        nonce: unhex::<16>(&wire.nonce)?,
        issued_at_ms: wire.issued_at_ms,
        expires_at_ms: wire.expires_at_ms,
        key_exchange_digest: unhex::<32>(&wire.key_exchange_digest)?,
        sdp: wire.sdp.as_bytes().to_vec(),
        signature: unhex::<64>(&wire.signature)?,
    };
    if signed.sender != scope.initiator && signed.sender != scope.responder {
        return Err("SignedSdp sender outside session".to_owned());
    }
    if signed.sender == signed.recipient || signed.recipient != match role {
        SdpRole::Offer => scope.responder,
        SdpRole::Answer => scope.initiator,
    } {
        return Err("SignedSdp role/recipient mismatch".to_owned());
    }
    Ok(signed)
}

// ---------------------------------------------------------------------------
// The peer
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Progress {
    sent: u64,
    verified: u64,
    audio_sent: u64,
    audio_verified: u64,
    audio_samples_verified: u64,
    audio_peak: u16,
    marker_failures: u64,
    auth_failures: u64,
}

fn run(config: &Config) -> LabResult<()> {
    install_process_crypto_provider();
    let started = Instant::now();
    let dir = config.ipc_dir.clone();

    let identity = NativeIdentity::new_ephemeral()
        .map_err(|error| format!("ephemeral Ed25519 identity: {error:?}"))?;
    let binding = identity.binding();

    // One real loopback socket for this process only. There is no flag that
    // changes the address family, the host or the port policy.
    let mut socket = SocketPeer::bind_ephemeral(binding.peer, config.role.controlling())
        .map_err(|error| format!("bind 127.0.0.1:0: {error:?}"))?;
    let local_addr = socket.local_addr();
    if !local_addr.ip().is_loopback() {
        return Err(format!("refusing non-loopback bind {local_addr}"));
    }

    // The TCP signalling listener belongs ONLY to the initiating process and
    // is published only when the opt-in lab mode is requested. This never
    // listens on LAN/Internet and is not a production signalling service.
    let control_listener = if config.tcp_control && config.role == Role::Initiator {
        Some(ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap())
            .map_err(|error| format!("bind TCP loopback: {error:?}"))?)
    } else { None };
    let advertised_tcp = control_listener.as_ref().map(|listener| listener.local_addr().to_string());

    write_json(
        &dir,
        &config.binding_file(),
        &BindingWire {
            version: IPC_VERSION,
            role: config.role.name().to_owned(),
            peer: hex(&binding.peer),
            signing_public_key: hex(&binding.signing_public_key),
            udp: local_addr.to_string(),
            control_tcp: advertised_tcp.clone(),
            pid: std::process::id(),
        },
    )?;

    // Pin admission. The harness, not the remote peer, decides this identity.
    let deadline = Instant::now() + config.connect_timeout;
    let pin: PinWire = read_json(&dir, &config.pin_file(), deadline)?;
    if pin.owner != config.role.name() || pin.issued_by != PIN_ISSUER {
        return Err(format!(
            "pin file is addressed to {:?} and issued by {:?}",
            pin.owner, pin.issued_by
        ));
    }
    let pinned = binding_from_hex(&pin.peer, &pin.signing_public_key)?;
    let pinned_udp: SocketAddr = pin
        .udp
        .parse()
        .map_err(|_| format!("pin udp {:?} is not an address", pin.udp))?;
    if !pinned_udp.ip().is_loopback() || pinned_udp == local_addr {
        return Err(format!("pin udp {pinned_udp} is not a distinct loopback address"));
    }

    // The pinned identity must equal what the remote published, so no file in
    // the directory can silently repoint this peer at a different key.
    let published: BindingWire = read_json(
        &dir,
        &format!("{}.binding.json", config.role.peer_name()),
        deadline,
    )?;
    if published.version != IPC_VERSION || published.role != config.role.peer_name() {
        return Err("remote binding file has the wrong role or version".to_owned());
    }
    let published_binding = binding_from_hex(&published.peer, &published.signing_public_key)?;
    if published_binding != pinned {
        return Err("the out-of-band pin does not match the remote published identity".to_owned());
    }
    let published_udp: SocketAddr = published
        .udp
        .parse()
        .map_err(|_| format!("remote udp {:?} is not an address", published.udp))?;
    if published_udp != pinned_udp {
        return Err(format!(
            "the pinned udp {pinned_udp} does not match the remote published {published_udp}"
        ));
    }

    // Never dial an endpoint from the untrusted published binding alone. The
    // harness pins the exact destination together with the peer's Ed25519 key.
    if config.tcp_control && pin.control_tcp != published.control_tcp {
        return Err("the TCP control endpoint does not match the out-of-band pin".to_owned());
    }
    let mut control = if config.tcp_control {
        Some(match config.role {
            Role::Initiator => control_listener.as_ref().unwrap()
                .accept(config.connect_timeout)
                .map_err(|error| format!("TCP control accept: {error:?}"))?,
            Role::Responder => {
                let remote: SocketAddr = pin.control_tcp.as_ref()
                    .ok_or("the remote initiator has no pinned TCP control endpoint")?
                    .parse().map_err(|_| "pinned TCP control endpoint is not a socket address")?;
                ControlStream::connect_loopback(remote, config.connect_timeout)
                    .map_err(|error| format!("TCP control connect: {error:?}"))?
            },
        })
    } else { None };

    // Only now is one remote address admitted for this whole process.
    socket
        .pin_remote(pinned_udp)
        .map_err(|error| format!("pin remote {pinned_udp}: {error:?}"))?;

    let scope = SessionScope {
        room: [config.room; 16],
        call: [config.call; 16],
        generation: config.generation,
        epoch: config.epoch,
        initiator: match config.role {
            Role::Initiator => binding.peer,
            Role::Responder => pinned.peer,
        },
        responder: match config.role {
            Role::Initiator => pinned.peer,
            Role::Responder => binding.peer,
        },
    };
    if !scope.valid() {
        return Err("constructed SessionScope is invalid".to_owned());
    }

    let mut replay = ControlNonceRegistry::default();
    // The SDP exchange gets its own budget: the pin may already have consumed
    // part of the connect timeout, and a slow peer must not look like a
    // missing one.
    let sdp_deadline = Instant::now() + config.connect_timeout;
    let crypto = match config.role {
        Role::Initiator => offer_as_initiator(
            config,
            &identity,
            &mut socket,
            scope,
            pinned,
            pinned_udp,
            sdp_deadline,
            &mut replay,
            control.as_mut(),
        )?,
        Role::Responder => answer_as_responder(
            config,
            &identity,
            &mut socket,
            scope,
            pinned,
            pinned_udp,
            sdp_deadline,
            &mut replay,
            control.as_mut(),
        )?,
    };

    let (connected, progress, stats, queued) = exchange_media(config, &mut socket, crypto)?;
    let control_nonces = replay.len();
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    write_json(
        &dir,
        &config.report_file(),
        &ReportWire {
            version: IPC_VERSION,
            role: config.role.name().to_owned(),
            control_transport: if config.tcp_control { "dnw1_tcp_loopback" } else { "ipc_files" }.to_owned(),
            pid: std::process::id(),
            parent_pid: parent_pid(),
            connected,
            frames_sent: progress.sent,
            frames_verified: progress.verified,
            audio_sent: progress.audio_sent,
            audio_verified: progress.audio_verified,
            audio_samples_verified: progress.audio_samples_verified,
            audio_peak: progress.audio_peak,
            marker_failures: progress.marker_failures,
            auth_failures: progress.auth_failures,
            control_nonces,
            datagrams_sent: stats.datagrams_sent,
            datagrams_received: stats.datagrams_received,
            hostile_datagrams_rejected: stats.hostile_datagrams_rejected,
            queued_send_bytes: queued,
            elapsed_ms,
        },
    )?;

    if !connected {
        return Err("ICE/DTLS/SRTP was never established with the remote process".to_owned());
    }
    if progress.sent != config.frames || progress.verified != config.frames
        || progress.audio_sent != config.frames || progress.audio_verified != config.frames {
        return Err(format!(
            "media shortfall: {} of {} requested frames",
            progress.summary(),
            config.frames
        ));
    }
    if progress.audio_samples_verified != config.frames * 960 * 2
        || progress.audio_peak == 0 {
        return Err("Opus decoded PCM was missing samples or silent".to_owned());
    }
    if progress.marker_failures != 0 {
        return Err(format!(
            "{} synthetic markers did not match the authenticated stamps",
            progress.marker_failures
        ));
    }
    Ok(())
}

impl Progress {
    fn summary(&self) -> String {
        format!(
            "video_sent {} video_verified {} audio_sent {} audio_verified {} marker_failures {} auth_failures {}",
            self.sent, self.verified, self.audio_sent, self.audio_verified,
            self.marker_failures, self.auth_failures
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn offer_as_initiator(
    config: &Config,
    identity: &NativeIdentity,
    socket: &mut SocketPeer,
    scope: SessionScope,
    pinned: PeerBinding,
    pinned_udp: SocketAddr,
    deadline: Instant,
    replay: &mut ControlNonceRegistry,
    mut control: Option<&mut ControlStream>,
) -> LabResult<FrameCrypto> {
    let dir = &config.ipc_dir;
    let local_addr = socket.local_addr();
    let (key_offer, pending) =
        initiate(identity, pinned, scope).map_err(|error| format!("X25519 offer: {error:?}"))?;
    let issued_at_ms = now_ms()?;
    let expires_at_ms = issued_at_ms
        .checked_add(CONTROL_LIFETIME_MS)
        .ok_or("control lifetime overflow")?;

    socket
        .driver_mut()
        .create_offer(&[TrackKind::ScreenVideo, TrackKind::Microphone], Direction::SendRecv)
        .map_err(|error| format!("create_offer: {error:?}"))?;
    let sdp = socket
        .driver_mut()
        .take_offer()
        .ok_or("str0m produced no offer")?
        .to_sdp_string();
    let signed = SignedSdp::sign(
        identity,
        scope,
        SdpRole::Offer,
        sdp.as_bytes(),
        key_offer.binding_digest(),
        issued_at_ms,
        expires_at_ms,
    )
    .map_err(|error| format!("sign offer: {error:?}"))?;

    let (key_answer, signed_answer) = if let Some(stream) = control.as_deref_mut() {
        stream.send(&SignallingMessage::KeyOffer(key_offer.clone()))
            .map_err(|error| format!("TCP send KeyOffer: {error:?}"))?;
        stream.send(&SignallingMessage::SignedSdp(signed))
            .map_err(|error| format!("TCP send SignedSdp offer: {error:?}"))?;
        let key_answer = match stream.recv().map_err(|error| format!("TCP recv KeyAnswer: {error:?}"))? {
            SignallingMessage::KeyAnswer(answer) => answer,
            _ => return Err("TCP expected KeyAnswer".to_owned()),
        };
        let signed_answer = match stream.recv().map_err(|error| format!("TCP recv SDP answer: {error:?}"))? {
            SignallingMessage::SignedSdp(answer) => answer,
            _ => return Err("TCP expected SignedSdp answer".to_owned()),
        };
        (key_answer, signed_answer)
    } else {
        write_json(dir, "offer.json", &OfferWire {
            version: IPC_VERSION,
            remote_udp: local_addr.to_string(),
            key_offer: key_offer_to_wire(&key_offer),
            signed_sdp: signed_sdp_to_wire(&signed)?,
        })?;
        let answer: AnswerWire = read_json(dir, "answer.json", deadline)?;
        if answer.version != IPC_VERSION {
            return Err(format!("answer.json has version {}", answer.version));
        }
        if answer.remote_udp != pinned_udp.to_string() {
            return Err(format!(
                "answer.json states remote udp {} but the pin says {pinned_udp}",
                answer.remote_udp
            ));
        }
        (key_answer_from_wire(&answer.key_answer)?, signed_sdp_from_wire(&answer.signed_sdp)?)
    };
    if key_answer.scope != scope {
        return Err("key answer carries a foreign SessionScope".to_owned());
    }
    if signed_answer.role != SdpRole::Answer {
        return Err("SignedSdp reply is not an answer".to_owned());
    }
    // Verify before touching the local driver: the answer must be signed by the
    // pinned identity and bound to *this* X25519 exchange.
    signed_answer
        .verify(
            SdpRole::Answer,
            scope,
            pinned,
            key_answer.binding_digest(),
            now_ms()?,
            replay,
        )
        .map_err(|error| format!("verify signed answer: {error:?}"))?;
    let answer_sdp_str = std::str::from_utf8(&signed_answer.sdp).map_err(|_| "answer SDP is not UTF-8")?;
    let answer_sdp = SdpAnswer::from_sdp_string(answer_sdp_str)
        .map_err(|_| "answer SDP did not parse".to_owned())?;
    socket
        .driver_mut()
        .accept_answer(answer_sdp)
        .map_err(|error| format!("accept_answer: {error:?}"))?;
    pending
        .finish(&key_answer)
        .map_err(|error| format!("X25519 finish: {error:?}"))
}

#[allow(clippy::too_many_arguments)]
fn answer_as_responder(
    config: &Config,
    identity: &NativeIdentity,
    socket: &mut SocketPeer,
    scope: SessionScope,
    pinned: PeerBinding,
    pinned_udp: SocketAddr,
    deadline: Instant,
    replay: &mut ControlNonceRegistry,
    mut control: Option<&mut ControlStream>,
) -> LabResult<FrameCrypto> {
    let dir = &config.ipc_dir;
    let (key_offer, signed_offer) = if let Some(stream) = control.as_deref_mut() {
        let key_offer = match stream.recv().map_err(|error| format!("TCP recv KeyOffer: {error:?}"))? {
            SignallingMessage::KeyOffer(offer) => offer,
            _ => return Err("TCP expected KeyOffer".to_owned()),
        };
        let signed_offer = match stream.recv().map_err(|error| format!("TCP recv SDP offer: {error:?}"))? {
            SignallingMessage::SignedSdp(offer) => offer,
            _ => return Err("TCP expected SignedSdp offer".to_owned()),
        };
        (key_offer, signed_offer)
    } else {
        let offer: OfferWire = read_json(dir, "offer.json", deadline)?;
        if offer.version != IPC_VERSION {
            return Err(format!("offer.json has version {}", offer.version));
        }
        if offer.remote_udp != pinned_udp.to_string() {
            return Err(format!(
                "offer.json states remote udp {} but the pin says {pinned_udp}",
                offer.remote_udp
            ));
        }
        (key_offer_from_wire(&offer.key_offer)?, signed_sdp_from_wire(&offer.signed_sdp)?)
    };
    if key_offer.scope != scope {
        return Err("key offer carries a foreign SessionScope".to_owned());
    }
    if signed_offer.role != SdpRole::Offer {
        return Err("SignedSdp request is not an offer".to_owned());
    }
    signed_offer
        .verify(
            SdpRole::Offer,
            scope,
            pinned,
            key_offer.binding_digest(),
            now_ms()?,
            replay,
        )
        .map_err(|error| format!("verify signed offer: {error:?}"))?;

    let (key_answer, crypto) = answer(identity, pinned, scope, &key_offer)
        .map_err(|error| format!("X25519 answer: {error:?}"))?;
    let issued_at_ms = now_ms()?;
    let expires_at_ms = issued_at_ms
        .checked_add(CONTROL_LIFETIME_MS)
        .ok_or("control lifetime overflow")?;

    let offer_sdp_str = std::str::from_utf8(&signed_offer.sdp).map_err(|_| "offer SDP is not UTF-8")?;
    let offer_sdp = SdpOffer::from_sdp_string(offer_sdp_str)
        .map_err(|_| "offer SDP did not parse".to_owned())?;
    let (answer_sdp, _bindings) = socket
        .driver_mut()
        .accept_offer(offer_sdp, &[TrackKind::ScreenVideo, TrackKind::Microphone])
        .map_err(|error| format!("accept_offer: {error:?}"))?;
    let signed = SignedSdp::sign(
        identity,
        scope,
        SdpRole::Answer,
        answer_sdp.to_sdp_string().as_bytes(),
        key_answer.binding_digest(),
        issued_at_ms,
        expires_at_ms,
    )
    .map_err(|error| format!("sign answer: {error:?}"))?;

    if let Some(stream) = control.as_deref_mut() {
        stream.send(&SignallingMessage::KeyAnswer(key_answer))
            .map_err(|error| format!("TCP send KeyAnswer: {error:?}"))?;
        stream.send(&SignallingMessage::SignedSdp(signed))
            .map_err(|error| format!("TCP send SignedSdp answer: {error:?}"))?;
    } else {
        write_json(dir, "answer.json", &AnswerWire {
            version: IPC_VERSION,
            remote_udp: socket.local_addr().to_string(),
            key_answer: key_answer_to_wire(&key_answer),
            signed_sdp: signed_sdp_to_wire(&signed)?,
        })?;
    }
    Ok(crypto)
}

/// Synthetic source, real OpenH264, real AES-GCM, real SRTP, real socket, and
/// the peer's acknowledgement before teardown. Nothing here fabricates a frame.
fn exchange_media(
    config: &Config,
    socket: &mut SocketPeer,
    mut crypto: FrameCrypto,
) -> LabResult<(bool, Progress, SocketStats, usize)> {
    let format = config.format();
    let key = MediaKey {
        room: [config.room; 16],
        call: [config.call; 16],
        generation: config.generation,
        sender: socket.driver().peer_id(),
        epoch: config.epoch,
        track: TrackKind::ScreenVideo,
    };
    let mut source = SyntheticVideo::new(key, format, config.fps)
        .map_err(|error| format!("SyntheticVideo: {error:?}"))?;
    let audio_key = MediaKey { track: TrackKind::Microphone, ..key };
    let mut audio_source = SyntheticAudio::new(audio_key, 2)
        .map_err(|error| format!("SyntheticAudio: {error:?}"))?;
    let mut audio_encoder = AudioCodec::new(2)
        .map_err(|error| format!("Opus encoder: {error:?}"))?;
    let mut audio_decoder = AudioCodec::new(2)
        .map_err(|error| format!("Opus decoder: {error:?}"))?;
    let mut encoder = VideoCodec::new(config.bitrate, config.fps)
        .map_err(|error| format!("OpenH264 encoder: {error:?}"))?;
    let mut decoder = VideoCodec::new(config.bitrate, config.fps)
        .map_err(|error| format!("OpenH264 decoder: {error:?}"))?;
    decoder
        .expect_format(format)
        .map_err(|error| format!("pin decoder format: {error:?}"))?;

    // Phase 1: independent ICE/DTLS/SRTP on this process's own socket.
    let connected_deadline = Instant::now() + config.run_timeout;
    while !socket.driver().is_connected() && Instant::now() < connected_deadline {
        socket
            .tick(Instant::now())
            .map_err(|error| format!("handshake tick: {error:?}"))?;
        thread::sleep(POLL);
    }
    let connected = socket.driver().is_connected();
    let mut progress = Progress::default();

    if connected {
        let run_deadline = Instant::now() + config.run_timeout;
        while (progress.sent < config.frames || progress.verified < config.frames
            || progress.audio_sent < config.frames || progress.audio_verified < config.frames)
            && Instant::now() < run_deadline
        {
            pump_once(socket, &mut crypto, &mut encoder, &mut decoder,
                &mut audio_decoder, &mut progress)?;
            if progress.sent < config.frames {
                let raw = source
                    .next_frame()
                    .map_err(|error| format!("synthetic frame: {error:?}"))?;
                let encoded = encoder
                    .encode(&raw)
                    .map_err(|error| format!("OpenH264 encode: {error:?}"))?;
                let carrier = crypto
                    .seal_for_rtp(&encoded)
                    .map_err(|error| format!("E2EE seal: {error:?}"))?;
                socket
                    .driver_mut()
                    .write_video(&carrier)
                    .map_err(|error| format!("SRTP write: {error:?}"))?;
                progress.sent += 1;
            }
            if progress.audio_sent < config.frames {
                let pcm = audio_source.next_frame()
                    .map_err(|error| format!("synthetic PCM: {error:?}"))?;
                let opus = audio_encoder.encode(&pcm)
                    .map_err(|error| format!("Opus encode: {error:?}"))?;
                let encrypted = crypto.seal_audio(&opus)
                    .map_err(|error| format!("E2EE audio seal: {error:?}"))?;
                socket.driver_mut().write_audio(&encrypted)
                    .map_err(|error| format!("SRTP audio write: {error:?}"))?;
                progress.audio_sent += 1;
            }
            thread::sleep(POLL);
        }

        // Phase 2: this process is done, but the remote may still need
        // datagrams that are sitting in this process's own send queue. Keep
        // pumping and keep authenticating until the remote acknowledges the
        // same milestone, then tear down. Without this the sender can exit
        // before its last frames land.
        write_atomic(&config.ipc_dir, &config.done_file(), b"1")?;
        let ack_deadline = Instant::now() + config.connect_timeout;
        while !exists(&config.ipc_dir, &config.peer_done_file()) && Instant::now() < ack_deadline {
            pump_once(socket, &mut crypto, &mut encoder, &mut decoder,
                &mut audio_decoder, &mut progress)?;
            thread::sleep(POLL);
        }
        if !exists(&config.ipc_dir, &config.peer_done_file()) {
            return Err(format!(
                "the remote process never acknowledged done.{}",
                config.role.peer_name()
            ));
        }
    }

    let stats = socket.stats();
    let queued = socket.queued_send_bytes();
    socket.stop();
    crypto.stop();
    source.stop();
    audio_source.stop();
    audio_encoder.stop();
    audio_decoder.stop();
    encoder
        .stop()
        .map_err(|error| format!("encoder stop: {error:?}"))?;
    decoder
        .stop()
        .map_err(|error| format!("decoder stop: {error:?}"))?;
    Ok((connected, progress, stats, queued))
}

/// One bounded pass over this process's socket: flush, read, authenticate,
/// decode, and honour a remote keyframe request.
fn pump_once(
    socket: &mut SocketPeer,
    crypto: &mut FrameCrypto,
    encoder: &mut VideoCodec,
    decoder: &mut VideoCodec,
    audio_decoder: &mut AudioCodec,
    progress: &mut Progress,
) -> LabResult<()> {
    socket
        .tick(Instant::now())
        .map_err(|error| format!("udp tick: {error:?}"))?;
    for media in socket.driver_mut().take_inbound(8) {
        if media.codec == InboundCodec::Opus && media.track == Some(TrackKind::Microphone) {
            let verified = match crypto.open_audio_wire(&media.data) {
                Ok(verified) => verified,
                Err(_) => {
                    progress.auth_failures += 1;
                    continue;
                }
            };
            let packet = verified.packet();
            if packet.stamp.sequence != progress.audio_verified {
                return Err(format!("out-of-sequence authenticated audio packet: expected {}, got {}",
                    progress.audio_verified, packet.stamp.sequence));
            }
            let decoded = audio_decoder.decode_authenticated(&verified)
                .map_err(|error| format!("Opus decode: {error:?}"))?;
            if decoded.frame().stamp != packet.stamp
                || decoded.frame().samples.len() != 960 * 2
                || decoded.frame().channels != 2
            {
                return Err("authenticated Opus decoded to invalid PCM geometry".to_owned());
            }
            progress.audio_samples_verified += decoded.frame().samples.len() as u64;
            if let Some(peak) = decoded.frame().samples.iter().map(|s| s.unsigned_abs()).max() {
                progress.audio_peak = progress.audio_peak.max(peak);
            }
            progress.audio_verified += 1;
            continue;
        }
        if media.codec != InboundCodec::H264 || media.track != Some(TrackKind::ScreenVideo) {
            continue;
        }
        let verified = match crypto.open_from_rtp(&media.data) {
            Ok(verified) => verified,
            Err(_) => {
                // Never hand unverified bytes to the decoder.
                progress.auth_failures += 1;
                let _ = decoder.mark_transport_discontinuity();
                let _ = encoder.request_keyframe();
                continue;
            }
        };
        let decoded = decoder
            .decode_authenticated(&verified)
            .map_err(|error| format!("OpenH264 decode: {error:?}"))?;
        let Some(decoded) = decoded else { continue };
        // A marker that cannot be read, or that disagrees with the
        // authenticated stamp, is a counted failure: the run must fail, but
        // the stream must not be aborted half way with no report.
        match read_rgba_marker(&decoded) {
            Ok(marker) => {
                if marker != (decoded.stamp.sequence, decoded.stamp.pts_us) {
                    progress.marker_failures += 1;
                }
            }
            Err(_) => progress.marker_failures += 1,
        }
        progress.verified += 1;
    }
    for event in socket.driver_mut().take_events(32) {
        if let DriverEvent::KeyframeRequest { .. } = event {
            let _ = encoder.request_keyframe();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn hex_roundtrips_every_fixed_width_field() {
        let bytes: Vec<u8> = (0u8..=255).collect();
        let decoded = unhex::<256>(&hex(&bytes)).unwrap();
        assert_eq!(decoded.to_vec(), bytes);
        assert_eq!(unhex::<16>(&hex(&[0x41; 16])).unwrap(), [0x41; 16]);
        assert!(unhex::<32>("41").is_err());
        assert!(unhex::<2>("zz").is_err());
    }

    #[test]
    fn cli_requires_role_and_directory_and_rejects_junk() {
        assert!(matches!(parse_args(&args(&["--role", "nobody", "--ipc-dir", "."])), Err(_)));
        assert!(parse_args(&args(&["--role", "initiator"])).is_err());
        assert!(parse_args(&args(&["--ipc-dir", "."])).is_err());
        assert!(parse_args(&args(&["--nope", "1"])).is_err());
        assert!(matches!(parse_args(&args(&["--help"])), Ok(Parsed::Help)));
        assert!(parse_args(&args(&["--role", "responder", "--ipc-dir"])).is_err());
        assert!(parse_args(&args(&["--role", "initiator", "--ipc-dir", ".", "--frames", "0"])).is_err());
        assert!(parse_args(&args(&["--role", "initiator", "--ipc-dir", ".", "--fps", "0"])).is_err());
        assert!(parse_args(&args(&["--role", "initiator", "--ipc-dir", ".", "--fps", "120"])).is_err());
        match parse_args(&args(&["--role", "responder", "--ipc-dir", "."])) {
            Ok(Parsed::Run(config)) => {
                assert_eq!(config.role, Role::Responder);
                assert!(!config.role.controlling());
                assert_eq!(config.role.peer_name(), "initiator");
                assert_eq!(config.format(), VideoFormat { width: 320, height: 240 });
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn scope_wire_mapping_is_lossless_and_rejects_foreign_hex() {
        let identity = NativeIdentity::new_ephemeral().unwrap();
        let remote = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [41; 16],
            call: [42; 16],
            generation: 9,
            epoch: 11,
            initiator: identity.binding().peer,
            responder: remote.binding().peer,
        };
        assert_eq!(scope_from_wire(&scope_to_wire(scope)).unwrap(), scope);
        let mut broken = scope_to_wire(scope);
        broken.initiator = "zz".repeat(32);
        assert!(scope_from_wire(&broken).is_err());
        assert!(binding_from_hex(&hex(&[0u8; 32]), &hex(&[1u8; 32])).is_err());
    }
}
