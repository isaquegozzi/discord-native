//! Two **independent OS processes** exchange signed, E2EE, synthetic video.
//!
//! # What this test proves (and what it does not)
//!
//! * Two *separate* binaries are spawned by this test process. Each child owns
//!   one real UDP socket on `127.0.0.1`, one ephemeral Ed25519 identity, one
//!   signed X25519/Ed25519 handshake and one AES-GCM `FrameCrypto`. The
//!   reports carry each child's PID, and this test asserts that the two PIDs
//!   differ from each other **and** from the test's own PID. That is the
//!   difference between "two peers in one process" and "two processes".
//! * The bytes that cross the wire are real: str0m ICE/DTLS/SRTP over a kernel
//!   socket, an OpenH264-encoded Annex-B access unit, sealed per frame with
//!   AES-256-GCM, reassembled by the peer and only then decoded. The synthetic
//!   marker inside each decoded picture must match the authenticated stamp.
//! * No Discord account, token, gateway or REST call exists in this path, and
//!   the crate under test exposes no account API at all.
//! * No capture device is opened. The only source is `SyntheticVideo` inside
//!   the child, and the child has no capture flag.
//! * No LAN. The only bind is `127.0.0.1:0` inside `SocketPeer`; the addresses
//!   the children publish are asserted to be loopback here as well.
//!
//! # How the peers are introduced
//!
//! The children exchange files in one directory that this test creates:
//!
//! ```text
//! <role>.binding.json   each child publishes its identity + bound loopback port
//! <role>.pin.json       THIS test writes the out-of-band pin for that child
//! offer.json / answer.json   signed SDP + signed X25519 key exchange
//! done.<role> / report.<role>.json
//! ```
//!
//! The pin file is what keeps `crypto.rs`'s "pin the `PeerBinding` out of band"
//! rule honest: the child never adopts the identity that the remote published
//! on its own. The authority is this parent process, which stands in for the
//! human who would compare a code in a real deployment. The pin is an
//! *authorization artifact*, not a protected channel: both children run as the
//! same OS user and can read the whole directory. This test therefore proves
//! two-process exchange and explicit authorization wiring, and it does **not**
//! claim isolation from a hostile co-tenant with the same UID.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use discord_native_media::crypto::PeerBinding;
use serde::Deserialize;

/// Cargo builds this helper binary for the integration test and exposes its
/// absolute path through `CARGO_BIN_EXE_*`. No `Cargo.toml` change is needed:
/// `src/bin/*.rs` is an auto-discovered binary target.
const HELPER: &str = env!("CARGO_BIN_EXE_native_media_peer");

/// Frames each process sends *and* authenticates. Small enough to stay quick,
/// large enough to fragment into several SRTP datagrams.
const FRAMES: u64 = 40;
/// Handshake budget handed to each child.
const CONNECT_TIMEOUT_MS: u64 = 15_000;
/// Media + acknowledgement budget handed to each child.
const RUN_TIMEOUT_MS: u64 = 45_000;
/// How long this test waits for both children to exit.
const TEST_DEADLINE_MS: u64 = 120_000;

#[derive(Debug, Deserialize)]
struct BindingWire {
    version: u32,
    role: String,
    peer: String,
    signing_public_key: String,
    udp: String,
    #[serde(default)]
    control_tcp: Option<String>,
    pid: u32,
}

#[derive(Debug, Deserialize)]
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

struct Spawned {
    role: String,
    child: Child,
    stdout_log: PathBuf,
    stderr_log: PathBuf,
}

impl Spawned {
    /// Waits for the child, bounded by `deadline`. `None` means it had to be
    /// killed, which the caller reports as a failure with the captured logs.
    fn wait_until(&mut self, deadline: Instant) -> Option<ExitStatus> {
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => {
                    eprintln!("{}: try_wait failed: {error}", self.role);
                    return None;
                }
            }
        }
    }

    fn logs(&self) -> String {
        let stdout = fs::read_to_string(&self.stdout_log).unwrap_or_default();
        let stderr = fs::read_to_string(&self.stderr_log).unwrap_or_default();
        format!("--- {} stdout ---\n{stdout}\n--- {} stderr ---\n{stderr}", self.role, self.role)
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        // A panicking assertion must never leave an orphan peer behind.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_peer(role: &str, ipc_dir: &Path) -> Spawned {
    spawn_peer_with_config(role, ipc_dir, false, FRAMES)
}

fn spawn_peer_with_config(role: &str, ipc_dir: &Path, tcp_control: bool, frames: u64) -> Spawned {
    let stdout_log = ipc_dir.join(format!("stdout.{role}.log"));
    let stderr_log = ipc_dir.join(format!("stderr.{role}.log"));
    let stdout = File::create(&stdout_log).expect("create stdout log");
    let stderr = File::create(&stderr_log).expect("create stderr log");
    let child = Command::new(HELPER)
        .arg("--role")
        .arg(role)
        .arg("--ipc-dir")
        .arg(ipc_dir)
        .arg("--tcp-control")
        .arg(if tcp_control { "1" } else { "0" })
        .arg("--frames")
        .arg(frames.to_string())
        .arg("--connect-timeout-ms")
        .arg(CONNECT_TIMEOUT_MS.to_string())
        .arg("--run-timeout-ms")
        .arg(RUN_TIMEOUT_MS.to_string())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn native_media_peer");
    Spawned {
        role: role.to_owned(),
        child,
        stdout_log,
        stderr_log,
    }
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "odd hex length in {text:?}");
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("hex digit"))
        .collect()
}

fn binding_of(wire: &BindingWire) -> PeerBinding {
    let peer: [u8; 32] = unhex(&wire.peer).try_into().expect("32 byte peer id");
    let signing_public_key: [u8; 32] = unhex(&wire.signing_public_key)
        .try_into()
        .expect("32 byte signing key");
    PeerBinding {
        peer,
        signing_public_key,
    }
}

fn wait_for_binding(ipc_dir: &Path, role: &str, deadline: Instant) -> BindingWire {
    let path = ipc_dir.join(format!("{role}.binding.json"));
    loop {
        if let Ok(bytes) = fs::read(&path) {
            return serde_json::from_slice(&bytes).expect("parse binding file");
        }
        assert!(
            Instant::now() < deadline,
            "{role} never published its binding file"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn write_pin(ipc_dir: &Path, owner: &str, remote: &BindingWire) {
    let pin = serde_json::json!({
        "version": 1,
        "owner": owner,
        "peer": remote.peer,
        "signing_public_key": remote.signing_public_key,
        "udp": remote.udp,
        "control_tcp": remote.control_tcp,
        "issued_by": "parent-harness",
    });
    let bytes = serde_json::to_vec_pretty(&pin).expect("serialize pin");
    // Atomic publish: the child polls for this file and must never read a
    // half-written pin.
    let temp = ipc_dir.join(format!("{owner}.pin.json.{}.tmp", std::process::id()));
    fs::write(&temp, &bytes).expect("write pin temp file");
    fs::rename(&temp, ipc_dir.join(format!("{owner}.pin.json"))).expect("publish pin file");
}

fn read_report(ipc_dir: &Path, role: &str) -> ReportWire {
    let path = ipc_dir.join(format!("report.{role}.json"));
    let bytes = fs::read(&path).unwrap_or_else(|error| panic!("read {path:?}: {error}"));
    serde_json::from_slice(&bytes).expect("parse report file")
}

fn exercise_two_processes(tcp_control: bool, frames: u64) {
    // Cargo's own convention: integration test scratch space under the target
    // directory, removed when the test finishes.
    let ipc_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "native-media-two-process-{}-{tcp_control}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&ipc_dir);
    fs::create_dir_all(&ipc_dir).expect("create ipc directory");

    let mut initiator = spawn_peer_with_config("initiator", &ipc_dir, tcp_control, frames);
    let mut responder = spawn_peer_with_config("responder", &ipc_dir, tcp_control, frames);

    // The parent is the out-of-band authority: it reads both published
    // identities, checks them, and writes the pin each child must match.
    let publish_deadline = Instant::now() + Duration::from_millis(CONNECT_TIMEOUT_MS);
    let initiator_binding = wait_for_binding(&ipc_dir, "initiator", publish_deadline);
    let responder_binding = wait_for_binding(&ipc_dir, "responder", publish_deadline);

    assert_eq!(initiator_binding.version, 1);
    assert_eq!(responder_binding.version, 1);
    assert_eq!(initiator_binding.role, "initiator");
    assert_eq!(responder_binding.role, "responder");
    assert_ne!(initiator_binding.pid, responder_binding.pid);
    assert_ne!(initiator_binding.pid, std::process::id());
    assert_ne!(responder_binding.pid, std::process::id());

    // A published identity must be a real Ed25519 binding, and the two peers
    // must be different identities.
    let initiator_key = binding_of(&initiator_binding);
    let responder_key = binding_of(&responder_binding);
    assert!(initiator_key.verify(), "published initiator binding is invalid");
    assert!(responder_key.verify(), "published responder binding is invalid");
    assert_ne!(initiator_key.peer, responder_key.peer);
    if tcp_control {
        let address: std::net::SocketAddr = initiator_binding.control_tcp.as_ref()
            .expect("initiator must publish TCP control address")
            .parse().expect("TCP control address");
        assert!(address.ip().is_loopback());
        assert!(responder_binding.control_tcp.is_none());
    }

    // Loopback only: no child may bind a routable address.
    for wire in [&initiator_binding, &responder_binding] {
        let address: std::net::SocketAddr = wire.udp.parse().expect("udp address");
        assert!(
            address.ip().is_loopback(),
            "{} bound a non-loopback address: {address}",
            wire.role
        );
        assert_ne!(address.port(), 0);
    }

    write_pin(&ipc_dir, "initiator", &responder_binding);
    write_pin(&ipc_dir, "responder", &initiator_binding);

    let deadline = Instant::now() + Duration::from_millis(TEST_DEADLINE_MS);
    let initiator_status = initiator.wait_until(deadline);
    let responder_status = responder.wait_until(deadline);
    assert!(
        initiator_status.is_some(),
        "the initiator never exited\n{}",
        initiator.logs()
    );
    assert!(
        responder_status.is_some(),
        "the responder never exited\n{}",
        responder.logs()
    );
    let initiator_status = initiator_status.expect("initiator status");
    let responder_status = responder_status.expect("responder status");
    assert!(
        initiator_status.success(),
        "the initiator failed\n{}",
        initiator.logs()
    );
    assert!(
        responder_status.success(),
        "the responder failed\n{}",
        responder.logs()
    );

    let initiator_report = read_report(&ipc_dir, "initiator");
    let responder_report = read_report(&ipc_dir, "responder");

    // The PID proof: two independent OS processes, both children of this test.
    assert_ne!(initiator_report.pid, responder_report.pid);
    assert_ne!(initiator_report.pid, std::process::id());
    assert_ne!(responder_report.pid, std::process::id());
    assert_eq!(initiator_report.parent_pid, std::process::id());
    assert_eq!(responder_report.parent_pid, std::process::id());
    assert_eq!(initiator_report.pid, initiator_binding.pid);
    assert_eq!(responder_report.pid, responder_binding.pid);

    for report in [&initiator_report, &responder_report] {
        assert_eq!(report.version, 1);
        assert_eq!(report.control_transport,
            if tcp_control { "dnw1_tcp_loopback" } else { "ipc_files" });
        assert!(report.connected, "{} never reached ICE/DTLS/SRTP", report.role);
        assert_eq!(report.frames_sent, frames, "{} sent the wrong count", report.role);
        assert_eq!(
            report.frames_verified, frames,
            "{} verified the wrong count",
            report.role
        );
        assert_eq!(report.audio_sent, frames, "{} sent the wrong Opus count", report.role);
        assert_eq!(report.audio_verified, frames, "{} decoded the wrong Opus count", report.role);
        assert_eq!(report.audio_samples_verified, frames * 960 * 2,
            "{} decoded the wrong PCM sample count", report.role);
        assert!(report.audio_peak > 0, "{} delivered only silence", report.role);
        assert_eq!(report.marker_failures, 0, "{} decoded a wrong marker", report.role);
        assert_eq!(report.auth_failures, 0, "{} rejected a valid frame", report.role);
        assert_eq!(report.control_nonces, 1, "{} consumed a wrong nonce count", report.role);
        assert!(report.datagrams_sent > 0, "{} sent no datagram", report.role);
        assert!(
            report.datagrams_received >= frames,
            "{} received too few datagrams",
            report.role
        );
        assert_eq!(report.hostile_datagrams_rejected, 0);
        assert_eq!(report.queued_send_bytes, 0, "{} left bytes queued", report.role);
    }

    if tcp_control {
        assert!(!ipc_dir.join("offer.json").exists(), "TCP mode must not write offer.json");
        assert!(!ipc_dir.join("answer.json").exists(), "TCP mode must not write answer.json");
    }

    let _ = fs::remove_dir_all(&ipc_dir);
}

#[test]
fn two_os_processes_exchange_signed_e2ee_synthetic_video_over_loopback() {
    exercise_two_processes(false, FRAMES);
}

#[test]
fn two_os_processes_negotiate_over_dnw1_tcp_and_stream_udp() {
    exercise_two_processes(true, 100);
}

#[test]
fn mismatched_out_of_band_pin_stops_before_any_media_handshake() {
    let ipc_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "native-media-reject-bad-pin-{}", std::process::id()
    ));
    let _ = fs::remove_dir_all(&ipc_dir);
    fs::create_dir_all(&ipc_dir).expect("create negative test ipc dir");
    let mut initiator = spawn_peer("initiator", &ipc_dir);
    let responder = spawn_peer("responder", &ipc_dir);

    let deadline = Instant::now() + Duration::from_millis(CONNECT_TIMEOUT_MS);
    let host = wait_for_binding(&ipc_dir, "initiator", deadline);
    let guest = wait_for_binding(&ipc_dir, "responder", deadline);
    // Forged admission: this parent deliberately pins the wrong signing key,
    // but the actual guest's UDP address. Even a syntactically valid pin must
    // not override the binding published by the actual remote process.
    let incorrect = BindingWire {
        version: 1, role: "responder".into(),
        peer: host.peer, signing_public_key: host.signing_public_key,
        udp: guest.udp, control_tcp: None, pid: guest.pid,
    };
    write_pin(&ipc_dir, "initiator", &incorrect);

    let result = initiator.wait_until(Instant::now() + Duration::from_secs(5))
        .expect("bad pin was not rejected promptly");
    assert!(!result.success(), "bad pin was unexpectedly accepted");
    assert!(
        initiator.logs().contains("out-of-band pin does not match"),
        "expected the independent identity-pin check to reject it"
    );
    drop(initiator);
    drop(responder);
    let _ = fs::remove_dir_all(&ipc_dir);
}

#[test]
fn tampered_signed_sdp_is_rejected_between_two_real_processes() {
    let ipc_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "native-media-tampered-sdp-{}", std::process::id()
    ));
    let _ = fs::remove_dir_all(&ipc_dir);
    fs::create_dir_all(&ipc_dir).expect("create tamper test ipc dir");
    let initiator = spawn_peer("initiator", &ipc_dir);
    let mut responder = spawn_peer("responder", &ipc_dir);
    let deadline = Instant::now() + Duration::from_millis(CONNECT_TIMEOUT_MS);
    let host = wait_for_binding(&ipc_dir, "initiator", deadline);
    let guest = wait_for_binding(&ipc_dir, "responder", deadline);

    // Authorize only the sending side at first. The receiver cannot open the
    // control message until we have tampered with its signed SDP transcript.
    write_pin(&ipc_dir, "initiator", &guest);
    let offer_path = ipc_dir.join("offer.json");
    while !offer_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let bytes = fs::read(&offer_path).expect("initiator did not publish offer");
    let mut offer: serde_json::Value = serde_json::from_slice(&bytes).expect("offer JSON");
    let signed = offer["signed_sdp"]["signature"].as_str()
        .expect("signed offer signature").to_owned();
    let mut forged = signed.into_bytes();
    forged[0] = if forged[0] == b'a' { b'b' } else { b'a' };
    offer["signed_sdp"]["signature"] = String::from_utf8(forged).unwrap().into();
    let temp = ipc_dir.join("offer.json.tampered.tmp");
    fs::write(&temp, serde_json::to_vec(&offer).unwrap()).expect("tamper serialized offer");
    fs::rename(&temp, &offer_path).expect("atomically publish tampered offer");
    write_pin(&ipc_dir, "responder", &host);

    let status = responder.wait_until(Instant::now() + Duration::from_secs(5))
        .expect("responder did not fail on corrupted SignedSdp");
    assert!(!status.success(), "tampered SDP was accepted");
    assert!(responder.logs().contains("verify signed offer"),
        "responder should reject signature before ICE or media");
    drop(responder);
    drop(initiator);
    let _ = fs::remove_dir_all(&ipc_dir);
}

/// A peer with the correct pinned Ed25519 identity and working TCP connection
/// must still reject the other process's old membership epoch before media.
#[test]
fn different_epochs_reject_the_dnw1_offer_across_two_processes() {
    let ipc_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "native-media-foreign-epoch-{}", std::process::id()
    ));
    let _ = fs::remove_dir_all(&ipc_dir);
    fs::create_dir_all(&ipc_dir).expect("create epoch test ipc dir");
    let initiator = spawn_peer_with_config("initiator", &ipc_dir, true, 1);
    let stdout_path = ipc_dir.join("stdout.responder.log");
    let stderr_path = ipc_dir.join("stderr.responder.log");
    let mut responder = Spawned {
        role: "responder".to_owned(),
        child: Command::new(HELPER)
            .arg("--role").arg("responder")
            .arg("--ipc-dir").arg(&ipc_dir)
            .arg("--tcp-control").arg("1")
            .arg("--epoch").arg("12")
            .arg("--frames").arg("1")
            .arg("--connect-timeout-ms").arg(CONNECT_TIMEOUT_MS.to_string())
            .stdout(Stdio::from(File::create(&stdout_path).unwrap()))
            .stderr(Stdio::from(File::create(&stderr_path).unwrap()))
            .spawn().expect("spawn changed epoch responder"),
        stdout_log: stdout_path,
        stderr_log: stderr_path,
    };
    let deadline = Instant::now() + Duration::from_millis(CONNECT_TIMEOUT_MS);
    let host = wait_for_binding(&ipc_dir, "initiator", deadline);
    let guest = wait_for_binding(&ipc_dir, "responder", deadline);
    assert_ne!(host.pid, guest.pid);
    write_pin(&ipc_dir, "initiator", &guest);
    write_pin(&ipc_dir, "responder", &host);

    let status = responder.wait_until(Instant::now() + Duration::from_secs(6))
        .expect("epoch mismatch did not terminate promptly");
    assert!(!status.success(), "foreign epoch negotiated media");
    assert!(responder.logs().contains("foreign SessionScope"),
        "expected application-scope rejection, got: {}", responder.logs());
    assert!(!ipc_dir.join("report.responder.json").exists(),
        "foreign epoch must never produce a success report");
    drop(responder);
    drop(initiator);
    let _ = fs::remove_dir_all(&ipc_dir);
}
