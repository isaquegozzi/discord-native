//! Human-operated, disposable CAPTCHA helper. No browser engine is linked here.
//! The helper lifecycle uses Linux /proc and pidfd. Other targets fail closed.
use crate::remote_auth::AuthError;
#[cfg(target_os = "linux")]
use crate::captcha_protocol::{Config, HelperFailure, MAX_REPLY, Reply};
#[cfg(target_os = "linux")]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(target_os = "linux")]
use rsa::rand_core::{OsRng, RngCore};
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};
use zeroize::Zeroizing;

pub struct Challenge {
    pub(crate) sitekey: Zeroizing<String>,
    pub(crate) serve_invisible: bool,
    pub(crate) rqdata: Option<Zeroizing<String>>,
    pub(crate) rqtoken: Option<Zeroizing<String>>,
    pub(crate) session_id: Option<Zeroizing<String>>,
}
impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CaptchaChallenge { [REDACTED] }")
    }
}
impl Challenge {
    pub fn parse(v: &Value) -> Result<Self, AuthError> {
        match v.get("captcha_service") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s == "hcaptcha" => {}
            Some(Value::String(_)) => return Err(AuthError::CaptchaUnsupported),
            _ => return Err(AuthError::ParseData),
        }
        fn field(v: &Value, key: &str, max: usize) -> Result<Option<Zeroizing<String>>, AuthError> {
            match v.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if s.len() <= max && !s.chars().any(char::is_control) => {
                    Ok(if s.is_empty() {
                        None
                    } else {
                        Some(Zeroizing::new(s.clone()))
                    })
                }
                _ => Err(AuthError::ParseData),
            }
        }
        let sitekey = field(v, "captcha_sitekey", 512)?.ok_or(AuthError::CaptchaUnsupported)?;
        if !sitekey
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(AuthError::ParseData);
        }
        let serve_invisible = match v.get("should_serve_invisible") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            _ => return Err(AuthError::ParseData),
        };
        Ok(Self {
            sitekey,
            serve_invisible,
            rqdata: field(v, "captcha_rqdata", 8192)?,
            rqtoken: field(v, "captcha_rqtoken", 4096)?,
            session_id: field(v, "captcha_session_id", 2048)?,
        })
    }
}
#[derive(Clone)]
pub struct Launcher {
    pub(crate) binary: PathBuf,
    pub(crate) offline: bool,
}
impl Launcher {
    pub(crate) fn installed() -> Self {
        Self {
            binary: std::env::current_exe()
                .unwrap_or_default()
                .parent()
                .unwrap_or(Path::new("."))
                .join("discord-captcha-helper"),
            offline: false,
        }
    }
    pub fn loopback_fixture(binary: PathBuf) -> Self {
        Self {
            binary,
            offline: true,
        }
    }
    #[cfg(target_os = "linux")]
    pub(crate) async fn solve(
        &self,
        challenge: &Challenge,
    ) -> Result<Zeroizing<String>, AuthError> {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let config = Config {
            version: 1,
            nonce: URL_SAFE_NO_PAD.encode(bytes),
            sitekey: challenge.sitekey.to_string(),
            rqdata: challenge.rqdata.as_ref().map(|s| s.to_string()),
            serve_invisible: challenge.serve_invisible,
            timeout_seconds: 180,
        };
        let encoded =
            Zeroizing::new(serde_json::to_vec(&config).map_err(|_| AuthError::ParseData)?);
        let profile = Profile(
            self.binary
                .parent()
                .unwrap_or(Path::new("."))
                .join("work/captcha/profiles")
                .join(&config.nonce),
        );
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&profile.0)
            .map_err(|_| AuthError::CaptchaHelperUnavailable)?;
        let mut command = Command::new(&self.binary);
        command
            .arg(if self.offline {
                "--offline-smoke"
            } else {
                "--manual-captcha"
            })
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        // Remove debug/preload variables; an ephemeral WebKit context never imports
        // an existing browser profile or Discord cookies. Runtime stays local.
        let env = desktop_environment(|key| std::env::var_os(key));
        command.env_clear();
        for (k, v) in env {
            command.env(k, v);
        }
        command
            .env("XDG_CACHE_HOME", profile.0.join("cache"))
            .env("XDG_CONFIG_HOME", profile.0.join("config"))
            .env("XDG_DATA_HOME", profile.0.join("data"))
            .env("MESA_SHADER_CACHE_DIR", profile.0.join("shader-cache"))
            .env("DISCORD_CAPTCHA_INSTANCE", &config.nonce)
            // Helper-only compatibility with Wayland/NVIDIA compositors. The
            // main renderer and WebKit sandbox policy are unaffected.
            .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        command.as_std_mut().process_group(0);
        let mut child = command
            .spawn()
            .map_err(|_| AuthError::CaptchaHelperUnavailable)?;
        let mut group = ProcessTree::new(
            child.id().ok_or(AuthError::CaptchaHelperUnavailable)? as i32,
            &config.nonce,
        );
        let mut stdin = child.stdin.take().ok_or(AuthError::CaptchaHelperProtocol)?;
        stdin
            .write_all(&encoded)
            .await
            .map_err(|_| AuthError::CaptchaHelperProtocol)?;
        stdin
            .shutdown()
            .await
            .map_err(|_| AuthError::CaptchaHelperProtocol)?;
        drop(stdin);
        let stdout = child
            .stdout
            .take()
            .ok_or(AuthError::CaptchaHelperProtocol)?;
        let mut line = Zeroizing::new(Vec::new());
        use tokio::io::AsyncReadExt;
        let mut reader = BufReader::new(stdout.take((MAX_REPLY + 1) as u64));
        {
            let read = reader.read_until(b'\n', &mut line);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    result = &mut read => { result.map_err(|_| AuthError::CaptchaHelperProtocol)?; break; },
                    _ = tokio::time::sleep(Duration::from_millis(20)) => group.refresh(),
                }
            }
        }
        // Observe ancestry while the helper is alive, then also identify inherited
        // instance markers after reparenting/setsid. Never rely on a PID alone.
        let wait = child.wait();
        tokio::pin!(wait);
        let status = loop {
            tokio::select! {
                result = &mut wait => break result.map_err(|_| AuthError::CaptchaHelperProtocol)?,
                _ = tokio::time::sleep(Duration::from_millis(20)) => group.refresh(),
            }
        };
        group.kill();
        for _ in 0..40 {
            if !group.active() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
            group.kill();
        }
        if group.active() {
            return Err(AuthError::CaptchaHelperCleanup);
        }
        let mut reply = classify_reply(&line, status, &config.nonce)?;
        Ok(Zeroizing::new(reply.token.take().unwrap()))
    }

    // A Windows helper needs a real manual challenge UI, isolated profile and
    // reliable process-tree cleanup. Do not launch the Linux helper or accept a
    // fixture proof on targets without that lifecycle.
    #[cfg(not(target_os = "linux"))]
    pub(crate) async fn solve(
        &self,
        _challenge: &Challenge,
    ) -> Result<Zeroizing<String>, AuthError> {
        Err(AuthError::CaptchaHelperUnavailable)
    }
}
#[cfg(target_os = "linux")]
fn desktop_environment(
    mut resolve: impl FnMut(&str) -> Option<std::ffi::OsString>,
) -> Vec<(&'static str, std::ffi::OsString)> {
    [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "LANG",
        "LC_ALL",
        "PATH",
        "LIBGL_ALWAYS_SOFTWARE",
        "GDK_BACKEND",
        "GDK_SCALE",
        "GDK_DPI_SCALE",
        "XAUTHORITY",
        "XDG_SESSION_TYPE",
        "__GLX_VENDOR_LIBRARY_NAME",
    ]
    .into_iter()
    .filter_map(|key| resolve(key).map(|value| (key, value)))
    .collect()
}
#[cfg(target_os = "linux")]
fn classify_reply(
    line: &[u8],
    status: std::process::ExitStatus,
    nonce: &str,
) -> Result<Reply, AuthError> {
    use std::os::unix::process::ExitStatusExt;
    if let Some(signal) = status.signal() {
        return Err(AuthError::CaptchaHelperSignal(signal));
    }
    if line.len() <= MAX_REPLY {
        if let Ok(reply) = serde_json::from_slice::<Reply>(line) {
            if reply.version == 1 && reply.nonce == nonce && reply.token.is_none() {
                if reply.error.as_deref() == Some("cancelled") {
                    return Err(AuthError::CaptchaCancelled);
                }
                if let Some(code) = reply.error.as_deref().and_then(HelperFailure::from_code) {
                    return Err(AuthError::CaptchaHelperFailure(code));
                }
            }
            if status.success() && reply.token_valid(nonce) {
                return Ok(reply);
            }
        }
    }
    if !status.success() {
        return Err(AuthError::CaptchaHelperExit(status.code().unwrap_or(255)));
    }
    Err(AuthError::CaptchaHelperProtocol)
}
#[derive(Clone, Copy)]
#[cfg(target_os = "linux")]
struct Process {
    pid: i32,
    parent: i32,
    group: i32,
    start: u64,
    zombie: bool,
}
#[cfg(target_os = "linux")]
fn process(pid: i32) -> Option<Process> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, tail) = stat.rsplit_once(") ")?;
    let f: Vec<_> = tail.split_whitespace().collect();
    Some(Process {
        pid,
        parent: f.get(1)?.parse().ok()?,
        group: f.get(2)?.parse().ok()?,
        start: f.get(19)?.parse().ok()?,
        zombie: *f.first()? == "Z",
    })
}
#[cfg(target_os = "linux")]
struct ProcessTree {
    root: i32,
    marker: Vec<u8>,
    owned: HashMap<i32, u64>,
}
#[cfg(target_os = "linux")]
impl ProcessTree {
    fn new(root: i32, nonce: &str) -> Self {
        let mut this = Self {
            root,
            marker: format!("DISCORD_CAPTCHA_INSTANCE={nonce}").into_bytes(),
            owned: HashMap::new(),
        };
        if let Some(p) = process(root) {
            this.owned.insert(root, p.start);
        }
        this.refresh();
        this
    }
    fn refresh(&mut self) {
        let Ok(paths) = std::fs::read_dir("/proc") else {
            return;
        };
        let all: Vec<_> = paths
            .flatten()
            .filter_map(|p| process(p.file_name().to_str()?.parse().ok()?))
            .collect();
        self.owned
            .retain(|pid, start| all.iter().any(|p| p.pid == *pid && p.start == *start));
        let root_alive = self.owned.contains_key(&self.root);
        for p in &all {
            // Random public instance ID, not a challenge/token. Only the helper
            // tree inherits this environment marker; existing browser processes
            // are never matched or terminated.
            let marked = std::fs::read(format!("/proc/{}/environ", p.pid))
                .ok()
                .is_some_and(|env| env.split(|b| *b == 0).any(|v| v == self.marker));
            if marked || root_alive && p.group == self.root {
                self.owned.insert(p.pid, p.start);
            }
        }
        loop {
            let old = self.owned.len();
            for p in &all {
                if self.owned.contains_key(&p.parent) {
                    self.owned.insert(p.pid, p.start);
                }
            }
            if self.owned.len() == old {
                break;
            }
        }
    }
    fn kill(&mut self) {
        self.refresh();
        for (&pid, &start) in &self.owned {
            // pidfd binds the signal to the opened process even if its numeric
            // PID is recycled between checking /proc and sending SIGKILL.
            unsafe {
                let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32;
                if fd >= 0 {
                    if process(pid).is_some_and(|p| p.start == start && !p.zombie) {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            fd,
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0,
                        );
                    }
                    libc::close(fd);
                }
            }
        }
    }
    fn active(&mut self) -> bool {
        self.refresh();
        self.owned
            .iter()
            .any(|(&pid, &start)| process(pid).is_some_and(|p| p.start == start && !p.zombie))
    }
}
#[cfg(target_os = "linux")]
impl Drop for ProcessTree {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(target_os = "linux")]
struct Profile(PathBuf);
#[cfg(target_os = "linux")]
impl Drop for Profile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(target_os = "linux")]
    fn helper_preserves_desktop_backend_auth_and_driver_without_preload_or_account_env() {
        let supplied = [
            ("GDK_BACKEND", "x11"),
            ("__GLX_VENDOR_LIBRARY_NAME", "nvidia"),
            ("XAUTHORITY", "/synthetic/authority"),
            ("DISPLAY", ":97"),
            ("LD_PRELOAD", "forbidden.so"),
            ("DISCORD_TOKEN", "synthetic-sensitive"),
        ];
        let env = desktop_environment(|key| {
            supplied
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.into())
        });
        assert_eq!(env.len(), 4);
        for (key, value) in &supplied[..4] {
            assert!(env.iter().any(|(k, v)| k == key && v == value));
        }
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn startup_exit_signal_and_typed_failure_do_not_collapse_into_pipe_error() {
        use std::os::unix::process::ExitStatusExt;
        let nonce = "a".repeat(43);
        let reply = serde_json::json!({"version":1,"nonce":nonce,"token":null,"error":"display"})
            .to_string();
        assert!(matches!(
            classify_reply(
                reply.as_bytes(),
                std::process::ExitStatus::from_raw(2 << 8),
                &nonce
            ),
            Err(AuthError::CaptchaHelperFailure(HelperFailure::Display))
        ));
        assert!(matches!(
            classify_reply(&[], std::process::ExitStatus::from_raw(127 << 8), &nonce),
            Err(AuthError::CaptchaHelperExit(127))
        ));
        assert!(matches!(
            classify_reply(&[], std::process::ExitStatus::from_raw(15), &nonce),
            Err(AuthError::CaptchaHelperSignal(15))
        ));
        assert!(matches!(
            classify_reply(&[], std::process::ExitStatus::from_raw(0), &nonce),
            Err(AuthError::CaptchaHelperProtocol)
        ));
        let unknown = serde_json::json!({"version":1,"nonce":nonce,"token":null,"error":"synthetic-sensitive-provider-url"}).to_string();
        assert!(matches!(
            classify_reply(
                unknown.as_bytes(),
                std::process::ExitStatus::from_raw(0),
                &nonce
            ),
            Err(AuthError::CaptchaHelperProtocol)
        ));
    }
    #[test]
    fn challenge_render_mode_comes_from_server_and_rejects_unexpected_types() {
        let c = Challenge::parse(
            &serde_json::json!({"captcha_sitekey":"synthetic", "should_serve_invisible":true}),
        )
        .unwrap();
        assert!(c.serve_invisible);
        assert!(
            !Challenge::parse(&serde_json::json!({"captcha_sitekey":"synthetic"}))
                .unwrap()
                .serve_invisible
        );
        assert!(matches!(
            Challenge::parse(
                &serde_json::json!({"captcha_sitekey":"synthetic", "should_serve_invisible":"true"})
            ),
            Err(AuthError::ParseData)
        ));
    }
    #[test]
    fn full_challenge_context_is_bounded_and_debug_redacts_all_metadata() {
        let c=Challenge::parse(&serde_json::json!({"captcha_service":"hcaptcha","captcha_sitekey":"synthetic-sitekey","captcha_rqdata":"synthetic-rqdata","captcha_rqtoken":"synthetic-rqtoken","captcha_session_id":"synthetic-session"})).unwrap();
        assert!(
            c.rqdata
                .as_deref()
                .is_some_and(|s| s.as_str() == "synthetic-rqdata")
        );
        assert!(
            c.rqtoken
                .as_deref()
                .is_some_and(|s| s.as_str() == "synthetic-rqtoken")
        );
        assert!(
            c.session_id
                .as_deref()
                .is_some_and(|s| s.as_str() == "synthetic-session")
        );
        assert_eq!(format!("{c:?}"), "CaptchaChallenge { [REDACTED] }");
        assert!(matches!(
            Challenge::parse(
                &serde_json::json!({"captcha_service":"unknown","captcha_sitekey":"synthetic-sitekey"})
            ),
            Err(AuthError::CaptchaUnsupported)
        ));
        assert!(Challenge::parse(&serde_json::json!({"captcha_sitekey":"synthetic-sitekey","captcha_rqtoken":"x\r\ny"})).is_err());
    }
}
