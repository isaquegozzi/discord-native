//! Bounded pipe protocol. Account ticket, token and RSA key never cross this pipe.
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};
pub const MAX_CONFIG: usize = 24576;
pub const MAX_REPLY: usize = 16384;
/// Shared transport identity: the manual widget and original/replayed HTTP
/// requests use the same configured browser-compatible User-Agent.
pub const AUTH_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u8,
    pub nonce: String,
    pub sitekey: String,
    pub rqdata: Option<String>,
    #[serde(default)]
    pub serve_invisible: bool,
    pub timeout_seconds: u16,
}
impl Config {
    pub fn valid(&self) -> bool {
        self.version == 1
            && self.nonce.len() == 43
            && self
                .nonce
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            && !self.sitekey.is_empty()
            && self.sitekey.len() <= 512
            && self
                .sitekey
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            && self.rqdata.as_ref().is_none_or(|s| s.len() <= 8192)
            && (1..=180).contains(&self.timeout_seconds)
    }
}
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub version: u8,
    pub nonce: String,
    pub token: Option<String>,
    pub error: Option<String>,
}
impl Reply {
    pub fn token_valid(&self, nonce: &str) -> bool {
        self.version == 1
            && self.nonce == nonce
            && self.error.is_none()
            && self.token.as_ref().is_some_and(|t| {
                !t.is_empty() && t.len() <= 8192 && !t.chars().any(char::is_control)
            })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helper_bootstrap_failures_round_trip_only_known_codes() {
        for code in ["provider_load", "provider_load_timeout", "provider_ready_timeout", "provider_script", "provider_csp"] {
            assert_eq!(HelperFailure::from_code(code).unwrap().code(), code);
        }
        assert!(HelperFailure::from_code("https://provider.invalid/?secret=private").is_none());
    }
    #[test]
    fn pipe_is_bounded_nonce_bound_and_does_not_accept_account_fields() {
        let c = Config {
            version: 1,
            nonce: "a".repeat(43),
            sitekey: "synthetic-sitekey".into(),
            rqdata: None,
            serve_invisible: false,
            timeout_seconds: 180,
        };
        assert!(c.valid());
        let mut v = serde_json::to_value(&c).unwrap();
        v["ticket"] = "must-not-enter-helper".into();
        assert!(serde_json::from_value::<Config>(v).is_err());
        let r = Reply {
            version: 1,
            nonce: c.nonce.clone(),
            token: Some("synthetic-proof".into()),
            error: None,
        };
        assert!(r.token_valid(&c.nonce));
        assert!(!r.token_valid(&"b".repeat(43)));
    }
}

/// Finite helper failure vocabulary; never forwards provider URLs/messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperFailure {
    Display,
    Engine,
    PageLoad,
    WebProcessCrash,
    WebProcessMemory,
    WebProcessTermination,
    ProviderLoad,
    ProviderCsp,
    ProviderScript,
    ProviderLoadTimeout,
    ProviderReadyTimeout,
    ProviderInit,
    ProviderError,
    Expired,
}
impl HelperFailure {
    pub fn code(self) -> &'static str {
        match self {
            Self::Display => "display",
            Self::Engine => "engine",
            Self::PageLoad => "page_load",
            Self::WebProcessCrash => "web_process_crashed",
            Self::WebProcessMemory => "web_process_memory",
            Self::WebProcessTermination => "web_process_terminated",
            Self::ProviderLoad => "provider_load",
            Self::ProviderCsp => "provider_csp",
            Self::ProviderScript => "provider_script",
            Self::ProviderLoadTimeout => "provider_load_timeout",
            Self::ProviderReadyTimeout => "provider_ready_timeout",
            Self::ProviderInit => "provider_init",
            Self::ProviderError => "provider_error",
            Self::Expired => "expired",
        }
    }
    pub fn from_code(s: &str) -> Option<Self> {
        [
            Self::Display,
            Self::Engine,
            Self::PageLoad,
            Self::WebProcessCrash,
            Self::WebProcessMemory,
            Self::WebProcessTermination,
            Self::ProviderLoad,
            Self::ProviderCsp,
            Self::ProviderScript,
            Self::ProviderLoadTimeout,
            Self::ProviderReadyTimeout,
            Self::ProviderInit,
            Self::ProviderError,
            Self::Expired,
        ]
        .into_iter()
        .find(|v| v.code() == s)
    }
}
impl std::fmt::Display for HelperFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

/// Allowlisted server reason, never the arbitrary captcha_key error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptchaRejection {
    InvalidResponse,
    ExpiredResponse,
    AlreadyUsed,
    RqdataInvalid,
    RqtokenInvalid,
    SessionInvalid,
    UpdateRequired,
}
impl CaptchaRejection {
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "invalid-response" | "invalid-input-response" => Some(Self::InvalidResponse),
            "expired-response" | "expired-input-response" => Some(Self::ExpiredResponse),
            "response-already-used-error" | "already-seen-response" => Some(Self::AlreadyUsed),
            "captcha-rqdata-invalid" => Some(Self::RqdataInvalid),
            "captcha-rqtoken-invalid" => Some(Self::RqtokenInvalid),
            "captcha-session-invalid" => Some(Self::SessionInvalid),
            "You need to update your app to join this server." => Some(Self::UpdateRequired),
            _ => None,
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidResponse => "invalid_response",
            Self::ExpiredResponse => "expired_response",
            Self::AlreadyUsed => "already_used",
            Self::RqdataInvalid => "rqdata_invalid",
            Self::RqtokenInvalid => "rqtoken_invalid",
            Self::SessionInvalid => "session_invalid",
            Self::UpdateRequired => "client_update_required",
        }
    }
}
impl std::fmt::Display for CaptchaRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
