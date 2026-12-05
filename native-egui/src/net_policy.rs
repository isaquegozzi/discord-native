//! Explicit, exact-origin capabilities. Default and automated paths are local.
use url::Url;

#[derive(Clone, Copy, Debug)]
pub struct ManualLivePermit {
    _private: (),
}

#[derive(Clone, Debug)]
pub enum NetworkPolicy {
    Loopback(Url),
    ManualLive(ManualLivePermit),
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("manual live mode is unavailable in this execution context")]
    LiveDenied,
    #[error("origin is outside the selected capability")]
    OriginDenied,
}

impl ManualLivePermit {
    /// The user explicitly launched --live. Only the initial anonymous QR
    /// request may use this entry; saved credentials still require a UI click.
    pub fn from_interactive_start(
        live_requested: bool,
        automated_mode: bool,
    ) -> Result<Self, PolicyError> {
        Self::from_ui_action(live_requested, automated_mode)
    }
    /// Called only by an explicit UI action after CLI mode validation.
    /// This is a process capability, not a security sandbox for modified source.
    pub fn from_ui_action(live_requested: bool, automated_mode: bool) -> Result<Self, PolicyError> {
        let captured = std::env::var_os("REA_PROCESS_RUN_ID").is_some();
        let ci = std::env::var("CI").is_ok_and(|v| v == "1" || v == "true");
        if !live_requested || automated_mode || captured || ci || cfg!(test) {
            return Err(PolicyError::LiveDenied);
        }
        Ok(Self { _private: () })
    }
}

impl NetworkPolicy {
    pub fn loopback(base: &str) -> Result<Self, PolicyError> {
        let url =
            crate::protocol::loopback_url(base, "http").map_err(|_| PolicyError::OriginDenied)?;
        Ok(Self::Loopback(url))
    }
    pub fn manual_live(permit: ManualLivePermit) -> Self {
        Self::ManualLive(permit)
    }
    pub fn is_live(&self) -> bool {
        matches!(self, Self::ManualLive(_))
    }
    pub fn rest_base(&self) -> Url {
        match self {
            Self::Loopback(url) => url.clone(),
            Self::ManualLive(_) => Url::parse("https://discord.com/api/v10/").unwrap(),
        }
    }
    pub fn validate_rest_url(&self, url: &Url) -> Result<(), PolicyError> {
        let allowed = match self {
            Self::Loopback(base) => {
                crate::protocol::loopback_url(url.as_str(), "http").is_ok()
                    && url.origin() == base.origin()
            }
            Self::ManualLive(_) => {
                exact(url, "https", "discord.com")
                    && (url.path() == "/api/v10" || url.path().starts_with("/api/v10/"))
            }
        };
        if allowed {
            Ok(())
        } else {
            Err(PolicyError::OriginDenied)
        }
    }
    pub fn validate_gateway_url(&self, url: &Url) -> Result<(), PolicyError> {
        let allowed = match self {
            Self::Loopback(base) => {
                crate::protocol::loopback_url(url.as_str(), "ws").is_ok()
                    && url.host() == base.host()
                    && url.port_or_known_default() == base.port_or_known_default()
            }
            Self::ManualLive(_) => gateway_origin(url),
        };
        if allowed {
            Ok(())
        } else {
            Err(PolicyError::OriginDenied)
        }
    }
    pub fn validate_remote_auth_url(&self, url: &Url) -> Result<(), PolicyError> {
        if self.is_live() && remote_auth_origin(url) {
            Ok(())
        } else {
            Err(PolicyError::OriginDenied)
        }
    }
    /// Anonymous ticket exchange only. Do not widen the authenticated REST
    /// client's origins or forward Authorization/cookies to redirect targets.
    pub fn validate_remote_auth_login_url(&self, url: &Url) -> Result<(), PolicyError> {
        let allowed = match self {
            Self::ManualLive(_) => remote_auth_login_origin(url),
            Self::Loopback(_) => {
                self.validate_rest_url(url).is_ok()
                    && matches!(
                        url.path(),
                        "/api/v9/users/@me/remote-auth/login"
                            | "/api/v10/users/@me/remote-auth/login"
                    )
                    && url.query().is_none()
            }
        };
        if allowed {
            Ok(())
        } else {
            Err(PolicyError::OriginDenied)
        }
    }
    pub fn validate_cdn_url(&self, url: &Url) -> Result<(), PolicyError> {
        if self.is_live() && exact(url, "https", "cdn.discordapp.com") {
            Ok(())
        } else {
            Err(PolicyError::OriginDenied)
        }
    }
}
fn gateway_origin(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let regional = host
        .strip_prefix("gateway-")
        .and_then(|h| h.strip_suffix(".discord.gg"))
        .is_some_and(|region| {
            !region.is_empty()
                && region
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        });
    (host == "gateway.discord.gg" || regional) && exact(url, "wss", host) && url.path() == "/"
}

fn remote_auth_origin(url: &Url) -> bool {
    exact(url, "wss", "remote-auth-gateway.discord.gg")
        && url.path() == "/"
        && url.query() == Some("v=2")
}
fn remote_auth_login_origin(url: &Url) -> bool {
    (exact(url, "https", "discord.com") || exact(url, "https", "discordapp.com"))
        && matches!(
            url.path(),
            "/api/v9/users/@me/remote-auth/login" | "/api/v10/users/@me/remote-auth/login"
        )
        && url.query().is_none()
}

fn exact(url: &Url, scheme: &str, host: &str) -> bool {
    url.scheme() == scheme
        && url.host_str() == Some(host)
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ready_regional_resume_is_allowed_only_inside_exact_gateway_host_family() {
        for raw in [
            "wss://gateway.discord.gg/",
            "wss://gateway-us-east1-b.discord.gg/?v=10&encoding=json",
        ] {
            assert!(gateway_origin(&raw.parse().unwrap()));
        }
        for raw in [
            "wss://gateway-us-east1-b.discord.gg.evil.test/",
            "wss://evil.discord.gg/",
            "wss://gateway-b.evil.discord.gg/",
            "wss://user@gateway-us-east1-b.discord.gg/",
            "wss://gateway-us-east1-b.discord.gg:444/",
            "wss://gateway-us-east1-b.discord.gg/#secret",
        ] {
            assert!(!gateway_origin(&raw.parse().unwrap()));
        }
    }

    #[test]
    fn anonymous_remote_auth_origins_are_exact_and_include_v2_v9_v10_alias() {
        // Pure predicates: this test neither grants a live permit nor connects.
        assert!(remote_auth_origin(
            &"wss://remote-auth-gateway.discord.gg/?v=2".parse().unwrap()
        ));
        for host in ["discord.com", "discordapp.com"] {
            for version in [9, 10] {
                assert!(remote_auth_login_origin(
                    &format!("https://{host}/api/v{version}/users/@me/remote-auth/login")
                        .parse()
                        .unwrap()
                ));
            }
        }
        for url in [
            "wss://remote-auth-gateway.discord.gg/?v=1",
            "wss://remote-auth-gateway.discord.gg/?v=2&extra=1",
            "wss://remote-auth-gateway.discord.gg.evil.test/?v=2",
            "wss://user@remote-auth-gateway.discord.gg/?v=2",
            "wss://remote-auth-gateway.discord.gg/?v=2#secret",
        ] {
            assert!(!remote_auth_origin(&url.parse().unwrap()));
        }
        for url in [
            "https://discordapp.com.evil.test/api/v10/users/@me/remote-auth/login",
            "https://discord.com/api/v10/users/@me",
            "http://discord.com/api/v10/users/@me/remote-auth/login",
            "https://discord.com/api/v10/users/@me/remote-auth/login?ticket=secret",
            "https://user@discord.com/api/v10/users/@me/remote-auth/login",
            "https://discord.com:444/api/v10/users/@me/remote-auth/login",
        ] {
            assert!(!remote_auth_login_origin(&url.parse().unwrap()));
        }
    }
    #[test]
    fn tests_cannot_grant_live_or_send_to_official_services() {
        assert!(ManualLivePermit::from_ui_action(true, false).is_err());
        assert!(ManualLivePermit::from_interactive_start(true, false).is_err());
        let policy = NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap();
        assert!(policy
            .validate_rest_url(&"https://discord.com/api/v10/users/@me".parse().unwrap())
            .is_err());
        assert!(policy
            .validate_gateway_url(&"wss://gateway.discord.gg/".parse().unwrap())
            .is_err());
        assert!(policy
            .validate_gateway_url(&"ws://127.0.0.1:4001/gateway".parse().unwrap())
            .is_err());
        assert!(policy
            .validate_gateway_url(&"ws://127.0.0.1:4000/gateway".parse().unwrap())
            .is_ok());
    }
    #[test]
    fn exact_domains_reject_subdomains_credentials_ports_and_fragments() {
        for url in [
            "https://discord.com.evil.test/api/v10/",
            "https://canary.discord.com/api/v10/",
            "http://discord.com/api/v10/",
            "https://user@discord.com/api/v10/",
            "https://discord.com:444/api/v10/",
            "https://discord.com/api/v10/#secret",
        ] {
            assert!(!exact(&url.parse().unwrap(), "https", "discord.com"));
        }
    }
}
