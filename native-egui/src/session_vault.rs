//! Opt-in OS secret storage; no plaintext fallback, file logging or browser import.
//! Windows and other targets without a configured native backend fail closed.
use crate::{net_policy::NetworkPolicy, rest::AuthSession};

pub use platform::{clear, restore, save};

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum VaultError {
    #[error("session storage is unavailable outside manual live mode")]
    NotLive,
    #[error("OS secret service is unavailable or locked")]
    Unavailable,
    #[error("stored session is invalid")]
    InvalidSession,
}
fn require_manual_live(policy: &NetworkPolicy) -> Result<(), VaultError> {
    if !policy.is_live() || cfg!(test) {
        return Err(VaultError::NotLive);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
mod platform {
    use super::{AuthSession, NetworkPolicy, VaultError, require_manual_live};
    use zeroize::Zeroizing;

    fn entry(policy: &NetworkPolicy) -> Result<keyring::Entry, VaultError> {
        require_manual_live(policy)?;
        keyring::Entry::new("discord-native-research.stage4", "interactive-session")
            .map_err(|_| VaultError::Unavailable)
    }
    pub fn save(policy: &NetworkPolicy, session: &AuthSession) -> Result<(), VaultError> {
        entry(policy)?
            .set_password(session.token())
            .map_err(|_| VaultError::Unavailable)
    }
    pub fn restore(policy: &NetworkPolicy) -> Result<Option<AuthSession>, VaultError> {
        match entry(policy)?.get_password() {
            Ok(value) => {
                let value = Zeroizing::new(value);
                AuthSession::with_token(value.to_string())
                    .map(Some)
                    .map_err(|_| VaultError::InvalidSession)
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(VaultError::Unavailable),
        }
    }
    pub fn clear(policy: &NetworkPolicy) -> Result<(), VaultError> {
        match entry(policy)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(VaultError::Unavailable),
        }
    }
}

// No native backend is configured on these targets. Never use keyring's mock
// default or report successful persistence/deletion without a real secret store.
#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")))]
mod platform {
    use super::{AuthSession, NetworkPolicy, VaultError, require_manual_live};

    pub fn save(policy: &NetworkPolicy, _session: &AuthSession) -> Result<(), VaultError> {
        require_manual_live(policy)?;
        Err(VaultError::Unavailable)
    }
    pub fn restore(policy: &NetworkPolicy) -> Result<Option<AuthSession>, VaultError> {
        require_manual_live(policy)?;
        Err(VaultError::Unavailable)
    }
    pub fn clear(policy: &NetworkPolicy) -> Result<(), VaultError> {
        require_manual_live(policy)?;
        Err(VaultError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_tests_never_access_the_operating_system_keyring() {
        let policy = NetworkPolicy::loopback("http://127.0.0.1:4000/api/v10/").unwrap();
        let session = AuthSession::with_token("synthetic-secret-never-persisted").unwrap();
        assert!(matches!(save(&policy, &session), Err(VaultError::NotLive)));
        assert!(matches!(restore(&policy), Err(VaultError::NotLive)));
        assert!(matches!(clear(&policy), Err(VaultError::NotLive)));
        assert!(!format!("{session:?}").contains("synthetic-secret"));
    }
}
