//! One local display record for this client's opt-in keyring slot. It cannot
//! authenticate: no credential, session ID, signed URL or network request here.
use crate::{model::User, net_policy::NetworkPolicy};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub const AVATAR_SIDE: usize = 40;
pub const AVATAR_BYTES: usize = AVATAR_SIDE * AVATAR_SIDE * 4;
const FILE_LIMIT: usize = 16 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedAccount {
    pub version: u8,
    pub user: User,
    pub thumbnail: Option<String>,
}
impl SavedAccount {
    pub fn from_user(user: &User) -> Result<Self, DisplayError> {
        let value = Self {
            version: 1,
            user: user.clone(),
            thumbnail: None,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn name(&self) -> &str {
        self.user
            .global_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.user.username)
    }
    pub fn avatar(&self) -> Option<Vec<u8>> {
        let bytes = STANDARD.decode(self.thumbnail.as_ref()?).ok()?;
        (bytes.len() == AVATAR_BYTES).then_some(bytes)
    }
    pub fn set_avatar(&mut self, bytes: &[u8]) -> Result<(), DisplayError> {
        if bytes.len() != AVATAR_BYTES {
            return Err(DisplayError::Invalid);
        }
        self.thumbnail = Some(STANDARD.encode(bytes));
        Ok(())
    }
    fn validate(&self) -> Result<(), DisplayError> {
        let user = &self.user;
        if self.version != 1
            || user.id.is_empty()
            || user.id.len() > 20
            || !user.id.bytes().all(|b| b.is_ascii_digit())
            || user.username.is_empty()
            || user.username.len() > 128
            || user.username.chars().any(char::is_control)
            || user
                .global_name
                .as_ref()
                .is_some_and(|s| s.len() > 512 || s.chars().any(char::is_control))
            || user
                .avatar
                .as_ref()
                .is_some_and(|s| s.len() > 256 || s.chars().any(char::is_control))
            || self.thumbnail.is_some() && self.avatar().is_none()
        {
            return Err(DisplayError::Invalid);
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum DisplayError {
    #[error("saved account display storage unavailable")]
    Unavailable,
    #[error("invalid saved account display record")]
    Invalid,
    #[error("display writes require opted-in manual live mode")]
    NotLive,
}
fn path() -> Result<PathBuf, DisplayError> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/share")))
        .ok_or(DisplayError::Unavailable)?;
    Ok(base.join("discord-native-research/saved-account.json"))
}
fn load_at(path: &Path) -> Result<Option<SavedAccount>, DisplayError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => return Err(DisplayError::Invalid),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(DisplayError::Unavailable),
        _ => {}
    }

    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(DisplayError::Unavailable),
    };
    if file
        .metadata()
        .map_err(|_| DisplayError::Unavailable)?
        .len()
        > FILE_LIMIT as u64
    {
        return Err(DisplayError::Invalid);
    }
    let mut bytes = Vec::new();
    file.take(FILE_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| DisplayError::Unavailable)?;
    if bytes.len() > FILE_LIMIT {
        return Err(DisplayError::Invalid);
    }
    let profile: SavedAccount =
        serde_json::from_slice(&bytes).map_err(|_| DisplayError::Invalid)?;
    profile.validate()?;
    Ok(Some(profile))
}
fn store_at(path: &Path, profile: &SavedAccount) -> Result<(), DisplayError> {
    profile.validate()?;
    let bytes = serde_json::to_vec(profile).map_err(|_| DisplayError::Invalid)?;
    if bytes.len() > FILE_LIMIT {
        return Err(DisplayError::Invalid);
    }
    let parent = path.parent().ok_or(DisplayError::Unavailable)?;
    std::fs::create_dir_all(parent).map_err(|_| DisplayError::Unavailable)?;
    let temp = parent.join(format!(
        ".account-{}-{}.next",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp).map_err(|_| DisplayError::Unavailable)?;
        file.write_all(&bytes)
            .map_err(|_| DisplayError::Unavailable)?;
        file.sync_all().map_err(|_| DisplayError::Unavailable)?;
        drop(file);
        std::fs::rename(&temp, path).map_err(|_| DisplayError::Unavailable)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}
fn clear_at(path: &Path) -> Result<(), DisplayError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(DisplayError::Unavailable),
    }
}
fn allowed(policy: &NetworkPolicy) -> Result<(), DisplayError> {
    if !policy.is_live() || cfg!(test) {
        return Err(DisplayError::NotLive);
    }
    Ok(())
}
/// Display-only startup read. No keyring, unlock dialog or network. Automated
/// modes do not read the user's operational metadata at all.
pub fn load_display(interactive: bool) -> Option<SavedAccount> {
    if !interactive
        || cfg!(test)
        || std::env::var_os("REA_PROCESS_RUN_ID").is_some()
        || std::env::var("CI").is_ok_and(|v| v == "1" || v == "true")
    {
        return None;
    }
    load_at(&path().ok()?).ok().flatten()
}
/// Called only after READY and a successful credential save/explicit restore.
pub fn remember_ready(policy: &NetworkPolicy, user: &User) -> Result<SavedAccount, DisplayError> {
    allowed(policy)?;
    let path = path()?;
    let mut profile = SavedAccount::from_user(user)?;
    if let Ok(Some(previous)) = load_at(&path) {
        if previous.user.id == user.id && previous.user.avatar == user.avatar {
            profile.thumbnail = previous.thumbnail;
        }
    }
    store_at(&path, &profile)?;
    Ok(profile)
}
pub fn remember_avatar(policy: &NetworkPolicy, profile: &SavedAccount) -> Result<(), DisplayError> {
    allowed(policy)?;
    let path = path()?;
    let current = load_at(&path)?.ok_or(DisplayError::Invalid)?;
    if current.user.id != profile.user.id || current.user.avatar != profile.user.avatar {
        return Err(DisplayError::Invalid);
    }
    store_at(&path, profile)
}
pub fn clear(policy: &NetworkPolicy) -> Result<(), DisplayError> {
    allowed(policy)?;
    clear_at(&path()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> SavedAccount {
        SavedAccount::from_user(&User {
            id: "200".into(),
            username: "Conta de exemplo".into(),
            ..Default::default()
        })
        .unwrap()
    }
    fn scratch() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(format!(
                "work/account-chooser/test-state/{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ))
    }
    #[test]
    fn display_record_roundtrips_bounded_avatar_atomically_without_credentials() {
        let dir = scratch();
        let path = dir.join("profile.json");
        assert!(load_at(&path).unwrap().is_none());
        let mut profile = fixture();
        profile.set_avatar(&[42; AVATAR_BYTES]).unwrap();
        store_at(&path, &profile).unwrap();
        let loaded = load_at(&path).unwrap().unwrap();
        assert_eq!(loaded.name(), "Conta de exemplo");
        assert_eq!(loaded.avatar().unwrap(), vec![42; AVATAR_BYTES]);
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 3);
        for secret in ["token", "session_id", "authorization", "cookie"] {
            assert!(!value.as_object().unwrap().contains_key(secret));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        clear_at(&path).unwrap();
        assert!(load_at(&path).unwrap().is_none());
        clear_at(&path).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn malformed_metadata_and_oversized_thumbnail_are_rejected_without_replacing_good_record() {
        let dir = scratch();
        let path = dir.join("profile.json");
        store_at(&path, &fixture()).unwrap();
        let original = std::fs::read(&path).unwrap();
        let mut invalid = fixture();
        invalid.thumbnail = Some("bad".into());
        assert!(store_at(&path, &invalid).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        for bytes in [b"{invalid".to_vec(), vec![b' '; FILE_LIMIT + 1]] {
            std::fs::write(&path, bytes).unwrap();
            assert!(load_at(&path).is_err());
        }
        assert!(fixture().set_avatar(&[0; 16]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn offline_modes_never_read_user_metadata_or_write_a_display_record() {
        assert!(load_display(false).is_none());
        assert!(load_display(true).is_none());
        let policy = NetworkPolicy::loopback("http://127.0.0.1:4000/").unwrap();
        assert!(matches!(
            remember_ready(&policy, &fixture().user),
            Err(DisplayError::NotLive)
        ));
        assert!(matches!(
            remember_avatar(&policy, &fixture()),
            Err(DisplayError::NotLive)
        ));
        assert!(matches!(clear(&policy), Err(DisplayError::NotLive)));
    }
}
