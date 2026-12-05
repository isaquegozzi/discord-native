//! Local *presentation-only* settings; deliberately independent of Discord accounts.
//! The caller must grant LiveManual only for an interactive, non-preview --live run.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
};

const FILE_LIMIT: usize = 512;
const VERSION: u8 = 2;
pub const UI_ZOOM_OPTIONS: [u16; 4] = [90, 100, 110, 125];
const FILE_NAME: &str = "presentation.json";
static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub version: u8,
    pub reduce_motion: bool,
    pub ui_zoom_percent: u16,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            version: VERSION,
            reduce_motion: false,
            ui_zoom_percent: 100,
        }
    }
}

impl Preferences {
    fn validate(self) -> Result<Self, StoreError> {
        if self.version > VERSION {
            return Err(StoreError::FutureVersion);
        }
        if self.version != VERSION {
            return Err(StoreError::Invalid);
        }
        if !UI_ZOOM_OPTIONS.contains(&self.ui_zoom_percent) {
            return Err(StoreError::Invalid);
        }
        Ok(self)
    }
}

/// A strict disk reader for both the legacy motion-only shape and v1. Parse
/// directly into a struct so duplicate JSON keys are rejected instead of
/// silently replaced by a generic JSON map.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPreferences {
    #[serde(default, deserialize_with = "present_value")]
    version: Option<u64>,
    reduce_motion: bool,
    #[serde(default, deserialize_with = "present_value")]
    ui_zoom_percent: Option<u16>,
}

fn present_value<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    // serde's ordinary Option accepts explicit null as if a field were absent.
    // Distinguish that from a genuinely missing legacy field.
    T::deserialize(deserializer).map(Some)
}

fn decode_preferences(bytes: &[u8]) -> Result<Preferences, StoreError> {
    let disk: StoredPreferences = serde_json::from_slice(bytes).map_err(|_| StoreError::Invalid)?;
    if disk.version.is_some_and(|version| version > VERSION as u64) {
        return Err(StoreError::FutureVersion);
    }
    let version = disk.version.unwrap_or(0);
    // Legacy versions have a strict motion-only schema. A future field in an
    // old record must not be silently interpreted or overwritten.
    if (version < VERSION as u64 && disk.ui_zoom_percent.is_some())
        || (version == VERSION as u64 && disk.ui_zoom_percent.is_none())
    {
        return Err(StoreError::Invalid);
    }
    // V0/v1 migrate in memory, never at startup. An explicit change saves v2.
    Preferences {
        version: VERSION,
        reduce_motion: disk.reduce_motion,
        ui_zoom_percent: disk.ui_zoom_percent.unwrap_or(100),
    }
    .validate()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    Unavailable,
    CommitUncertain,
    UnsafeEntry,
    Invalid,
    FutureVersion,
}

impl StoreError {
    /// Static user-facing diagnostics: do not include JSON content or filesystem paths.
    pub fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "Não foi possível acessar as preferências locais.",
            Self::CommitUncertain => {
                "A gravação das preferências pode ter sido concluída, mas não foi confirmada. Confira ao reiniciar."
            }
            Self::UnsafeEntry => "O arquivo de preferências não é seguro para leitura ou gravação.",
            Self::Invalid => "O arquivo de preferências está inválido. Ele foi preservado.",
            Self::FutureVersion => {
                "As preferências foram criadas por uma versão mais recente. O arquivo foi preservado."
            }
        }
    }
}

/// The adapter never resolves environment paths unless the app explicitly
/// opts into a manual --live profile. Previews, benchmarks, CI and tests
/// always keep defaults and do no profile I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Isolated,
    LiveManual,
}

impl Access {
    pub fn for_process(allowed_live: bool) -> Self {
        let automated = cfg!(test)
            || std::env::var_os("REA_PROCESS_RUN_ID").is_some()
            || std::env::var_os("CI").is_some();
        if allowed_live && !automated {
            Self::LiveManual
        } else {
            Self::Isolated
        }
    }
}

#[derive(Clone, Debug)]
struct Store {
    path: PathBuf,
}

impl Store {
    fn system() -> Result<Self, StoreError> {
        #[cfg(target_os = "linux")]
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .map(|p| p.join(".config"))
            });

        #[cfg(windows)]
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());

        #[cfg(not(any(target_os = "linux", windows)))]
        let base: Option<PathBuf> = None;

        Ok(Self {
            path: base
                .ok_or(StoreError::Unavailable)?
                .join("discord-native-research")
                .join(FILE_NAME),
        })
    }

    /// Verifies existing ancestors without following symbolic links.
    /// A missing parent is a normal empty profile when create=false.
    fn parent(&self, create: bool) -> Result<Option<PathBuf>, StoreError> {
        let parent = self.path.parent().ok_or(StoreError::UnsafeEntry)?;
        if !self.path.is_absolute() {
            return Err(StoreError::UnsafeEntry);
        }
        let mut current = PathBuf::new();
        for component in parent.components() {
            match component {
                Component::RootDir | Component::Prefix(_) => current.push(component.as_os_str()),
                Component::Normal(_) => {
                    current.push(component.as_os_str());
                    match fs::symlink_metadata(&current) {
                        Ok(m) if m.file_type().is_dir() => (),
                        Ok(_) => return Err(StoreError::UnsafeEntry),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !create => {
                            return Ok(None);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
                            let mut builder = fs::DirBuilder::new();
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::DirBuilderExt;
                                builder.mode(0o700);
                            }
                            builder
                                .create(&current)
                                .map_err(|_| StoreError::Unavailable)?;
                            if !fs::symlink_metadata(&current)
                                .map_err(|_| StoreError::Unavailable)?
                                .file_type()
                                .is_dir()
                            {
                                return Err(StoreError::UnsafeEntry);
                            }
                        }
                        Err(_) => return Err(StoreError::Unavailable),
                    }
                }
                Component::ParentDir | Component::CurDir => return Err(StoreError::UnsafeEntry),
            }
        }
        Ok(Some(parent.to_path_buf()))
    }

    fn read(&self) -> Result<Option<Preferences>, StoreError> {
        if self.parent(false)?.is_none() {
            return Ok(None);
        }
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError::Unavailable),
        };
        if !meta.file_type().is_file() {
            return Err(StoreError::UnsafeEntry);
        }
        if meta.len() > FILE_LIMIT as u64 {
            return Err(StoreError::Invalid);
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let file = options
            .open(&self.path)
            .map_err(|_| StoreError::Unavailable)?;
        let file_meta = file.metadata().map_err(|_| StoreError::Unavailable)?;
        if !file_meta.is_file() {
            return Err(StoreError::UnsafeEntry);
        }
        if file_meta.len() > FILE_LIMIT as u64 {
            return Err(StoreError::Invalid);
        }
        let mut bytes = Vec::new();
        file.take((FILE_LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreError::Unavailable)?;
        if bytes.len() > FILE_LIMIT {
            return Err(StoreError::Invalid);
        }
        decode_preferences(&bytes).map(Some)
    }

    fn save(&self, preferences: Preferences) -> Result<(), StoreError> {
        self.save_guarded(preferences, || Ok(()))
    }

    fn save_guarded(
        &self,
        preferences: Preferences,
        before_commit: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let temp = self.path.with_file_name(format!(
            ".presentation-{}-{}.next",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        self.save_to_temp(preferences, &temp, before_commit)
    }

    fn save_to_temp(
        &self,
        preferences: Preferences,
        temp: &Path,
        before_commit: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let bytes =
            serde_json::to_vec(&preferences.validate()?).map_err(|_| StoreError::Invalid)?;
        if bytes.len() > FILE_LIMIT {
            return Err(StoreError::Invalid);
        }
        // Never repair corrupted/future/foreign records on a normal save.
        self.read()?;
        let parent = self.parent(true)?.ok_or(StoreError::Unavailable)?;
        if temp.parent() != Some(parent.as_path()) {
            return Err(StoreError::UnsafeEntry);
        }
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(temp).map_err(|_| StoreError::Unavailable)?;
        let _cleanup = RemoveTemp(temp.to_path_buf());
        file.write_all(&bytes)
            .map_err(|_| StoreError::Unavailable)?;
        file.sync_all().map_err(|_| StoreError::Unavailable)?;
        drop(file);
        before_commit()?;
        // Repeat validation just before commit in case another writer changed
        // the target. Rename never repairs an invalid or future-version file.
        self.read()?;
        fs::rename(temp, &self.path).map_err(|_| StoreError::Unavailable)?;
        #[cfg(unix)]
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| StoreError::CommitUncertain)?;
        Ok(())
    }
}

struct RemoveTemp(PathBuf);
impl Drop for RemoveTemp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// One startup load, asynchronous disk writes only when the user toggles.
/// The latest UI value always wins, even when a previous save fails.
pub struct Runtime {
    pub preferences: Preferences,
    store: Option<Store>,
    last_saved: Preferences,
    in_flight: Option<(Preferences, Receiver<Result<(), StoreError>>)>,
    in_flight_cancel: Option<Arc<AtomicBool>>,
    pub error: Option<&'static str>,
}

impl Runtime {
    pub fn new(access: Access) -> Self {
        if access == Access::Isolated {
            return Self {
                preferences: Preferences::default(),
                store: None,
                last_saved: Preferences::default(),
                in_flight: None,
                in_flight_cancel: None,
                error: None,
            };
        }
        let result = Store::system().and_then(|store| {
            store
                .read()
                .map(|loaded| (store, loaded.unwrap_or_default()))
        });
        match result {
            Ok((store, preferences)) => Self {
                preferences,
                last_saved: preferences,
                store: Some(store),
                in_flight: None,
                in_flight_cancel: None,
                error: None,
            },
            Err(err) => Self {
                preferences: Preferences::default(),
                store: None, // read failure must never cause an automatic overwrite
                last_saved: Preferences::default(),
                in_flight: None,
                in_flight_cancel: None,
                error: Some(err.message()),
            },
        }
    }

    pub fn set_reduce_motion(&mut self, value: bool) {
        if self.preferences.reduce_motion == value {
            return;
        }
        self.preferences.reduce_motion = value;
        self.start_save();
    }

    pub fn set_ui_zoom_percent(&mut self, value: u16) {
        if !UI_ZOOM_OPTIONS.contains(&value) || self.preferences.ui_zoom_percent == value {
            return;
        }
        self.preferences.ui_zoom_percent = value;
        self.start_save();
    }

    /// A manual --live session can switch to a synthetic demo. After this
    /// transition new clicks must never enqueue profile I/O.
    pub fn set_session_only(&mut self, value: bool) {
        if let Some(cancel) = &self.in_flight_cancel {
            cancel.store(true, Ordering::Release);
        }
        self.store = None;
        self.preferences.reduce_motion = value;
    }

    fn start_save(&mut self) {
        if self.in_flight.is_some() {
            return;
        }
        let Some(store) = self.store.clone() else {
            return;
        };
        let snapshot = self.preferences;
        let (sender, receiver) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let thread_cancel = cancel.clone();
        if std::thread::Builder::new()
            .name("presentation-save".to_owned())
            .spawn(move || {
                let _ = sender.send(store.save_guarded(snapshot, || {
                    if thread_cancel.load(Ordering::Acquire) {
                        Err(StoreError::Unavailable)
                    } else {
                        Ok(())
                    }
                }));
            })
            .is_err()
        {
            self.error = Some(StoreError::Unavailable.message());
            self.preferences = self.last_saved;
            return;
        }
        self.in_flight = Some((snapshot, receiver));
        self.in_flight_cancel = Some(cancel);
    }

    /// Nonblocking; call from egui update while save is pending.
    /// Returns true when a result arrived (to refresh the status label).
    pub fn poll(&mut self) -> bool {
        let Some((snapshot, rx)) = self.in_flight.as_ref() else {
            return false;
        };
        let snapshot = *snapshot;
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => Err(StoreError::Unavailable),
        };
        self.in_flight = None;
        self.in_flight_cancel = None;
        if self.store.is_none() {
            return true; // A switched demo must not surface a stale disk result.
        }
        if result.is_ok() {
            self.last_saved = snapshot;
            self.error = None;
        } else {
            let failure = result.err().expect("checked failed write");
            self.error = Some(failure.message());
            // Roll back only the rejected value. A newer pending user choice
            // must still be attempted in order, without blocking the UI. If
            // rename happened but final directory fsync failed, whether the
            // write was durable is unknown: do not pretend it rolled back.
            if failure != StoreError::CommitUncertain && self.preferences == snapshot {
                self.preferences = self.last_saved;
            }
        }
        if self.preferences != snapshot && self.preferences != self.last_saved {
            self.start_save();
        }
        true
    }

    pub fn saving(&self) -> bool {
        self.in_flight.is_some()
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        if self.store.is_none() {
            return; // Detached demo saves were cancelled; never block its exit.
        }
        // A click must survive immediate application shutdown. Waiting happens
        // only at teardown, never in the egui update loop. If the user changed
        // the checkbox again while an older snapshot was being written, flush
        // the final value after that write completes.
        if let Some((snapshot, receiver)) = self.in_flight.take() {
            let previous_result = receiver.recv();
            if let Some(store) = &self.store {
                if self.preferences != snapshot
                    || (!matches!(previous_result, Ok(Ok(())))
                        && self.preferences != self.last_saved)
                {
                    let _ = store.save(self.preferences);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sandbox(PathBuf);
    impl Sandbox {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "native-prefs-test-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn store(&self) -> Store {
            Store {
                path: self.0.join("config").join(FILE_NAME),
            }
        }
    }
    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn missing_is_default_and_round_trip() {
        let s = Sandbox::new().store();
        assert_eq!(s.read().unwrap(), None);
        s.save(Preferences {
            reduce_motion: true,
            ..Preferences::default()
        })
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = fs::metadata(&s.path).unwrap().permissions();
            assert_eq!(permissions.mode() & 0o777, 0o600);
        }
        assert_eq!(s.read().unwrap().unwrap().reduce_motion, true);
        s.save(Preferences::default()).unwrap();
        assert_eq!(s.read().unwrap().unwrap(), Preferences::default());
    }

    #[test]
    fn invalid_oversized_and_future_are_preserved() {
        let sandbox = Sandbox::new();
        let s = sandbox.store();
        fs::create_dir_all(s.path.parent().unwrap()).unwrap();
        for (raw, error) in [
            (b"{broken".to_vec(), StoreError::Invalid),
            (vec![b'X'; FILE_LIMIT + 1], StoreError::Invalid),
            (
                br#"{"version":3,"reduce_motion":true}"#.to_vec(),
                StoreError::FutureVersion,
            ),
            (
                br#"{"version":2,"reduce_motion":true}"#.to_vec(),
                StoreError::Invalid,
            ),
            (
                br#"{"version":2,"reduce_motion":true,"ui_zoom_percent":105}"#.to_vec(),
                StoreError::Invalid,
            ),
            (
                br#"{"version":1,"reduce_motion":true,"ui_zoom_percent":110}"#.to_vec(),
                StoreError::Invalid,
            ),
            (
                br#"{"version":null,"reduce_motion":true}"#.to_vec(),
                StoreError::Invalid,
            ),
            (
                br#"{"version":1,"reduce_motion":true,"ui_zoom_percent":null}"#.to_vec(),
                StoreError::Invalid,
            ),
            (
                br#"{"version":0,"reduce_motion":"yes"}"#.to_vec(),
                StoreError::Invalid,
            ),
            (
                br#"{"version":1,"reduce_motion":true,"token":"x"}"#.to_vec(),
                StoreError::Invalid,
            ),
            (
                br#"{"version":1,"reduce_motion":true,"reduce_motion":false}"#.to_vec(),
                StoreError::Invalid,
            ),
        ] {
            fs::write(&s.path, &raw).unwrap();
            assert_eq!(s.read(), Err(error));
            assert_eq!(s.save(Preferences::default()), Err(error));
            assert_eq!(fs::read(&s.path).unwrap(), raw);
        }
    }

    #[test]
    fn legacy_presentation_migrates_without_startup_writes() {
        let sandbox = Sandbox::new();
        let store = sandbox.store();
        fs::create_dir_all(store.path.parent().unwrap()).unwrap();
        for old in [
            br#"{"version":0,"reduce_motion":true}"#.as_slice(),
            br#"{"reduce_motion":true}"#.as_slice(),
            br#"{"version":1,"reduce_motion":true}"#.as_slice(),
        ] {
            fs::write(&store.path, old).unwrap();
            assert_eq!(
                store.read().unwrap(),
                Some(Preferences {
                    version: VERSION,
                    reduce_motion: true,
                    ..Preferences::default()
                })
            );
            assert_eq!(fs::read(&store.path).unwrap(), old);
            store
                .save(Preferences {
                    version: VERSION,
                    reduce_motion: false,
                    ..Preferences::default()
                })
                .unwrap();
            let new = fs::read(&store.path).unwrap();
            assert_eq!(
                serde_json::from_slice::<Preferences>(&new).unwrap(),
                Preferences::default()
            );
        }
    }

    #[test]
    fn zoom_is_bounded_and_survives_a_restart() {
        let sandbox = Sandbox::new();
        let store = sandbox.store();
        let good = Preferences {
            ui_zoom_percent: 125,
            ..Preferences::default()
        };
        store.save(good).unwrap();
        assert_eq!(store.read().unwrap(), Some(good));
        let bytes = fs::read(&store.path).unwrap();
        assert!(
            bytes
                .windows(b"\"ui_zoom_percent\"".len())
                .any(|part| part == b"\"ui_zoom_percent\"")
        );
        assert_eq!(
            store.save(Preferences {
                ui_zoom_percent: 200,
                ..good
            }),
            Err(StoreError::Invalid)
        );
        assert_eq!(fs::read(&store.path).unwrap(), bytes);
    }

    #[test]
    fn async_zoom_failure_restores_saved_value_and_keeps_error() {
        let sandbox = Sandbox::new();
        let store = sandbox.store();
        let saved = Preferences {
            ui_zoom_percent: 110,
            ..Preferences::default()
        };
        store.save(saved).unwrap();
        fs::remove_file(&store.path).unwrap();
        fs::create_dir(&store.path).unwrap();
        let mut runtime = Runtime {
            preferences: saved,
            store: Some(store),
            last_saved: saved,
            in_flight: None,
            in_flight_cancel: None,
            error: None,
        };
        runtime.set_ui_zoom_percent(125);
        for _ in 0..100 {
            if runtime.poll() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(runtime.preferences, saved);
        assert_eq!(runtime.error, Some(StoreError::UnsafeEntry.message()));
    }

    #[test]
    fn failed_commit_preserves_last_saved_value_and_cleans_temp() {
        let sandbox = Sandbox::new();
        let s = sandbox.store();
        s.save(Preferences::default()).unwrap();
        let original = fs::read(&s.path).unwrap();
        let temp = sandbox.0.join("config").join(".failure.next");
        assert_eq!(
            s.save_to_temp(
                Preferences {
                    reduce_motion: true,
                    ..Preferences::default()
                },
                &temp,
                || Err(StoreError::Unavailable)
            ),
            Err(StoreError::Unavailable)
        );
        assert!(!temp.exists());
        assert_eq!(fs::read(&s.path).unwrap(), original);
    }

    #[test]
    fn revoked_async_write_cannot_commit_a_late_profile_snapshot() {
        let sandbox = Sandbox::new();
        let store = sandbox.store();
        store.save(Preferences::default()).unwrap();
        let original = fs::read(&store.path).unwrap();
        let revoked = Arc::new(AtomicBool::new(false));
        let guard = revoked.clone();
        let requested = Preferences {
            ui_zoom_percent: 125,
            ..Preferences::default()
        };
        let outcome = store.save_guarded(requested, || {
            // Simulate a switch to isolated demo while the fsynced temporary
            // file awaits its final commit. Neither the old file nor any
            // temporary replacement may remain modified.
            guard.store(true, Ordering::Release);
            if guard.load(Ordering::Acquire) {
                Err(StoreError::Unavailable)
            } else {
                Ok(())
            }
        });
        assert_eq!(outcome, Err(StoreError::Unavailable));
        assert_eq!(fs::read(&store.path).unwrap(), original);
        assert_eq!(
            fs::read_dir(store.path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn existing_temp_is_not_removed_or_reused() {
        let sandbox = Sandbox::new();
        let s = sandbox.store();
        s.save(Preferences::default()).unwrap();
        let original = fs::read(&s.path).unwrap();
        let temp = sandbox.0.join("config").join(".collision.next");
        fs::write(&temp, b"belongs to another writer").unwrap();
        assert_eq!(
            s.save_to_temp(
                Preferences {
                    reduce_motion: true,
                    ..Preferences::default()
                },
                &temp,
                || Ok(())
            ),
            Err(StoreError::Unavailable)
        );
        assert_eq!(fs::read(&temp).unwrap(), b"belongs to another writer");
        assert_eq!(fs::read(&s.path).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_target_and_parent_are_refused() {
        use std::os::unix::fs::symlink;
        let sandbox = Sandbox::new();
        let s = sandbox.store();
        fs::create_dir_all(s.path.parent().unwrap()).unwrap();
        let outside = sandbox.0.join("outside");
        fs::write(&outside, b"untouched").unwrap();
        symlink(&outside, &s.path).unwrap();
        assert_eq!(s.read(), Err(StoreError::UnsafeEntry));
        assert_eq!(s.save(Preferences::default()), Err(StoreError::UnsafeEntry));
        assert_eq!(fs::read(&outside).unwrap(), b"untouched");
        fs::remove_file(&s.path).unwrap();
        fs::remove_dir(s.path.parent().unwrap()).unwrap();
        symlink(&sandbox.0, s.path.parent().unwrap()).unwrap();
        assert_eq!(s.save(Preferences::default()), Err(StoreError::UnsafeEntry));
    }

    #[test]
    fn isolated_mode_never_uses_a_profile() {
        assert_eq!(Access::for_process(false), Access::Isolated);
        // cfg(test) also prevents accidental access from unit/preview suites.
        assert_eq!(Access::for_process(true), Access::Isolated);
        let mut runtime = Runtime::new(Access::Isolated);
        assert_eq!(runtime.preferences, Preferences::default());
        runtime.set_reduce_motion(true);
        assert!(runtime.preferences.reduce_motion);
        assert!(!runtime.saving());
    }

    #[test]
    fn failed_async_save_rolls_back_to_last_committed_value() {
        let sandbox = Sandbox::new();
        let store = sandbox.store();
        store.save(Preferences::default()).unwrap();
        // An existing regular record becomes unsafe before the worker writes.
        fs::remove_file(&store.path).unwrap();
        fs::create_dir(&store.path).unwrap();
        let mut runtime = Runtime {
            preferences: Preferences::default(),
            store: Some(store),
            last_saved: Preferences::default(),
            in_flight: None,
            in_flight_cancel: None,
            error: None,
        };
        runtime.set_reduce_motion(true);
        for _ in 0..100 {
            if runtime.poll() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(!runtime.preferences.reduce_motion);
        assert_eq!(runtime.error, Some(StoreError::UnsafeEntry.message()));
        assert!(!runtime.saving());
    }

    #[test]
    fn switching_to_demo_disarms_future_writes() {
        let sandbox = Sandbox::new();
        let store = sandbox.store();
        store.save(Preferences::default()).unwrap();
        let original = fs::read(&store.path).unwrap();
        let mut runtime = Runtime {
            preferences: Preferences::default(),
            store: Some(store.clone()),
            last_saved: Preferences::default(),
            in_flight: None,
            in_flight_cancel: None,
            error: None,
        };
        runtime.set_session_only(true);
        runtime.set_reduce_motion(false);
        assert!(!runtime.saving());
        assert_eq!(fs::read(&store.path).unwrap(), original);
    }

    #[test]
    fn immediate_exit_flushes_last_toggle_in_order() {
        let sandbox = Sandbox::new();
        let store = sandbox.store();
        store
            .save(Preferences {
                reduce_motion: true,
                ..Preferences::default()
            })
            .unwrap();
        {
            let mut runtime = Runtime {
                preferences: Preferences {
                    reduce_motion: true,
                    ..Preferences::default()
                },
                store: Some(store.clone()),
                last_saved: Preferences {
                    reduce_motion: true,
                    ..Preferences::default()
                },
                in_flight: None,
                in_flight_cancel: None,
                error: None,
            };
            runtime.set_reduce_motion(false);
            runtime.set_reduce_motion(true);
            runtime.set_reduce_motion(false);
            // No polling/repaint before dropping the app.
        }
        assert_eq!(store.read().unwrap().unwrap().reduce_motion, false);
    }
}
