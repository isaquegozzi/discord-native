//! Bounded manual audio configuration and scalar telemetry. No account data or PCM logs.
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputProfile {
    Isolation,
    Studio,
    #[default]
    Custom,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoiseSuppression {
    #[default]
    Off,
    Speex,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub input: f32,
    pub output: f32,
    pub sensitivity: f32,
    pub input_device: Option<String>,
    pub output_device: Option<String>,
    pub profile: InputProfile,
    pub suppression: NoiseSuppression,
    pub muted: bool,
    pub deafened: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            input: 1.,
            output: 1.,
            sensitivity: 0.4,
            input_device: None,
            output_device: None,
            profile: InputProfile::Custom,
            suppression: NoiseSuppression::Off,
            muted: true,
            deafened: false,
        }
    }
}
impl Settings {
    pub fn validate(&self) -> bool {
        [self.input, self.output, self.sensitivity]
            .iter()
            .all(|v| v.is_finite())
            && (0.0..=1.0).contains(&self.input)
            && (0.0..=2.0).contains(&self.output)
            && (0.0..=1.0).contains(&self.sensitivity)
            && [&self.input_device, &self.output_device].iter().all(|d| {
                d.as_ref().is_none_or(|s| {
                    !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
                })
            })
    }
    pub fn set_profile(&mut self, profile: InputProfile) {
        self.profile = profile;
        match profile {
            InputProfile::Isolation => {
                self.suppression = NoiseSuppression::Speex;
                self.sensitivity = 0.45;
            }
            InputProfile::Studio => {
                self.suppression = NoiseSuppression::Off;
                self.sensitivity = 0.;
            }
            InputProfile::Custom => {}
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeviceCatalog {
    pub inputs: Vec<DeviceInfo>,
    pub outputs: Vec<DeviceInfo>,
    pub omitted: usize,
}
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
}

/// Display-only choices for ONE direction. IDs remain opaque selection keys.
/// Every distinct supplied ID occurs once; advanced routes are never discarded.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeviceChoices {
    pub primary: Vec<DeviceInfo>,
    pub advanced: Vec<DeviceInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct AlsaEndpoint {
    card: String,
    device: u32,
    subdevice: Option<u32>,
}

fn alsa_route(id: &str) -> Option<(&str, &str)> {
    // CPAL serializes DeviceId as host:backend-id. Bare ALSA routes are also
    // accepted for synthetic/import-free callers, never another host's IDs.
    let pcm = if let Some((host, pcm)) = id.split_once(':') {
        if host.eq_ignore_ascii_case("alsa") { pcm }
        else if alsa_alias(host) { id }
        else { return None; }
    } else if alsa_alias(id) || matches!(id, "default" | "pulse" | "pipewire" | "null") {
        id
    } else { return None; };
    let (route, args) = pcm.split_once(':').unwrap_or((pcm, ""));
    Some((route, args))
}

fn alsa_alias(route: &str) -> bool {
    matches!(route, "hw" | "plughw" | "default" | "sysdefault" | "front" | "rear" |
        "center_lfe" | "side" | "surround21" | "surround40" | "surround41" |
        "surround50" | "surround51" | "surround71" | "dmix" | "dsnoop" |
        "iec958" | "spdif" | "hdmi")
}

fn alsa_endpoint(id: &str) -> Option<AlsaEndpoint> {
    let (route, args) = alsa_route(id)?;
    if !alsa_alias(route) { return None; }
    let mut card = None;
    let mut device = None;
    let mut subdevice = None;
    if args.contains('=') {
        for arg in args.split(',') {
            let (key, value) = arg.trim().split_once('=')?;
            let value = value.trim();
            match key.trim() {
                "CARD" if card.is_none() => {
                    if value.is_empty() || !value.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) {
                        return None;
                    }
                    // Never guess the mapping between a symbolic CARD and a number.
                    card = Some(value.parse::<u32>().map_or_else(|_| value.to_owned(), |n| n.to_string()));
                }
                "DEV" if device.is_none() => device = Some(value.parse::<u32>().ok()?),
                "SUBDEV" if subdevice.is_none() => subdevice = Some(value.parse::<u32>().ok()?),
                // Unknown modifiers may change routing; don't claim equivalence.
                _ => return None,
            }
        }
    } else if matches!(route, "hw" | "plughw") {
        let mut parts = args.split(',');
        card = Some(parts.next()?.trim().parse::<u32>().ok()?.to_string());
        device = Some(parts.next()?.trim().parse::<u32>().ok()?);
        subdevice = parts.next().map(|v| v.trim().parse::<u32>()).transpose().ok()?;
        if parts.next().is_some() { return None; }
    }
    Some(AlsaEndpoint { card: card?, device: device?, subdevice })
}

fn auxiliary_route(id: &str) -> Option<&'static str> {
    let (route, args) = alsa_route(id)?;
    if !args.is_empty() { return None; }
    match route {
        "default" | "sysdefault" => Some("Padrão do sistema"),
        "pulse" => Some("PulseAudio"),
        "pipewire" => Some("PipeWire"),
        "null" => Some("Dispositivo nulo (sem áudio)"),
        "dmix" => Some("Mixagem ALSA"),
        "dsnoop" => Some("Captura compartilhada ALSA"),
        _ => None,
    }
}

fn alsa_default_card(id: &str) -> Option<String> {
    let (route, args) = alsa_route(id)?;
    if !matches!(route, "default" | "sysdefault") { return None; }
    let (key, card) = args.trim().split_once('=')?;
    let card = card.trim();
    if key.trim() != "CARD" || card.is_empty() ||
        !card.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) {
        return None;
    }
    Some(card.parse::<u32>().map_or_else(|_| card.to_owned(), |n| n.to_string()))
}

fn choice_text(value: &str, limit: usize) -> String {
    value.chars().filter(|c| !c.is_control()).take(limit).collect::<String>().trim().to_owned()
}

fn choice_name(entry: &DeviceInfo) -> String {
    let name = choice_text(&entry.name, 128);
    let route = alsa_route(&entry.id);
    let pcm = entry.id.strip_prefix("alsa:").unwrap_or(&entry.id);
    let generic = name.is_empty() || name == entry.id || name == pcm ||
        route.is_some_and(|(r, _)| name == r) ||
        matches!(name.to_ascii_lowercase().as_str(), "default" | "default audio device" |
            "default alsa device" | "alsa" | "pulse" | "pulseaudio" | "pipewire" | "null" |
            "default alsa output (currently pulseaudio sound server)" |
            "default alsa output (currently pipewire media server)" |
            "pulseaudio sound server" | "pipewire sound server" | "pipewire media server" |
            "discard all samples (playback) or generate zero samples (capture)" |
            "dispositivo de áudio");
    if !generic { return name; }
    if let Some(label) = auxiliary_route(&entry.id) { return label.to_owned(); }
    if route.is_some() { "Dispositivo ALSA".to_owned() } else { "Dispositivo de áudio".to_owned() }
}

fn choice_qualifier(id: &str) -> String {
    if let Some(endpoint) = alsa_endpoint(id) {
        let route = alsa_route(id).unwrap().0;
        let sub = endpoint.subdevice.map_or(String::new(), |n| format!(", SUBDEV={n}"));
        choice_text(&format!("ALSA · CARD={}, DEV={}{sub} · {route}", endpoint.card, endpoint.device), 80)
    } else {
        // Unknown hosts/routes keep their own identity in the label too.
        choice_text(id, 80)
    }
}

fn label_choices(entries: &mut [DeviceInfo], advanced: bool) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut counts = BTreeMap::new();
    for entry in entries.iter() { *counts.entry(entry.name.clone()).or_insert(0usize) += 1; }
    // Protect original names too: a generated "USB (2)" must not rename an
    // unrelated, uniquely named device already called "USB (2)".
    let mut used: BTreeSet<_> = counts.keys().cloned().collect();
    let mut ordinals = BTreeMap::new();
    let mut order: Vec<_> = (0..entries.len()).collect();
    order.sort_by_key(|&i| entries[i].id.as_str());
    let mut labels = vec![String::new(); entries.len()];
    for i in order {
        let entry = &entries[i];
        if counts[&entry.name] == 1 {
            labels[i] = entry.name.clone();
            continue;
        }
        let ordinal = ordinals.entry(entry.name.clone()).or_insert(0usize);
        *ordinal += 1;
        let base = if advanced {
            choice_text(&format!("{} · {}", choice_text(&entry.name, 80), choice_qualifier(&entry.id)), 128)
        } else {
            // Primary groups are already distinct. A stable ID-ordered number
            // differentiates equal names without exposing backend route syntax.
            format!("{} ({ordinal})", choice_text(&entry.name, 112))
        };
        let mut label = base.clone();
        let mut suffix = 2;
        while !used.insert(label.clone()) {
            if advanced {
                label = format!("{} ({suffix})", choice_text(&base, 112));
                suffix += 1;
            } else {
                *ordinal += 1;
                label = format!("{} ({ordinal})", choice_text(&entry.name, 112));
            }
        }
        labels[i] = label;
    }
    for (entry, label) in entries.iter_mut().zip(labels) { entry.name = label; }
}

/// Reduce ALSA aliases using explicit CARD/DEV identities, never display names.
/// Prefer plughw within an equivalent group; a selected alias wins unchanged.
/// Default(None) belongs to the UI, so generic server/default/null helpers go
/// to advanced. No extra count cap: the catalog already bounds enumeration,
/// and truncating here could hide the selected ID or distinct hardware.
pub fn device_choices(entries: &[DeviceInfo], selected: Option<&str>) -> DeviceChoices {
    use std::collections::{BTreeMap, BTreeSet};
    let mut seen = BTreeSet::new();
    let entries: Vec<_> = entries.iter().filter(|entry| seen.insert(entry.id.as_str())).collect();
    let endpoints: Vec<_> = entries.iter().map(|entry| alsa_endpoint(&entry.id)).collect();
    let hardware_cards: BTreeSet<_> = entries.iter().zip(&endpoints).filter_map(|(entry, endpoint)| {
        let (route, _) = alsa_route(&entry.id)?;
        if !matches!(route, "hw" | "plughw") { return None; }
        endpoint.as_ref().map(|endpoint| endpoint.card.as_str())
    }).collect();
    let mut preferred = BTreeMap::new();
    let rank = |index: usize| {
        let entry = entries[index];
        let route = alsa_route(&entry.id).map_or("", |(r, _)| r);
        (if selected == Some(entry.id.as_str()) { 0 } else { 1 },
            match route { "plughw" => 0, "hw" => 1, _ => 2 }, index)
    };
    for (i, endpoint) in endpoints.iter().enumerate() {
        if let Some(endpoint) = endpoint {
            let winner = preferred.entry(endpoint.clone()).or_insert(i);
            if rank(i) < rank(*winner) { *winner = i; }
        }
    }
    let mut choices = DeviceChoices::default();
    for (i, entry) in entries.iter().enumerate() {
        let current = selected == Some(entry.id.as_str());
        // CARD-only defaults are helpers when explicit hardware for that CARD
        // exists. This does not assign an implicit DEV or merge their identities.
        let card_default = alsa_default_card(&entry.id).is_some_and(|card| hardware_cards.contains(card.as_str()));
        let primary = current || (!card_default && auxiliary_route(&entry.id).is_none() &&
            endpoints[i].as_ref().is_none_or(|key| preferred.get(key) == Some(&i)));
        let choice = DeviceInfo { id: entry.id.clone(), name: choice_name(entry) };
        if primary { choices.primary.push(choice); } else { choices.advanced.push(choice); }
    }
    // Advanced aliases must never force qualifiers onto their primary group.
    label_choices(&mut choices.primary, false);
    label_choices(&mut choices.advanced, true);
    choices
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioError {
    DeviceList,
    InputUnavailable,
    OutputUnavailable,
    UnsupportedFormat,
    Stream,
    ApplyFailed,
    Processing,
    Preferences,
}
impl AudioError {
    pub fn message(self) -> &'static str {
        match self{
        Self::DeviceList=>"Não foi possível listar os dispositivos de áudio.",
        Self::InputUnavailable=>"O microfone selecionado não está disponível.",
        Self::OutputUnavailable=>"A saída selecionada não está disponível.",
        Self::UnsupportedFormat=>"O dispositivo não oferece áudio compatível em 48 kHz mono/estéreo.",
        Self::Stream=>"Não foi possível abrir ou manter o dispositivo de áudio.",
        Self::ApplyFailed=>"Não foi possível trocar o dispositivo. O áudio anterior foi mantido; selecione outro dispositivo ou Default para tentar.",
        Self::Processing=>"Não foi possível iniciar o processamento de ruído.",
        Self::Preferences=>"Não foi possível salvar as preferências de áudio.",
    }
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Telemetry {
    pub rms: f32,
    pub peak: f32,
    pub gate_open: bool,
    pub input_open: bool,
    pub output_open: bool,
    pub test_running: bool,
    pub clipping: bool,
    pub error: Option<AudioError>,
}

/// Packed scalar configuration: callbacks read one atomic, never lock or allocate.
pub struct Control {
    settings: Mutex<Settings>,
    params: AtomicU64,
    device_revision: AtomicU64,
    capture_epoch: AtomicU64,
    rms: AtomicU32,
    peak: AtomicU32,
    last_level_ms: AtomicU64,
    gate: AtomicBool,
    input_open: AtomicBool,
    output_open: AtomicBool,
    test_running: AtomicBool,
    owner: AtomicU8,
    clipping: AtomicBool,
    error: AtomicU8,
    epoch: Instant,
}
impl Default for Control {
    fn default() -> Self {
        Self::new(Settings::default())
    }
}
impl Control {
    pub fn new(settings: Settings) -> Self {
        let settings = if settings.validate() {
            settings
        } else {
            Settings::default()
        };
        Self {
            params: AtomicU64::new(pack(&settings)),
            settings: Mutex::new(settings),
            device_revision: AtomicU64::new(1),
            capture_epoch: AtomicU64::new(2),
            rms: AtomicU32::new(0),
            peak: AtomicU32::new(0),
            last_level_ms: AtomicU64::new(0),
            gate: AtomicBool::new(false),
            input_open: AtomicBool::new(false),
            output_open: AtomicBool::new(false),
            test_running: AtomicBool::new(false),
            owner: AtomicU8::new(0),
            clipping: AtomicBool::new(false),
            error: AtomicU8::new(0),
            epoch: Instant::now(),
        }
    }
    pub fn update(&self, next: &Settings) -> Result<(), AudioError> {
        if !next.validate() {
            return Err(AudioError::Preferences);
        }
        let mut old = self.settings.lock().map_err(|_| AudioError::Preferences)?;
        let devices =
            old.input_device != next.input_device || old.output_device != next.output_device;
        let privacy = devices || old.muted != next.muted || old.deafened != next.deafened;
        // Odd epochs mark a privacy transition; frames in that window are discarded.
        if privacy {
            self.capture_epoch.fetch_add(1, Ordering::AcqRel);
        }
        *old = next.clone();
        self.params.store(pack(next), Ordering::Release);
        if privacy {
            self.capture_epoch.fetch_add(1, Ordering::Release);
        }
        if devices {
            self.device_revision.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }
    pub fn settings(&self) -> Settings {
        self.settings.lock().map(|s| s.clone()).unwrap_or_default()
    }
    pub(crate) fn device_snapshot(&self) -> (Settings, u64) {
        let settings = self.settings.lock().unwrap_or_else(|e| e.into_inner());
        (
            settings.clone(),
            self.device_revision.load(Ordering::Acquire),
        )
    }
    pub(crate) fn reserve(self: &Arc<Self>, kind: u8) -> Result<OwnerLease, AudioError> {
        self.owner
            .compare_exchange(0, kind, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| AudioError::Stream)?;
        Ok(OwnerLease(self.clone()))
    }
    pub(crate) fn revision(&self) -> u64 {
        self.device_revision.load(Ordering::Acquire)
    }
    pub(crate) fn capture_epoch(&self) -> u64 {
        self.capture_epoch.load(Ordering::Acquire)
    }
    pub(crate) fn parameters(&self) -> Parameters {
        unpack(self.params.load(Ordering::Acquire))
    }
    pub(crate) fn output_gain(&self, monitor: bool) -> f32 {
        let p = self.parameters();
        if p.deafened && !monitor {
            0.
        } else {
            p.output
        }
    }
    pub(crate) fn opened(&self, input: bool, output: bool) {
        self.input_open.store(input, Ordering::Release);
        self.output_open.store(output, Ordering::Release);
    }
    pub(crate) fn closed(&self) {
        self.opened(false, false);
        self.publish(0., 0., false, false);
    }
    pub(crate) fn publish(&self, rms: f32, peak: f32, gate: bool, clipping: bool) {
        self.rms
            .store(rms.clamp(0., 1.).to_bits(), Ordering::Relaxed);
        self.peak
            .store(peak.clamp(0., 1.).to_bits(), Ordering::Relaxed);
        self.gate.store(gate, Ordering::Relaxed);
        self.clipping.store(clipping, Ordering::Relaxed);
        self.last_level_ms
            .store(self.epoch.elapsed().as_millis() as u64, Ordering::Release);
    }
    pub(crate) fn set_error(&self, error: Option<AudioError>) {
        self.error
            .store(error.map_or(0, |e| e as u8 + 1), Ordering::Release);
    }
    pub fn telemetry(&self) -> Telemetry {
        let fresh = (self.epoch.elapsed().as_millis() as u64)
            .saturating_sub(self.last_level_ms.load(Ordering::Acquire))
            <= 250;
        let error = match self.error.load(Ordering::Acquire) {
            1 => Some(AudioError::DeviceList),
            2 => Some(AudioError::InputUnavailable),
            3 => Some(AudioError::OutputUnavailable),
            4 => Some(AudioError::UnsupportedFormat),
            5 => Some(AudioError::Stream),
            6 => Some(AudioError::ApplyFailed),
            7 => Some(AudioError::Processing),
            8 => Some(AudioError::Preferences),
            _ => None,
        };
        Telemetry {
            rms: if fresh {
                f32::from_bits(self.rms.load(Ordering::Relaxed))
            } else {
                0.
            },
            peak: if fresh {
                f32::from_bits(self.peak.load(Ordering::Relaxed))
            } else {
                0.
            },
            gate_open: fresh && self.gate.load(Ordering::Relaxed),
            input_open: self.input_open.load(Ordering::Acquire),
            output_open: self.output_open.load(Ordering::Acquire),
            test_running: self.test_running.load(Ordering::Acquire),
            clipping: fresh && self.clipping.load(Ordering::Relaxed),
            error,
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Parameters {
    pub input: f32,
    pub output: f32,
    pub sensitivity: f32,
    pub profile: InputProfile,
    pub suppression: NoiseSuppression,
    pub muted: bool,
    pub deafened: bool,
}
fn pack(s: &Settings) -> u64 {
    (s.input * 1000.).round() as u64
        | (((s.output * 1000.).round() as u64) << 11)
        | (((s.sensitivity * 1000.).round() as u64) << 22)
        | ((s.profile as u64) << 32)
        | ((matches!(s.suppression, NoiseSuppression::Speex) as u64) << 34)
        | ((s.muted as u64) << 35)
        | ((s.deafened as u64) << 36)
}
fn unpack(v: u64) -> Parameters {
    Parameters {
        input: (v & 2047) as f32 / 1000.,
        output: ((v >> 11) & 2047) as f32 / 1000.,
        sensitivity: ((v >> 22) & 1023) as f32 / 1000.,
        profile: match (v >> 32) & 3 {
            0 => InputProfile::Isolation,
            1 => InputProfile::Studio,
            _ => InputProfile::Custom,
        },
        suppression: if v & (1 << 34) != 0 {
            NoiseSuppression::Speex
        } else {
            NoiseSuppression::Off
        },
        muted: v & (1 << 35) != 0,
        deafened: v & (1 << 36) != 0,
    }
}

/// Device identities come from CPAL; names are display-only, never used to pick
/// a similarly named device. This does not open a stream. Call only by UI intent.
pub fn enumerate_devices() -> Result<DeviceCatalog, AudioError> {
    use cpal::traits::{DeviceTrait, HostTrait};
    let host = cpal::default_host();
    let mut result = DeviceCatalog::default();
    for (input, list) in [(true, &mut result.inputs), (false, &mut result.outputs)] {
        let devices = if input {
            host.input_devices()
        } else {
            host.output_devices()
        }
        .map_err(|_| AudioError::DeviceList)?;
        for device in devices.take(256) {
            let Ok(id) = device.id().map(|id| id.to_string()) else {
                continue;
            };
            if id.is_empty() || id.len() > 1024 || id.chars().any(char::is_control) {
                continue;
            }
            if list.iter().any(|d: &DeviceInfo| d.id == id) {
                continue;
            }
            if list.len() >= 32 {
                result.omitted += 1;
                continue;
            }
            let name = device
                .description()
                .map(|d| {
                    d.name()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(128)
                        .collect::<String>()
                })
                .unwrap_or_else(|_| "Dispositivo de áudio".into());
            list.push(DeviceInfo { id, name });
        }
    }
    Ok(result)
}

/// One explicitly started local mic monitor; PCM is never retained outside the
/// existing bounded NativeAudio queues or written to disk. No network code.
pub struct MicTest {
    stop: Arc<AtomicBool>,
    owner: Option<std::thread::JoinHandle<()>>,
    control: Arc<Control>,
}
impl MicTest {
    pub fn start(
        _permit: crate::net_policy::ManualLivePermit,
        control: Arc<Control>,
        wake: impl Fn() + Send + 'static,
    ) -> Result<Self, AudioError> {
        let lease = control.reserve(1)?;
        if control.telemetry().input_open
            || control.telemetry().output_open
            || control.test_running.swap(true, Ordering::AcqRel)
        {
            return Err(AudioError::Stream);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let report = control.clone();
        let owner = std::thread::Builder::new()
            .name("native-mic-test".into())
            .spawn(move || {
                let _lease = lease;
                let mut audio = crate::voice::NativeAudio::with_controls(control.clone(), true);
                let request = crate::voice::AudioStart {
                    capture: true,
                    output: true,
                };
                let result = (|| -> Result<(), crate::voice::VoiceError> {
                    audio.start_explicit(request)?;
                    wake();
                    let start = Instant::now();
                    while !stopped.load(Ordering::Acquire)
                        && start.elapsed() < Duration::from_secs(60)
                    {
                        audio.refresh_controls(request);
                        if let Some(frame) = audio.try_capture_frame()? {
                            audio.queue_output(&frame)?;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok(())
                })();
                let cleanup = audio.stop();
                if result.is_err() || cleanup.is_err() {
                    control.set_error(Some(AudioError::Stream));
                }
                control.test_running.store(false, Ordering::Release);
                wake();
            })
            .map_err(|_| {
                report.test_running.store(false, Ordering::Release);
                AudioError::Stream
            })?;
        Ok(Self {
            stop,
            owner: Some(owner),
            control: report,
        })
    }
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
    pub fn try_join(&mut self) -> bool {
        if self.owner.as_ref().is_some_and(|t| !t.is_finished()) {
            return false;
        }
        if let Some(t) = self.owner.take() {
            if t.join().is_err() {
                self.control.set_error(Some(AudioError::Stream));
            }
            self.control.test_running.store(false, Ordering::Release);
        }
        true
    }
}
impl Drop for MicTest {
    fn drop(&mut self) {
        self.request_stop();
        if let Some(t) = self.owner.take() {
            let _ = t.join();
        }
        self.control.test_running.store(false, Ordering::Release);
    }
}
pub(crate) struct OwnerLease(Arc<Control>);
impl Drop for OwnerLease {
    fn drop(&mut self) {
        self.0.owner.store(0, Ordering::Release);
    }
}

/// Only a user's interactive --live process may read/write operational prefs.
fn prefs_path() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("discord-native-research").join("audio.json"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
            .map(|p| p.join("discord-native-research/audio.json"))
    }
}
fn interactive(allowed: bool) -> bool {
    allowed
        && !cfg!(test)
        && std::env::var_os("REA_PROCESS_RUN_ID").is_none()
        && !std::env::var("CI").is_ok_and(|v| v == "1" || v == "true")
}
pub fn load_preferences(allowed: bool) -> Settings {
    if !interactive(allowed) {
        return Settings::default();
    }
    let Some(path) = prefs_path() else {
        return Settings::default();
    };
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return Settings::default();
    };
    if !meta.file_type().is_file() || meta.len() > 8192 {
        return Settings::default();
    }
    use std::io::Read;
    let bytes = std::fs::File::open(&path).ok().and_then(|file| {
        let mut bytes = Vec::new();
        file.take(8193).read_to_end(&mut bytes).ok().map(|_| bytes)
    });
    bytes
        .filter(|b| b.len() <= 8192)
        .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
        .filter(Settings::validate)
        .unwrap_or_default()
}
pub fn save_preferences(allowed: bool, settings: &Settings) -> Result<(), AudioError> {
    if !interactive(allowed) || !settings.validate() {
        return Err(AudioError::Preferences);
    }
    let path = prefs_path().ok_or(AudioError::Preferences)?;
    write_preferences(&path, settings)
}
fn write_preferences(path: &std::path::Path, settings: &Settings) -> Result<(), AudioError> {
    use std::io::Write;
    if !settings.validate() {
        return Err(AudioError::Preferences);
    }
    let bytes = serde_json::to_vec(settings).map_err(|_| AudioError::Preferences)?;
    if bytes.len() > 8192 {
        return Err(AudioError::Preferences);
    }
    let parent = path.parent().ok_or(AudioError::Preferences)?;
    std::fs::create_dir_all(parent).map_err(|_| AudioError::Preferences)?;
    let temp = parent.join(format!(".audio-{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Non-Unix platforms inherit directory permissions; these are device/gain
    // preferences, never credentials. create_new still rejects temp collisions.
    let mut f = options.open(&temp).map_err(|_| AudioError::Preferences)?;
    let result = (|| {
        f.write_all(&bytes)?;
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result.map_err(|_| AudioError::Preferences)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn choice(id: &str, name: &str) -> DeviceInfo {
        DeviceInfo { id: id.to_owned(), name: name.to_owned() }
    }
    fn choice_ids(choices: &[DeviceInfo]) -> Vec<&str> {
        choices.iter().map(|entry| entry.id.as_str()).collect()
    }
    #[test]
    fn device_choices_group_explicit_card_dev_and_prefer_plughw() {
        let ids = ["alsa:hw:2,0", "alsa:front:CARD=2,DEV=0", "alsa:plughw:CARD=2,DEV=0",
            "alsa:dmix:CARD=2,DEV=0", "alsa:dsnoop:CARD=2,DEV=0", "alsa:iec958:CARD=2,DEV=0",
            "alsa:sysdefault:CARD=2,DEV=0", "alsa:surround51:CARD=2,DEV=0", "alsa:default:CARD=2,DEV=0"];
        let entries: Vec<_> = ids.iter().map(|id| choice(id, "USB Audio")).collect();
        let choices = device_choices(&entries, None);
        assert_eq!(choice_ids(&choices.primary), vec![ids[2]]);
        assert_eq!(choices.primary[0].name, "USB Audio");
        let three_aliases = device_choices(&entries[..3], None);
        assert_eq!(three_aliases.primary.len(), 1);
        assert_eq!(three_aliases.primary[0].name, "USB Audio", "three aliases must not qualify the sole primary");
        assert_eq!(three_aliases.advanced.len(), 2);
        assert_ne!(three_aliases.advanced[0].name, three_aliases.advanced[1].name);
        let selected_alias = device_choices(&entries[..3], Some(ids[1]));
        assert_eq!(choice_ids(&selected_alias.primary), vec![ids[1]]);
        assert_eq!(selected_alias.primary[0].name, "USB Audio");
        assert_eq!(choices.advanced.len(), ids.len()-1);
        let returned: std::collections::BTreeSet<_> = choices.primary.iter().chain(&choices.advanced).map(|d| d.id.as_str()).collect();
        assert_eq!(returned, ids.into_iter().collect());
        assert!(entries.iter().all(|d| d.name=="USB Audio"), "source stays untouched");
    }
    #[test]
    fn device_choices_card_only_defaults_are_advanced_only_with_known_hardware() {
        let entries = vec![choice("alsa:sysdefault:CARD=USB", "USB"),
            choice("alsa:default:CARD=USB", "USB"),
            choice("alsa:hw:CARD=USB,DEV=0", "USB"),
            choice("alsa:plughw:CARD=USB,DEV=0", "USB")];
        let choices = device_choices(&entries, None);
        assert_eq!(choice_ids(&choices.primary), vec![entries[3].id.as_str()]);
        assert_eq!(choices.primary[0].name, "USB");
        assert_eq!(choice_ids(&choices.advanced), choice_ids(&entries[..3]));
        // CARD-only helpers do not acquire a DEV identity or replace hardware.
        assert!(alsa_endpoint(&entries[0].id).is_none());
        for selected in &entries[..2] {
            let choices = device_choices(&entries, Some(&selected.id));
            assert!(choices.primary.iter().any(|entry| entry.id == selected.id));
            assert!(!choices.advanced.iter().any(|entry| entry.id == selected.id));
            assert!(choices.primary.iter().any(|entry| entry.id == entries[3].id));
        }
        let only = device_choices(&entries[..1], None);
        assert_eq!(choice_ids(&only.primary), vec![entries[0].id.as_str()]);
        assert!(only.advanced.is_empty());
        for other in ["alsa:hw:CARD=Other,DEV=0", "alsa:hw:0,0", "jack:hw:CARD=USB,DEV=0"] {
            let choices = device_choices(&[entries[0].clone(), choice(other, "USB")], None);
            assert_eq!(choices.primary.len(), 2, "different CARD/host is not evidence: {other}");
            assert!(choices.advanced.is_empty());
        }
    }
    #[test]
    fn device_choices_same_name_different_cards_devices_subdevices_and_hosts_stay_distinct() {
        let ids = ["alsa:hw:0,0", "alsa:hw:1,0", "alsa:hw:1,1", "alsa:hw:1,0,0",
            "alsa:hw:1,0,1", "alsa:hw:CARD=USB,DEV=0", "jack:hw:1,0", "wasapi:hw:1,0",
            "alsa:front:CARD=USB", "alsa:hw:CARD=1,DEV=0,FORMAT=S16_LE"];
        let entries: Vec<_> = ids.iter().map(|id| choice(id, "Mesmo nome")).collect();
        let choices = device_choices(&entries, None);
        assert_eq!(choice_ids(&choices.primary), ids.to_vec());
        assert!(choices.advanced.is_empty());
        let labels: std::collections::BTreeSet<_> = choices.primary.iter().map(|d| &d.name).collect();
        assert_eq!(labels.len(), ids.len());
        assert!(choices.primary.iter().all(|d| d.name.starts_with("Mesmo nome (") &&
            !d.name.contains("CARD=") && !d.name.contains("hw:") && !d.name.contains("jack:")));
        let labels_by_id = |entries: Vec<DeviceInfo>| entries.into_iter().map(|d| (d.id,d.name)).collect::<std::collections::BTreeMap<_,_>>();
        let mut reversed = entries.clone();
        reversed.reverse();
        assert_eq!(labels_by_id(choices.primary.clone()), labels_by_id(device_choices(&reversed, None).primary),
            "primary name suffixes depend on IDs, not enumeration order");
        // Neither numeric CARD=1 nor DEV=0 is inferred from the friendly name.
        assert!(choices.primary.iter().any(|d| d.id=="alsa:hw:CARD=USB,DEV=0"));
    }
    #[test]
    fn device_choices_selected_alias_stays_primary_without_changing_its_id() {
        let entries = vec![choice("alsa:hw:CARD=USB,DEV=0", "USB"),
            choice("alsa:plughw:CARD=USB,DEV=0", "USB"), choice("alsa:pulse", "pulse")];
        let settings = Settings { input_device: Some(entries[0].id.clone()), ..Default::default() };
        let before = settings.clone();
        let choices = device_choices(&entries, settings.input_device.as_deref());
        assert_eq!(choice_ids(&choices.primary), vec![entries[0].id.as_str()]);
        assert_eq!(choices.primary[0].name, "USB");
        assert!(choices.advanced.iter().any(|d| d.id==entries[1].id));
        assert_eq!(settings, before);
        let selected_default = device_choices(&entries, Some("alsa:pulse"));
        assert!(selected_default.primary.iter().any(|d| d.id=="alsa:pulse"));
        assert!(!selected_default.advanced.iter().any(|d| d.id=="alsa:pulse"));
        let missing = device_choices(&entries, Some("missing-synthetic-id"));
        assert_eq!(choice_ids(&missing.primary), vec![entries[1].id.as_str()]);
        assert_eq!(missing.primary.len()+missing.advanced.len(), entries.len());
    }
    #[test]
    fn device_choices_exact_duplicates_defaults_and_empty_catalog_are_lossless() {
        assert_eq!(device_choices(&[], None), DeviceChoices::default());
        let entries = vec![choice("alsa:default", "default"), choice("alsa:default", "Duplicate"),
            choice("alsa:pulse", "pulse"), choice("alsa:pipewire", "PipeWire Sound Server"),
            choice("alsa:null", "null"), choice("jack:default", "Jack route")];
        let choices = device_choices(&entries, None);
        assert_eq!(choice_ids(&choices.primary), vec!["jack:default"]);
        assert_eq!(choice_ids(&choices.advanced), vec!["alsa:default", "alsa:pulse", "alsa:pipewire", "alsa:null"]);
        assert_eq!(choices.advanced[0].name, "Padrão do sistema");
        assert_eq!(choices.advanced[2].name, "PipeWire");
        let only_default = device_choices(&entries[..2], None);
        assert!(only_default.primary.is_empty());
        assert_eq!(only_default.advanced.len(), 1);
        assert_eq!(device_choices(&entries[..2], Some("alsa:default")).primary.len(), 1);
    }
    #[test]
    fn device_choices_bounds_labels_without_extra_catalog_cap_or_losing_late_selection() {
        let long = "Á".repeat(180)+"\n\u{0}";
        let entries: Vec<_> = (0..300).map(|i| choice(&format!("alsa:plughw:CARD={i},DEV=0"), &long)).collect();
        let selected = entries.last().unwrap().id.as_str();
        let choices = device_choices(&entries, Some(selected));
        assert_eq!(choices.primary.len(), entries.len(), "never truncate distinct IDs");
        assert!(choices.advanced.is_empty());
        assert!(choices.primary.iter().any(|d| d.id==selected));
        assert!(choices.primary.iter().all(|d| d.name.chars().count()<=128 && !d.name.chars().any(char::is_control)));
        let labels: std::collections::BTreeSet<_> = choices.primary.iter().map(|d| &d.name).collect();
        assert_eq!(labels.len(), entries.len());
        let alias = choice("alsa:hw:0,0", "hw:0,0");
        assert!(device_choices(&[alias], None).primary[0].name.starts_with("Dispositivo ALSA"));
        let unknown = choice("synthetic-unknown-id", "");
        assert_eq!(device_choices(&[unknown], None).primary[0].name, "Dispositivo de áudio");
    }
    #[test]
    fn audio_controls_owner_is_exclusive_and_mic_drop_joins_before_next_owner() {
        let control = Arc::new(Control::default());
        let lease = control.reserve(1).unwrap();
        assert!(control.reserve(2).is_err());
        control.test_running.store(true, Ordering::Release);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let closed = Arc::new(AtomicBool::new(false));
        let finished = closed.clone();
        let owner = std::thread::spawn(move || {
            let _lease = lease;
            while !stopped.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
            finished.store(true, Ordering::Release);
        });
        let test = MicTest {
            stop,
            owner: Some(owner),
            control: control.clone(),
        };
        assert!(control.reserve(2).is_err());
        drop(test);
        assert!(closed.load(Ordering::Acquire));
        assert!(!control.telemetry().test_running);
        let _voice = control.reserve(2).unwrap();
        assert!(control.reserve(1).is_err());
    }
    #[test]
    fn audio_controls_validate_and_publish_bounded_atomic_configuration() {
        let control = Control::default();
        let revision = control.revision();
        let epoch = control.capture_epoch();
        let mut settings = control.settings();
        settings.input = 0.235;
        settings.output = 1.789;
        settings.sensitivity = 0.701;
        control.update(&settings).unwrap();
        let p = control.parameters();
        assert_eq!(p.input, 0.235);
        assert_eq!(p.output, 1.789);
        assert_eq!(p.sensitivity, 0.701);
        assert_eq!(control.revision(), revision);
        assert_eq!(control.capture_epoch(), epoch);
        settings.muted = false;
        control.update(&settings).unwrap();
        assert!(control.capture_epoch() > epoch);
        assert_eq!(control.revision(), revision);
        settings.input_device = Some("synthetic-stable-id".into());
        control.update(&settings).unwrap();
        assert_eq!(control.revision(), revision + 1);
        let old = control.settings();
        for bad in [f32::NAN, f32::INFINITY, -1., 2.1] {
            settings.output = bad;
            assert!(control.update(&settings).is_err());
            assert_eq!(control.settings(), old);
        }
        assert!(
            !interactive(true),
            "tests cannot read operational preferences"
        );
        assert_eq!(load_preferences(true), Settings::default());
        assert!(save_preferences(true, &old).is_err());
    }
    #[test]
    fn audio_controls_profiles_preferences_round_trip_and_private_temp_collision_are_safe() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(format!(
                "work/audio-controls/test-prefs-{}",
                std::process::id()
            ));
        std::fs::create_dir_all(&root).unwrap();
        let mut settings = Settings::default();
        settings.set_profile(InputProfile::Isolation);
        assert_eq!(settings.suppression, NoiseSuppression::Speex);
        settings.set_profile(InputProfile::Studio);
        assert_eq!(settings.suppression, NoiseSuppression::Off);
        assert_eq!(settings.sensitivity, 0.);
        settings.output_device = Some("synthetic-output-id".into());
        let path = root.join("audio.json");
        write_preferences(&path, &settings).unwrap();
        let decoded: Settings = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(decoded, settings);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let temp = root.join(format!(".audio-{}.tmp", std::process::id()));
        std::fs::write(&temp, b"other-writer").unwrap();
        assert!(write_preferences(&path, &settings).is_err());
        assert_eq!(std::fs::read(&temp).unwrap(), b"other-writer");
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn audio_controls_closed_and_stale_meters_never_claim_input_activity() {
        let c = Control::default();
        c.opened(true, true);
        c.publish(0.4, 0.8, true, false);
        assert!(c.telemetry().input_open && c.telemetry().gate_open);
        c.closed();
        let t = c.telemetry();
        assert!(!t.input_open && !t.output_open && !t.gate_open);
        assert_eq!(t.rms, 0.);
        c.set_error(Some(AudioError::ApplyFailed));
        assert_eq!(c.telemetry().error, Some(AudioError::ApplyFailed));
    }
}
