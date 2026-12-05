//! Deterministic OFFLINE schema + real in-process Opus and DAVE/MLS workload.
//!
//! Integration: create `AppState::demo()`, call `apply_metadata`, then retain
//! `ProtocolLoad::new()` for the entire sample. This module never opens sockets,
//! devices, threads or subprocesses. It does not implement a CLI or a benchmark.
//! The marker requires a separately validated harness and proves no RAM target.
//!
//! The public MIT ExternalSender copied at the backend's pinned revision authors
//! proposals against fresh KeyPackages in memory. Recorded Welcome packets are
//! insufficient: libdave generates fresh self-HPKE and join-init private keys.
//! `dave_offline_workload` enables this helper independently of `dave_fixtures`;
//! no DAVE_TEST_FIXTURES variable or source checkout is required by release.
//! Two authenticated ready sessions, media ratchets and delivery helper remain
//! owned by ProtocolLoad on the calling thread. This is a synthetic local MLS
//! fixture, not official service interoperability. Main must construct it ONLY
//! for explicit --demo --protocol-load; no static initialization starts crypto.

use crate::{
    dave::{DAVE_MAX_ADVERTISED_VERSION, DAVE_NATIVE_AVAILABLE},
    model::{Channel, User},
    protocol::Ready,
    state::AppState,
    voice::{CHANNELS, FRAME_SAMPLES, OpusCodec, PCM_FRAME_LEN, VoiceError},
};
use serde_json::json;

pub const GUILD_COUNT: usize = 150;
pub const CHANNELS_PER_GUILD: usize = 20;
pub const DM_COUNT: usize = 1;
pub const WORKLOAD_LABEL: &str = "offline-ready150x20-dm1-opus-dave-mls-loaded";
pub const BENCHMARK_MARKER: &str = "NATIVE_PROTOCOL_LOAD_OFFLINE_UNVALIDATED";
pub const REQUIRES_VALIDATED_HARNESS: bool = true;
pub const DAVE_CRYPTO_WORKLOAD_LABEL: &str = "offline-public-mls-fixture";

#[derive(Debug, thiserror::Error)]
pub enum ProtocolLoadError {
    #[error("offline READY schema failed to parse")]
    Ready(#[from] serde_json::Error),
    #[error("offline Opus workload failed")]
    Opus(#[from] VoiceError),
    #[error("offline DAVE operation failed")]
    Dave(#[from] crate::dave::DaveError),
    #[error("offline DAVE loaded workload is unavailable in this build")]
    OfflineDaveUnavailable,
    #[error("offline MLS or Opus/DAVE round-trip validation failed")]
    RoundtripValidation,
    #[error("selected channel is outside the offline workload")]
    SelectedChannelMismatch,
}

/// A standalone capability query sets loaded=false. Only a fully validated
/// ProtocolLoad constructor/round-trip sets its instance's loaded flag to true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaveBackendCapability {
    pub native_linked: bool,
    pub max_advertised_version: u16,
    pub mls_state_loaded: bool,
    pub offline_workload_available: bool,
    pub crypto_workload_label: &'static str,
}

pub fn dave_backend_capability() -> DaveBackendCapability {
    DaveBackendCapability {
        native_linked: DAVE_NATIVE_AVAILABLE,
        max_advertised_version: DAVE_MAX_ADVERTISED_VERSION,
        mls_state_loaded: false,
        offline_workload_available: cfg!(all(dave_native, dave_offline_workload)),
        crypto_workload_label: DAVE_CRYPTO_WORKLOAD_LABEL,
    }
}

/// Independently authored synthetic READY data, not a recording of an account.
/// IDs 1, 10, 100..103 and 400 deliberately match the first demo channel/voice/DM.
/// Unknown nested fields at every layer exercise the existing shared parser.
/// The temporary JSON tree and wire bytes are dropped before returning `Ready`.
pub fn load_ready_schema() -> Result<Ready, ProtocolLoadError> {
    let wire = {
        let unknown = json!({"nested":[{"sentinel":"offline-unknown-discard-me"}]});
        let guilds: Vec<_> = (0..GUILD_COUNT)
            .map(|i| {
                let guild_id = (10 + i).to_string();
                let channels: Vec<_> = (0..CHANNELS_PER_GUILD)
                    .map(|j| {
                        json!({
                            "id": (if i == 0 && j < 4 { 100 + j } else { 1000 + i * CHANNELS_PER_GUILD + j }).to_string(),
                            "guild_id": guild_id,
                            "name": (["geral", "projetos", "design", "Sala offline"][j % 4]),
                            "type": if j == 3 { 2 } else { 0 },
                            "unknown_channel": unknown,
                        })
                    })
                    .collect();
                json!({"id":guild_id,"name":format!("Carga offline {i:02}"),
                    "channels":channels,"unknown_guild":unknown})
            })
            .collect();
        serde_json::to_vec(&json!({
            "v": 10,
            "user": {"id":"1","username":"Isaque","global_name":null,
                "avatar":null,"unknown_user":unknown},
            "guilds":guilds,
            "private_channels":[{"id":"400","type":1,"name":null,
                "recipients":[{"id":"2","username":"Marina","global_name":"Marina",
                    "avatar":null,"unknown_recipient":unknown}],"unknown_dm":unknown}],
            "session_id":"offline-synthetic-session",
            "resume_gateway_url":"ws://127.0.0.1:9/offline-never-connected",
            "unknown_account_metadata":unknown,
        }))?
    };
    Ok(serde_json::from_slice(&wire)?)
}

/// Counts and logical string lengths, NEVER allocation sizes, RSS or PSS.
/// String lengths exclude spare capacity, containers and native codec memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetainedMetadata {
    pub guilds: usize,
    pub guild_channels: usize,
    pub private_channels: usize,
    pub dm_recipients: usize,
    pub messages: usize,
    pub metadata_string_bytes: usize,
    pub message_content_bytes: usize,
}

fn user_bytes(user: &User) -> usize {
    user.id.len()
        + user.username.len()
        + user.global_name.as_ref().map_or(0, String::len)
        + user.avatar.as_ref().map_or(0, String::len)
}

fn channel_bytes(channel: &Channel) -> usize {
    channel.id.len()
        + channel.name.len()
        + channel.guild_id.as_ref().map_or(0, String::len)
        + channel.recipients.iter().map(user_bytes).sum::<usize>()
}

pub fn retained_metadata(state: &AppState) -> RetainedMetadata {
    RetainedMetadata {
        guilds: state.guilds.len(),
        guild_channels: state.guilds.iter().map(|g| g.channels.len()).sum(),
        private_channels: state.private_channels.len(),
        dm_recipients: state
            .private_channels
            .iter()
            .map(|c| c.recipients.len())
            .sum(),
        messages: state.messages.len(),
        metadata_string_bytes: user_bytes(&state.user)
            + state
                .guilds
                .iter()
                .map(|g| {
                    g.id.len() + g.name.len() + g.channels.iter().map(channel_bytes).sum::<usize>()
                })
                .sum::<usize>()
            + state
                .private_channels
                .iter()
                .map(channel_bytes)
                .sum::<usize>(),
        message_content_bytes: state.messages.iter().map(|m| m.content.len()).sum(),
    }
}

/// Apply after `AppState::demo()` to retain its bounded 512-message page.
/// Only metadata/selection fields change. Messages, members, voice, history and
/// authentication stay as supplied; a synthetic READY does not authenticate.
/// Session/resume fields are dropped. Incompatible selection fails atomically.
pub fn apply_metadata(state: &mut AppState) -> Result<RetainedMetadata, ProtocolLoadError> {
    let ready = load_ready_schema()?;
    let selected = if state.selected_channel.is_empty() {
        "100"
    } else {
        &state.selected_channel
    };
    let selected_guild = ready
        .guilds
        .iter()
        .position(|g| g.channels.iter().any(|c| c.id == selected));
    if selected_guild.is_none() && !ready.private_channels.iter().any(|c| c.id == selected) {
        return Err(ProtocolLoadError::SelectedChannelMismatch);
    }
    state.user = ready.user;
    state.guilds = ready.guilds;
    state.private_channels = ready.private_channels;
    state.selected_guild = selected_guild.unwrap_or(0);
    if state.selected_channel.is_empty() {
        state.selected_channel = "100".into();
    }
    Ok(retained_metadata(state))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpusWorkloadMetadata {
    pub encoded_bytes: usize,
    pub decoded_samples: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaveRetainedMetadata {
    pub sessions: usize,
    pub ready_sessions: usize,
    pub delivery_helpers: usize,
    pub verified_roundtrips: usize,
}

/// Retains real Opus and two ready DAVE/MLS sessions plus their delivery helper.
/// `new` verifies authenticators and warms encode/encrypt/decrypt/decode before
/// returning success. All PCM/packet/authenticator scratch is dropped; private
/// MLS and media state remains until Drop. This owner is deliberately !Send and
/// !Sync. Opus is lossy and ephemeral crypto bytes are not deterministic.
pub struct ProtocolLoad {
    codec: OpusCodec,
    #[cfg(all(dave_native, dave_offline_workload))]
    dave: offline::LoadedMls,
    _owner_thread: std::marker::PhantomData<std::rc::Rc<()>>,
    pub dave_backend: DaveBackendCapability,
    pub opus_warmup: OpusWorkloadMetadata,
}

impl ProtocolLoad {
    pub fn new() -> Result<Self, ProtocolLoadError> {
        #[cfg(not(all(dave_native, dave_offline_workload)))]
        {
            Err(ProtocolLoadError::OfflineDaveUnavailable)
        }
        #[cfg(all(dave_native, dave_offline_workload))]
        {
            let mut load = Self {
                codec: OpusCodec::new()?,
                dave: offline::LoadedMls::new()?,
                _owner_thread: std::marker::PhantomData,
                dave_backend: dave_backend_capability(),
                opus_warmup: OpusWorkloadMetadata {
                    encoded_bytes: 0,
                    decoded_samples: 0,
                },
            };
            load.opus_warmup = load.warmup_roundtrip()?;
            Ok(load)
        }
    }

    /// Explicit bounded offline work; no timer or background work is started.
    pub fn warmup_roundtrip(&mut self) -> Result<OpusWorkloadMetadata, ProtocolLoadError> {
        #[cfg(not(all(dave_native, dave_offline_workload)))]
        {
            Err(ProtocolLoadError::OfflineDaveUnavailable)
        }
        #[cfg(all(dave_native, dave_offline_workload))]
        {
            self.dave_backend.mls_state_loaded = false;
            let encoded = self.codec.encode(&synthetic_pcm())?;
            let decrypted = self.dave.exchange(&encoded)?;
            let decoded = self.codec.decode(&decrypted)?;
            if decoded.len() != PCM_FRAME_LEN || !decoded.iter().any(|s| s.unsigned_abs() > 100) {
                return Err(ProtocolLoadError::RoundtripValidation);
            }
            self.dave_backend.mls_state_loaded = self.dave.ready();
            if !self.dave_backend.mls_state_loaded {
                return Err(ProtocolLoadError::RoundtripValidation);
            }
            Ok(OpusWorkloadMetadata {
                encoded_bytes: encoded.len(),
                decoded_samples: decoded.len(),
            })
        }
    }

    pub fn retained_dave_metadata(&self) -> DaveRetainedMetadata {
        #[cfg(not(all(dave_native, dave_offline_workload)))]
        {
            DaveRetainedMetadata {
                sessions: 0,
                ready_sessions: 0,
                delivery_helpers: 0,
                verified_roundtrips: 0,
            }
        }
        #[cfg(all(dave_native, dave_offline_workload))]
        {
            self.dave.metadata()
        }
    }

    /// Access the retained real codec for explicit offline work, without devices.
    pub fn codec_mut(&mut self) -> &mut OpusCodec {
        &mut self.codec
    }
}

#[cfg(all(dave_native, dave_offline_workload))]
mod offline {
    use super::*;
    use crate::dave::{DaveError, DaveOutgoingFrame, DaveSession, MAX_DAVE_MESSAGE};
    use std::{ffi::c_void, marker::PhantomData, ptr::NonNull, rc::Rc};

    unsafe extern "C" {
        fn stage4_fixture_new(group: u64) -> *mut c_void;
        fn stage4_fixture_destroy(ptr: *mut c_void);
        fn stage4_fixture_call(
            ptr: *mut c_void,
            op: i32,
            epoch: u32,
            data: *const u8,
            len: usize,
            output: *mut *mut u8,
            length: *mut usize,
        ) -> i32;
        fn stage4_free(ptr: *mut c_void);
    }

    struct DeliveryService {
        ptr: NonNull<c_void>,
        _owner_thread: PhantomData<Rc<()>>,
    }
    impl DeliveryService {
        fn new() -> Result<Self, ProtocolLoadError> {
            // ABI is the existing exception-shielded public native helper.
            Ok(Self {
                ptr: NonNull::new(unsafe { stage4_fixture_new(99) })
                    .ok_or(DaveError::Native(-1))?,
                _owner_thread: PhantomData,
            })
        }
        fn packet(&self, op: i32, input: &[u8]) -> Result<Vec<u8>, ProtocolLoadError> {
            if input.len() > MAX_DAVE_MESSAGE {
                return Err(DaveError::InvalidPayload.into());
            }
            let mut output = std::ptr::null_mut();
            let mut len = 0;
            let code = unsafe {
                stage4_fixture_call(
                    self.ptr.as_ptr(),
                    op,
                    0,
                    input.as_ptr(),
                    input.len(),
                    &mut output,
                    &mut len,
                )
            };
            struct Allocation(*mut c_void);
            impl Drop for Allocation {
                fn drop(&mut self) {
                    unsafe {
                        stage4_free(self.0);
                    }
                }
            }
            let allocation = Allocation(output.cast());
            if code != 0 {
                return Err(DaveError::Native(code).into());
            }
            if allocation.0.is_null() || !(1..=MAX_DAVE_MESSAGE).contains(&len) {
                return Err(DaveError::InvalidPayload.into());
            }
            // Bounded native buffer copied before its RAII guard releases it.
            Ok(unsafe { std::slice::from_raw_parts(output, len).to_vec() })
        }
    }
    impl Drop for DeliveryService {
        fn drop(&mut self) {
            unsafe {
                stage4_fixture_destroy(self.ptr.as_ptr());
            }
        }
    }

    fn take_binary(session: &mut DaveSession, expected: u8) -> Result<Vec<u8>, ProtocolLoadError> {
        let mut outgoing = session.drain_outgoing();
        if outgoing.len() != 1 {
            return Err(DaveError::InvalidState.into());
        }
        match outgoing.remove(0) {
            DaveOutgoingFrame::WsBinary { op, bytes } if op == expected && !bytes.is_empty() => {
                Ok(bytes)
            }
            _ => Err(DaveError::UnexpectedOpcode.into()),
        }
    }
    fn new_session(sender: &[u8], user: u64) -> Result<DaveSession, ProtocolLoadError> {
        let mut session = DaveSession::new_loopback(
            std::net::SocketAddr::from(([127, 0, 0, 1], 50000)),
            99,
            user,
            user as u32,
            sender,
            &[1001, 1002],
        )?;
        session.process_ws_json(4, &json!({"dave_protocol_version":1}))?;
        session.process_ws_binary(25, 0, sender)?;
        Ok(session)
    }
    fn transition(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0];
        out.extend_from_slice(bytes);
        out
    }

    pub(super) struct LoadedMls {
        sessions: [DaveSession; 2],
        _delivery: DeliveryService,
        verified_roundtrips: usize,
    }
    impl LoadedMls {
        pub(super) fn new() -> Result<Self, ProtocolLoadError> {
            let delivery = DeliveryService::new()?;
            let sender = delivery.packet(25, &[])?;
            let mut alice = new_session(&sender, 1001)?;
            let mut bob = new_session(&sender, 1002)?;
            take_binary(&mut alice, 26)?;
            let package = take_binary(&mut bob, 26)?;
            alice.process_ws_binary(27, 1, &delivery.packet(27, &package)?)?;
            let combined = take_binary(&mut alice, 28)?;
            alice.process_ws_binary(29, 2, &transition(&delivery.packet(29, &combined)?))?;
            bob.process_ws_binary(30, 1, &transition(&delivery.packet(30, &combined)?))?;
            // Scratch authenticators are not logged or retained as metadata.
            let auth = zeroize::Zeroizing::new(alice.epoch_authenticator()?);
            let peer_auth = zeroize::Zeroizing::new(bob.epoch_authenticator()?);
            if auth.is_empty() || *auth != *peer_auth || !alice.is_ready() || !bob.is_ready() {
                return Err(ProtocolLoadError::RoundtripValidation);
            }
            Ok(Self {
                sessions: [alice, bob],
                _delivery: delivery,
                verified_roundtrips: 0,
            })
        }
        pub(super) fn ready(&self) -> bool {
            self.sessions.iter().all(DaveSession::is_ready)
        }
        pub(super) fn exchange(&mut self, opus: &[u8]) -> Result<Vec<u8>, ProtocolLoadError> {
            let [alice, bob] = &mut self.sessions;
            let encrypted = alice.encrypt_frame(opus)?;
            if encrypted == opus || !encrypted.ends_with(&[0xfa, 0xfa]) {
                return Err(ProtocolLoadError::RoundtripValidation);
            }
            let decrypted = bob.decrypt_frame(1001, &encrypted)?;
            if decrypted != opus {
                return Err(ProtocolLoadError::RoundtripValidation);
            }
            let encrypted = bob.encrypt_frame(opus)?;
            if encrypted == opus
                || !encrypted.ends_with(&[0xfa, 0xfa])
                || alice.decrypt_frame(1002, &encrypted)? != opus
            {
                return Err(ProtocolLoadError::RoundtripValidation);
            }
            self.verified_roundtrips = self.verified_roundtrips.saturating_add(2);
            Ok(decrypted)
        }
        pub(super) fn metadata(&self) -> DaveRetainedMetadata {
            DaveRetainedMetadata {
                sessions: self.sessions.len(),
                ready_sessions: self.sessions.iter().filter(|s| s.is_ready()).count(),
                delivery_helpers: 1,
                verified_roundtrips: self.verified_roundtrips,
            }
        }
    }
}

/// Bounded 20 ms stereo triangle wave; integer-only, no hardware capture.
pub fn synthetic_pcm() -> Vec<i16> {
    (0..FRAME_SAMPLES)
        .flat_map(|i| {
            let phase = (i % 120) as i32;
            let triangle = if phase < 60 { phase } else { 120 - phase };
            let sample = (triangle * 400 - 12_000) as i16;
            [sample; CHANNELS]
        })
        .take(PCM_FRAME_LEN)
        .collect()
}
