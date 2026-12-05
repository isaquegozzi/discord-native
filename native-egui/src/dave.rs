//! Local DAVE v1 research hook over pinned public Discord libdave (MIT).
//! https://github.com/discord/libdave/tree/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169
//! https://daveprotocol.com/ (whitepaper revision 1.1.4, read 2026-10-13).
//! No networking or device access. Caller supplies a loopback delivery-service
//! context or explicit ManualLivePermit, pinned sender and recognized member IDs.
//! Ready proves local MLS/key/transition state, never live Discord compatibility.
//! No proprietary desktop binary code is used. See ../../DAVE_INTEGRATION.md.

use serde_json::Value;
use std::net::SocketAddr;

pub const DAVE_PROTOCOL_VERSION: u16 = 1;
pub const DAVE_NATIVE_AVAILABLE: bool = cfg!(dave_native);
/// The wire advertises v1 only when the actual linked backend is present.
pub const DAVE_MAX_ADVERTISED_VERSION: u16 = if DAVE_NATIVE_AVAILABLE { 1 } else { 0 };
pub const DAVE_LIVE_INTEROPERABILITY_VERIFIED: bool = false;
pub const MAX_DAVE_MESSAGE: usize = 65_536;
pub const MAX_DAVE_MEMBERS: usize = 64;
pub const MAX_DAVE_FRAME: usize = 1_536;

#[derive(Debug, thiserror::Error)]
pub enum DaveError {
    #[error("DAVE native backend unavailable; set DAVE_NATIVE_PREFIX and rebuild")]
    BackendUnavailable,
    #[error("DAVE hook requires a literal loopback endpoint with a nonzero port")]
    NonLocalEndpoint,
    #[error("manual DAVE context is unavailable in automated, CI or REA execution")]
    ManualLiveDenied,
    #[error("invalid or oversized DAVE payload")]
    InvalidPayload,
    #[error("unsupported DAVE version or downgrade; plaintext fallback is disabled")]
    UnsupportedVersion,
    #[error("unexpected DAVE opcode or message direction")]
    UnexpectedOpcode,
    #[error("DAVE state does not permit this operation")]
    InvalidState,
    #[error("DAVE external sender differs from the pinned delivery-service identity")]
    ExternalSenderMismatch,
    #[error("DAVE MLS validation failed; recovery frames may be queued")]
    MlsValidation,
    #[error("DAVE native operation failed (code {0})")]
    Native(i32),
    #[error("DAVE group contains an unrecognized member")]
    UnrecognizedMember,
    #[error("DAVE sequence was replayed or out of order")]
    Replay,
    #[error("DAVE authenticated keys and transition are not ready")]
    NotReady,
    #[error("DAVE outgoing queue capacity reached")]
    QueueFull,
    #[error("DAVE sole-member pending-group promotion is unavailable through this C API")]
    SoleMemberResetUnsupported,
}
pub type DaveResult<T> = Result<T, DaveError>;

impl DaveError {
    /// Closed static vocabulary; never forward native callback text or payloads.
    pub fn diagnostic_code(&self) -> &'static str {
        match self {
            Self::BackendUnavailable => "dave_backend_unavailable",
            Self::NonLocalEndpoint => "dave_endpoint_denied",
            Self::ManualLiveDenied => "dave_manual_denied",
            Self::InvalidPayload => "dave_payload_invalid",
            Self::UnsupportedVersion => "dave_version_unsupported",
            Self::UnexpectedOpcode => "dave_opcode_invalid",
            Self::InvalidState => "dave_state_invalid",
            Self::ExternalSenderMismatch => "dave_external_sender_mismatch",
            Self::MlsValidation => "dave_mls_invalid",
            Self::Native(-102) => "dave_welcome_group_mismatch",
            Self::Native(-103) => "dave_welcome_member_unrecognized",
            Self::Native(-104) => "dave_welcome_external_sender_mismatch",
            Self::Native(-105) => "dave_welcome_external_sender_missing",
            Self::Native(-106) => "dave_welcome_external_sender_count",
            Self::Native(-107) => "dave_proposal_member_unrecognized",
            Self::Native(-108) => "dave_proposal_revocation_unknown",
            Self::Native(-109) => "dave_proposal_wire_format_invalid",
            Self::Native(_) => "dave_native_operation",
            Self::UnrecognizedMember => "dave_member_unrecognized",
            Self::Replay => "dave_sequence_replayed",
            Self::NotReady => "dave_keys_not_ready",
            Self::QueueFull => "dave_outgoing_queue_full",
            Self::SoleMemberResetUnsupported => "dave_solo_reset_unavailable",
        }
    }
}

/// No Debug/Serialize on frames: MLS output must not appear in diagnostics.
pub enum DaveOutgoingFrame {
    WsJson { op: u8, d: Value },
    WsBinary { op: u8, bytes: Vec<u8> },
}
impl DaveOutgoingFrame {
    /// Client binary messages have an opcode byte and no sequence prefix.
    pub fn into_ws_binary(self) -> DaveResult<Vec<u8>> {
        match self {
            Self::WsBinary { op, mut bytes } => {
                bytes.insert(0, op);
                Ok(bytes)
            }
            _ => Err(DaveError::UnexpectedOpcode),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DavePhase {
    AwaitingSession,
    AwaitingKeys,
    AwaitingTransition,
    Ready,
    Blocked,
}

#[cfg(dave_native)]
pub use native::DaveSession;

#[cfg(not(dave_native))]
pub struct DaveSession;
#[cfg(not(dave_native))]
impl DaveSession {
    pub fn last_recovery_code(&self) -> Option<&'static str> { None }
    pub(crate) fn waiting_external_loopback(
        _: SocketAddr,
        _: u64,
        _: u64,
        _: u32,
        _: &[u64],
    ) -> DaveResult<Self> {
        Err(DaveError::BackendUnavailable)
    }
    pub(crate) fn waiting_external_manual(
        _: crate::net_policy::ManualLivePermit,
        _: u64,
        _: u64,
        _: u32,
        _: &[u64],
    ) -> DaveResult<Self> {
        Err(DaveError::BackendUnavailable)
    }
    pub fn new_manual_live(
        _: crate::net_policy::ManualLivePermit,
        _: u64,
        _: u64,
        _: u32,
        _: &[u8],
        _: &[u64],
    ) -> DaveResult<Self> {
        Err(DaveError::BackendUnavailable)
    }
    pub fn new_loopback(
        _: SocketAddr,
        _: u64,
        _: u64,
        _: u32,
        _: &[u8],
        _: &[u64],
    ) -> DaveResult<Self> {
        Err(DaveError::BackendUnavailable)
    }
    pub fn process_ws_json(&mut self, _: u8, _: &Value) -> DaveResult<()> {
        Err(DaveError::BackendUnavailable)
    }
    pub fn process_ws_binary(&mut self, _: u8, _: u16, _: &[u8]) -> DaveResult<()> {
        Err(DaveError::BackendUnavailable)
    }
    pub fn encrypt_frame(&mut self, _: &[u8]) -> DaveResult<Vec<u8>> {
        Err(DaveError::BackendUnavailable)
    }
    pub fn decrypt_frame(&mut self, _: u64, _: &[u8]) -> DaveResult<Vec<u8>> {
        Err(DaveError::BackendUnavailable)
    }
    pub fn phase(&self) -> DavePhase {
        DavePhase::Blocked
    }
    pub fn is_ready(&self) -> bool {
        false
    }
    pub fn drain_outgoing(&mut self) -> Vec<DaveOutgoingFrame> {
        Vec::new()
    }
    pub fn epoch_authenticator(&mut self) -> DaveResult<Vec<u8>> {
        Err(DaveError::BackendUnavailable)
    }
}

#[cfg(dave_native)]
mod native {
    use super::*;
    use serde_json::json;
    use std::{
        collections::{BTreeMap, BTreeSet, VecDeque},
        ffi::{CString, c_char, c_void},
        marker::PhantomData,
        ptr::NonNull,
        rc::Rc,
    };

    // Only private FFI; opaque handles never escape safe Rust. Every handle is
    // uniquely owned, thread-confined, freed exactly once, and not Clone/Send/Sync.
    unsafe extern "C" {
        fn stage4_session_new(group: u64, user: *const c_char) -> *mut c_void;
        fn stage4_session_destroy(ptr: *mut c_void);
        fn stage4_session_call(
            ptr: *mut c_void,
            op: i32,
            data: *const u8,
            len: usize,
            ids: *const *const c_char,
            count: usize,
            output: *mut *mut u8,
            length: *mut usize,
        ) -> i32;
        fn stage4_free(ptr: *mut c_void);
        fn stage4_ratchet(ptr: *mut c_void, user: *const c_char) -> *mut c_void;
        fn stage4_ratchet_destroy(ptr: *mut c_void);
        fn stage4_media_new(kind: i32) -> *mut c_void;
        fn stage4_media_destroy(ptr: *mut c_void, kind: i32);
        fn stage4_media_key(ptr: *mut c_void, kind: i32, key: *mut c_void, ssrc: u32) -> i32;
        fn stage4_media_frame(
            ptr: *mut c_void,
            kind: i32,
            ssrc: u32,
            data: *const u8,
            len: usize,
            output: *mut u8,
            capacity: usize,
            written: *mut usize,
        ) -> i32;
    }
    fn status(code: i32) -> DaveResult<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(DaveError::Native(code))
        }
    }
    struct SessionHandle(NonNull<c_void>);
    impl Drop for SessionHandle {
        fn drop(&mut self) {
            unsafe {
                stage4_session_destroy(self.0.as_ptr());
            }
        }
    }
    struct Ratchet(NonNull<c_void>);
    impl Drop for Ratchet {
        fn drop(&mut self) {
            unsafe {
                stage4_ratchet_destroy(self.0.as_ptr());
            }
        }
    }
    struct Media {
        ptr: NonNull<c_void>,
        kind: i32,
    }
    impl Drop for Media {
        fn drop(&mut self) {
            unsafe {
                stage4_media_destroy(self.ptr.as_ptr(), self.kind);
            }
        }
    }
    impl Media {
        fn new(kind: i32) -> DaveResult<Self> {
            Ok(Self {
                ptr: NonNull::new(unsafe { stage4_media_new(kind) })
                    .ok_or(DaveError::Native(-1))?,
                kind,
            })
        }
        fn key(&mut self, key: &Ratchet, ssrc: u32) -> DaveResult<()> {
            // The public C API copies the ratchet; the input remains caller-owned.
            status(unsafe { stage4_media_key(self.ptr.as_ptr(), self.kind, key.0.as_ptr(), ssrc) })
        }
        fn frame(&mut self, ssrc: u32, data: &[u8]) -> DaveResult<Vec<u8>> {
            let mut out = vec![0; MAX_DAVE_FRAME];
            let mut written = 0;
            status(unsafe {
                stage4_media_frame(
                    self.ptr.as_ptr(),
                    self.kind,
                    ssrc,
                    data.as_ptr(),
                    data.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut written,
                )
            })?;
            if written == 0 || written > out.len() {
                return Err(DaveError::InvalidPayload);
            }
            out.truncate(written);
            Ok(out)
        }
    }
    struct Allocation(*mut u8);
    impl Drop for Allocation {
        fn drop(&mut self) {
            unsafe {
                stage4_free(self.0.cast());
            }
        }
    }

    pub struct DaveSession {
        handle: SessionHandle,
        self_id: u64,
        ssrc: u32,
        pinned_sender: Option<Vec<u8>>,
        last_recovery_code: Option<&'static str>,
        sender_installed: bool,
        begun: bool,
        recognized: BTreeSet<u64>,
        roster: BTreeSet<u64>,
        sender: Option<Media>,
        receivers: BTreeMap<u64, Media>,
        pending_key: Option<Ratchet>,
        pending_transition: Option<u16>,
        pending_no_rekey: bool,
        prepared_epoch: Option<u64>,
        last_transition: Option<u16>,
        authenticated_epoch: Vec<u8>,
        outgoing: VecDeque<DaveOutgoingFrame>,
        seq: Option<u16>,
        phase: DavePhase,
        _owner_thread: PhantomData<Rc<()>>,
    }

    impl DaveSession {
        /// Pin the synthetic/authenticated local delivery service's exact external
        /// sender package, never accept a different identity from an untrusted WS.
        pub fn new_loopback(
            endpoint: SocketAddr,
            group_id: u64,
            self_id: u64,
            ssrc: u32,
            expected_external_sender: &[u8],
            recognized_members: &[u64],
        ) -> DaveResult<Self> {
            if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
                return Err(DaveError::NonLocalEndpoint);
            }
            Self::new_context(
                group_id,
                self_id,
                ssrc,
                Some(expected_external_sender),
                recognized_members,
            )
        }

        /// Explicit capability hook, not a connection or proof of interoperability.
        /// Caller must obtain IDs and the external-sender pin from the same
        /// authenticated official voice WS context, never from user text or mocks.
        /// This module performs no network/account actions. Live transport policy,
        /// UI authorization, SSRC mapping and compatibility checks remain caller-owned.
        pub fn new_manual_live(
            _permit: crate::net_policy::ManualLivePermit,
            group_id: u64,
            self_id: u64,
            ssrc: u32,
            expected_external_sender: &[u8],
            recognized_members: &[u64],
        ) -> DaveResult<Self> {
            // Recheck execution exclusions even if a capability was created earlier.
            if crate::net_policy::ManualLivePermit::from_ui_action(true, false).is_err() {
                return Err(DaveError::ManualLiveDenied);
            }
            Self::new_context(
                group_id,
                self_id,
                ssrc,
                Some(expected_external_sender),
                recognized_members,
            )
        }

        /// Transport-private initial context: key generation does not require
        /// ExternalSender. Media/proposals still require its validated pinned
        /// package from the same authenticated WS and genuine MLS transitions.
        pub(crate) fn waiting_external_loopback(
            endpoint: SocketAddr,
            group_id: u64,
            self_id: u64,
            ssrc: u32,
            members: &[u64],
        ) -> DaveResult<Self> {
            if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
                return Err(DaveError::NonLocalEndpoint);
            }
            Self::new_context(group_id, self_id, ssrc, None, members)
        }
        pub(crate) fn waiting_external_manual(
            _permit: crate::net_policy::ManualLivePermit,
            group_id: u64,
            self_id: u64,
            ssrc: u32,
            members: &[u64],
        ) -> DaveResult<Self> {
            if crate::net_policy::ManualLivePermit::from_ui_action(true, false).is_err() {
                return Err(DaveError::ManualLiveDenied);
            }
            Self::new_context(group_id, self_id, ssrc, None, members)
        }
        fn new_context(
            group_id: u64,
            self_id: u64,
            ssrc: u32,
            expected_external_sender: Option<&[u8]>,
            recognized_members: &[u64],
        ) -> DaveResult<Self> {
            if group_id == 0
                || self_id == 0
                || expected_external_sender.is_some_and(|pin| pin.is_empty() || pin.len() > 2_048)
                || recognized_members.len() > MAX_DAVE_MEMBERS
                || recognized_members.contains(&0)
            {
                return Err(DaveError::InvalidPayload);
            }
            let user = CString::new(self_id.to_string()).unwrap();
            let handle = NonNull::new(unsafe { stage4_session_new(group_id, user.as_ptr()) })
                .ok_or(DaveError::Native(-1))?;
            let mut recognized: BTreeSet<_> = recognized_members.iter().copied().collect();
            recognized.insert(self_id);
            if recognized.len() > MAX_DAVE_MEMBERS {
                unsafe {
                    stage4_session_destroy(handle.as_ptr());
                }
                return Err(DaveError::InvalidPayload);
            }
            Ok(Self {
                handle: SessionHandle(handle),
                self_id,
                ssrc,
                pinned_sender: expected_external_sender.map(<[u8]>::to_vec),
                last_recovery_code: None,
                sender_installed: false,
                begun: false,
                recognized,
                roster: BTreeSet::new(),
                sender: None,
                receivers: BTreeMap::new(),
                pending_key: None,
                pending_transition: None,
                pending_no_rekey: false,
                prepared_epoch: None,
                last_transition: None,
                authenticated_epoch: Vec::new(),
                outgoing: VecDeque::new(),
                seq: None,
                phase: DavePhase::AwaitingSession,
                _owner_thread: PhantomData,
            })
        }
        pub fn phase(&self) -> DavePhase {
            self.phase
        }
        pub fn last_recovery_code(&self) -> Option<&'static str> {
            self.last_recovery_code
        }
        pub fn is_ready(&self) -> bool {
            self.sender.is_some()
                && matches!(self.phase, DavePhase::Ready | DavePhase::AwaitingTransition)
        }
        pub fn drain_outgoing(&mut self) -> Vec<DaveOutgoingFrame> {
            self.outgoing.drain(..).collect()
        }

        fn call(&mut self, op: i32, data: &[u8]) -> DaveResult<Vec<u8>> {
            let ids: Vec<_> = self
                .recognized
                .iter()
                .map(|id| CString::new(id.to_string()).unwrap())
                .collect();
            let pointers: Vec<_> = ids.iter().map(|id| id.as_ptr()).collect();
            let mut output = std::ptr::null_mut();
            let mut length = 0;
            let code = unsafe {
                stage4_session_call(
                    self.handle.0.as_ptr(),
                    op,
                    data.as_ptr(),
                    data.len(),
                    pointers.as_ptr(),
                    pointers.len(),
                    &mut output,
                    &mut length,
                )
            };
            let allocation = Allocation(output); // Freed also on callback/exception errors.
            status(code)?;
            if length > MAX_DAVE_MESSAGE || (length != 0 && allocation.0.is_null()) {
                return Err(DaveError::InvalidPayload);
            }
            Ok(if length == 0 {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(allocation.0, length).to_vec() }
            })
        }
        fn ratchet(&self, id: u64) -> DaveResult<Ratchet> {
            if !self.roster.contains(&id) {
                return Err(DaveError::UnrecognizedMember);
            }
            let user = CString::new(id.to_string()).unwrap();
            Ok(Ratchet(
                NonNull::new(unsafe { stage4_ratchet(self.handle.0.as_ptr(), user.as_ptr()) })
                    .ok_or(DaveError::NotReady)?,
            ))
        }
        fn queue(&mut self, frame: DaveOutgoingFrame) -> DaveResult<()> {
            if self.outgoing.len() >= 16 {
                self.block();
                return Err(DaveError::QueueFull);
            }
            self.outgoing.push_back(frame);
            Ok(())
        }
        fn queue_key_package(&mut self) -> DaveResult<()> {
            let key_package = self.call(26, &[])?;
            if key_package.is_empty() || key_package.len() > MAX_DAVE_MESSAGE {
                return Err(DaveError::MlsValidation);
            }
            // Public libdave/disnake and OpenMLS/davey clients send the bare
            // KeyPackage on op26. The whitepaper instead names MLSMessage;
            // see VOICE_COMMIT_REPORT.md for this unresolved service contract.
            // Do not apply this boundary to op28/29 (MLSMessage) or op30 (Welcome).
            self.queue(DaveOutgoingFrame::WsBinary { op: 26, bytes: key_package })
        }
        fn block(&mut self) {
            self.phase = DavePhase::Blocked;
            self.sender = None;
            self.receivers.clear();
            self.pending_key = None;
            self.pending_transition = None;
            self.pending_no_rekey = false;
            self.authenticated_epoch.fill(0);
            self.authenticated_epoch.clear();
        }
        fn reset_group(&mut self) -> DaveResult<()> {
            self.block();
            self.roster.clear();
            let installed = self.sender_installed;
            self.call(0, &[])?;
            // Retain the authenticated external sender identity across rekey.
            // libdave Init retains it, and setting the same pin explicitly also
            // checks it when using a replacement compatible backend.
            if installed {
                let pin = self.pinned_sender.clone().ok_or(DaveError::InvalidState)?;
                self.call(25, &pin)?;
            }
            self.sender_installed = installed;
            self.prepared_epoch = Some(1);
            self.phase = DavePhase::AwaitingKeys;
            self.queue_key_package()
        }
        /// Exported authenticator for local out-of-band equality verification.
        /// Not Debug/Serialize/logged; it is distinct from an account credential.
        pub fn epoch_authenticator(&mut self) -> DaveResult<Vec<u8>> {
            if self.authenticated_epoch.is_empty() {
                return Err(DaveError::NotReady);
            }
            self.call(100, &[])
        }
        fn prepare_keys(&mut self, transition: u16) -> DaveResult<()> {
            if self.pending_transition.is_some()
                || self.last_transition == Some(transition) && transition != 0
            {
                return Err(DaveError::InvalidState);
            }
            let auth = self.call(100, &[])?;
            if auth.is_empty() || !self.roster.contains(&self.self_id) || !self.sender_installed {
                return Err(DaveError::NotReady);
            }
            self.pending_key = Some(self.ratchet(self.self_id)?);
            for id in self.roster.iter().copied().collect::<Vec<_>>() {
                let key = self.ratchet(id)?;
                let receiver = match self.receivers.entry(id) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(Media::new(1)?)
                    }
                };
                // Upstream retains previous epochs for its bounded grace period.
                receiver.key(&key, self.ssrc)?;
            }
            self.receivers.retain(|id, _| self.roster.contains(id));
            self.authenticated_epoch.fill(0);
            self.authenticated_epoch = auth;
            self.pending_transition = Some(transition);
            self.phase = DavePhase::AwaitingTransition;
            if transition == 0 {
                self.execute(0)
            } else {
                self.queue(DaveOutgoingFrame::WsJson {
                    op: 23,
                    d: json!({"transition_id":transition}),
                })
            }
        }
        fn execute(&mut self, transition: u16) -> DaveResult<()> {
            if self.pending_transition != Some(transition) || self.authenticated_epoch.is_empty() {
                return Err(DaveError::NotReady);
            }
            if self.pending_no_rekey {
                self.pending_no_rekey = false;
                self.pending_transition = None;
                self.prepared_epoch = None;
                self.last_transition = Some(transition);
                self.phase = DavePhase::Ready;
                return Ok(());
            }
            let key = self.pending_key.take().ok_or(DaveError::NotReady)?;
            let mut sender = Media::new(0)?;
            sender.key(&key, self.ssrc)?;
            self.sender = Some(sender);
            self.pending_transition = None;
            self.last_transition = Some(transition);
            self.phase = DavePhase::Ready;
            Ok(())
        }
        fn apply_roster(&mut self, delta: &[u8]) -> DaveResult<()> {
            if delta.len() % 9 != 0 {
                return Err(DaveError::InvalidPayload);
            }
            for entry in delta.chunks_exact(9) {
                let id = u64::from_be_bytes(entry[..8].try_into().unwrap());
                if entry[8] == 0 {
                    self.roster.remove(&id);
                } else if entry[8] == 1 && self.recognized.contains(&id) {
                    self.roster.insert(id);
                } else {
                    return Err(DaveError::UnrecognizedMember);
                }
            }
            if self.roster.is_empty() || self.roster.len() > MAX_DAVE_MEMBERS {
                return Err(DaveError::MlsValidation);
            }
            Ok(())
        }
        pub fn process_ws_json(&mut self, op: u8, d: &Value) -> DaveResult<()> {
            let result = self.json_inner(op, d);
            // Bad directions/stale transition IDs don't disturb a valid group;
            // an unsupported negotiated version blocks all plaintext fallback.
            if matches!(result, Err(DaveError::UnsupportedVersion)) {
                self.outgoing.clear();
                self.block();
            }
            result
        }
        fn json_inner(&mut self, op: u8, d: &Value) -> DaveResult<()> {
            if serde_json::to_vec(d)
                .map_err(|_| DaveError::InvalidPayload)?
                .len()
                > MAX_DAVE_MESSAGE
            {
                return Err(DaveError::InvalidPayload);
            }
            match op {
                4 => {
                    if self.begun {
                        return Err(DaveError::InvalidState);
                    }
                    require_version(d, "dave_protocol_version")?;
                    self.begun = true;
                    self.phase = DavePhase::AwaitingKeys;
                    self.queue_key_package()
                }
                11 => {
                    let ids = d
                        .get("user_ids")
                        .and_then(Value::as_array)
                        .ok_or(DaveError::InvalidPayload)?;
                    if ids.len() > MAX_DAVE_MEMBERS {
                        return Err(DaveError::InvalidPayload);
                    }
                    let mut next = self.recognized.clone();
                    for id in ids {
                        next.insert(parse_id(id)?);
                    }
                    if next.len() > MAX_DAVE_MEMBERS {
                        return Err(DaveError::InvalidPayload);
                    }
                    self.recognized = next;
                    Ok(())
                }
                13 => {
                    let id = parse_id(d.get("user_id").ok_or(DaveError::InvalidPayload)?)?;
                    if id == self.self_id {
                        self.block();
                        return Err(DaveError::InvalidState);
                    }
                    self.recognized.remove(&id);
                    Ok(())
                }
                21 => {
                    require_version(d, "protocol_version")?;
                    let transition = transition_id(d)?;
                    if !self.begun {
                        return Err(DaveError::InvalidState);
                    }
                    // Initialization ID zero authorizes the genuine local
                    // pending group from the current reset. It is not an invented
                    // empty Commit and never promotes MLS to established epoch 1.
                    if self.roster.is_empty() {
                        if transition != 0 || !self.sender_installed {
                            return Err(DaveError::InvalidState);
                        }
                        if !cfg!(dave_pending_exports) {
                            return Err(DaveError::SoleMemberResetUnsupported);
                        }
                        self.roster.insert(self.self_id);
                        return self.prepare_keys(0);
                    }
                    // A duplicate initialization cannot reset media nonces.
                    if !self.authenticated_epoch.is_empty() {
                        if transition == 0 && self.last_transition == Some(0) {
                            return Ok(());
                        }
                        if self.pending_transition == Some(transition) {
                            return Ok(());
                        }
                        if transition != 0
                            && self.prepared_epoch.is_some_and(|epoch| epoch > 1)
                            && self.pending_transition.is_none()
                            && self.last_transition != Some(transition)
                        {
                            // Same-version/no-MLS-change transition keeps the existing
                            // media sender and replay windows; never reuse its nonce.
                            self.pending_transition = Some(transition);
                            self.pending_no_rekey = true;
                            return self.queue(DaveOutgoingFrame::WsJson {
                                op: 23,
                                d: json!({"transition_id":transition}),
                            });
                        }
                        return Err(DaveError::InvalidState);
                    }
                    self.prepare_keys(transition)
                }
                22 => self.execute(transition_id(d)?),
                24 => {
                    require_version(d, "protocol_version")?;
                    if !self.begun {
                        return Err(DaveError::InvalidState);
                    }
                    let epoch = d
                        .get("epoch")
                        .and_then(Value::as_u64)
                        .ok_or(DaveError::InvalidPayload)?;
                    if epoch == 1 {
                        self.outgoing.clear();
                        self.reset_group()
                    } else if epoch > 1 && !self.authenticated_epoch.is_empty() {
                        // Only version 1 is advertised. Preserve the MLS tree:
                        // epoch advancement still requires a valid signed Commit,
                        // not this announcement alone. Never install the same
                        // exporter again/reset its nonce for a no-op version.
                        self.call(101, &[0, 1])?;
                        self.prepared_epoch = Some(epoch);
                        Ok(())
                    } else {
                        Err(DaveError::InvalidState)
                    }
                }
                // 23/26/28/31 are client output, not server success signals.
                _ => Err(DaveError::UnexpectedOpcode),
            }
        }
        pub fn process_ws_binary(&mut self, op: u8, seq: u16, bytes: &[u8]) -> DaveResult<()> {
            if !matches!(op, 25 | 27 | 29 | 30) {
                return Err(DaveError::UnexpectedOpcode);
            }
            if bytes.is_empty() || bytes.len() > MAX_DAVE_MESSAGE {
                return Err(DaveError::InvalidPayload);
            }
            if !self.begun {
                return Err(DaveError::InvalidState);
            }
            if let Some(previous) = self.seq {
                let distance = seq.wrapping_sub(previous);
                if distance == 0 || distance >= 0x8000 {
                    return Err(DaveError::Replay);
                }
            }
            self.seq = Some(seq);
            match op {
                25 => {
                    if bytes.len() > 2_048
                        || self
                            .pinned_sender
                            .as_deref()
                            .is_some_and(|pin| bytes != pin)
                    {
                        self.outgoing.clear();
                        self.block();
                        return Err(DaveError::ExternalSenderMismatch);
                    }
                    if self.sender_installed {
                        return Ok(());
                    }
                    if self.call(25, bytes).is_err() {
                        self.outgoing.clear();
                        self.block();
                        return Err(DaveError::MlsValidation);
                    }
                    // The first package for an unbound transport context is
                    // supplied only by that authenticated WS. Pin it once.
                    if self.pinned_sender.is_none() {
                        self.pinned_sender = Some(bytes.to_vec());
                    }
                    self.sender_installed = true;
                    Ok(())
                }
                27 => {
                    // Initial Group Creation: proposals are ignored until the
                    // authenticated external sender creates our local group.
                    if !self.sender_installed {
                        return Ok(());
                    }
                    if self.pending_transition.is_some() {
                        return Err(DaveError::InvalidState);
                    }
                    if bytes[0] > 1 {
                        return Err(DaveError::InvalidPayload);
                    }
                    match self.call(27, bytes) {
                        Ok(commit) if commit.is_empty() => Ok(()),
                        Ok(commit) if !commit.is_empty() => {
                            self.queue(DaveOutgoingFrame::WsBinary {
                                op: 28,
                                bytes: commit,
                            })
                        }
                        Err(error) => {
                            self.outgoing.clear();
                            self.block();
                            // Proposal rejection stays terminal. Preserve the
                            // closed native class for the existing sanitized
                            // failure UI; only 29/30 trigger group recovery.
                            Err(error)
                        }
                        Ok(_) => unreachable!(),
                    }
                }
                29 | 30 => {
                    if bytes.len() <= 2
                        || !self.sender_installed
                        || self.pending_transition.is_some()
                    {
                        return Err(DaveError::InvalidState);
                    }
                    let transition = u16::from_be_bytes([bytes[0], bytes[1]]);
                    let native = self.call(op as i32, &bytes[2..]);
                    // The independent C shield reserves status 1 for libdave's
                    // explicit ignored Commit result. It never opens the gate.
                    if op == 29 && matches!(native, Err(DaveError::Native(1))) {
                        return Ok(());
                    }
                    let result = native
                        .and_then(|roster| self.apply_roster(&roster))
                        .and_then(|()| self.prepare_keys(transition));
                    if let Err(error) = result {
                        self.last_recovery_code = Some(error.diagnostic_code());
                        // Close the gate, reset MLS, and provide real one-use key
                        // package + invalid-group notification for caller delivery.
                        self.outgoing.clear();
                        self.block();
                        self.queue(DaveOutgoingFrame::WsJson {
                            op: 31,
                            d: json!({"transition_id":transition}),
                        })?;
                        self.reset_group()?;
                        return Err(DaveError::MlsValidation);
                    }
                    self.prepared_epoch = None;
                    Ok(())
                }
                _ => unreachable!(),
            }
        }
        pub fn encrypt_frame(&mut self, opus: &[u8]) -> DaveResult<Vec<u8>> {
            if !self.is_ready() {
                return Err(DaveError::NotReady);
            }
            if opus.is_empty() || opus.len() > 1_275 {
                return Err(DaveError::InvalidPayload);
            }
            self.sender
                .as_mut()
                .ok_or(DaveError::NotReady)?
                .frame(self.ssrc, opus)
        }
        /// sender_user_id must come from the caller's validated SSRC/member map.
        /// Does not guess sender identity from ciphertext or accept arbitrary IDs.
        pub fn decrypt_frame(
            &mut self,
            sender_user_id: u64,
            encrypted: &[u8],
        ) -> DaveResult<Vec<u8>> {
            if self.authenticated_epoch.is_empty() {
                return Err(DaveError::NotReady);
            }
            if encrypted.is_empty() || encrypted.len() > MAX_DAVE_FRAME {
                return Err(DaveError::InvalidPayload);
            }
            let receiver = self
                .receivers
                .get_mut(&sender_user_id)
                .ok_or(DaveError::UnrecognizedMember)?;
            if !self.recognized.contains(&sender_user_id) {
                return Err(DaveError::UnrecognizedMember);
            }
            // The precise SFU silence exception is supported by upstream; no
            // passthrough is enabled for other unencrypted media.
            receiver.frame(self.ssrc, encrypted)
        }
    }
    impl Drop for DaveSession {
        fn drop(&mut self) {
            self.authenticated_epoch.fill(0);
        }
    }
    fn transition_id(d: &Value) -> DaveResult<u16> {
        d.get("transition_id")
            .and_then(Value::as_u64)
            .and_then(|id| id.try_into().ok())
            .ok_or(DaveError::InvalidPayload)
    }
    fn require_version(d: &Value, key: &str) -> DaveResult<()> {
        if d.get(key).and_then(Value::as_u64) == Some(1) {
            Ok(())
        } else {
            Err(DaveError::UnsupportedVersion)
        }
    }
    fn parse_id(value: &Value) -> DaveResult<u64> {
        let text = value.as_str().ok_or(DaveError::InvalidPayload)?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(DaveError::InvalidPayload);
        }
        let id = text.parse().map_err(|_| DaveError::InvalidPayload)?;
        if id == 0 {
            return Err(DaveError::InvalidPayload);
        }
        Ok(id)
    }
}
