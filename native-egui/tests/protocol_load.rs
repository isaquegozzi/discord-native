//! Offline only: no sockets, credentials, devices, runtimes or child processes.
//! Include the scoped module directly until main/lib integrates it; no edits to
//! either entry point are needed to validate this API.
pub use discord_native_egui::{dave, model, protocol, state, voice};
#[path = "../src/protocol_load.rs"]
mod protocol_load;

use protocol_load::*;
use state::{AppState, MESSAGE_LIMIT};

#[test]
fn ready_is_deterministic_bounded_and_discards_unknown_fields() {
    let ready = load_ready_schema().unwrap();
    assert_eq!(ready.v, 10);
    assert_eq!(ready.guilds.len(), GUILD_COUNT);
    assert_eq!(GUILD_COUNT, 150);
    assert_eq!(CHANNELS_PER_GUILD, 20);
    assert!(
        ready
            .guilds
            .iter()
            .all(|g| g.channels.len() == CHANNELS_PER_GUILD)
    );
    let channels = ready.guilds.iter().flat_map(|g| &g.channels);
    assert_eq!(channels.clone().count(), 3000);
    let ids: std::collections::BTreeSet<_> = channels.map(|c| &c.id).collect();
    assert_eq!(ids.len(), 3000);
    for guild in &ready.guilds {
        assert!(
            guild
                .channels
                .iter()
                .all(|c| c.guild_id.as_ref() == Some(&guild.id))
        );
    }
    assert_eq!(ready.private_channels.len(), DM_COUNT);
    assert_eq!(DM_COUNT, 1);
    assert_eq!(ready.private_channels[0].recipients[0].username, "Marina");
    assert!(ready.private_channels[0].name.is_empty());
    let serialized = serde_json::to_string(&ready).unwrap();
    assert_eq!(
        serialized,
        serde_json::to_string(&load_ready_schema().unwrap()).unwrap()
    );
    assert!(!serialized.contains("unknown"));
    assert!(!serialized.contains("offline-unknown-discard-me"));
}

#[test]
fn metadata_hydrates_default_without_authentication_or_demo_history() {
    let mut state = AppState::default();
    let metadata = apply_metadata(&mut state).unwrap();
    assert_eq!(metadata.guilds, 150);
    assert_eq!(metadata.guild_channels, 3000);
    assert_eq!(metadata.private_channels, 1);
    assert_eq!(metadata.dm_recipients, 1);
    assert_eq!(metadata.messages, 0);
    assert_eq!(state.selected_channel, "100");
    assert_eq!(state.selected_guild, 0);
    assert!(!state.locally_authenticated);
    assert!(state.voice.is_none());
}

#[test]
fn apply_after_demo_preserves_the_entire_512_message_page_and_voice() {
    let mut state = AppState::demo();
    let before = state.clone();
    let metadata = apply_metadata(&mut state).unwrap();
    assert_eq!(metadata.messages, MESSAGE_LIMIT);
    assert_eq!(MESSAGE_LIMIT, 512);
    assert_eq!(state.messages, before.messages);
    assert_eq!(state.members, before.members);
    assert_eq!(state.voice, before.voice);
    assert_eq!(state.total_history, before.total_history);
    assert_eq!(state.locally_authenticated, before.locally_authenticated);
    assert!(
        state
            .messages
            .iter()
            .all(|m| m.channel_id == state.selected_channel)
    );
    assert!(
        state.guilds[0]
            .channels
            .iter()
            .any(|c| Some(&c.id) == state.voice.as_ref().unwrap().channel_id.as_ref())
    );
    assert_eq!(metadata, retained_metadata(&state));
    assert_eq!(metadata, apply_metadata(&mut state).unwrap());
    assert_eq!(state.messages, before.messages);
}

#[test]
fn selected_guild_and_dm_survive_metadata_application() {
    let mut state = AppState {
        selected_channel: "3999".into(),
        ..AppState::default()
    };
    apply_metadata(&mut state).unwrap();
    assert_eq!(state.selected_guild, 149);
    assert_eq!(state.selected_channel, "3999");
    state.selected_channel = "400".into();
    apply_metadata(&mut state).unwrap();
    assert_eq!(state.selected_channel, "400");
    assert_eq!(state.selected_guild, 0);
}

#[test]
fn incompatible_selection_fails_without_partial_state_changes() {
    let mut state = AppState::demo();
    state.selected_channel = "outside-fixture".into();
    let before = state.clone();
    assert!(matches!(
        apply_metadata(&mut state),
        Err(ProtocolLoadError::SelectedChannelMismatch)
    ));
    assert_eq!(state.user, before.user);
    assert_eq!(state.guilds, before.guilds);
    assert_eq!(state.private_channels, before.private_channels);
    assert_eq!(state.messages, before.messages);
    assert_eq!(state.voice, before.voice);
    assert_eq!(state.selected_channel, before.selected_channel);
}

#[test]
fn retained_lengths_track_logical_strings_without_memory_claims() {
    let mut state = AppState::demo();
    let before = apply_metadata(&mut state).unwrap();
    state.guilds[0].name.push('é');
    state.private_channels[0].recipients[0]
        .global_name
        .as_mut()
        .unwrap()
        .push('👋');
    state.messages.front_mut().unwrap().content.push('é');
    let after = retained_metadata(&state);
    assert_eq!(
        after.metadata_string_bytes - before.metadata_string_bytes,
        6
    );
    assert_eq!(
        after.message_content_bytes - before.message_content_bytes,
        2
    );
    assert_eq!(after.messages, 512);
}

#[test]
fn real_opus_is_retained_and_encodes_decodes_without_hardware() {
    let mut codec = voice::OpusCodec::new().unwrap();
    let pcm = synthetic_pcm();
    assert_eq!(pcm, synthetic_pcm());
    assert_eq!(pcm.len(), voice::PCM_FRAME_LEN);
    assert!(pcm.chunks_exact(2).all(|s| s[0] == s[1]));
    for _ in 0..8 {
        let packet = codec.encode(&pcm).unwrap();
        assert!(!packet.is_empty() && packet.len() <= voice::MAX_OPUS_PACKET);
        let decoded = codec.decode(&packet).unwrap();
        assert_eq!(decoded.len(), pcm.len());
        assert!(decoded.iter().any(|s| s.unsigned_abs() > 100));
    }
    assert!(codec.encode(&pcm[..pcm.len() - 1]).is_err());
    assert!(codec.decode(&[]).is_err());
}

#[test]
fn dave_linkage_is_reported_separately_from_constructed_loaded_state() {
    let capability = dave_backend_capability();
    assert_eq!(capability.native_linked, dave::DAVE_NATIVE_AVAILABLE);
    assert_eq!(
        capability.max_advertised_version,
        if dave::DAVE_NATIVE_AVAILABLE { 1 } else { 0 }
    );
    assert!(!capability.mls_state_loaded);
    assert_eq!(
        capability.offline_workload_available,
        cfg!(all(dave_native, dave_offline_workload))
    );
    assert_eq!(
        capability.crypto_workload_label,
        "offline-public-mls-fixture"
    );
}

#[test]
fn offline_marker_requires_validated_harness_and_differs_from_demo() {
    assert_eq!(
        WORKLOAD_LABEL,
        "offline-ready150x20-dm1-opus-dave-mls-loaded"
    );
    assert_eq!(BENCHMARK_MARKER, "NATIVE_PROTOCOL_LOAD_OFFLINE_UNVALIDATED");
    assert!(std::hint::black_box(REQUIRES_VALIDATED_HARNESS));
}

#[cfg(not(all(dave_native, dave_offline_workload)))]
#[test]
fn unavailable_backend_cannot_return_a_partially_loaded_workload() {
    assert!(matches!(
        ProtocolLoad::new(),
        Err(ProtocolLoadError::OfflineDaveUnavailable)
    ));
}

#[cfg(all(dave_native, dave_offline_workload))]
#[test]
fn constructor_retains_real_mls_and_warmed_opus_without_test_fixture_cfg() {
    let mut state = AppState::demo();
    let ready = apply_metadata(&mut state).unwrap();
    let mut load = ProtocolLoad::new().unwrap();
    assert_eq!(ready.guilds, 150);
    assert_eq!(ready.guild_channels, 3000);
    assert_eq!(ready.private_channels, 1);
    assert_eq!(ready.messages, 512);
    assert!(load.dave_backend.native_linked);
    assert!(load.dave_backend.mls_state_loaded);
    assert_eq!(load.opus_warmup.decoded_samples, 1920);
    assert!(load.opus_warmup.encoded_bytes > 0);
    assert_eq!(
        load.retained_dave_metadata(),
        DaveRetainedMetadata {
            sessions: 2,
            ready_sessions: 2,
            delivery_helpers: 1,
            verified_roundtrips: 2,
        }
    );
    for _ in 0..8 {
        assert_eq!(load.warmup_roundtrip().unwrap().decoded_samples, 1920);
    }
    assert_eq!(load.retained_dave_metadata().verified_roundtrips, 18);
    assert_eq!(load.retained_dave_metadata().ready_sessions, 2);
    assert!(load.dave_backend.mls_state_loaded);
    assert_eq!(state.messages.len(), 512);
}

/// Additional negative protocol tests through the SAME linked helper ABI.
/// No second native object/helper implementation or DAVE_TEST_FIXTURES required.
#[cfg(all(dave_native, dave_offline_workload))]
mod real_offline_mls {
    use super::*;
    use dave::{DaveError, DaveOutgoingFrame, DavePhase, DaveSession};
    use serde_json::json;
    use std::{ffi::c_void, ptr::NonNull};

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

    struct DeliveryService(NonNull<c_void>);
    impl DeliveryService {
        fn new() -> Self {
            // Unique opaque owner, same ABI as the existing dave_mock fixture.
            Self(NonNull::new(unsafe { stage4_fixture_new(99) }).unwrap())
        }
        fn packet(&self, op: i32, input: &[u8]) -> Vec<u8> {
            let mut output = std::ptr::null_mut();
            let mut len = 0;
            let code = unsafe {
                stage4_fixture_call(
                    self.0.as_ptr(),
                    op,
                    0,
                    input.as_ptr(),
                    input.len(),
                    &mut output,
                    &mut len,
                )
            };
            // Always free the callback allocation, including a reported failure.
            let bytes =
                if code == 0 && !output.is_null() && (1..=dave::MAX_DAVE_MESSAGE).contains(&len) {
                    unsafe { std::slice::from_raw_parts(output, len).to_vec() }
                } else {
                    Vec::new()
                };
            unsafe {
                stage4_free(output.cast());
            }
            assert_eq!(code, 0, "public offline delivery helper failed");
            assert!(!bytes.is_empty());
            bytes
        }
    }
    impl Drop for DeliveryService {
        fn drop(&mut self) {
            unsafe {
                stage4_fixture_destroy(self.0.as_ptr());
            }
        }
    }

    fn take_binary(session: &mut DaveSession, expected: u8) -> Vec<u8> {
        let mut outgoing = session.drain_outgoing();
        assert_eq!(outgoing.len(), 1);
        match outgoing.remove(0) {
            DaveOutgoingFrame::WsBinary { op, bytes } => {
                assert_eq!(op, expected);
                bytes
            }
            _ => panic!("expected offline MLS output"),
        }
    }

    fn new_session(sender: &[u8], user: u64) -> DaveSession {
        // Address is context validation only; no socket or runtime is created.
        let mut session = DaveSession::new_loopback(
            "127.0.0.1:50000".parse().unwrap(),
            99,
            user,
            user as u32,
            sender,
            &[1001, 1002],
        )
        .unwrap();
        session
            .process_ws_json(4, &json!({"dave_protocol_version":1}))
            .unwrap();
        session.process_ws_binary(25, 0, sender).unwrap();
        assert!(!session.is_ready());
        session
    }

    fn transition(bytes: &[u8]) -> Vec<u8> {
        // Transition zero executes only after authenticating real MLS state.
        let mut out = vec![0, 0];
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn real_mls_rejects_tamper_replay_and_recorded_welcome_for_fresh_keys() {
        let delivery = DeliveryService::new();
        let sender = delivery.packet(25, &[]);
        let mut alice = new_session(&sender, 1001);
        let mut bob = new_session(&sender, 1002);
        take_binary(&mut alice, 26);
        let bob_package = take_binary(&mut bob, 26);
        let proposal = delivery.packet(27, &bob_package);
        alice.process_ws_binary(27, 1, &proposal).unwrap();
        let combined = take_binary(&mut alice, 28);
        let commit = delivery.packet(29, &combined);
        let welcome = delivery.packet(30, &combined);
        alice
            .process_ws_binary(29, 2, &transition(&commit))
            .unwrap();
        bob.process_ws_binary(30, 1, &transition(&welcome)).unwrap();
        assert_eq!(alice.phase(), DavePhase::Ready);
        assert_eq!(bob.phase(), DavePhase::Ready);
        assert_eq!(
            alice.epoch_authenticator().unwrap(),
            bob.epoch_authenticator().unwrap()
        );

        let mut load = ProtocolLoad::new().unwrap();
        let pcm = synthetic_pcm();
        for _ in 0..32 {
            let opus = load.codec_mut().encode(&pcm).unwrap();
            let encrypted = alice.encrypt_frame(&opus).unwrap();
            assert_ne!(encrypted, opus);
            let mut corrupt = encrypted.clone();
            corrupt[0] ^= 1;
            assert!(bob.decrypt_frame(1001, &corrupt).is_err());
            let decrypted = bob.decrypt_frame(1001, &encrypted).unwrap();
            assert_eq!(decrypted, opus);
            assert!(bob.decrypt_frame(1001, &encrypted).is_err());
            let decoded = load.codec_mut().decode(&decrypted).unwrap();
            assert_eq!(decoded.len(), voice::PCM_FRAME_LEN);
            assert!(decoded.iter().any(|s| s.unsigned_abs() > 100));
            let encrypted = bob.encrypt_frame(&opus).unwrap();
            assert_eq!(alice.decrypt_frame(1002, &encrypted).unwrap(), opus);
        }
        assert!(alice.is_ready() && bob.is_ready());
        assert!(
            load.dave_backend.mls_state_loaded,
            "production loader must retain independently validated ready sessions"
        );

        // Authentic recorded Welcome is incompatible with fresh ephemeral keys.
        let mut fresh_bob = new_session(&sender, 1002);
        let fresh_package = take_binary(&mut fresh_bob, 26);
        assert_ne!(fresh_package, bob_package);
        assert!(matches!(
            fresh_bob.process_ws_binary(30, 1, &transition(&welcome)),
            Err(DaveError::MlsValidation)
        ));
        assert!(!fresh_bob.is_ready());
        assert!(fresh_bob.epoch_authenticator().is_err());
    }
}
