//! Synthetic two-party MLS fixtures through official libdave and its public
//! test ExternalSender. No Discord accounts, credentials, audio devices or WAN.
//! DAVE_TEST_FIXTURES=1 enables native fixtures; absence is explicit, never success.

#[cfg(all(dave_native, dave_fixtures))]
mod real {
    use discord_native_egui::dave::{DaveError, DaveOutgoingFrame, DavePhase, DaveSession};
    use serde_json::json;
    use std::{ffi::c_void, ptr::NonNull, time::Duration};
    use tokio::{net::UdpSocket, time::timeout};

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
    struct Gateway(NonNull<c_void>);
    impl Gateway {
        fn new(group: u64) -> Self {
            Self(NonNull::new(unsafe { stage4_fixture_new(group) }).unwrap())
        }
        fn call(&self, op: i32, epoch: u32, bytes: &[u8]) -> Vec<u8> {
            let mut output = std::ptr::null_mut();
            let mut len = 0;
            let code = unsafe {
                stage4_fixture_call(
                    self.0.as_ptr(),
                    op,
                    epoch,
                    bytes.as_ptr(),
                    bytes.len(),
                    &mut output,
                    &mut len,
                )
            };
            assert_eq!(code, 0, "official ExternalSender fixture must succeed");
            assert!(!output.is_null() && len > 0 && len <= 65_536);
            let result = unsafe { std::slice::from_raw_parts(output, len).to_vec() };
            unsafe {
                stage4_free(output.cast());
            }
            result
        }
    }
    impl Drop for Gateway {
        fn drop(&mut self) {
            unsafe {
                stage4_fixture_destroy(self.0.as_ptr());
            }
        }
    }

    fn binary(session: &mut DaveSession, expected_op: u8) -> Vec<u8> {
        let mut frames = session.drain_outgoing();
        assert_eq!(frames.len(), 1);
        match frames.remove(0) {
            DaveOutgoingFrame::WsBinary { op, bytes } => {
                assert_eq!(op, expected_op);
                if op == 26 {
                    assert_eq!(&bytes[..4], &[0, 1, 0, 2]);
                }
                if op == 28 {
                    assert_eq!(&bytes[..4], &[0, 1, 0, 1]);
                }
                bytes
            }
            _ => panic!("expected MLS binary output"),
        }
    }
    fn ready_notification(session: &mut DaveSession, transition: u16) {
        let frames = session.drain_outgoing();
        assert_eq!(frames.len(), 1);
        assert!(
            matches!(&frames[0], DaveOutgoingFrame::WsJson { op: 23, d } if d["transition_id"] == transition)
        );
    }
    fn with_transition(id: u16, bytes: &[u8]) -> Vec<u8> {
        let mut result = id.to_be_bytes().to_vec();
        result.extend_from_slice(bytes);
        result
    }
    fn new_session(gateway: &Gateway, user: u64, recognized: &[u64]) -> DaveSession {
        let sender = gateway.call(25, 0, &[]);
        let mut session = DaveSession::new_loopback(
            "127.0.0.1:50000".parse().unwrap(),
            99,
            user,
            user as u32,
            &sender,
            recognized,
        )
        .unwrap();
        assert!(!session.is_ready());
        assert_eq!(session.phase(), DavePhase::AwaitingSession);
        assert!(matches!(
            session.encrypt_frame(&[0x78, 0x01]),
            Err(DaveError::NotReady)
        ));
        session
            .process_ws_json(4, &json!({"dave_protocol_version":1}))
            .unwrap();
        session.process_ws_binary(25, 65534, &sender).unwrap();
        session
    }
    fn joined_pair(transition: u16) -> (Gateway, DaveSession, DaveSession) {
        let gateway = Gateway::new(99);
        let mut alice = new_session(&gateway, 1001, &[1001, 1002]);
        let mut bob = new_session(&gateway, 1002, &[1001, 1002]);
        let alice_package = binary(&mut alice, 26);
        let bob_package = binary(&mut bob, 26);
        assert!(!alice_package.is_empty() && !bob_package.is_empty());
        let proposal = gateway.call(27, 0, &bob_package);
        alice.process_ws_binary(27, 65535, &proposal).unwrap();
        let commit_welcome = binary(&mut alice, 28);
        let commit = gateway.call(29, 0, &commit_welcome);
        let welcome = gateway.call(30, 0, &commit_welcome);
        alice
            .process_ws_binary(29, 0, &with_transition(transition, &commit))
            .unwrap();
        bob.process_ws_binary(30, 0, &with_transition(transition, &welcome))
            .unwrap();
        assert_eq!(
            alice.epoch_authenticator().unwrap(),
            bob.epoch_authenticator().unwrap()
        );
        if transition != 0 {
            assert!(!alice.is_ready() && !bob.is_ready());
            ready_notification(&mut alice, transition);
            ready_notification(&mut bob, transition);
            assert!(matches!(
                alice.process_ws_json(22, &json!({"transition_id":transition+1})),
                Err(DaveError::NotReady)
            ));
            alice
                .process_ws_json(22, &json!({"transition_id":transition}))
                .unwrap();
            bob.process_ws_json(22, &json!({"transition_id":transition}))
                .unwrap();
        }
        assert!(alice.is_ready() && bob.is_ready());
        (gateway, alice, bob)
    }

    #[test]
    fn op26_bare_key_package_admission_rejects_envelope_tamper_and_trailing_bytes() {
        let gateway = Gateway::new(99);
        let mut alice = new_session(&gateway, 1001, &[1001, 1002]);
        let mut bob = new_session(&gateway, 1002, &[1001, 1002]);
        // Drain verbatim so the admission check is independent of binary().
        let frames = bob.drain_outgoing();
        let DaveOutgoingFrame::WsBinary { op: 26, bytes } = &frames[0] else {
            panic!("expected KeyPackage");
        };
        let admit = |candidate: &[u8]| {
            let mut output = std::ptr::null_mut();
            let mut len = 0;
            let status = unsafe { stage4_fixture_call(gateway.0.as_ptr(), 27, 0,
                candidate.as_ptr(), candidate.len(), &mut output, &mut len) };
            if !output.is_null() { unsafe { stage4_free(output.cast()); } }
            status
        };
        assert_eq!(admit(bytes), 0, "public bare-KeyPackage boundary must admit op26 output");
        let mut enveloped = vec![0, 1, 0, 5];
        enveloped.extend_from_slice(bytes);
        assert_ne!(admit(&enveloped), 0);
        let mut corrupt = bytes.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert_ne!(admit(&corrupt), 0, "signature mutation must fail admission");
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_ne!(admit(&trailing), 0, "trailing bytes must fail admission");
        assert_ne!(admit(&bytes[..bytes.len()-1]), 0);
        let proposal = gateway.call(27, 0, bytes);
        alice.drain_outgoing();
        alice.process_ws_binary(27, 65535, &proposal).unwrap();
        let commit_welcome = binary(&mut alice, 28);
        let commit = gateway.call(29, 0, &commit_welcome);
        let welcome = gateway.call(30, 0, &commit_welcome);
        alice.process_ws_binary(29, 0, &with_transition(0, &commit)).unwrap();
        bob.process_ws_binary(30, 0, &with_transition(0, &welcome)).unwrap();
        assert!(alice.is_ready() && bob.is_ready());
        let encrypted = alice.encrypt_frame(&encoded_signal()).unwrap();
        assert!(bob.decrypt_frame(1001, &encrypted).is_ok());
    }

    #[test]
    fn rejected_next_epoch_proposal_preserves_native_diagnostic_and_blocks_media() {
        let gateway = Gateway::new(99);
        let mut alice = new_session(&gateway, 1001, &[1001, 1002]);
        let mut bob = new_session(&gateway, 1002, &[1001, 1002]);
        alice.drain_outgoing();
        let frames = bob.drain_outgoing();
        let DaveOutgoingFrame::WsBinary { op: 26, bytes } = &frames[0] else {
            panic!("expected KeyPackage");
        };
        let proposal = gateway.call(27, 1, bytes);
        let error = alice.process_ws_binary(27, 65535, &proposal).unwrap_err();
        assert!(matches!(error, DaveError::Native(-101)));
        assert_eq!(error.diagnostic_code(), "dave_native_operation");
        assert_eq!(alice.phase(), DavePhase::Blocked);
        assert!(!alice.is_ready());
        assert!(alice.drain_outgoing().is_empty());
        assert!(matches!(alice.encrypt_frame(&[0x78, 1]), Err(DaveError::NotReady)));
    }

    fn encoded_signal() -> Vec<u8> {
        let samples: Vec<i16> = (0..960)
            .flat_map(|i| {
                let sample =
                    ((i as f64 * 440.0 * std::f64::consts::TAU / 48_000.0).sin() * 12_000.0) as i16;
                [sample, sample]
            })
            .collect();
        let mut encoder =
            opus::Encoder::new(48_000, opus::Channels::Stereo, opus::Application::Voip).unwrap();
        let mut packet = vec![0; 1275];
        let size = encoder.encode(&samples, &mut packet).unwrap();
        packet.truncate(size);
        packet
    }

    #[test]
    fn real_two_party_mls_opus_aead_tamper_replay_and_transition_gate() {
        let (_gateway, mut alice, mut bob) = joined_pair(17);
        let opus = encoded_signal();
        let encrypted = alice.encrypt_frame(&opus).unwrap();
        assert_ne!(encrypted, opus);
        assert!(encrypted.ends_with(&[0xfa, 0xfa]));
        let mut corrupt = encrypted.clone();
        corrupt[0] ^= 1;
        assert!(bob.decrypt_frame(1001, &corrupt).is_err());
        assert_eq!(bob.decrypt_frame(1001, &encrypted).unwrap(), opus);
        assert!(
            bob.decrypt_frame(1001, &encrypted).is_err(),
            "authenticated media nonce must not replay"
        );
        let encrypted = bob.encrypt_frame(&opus).unwrap();
        assert_eq!(alice.decrypt_frame(1002, &encrypted).unwrap(), opus);
        assert!(matches!(
            alice.decrypt_frame(9999, &encrypted),
            Err(DaveError::UnrecognizedMember)
        ));
        assert!(
            alice
                .process_ws_json(22, &json!({"transition_id":17}))
                .is_err()
        );
        assert!(
            alice
                .process_ws_json(23, &json!({"transition_id":18}))
                .is_err()
        );
        assert!(matches!(
            alice.process_ws_json(21, &json!({"transition_id":18,"protocol_version":0})),
            Err(DaveError::UnsupportedVersion)
        ));
        assert!(!alice.is_ready());
    }

    #[test]
    fn real_epoch_add_third_member_retains_old_sender_until_execution() {
        let (gateway, mut alice, mut bob) = joined_pair(7);
        let old_auth = alice.epoch_authenticator().unwrap();
        let mut charlie = new_session(&gateway, 1003, &[1001, 1002, 1003]);
        let package = binary(&mut charlie, 26);
        let connected = json!({"user_ids":["1003"]});
        alice.process_ws_json(11, &connected).unwrap();
        bob.process_ws_json(11, &connected).unwrap();
        for session in [&mut alice, &mut bob] {
            session
                .process_ws_json(24, &json!({"epoch":2,"protocol_version":1}))
                .unwrap();
        }
        assert_eq!(old_auth, alice.epoch_authenticator().unwrap());
        let proposal = gateway.call(27, 1, &package);
        alice.process_ws_binary(27, 1, &proposal).unwrap();
        bob.process_ws_binary(27, 1, &proposal).unwrap();
        let commit_welcome = binary(&mut alice, 28);
        binary(&mut bob, 28);
        let commit = gateway.call(29, 0, &commit_welcome);
        let welcome = gateway.call(30, 0, &commit_welcome);
        alice
            .process_ws_binary(29, 2, &with_transition(8, &commit))
            .unwrap();
        bob.process_ws_binary(29, 2, &with_transition(8, &commit))
            .unwrap();
        charlie
            .process_ws_binary(30, 0, &with_transition(8, &welcome))
            .unwrap();
        assert!(alice.is_ready() && bob.is_ready());
        assert!(!charlie.is_ready());
        assert_ne!(old_auth, alice.epoch_authenticator().unwrap());
        assert_eq!(
            alice.epoch_authenticator().unwrap(),
            charlie.epoch_authenticator().unwrap()
        );
        let opus = encoded_signal();
        let old_epoch_frame = alice.encrypt_frame(&opus).unwrap();
        assert_eq!(bob.decrypt_frame(1001, &old_epoch_frame).unwrap(), opus);
        assert!(charlie.decrypt_frame(1001, &old_epoch_frame).is_err());
        for session in [&mut alice, &mut bob, &mut charlie] {
            ready_notification(session, 8);
            session
                .process_ws_json(22, &json!({"transition_id":8}))
                .unwrap();
        }
        let new_epoch_frame = alice.encrypt_frame(&opus).unwrap();
        assert_eq!(bob.decrypt_frame(1001, &new_epoch_frame).unwrap(), opus);
        assert_eq!(charlie.decrypt_frame(1001, &new_epoch_frame).unwrap(), opus);
    }

    #[tokio::test]
    async fn actual_dave_media_over_loopback_udp_decodes_real_opus() {
        timeout(Duration::from_secs(3), async {
            let (_gateway, mut alice, mut bob) = joined_pair(0);
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            assert!(sender.local_addr().unwrap().ip().is_loopback());
            let opus = encoded_signal();
            let encrypted = alice.encrypt_frame(&opus).unwrap();
            sender
                .send_to(&encrypted, receiver.local_addr().unwrap())
                .await
                .unwrap();
            let mut buffer = [0; 1537];
            let (size, address) = receiver.recv_from(&mut buffer).await.unwrap();
            assert_eq!(address, sender.local_addr().unwrap());
            let decrypted = bob.decrypt_frame(1001, &buffer[..size]).unwrap();
            assert_eq!(decrypted, opus);
            let mut decoder = opus::Decoder::new(48_000, opus::Channels::Stereo).unwrap();
            let mut samples = [0; 1920];
            assert_eq!(
                decoder.decode(&decrypted, &mut samples, false).unwrap(),
                960
            );
            assert!(samples.iter().any(|sample| sample.unsigned_abs() > 100));
        })
        .await
        .unwrap();
    }

    #[test]
    fn invalid_groups_sender_pinning_membership_and_recovery_never_ready() {
        let gateway = Gateway::new(99);
        let mut alice = new_session(&gateway, 1001, &[1001]);
        binary(&mut alice, 26);
        let mut bob = new_session(&gateway, 1002, &[1001, 1002]);
        let package = binary(&mut bob, 26);
        let proposal = gateway.call(27, 0, &package);
        assert!(alice.process_ws_binary(27, 65535, &proposal).is_err()); // unrecognized Add
        assert!(!alice.is_ready());
        assert!(matches!(
            bob.process_ws_binary(25, 65534, &gateway.call(25, 0, &[])),
            Err(DaveError::Replay)
        ));
        let forged_sender = Gateway::new(99).call(25, 0, &[]);
        assert!(matches!(
            bob.process_ws_binary(25, 65535, &forged_sender),
            Err(DaveError::ExternalSenderMismatch)
        ));
        assert!(!bob.is_ready());

        let mut session = new_session(&gateway, 1002, &[1001, 1002]);
        binary(&mut session, 26);
        assert!(
            session
                .process_ws_binary(30, 65535, &with_transition(42, &[0, 1, 2, 3]))
                .is_err()
        );
        let outgoing = session.drain_outgoing();
        assert_eq!(outgoing.len(), 2);
        assert!(
            matches!(&outgoing[0], DaveOutgoingFrame::WsJson {op:31,d} if d["transition_id"]==42)
        );
        assert!(
            matches!(&outgoing[1], DaveOutgoingFrame::WsBinary {op:26,bytes} if !bytes.is_empty())
        );
        assert!(!session.is_ready());
        assert!(matches!(
            session.process_ws_json(22, &json!({"transition_id":42})),
            Err(DaveError::NotReady)
        ));
    }

    #[test]
    fn signed_welcome_with_different_external_sender_and_corrupt_commit_fail_closed() {
        let gateway = Gateway::new(99);
        let other_gateway = Gateway::new(99);
        let mut alice = new_session(&gateway, 1001, &[1001, 1002]);
        binary(&mut alice, 26);
        // Bob's KeyPackage is authentic, but his pin disagrees with Alice's group.
        let mut bob = new_session(&other_gateway, 1002, &[1001, 1002]);
        let package = binary(&mut bob, 26);
        alice
            .process_ws_binary(27, 65535, &gateway.call(27, 0, &package))
            .unwrap();
        let commit_welcome = binary(&mut alice, 28);
        let mut commit = gateway.call(29, 0, &commit_welcome);
        let welcome = gateway.call(30, 0, &commit_welcome);
        assert!(
            bob.process_ws_binary(30, 65535, &with_transition(7, &welcome))
                .is_err()
        );
        assert!(!bob.is_ready());
        assert!(bob.epoch_authenticator().is_err());
        commit[0] ^= 1;
        assert!(
            alice
                .process_ws_binary(29, 0, &with_transition(7, &commit))
                .is_err()
        );
        assert!(!alice.is_ready());
        assert!(alice.encrypt_frame(&encoded_signal()).is_err());
        for session in [&mut alice, &mut bob] {
            let frames = session.drain_outgoing();
            assert_eq!(frames.len(), 2);
            assert!(
                matches!(&frames[0],DaveOutgoingFrame::WsJson{op:31,d} if d["transition_id"]==7)
            );
            assert!(
                matches!(&frames[1],DaveOutgoingFrame::WsBinary{op:26,bytes} if bytes.starts_with(&[0,1,0,2]))
            );
        }
    }

    #[test]
    fn solo_pair_remove_reset_and_rejoin_use_real_fresh_mls_keys() {
        let gateway = Gateway::new(99);
        let mut alice = new_session(&gateway, 1001, &[1001, 1002]);
        binary(&mut alice, 26);
        alice
            .process_ws_json(21, &json!({"transition_id":0,"protocol_version":1}))
            .unwrap();
        let solo_auth = alice.epoch_authenticator().unwrap();
        let opus = encoded_signal();
        let solo_frame = alice.encrypt_frame(&opus).unwrap();
        alice
            .process_ws_json(21, &json!({"transition_id":0,"protocol_version":1}))
            .unwrap();
        assert_ne!(solo_frame, alice.encrypt_frame(&opus).unwrap());
        let mut bob = new_session(&gateway, 1002, &[1001, 1002]);
        let package = binary(&mut bob, 26);
        alice
            .process_ws_binary(27, 65535, &gateway.call(27, 0, &package))
            .unwrap();
        let output = binary(&mut alice, 28);
        alice
            .process_ws_binary(29, 0, &with_transition(7, &gateway.call(29, 0, &output)))
            .unwrap();
        bob.process_ws_binary(30, 0, &with_transition(7, &gateway.call(30, 0, &output)))
            .unwrap();
        for session in [&mut alice, &mut bob] {
            ready_notification(session, 7);
            session
                .process_ws_json(22, &json!({"transition_id":7}))
                .unwrap();
        }
        assert_ne!(solo_auth, alice.epoch_authenticator().unwrap());
        assert_eq!(
            bob.decrypt_frame(1001, &alice.encrypt_frame(&opus).unwrap())
                .unwrap(),
            opus
        );
        // Bob is leaf 1 in this independently generated two-member tree.
        alice
            .process_ws_binary(27, 1, &gateway.call(32, 1, &1u32.to_be_bytes()))
            .unwrap();
        let output = binary(&mut alice, 28);
        alice
            .process_ws_binary(29, 2, &with_transition(8, &gateway.call(29, 0, &output)))
            .unwrap();
        ready_notification(&mut alice, 8);
        alice
            .process_ws_json(22, &json!({"transition_id":8}))
            .unwrap();
        let removed_epoch = alice.encrypt_frame(&opus).unwrap();
        assert!(bob.decrypt_frame(1001, &removed_epoch).is_err());
        assert!(matches!(
            alice.decrypt_frame(1002, &bob.encrypt_frame(&opus).unwrap()),
            Err(DaveError::UnrecognizedMember)
        ));
        let before_reset = alice.epoch_authenticator().unwrap();
        alice
            .process_ws_json(24, &json!({"epoch":1,"protocol_version":1}))
            .unwrap();
        binary(&mut alice, 26);
        assert!(!alice.is_ready());
        alice
            .process_ws_json(21, &json!({"transition_id":0,"protocol_version":1}))
            .unwrap();
        assert_ne!(before_reset, alice.epoch_authenticator().unwrap());
        bob.process_ws_json(24, &json!({"epoch":1,"protocol_version":1}))
            .unwrap();
        let package = binary(&mut bob, 26);
        alice
            .process_ws_binary(27, 3, &gateway.call(27, 0, &package))
            .unwrap();
        let output = binary(&mut alice, 28);
        alice
            .process_ws_binary(29, 4, &with_transition(9, &gateway.call(29, 0, &output)))
            .unwrap();
        bob.process_ws_binary(30, 1, &with_transition(9, &gateway.call(30, 0, &output)))
            .unwrap();
        for session in [&mut alice, &mut bob] {
            ready_notification(session, 9);
            session
                .process_ws_json(22, &json!({"transition_id":9}))
                .unwrap();
        }
        assert_eq!(
            alice.epoch_authenticator().unwrap(),
            bob.epoch_authenticator().unwrap()
        );
        assert_eq!(
            bob.decrypt_frame(1001, &alice.encrypt_frame(&opus).unwrap())
                .unwrap(),
            opus
        );
    }

    #[test]
    fn invalid_commit_and_welcome_recover_with_new_key_packages_and_valid_group() {
        for invalid_op in [29, 30] {
            let (gateway, mut alice, mut bob) = joined_pair(7);
            let old_auth = alice.epoch_authenticator().unwrap();
            assert!(matches!(
                alice.process_ws_binary(invalid_op, 1, &with_transition(8, &[0, 1, 2, 3])),
                Err(DaveError::MlsValidation)
            ));
            let frames = alice.drain_outgoing();
            assert!(
                matches!(&frames[0],DaveOutgoingFrame::WsJson{op:31,d} if d["transition_id"]==8)
            );
            assert!(matches!(
                &frames[1],
                DaveOutgoingFrame::WsBinary { op: 26, .. }
            ));
            assert!(!alice.is_ready());
            assert!(alice.encrypt_frame(&encoded_signal()).is_err());
            bob.process_ws_json(24, &json!({"epoch":1,"protocol_version":1}))
                .unwrap();
            let package = binary(&mut bob, 26);
            alice
                .process_ws_binary(27, 2, &gateway.call(27, 0, &package))
                .unwrap();
            let output = binary(&mut alice, 28);
            alice
                .process_ws_binary(29, 3, &with_transition(9, &gateway.call(29, 0, &output)))
                .unwrap();
            bob.process_ws_binary(30, 1, &with_transition(9, &gateway.call(30, 0, &output)))
                .unwrap();
            for session in [&mut alice, &mut bob] {
                ready_notification(session, 9);
                session
                    .process_ws_json(22, &json!({"transition_id":9}))
                    .unwrap();
            }
            assert_ne!(old_auth, alice.epoch_authenticator().unwrap());
            assert_eq!(
                bob.decrypt_frame(1001, &alice.encrypt_frame(&encoded_signal()).unwrap())
                    .unwrap(),
                encoded_signal()
            );
        }
    }

    #[test]
    fn in_flight_commit_during_reset_is_ignored_without_rekey_or_media() {
        let gateway = Gateway::new(99);
        let mut session = new_session(&gateway, 1001, &[1001]);
        binary(&mut session, 26);
        // libdave explicitly returns an ignored result before attempting to
        // parse an in-flight Commit while no current/proposal state exists.
        let result = session.process_ws_binary(29, 65535, &with_transition(7, &[0, 1, 2, 3]));
        assert!(result.is_ok(), "ignored native Commit must not trigger invalid-group recovery");
        assert!(!session.is_ready());
        assert_eq!(session.phase(), DavePhase::AwaitingKeys);
        assert!(session.drain_outgoing().is_empty());
        assert_eq!(session.last_recovery_code(), None);
    }

    #[test]
    fn proposals_before_external_sender_are_ignored_without_authorizing_media() {
        let gateway = Gateway::new(99);
        let external = gateway.call(25, 0, &[]);
        let mut alice = DaveSession::new_loopback("127.0.0.1:50000".parse().unwrap(), 99, 1001, 1001, &external, &[1001, 1002]).unwrap();
        alice.process_ws_json(4, &json!({"dave_protocol_version":1})).unwrap();
        binary(&mut alice, 26);
        alice.process_ws_binary(27, 1, &[0, 0]).unwrap();
        assert!(alice.drain_outgoing().is_empty());
        assert!(!alice.is_ready());
        assert!(matches!(alice.encrypt_frame(&[0x78, 0x01]), Err(DaveError::NotReady)));
        alice.process_ws_binary(25, 2, &external).unwrap();
        let mut bob = new_session(&gateway, 1002, &[1001, 1002]);
        let package = binary(&mut bob, 26);
        alice.process_ws_binary(27, 3, &gateway.call(27, 0, &package)).unwrap();
        assert!(!binary(&mut alice, 28).is_empty());
        assert!(!alice.is_ready());
    }

    #[test]
    fn welcome_with_unannounced_member_stays_blocked_and_reports_static_cause() {
        let gateway = Gateway::new(99);
        let mut alice = new_session(&gateway, 1001, &[1001]);
        let package = binary(&mut alice, 26);
        let mut bob = new_session(&gateway, 1002, &[1001, 1002]);
        binary(&mut bob, 26);
        bob.process_ws_binary(27, 65535, &gateway.call(27, 0, &package)).unwrap();
        let output = binary(&mut bob, 28);
        let welcome = gateway.call(30, 0, &output);
        assert!(matches!(alice.process_ws_binary(30, 65535, &with_transition(7, &welcome)), Err(DaveError::MlsValidation)));
        assert_eq!(alice.last_recovery_code(), Some("dave_welcome_member_unrecognized"));
        assert!(!alice.is_ready());
        let outgoing = alice.drain_outgoing();
        assert_eq!(outgoing.len(), 2);
        assert!(matches!(outgoing[0], DaveOutgoingFrame::WsJson { op: 31, .. }));
        assert!(matches!(outgoing[1], DaveOutgoingFrame::WsBinary { op: 26, .. }));
    }

    #[test]
    fn revoked_add_is_excluded_from_signed_commit_and_future_media() {
        let (gateway, mut alice, mut bob) = joined_pair(7);
        let original_auth = alice.epoch_authenticator().unwrap();
        alice
            .process_ws_json(11, &json!({"user_ids":["1003"]}))
            .unwrap();
        bob.process_ws_json(11, &json!({"user_ids":["1003"]}))
            .unwrap();
        let mut charlie = new_session(&gateway, 1003, &[1001, 1002, 1003]);
        let package = binary(&mut charlie, 26);
        let proposal = gateway.call(27, 1, &package);
        let revoke = gateway.call(33, 1, &proposal);
        for session in [&mut alice, &mut bob] {
            session.process_ws_binary(27, 1, &proposal).unwrap();
            binary(session, 28); // discard the superseded candidate Commit/Welcome
            session.process_ws_binary(27, 2, &revoke).unwrap();
        }
        for session in [&mut alice, &mut bob] {
            assert!(session.drain_outgoing().is_empty(), "revoke-all must not send an empty Commit");
            assert!(session.is_ready());
            assert_eq!(session.epoch_authenticator().unwrap(), original_auth);
        }
        let opus = encoded_signal();
        let old_frame = alice.encrypt_frame(&opus).unwrap();
        assert_eq!(bob.decrypt_frame(1001, &old_frame).unwrap(), opus);
        assert!(!charlie.is_ready());
        assert!(charlie.decrypt_frame(1001, &old_frame).is_err());

        // A subsequent real Add must still work, without resetting any session.
        let fresh = gateway.call(27, 1, &package);
        for session in [&mut alice, &mut bob] {
            session.process_ws_binary(27, 3, &fresh).unwrap();
        }
        let output = binary(&mut alice, 28);
        binary(&mut bob, 28);
        let commit = gateway.call(29, 0, &output);
        let welcome = gateway.call(30, 0, &output);
        charlie.process_ws_binary(30, 65535, &with_transition(8, &welcome)).unwrap();
        ready_notification(&mut charlie, 8);
        charlie.process_ws_json(22, &json!({"transition_id":8})).unwrap();
        for session in [&mut alice, &mut bob] {
            session
                .process_ws_binary(29, 4, &with_transition(8, &commit))
                .unwrap();
            ready_notification(session, 8);
            session
                .process_ws_json(22, &json!({"transition_id":8}))
                .unwrap();
        }
        assert_eq!(
            alice.epoch_authenticator().unwrap(),
            bob.epoch_authenticator().unwrap()
        );
        let opus = encoded_signal();
        let encrypted = alice.encrypt_frame(&opus).unwrap();
        assert_eq!(bob.decrypt_frame(1001, &encrypted).unwrap(), opus);
        assert!(charlie.is_ready());
        assert_eq!(charlie.epoch_authenticator().unwrap(), alice.epoch_authenticator().unwrap());
        assert_eq!(charlie.decrypt_frame(1001, &encrypted).unwrap(), opus);
        assert!(charlie.decrypt_frame(1001, &old_frame).is_err());
    }

    #[test]
    fn revoke_all_in_pending_group_allows_a_later_real_add() {
        let gateway = Gateway::new(99);
        let mut alice = new_session(&gateway, 1001, &[1001, 1002]);
        let mut bob = new_session(&gateway, 1002, &[1001, 1002]);
        binary(&mut alice, 26);
        let package = binary(&mut bob, 26);
        let proposal = gateway.call(27, 0, &package);
        alice.process_ws_binary(27, 65535, &proposal).unwrap();
        binary(&mut alice, 28);
        alice.process_ws_binary(27, 0, &gateway.call(33, 0, &proposal)).unwrap();
        assert!(alice.drain_outgoing().is_empty());
        assert!(!alice.is_ready());
        assert!(matches!(alice.epoch_authenticator(), Err(DaveError::NotReady)));
        alice.process_ws_binary(27, 1, &gateway.call(27, 0, &package)).unwrap();
        let output = binary(&mut alice, 28);
        alice.process_ws_binary(29, 2, &with_transition(7, &gateway.call(29, 0, &output))).unwrap();
        bob.process_ws_binary(30, 65535, &with_transition(7, &gateway.call(30, 0, &output))).unwrap();
        for session in [&mut alice, &mut bob] {
            ready_notification(session, 7);
            assert!(!session.is_ready());
            session.process_ws_json(22, &json!({"transition_id":7})).unwrap();
            assert!(session.is_ready());
        }
        assert_eq!(alice.epoch_authenticator().unwrap(), bob.epoch_authenticator().unwrap());
    }

    #[test]
    fn retained_epoch_transition_preserves_media_nonce_and_replay_state() {
        let (_gateway, mut alice, mut bob) = joined_pair(7);
        let auth = alice.epoch_authenticator().unwrap();
        let opus = encoded_signal();
        let before = alice.encrypt_frame(&opus).unwrap();
        bob.decrypt_frame(1001, &before).unwrap();
        for session in [&mut alice, &mut bob] {
            session
                .process_ws_json(24, &json!({"epoch":2,"protocol_version":1}))
                .unwrap();
            session
                .process_ws_json(21, &json!({"transition_id":8,"protocol_version":1}))
                .unwrap();
            ready_notification(session, 8);
            session
                .process_ws_json(22, &json!({"transition_id":8}))
                .unwrap();
        }
        assert_eq!(auth, alice.epoch_authenticator().unwrap());
        assert!(bob.decrypt_frame(1001, &before).is_err());
        let after = alice.encrypt_frame(&opus).unwrap();
        assert_ne!(before, after);
        assert_eq!(bob.decrypt_frame(1001, &after).unwrap(), opus);
    }

    #[test]
    fn bounds_nonlocal_and_ciphertext_size_and_wrong_directions() {
        let gateway = Gateway::new(99);
        let external = gateway.call(25, 0, &[]);
        assert!(matches!(
            DaveSession::new_loopback(
                "192.0.2.1:50000".parse().unwrap(),
                99,
                1001,
                1,
                &external,
                &[1001]
            ),
            Err(DaveError::NonLocalEndpoint)
        ));
        let mut session = new_session(&gateway, 1001, &[1001]);
        binary(&mut session, 26);
        assert!(
            session
                .process_ws_json(22, &json!({"transition_id":65536}))
                .is_err()
        );
        for op in [23, 26, 28, 31] {
            assert!(matches!(
                session.process_ws_json(op, &json!({})),
                Err(DaveError::UnexpectedOpcode)
            ));
        }
        assert!(matches!(
            session.process_ws_binary(27, 0, &vec![0; 65537]),
            Err(DaveError::InvalidPayload)
        ));
        session
            .process_ws_json(21, &json!({"transition_id":0,"protocol_version":1}))
            .unwrap();
        assert!(session.is_ready());
    }
}

#[cfg(not(dave_native))]
#[test]
fn no_native_backend_is_explicitly_unavailable() {
    use discord_native_egui::dave::{DaveError, DaveSession};
    assert!(matches!(
        DaveSession::new_loopback("127.0.0.1:50000".parse().unwrap(), 99, 1, 1, &[1], &[1]),
        Err(DaveError::BackendUnavailable)
    ));
}
