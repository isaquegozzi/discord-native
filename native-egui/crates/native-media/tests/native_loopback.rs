//! Integration proof (not a hardware or real-internet test):
//! real OpenH264 -> signed X25519/Ed25519 E2EE -> str0m ICE/DTLS/SRTP ->
//! AEAD + anti-replay -> verified OpenH264 -> frame receipt.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use discord_native_media::codec::VideoCodec;
use discord_native_media::contract::{MediaError, MediaKey, TrackKind, VideoFormat};
use discord_native_media::crypto::{answer, initiate, NativeIdentity, SessionScope};
use discord_native_media::receiver::{ReceiveConfig, Receiver, Scope};
use discord_native_media::signalling::ControlNonceRegistry;
use discord_native_media::synthetic::{read_rgba_marker, SyntheticVideo};
use discord_native_media::transport::{
    DriverEvent, Impairment, InboundCodec, LinkDirection, PeerConfig, PeerPair,
};
use str0m::media::Direction;

fn loopback_port(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[test]
fn signed_sdp_never_accepts_a_different_x25519_exchange() {
    str0m::crypto::from_feature_flags().install_process_default();
    let alice = NativeIdentity::new_ephemeral().unwrap();
    let bob = NativeIdentity::new_ephemeral().unwrap();
    let scope = SessionScope {
        room: [3; 16], call: [4; 16], generation: 1, epoch: 1,
        initiator: alice.binding().peer, responder: bob.binding().peer,
    };
    let (offer, _) = initiate(&alice, bob.binding(), scope).unwrap();
    let (mut reply, _) = answer(&bob, alice.binding(), scope, &offer).unwrap();
    reply.offer_hash[0] ^= 0x40;
    let mut peers = PeerPair::new(
        PeerConfig::new(scope.initiator, loopback_port(49_991)).unwrap().controlling(true),
        PeerConfig::new(scope.responder, loopback_port(49_992)).unwrap().controlling(false),
    ).unwrap();
    let mut replay = ControlNonceRegistry::default();
    assert_eq!(
        peers.negotiate_authenticated(
            &[TrackKind::ScreenVideo], &alice, &bob, scope,
            &offer, &reply, 1_000, &mut replay,
        ),
        Err(MediaError::Unauthenticated)
    );
    assert_eq!(replay.len(), 0, "reject before SDP state or nonce admission");
    assert!(!peers.a().is_connected() && !peers.b().is_connected());
}

#[test]
fn encrypted_synthetic_video_survives_real_str0m_loopback_and_decodes() {
    str0m::crypto::from_feature_flags().install_process_default();
    let sender = NativeIdentity::new_ephemeral().expect("sender identity");
    let viewer = NativeIdentity::new_ephemeral().expect("viewer identity");
    let scope = SessionScope {
        room: [0x11; 16],
        call: [0x22; 16],
        generation: 3,
        epoch: 5,
        initiator: sender.binding().peer,
        responder: viewer.binding().peer,
    };

    // Real authenticated peer-to-peer X25519 handshake; signalling exchange
    // is simulated and the peer identities are pinned out of band.
    let (offer, pending) = initiate(&sender, viewer.binding(), scope).expect("signed offer");
    let (reply, mut receive_crypto) =
        answer(&viewer, sender.binding(), scope, &offer).expect("signed answer");
    let mut transmit_crypto = pending.finish(&reply).expect("keys match");

    let a = PeerConfig::new(scope.initiator, loopback_port(45_011))
        .expect("sender config")
        .controlling(true);
    let b = PeerConfig::new(scope.responder, loopback_port(45_012))
        .expect("viewer config")
        .controlling(false);
    let mut peers = PeerPair::new(a, b).expect("two loopback peers");
    let mut control_replay = ControlNonceRegistry::default();
    peers.negotiate_authenticated(
        &[TrackKind::ScreenVideo], &sender, &viewer, scope,
        &offer, &reply, 1_000, &mut control_replay,
    ).expect("authenticated SDP/DTLS fingerprint");
    assert_eq!(control_replay.len(), 2);
    assert!(peers.run_until_connected(20_000).expect("ICE/DTLS/SRTP handshake"));

    let key = MediaKey {
        room: scope.room,
        call: scope.call,
        generation: scope.generation,
        epoch: scope.epoch,
        sender: scope.initiator,
        track: TrackKind::ScreenVideo,
    };
    let format = VideoFormat { width: 320, height: 240 };
    let mut source = SyntheticVideo::new(key, format, 30).expect("I420 source");
    let mut encoder = VideoCodec::new(4_000_000, 30).expect("OpenH264 encoder");
    let mut decoder = VideoCodec::new(4_000_000, 30).expect("OpenH264 decoder");
    decoder.expect_format(format).expect("authorized geometry");

    let mut receiver =
        Receiver::new(Scope::new(scope.room, scope.call, scope.generation).unwrap(), ReceiveConfig::default())
            .expect("bounded frame receiver");
    receiver.admit_participant(scope.initiator).unwrap();
    receiver.set_epoch(scope.initiator, TrackKind::ScreenVideo, scope.epoch).unwrap();

    let mut received = 0u64;
    let mut authenticated = 0u64;
    let mut decoded = 0u64;
    for _ in 0..60 {
        let raw = source.next_frame().expect("synthetic frame");
        let encoded = encoder.encode(&raw).expect("real H264 bitstream");
        // RTP only sees a synthetic NALU that must NEVER be decoded without
        // stripping the tunnel and verifying its AES-GCM authentication.
        let tunneled = transmit_crypto.seal_for_rtp(&encoded).expect("AEAD seal");
        peers.a_mut().write_video(&tunneled).expect("H264 packetizer");
        peers.run_for(Duration::from_millis(50), 5_000).expect("real RTP/SRTP flow");
        for inbound in peers.b_mut().take_inbound(16) {
            assert_eq!(inbound.codec, InboundCodec::H264);
            assert_eq!(inbound.track, Some(TrackKind::ScreenVideo));
            received += 1;
            let verified = receive_crypto.open_from_rtp(&inbound.data).expect("AEAD + scope + replay");
            authenticated += 1;
            let now_us = 1_000_000 + verified.frame().stamp.pts_us;
            receiver.submit(&verified, now_us).expect("only verified media admitted");
            let scheduled = receiver.take_due_authenticated(now_us)
                .expect("bounded playout").expect("frame due at its PTS");
            let picture = decoder.decode_authenticated(&scheduled).expect("real H264 decode");
            if let Some(picture) = picture {
                let marker = read_rgba_marker(&picture).expect("synthetic marker survived codec");
                assert_eq!(marker, (picture.stamp.sequence, picture.stamp.pts_us));
                receiver.accept_decoded(&picture, now_us).expect("decoded-slot receipt");
                decoded += 1;
            }
        }
    }
    peers.run_for(Duration::from_millis(250), 5_000).expect("drain RTP");
    for inbound in peers.b_mut().take_inbound(64) {
        received += 1;
        let verified = receive_crypto.open_from_rtp(&inbound.data).expect("verified late frame");
        authenticated += 1;
        let now_us = 1_000_000 + verified.frame().stamp.pts_us;
        receiver.submit(&verified, now_us).expect("late admission");
        let scheduled = receiver.take_due_authenticated(now_us)
            .expect("late bounded playout").expect("late frame due");
        if let Some(picture) = decoder.decode_authenticated(&scheduled).expect("late H264 decode") {
            receiver.accept_decoded(&picture, now_us).expect("late decoded receipt");
            decoded += 1;
        }
    }

    assert_eq!(received, 60, "str0m emitted one AU per written frame");
    assert_eq!(authenticated, 60, "all AUs had valid per-peer E2EE tags");
    assert_eq!(decoded, 60, "all real encoded pictures decoded");
    assert_eq!(receiver.pending_len(), 0, "receiver queue must drain, not saturate at eight frames");
    assert_eq!(receiver.pending_bytes(), 0, "no retained encoded bytes after playout");
    assert!(receiver.slot_meta().is_some(), "decoded frame ready for rendering");

    peers.stop();
    transmit_crypto.stop();
    receive_crypto.stop();
    encoder.stop().expect("encoder teardown");
    decoder.stop().expect("decoder teardown");
    source.stop();
    assert!(!transmit_crypto.active() && !receive_crypto.active());
}

#[test]
fn ten_native_call_cycles_revoke_old_epochs_and_leave_queues_empty() {
    str0m::crypto::from_feature_flags().install_process_default();

    for cycle in 0..10u8 {
        let sender = NativeIdentity::new_ephemeral().expect("fresh sender identity");
        let viewer = NativeIdentity::new_ephemeral().expect("fresh viewer identity");
        let scope = SessionScope {
            room: [0x41; 16],
            call: [cycle + 1; 16],
            generation: u64::from(cycle) + 1,
            epoch: 1,
            initiator: sender.binding().peer,
            responder: viewer.binding().peer,
        };
        let (offer, pending) = initiate(&sender, viewer.binding(), scope).unwrap();
        let (reply, mut rx_crypto) = answer(&viewer, sender.binding(), scope, &offer).unwrap();
        let mut tx_crypto = pending.finish(&reply).unwrap();
        let mut pair = PeerPair::new(
            PeerConfig::new(scope.initiator, loopback_port(47_001)).unwrap().controlling(true),
            PeerConfig::new(scope.responder, loopback_port(47_002)).unwrap().controlling(false),
        ).expect("fresh RTC pair");
        pair.negotiate(&[TrackKind::ScreenVideo], Direction::SendRecv).unwrap();
        assert!(pair.run_until_connected(20_000).unwrap(), "cycle {cycle}: RTC connected");

        let key = MediaKey {
            room: scope.room,
            call: scope.call,
            generation: scope.generation,
            epoch: scope.epoch,
            sender: scope.initiator,
            track: TrackKind::ScreenVideo,
        };
        let mut source = SyntheticVideo::new(
            key, VideoFormat { width: 320, height: 240 }, 30
        ).unwrap();
        let mut encoder = VideoCodec::new(3_000_000, 30).unwrap();
        let mut receiver = Receiver::new(
            Scope::new(scope.room, scope.call, scope.generation).unwrap(),
            ReceiveConfig::default(),
        ).unwrap();
        receiver.admit_participant(scope.initiator).unwrap();
        receiver.set_epoch(scope.initiator, TrackKind::ScreenVideo, scope.epoch).unwrap();
        let mut first_admitted = None;
        let mut delivered = 0u32;

        for _ in 0..30 {
            let raw = source.next_frame().unwrap();
            let encoded = encoder.encode(&raw).unwrap();
            let carrier = tx_crypto.seal_for_rtp(&encoded).unwrap();
            pair.a_mut().write_video(&carrier).unwrap();
            pair.run_for(Duration::from_millis(50), 5000).unwrap();
            for inbound in pair.b_mut().take_inbound(64) {
                let verified = rx_crypto.open_from_rtp(&inbound.data).unwrap();
                receiver.submit(&verified, 1_000_000 + verified.frame().stamp.pts_us).unwrap();
                delivered += 1;
                if first_admitted.is_none() { first_admitted = Some(verified); }
            }
        }
        pair.run_for(Duration::from_millis(250), 5000).unwrap();
        for inbound in pair.b_mut().take_inbound(64) {
            let verified = rx_crypto.open_from_rtp(&inbound.data).unwrap();
            receiver.submit(&verified, 1_000_000 + verified.frame().stamp.pts_us).unwrap();
            delivered += 1;
        }
        assert_eq!(delivered, 30, "cycle {cycle}: every authenticated RTP AU arrived");

        // The host is the authority for the epoch. A removed viewer does not
        // receive the newly generated keys; an old authenticated frame is
        // immediately stale at the new epoch and never enters the decoder.
        receiver.set_epoch(scope.initiator, TrackKind::ScreenVideo, scope.epoch + 1).unwrap();
        assert_eq!(
            receiver.submit(first_admitted.as_ref().unwrap(), 2_000_000).unwrap_err(),
            MediaError::Stale, "cycle {cycle}: retired epoch must be rejected"
        );

        let report = receiver.stop(3_000_000).unwrap();
        assert!(report.participants_cleared > 0);
        assert_eq!(receiver.pending_len(), 0);
        assert_eq!(receiver.pending_bytes(), 0);
        pair.stop();
        assert_eq!(pair.a().inbound_queued(), 0);
        assert_eq!(pair.a().outbound_queued(), 0);
        assert_eq!(pair.b().inbound_queued(), 0);
        assert_eq!(pair.b().outbound_queued(), 0);
        tx_crypto.stop();
        rx_crypto.stop();
        assert!(!tx_crypto.active() && !rx_crypto.active());
        encoder.stop().unwrap();
        source.stop();
    }
}

#[test]
fn loss_then_real_pli_forces_fresh_idr_and_restores_authenticated_decode() {
    str0m::crypto::from_feature_flags().install_process_default();
    let sender = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let scope = SessionScope {
        room: [0x71; 16], call: [0x72; 16], generation: 1, epoch: 1,
        initiator: sender.binding().peer, responder: viewer.binding().peer,
    };
    let (offer, pending) = initiate(&sender, viewer.binding(), scope).unwrap();
    let (reply, mut rx_crypto) = answer(&viewer, sender.binding(), scope, &offer).unwrap();
    let mut tx_crypto = pending.finish(&reply).unwrap();
    let mut pair = PeerPair::new(
        PeerConfig::new(scope.initiator, loopback_port(48_001)).unwrap().controlling(true),
        PeerConfig::new(scope.responder, loopback_port(48_002)).unwrap().controlling(false),
    ).unwrap();
    pair.negotiate(&[TrackKind::ScreenVideo], Direction::SendRecv).unwrap();
    assert!(pair.run_until_connected(20_000).unwrap());
    let key = MediaKey {
        room: scope.room, call: scope.call, generation: scope.generation,
        epoch: scope.epoch, sender: scope.initiator, track: TrackKind::ScreenVideo,
    };
    let format = VideoFormat { width: 320, height: 240 };
    let mut source = SyntheticVideo::new(key, format, 30).unwrap();
    let mut encoder = VideoCodec::new(4_000_000, 30).unwrap();
    let mut decoder = VideoCodec::new(4_000_000, 30).unwrap();
    decoder.expect_format(format).unwrap();

    // Clean initial IDR synchronizes the decoder.
    let first = encoder.encode(&source.next_frame().unwrap()).unwrap();
    assert!(first.keyframe);
    pair.a_mut().write_video(&tx_crypto.seal_for_rtp(&first).unwrap()).unwrap();
    pair.run_for(Duration::from_millis(80), 10_000).unwrap();
    let incoming = pair.b_mut().take_inbound(16);
    assert_eq!(incoming.len(), 1);
    let first_auth = rx_crypto.open_from_rtp(&incoming[0].data).unwrap();
    assert!(decoder.decode_authenticated(&first_auth).unwrap().is_some());

    // Entirely lose the next P-frame's SRTP fragments. This is a network
    // model, not a fake decoder exception.
    pair.set_link_impairment(
        LinkDirection::AToB,
        Impairment { loss_per_mille: 1000, ..Impairment::seeded(0x5A5A) },
    ).unwrap();
    let lost = encoder.encode(&source.next_frame().unwrap()).unwrap();
    assert!(!lost.keyframe);
    pair.a_mut().write_video(&tx_crypto.seal_for_rtp(&lost).unwrap()).unwrap();
    pair.run_for(Duration::from_millis(80), 10_000).unwrap();
    assert!(pair.a_to_b_stats().dropped_loss > 0, "loss model dropped RTP");
    assert!(pair.b_mut().take_inbound(16).is_empty(), "no fabricated AU after FU-A loss");

    // The receiver requests recovery over actual RTCP (str0m PLI), and the
    // sender observes that request as a DriverEvent.
    pair.set_link_impairment(LinkDirection::AToB, Impairment::CLEAN).unwrap();
    pair.b_mut().request_keyframe(TrackKind::ScreenVideo).expect("real PLI request");
    pair.run_for(Duration::from_millis(250), 10_000).unwrap();
    let got_pli = pair.a_mut().take_events(128).into_iter()
        .any(|event| matches!(event, DriverEvent::KeyframeRequest { .. }));
    assert!(got_pli, "sender must receive actual str0m PLI event");

    decoder.mark_transport_discontinuity().unwrap();
    encoder.request_keyframe().unwrap();
    let recovery = encoder.encode(&source.next_frame().unwrap()).unwrap();
    assert!(recovery.keyframe, "real OpenH264 IDR required after PLI");
    pair.a_mut().write_video(&tx_crypto.seal_for_rtp(&recovery).unwrap()).unwrap();
    pair.run_for(Duration::from_millis(200), 10_000).unwrap();
    let mut recovered = false;
    for media in pair.b_mut().take_inbound(32) {
        let verified = rx_crypto.open_from_rtp(&media.data).unwrap();
        if verified.frame().stamp.sequence == recovery.stamp.sequence {
            let picture = decoder.decode_authenticated(&verified).unwrap().unwrap();
            assert_eq!(
                read_rgba_marker(&picture).unwrap(),
                (recovery.stamp.sequence, recovery.stamp.pts_us),
            );
            recovered = true;
        }
    }
    assert!(recovered, "post-PLI IDR arrived intact, authenticated and decoded");
    pair.stop();
    tx_crypto.stop();
    rx_crypto.stop();
    encoder.stop().unwrap();
    decoder.stop().unwrap();
}
