//! Full Native-to-Native frame pipeline over REAL OS UDP loopback sockets.
//! No in-memory PeerPair links, Discord credentials, device access or relay.

use std::thread;
use std::time::{Duration, Instant};

use discord_native_media::codec::VideoCodec;
use discord_native_media::contract::{MediaKey, TrackKind, VideoFormat};
use discord_native_media::crypto::{NativeIdentity, SessionScope, answer, initiate};
use discord_native_media::signalling::{ControlNonceRegistry, SdpRole, SignedSdp};
use discord_native_media::socket_host::SocketPeer;
use discord_native_media::synthetic::{SyntheticVideo, read_rgba_marker};
use discord_native_media::transport::{InboundCodec, install_process_crypto_provider};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::media::Direction;

#[test]
fn signed_sdp_e2ee_video_uses_actual_udp_sockets_end_to_end() {
    install_process_crypto_provider();
    let alice = NativeIdentity::new_ephemeral().unwrap();
    let bob = NativeIdentity::new_ephemeral().unwrap();
    let scope = SessionScope {
        room: [41; 16], call: [42; 16], generation: 9, epoch: 11,
        initiator: alice.binding().peer, responder: bob.binding().peer,
    };
    let (key_offer, pending) = initiate(&alice, bob.binding(), scope).unwrap();
    let (key_answer, mut recv_crypto) = answer(&bob, alice.binding(), scope, &key_offer).unwrap();
    let mut send_crypto = pending.finish(&key_answer).unwrap();

    let mut a = SocketPeer::bind_ephemeral(scope.initiator, true).unwrap();
    let mut b = SocketPeer::bind_ephemeral(scope.responder, false).unwrap();
    a.pin_remote(b.local_addr()).unwrap();
    b.pin_remote(a.local_addr()).unwrap();

    // The same Ed25519 identities sign both the X25519 exchange and literal
    // offer/answer SDP including DTLS certificate fingerprints. Every message
    // is verified against an independently pinned public key, never TOFU from
    // the untrusted SDP bytes.
    a.driver_mut().create_offer(&[TrackKind::ScreenVideo], Direction::SendRecv).unwrap();
    let local_offer = a.driver_mut().take_offer().unwrap();
    let mut replay = ControlNonceRegistry::default();
    let signed_offer = SignedSdp::sign(
        &alice, scope, SdpRole::Offer, local_offer.to_sdp_string().as_bytes(),
        key_offer.binding_digest(), 1_000, 2_000,
    ).unwrap();
    signed_offer.verify(
        SdpRole::Offer, scope, alice.binding(), key_offer.binding_digest(),
        1_001, &mut replay,
    ).unwrap();
    let parsed_offer = SdpOffer::from_sdp_string(
        std::str::from_utf8(&signed_offer.sdp).unwrap(),
    ).unwrap();
    let (local_answer, _) = b.driver_mut()
        .accept_offer(parsed_offer, &[TrackKind::ScreenVideo]).unwrap();
    let signed_answer = SignedSdp::sign(
        &bob, scope, SdpRole::Answer, local_answer.to_sdp_string().as_bytes(),
        key_answer.binding_digest(), 1_000, 2_000,
    ).unwrap();
    signed_answer.verify(
        SdpRole::Answer, scope, bob.binding(), key_answer.binding_digest(),
        1_001, &mut replay,
    ).unwrap();
    assert_eq!(replay.len(), 2);
    let parsed_answer = SdpAnswer::from_sdp_string(
        std::str::from_utf8(&signed_answer.sdp).unwrap(),
    ).unwrap();
    a.driver_mut().accept_answer(parsed_answer).unwrap();

    let deadline = Instant::now() + Duration::from_secs(4);
    while !(a.driver().is_connected() && b.driver().is_connected())
        && Instant::now() < deadline
    {
        let now = Instant::now();
        a.tick(now).unwrap();
        b.tick(now).unwrap();
        thread::sleep(Duration::from_millis(1));
    }
    assert!(a.driver().is_connected() && b.driver().is_connected());

    let key = MediaKey {
        room: scope.room, call: scope.call, generation: scope.generation,
        sender: scope.initiator, epoch: scope.epoch, track: TrackKind::ScreenVideo,
    };
    let format = VideoFormat { width: 320, height: 240 };
    let mut source = SyntheticVideo::new(key, format, 30).unwrap();
    let mut encoder = VideoCodec::new(4_000_000, 30).unwrap();
    let mut decoder = VideoCodec::new(4_000_000, 30).unwrap();
    decoder.expect_format(format).unwrap();
    let mut verified_count = 0u64;
    for frame_index in 0..30 {
        let synthetic = source.next_frame().unwrap();
        let encoded = encoder.encode(&synthetic).unwrap();
        let carrier = send_crypto.seal_for_rtp(&encoded).unwrap();
        a.driver_mut().write_video(&carrier).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut accepted = false;
        while Instant::now() < deadline {
            let now = Instant::now();
            a.tick(now).unwrap();
            b.tick(now).unwrap();
            for inbound in b.driver_mut().take_inbound(8) {
                assert_eq!(inbound.codec, InboundCodec::H264);
                assert_eq!(inbound.track, Some(TrackKind::ScreenVideo));
                let auth = recv_crypto.open_from_rtp(&inbound.data).unwrap();
                assert_eq!(auth.frame().stamp.sequence, frame_index);
                let decoded = decoder.decode_authenticated(&auth).unwrap().unwrap();
                assert_eq!(
                    read_rgba_marker(&decoded).unwrap(),
                    (decoded.stamp.sequence, decoded.stamp.pts_us),
                );
                verified_count += 1;
                accepted = true;
            }
            if accepted { break; }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(accepted, "UDP frame {frame_index} never reached verified decoder");
    }
    assert_eq!(verified_count, 30);
    assert!(a.stats().datagrams_sent > 30, "real FU-A RTP fragmentation occurred");
    assert!(b.stats().datagrams_received > 30);
    a.stop();
    b.stop();
    source.stop();
    encoder.stop().unwrap();
    decoder.stop().unwrap();
    send_crypto.stop();
    recv_crypto.stop();
    assert_eq!(a.queued_send_bytes(), 0);
    assert_eq!(b.queued_send_bytes(), 0);
    assert!(!send_crypto.active() && !recv_crypto.active());
}
