//! Audio endpoint verified end-to-end over kernel UDP sockets. Synthetic input
//! only: never opens a microphone, speaker or Discord device.

use std::thread;
use std::time::{Duration, Instant};

use discord_native_media::{
    audio_codec::AudioCodec,
    contract::{MediaKey, MediaError, TrackKind},
    crypto::{answer, initiate, NativeIdentity, SessionScope},
    receiver::{ReceiveConfig, Receiver, Scope},
    signalling::{ControlNonceRegistry, SdpRole, SignedSdp},
    socket_host::SocketPeer,
    synthetic::SyntheticAudio,
    transport::{install_process_crypto_provider, InboundCodec},
};
use str0m::{
    change::{SdpAnswer, SdpOffer},
    media::Direction,
};

#[test]
fn two_real_udp_peers_exchange_authenticated_opus_audio() {
    install_process_crypto_provider();
    let alice = NativeIdentity::new_ephemeral().unwrap();
    let bob = NativeIdentity::new_ephemeral().unwrap();
    let scope = SessionScope {
        room: [0x91; 16], call: [0x92; 16], generation: 1, epoch: 1,
        initiator: alice.binding().peer, responder: bob.binding().peer,
    };
    let (key_offer, pending) = initiate(&alice, bob.binding(), scope).unwrap();
    let (reply, mut rx) = answer(&bob, alice.binding(), scope, &key_offer).unwrap();
    let mut tx = pending.finish(&reply).unwrap();
    let mut a = SocketPeer::bind_ephemeral(scope.initiator, true).unwrap();
    let mut b = SocketPeer::bind_ephemeral(scope.responder, false).unwrap();
    a.pin_remote(b.local_addr()).unwrap();
    b.pin_remote(a.local_addr()).unwrap();
    let tracks = [TrackKind::Microphone, TrackKind::SystemAudio];
    a.driver_mut().create_offer(&tracks, Direction::SendRecv).unwrap();
    let offer = a.driver_mut().take_offer().unwrap();
    let mut control_replay = ControlNonceRegistry::default();
    let signed_offer = SignedSdp::sign(
        &alice, scope, SdpRole::Offer,
        offer.to_sdp_string().as_bytes(), key_offer.binding_digest(), 1000, 2000,
    ).unwrap();
    signed_offer.verify(
        SdpRole::Offer, scope, alice.binding(), key_offer.binding_digest(),
        1001, &mut control_replay,
    ).unwrap();
    let verified_offer = SdpOffer::from_sdp_string(
        std::str::from_utf8(&signed_offer.sdp).unwrap(),
    ).unwrap();
    let (sdp_answer, _) = b.driver_mut().accept_offer(verified_offer, &tracks).unwrap();
    let signed_answer = SignedSdp::sign(
        &bob, scope, SdpRole::Answer,
        sdp_answer.to_sdp_string().as_bytes(), reply.binding_digest(), 1000, 2000,
    ).unwrap();
    signed_answer.verify(
        SdpRole::Answer, scope, bob.binding(), reply.binding_digest(),
        1001, &mut control_replay,
    ).unwrap();
    assert_eq!(control_replay.len(), 2);
    let verified_answer = SdpAnswer::from_sdp_string(
        std::str::from_utf8(&signed_answer.sdp).unwrap(),
    ).unwrap();
    a.driver_mut().accept_answer(verified_answer).unwrap();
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
    let mut receiver = Receiver::new(
        Scope::new(scope.room, scope.call, scope.generation).unwrap(),
        ReceiveConfig::default(),
    ).unwrap();
    receiver.admit_participant(scope.initiator).unwrap();
    for track in tracks {
        receiver.set_epoch(scope.initiator, track, scope.epoch).unwrap();
        let key = MediaKey {
            room: scope.room, call: scope.call, generation: scope.generation,
            epoch: scope.epoch, sender: scope.initiator, track,
        };
        let mut source = SyntheticAudio::new(key, 2).unwrap();
        let mut encoder = AudioCodec::new(2).unwrap();
        let mut decoder = AudioCodec::new(2).unwrap();
        for sequence in 0..30u64 {
            let pcm = source.next_frame().unwrap();
            let opus = encoder.encode(&pcm).unwrap();
            let encrypted = tx.seal_audio(&opus).unwrap();
            a.driver_mut().write_audio(&encrypted).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut received = false;
            while Instant::now() < deadline {
                let now = Instant::now();
                a.tick(now).unwrap();
                b.tick(now).unwrap();
                for inbound in b.driver_mut().take_inbound(8) {
                    assert_eq!(inbound.codec, InboundCodec::Opus);
                    assert_eq!(inbound.track, Some(track));
                    let verified = rx.open_audio_wire(&inbound.data).unwrap();
                    assert_eq!(verified.packet().stamp.sequence, sequence);
                    let decoded = decoder.decode_authenticated(&verified).unwrap();
                    assert_eq!(decoded.frame().samples.len(), pcm.samples.len());
                    assert_eq!(decoded.frame().stamp, pcm.stamp);
                    receiver.submit_authenticated_audio(
                        &decoded, 1_000_000 + decoded.frame().stamp.pts_us,
                    ).unwrap();
                    assert_eq!(
                        rx.open_audio_wire(&inbound.data).unwrap_err(),
                        MediaError::Replay,
                    );
                    received = true;
                }
                if received { break; }
                thread::sleep(Duration::from_millis(1));
            }
            assert!(received, "audio {track:?} packet {sequence} not decoded");
        }
        source.stop();
        encoder.stop();
        decoder.stop();
    }
    receiver.stop(3_000_000).unwrap();
    a.stop();
    b.stop();
    tx.stop();
    rx.stop();
    assert_eq!(a.queued_send_bytes(), 0);
    assert_eq!(b.queued_send_bytes(), 0);
}
