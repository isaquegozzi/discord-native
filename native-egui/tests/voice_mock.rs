//! Real loopback sockets only. Server wire parsing/encryption intentionally does
//! not call the client's RTP, discovery, cipher, codec, or state machine helpers.
//! No test enumerates audio devices, opens a microphone, or plays hardware audio.

use std::{net::SocketAddr, time::Duration};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use discord_native_egui::voice::{
    CHANNELS, FRAME_SAMPLES, LIVE_VOICE_SUPPORTED, PCM_FRAME_LEN, VOICE_MODE, VoiceError,
    VoiceTransport, run_loopback_voice_probe,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::oneshot,
    time::timeout,
};
use tokio_tungstenite::{accept_async, tungstenite::Message};

const TEST_KEY: [u8; 32] = [0x35; 32];
const TEST_SSRC: u32 = 0x1234_5678;
const BOUND: Duration = Duration::from_secs(5);
const CLIENT_BOUND: Duration = Duration::from_secs(2);

fn signal() -> Vec<i16> {
    (0..960)
        .flat_map(|index| {
            let phase = index as f64 * 440.0 * std::f64::consts::TAU / 48_000.0;
            let sample = (phase.sin() * 12_000.0) as i16;
            [sample, sample]
        })
        .collect()
}

fn independently_encode(pcm: &[i16]) -> Vec<u8> {
    let mut encoder =
        opus::Encoder::new(48_000, opus::Channels::Stereo, opus::Application::Voip).unwrap();
    let mut output = [0; 1275];
    let length = encoder.encode(pcm, &mut output).unwrap();
    output[..length].to_vec()
}

fn independently_decrypt(
    wire: &[u8],
    expected_sequence: u16,
    expected_timestamp: u32,
    expected_nonce: u32,
) -> Vec<u8> {
    assert!((33..=1307).contains(&wire.len()));
    assert_eq!(
        &wire[..2],
        &[0x80, 0x78],
        "RTP version/flags and payload type"
    );
    assert_eq!(&wire[2..4], &expected_sequence.to_be_bytes());
    assert_eq!(&wire[4..8], &expected_timestamp.to_be_bytes());
    assert_eq!(&wire[8..12], &TEST_SSRC.to_be_bytes());
    assert_eq!(&wire[wire.len() - 4..], &expected_nonce.to_be_bytes());
    let mut nonce = [0; 24];
    nonce[..4].copy_from_slice(&wire[wire.len() - 4..]);
    XChaCha20Poly1305::new((&TEST_KEY).into())
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &wire[12..wire.len() - 4],
                aad: &wire[..12],
            },
        )
        .expect("independent mock must authenticate the actual datagram")
}

fn independently_encrypt(encoded: &[u8], counter: u32) -> Vec<u8> {
    // This literal also tests the client's byte-order parsing, not just symmetry.
    let mut wire = vec![
        0x80, 0x78, 0x01, 0x02, 0x01, 0x02, 0x03, 0x04, 0x12, 0x34, 0x56, 0x78,
    ];
    let mut nonce = [0; 24];
    nonce[..4].copy_from_slice(&counter.to_be_bytes());
    let encrypted = XChaCha20Poly1305::new((&TEST_KEY).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: encoded,
                aad: &wire,
            },
        )
        .unwrap();
    wire.extend_from_slice(&encrypted);
    wire.extend_from_slice(&counter.to_be_bytes());
    wire
}

async fn mock_discovery(socket: &UdpSocket) -> SocketAddr {
    let mut request = [0; 100];
    let (length, client) = socket.recv_from(&mut request).await.unwrap();
    assert!(client.ip().is_loopback());
    assert_eq!(length, 74);
    assert_eq!(&request[..8], &[0, 1, 0, 70, 0x12, 0x34, 0x56, 0x78]);
    assert!(request[8..74].iter().all(|byte| *byte == 0));
    let mut response = [0; 74];
    response[..8].copy_from_slice(&[0, 2, 0, 70, 0x12, 0x34, 0x56, 0x78]);
    response[8..17].copy_from_slice(b"127.0.0.1");
    response[72..74].copy_from_slice(&client.port().to_be_bytes());
    socket.send_to(&response, client).await.unwrap();
    client
}

#[tokio::test]
async fn udp_wire_known_plaintext_reply_real_opus_and_nonce_progression() {
    timeout(BOUND, async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let client = mock_discovery(&server).await;
            let reply_audio = independently_encode(&signal());
            let mut wire = [0; 1500];
            for index in 0..2u16 {
                let (length, source) = server.recv_from(&mut wire).await.unwrap();
                assert_eq!(source, client);
                // Known Opus silence plaintext is independent of the client codec.
                let plaintext = independently_decrypt(
                    &wire[..length],
                    index,
                    u32::from(index) * 960,
                    u32::from(index),
                );
                assert_eq!(plaintext, [0xf8, 0xff, 0xfe]);
                let response = independently_encrypt(&reply_audio, 100 + u32::from(index));
                server.send_to(&response, client).await.unwrap();
            }
            // Verify all five shutdown silence frames and their continuing nonces.
            for index in 2..7u16 {
                let (length, source) = server.recv_from(&mut wire).await.unwrap();
                assert_eq!(source, client);
                assert_eq!(
                    independently_decrypt(
                        &wire[..length],
                        index,
                        u32::from(index) * 960,
                        u32::from(index)
                    ),
                    [0xf8, 0xff, 0xfe]
                );
            }
        });
        let mut transport =
            VoiceTransport::connect_loopback(remote, TEST_SSRC, TEST_KEY, CLIENT_BOUND)
                .await
                .unwrap();
        assert_eq!(transport.discovered_addr(), transport.local_addr().unwrap());
        for _ in 0..2 {
            assert_eq!(transport.send_opus(&[0xf8, 0xff, 0xfe]).await.unwrap(), 35);
            let received = transport.receive_pcm().await.unwrap();
            assert_eq!(received.header.sequence, 0x0102);
            assert_eq!(received.header.timestamp, 0x01020304);
            assert_eq!(received.header.ssrc, TEST_SSRC);
            assert_eq!(received.pcm.len(), 1920);
            assert!(
                received
                    .pcm
                    .iter()
                    .any(|sample| sample.unsigned_abs() > 100)
            );
        }
        transport.close().await.unwrap();
        assert!(matches!(
            transport.send_opus(&[0xf8, 0xff, 0xfe]).await,
            Err(VoiceError::Closed)
        ));
        server_task.await.unwrap();
    })
    .await
    .expect("bounded real UDP mock must complete");
}

#[tokio::test]
async fn real_ws_negotiation_udp_discovery_aead_opus_worker() {
    timeout(BOUND, async {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}/?v=8", tcp.local_addr().unwrap());
        let (discovered_tx, discovered_rx) = oneshot::channel();
        let pcm = signal();
        let expected_opus = independently_encode(&pcm);
        let udp_task = tokio::spawn(async move {
            let client = mock_discovery(&udp).await;
            discovered_tx.send(client).unwrap();
            let mut wire = [0; 1500];
            let (length, source) = udp.recv_from(&mut wire).await.unwrap();
            assert_eq!(source, client);
            let plaintext = independently_decrypt(&wire[..length], 0, 0, 0);
            assert_eq!(plaintext, expected_opus, "mock verifies known encoded PCM plaintext");
            let mut decoder = opus::Decoder::new(48_000, opus::Channels::Stereo).unwrap();
            let mut samples = [0; 1920];
            assert_eq!(decoder.decode(&plaintext, &mut samples, false).unwrap(), 960);
            assert!(samples.iter().any(|sample| sample.unsigned_abs() > 100));
            let response = independently_encrypt(&plaintext, 0x01020304);
            udp.send_to(&response, client).await.unwrap();
            for index in 1..6u16 {
                let (length, _) = udp.recv_from(&mut wire).await.unwrap();
                assert_eq!(independently_decrypt(&wire[..length], index, u32::from(index) * 960, u32::from(index)), [0xf8, 0xff, 0xfe]);
            }
        });
        let ws_task = tokio::spawn(async move {
            let (socket, peer) = tcp.accept().await.unwrap();
            assert!(peer.ip().is_loopback());
            let mut ws = accept_async(socket).await.unwrap();
            let message = ws.next().await.unwrap().unwrap();
            let identify: Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
            assert_eq!(identify["op"], 0);
            assert_eq!(identify["d"]["server_id"], "mock-server");
            assert_eq!(identify["d"]["user_id"], "mock-user");
            assert_eq!(identify["d"]["session_id"], "mock-session");
            assert_eq!(identify["d"]["token"], "local-research-not-a-credential");
            assert_eq!(identify["d"]["max_dave_protocol_version"], 0);
            ws.send(Message::Text(json!({"op":8,"d":{"heartbeat_interval":50}}).to_string().into())).await.unwrap();
            ws.send(Message::Text(json!({"op":2,"seq":12,"d":{
                "ssrc":TEST_SSRC,"ip":"127.0.0.1","port":udp_addr.port(),"modes":[VOICE_MODE],
                "heartbeat_interval":1 // deliberately wrong: only Hello governs heartbeat.
            }}).to_string().into())).await.unwrap();
            let discovered = discovered_rx.await.unwrap();
            let mut selected = false;
            let mut heartbeat_seen = false;
            let mut speaking_seen = false;
            let mut stopped = false;
            while let Some(message) = ws.next().await {
                match message.unwrap() {
                    Message::Text(text) => {
                        let envelope: Value = serde_json::from_str(text.as_str()).unwrap();
                        match envelope["op"].as_u64().unwrap() {
                            1 => {
                                assert!(!selected);
                                assert_eq!(envelope["d"]["protocol"], "udp");
                                assert_eq!(envelope["d"]["data"]["address"], "127.0.0.1");
                                assert_eq!(envelope["d"]["data"]["port"], discovered.port());
                                assert_eq!(envelope["d"]["data"]["mode"], VOICE_MODE);
                                selected = true;
                            }
                            3 => {
                                let nonce = envelope["d"]["t"].as_u64().unwrap();
                                // Hello can trigger a heartbeat before Ready is read.
                                let ack = envelope["d"]["seq_ack"].as_i64().unwrap();
                                assert!(ack == -1 || ack == 12);
                                ws.send(Message::Text(json!({"op":6,"d":{"t":nonce}}).to_string().into())).await.unwrap();
                                heartbeat_seen = true;
                            }
                            5 => {
                                assert!(selected && heartbeat_seen);
                                assert_eq!(envelope["d"]["ssrc"], TEST_SSRC);
                                assert_eq!(envelope["d"]["delay"], 0);
                                match envelope["d"]["speaking"].as_u64().unwrap() {
                                    1 => { assert!(!speaking_seen); speaking_seen = true; }
                                    0 => { assert!(speaking_seen); stopped = true; }
                                    _ => panic!("invalid speaking mask"),
                                }
                            }
                            _ => panic!("unexpected client voice opcode"),
                        }
                        // Require a real heartbeat ACK exchange before key negotiation.
                        if selected && heartbeat_seen && !speaking_seen {
                            let description = json!({"op":4,"seq":13,"d":{
                                "mode":VOICE_MODE,"secret_key":TEST_KEY.to_vec(),"dave_protocol_version":0
                            }});
                            ws.send(Message::Text(description.to_string().into())).await.unwrap();
                            // Exactly one description, even if a later heartbeat arrives.
                            speaking_seen = false;
                            break;
                        }
                    }
                    other => panic!("unexpected handshake message: {}", other.is_text()),
                }
            }
            while let Some(message) = ws.next().await {
                match message.unwrap() {
                    Message::Text(text) => {
                        let envelope: Value = serde_json::from_str(text.as_str()).unwrap();
                        match envelope["op"].as_u64().unwrap() {
                            5 => {
                                assert_eq!(envelope["d"]["ssrc"], TEST_SSRC);
                                assert_eq!(envelope["d"]["delay"], 0);
                                if envelope["d"]["speaking"] == 1 {
                                    assert!(!speaking_seen); speaking_seen = true;
                                } else {
                                    assert!(speaking_seen); assert_eq!(envelope["d"]["speaking"], 0); stopped = true;
                                }
                            }
                            3 => {
                                assert_eq!(envelope["d"]["seq_ack"], 13);
                                ws.send(Message::Text(json!({"op":6,"d":{"t":envelope["d"]["t"]}}).to_string().into())).await.unwrap();
                            }
                            _ => panic!("unexpected established voice opcode"),
                        }
                    }
                    Message::Close(_) => { let _ = ws.flush().await; break; }
                    Message::Pong(_) => {},
                    _ => panic!("unsupported WS message"),
                }
            }
            assert!(selected && heartbeat_seen && speaking_seen && stopped);
        });
        let report = run_loopback_voice_probe(&endpoint, &pcm, CLIENT_BOUND).await.unwrap();
        assert_eq!(report.workload, "local-mock-voice");
        assert_eq!(report.decoded_samples, PCM_FRAME_LEN);
        assert!(report.sent_packet_bytes > 32 && report.sent_packet_bytes <= 1307);
        assert!(report.decoded_peak > 100);
        assert!(!report.live_voice_supported);
        udp_task.await.unwrap();
        ws_task.await.unwrap();
    }).await.expect("bounded real WS/UDP/AEAD/Opus mock must complete");
}

#[tokio::test]
async fn transport_rejects_nonlocal_endpoints_and_times_out_without_reply() {
    for remote in [
        "192.0.2.1:5000",
        "0.0.0.0:5000",
        "127.0.0.1:0",
        "[::ffff:127.0.0.1]:5000",
    ] {
        assert!(matches!(
            VoiceTransport::connect_loopback(
                remote.parse().unwrap(),
                TEST_SSRC,
                TEST_KEY,
                CLIENT_BOUND
            )
            .await,
            Err(VoiceError::NonLocalEndpoint)
        ));
    }
    for endpoint in [
        "ws://192.0.2.1:5000",
        "ws://localhost:5000",
        "wss://127.0.0.1:5000",
        "ws://user:password@127.0.0.1:5000",
        "ws://127.0.0.1:5000/?v=7",
        "ws://127.0.0.1:5000/?token=secret",
    ] {
        assert!(
            VoiceTransport::negotiate_loopback(endpoint, CLIENT_BOUND)
                .await
                .is_err()
        );
    }
    // Bind a real, silent endpoint so the timeout cannot be confused with a mock error.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(matches!(
        VoiceTransport::connect_loopback(
            silent.local_addr().unwrap(),
            TEST_SSRC,
            TEST_KEY,
            Duration::from_millis(30)
        )
        .await,
        Err(VoiceError::Timeout)
    ));
    assert!(!LIVE_VOICE_SUPPORTED);
    assert_eq!(FRAME_SAMPLES * CHANNELS, PCM_FRAME_LEN);
}

#[tokio::test]
async fn actual_udp_tamper_replay_and_oversize_are_rejected() {
    timeout(BOUND, async {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = udp.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let client = mock_discovery(&udp).await;
            let encoded = independently_encode(&signal());
            let valid = independently_encrypt(&encoded, 10);
            let mut tampered = valid.clone();
            tampered[12] ^= 1;
            // Same nonce, bad auth first: a failed packet must not poison replay state.
            udp.send_to(&tampered, client).await.unwrap();
            udp.send_to(&valid, client).await.unwrap();
            udp.send_to(&valid, client).await.unwrap();
            udp.send_to(
                &vec![0; discord_native_egui::voice::MAX_VOICE_PACKET + 1],
                client,
            )
            .await
            .unwrap();
            let mut flags = independently_encrypt(&encoded, 11);
            flags[0] = 0x40;
            udp.send_to(&flags, client).await.unwrap();
        });
        let mut transport =
            VoiceTransport::connect_loopback(remote, TEST_SSRC, TEST_KEY, CLIENT_BOUND)
                .await
                .unwrap();
        assert!(matches!(
            transport.receive_pcm().await,
            Err(VoiceError::Authentication)
        ));
        let decoded = transport.receive_pcm().await.unwrap();
        assert!(decoded.pcm.iter().any(|sample| sample.unsigned_abs() > 100));
        assert!(matches!(
            transport.receive_pcm().await,
            Err(VoiceError::Replay)
        ));
        assert!(matches!(
            transport.receive_pcm().await,
            Err(VoiceError::PacketLength)
        ));
        assert!(matches!(
            transport.receive_pcm().await,
            Err(VoiceError::UnsupportedHeader)
        ));
        transport.close().await.unwrap();
        server_task.await.unwrap();
    })
    .await
    .expect("bounded UDP rejection mock must complete");
}
