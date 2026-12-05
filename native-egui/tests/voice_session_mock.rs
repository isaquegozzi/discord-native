//! Voice session control and real loopback WS/UDP fixtures. Never grant a live
//! permit, contact an official service, or enumerate/open an audio device.
//! Native MLS tests require dave_native + dave_fixtures, never a fake backend.
#[path = "stage5_rtp.rs"]
mod rtp_reference;

use discord_native_egui::{
    voice,
    voice_session::{
        ControlEvent, SessionError, SessionPhase, Transport, VoiceContext, VoiceGatewayState,
        official_voice_url, parse_discovery_response,
    },
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_tungstenite::{WebSocketStream, accept_async, tungstenite::Message};
use zeroize::Zeroizing;

fn context(endpoint: String) -> VoiceContext {
    VoiceContext {
        guild_id: "88".into(),
        channel_id: "99".into(),
        user_id: "1001".into(),
        session_id: "synthetic-session".into(),
        token: Zeroizing::new("synthetic-voice-token".into()),
        endpoint,
        recognized_members: vec![1001, 1002],
    }
}
fn state() -> VoiceGatewayState {
    VoiceGatewayState::new(&context("unused".into())).unwrap()
}
fn control(state: &mut VoiceGatewayState, op: u8, d: Value) -> Result<ControlEvent, SessionError> {
    state.receive_text(&json!({"op":op,"d":d}).to_string())
}
fn ready(port: u16) -> Value {
    json!({"ssrc":1001,"ip":"127.0.0.1","port":port,"modes":[voice::VOICE_MODE]})
}
fn discovery(ssrc: u32, addr: SocketAddr) -> Vec<u8> {
    let mut bytes = voice::discovery_request(ssrc).to_vec();
    bytes[..2].copy_from_slice(&2u16.to_be_bytes());
    let ip = addr.ip().to_string();
    bytes[8..8 + ip.len()].copy_from_slice(ip.as_bytes());
    bytes[72..74].copy_from_slice(&addr.port().to_be_bytes());
    bytes
}

#[test]
fn exact_official_hostname_policy_is_pure_and_bounded() {
    for valid in [
        "us-east-123.discord.media",
        "wss://us-east-123.discord.media",
        "https://us-east-123.discord.media",
        "us-east-123.discord.media:443",
        "wss://us-east-123.discord.media:443",
        "https://us-east-123.discord.media:443",
        "gru1-12345.discord.media:80",
        "c-gru1-12345.discord.media:443",
        "voice.discord.gg", "voice.discord.gg:80", "voice.discord.gg:443",
        "VOICE.discord.media",
    ] {
        let url = official_voice_url(valid).unwrap();
        assert_eq!(url.scheme(), "wss");
        assert_eq!(url.port_or_known_default(), Some(443));
        assert_eq!(url.query(), Some("v=8"));
        assert_eq!(url.path(), "/");
    }
    for (endpoint, expected_port) in [
        ("sweetwater-12345.discord.media:2048",2048),
        ("wss://voice.discord.media:8443",8443),
        ("voice.discord.gg:65535",65535),
    ] {
        let url=official_voice_url(endpoint).unwrap();
        assert_eq!(url.port_or_known_default(),Some(expected_port));
        assert_eq!(url.scheme(),"wss");
        assert_eq!(url.query(),Some("v=8"));
    }
    for invalid in [
        "discord.media",
        "evildiscord.media",
        "voice.discord.media.evil.test",
        "wss://user@voice.discord.media",
        "wss://voice.discord.media:0",
        "wss://voice.discord.media:443/",
        "voice.discord.media:443:443",
        "voice.discord.media:65536",
        "voice.discord.media/path",
        "voice.discord.media/",
        "voice.discord.media?v=8",
        "voice.discord.media#x",
        "voice.discord.media.",
        " voice.discord.media",
        "voice..discord.media",
        "-voice.discord.media",
        "voice-.discord.media",
        "127.0.0.1",
        "[::1]",
        "http://voice.discord.media",
        "wss://voice.discord.media%2f",
        "voice.discord.media\\@evil.test",
    ] {
        assert!(
            official_voice_url(invalid).is_err(),
            "invalid endpoint must be rejected"
        );
    }
    assert!(official_voice_url(&format!("{}.discord.media", "a".repeat(64))).is_err());
}

#[test]
fn hello_ready_ordering_and_discovery_never_make_media_ready() {
    for ready_first in [false, true] {
        let mut s = state();
        if ready_first {
            control(&mut s, 2, ready(50000)).unwrap();
        }
        control(&mut s, 8, json!({"heartbeat_interval":41250})).unwrap();
        if !ready_first {
            control(&mut s, 2, ready(50000)).unwrap();
        }
        let select = s
            .select_protocol("127.0.0.1:50001".parse().unwrap())
            .unwrap();
        assert_eq!(select["d"]["data"]["mode"], voice::VOICE_MODE);
        assert_eq!(select["d"]["codecs"][0]["name"],"opus");
        assert_eq!(select["d"]["codecs"][0]["payload_type"],120);
        let rtc=select["d"]["rtc_connection_id"].as_str().unwrap();
        assert_eq!(rtc.len(),36);assert_eq!(&rtc[14..15],"4");
        assert_eq!(s.phase(), SessionPhase::AwaitingDescription);
        assert!(
            s.select_protocol("127.0.0.1:50001".parse().unwrap())
                .is_err()
        );
        let heartbeat = s.heartbeat(123).unwrap();
        assert_eq!(heartbeat["d"]["t"], 123);
        assert_eq!(heartbeat["d"]["seq_ack"], -1);
        control(&mut s, 6, json!({"t":123})).unwrap();
        assert!(matches!(
            control(
                &mut s,
                4,
                json!({"mode":voice::VOICE_MODE,"secret_key":vec![3;32],
            "dave_protocol_version":2})
            ),
            Err(SessionError::DaveRequired)
        ));
        assert_eq!(s.phase(), SessionPhase::Blocked);
    }
}

#[test]
fn metadata_and_server_heartbeat_request_do_not_abort_negotiation() {
    let mut s = state();
    control(&mut s,8,json!({"heartbeat_interval":1000})).unwrap();
    for op in [12,14,15,16,18,20,3] { control(&mut s,op,json!({})).unwrap(); }
    assert_eq!(s.phase(),SessionPhase::Negotiating);
}

#[tokio::test(flavor = "current_thread")]
async fn actual_upgrade_http_failure_exposes_only_numeric_status() {
    use tokio::io::AsyncWriteExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/",listener.local_addr().unwrap());
    let server = async {
        let (mut tcp,_) = listener.accept().await.unwrap();
        use tokio::io::AsyncReadExt;
        let mut buffer = [0u8;4096];
        let n = tcp.read(&mut buffer).await.unwrap();
        assert!(std::str::from_utf8(&buffer[..n]).unwrap().to_lowercase().contains("origin: https://discord.com"));
        tcp.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\nprivate-text").await.unwrap();
    };
    let client = async {
        let e=Transport::connect_loopback_waiting_session(context(endpoint)).await.err().unwrap();
        let diagnostic=e.diagnostic().ui_message();
        assert!(diagnostic.contains("ws_upgrade_status_403"));
        assert!(!diagnostic.contains("private-text"));
    };
    tokio::join!(server,client);
}

#[tokio::test(flavor = "current_thread")]
async fn negotiated_zero_keeps_transport_heartbeats_and_blocks_all_media() {
    let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint=format!("ws://{}/",listener.local_addr().unwrap());
    let server=async {
        let (tcp,_)=listener.accept().await.unwrap();
        let mut ws=accept_async(tcp).await.unwrap();
        identify(&mut ws).await;
        let udp=UdpSocket::bind("127.0.0.1:0").await.unwrap();
        discover(&mut ws,&udp).await;
        send(&mut ws,4,json!({"mode":voice::VOICE_MODE,"secret_key":vec![7;32],"dave_protocol_version":0})).await;
        for _ in 0..3 {
            let Message::Text(text)=ws.next().await.unwrap().unwrap() else { panic!("expected heartbeat"); };
            let p:Value=serde_json::from_str(&text).unwrap();
            assert_eq!(p["op"],3); assert_eq!(p["d"]["seq_ack"],-1);
            send(&mut ws,6,json!({"t":p["d"]["t"]})).await;
        }
        ws.send(Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame{code:4009.into(),reason:"not-for-ui".into()}))).await.unwrap();
        let mut buf=[0;2048];
        assert!(timeout(Duration::from_millis(30),udp.recv_from(&mut buf)).await.is_err());
    };
    let client=async {
        let mut transport=Transport::connect_loopback_waiting_session(context(endpoint)).await.unwrap();
        assert!(transport.control_ready());assert!(!transport.media_ready());
        assert!(!transport.local_activity_allowed(),"version-zero is not a solo media or local monitor permission");
        assert!(matches!(transport.send_pcm(&vec![0;voice::PCM_FRAME_LEN]).await,Err(SessionError::DaveRequired)));
        loop {
            if let Err(e)=transport.poll_control().await {
                let text=e.diagnostic().ui_message();
                assert!(text.contains("ws_closed_code_4009"));assert!(!text.contains("not-for-ui"));break;
            }
        }
    };
    timeout(Duration::from_secs(6),async{tokio::join!(server,client);}).await.unwrap();
}

#[test]
fn sequence_wrap_heartbeat_ack_and_bad_directions_fail_closed() {
    let mut s = state();
    s.receive_text(&json!({"op":8,"seq":65535,"d":{"heartbeat_interval":1000}}).to_string())
        .unwrap();
    s.receive_text(&json!({"op":11,"seq":0,"d":{"user_ids":["1002"]}}).to_string())
        .unwrap();
    assert_eq!(s.seq_ack(), Some(0));
    assert_eq!(s.heartbeat(7).unwrap()["d"]["seq_ack"], 0);
    assert!(matches!(s.heartbeat(8), Err(SessionError::Heartbeat)));
    assert!(matches!(
        control(&mut s, 6, json!({"t":8})),
        Err(SessionError::Heartbeat)
    ));
    assert_eq!(s.phase(), SessionPhase::Blocked);
    let mut s = state();
    let message = json!({"op":11,"seq":4,"d":{"user_ids":["1002"]}}).to_string();
    s.receive_text(&message).unwrap();
    assert!(matches!(
        s.receive_text(&message),
        Err(SessionError::Sequence)
    ));
    for op in [0, 1, 7, 9, 23, 25, 26, 27, 28, 29, 30, 31, 255] {
        assert!(matches!(control(&mut state(),op,json!({})),Err(SessionError::Opcode(n)) if n==op));
    }
}

#[test]
fn members_and_ssrc_are_authenticated_explicit_and_bounded() {
    let mut s = state();
    // UI candidates and a Speaking event are not an MLS admission event.
    assert_eq!(s.recognized_members(), vec![1001]);
    assert!(matches!(
        control(
            &mut s,
            5,
            json!({"user_id":"1002","ssrc":2002,"speaking":1})
        ),
        Err(SessionError::UnknownSender)
    ));
    let mut s = state();
    control(&mut s, 11, json!({"user_ids":["1002"]})).unwrap();
    control(
        &mut s,
        5,
        json!({"user_id":"1002","ssrc":2002,"speaking":1}),
    )
    .unwrap();
    assert_eq!(s.user_for_ssrc(2002), Some(1002));
    control(&mut s, 13, json!({"user_id":"1002"})).unwrap();
    assert_eq!(s.user_for_ssrc(2002), None);
    control(&mut s, 11, json!({"user_ids":["1003"]})).unwrap();
    assert!(matches!(
        control(
            &mut s,
            5,
            json!({"user_id":"1003","ssrc":2002,"speaking":1})
        ),
        Err(SessionError::UnknownSender)
    ));
    let members: Vec<_> = (2000..2064).map(|n| n.to_string()).collect();
    assert!(control(&mut state(), 11, json!({"user_ids":members})).is_err()); // self counts toward 64
    for bad in [
        json!({"user_ids":[0]}),
        json!({"user_ids":["0"]}),
        json!({"user_ids":["-1"]}),
        json!({}),
    ] {
        assert!(control(&mut state(), 11, bad).is_err());
    }
}

#[test]
fn malformed_descriptions_discovery_and_contexts_fail_closed() {
    let mut c = context("unused".into());
    c.token = Zeroizing::new(String::new());
    assert!(VoiceGatewayState::new(&c).is_err());
    for text in [
        "not-json",
        "{}",
        "{\"op\":999}",
        "{\"op\":8,\"d\":{\"heartbeat_interval\":0}}",
    ] {
        let mut s = state();
        assert!(s.receive_text(text).is_err());
        assert_eq!(s.phase(), SessionPhase::Blocked);
    }
    let response = discovery(1001, "203.0.113.1:60000".parse().unwrap());
    assert_eq!(
        parse_discovery_response(&response, 1001).unwrap(),
        "203.0.113.1:60000".parse::<SocketAddr>().unwrap()
    );
    for offset in [0, 2, 4, 8, 72] {
        let mut bad = response.clone();
        bad[offset] ^= 0xff;
        assert!(parse_discovery_response(&bad, 1001).is_err() || offset == 72); // another nonzero port is valid
    }
    let mut bad = response.clone();
    bad[72..].fill(0);
    assert!(parse_discovery_response(&bad, 1001).is_err());
    bad = response.clone();
    bad[71] = 1;
    assert!(parse_discovery_response(&bad, 1001).is_err());
    assert!(parse_discovery_response(&response[..73], 1001).is_err());
    assert!(parse_discovery_response(&response, 1002).is_err());
    assert!(
        control(
            &mut state(),
            4,
            json!({"mode":voice::VOICE_MODE,"secret_key":vec![1;32],"dave_protocol_version":1})
        )
        .is_err()
    );
    assert!(matches!(
        control(
            &mut state(),
            2,
            json!({"ssrc":1,"ip":"127.0.0.1","port":1,"modes":["xsalsa20_poly1305"]})
        ),
        Err(SessionError::Mode)
    ));
}

async fn send(ws: &mut WebSocketStream<TcpStream>, op: u8, d: Value) {
    ws.send(Message::Text(json!({"op":op,"d":d}).to_string().into()))
        .await
        .unwrap();
}
async fn next_client(ws: &mut WebSocketStream<TcpStream>) -> Message {
    loop {
        let packet = timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match &packet {
            Message::Text(text) => {
                let v: Value = serde_json::from_str(text).unwrap();
                if v["op"] == 3 {
                    send(ws, 6, json!({"t":v["d"]["t"]})).await;
                    continue;
                }
            }
            Message::Ping(bytes) => {
                ws.send(Message::Pong(bytes.clone())).await.unwrap();
                continue;
            }
            Message::Pong(_) => continue,
            _ => {}
        }
        return packet;
    }
}
async fn identify(ws: &mut WebSocketStream<TcpStream>) {
    let Message::Text(text) = next_client(ws).await else {
        panic!("identify must be JSON")
    };
    let packet: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(packet["op"], 0);
    assert_eq!(packet["d"]["server_id"], "88");
    assert_eq!(packet["d"]["channel_id"], "99");
    assert_eq!(packet["d"]["user_id"], "1001");
    assert_eq!(
        packet["d"]["max_dave_protocol_version"],
        discord_native_egui::dave::DAVE_MAX_ADVERTISED_VERSION
    );
}
async fn discover(ws: &mut WebSocketStream<TcpStream>, udp: &UdpSocket) -> SocketAddr {
    send(ws, 2, ready(udp.local_addr().unwrap().port())).await;
    send(ws, 8, json!({"heartbeat_interval":1000})).await;
    let mut buffer = [0; 75];
    let (len, peer) = timeout(Duration::from_secs(3), udp.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(len, 74);
    assert_eq!(&buffer[..len], &voice::discovery_request(1001));
    udp.send_to(&discovery(1001, peer), peer).await.unwrap();
    let Message::Text(text) = next_client(ws).await else {
        panic!("expected select protocol")
    };
    let packet: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(packet["op"], 1);
    assert_eq!(packet["d"]["codecs"][0]["name"],"opus");
    assert_eq!(packet["d"]["codecs"][0]["payload_type"],120);
    assert!(packet["d"]["rtc_connection_id"].as_str().is_some_and(|v|v.len()==36));
    assert_eq!(packet["d"]["data"]["mode"], voice::VOICE_MODE);
    peer
}

#[tokio::test(flavor = "current_thread")]
async fn loopback_capability_rejects_external_and_ambiguous_endpoints_before_connect() {
    for endpoint in [
        "wss://voice.discord.media",
        "ws://192.0.2.1:1234",
        "ws://localhost:1234",
        "ws://127.0.0.1:1234/?v=8",
        "ws://user@127.0.0.1:1234",
        "ws://127.0.0.1:1234/path",
        "ws://127.0.0.1:1234/#x",
    ] {
        assert!(matches!(
            Transport::connect_loopback_session(context(endpoint.into())).await,
            Err(SessionError::Endpoint)
        ));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn real_ws_udp_transport_key_and_downgrade_never_authorize_media() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(tcp).await.unwrap();
        identify(&mut ws).await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        discover(&mut ws, &udp).await;
        send(
            &mut ws,
            4,
            json!({"mode":voice::VOICE_MODE,"secret_key":vec![7;32],"dave_protocol_version":0}),
        )
        .await;
        let mut bytes = [0; 2048];
        assert!(
            timeout(Duration::from_millis(80), udp.recv_from(&mut bytes))
                .await
                .is_err()
        );
    };
    let client = async {
        assert!(matches!(
            Transport::connect_loopback_session(context(endpoint)).await,
            Err(SessionError::DaveRequired)
        ));
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[cfg(all(dave_native, dave_fixtures))]
mod native {
    use super::*;
    use discord_native_egui::dave::{DaveOutgoingFrame, DaveSession};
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
    struct Gateway(NonNull<c_void>);
    impl Gateway {
        fn new() -> Self {
            Self(NonNull::new(unsafe { stage4_fixture_new(99) }).unwrap())
        }
        fn call(&self, op: i32, data: &[u8]) -> Vec<u8> {
            let mut output = std::ptr::null_mut();
            let mut length = 0;
            let code = unsafe {
                stage4_fixture_call(
                    self.0.as_ptr(),
                    op,
                    0,
                    data.as_ptr(),
                    data.len(),
                    &mut output,
                    &mut length,
                )
            };
            assert_eq!(code, 0);
            assert!(!output.is_null() && length > 0 && length <= 65_536);
            let bytes = unsafe { std::slice::from_raw_parts(output, length).to_vec() };
            unsafe {
                stage4_free(output.cast());
            }
            bytes
        }
    }
    impl Drop for Gateway {
        fn drop(&mut self) {
            unsafe {
                stage4_fixture_destroy(self.0.as_ptr());
            }
        }
    }
    fn take_binary(dave: &mut DaveSession, expected: u8) -> Vec<u8> {
        let mut frames = dave.drain_outgoing();
        assert_eq!(frames.len(), 1);
        let DaveOutgoingFrame::WsBinary { op, bytes } = frames.remove(0) else {
            panic!("expected native binary output")
        };
        assert_eq!(op, expected);
        bytes
    }
    async fn binary(ws: &mut WebSocketStream<TcpStream>, seq: u16, op: u8, bytes: &[u8]) {
        let mut wire = seq.to_be_bytes().to_vec();
        wire.push(op);
        wire.extend_from_slice(bytes);
        ws.send(Message::Binary(wire.into())).await.unwrap();
    }
    async fn next_binary(ws: &mut WebSocketStream<TcpStream>, op: u8) -> Vec<u8> {
        let Message::Binary(bytes) = next_client(ws).await else {
            panic!("expected native MLS output")
        };
        assert_eq!(bytes[0], op);
        bytes[1..].to_vec()
    }
    fn transition(bytes: &[u8]) -> Vec<u8> {
        let mut out = 7u16.to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    /// A real synthetic MLS external sender and second libdave participant run
    /// on this test's owner thread. The WS exchange, connected discovery UDP,
    /// transport AEAD, Opus and both native DAVE frame directions are real.
    async fn native_exchange(fault: Option<u8>) {
        let recovery = fault == Some(6);
        let solo_wait = fault == Some(7);
        let rtcp = fault == Some(8);
        let late_mapping = fault == Some(9);
        let frame_samples = match fault { Some(10) => 480, Some(11) => 1920, Some(12) => 5760, _ => voice::FRAME_SAMPLES };
        let variable_opus = matches!(fault, Some(10..=12));
        let fault = if recovery || solo_wait || rtcp || late_mapping || variable_opus { None } else { fault };
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            identify(&mut ws).await;
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer = discover(&mut ws, &udp).await;
            let gateway = Gateway::new();
            let external = gateway.call(25, &[]);
            let mut early_package = None;
            if solo_wait {
                send(&mut ws, 4, json!({"mode":voice::VOICE_MODE,"secret_key":vec![9;32],"dave_protocol_version":1})).await;
                binary(&mut ws, 1, 25, &external).await;
                early_package = Some(next_binary(&mut ws, 26).await);
                let deadline = tokio::time::Instant::now() + Duration::from_secs(16);
                let mut heartbeats = 0;
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => break,
                        frame = ws.next() => {
                            let Message::Text(text) = frame.unwrap().unwrap() else { panic!("solo must stay connected with only JSON heartbeats"); };
                            let p: Value = serde_json::from_str(&text).unwrap();
                            assert_eq!(p["op"], 3);
                            assert_eq!(p["d"]["seq_ack"], 1);
                            assert!(p["d"]["t"].as_u64().unwrap() > 1_000_000);
                            send(&mut ws, 6, json!({"t":p["d"]["t"]})).await;
                            heartbeats += 1;
                        }
                    }
                }
                assert!(heartbeats >= 10);
                let mut scratch = [0;2048];
                assert!(timeout(Duration::from_millis(30),udp.recv_from(&mut scratch)).await.is_err());
            }
            send(&mut ws, 11, json!({"user_ids":["1001","1002"]})).await;
            if !late_mapping { send(
                &mut ws,
                5,
                json!({"user_id":"1002","ssrc":2002,"speaking":1}),
            )
            .await; }
            let alice_package = if let Some(package) = early_package { package } else {
                // Pin before description deliberately tests cross-event ordering.
                binary(&mut ws, 1, 25, &external).await;
                send(&mut ws, 4, json!({"mode":voice::VOICE_MODE,"secret_key":vec![9;32],"dave_protocol_version":1})).await;
                next_binary(&mut ws, 26).await
            };
            assert!(!alice_package.is_empty());
            let mut bob = DaveSession::new_loopback(
                udp.local_addr().unwrap(),
                99,
                1002,
                2002,
                &external,
                &[1001, 1002],
            )
            .unwrap();
            bob.process_ws_json(4, &json!({"dave_protocol_version":1}))
                .unwrap();
            bob.process_ws_binary(25, 1, &external).unwrap();
            let bob_package = take_binary(&mut bob, 26);
            binary(&mut ws, 2, 27, &gateway.call(27, &bob_package)).await;
            let commit_welcome = next_binary(&mut ws, 28).await;
            let commit = gateway.call(29, &commit_welcome);
            let welcome = gateway.call(30, &commit_welcome);
            bob.process_ws_binary(30, 2, &transition(&welcome)).unwrap();
            assert!(matches!(
                bob.drain_outgoing().as_slice(),
                [DaveOutgoingFrame::WsJson { op: 23, .. }]
            ));
            binary(&mut ws, 3, 29, &transition(&commit)).await;
            let Message::Text(text) = next_client(&mut ws).await else {
                panic!("expected transition acknowledgment")
            };
            let acknowledgment: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(acknowledgment["op"], 23);
            assert_eq!(acknowledgment["d"]["transition_id"], 7);
            send(&mut ws, 22, json!({"transition_id":7})).await;
            bob.process_ws_json(22, &json!({"transition_id":7}))
                .unwrap();
            assert!(bob.is_ready());
            let Message::Text(text) = next_client(&mut ws).await else {
                panic!("expected speaking")
            };
            let speaking: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(speaking["op"], 5);
            assert_eq!(speaking["d"]["speaking"], 1);
            let mut bytes = [0; 2048];
            let (length, from) = timeout(Duration::from_secs(3), udp.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, peer);
            let packet = voice::VoiceCipher::new_dave([9; 32])
                .decrypt(&bytes[..length])
                .unwrap();
            assert_eq!(packet.header.ssrc, 1001);
            let opus = bob.decrypt_frame(1001, &packet.opus).unwrap();
            let mut codec = voice::OpusCodec::new().unwrap();
            let pcm = codec.decode(&opus).unwrap();
            assert_eq!(pcm.len(), voice::PCM_FRAME_LEN);
            assert!(pcm.iter().any(|v| v.unsigned_abs() > 500));
            if recovery {
                // Corrupt established-group Commit: recovery must reuse this WS
                // and this connected UDP socket, with no second discovery.
                let mut invalid = 8u16.to_be_bytes().to_vec();
                invalid.extend_from_slice(&[0, 1, 2, 3]);
                binary(&mut ws, 4, 29, &invalid).await;
                let Message::Text(text) = next_client(&mut ws).await else {
                    panic!("expected op31")
                };
                let frame: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(frame["op"], 31);
                assert_eq!(frame["d"]["transition_id"], 8);
                next_binary(&mut ws, 26).await;
                let Message::Text(text) = next_client(&mut ws).await else {
                    panic!("expected speaking stop during recovery")
                };
                let frame: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(frame["op"], 5);
                assert_eq!(frame["d"]["speaking"], 0);
                bob.process_ws_json(24, &json!({"epoch":1,"protocol_version":1}))
                    .unwrap();
                let package = take_binary(&mut bob, 26);
                binary(&mut ws, 5, 27, &gateway.call(27, &package)).await;
                let output = next_binary(&mut ws, 28).await;
                let mut welcome = 9u16.to_be_bytes().to_vec();
                welcome.extend_from_slice(&gateway.call(30, &output));
                bob.process_ws_binary(30, 3, &welcome).unwrap();
                bob.drain_outgoing();
                let mut commit = 9u16.to_be_bytes().to_vec();
                commit.extend_from_slice(&gateway.call(29, &output));
                binary(&mut ws, 6, 29, &commit).await;
                let Message::Text(text) = next_client(&mut ws).await else {
                    panic!("expected op23")
                };
                let frame: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(frame["op"], 23);
                assert_eq!(frame["d"]["transition_id"], 9);
                send(&mut ws, 22, json!({"transition_id":9})).await;
                bob.process_ws_json(22, &json!({"transition_id":9}))
                    .unwrap();
            }
            let encoded = if variable_opus {
                let mut encoder = opus::Encoder::new(48_000, opus::Channels::Mono, opus::Application::Voip).unwrap();
                let samples = if frame_samples == 5760 { 960 } else { frame_samples };
                let input: Vec<i16> = (0..samples).map(|n| ((n as f32 * 0.06).sin() * 10000.) as i16).collect();
                let mut packet = vec![0; voice::MAX_OPUS_PACKET];
                let length = encoder.encode(&input, &mut packet).unwrap(); packet.truncate(length);
                if frame_samples == 5760 {
                    let mut out = vec![0; voice::MAX_OPUS_PACKET];
                    let length = opus::Repacketizer::new().unwrap().combine(&[packet.as_slice(); 6], &mut out).unwrap();
                    out.truncate(length); out
                } else { packet }
            } else { codec.encode(&pcm).unwrap() };
            let protected = if fault == Some(5) {
                encoded.clone()
            } else {
                bob.encrypt_frame(&encoded).unwrap()
            };
            let mut tx = voice::VoiceCipher::new_dave([9; 32]);
            let mut reply = tx
                .encrypt(&voice::VoicePacket {
                    header: voice::RtpHeader {
                        sequence: 0,
                        timestamp: 0,
                        ssrc: 2002,
                    },
                    opus: protected.clone(),
                })
                .unwrap();
            if fault.is_none() {
                reply = crate::rtp_reference::reference_packet_with_extension(
                    [9; 32], 2002, &protected, 0,
                );
            }
            match fault {
                Some(1) => reply[12] ^= 0x80, // AEAD corruption
                Some(2) => reply[0] = 0x40,   // invalid RTP version
                _ => {}
            }
            if rtcp || late_mapping {
                if rtcp {
                    // RTCP RR/SR headers on the same connected UDP socket.
                    // Encrypted bodies are opaque: no control payload is trusted.
                    for kind in [201, 200] {
                        let mut report = vec![0x80, kind, 0, 1, 0, 0, 7, 210];
                        report.extend_from_slice(&[0; 20]);
                        udp.send_to(&report, peer).await.unwrap();
                    }
                } else {
                    let mut foreign = reply.clone();
                    foreign[8..12].copy_from_slice(&9999u32.to_be_bytes());
                    udp.send_to(&foreign, peer).await.unwrap();
                    // Genuine MLS/AEAD/Opus, but WS Speaking has not mapped it.
                    udp.send_to(&reply, peer).await.unwrap();
                }
                dropped_rx.await.unwrap();
                if late_mapping {
                    send(&mut ws, 5, json!({"user_id":"1002","ssrc":2002,"speaking":1})).await;
                }
                // A discarded packet must not disable heartbeats or the WS.
                send(&mut ws, 3, json!({})).await;
                let Message::Text(heartbeat) = timeout(Duration::from_secs(3), ws.next()).await.unwrap().unwrap().unwrap() else { panic!("expected heartbeat"); };
                let heartbeat: Value = serde_json::from_str(&heartbeat).unwrap();
                assert_eq!(heartbeat["op"], 3);
                send(&mut ws, 6, json!({"t":heartbeat["d"]["t"]})).await;
            }
            udp.send_to(&reply, peer).await.unwrap();
            if fault == Some(4) {
                udp.send_to(&reply, peer).await.unwrap();
                let fresh = bob.encrypt_frame(&encoded).unwrap();
                let fresh = tx.encrypt(&voice::VoicePacket {
                    header: voice::RtpHeader { sequence: 1, timestamp: 960, ssrc: 2002 }, opus: fresh,
                }).unwrap();
                udp.send_to(&fresh, peer).await.unwrap();
            }
            if fault.is_some() {
                // Client drops a failed session; it cannot send more media.
                let mut bytes = [0; 2048];
                assert!(
                    timeout(Duration::from_millis(80), udp.recv_from(&mut bytes))
                        .await
                        .is_err()
                );
                return;
            }
            if !recovery {
                let Message::Text(text) = next_client(&mut ws).await else {
                    panic!("expected speaking stop")
                };
                assert_eq!(
                    serde_json::from_str::<Value>(&text).unwrap()["d"]["speaking"],
                    0
                );
            }
            assert!(matches!(next_client(&mut ws).await, Message::Close(_)));
        };
        let client = async {
            let mut transport = if solo_wait {
                let mut transport = Transport::connect_loopback_waiting_session(context(endpoint)).await.unwrap();
                assert!(transport.control_ready());
                assert!(!transport.media_ready());
                assert!(transport.local_activity_allowed(),"solo transport may indicate its real local capture");
                assert!(matches!(transport.send_pcm(&[1000;voice::PCM_FRAME_LEN]).await,Err(SessionError::DaveRequired)),"a local indicator must never authorize unencrypted audio");
                while !transport.media_ready() { transport.poll_control().await.unwrap(); }
                assert!(!transport.local_activity_allowed(),"peer/group media uses the authenticated send path instead");
                transport
            } else { Transport::connect_loopback_session(context(endpoint)).await.unwrap() };
            assert!(transport.media_ready());
            assert_eq!(transport.phase(), SessionPhase::MediaReady);
            let pcm: Vec<i16> = (0..voice::PCM_FRAME_LEN)
                .map(|n| {
                    (((n / 2) as f32 * std::f32::consts::TAU * 440.0 / 48_000.0).sin() * 10_000.0)
                        as i16
                })
                .collect();
            assert!(transport.send_pcm(&pcm).await.unwrap() > 32);
            if rtcp || late_mapping {
                for _ in 0..2 {
                    transport.poll_control().await.unwrap();
                    assert!(transport.media_ready());
                    assert_eq!(transport.phase(), SessionPhase::MediaReady);
                }
                dropped_tx.send(()).unwrap();
            }
            if let Some(fault) = fault {
                if fault == 4 {
                    transport.receive_pcm().await.unwrap();
                    let fresh = transport.receive_pcm().await.unwrap();
                    assert_eq!(fresh.header.sequence, 1, "duplicate packet must never be delivered twice");
                    assert!(transport.media_ready());
                    transport.close().await.unwrap();
                    return;
                }
                let result = transport.receive_pcm().await;
                let result = result.as_ref().map_err(SessionError::root);
                assert!(match fault {
                    1 => matches!(
                        result,
                        Err(SessionError::Media(voice::VoiceError::Authentication))
                    ),
                    2 => matches!(result, Err(SessionError::UnsupportedHeader)),
                    5 => matches!(result, Err(SessionError::Dave(_))),
                    _ => false,
                });
                assert!(!transport.media_ready());
                assert_eq!(transport.phase(), SessionPhase::Blocked);
                assert!(matches!(
                    transport.send_pcm(&pcm).await,
                    Err(SessionError::DaveRequired)
                ));
                return;
            }
            let frame = transport.receive_pcm().await.unwrap();
            assert_eq!(frame.user_id, 1002);
            assert_eq!(frame.header.ssrc, 2002);
            assert_eq!(frame.pcm.len(), frame_samples * voice::CHANNELS);
            assert!(frame.pcm.iter().any(|v| v.unsigned_abs() > 500));
            transport.close().await.unwrap();
            assert!(!transport.media_ready());
        };
        timeout(Duration::from_secs(if solo_wait { 25 } else { 10 }), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejected_welcome_remains_visible_during_recovery() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
        let (allow_invalid, invalid_allowed) = tokio::sync::oneshot::channel();
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            identify(&mut ws).await;
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            discover(&mut ws, &udp).await;
            send(&mut ws, 4, json!({"mode":voice::VOICE_MODE,"secret_key":vec![9;32],"dave_protocol_version":1})).await;
            next_binary(&mut ws, 26).await;
            let gateway = Gateway::new();
            binary(&mut ws, 1, 25, &gateway.call(25, &[])).await;
            send(&mut ws, 11, json!({"user_ids":["1001","1002"]})).await;
            invalid_allowed.await.unwrap();
            // Deliberately invalid MLS, no account data or physical devices.
            binary(&mut ws, 2, 30, &[0, 7, 0, 1, 2, 3]).await;
            let Message::Text(text) = next_client(&mut ws).await else { panic!("expected recovery notification"); };
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["op"], 31);
            next_binary(&mut ws, 26).await;
            // A later control event must not erase the recovery diagnosis.
            send(&mut ws, 16, json!({})).await;
            assert!(matches!(next_client(&mut ws).await, Message::Close(_)));
        };
        let client = async {
            let mut t = Transport::connect_loopback_waiting_session(context(endpoint)).await.unwrap();
            for _ in 0..8 {
                if t.dave_wait() == voice::DaveWait::Group { break; }
                t.poll_control().await.unwrap();
            }
            assert_eq!(t.dave_wait(), voice::DaveWait::Group);
            assert_eq!(t.dave_progress().welcomes_received, 0);
            allow_invalid.send(()).unwrap();
            for _ in 0..8 {
                if t.dave_progress().welcomes_received != 0 { break; }
                t.poll_control().await.unwrap();
            }
            assert!(!t.media_ready());
            assert!(t.dave_wait().message().contains("Welcome rejeitado"), "recovery must not look like an untouched group wait");
            let progress = t.dave_progress();
            assert_eq!(progress.key_packages_sent, 2);
            assert_eq!(progress.external_senders_received, 1);
            assert_eq!(progress.proposals_received, 0);
            assert_eq!(progress.commits_received, 0);
            assert_eq!(progress.welcomes_received, 1);
            assert_eq!(progress.ready_sent, 0);
            assert_eq!(progress.recoveries, 1);
            assert_eq!(progress.last_rejected_opcode, Some(30));
            assert_eq!(progress.last_recovery_code, Some("dave_native_operation"));
            t.poll_control().await.unwrap();
            assert!(t.dave_wait().message().contains("Welcome rejeitado"));
            assert_eq!(t.dave_progress(), progress);
            t.close().await.unwrap();
        };
        timeout(Duration::from_secs(8), async { tokio::join!(server, client); }).await.unwrap();
    }

    #[tokio::test(flavor="current_thread")]
    async fn description_sends_key_package_before_external_then_welcome_unlocks_two_way_media() {
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint=format!("ws://{}/",listener.local_addr().unwrap());
        let (allow_execute,execute)=tokio::sync::oneshot::channel();
        let server=async {
            let (tcp,_)=listener.accept().await.unwrap();
            let mut ws=accept_async(tcp).await.unwrap();identify(&mut ws).await;
            let udp=UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer=discover(&mut ws,&udp).await;
            send(&mut ws,4,json!({"mode":voice::VOICE_MODE,"secret_key":vec![9;32],"dave_protocol_version":1})).await;
            // Critical ordering: the old transport deadlocked here because it
            // refused to send26 until this fixture had first sent25.
            let alice_package=next_binary(&mut ws,26).await;
            let gateway=Gateway::new();let external=gateway.call(25,&[]);
            // No local group exists yet: discard the early proposal, preserving
            // this WS and the already-sent KeyPackage, without authorizing media.
            binary(&mut ws,1,27,&[0,0]).await;
            binary(&mut ws,2,25,&external).await;
            send(&mut ws,11,json!({"user_ids":["1001","1002"]})).await;
            send(&mut ws,5,json!({"user_id":"1002","ssrc":2002,"speaking":1})).await;
            let mut bob=DaveSession::new_loopback(udp.local_addr().unwrap(),99,1002,2002,&external,&[1001,1002]).unwrap();
            bob.process_ws_json(4,&json!({"dave_protocol_version":1})).unwrap();take_binary(&mut bob,26);
            bob.process_ws_binary(25,1,&external).unwrap();
            bob.process_ws_binary(27,2,&gateway.call(27,&alice_package)).unwrap();
            let commit_welcome=take_binary(&mut bob,28);
            bob.process_ws_binary(29,3,&transition(&gateway.call(29,&commit_welcome))).unwrap();
            bob.drain_outgoing();
            binary(&mut ws,3,30,&transition(&gateway.call(30,&commit_welcome))).await;
            let Message::Text(text)=next_client(&mut ws).await else{panic!("op23 must be text");};
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["op"],23);
            execute.await.unwrap();
            send(&mut ws,22,json!({"transition_id":7})).await;
            bob.process_ws_json(22,&json!({"transition_id":7})).unwrap();assert!(bob.is_ready());
            let Message::Text(text)=next_client(&mut ws).await else{panic!("speaking must be text");};
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["op"],5);
            let mut wire=[0;2048];let (n,from)=udp.recv_from(&mut wire).await.unwrap();assert_eq!(from,peer);
            let packet=voice::VoiceCipher::new_dave([9;32]).decrypt(&wire[..n]).unwrap();
            let opus=bob.decrypt_frame(1001,&packet.opus).unwrap();
            let mut codec=voice::OpusCodec::new().unwrap();let pcm=codec.decode(&opus).unwrap();
            assert_eq!(pcm.len(),voice::PCM_FRAME_LEN);assert!(pcm.iter().any(|x|x.unsigned_abs()>500));
            let protected=bob.encrypt_frame(&codec.encode(&pcm).unwrap()).unwrap();
            let reply=voice::VoiceCipher::new_dave([9;32]).encrypt(&voice::VoicePacket{header:voice::RtpHeader{sequence:0,timestamp:0,ssrc:2002},opus:protected}).unwrap();
            udp.send_to(&reply,peer).await.unwrap();
            next_client(&mut ws).await;assert!(matches!(next_client(&mut ws).await,Message::Close(_)));
        };
        let client=async {
            let mut t=Transport::connect_loopback_waiting_session(context(endpoint)).await.unwrap();
            assert_eq!(t.dave_wait(),voice::DaveWait::ExternalSender);assert!(!t.media_ready());
            let pcm:Vec<i16>=(0..voice::PCM_FRAME_LEN).map(|n|(((n/2)as f32*std::f32::consts::TAU*440./48000.).sin()*10000.)as i16).collect();
            assert!(matches!(t.send_pcm(&pcm).await,Err(SessionError::DaveRequired)));
            let mut allow=Some(allow_execute);
            while !t.media_ready(){
                t.poll_control().await.unwrap();
                if t.dave_wait()==voice::DaveWait::Transition && allow.is_some(){
                    assert_eq!(t.dave_progress().proposals_received, 1);
                    assert_eq!(t.dave_progress().commits_sent, 0);
                    assert!(!t.media_ready());assert!(matches!(t.send_pcm(&pcm).await,Err(SessionError::DaveRequired)));
                    allow.take().unwrap().send(()).unwrap();
                }
            }
            t.send_pcm(&pcm).await.unwrap();let received=t.receive_pcm().await.unwrap();
            assert_eq!(received.user_id,1002);assert!(received.pcm.iter().any(|x|x.unsigned_abs()>500));
            t.close().await.unwrap();
        };
        timeout(Duration::from_secs(8),async{tokio::join!(server,client);}).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn native_mls_over_ws_v8_and_bidirectional_dave_opus_over_udp() {
        native_exchange(None).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rtcp_datagrams_do_not_terminate_authenticated_audio_or_heartbeat() {
        native_exchange(Some(8)).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rtp_before_speaking_mapping_is_discarded_then_bound_audio_succeeds() {
        native_exchange(Some(9)).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn received_mono_opus_ten_forty_and_one_hundred_twenty_ms_survives_real_mls() {
        for mode in [10, 11, 12] { native_exchange(Some(mode)).await; }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn solo_survives_sixteen_seconds_then_real_binary_mls_peer_joins() {
        native_exchange(Some(7)).await;
    }
    #[tokio::test(flavor = "current_thread")]
    async fn invalid_commit_recovers_on_same_ws_udp_then_decodes_new_epoch() {
        native_exchange(Some(6)).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn malformed_media_replay_and_plaintext_fail_closed() {
        for fault in [1, 2, 5] {
            native_exchange(Some(fault)).await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_transport_packet_is_discarded_and_fresh_audio_continues() {
        native_exchange(Some(4)).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sole_member_initialization_opens_gate_and_changed_sender_pin_blocks() {
        for changed_pin in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
            let server = async {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = accept_async(tcp).await.unwrap();
                identify(&mut ws).await;
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                discover(&mut ws, &udp).await;
                let external = Gateway::new().call(25, &[]);
                send(
                    &mut ws,
                    4,
                    json!({"mode":voice::VOICE_MODE,"secret_key":vec![1;32],"dave_protocol_version":1}),
                )
                .await;
                binary(&mut ws, 1, 25, &external).await;
                next_binary(&mut ws, 26).await;
                if changed_pin {
                    binary(&mut ws, 2, 25, &Gateway::new().call(25, &[])).await;
                } else {
                    send(&mut ws, 21, json!({"protocol_version":1,"transition_id":0})).await;
                }
                let mut buffer = [0; 2048];
                assert!(
                    timeout(Duration::from_millis(80), udp.recv_from(&mut buffer))
                        .await
                        .is_err()
                );
            };
            let client = async {
                let result = Transport::connect_loopback_session(context(endpoint)).await;
                if changed_pin {
                    assert!(matches!(result.as_ref().map_err(SessionError::root), Err(SessionError::ExternalSenderChanged)));
                } else {
                    let transport = result.unwrap();
                    assert!(transport.media_ready());
                }
            };
            timeout(Duration::from_secs(5), async {
                tokio::join!(client, server);
            })
            .await
            .unwrap();
        }
    }
}
