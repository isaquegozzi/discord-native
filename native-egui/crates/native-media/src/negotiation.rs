//! Signed Native E2EE and ICE/SDP negotiation for the production MediaPipeline.
//!
//! This module uses exactly the crypto and WebRTC objects exercised by the
//! two-process lab, but accepts decoded DNW1 control messages from any
//! independently authenticated signalling transport. The caller MUST verify
//! current account/voice membership, both Native peer bindings, stream ticket
//! v2 and announced digest before opening a session. A signed SDP or a
//! connected socket is never authority to start capture or mark Watching.
//!
//! `remote_udp` must come from the separately authenticated network route; it
//! is not a peer identity proof. The currently shipped SocketPeer supports
//! loopback endpoints only, so this module honestly rejects non-loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use str0m::change::{SdpAnswer, SdpOffer};
use str0m::media::Direction;

use crate::{
    contract::{MediaError, MediaKey, MediaResult, TrackKind},
    crypto::{
        answer, initiate, FrameCrypto, NativeIdentity,
        PeerBinding, PendingInitiator, SessionScope,
    },
    pipeline::{MediaPipeline, PipelineConfig, PipelineRole},
    signalling::{ControlNonceRegistry, SdpRole, SignedSdp},
    signalling_wire::SignallingMessage,
    socket_host::SocketPeer,
};

const CONTROL_LEASE_MS: u64 = 60_000;
const MEDIA_TRACKS: [TrackKind; 2] = [TrackKind::ScreenVideo, TrackKind::Microphone];

/// A signed KeyOffer and SignedSdp must always be sent to the same exact peer.
pub struct MediaOffer {
    pub key: SignallingMessage,
    pub sdp: SignallingMessage,
}
impl MediaOffer {
    pub fn to_wire(&self) -> MediaResult<(Vec<u8>, Vec<u8>)> {
        Ok((self.key.to_wire()?, self.sdp.to_wire()?))
    }
}

/// A not-yet-connected WebRTC peer. The original cryptographic key material
/// belongs to this process only and never traverses the signalling service.
pub struct PendingNativeOffer {
    scope: SessionScope,
    remote: PeerBinding,
    pending: PendingInitiator,
    socket: SocketPeer,
    sdp_replay: ControlNonceRegistry,
}

/// Owns the negotiated socket/E2EE only after both signed control messages
/// were authenticated. Connected media requires ICE/DTLS progress via tick.
pub struct AuthenticatedNativeTransport {
    scope: SessionScope,
    // Optional solely to allow consuming a connected transport into the
    // MediaPipeline while Drop still securely tears down unfinished sessions.
    socket: Option<SocketPeer>,
    crypto: Option<FrameCrypto>,
}

fn valid_peer_pair(identity: &NativeIdentity, remote: PeerBinding,
    scope: SessionScope, initiator: bool, remote_udp: Option<SocketAddr>) -> bool {
    scope.valid() && remote.verify()
        && remote_udp.is_none_or(|addr| addr.ip().is_loopback() && addr.port() != 0)
        && remote.peer != identity.binding().peer
        && if initiator {
            scope.initiator == identity.binding().peer && scope.responder == remote.peer
        } else {
            scope.responder == identity.binding().peer && scope.initiator == remote.peer
        }
}

/// Extract only a single IPv4 loopback host candidate from already VERIFIED
/// signed SDP. Never use unauthenticated SDP to choose a UDP destination.
/// A future cross-host backend must provide its own authenticated ICE route
/// instead of relaxing this loopback-only rule.
fn signed_loopback_candidate(sdp: &[u8]) -> MediaResult<SocketAddr> {
    let text = std::str::from_utf8(sdp).map_err(|_| MediaError::InvalidFrame)?;
    let mut found = None;
    for line in text.lines() {
        let Some(candidate) = line.trim_end_matches('\r').strip_prefix("a=candidate:") else {
            continue;
        };
        let fields: Vec<_> = candidate.split_whitespace().take(10).collect();
        if fields.len() < 8 || fields[1] != "1"
            || !fields[2].eq_ignore_ascii_case("udp")
            || fields[6] != "typ" || fields[7] != "host" {
            continue;
        }
        let Ok(ip) = fields[4].parse::<IpAddr>() else { continue };
        let Ok(port) = fields[5].parse::<u16>() else { continue };
        if ip != IpAddr::V4(Ipv4Addr::LOCALHOST) || port == 0 {
            continue;
        }
        let address = SocketAddr::new(ip, port);
        if found.is_some_and(|old| old != address) {
            return Err(MediaError::Unauthenticated);
        }
        found = Some(address);
    }
    found.ok_or(MediaError::Unauthenticated)
}
fn lease(now_ms: u64) -> MediaResult<u64> {
    now_ms.checked_add(CONTROL_LEASE_MS).ok_or(MediaError::Budget)
}

impl PendingNativeOffer {
    /// Caller previously verified the per-stream ticket/role and *pinned*
    /// remote Native binding from the authenticated Core authority. An
    /// explicitly bound socket is supplied so the peer can exchange endpoints
    /// before sending any signed SDP.
    pub fn start(
        identity: &NativeIdentity, remote: PeerBinding, scope: SessionScope,
        socket: SocketPeer, remote_udp: SocketAddr, now_ms: u64,
    ) -> MediaResult<(Self, MediaOffer)> {
        Self::start_inner(identity,remote,scope,socket,Some(remote_udp),now_ms)
    }

    /// Relay-only mode: the peer's UDP port is learned from the remote
    /// issuer-bound peer's *signed* SDP answer, not an untrusted transport
    /// metadata field. This removes the lab-only out-of-band port exchange.
    pub fn start_relay(
        identity: &NativeIdentity, remote: PeerBinding, scope: SessionScope,
        socket: SocketPeer, now_ms: u64,
    ) -> MediaResult<(Self, MediaOffer)> {
        Self::start_inner(identity,remote,scope,socket,None,now_ms)
    }

    fn start_inner(
        identity: &NativeIdentity, remote: PeerBinding, scope: SessionScope,
        mut socket: SocketPeer, remote_udp: Option<SocketAddr>, now_ms: u64,
    ) -> MediaResult<(Self, MediaOffer)> {
        if !valid_peer_pair(identity, remote, scope, true, remote_udp)
            || socket.driver().peer_id() != identity.binding().peer {
            return Err(MediaError::Unauthenticated);
        }
        if let Some(addr) = remote_udp { socket.pin_remote(addr)?; }
        let (offer, pending) = initiate(identity, remote, scope)?;
        socket.driver_mut().create_offer(&MEDIA_TRACKS, Direction::SendRecv)?;
        let sdp = socket.driver_mut().take_offer().ok_or(MediaError::InvalidState)?;
        let signed = SignedSdp::sign(
            identity, scope, SdpRole::Offer, sdp.to_sdp_string().as_bytes(),
            offer.binding_digest(), now_ms, lease(now_ms)?,
        )?;
        Ok((Self {
            scope, remote, pending, socket,
            sdp_replay: ControlNonceRegistry::default(),
        }, MediaOffer {
            key: SignallingMessage::KeyOffer(offer),
            sdp: SignallingMessage::SignedSdp(signed),
        }))
    }

    /// Verify the exact signed KeyAnswer + SDP answer after current membership
    /// was rechecked after relay polling. A replay or mismatch consumes no
    /// session; the pending handshake cannot be reused after this call.
    pub fn finish(
        mut self, key: SignallingMessage, sdp: SignallingMessage, now_ms: u64,
    ) -> MediaResult<AuthenticatedNativeTransport> {
        let SignallingMessage::KeyAnswer(answer) = key else {
            return Err(MediaError::InvalidFrame);
        };
        let SignallingMessage::SignedSdp(signed) = sdp else {
            return Err(MediaError::InvalidFrame);
        };
        if answer.scope != self.scope || signed.role != SdpRole::Answer {
            return Err(MediaError::Unauthenticated);
        }
        signed.verify(
            SdpRole::Answer, self.scope, self.remote,
            answer.binding_digest(), now_ms, &mut self.sdp_replay,
        )?;
        if self.socket.driver().remote_source().is_none() {
            self.socket.pin_remote(signed_loopback_candidate(&signed.sdp)?)?;
        }
        let parsed = SdpAnswer::from_sdp_string(
            std::str::from_utf8(&signed.sdp).map_err(|_| MediaError::InvalidFrame)?,
        ).map_err(|_| MediaError::InvalidFrame)?;
        self.socket.driver_mut().accept_answer(parsed)?;
        let crypto = self.pending.finish(&answer)?;
        Ok(AuthenticatedNativeTransport {
            scope: self.scope, socket: Some(self.socket), crypto: Some(crypto),
        })
    }
}

impl AuthenticatedNativeTransport {
    /// Responder: accepts signed, fresh key/SDP data whose Core relay sender
    /// matches the independently pinned peer; the caller checks the outer
    /// `VerifiedRelayDelivery` and stream admission before calling this.
    pub fn answer_offer(
        identity: &NativeIdentity, remote: PeerBinding, scope: SessionScope,
        socket: SocketPeer, remote_udp: SocketAddr, key: SignallingMessage,
        sdp: SignallingMessage, now_ms: u64,
        replay: &mut ControlNonceRegistry,
    ) -> MediaResult<(Self, MediaOffer)> {
        Self::answer_inner(identity,remote,scope,socket,Some(remote_udp),key,sdp,now_ms,replay)
    }

    /// Called only after Core verified the relay sender and this function
    /// verifies the publisher's signed SDP. No raw network-supplied address
    /// becomes a pinned UDP source before that verification succeeds.
    pub fn answer_relay(
        identity: &NativeIdentity, remote: PeerBinding, scope: SessionScope,
        socket: SocketPeer, key: SignallingMessage, sdp: SignallingMessage,
        now_ms: u64, replay: &mut ControlNonceRegistry,
    ) -> MediaResult<(Self, MediaOffer)> {
        Self::answer_inner(identity,remote,scope,socket,None,key,sdp,now_ms,replay)
    }

    fn answer_inner(
        identity: &NativeIdentity, remote: PeerBinding, scope: SessionScope,
        mut socket: SocketPeer, remote_udp: Option<SocketAddr>,
        key: SignallingMessage, sdp: SignallingMessage,
        now_ms: u64, replay: &mut ControlNonceRegistry,
    ) -> MediaResult<(Self, MediaOffer)> {
        if !valid_peer_pair(identity, remote, scope, false, remote_udp)
            || socket.driver().peer_id() != identity.binding().peer {
            return Err(MediaError::Unauthenticated);
        }
        let SignallingMessage::KeyOffer(offer) = key else {
            return Err(MediaError::InvalidFrame);
        };
        let SignallingMessage::SignedSdp(signed) = sdp else {
            return Err(MediaError::InvalidFrame);
        };
        if offer.scope != scope || signed.role != SdpRole::Offer {
            return Err(MediaError::Unauthenticated);
        }
        signed.verify(SdpRole::Offer, scope, remote,
            offer.binding_digest(), now_ms, replay)?;
        let (answer, crypto) = answer(identity, remote, scope, &offer)?;
        socket.pin_remote(match remote_udp {
            Some(addr) => addr,
            None => signed_loopback_candidate(&signed.sdp)?,
        })?;
        let parsed = SdpOffer::from_sdp_string(
            std::str::from_utf8(&signed.sdp).map_err(|_| MediaError::InvalidFrame)?,
        ).map_err(|_| MediaError::InvalidFrame)?;
        let (answer_sdp, _) = socket.driver_mut().accept_offer(parsed, &MEDIA_TRACKS)?;
        let signed_reply = SignedSdp::sign(
            identity, scope, SdpRole::Answer, answer_sdp.to_sdp_string().as_bytes(),
            answer.binding_digest(), now_ms, lease(now_ms)?,
        )?;
        Ok((Self { scope, socket: Some(socket), crypto: Some(crypto) }, MediaOffer {
            key: SignallingMessage::KeyAnswer(answer),
            sdp: SignallingMessage::SignedSdp(signed_reply),
        }))
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.as_ref().map(SocketPeer::local_addr)
    }
    pub fn connected(&self) -> bool {
        self.socket.as_ref().is_some_and(|socket|
            socket.driver().is_connected() && socket.driver().remote_source().is_some())
    }
    pub fn tick(&mut self, now: Instant) -> MediaResult<bool> {
        self.socket.as_mut().ok_or(MediaError::Cancelled)?.tick(now)?;
        Ok(self.connected())
    }
    /// No role is inferred from a socket. `MediaOwner::new` independently
    /// requires a current CoreMediaCapability for the same complete scope.
    pub fn into_pipeline(
        mut self, role: PipelineRole, video_key: MediaKey,
        audio_key: MediaKey, config: PipelineConfig,
    ) -> MediaResult<MediaPipeline> {
        if !self.connected() { return Err(MediaError::InvalidState); }
        let socket=self.socket.take().ok_or(MediaError::Cancelled)?;
        let crypto=self.crypto.take().ok_or(MediaError::Cancelled)?;
        match role {
            PipelineRole::Sender => MediaPipeline::new_sender(
                self.scope,socket,crypto,video_key,audio_key,config),
            PipelineRole::Viewer => MediaPipeline::new_viewer(
                self.scope,socket,crypto,video_key,audio_key,config),
        }
    }
    pub fn stop(&mut self) {
        if let Some(crypto)=self.crypto.as_mut(){crypto.stop();}
        if let Some(socket)=self.socket.as_mut(){socket.stop();}
        self.crypto.take();
        self.socket.take();
    }
}

impl Drop for AuthenticatedNativeTransport {
    fn drop(&mut self) { self.stop(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{MediaKey, VideoFormat};
    use crate::transport::install_process_crypto_provider;
    use std::time::Duration;

    fn peers() -> (NativeIdentity,NativeIdentity,SessionScope) {
        let alice=NativeIdentity::new_ephemeral().unwrap();
        let bob=NativeIdentity::new_ephemeral().unwrap();
        let scope=SessionScope {
            room:[1;16], call:[2;16],generation:3,epoch:4,
            initiator:alice.binding().peer, responder:bob.binding().peer,
        };
        (alice,bob,scope)
    }
    #[test]
    fn signed_messages_negotiate_real_loopback_ice_and_e2ee() {
        install_process_crypto_provider();
        let (alice,bob,scope)=peers();
        let sender_socket=SocketPeer::bind_ephemeral(alice.binding().peer,true).unwrap();
        let viewer_socket=SocketPeer::bind_ephemeral(bob.binding().peer,false).unwrap();
        let sender_addr=sender_socket.local_addr();
        let viewer_addr=viewer_socket.local_addr();
        let (pending,offer)=PendingNativeOffer::start(
            &alice,bob.binding(),scope,sender_socket,viewer_addr,150_000,
        ).unwrap();
        let (key,sdp)=offer.to_wire().unwrap();
        let mut replay=ControlNonceRegistry::default();
        let (mut responder,answer_offer)=AuthenticatedNativeTransport::answer_offer(
            &bob,alice.binding(),scope,viewer_socket,sender_addr,
            SignallingMessage::from_wire(&key).unwrap(),
            SignallingMessage::from_wire(&sdp).unwrap(),150_001,&mut replay,
        ).unwrap();
        let (key,sdp)=answer_offer.to_wire().unwrap();
        let mut initiator=pending.finish(
            SignallingMessage::from_wire(&key).unwrap(),
            SignallingMessage::from_wire(&sdp).unwrap(),150_002,
        ).unwrap();
        assert!(initiator.local_addr().is_some() && responder.local_addr().is_some());
        let start=Instant::now();
        while !(initiator.connected() && responder.connected()) && start.elapsed()<Duration::from_secs(3) {
            initiator.tick(Instant::now()).unwrap();
            responder.tick(Instant::now()).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(initiator.connected() && responder.connected(),"ICE/DTLS didn't finish");
        let video=MediaKey {room:scope.room,call:scope.call,generation:scope.generation,
            epoch:scope.epoch,sender:scope.initiator,track:TrackKind::ScreenVideo};
        let audio=MediaKey {track:TrackKind::Microphone,..video};
        let config=PipelineConfig::new(VideoFormat{width:320,height:240},2,500_000,30);
        let pipeline=initiator.into_pipeline(PipelineRole::Sender,video,audio,config).unwrap();
        assert_eq!(pipeline.scope(),scope);
        responder.stop();
        assert!(!responder.connected());
    }
    #[test]
    fn relay_only_signed_sdp_negotiates_without_untrusted_port_exchange() {
        install_process_crypto_provider();
        let (alice,bob,scope)=peers();
        let sender=SocketPeer::bind_ephemeral(alice.binding().peer,true).unwrap();
        let viewer=SocketPeer::bind_ephemeral(bob.binding().peer,false).unwrap();
        let (pending,offer)=PendingNativeOffer::start_relay(
            &alice,bob.binding(),scope,sender,150_000).unwrap();
        let (key,sdp)=offer.to_wire().unwrap();
        let mut replay=ControlNonceRegistry::default();
        let (mut recipient,reply)=AuthenticatedNativeTransport::answer_relay(
            &bob,alice.binding(),scope,viewer,
            SignallingMessage::from_wire(&key).unwrap(),
            SignallingMessage::from_wire(&sdp).unwrap(),
            150_001,&mut replay,
        ).unwrap();
        let (key,sdp)=reply.to_wire().unwrap();
        let mut initiator=pending.finish(
            SignallingMessage::from_wire(&key).unwrap(),
            SignallingMessage::from_wire(&sdp).unwrap(),150_002).unwrap();
        let start=Instant::now();
        while !(initiator.connected() && recipient.connected())
            && start.elapsed()<Duration::from_secs(3) {
            initiator.tick(Instant::now()).unwrap();
            recipient.tick(Instant::now()).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(initiator.connected() && recipient.connected());
        initiator.stop();
        recipient.stop();
    }
    #[test]
    fn unsigned_or_ambiguous_remote_candidates_are_not_admitted() {
        assert!(signed_loopback_candidate(
            b"a=candidate:1 1 UDP 1 10.10.1.1 42000 typ host\r\n").is_err());
        assert!(signed_loopback_candidate(b"v=0\r\na=sendrecv\r\n").is_err());
        assert!(signed_loopback_candidate(
            b"a=candidate:1 1 UDP 1 127.0.0.1 42000 typ host\r\n\
              a=candidate:2 1 UDP 1 127.0.0.1 42001 typ host\r\n").is_err());
        assert_eq!(
            signed_loopback_candidate(
                b"a=candidate:1 1 UDP 1 127.0.0.1 42000 typ host\r\n").unwrap(),
            "127.0.0.1:42000".parse::<SocketAddr>().unwrap()
        );
    }
    #[test]
    fn foreign_scope_or_peer_is_rejected_before_negotiation() {
        let (alice,bob,scope)=peers();
        let socket=SocketPeer::bind_ephemeral(alice.binding().peer,true).unwrap();
        let other=SocketPeer::bind_ephemeral(bob.binding().peer,false).unwrap();
        assert!(PendingNativeOffer::start(
            &alice,bob.binding(),SessionScope{epoch:0,..scope},socket,
            other.local_addr(),150_000,
        ).is_err());
    }
}
