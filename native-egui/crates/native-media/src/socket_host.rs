//! Nonblocking, bounded UDP loopback host for the sans-I/O str0m PeerDriver.
//!
//! Unlike PeerPair's in-memory datagram links, these are genuine OS UDP
//! sockets. They intentionally accept only loopback addresses. No real
//! network interface, STUN/TURN server or Discord account is used.
//! Signalling and pinned peer identity remain the caller's responsibility.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Instant;

use crate::contract::{MediaError, MediaResult, PeerId};
use crate::contract::TrackKind;
use crate::crypto::{KeyAnswer, KeyOffer, NativeIdentity, SessionScope};
use crate::signalling::{ControlNonceRegistry, SdpRole, SignedSdp};
use crate::transport::{PeerConfig, PeerDriver, WirePacket, MAX_WIRE_DATAGRAM_BYTES};
use str0m::{
    change::{SdpAnswer, SdpOffer},
    media::Direction,
};

/// Maximum datagrams retained after a nonblocking send would block.
pub const MAX_PENDING_SENDS: usize = 256;
/// Maximum bytes retained in the host's own UDP send queue.
pub const MAX_PENDING_SEND_BYTES: usize = 512 * 1024;
/// Per-tick socket reads; a malicious sender cannot monopolize a tick.
pub const MAX_READS_PER_TICK: usize = 128;
/// Per-tick socket writes.
pub const MAX_WRITES_PER_TICK: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketStats {
    pub datagrams_sent: u64,
    pub datagrams_received: u64,
    pub hostile_datagrams_rejected: u64,
    pub oversized_datagrams_rejected: u64,
    pub network_send_blocked: u64,
    pub queue_full_dropped: u64,
    pub kernel_io_errors: u64,
}

/// Owns a single host socket, one PeerDriver, and a bounded outbound queue.
/// A host calls `tick(Instant::now())` repeatedly on a dedicated I/O worker,
/// outside the egui frame thread.
pub struct SocketPeer {
    socket: Option<UdpSocket>,
    driver: PeerDriver,
    pending: VecDeque<WirePacket>,
    pending_bytes: usize,
    stats: SocketStats,
    stopped: bool,
}

impl SocketPeer {
    /// Binds only to 127.0.0.1 and asks the OS for an available ephemeral
    /// source port; there is no background network access.
    pub fn bind_ephemeral(peer: PeerId, controlling: bool) -> MediaResult<Self> {
        let socket = UdpSocket::bind(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST), 0,
        )).map_err(|_| MediaError::Transport)?;
        Self::from_bound_socket(peer, controlling, socket)
    }

    /// Adopt a **previously bound** loopback socket; changing the socket or
    /// destination address after peer configuration is refused.
    pub fn from_bound_socket(
        peer: PeerId,
        controlling: bool,
        socket: UdpSocket,
    ) -> MediaResult<Self> {
        let local = socket.local_addr().map_err(|_| MediaError::Transport)?;
        if !local.ip().is_loopback() || local.port() == 0 {
            return Err(MediaError::InvalidState);
        }
        socket.set_nonblocking(true).map_err(|_| MediaError::Transport)?;
        let cfg = PeerConfig::new(peer, local)?.controlling(controlling);
        Ok(Self {
            socket: Some(socket),
            driver: PeerDriver::new(cfg)?,
            pending: VecDeque::new(),
            pending_bytes: 0,
            stats: SocketStats::default(),
            stopped: false,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.driver.local_addr()
    }

    pub fn driver(&self) -> &PeerDriver {
        &self.driver
    }

    pub fn driver_mut(&mut self) -> &mut PeerDriver {
        &mut self.driver
    }

    pub fn stats(&self) -> SocketStats {
        self.stats
    }

    pub fn queued_send_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Binds the *one* authorised remote source/destination. Source admission
    /// is enforced again by PeerDriver on every datagram.
    pub fn pin_remote(&mut self, remote: SocketAddr) -> MediaResult<()> {
        if self.stopped { return Err(MediaError::Disconnected); }
        self.driver.set_remote_source(remote)
    }

    /// Make one bounded amount of forward progress on both UDP and str0m.
    /// The I/O host never sleeps, retries infinitely, or fabricates time.
    pub fn tick(&mut self, now: Instant) -> MediaResult<()> {
        if self.stopped { return Err(MediaError::Cancelled); }
        self.flush_driver(MAX_WRITES_PER_TICK)?;

        // One extra byte in the read buffer distinguishes an oversized UDP
        // datagram from an exactly MAX_WIRE_DATAGRAM_BYTES packet.
        let mut buffer = [0u8; MAX_WIRE_DATAGRAM_BYTES + 1];
        for _ in 0..MAX_READS_PER_TICK {
            let Some(socket) = &self.socket else { return Err(MediaError::Disconnected); };
            match socket.recv_from(&mut buffer) {
                Ok((len, source)) => {
                    if len == 0 || len > MAX_WIRE_DATAGRAM_BYTES {
                        self.stats.oversized_datagrams_rejected =
                            self.stats.oversized_datagrams_rejected.saturating_add(1);
                        continue;
                    }
                    let packet = WirePacket {
                        at: now, source, destination: self.driver.local_addr(),
                        contents: buffer[..len].to_vec(),
                    };
                    match self.driver.push_input(now, packet) {
                        Ok(()) => {
                            self.stats.datagrams_received =
                                self.stats.datagrams_received.saturating_add(1);
                        }
                        Err(MediaError::Unauthenticated | MediaError::Transport | MediaError::Budget) => {
                            self.stats.hostile_datagrams_rejected =
                                self.stats.hostile_datagrams_rejected.saturating_add(1);
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.stats.kernel_io_errors = self.stats.kernel_io_errors.saturating_add(1);
                    return Err(MediaError::Transport);
                }
            }
        }

        self.driver.pump_inputs(now, MAX_READS_PER_TICK)?;
        if self.driver.next_timeout().is_some_and(|due| due <= now) {
            self.driver.handle_timeout(now)?;
        }
        self.flush_driver(MAX_WRITES_PER_TICK)
    }

    /// Enqueues bounded str0m packets, then sends them with the kernel's
    /// nonblocking UDP API. Retains a datagram after WouldBlock, never
    /// replaces it with an invented retransmission.
    fn flush_driver(&mut self, budget: usize) -> MediaResult<()> {
        for packet in self.driver.drain_outbound(budget) {
            if self.pending.len() >= MAX_PENDING_SENDS
                || self.pending_bytes.saturating_add(packet.contents.len()) > MAX_PENDING_SEND_BYTES
            {
                self.stats.queue_full_dropped = self.stats.queue_full_dropped.saturating_add(1);
                continue;
            }
            if packet.source != self.driver.local_addr()
                || self.driver.remote_source() != Some(packet.destination)
            {
                return Err(MediaError::Unauthenticated);
            }
            self.pending_bytes += packet.contents.len();
            self.pending.push_back(packet);
        }
        let mut writes = 0usize;
        while writes < budget {
            let Some(packet) = self.pending.front() else { break; };
            let Some(socket) = &self.socket else { return Err(MediaError::Disconnected); };
            match socket.send_to(&packet.contents, packet.destination) {
                Ok(len) if len == packet.contents.len() => {
                    self.stats.datagrams_sent = self.stats.datagrams_sent.saturating_add(1);
                    self.pending_bytes = self.pending_bytes.saturating_sub(len);
                    self.pending.pop_front();
                    writes += 1;
                }
                Ok(_) => return Err(MediaError::Transport),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    self.stats.network_send_blocked =
                        self.stats.network_send_blocked.saturating_add(1);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.stats.kernel_io_errors = self.stats.kernel_io_errors.saturating_add(1);
                    return Err(MediaError::Transport);
                }
            }
        }
        Ok(())
    }

    /// Stop all WebRTC state and close the OS file descriptor. Idempotent.
    pub fn stop(&mut self) {
        self.driver.stop();
        self.pending.clear();
        self.pending_bytes = 0;
        self.socket.take();
        self.stopped = true;
    }
}

impl Drop for SocketPeer {
    fn drop(&mut self) { self.stop(); }
}

/// Authenticated offer/answer for two *real* UDP-loopback endpoints. This is
/// a shared helper for the Native video laboratory; real machines instead
/// need independently pinned peers and an external authenticated signalling
/// channel to exchange these SignedSdp messages.
pub fn negotiate_loopback_authenticated(
    sender: &mut SocketPeer,
    receiver: &mut SocketPeer,
    tracks: &[TrackKind],
    alice: &NativeIdentity,
    bob: &NativeIdentity,
    scope: SessionScope,
    key_offer: &KeyOffer,
    key_answer: &KeyAnswer,
    now_ms: u64,
    replay: &mut ControlNonceRegistry,
) -> MediaResult<()> {
    if !scope.valid() || key_offer.scope != scope || key_answer.scope != scope
        || key_answer.offer_hash != key_offer.binding_digest()
        || sender.driver().peer_id() != scope.initiator
        || receiver.driver().peer_id() != scope.responder
        || alice.binding().peer != scope.initiator
        || bob.binding().peer != scope.responder
        || !sender.local_addr().ip().is_loopback()
        || !receiver.local_addr().ip().is_loopback()
    {
        return Err(MediaError::Unauthenticated);
    }
    sender.pin_remote(receiver.local_addr())?;
    receiver.pin_remote(sender.local_addr())?;
    let expires = now_ms.checked_add(60_000).ok_or(MediaError::Budget)?;
    sender.driver_mut().create_offer(tracks, Direction::SendRecv)?;
    let offer = sender.driver_mut().take_offer().ok_or(MediaError::InvalidState)?;
    let signed_offer = SignedSdp::sign(
        alice, scope, SdpRole::Offer,
        offer.to_sdp_string().as_bytes(), key_offer.binding_digest(),
        now_ms, expires,
    )?;
    signed_offer.verify(
        SdpRole::Offer, scope, alice.binding(), key_offer.binding_digest(),
        now_ms, replay,
    )?;
    let parsed_offer = SdpOffer::from_sdp_string(
        std::str::from_utf8(&signed_offer.sdp).map_err(|_| MediaError::InvalidFrame)?,
    ).map_err(|_| MediaError::InvalidFrame)?;
    let (answer, _) = receiver.driver_mut().accept_offer(parsed_offer, tracks)?;
    let signed_answer = SignedSdp::sign(
        bob, scope, SdpRole::Answer,
        answer.to_sdp_string().as_bytes(), key_answer.binding_digest(),
        now_ms, expires,
    )?;
    signed_answer.verify(
        SdpRole::Answer, scope, bob.binding(), key_answer.binding_digest(),
        now_ms, replay,
    )?;
    let parsed_answer = SdpAnswer::from_sdp_string(
        std::str::from_utf8(&signed_answer.sdp).map_err(|_| MediaError::InvalidFrame)?,
    ).map_err(|_| MediaError::InvalidFrame)?;
    sender.driver_mut().accept_answer(parsed_answer)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{EncodedVideo, MediaKey, Stamp, TrackKind, VideoFormat};
    use crate::transport::{InboundCodec, install_process_crypto_provider};
    use str0m::media::Direction;
    use std::thread;
    use std::time::Duration;

    fn sample(id: PeerId) -> EncodedVideo {
        EncodedVideo {
            key: MediaKey {
                room: [1; 16], call: [2; 16], generation: 1,
                epoch: 1, sender: id, track: TrackKind::ScreenVideo,
            },
            stamp: Stamp { sequence: 0, pts_us: 0, duration_us: 33_333 },
            format: VideoFormat { width: 320, height: 240 }, keyframe: true,
            data: vec![0,0,0,1,0x65,0x31,0x32,0x33,0x34],
        }
    }

    #[test]
    fn two_real_udp_sockets_negotiate_ice_dtls_and_deliver_rtp() {
        install_process_crypto_provider();
        let mut a = SocketPeer::bind_ephemeral([1; 32], true).unwrap();
        let mut b = SocketPeer::bind_ephemeral([2; 32], false).unwrap();
        a.pin_remote(b.local_addr()).unwrap();
        b.pin_remote(a.local_addr()).unwrap();
        a.driver_mut().create_offer(&[TrackKind::ScreenVideo], Direction::SendRecv).unwrap();
        let offer = a.driver_mut().take_offer().unwrap();
        let (answer, _) = b.driver_mut().accept_offer(offer, &[TrackKind::ScreenVideo]).unwrap();
        a.driver_mut().accept_answer(answer).unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline
            && !(a.driver().is_connected() && b.driver().is_connected())
        {
            let now = Instant::now();
            a.tick(now).unwrap();
            b.tick(now).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(a.driver().is_connected() && b.driver().is_connected(), "real UDP ICE/DTLS");
        let sent = sample(a.driver().peer_id());
        a.driver_mut().write_video(&sent).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut recv = Vec::new();
        while recv.is_empty() && Instant::now() < deadline {
            let now = Instant::now();
            a.tick(now).unwrap();
            b.tick(now).unwrap();
            recv = b.driver_mut().take_inbound(8);
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(recv.len(), 1);
        assert_eq!(recv[0].codec, InboundCodec::H264);
        assert_eq!(recv[0].data, sent.data);
        assert!(a.stats().datagrams_sent > 0 && b.stats().datagrams_received > 0);
        a.stop();
        b.stop();
        assert_eq!(a.queued_send_bytes(), 0);
        assert_eq!(b.queued_send_bytes(), 0);
        assert!(matches!(a.tick(Instant::now()), Err(MediaError::Cancelled)));
    }

    #[test]
    fn unauthorized_os_udp_source_is_dropped_before_str0m() {
        install_process_crypto_provider();
        let mut accepted = SocketPeer::bind_ephemeral([3; 32], true).unwrap();
        let trusted = SocketPeer::bind_ephemeral([4; 32], false).unwrap();
        accepted.pin_remote(trusted.local_addr()).unwrap();
        let outsider = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        outsider.send_to(&[0x80,0x60,0,1], accepted.local_addr()).unwrap();
        accepted.tick(Instant::now()).unwrap();
        assert_eq!(accepted.stats().hostile_datagrams_rejected, 1);
        assert_eq!(accepted.driver().stats().datagrams_in, 0);
        let oversized = vec![0; MAX_WIRE_DATAGRAM_BYTES + 1];
        outsider.send_to(&oversized, accepted.local_addr()).unwrap();
        accepted.tick(Instant::now()).unwrap();
        assert_eq!(accepted.stats().oversized_datagrams_rejected, 1);
        accepted.stop();
        accepted.stop();
    }
}
