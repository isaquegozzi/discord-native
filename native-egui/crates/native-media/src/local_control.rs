//! Loopback-only, blocking TCP transport for the canonical **DNW1** signalling
//! envelope (`crate::signalling_wire::SignallingMessage`).
//!
//! # What this module is
//!
//! A deliberately tiny adapter that moves already-serialized DNW1 envelopes
//! between two processes over one TCP connection bound to a loopback address.
//! It **reuses the envelope's own framing** — `magic | version | kind |
//! body_len | body` — so there is no second header, no second magic and no
//! `ARGN`-style framing to reinvent. The declared `body_len` *is* the frame
//! boundary; the two ends never need an out-of-band length.
//!
//! # What this module is not
//!
//! * **Not an authenticator.** [`ControlStream::recv`] returns a structurally
//!   decoded [`SignallingMessage`]; it pins nothing, consults no registry and
//!   never performs trust-on-first-use. The caller MUST obtain the remote
//!   [`crate::crypto::PeerBinding`] out of band and verify *after* decoding
//!   (`SignedSdp::verify`, `crypto::answer`, `PendingInitiator::finish`). A
//!   signing key that arrives *inside* a decoded message is self-supplied and
//!   is never a trust anchor.
//! * **Not a connector.** There is no auto-connect, no reconnect, no background
//!   thread and no lazy dial. [`ControlStream::connect_loopback`] is the only
//!   connect path and it must be called explicitly.
//! * **Not a relay or server.** One listener, one accepted connection; the
//!   caller owns both ends and drives the accept loop.
//! * **Not loopback-optional.** Every bind, connect and adopted socket is
//!   checked with `IpAddr::is_loopback`; a routable address is refused before
//!   the syscall that could reach it.
//!
//! # Bounded reads
//!
//! [`ControlStream::recv`] reads exactly one fixed header
//! ([`SIGNALLING_WIRE_HEADER_BYTES`]), checks the magic and version, rejects a
//! declared body length above [`MAX_CONTROL_MESSAGE_BYTES`] **before
//! allocating any body byte**, and only then reserves exactly
//! `header + body_len` and reads the body.
//! [`SignallingMessage::from_wire`] then runs as a second, authoritative
//! structural pass (magic, version, kind, role/scope consistency, exact
//! length). Torn, short, trailing and oversized frames fail closed.
//!
//! # Error mapping
//!
//! | condition | error |
//! | --- | --- |
//! | non-loopback address | [`MediaError::InvalidState`] |
//! | bad magic / version, or a body that does not parse | [`MediaError::InvalidFrame`] |
//! | peer closed in the middle of a frame | [`MediaError::InvalidFrame`] |
//! | declared length above the cap | [`MediaError::Budget`] |
//! | read/write wait expired | [`MediaError::Disconnected`] |
//! | accept wait expired | [`MediaError::Unavailable`] |
//! | other kernel error | [`MediaError::Transport`] |
//!
//! # Offline only
//!
//! Nothing here starts at load time. The test module binds `127.0.0.1:0` only
//! when the owner runs `cargo test`; the shipped binary gains no listener, no
//! dialer and no network policy from this file.

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use crate::contract::{MediaError, MediaResult};
use crate::invite::SignedInvite;
use crate::signalling_wire::{
    MAX_SIGNALLING_WIRE_BYTES, RoomSignallingMessage, SIGNALLING_WIRE_HEADER_BYTES,
    SIGNALLING_WIRE_MAGIC, SIGNALLING_WIRE_VERSION, SignallingMessage, room_body_len_valid,
};

/// Hard ceiling on one whole control frame, header included.
pub const MAX_CONTROL_MESSAGE_BYTES: usize = MAX_SIGNALLING_WIRE_BYTES;

/// Largest body the transport will ever reserve space for.
const MAX_BODY_BYTES: usize = MAX_CONTROL_MESSAGE_BYTES - SIGNALLING_WIRE_HEADER_BYTES;

/// How long the accept loop sleeps between non-blocking polls.
const ACCEPT_POLL: Duration = Duration::from_millis(2);

// Fixed header offsets, kept in lockstep with the layout documented in
// `signalling_wire.rs`. The compile-time assertion below fails the build if the
// two ever drift apart.
const MAGIC_AT: usize = 0;
const VERSION_AT: usize = SIGNALLING_WIRE_MAGIC.len();
const KIND_AT: usize = VERSION_AT + 2;
const BODY_LEN_AT: usize = KIND_AT + 1;
const _: () = assert!(BODY_LEN_AT + 4 == SIGNALLING_WIRE_HEADER_BYTES);

/// A loopback TCP listener for one control connection at a time. The caller
/// drives [`ControlListener::accept`]; there is no background accept thread.
#[derive(Debug)]
pub struct ControlListener {
    listener: TcpListener,
    local: SocketAddr,
}

impl ControlListener {
    /// Bind a loopback address. Port `0` asks the OS for an ephemeral port.
    /// A non-loopback address is refused before `bind` is attempted.
    pub fn bind_loopback(addr: SocketAddr) -> MediaResult<Self> {
        if !addr.ip().is_loopback() {
            return Err(MediaError::InvalidState);
        }
        let listener = TcpListener::bind(addr).map_err(|_| MediaError::Transport)?;
        let local = listener.local_addr().map_err(|_| MediaError::Transport)?;
        if !local.ip().is_loopback() {
            return Err(MediaError::InvalidState);
        }
        // Non-blocking lets `accept` honour a real deadline instead of hanging.
        listener
            .set_nonblocking(true)
            .map_err(|_| MediaError::Transport)?;
        Ok(Self { listener, local })
    }

    /// The address this listener is bound to, as the OS assigned it.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Wait at most `timeout` for one loopback peer. The returned stream
    /// inherits `timeout` for every later read and write.
    pub fn accept(&self, timeout: Duration) -> MediaResult<ControlStream> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(MediaError::Budget)?;
        loop {
            match self.listener.accept() {
                Ok((stream, _peer)) => return ControlStream::adopt(stream, timeout),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(MediaError::Unavailable);
                    }
                    std::thread::sleep(ACCEPT_POLL);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(MediaError::Transport),
            }
        }
    }
}

/// One accepted or explicitly dialed loopback control connection.
///
/// The stream carries raw DNW1 envelopes in both directions. It holds no
/// identity, no pin and no session state; it can only move bytes.
#[derive(Debug)]
pub struct ControlStream {
    stream: TcpStream,
    io_timeout: Duration,
    stopped: bool,
}

impl ControlStream {
    /// Explicitly dial a loopback control listener. This is the only connect
    /// path; nothing dials on construction, on `Drop` or in the background.
    /// A non-loopback destination is refused before any connect is attempted.
    pub fn connect_loopback(addr: SocketAddr, timeout: Duration) -> MediaResult<Self> {
        if !addr.ip().is_loopback() {
            return Err(MediaError::InvalidState);
        }
        let stream =
            TcpStream::connect_timeout(&addr, timeout).map_err(|error| match error.kind() {
                ErrorKind::TimedOut | ErrorKind::WouldBlock => MediaError::Unavailable,
                ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => {
                    MediaError::Disconnected
                }
                _ => MediaError::Transport,
            })?;
        Self::adopt(stream, timeout)
    }

    /// Adopt a socket after verifying both endpoints are loopback and pinning
    /// blocking mode plus an explicit deadline on every syscall.
    fn adopt(stream: TcpStream, timeout: Duration) -> MediaResult<Self> {
        if timeout.is_zero() {
            return Err(MediaError::InvalidState);
        }
        let peer = stream.peer_addr().map_err(|_| MediaError::Transport)?;
        let local = stream.local_addr().map_err(|_| MediaError::Transport)?;
        if !peer.ip().is_loopback() || !local.ip().is_loopback() {
            return Err(MediaError::InvalidState);
        }
        stream
            .set_nonblocking(false)
            .map_err(|_| MediaError::Transport)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|_| MediaError::Transport)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|_| MediaError::Transport)?;
        Ok(Self {
            stream,
            io_timeout: timeout,
            stopped: false,
        })
    }

    /// The local address of this connection.
    pub fn local_addr(&self) -> MediaResult<SocketAddr> {
        self.stream.local_addr().map_err(|_| MediaError::Transport)
    }

    /// The remote (loopback) address of this connection.
    pub fn peer_addr(&self) -> MediaResult<SocketAddr> {
        self.stream.peer_addr().map_err(|_| MediaError::Transport)
    }

    /// Serialize and send exactly one DNW1 envelope. `to_wire` is the only
    /// encoder; this method never invents a frame of its own.
    pub fn send(&mut self, message: &SignallingMessage) -> MediaResult<()> {
        let frame = message.to_wire()?;
        self.send_frame(&frame)
    }

    /// Read exactly one DNW1 envelope and decode it structurally.
    ///
    /// A decoded value is not a trusted value: pin the sender and verify with
    /// [`crate::crypto::PeerBinding`] before acting on it.
    pub fn recv(&mut self) -> MediaResult<SignallingMessage> {
        let frame = self.recv_frame()?;
        SignallingMessage::from_wire(&frame)
    }

    /// Room-wide discovery. The user-visible announcement is NOT an admission
    /// ticket and a WatchRequest requires separate trusted membership checks.
    pub fn send_room(&mut self, message: &RoomSignallingMessage) -> MediaResult<()> {
        // A per-viewer ticket must never be accidentally fed to a room-wide
        // publisher API, even though both share DNW1 framing.
        if matches!(message,
            RoomSignallingMessage::TargetedTicket(_) |
            RoomSignallingMessage::WatchLeave(_)) {
            return Err(MediaError::InvalidState);
        }
        self.send_frame(&message.to_wire()?)
    }

    pub fn recv_room(&mut self) -> MediaResult<RoomSignallingMessage> {
        let value = RoomSignallingMessage::from_wire(&self.recv_frame_bounded(true)?)?;
        if matches!(value,
            RoomSignallingMessage::TargetedTicket(_) |
            RoomSignallingMessage::WatchLeave(_)) {
            return Err(MediaError::InvalidState);
        }
        Ok(value)
    }

    /// Only on an established one-to-one control connection after the sender
    /// has verified the viewer's identity and authenticated voice membership.
    pub fn send_targeted_ticket(&mut self, ticket: &SignedInvite) -> MediaResult<()> {
        self.send_frame(&RoomSignallingMessage::TargetedTicket(ticket.clone()).to_wire()?)
    }

    /// Structural decode only. Callers must still invoke SignedInvite::verify
    /// with a trusted pin, matching viewer, scope and anti-replay registry.
    pub fn recv_targeted_ticket(&mut self) -> MediaResult<SignedInvite> {
        match RoomSignallingMessage::from_wire(&self.recv_frame_bounded(true)?)? {
            RoomSignallingMessage::TargetedTicket(ticket) => Ok(ticket),
            _ => Err(MediaError::InvalidFrame),
        }
    }

    /// Close the connection in both directions. Idempotent and safe after any
    /// error; further `send`/`recv` calls return [`MediaError::Disconnected`].
    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// Reject anything that is not a well-formed DNW1 envelope before writing.
    fn send_frame(&mut self, frame: &[u8]) -> MediaResult<()> {
        if self.stopped {
            return Err(MediaError::Disconnected);
        }
        if frame.len() < SIGNALLING_WIRE_HEADER_BYTES
            || frame.get(MAGIC_AT..VERSION_AT) != Some(SIGNALLING_WIRE_MAGIC)
            || u16::from_be_bytes([frame[VERSION_AT], frame[VERSION_AT + 1]])
                != SIGNALLING_WIRE_VERSION
            || declared_body_len(frame) != Some(frame.len() - SIGNALLING_WIRE_HEADER_BYTES)
        {
            return Err(MediaError::InvalidFrame);
        }
        if frame.len() > MAX_CONTROL_MESSAGE_BYTES {
            return Err(MediaError::Budget);
        }
        let deadline = Instant::now()
            .checked_add(self.io_timeout)
            .ok_or(MediaError::Budget)?;
        self.write_all_until(frame, deadline)
    }

    /// Read one frame, bounded by the declared body length and the hard cap.
    fn recv_frame(&mut self) -> MediaResult<Vec<u8>> {
        self.recv_frame_bounded(false)
    }

    fn recv_frame_bounded(&mut self, room_only: bool) -> MediaResult<Vec<u8>> {
        if self.stopped {
            return Err(MediaError::Disconnected);
        }
        // One monotonic deadline covers the COMPLETE frame, rather than a
        // fresh timeout for every byte. A local peer cannot keep the session
        // occupied indefinitely by trickling a byte just before each timeout.
        let deadline = Instant::now()
            .checked_add(self.io_timeout)
            .ok_or(MediaError::Budget)?;
        let mut header = [0u8; SIGNALLING_WIRE_HEADER_BYTES];
        self.read_all_until(&mut header, deadline)?;
        if header.get(MAGIC_AT..VERSION_AT) != Some(SIGNALLING_WIRE_MAGIC)
            || u16::from_be_bytes([header[VERSION_AT], header[VERSION_AT + 1]])
                != SIGNALLING_WIRE_VERSION
        {
            return Err(MediaError::InvalidFrame);
        }
        // Reject an over-large declared body BEFORE reserving anything.
        let body_len = declared_body_len(&header).ok_or(MediaError::InvalidFrame)?;
        if room_only && !room_body_len_valid(header[KIND_AT], body_len) {
            return Err(MediaError::InvalidFrame);
        }
        if body_len > MAX_BODY_BYTES {
            return Err(MediaError::Budget);
        }
        let total = SIGNALLING_WIRE_HEADER_BYTES + body_len;
        let mut frame = Vec::new();
        frame
            .try_reserve_exact(total)
            .map_err(|_| MediaError::Budget)?;
        frame.extend_from_slice(&header);
        frame.resize(total, 0);
        self.read_all_until(&mut frame[SIGNALLING_WIRE_HEADER_BYTES..], deadline)?;
        Ok(frame)
    }

    fn read_all_until(&mut self, mut buffer: &mut [u8], deadline: Instant) -> MediaResult<()> {
        while !buffer.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(MediaError::Disconnected);
            }
            self.stream
                .set_read_timeout(Some(remaining))
                .map_err(|_| MediaError::Transport)?;
            match self.stream.read(buffer) {
                Ok(0) => return Err(MediaError::InvalidFrame), // closed mid-frame
                Ok(read) => {
                    let (_, rest) = buffer.split_at_mut(read);
                    buffer = rest;
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock
                        || error.kind() == ErrorKind::TimedOut =>
                {
                    return Err(MediaError::Disconnected);
                }
                Err(_) => return Err(MediaError::Transport),
            }
        }
        Ok(())
    }

    fn write_all_until(&mut self, mut buffer: &[u8], deadline: Instant) -> MediaResult<()> {
        while !buffer.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(MediaError::Disconnected);
            }
            self.stream
                .set_write_timeout(Some(remaining))
                .map_err(|_| MediaError::Transport)?;
            match self.stream.write(buffer) {
                Ok(0) => return Err(MediaError::Transport),
                Ok(written) => {
                    let (_, rest) = buffer.split_at(written);
                    buffer = rest;
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock
                        || error.kind() == ErrorKind::TimedOut =>
                {
                    return Err(MediaError::Disconnected);
                }
                Err(_) => return Err(MediaError::Transport),
            }
        }
        Ok(())
    }
}

impl Drop for ControlStream {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Big-endian `body_len` at its fixed offset, or `None` if `bytes` is not a
/// full header. Pure and allocation-free.
fn declared_body_len(bytes: &[u8]) -> Option<usize> {
    let field: [u8; 4] = bytes.get(BODY_LEN_AT..BODY_LEN_AT + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(field) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{NativeIdentity, SessionScope, answer, initiate};
    use crate::discovery::{
        AnnouncementPolicy, AuthenticatedVoiceMembership, StreamAnnounce, StreamDirectory,
        StreamStop, VoiceRoom, WatchReplay, WatchRequest,
    };
    use crate::invite::{InvitePolicy, InviteRegistry, TRACK_SCREEN_VIDEO};
    use std::io::Write as _;

    /// Generous enough for loopback; short enough that a bug cannot hang CI.
    const IO_TIMEOUT: Duration = Duration::from_secs(3);

    fn real_offer_frame() -> Vec<u8> {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [1; 16],
            call: [2; 16],
            generation: 1,
            epoch: 1,
            initiator: alice.binding().peer,
            responder: bob.binding().peer,
        };
        let (offer, _pending) = initiate(&alice, bob.binding(), scope).unwrap();
        SignallingMessage::KeyOffer(offer).to_wire().unwrap()
    }

    /// One listener, one client. The client writes exactly `raw` and closes, so
    /// every deterministic corruption case terminates.
    fn exchange_raw(raw: &[u8], timeout: Duration) -> MediaResult<SignallingMessage> {
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let server = std::thread::spawn(move || -> MediaResult<SignallingMessage> {
            let mut stream = listener.accept(timeout)?;
            stream.recv()
        });
        let mut client = ControlStream::connect_loopback(addr, timeout).unwrap();
        client.stream.write_all(raw).unwrap();
        client.stream.flush().unwrap();
        drop(client);
        server.join().unwrap()
    }

    #[test]
    fn loopback_stream_roundtrips_a_signed_offer_and_answer() {
        let alice = NativeIdentity::new_ephemeral().unwrap();
        let bob = NativeIdentity::new_ephemeral().unwrap();
        let scope = SessionScope {
            room: [7; 16],
            call: [8; 16],
            generation: 9,
            epoch: 10,
            initiator: alice.binding().peer,
            responder: bob.binding().peer,
        };
        let alice_binding = alice.binding();
        let (offer, pending) = initiate(&alice, bob.binding(), scope).unwrap();

        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let server = std::thread::spawn(move || -> MediaResult<()> {
            let mut stream = listener.accept(IO_TIMEOUT)?;
            let offer = match stream.recv()? {
                SignallingMessage::KeyOffer(offer) => offer,
                _ => return Err(MediaError::InvalidFrame),
            };
            // Decode first, then authenticate against the independently pinned
            // Alice. The transport itself trusted nothing.
            let (reply, _keys) = answer(&bob, alice_binding, scope, &offer)?;
            stream.send(&SignallingMessage::KeyAnswer(reply))
        });

        let mut client = ControlStream::connect_loopback(addr, IO_TIMEOUT).unwrap();
        client.send(&SignallingMessage::KeyOffer(offer)).unwrap();
        let reply = match client.recv().unwrap() {
            SignallingMessage::KeyAnswer(reply) => reply,
            _ => panic!("expected a key answer"),
        };
        // Verification happens here, against Bob's out-of-band pin.
        let _keys = pending.finish(&reply).unwrap();
        server.join().unwrap().unwrap();
        client.stop();
    }

    #[test]
    fn corrupt_declared_lengths_fail_closed_before_allocation() {
        let frame = real_offer_frame();
        let mut header = [0u8; SIGNALLING_WIRE_HEADER_BYTES];
        header.copy_from_slice(&frame[..SIGNALLING_WIRE_HEADER_BYTES]);

        // (1) Declared body far beyond the cap: Budget, before any reserve.
        let mut oversize = header;
        oversize[BODY_LEN_AT..BODY_LEN_AT + 4]
            .copy_from_slice(&u32::try_from(MAX_BODY_BYTES + 1).unwrap().to_be_bytes());
        assert_eq!(
            exchange_raw(&oversize, IO_TIMEOUT).err(),
            Some(MediaError::Budget)
        );

        // (2) Declared body zero: a valid header that cannot decode as a body.
        let mut zero = header;
        zero[BODY_LEN_AT..BODY_LEN_AT + 4].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            exchange_raw(&zero, IO_TIMEOUT).err(),
            Some(MediaError::InvalidFrame)
        );

        // (3) Declared body three: a body that is structurally too short.
        let mut tiny = header.to_vec();
        tiny[BODY_LEN_AT..BODY_LEN_AT + 4].copy_from_slice(&3u32.to_be_bytes());
        tiny.extend_from_slice(&[0, 1, 2]);
        assert_eq!(
            exchange_raw(&tiny, IO_TIMEOUT).err(),
            Some(MediaError::InvalidFrame)
        );
    }

    #[test]
    fn wrong_magic_and_version_fail_closed() {
        let frame = real_offer_frame();
        let mut header = [0u8; SIGNALLING_WIRE_HEADER_BYTES];
        header.copy_from_slice(&frame[..SIGNALLING_WIRE_HEADER_BYTES]);

        // A four-byte magic that is not DNW1 (here, the unrelated Argon tag).
        let mut magic = header;
        magic[MAGIC_AT..VERSION_AT].copy_from_slice(b"ARGN");
        assert_eq!(
            exchange_raw(&magic, IO_TIMEOUT).err(),
            Some(MediaError::InvalidFrame)
        );

        let mut version = header;
        version[VERSION_AT..VERSION_AT + 2]
            .copy_from_slice(&(SIGNALLING_WIRE_VERSION + 1).to_be_bytes());
        assert_eq!(
            exchange_raw(&version, IO_TIMEOUT).err(),
            Some(MediaError::InvalidFrame)
        );
    }

    #[test]
    fn truncated_frames_are_invalid_and_never_hang() {
        let frame = real_offer_frame();

        // Header torn before its fixed eleven bytes.
        assert_eq!(
            exchange_raw(&frame[..3], IO_TIMEOUT).err(),
            Some(MediaError::InvalidFrame)
        );
        assert_eq!(
            exchange_raw(&frame[..7], IO_TIMEOUT).err(),
            Some(MediaError::InvalidFrame)
        );

        // Header complete, but the peer closes five bytes into the body.
        let cut = SIGNALLING_WIRE_HEADER_BYTES + 5;
        assert_eq!(
            exchange_raw(&frame[..cut], IO_TIMEOUT).err(),
            Some(MediaError::InvalidFrame)
        );
    }

    #[test]
    fn stalled_body_exhausts_the_read_timeout() {
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let timeout = Duration::from_millis(400);
        let server = std::thread::spawn(move || -> MediaResult<SignallingMessage> {
            let mut stream = listener.accept(timeout)?;
            stream.recv()
        });
        let frame = real_offer_frame();
        let cut = SIGNALLING_WIRE_HEADER_BYTES + 5;
        let mut client = ControlStream::connect_loopback(addr, timeout).unwrap();
        client.stream.write_all(&frame[..cut]).unwrap();
        client.stream.flush().unwrap();
        // Hold the connection open past the server's read deadline.
        std::thread::sleep(Duration::from_millis(900));
        assert_eq!(server.join().unwrap().err(), Some(MediaError::Disconnected));
        client.stop();
    }

    #[test]
    fn non_loopback_addresses_are_refused_without_a_syscall() {
        let routable: SocketAddr = "192.0.2.1:9".parse().unwrap();
        assert_eq!(
            ControlListener::bind_loopback(routable).err(),
            Some(MediaError::InvalidState)
        );
        assert_eq!(
            ControlStream::connect_loopback(routable, IO_TIMEOUT).err(),
            Some(MediaError::InvalidState)
        );
    }

    #[test]
    fn signed_stream_announcement_crosses_tcp_but_does_not_grant_watch_permission() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let room = VoiceRoom {
            guild: 111,
            channel: 222,
            room: [3; 16],
            call: [4; 16],
            generation: 5,
            epoch: 7,
        };
        let announce = StreamAnnounce::issue(
            &host,
            room,
            500,
            crate::invite::TRACK_SCREEN_VIDEO,
            100,
            200,
        )
        .unwrap();
        let pinned = host.binding();
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr();
        let server = std::thread::spawn(move || {
            let mut stream = listener.accept(IO_TIMEOUT).unwrap();
            match stream.recv_room().unwrap() {
                RoomSignallingMessage::StreamAnnounce(a) => {
                    a.verify(
                        AnnouncementPolicy {
                            room,
                            streamer_user: 500,
                            pinned_host: pinned,
                        },
                        150,
                    )
                    .unwrap();
                }
                _ => panic!("unexpected room signal"),
            }
        });
        let mut client = ControlStream::connect_loopback(address, IO_TIMEOUT).unwrap();
        client
            .send_room(&RoomSignallingMessage::StreamAnnounce(announce))
            .unwrap();
        client.stop();
        server.join().unwrap();
    }

    #[test]
    fn room_tcp_rejects_wrong_declared_size_before_reading_body() {
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr();
        let server = std::thread::spawn(move || {
            let mut stream = listener.accept(IO_TIMEOUT).unwrap();
            stream.recv_room().err()
        });
        let mut client = ControlStream::connect_loopback(address, IO_TIMEOUT).unwrap();
        let mut header = [0u8; SIGNALLING_WIRE_HEADER_BYTES];
        header[0..4].copy_from_slice(SIGNALLING_WIRE_MAGIC);
        header[4..6].copy_from_slice(&SIGNALLING_WIRE_VERSION.to_be_bytes());
        header[KIND_AT] = 4;
        header[BODY_LEN_AT..BODY_LEN_AT + 4].copy_from_slice(&50_000u32.to_be_bytes());
        client.stream.write_all(&header).unwrap();
        assert_eq!(server.join().unwrap(), Some(MediaError::InvalidFrame));
        client.stop();
    }

    #[test]
    fn signed_stop_is_transportable_over_loopback_and_clears_presence() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let room = VoiceRoom {
            guild: 111,
            channel: 222,
            room: [3; 16],
            call: [4; 16],
            generation: 5,
            epoch: 7,
        };
        let announce = StreamAnnounce::issue(
            &host,
            room,
            500,
            crate::invite::TRACK_SCREEN_VIDEO,
            100,
            200,
        )
        .unwrap();
        let verified = announce
            .verify(
                AnnouncementPolicy {
                    room,
                    streamer_user: 500,
                    pinned_host: host.binding(),
                },
                150,
            )
            .unwrap();
        let stop = StreamStop::issue(&host, &verified, 160).unwrap();
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr();
        let receiver = std::thread::spawn(move || {
            let mut connection = listener.accept(IO_TIMEOUT).unwrap();
            let received = match connection.recv_room().unwrap() {
                RoomSignallingMessage::StreamStop(value) => value,
                _ => panic!("expected signed stream stop"),
            };
            let mut directory = StreamDirectory::default();
            directory.observe(verified.clone(), 150).unwrap();
            directory.stop(&received, 161).unwrap();
            assert_eq!(directory.len(), 0);
            assert_eq!(
                directory.observe(verified, 162).err(),
                Some(MediaError::Replay)
            );
        });
        let mut connection = ControlStream::connect_loopback(address, IO_TIMEOUT).unwrap();
        connection
            .send_room(&RoomSignallingMessage::StreamStop(stop))
            .unwrap();
        connection.stop();
        receiver.join().unwrap();
    }

    #[test]
    fn automatic_discovery_watch_ticket_and_stop_roundtrip_over_tcp() {
        // These users/roster are synthetic and supplied by this test, NOT by
        // AppState.voice_participants or the real Discord DAVE voice session.
        struct TestCall {
            room: VoiceRoom,
            host: [u8; 32],
            viewer: [u8; 32],
        }
        impl AuthenticatedVoiceMembership for TestCall {
            fn confirms(&self, room: VoiceRoom, user: u64, peer: [u8; 32]) -> bool {
                room == self.room
                    && ((user == 500 && peer == self.host) || (user == 600 && peer == self.viewer))
            }
        }
        let room = VoiceRoom {
            guild: 111,
            channel: 222,
            room: [3; 16],
            call: [4; 16],
            generation: 9,
            epoch: 10,
        };
        let streamer = NativeIdentity::new_ephemeral().unwrap();
        let watcher = NativeIdentity::new_ephemeral().unwrap();
        let trusted_host = streamer.binding();
        let trusted_watcher = watcher.binding();
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr();
        let server = std::thread::spawn(move || {
            let membership = TestCall {
                room,
                host: trusted_host.peer,
                viewer: trusted_watcher.peer,
            };
            let mut connection = listener.accept(IO_TIMEOUT).unwrap();
            let signed =
                StreamAnnounce::issue(&streamer, room, 500, TRACK_SCREEN_VIDEO, 100, 220).unwrap();
            let verified = signed
                .verify(
                    AnnouncementPolicy {
                        room,
                        streamer_user: 500,
                        pinned_host: trusted_host,
                    },
                    140,
                )
                .unwrap();
            connection
                .send_room(&RoomSignallingMessage::StreamAnnounce(signed))
                .unwrap();
            let watch = match connection.recv_room().unwrap() {
                RoomSignallingMessage::WatchRequest(watch) => watch,
                _ => panic!("expected automatic WatchRequest"),
            };
            let admission = watch
                .verify(
                    &verified,
                    trusted_watcher,
                    150,
                    &membership,
                    &mut WatchReplay::default(),
                )
                .unwrap();
            let ticket = admission
                .issue_ticket(&streamer, &membership, 155, 185)
                .unwrap();
            assert_eq!(ticket.expected_guest, Some(trusted_watcher.peer));
            assert_eq!(
                connection.send_room(&RoomSignallingMessage::TargetedTicket(ticket.clone())),
                Err(MediaError::InvalidState)
            );
            connection.send_targeted_ticket(&ticket).unwrap();
            let stop = StreamStop::issue(&streamer, &verified, 160).unwrap();
            connection
                .send_room(&RoomSignallingMessage::StreamStop(stop))
                .unwrap();
        });
        let mut connection = ControlStream::connect_loopback(address, IO_TIMEOUT).unwrap();
        let announcement = match connection.recv_room().unwrap() {
            RoomSignallingMessage::StreamAnnounce(msg) => msg,
            _ => panic!("expected StreamAnnounce"),
        };
        let verified = announcement
            .verify(
                AnnouncementPolicy {
                    room,
                    streamer_user: 500,
                    pinned_host: trusted_host,
                },
                140,
            )
            .unwrap();
        let watch =
            WatchRequest::issue(&watcher, &verified, 600, TRACK_SCREEN_VIDEO, 145, 205).unwrap();
        connection
            .send_room(&RoomSignallingMessage::WatchRequest(watch))
            .unwrap();
        let ticket = connection.recv_targeted_ticket().unwrap();
        ticket
            .verify_for_stream(
                InvitePolicy {
                    pinned_host: trusted_host,
                    local_guest: trusted_watcher.peer,
                    room: room.room,
                    call: room.call,
                    generation: room.generation,
                    requested_tracks: TRACK_SCREEN_VIDEO,
                },
                verified.stream_binding(),
                600,
                170,
                &mut InviteRegistry::default(),
            )
            .unwrap();
        let stop = match connection.recv_room().unwrap() {
            RoomSignallingMessage::StreamStop(stop) => stop,
            _ => panic!("expected StreamStop"),
        };
        let mut directory = StreamDirectory::default();
        directory.observe(verified.clone(), 150).unwrap();
        directory.stop(&stop, 170).unwrap();
        assert_eq!(
            directory.observe(verified, 171).err(),
            Some(MediaError::Replay)
        );
        connection.stop();
        server.join().unwrap();
    }
}
