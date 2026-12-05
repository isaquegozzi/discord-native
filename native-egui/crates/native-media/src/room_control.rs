//! Per-channel, loopback, **authenticated** room control built on the existing
//! canonical **DNW1** envelopes (`crate::signalling_wire::RoomSignallingMessage`)
//! and the loopback transport in `crate::local_control`.
//!
//! # What this adds over `local_control`
//!
//! `local_control` moves bytes and performs *structural* decoding. It pins
//! nothing and deliberately refuses to be an authenticator. This module is the
//! missing *policy* layer for one voice channel:
//!
//! * a `RoomControl` is bound, at construction, to exactly one caller-supplied
//!   [`VoiceRoom`]; every decoded room message whose scope does not equal that
//!   room is refused before it can mutate any state;
//! * every receive method demands independent, caller-owned trust inputs
//!   ([`AnnouncementPolicy`], a pinned [`PeerBinding`], an
//!   [`AuthenticatedVoiceMembership`]) and caller-owned anti-replay state
//!   ([`WatchReplay`], [`InviteRegistry`]);
//! * a [`ChannelDirectory`] keeps one channel's verified presence and signed
//!   stop tombstones across control-connection reconnects;
//! * a [`TicketChannel`] carries the per-viewer admission ticket on its own
//!   one-to-one connection, never on the room broadcast channel.
//!
//! # The network is not an identity
//!
//! The socket is a **byte pipe**. `RoomControl::accept` will happily accept a
//! connection from any local process, and that is intentional: the TCP source
//! address is never consulted for trust. `peer_addr` is exposed for diagnostics
//! only and its documentation forbids identity use. Identity is proven *after*
//! decoding:
//!
//! | message | trust anchor (all supplied by the caller) |
//! | --- | --- |
//! | `StreamAnnounce` | pinned `PeerBinding` **or** `AuthenticatedVoiceMembership::confirms(room, streamer_user, peer)` |
//! | `WatchRequest` | pinned viewer `PeerBinding` + membership proof for host **and** viewer |
//! | `StreamStop` | the host `PeerBinding` already pinned inside the verified announcement |
//! | `TargetedTicket` | pinned host `PeerBinding` + local guest + exact scope + `InviteRegistry` |
//!
//! A signing key that arrives inside a decoded message is a *candidate* and is
//! never accepted unless it is anchored on one of the trusted inputs above
//! (in particular the membership-anchored path still requires
//! `PeerBinding::verify()`, so the embedded key must hash to the confirmed peer).
//!
//! # Bounds
//!
//! One room frame is bounded by [`MAX_ROOM_MESSAGE_BYTES`]; the transport
//! rejects an over-large *declared* body before allocating it and refuses
//! unknown kinds immediately after the fixed header. Every read/write is bounded
//! by the `timeout` handed to `accept`/`connect`, applied to the whole frame, so
//! a trickling peer cannot hold the session open.
//!
//! # Offline by construction
//!
//! Nothing here dials, listens or allocates at load time. Constructors only run
//! when the caller explicitly calls them, and `local_control` refuses any
//! non-loopback address before the syscall. There is no Discord endpoint, no
//! device capture and no account use.
//!
//! # Integration
//!
//! The crate root must add the module once, before these APIs are reachable:
//!
//! ```text
//! pub mod room_control;   // in crates/native-media/src/lib.rs
//! ```
//!
//! A minimal host/viewer flow (also exercised by the module tests and by
//! `tests/room_control_security.rs`) is:
//!
//! ```text
//! host:   RoomControl::accept(&listener, room, timeout)
//!         publish_announce(&announce, policy, now, &mut directory)
//!         receive_watch(&verified, &directory, pinned_viewer, now, &membership, &mut replay)
//!         admit(&watch, &verified, &directory, &identity, &membership, issued, expires)
//!         TicketChannel::accept(&ticket_listener, room, timeout).send(&ticket)
//!         publish_stop(&stop, now, &mut directory)
//! viewer: RoomControl::connect(addr, room, timeout)
//!         receive_announce(policy, now, &mut directory)
//!         request_watch(&identity, &verified, &directory, viewer_user, tracks, issued, expires)
//!         TicketChannel::connect(ticket_addr, room, timeout)
//!             .receive(invite_policy, &verified, &directory, viewer_user, load_current_membership, now, &mut registry)
//!         receive_stop(now, &mut directory)
//! ```

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::contract::{MediaError, MediaResult};
use crate::crypto::{NativeIdentity, PeerBinding};
use crate::discovery::{
    AnnouncedStream, AnnouncementPolicy, AuthenticatedVoiceMembership, StreamAnnounce,
    StreamDirectory, StreamStop, VerifiedAnnouncement, VerifiedWatch, VoiceRoom, WatchReplay,
    WatchRequest,
};
use crate::invite::{InvitePolicy, InviteRegistry, SignedInvite, VerifiedInvite};
use crate::local_control::{ControlListener, ControlStream, MAX_CONTROL_MESSAGE_BYTES};
use crate::signalling_wire::RoomSignallingMessage;

/// Hard ceiling for one whole room-control frame, header included. Re-exported
/// so an integrator can bound a queue or a test without importing the transport
/// module. `local_control` enforces the same number on the wire.
pub const MAX_ROOM_MESSAGE_BYTES: usize = MAX_CONTROL_MESSAGE_BYTES;

/// Long-lived, **per-channel** presence directory.
///
/// One instance belongs to one authenticated voice channel and should be kept
/// alive across control-connection reconnects. It stores only announcements
/// that were already verified against a trusted identity, and it keeps signed
/// stop tombstones, so a replayed announcement cannot resurrect a stream that
/// the host stopped.
///
/// `observe` additionally refuses any verified announcement whose room is not
/// the exact room this directory was created for. An epoch/generation change is
/// an explicit `reset` to a DISTINCT, authenticated scope. Recycling the same
/// scope would erase signed-stop tombstones and permit replay.
#[derive(Clone)]
pub struct ChannelDirectory {
    room: VoiceRoom,
    streams: StreamDirectory,
    /// Never revisit a retired scope: otherwise A -> B -> A erases A's
    /// signed-stop tombstones and accepts cached A announcements again.
    previous_scopes: Vec<VoiceRoom>,
    /// A cleared session is terminal until a different call/epoch is supplied.
    /// Clearing while retaining the same scope may not resurrect old packets.
    retired: bool,
}

impl ChannelDirectory {
    /// Create a directory bound to one valid voice room. An invalid room (zero
    /// guild/channel/room/call/generation/epoch) is refused.
    pub fn new(room: VoiceRoom) -> MediaResult<Self> {
        if !room.valid() {
            return Err(MediaError::InvalidState);
        }
        Ok(Self {
            room,
            streams: StreamDirectory::default(),
            previous_scopes: Vec::new(),
            retired: false,
        })
    }

    /// The room this directory is currently bound to.
    pub fn room(&self) -> VoiceRoom {
        self.room
    }

    /// Number of live (non-stopped, non-expired-as-observed) streams.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.len() == 0
    }

    /// Move to a NEW authenticated call/epoch. When the call identity is
    /// unchanged, revisions must advance monotonically: going backwards would
    /// erase a Stop tombstone and replay an announcement from a prior epoch.
    /// A different call identity must be independently authenticated by the
    /// caller; this directory cannot infer its trust from the new identifier.
    /// An invalid/same-scope reset must leave state untouched.
    pub fn reset(&mut self, room: VoiceRoom) -> MediaResult<()> {
        if !room.valid()
            || room == self.room
            || (room.guild == self.room.guild
                && room.channel == self.room.channel
                && room.room == self.room.room
                && room.call == self.room.call
                && (room.generation, room.epoch) <= (self.room.generation, self.room.epoch))
        {
            return Err(MediaError::InvalidState);
        }
        if self.previous_scopes.len() >= 1024 {
            return Err(MediaError::Budget);
        }
        self.previous_scopes.push(self.room);
        self.streams.clear();
        self.room = room;
        self.retired = false;
        Ok(())
    }

    /// Admit a presence announcement only after the caller verified it against
    /// an independently pinned host (`StreamAnnounce::verify`). The
    /// announcement must belong to this exact channel; anything else is refused
    /// without touching stored state.
    pub fn observe(&mut self, verified: VerifiedAnnouncement, now: u64) -> MediaResult<()> {
        if self.retired || verified.room() != self.room {
            return Err(MediaError::Unauthenticated);
        }
        self.streams.observe(verified, now)
    }

    /// Current live streams visible for this room at `now`.
    pub fn visible(&self, now: u64) -> Vec<AnnouncedStream> {
        if self.retired { Vec::new() } else { self.streams.visible(self.room, now) }
    }

    /// True only while this exact signed announcement remains active in this
    /// channel. A stop, reset, expiry or signed refresh invalidates older
    /// `VerifiedAnnouncement` handles held by the caller.
    pub fn contains_current(&self, announcement: &VerifiedAnnouncement, now: u64) -> bool {
        !self.retired && announcement.room() == self.room && self.streams.contains_current(announcement, now)
    }

    /// Apply a host-signed stop. Signature/TTL verification happens inside
    /// `StreamDirectory`, so a forged stop changes nothing. A stop whose room
    /// does not match this directory is refused first.
    pub fn stop(&mut self, stop: &StreamStop, now: u64) -> MediaResult<()> {
        if self.retired || stop.room != self.room {
            return Err(MediaError::Unauthenticated);
        }
        self.streams.stop(stop, now)
    }

    /// Retire the current session. A revoked or disconnected room may never
    /// accept new announcements with the same identifiers, even if its Stop
    /// tombstones have been cleared. `reset` requires a different VoiceRoom.
    pub fn clear(&mut self) {
        self.streams.clear();
        self.retired = true;
    }
}

/// One loopback room-control connection dedicated to exactly one [`VoiceRoom`].
///
/// The connection is full-duplex: a host uses `publish_*` while a viewer uses
/// `receive_announce`/`request_watch`, and vice versa for `receive_watch`. The
/// socket itself proves nothing; every method that consumes a message requires
/// caller-owned trust and anti-replay state.
pub struct RoomControl {
    stream: ControlStream,
    room: VoiceRoom,
}

impl RoomControl {
    /// Accept one loopback connection and bind it to `room`. The accepted peer
    /// address is never treated as an identity.
    pub fn accept(
        listener: &ControlListener,
        room: VoiceRoom,
        timeout: Duration,
    ) -> MediaResult<Self> {
        if !room.valid() {
            return Err(MediaError::InvalidState);
        }
        let stream = listener.accept(timeout)?;
        Ok(Self { stream, room })
    }

    /// Dial one loopback control listener and bind the connection to `room`. A
    /// non-loopback address is refused by the transport before any syscall.
    pub fn connect(addr: SocketAddr, room: VoiceRoom, timeout: Duration) -> MediaResult<Self> {
        if !room.valid() {
            return Err(MediaError::InvalidState);
        }
        let stream = ControlStream::connect_loopback(addr, timeout)?;
        Ok(Self { stream, room })
    }

    /// The authenticated room this connection is bound to.
    pub fn room(&self) -> VoiceRoom {
        self.room
    }

    /// Diagnostic only: the loopback peer address of this connection. This is
    /// **not** an identity and MUST NOT be used to authorize an announcement, a
    /// watch, a ticket or a stop. Trust always comes from the caller-supplied
    /// policy passed to the receive methods.
    pub fn peer_addr(&self) -> MediaResult<SocketAddr> {
        self.stream.peer_addr()
    }

    /// Close the connection in both directions. Idempotent.
    pub fn stop(&mut self) {
        self.stream.stop();
    }

    /// Publish a signed announcement that the caller has *not* yet trusted.
    ///
    /// `announce` is verified against `policy` (which pins host, room and
    /// streamer user), validated on provisional directory state, then sent.
    /// Presence is committed to `directory` only after the send succeeds. The returned
    /// verified value is the only thing `request_watch`/`admit`/`publish_stop`
    /// should be fed. Re-publishing an identical announcement is idempotent;
    /// re-publishing after a stop is refused with `Replay`.
    pub fn publish_announce(
        &mut self,
        announce: &StreamAnnounce,
        policy: AnnouncementPolicy,
        now: u64,
        directory: &mut ChannelDirectory,
    ) -> MediaResult<VerifiedAnnouncement> {
        if policy.room != self.room || directory.room() != self.room {
            return Err(MediaError::Unauthenticated);
        }
        let verified = announce.verify(policy, now)?;
        // Validate on a bounded provisional directory before publishing. If
        // the TCP write fails, no local presence can outlive that failure.
        // Validating first also prevents broadcasting a rejected replay.
        let mut next = directory.clone();
        next.observe(verified.clone(), now)?;
        self.stream
            .send_room(&RoomSignallingMessage::StreamAnnounce(announce.clone()))?;
        *directory = next;
        Ok(verified)
    }

    /// Receive one announcement and verify it against a caller-pinned host.
    ///
    /// Use this when the expected streamer (and its [`PeerBinding`]) is known
    /// out of band. For a room where the streamer set is not known in advance,
    /// use [`Self::receive_announce_from_membership`].
    pub fn receive_announce(
        &mut self,
        policy: AnnouncementPolicy,
        now: u64,
        directory: &mut ChannelDirectory,
    ) -> MediaResult<VerifiedAnnouncement> {
        if policy.room != self.room || directory.room() != self.room {
            return Err(MediaError::Unauthenticated);
        }
        let announce = match self.stream.recv_room()? {
            RoomSignallingMessage::StreamAnnounce(announce) => announce,
            _ => return Err(MediaError::InvalidFrame),
        };
        let verified = announce.verify(policy, now)?;
        directory.observe(verified.clone(), now)?;
        Ok(verified)
    }

    /// Receive one announcement and anchor its host on **authenticated
    /// membership** instead of a single pre-pinned binding.
    ///
    /// The peer id embedded in the announcement is accepted only because the
    /// trusted membership confirms that exact `(room, streamer_user, peer)`
    /// triple, and the embedded signing key must still hash to that peer
    /// (`PeerBinding::verify`) before the signature is checked. This supports
    /// rooms with more than one legitimate streamer without trusting the wire.
    pub fn receive_announce_from_membership<M: AuthenticatedVoiceMembership>(
        &mut self,
        membership: &M,
        now: u64,
        directory: &mut ChannelDirectory,
    ) -> MediaResult<VerifiedAnnouncement> {
        if directory.room() != self.room {
            return Err(MediaError::Unauthenticated);
        }
        let announce = match self.stream.recv_room()? {
            RoomSignallingMessage::StreamAnnounce(announce) => announce,
            _ => return Err(MediaError::InvalidFrame),
        };
        // Reject a foreign room or a malformed binding before consulting
        // membership, so a bad message cannot probe the roster.
        if announce.room != self.room || !announce.host.verify() {
            return Err(MediaError::Unauthenticated);
        }
        if !membership.confirms(announce.room, announce.streamer_user, announce.host.peer) {
            return Err(MediaError::Unauthenticated);
        }
        let verified = announce.verify(
            AnnouncementPolicy {
                room: announce.room,
                streamer_user: announce.streamer_user,
                pinned_host: announce.host,
            },
            now,
        )?;
        directory.observe(verified.clone(), now)?;
        Ok(verified)
    }

    /// Build and send a watch request for an already-verified announcement.
    ///
    /// `viewer` signs the request; `verified` must belong to this room. The
    /// request is not admission — the host still has to authenticate it.
    /// The viewer must not send requests for a stopped, expired or replaced
    /// announcement retained in a stale UI handle.
    pub fn request_watch(
        &mut self,
        viewer: &NativeIdentity,
        verified: &VerifiedAnnouncement,
        directory: &ChannelDirectory,
        viewer_user: u64,
        tracks: u32,
        issued: u64,
        expires: u64,
    ) -> MediaResult<WatchRequest> {
        if directory.room() != self.room || !directory.contains_current(verified, issued) {
            return Err(MediaError::Unauthenticated);
        }
        let request = WatchRequest::issue(viewer, verified, viewer_user, tracks, issued, expires)?;
        self.stream
            .send_room(&RoomSignallingMessage::WatchRequest(request.clone()))?;
        Ok(request)
    }

    /// Receive and fully authenticate a watch request.
    ///
    /// `pinned_viewer` is the caller's independent pin of the requesting peer;
    /// `membership` must confirm **both** the streamer and that viewer as
    /// members of the announcement's room. `directory` must still contain
    /// this exact signed announcement (not a stopped/expired/renewed one).
    /// `replay` records the accepted
    /// `(announce_digest, viewer, nonce)` so the same request cannot be admitted
    /// twice.
    pub fn receive_watch<M: AuthenticatedVoiceMembership>(
        &mut self,
        verified: &VerifiedAnnouncement,
        directory: &ChannelDirectory,
        pinned_viewer: PeerBinding,
        now: u64,
        membership: &M,
        replay: &mut WatchReplay,
    ) -> MediaResult<VerifiedWatch> {
        if directory.room() != self.room || !directory.contains_current(verified, now) {
            return Err(MediaError::Unauthenticated);
        }
        let request = match self.stream.recv_room()? {
            RoomSignallingMessage::WatchRequest(request) => request,
            _ => return Err(MediaError::InvalidFrame),
        };
        request.verify(verified, pinned_viewer, now, membership, replay)
    }

    /// Mint one internal admission ticket for an accepted viewer.
    ///
    /// The ticket is **not** sent on this room channel (the transport refuses a
    /// targeted ticket there). Deliver it with a [`TicketChannel`]. Membership
    /// is rechecked here, so a viewer who left between watch and reply is denied.
    /// An active directory entry is also mandatory: a Stop or an epoch reset
    /// revokes admission before the ticket can be minted.
    pub fn admit<M: AuthenticatedVoiceMembership>(
        &self,
        watch: &VerifiedWatch,
        verified: &VerifiedAnnouncement,
        directory: &ChannelDirectory,
        host: &NativeIdentity,
        membership: &M,
        issued: u64,
        expires: u64,
    ) -> MediaResult<SignedInvite> {
        if watch.room() != self.room
            || !watch.matches_announcement(verified)
            || directory.room() != self.room
            || !directory.contains_current(verified, issued)
        {
            return Err(MediaError::Unauthenticated);
        }
        watch.issue_ticket(host, membership, issued, expires)
    }

    /// Publish the host's signed stop. This clears local presence (and installs
    /// a tombstone) before the bytes are sent, so a transport failure cannot
    /// leave the publisher believing it is still live.
    pub fn publish_stop(
        &mut self,
        stop: &StreamStop,
        now: u64,
        directory: &mut ChannelDirectory,
    ) -> MediaResult<()> {
        if stop.room != self.room || directory.room() != self.room {
            return Err(MediaError::Unauthenticated);
        }
        directory.stop(stop, now)?;
        self.stream
            .send_room(&RoomSignallingMessage::StreamStop(stop.clone()))
    }

    /// Receive and apply a host-signed stop. The stop is verified against the
    /// announcement already stored (and pinned) in `directory`; a forged or
    /// cross-room stop changes nothing.
    pub fn receive_stop(
        &mut self,
        now: u64,
        directory: &mut ChannelDirectory,
    ) -> MediaResult<StreamStop> {
        if directory.room() != self.room {
            return Err(MediaError::Unauthenticated);
        }
        let stop = match self.stream.recv_room()? {
            RoomSignallingMessage::StreamStop(stop) => stop,
            _ => return Err(MediaError::InvalidFrame),
        };
        if stop.room != self.room {
            return Err(MediaError::Unauthenticated);
        }
        directory.stop(&stop, now)?;
        Ok(stop)
    }
}

/// A one-to-one loopback control connection whose sole purpose is to deliver one
/// signed per-viewer admission ticket.
///
/// It MUST only be opened after the host authenticated the viewer's membership,
/// and it MUST NOT be used as a room broadcast channel: a targeted ticket is
/// bound to one guest and must never be visible to the room.
pub struct TicketChannel {
    stream: ControlStream,
    room: VoiceRoom,
}

impl TicketChannel {
    /// Accept the viewer's one-to-one ticket connection.
    pub fn accept(
        listener: &ControlListener,
        room: VoiceRoom,
        timeout: Duration,
    ) -> MediaResult<Self> {
        if !room.valid() {
            return Err(MediaError::InvalidState);
        }
        let stream = listener.accept(timeout)?;
        Ok(Self { stream, room })
    }

    /// Dial the host's one-to-one ticket connection.
    pub fn connect(addr: SocketAddr, room: VoiceRoom, timeout: Duration) -> MediaResult<Self> {
        if !room.valid() {
            return Err(MediaError::InvalidState);
        }
        let stream = ControlStream::connect_loopback(addr, timeout)?;
        Ok(Self { stream, room })
    }

    /// The room this ticket channel is bound to.
    pub fn room(&self) -> VoiceRoom {
        self.room
    }

    /// Close the connection in both directions. Idempotent.
    pub fn stop(&mut self) {
        self.stream.stop();
    }

    /// Send one targeted ticket. Its scope must equal this channel's room and
    /// it must name one specific guest. A broadcast ticket is refused.
    pub fn send(&mut self, ticket: &SignedInvite) -> MediaResult<()> {
        if ticket.room != self.room.room
            || ticket.call != self.room.call
            || ticket.generation != self.room.generation
            || ticket.expected_guest.is_none()
        {
            return Err(MediaError::Unauthenticated);
        }
        self.stream.send_targeted_ticket(ticket)
    }

    /// Receive one targeted ticket only while the original stream remains
    /// current and the host AND intended viewer still hold authenticated
    /// membership. This is not merely an Ed25519 signature check: signed
    /// tickets in flight must be refused after a signed Stop, session reset,
    /// announcement refresh or DAVE revocation. No registry nonce is consumed
    /// on an authorization failure.
    ///
    /// `viewer_user` must be obtained from the client's authenticated session,
    /// not from an untrusted ticket or display roster.
    ///
    /// `load_current_membership` must query the authenticated authority on
    /// *every invocation*, including the call AFTER the blocking socket read.
    /// It returns an owned membership snapshot, so preflight and final admission
    /// cannot accidentally consult the same borrowed pre-read snapshot. If the
    /// authority is unavailable or cannot establish both bindings, fail closed.
    /// A closure that only clones a cached, outdated roster is not an authority.
    pub fn receive<M, F>(
        &mut self,
        policy: InvitePolicy,
        verified: &VerifiedAnnouncement,
        directory: &ChannelDirectory,
        viewer_user: u64,
        mut load_current_membership: F,
        now: u64,
        registry: &mut InviteRegistry,
    ) -> MediaResult<VerifiedInvite>
    where
        M: AuthenticatedVoiceMembership,
        F: FnMut() -> MediaResult<M>,
    {
        let room = self.room;
        let is_authorized = |at: u64, membership: &M| {
            policy.room == room.room
            && policy.call == room.call
            && policy.generation == room.generation
            && directory.room() == room
            && directory.contains_current(verified, at)
            && policy.pinned_host == verified.host()
            && membership.confirms(room, verified.streamer_user(), verified.host().peer)
            && membership.confirms(room, viewer_user, policy.local_guest)
        };
        let before = load_current_membership()?;
        if !is_authorized(now, &before) {
            return Err(MediaError::Unauthenticated);
        }
        drop(before);
        // The caller's `now` describes the instant the read STARTED. A slow
        // sender cannot use a ticket that expired while we waited for bytes.
        let started = Instant::now();
        let ticket = self.stream.recv_targeted_ticket()?;
        // A caller-owned provider must fetch membership again after recv: the
        // preflight snapshot was discarded before the blocking network read.
        let after = load_current_membership()?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let received_at = now.saturating_add(elapsed_ms);
        if !is_authorized(received_at, &after) {
            return Err(MediaError::Unauthenticated);
        }
        // A signed v2 ticket is bound to the exact stream, signed announcement
        // digest and voice epoch. Timestamp/track checks remain necessary.
        if ticket.expected_guest != Some(policy.local_guest)
            || ticket.issued_at_ms < verified.issued()
            || ticket.expires_at_ms > verified.expires()
            || ticket.allowed_tracks & !verified.tracks() != 0
        {
            return Err(MediaError::Unauthenticated);
        }
        ticket.verify_for_stream(
            policy, verified.stream_binding(), viewer_user, received_at, registry,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::PeerId;
    use crate::discovery::DenyAllMembership;
    use crate::invite::TRACK_SCREEN_VIDEO;
    use crate::signalling_wire::{
        SIGNALLING_WIRE_HEADER_BYTES, SIGNALLING_WIRE_MAGIC, SIGNALLING_WIRE_VERSION,
    };
    use std::collections::BTreeSet;
    use std::io::Write as _;
    use std::net::TcpStream;

    /// Generous for loopback; short enough that a bug cannot hang CI.
    const IO_TIMEOUT: Duration = Duration::from_secs(3);
    /// Synthetic millisecond clock used by the tests.
    const NOW: u64 = 150;

    fn room() -> VoiceRoom {
        VoiceRoom {
            guild: 111,
            channel: 222,
            room: [3; 16],
            call: [4; 16],
            generation: 9,
            epoch: 10,
        }
    }

    fn other_room() -> VoiceRoom {
        let mut room = room();
        room.channel = 223;
        room
    }

    #[derive(Clone)]
    struct TestMembership {
        room: VoiceRoom,
        members: BTreeSet<(u64, PeerId)>,
    }
    impl AuthenticatedVoiceMembership for TestMembership {
        fn confirms(&self, room: VoiceRoom, user: u64, peer: PeerId) -> bool {
            room == self.room && self.members.contains(&(user, peer))
        }
    }

    /// Full, real loopback exchange: authenticated announce -> watch -> per-viewer
    /// ticket on a separate one-to-one connection -> signed stop.
    #[test]
    fn loopback_announce_watch_admit_and_stop_roundtrip() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let trusted_host = host.binding();
        let trusted_viewer = viewer.binding();
        let room = room();
        let policy = AnnouncementPolicy {
            room,
            streamer_user: 500,
            pinned_host: trusted_host,
        };
        let room_listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let ticket_listener =
            ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let room_addr = room_listener.local_addr();
        let ticket_addr = ticket_listener.local_addr();

        let server = std::thread::spawn(move || -> MediaResult<([u8; 16], u64)> {
            let members = TestMembership {
                room,
                members: BTreeSet::from([(500, trusted_host.peer), (600, trusted_viewer.peer)]),
            };
            let mut directory = ChannelDirectory::new(room)?;
            let mut control = RoomControl::accept(&room_listener, room, IO_TIMEOUT)?;

            let announce = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200)?;
            let verified = control.publish_announce(&announce, policy, NOW, &mut directory)?;
            assert_eq!(directory.len(), 1);

            let watch = control.receive_watch(
                &verified,
                &directory,
                trusted_viewer,
                NOW,
                &members,
                &mut WatchReplay::default(),
            )?;
            let ticket = control.admit(&watch, &verified, &directory, &host, &members, 150, 180)?;
            assert_eq!(ticket.expected_guest, Some(trusted_viewer.peer));

            let mut tickets = TicketChannel::accept(&ticket_listener, room, IO_TIMEOUT)?;
            tickets.send(&ticket)?;
            tickets.stop();

            let stop = StreamStop::issue(&host, &verified, 160)?;
            control.publish_stop(&stop, 160, &mut directory)?;
            assert_eq!(directory.len(), 0);
            control.stop();
            Ok((verified.stream_id(), verified.streamer_user()))
        });

        let mut directory = ChannelDirectory::new(room).unwrap();
        let mut control = RoomControl::connect(room_addr, room, IO_TIMEOUT).unwrap();
        assert_eq!(control.room(), room);
        let verified = control
            .receive_announce(policy, NOW, &mut directory)
            .unwrap();
        assert_eq!(directory.len(), 1);
        assert_eq!(directory.visible(NOW).len(), 1);

        let request = control
            .request_watch(&viewer, &verified, &directory, 600, TRACK_SCREEN_VIDEO, 120, 190)
            .unwrap();
        assert_eq!(request.tracks, TRACK_SCREEN_VIDEO);

        let invite_policy = InvitePolicy {
            pinned_host: trusted_host,
            local_guest: trusted_viewer.peer,
            room: room.room,
            call: room.call,
            generation: room.generation,
            requested_tracks: TRACK_SCREEN_VIDEO,
        };
        let mut registry = InviteRegistry::default();
        let mut tickets = TicketChannel::connect(ticket_addr, room, IO_TIMEOUT).unwrap();
        let viewers = TestMembership {
            room,
            members: BTreeSet::from([(500, trusted_host.peer), (600, trusted_viewer.peer)]),
        };
        let admitted = tickets.receive(
            invite_policy, &verified, &directory, 600, || Ok(viewers.clone()), 160, &mut registry,
        ).unwrap();
        assert_eq!(admitted.guest, trusted_viewer.peer);
        assert_eq!(registry.consumed_len(), 1);
        tickets.stop();

        let stop = control.receive_stop(161, &mut directory).unwrap();
        assert_eq!(stop.room, room);
        assert_eq!(directory.len(), 0);
        assert_eq!(directory.visible(161).len(), 0);
        control.stop();

        let (stream_id, streamer_user) = server.join().unwrap().unwrap();
        assert_eq!(streamer_user, 500);
        assert_eq!(stream_id, verified.stream_id());
    }

    /// A message for a different channel is refused by a bound connection.
    #[test]
    fn channel_refuses_an_announcement_for_another_room() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let pinned_host = host.binding();
        let bound = room();
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let server = std::thread::spawn(move || -> MediaResult<VerifiedAnnouncement> {
            let mut directory = ChannelDirectory::new(bound)?;
            let mut control = RoomControl::accept(&listener, bound, IO_TIMEOUT)?;
            // The caller's policy is for the bound room; the wire carries another.
            let policy = AnnouncementPolicy {
                room: bound,
                streamer_user: 500,
                pinned_host,
            };
            control.receive_announce(policy, NOW, &mut directory)
        });

        let announce =
            StreamAnnounce::issue(&host, other_room(), 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
        let mut client = ControlStream::connect_loopback(addr, IO_TIMEOUT).unwrap();
        client
            .send_room(&RoomSignallingMessage::StreamAnnounce(announce))
            .unwrap();
        client.stop();

        assert_eq!(
            server.join().unwrap().err(),
            Some(MediaError::Unauthenticated)
        );
    }

    /// Membership-anchored discovery accepts a confirmed streamer.
    #[test]
    fn membership_anchored_announce_accepts_a_confirmed_member() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let trusted_host = host.binding();
        let room = room();
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let server = std::thread::spawn(move || -> MediaResult<VerifiedAnnouncement> {
            let members = TestMembership {
                room,
                members: BTreeSet::from([(500, trusted_host.peer)]),
            };
            let mut directory = ChannelDirectory::new(room)?;
            let mut control = RoomControl::accept(&listener, room, IO_TIMEOUT)?;
            control.receive_announce_from_membership(&members, NOW, &mut directory)
        });

        let announce =
            StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
        let mut client = ControlStream::connect_loopback(addr, IO_TIMEOUT).unwrap();
        client
            .send_room(&RoomSignallingMessage::StreamAnnounce(announce))
            .unwrap();
        client.stop();

        let verified = server.join().unwrap().unwrap();
        assert_eq!(verified.streamer_user(), 500);
        assert_eq!(verified.host(), trusted_host);
    }

    /// Membership-anchored discovery refuses a streamer no authority confirms.
    #[test]
    fn membership_anchored_announce_refuses_an_unconfirmed_streamer() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let room = room();
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let server = std::thread::spawn(move || -> MediaResult<VerifiedAnnouncement> {
            let mut directory = ChannelDirectory::new(room)?;
            let mut control = RoomControl::accept(&listener, room, IO_TIMEOUT)?;
            control.receive_announce_from_membership(&DenyAllMembership, NOW, &mut directory)
        });

        let announce =
            StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
        let mut client = ControlStream::connect_loopback(addr, IO_TIMEOUT).unwrap();
        client
            .send_room(&RoomSignallingMessage::StreamAnnounce(announce))
            .unwrap();
        client.stop();

        assert_eq!(
            server.join().unwrap().err(),
            Some(MediaError::Unauthenticated)
        );
    }

    /// Replaying the byte-identical watch frame over the same connection fails.
    #[test]
    fn watch_request_replay_is_refused() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let trusted_host = host.binding();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let pinned_viewer = viewer.binding();
        let room = room();
        let announce =
            StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
        let verified = announce
            .verify(
                AnnouncementPolicy {
                    room,
                    streamer_user: 500,
                    pinned_host: trusted_host,
                },
                NOW,
            )
            .unwrap();
        let watch =
            WatchRequest::issue(&viewer, &verified, 600, TRACK_SCREEN_VIDEO, 120, 190).unwrap();

        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let server = std::thread::spawn(move || -> MediaResult<()> {
            let members = TestMembership {
                room,
                members: BTreeSet::from([(500, trusted_host.peer), (600, pinned_viewer.peer)]),
            };
            let mut control = RoomControl::accept(&listener, room, IO_TIMEOUT)?;
            let mut directory = ChannelDirectory::new(room)?;
            directory.observe(verified.clone(), NOW)?;
            let mut replay = WatchReplay::default();
            control.receive_watch(&verified, &directory, pinned_viewer, NOW, &members, &mut replay)?;
            control.receive_watch(&verified, &directory, pinned_viewer, NOW, &members, &mut replay)?;
            Ok(())
        });

        let mut client = ControlStream::connect_loopback(addr, IO_TIMEOUT).unwrap();
        client
            .send_room(&RoomSignallingMessage::WatchRequest(watch.clone()))
            .unwrap();
        client
            .send_room(&RoomSignallingMessage::WatchRequest(watch))
            .unwrap();
        client.stop();

        assert_eq!(server.join().unwrap().err(), Some(MediaError::Replay));
    }

    /// A signed stop clears presence and blocks resurrection of the old stream.
    #[test]
    fn stop_clears_presence_and_tombstones_resurrection() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let room = room();
        let announce =
            StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
        let verified = announce
            .verify(
                AnnouncementPolicy {
                    room,
                    streamer_user: 500,
                    pinned_host: host.binding(),
                },
                NOW,
            )
            .unwrap();
        let mut directory = ChannelDirectory::new(room).unwrap();
        directory.observe(verified.clone(), NOW).unwrap();
        assert_eq!(directory.visible(NOW).len(), 1);

        let stop = StreamStop::issue(&host, &verified, 160).unwrap();
        directory.stop(&stop, 160).unwrap();
        assert_eq!(directory.visible(160).len(), 0);
        assert_eq!(
            directory.observe(verified, 161).err(),
            Some(MediaError::Replay)
        );

        // A stop stamped for a different channel cannot touch this directory.
        let mut foreign = stop.clone();
        foreign.room.channel += 1;
        assert_eq!(
            directory.stop(&foreign, 161).err(),
            Some(MediaError::Unauthenticated)
        );
    }

    /// The authenticated viewer and signature remain valid after Stop, but
    /// neither a fresh watch nor a ticket can revive the stopped stream.
    #[test]
    fn signed_stop_revokes_watch_and_ticket_even_with_valid_membership() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let room = room();
        let members = TestMembership {
            room,
            members: BTreeSet::from([
                (500, host.binding().peer),
                (600, viewer.binding().peer),
            ]),
        };
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let _client = ControlStream::connect_loopback(listener.local_addr(), IO_TIMEOUT).unwrap();
        let mut control = RoomControl::accept(&listener, room, IO_TIMEOUT).unwrap();

        let signed = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
        let verified = signed.verify(AnnouncementPolicy {
            room,
            streamer_user: 500,
            pinned_host: host.binding(),
        }, NOW).unwrap();
        let mut directory = ChannelDirectory::new(room).unwrap();
        directory.observe(verified.clone(), NOW).unwrap();
        let request = WatchRequest::issue(
            &viewer, &verified, 600, TRACK_SCREEN_VIDEO, 120, 190,
        ).unwrap();
        let watch = request.verify(
            &verified, viewer.binding(), NOW, &members, &mut WatchReplay::default(),
        ).unwrap();
        assert!(control.admit(&watch, &verified, &directory, &host, &members, 150, 180).is_ok());

        let stop = StreamStop::issue(&host, &verified, 160).unwrap();
        directory.stop(&stop, 160).unwrap();
        assert!(!directory.contains_current(&verified, 160));
        assert_eq!(
            control.admit(&watch, &verified, &directory, &host, &members, 160, 180).err(),
            Some(MediaError::Unauthenticated)
        );
        let mut replay = WatchReplay::default();
        assert_eq!(
            control.receive_watch(
                &verified, &directory, viewer.binding(), 160, &members, &mut replay,
            ).err(),
            Some(MediaError::Unauthenticated)
        );
        assert_eq!(replay.len(), 0);

        // Reusing the SAME room would clear the tombstone and resurrect an
        // otherwise valid stopped stream. Refuse and retain the Stop evidence.
        assert_eq!(directory.reset(room).err(), Some(MediaError::InvalidState));
        assert_eq!(
            directory.observe(verified.clone(), 161).err(),
            Some(MediaError::Replay)
        );
        // Explicitly retiring an old scope must also fail closed, even after
        // the tombstone store is reclaimed.
        directory.clear();
        assert_eq!(
            directory.observe(verified.clone(), 161).err(),
            Some(MediaError::Unauthenticated)
        );
        assert!(!directory.contains_current(&verified, 160));

        // A genuinely different authenticated epoch can start its own
        // directory; packets signed for the old room remain out of scope.
        let mut next = room;
        next.epoch += 1;
        directory.reset(next).unwrap();
        assert_eq!(
            directory.observe(verified, 161).err(),
            Some(MediaError::Unauthenticated)
        );
        // A -> B -> A would otherwise wipe the tombstone created by Stop.
        // A distinct intermediate epoch does not reauthorize old pixels.
        assert_eq!(directory.reset(room).err(), Some(MediaError::InvalidState));
        assert_eq!(directory.room(), next);
        // Even an unseen lower epoch is a rollback within one call.
        let mut unseen_past = room;
        unseen_past.epoch -= 1;
        assert_eq!(
            directory.reset(unseen_past).err(),
            Some(MediaError::InvalidState)
        );
    }

    #[test]
    fn clear_without_stop_is_terminal_until_distinct_scope_and_invalid_reset_is_atomic() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let old = room();
        let announce = StreamAnnounce::issue(&host, old, 500, TRACK_SCREEN_VIDEO, 100, 200)
            .unwrap();
        let verified = announce.verify(
            AnnouncementPolicy { room: old, streamer_user: 500, pinned_host: host.binding() },
            NOW,
        ).unwrap();
        let mut directory = ChannelDirectory::new(old).unwrap();
        directory.observe(verified.clone(), NOW).unwrap();
        let mut invalid = old;
        invalid.epoch = 0;
        assert_eq!(directory.reset(invalid).err(), Some(MediaError::InvalidState));
        assert_eq!(directory.room(), old);
        assert!(directory.contains_current(&verified, NOW));

        // Network disconnect: no signed Stop necessarily arrived, but a
        // cached announcement must not restore the previous call's presence.
        directory.clear();
        assert!(directory.is_empty());
        assert!(!directory.contains_current(&verified, NOW));
        assert_eq!(directory.reset(old).err(), Some(MediaError::InvalidState));
        assert_eq!(directory.observe(verified.clone(), NOW).err(), Some(MediaError::Unauthenticated));

        let mut next = old;
        next.generation += 1;
        directory.reset(next).unwrap();
        let fresh = StreamAnnounce::issue(&host, next, 500, TRACK_SCREEN_VIDEO, 151, 230)
            .unwrap().verify(
                AnnouncementPolicy { room: next, streamer_user: 500, pinned_host: host.binding() },
                160,
            ).unwrap();
        directory.observe(fresh.clone(), 160).unwrap();
        assert!(directory.contains_current(&fresh, 160));
        assert_eq!(directory.observe(verified, 160).err(), Some(MediaError::Unauthenticated));
    }

    #[test]
    fn reset_must_not_resurrect_a_stopped_scope_after_visiting_another_epoch() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let old = room();
        let old_announce = StreamAnnounce::issue(
            &host, old, 500, TRACK_SCREEN_VIDEO, 100, 200,
        ).unwrap();
        let old_verified = old_announce.verify(
            AnnouncementPolicy { room: old, streamer_user: 500, pinned_host: host.binding() },
            150,
        ).unwrap();
        let mut directory = ChannelDirectory::new(old).unwrap();
        directory.observe(old_verified.clone(), 150).unwrap();
        directory.stop(&StreamStop::issue(&host, &old_verified, 160).unwrap(), 160).unwrap();

        let mut next = old;
        next.epoch += 1;
        directory.reset(next).unwrap();

        // A stale asynchronous reconnect must not roll back to the previous
        // scope; that would discard the Stop tombstone and admit the old
        // announcement while its signature is still valid.
        assert_eq!(directory.reset(old), Err(MediaError::InvalidState));
        assert_eq!(directory.room(), next, "invalid reset must be atomic");
        assert_eq!(
            directory.observe(old_verified, 161),
            Err(MediaError::Unauthenticated),
        );
        assert!(directory.visible(161).is_empty());
    }

    /// A ticket channel refuses a ticket whose scope is not its own room.
    #[test]
    fn ticket_channel_refuses_a_ticket_for_another_scope() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let room = room();
        let foreign = SignedInvite::issue(
            &host,
            [9; 16],
            [9; 16],
            999,
            150,
            180,
            Some(viewer.binding().peer),
            TRACK_SCREEN_VIDEO,
        )
        .unwrap();
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let server = std::thread::spawn(move || {
            let _ = TicketChannel::accept(&listener, room, IO_TIMEOUT);
        });

        let mut channel = TicketChannel::connect(addr, room, IO_TIMEOUT).unwrap();
        assert_eq!(
            channel.send(&foreign).err(),
            Some(MediaError::Unauthenticated)
        );
        channel.stop();
        server.join().unwrap();
    }

    /// A room frame that declares a body far above the cap is refused before the
    /// body is read or allocated.
    #[test]
    fn oversized_room_frame_is_refused_before_the_body() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let pinned_host = host.binding();
        let room = room();
        let listener = ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        let server = std::thread::spawn(move || -> MediaResult<VerifiedAnnouncement> {
            let mut directory = ChannelDirectory::new(room)?;
            let mut control = RoomControl::accept(&listener, room, IO_TIMEOUT)?;
            let policy = AnnouncementPolicy {
                room,
                streamer_user: 500,
                pinned_host,
            };
            control.receive_announce(policy, NOW, &mut directory)
        });

        // A DNW1 header for a StreamAnnounce (kind 4) that declares an absurd
        // body length and never sends it.
        let mut header = [0u8; SIGNALLING_WIRE_HEADER_BYTES];
        header[0..4].copy_from_slice(SIGNALLING_WIRE_MAGIC);
        header[4..6].copy_from_slice(&SIGNALLING_WIRE_VERSION.to_be_bytes());
        header[6] = 4;
        header[7..11].copy_from_slice(&u32::MAX.to_be_bytes());
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.write_all(&header).unwrap();
        raw.flush().unwrap();
        drop(raw);

        assert_eq!(server.join().unwrap().err(), Some(MediaError::InvalidFrame));
    }
}
