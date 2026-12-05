//! Admission of Native media control delivered by Core's verified relay.
//!
//! `SignallingClient::poll_verified` authenticates the delivery sender against
//! the issuer and current DAVE participation. This adapter additionally
//! verifies the exact signed media announcement/watch/ticket/stop, binds every
//! object to one Native voice room and retains replay/Stop state. No socket,
//! codec, device or OAuth identity is created here.
//!
//! Callers MUST re-read authenticated membership immediately after the relay
//! await and provide that fresh authority here. Passing an untrusted UI roster
//! or constructing `VerifiedRelayDelivery` from arbitrary bytes is invalid.
//! Successful control admission is NOT proof of an active media transport.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
};

use discord_native_media::{
    contract::{MediaError, MediaKey, MediaResult, TrackKind},
    crypto::{NativeIdentity, PeerBinding, SessionScope},
    discovery::{
        AnnouncementPolicy, AuthenticatedVoiceMembership, StreamAnnounce, StreamStop,
        VerifiedAnnouncement, VerifiedWatch, VoiceRoom, WatchLeaveReplay, WatchReplay, WatchRequest,
        MAX_DISCOVERED_STREAMS,
    },
    invite::{
        InvitePolicy, InviteRegistry, SignedInvite, VerifiedInvite,
        STREAM_INVITE_VERSION, TRACK_CAMERA_VIDEO, TRACK_MICROPHONE,
        TRACK_SCREEN_VIDEO, TRACK_SYSTEM_AUDIO,
    },
    pipeline::PipelineRole,
    room_control::ChannelDirectory,
    signalling_wire::{RoomSignallingMessage, SignallingMessage},
};

use crate::signalling_client::VerifiedRelayDelivery;
use crate::{
    native_media_runtime::{
        AuthenticatedCoreMediaAuthority, CoreMediaCapability,
        MediaRequestKey, MediaSessionKey,
    },
    voice_identity::{BindingSession, NativeBindingAuthority},
};

/// One authoritative Native room scope. Stop tombstones and consumed ticket
/// nonces remain for its lifetime; old scopes are never accepted by reset.
pub struct MediaRelayRoom {
    room: VoiceRoom,
    directory: ChannelDirectory,
    active: BTreeMap<[u8; 16], VerifiedAnnouncement>,
    watch_replay: WatchReplay,
    ticket_replay: InviteRegistry,
    retired: bool,
}

/// Signed announcement prepared for relay delivery, but NOT yet visible.
/// Dropping this after a failed/cancelled HTTP send creates no ghost stream.
pub struct PreparedAnnouncement {
    verified: VerifiedAnnouncement,
    wire: Vec<u8>,
}
impl PreparedAnnouncement {
    pub fn wire(&self) -> &[u8] { &self.wire }
    pub fn stream(&self) -> &VerifiedAnnouncement { &self.verified }
}

impl MediaRelayRoom {
    pub fn new(room: VoiceRoom) -> MediaResult<Self> {
        Ok(Self {
            room,
            directory: ChannelDirectory::new(room)?,
            active: BTreeMap::new(),
            watch_replay: WatchReplay::default(),
            ticket_replay: InviteRegistry::default(),
            retired: false,
        })
    }

    pub fn room(&self) -> VoiceRoom { self.room }

    pub(crate) fn current(&self, stream: &VerifiedAnnouncement, now: u64) -> MediaResult<()> {
        if self.retired || stream.room() != self.room
            || !self.directory.contains_current(stream, now)
        {
            return Err(MediaError::Unauthenticated);
        }
        Ok(())
    }

    fn sender(&self, delivery: &VerifiedRelayDelivery) -> MediaResult<()> {
        if self.retired || delivery.room.as_voice_room() != self.room
            || delivery.sender_user_id == 0 || !delivery.sender_peer.verify()
        {
            return Err(MediaError::Unauthenticated);
        }
        Ok(())
    }

    fn remember(&mut self, stream: VerifiedAnnouncement, now: u64) -> MediaResult<()> {
        if self.retired || stream.room() != self.room { return Err(MediaError::Unauthenticated); }
        // Do not grow a separate unbounded copy of the directory. A refreshed
        // stream replaces the previous digest; a Stop removes both copies.
        self.active.retain(|_, current| current.expires() >= now);
        if !self.active.contains_key(&stream.stream_id())
            && self.active.len() >= MAX_DISCOVERED_STREAMS {
            return Err(MediaError::Budget);
        }
        self.directory.observe(stream.clone(), now)?;
        self.active.insert(stream.stream_id(), stream);
        Ok(())
    }

    fn same_live_stream(old: &VerifiedAnnouncement, next: &VerifiedAnnouncement) -> bool {
        old.stream_id() == next.stream_id()
            && old.room() == next.room()
            && old.host() == next.host()
            && old.streamer_user() == next.streamer_user()
            && old.tracks() == next.tracks()
            && next.issued() > old.issued()
            && next.stream_binding() != old.stream_binding()
    }

    /// Stage a fresh signed announcement while the current media owner's
    /// previously admitted ticket remains active. Publishing alone does NOT
    /// replace media authority: the same viewer must sign a fresh WatchRequest.
    pub fn prepare_renewal<M: AuthenticatedVoiceMembership>(
        &self, identity: &NativeIdentity, current: &VerifiedAnnouncement,
        issued: u64, expires: u64, members: &M,
    ) -> MediaResult<PreparedAnnouncement> {
        self.current(current, issued)?;
        if identity.binding() != current.host()
            || !members.confirms(self.room, current.streamer_user(), current.host().peer)
        { return Err(MediaError::Unauthenticated); }
        let new = StreamAnnounce::refresh(identity, current, issued, expires)?;
        let verified = new.verify(AnnouncementPolicy {
            room: self.room, streamer_user: current.streamer_user(),
            pinned_host: current.host(),
        }, issued)?;
        if !Self::same_live_stream(current, &verified) { return Err(MediaError::Unauthenticated); }
        Ok(PreparedAnnouncement {
            verified, wire: RoomSignallingMessage::StreamAnnounce(new).to_wire()?,
        })
    }

    /// Verify a pending renewal without replacing the old accepted directory
    /// entry. A delayed, forged or cross-stream announce cannot interrupt media.
    pub fn stage_renewal<M: AuthenticatedVoiceMembership>(
        &self, delivery: &VerifiedRelayDelivery, old: &VerifiedAnnouncement,
        now: u64, members: &M,
    ) -> MediaResult<VerifiedAnnouncement> {
        self.sender(delivery)?;
        self.current(old, now)?;
        let RoomSignallingMessage::StreamAnnounce(announce) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame) };
        if delivery.sender_peer != old.host() || delivery.sender_user_id != old.streamer_user()
            || !members.confirms(self.room, old.streamer_user(), old.host().peer)
        { return Err(MediaError::Unauthenticated); }
        let next = announce.verify(AnnouncementPolicy {
            room: self.room, streamer_user: old.streamer_user(), pinned_host: old.host(),
        }, now)?;
        if !Self::same_live_stream(old, &next) { return Err(MediaError::Unauthenticated); }
        Ok(next)
    }

    pub fn request_renewal<M: AuthenticatedVoiceMembership>(
        &self, identity: &NativeIdentity, old: &VerifiedAnnouncement,
        next: &VerifiedAnnouncement, user: u64, tracks: u32, now: u64,
        members: &M,
    ) -> MediaResult<Vec<u8>> {
        self.current(old, now)?;
        if !Self::same_live_stream(old, next)
            || tracks != old.tracks()
            || !members.confirms(self.room, user, identity.binding().peer)
            || !members.confirms(self.room, old.streamer_user(), old.host().peer)
        { return Err(MediaError::Unauthenticated); }
        RoomSignallingMessage::WatchRequest(WatchRequest::issue(
            identity, next, user, tracks, now,
            now.saturating_add(90_000).min(next.expires()),
        )?).to_wire()
    }

    pub fn receive_renewal_watch<M: AuthenticatedVoiceMembership>(
        &mut self, delivery: &VerifiedRelayDelivery,
        old: &VerifiedAnnouncement, next: &VerifiedAnnouncement,
        user: u64, peer: PeerBinding, now: u64, members: &M,
    ) -> MediaResult<VerifiedWatch> {
        self.sender(delivery)?;
        self.current(old, now)?;
        if !Self::same_live_stream(old, next)
            || delivery.sender_user_id != user || delivery.sender_peer != peer
        { return Err(MediaError::Unauthenticated); }
        let RoomSignallingMessage::WatchRequest(watch) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame) };
        if watch.viewer_user != user || watch.viewer != peer || watch.tracks != old.tracks() {
            return Err(MediaError::Unauthenticated);
        }
        watch.verify(next, peer, now, members, &mut self.watch_replay)
    }

    pub fn issue_renewal_ticket<M: AuthenticatedVoiceMembership>(
        &self, identity: &NativeIdentity, old: &VerifiedAnnouncement,
        next: &VerifiedAnnouncement, watch: &VerifiedWatch, now: u64,
        expires: u64, members: &M,
    ) -> MediaResult<Vec<u8>> {
        self.current(old, now)?;
        if !Self::same_live_stream(old, next)
            || identity.binding() != old.host()
            || !watch.matches_announcement(next)
            || expires > next.expires()
        { return Err(MediaError::Unauthenticated); }
        RoomSignallingMessage::TargetedTicket(
            watch.issue_ticket(identity, members, now, expires)?
        ).to_wire()
    }

    pub fn receive_renewal_ticket<M: AuthenticatedVoiceMembership>(
        &mut self, delivery: &VerifiedRelayDelivery,
        old: &VerifiedAnnouncement, next: &VerifiedAnnouncement,
        local: PeerBinding, user: u64, tracks: u32,
        now: u64, members: &M,
    ) -> MediaResult<(SignedInvite, VerifiedInvite)> {
        self.sender(delivery)?;
        self.current(old, now)?;
        if !Self::same_live_stream(old, next)
            || delivery.sender_peer != old.host()
            || delivery.sender_user_id != old.streamer_user()
            || !members.confirms(self.room, user, local.peer)
            || !members.confirms(self.room, old.streamer_user(), old.host().peer)
            || tracks != old.tracks()
        { return Err(MediaError::Unauthenticated); }
        let RoomSignallingMessage::TargetedTicket(ticket) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame) };
        if ticket.allowed_tracks != tracks || ticket.issued_at_ms < next.issued()
            || ticket.expires_at_ms > next.expires()
            || ticket.expected_guest != Some(local.peer)
            || ticket.viewer_user != Some(user)
        { return Err(MediaError::Unauthenticated); }
        let admitted = ticket.verify_for_stream(InvitePolicy {
            pinned_host: next.host(), local_guest: local.peer,
            room: self.room.room, call: self.room.call,
            generation: self.room.generation, requested_tracks: tracks,
        }, next.stream_binding(), user, now, &mut self.ticket_replay)?;
        Ok((ticket, admitted))
    }

    /// Commit only after the fresh watcher proof and signed ticket were
    /// verified (viewer) or dispatched successfully (publisher).
    pub fn commit_renewal<M: AuthenticatedVoiceMembership>(
        &mut self, old: &VerifiedAnnouncement, next: VerifiedAnnouncement,
        now: u64, members: &M,
    ) -> MediaResult<()> {
        self.current(old, now)?;
        if !Self::same_live_stream(old, &next)
            || !members.confirms(self.room, old.streamer_user(), old.host().peer)
        { return Err(MediaError::Unauthenticated); }
        self.remember(next, now)
    }

    /// Host: sign an announcement without publishing it in the local
    /// directory. Send `pending.wire()` through the authenticated relay,
    /// then call commit_published ONLY after success and fresh membership.
    /// A relay ACK confirms control delivery acceptance, never Live media.
    pub fn prepare_publish<M: AuthenticatedVoiceMembership>(
        &self, identity: &NativeIdentity, local_user: u64,
        tracks: u32, issued: u64, expires: u64, membership: &M,
    ) -> MediaResult<PreparedAnnouncement> {
        if self.retired || !membership.confirms(self.room, local_user, identity.binding().peer) {
            return Err(MediaError::Unauthenticated);
        }
        let announce = StreamAnnounce::issue(
            identity, self.room, local_user, tracks, issued, expires,
        )?;
        let verified = announce.verify(AnnouncementPolicy {
            room: self.room, streamer_user: local_user, pinned_host: identity.binding(),
        }, issued)?;
        let wire = RoomSignallingMessage::StreamAnnounce(announce).to_wire()?;
        Ok(PreparedAnnouncement { verified, wire })
    }

    /// The caller supplies proof that its relay send returned success.
    /// Recheck the publisher's live authority after the network await; a Stop,
    /// changed DAVE revision or expired announcement must not be committed.
    pub fn commit_published<M: AuthenticatedVoiceMembership>(
        &mut self, pending: PreparedAnnouncement, now: u64, membership: &M,
    ) -> MediaResult<VerifiedAnnouncement> {
        let stream = pending.verified;
        if self.retired || !membership.confirms(
            self.room, stream.streamer_user(), stream.host().peer)
        {
            return Err(MediaError::Unauthenticated);
        }
        self.remember(stream.clone(), now)?;
        Ok(stream)
    }

    /// Viewer: independently authenticate the announce sender, sign the
    /// announce and store only verified presence.
    pub fn receive_announce<M: AuthenticatedVoiceMembership>(
        &mut self, delivery: &VerifiedRelayDelivery, now: u64, membership: &M,
    ) -> MediaResult<VerifiedAnnouncement> {
        self.sender(delivery)?;
        let RoomSignallingMessage::StreamAnnounce(announce) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame); };
        if announce.room != self.room || announce.streamer_user != delivery.sender_user_id
            || announce.host != delivery.sender_peer
            || !membership.confirms(self.room, announce.streamer_user, announce.host.peer)
        { return Err(MediaError::Unauthenticated); }
        let verified = announce.verify(AnnouncementPolicy {
            room: self.room, streamer_user: delivery.sender_user_id,
            pinned_host: delivery.sender_peer,
        }, now)?;
        self.remember(verified.clone(), now)?;
        Ok(verified)
    }

    /// Viewer: sign WatchRequest for the exact currently observed digest.
    /// Relay target is `Some(verified.host().peer)`.
    pub fn request_watch<M: AuthenticatedVoiceMembership>(
        &self, identity: &NativeIdentity, local_user: u64,
        verified: &VerifiedAnnouncement, tracks: u32,
        issued: u64, expires: u64, membership: &M,
    ) -> MediaResult<Vec<u8>> {
        self.current(verified, issued)?;
        if !membership.confirms(self.room, local_user, identity.binding().peer)
            || !membership.confirms(self.room, verified.streamer_user(), verified.host().peer)
        { return Err(MediaError::Unauthenticated); }
        let request = WatchRequest::issue(
            identity, verified, local_user, tracks, issued, expires,
        )?;
        RoomSignallingMessage::WatchRequest(request).to_wire()
    }

    /// Host: admit a watch only after the publisher and viewer bindings are
    /// checked against CURRENT membership. Replay state is committed once.
    pub fn receive_watch<M: AuthenticatedVoiceMembership>(
        &mut self, delivery: &VerifiedRelayDelivery,
        verified: &VerifiedAnnouncement, now: u64, membership: &M,
    ) -> MediaResult<VerifiedWatch> {
        self.sender(delivery)?;
        self.current(verified, now)?;
        let RoomSignallingMessage::WatchRequest(request) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame); };
        if request.viewer_user != delivery.sender_user_id
            || request.viewer != delivery.sender_peer
        { return Err(MediaError::Unauthenticated); }
        request.verify(verified, delivery.sender_peer, now, membership, &mut self.watch_replay)
    }

    /// Host: issue a stream-bound ticket only for the admitted viewer. Deliver
    /// this v2 payload only to `Some(watch.viewer())`, never room broadcast.
    pub fn issue_ticket<M: AuthenticatedVoiceMembership>(
        &self, identity: &NativeIdentity, verified: &VerifiedAnnouncement,
        watch: &VerifiedWatch, issued: u64, expires: u64,
        membership: &M,
    ) -> MediaResult<Vec<u8>> {
        self.current(verified, issued)?;
        if identity.binding() != verified.host() || !watch.matches_announcement(verified) {
            return Err(MediaError::Unauthenticated);
        }
        let ticket = watch.issue_ticket(identity, membership, issued, expires)?;
        RoomSignallingMessage::TargetedTicket(ticket).to_wire()
    }

    /// Viewer: admit the signed **v2** ticket for the same announcement and
    /// authenticated local peer, after another fresh membership read. Replay
    /// and mismatched host/viewer/stream/epoch/tracks are terminal failures.
    pub fn receive_ticket<M: AuthenticatedVoiceMembership>(
        &mut self, delivery: &VerifiedRelayDelivery,
        verified: &VerifiedAnnouncement, local: PeerBinding,
        local_user: u64, tracks: u32, now: u64,
        membership: &M,
    ) -> MediaResult<VerifiedInvite> {
        self.sender(delivery)?;
        self.current(verified, now)?;
        if delivery.sender_user_id != verified.streamer_user()
            || delivery.sender_peer != verified.host()
            || !membership.confirms(self.room, delivery.sender_user_id, delivery.sender_peer.peer)
            || !membership.confirms(self.room, local_user, local.peer)
        { return Err(MediaError::Unauthenticated); }
        let RoomSignallingMessage::TargetedTicket(ticket) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame); };
        if ticket.expected_guest != Some(local.peer)
            || ticket.viewer_user != Some(local_user)
            || ticket.issued_at_ms < verified.issued()
            || ticket.expires_at_ms > verified.expires()
            || ticket.allowed_tracks & !verified.tracks() != 0
        { return Err(MediaError::Unauthenticated); }
        ticket.verify_for_stream(InvitePolicy {
            pinned_host: verified.host(), local_guest: local.peer,
            room: self.room.room, call: self.room.call,
            generation: self.room.generation, requested_tracks: tracks,
        }, verified.stream_binding(), local_user, now, &mut self.ticket_replay)
    }

    /// Verify the relay envelope's sender, exact Native E2EE pair/scope and
    /// current DAVE/identity membership before handing signed KeyOffer,
    /// KeyAnswer or SignedSdp to the separate negotiation state machine.
    /// Signature validation (and replay protection) is performed by the
    /// negotiation machine using the independently pinned binding returned by
    /// Core. Structural decoding alone never authorizes media.
    pub fn receive_negotiation<M: AuthenticatedVoiceMembership>(
        &self, delivery: &VerifiedRelayDelivery, scope: SessionScope,
        expected_sender_user: u64, expected_sender: PeerBinding,
        local_user: u64, local: PeerBinding, membership: &M,
    ) -> MediaResult<SignallingMessage> {
        self.sender(delivery)?;
        if !self.room.binds(scope) || !expected_sender.verify() || !local.verify()
            || expected_sender.peer == local.peer
            || delivery.sender_user_id != expected_sender_user
            || delivery.sender_peer != expected_sender
            || !membership.confirms(self.room, expected_sender_user, expected_sender.peer)
            || !membership.confirms(self.room, local_user, local.peer)
        { return Err(MediaError::Unauthenticated); }
        let message = SignallingMessage::from_wire(&delivery.wire)?;
        if message.recipient() != local.peer { return Err(MediaError::Unauthenticated); }
        match &message {
            SignallingMessage::KeyOffer(offer) if offer.scope == scope
                && offer.scope.initiator == expected_sender.peer => {},
            SignallingMessage::KeyAnswer(answer) if answer.scope == scope
                && answer.scope.responder == expected_sender.peer => {},
            SignallingMessage::SignedSdp(sdp) if sdp.scope == scope
                && sdp.sender == expected_sender.peer => {},
            _ => return Err(MediaError::Unauthenticated),
        }
        Ok(message)
    }

    /// Host: locally tombstone before attempting any network send. Stop may
    /// fail remotely but an older verified announcement must not reappear.
    pub fn publish_stop(&mut self, identity: &NativeIdentity,
        verified: &VerifiedAnnouncement, now: u64) -> MediaResult<Vec<u8>> {
        self.current(verified, now)?;
        let stop = StreamStop::issue(identity, verified, now)?;
        let wire = RoomSignallingMessage::StreamStop(stop.clone()).to_wire()?;
        self.directory.stop(&stop, now)?;
        self.active.remove(&verified.stream_id());
        Ok(wire)
    }

    /// Viewer: apply only a host-signed Stop from the already authenticated
    /// publisher. A fake relay sender cannot retire somebody else's stream.
    pub fn receive_stop(&mut self, delivery: &VerifiedRelayDelivery, now: u64)
        -> MediaResult<StreamStop>
    {
        self.sender(delivery)?;
        let RoomSignallingMessage::StreamStop(stop) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame); };
        let verified = self.active.get(&stop.stream_id).ok_or(MediaError::Unauthenticated)?;
        if stop.room != self.room || verified.host() != delivery.sender_peer
            || verified.streamer_user() != delivery.sender_user_id
        { return Err(MediaError::Unauthenticated); }
        self.directory.stop(&stop, now)?;
        self.active.remove(&stop.stream_id);
        Ok(stop)
    }

    /// Viewer-scoped terminal notice. The caller must retain a currently
    /// admitted v2 ticket for this exact viewer, stream, publisher and room;
    /// only then may verified leave end its own publisher media owner.
    pub fn receive_watch_leave<M: AuthenticatedVoiceMembership>(
        &self, delivery: &VerifiedRelayDelivery,
        current: &VerifiedAnnouncement, viewer_user: u64, viewer: PeerBinding,
        now: u64, members: &M, replay: &mut WatchLeaveReplay,
    ) -> MediaResult<()> {
        self.receive_watch_leave_transition(
            delivery, current, None, viewer_user, viewer, now, members, replay,
        )
    }

    /// An old WatchLeave may already be travelling when a fresh viewer ticket
    /// is installed. The original admitted viewer still owns Stop intent.
    /// Accept that signed terminal packet for only the immediately previous
    /// verified digest of the SAME stream and within its original lifetime.
    pub fn receive_watch_leave_transition<M: AuthenticatedVoiceMembership>(
        &self, delivery: &VerifiedRelayDelivery,
        current: &VerifiedAnnouncement, previous: Option<&VerifiedAnnouncement>,
        viewer_user: u64, viewer: PeerBinding,
        now: u64, members: &M, replay: &mut WatchLeaveReplay,
    ) -> MediaResult<()> {
        self.sender(delivery)?;
        self.current(current, now)?;
        if delivery.sender_user_id != viewer_user || delivery.sender_peer != viewer {
            return Err(MediaError::Unauthenticated);
        }
        let RoomSignallingMessage::WatchLeave(leave) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame); };
        let admitted = if leave.stream == current.stream_binding() {
            current
        } else {
            let old = previous.ok_or(MediaError::Unauthenticated)?;
            if !Self::same_live_stream(old, current)
                || now > old.expires()
                || leave.stream != old.stream_binding()
            { return Err(MediaError::Unauthenticated); }
            old
        };
        leave.verify(admitted, viewer, viewer_user, now, members, replay)
    }

    /// During an in-flight ticket send the viewer may have admitted the new
    /// digest before the host installs it. An already verified WatchRequest
    /// and minted, exact-viewer v2 ticket are required by the caller before it
    /// passes this candidate. A signed WatchLeave may terminate that pending
    /// session without waiting for the HTTP send/commit race to finish.
    pub fn receive_watch_leave_in_flight<M: AuthenticatedVoiceMembership>(
        &self, delivery: &VerifiedRelayDelivery,
        current: &VerifiedAnnouncement, ticket_candidate: &VerifiedAnnouncement,
        viewer_user: u64, viewer: PeerBinding, now: u64,
        members: &M, replay: &mut WatchLeaveReplay,
    ) -> MediaResult<()> {
        self.sender(delivery)?;
        self.current(current, now)?;
        if !Self::same_live_stream(current, ticket_candidate)
            || delivery.sender_user_id != viewer_user
            || delivery.sender_peer != viewer
        { return Err(MediaError::Unauthenticated); }
        let RoomSignallingMessage::WatchLeave(leave) =
            RoomSignallingMessage::from_wire(&delivery.wire)?
        else { return Err(MediaError::InvalidFrame); };
        leave.verify(ticket_candidate, viewer, viewer_user, now, members, replay)
    }

    /// A revoked session never accepts cached events again. Only an
    /// independently authenticated newer call/epoch may create fresh state.
    pub fn retire(&mut self) {
        self.directory.clear();
        self.active.clear();
        self.retired = true;
    }

    pub fn reset(&mut self, room: VoiceRoom) -> MediaResult<()> {
        if !self.retired { return Err(MediaError::InvalidState); }
        self.directory.reset(room)?;
        self.room = room;
        self.active.clear();
        self.watch_replay = WatchReplay::default();
        self.ticket_replay = InviteRegistry::default();
        self.retired = false;
        Ok(())
    }
}

/// Revocable, exact-stream bridge from Core's issuer/DAVE authority to the
/// media pipeline. A valid grant or signed ticket alone is insufficient: the
/// room must still contain the SAME signed announcement, both account-key
/// bindings must remain current and the v2 ticket must still be valid.
///
/// Construct only after receive_ticket (viewer) or issue_ticket + a successful
/// verified watch (publisher). Stop must retire the shared room and revoke
/// this handle; retaining a clone of this object cannot restore a session.
pub struct ScopedMediaAuthority {
    core: Arc<dyn NativeBindingAuthority>,
    binding: BindingSession,
    control: Arc<Mutex<MediaRelayRoom>>,
    session: MediaSessionKey,
    role: PipelineRole,
    publisher: PeerBinding,
    viewer: PeerBinding,
    renewal: Mutex<RenewedAuthority>,
    tracks: u32,
    active: AtomicBool,
}

struct RenewedAuthority {
    announce: VerifiedAnnouncement,
    ticket_expires_ms: u64,
}

fn track_permission(kind: TrackKind) -> u32 {
    match kind {
        TrackKind::ScreenVideo => TRACK_SCREEN_VIDEO,
        TrackKind::CameraVideo => TRACK_CAMERA_VIDEO,
        TrackKind::Microphone => TRACK_MICROPHONE,
        TrackKind::SystemAudio => TRACK_SYSTEM_AUDIO,
    }
}

impl ScopedMediaAuthority {
    /// The `admitted` value must originate from an exact v2 ticket checked
    /// with replay protection by MediaRelayRoom. We also verify the signed
    /// ticket independently here so fabricated local admission receipts are
    /// not accepted as proof of stream consent.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        core: Arc<dyn NativeBindingAuthority>,
        binding: BindingSession,
        control: Arc<Mutex<MediaRelayRoom>>,
        request: MediaRequestKey,
        scope: SessionScope,
        role: PipelineRole,
        announce: VerifiedAnnouncement,
        viewer_user: u64,
        viewer: PeerBinding,
        ticket: &SignedInvite,
        admitted: VerifiedInvite,
        now_ms: u64,
    ) -> MediaResult<Arc<Self>> {
        let room = announce.room();
        let publisher = announce.host();
        let session = MediaSessionKey {
            request,
            room,
            scope,
            stream: announce.stream_binding(),
            publisher_user: announce.streamer_user(),
            viewer_user,
        };
        if !session.valid() || !binding.valid() || binding.room != room
            || binding.account_epoch != session.request.history_epoch
            || binding.account_id != session.request.local_user
            || !publisher.verify() || !viewer.verify() || publisher.peer == viewer.peer
            || scope.initiator != viewer.peer || scope.responder != publisher.peer
            || ticket.version != STREAM_INVITE_VERSION
            || ticket.host != publisher || ticket.expected_guest != Some(viewer.peer)
            || ticket.viewer_user != Some(viewer_user)
            || ticket.stream != Some(session.stream)
            || ticket.issued_at_ms < announce.issued()
            || ticket.expires_at_ms > announce.expires()
            || ticket.expires_at_ms <= now_ms
            || ticket.allowed_tracks & !announce.tracks() != 0
            || ticket.allowed_tracks == 0
        {
            return Err(MediaError::Unauthenticated);
        }
        let mut replay = InviteRegistry::default();
        let proof = ticket.verify_for_stream(InvitePolicy {
            pinned_host: publisher,
            local_guest: viewer.peer,
            room: room.room,
            call: room.call,
            generation: room.generation,
            requested_tracks: ticket.allowed_tracks,
        }, session.stream, viewer_user, now_ms, &mut replay)?;
        if proof != admitted {
            return Err(MediaError::Unauthenticated);
        }
        let auth = Arc::new(Self {
            core, binding, control, session, role, publisher, viewer,
            renewal: Mutex::new(RenewedAuthority {
                announce, ticket_expires_ms: ticket.expires_at_ms,
            }),
            tracks: ticket.allowed_tracks,
            active: AtomicBool::new(true),
        });
        if !auth.base_current(now_ms) {
            return Err(MediaError::Unauthenticated);
        }
        Ok(auth)
    }

    pub fn session(&self) -> &MediaSessionKey { &self.session }
    pub fn announcement(&self) -> Option<VerifiedAnnouncement> {
        self.renewal.lock().ok().map(|state| state.announce.clone())
    }
    pub(crate) fn ticket_deadline_ms(&self) -> u64 {
        self.renewal.lock().map_or(0, |state| state.ticket_expires_ms)
    }
    pub fn revoke(&self) { self.active.store(false, Ordering::Release); }

    /// Install a fresh viewer-approved signed ticket on the existing owner.
    /// The immutable media session key is still the original transport
    /// identity; the renewal chain is tied to the SAME stream ID, room, peers
    /// and tracks. A changed stream ID/digest never changes that transport
    /// identity silently: a new digest requires new signed viewer admission.
    pub fn install_renewal(
        &self, next: VerifiedAnnouncement, ticket: &SignedInvite,
        admitted: VerifiedInvite, now_ms: u64,
    ) -> MediaResult<()> {
        if !self.active.load(Ordering::Acquire)
            || !self.core.still_current(&self.binding)
            || !self.core.confirms(&self.binding, self.session.publisher_user, self.publisher, now_ms)
            || !self.core.confirms(&self.binding, self.session.viewer_user, self.viewer, now_ms)
            || next.stream_id() != self.session.stream.stream_id
            || next.room() != self.session.room
            || next.host() != self.publisher
            || next.streamer_user() != self.session.publisher_user
            || next.tracks() != self.tracks
            || ticket.allowed_tracks != self.tracks
            || ticket.version != STREAM_INVITE_VERSION
            || ticket.stream != Some(next.stream_binding())
            || ticket.host != self.publisher
            || ticket.expected_guest != Some(self.viewer.peer)
            || ticket.viewer_user != Some(self.session.viewer_user)
            || ticket.issued_at_ms < next.issued()
            || ticket.expires_at_ms > next.expires()
            || ticket.expires_at_ms <= now_ms
        { return Err(MediaError::Unauthenticated); }
        let mut replay = InviteRegistry::default();
        let proof = ticket.verify_for_stream(InvitePolicy {
            pinned_host: self.publisher, local_guest: self.viewer.peer,
            room: next.room().room, call: next.room().call,
            generation: next.room().generation, requested_tracks: self.tracks,
        }, next.stream_binding(), self.session.viewer_user, now_ms, &mut replay)?;
        if proof != admitted { return Err(MediaError::Unauthenticated); }
        let mut state = self.renewal.lock().map_err(|_| MediaError::Disconnected)?;
        if !MediaRelayRoom::same_live_stream(&state.announce, &next)
            || ticket.expires_at_ms <= state.ticket_expires_ms
            || self.control.lock().map_err(|_| MediaError::Disconnected)?
                .current(&next, now_ms).is_err()
            || !self.active.load(Ordering::Acquire)
        { return Err(MediaError::Unauthenticated); }
        state.announce = next;
        state.ticket_expires_ms = ticket.expires_at_ms;
        Ok(())
    }

    fn base_current(&self, now_ms: u64) -> bool {
        if !self.active.load(Ordering::Acquire)
            || !self.core.still_current(&self.binding)
            || !self.core.confirms(
                &self.binding, self.session.publisher_user, self.publisher, now_ms)
            || !self.core.confirms(
                &self.binding, self.session.viewer_user, self.viewer, now_ms)
        {
            return false;
        }
        let Ok(state) = self.renewal.lock() else { return false };
        if now_ms >= state.ticket_expires_ms { return false; }
        let Ok(room) = self.control.lock() else { return false };
        room.current(&state.announce, now_ms).is_ok()
            && self.active.load(Ordering::Acquire)
    }

    /// Only the authenticated sender of a track can be used as a MediaKey.
    /// No frame or audio callback is accepted solely on a relay ACK.
    pub fn admit_capability(
        self: &Arc<Self>, video: MediaKey, audio: MediaKey,
        now_ms: u64,
    ) -> MediaResult<CoreMediaCapability> {
        let lifetime = self.ticket_deadline_ms().min(now_ms.saturating_add(
            crate::native_media_runtime::MAX_CAPABILITY_TTL_MS));
        let authority: Arc<dyn AuthenticatedCoreMediaAuthority> = self.clone();
        CoreMediaCapability::admit(
            authority, self.session.clone(), self.role,
            video, audio, lifetime, now_ms,
        )
    }
}

impl AuthenticatedCoreMediaAuthority for ScopedMediaAuthority {
    fn confirms_now(
        &self, session: &MediaSessionKey, role: PipelineRole,
        video_key: MediaKey, audio_key: MediaKey, now_ms: u64,
    ) -> bool {
        session == &self.session && role == self.role
            && video_key.sender == self.publisher.peer
            && audio_key.sender == self.publisher.peer
            && video_key.room == self.session.room.room
            && video_key.call == self.session.room.call
            && video_key.generation == self.session.room.generation
            && video_key.epoch == self.session.room.epoch
            && audio_key.room == video_key.room
            && audio_key.call == video_key.call
            && audio_key.generation == video_key.generation
            && audio_key.epoch == video_key.epoch
            // An audio key/MID may be structurally present in the transport
            // even for a video-only signed ticket. It does not grant Opus:
            // permits_audio_now separately authorizes each audio operation.
            && (self.tracks & track_permission(video_key.track)) != 0
            && self.base_current(now_ms)
    }
    fn permits_audio_now(
        &self, session: &MediaSessionKey, key: MediaKey, now_ms: u64,
    ) -> bool {
        session == &self.session
            && key.sender == self.publisher.peer
            && key.room == self.session.room.room
            && key.call == self.session.room.call
            && key.generation == self.session.room.generation
            && key.epoch == self.session.room.epoch
            && matches!(key.track, TrackKind::Microphone | TrackKind::SystemAudio)
            && (self.tracks & track_permission(key.track)) != 0
            && self.base_current(now_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use discord_native_media::discovery::WatchLeave;
    use discord_native_media::invite::{TRACK_SCREEN_VIDEO, STREAM_INVITE_VERSION};
    use std::sync::atomic::AtomicBool;

    struct Members { room: VoiceRoom, host: (u64, PeerBinding), viewer: (u64, PeerBinding), revoked: bool }
    impl AuthenticatedVoiceMembership for Members {
        fn confirms(&self, room: VoiceRoom, user: u64, peer: [u8; 32]) -> bool {
            !self.revoked && room == self.room &&
                ((self.host.0 == user && self.host.1.peer == peer)
                 || (self.viewer.0 == user && self.viewer.1.peer == peer))
        }
    }
    fn room() -> VoiceRoom {
        VoiceRoom { guild: 1, channel: 2, room: [3;16], call: [4;16], generation: 5, epoch: 6 }
    }
    /// Simulates the output of the separately tested Core relay verifier.
    /// This helper exists only under cfg(test), never in the shipping adapter.
    fn delivery(user: u64, identity: &NativeIdentity, room: VoiceRoom, wire: Vec<u8>)
        -> VerifiedRelayDelivery
    {
        VerifiedRelayDelivery {
            sender_user_id: user, sender_peer: identity.binding(),
            room: room.into(), wire,
        }
    }
    #[test]
    fn signed_announce_watch_v2_ticket_and_stop_are_bound_and_replay_safe() {
        let host=NativeIdentity::new_ephemeral().unwrap();
        let viewer=NativeIdentity::new_ephemeral().unwrap();
        let room=room();
        let mut members=Members { room,host:(10,host.binding()),viewer:(11,viewer.binding()),revoked:false };
        let mut published=MediaRelayRoom::new(room).unwrap();
        let mut received=MediaRelayRoom::new(room).unwrap();
        let pending=published.prepare_publish(&host,10,TRACK_SCREEN_VIDEO,150_000,200_000,&members).unwrap();
        let announce_wire=pending.wire().to_vec();
        let stream=published.commit_published(pending,150_000,&members).unwrap();
        let announce=delivery(10,&host,room,announce_wire);
        let watched=received.receive_announce(&announce,150_001,&members).unwrap();
        assert_eq!(stream.stream_binding(),watched.stream_binding());
        let watch_wire=received.request_watch(&viewer,11,&watched,TRACK_SCREEN_VIDEO,150_002,180_000,&members).unwrap();
        let watch_delivery=delivery(11,&viewer,room,watch_wire);
        let admitted=published.receive_watch(&watch_delivery,&stream,150_003,&members).unwrap();
        assert!(published.receive_watch(&watch_delivery,&stream,150_004,&members).is_err());
        let ticket_wire=published.issue_ticket(&host,&stream,&admitted,150_004,175_000,&members).unwrap();
        let ticket_delivery=delivery(10,&host,room,ticket_wire);
        let ticket=match RoomSignallingMessage::from_wire(&ticket_delivery.wire).unwrap() {
            RoomSignallingMessage::TargetedTicket(ticket)=>ticket,_=>panic!("expected ticket"),
        };
        assert_eq!(ticket.version,STREAM_INVITE_VERSION);
        assert_eq!(ticket.to_wire().unwrap().len(),304);
        let verified=received.receive_ticket(&ticket_delivery,&watched,viewer.binding(),11,TRACK_SCREEN_VIDEO,150_005,&members).unwrap();
        assert_eq!(verified.guest,viewer.binding().peer);
        assert!(received.receive_ticket(&ticket_delivery,&watched,viewer.binding(),11,TRACK_SCREEN_VIDEO,150_006,&members).is_err());
        let stop_wire=published.publish_stop(&host,&stream,150_007).unwrap();
        let stop_delivery=delivery(10,&host,room,stop_wire);
        received.receive_stop(&stop_delivery,150_008).unwrap();
        assert!(received.receive_announce(&announce,150_009,&members).is_err());
        assert!(received.receive_ticket(&ticket_delivery,&watched,viewer.binding(),11,TRACK_SCREEN_VIDEO,150_010,&members).is_err());
        assert!(published.publish_stop(&host,&stream,150_011).is_err());
        members.revoked=true;
        assert!(received.request_watch(&viewer,11,&watched,TRACK_SCREEN_VIDEO,150_012,180_000,&members).is_err());
    }

    #[test]
    fn refresh_tombstones_old_stream_without_revoking_new_signed_announcement() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let voice = room();
        let members = Members {
            room: voice, host: (10, host.binding()), viewer: (11, viewer.binding()),
            revoked: false,
        };
        let mut publisher = MediaRelayRoom::new(voice).unwrap();
        let mut receiver = MediaRelayRoom::new(voice).unwrap();
        let first = publisher.prepare_publish(
            &host, 10, TRACK_SCREEN_VIDEO, 150_000, 200_000, &members,
        ).unwrap();
        let first_wire = first.wire().to_vec();
        let old = publisher.commit_published(first, 150_000, &members).unwrap();
        receiver.receive_announce(
            &delivery(10, &host, voice, first_wire.clone()), 150_001, &members,
        ).unwrap();
        let second = publisher.prepare_publish(
            &host, 10, TRACK_SCREEN_VIDEO, 190_000, 240_000, &members,
        ).unwrap();
        let second_wire = second.wire().to_vec();
        let fresh = publisher.commit_published(second, 190_000, &members).unwrap();
        assert_ne!(old.stream_id(), fresh.stream_id());
        receiver.receive_announce(
            &delivery(10, &host, voice, second_wire.clone()), 190_001, &members,
        ).unwrap();
        let stop = publisher.publish_stop(&host, &old, 190_002).unwrap();
        receiver.receive_stop(&delivery(10, &host, voice, stop), 190_003).unwrap();
        assert!(publisher.current(&old, 190_004).is_err());
        assert!(receiver.receive_announce(
            &delivery(10, &host, voice, first_wire), 190_004, &members,
        ).is_err());
        assert!(publisher.current(&fresh, 190_004).is_ok());
        let received_new = receiver.receive_announce(
            &delivery(10, &host, voice, second_wire), 190_004, &members,
        ).unwrap();
        assert_eq!(received_new.stream_binding(), fresh.stream_binding());
        assert!(receiver.request_watch(
            &viewer, 11, &received_new, TRACK_SCREEN_VIDEO, 190_005,
            220_000, &members,
        ).is_ok());
    }

    #[test]
    fn issuer_verified_viewer_leave_cannot_be_replayed_or_spoof_another_watch() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let attacker = NativeIdentity::new_ephemeral().unwrap();
        let voice = room();
        let members = Members {
            room: voice, host: (10, host.binding()), viewer: (11, viewer.binding()),
            revoked: false,
        };
        let mut publisher = MediaRelayRoom::new(voice).unwrap();
        let pending = publisher.prepare_publish(
            &host, 10, TRACK_SCREEN_VIDEO, 150_000, 190_000, &members,
        ).unwrap();
        let announce = publisher.commit_published(pending, 150_000, &members).unwrap();
        let leave = WatchLeave::issue(&viewer, &announce, 11, 150_100).unwrap();
        let wire = RoomSignallingMessage::WatchLeave(leave).to_wire().unwrap();
        let valid = delivery(11, &viewer, voice, wire.clone());
        let mut replay = WatchLeaveReplay::default();
        assert!(publisher.receive_watch_leave(
            &valid, &announce, 11, viewer.binding(), 150_101, &members, &mut replay,
        ).is_ok());
        assert_eq!(publisher.receive_watch_leave(
            &valid, &announce, 11, viewer.binding(), 150_102, &members, &mut replay,
        ), Err(MediaError::Replay));
        assert!(publisher.receive_watch_leave(
            &delivery(11, &attacker, voice, wire.clone()), &announce,
            11, viewer.binding(), 150_101, &members, &mut WatchLeaveReplay::default(),
        ).is_err());
        assert!(publisher.receive_watch_leave(
            &delivery(12, &viewer, voice, wire), &announce,
            11, viewer.binding(), 150_101, &members, &mut WatchLeaveReplay::default(),
        ).is_err());
    }

    #[test]
    fn failed_send_and_concurrent_stop_never_commit_ghost_announcement() {
        let host=NativeIdentity::new_ephemeral().unwrap();
        let viewer=NativeIdentity::new_ephemeral().unwrap();
        let room=room();
        let members=Members {room,host:(10,host.binding()),
            viewer:(11,viewer.binding()),revoked:false};
        let mut publisher=MediaRelayRoom::new(room).unwrap();
        let failed=publisher.prepare_publish(
            &host,10,TRACK_SCREEN_VIDEO,150_000,200_000,&members).unwrap();
        assert_eq!(publisher.directory.len(),0);
        assert!(publisher.active.is_empty());
        // HTTP send failed: no commit, no phantom directory entry or Stop.
        drop(failed);
        assert_eq!(publisher.directory.len(),0);
        let pending=publisher.prepare_publish(
            &host,10,TRACK_SCREEN_VIDEO,150_001,200_000,&members).unwrap();
        let stale_wire=pending.wire().to_vec();
        publisher.retire(); // synchronous Stop/leave while HTTP was in flight
        assert!(publisher.commit_published(pending,150_002,&members).is_err());
        assert_eq!(publisher.directory.len(),0);
        assert!(publisher.active.is_empty());
        let mut viewer_room=MediaRelayRoom::new(VoiceRoom{epoch:7,..room}).unwrap();
        assert!(viewer_room.receive_announce(
            &delivery(10,&host,room,stale_wire),150_003,&members).is_err());
    }

    #[test]
    fn cross_room_sender_spoof_and_retired_epoch_fail_closed() {
        let host=NativeIdentity::new_ephemeral().unwrap();
        let viewer=NativeIdentity::new_ephemeral().unwrap();
        let room=room();
        let members=Members { room,host:(10,host.binding()),viewer:(11,viewer.binding()),revoked:false };
        let mut owner=MediaRelayRoom::new(room).unwrap();
        let pending=owner.prepare_publish(&host,10,TRACK_SCREEN_VIDEO,150_000,200_000,&members).unwrap();
        let wire=pending.wire().to_vec();
        owner.commit_published(pending,150_000,&members).unwrap();
        let mut watcher=MediaRelayRoom::new(room).unwrap();
        let mut wrong_sender=delivery(11,&viewer,room,wire.clone());
        assert!(watcher.receive_announce(&wrong_sender,150_001,&members).is_err());
        wrong_sender.sender_user_id=10;
        assert!(watcher.receive_announce(&wrong_sender,150_001,&members).is_err());
        wrong_sender.sender_peer=host.binding();
        wrong_sender.room=VoiceRoom { epoch: 7, ..room }.into();
        assert!(watcher.receive_announce(&wrong_sender,150_001,&members).is_err());
        watcher.retire();
        assert!(watcher.receive_announce(&delivery(10,&host,room,wire.clone()),150_001,&members).is_err());
        assert!(watcher.reset(room).is_err());
        assert!(watcher.reset(VoiceRoom { epoch: 7,..room }).is_ok());
        assert!(watcher.receive_announce(&delivery(10,&host,room,wire),150_001,&members).is_err());
    }
    #[test]
    fn verified_relay_key_sdp_delivery_negotiates_real_loopback_transport() {
        use discord_native_media::{
            crypto::SessionScope,
            negotiation::{AuthenticatedNativeTransport,PendingNativeOffer},
            signalling::ControlNonceRegistry,
            socket_host::SocketPeer,
            transport::install_process_crypto_provider,
        };
        use std::time::{Instant,Duration};
        install_process_crypto_provider();
        let publisher=NativeIdentity::new_ephemeral().unwrap();
        let viewer=NativeIdentity::new_ephemeral().unwrap();
        let room=room();
        let members=Members {room,host:(10,publisher.binding()),
            viewer:(11,viewer.binding()),revoked:false};
        let scope=SessionScope {room:room.room,call:room.call,
            generation:room.generation,epoch:room.epoch,
            initiator:viewer.binding().peer,responder:publisher.binding().peer};
        let viewer_socket=SocketPeer::bind_ephemeral(viewer.binding().peer,true).unwrap();
        let host_socket=SocketPeer::bind_ephemeral(publisher.binding().peer,false).unwrap();
        let viewer_addr=viewer_socket.local_addr();
        let host_addr=host_socket.local_addr();
        let (pending,offer)=PendingNativeOffer::start(&viewer,publisher.binding(),
            scope,viewer_socket,host_addr,150_000).unwrap();
        let mut host_relay=MediaRelayRoom::new(room).unwrap();
        let (offer_key,offer_sdp)=offer.to_wire().unwrap();
        let key=host_relay.receive_negotiation(
            &delivery(11,&viewer,room,offer_key),scope,11,viewer.binding(),
            10,publisher.binding(),&members).unwrap();
        let sdp=host_relay.receive_negotiation(
            &delivery(11,&viewer,room,offer_sdp),scope,11,viewer.binding(),
            10,publisher.binding(),&members).unwrap();
        let mut replay=ControlNonceRegistry::default();
        let (mut host,reply)=AuthenticatedNativeTransport::answer_offer(
            &publisher,viewer.binding(),scope,host_socket,viewer_addr,
            key,sdp,150_001,&mut replay).unwrap();
        let (answer_key,answer_sdp)=reply.to_wire().unwrap();
        let mut viewer_relay=MediaRelayRoom::new(room).unwrap();
        let key=viewer_relay.receive_negotiation(
            &delivery(10,&publisher,room,answer_key.clone()),scope,
            10,publisher.binding(),11,viewer.binding(),&members).unwrap();
        let sdp=viewer_relay.receive_negotiation(
            &delivery(10,&publisher,room,answer_sdp),scope,
            10,publisher.binding(),11,viewer.binding(),&members).unwrap();
        let mut watch=pending.finish(key,sdp,150_002).unwrap();
        let began=Instant::now();
        while !(host.connected() && watch.connected()) && began.elapsed()<Duration::from_secs(3) {
            host.tick(Instant::now()).unwrap();
            watch.tick(Instant::now()).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(host.connected() && watch.connected());
        // Exercise the real signed relay-control admission/renewal while the
        // authenticated loopback transport remains connected and unchanged.
        // There are no accounts, screen portals or physical devices in this
        // test; video continuation still needs manual confirmation.
        let announced = host_relay.prepare_publish(
            &publisher, 10, TRACK_SCREEN_VIDEO, 150_010, 265_010, &members,
        ).unwrap();
        let announce_wire = announced.wire().to_vec();
        let published = host_relay.commit_published(
            announced, 150_011, &members,
        ).unwrap();
        let observed = viewer_relay.receive_announce(
            &delivery(10, &publisher, room, announce_wire), 150_012, &members,
        ).unwrap();
        let request = viewer_relay.request_watch(
            &viewer, 11, &observed, TRACK_SCREEN_VIDEO,
            150_013, 230_000, &members,
        ).unwrap();
        let admitted = host_relay.receive_watch(
            &delivery(11, &viewer, room, request), &published,
            150_014, &members,
        ).unwrap();
        let issued = host_relay.issue_ticket(
            &publisher, &published, &admitted, 150_015, 215_015, &members,
        ).unwrap();
        viewer_relay.receive_ticket(
            &delivery(10, &publisher, room, issued), &observed,
            viewer.binding(), 11, TRACK_SCREEN_VIDEO, 150_016, &members,
        ).unwrap();
        let refreshed = host_relay.prepare_renewal(
            &publisher, &published, 180_000, 295_000, &members,
        ).unwrap();
        let next = viewer_relay.stage_renewal(
            &delivery(10, &publisher, room, refreshed.wire().to_vec()),
            &observed, 180_001, &members,
        ).unwrap();
        let renewed_watch = viewer_relay.request_renewal(
            &viewer, &observed, &next, 11, TRACK_SCREEN_VIDEO,
            180_002, &members,
        ).unwrap();
        let accepted = host_relay.receive_renewal_watch(
            &delivery(11, &viewer, room, renewed_watch),
            &published, refreshed.stream(), 11, viewer.binding(),
            180_003, &members,
        ).unwrap();
        let renewed_ticket = host_relay.issue_renewal_ticket(
            &publisher, &published, refreshed.stream(), &accepted,
            180_004, 245_004, &members,
        ).unwrap();
        viewer_relay.receive_renewal_ticket(
            &delivery(10, &publisher, room, renewed_ticket),
            &observed, &next, viewer.binding(), 11,
            TRACK_SCREEN_VIDEO, 180_005, &members,
        ).unwrap();
        host_relay.commit_renewal(
            &published, refreshed.stream().clone(), 180_006, &members,
        ).unwrap();
        viewer_relay.commit_renewal(
            &observed, next, 180_006, &members,
        ).unwrap();
        assert!(host.connected() && watch.connected(),
            "rotating signed media consent must not reset connected ICE/UDP transport");
        let mut spoofed=delivery(10,&publisher,room,answer_key);
        spoofed.sender_peer=viewer.binding();
        assert!(viewer_relay.receive_negotiation(&spoofed,scope,
            10,publisher.binding(),11,viewer.binding(),&members).is_err());
        host.stop();
        watch.stop();
    }

    struct CoreCurrent {
        binding: BindingSession,
        host: (u64, PeerBinding),
        viewer: (u64, PeerBinding),
        active: AtomicBool,
    }
    impl NativeBindingAuthority for CoreCurrent {
        fn still_current(&self, binding: &BindingSession) -> bool {
            self.active.load(Ordering::Acquire) && *binding == self.binding
        }
        fn confirms(&self, binding: &BindingSession, user: u64,
            peer: PeerBinding, _: u64) -> bool {
            self.still_current(binding) && (self.host == (user, peer)
                || self.viewer == (user, peer))
        }
    }
    #[test]
    fn media_capability_requires_current_core_both_bindings_exact_v2_and_stop() {
        let host=NativeIdentity::new_ephemeral().unwrap();
        let viewer=NativeIdentity::new_ephemeral().unwrap();
        let room=room();
        let tracks=TRACK_SCREEN_VIDEO | TRACK_MICROPHONE;
        let members=Members {room,host:(10,host.binding()),
            viewer:(11,viewer.binding()),revoked:false};
        let mut publisher=MediaRelayRoom::new(room).unwrap();
        let pending=publisher.prepare_publish(
            &host,10,tracks,150_000,200_000,&members).unwrap();
        let wire=pending.wire().to_vec();
        let announced=publisher.commit_published(pending,150_000,&members).unwrap();
        let mut watching=MediaRelayRoom::new(room).unwrap();
        let stream=watching.receive_announce(
            &delivery(10,&host,room,wire),150_001,&members).unwrap();
        let watch=watching.request_watch(
            &viewer,11,&stream,tracks,150_002,180_000,&members).unwrap();
        let accepted=publisher.receive_watch(
            &delivery(11,&viewer,room,watch),&announced,150_003,&members).unwrap();
        let ticket_wire=publisher.issue_ticket(
            &host,&announced,&accepted,150_004,175_000,&members).unwrap();
        let ticket_delivery=delivery(10,&host,room,ticket_wire);
        let admitted=watching.receive_ticket(
            &ticket_delivery,&stream,viewer.binding(),11,tracks,150_005,&members).unwrap();
        let ticket=match RoomSignallingMessage::from_wire(&ticket_delivery.wire).unwrap() {
            RoomSignallingMessage::TargetedTicket(value)=>value,
            _=>panic!("expected targeted v2 ticket"),
        };
        let binding=BindingSession { account_id:11,account_epoch:7,
            voice_generation:8,dave_revision:9,room };
        let core=Arc::new(CoreCurrent {
            binding,host:(10,host.binding()),viewer:(11,viewer.binding()),
            active:AtomicBool::new(true),
        });
        let scope=SessionScope {room:room.room,call:room.call,
            generation:room.generation,epoch:room.epoch,
            initiator:viewer.binding().peer,responder:host.binding().peer};
        let request=MediaRequestKey {account_id:"11".into(),
            history_epoch:7,request_id:13,local_user:11};
        let control=Arc::new(Mutex::new(watching));
        let authority=ScopedMediaAuthority::new(
            core.clone(),binding,control.clone(),request.clone(),scope,
            PipelineRole::Viewer,stream.clone(),11,viewer.binding(),
            &ticket,admitted,150_006).unwrap();
        let video=MediaKey {room:scope.room,call:scope.call,
            generation:scope.generation,epoch:scope.epoch,
            sender:host.binding().peer,track:TrackKind::ScreenVideo};
        let audio=MediaKey {track:TrackKind::Microphone,..video};
        assert!(authority.admit_capability(video,audio,150_006).is_ok());
        assert!(authority.permits_audio_now(authority.session(), audio, 150_006),
            "a separately signed microphone track may be authorized");
        assert!(!authority.confirms_now(authority.session(),PipelineRole::Sender,
            video,audio,150_006));
        assert!(!authority.confirms_now(authority.session(),PipelineRole::Viewer,
            MediaKey{sender:viewer.binding().peer,..video},audio,150_006));
        assert!(!authority.confirms_now(authority.session(),PipelineRole::Viewer,
            video,audio,175_000));
        let stop=publisher.publish_stop(&host,&announced,150_007).unwrap();
        control.lock().unwrap().receive_stop(
            &delivery(10,&host,room,stop),150_008).unwrap();
        assert!(!authority.confirms_now(authority.session(),PipelineRole::Viewer,
            video,audio,150_009));
        // Neither a stale accepted ticket nor a revoked Core handle can
        // resurrect pixels after a signed Stop or Native leave.
        core.active.store(false,Ordering::Release);
        assert!(ScopedMediaAuthority::new(
            core,binding,control,request,scope,PipelineRole::Viewer,
            stream,11,viewer.binding(),&ticket,admitted,150_010).is_err());
    }

    #[test]
    fn staged_renewal_cannot_outlive_signed_stop_or_changed_voice_epoch() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let voice = room();
        let members = Members {
            room: voice, host: (10, host.binding()),
            viewer: (11, viewer.binding()), revoked: false,
        };
        let mut publisher = MediaRelayRoom::new(voice).unwrap();
        let pending = publisher.prepare_publish(
            &host, 10, TRACK_SCREEN_VIDEO, 150_000, 265_000, &members,
        ).unwrap();
        let original = publisher.commit_published(pending, 150_000, &members).unwrap();
        let renew = publisher.prepare_renewal(
            &host, &original, 165_000, 280_000, &members,
        ).unwrap();
        let mut watcher = MediaRelayRoom::new(voice).unwrap();
        // Pending candidate signed for a different epoch cannot be installed.
        let wrong_room = VoiceRoom { epoch: voice.epoch + 1, ..voice };
        let mut wrong_envelope = delivery(10, &host, voice, renew.wire().to_vec());
        wrong_envelope.room = wrong_room.into();
        assert!(watcher.receive_announce(&wrong_envelope, 165_000, &members).is_err());
        let stop = publisher.publish_stop(&host, &original, 165_001).unwrap();
        assert!(publisher.commit_renewal(
            &original, renew.stream().clone(), 165_002, &members,
        ).is_err(), "staging never overrides an earlier signed Stop");
        assert!(publisher.receive_stop(
            &delivery(10, &host, voice, stop), 165_003,
        ).is_err(), "a second Stop must never resurrect a retired stream");
        let mut revoked = members;
        let mut second = MediaRelayRoom::new(voice).unwrap();
        let new_pending = second.prepare_publish(
            &host, 10, TRACK_SCREEN_VIDEO, 166_000, 250_000, &revoked,
        ).unwrap();
        revoked.revoked = true;
        assert!(second.commit_published(new_pending, 166_001, &revoked).is_err(),
            "post-HTTP membership loss prevents commit");
    }

    #[test]
    fn renewed_signed_stream_survives_original_ticket_with_exact_scope_and_revocation() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let outsider = NativeIdentity::new_ephemeral().unwrap();
        let voice = room();
        let members = Members {
            room: voice, host: (10, host.binding()),
            viewer: (11, viewer.binding()), revoked: false,
        };
        let mut publisher = MediaRelayRoom::new(voice).unwrap();
        let mut watcher = MediaRelayRoom::new(voice).unwrap();
        let initial = publisher.prepare_publish(
            &host, 10, TRACK_SCREEN_VIDEO, 150_000, 265_000, &members,
        ).unwrap();
        let announce = initial.wire().to_vec();
        let old = publisher.commit_published(initial, 150_000, &members).unwrap();
        let watched = watcher.receive_announce(
            &delivery(10, &host, voice, announce), 150_001, &members,
        ).unwrap();
        let request = watcher.request_watch(
            &viewer, 11, &watched, TRACK_SCREEN_VIDEO, 150_002, 220_000, &members,
        ).unwrap();
        let accepted = publisher.receive_watch(
            &delivery(11, &viewer, voice, request), &old, 150_003, &members,
        ).unwrap();
        let first_wire = publisher.issue_ticket(
            &host, &old, &accepted, 150_004, 175_000, &members,
        ).unwrap();
        let first = match RoomSignallingMessage::from_wire(&first_wire).unwrap() {
            RoomSignallingMessage::TargetedTicket(ticket) => ticket,
            _ => panic!("ticket"),
        };
        let first_proof = watcher.receive_ticket(
            &delivery(10, &host, voice, first_wire), &watched,
            viewer.binding(), 11, TRACK_SCREEN_VIDEO, 150_005, &members,
        ).unwrap();
        let binding = BindingSession {
            account_id: 11, account_epoch: 7, voice_generation: 8, dave_revision: 9, room: voice,
        };
        let core = Arc::new(CoreCurrent {
            binding, host: (10, host.binding()), viewer: (11, viewer.binding()),
            active: AtomicBool::new(true),
        });
        let scope = SessionScope {
            room: voice.room, call: voice.call, generation: voice.generation,
            epoch: voice.epoch, initiator: viewer.binding().peer, responder: host.binding().peer,
        };
        let control = Arc::new(Mutex::new(watcher));
        let authority = ScopedMediaAuthority::new(
            core.clone(), binding, control.clone(),
            MediaRequestKey {
                account_id: "11".into(), history_epoch: 7, request_id: 5, local_user: 11,
            },
            scope, PipelineRole::Viewer, watched.clone(), 11, viewer.binding(),
            &first, first_proof, 150_006,
        ).unwrap();
        let video = MediaKey {
            room: scope.room, call: scope.call, generation: scope.generation,
            epoch: scope.epoch, sender: host.binding().peer, track: TrackKind::ScreenVideo,
        };
        let audio = MediaKey { track: TrackKind::Microphone, ..video };
        assert!(!authority.confirms_now(
            authority.session(), PipelineRole::Viewer, video, audio, 175_000,
        ), "old ticket expires normally without renewal");
        let pending = publisher.prepare_renewal(
            &host, &old, 165_000, 280_000, &members,
        ).unwrap();
        assert_eq!(pending.stream().stream_id(), old.stream_id());
        assert_ne!(pending.stream().stream_binding(), old.stream_binding());
        let next = control.lock().unwrap().stage_renewal(
            &delivery(10, &host, voice, pending.wire().to_vec()),
            &watched, 165_001, &members,
        ).unwrap();
        assert!(control.lock().unwrap().stage_renewal(
            &delivery(10, &outsider, voice, pending.wire().to_vec()),
            &watched, 165_001, &members,
        ).is_err());
        let watch = control.lock().unwrap().request_renewal(
            &viewer, &watched, &next, 11, TRACK_SCREEN_VIDEO, 165_002, &members,
        ).unwrap();
        let watch_delivery = delivery(11, &viewer, voice, watch);
        assert!(publisher.receive_renewal_watch(
            &delivery(11, &outsider, voice, watch_delivery.wire.clone()),
            &old, pending.stream(), 11, viewer.binding(), 165_003, &members,
        ).is_err());
        let admitted = publisher.receive_renewal_watch(
            &watch_delivery, &old, pending.stream(), 11,
            viewer.binding(), 165_003, &members,
        ).unwrap();
        assert_eq!(publisher.receive_renewal_watch(
            &watch_delivery, &old, pending.stream(), 11,
            viewer.binding(), 165_004, &members,
        ).err(), Some(MediaError::Replay));
        let ticket_wire = publisher.issue_renewal_ticket(
            &host, &old, pending.stream(), &admitted, 165_004, 230_000, &members,
        ).unwrap();
        let in_flight_leave = WatchLeave::issue(&viewer, pending.stream(), 11, 165_005).unwrap();
        let in_flight_delivery = delivery(11, &viewer, voice,
            RoomSignallingMessage::WatchLeave(in_flight_leave).to_wire().unwrap());
        let mut inflight_replay = WatchLeaveReplay::default();
        assert!(publisher.receive_watch_leave_in_flight(
            &in_flight_delivery, &old, pending.stream(),
            11, viewer.binding(), 165_006, &members, &mut inflight_replay,
        ).is_ok(), "WatchLeave after viewer ticket admission may beat publisher commit");
        assert_eq!(publisher.receive_watch_leave_in_flight(
            &in_flight_delivery, &old, pending.stream(),
            11, viewer.binding(), 165_007, &members, &mut inflight_replay,
        ).err(), Some(MediaError::Replay));
        assert!(publisher.receive_watch_leave_in_flight(
            &delivery(11, &outsider, voice, in_flight_delivery.wire.clone()),
            &old, pending.stream(), 11, viewer.binding(), 165_008,
            &members, &mut WatchLeaveReplay::default(),
        ).is_err());
        let ticket_delivery = delivery(10, &host, voice, ticket_wire.clone());
        let (ticket, proof) = control.lock().unwrap().receive_renewal_ticket(
            &ticket_delivery, &watched, &next, viewer.binding(), 11,
            TRACK_SCREEN_VIDEO, 165_005, &members,
        ).unwrap();
        assert_eq!(control.lock().unwrap().receive_renewal_ticket(
            &ticket_delivery, &watched, &next, viewer.binding(), 11,
            TRACK_SCREEN_VIDEO, 165_006, &members,
        ).err(), Some(MediaError::Replay));
        assert!(control.lock().unwrap().receive_renewal_ticket(
            &ticket_delivery, &watched, &next, outsider.binding(), 11,
            TRACK_SCREEN_VIDEO, 165_006, &members,
        ).is_err());
        assert!(control.lock().unwrap().receive_renewal_ticket(
            &ticket_delivery, &watched, &next, viewer.binding(), 11,
            TRACK_SCREEN_VIDEO | TRACK_MICROPHONE, 165_006, &members,
        ).is_err());
        publisher.commit_renewal(&old, pending.stream().clone(), 165_006, &members).unwrap();
        control.lock().unwrap().commit_renewal(&watched, next.clone(), 165_006, &members).unwrap();
        authority.install_renewal(next.clone(), &ticket, proof, 165_006).unwrap();
        assert!(authority.confirms_now(
            authority.session(), PipelineRole::Viewer, video, audio, 200_000,
        ), "new signed ticket extends beyond the original 175000 cutoff");
        assert_eq!(authority.ticket_deadline_ms(), 230_000);
        assert!(authority.install_renewal(next.clone(), &ticket, proof, 165_007).is_err(),
            "the same signed proof cannot install again");
        let old_leave = WatchLeave::issue(&viewer, &watched, 11, 165_007).unwrap();
        let leave_delivery = delivery(11, &viewer, voice,
            RoomSignallingMessage::WatchLeave(old_leave).to_wire().unwrap());
        let mut leave_replay = WatchLeaveReplay::default();
        assert!(control.lock().unwrap().receive_watch_leave_transition(
            &leave_delivery, &next, Some(&watched), 11, viewer.binding(),
            165_008, &members, &mut leave_replay,
        ).is_ok(), "a WatchLeave signed during refresh still closes the same owner");
        assert_eq!(control.lock().unwrap().receive_watch_leave_transition(
            &leave_delivery, &next, Some(&watched), 11, viewer.binding(),
            165_009, &members, &mut leave_replay,
        ).err(), Some(MediaError::Replay));
        assert!(control.lock().unwrap().receive_watch_leave_transition(
            &delivery(11, &outsider, voice, leave_delivery.wire.clone()),
            &next, Some(&watched), 11, viewer.binding(),
            165_010, &members, &mut WatchLeaveReplay::default(),
        ).is_err());
        let stop = publisher.publish_stop(&host, &next, 200_001).unwrap();
        control.lock().unwrap().receive_stop(
            &delivery(10, &host, voice, stop), 200_002,
        ).unwrap();
        assert!(!authority.confirms_now(
            authority.session(), PipelineRole::Viewer, video, audio, 200_003,
        ), "signed Stop revokes renewed media immediately");
        core.active.store(false, Ordering::Release);
        assert!(!authority.confirms_now(
            authority.session(), PipelineRole::Viewer, video, audio, 200_004,
        ));
    }

    #[test]
    fn signed_video_only_ticket_admits_pixels_but_never_grants_audio() {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let room = room();
        let members = Members {
            room, host: (10, host.binding()), viewer: (11, viewer.binding()), revoked: false,
        };
        // A real signed publisher/WatchRequest/ticket v2 can admit screen
        // video without implicitly granting a negotiated Opus audio MID.
        let mut host_room = MediaRelayRoom::new(room).unwrap();
        let mut view_room = MediaRelayRoom::new(room).unwrap();
        let pending = host_room.prepare_publish(
            &host, 10, TRACK_SCREEN_VIDEO, 151_000, 201_000, &members,
        ).unwrap();
        let announce_wire = pending.wire().to_vec();
        let announced = host_room.commit_published(pending, 151_000, &members).unwrap();
        let viewed = view_room.receive_announce(
            &delivery(10, &host, room, announce_wire), 151_001, &members,
        ).unwrap();
        let request = view_room.request_watch(
            &viewer, 11, &viewed, TRACK_SCREEN_VIDEO, 151_002, 170_000, &members,
        ).unwrap();
        let watch = host_room.receive_watch(
            &delivery(11, &viewer, room, request), &announced, 151_003, &members,
        ).unwrap();
        let ticket_wire = host_room.issue_ticket(
            &host, &announced, &watch, 151_004, 165_000, &members,
        ).unwrap();
        let admitted = view_room.receive_ticket(
            &delivery(10, &host, room, ticket_wire.clone()), &viewed,
            viewer.binding(), 11, TRACK_SCREEN_VIDEO, 151_005, &members,
        ).unwrap();
        let RoomSignallingMessage::TargetedTicket(ticket) =
            RoomSignallingMessage::from_wire(&ticket_wire).unwrap()
        else { panic!("signed targeted v2 ticket required"); };
        assert_eq!(ticket.allowed_tracks, TRACK_SCREEN_VIDEO);
        let binding = BindingSession {
            account_id: 11, account_epoch: 7, voice_generation: 8,
            dave_revision: 9, room,
        };
        let core = Arc::new(CoreCurrent {
            binding, host: (10, host.binding()), viewer: (11, viewer.binding()),
            active: AtomicBool::new(true),
        });
        let scope = SessionScope {
            room: room.room, call: room.call, generation: room.generation,
            epoch: room.epoch, initiator: viewer.binding().peer,
            responder: host.binding().peer,
        };
        let authority = ScopedMediaAuthority::new(
            core, binding, Arc::new(Mutex::new(view_room)),
            MediaRequestKey { account_id: "11".into(), history_epoch: 7,
                request_id: 13, local_user: 11 },
            scope, PipelineRole::Viewer, viewed, 11, viewer.binding(),
            &ticket, admitted, 151_006,
        ).unwrap();
        let video = MediaKey {
            room: scope.room, call: scope.call, generation: scope.generation,
            epoch: scope.epoch, sender: host.binding().peer,
            track: TrackKind::ScreenVideo,
        };
        let audio = MediaKey { track: TrackKind::Microphone, ..video };
        let cap = authority.admit_capability(video, audio, 151_006).unwrap();
        assert!(authority.confirms_now(authority.session(), PipelineRole::Viewer,
            video, audio, 151_006));
        assert!(!authority.permits_audio_now(authority.session(), audio, 151_006));
        assert!(!cap.audio_authorized(151_006));
    }

}
