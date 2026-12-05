//! External, black-box proof that the per-channel room-control API only admits
//! messages that independently match caller-supplied trust.
//!
//! Everything here goes through the crate's public surface only. Every socket
//! is loopback (`127.0.0.1:0`); no Discord endpoint, account or media device is
//! touched. Requires `pub mod room_control;` in the crate root.

use std::collections::BTreeSet;
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

use discord_native_media::contract::{MediaError, MediaResult, PeerId};
use discord_native_media::crypto::NativeIdentity;
use discord_native_media::discovery::{
    AnnouncementPolicy, AuthenticatedVoiceMembership, DenyAllMembership, StreamAnnounce,
    StreamStop, VerifiedAnnouncement, VoiceRoom, WatchReplay, WatchRequest,
};
use discord_native_media::invite::{
    InvitePolicy, InviteRegistry, SignedInvite, TRACK_SCREEN_VIDEO,
};
use discord_native_media::local_control::{ControlListener, ControlStream};
use discord_native_media::room_control::{ChannelDirectory, RoomControl, TicketChannel};
use discord_native_media::signalling_wire::RoomSignallingMessage;

const IO_TIMEOUT: Duration = Duration::from_secs(3);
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

fn loopback() -> ControlListener {
    ControlListener::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap()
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

fn invite_policy(host: &NativeIdentity, viewer: &NativeIdentity, room: VoiceRoom) -> InvitePolicy {
    InvitePolicy {
        pinned_host: host.binding(),
        local_guest: viewer.binding().peer,
        room: room.room,
        call: room.call,
        generation: room.generation,
        requested_tracks: TRACK_SCREEN_VIDEO,
    }
}

fn admitted_members(host: &NativeIdentity, viewer: &NativeIdentity, room: VoiceRoom) -> TestMembership {
    TestMembership {
        room,
        members: BTreeSet::from([
            (500, host.binding().peer),
            (600, viewer.binding().peer),
        ]),
    }
}

/// Exercise the actual bounded ticket wire and its receiving policy. Reusing
/// `registry` across calls proves that rejected tickets do not consume nonces.
fn receive_one_ticket<M: AuthenticatedVoiceMembership + Clone>(
    ticket: &SignedInvite,
    policy: InvitePolicy,
    announcement: &VerifiedAnnouncement,
    directory: &ChannelDirectory,
    viewer_user: u64,
    membership: &M,
    now: u64,
    registry: &mut InviteRegistry,
) -> MediaResult<()> {
    let room = directory.room();
    let listener = loopback();
    let mut viewer = TicketChannel::connect(listener.local_addr(), room, IO_TIMEOUT)?;
    let mut host = TicketChannel::accept(&listener, room, IO_TIMEOUT)?;
    host.send(ticket)?;
    let result = viewer.receive(
        policy, announcement, directory, viewer_user, || Ok(membership.clone()), now, registry,
    );
    viewer.stop();
    host.stop();
    result.map(|_| ())
}

/// Host publishes an announcement, admits one authenticated viewer, hands the
/// viewer a per-viewer ticket on a dedicated one-to-one connection, then stops.
#[test]
fn authenticated_go_live_roundtrip_over_loopback() {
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
    let room_listener = loopback();
    let ticket_listener = loopback();
    let room_addr = room_listener.local_addr();
    let ticket_addr = ticket_listener.local_addr();

    let server = std::thread::spawn(move || -> MediaResult<()> {
        let members = TestMembership {
            room,
            members: BTreeSet::from([(500, trusted_host.peer), (600, trusted_viewer.peer)]),
        };
        let mut directory = ChannelDirectory::new(room)?;
        let mut control = RoomControl::accept(&room_listener, room, IO_TIMEOUT)?;
        let announce = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200)?;
        let verified = control.publish_announce(&announce, policy, NOW, &mut directory)?;
        let watch = control.receive_watch(
            &verified,
            &directory,
            trusted_viewer,
            NOW,
            &members,
            &mut WatchReplay::default(),
        )?;
        let ticket = control.admit(&watch, &verified, &directory, &host, &members, 150, 180)?;
        let mut tickets = TicketChannel::accept(&ticket_listener, room, IO_TIMEOUT)?;
        tickets.send(&ticket)?;
        tickets.stop();
        let stop = StreamStop::issue(&host, &verified, 160)?;
        control.publish_stop(&stop, 160, &mut directory)?;
        control.stop();
        Ok(())
    });

    let mut directory = ChannelDirectory::new(room).unwrap();
    let mut control = RoomControl::connect(room_addr, room, IO_TIMEOUT).unwrap();
    let verified = control
        .receive_announce(policy, NOW, &mut directory)
        .unwrap();
    control
        .request_watch(&viewer, &verified, &directory, 600, TRACK_SCREEN_VIDEO, 120, 190)
        .unwrap();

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
    let members = TestMembership {
        room,
        members: BTreeSet::from([(500, trusted_host.peer), (600, trusted_viewer.peer)]),
    };
    let admitted = tickets.receive(
        invite_policy, &verified, &directory, 600, || Ok(members.clone()), 160, &mut registry,
    ).unwrap();
    assert_eq!(admitted.guest, trusted_viewer.peer);
    assert_eq!(registry.consumed_len(), 1);
    tickets.stop();

    control.receive_stop(161, &mut directory).unwrap();
    assert_eq!(directory.visible(161).len(), 0);
    control.stop();
    server.join().unwrap().unwrap();
}

/// A failed control send cannot leave a synthetic stream visible locally.
/// This exercises the public API with an actual TCP connection that is closed
/// before the host tries to publish an authenticated announcement.
#[test]
fn failed_announcement_send_never_creates_phantom_local_presence() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let announce = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
    let policy = AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    };
    let listener = loopback();
    let mut control = RoomControl::connect(listener.local_addr(), room, IO_TIMEOUT).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    control.stop();
    assert!(matches!(
        control.publish_announce(&announce, policy, NOW, &mut directory),
        Err(MediaError::Disconnected),
    ));
    assert!(directory.is_empty(), "failed send created a locally announced stream");
    assert!(directory.visible(NOW).is_empty());
}

/// Losing the control connection while stopping must preserve the host's
/// signed-stop tombstone. A relay cannot replay a still-valid advertisement
/// just because the STOP message itself was not delivered.
#[test]
fn failed_stop_send_still_revokes_presence_and_blocks_replay() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let announce = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
    let verified = announce.verify(AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    }, NOW).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(verified.clone(), NOW).unwrap();

    let listener = loopback();
    let mut control = RoomControl::connect(listener.local_addr(), room, IO_TIMEOUT).unwrap();
    control.stop();
    let stop = StreamStop::issue(&host, &verified, 160).unwrap();
    assert!(matches!(
        control.publish_stop(&stop, 160, &mut directory),
        Err(MediaError::Disconnected),
    ));
    assert!(directory.visible(160).is_empty());
    assert_eq!(directory.observe(verified, 161), Err(MediaError::Replay));
}

/// Once the tombstone budget is exhausted, admitting another stream would
/// create a live announcement that cannot be stopped while its predecessors
/// remain replayable. Admission must refuse it before changing presence.
#[test]
fn exhausted_stop_tombstones_cannot_create_an_unstoppable_stream() {
    use discord_native_media::discovery::MAX_DISCOVERED_STREAMS;

    let host = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let policy = AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    };
    let mut directory = ChannelDirectory::new(room).unwrap();
    for _ in 0..MAX_DISCOVERED_STREAMS {
        let signed = StreamAnnounce::issue(
            &host, room, 500, TRACK_SCREEN_VIDEO, 100, 200,
        ).unwrap();
        let verified = signed.verify(policy, NOW).unwrap();
        directory.observe(verified.clone(), NOW).unwrap();
        directory.stop(&StreamStop::issue(&host, &verified, 160).unwrap(), 160).unwrap();
    }
    assert!(directory.visible(160).is_empty());

    let next = StreamAnnounce::issue(
        &host, room, 500, TRACK_SCREEN_VIDEO, 100, 200,
    ).unwrap().verify(policy, NOW).unwrap();
    assert_eq!(
        directory.observe(next, 161),
        Err(MediaError::Budget),
        "presence admitted after the stop ledger filled; next Stop would fail",
    );
    assert!(directory.visible(161).is_empty());
}

/// A well-formed announcement for a different channel is refused by a bound
/// connection rather than changing its directory.
#[test]
fn foreign_room_announcement_is_refused() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let pinned_host = host.binding();
    let bound = room();
    let listener = loopback();
    let addr = listener.local_addr();
    let server = std::thread::spawn(move || -> MediaResult<VerifiedAnnouncement> {
        let mut directory = ChannelDirectory::new(bound)?;
        let mut control = RoomControl::accept(&listener, bound, IO_TIMEOUT)?;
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

/// A cryptographically valid watch request is still refused when no trusted
/// membership can confirm the participants.
#[test]
fn deny_all_membership_refuses_a_well_formed_watch() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let pinned_viewer = viewer.binding();
    let room = room();
    let announce = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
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
    let watch = WatchRequest::issue(&viewer, &verified, 600, TRACK_SCREEN_VIDEO, 120, 190).unwrap();

    let listener = loopback();
    let addr = listener.local_addr();
    let verified_for_server = verified.clone();
    let server = std::thread::spawn(move || -> MediaResult<()> {
        let mut control = RoomControl::accept(&listener, room, IO_TIMEOUT)?;
        let mut directory = ChannelDirectory::new(room)?;
        directory.observe(verified_for_server.clone(), NOW)?;
        control.receive_watch(
            &verified_for_server,
            &directory,
            pinned_viewer,
            NOW,
            &DenyAllMembership,
            &mut WatchReplay::default(),
        )?;
        Ok(())
    });

    let mut client = ControlStream::connect_loopback(addr, IO_TIMEOUT).unwrap();
    client
        .send_room(&RoomSignallingMessage::WatchRequest(watch))
        .unwrap();
    client.stop();

    assert_eq!(
        server.join().unwrap().err(),
        Some(MediaError::Unauthenticated)
    );
}

/// A targeted ticket is delivered and verified exactly once; a resent copy is a
/// replay.
#[test]
fn ticket_channel_is_single_use() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let policy = InvitePolicy {
        pinned_host: host.binding(),
        local_guest: viewer.binding().peer,
        room: room.room,
        call: room.call,
        generation: room.generation,
        requested_tracks: TRACK_SCREEN_VIDEO,
    };
    let announce = StreamAnnounce::issue(
        &host, room, 500, TRACK_SCREEN_VIDEO, 100, 200,
    ).unwrap();
    let verified = announce.verify(AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    }, NOW).unwrap();
    let ticket = SignedInvite::issue_for_stream(
        &host, room.room, room.call, room.generation, 150, 180,
        viewer.binding().peer, TRACK_SCREEN_VIDEO, verified.stream_binding(), 600,
    ).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(verified.clone(), NOW).unwrap();
    let members = TestMembership {
        room,
        members: BTreeSet::from([
            (500, host.binding().peer),
            (600, viewer.binding().peer),
        ]),
    };

    let listener = loopback();
    let addr = listener.local_addr();
    let server = std::thread::spawn(move || {
        let mut tickets = TicketChannel::accept(&listener, room, IO_TIMEOUT).unwrap();
        tickets.send(&ticket).unwrap();
        tickets.send(&ticket).unwrap();
        tickets.stop();
    });

    let mut registry = InviteRegistry::default();
    let mut tickets = TicketChannel::connect(addr, room, IO_TIMEOUT).unwrap();
    assert!(tickets.receive(
        policy, &verified, &directory, 600, || Ok(members.clone()), 160, &mut registry
    ).is_ok());
    assert_eq!(
        tickets.receive(
            policy, &verified, &directory, 600, || Ok(members.clone()), 160, &mut registry
        ).err(),
        Some(MediaError::Replay)
    );
    tickets.stop();
    server.join().unwrap();
}

/// A ticket with a valid host signature must NOT bypass the current
/// authenticated membership. Denial also must not consume its nonce.
#[test]
fn ticket_rejected_after_viewer_leaves_without_consuming_nonce() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let announce = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
    let verified = announce.verify(AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    }, NOW).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(verified.clone(), NOW).unwrap();
    let ticket = SignedInvite::issue_for_stream(
        &host, room.room, room.call, room.generation, 150, 180,
        viewer.binding().peer, TRACK_SCREEN_VIDEO, verified.stream_binding(), 600,
    ).unwrap();
    let policy = InvitePolicy {
        pinned_host: host.binding(), local_guest: viewer.binding().peer,
        room: room.room, call: room.call, generation: room.generation,
        requested_tracks: TRACK_SCREEN_VIDEO,
    };
    let members = TestMembership {
        room,
        // The viewer disconnected from DAVE (op13), though the ticket was
        // already issued while they were still a member.
        members: BTreeSet::from([(500, host.binding().peer)]),
    };
    let listener = loopback();
    let mut client = TicketChannel::connect(listener.local_addr(), room, IO_TIMEOUT).unwrap();
    let mut server = TicketChannel::accept(&listener, room, IO_TIMEOUT).unwrap();
    server.send(&ticket).unwrap();
    let mut registry = InviteRegistry::default();
    assert_eq!(
        client.receive(policy, &verified, &directory, 600, || Ok(members.clone()), 160, &mut registry).err(),
        Some(MediaError::Unauthenticated)
    );
    assert_eq!(registry.consumed_len(), 0);
}

/// A signed Stop revokes an already-signed ticket even before its expiry;
/// the receiver must check live presence rather than just its signature.
#[test]
fn ticket_rejected_after_signed_stop_without_consuming_nonce() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let announce = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
    let verified = announce.verify(AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    }, NOW).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(verified.clone(), NOW).unwrap();
    let ticket = SignedInvite::issue_for_stream(
        &host, room.room, room.call, room.generation, 150, 180,
        viewer.binding().peer, TRACK_SCREEN_VIDEO, verified.stream_binding(), 600,
    ).unwrap();
    let policy = InvitePolicy {
        pinned_host: host.binding(), local_guest: viewer.binding().peer,
        room: room.room, call: room.call, generation: room.generation,
        requested_tracks: TRACK_SCREEN_VIDEO,
    };
    let members = TestMembership {
        room,
        members: BTreeSet::from([
            (500, host.binding().peer), (600, viewer.binding().peer),
        ]),
    };
    let stop = StreamStop::issue(&host, &verified, 160).unwrap();
    directory.stop(&stop, 160).unwrap();
    let listener = loopback();
    let mut client = TicketChannel::connect(listener.local_addr(), room, IO_TIMEOUT).unwrap();
    let mut server = TicketChannel::accept(&listener, room, IO_TIMEOUT).unwrap();
    server.send(&ticket).unwrap();
    let mut registry = InviteRegistry::default();
    assert_eq!(
        client.receive(policy, &verified, &directory, 600, || Ok(members.clone()), 160, &mut registry).err(),
        Some(MediaError::Unauthenticated)
    );
    assert_eq!(registry.consumed_len(), 0);
}

/// DAVE membership may be revoked while TCP is waiting for the ticket.
/// Revalidation after the socket read closes that time-of-check/time-of-use
/// gap; a previously valid preflight must not authorize late admission.
#[test]
fn ticket_rejected_when_viewer_leaves_during_receive() {
    use std::sync::{
        Arc, Mutex,
        mpsc,
    };

    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let announced = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
    let verified = announced.verify(AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    }, NOW).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(verified.clone(), NOW).unwrap();
    let policy = InvitePolicy {
        pinned_host: host.binding(), local_guest: viewer.binding().peer,
        room: room.room, call: room.call, generation: room.generation,
        requested_tracks: TRACK_SCREEN_VIDEO,
    };
    let ticket = SignedInvite::issue_for_stream(
        &host, room.room, room.call, room.generation, 150, 180,
        viewer.binding().peer, TRACK_SCREEN_VIDEO, verified.stream_binding(), 600,
    ).unwrap();
    let listener = loopback();
    let addr = listener.local_addr();
    // The authority is a mutable, independently owned roster. The receiver
    // obtains a NEW owned snapshot from this source on each callback call.
    let authority = Arc::new(Mutex::new(admitted_members(&host, &viewer, room)));
    let server_authority = Arc::clone(&authority);
    let viewer_peer = viewer.binding().peer;
    let (checked, checked_rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let mut channel = TicketChannel::accept(&listener, room, IO_TIMEOUT).unwrap();
        // This cannot run until the first snapshot is fetched. No bytes are
        // sent until AFTER the authenticated authority revokes the viewer.
        checked_rx.recv_timeout(IO_TIMEOUT).unwrap();
        server_authority.lock().unwrap().members.remove(&(600, viewer_peer));
        channel.send(&ticket).unwrap();
    });
    let mut client = TicketChannel::connect(addr, room, IO_TIMEOUT).unwrap();
    let mut registry = InviteRegistry::default();
    let mut snapshots = Vec::new();
    assert_eq!(
        client.receive(
            policy, &verified, &directory, 600,
            || {
                let fresh = authority.lock().unwrap().clone();
                snapshots.push(fresh.confirms(room, 600, viewer_peer));
                if snapshots.len() == 1 {
                    checked.send(()).unwrap();
                }
                Ok(fresh)
            },
            160, &mut registry,
        ).err(),
        Some(MediaError::Unauthenticated)
    );
    assert_eq!(snapshots, [true, false], "the post-read proof must be a new snapshot");
    assert_eq!(registry.consumed_len(), 0);
    server.join().unwrap();
}

/// A still-live announcement does not extend a short-lived invitation. The
/// receiving side must advance the supplied synthetic clock by the monotonic
/// time spent waiting for the TCP frame, then reject an expired invite.
#[test]
fn ticket_expires_while_receiver_waits_for_frame() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let announced = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 1000).unwrap();
    let verified = announced.verify(AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    }, NOW).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(verified.clone(), NOW).unwrap();
    let policy = InvitePolicy {
        pinned_host: host.binding(), local_guest: viewer.binding().peer,
        room: room.room, call: room.call, generation: room.generation,
        requested_tracks: TRACK_SCREEN_VIDEO,
    };
    let members = TestMembership {
        room,
        members: BTreeSet::from([
            (500, host.binding().peer), (600, viewer.binding().peer),
        ]),
    };
    let ticket = SignedInvite::issue_for_stream(
        &host, room.room, room.call, room.generation, 150, 170,
        viewer.binding().peer, TRACK_SCREEN_VIDEO, verified.stream_binding(), 600,
    ).unwrap();
    let listener = loopback();
    let addr = listener.local_addr();
    let server = std::thread::spawn(move || {
        let mut channel = TicketChannel::accept(&listener, room, IO_TIMEOUT).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        channel.send(&ticket).unwrap();
    });
    let mut client = TicketChannel::connect(addr, room, IO_TIMEOUT).unwrap();
    let mut registry = InviteRegistry::default();
    assert_eq!(
        client.receive(
            policy, &verified, &directory, 600, || Ok(members.clone()), 160, &mut registry,
        ).err(),
        Some(MediaError::Unauthenticated)
    );
    assert_eq!(registry.consumed_len(), 0);
    server.join().unwrap();
}

/// Two simultaneous streams from the same authenticated host, in the same
/// room and with identical tracks/validity, must not share one admission.
#[test]
fn ticket_cannot_cross_two_simultaneous_streams_from_same_host() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let membership = admitted_members(&host, &viewer, room);
    let policy = invite_policy(&host, &viewer, room);
    let announce_policy = AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    };

    let a = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 240)
        .unwrap().verify(announce_policy, NOW).unwrap();
    let b = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 240)
        .unwrap().verify(announce_policy, NOW).unwrap();
    assert_ne!(a.stream_id(), b.stream_id());
    assert_eq!(a.host(), b.host());
    assert_eq!(a.tracks(), b.tracks());

    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(a.clone(), NOW).unwrap();
    directory.observe(b.clone(), NOW).unwrap();
    assert_eq!(directory.visible(170).len(), 2);

    let watch = WatchRequest::issue(&viewer, &a, 600, TRACK_SCREEN_VIDEO, 120, 220)
        .unwrap().verify(&a, viewer.binding(), NOW, &membership, &mut WatchReplay::default())
        .unwrap();
    let ticket_for_a = watch.issue_ticket(&host, &membership, 160, 200).unwrap();

    let mut registry = InviteRegistry::default();
    assert_eq!(
        receive_one_ticket(
            &ticket_for_a, policy, &b, &directory, 600, &membership, 170, &mut registry,
        ),
        Err(MediaError::Unauthenticated),
        "ticket A cannot authorize equally valid simultaneous stream B"
    );
    assert_eq!(registry.consumed_len(), 0);
    receive_one_ticket(
        &ticket_for_a, policy, &a, &directory, 600, &membership, 170, &mut registry,
    ).unwrap();
    assert_eq!(registry.consumed_len(), 1);
}

/// Sign a refreshed announcement with the SAME legitimate Ed25519 host key.
/// The public API generates new random stream IDs on `issue`, so this external
/// test keeps the original ID and uses the canonical public wire bytes to
/// construct an independently verifiable refresh without crate-private APIs.
#[test]
fn ticket_cannot_survive_signed_refresh_of_same_stream_id() {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signer = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let host = NativeIdentity::from_pkcs8(pkcs8.as_ref()).unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let membership = admitted_members(&host, &viewer, room);
    let policy = invite_policy(&host, &viewer, room);
    let announce_policy = AnnouncementPolicy {
        room, streamer_user: 500, pinned_host: host.binding(),
    };

    let original = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 240).unwrap();
    let first = original.verify(announce_policy, NOW).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(first.clone(), NOW).unwrap();
    let watch = WatchRequest::issue(&viewer, &first, 600, TRACK_SCREEN_VIDEO, 120, 220)
        .unwrap().verify(&first, viewer.binding(), NOW, &membership, &mut WatchReplay::default())
        .unwrap();
    let first_ticket = watch.issue_ticket(&host, &membership, 170, 210).unwrap();

    let mut refresh = original.clone();
    refresh.issued = 160;
    // Identical stream, host, tracks, expiry, room and epoch; only the signed
    // refresh timestamp differs. Ticket times fit BOTH announcements.
    let wire = refresh.to_wire().unwrap();
    let mut transcript = b"discord-native-announcement-v1".to_vec();
    transcript.extend_from_slice(&wire[..wire.len() - 64]);
    refresh.signature.copy_from_slice(signer.sign(&transcript).as_ref());
    let second = refresh.verify(announce_policy, 175).unwrap();
    assert_eq!(first.stream_id(), second.stream_id());
    assert_eq!(first.tracks(), second.tracks());
    assert_ne!(first.stream_binding().announcement_digest, second.stream_binding().announcement_digest);
    assert!(first_ticket.issued_at_ms >= second.issued());
    assert!(first_ticket.expires_at_ms <= second.expires());
    directory.observe(second.clone(), 175).unwrap();
    assert!(!directory.contains_current(&first, 180));

    let mut registry = InviteRegistry::default();
    assert_eq!(
        receive_one_ticket(
            &first_ticket, policy, &second, &directory, 600, &membership, 180, &mut registry,
        ),
        Err(MediaError::Unauthenticated),
        "old digest must not authorize the signed refresh even when time and tracks match"
    );
    assert_eq!(registry.consumed_len(), 0);

    let new_watch = WatchRequest::issue(&viewer, &second, 600, TRACK_SCREEN_VIDEO, 165, 220)
        .unwrap().verify(&second, viewer.binding(), 175, &membership, &mut WatchReplay::default())
        .unwrap();
    let new_ticket = new_watch.issue_ticket(&host, &membership, 180, 210).unwrap();
    receive_one_ticket(
        &new_ticket, policy, &second, &directory, 600, &membership, 190, &mut registry,
    ).unwrap();
    assert_eq!(registry.consumed_len(), 1);
}

/// Resetting the authenticated voice key epoch cannot carry an admission from
/// the previous epoch, even though the room/call/generation/host stay equal.
#[test]
fn ticket_cannot_cross_voice_epoch_without_consuming_nonce() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let previous = room();
    let next = VoiceRoom { epoch: previous.epoch + 1, ..previous };
    let old_membership = admitted_members(&host, &viewer, previous);
    let first = StreamAnnounce::issue(&host, previous, 500, TRACK_SCREEN_VIDEO, 100, 240)
        .unwrap().verify(AnnouncementPolicy {
            room: previous, streamer_user: 500, pinned_host: host.binding(),
        }, NOW).unwrap();
    let watch = WatchRequest::issue(&viewer, &first, 600, TRACK_SCREEN_VIDEO, 120, 220)
        .unwrap().verify(&first, viewer.binding(), NOW, &old_membership, &mut WatchReplay::default())
        .unwrap();
    let old_ticket = watch.issue_ticket(&host, &old_membership, 165, 210).unwrap();

    let mut directory = ChannelDirectory::new(previous).unwrap();
    directory.observe(first.clone(), NOW).unwrap();
    directory.reset(next).unwrap();
    assert_eq!(directory.reset(previous).err(), Some(MediaError::InvalidState));
    assert_eq!(directory.room(), next, "a retired epoch cannot be resumed");
    let second = StreamAnnounce::issue(&host, next, 500, TRACK_SCREEN_VIDEO, 150, 240)
        .unwrap().verify(AnnouncementPolicy {
            room: next, streamer_user: 500, pinned_host: host.binding(),
        }, 170).unwrap();
    directory.observe(second.clone(), 170).unwrap();
    let membership = admitted_members(&host, &viewer, next);
    let policy = invite_policy(&host, &viewer, next);
    let mut registry = InviteRegistry::default();

    // Isolate epoch mismatch with unchanged stream ID and announcement digest,
    // then exercise the full receiver against a real new-epoch announcement.
    let wrong_epoch = discord_native_media::invite::StreamBinding {
        epoch: next.epoch,
        ..first.stream_binding()
    };
    assert_eq!(
        old_ticket.verify_for_stream(policy, wrong_epoch, 600, 180, &mut registry).err(),
        Some(MediaError::Unauthenticated)
    );
    assert_eq!(
        receive_one_ticket(
            &old_ticket, policy, &second, &directory, 600, &membership, 180, &mut registry,
        ),
        Err(MediaError::Unauthenticated)
    );
    assert_eq!(registry.consumed_len(), 0);

    let fresh_watch = WatchRequest::issue(&viewer, &second, 600, TRACK_SCREEN_VIDEO, 155, 220)
        .unwrap().verify(&second, viewer.binding(), 170, &membership, &mut WatchReplay::default())
        .unwrap();
    let new_ticket = fresh_watch.issue_ticket(&host, &membership, 180, 210).unwrap();
    receive_one_ticket(
        &new_ticket, policy, &second, &directory, 600, &membership, 190, &mut registry,
    ).unwrap();
    assert_eq!(registry.consumed_len(), 1);
}

/// Even when a test membership source independently confirms two account IDs
/// against one Native key, a signed ticket for account 600 is not account 601's.
#[test]
fn ticket_cannot_change_viewer_user_with_same_native_peer() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let mut membership = admitted_members(&host, &viewer, room);
    membership.members.insert((601, viewer.binding().peer));
    assert!(membership.confirms(room, 600, viewer.binding().peer));
    assert!(membership.confirms(room, 601, viewer.binding().peer));
    let policy = invite_policy(&host, &viewer, room);
    let verified = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 240)
        .unwrap().verify(AnnouncementPolicy {
            room, streamer_user: 500, pinned_host: host.binding(),
        }, NOW).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(verified.clone(), NOW).unwrap();
    let watch = WatchRequest::issue(&viewer, &verified, 600, TRACK_SCREEN_VIDEO, 120, 220)
        .unwrap().verify(&verified, viewer.binding(), NOW, &membership, &mut WatchReplay::default())
        .unwrap();
    let ticket = watch.issue_ticket(&host, &membership, 160, 200).unwrap();

    let mut registry = InviteRegistry::default();
    assert_eq!(
        receive_one_ticket(
            &ticket, policy, &verified, &directory, 601, &membership, 170, &mut registry,
        ),
        Err(MediaError::Unauthenticated)
    );
    assert_eq!(registry.consumed_len(), 0);
    receive_one_ticket(
        &ticket, policy, &verified, &directory, 600, &membership, 170, &mut registry,
    ).unwrap();
    assert_eq!(registry.consumed_len(), 1);
}

/// Wire v1 remains parseable for migration, but its missing stream digest and
/// viewer account ID mean it can never grant admission to any live stream.
#[test]
fn legacy_v1_ticket_is_decoded_but_never_authorized_or_consumed() {
    let host = NativeIdentity::new_ephemeral().unwrap();
    let viewer = NativeIdentity::new_ephemeral().unwrap();
    let room = room();
    let policy = invite_policy(&host, &viewer, room);
    let membership = admitted_members(&host, &viewer, room);
    let verified = StreamAnnounce::issue(&host, room, 500, TRACK_SCREEN_VIDEO, 100, 240)
        .unwrap().verify(AnnouncementPolicy {
            room, streamer_user: 500, pinned_host: host.binding(),
        }, NOW).unwrap();
    let mut directory = ChannelDirectory::new(room).unwrap();
    directory.observe(verified.clone(), NOW).unwrap();
    let legacy = SignedInvite::issue(
        &host, room.room, room.call, room.generation, 160, 200,
        Some(viewer.binding().peer), TRACK_SCREEN_VIDEO,
    ).unwrap();
    let wire = RoomSignallingMessage::TargetedTicket(legacy.clone()).to_wire().unwrap();
    assert!(matches!(
        RoomSignallingMessage::from_wire(&wire).unwrap(),
        RoomSignallingMessage::TargetedTicket(ref decoded) if decoded == &legacy,
    ));

    let mut registry = InviteRegistry::default();
    assert_eq!(
        receive_one_ticket(
            &legacy, policy, &verified, &directory, 600, &membership, 170, &mut registry,
        ),
        Err(MediaError::Unauthenticated)
    );
    assert_eq!(registry.consumed_len(), 0, "legacy ticket cannot poison replay state");

    let watch = WatchRequest::issue(&viewer, &verified, 600, TRACK_SCREEN_VIDEO, 120, 220)
        .unwrap().verify(&verified, viewer.binding(), NOW, &membership, &mut WatchReplay::default())
        .unwrap();
    let bound = watch.issue_ticket(&host, &membership, 160, 200).unwrap();
    receive_one_ticket(
        &bound, policy, &verified, &directory, 600, &membership, 170, &mut registry,
    ).unwrap();
    assert_eq!(registry.consumed_len(), 1);
}
