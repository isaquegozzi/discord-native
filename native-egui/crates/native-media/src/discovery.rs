//! Native Go Live discovery and watch admission; no network or capture on load.
//! A signed announcement is presence metadata, NOT authorization to watch.
//! Membership must come from authenticated voice session state, never the
//! observational AppState.voice_participants list or an untrusted relay.

use crate::contract::{CallId, MediaError, MediaResult, PeerId, RoomId};
use crate::crypto::{NativeIdentity, PeerBinding, SessionScope};
use crate::invite::{SignedInvite, StreamBinding, VALID_TRACKS};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::BTreeMap;

pub const VERSION: u16 = 1;
pub const TTL_MS: u64 = 120_000;
pub const CLOCK_SKEW_MS: u64 = 15_000;
pub const MAX_WATCH_REQUESTS: usize = 1024;
pub const ANNOUNCE_LEN: usize =
    2 + 8 + 8 + 16 + 16 + 8 + 8 + 16 + 8 + 32 + 32 + 4 + 8 + 8 + 16 + 64;
pub const WATCH_LEN: usize = 2 + 32 + 8 + 32 + 32 + 32 + 4 + 8 + 8 + 16 + 64;
pub const STOP_LEN: usize = 2 + 8 + 8 + 16 + 16 + 8 + 8 + 16 + 32 + 8 + 16 + 64;
/// Fixed signed unicast viewer-leave body: version, complete VoiceRoom,
/// stream id/digest/epoch, viewer account/binding, pinned host, clock, nonce.
pub const WATCH_LEAVE_LEN: usize = 2 + 64 + 16 + 32 + 8 + 8 + 32 + 32 + 32 + 8 + 16 + 64;
pub const WATCH_LEAVE_TTL_MS: u64 = 15_000;
const ANNOUNCE_TAG: &[u8] = b"discord-native-announcement-v1";
const WATCH_TAG: &[u8] = b"discord-native-watch-v1";
const STOP_TAG: &[u8] = b"discord-native-stop-v1";
const WATCH_LEAVE_TAG: &[u8] = b"discord-native-watch-leave-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VoiceRoom {
    pub guild: u64,
    pub channel: u64,
    pub room: RoomId,
    pub call: CallId,
    pub generation: u64,
    pub epoch: u64,
}
impl VoiceRoom {
    pub fn valid(&self) -> bool {
        self.guild != 0
            && self.channel != 0
            && self.room != [0; 16]
            && self.call != [0; 16]
            && self.generation != 0
            && self.epoch != 0
    }
    pub fn binds(&self, scope: SessionScope) -> bool {
        self.valid()
            && scope.valid()
            && self.room == scope.room
            && self.call == scope.call
            && self.generation == scope.generation
            && self.epoch == scope.epoch
    }
    fn append(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.guild.to_be_bytes());
        bytes.extend_from_slice(&self.channel.to_be_bytes());
        bytes.extend_from_slice(&self.room);
        bytes.extend_from_slice(&self.call);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
    }
}

/// Implement only from independently authenticated voice membership.
/// If channel, user or peer binding cannot be verified, return false.
pub trait AuthenticatedVoiceMembership {
    fn confirms(&self, room: VoiceRoom, user_id: u64, peer: PeerId) -> bool;
}
pub struct DenyAllMembership;
impl AuthenticatedVoiceMembership for DenyAllMembership {
    fn confirms(&self, _: VoiceRoom, _: u64, _: PeerId) -> bool {
        false
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamAnnounce {
    pub version: u16,
    pub room: VoiceRoom,
    pub stream_id: [u8; 16],
    pub streamer_user: u64,
    pub host: PeerBinding,
    pub tracks: u32,
    pub issued: u64,
    pub expires: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}
#[derive(Clone, Copy, Debug)]
pub struct AnnouncementPolicy {
    pub room: VoiceRoom,
    pub streamer_user: u64,
    pub pinned_host: PeerBinding,
}
#[derive(Clone, Debug)]
pub struct VerifiedAnnouncement {
    announce: StreamAnnounce,
    digest: [u8; 32],
}
impl VerifiedAnnouncement {
    pub fn room(&self) -> VoiceRoom {
        self.announce.room
    }
    pub fn host(&self) -> PeerBinding {
        self.announce.host
    }
    pub fn streamer_user(&self) -> u64 {
        self.announce.streamer_user
    }
    pub fn stream_id(&self) -> [u8; 16] {
        self.announce.stream_id
    }
    pub fn tracks(&self) -> u32 {
        self.announce.tracks
    }
    pub fn issued(&self) -> u64 {
        self.announce.issued
    }
    pub fn expires(&self) -> u64 {
        self.announce.expires
    }
    /// Cryptographic binding consumed by stream-ticket v2. It changes on
    /// every signed refresh and at each voice-key epoch.
    pub fn stream_binding(&self) -> crate::invite::StreamBinding {
        crate::invite::StreamBinding {
            stream_id: self.announce.stream_id,
            announcement_digest: self.digest,
            epoch: self.announce.room.epoch,
        }
    }
}

pub const MAX_DISCOVERED_STREAMS: usize = 128;
/// Stores only presence announcements whose signature and independent host
/// identity pin have already been checked. No decoder or media key lives here.
/// An announced stream is NOT proof that frames are reaching viewers.
#[derive(Clone, Default)]
pub struct StreamDirectory {
    active: BTreeMap<(VoiceRoomKey, [u8; 16]), VerifiedAnnouncement>,
    /// A signed stop must prevent an untrusted relay from resurrecting an
    /// announcement it cached before the host stopped transmitting.
    tombstones: BTreeMap<(VoiceRoomKey, [u8; 16]), u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct VoiceRoomKey {
    guild: u64,
    channel: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnnouncedStream {
    pub guild: u64,
    pub channel: u64,
    pub stream_id: [u8; 16],
    pub streamer_user: u64,
    pub host: PeerId,
    pub tracks: u32,
}

impl StreamDirectory {
    pub fn len(&self) -> usize {
        self.active.len()
    }
    /// A previously verified value is NOT a standing authorization to admit
    /// viewers. A signed stop, expiry or newer signed announcement for the
    /// same stream id revokes the old value even while its TTL remains valid.
    pub fn contains_current(&self, announcement: &VerifiedAnnouncement, now: u64) -> bool {
        let room = announcement.room();
        let key = (
            VoiceRoomKey { guild: room.guild, channel: room.channel },
            announcement.stream_id(),
        );
        self.active.get(&key).is_some_and(|current| {
            current.room() == room
                && current.digest == announcement.digest
                && time_ok(current.announce.issued, current.announce.expires, now)
        })
    }
    pub fn observe(&mut self, announcement: VerifiedAnnouncement, now: u64) -> MediaResult<()> {
        if !time_ok(
            announcement.announce.issued,
            announcement.announce.expires,
            now,
        ) {
            return Err(MediaError::Unauthenticated);
        }
        let room = announcement.room();
        let key = (
            VoiceRoomKey {
                guild: room.guild,
                channel: room.channel,
            },
            announcement.stream_id(),
        );
        self.tombstones.retain(|_, expiry| *expiry >= now);
        if self.tombstones.contains_key(&key) {
            return Err(MediaError::Replay);
        }
        // A reissued signed announcement may refresh one stream, but cannot
        // change its identity or current call scope underneath the same id.
        if let Some(old) = self.active.get(&key) {
            if old.host() != announcement.host()
                || old.room() != announcement.room()
                || old.streamer_user() != announcement.streamer_user()
            {
                return Err(MediaError::Unauthenticated);
            }
            if announcement.announce.issued <= old.announce.issued {
                return if announcement.digest == old.digest {
                    Ok(())
                } else {
                    Err(MediaError::Replay)
                };
            }
        } else {
            // Every active announcement must retain capacity for its eventual
            // signed Stop tombstone. Otherwise a full tombstone ledger permits
            // a visible stream whose Stop is rejected with Budget.
            self.active.retain(|_, item| item.announce.expires >= now);
            if self.active.len().saturating_add(self.tombstones.len()) >= MAX_DISCOVERED_STREAMS {
                return Err(MediaError::Budget);
            }
        }
        self.active.insert(key, announcement);
        Ok(())
    }
    /// Call on leave/reconnect/logout; presence must not survive a new epoch.
    pub fn clear(&mut self) {
        self.active.clear();
        self.tombstones.clear();
    }
    pub fn visible(&self, room: VoiceRoom, now: u64) -> Vec<AnnouncedStream> {
        self.active
            .iter()
            .filter_map(|((key, id), item)| {
                if key.guild != room.guild
                    || key.channel != room.channel
                    || item.room() != room
                    || !time_ok(item.announce.issued, item.announce.expires, now)
                {
                    return None;
                }
                Some(AnnouncedStream {
                    guild: key.guild,
                    channel: key.channel,
                    stream_id: *id,
                    streamer_user: item.streamer_user(),
                    host: item.host().peer,
                    tracks: item.announce.tracks,
                })
            })
            .collect()
    }

    /// Remove a live announcement after verifying the host's signed Stop.
    /// The tombstone protects against re-announcement of the same stream id
    /// by a replaying relay until the original announcement expires.
    pub fn stop(&mut self, stop: &StreamStop, now: u64) -> MediaResult<()> {
        let key = (
            VoiceRoomKey {
                guild: stop.room.guild,
                channel: stop.room.channel,
            },
            stop.stream_id,
        );
        let current = self.active.get(&key).ok_or(MediaError::InvalidState)?;
        stop.verify(current, now)?;
        let expiry = current.announce.expires;
        self.tombstones.retain(|_, until| *until >= now);
        if self.tombstones.len() >= MAX_DISCOVERED_STREAMS {
            return Err(MediaError::Budget);
        }
        self.tombstones.insert(key, expiry);
        self.active.remove(&key);
        Ok(())
    }
}

/// Signed end-of-stream signal. Distinct from logout/voice disconnect, which
/// always clears the local stream directory even if this packet is lost.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamStop {
    pub version: u16,
    pub room: VoiceRoom,
    pub stream_id: [u8; 16],
    pub host: PeerId,
    pub issued: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

impl StreamStop {
    pub fn issue(
        host: &NativeIdentity,
        current: &VerifiedAnnouncement,
        issued: u64,
    ) -> MediaResult<Self> {
        if host.binding() != current.host() || issued < current.announce.issued {
            return Err(MediaError::Unauthenticated);
        }
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| MediaError::Unavailable)?;
        let mut stop = Self {
            version: VERSION,
            room: current.room(),
            stream_id: current.stream_id(),
            host: current.host().peer,
            issued,
            nonce,
            signature: [0; 64],
        };
        stop.signature = host.sign_control(&stop.transcript()?);
        Ok(stop)
    }
    fn unsigned(&self) -> MediaResult<Vec<u8>> {
        if self.version != VERSION
            || !self.room.valid()
            || self.stream_id == [0; 16]
            || self.host == [0; 32]
            || self.issued == 0
            || self.nonce == [0; 16]
        {
            return Err(MediaError::InvalidFrame);
        }
        let mut bytes = Vec::with_capacity(STOP_LEN - 64);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        self.room.append(&mut bytes);
        bytes.extend_from_slice(&self.stream_id);
        bytes.extend_from_slice(&self.host);
        bytes.extend_from_slice(&self.issued.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        Ok(bytes)
    }
    fn transcript(&self) -> MediaResult<Vec<u8>> {
        let mut bytes = STOP_TAG.to_vec();
        bytes.extend_from_slice(&self.unsigned()?);
        Ok(bytes)
    }
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        let mut bytes = self.unsigned()?;
        bytes.extend_from_slice(&self.signature);
        debug_assert_eq!(bytes.len(), STOP_LEN);
        Ok(bytes)
    }
    pub fn from_wire(wire: &[u8]) -> MediaResult<Self> {
        if wire.len() != STOP_LEN {
            return Err(MediaError::InvalidFrame);
        }
        let mut at = 0;
        let version = u16::from_be_bytes(take::<2>(wire, &mut at)?);
        let room = read_room(wire, &mut at)?;
        let stream_id = take::<16>(wire, &mut at)?;
        let host = take::<32>(wire, &mut at)?;
        let issued = u64::from_be_bytes(take::<8>(wire, &mut at)?);
        let nonce = take::<16>(wire, &mut at)?;
        let signature = take::<64>(wire, &mut at)?;
        if at != wire.len() {
            return Err(MediaError::InvalidFrame);
        }
        let stop = Self {
            version,
            room,
            stream_id,
            host,
            issued,
            nonce,
            signature,
        };
        stop.unsigned()?;
        Ok(stop)
    }
    fn verify(&self, current: &VerifiedAnnouncement, now: u64) -> MediaResult<()> {
        self.unsigned()?;
        if self.room != current.room()
            || self.stream_id != current.stream_id()
            || self.host != current.host().peer
            || self.issued < current.announce.issued
            || self.issued > now.saturating_add(CLOCK_SKEW_MS)
            || now.saturating_sub(self.issued) > TTL_MS
        {
            return Err(MediaError::Unauthenticated);
        }
        current
            .host()
            .verify_signature(&self.transcript()?, &self.signature)
    }
}

/// A viewer can close *its own* current watch, never the publisher's room.
/// This is a signed terminal request, not proof of Core OAuth/DAVE membership:
/// only an issuer-approved directed relay and an exact pinned current viewer
/// are allowed to consume it. No WatchLeave is a room-wide StreamStop.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchLeave {
    pub version: u16,
    pub room: VoiceRoom,
    pub stream: StreamBinding,
    pub viewer_user: u64,
    pub viewer: PeerBinding,
    pub host_peer: PeerId,
    pub issued: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

/// Bounded anti-replay registry local to one publisher's verified watch.
/// The issuer independently rejects nonce replay and revoked grants.
#[derive(Default)]
pub struct WatchLeaveReplay {
    seen: BTreeMap<(StreamBindingId, PeerId, [u8; 16]), u64>,
}
type StreamBindingId = [u8; 16];
impl WatchLeaveReplay {
    pub fn len(&self) -> usize { self.seen.len() }
    fn consume(&mut self, stream: StreamBindingId, viewer: PeerId,
        nonce: [u8; 16], now: u64) -> MediaResult<()> {
        self.seen.retain(|_, until| *until >= now);
        let key = (stream, viewer, nonce);
        if self.seen.contains_key(&key) { return Err(MediaError::Replay); }
        if self.seen.len() >= MAX_WATCH_REQUESTS { return Err(MediaError::Budget); }
        self.seen.insert(key, now.saturating_add(WATCH_LEAVE_TTL_MS));
        Ok(())
    }
}
impl WatchLeave {
    pub fn issue(
        identity: &NativeIdentity, current: &VerifiedAnnouncement,
        viewer_user: u64, issued: u64,
    ) -> MediaResult<Self> {
        if issued < current.issued() || issued >= current.expires() { return Err(MediaError::Stale); }
        let mut nonce = [0; 16];
        SystemRandom::new().fill(&mut nonce).map_err(|_| MediaError::Unavailable)?;
        let mut leave = Self {
            version: VERSION, room: current.room(), stream: current.stream_binding(),
            viewer_user, viewer: identity.binding(), host_peer: current.host().peer,
            issued, nonce, signature: [0; 64],
        };
        leave.signature = identity.sign_control(&leave.transcript()?);
        Ok(leave)
    }
    fn unsigned(&self) -> MediaResult<Vec<u8>> {
        if self.version != VERSION || !self.room.valid()
            || self.stream.stream_id == [0; 16]
            || self.stream.announcement_digest == [0; 32]
            || self.stream.epoch != self.room.epoch
            || self.viewer_user == 0 || !self.viewer.verify()
            || self.host_peer == [0; 32] || self.host_peer == self.viewer.peer
            || self.issued == 0 || self.nonce == [0; 16]
        { return Err(MediaError::InvalidFrame); }
        let mut out = Vec::with_capacity(WATCH_LEAVE_LEN - 64);
        out.extend_from_slice(&self.version.to_be_bytes());
        self.room.append(&mut out);
        out.extend_from_slice(&self.stream.stream_id);
        out.extend_from_slice(&self.stream.announcement_digest);
        out.extend_from_slice(&self.stream.epoch.to_be_bytes());
        out.extend_from_slice(&self.viewer_user.to_be_bytes());
        out.extend_from_slice(&self.viewer.peer);
        out.extend_from_slice(&self.viewer.signing_public_key);
        out.extend_from_slice(&self.host_peer);
        out.extend_from_slice(&self.issued.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        Ok(out)
    }
    fn transcript(&self) -> MediaResult<Vec<u8>> {
        let mut out = WATCH_LEAVE_TAG.to_vec();
        out.extend_from_slice(&self.unsigned()?);
        Ok(out)
    }
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        let mut out = self.unsigned()?;
        out.extend_from_slice(&self.signature);
        debug_assert_eq!(out.len(), WATCH_LEAVE_LEN);
        Ok(out)
    }
    pub fn from_wire(wire: &[u8]) -> MediaResult<Self> {
        if wire.len() != WATCH_LEAVE_LEN { return Err(MediaError::InvalidFrame); }
        let mut at = 0;
        let version = u16::from_be_bytes(take::<2>(wire, &mut at)?);
        let room = read_room(wire, &mut at)?;
        let stream = StreamBinding {
            stream_id: take::<16>(wire, &mut at)?,
            announcement_digest: take::<32>(wire, &mut at)?,
            epoch: u64::from_be_bytes(take::<8>(wire, &mut at)?),
        };
        let viewer_user = u64::from_be_bytes(take::<8>(wire, &mut at)?);
        let viewer = PeerBinding {
            peer: take::<32>(wire, &mut at)?,
            signing_public_key: take::<32>(wire, &mut at)?,
        };
        let host_peer = take::<32>(wire, &mut at)?;
        let issued = u64::from_be_bytes(take::<8>(wire, &mut at)?);
        let nonce = take::<16>(wire, &mut at)?;
        let signature = take::<64>(wire, &mut at)?;
        if at != wire.len() { return Err(MediaError::InvalidFrame); }
        let leave = Self {
            version, room, stream, viewer_user, viewer, host_peer,
            issued, nonce, signature,
        };
        leave.unsigned()?;
        Ok(leave)
    }
    /// Validate the *exact* authenticated current stream and pinned viewer.
    /// The sender must also check the already admitted v2 ticket before
    /// interpreting a successful verification as permission to stop its owner.
    pub fn verify<M: AuthenticatedVoiceMembership>(
        &self, current: &VerifiedAnnouncement, pinned_viewer: PeerBinding,
        expected_viewer_user: u64, now: u64, membership: &M,
        replay: &mut WatchLeaveReplay,
    ) -> MediaResult<()> {
        self.unsigned()?;
        if self.room != current.room() || self.stream != current.stream_binding()
            || self.host_peer != current.host().peer || self.viewer != pinned_viewer
            || self.viewer_user != expected_viewer_user
            || self.issued < current.issued()
            || self.issued > now.saturating_add(CLOCK_SKEW_MS)
            || now.saturating_sub(self.issued) > WATCH_LEAVE_TTL_MS
            || now > current.expires()
            || !membership.confirms(self.room, expected_viewer_user, pinned_viewer.peer)
            || !membership.confirms(self.room, current.streamer_user(), current.host().peer)
        { return Err(MediaError::Unauthenticated); }
        pinned_viewer.verify_signature(&self.transcript()?, &self.signature)?;
        replay.consume(self.stream.stream_id, pinned_viewer.peer, self.nonce, now)
    }
}

impl StreamAnnounce {
    pub fn issue(
        identity: &NativeIdentity,
        room: VoiceRoom,
        streamer_user: u64,
        tracks: u32,
        issued: u64,
        expires: u64,
    ) -> MediaResult<Self> {
        let rng = SystemRandom::new();
        let mut stream_id = [0; 16];
        let mut nonce = [0; 16];
        rng.fill(&mut stream_id)
            .map_err(|_| MediaError::Unavailable)?;
        rng.fill(&mut nonce).map_err(|_| MediaError::Unavailable)?;
        let mut msg = Self {
            version: VERSION,
            room,
            stream_id,
            streamer_user,
            host: identity.binding(),
            tracks,
            issued,
            expires,
            nonce,
            signature: [0; 64],
        };
        msg.signature = identity.sign_control(&msg.transcript()?);
        Ok(msg)
    }
    /// Continue the same live stream with a NEW signed digest and nonce. The
    /// caller must still own the publisher identity, and every subsequent
    /// WatchRequest/ticket must explicitly bind this fresh digest.
    pub fn refresh(
        identity: &NativeIdentity,
        current: &VerifiedAnnouncement,
        issued: u64,
        expires: u64,
    ) -> MediaResult<Self> {
        if identity.binding() != current.host()
            || issued <= current.issued()
            || issued > current.expires()
            || current.room().epoch == 0
        {
            return Err(MediaError::Unauthenticated);
        }
        let mut next = Self::issue(
            identity, current.room(), current.streamer_user(),
            current.tracks(), issued, expires,
        )?;
        next.stream_id = current.stream_id();
        next.signature = identity.sign_control(&next.transcript()?);
        Ok(next)
    }
    fn fields(&self) -> MediaResult<()> {
        if self.version != VERSION
            || !self.room.valid()
            || self.stream_id == [0; 16]
            || self.streamer_user == 0
            || !self.host.verify()
            || self.tracks == 0
            || self.tracks & !VALID_TRACKS != 0
            || !lifetime(self.issued, self.expires)
            || self.nonce == [0; 16]
        {
            return Err(MediaError::InvalidFrame);
        }
        Ok(())
    }
    fn unsigned(&self) -> MediaResult<Vec<u8>> {
        self.fields()?;
        let mut bytes = Vec::with_capacity(ANNOUNCE_LEN - 64);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        self.room.append(&mut bytes);
        bytes.extend_from_slice(&self.stream_id);
        bytes.extend_from_slice(&self.streamer_user.to_be_bytes());
        bytes.extend_from_slice(&self.host.peer);
        bytes.extend_from_slice(&self.host.signing_public_key);
        bytes.extend_from_slice(&self.tracks.to_be_bytes());
        bytes.extend_from_slice(&self.issued.to_be_bytes());
        bytes.extend_from_slice(&self.expires.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        Ok(bytes)
    }
    fn transcript(&self) -> MediaResult<Vec<u8>> {
        let mut transcript = ANNOUNCE_TAG.to_vec();
        transcript.extend_from_slice(&self.unsigned()?);
        Ok(transcript)
    }
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        let mut wire = self.unsigned()?;
        wire.extend_from_slice(&self.signature);
        debug_assert_eq!(wire.len(), ANNOUNCE_LEN);
        Ok(wire)
    }
    pub fn from_wire(wire: &[u8]) -> MediaResult<Self> {
        if wire.len() != ANNOUNCE_LEN {
            return Err(MediaError::InvalidFrame);
        }
        let mut i = 0;
        let version = u16::from_be_bytes(take::<2>(wire, &mut i)?);
        let room = read_room(wire, &mut i)?;
        let stream_id = take::<16>(wire, &mut i)?;
        let streamer_user = u64::from_be_bytes(take::<8>(wire, &mut i)?);
        let peer = take::<32>(wire, &mut i)?;
        let signing_public_key = take::<32>(wire, &mut i)?;
        let tracks = u32::from_be_bytes(take::<4>(wire, &mut i)?);
        let issued = u64::from_be_bytes(take::<8>(wire, &mut i)?);
        let expires = u64::from_be_bytes(take::<8>(wire, &mut i)?);
        let nonce = take::<16>(wire, &mut i)?;
        let signature = take::<64>(wire, &mut i)?;
        if i != wire.len() {
            return Err(MediaError::InvalidFrame);
        }
        let msg = Self {
            version,
            room,
            stream_id,
            streamer_user,
            host: PeerBinding {
                peer,
                signing_public_key,
            },
            tracks,
            issued,
            expires,
            nonce,
            signature,
        };
        msg.fields()?;
        Ok(msg)
    }
    pub fn verify(
        &self,
        policy: AnnouncementPolicy,
        now: u64,
    ) -> MediaResult<VerifiedAnnouncement> {
        self.fields()?;
        if self.room != policy.room
            || self.streamer_user != policy.streamer_user
            || self.host != policy.pinned_host
            || !policy.pinned_host.verify()
            || !time_ok(self.issued, self.expires, now)
        {
            return Err(MediaError::Unauthenticated);
        }
        policy
            .pinned_host
            .verify_signature(&self.transcript()?, &self.signature)?;
        let digest = sha256(&self.to_wire()?);
        Ok(VerifiedAnnouncement {
            announce: self.clone(),
            digest,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchRequest {
    pub version: u16,
    pub announce_digest: [u8; 32],
    pub viewer_user: u64,
    pub viewer: PeerBinding,
    pub host_peer: PeerId,
    pub tracks: u32,
    pub issued: u64,
    pub expires: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}
#[derive(Clone, Copy, Debug)]
pub struct VerifiedWatch {
    room: VoiceRoom,
    stream_id: [u8; 16],
    announce_digest: [u8; 32],
    host: PeerId,
    viewer: PeerId,
    host_user: u64,
    viewer_user: u64,
    tracks: u32,
    admitted_at: u64,
    valid_until: u64,
}
impl VerifiedWatch {
    pub fn stream_id(&self) -> [u8; 16] {
        self.stream_id
    }
    pub fn viewer(&self) -> PeerId {
        self.viewer
    }
    pub fn room(&self) -> VoiceRoom {
        self.room
    }
    /// A Watch is tied to the exact signed announcement the viewer saw,
    /// not merely its reusable stream id. A host refresh must not inherit an
    /// older watch authorization.
    pub fn matches_announcement(&self, current: &VerifiedAnnouncement) -> bool {
        self.room == current.room()
            && self.stream_id == current.stream_id()
            && self.host == current.host().peer
            && self.announce_digest == current.digest
    }
    /// One internal SignedInvite is minted PER accepted viewer.
    /// The streamer's current verified roster is rechecked at ticket time:
    /// a user who left the call between Watch click and reply must be denied.
    pub fn issue_ticket<M: AuthenticatedVoiceMembership>(
        &self,
        host: &NativeIdentity,
        members: &M,
        issued: u64,
        expires: u64,
    ) -> MediaResult<SignedInvite> {
        if host.binding().peer != self.host
            || !members.confirms(self.room, self.host_user, self.host)
            || !members.confirms(self.room, self.viewer_user, self.viewer)
            || issued < self.admitted_at
            || issued > self.valid_until
            || expires > self.valid_until
        {
            return Err(MediaError::Unauthenticated);
        }
        SignedInvite::issue_for_stream(
            host,
            self.room.room,
            self.room.call,
            self.room.generation,
            issued,
            expires,
            self.viewer,
            self.tracks,
            crate::invite::StreamBinding {
                stream_id: self.stream_id,
                announcement_digest: self.announce_digest,
                epoch: self.room.epoch,
            },
            self.viewer_user,
        )
    }
}

#[derive(Default)]
pub struct WatchReplay {
    seen: BTreeMap<([u8; 32], PeerId, [u8; 16]), u64>,
}
impl WatchReplay {
    pub fn len(&self) -> usize {
        self.seen.len()
    }
    fn accept(
        &mut self,
        key: ([u8; 32], PeerId, [u8; 16]),
        expiry: u64,
        now: u64,
    ) -> MediaResult<()> {
        self.seen.retain(|_, ends| *ends >= now);
        if self.seen.contains_key(&key) {
            return Err(MediaError::Replay);
        }
        if self.seen.len() >= MAX_WATCH_REQUESTS {
            return Err(MediaError::Budget);
        }
        self.seen.insert(key, expiry);
        Ok(())
    }
}
impl WatchRequest {
    pub fn issue(
        identity: &NativeIdentity,
        stream: &VerifiedAnnouncement,
        viewer_user: u64,
        tracks: u32,
        issued: u64,
        expires: u64,
    ) -> MediaResult<Self> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| MediaError::Unavailable)?;
        let mut msg = Self {
            version: VERSION,
            announce_digest: stream.digest,
            viewer_user,
            viewer: identity.binding(),
            host_peer: stream.host().peer,
            tracks,
            issued,
            expires,
            nonce,
            signature: [0; 64],
        };
        msg.fields()?;
        if tracks & !stream.announce.tracks != 0 {
            return Err(MediaError::Unauthenticated);
        }
        msg.signature = identity.sign_control(&msg.transcript()?);
        Ok(msg)
    }
    fn fields(&self) -> MediaResult<()> {
        if self.version != VERSION
            || self.announce_digest == [0; 32]
            || self.viewer_user == 0
            || !self.viewer.verify()
            || self.host_peer == [0; 32]
            || self.host_peer == self.viewer.peer
            || self.tracks == 0
            || self.tracks & !VALID_TRACKS != 0
            || !lifetime(self.issued, self.expires)
            || self.nonce == [0; 16]
        {
            return Err(MediaError::InvalidFrame);
        }
        Ok(())
    }
    fn unsigned(&self) -> MediaResult<Vec<u8>> {
        self.fields()?;
        let mut bytes = Vec::with_capacity(WATCH_LEN - 64);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.announce_digest);
        bytes.extend_from_slice(&self.viewer_user.to_be_bytes());
        bytes.extend_from_slice(&self.viewer.peer);
        bytes.extend_from_slice(&self.viewer.signing_public_key);
        bytes.extend_from_slice(&self.host_peer);
        bytes.extend_from_slice(&self.tracks.to_be_bytes());
        bytes.extend_from_slice(&self.issued.to_be_bytes());
        bytes.extend_from_slice(&self.expires.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        Ok(bytes)
    }
    fn transcript(&self) -> MediaResult<Vec<u8>> {
        let mut bytes = WATCH_TAG.to_vec();
        bytes.extend_from_slice(&self.unsigned()?);
        Ok(bytes)
    }
    pub fn to_wire(&self) -> MediaResult<Vec<u8>> {
        let mut bytes = self.unsigned()?;
        bytes.extend_from_slice(&self.signature);
        debug_assert_eq!(bytes.len(), WATCH_LEN);
        Ok(bytes)
    }
    pub fn from_wire(bytes: &[u8]) -> MediaResult<Self> {
        if bytes.len() != WATCH_LEN {
            return Err(MediaError::InvalidFrame);
        }
        let mut i = 0;
        let version = u16::from_be_bytes(take::<2>(bytes, &mut i)?);
        let announce_digest = take::<32>(bytes, &mut i)?;
        let viewer_user = u64::from_be_bytes(take::<8>(bytes, &mut i)?);
        let peer = take::<32>(bytes, &mut i)?;
        let signing_public_key = take::<32>(bytes, &mut i)?;
        let host_peer = take::<32>(bytes, &mut i)?;
        let tracks = u32::from_be_bytes(take::<4>(bytes, &mut i)?);
        let issued = u64::from_be_bytes(take::<8>(bytes, &mut i)?);
        let expires = u64::from_be_bytes(take::<8>(bytes, &mut i)?);
        let nonce = take::<16>(bytes, &mut i)?;
        let signature = take::<64>(bytes, &mut i)?;
        if i != bytes.len() {
            return Err(MediaError::InvalidFrame);
        }
        let msg = Self {
            version,
            announce_digest,
            viewer_user,
            viewer: PeerBinding {
                peer,
                signing_public_key,
            },
            host_peer,
            tracks,
            issued,
            expires,
            nonce,
            signature,
        };
        msg.fields()?;
        Ok(msg)
    }
    pub fn verify<M: AuthenticatedVoiceMembership>(
        &self,
        stream: &VerifiedAnnouncement,
        pinned_viewer: PeerBinding,
        now: u64,
        members: &M,
        replay: &mut WatchReplay,
    ) -> MediaResult<VerifiedWatch> {
        self.fields()?;
        if self.announce_digest != stream.digest
            || self.host_peer != stream.host().peer
            || self.viewer != pinned_viewer
            || !pinned_viewer.verify()
            || self.tracks & !stream.announce.tracks != 0
            || !time_ok(self.issued, self.expires, now)
            || !time_ok(stream.announce.issued, stream.announce.expires, now)
        {
            return Err(MediaError::Unauthenticated);
        }
        pinned_viewer.verify_signature(&self.transcript()?, &self.signature)?;
        if !members.confirms(stream.room(), stream.streamer_user(), stream.host().peer)
            || !members.confirms(stream.room(), self.viewer_user, self.viewer.peer)
        {
            return Err(MediaError::Unauthenticated);
        }
        replay.accept(
            (self.announce_digest, self.viewer.peer, self.nonce),
            self.expires,
            now,
        )?;
        Ok(VerifiedWatch {
            room: stream.room(),
            stream_id: stream.stream_id(),
            announce_digest: stream.digest,
            host: stream.host().peer,
            viewer: self.viewer.peer,
            host_user: stream.streamer_user(),
            viewer_user: self.viewer_user,
            tracks: self.tracks,
            admitted_at: now,
            valid_until: self.expires.min(stream.announce.expires),
        })
    }
}
fn lifetime(issued: u64, expires: u64) -> bool {
    issued != 0 && expires > issued && expires - issued <= TTL_MS
}
fn time_ok(issued: u64, expires: u64, now: u64) -> bool {
    lifetime(issued, expires) && now.saturating_add(CLOCK_SKEW_MS) >= issued && now <= expires
}
fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA256")
}
fn take<const N: usize>(wire: &[u8], at: &mut usize) -> MediaResult<[u8; N]> {
    let end = at.checked_add(N).ok_or(MediaError::InvalidFrame)?;
    let out = wire
        .get(*at..end)
        .ok_or(MediaError::InvalidFrame)?
        .try_into()
        .map_err(|_| MediaError::InvalidFrame)?;
    *at = end;
    Ok(out)
}
fn read_room(wire: &[u8], at: &mut usize) -> MediaResult<VoiceRoom> {
    Ok(VoiceRoom {
        guild: u64::from_be_bytes(take::<8>(wire, at)?),
        channel: u64::from_be_bytes(take::<8>(wire, at)?),
        room: take::<16>(wire, at)?,
        call: take::<16>(wire, at)?,
        generation: u64::from_be_bytes(take::<8>(wire, at)?),
        epoch: u64::from_be_bytes(take::<8>(wire, at)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::invite::{InvitePolicy, InviteRegistry, TRACK_SCREEN_VIDEO};
    use crate::signalling_wire::{RoomSignallingMessage, SignallingMessage};
    use std::collections::BTreeSet;

    struct AuthenticatedTestCall {
        room: VoiceRoom,
        members: BTreeSet<(u64, PeerId)>,
    }
    impl AuthenticatedVoiceMembership for AuthenticatedTestCall {
        fn confirms(&self, room: VoiceRoom, user: u64, peer: PeerId) -> bool {
            room == self.room && self.members.contains(&(user, peer))
        }
    }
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
    fn setup() -> (
        NativeIdentity,
        NativeIdentity,
        VerifiedAnnouncement,
        WatchRequest,
        AuthenticatedTestCall,
    ) {
        let host = NativeIdentity::new_ephemeral().unwrap();
        let viewer = NativeIdentity::new_ephemeral().unwrap();
        let announced =
            StreamAnnounce::issue(&host, room(), 500, TRACK_SCREEN_VIDEO, 100, 200).unwrap();
        let verified = StreamAnnounce::from_wire(&announced.to_wire().unwrap())
            .unwrap()
            .verify(
                AnnouncementPolicy {
                    room: room(),
                    streamer_user: 500,
                    pinned_host: host.binding(),
                },
                150,
            )
            .unwrap();
        let request =
            WatchRequest::issue(&viewer, &verified, 600, TRACK_SCREEN_VIDEO, 120, 190).unwrap();
        let members = BTreeSet::from([(500, host.binding().peer), (600, viewer.binding().peer)]);
        let roster = AuthenticatedTestCall {
            room: room(),
            members,
        };
        (host, viewer, verified, request, roster)
    }
    #[test]
    fn signed_refresh_reuses_stream_identity_but_requires_fresh_digest_and_viewer_proof() {
        let (host, viewer, old, previous_watch, roster) = setup();
        let impostor = NativeIdentity::new_ephemeral().unwrap();
        assert!(StreamAnnounce::refresh(&impostor, &old, 160, 260).is_err());
        assert!(StreamAnnounce::refresh(&host, &old, 100, 200).is_err());
        assert!(StreamAnnounce::refresh(&host, &old, 201, 280).is_err());
        let refreshed = StreamAnnounce::refresh(&host, &old, 160, 260).unwrap();
        let parsed = StreamAnnounce::from_wire(&refreshed.to_wire().unwrap()).unwrap();
        let new = parsed.verify(AnnouncementPolicy {
            room: room(), streamer_user: 500, pinned_host: host.binding(),
        }, 160).unwrap();
        assert_eq!(old.stream_id(), new.stream_id());
        assert_eq!(old.room(), new.room());
        assert_eq!(old.host(), new.host());
        assert_ne!(old.stream_binding(), new.stream_binding());
        let mut registry = WatchReplay::default();
        assert!(previous_watch.verify(
            &new, viewer.binding(), 160, &roster, &mut registry,
        ).is_err(), "old watch signature may never authorize refreshed digest");
        let watch = WatchRequest::issue(
            &viewer, &new, 600, TRACK_SCREEN_VIDEO, 161, 240,
        ).unwrap();
        let admitted = watch.verify(
            &new, viewer.binding(), 162, &roster, &mut registry,
        ).unwrap();
        let signed_ticket = admitted.issue_ticket(&host, &roster, 163, 228).unwrap();
        let mut tickets = InviteRegistry::default();
        let policy = InvitePolicy {
            pinned_host: host.binding(), local_guest: viewer.binding().peer,
            room: room().room, call: room().call, generation: room().generation,
            requested_tracks: TRACK_SCREEN_VIDEO,
        };
        assert!(signed_ticket.verify_for_stream(
            policy, new.stream_binding(), 600, 164, &mut tickets,
        ).is_ok());
        assert!(signed_ticket.verify_for_stream(
            policy, old.stream_binding(), 600, 165, &mut InviteRegistry::default(),
        ).is_err(), "the renewed ticket cannot be reused for the original announcement");
        assert_eq!(watch.verify(
            &new, viewer.binding(), 165, &roster, &mut registry,
        ).err(), Some(MediaError::Replay));
        assert!(signed_ticket.verify_for_stream(
            policy, new.stream_binding(), 600, 228, &mut InviteRegistry::default(),
        ).is_ok(), "ticket remains signed until its expiry; receiver policy sets cutoff");
        assert!(signed_ticket.verify_for_stream(
            policy, new.stream_binding(), 600, 229, &mut InviteRegistry::default(),
        ).is_err());
    }
    #[test]
    fn signed_watch_leave_is_exact_viewer_stream_room_and_replay_safe() {
        let (host, viewer, announced, _, mut roster) = setup();
        let leave = WatchLeave::issue(&viewer, &announced, 600, 160).unwrap();
        let wire = leave.to_wire().unwrap();
        assert_eq!(wire.len(), WATCH_LEAVE_LEN);
        let outer = RoomSignallingMessage::WatchLeave(leave.clone()).to_wire().unwrap();
        let RoomSignallingMessage::WatchLeave(decoded) =
            RoomSignallingMessage::from_wire(&outer).unwrap()
        else { panic!("WatchLeave must not be decoded as StreamStop"); };
        assert_eq!(decoded, leave);
        assert!(WatchLeave::from_wire(&wire[..wire.len() - 1]).is_err());
        let mut trailing = wire.clone(); trailing.push(0);
        assert!(WatchLeave::from_wire(&trailing).is_err());
        let mut replay = WatchLeaveReplay::default();
        assert!(decoded.verify(&announced, viewer.binding(), 600, 160, &roster, &mut replay).is_ok());
        assert_eq!(replay.len(), 1);
        assert_eq!(decoded.verify(&announced, viewer.binding(), 600, 161, &roster, &mut replay), Err(MediaError::Replay));
        let mut other_stream = StreamAnnounce::issue(
            &host, room(), 500, TRACK_SCREEN_VIDEO, 120, 220,
        ).unwrap().verify(AnnouncementPolicy {
            room: room(), streamer_user: 500, pinned_host: host.binding(),
        }, 160).unwrap();
        assert!(decoded.verify(&other_stream, viewer.binding(), 600, 160, &roster, &mut WatchLeaveReplay::default()).is_err());
        let attacker = NativeIdentity::new_ephemeral().unwrap();
        assert!(decoded.verify(&announced, attacker.binding(), 600, 160, &roster, &mut WatchLeaveReplay::default()).is_err());
        let forged = WatchLeave::issue(&attacker, &announced, 600, 160).unwrap();
        assert!(forged.verify(&announced, viewer.binding(), 600, 160, &roster, &mut WatchLeaveReplay::default()).is_err());
        let mut tampered = decoded.clone();
        tampered.viewer_user = 601;
        assert!(tampered.verify(&announced, viewer.binding(), 601, 160, &roster, &mut WatchLeaveReplay::default()).is_err());
        let mut tampered = decoded.clone();
        tampered.room.epoch += 1;
        assert!(tampered.verify(&announced, viewer.binding(), 600, 160, &roster, &mut WatchLeaveReplay::default()).is_err());
        let mut tampered = decoded.clone();
        tampered.host_peer = attacker.binding().peer;
        assert!(tampered.verify(&announced, viewer.binding(), 600, 160, &roster, &mut WatchLeaveReplay::default()).is_err());
        roster.members.remove(&(600, viewer.binding().peer));
        assert!(decoded.verify(&announced, viewer.binding(), 600, 160, &roster, &mut WatchLeaveReplay::default()).is_err());
        other_stream.announce.stream_id[0] ^= 1; // independent mismatch cannot authorize cancellation
        assert!(decoded.verify(&other_stream, viewer.binding(), 600, 160, &roster, &mut WatchLeaveReplay::default()).is_err());
    }

    #[test]
    fn watch_leave_ttl_and_unsigned_mutations_never_gain_authority() {
        let (host, viewer, _, _, roster) = setup();
        let announced = StreamAnnounce::issue(
            &host, room(), 500, TRACK_SCREEN_VIDEO, 150_000, 195_000,
        ).unwrap().verify(AnnouncementPolicy {
            room: room(), streamer_user: 500, pinned_host: host.binding(),
        }, 150_000).unwrap();
        let leave = WatchLeave::issue(&viewer, &announced, 600, 160_000).unwrap();
        assert!(leave.verify(&announced, viewer.binding(), 600, 175_001, &roster, &mut WatchLeaveReplay::default()).is_err());
        assert!(leave.verify(&announced, viewer.binding(), 600, 159_999 - CLOCK_SKEW_MS, &roster, &mut WatchLeaveReplay::default()).is_err());
        let mut forged = leave.clone();
        forged.stream.announcement_digest[0] ^= 1;
        assert!(forged.verify(&announced, viewer.binding(), 600, 160_000, &roster, &mut WatchLeaveReplay::default()).is_err());
        assert!(WatchLeave::issue(&host, &announced, 0, 160_000).is_err());
    }
    #[test]
    fn automatic_watch_request_authenticates_and_issues_per_viewer_ticket() {
        let (host, viewer, announced, req, roster) = setup();
        let wire = req.to_wire().unwrap();
        assert_eq!(wire.len(), WATCH_LEN);
        let decoded = WatchRequest::from_wire(&wire).unwrap();
        assert_eq!(decoded, req);
        let mut replay = WatchReplay::default();
        let watch = decoded
            .verify(&announced, viewer.binding(), 150, &roster, &mut replay)
            .unwrap();
        assert_eq!(watch.host, host.binding().peer);
        assert_eq!(watch.viewer(), viewer.binding().peer);
        assert_eq!(replay.len(), 1);
        let ticket = watch.issue_ticket(&host, &roster, 150, 180).unwrap();
        assert_eq!(ticket.expected_guest, Some(viewer.binding().peer));
        assert_eq!(ticket.allowed_tracks, TRACK_SCREEN_VIDEO);
        let policy = InvitePolicy {
            pinned_host: host.binding(),
            local_guest: viewer.binding().peer,
            room: room().room,
            call: room().call,
            generation: room().generation,
            requested_tracks: TRACK_SCREEN_VIDEO,
        };
        let mut seen = InviteRegistry::default();
        ticket.verify_for_stream(policy, announced.stream_binding(), 600, 160, &mut seen).unwrap();
        assert_eq!(
            req.verify(&announced, viewer.binding(), 160, &roster, &mut replay)
                .err(),
            Some(MediaError::Replay)
        );
        assert!(watch.issue_ticket(&viewer, &roster, 150, 180).is_err());
        assert!(
            watch
                .issue_ticket(&host, &DenyAllMembership, 150, 180)
                .is_err()
        );
    }
    #[test]
    fn visible_voice_roster_is_not_an_admission_source() {
        let (_host, viewer, announced, req, mut roster) = setup();
        let mut replay = WatchReplay::default();
        assert_eq!(
            req.verify(
                &announced,
                viewer.binding(),
                150,
                &DenyAllMembership,
                &mut replay
            )
            .err(),
            Some(MediaError::Unauthenticated)
        );
        assert_eq!(replay.len(), 0);
        roster.members.remove(&(600, viewer.binding().peer));
        assert_eq!(
            req.verify(&announced, viewer.binding(), 150, &roster, &mut replay)
                .err(),
            Some(MediaError::Unauthenticated)
        );
        assert_eq!(replay.len(), 0);
        roster.members.insert((600, viewer.binding().peer));
        roster.members.remove(&(500, announced.host().peer));
        assert!(
            req.verify(&announced, viewer.binding(), 150, &roster, &mut replay)
                .is_err()
        );
        assert_eq!(replay.len(), 0);
    }
    #[test]
    fn cross_room_wrong_peer_tampering_expiry_and_truncation_fail_closed() {
        let (host, viewer, announced, req, roster) = setup();
        let original = announced.announce.clone();
        let ann_wire = original.to_wire().unwrap();
        assert_eq!(ann_wire.len(), ANNOUNCE_LEN);
        assert_eq!(StreamAnnounce::from_wire(&ann_wire).unwrap(), original);
        assert!(StreamAnnounce::from_wire(&ann_wire[..ann_wire.len() - 1]).is_err());
        let mut trailing = ann_wire.clone();
        trailing.push(1);
        assert!(StreamAnnounce::from_wire(&trailing).is_err());
        let mut another_room = room();
        another_room.channel += 1;
        assert!(
            original
                .verify(
                    AnnouncementPolicy {
                        room: another_room,
                        streamer_user: 500,
                        pinned_host: host.binding()
                    },
                    150
                )
                .is_err()
        );
        let attacker = NativeIdentity::new_ephemeral().unwrap();
        assert!(
            original
                .verify(
                    AnnouncementPolicy {
                        room: room(),
                        streamer_user: 500,
                        pinned_host: attacker.binding()
                    },
                    150
                )
                .is_err()
        );
        let mut forged = original.clone();
        forged.room.channel = 223;
        assert!(
            forged
                .verify(
                    AnnouncementPolicy {
                        room: forged.room,
                        streamer_user: 500,
                        pinned_host: host.binding()
                    },
                    150
                )
                .is_err()
        );
        let mut replay = WatchReplay::default();
        let mut tampered = req.clone();
        tampered.viewer_user = 666;
        assert!(
            tampered
                .verify(&announced, viewer.binding(), 150, &roster, &mut replay)
                .is_err()
        );
        let mut altered = req.clone();
        altered.signature[0] ^= 1;
        assert!(
            altered
                .verify(&announced, viewer.binding(), 150, &roster, &mut replay)
                .is_err()
        );
        assert_eq!(replay.len(), 0);
        assert!(
            req.verify(&announced, viewer.binding(), 201, &roster, &mut replay)
                .is_err()
        );
        assert!(WatchRequest::from_wire(&req.to_wire().unwrap()[..WATCH_LEN - 1]).is_err());
        assert!(
            req.verify(&announced, attacker.binding(), 150, &roster, &mut replay)
                .is_err()
        );
    }
    #[test]
    fn independent_native_call_scope_and_epoch_are_required() {
        let (host, viewer, verified, req, roster) = setup();
        let scope = SessionScope {
            room: room().room,
            call: room().call,
            generation: 9,
            epoch: 10,
            initiator: host.binding().peer,
            responder: viewer.binding().peer,
        };
        assert!(room().binds(scope));
        let mut stale = scope;
        stale.epoch += 1;
        assert!(!room().binds(stale));
        let mut wrong = room();
        wrong.generation += 1;
        assert!(!wrong.binds(scope));
        let mut replay = WatchReplay::default();
        assert!(
            req.verify(&verified, viewer.binding(), 150, &roster, &mut replay)
                .is_ok()
        );
    }
    #[test]
    fn discovery_dnw1_frames_are_bounded_and_do_not_grant_media_authority() {
        let (_host, viewer, ann, req, roster) = setup();
        let frame = RoomSignallingMessage::StreamAnnounce(ann.announce.clone())
            .to_wire()
            .unwrap();
        let decoded = RoomSignallingMessage::from_wire(&frame).unwrap();
        assert!(matches!(decoded, RoomSignallingMessage::StreamAnnounce(_)));
        // A point-to-point key decoder must never reinterpret a broadcast
        // announcement as a key offer or identity pin.
        assert!(SignallingMessage::from_wire(&frame).is_err());
        let watch_frame = RoomSignallingMessage::WatchRequest(req.clone())
            .to_wire()
            .unwrap();
        let watch = match RoomSignallingMessage::from_wire(&watch_frame).unwrap() {
            RoomSignallingMessage::WatchRequest(req) => req,
            _ => panic!("expected WatchRequest"),
        };
        let mut replay = WatchReplay::default();
        assert!(
            watch
                .verify(&ann, viewer.binding(), 150, &DenyAllMembership, &mut replay)
                .is_err()
        );
        assert_eq!(replay.len(), 0);
        assert!(
            watch
                .verify(&ann, viewer.binding(), 150, &roster, &mut replay)
                .is_ok()
        );
        let mut forged = frame.clone();
        forged[7..11].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(RoomSignallingMessage::from_wire(&forged).is_err());
        let mut wrong = frame.clone();
        wrong[6] = 99;
        assert!(RoomSignallingMessage::from_wire(&wrong).is_err());
        let mut truncated = watch_frame.clone();
        truncated.pop();
        assert!(RoomSignallingMessage::from_wire(&truncated).is_err());
        let mut extra = watch_frame.clone();
        extra.push(0);
        assert!(RoomSignallingMessage::from_wire(&extra).is_err());
    }
    #[test]
    fn signed_refresh_invalidates_old_verified_announcement_and_watch() {
        let (host, viewer, original, request, members) = setup();
        let mut directory = StreamDirectory::default();
        directory.observe(original.clone(), 150).unwrap();
        let accepted = request.verify(
            &original, viewer.binding(), 150, &members, &mut WatchReplay::default(),
        ).unwrap();
        assert!(accepted.matches_announcement(&original));
        assert!(directory.contains_current(&original, 150));

        // Preserve the stream id and host, but legitimately reissue the
        // signed announcement with a newer issuance and a distinct digest.
        let mut refresh = original.announce.clone();
        refresh.issued = 151;
        refresh.expires = 220;
        refresh.signature = host.sign_control(&refresh.transcript().unwrap());
        let current = refresh.verify(AnnouncementPolicy {
            room: room(), streamer_user: 500, pinned_host: host.binding(),
        }, 160).unwrap();
        directory.observe(current.clone(), 160).unwrap();

        assert!(!directory.contains_current(&original, 160));
        assert!(directory.contains_current(&current, 160));
        assert!(!accepted.matches_announcement(&current));
        assert!(!directory.contains_current(&current, 221)); // expired
        directory.clear();
        assert!(!directory.contains_current(&current, 160)); // leave / reconnect
    }

    #[test]
    fn stream_directory_rejects_stale_and_cross_epoch_presence() {
        let (host, viewer, ann, request, mut roster) = setup();
        let mut dir = StreamDirectory::default();
        dir.observe(ann.clone(), 150).unwrap();
        dir.observe(ann.clone(), 150).unwrap();
        assert_eq!(dir.visible(room(), 150).len(), 1);
        assert_eq!(dir.visible(room(), 201).len(), 0);
        let mut changed = ann.announce.clone();
        changed.tracks |= crate::invite::TRACK_CAMERA_VIDEO;
        changed.signature = host.sign_control(&changed.transcript().unwrap());
        let signed = changed
            .verify(
                AnnouncementPolicy {
                    room: room(),
                    streamer_user: 500,
                    pinned_host: host.binding(),
                },
                150,
            )
            .unwrap();
        assert_eq!(dir.observe(signed, 150).err(), Some(MediaError::Replay));
        let mut wrong_room = room();
        wrong_room.epoch += 1;
        assert_eq!(dir.visible(wrong_room, 150).len(), 0);
        let mut replay = WatchReplay::default();
        let admitted = request
            .verify(&ann, viewer.binding(), 150, &roster, &mut replay)
            .unwrap();
        roster.members.remove(&(600, viewer.binding().peer));
        assert!(admitted.issue_ticket(&host, &roster, 151, 170).is_err());
        dir.clear();
        assert_eq!(dir.len(), 0);
    }

    #[test]
    fn signed_stop_removes_presence_and_rejects_cached_replay() {
        let (host, viewer, announcement, _, _) = setup();
        let mut directory = StreamDirectory::default();
        directory.observe(announcement.clone(), 150).unwrap();
        let stop = StreamStop::issue(&host, &announcement, 160).unwrap();
        let wire = stop.to_wire().unwrap();
        assert_eq!(wire.len(), STOP_LEN);
        assert_eq!(StreamStop::from_wire(&wire).unwrap(), stop);
        let envelope = RoomSignallingMessage::StreamStop(stop.clone())
            .to_wire()
            .unwrap();
        assert!(matches!(
            RoomSignallingMessage::from_wire(&envelope).unwrap(),
            RoomSignallingMessage::StreamStop(_)
        ));

        let mut forged = stop.clone();
        forged.signature[0] ^= 1;
        assert!(directory.stop(&forged, 161).is_err());
        assert_eq!(directory.len(), 1);
        let mut changed = stop.clone();
        changed.room.channel += 1;
        assert!(directory.stop(&changed, 161).is_err());
        assert!(StreamStop::issue(&viewer, &announcement, 160).is_err());
        assert!(StreamStop::from_wire(&wire[..wire.len() - 1]).is_err());
        assert!(directory.stop(&stop, 161).is_ok());
        assert_eq!(directory.len(), 0);
        assert_eq!(directory.visible(room(), 161).len(), 0);
        assert_eq!(
            directory.observe(announcement.clone(), 162).err(),
            Some(MediaError::Replay)
        );
        let mut newer = announcement.announce.clone();
        newer.issued = 163;
        newer.nonce[0] ^= 1;
        newer.signature = host.sign_control(&newer.transcript().unwrap());
        let verified_newer = newer
            .verify(
                AnnouncementPolicy {
                    room: room(),
                    streamer_user: 500,
                    pinned_host: host.binding(),
                },
                164,
            )
            .unwrap();
        assert_eq!(
            directory.observe(verified_newer, 164).err(),
            Some(MediaError::Replay)
        );
        assert!(directory.stop(&stop, 162).is_err());
        directory.clear();
        assert_eq!(directory.len(), 0);
    }

    #[test]
    fn verified_watch_cannot_issue_ticket_after_request_or_announcement_expires() {
        let (host, viewer, announcement, request, roster) = setup();
        let watch = request
            .verify(
                &announcement,
                viewer.binding(),
                150,
                &roster,
                &mut WatchReplay::default(),
            )
            .unwrap();
        assert_eq!(
            watch.issue_ticket(&host, &roster, 191, 192).err(),
            Some(MediaError::Unauthenticated)
        );
        assert_eq!(
            watch.issue_ticket(&host, &roster, 180, 195).err(),
            Some(MediaError::Unauthenticated)
        );
        assert_eq!(
            watch.issue_ticket(&host, &roster, 149, 170).err(),
            Some(MediaError::Unauthenticated)
        );
        assert!(watch.issue_ticket(&host, &roster, 175, 185).is_ok());
    }
}
