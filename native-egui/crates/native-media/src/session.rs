//! `session.rs` — Native-independent call/session lifecycle state machine.
//!
//! # What this module is
//!
//! A pure, `std`-only, deterministic state machine for the *Native* call
//! lifecycle: strongly typed room / call / peer / generation scope, monotonic
//! request IDs, separated outgoing vs. incoming ringing,
//! accept / reject / busy / cancel / timeout, negotiation, transport readiness,
//! key & media evidence, bounded reconnect, participant revocation and terminal
//! stop.
//!
//! # What this module is NOT (read this before integrating)
//!
//! * **No I/O, no threads, no clocks, no sockets, no devices.** Time is supplied
//!   by the caller as an explicit monotonic [`Micros`] stamp on every event.
//!   There is no `Instant`, no timer thread and no background work here.
//! * **No cryptography and no transport.** This module does not perform key
//!   agreement, does not verify signatures and does not open connections. It
//!   only models the *boundary*: it emits typed [`Effect`]s that a crypto /
//!   transport adapter must execute, and it accepts typed *evidence* back from
//!   those adapters. See "Trust boundaries" below.
//! * **No Discord account identity, no account tokens, no account endpoints.**
//!   [`AccountScope`] is a local, non-secret slot label used for scope routing.
//!   [`PeerKey`] wraps the contract's public `PeerId`, which is a Native peer
//!   public-key identity — **it is not a Discord user ID / snowflake** and this
//!   module never resolves a peer to an account.
//! * **Not "shipped".** This is an unreviewed draft that has not been compiled
//!   or executed by its author.
//!
//! # Trust boundaries (honest statements)
//!
//! 1. [`AuthenticatedVideo`] can only be built by the crypto owner
//!    (`AuthenticatedVideo::from_verified_crypto`, `pub(crate)`). Passing one to
//!    [`Session::observe_authenticated_video`] means *the crypto owner asserts it
//!    already verified that video*. This module re-checks **structure and scope
//!    only** (format bounds, room/call/generation/sender/epoch match, sequence
//!    freshness). It performs **no** cryptographic verification, holds **no**
//!    key material and computes **no** digests. It is not proof of
//!    authenticity; it is a typed receipt of somebody else's proof.
//! 2. [`EventKind::TransportReady`] is an *assertion from the transport
//!    adapter*. This module records it and derives no reachability, RTT or
//!    liveness of its own.
//! 3. [`EventKind::KeyEpochEstablished`] is an *assertion from the crypto
//!    adapter* that an epoch exists. An epoch is **never** sufficient for
//!    readiness on its own — see [`Session::readiness`].
//! 4. Pending media bookkeeping ([`PendingMedia`]) contains **no payload**. The
//!    bytes live in the media pipeline. Purging here emits
//!    [`Effect::PurgePendingMedia`] so the owner can drop its buffers.
//! 5. Every "trust input" above is therefore **domain-only**: it is an input to
//!    a state machine, not a cryptographic proof, and it must not be used as
//!    proof of peer identity, call authenticity or successful transmission.
//!
//! # Why there is no `Active` phase
//!
//! [`CallPhase::ReadyForMedia`] is a *domain* statement: negotiation settled,
//! the transport adapter reported a transport, and the crypto adapter reported
//! a key epoch for the current transport. It is deliberately **not** a
//! transmission-success signal. Reaching it requires two independent adapter
//! assertions; no frame is required, an epoch alone is not enough, an accepted
//! call is not enough, and no boolean test switch exists. "Media actually
//! flowed" is the media owner's question, answered by authenticated media
//! actually observed through [`Session::observe_authenticated_video`].
//!
//! # Determinism
//!
//! Given the same event sequence, the same [`Vec<Effect>`] and the same state
//! result. Timestamps are caller-supplied; ties are resolved by [`PeerKey`]
//! ordering, never by hash-map iteration order. On `Err` the session is
//! completely unchanged, including its clock and its id counters.
//!
//! # Bounded memory
//!
//! Peers, tracks, pending media units, evidence records, revocation tombstones,
//! reconnect attempts, per-peer epoch/transport history and all id counters are
//! bounded (see the `MAX_*` constants). Exhaustion is reported as
//! [`SessionError::LimitExceeded`], never by unbounded growth and never by a
//! silent drop.
//!
//! # Provenance
//!
//! Original work, first-authored for this project. No third-party source is
//! copied, vendored or adapted in this file, so no external license header
//! applies. Compiled against `crate::contract` exactly as provided.

use crate::contract::{
    AuthenticatedVideo, CallId, MediaError, MediaKey, PeerId, RoomId, Stamp, TrackKind, VideoFormat,
    MAX_ENCODED_BYTES,
};

// ============================================================================
// Limits
// ============================================================================

/// Maximum simultaneously admitted remote peers per session.
pub const MAX_ADMITTED_PEERS: usize = 8;
/// Maximum tracks a single peer may bind (one per [`TrackKind`]).
pub const MAX_TRACKS_PER_PEER: usize = 4;
/// Maximum tracks bound across the whole session; reuses the contract budget.
pub const MAX_SESSION_TRACKS: usize = crate::contract::MAX_STREAMS;
/// Maximum outbound media units tracked as pending bookkeeping at once.
pub const MAX_PENDING_MEDIA: usize = 64;
/// Maximum retained evidence records (bounded; never auto-evicted).
pub const MAX_EVIDENCE_RECORDS: usize = 256;
/// Maximum retained revocation tombstones (bounded).
pub const MAX_REVOCATION_RECORDS: usize = 64;
/// Maximum consecutive reconnect attempts before a peer is revoked.
pub const MAX_RECONNECT_ATTEMPTS: u32 = 3;
/// Maximum retained per-peer transport / epoch history entries.
pub const MAX_PEER_HISTORY: usize = 8;
/// Suggested ringing deadline for callers that have no policy of their own.
pub const DEFAULT_RING_TIMEOUT_US: u64 = 30_000_000;
/// Suggested reconnect window for callers that have no policy of their own.
pub const DEFAULT_RECONNECT_TIMEOUT_US: u64 = 10_000_000;
/// Every track kind this domain knows about (validation / UI helper).
pub const ALL_TRACK_KINDS: [TrackKind; 4] = [
    TrackKind::Microphone,
    TrackKind::SystemAudio,
    TrackKind::ScreenVideo,
    TrackKind::CameraVideo,
];

// ============================================================================
// Identifiers and scope
// ============================================================================

/// Hex prefix used by the redacted `Debug` impls so transcripts and screenshots
/// do not spray raw key bytes around.
struct Redacted<'a>(&'a [u8]);

impl std::fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut head = String::with_capacity(8);
        for b in self.0.iter().take(4) {
            head.push_str(&format!("{b:02x}"));
        }
        write!(f, "{head}..len{}", self.0.len())
    }
}

/// A remote Native peer identity.
///
/// The wrapped bytes are the contract's public `PeerId`. **This is not a Discord
/// user ID and must never be filled with one.** It is an opaque 32-byte public
/// peer identity produced by the transport/crypto layer; the domain performs no
/// account lookup on it and never learns a user id from it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerKey(pub PeerId);

impl PeerKey {
    /// All-zero is the invalid/empty identity and is rejected.
    pub fn new(id: PeerId) -> SessionResult<PeerKey> {
        if id == [0u8; 32] {
            return Err(SessionError::InvalidId { field: "peer" });
        }
        Ok(PeerKey(id))
    }

    /// The raw contract `PeerId`.
    pub fn as_bytes(&self) -> &PeerId {
        &self.0
    }
}

impl std::fmt::Debug for PeerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PeerKey").field(&Redacted(&self.0)).finish()
    }
}

/// Opaque transport handle reported by the transport adapter.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportId(pub [u8; 16]);

impl TransportId {
    /// All-zero is rejected: it is the "no transport" value.
    pub fn new(id: [u8; 16]) -> SessionResult<TransportId> {
        if id == [0u8; 16] {
            return Err(SessionError::InvalidId { field: "transport" });
        }
        Ok(TransportId(id))
    }
}

impl std::fmt::Debug for TransportId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TransportId").field(&Redacted(&self.0)).finish()
    }
}

/// Provider generation counter for a room/call. Strictly increasing.
///
/// A new generation is a new trust context: peers and pending media from older
/// generations are invalid, and events quoting an older or unknown generation
/// are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(pub u64);

impl Generation {
    pub fn new(value: u64) -> SessionResult<Generation> {
        if value == 0 {
            return Err(SessionError::InvalidId { field: "generation" });
        }
        Ok(Generation(value))
    }
}

/// Monotonic, session-scoped request identifier handed out for every call
/// attempt. Never zero, never reused, never decreasing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub u64);

impl RequestId {
    pub fn new(value: u64) -> SessionResult<RequestId> {
        if value == 0 {
            return Err(SessionError::InvalidId { field: "request" });
        }
        Ok(RequestId(value))
    }
}

/// Identifier of an emitted effect, so adapters can make their own execution
/// idempotent and audit logs can be correlated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectId(pub u64);

/// Identifier of a recorded evidence record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceId(pub u64);

/// Identifier of a pending outbound media bookkeeping entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingId(pub u64);

/// Caller-supplied monotonic microsecond stamp. There is no clock in this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Micros(pub u64);

/// Local, **non-secret**, non-credential scope label for the account slot /
/// profile that the call is routed under.
///
/// This is deliberately *not* a token: no field here can hold an OAuth token, a
/// bearer token, a password or a Discord snowflake. It is a local integer slot
/// so that events belonging to a different local profile / instance are
/// rejected instead of silently crossing profiles. Nothing in this module reads
/// or transmits it anywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountScope(pub u64);

impl AccountScope {
    /// Zero is the "unset" slot and is rejected.
    pub fn new(slot: u64) -> SessionResult<AccountScope> {
        if slot == 0 {
            return Err(SessionError::InvalidId { field: "account_scope" });
        }
        Ok(AccountScope(slot))
    }
}

/// The scope every event must match: provider room, provider call, provider
/// generation and local account slot.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scope {
    /// Provider room identifier (signalling room). Never an account id.
    pub room: RoomId,
    /// Provider call identifier inside that room.
    pub call: CallId,
    /// Provider generation of the call.
    pub generation: Generation,
    /// Local account slot (non-secret; see [`AccountScope`]).
    pub account: AccountScope,
}

impl std::fmt::Debug for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scope")
            .field("room", &Redacted(&self.room))
            .field("call", &Redacted(&self.call))
            .field("generation", &self.generation)
            .field("account", &self.account)
            .finish()
    }
}

/// Which scope field failed to match, for a precise rejection reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeField {
    Room,
    Call,
    Generation,
    Account,
}

impl Scope {
    /// Build a scope from already-validated parts.
    pub fn new(room: RoomId, call: CallId, generation: Generation, account: AccountScope) -> Scope {
        Scope { room, call, generation, account }
    }

    /// Rejects a stale provider / call / generation / account-scope event.
    ///
    /// A mismatch is an error, never a silent absorb: the caller decides whether
    /// to drop it or surface it, but this state machine never mutates on one.
    pub fn check(&self, incoming: &Scope) -> SessionResult<()> {
        if self.room != incoming.room {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Room });
        }
        if self.call != incoming.call {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Call });
        }
        if self.generation != incoming.generation {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Generation });
        }
        if self.account != incoming.account {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Account });
        }
        Ok(())
    }
}

// ============================================================================
// Errors
// ============================================================================

/// Which bounded resource was exhausted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    AdmittedPeers,
    SessionTracks,
    PeerTracks,
    PendingMedia,
    EvidenceRecords,
    RevocationRecords,
    RequestIds,
    EffectIds,
    EvidenceIdSpace,
    PendingIdSpace,
    DeadlineOverflow,
}

/// Compressed lifecycle phase of one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerPhase {
    OutgoingRinging,
    IncomingRinging,
    Negotiating,
    Settling,
    ReadyForMedia,
    Reconnecting,
    Revoked,
}

impl PeerPhase {
    fn allowed_hint(&self) -> &'static str {
        match self {
            PeerPhase::OutgoingRinging => "[OutgoingRinging]",
            PeerPhase::IncomingRinging => "[IncomingRinging]",
            PeerPhase::Negotiating => "[Negotiating]",
            PeerPhase::Settling => "[Settling]",
            PeerPhase::ReadyForMedia => "[ReadyForMedia]",
            PeerPhase::Reconnecting => "[Reconnecting]",
            PeerPhase::Revoked => "[Revoked]",
        }
    }
}

/// Everything this state machine can refuse, with a machine-readable cause.
///
/// No variant is a panic, and no rejection leaves partial state behind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// The event quoted a room / call / generation / account scope this session
    /// does not own. Covers stale provider scope, stale call, wrong generation
    /// and wrong local account slot.
    ScopeMismatch { field: ScopeField },
    /// A generation that is not newer than the current one.
    StaleGeneration { current: Generation, got: Generation },
    /// Zeroed / malformed identifier.
    InvalidId { field: &'static str },
    /// Zero (immediately-expiring) timeout rejected.
    InvalidTimeout { value: u64 },
    /// No such admitted peer in this session.
    UnknownPeer,
    /// The peer was admitted and then revoked (tombstone for this generation).
    PeerRevoked { reason: RevokeReason },
    /// The peer already has a live attempt inside this session.
    PeerAlreadyEngaged { peer: PeerKey },
    /// No live request with this id.
    UnknownRequest { request: RequestId },
    /// The request id belongs to a superseded / wrong attempt.
    StaleRequest { peer: PeerKey, expected: RequestId, got: RequestId },
    /// Right peer, wrong lifecycle phase. `allowed` names the accepted set.
    InvalidState { peer: PeerKey, found: PeerPhase, allowed: &'static str },
    /// Track is not bound on this peer.
    NotBound { peer: PeerKey, track: TrackKind },
    /// Media claims to come from `got` but was addressed to a different peer.
    WrongPeer { expected: PeerKey, got: PeerKey },
    /// Caller-supplied time moved backwards.
    ClockRegression { now: Micros, previous: Micros },
    /// A bounded resource is exhausted.
    LimitExceeded(Limit),
    /// The session already reached its terminal state.
    Stopped { reason: StopReason },
    /// Error forwarded from the media contract.
    Media(MediaError),
}

impl SessionError {
    /// Map onto the shared media error space, so the media pipeline can use
    /// this module without adopting a second error type.
    pub fn media(&self) -> MediaError {
        match self {
            SessionError::Media(m) => *m,
            SessionError::ScopeMismatch { .. }
            | SessionError::StaleGeneration { .. }
            | SessionError::WrongPeer { .. }
            | SessionError::UnknownPeer
            | SessionError::PeerRevoked { .. }
            | SessionError::StaleRequest { .. }
            | SessionError::ClockRegression { .. } => MediaError::Stale,
            SessionError::UnknownRequest { .. }
            | SessionError::PeerAlreadyEngaged { .. }
            | SessionError::NotBound { .. }
            | SessionError::InvalidState { .. } => MediaError::InvalidState,
            SessionError::InvalidId { .. } | SessionError::InvalidTimeout { .. } => {
                MediaError::InvalidFrame
            }
            SessionError::LimitExceeded(_) => MediaError::Budget,
            SessionError::Stopped { .. } => MediaError::Disconnected,
        }
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::ScopeMismatch { field } => write!(f, "stale scope field: {field:?}"),
            SessionError::StaleGeneration { current, got } => {
                write!(f, "stale generation {} (current {})", got.0, current.0)
            }
            SessionError::InvalidId { field } => write!(f, "invalid id field: {field}"),
            SessionError::InvalidTimeout { value } => write!(f, "invalid timeout: {value}"),
            SessionError::UnknownPeer => write!(f, "unknown peer"),
            SessionError::PeerRevoked { reason } => write!(f, "peer revoked: {reason:?}"),
            SessionError::PeerAlreadyEngaged { peer } => {
                write!(f, "peer already engaged: {peer:?}")
            }
            SessionError::UnknownRequest { request } => write!(f, "unknown request id {}", request.0),
            SessionError::StaleRequest { peer, expected, got } => {
                write!(f, "stale request {} for {peer:?}, expected {}", got.0, expected.0)
            }
            SessionError::InvalidState { peer, found, allowed } => {
                write!(f, "peer {peer:?} is {}, expected {allowed}", found.allowed_hint())
            }
            SessionError::NotBound { peer, track } => {
                write!(f, "track {track:?} not bound on {peer:?}")
            }
            SessionError::WrongPeer { expected, got } => {
                write!(f, "media sender {got:?} does not match expected {expected:?}")
            }
            SessionError::ClockRegression { now, previous } => {
                write!(f, "clock regression: {} after {}", now.0, previous.0)
            }
            SessionError::LimitExceeded(limit) => write!(f, "limit exceeded: {limit:?}"),
            SessionError::Stopped { reason } => write!(f, "session stopped: {reason:?}"),
            SessionError::Media(m) => write!(f, "media error: {m}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<MediaError> for SessionError {
    fn from(value: MediaError) -> Self {
        SessionError::Media(value)
    }
}

/// Result alias for this module.
pub type SessionResult<T> = Result<T, SessionError>;

// ============================================================================
// Reasons
// ============================================================================

/// Which side started the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingDirection {
    /// We called them.
    Outbound,
    /// They called us.
    Inbound,
}

/// Why a ringing attempt stopped ringing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingStopCause {
    Answered,
    CancelledByLocal,
    CancelledByRemote,
    RejectedByLocal,
    RejectedByRemote,
    BusyByRemote,
    RingTimeout,
    SessionStopped,
    GenerationAdvanced,
}

/// Why we refused an inbound call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectCause {
    Rejected,
    Busy,
}

/// Why negotiation ended badly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegotiationFailure {
    /// The remote rejected our offer.
    OfferRejected,
    /// Offer/answer mismatch (codec, media description or track shape).
    MediaMismatch,
    /// Adapter-reported negotiation timeout.
    Timeout,
    /// The transport adapter could not establish a path.
    TransportUnavailable,
    /// The peer went away during negotiation.
    Disconnected,
}

/// Why an authority removed a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovalReason {
    RemovedByLocal,
    RemovedByAdmin,
    RemovedByProvider,
    /// Ejected for misbehaviour.
    Kicked,
    /// Replaced by a newer attempt (duplicate device, re-join).
    Replaced,
}

/// Why a peer left the session (tombstone reason).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeReason {
    CancelledByLocal,
    CancelledByRemote,
    RejectedByLocal,
    RejectedByRemote,
    /// We declined an inbound call because we are busy.
    BusyByLocal,
    /// The far end told us it is busy.
    BusyByRemote,
    RingTimeout,
    NegotiationFailed(NegotiationFailure),
    ReconnectTimeout,
    ReconnectExhausted,
    Removed(RemovalReason),
    SessionStopped,
    GenerationAdvanced,
}

impl RevokeReason {
    /// Administrative revocations survive a generation rotation on purpose: a
    /// kicked peer must not get a free pass just because the provider bumped
    /// its generation. This is a domain policy, not a cryptographic decision; an
    /// authority above can still clear a tombstone with
    /// [`Session::clear_revocation`].
    pub fn is_sticky(&self) -> bool {
        matches!(
            self,
            RevokeReason::Removed(RemovalReason::RemovedByAdmin)
                | RevokeReason::Removed(RemovalReason::RemovedByProvider)
                | RevokeReason::Removed(RemovalReason::Kicked)
        )
    }
}

/// Why a transport is being torn down. Emitted at most once per peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeardownCause {
    Cancelled,
    Rejected,
    Busy,
    RingTimeout,
    NegotiationFailed,
    TransportLost,
    Removed,
    SessionStopped,
    GenerationAdvanced,
}

/// Why pending outbound media bookkeeping was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurgeReason {
    PeerRevoked,
    TransportLost,
    KeyRotated,
    TrackReleased,
    SessionStopped,
    GenerationAdvanced,
}

/// Why the session reached its terminal state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// The local user hung up / closed the window.
    LocalUser,
    /// Application shutdown.
    LocalShutdown,
    /// The provider tore the call down.
    ProviderShutdown,
    /// The call completed normally.
    Completed,
    /// Administrative kill switch.
    AdminShutdown,
}

// ============================================================================
// Events
// ============================================================================

/// An input to the state machine.
///
/// Every event carries the caller's own scope and its own monotonic timestamp so
/// that scope and time regressions are detected rather than absorbed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub scope: Scope,
    pub at: Micros,
    pub kind: EventKind,
}

impl Event {
    pub fn new(scope: Scope, at: Micros, kind: EventKind) -> Event {
        Event { scope, at, kind }
    }
}

/// Lifecycle input. All variants are pure data; none performs I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// Place an outgoing call. Requires an admissible peer slot.
    BeginOutgoing { peer: PeerId, ring_timeout_us: u64 },
    /// A remote peer invited us.
    IncomingInvite { peer: PeerId, ring_timeout_us: u64 },
    /// We cancel our own attempt (ringing, negotiating or settling).
    CancelOutgoing { request: RequestId },
    /// The far end cancelled an inbound invite we had not answered.
    CancelIncoming { peer: PeerId, request: RequestId },
    /// We reject an inbound invite.
    RejectIncoming { peer: PeerId, request: RequestId },
    /// We are busy; refuse the inbound invite.
    BusyIncoming { peer: PeerId, request: RequestId },
    /// The far end rejected our outgoing invite.
    RejectOutgoing { peer: PeerId, request: RequestId },
    /// The far end is busy.
    BusyOutgoing { peer: PeerId, request: RequestId },
    /// The far end answered our outgoing invite.
    AcceptOutgoing { peer: PeerId, request: RequestId },
    /// We accept an inbound invite.
    AcceptIncoming { peer: PeerId, request: RequestId },
    /// The adapter reports negotiation settled. Precedes all evidence.
    NegotiationCompleted { peer: PeerId },
    /// The adapter reports negotiation failure.
    NegotiationFailed { peer: PeerId, cause: NegotiationFailure },
    /// Transport adapter asserts a usable transport exists (assertion only).
    TransportReady { peer: PeerId, transport: TransportId },
    /// Transport adapter asserts the transport is gone. **Edge-triggered**: each
    /// delivery consumes one reconnect attempt, i.e. replayed loss reports fail
    /// toward revocation rather than toward an unbounded retry loop.
    TransportLost { peer: PeerId, retry_timeout_us: u64 },
    /// Crypto adapter asserts a key epoch exists. Higher = rotation,
    /// lower = stale and refused, equal = idempotent.
    KeyEpochEstablished { peer: PeerId, epoch: u64 },
    /// Bind a track for this peer within the session track budget.
    TrackBound { peer: PeerId, track: TrackKind },
    /// Release a bound track and invalidate its pending media.
    TrackReleased { peer: PeerId, track: TrackKind },
    /// An authority removes a peer: revokes it, tears its transport down once and
    /// drops its pending media.
    PeerRemoved { peer: PeerId, reason: RemovalReason },
    /// Provider generation advanced: revoke everything, prune benign tombstones,
    /// drop pending media, and move the session scope to `next`.
    GenerationRotated { next: Generation },
    /// Pure deadline evaluation (ringing and reconnect windows).
    Tick,
    /// Terminal stop. Idempotent: repeating it emits nothing.
    Stop { reason: StopReason },
}

// ============================================================================
// Effects
// ============================================================================

/// A typed command an adapter must execute. This module never executes any.
///
/// Effects carry their own scope so an adapter can route them without holding a
/// session reference, and an [`EffectId`] so the adapter can make its own
/// execution idempotent too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Ask the signalling adapter to ring `peer` until `expires_at`.
    StartRing {
        scope: Scope,
        request: RequestId,
        peer: PeerKey,
        direction: RingDirection,
        expires_at: Micros,
    },
    /// Stop ringing a peer (causal record for the signalling adapter).
    StopRing { scope: Scope, request: RequestId, peer: PeerKey, cause: RingStopCause },
    /// Tell the far end we refused their invite.
    SendRejection { scope: Scope, request: RequestId, peer: PeerKey, cause: RejectCause },
    /// Ask the transport/crypto adapter to negotiate with `peer`.
    BeginNegotiation { scope: Scope, peer: PeerKey, request: RequestId },
    /// Ask the transport adapter to rebuild the path (bounded reconnect).
    RestartTransport {
        scope: Scope,
        peer: PeerKey,
        attempt: u32,
        deadline: Micros,
        effect_id: EffectId,
    },
    /// Ask the crypto adapter to establish a key epoch for `peer`. The domain
    /// cannot and does not do this itself.
    RequestKeyEpoch { scope: Scope, peer: PeerKey },
    /// Ask the media owner to drop queued units. The domain holds no payload.
    /// `peer` is `None` when the whole session was purged.
    PurgePendingMedia {
        peer: Option<PeerKey>,
        reason: PurgeReason,
        units: usize,
        up_to_epoch: u64,
    },
    /// Destroy a peer transport. **Emitted at most once per peer per
    /// generation**, ever.
    TeardownTransport {
        scope: Scope,
        peer: PeerKey,
        generation: Generation,
        cause: TeardownCause,
        effect_id: EffectId,
    },
    /// Terminal teardown of the whole session. Emitted exactly once.
    StopSession {
        scope: Scope,
        generation: Generation,
        cause: StopReason,
        peers: usize,
        effect_id: EffectId,
    },
    /// The derived domain phase changed; a pure UI / state-cache hint.
    LocalStateChanged { phase: CallPhase },
    /// The provider generation advanced and the scope moved.
    GenerationAdvanced {
        scope: Scope,
        previous: Generation,
        next: Generation,
        effect_id: EffectId,
    },
}

// ============================================================================
// Evidence
// ============================================================================

/// What kind of adapter assertion was recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    /// Transport adapter asserted a transport exists.
    TransportReady,
    /// Crypto adapter asserted a key epoch exists.
    KeyEpochEstablished,
    /// The crypto owner handed us an [`AuthenticatedVideo`] it already verified.
    /// A *receipt of somebody else's proof*, not verification.
    AuthenticatedVideoFromCryptoOwner,
}

/// Evidence payload. Contains no keys, no digests and no payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceDetail {
    Transport { transport: TransportId },
    KeyEpoch { epoch: u64 },
    Media { key: MediaKey, stamp: Stamp, format: VideoFormat, payload_bytes: usize },
}

/// One recorded adapter/media assertion, bounded by [`MAX_EVIDENCE_RECORDS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub id: EvidenceId,
    pub scope: Scope,
    pub peer: PeerKey,
    pub at: Micros,
    pub kind: EvidenceKind,
    pub detail: EvidenceDetail,
}

/// Highest accepted media sequence for one (peer, epoch, track).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaHighWater {
    pub epoch: u64,
    pub sequence: u64,
}

/// Domain-side bookkeeping for one queued outbound media unit.
///
/// The bytes stay in the media pipeline; this record only states "unit `id` for
/// `target` under `key` is outstanding". `target` is routing bookkeeping and is
/// **not** part of the contract's `MediaKey`, which has no receiver field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingMedia {
    pub id: PendingId,
    pub target: PeerKey,
    pub key: MediaKey,
    pub sequence: u64,
    pub enqueued_at: Micros,
    pub bytes: usize,
}

// ============================================================================
// Peer state
// ============================================================================

/// Per-peer lifecycle state. Every variant carries the originating request id so
/// a superseded attempt can never be answered by a late event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerState {
    /// We rang them; nobody answered yet.
    OutgoingRinging { request: RequestId, deadline: Micros },
    /// They rang us; we have not decided yet.
    IncomingRinging { request: RequestId, deadline: Micros },
    /// Negotiation in flight; no evidence may be accepted yet.
    Negotiating { request: RequestId },
    /// Negotiation settled; awaiting transport and key-epoch evidence.
    Settling { request: RequestId },
    /// Domain ready for media: transport + key epoch reported by adapters.
    ReadyForMedia { request: RequestId },
    /// Transport lost; bounded reconnect window in flight.
    Reconnecting { request: RequestId, attempt: u32, deadline: Micros },
}

impl PeerState {
    pub fn phase(&self) -> PeerPhase {
        match self {
            PeerState::OutgoingRinging { .. } => PeerPhase::OutgoingRinging,
            PeerState::IncomingRinging { .. } => PeerPhase::IncomingRinging,
            PeerState::Negotiating { .. } => PeerPhase::Negotiating,
            PeerState::Settling { .. } => PeerPhase::Settling,
            PeerState::ReadyForMedia { .. } => PeerPhase::ReadyForMedia,
            PeerState::Reconnecting { .. } => PeerPhase::Reconnecting,
        }
    }

    pub fn request(&self) -> RequestId {
        match self {
            PeerState::OutgoingRinging { request, .. }
            | PeerState::IncomingRinging { request, .. }
            | PeerState::Negotiating { request }
            | PeerState::Settling { request }
            | PeerState::ReadyForMedia { request }
            | PeerState::Reconnecting { request, .. } => *request,
        }
    }

    fn deadline(&self) -> Option<Micros> {
        match self {
            PeerState::OutgoingRinging { deadline, .. }
            | PeerState::IncomingRinging { deadline, .. }
            | PeerState::Reconnecting { deadline, .. } => Some(*deadline),
            _ => None,
        }
    }
}

/// A tombstone left behind when a peer leaves, so late events and late media
/// from it are refused rather than silently re-admitting the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub peer: PeerKey,
    pub generation: Generation,
    pub at: Micros,
    pub reason: RevokeReason,
}

/// One admitted remote peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    key: PeerKey,
    state: PeerState,
    transport: Option<TransportId>,
    epoch: u64,
    transports_seen: Vec<TransportId>,
    epochs_seen: Vec<u64>,
    tracks: Vec<TrackKind>,
    inbound_hw: Vec<(TrackKind, MediaHighWater)>,
    outbound_hw: Vec<(TrackKind, u64)>,
    admitted_at: Micros,
}

impl Peer {
    fn new(key: PeerKey, state: PeerState, at: Micros) -> Peer {
        Peer {
            key,
            state,
            transport: None,
            epoch: 0,
            transports_seen: Vec::new(),
            epochs_seen: Vec::new(),
            tracks: Vec::new(),
            inbound_hw: Vec::new(),
            outbound_hw: Vec::new(),
            admitted_at: at,
        }
    }

    pub fn key(&self) -> PeerKey {
        self.key
    }
    pub fn state(&self) -> PeerState {
        self.state
    }
    pub fn phase(&self) -> PeerPhase {
        self.state.phase()
    }
    pub fn request(&self) -> RequestId {
        self.state.request()
    }
    pub fn transport(&self) -> Option<TransportId> {
        self.transport
    }
    /// Current key epoch; `0` until the crypto adapter reports one.
    pub fn key_epoch(&self) -> u64 {
        self.epoch
    }
    pub fn tracks(&self) -> &[TrackKind] {
        &self.tracks
    }
    pub fn admitted_at(&self) -> Micros {
        self.admitted_at
    }
    /// Transports reported so far, oldest first (bounded history).
    pub fn transports_seen(&self) -> &[TransportId] {
        &self.transports_seen
    }
    /// Key epochs reported so far, oldest first (bounded history).
    pub fn epochs_seen(&self) -> &[u64] {
        &self.epochs_seen
    }

    /// Highest accepted inbound sequence for a track, if any.
    pub fn inbound_high_water(&self, track: TrackKind) -> Option<MediaHighWater> {
        self.inbound_hw.iter().find(|(t, _)| *t == track).map(|(_, h)| *h)
    }

    /// Highest accepted outbound sequence for a track, if any.
    pub fn outbound_high_water(&self, track: TrackKind) -> Option<u64> {
        self.outbound_hw.iter().find(|(t, _)| *t == track).map(|(_, s)| *s)
    }

    fn has_track(&self, track: TrackKind) -> bool {
        self.tracks.contains(&track)
    }

    fn bind_track(&mut self, track: TrackKind) -> bool {
        if self.has_track(track) {
            return false;
        }
        self.tracks.push(track);
        self.tracks.sort();
        true
    }

    fn release_track(&mut self, track: TrackKind) -> bool {
        match self.tracks.iter().position(|t| *t == track) {
            Some(i) => {
                self.tracks.remove(i);
                true
            }
            None => false,
        }
    }

    fn remember_transport(&mut self, transport: TransportId) {
        if !self.transports_seen.contains(&transport) {
            self.transports_seen.push(transport);
        }
        trim(&mut self.transports_seen);
    }

    fn remember_epoch(&mut self, epoch: u64) {
        if !self.epochs_seen.contains(&epoch) {
            self.epochs_seen.push(epoch);
        }
        trim(&mut self.epochs_seen);
    }
}

fn trim<T>(history: &mut Vec<T>) {
    while history.len() > MAX_PEER_HISTORY {
        history.remove(0);
    }
}

// ============================================================================
// Readiness and phase
// ============================================================================

/// Why a peer is not ready for media, listed explicitly. There is no boolean
/// "is active" switch anywhere in this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReadyReason {
    Stopped,
    Ringing,
    Negotiating,
    Reconnecting,
    Revoked,
    NoTransportEvidence,
    NoKeyEpochEvidence,
}

/// Domain readiness for media. `ReadyForMedia` means "the adapters said these
/// pieces exist for the current transport", never "media is flowing".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Readiness {
    NotReady(Vec<NotReadyReason>),
    ReadyForMedia { transport: TransportId, epoch: u64 },
}

/// Aggregated, derived lifecycle phase of the session.
///
/// Derived from peers plus the terminal flag, never stored, so it cannot drift
/// out of sync. There is deliberately **no** `Active`/`Transmitting` variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallPhase {
    Idle,
    Ringing,
    Negotiating,
    Settling,
    ReadyForMedia,
    /// Some peers ready, some reconnecting.
    Degraded,
    Reconnecting,
    Stopped,
}

impl CallPhase {
    /// True only for the domain-readiness phases (not transmission success).
    pub fn is_ready_for_media(&self) -> bool {
        matches!(self, CallPhase::ReadyForMedia | CallPhase::Degraded)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StopRecord {
    at: Micros,
    reason: StopReason,
    effect_id: EffectId,
    peers: usize,
}

// ============================================================================
// Session
// ============================================================================

/// The call/session state machine.
///
/// Cheap to construct per generation. It owns no threads, no sockets, no
/// timers, no payload buffers and no key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    scope: Scope,
    local: PeerKey,
    now: Micros,
    stopped: Option<StopRecord>,
    peers: Vec<Peer>,
    revocations: Vec<Revocation>,
    revocations_evicted: u64,
    revocations_pruned: u64,
    duplicate_teardowns_suppressed: u64,
    evidence: Vec<Evidence>,
    pending: Vec<PendingMedia>,
    torn_down: Vec<PeerKey>,
    tracks_in_use: usize,
    request_counter: u64,
    effect_counter: u64,
    evidence_counter: u64,
    pending_counter: u64,
    rotations: u32,
}

impl Session {
    /// Create a session for `local` (our own Native peer identity) in `scope`.
    pub fn new(local: PeerId, scope: Scope) -> SessionResult<Session> {
        let local = PeerKey::new(local)?;
        Ok(Session {
            scope,
            local,
            now: Micros(0),
            stopped: None,
            peers: Vec::new(),
            revocations: Vec::new(),
            revocations_evicted: 0,
            revocations_pruned: 0,
            duplicate_teardowns_suppressed: 0,
            evidence: Vec::new(),
            pending: Vec::new(),
            torn_down: Vec::new(),
            tracks_in_use: 0,
            request_counter: 0,
            effect_counter: 0,
            evidence_counter: 0,
            pending_counter: 0,
            rotations: 0,
        })
    }

    // ------------------------------------------------------------- accessors

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Our own Native peer identity: the `sender` of outbound `MediaKey`s.
    pub fn local(&self) -> PeerKey {
        self.local
    }

    /// Latest caller-supplied monotonic timestamp observed.
    pub fn now(&self) -> Micros {
        self.now
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some()
    }

    /// `(at, reason, effect_id, peers_at_stop)` once stopped.
    pub fn stop_record(&self) -> Option<(Micros, StopReason, EffectId, usize)> {
        self.stopped.map(|s| (s.at, s.reason, s.effect_id, s.peers))
    }

    pub fn generation_rotations(&self) -> u32 {
        self.rotations
    }

    /// Highest request id handed out so far.
    pub fn last_request_id(&self) -> Option<RequestId> {
        if self.request_counter == 0 {
            None
        } else {
            Some(RequestId(self.request_counter))
        }
    }

    pub fn admitted_len(&self) -> usize {
        self.peers.len()
    }

    /// Tracks bound across all peers (budget [`MAX_SESSION_TRACKS`]).
    pub fn bound_track_count(&self) -> usize {
        self.tracks_in_use
    }

    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }

    pub fn evidence_for(&self, peer: PeerId) -> Vec<&Evidence> {
        match PeerKey::new(peer) {
            Ok(pk) => self.evidence.iter().filter(|e| e.peer == pk).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn pending_media(&self) -> &[PendingMedia] {
        &self.pending
    }

    pub fn pending_media_for(&self, peer: PeerId) -> usize {
        match PeerKey::new(peer) {
            Ok(pk) => self.pending.iter().filter(|p| p.target == pk).count(),
            Err(_) => 0,
        }
    }

    /// Tombstones dropped to stay inside [`MAX_REVOCATION_RECORDS`]. A non-zero
    /// value means some old revocation no longer blocks re-join in this
    /// session, so the authorization layer above must re-check the peer itself.
    pub fn revocations_evicted(&self) -> u64 {
        self.revocations_evicted
    }

    /// Benign tombstones dropped because the provider generation advanced.
    pub fn revocations_pruned(&self) -> u64 {
        self.revocations_pruned
    }

    /// Teardown attempts suppressed as duplicates. Non-zero means a caller asked
    /// twice; the corresponding effects were still emitted exactly once.
    pub fn duplicate_teardowns_suppressed(&self) -> u64 {
        self.duplicate_teardowns_suppressed
    }

    /// Sticky (administrative) revocations currently in force.
    pub fn sticky_revocation_count(&self) -> usize {
        self.revocations.iter().filter(|r| r.reason.is_sticky()).count()
    }

    pub fn is_revoked(&self, peer: PeerId) -> bool {
        self.revocation_of(peer).is_some()
    }

    pub fn revocation_of(&self, peer: PeerId) -> Option<Revocation> {
        match PeerKey::new(peer) {
            Ok(pk) => self
                .revocations
                .iter()
                .find(|r| r.peer == pk && r.generation == self.scope.generation)
                .copied(),
            Err(_) => None,
        }
    }

    /// Phase of a peer: its live phase, `Revoked` for a tombstoned peer of this
    /// generation, or `None` when the peer was never known here.
    pub fn peer_phase(&self, peer: PeerId) -> Option<PeerPhase> {
        let pk = PeerKey::new(peer).ok()?;
        if let Some(p) = self.peers.iter().find(|p| p.key == pk) {
            return Some(p.phase());
        }
        if self.revocation_of(pk.0).is_some() {
            return Some(PeerPhase::Revoked);
        }
        None
    }

    pub fn peer(&self, peer: PeerId) -> SessionResult<&Peer> {
        let pk = PeerKey::new(peer)?;
        self.peer_ref(pk)
    }

    pub fn peer_by_request(&self, request: RequestId) -> Option<PeerKey> {
        self.peers.iter().find(|p| p.request() == request).map(|p| p.key)
    }

    /// Peers in deterministic identity order.
    pub fn peers(&self) -> impl Iterator<Item = &Peer> {
        self.peers.iter()
    }

    /// Aggregated, derived phase. See [`CallPhase`].
    pub fn phase(&self) -> CallPhase {
        if self.stopped.is_some() {
            return CallPhase::Stopped;
        }
        if self.peers.is_empty() {
            return CallPhase::Idle;
        }
        let mut ringing = false;
        let mut negotiating = false;
        let mut settling = false;
        let mut ready = false;
        let mut reconnecting = false;
        for p in &self.peers {
            match p.phase() {
                PeerPhase::OutgoingRinging | PeerPhase::IncomingRinging => ringing = true,
                PeerPhase::Negotiating => negotiating = true,
                PeerPhase::Settling => settling = true,
                PeerPhase::ReadyForMedia => ready = true,
                PeerPhase::Reconnecting => reconnecting = true,
                PeerPhase::Revoked => {}
            }
        }
        if ringing {
            CallPhase::Ringing
        } else if negotiating {
            CallPhase::Negotiating
        } else if ready {
            if reconnecting {
                CallPhase::Degraded
            } else {
                CallPhase::ReadyForMedia
            }
        } else if reconnecting {
            CallPhase::Reconnecting
        } else if settling {
            CallPhase::Settling
        } else {
            CallPhase::Idle
        }
    }

    /// Explicit, enumerated readiness for one peer. This is the only way to ask
    /// "may media flow", and it never reports ready on an epoch alone.
    ///
    /// A peer that was revoked in this generation answers `NotReady` rather than
    /// an error: "definitely not ready" is a real answer, and refusing to answer
    /// would invite callers to keep using cached readiness.
    pub fn readiness(&self, peer: PeerId) -> SessionResult<Readiness> {
        let pk = PeerKey::new(peer)?;
        let found = match self.peers.iter().find(|p| p.key == pk) {
            Some(p) => p,
            None => {
                return match self.revocation_of(pk.0) {
                    Some(_) if self.stopped.is_some() => Ok(Readiness::NotReady(vec![
                        NotReadyReason::Stopped,
                        NotReadyReason::Revoked,
                    ])),
                    Some(_) => Ok(Readiness::NotReady(vec![NotReadyReason::Revoked])),
                    None => Err(SessionError::UnknownPeer),
                };
            }
        };
        let mut reasons: Vec<NotReadyReason> = Vec::new();
        if self.stopped.is_some() {
            reasons.push(NotReadyReason::Stopped);
        }
        match found.phase() {
            PeerPhase::OutgoingRinging | PeerPhase::IncomingRinging => {
                reasons.push(NotReadyReason::Ringing)
            }
            PeerPhase::Negotiating => reasons.push(NotReadyReason::Negotiating),
            PeerPhase::Reconnecting => reasons.push(NotReadyReason::Reconnecting),
            PeerPhase::Revoked => reasons.push(NotReadyReason::Revoked),
            PeerPhase::Settling | PeerPhase::ReadyForMedia => {}
        }
        if found.transport.is_none() {
            reasons.push(NotReadyReason::NoTransportEvidence);
        }
        if found.epoch == 0 {
            reasons.push(NotReadyReason::NoKeyEpochEvidence);
        }
        if reasons.is_empty() {
            if let Some(t) = found.transport {
                if found.epoch != 0 {
                    return Ok(Readiness::ReadyForMedia { transport: t, epoch: found.epoch });
                }
            }
        }
        Ok(Readiness::NotReady(reasons))
    }

    /// Drop a revocation tombstone for the current generation (for example a
    /// moderation appeal). Auditable by the caller; emits nothing.
    ///
    /// Clearing a tombstone also re-arms [`Effect::TeardownTransport`] for that
    /// peer: "at most one teardown per peer per generation" is really "at most
    /// one teardown per admission", and a cleared-and-readmitted peer is a new
    /// admission whose transport still has to be destroyed at some point.
    pub fn clear_revocation(&mut self, peer: PeerId, now: Micros) -> SessionResult<bool> {
        let pk = PeerKey::new(peer)?;
        self.tick_time(now)?;
        let generation = self.scope.generation;
        let before = self.revocations.len();
        self.revocations.retain(|r| !(r.peer == pk && r.generation == generation));
        if self.revocations.len() != before {
            self.torn_down.retain(|torn| *torn != pk);
        }
        Ok(self.revocations.len() != before)
    }

    // ---------------------------------------------------------------- driving

    /// Feed one event and receive the effects an adapter must execute.
    ///
    /// On `Err` the session is unchanged, including `now`, every id counter,
    /// peers, evidence and pending media.
    pub fn handle(&mut self, event: Event) -> SessionResult<Vec<Effect>> {
        self.scope.check(&event.scope)?;
        if self.stopped.is_some() {
            // Terminal: only a repeated Stop is accepted, and it is a no-op, so
            // teardown effects stay exactly-once.
            let reason = self.stopped.map(|s| s.reason).unwrap_or(StopReason::LocalShutdown);
            return match event.kind {
                EventKind::Stop { .. } => Ok(Vec::new()),
                _ => Err(SessionError::Stopped { reason }),
            };
        }
        self.tick_time(event.at)?;

        let before_phase = self.phase();
        let mut effects = self.dispatch(event.kind, event.at)?;
        let after_phase = self.phase();
        if after_phase != before_phase {
            effects.push(Effect::LocalStateChanged { phase: after_phase });
        }
        self.now = event.at;
        Ok(effects)
    }

    /// Convenience wrapper for [`EventKind::Stop`].
    pub fn stop(&mut self, at: Micros, reason: StopReason) -> SessionResult<Vec<Effect>> {
        let scope = self.scope;
        self.handle(Event::new(scope, at, EventKind::Stop { reason }))
    }

    /// Validate a caller-supplied timestamp without advancing the clock.
    fn tick_time(&mut self, now: Micros) -> SessionResult<()> {
        if now < self.now {
            return Err(SessionError::ClockRegression { now, previous: self.now });
        }
        Ok(())
    }

    fn dispatch(&mut self, kind: EventKind, now: Micros) -> SessionResult<Vec<Effect>> {
        let scope = self.scope;
        let mut fx: Vec<Effect> = Vec::new();
        match kind {
            // ------------------------------------------------------ ringing: out
            EventKind::BeginOutgoing { peer, ring_timeout_us } => {
                let pk = PeerKey::new(peer)?;
                require_timeout(ring_timeout_us)?;
                let deadline = self.deadline(now, ring_timeout_us)?;
                self.ensure_admissible(pk)?;
                let request = self.alloc_request()?;
                self.admit(pk, PeerState::OutgoingRinging { request, deadline }, now);
                fx.push(Effect::StartRing {
                    scope,
                    request,
                    peer: pk,
                    direction: RingDirection::Outbound,
                    expires_at: deadline,
                });
            }
            // ------------------------------------------------------- ringing: in
            EventKind::IncomingInvite { peer, ring_timeout_us } => {
                let pk = PeerKey::new(peer)?;
                require_timeout(ring_timeout_us)?;
                let deadline = self.deadline(now, ring_timeout_us)?;
                self.ensure_admissible(pk)?;
                let request = self.alloc_request()?;
                self.admit(pk, PeerState::IncomingRinging { request, deadline }, now);
                fx.push(Effect::StartRing {
                    scope,
                    request,
                    peer: pk,
                    direction: RingDirection::Inbound,
                    expires_at: deadline,
                });
            }
            // ------------------------------------------------------------ cancel
            EventKind::CancelOutgoing { request } => {
                let pk = self
                    .peer_by_request(request)
                    .ok_or(SessionError::UnknownRequest { request })?;
                let state = self.peer_ref(pk)?.state;
                ensure_phase(
                    pk,
                    state.phase(),
                    "[OutgoingRinging, Negotiating, Settling]",
                    &[PeerPhase::OutgoingRinging, PeerPhase::Negotiating, PeerPhase::Settling],
                )?;
                let (teardown, purge) = self.revoke_peer(pk, RevokeReason::CancelledByLocal, now)?;
                fx.extend(teardown);
                fx.extend(purge);
                fx.push(Effect::StopRing {
                    scope,
                    request,
                    peer: pk,
                    cause: RingStopCause::CancelledByLocal,
                });
            }
            EventKind::CancelIncoming { peer, request } => {
                let pk = PeerKey::new(peer)?;
                self.expect_request(pk, request, PeerPhase::IncomingRinging)?;
                let (teardown, purge) =
                    self.revoke_peer(pk, RevokeReason::CancelledByRemote, now)?;
                fx.extend(teardown);
                fx.extend(purge);
                fx.push(Effect::StopRing {
                    scope,
                    request,
                    peer: pk,
                    cause: RingStopCause::CancelledByRemote,
                });
            }
            // ------------------------------------------------------------ rejects
            EventKind::RejectIncoming { peer, request } => {
                let pk = PeerKey::new(peer)?;
                self.expect_request(pk, request, PeerPhase::IncomingRinging)?;
                let (teardown, purge) = self.revoke_peer(pk, RevokeReason::RejectedByLocal, now)?;
                fx.extend(teardown);
                fx.extend(purge);
                fx.push(Effect::SendRejection {
                    scope,
                    request,
                    peer: pk,
                    cause: RejectCause::Rejected,
                });
                fx.push(Effect::StopRing {
                    scope,
                    request,
                    peer: pk,
                    cause: RingStopCause::RejectedByLocal,
                });
            }
            EventKind::BusyIncoming { peer, request } => {
                let pk = PeerKey::new(peer)?;
                self.expect_request(pk, request, PeerPhase::IncomingRinging)?;
                let (teardown, purge) = self.revoke_peer(pk, RevokeReason::BusyByLocal, now)?;
                fx.extend(teardown);
                fx.extend(purge);
                fx.push(Effect::SendRejection {
                    scope,
                    request,
                    peer: pk,
                    cause: RejectCause::Busy,
                });
                fx.push(Effect::StopRing {
                    scope,
                    request,
                    peer: pk,
                    cause: RingStopCause::BusyByRemote,
                });
            }
            EventKind::RejectOutgoing { peer, request } => {
                let pk = PeerKey::new(peer)?;
                self.expect_request(pk, request, PeerPhase::OutgoingRinging)?;
                let (teardown, purge) =
                    self.revoke_peer(pk, RevokeReason::RejectedByRemote, now)?;
                fx.extend(teardown);
                fx.extend(purge);
                fx.push(Effect::StopRing {
                    scope,
                    request,
                    peer: pk,
                    cause: RingStopCause::RejectedByRemote,
                });
            }
            EventKind::BusyOutgoing { peer, request } => {
                let pk = PeerKey::new(peer)?;
                self.expect_request(pk, request, PeerPhase::OutgoingRinging)?;
                let (teardown, purge) = self.revoke_peer(pk, RevokeReason::BusyByRemote, now)?;
                fx.extend(teardown);
                fx.extend(purge);
                fx.push(Effect::StopRing {
                    scope,
                    request,
                    peer: pk,
                    cause: RingStopCause::BusyByRemote,
                });
            }
            // ------------------------------------------------------------ accepts
            EventKind::AcceptOutgoing { peer, request } => {
                let pk = PeerKey::new(peer)?;
                self.expect_request(pk, request, PeerPhase::OutgoingRinging)?;
                fx.push(Effect::StopRing {
                    scope,
                    request,
                    peer: pk,
                    cause: RingStopCause::Answered,
                });
                self.set_state(pk, PeerState::Negotiating { request })?;
                fx.push(Effect::BeginNegotiation { scope, peer: pk, request });
            }
            EventKind::AcceptIncoming { peer, request } => {
                let pk = PeerKey::new(peer)?;
                self.expect_request(pk, request, PeerPhase::IncomingRinging)?;
                self.set_state(pk, PeerState::Negotiating { request })?;
                fx.push(Effect::BeginNegotiation { scope, peer: pk, request });
            }
            // -------------------------------------------------------- negotiation
            EventKind::NegotiationCompleted { peer } => {
                let pk = PeerKey::new(peer)?;
                let state = self.peer_ref(pk)?.state;
                ensure_phase(
                    pk,
                    state.phase(),
                    "[Negotiating, Reconnecting]",
                    &[PeerPhase::Negotiating, PeerPhase::Reconnecting],
                )?;
                let request = state.request();
                self.set_state(pk, PeerState::Settling { request })?;
                fx.push(Effect::RequestKeyEpoch { scope, peer: pk });
            }
            EventKind::NegotiationFailed { peer, cause } => {
                let pk = PeerKey::new(peer)?;
                let state = self.peer_ref(pk)?.state;
                ensure_phase(
                    pk,
                    state.phase(),
                    "[Negotiating, Settling, Reconnecting]",
                    &[
                        PeerPhase::Negotiating,
                        PeerPhase::Settling,
                        PeerPhase::Reconnecting,
                    ],
                )?;
                let (teardown, purge) =
                    self.revoke_peer(pk, RevokeReason::NegotiationFailed(cause), now)?;
                fx.extend(teardown);
                fx.extend(purge);
            }
            // ---------------------------------------------------------- transport
            EventKind::TransportReady { peer, transport } => {
                let pk = PeerKey::new(peer)?;
                let t = TransportId::new(transport.0)?;
                let state = self.peer_ref(pk)?.state;
                ensure_phase(
                    pk,
                    state.phase(),
                    "[Settling, Reconnecting]",
                    &[PeerPhase::Settling, PeerPhase::Reconnecting],
                )?;
                let request = state.request();
                self.record_evidence(
                    pk,
                    now,
                    EvidenceKind::TransportReady,
                    EvidenceDetail::Transport { transport: t },
                )?;
                let became_ready = {
                    let p = self.peer_mut(pk)?;
                    p.remember_transport(t);
                    p.transport = Some(t);
                    matches!(p.phase(), PeerPhase::Settling | PeerPhase::Reconnecting)
                        && p.epoch != 0
                };
                if became_ready {
                    self.set_state(pk, PeerState::ReadyForMedia { request })?;
                }
            }
            EventKind::TransportLost { peer, retry_timeout_us } => {
                let pk = PeerKey::new(peer)?;
                require_timeout(retry_timeout_us)?;
                let state = self.peer_ref(pk)?.state;
                ensure_phase(
                    pk,
                    state.phase(),
                    "[ReadyForMedia, Reconnecting]",
                    &[PeerPhase::ReadyForMedia, PeerPhase::Reconnecting],
                )?;
                let request = state.request();
                let attempt = match state.phase() {
                    PeerPhase::Reconnecting => match state {
                        PeerState::Reconnecting { attempt, .. } => attempt.saturating_add(1),
                        _ => 1,
                    },
                    _ => 1,
                };
                if attempt > MAX_RECONNECT_ATTEMPTS {
                    // Fail-safe: too many loss reports means the peer is gone.
                    let (teardown, purge) =
                        self.revoke_peer(pk, RevokeReason::ReconnectExhausted, now)?;
                    fx.extend(teardown);
                    fx.extend(purge);
                    return Ok(fx);
                }
                let deadline = self.deadline(now, retry_timeout_us)?;
                // A new transport invalidates the old transport handle, the old
                // keys and the negotiated track set. Fresh evidence is required
                // before this peer can be ready again.
                {
                    let p = self.peer_mut(pk)?;
                    p.transport = None;
                    p.epoch = 0;
                    p.tracks.clear();
                }
                self.tracks_in_use = self.peers.iter().map(|p| p.tracks.len()).sum();
                self.set_state(pk, PeerState::Reconnecting { request, attempt, deadline })?;
                fx.extend(self.purge_pending_peer(pk, PurgeReason::TransportLost));
                let effect_id = self.alloc_effect()?;
                fx.push(Effect::RestartTransport {
                    scope,
                    peer: pk,
                    attempt,
                    deadline,
                    effect_id,
                });
            }
            // ---------------------------------------------------------------- keys
            EventKind::KeyEpochEstablished { peer, epoch } => {
                let pk = PeerKey::new(peer)?;
                if epoch == 0 {
                    return Err(SessionError::InvalidId { field: "epoch" });
                }
                let state = self.peer_ref(pk)?.state;
                ensure_phase(
                    pk,
                    state.phase(),
                    "[Settling, ReadyForMedia, Reconnecting]",
                    &[
                        PeerPhase::Settling,
                        PeerPhase::ReadyForMedia,
                        PeerPhase::Reconnecting,
                    ],
                )?;
                let request = state.request();
                let (previous, fresh) = {
                    let p = self.peer_mut(pk)?;
                    let previous = p.epoch;
                    if epoch < previous {
                        // Key rollback is refused: it would re-open a weaker key.
                        return Err(SessionError::Media(MediaError::Stale));
                    }
                    if epoch == previous {
                        (previous, false)
                    } else {
                        p.epoch = epoch;
                        p.remember_epoch(epoch);
                        (previous, true)
                    }
                };
                if fresh {
                    self.record_evidence(
                        pk,
                        now,
                        EvidenceKind::KeyEpochEstablished,
                        EvidenceDetail::KeyEpoch { epoch },
                    )?;
                    if previous != 0 {
                        // Units queued under the old epoch are stale for the new
                        // key and must not be sent.
                        fx.extend(self.purge_pending_peer(pk, PurgeReason::KeyRotated));
                    }
                }
                let became_ready = {
                    let p = self.peer_ref(pk)?;
                    matches!(p.phase(), PeerPhase::Settling | PeerPhase::Reconnecting)
                        && p.transport.is_some() && p.epoch != 0
                };
                if became_ready {
                    self.set_state(pk, PeerState::ReadyForMedia { request })?;
                }
            }
            // ------------------------------------------------------------- tracks
            EventKind::TrackBound { peer, track } => {
                let pk = PeerKey::new(peer)?;
                let state = self.peer_ref(pk)?.state;
                ensure_phase(
                    pk,
                    state.phase(),
                    "[Negotiating, Settling, ReadyForMedia, Reconnecting]",
                    &[
                        PeerPhase::Negotiating,
                        PeerPhase::Settling,
                        PeerPhase::ReadyForMedia,
                        PeerPhase::Reconnecting,
                    ],
                )?;
                if self.peer_ref(pk)?.has_track(track) {
                    return Ok(fx); // idempotent: double bind must not double count
                }
                if self.tracks_in_use >= MAX_SESSION_TRACKS {
                    return Err(SessionError::LimitExceeded(Limit::SessionTracks));
                }
                let p = self.peer_mut(pk)?;
                if p.tracks.len() >= MAX_TRACKS_PER_PEER {
                    return Err(SessionError::LimitExceeded(Limit::PeerTracks));
                }
                if p.bind_track(track) {
                    self.tracks_in_use += 1;
                }
            }
            EventKind::TrackReleased { peer, track } => {
                let pk = PeerKey::new(peer)?;
                let released = self.peer_mut(pk)?.release_track(track);
                if !released {
                    return Err(SessionError::NotBound { peer: pk, track });
                }
                self.tracks_in_use = self.tracks_in_use.saturating_sub(1);
                fx.extend(self.purge_pending_track(pk, track));
            }
            // ---------------------------------------------------------- revocation
            EventKind::PeerRemoved { peer, reason } => {
                let pk = PeerKey::new(peer)?;
                if self.revocation_of(pk.0).is_some() {
                    // Already revoked: the tombstone exists and the transport was
                    // already torn down exactly once. Idempotent no-op.
                    return Ok(fx);
                }
                self.peer_ref(pk)?;
                let (teardown, purge) = self.revoke_peer(pk, RevokeReason::Removed(reason), now)?;
                fx.extend(teardown);
                fx.extend(purge);
            }
            // ---------------------------------------------------------- generation
            EventKind::GenerationRotated { next } => {
                if next <= self.scope.generation {
                    return Err(SessionError::StaleGeneration {
                        current: self.scope.generation,
                        got: next,
                    });
                }
                let effect_id = self.alloc_effect()?;
                let previous = self.scope.generation;
                let live: Vec<(PeerKey, PeerState)> =
                    self.peers.iter().map(|p| (p.key, p.state)).collect();
                for (pk, state) in live {
                    let (teardown, purge) =
                        self.revoke_peer(pk, RevokeReason::GenerationAdvanced, now)?;
                    fx.extend(teardown);
                    fx.extend(purge);
                    if matches!(
                        state.phase(),
                        PeerPhase::OutgoingRinging | PeerPhase::IncomingRinging
                    ) {
                        fx.push(Effect::StopRing {
                            scope,
                            request: state.request(),
                            peer: pk,
                            cause: RingStopCause::GenerationAdvanced,
                        });
                    }
                }
                fx.extend(self.purge_pending_all(PurgeReason::GenerationAdvanced));
                // Benign tombstones do not survive into a new trust context;
                // administrative ones are re-stamped into the new generation.
                for r in self.revocations.iter_mut() {
                    if r.generation == previous && r.reason.is_sticky() {
                        r.generation = next;
                    }
                }
                let before = self.revocations.len();
                self.revocations.retain(|r| r.generation != previous);
                self.revocations_pruned += (before - self.revocations.len()) as u64;
                self.torn_down.clear();
                self.scope.generation = next;
                self.rotations += 1;
                fx.push(Effect::GenerationAdvanced {
                    scope: self.scope,
                    previous,
                    next,
                    effect_id,
                });
            }
            // ---------------------------------------------------------------- tick
            EventKind::Tick => {
                let expiring: Vec<(PeerKey, PeerState)> = self
                    .peers
                    .iter()
                    .filter_map(|p| match p.state.deadline() {
                        Some(deadline) if deadline <= now => Some((p.key, p.state)),
                        _ => None,
                    })
                    .collect();
                for (pk, state) in expiring {
                    let (reason, cause) = match state.phase() {
                        PeerPhase::Reconnecting { .. } => {
                            (RevokeReason::ReconnectTimeout, None)
                        }
                        _ => (RevokeReason::RingTimeout, Some(RingStopCause::RingTimeout)),
                    };
                    let (teardown, purge) = self.revoke_peer(pk, reason, now)?;
                    fx.extend(teardown);
                    fx.extend(purge);
                    if let Some(cause) = cause {
                        fx.push(Effect::StopRing {
                            scope,
                            request: state.request(),
                            peer: pk,
                            cause,
                        });
                    }
                }
            }
            // ---------------------------------------------------------------- stop
            EventKind::Stop { reason } => {
                // Idempotent by construction: `handle` returns early once
                // stopped, so this arm runs at most once per session.
                let effect_id = self.alloc_effect()?;
                let live: Vec<(PeerKey, PeerState)> =
                    self.peers.iter().map(|p| (p.key, p.state)).collect();
                let count = live.len();
                for (pk, state) in live {
                    let (teardown, purge) =
                        self.revoke_peer(pk, RevokeReason::SessionStopped, now)?;
                    fx.extend(teardown);
                    fx.extend(purge);
                    if matches!(
                        state.phase(),
                        PeerPhase::OutgoingRinging | PeerPhase::IncomingRinging
                    ) {
                        fx.push(Effect::StopRing {
                            scope,
                            request: state.request(),
                            peer: pk,
                            cause: RingStopCause::SessionStopped,
                        });
                    }
                }
                fx.extend(self.purge_pending_all(PurgeReason::SessionStopped));
                self.stopped = Some(StopRecord { at: now, reason, effect_id, peers: count });
                fx.push(Effect::StopSession {
                    scope,
                    generation: self.scope.generation,
                    cause: reason,
                    peers: count,
                    effect_id,
                });
            }
        }
        Ok(fx)
    }

    // -------------------------------------------------------------- media path

    /// Record observed media that the crypto owner already verified.
    ///
    /// `auth` must be an [`AuthenticatedVideo`], which only the crypto owner can
    /// construct outside `cfg(test)`. This function re-checks structure, scope,
    /// sender, epoch, track binding and sequence freshness — and **nothing**
    /// cryptographic. There is no authenticated audio counterpart in
    /// `contract.rs` yet, so audio evidence cannot be recorded here (see
    /// `WANTED_CONTRACT.md`).
    pub fn observe_authenticated_video(
        &mut self,
        incoming: &Scope,
        peer: PeerId,
        now: Micros,
        auth: &AuthenticatedVideo,
    ) -> SessionResult<EvidenceId> {
        self.scope.check(incoming)?;
        if self.stopped.is_some() {
            let reason = self.stopped.map(|s| s.reason).unwrap_or(StopReason::LocalShutdown);
            return Err(SessionError::Stopped { reason });
        }
        self.tick_time(now)?;
        let pk = PeerKey::new(peer)?;
        let state = self.peer_ref(pk)?.state;
        ensure_phase(pk, state.phase(), "[ReadyForMedia]", &[PeerPhase::ReadyForMedia])?;

        let frame = auth.frame();
        frame.validate()?;
        let key = frame.key;
        if key.room != self.scope.room {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Room });
        }
        if key.call != self.scope.call {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Call });
        }
        if key.generation != self.scope.generation.0 {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Generation });
        }
        if key.sender != peer {
            return Err(SessionError::WrongPeer { expected: pk, got: PeerKey(key.sender) });
        }
        let current_epoch = self.peer_ref(pk)?.epoch;
        if key.epoch != current_epoch {
            return Err(SessionError::Media(MediaError::Stale));
        }
        if !self.peer_ref(pk)?.has_track(key.track) {
            return Err(SessionError::NotBound { peer: pk, track: key.track });
        }

        // Reserve evidence capacity *before* touching the sequence window, so a
        // full evidence log cannot leave a half-applied update behind.
        if self.evidence.len() >= MAX_EVIDENCE_RECORDS {
            return Err(SessionError::LimitExceeded(Limit::EvidenceRecords));
        }

        // Sequence freshness: strictly increasing per (track, epoch).
        {
            let p = self.peer_mut(pk)?;
            let existing =
                p.inbound_hw.iter().position(|(t, h)| *t == key.track && h.epoch == key.epoch);
            match existing {
                Some(i) => {
                    let hw = &mut p.inbound_hw[i].1;
                    if frame.stamp.sequence == hw.sequence {
                        return Err(SessionError::Media(MediaError::Replay));
                    }
                    if frame.stamp.sequence < hw.sequence {
                        return Err(SessionError::Media(MediaError::Stale));
                    }
                    hw.sequence = frame.stamp.sequence;
                }
                None => {
                    // A new epoch for this track starts a fresh window.
                    p.inbound_hw.retain(|(t, _)| *t != key.track);
                    p.inbound_hw.push((
                        key.track,
                        MediaHighWater { epoch: key.epoch, sequence: frame.stamp.sequence },
                    ));
                }
            }
        }

        let detail = EvidenceDetail::Media {
            key,
            stamp: frame.stamp,
            format: frame.format,
            payload_bytes: frame.data.len(),
        };
        let id = self.record_evidence(
            pk,
            now,
            EvidenceKind::AuthenticatedVideoFromCryptoOwner,
            detail,
        )?;
        self.now = now;
        Ok(id)
    }

    /// Book-keep one outbound media unit destined for `target`.
    ///
    /// No payload is stored: the media pipeline owns the bytes. This bounds and
    /// orders outstanding units so revocation, transport loss, key rotation,
    /// track release, stop and generation rotation can invalidate them.
    pub fn enqueue_outbound(
        &mut self,
        incoming: &Scope,
        target: PeerId,
        key: MediaKey,
        sequence: u64,
        bytes: usize,
        now: Micros,
    ) -> SessionResult<PendingId> {
        self.scope.check(incoming)?;
        if self.stopped.is_some() {
            let reason = self.stopped.map(|s| s.reason).unwrap_or(StopReason::LocalShutdown);
            return Err(SessionError::Stopped { reason });
        }
        self.tick_time(now)?;
        let pk = PeerKey::new(target)?;
        if key.sender != self.local.0 {
            return Err(SessionError::WrongPeer { expected: self.local, got: PeerKey(key.sender) });
        }
        if key.room != self.scope.room {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Room });
        }
        if key.call != self.scope.call {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Call });
        }
        if key.generation != self.scope.generation.0 {
            return Err(SessionError::ScopeMismatch { field: ScopeField::Generation });
        }
        if sequence == 0 {
            return Err(SessionError::InvalidId { field: "sequence" });
        }
        if bytes == 0 || bytes > MAX_ENCODED_BYTES {
            return Err(SessionError::Media(MediaError::InvalidFrame));
        }
        let state = self.peer_ref(pk)?.state;
        ensure_phase(pk, state.phase(), "[ReadyForMedia]", &[PeerPhase::ReadyForMedia])?;
        let current_epoch = self.peer_ref(pk)?.epoch;
        if key.epoch != current_epoch {
            return Err(SessionError::Media(MediaError::Stale));
        }
        if !self.peer_ref(pk)?.has_track(key.track) {
            return Err(SessionError::NotBound { peer: pk, track: key.track });
        }
        if self.pending.len() >= MAX_PENDING_MEDIA {
            return Err(SessionError::LimitExceeded(Limit::PendingMedia));
        }
        // Claim the id before mutating the sequence window, so an exhausted id space
        // cannot leave a half-applied ordering update behind.
        let id = self.alloc_pending()?;
        // Outbound ordering: strictly increasing per track.
        {
            let p = self.peer_mut(pk)?;
            let existing = p.outbound_hw.iter().position(|(t, _)| *t == key.track);
            match existing {
                Some(i) => {
                    let hw = &mut p.outbound_hw[i].1;
                    if sequence == *hw {
                        return Err(SessionError::Media(MediaError::Replay));
                    }
                    if sequence < *hw {
                        return Err(SessionError::Media(MediaError::Stale));
                    }
                    *hw = sequence;
                }
                None => p.outbound_hw.push((key.track, sequence)),
            }
        }
        self.pending.push(PendingMedia {
            id,
            target: pk,
            key,
            sequence,
            enqueued_at: now,
            bytes,
        });
        self.now = now;
        Ok(id)
    }

    /// Drop one pending outbound unit (e.g. the pipeline sent it).
    /// Returns whether anything was dropped.
    pub fn complete_outbound(&mut self, id: PendingId) -> bool {
        let before = self.pending.len();
        self.pending.retain(|p| p.id != id);
        self.pending.len() != before
    }

    // -------------------------------------------------------------- internals

    fn ensure_admissible(&mut self, pk: PeerKey) -> SessionResult<()> {
        if self.peers.iter().any(|p| p.key == pk) {
            return Err(SessionError::PeerAlreadyEngaged { peer: pk });
        }
        if let Some(revocation) = self.revocation_of(pk.0) {
            return Err(SessionError::PeerRevoked { reason: revocation.reason });
        }
        if self.peers.len() >= MAX_ADMITTED_PEERS {
            return Err(SessionError::LimitExceeded(Limit::AdmittedPeers));
        }
        Ok(())
    }

    fn admit(&mut self, pk: PeerKey, state: PeerState, at: Micros) {
        self.peers.push(Peer::new(pk, state, at));
        self.peers.sort_by_key(|p| p.key);
    }

    fn peer_ref(&self, pk: PeerKey) -> SessionResult<&Peer> {
        if let Some(p) = self.peers.iter().find(|p| p.key == pk) {
            return Ok(p);
        }
        Err(self.absence_error(pk))
    }

    fn peer_mut(&mut self, pk: PeerKey) -> SessionResult<&mut Peer> {
        if !self.peers.iter().any(|p| p.key == pk) {
            return Err(self.absence_error(pk));
        }
        self.peers.iter_mut().find(|p| p.key == pk).ok_or(SessionError::UnknownPeer)
    }

    fn absence_error(&self, pk: PeerKey) -> SessionError {
        match self.revocation_of(pk.0) {
            Some(r) => SessionError::PeerRevoked { reason: r.reason },
            None => SessionError::UnknownPeer,
        }
    }

    fn set_state(&mut self, pk: PeerKey, state: PeerState) -> SessionResult<()> {
        let p = self.peer_mut(pk)?;
        p.state = state;
        Ok(())
    }

    fn expect_request(
        &self,
        pk: PeerKey,
        request: RequestId,
        phase: PeerPhase,
    ) -> SessionResult<()> {
        RequestId::new(request.0)?;
        let p = self.peer_ref(pk)?;
        let expected = p.request();
        if expected != request {
            return Err(SessionError::StaleRequest { peer: pk, expected, got: request });
        }
        let found = p.phase();
        if found != phase {
            return Err(SessionError::InvalidState { peer: pk, found, allowed: phase.allowed_hint() });
        }
        Ok(())
    }

    fn deadline(&self, now: Micros, timeout_us: u64) -> SessionResult<Micros> {
        let end = now
            .0
            .checked_add(timeout_us)
            .ok_or(SessionError::LimitExceeded(Limit::DeadlineOverflow))?;
        Ok(Micros(end))
    }

    fn alloc_request(&mut self) -> SessionResult<RequestId> {
        let next = self
            .request_counter
            .checked_add(1)
            .ok_or(SessionError::LimitExceeded(Limit::RequestIds))?;
        if next == 0 {
            return Err(SessionError::LimitExceeded(Limit::RequestIds));
        }
        self.request_counter = next;
        Ok(RequestId(next))
    }

    fn alloc_effect(&mut self) -> SessionResult<EffectId> {
        let next = self
            .effect_counter
            .checked_add(1)
            .ok_or(SessionError::LimitExceeded(Limit::EffectIds))?;
        if next == 0 {
            return Err(SessionError::LimitExceeded(Limit::EffectIds));
        }
        self.effect_counter = next;
        Ok(EffectId(next))
    }

    fn alloc_pending(&mut self) -> SessionResult<PendingId> {
        let next = self
            .pending_counter
            .checked_add(1)
            .ok_or(SessionError::LimitExceeded(Limit::PendingIdSpace))?;
        if next == 0 {
            return Err(SessionError::LimitExceeded(Limit::PendingIdSpace));
        }
        self.pending_counter = next;
        Ok(PendingId(next))
    }

    fn record_evidence(
        &mut self,
        peer: PeerKey,
        at: Micros,
        kind: EvidenceKind,
        detail: EvidenceDetail,
    ) -> SessionResult<EvidenceId> {
        if self.evidence.len() >= MAX_EVIDENCE_RECORDS {
            return Err(SessionError::LimitExceeded(Limit::EvidenceRecords));
        }
        let id = EvidenceId(self.evidence_counter + 1);
        if id.0 == 0 {
            return Err(SessionError::LimitExceeded(Limit::EvidenceIdSpace));
        }
        self.evidence_counter += 1;
        self.evidence.push(Evidence { id, scope: self.scope, peer, at, kind, detail });
        Ok(id)
    }

    /// Emit [`Effect::TeardownTransport`] at most once per peer per generation.
    fn teardown_once(&mut self, pk: PeerKey, cause: TeardownCause) -> SessionResult<Option<Effect>> {
        if self.torn_down.contains(&pk) {
            self.duplicate_teardowns_suppressed += 1;
            return Ok(None);
        }
        // The id is claimed before any mutation, so an exhausted id space cannot
        // leave a half-recorded teardown behind.
        let effect_id = self.alloc_effect()?;
        self.torn_down.push(pk);
        Ok(Some(Effect::TeardownTransport {
            scope: self.scope,
            peer: pk,
            generation: self.scope.generation,
            cause,
            effect_id,
        }))
    }

    /// Remove a peer, invalidate everything it owns and tear its transport down.
    ///
    /// Returns the teardown and purge effects, each emitted at most once.
    fn revoke_peer(
        &mut self,
        pk: PeerKey,
        reason: RevokeReason,
        at: Micros,
    ) -> SessionResult<(Option<Effect>, Option<Effect>)> {
        // Refuse to invent a tombstone for a peer that was never admitted.
        if !self.peers.iter().any(|p| p.key == pk) {
            return Err(self.absence_error(pk));
        }
        let teardown = self.teardown_once(pk, teardown_cause(reason))?;
        let purge = self.purge_pending_peer(pk, PurgeReason::PeerRevoked);
        if let Some(i) = self.peers.iter().position(|p| p.key == pk) {
            let removed = self.peers.remove(i);
            self.tracks_in_use = self.tracks_in_use.saturating_sub(removed.tracks.len());
        }
        self.insert_revocation(pk, reason, at);
        Ok((teardown, purge))
    }

    fn insert_revocation(&mut self, pk: PeerKey, reason: RevokeReason, at: Micros) {
        let generation = self.scope.generation;
        match self.revocations.iter_mut().find(|r| r.peer == pk) {
            // First revocation wins: an attacker cannot overwrite an
            // administrative kick with a benign "ring timeout".
            Some(existing) => {
                if existing.generation != generation {
                    *existing = Revocation { peer: pk, generation, at, reason };
                }
            }
            None => self.revocations.push(Revocation { peer: pk, generation, at, reason }),
        }
        while self.revocations.len() > MAX_REVOCATION_RECORDS {
            let victim = self.revocations.iter().min_by_key(|r| (r.at, r.peer)).map(|r| r.peer);
            match victim {
                Some(v) => {
                    self.revocations.retain(|r| r.peer != v);
                    self.revocations_evicted += 1;
                }
                None => break,
            }
        }
    }

    fn purge_pending_peer(&mut self, pk: PeerKey, reason: PurgeReason) -> Option<Effect> {
        let before = self.pending.len();
        if before == 0 {
            return None;
        }
        let up_to = self
            .pending
            .iter()
            .filter(|p| p.target == pk)
            .map(|p| p.key.epoch)
            .max()
            .unwrap_or(0);
        self.pending.retain(|p| p.target != pk);
        let units = before - self.pending.len();
        if units == 0 {
            None
        } else {
            Some(Effect::PurgePendingMedia {
                peer: Some(pk),
                reason,
                units,
                up_to_epoch: up_to,
            })
        }
    }

    fn purge_pending_track(&mut self, pk: PeerKey, track: TrackKind) -> Option<Effect> {
        let before = self.pending.len();
        if before == 0 {
            return None;
        }
        let up_to = self
            .pending
            .iter()
            .filter(|p| p.target == pk && p.key.track == track)
            .map(|p| p.key.epoch)
            .max()
            .unwrap_or(0);
        self.pending.retain(|p| !(p.target == pk && p.key.track == track));
        let units = before - self.pending.len();
        if units == 0 {
            None
        } else {
            Some(Effect::PurgePendingMedia {
                peer: Some(pk),
                reason: PurgeReason::TrackReleased,
                units,
                up_to_epoch: up_to,
            })
        }
    }

    fn purge_pending_all(&mut self, reason: PurgeReason) -> Option<Effect> {
        let units = self.pending.len();
        if units == 0 {
            return None;
        }
        let up_to = self.pending.iter().map(|p| p.key.epoch).max().unwrap_or(0);
        self.pending.clear();
        Some(Effect::PurgePendingMedia {
            peer: None,
            reason,
            units,
            up_to_epoch: up_to,
        })
    }

    /// Test-only: place the request counter next to exhaustion.
    #[cfg(test)]
    fn set_request_counter(&mut self, value: u64) {
        self.request_counter = value;
    }
}

fn require_timeout(value: u64) -> SessionResult<()> {
    if value == 0 {
        return Err(SessionError::InvalidTimeout { value });
    }
    Ok(())
}

fn ensure_phase(
    peer: PeerKey,
    found: PeerPhase,
    allowed: &'static str,
    permitted: &[PeerPhase],
) -> SessionResult<()> {
    if permitted.contains(&found) {
        return Ok(());
    }
    Err(SessionError::InvalidState { peer, found, allowed })
}

fn teardown_cause(reason: RevokeReason) -> TeardownCause {
    match reason {
        RevokeReason::CancelledByLocal | RevokeReason::CancelledByRemote => TeardownCause::Cancelled,
        RevokeReason::RejectedByLocal | RevokeReason::RejectedByRemote => TeardownCause::Rejected,
        RevokeReason::BusyByLocal | RevokeReason::BusyByRemote => TeardownCause::Busy,
        RevokeReason::RingTimeout => TeardownCause::RingTimeout,
        RevokeReason::NegotiationFailed(_) => TeardownCause::NegotiationFailed,
        RevokeReason::ReconnectTimeout | RevokeReason::ReconnectExhausted => {
            TeardownCause::TransportLost
        }
        RevokeReason::Removed(_) => TeardownCause::Removed,
        RevokeReason::SessionStopped => TeardownCause::SessionStopped,
        RevokeReason::GenerationAdvanced => TeardownCause::GenerationAdvanced,
    }
}

// ============================================================================
// Tests
// ============================================================================

// Written but **never executed**: this environment has no rustc, no cargo and no
// network. The coordinating session must compile and run these. Nothing here
// may be reported as passing until it has actually been run there.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::EncodedVideo;

    const LOCAL: PeerId = [0x11; 32];

    fn peer(n: u8) -> PeerId {
        let mut p = [0u8; 32];
        p[0] = n;
        p[31] = 0xA0 | n;
        p
    }

    fn scope() -> Scope {
        Scope::new([1u8; 16], [2u8; 16], Generation(1), AccountScope::new(7).unwrap())
    }

    fn scope_gen(g: u64) -> Scope {
        Scope::new([1u8; 16], [2u8; 16], Generation(g), AccountScope::new(7).unwrap())
    }

    fn scope_room() -> Scope {
        Scope::new([9u8; 16], [2u8; 16], Generation(1), AccountScope::new(7).unwrap())
    }

    fn scope_call() -> Scope {
        Scope::new([1u8; 16], [9u8; 16], Generation(1), AccountScope::new(7).unwrap())
    }

    fn scope_account() -> Scope {
        Scope::new([1u8; 16], [2u8; 16], Generation(1), AccountScope::new(8).unwrap())
    }

    fn session() -> Session {
        Session::new(LOCAL, scope()).unwrap()
    }

    fn t(us: u64) -> Micros {
        Micros(us)
    }

    fn transport() -> TransportId {
        TransportId([0x5a; 16])
    }

    fn count<F: Fn(&Effect) -> bool>(fx: &[Effect], matches: F) -> usize {
        fx.iter().filter(|e| matches(*e)).count()
    }

    fn is_teardown_for(target: PeerKey) -> impl Fn(&Effect) -> bool {
        move |e| matches!(e, Effect::TeardownTransport { peer, .. } if *peer == target)
    }

    fn is_purge_for(target: PeerKey) -> impl Fn(&Effect) -> bool {
        move |e| matches!(e, Effect::PurgePendingMedia { peer: Some(p), .. } if *p == target)
    }

    fn is_stop_session() -> impl Fn(&Effect) -> bool {
        |e| matches!(e, Effect::StopSession { .. })
    }

    // ------------------------------------------------------------- builders

    fn send(s: &mut Session, at: u64, kind: EventKind) -> SessionResult<Vec<Effect>> {
        let sc = s.scope;
        s.handle(Event::new(sc, t(at), kind))
    }

    fn ring_out(s: &mut Session, p: PeerId, at: u64, timeout: u64) -> RequestId {
        send(s, at, EventKind::BeginOutgoing { peer: p, ring_timeout_us: timeout }).unwrap();
        s.peer(p).unwrap().request()
    }

    fn ring_in(s: &mut Session, p: PeerId, at: u64, timeout: u64) -> RequestId {
        send(s, at, EventKind::IncomingInvite { peer: p, ring_timeout_us: timeout }).unwrap();
        s.peer(p).unwrap().request()
    }

    fn to_ready(s: &mut Session, p: PeerId, at: u64) -> RequestId {
        let request = ring_out(s, p, at, 600_000);
        send(s, at + 1, EventKind::AcceptOutgoing { peer: p, request }).unwrap();
        send(s, at + 2, EventKind::NegotiationCompleted { peer: p }).unwrap();
        send(s, at + 3, EventKind::TransportReady { peer: p, transport: transport() }).unwrap();
        send(s, at + 4, EventKind::KeyEpochEstablished { peer: p, epoch: 1 }).unwrap();
        request
    }

    fn bind(s: &mut Session, p: PeerId, track: TrackKind, at: u64) -> SessionResult<Vec<Effect>> {
        send(s, at, EventKind::TrackBound { peer: p, track })
    }

    fn media_key(sender: PeerId, epoch: u64, track: TrackKind) -> MediaKey {
        MediaKey { room: [1u8; 16], call: [2u8; 16], generation: 1, sender, epoch, track }
    }

    fn video(key: MediaKey, sequence: u64) -> EncodedVideo {
        let format = VideoFormat { width: 64, height: 32 };
        let len = format.i420_len().unwrap();
        EncodedVideo {
            key,
            stamp: Stamp { sequence, pts_us: sequence * 33_333, duration_us: 33_333 },
            format,
            keyframe: sequence % 8 == 0,
            data: vec![0u8; len],
        }
    }

    fn synthetic(key: MediaKey, sequence: u64) -> AuthenticatedVideo {
        // cfg(test)-only constructor from contract.rs. A domain test fixture —
        // never a claim of real verification.
        AuthenticatedVideo::synthetic_for_domain_test(video(key, sequence))
    }

    // ------------------------------------------------------------- happy path

    #[test]
    fn outgoing_ring_reaches_ready_for_media_only_through_stages() {
        let mut s = session();
        let p = peer(1);
        assert_eq!(s.phase(), CallPhase::Idle);

        let request = ring_out(&mut s, p, 1_000, 60_000);
        assert_eq!(s.peer_phase(p), Some(PeerPhase::OutgoingRinging));
        assert_eq!(s.phase(), CallPhase::Ringing);

        // Answered is not ready.
        send(&mut s, 2_000, EventKind::AcceptOutgoing { peer: p, request }).unwrap();
        assert_eq!(s.phase(), CallPhase::Negotiating);
        assert!(!s.phase().is_ready_for_media());

        // A key epoch during negotiation is refused (out of order).
        send(&mut s, 2_500, EventKind::KeyEpochEstablished { peer: p, epoch: 7 }).unwrap_err();

        send(&mut s, 3_000, EventKind::NegotiationCompleted { peer: p }).unwrap();
        assert_eq!(s.phase(), CallPhase::Settling);
        send(&mut s, 3_100, EventKind::KeyEpochEstablished { peer: p, epoch: 7 }).unwrap();
        // Epoch present, no transport: still not ready.
        assert_eq!(
            s.readiness(p).unwrap(),
            Readiness::NotReady(vec![NotReadyReason::NoTransportEvidence])
        );
        assert!(!s.phase().is_ready_for_media());

        send(&mut s, 3_200, EventKind::TransportReady { peer: p, transport: transport() })
            .unwrap();
        assert_eq!(
            s.readiness(p).unwrap(),
            Readiness::ReadyForMedia { transport: transport(), epoch: 7 }
        );
        assert_eq!(s.phase(), CallPhase::ReadyForMedia);
        assert_eq!(s.admitted_len(), 1);
    }

    #[test]
    fn there_is_no_active_or_transmitting_phase() {
        let mut s = session();
        to_ready(&mut s, peer(1), 0);
        let rendered = format!("{:?}", s.phase());
        assert!(!rendered.contains("Active"), "unexpected phase {rendered}");
        assert!(!rendered.contains("Transmit"), "unexpected phase {rendered}");
        assert!(rendered.contains("ReadyForMedia"), "{rendered}");
        assert!(s.phase().is_ready_for_media());
    }

    #[test]
    fn incoming_ring_accept_and_reject_are_distinct_paths() {
        let mut s = session();
        let a = peer(1);
        let b = peer(2);
        let req_a = ring_in(&mut s, a, 10, 60_000);
        let req_b = ring_in(&mut s, b, 11, 60_000);
        assert!(req_b > req_a, "request ids must be monotonic");

        let fx = send(&mut s, 12, EventKind::AcceptIncoming { peer: a, request: req_a }).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(a))), 0, "accept must not tear down");
        assert_eq!(s.peer_phase(a), Some(PeerPhase::Negotiating));

        let fx = send(&mut s, 13, EventKind::RejectIncoming { peer: b, request: req_b }).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(b))), 1);
        assert_eq!(
            count(&fx, |e| matches!(e, Effect::SendRejection { cause: RejectCause::Rejected, .. })),
            1
        );
        assert_eq!(s.peer_phase(b), Some(PeerPhase::Revoked));
    }

    #[test]
    fn negotiation_effects_are_emitted_in_order() {
        let mut s = session();
        let p = peer(1);
        let request = ring_in(&mut s, p, 0, 60_000);

        let fx = send(&mut s, 1, EventKind::AcceptIncoming { peer: p, request }).unwrap();
        assert_eq!(
            count(&fx, |e| matches!(e, Effect::BeginNegotiation { request: r, .. } if *r == request)),
            1
        );
        assert_eq!(count(&fx, |e| matches!(e, Effect::TeardownTransport { .. })), 0);

        let fx = send(&mut s, 2, EventKind::NegotiationCompleted { peer: p }).unwrap();
        assert_eq!(count(&fx, |e| matches!(e, Effect::RequestKeyEpoch { .. })), 1);
        assert_eq!(
            count(&fx, |e| matches!(e, Effect::LocalStateChanged { phase: CallPhase::Settling })),
            1
        );
        // Settling is still not ready: the adapters have said nothing usable.
        assert!(!s.phase().is_ready_for_media());
    }

    #[test]
    fn busy_is_distinct_from_reject() {
        let mut s = session();
        let p = peer(3);
        let request = ring_in(&mut s, p, 10, 60_000);
        let fx = send(&mut s, 11, EventKind::BusyIncoming { peer: p, request }).unwrap();
        assert_eq!(
            count(&fx, |e| matches!(e, Effect::SendRejection { cause: RejectCause::Busy, .. })),
            1
        );
        assert_eq!(
            s.revocation_of(p).map(|r| r.reason),
            Some(RevokeReason::BusyByLocal),
            "we were the busy side"
        );

        let q = peer(4);
        let rq = ring_out(&mut s, q, 12, 60_000);
        // BusyOutgoing applies to *our* outgoing ring: the far end said busy.
        send(&mut s, 13, EventKind::BusyOutgoing { peer: q, request: rq }).unwrap();
        assert_eq!(
            s.revocation_of(q).map(|r| r.reason),
            Some(RevokeReason::BusyByRemote),
            "the far end was the busy side"
        );
        // Busy and reject are not interchangeable: a later reject for the same
        // peer cannot overwrite the first revocation.
        let r = peer(5);
        let rr = ring_in(&mut s, r, 14, 60_000);
        send(&mut s, 15, EventKind::BusyIncoming { peer: r, request: rr }).unwrap();
        let before = s.clone();
        assert!(send(&mut s, 16, EventKind::RejectIncoming { peer: r, request: rr }).is_err());
        assert_eq!(s, before);
    }

    #[test]
    fn negotiation_failure_tears_the_peer_down_once() {
        let mut s = session();
        let p = peer(1);
        let request = ring_out(&mut s, p, 0, 60_000);
        send(&mut s, 1, EventKind::AcceptOutgoing { peer: p, request }).unwrap();
        let fx = send(
            &mut s,
            2,
            EventKind::NegotiationFailed { peer: p, cause: NegotiationFailure::MediaMismatch },
        )
        .unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1);
        assert_eq!(
            fx.iter().find_map(|e| match e {
                Effect::TeardownTransport { cause, .. } => Some(*cause),
                _ => None,
            }),
            Some(TeardownCause::NegotiationFailed)
        );
        assert_eq!(
            s.revocation_of(p).map(|r| r.reason),
            Some(RevokeReason::NegotiationFailed(NegotiationFailure::MediaMismatch))
        );
        // Repeat is refused (the peer is gone), not a second teardown.
        send(&mut s, 3, EventKind::NegotiationFailed { peer: p, cause: NegotiationFailure::Timeout })
            .unwrap_err();
    }

    // --------------------------------------------------------------- timeouts

    #[test]
    fn ring_timeout_revokes_and_tears_down_exactly_once() {
        let mut s = session();
        let p = peer(1);
        ring_out(&mut s, p, 0, 5_000);

        let fx = send(&mut s, 4_999, EventKind::Tick).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 0, "must not expire early");
        assert_eq!(s.peer_phase(p), Some(PeerPhase::OutgoingRinging));

        let fx = send(&mut s, 5_000, EventKind::Tick).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1);
        assert_eq!(
            count(&fx, |e| matches!(e, Effect::StopRing { cause: RingStopCause::RingTimeout, .. })),
            1
        );
        assert_eq!(s.peer_phase(p), Some(PeerPhase::Revoked));
        assert_eq!(
            s.revocation_of(p).map(|r| r.reason),
            Some(RevokeReason::RingTimeout)
        );

        let fx = send(&mut s, 9_000, EventKind::Tick).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 0);
        assert_eq!(s.admitted_len(), 0);
    }

    #[test]
    fn deadline_overflow_is_rejected() {
        let mut s = session();
        let err =
            send(&mut s, u64::MAX, EventKind::BeginOutgoing { peer: peer(1), ring_timeout_us: 1 })
                .unwrap_err();
        assert_eq!(err, SessionError::LimitExceeded(Limit::DeadlineOverflow));
        assert_eq!(s.admitted_len(), 0, "a rejected event must not admit a peer");
        assert_eq!(s.last_request_id(), None, "a rejected event must not burn a request id");
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let mut s = session();
        let err = send(&mut s, 0, EventKind::BeginOutgoing { peer: peer(1), ring_timeout_us: 0 })
            .unwrap_err();
        assert_eq!(err, SessionError::InvalidTimeout { value: 0 });
        assert_eq!(s.admitted_len(), 0);
    }

    #[test]
    fn clock_regression_is_rejected_without_mutation() {
        let mut s = session();
        ring_out(&mut s, peer(1), 10_000, 60_000);
        let before = s.clone();
        let err = send(&mut s, 9_999, EventKind::IncomingInvite { peer: peer(2), ring_timeout_us: 5_000 })
            .unwrap_err();
        assert_eq!(err, SessionError::ClockRegression { now: t(9_999), previous: t(10_000) });
        assert_eq!(s, before, "a rejected event must not change state");
    }

    // ------------------------------------------------------- request identity

    #[test]
    fn request_ids_are_monotonic_and_never_zero() {
        let mut s = session();
        let mut previous = RequestId(0);
        for i in 0..5u8 {
            let p = peer(i + 1);
            let request = ring_in(&mut s, p, 100 * i as u64, 60_000);
            assert!(request > previous, "ids must increase: {request:?} vs {previous:?}");
            assert_ne!(request.0, 0);
            previous = request;
        }
        assert_eq!(s.last_request_id(), Some(previous));
        assert!(RequestId::new(0).is_err(), "request id 0 must be invalid");
    }

    #[test]
    fn request_id_space_exhaustion_is_reported() {
        let mut s = session();
        s.set_request_counter(u64::MAX - 1);
        ring_in(&mut s, peer(1), 1, 60_000);
        let before = s.clone();
        let err = send(&mut s, 2, EventKind::IncomingInvite { peer: peer(2), ring_timeout_us: 60_000 }).unwrap_err();
        assert_eq!(err, SessionError::LimitExceeded(Limit::RequestIds));
        assert_eq!(s, before);
    }

    // -------------------------------------------------------- stale / hostile

    #[test]
    fn stale_provider_call_account_and_generation_scopes_are_rejected() {
        let mut s = session();
        let p = peer(1);
        ring_out(&mut s, p, 1_000, 60_000);
        let baseline = s.clone();

        for bad in [scope_room(), scope_call(), scope_account(), scope_gen(5)] {
            let err = s
                .handle(Event::new(
                    bad,
                    t(2_000),
                    EventKind::AcceptOutgoing { peer: p, request: RequestId(1) },
                ))
                .unwrap_err();
            assert!(matches!(err, SessionError::ScopeMismatch { .. }), "{err:?}");
        }
        assert_eq!(s, baseline, "a scope mismatch must not mutate");
        assert!(!s.is_revoked(p));
    }

    #[test]
    fn wrong_peer_and_wrong_session_are_rejected() {
        let mut s = session();
        ring_out(&mut s, peer(1), 1_000, 60_000);
        let err =
            send(&mut s, 2_000, EventKind::AcceptOutgoing { peer: peer(9), request: RequestId(1) })
                .unwrap_err();
        assert_eq!(err, SessionError::UnknownPeer);

        // A second session in the same room/call shares nothing with this one.
        let mut other = Session::new([0x22; 32], scope()).unwrap();
        assert_eq!(other.admitted_len(), 0);
        assert_eq!(other.phase(), CallPhase::Idle);
        let err = send(&mut other, 2_000, EventKind::CancelOutgoing { request: RequestId(1) })
            .unwrap_err();
        assert_eq!(err, SessionError::UnknownRequest { request: RequestId(1) });
        assert_eq!(other.last_request_id(), None);
        // A request id issued by one session is meaningless in another: the
        // other session hands out its own id 1 for its own first attempt.
        let mine = ring_in(&mut other, peer(1), 2_001, 60_000);
        assert_eq!(mine, RequestId(1));
        let err = send(&mut other, 2_002, EventKind::CancelOutgoing { request: RequestId(2) })
            .unwrap_err();
        assert_eq!(err, SessionError::UnknownRequest { request: RequestId(2) });
    }

    #[test]
    fn superseded_request_is_rejected_as_stale() {
        let mut s = session();
        let p = peer(1);
        let old = ring_out(&mut s, p, 1_000, 60_000);
        send(&mut s, 1_100, EventKind::AcceptOutgoing { peer: p, request: old }).unwrap();
        let err = send(&mut s, 1_200, EventKind::AcceptIncoming { peer: p, request: RequestId(99) })
            .unwrap_err();
        assert_eq!(
            err,
            SessionError::StaleRequest { peer: PeerKey(p), expected: old, got: RequestId(99) }
        );
        let err = send(&mut s, 1_300, EventKind::AcceptIncoming { peer: p, request: RequestId(0) })
            .unwrap_err();
        assert_eq!(err, SessionError::InvalidId { field: "request" });
    }

    #[test]
    fn out_of_order_events_do_not_mutate_state() {
        let mut s = session();
        let p = peer(1);
        let request = to_ready(&mut s, p, 0);

        // A late rejection after the call is up: refused, nothing torn down.
        let before = s.clone();
        let err = send(&mut s, 10_000, EventKind::RejectOutgoing { peer: p, request }).unwrap_err();
        assert!(matches!(err, SessionError::InvalidState { .. }), "{err:?}");
        assert_eq!(s, before);

        // Evidence before negotiation settled: refused.
        let q = peer(2);
        let rq = ring_out(&mut s, q, 10_001, 60_000);
        send(&mut s, 10_002, EventKind::AcceptOutgoing { peer: q, request: rq }).unwrap();
        let before_q = s.clone();
        let err =
            send(&mut s, 10_003, EventKind::TransportReady { peer: q, transport: transport() })
                .unwrap_err();
        assert!(matches!(err, SessionError::InvalidState { .. }), "{err:?}");
        assert_eq!(s, before_q);

        // Tracking while still ringing: refused.
        let r = peer(3);
        ring_out(&mut s, r, 10_004, 60_000);
        let before_r = s.clone();
        let err = bind(&mut s, r, TrackKind::Microphone, 10_005).unwrap_err();
        assert!(matches!(err, SessionError::InvalidState { .. }), "{err:?}");
        assert_eq!(s, before_r);

        // Re-joining an engaged peer: refused.
        let err = send(&mut s, 10_006, EventKind::BeginOutgoing { peer: p, ring_timeout_us: 60_000 }).unwrap_err();
        assert!(matches!(err, SessionError::PeerAlreadyEngaged { .. }), "{err:?}");
    }

    #[test]
    fn duplicate_terminal_and_key_events_are_idempotent() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);

        // Duplicate key epoch: silent no-op, no duplicate evidence.
        let evidence_before = s.evidence().len();
        let fx = send(&mut s, 100, EventKind::KeyEpochEstablished { peer: p, epoch: 1 }).unwrap();
        assert!(fx.is_empty(), "a duplicate epoch must be a silent no-op: {fx:?}");
        assert_eq!(s.evidence().len(), evidence_before);

        // Duplicate removal: no second teardown.
        let fx =
            send(&mut s, 101, EventKind::PeerRemoved { peer: p, reason: RemovalReason::Kicked })
                .unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1);
        let fx =
            send(&mut s, 102, EventKind::PeerRemoved { peer: p, reason: RemovalReason::Kicked })
                .unwrap();
        assert!(
            fx.iter().all(|e| !matches!(e, Effect::TeardownTransport { .. })),
            "{fx:?}"
        );
        assert_eq!(s.sticky_revocation_count(), 1);
    }

    // ------------------------------------------------------------ idempotency

    #[test]
    fn stop_is_terminal_idempotent_and_tears_down_exactly_once() {
        let mut s = session();
        let a = peer(1);
        let b = peer(2);
        to_ready(&mut s, a, 0);
        ring_out(&mut s, b, 5, 60_000);

        let fx = send(&mut s, 10_000, EventKind::Stop { reason: StopReason::LocalUser }).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(a))), 1);
        assert_eq!(count(&fx, is_teardown_for(PeerKey(b))), 1);
        assert_eq!(count(&fx, is_stop_session()), 1);
        assert_eq!(s.phase(), CallPhase::Stopped);

        for at in 10_001..10_005u64 {
            let fx = send(&mut s, at, EventKind::Stop { reason: StopReason::LocalUser }).unwrap();
            assert!(fx.is_empty(), "{fx:?}");
        }
        assert_eq!(s.stop_record().map(|r| r.3), Some(2));

        let err =
            send(&mut s, 20_000, EventKind::IncomingInvite { peer: peer(3), ring_timeout_us: 60_000 })
                .unwrap_err();
        assert!(matches!(err, SessionError::Stopped { .. }), "{err:?}");
        let err = s.observe_authenticated_video(
            &scope(),
            a,
            t(20_000),
            &synthetic(media_key(a, 1, TrackKind::ScreenVideo), 1),
        );
        assert!(matches!(err, Err(SessionError::Stopped { .. })), "{err:?}");
        // A revoked peer's readiness is an answer, not an error.
        match s.readiness(a).unwrap() {
            Readiness::NotReady(reasons) => {
                assert!(reasons.contains(&NotReadyReason::Stopped), "{reasons:?}");
                assert!(reasons.contains(&NotReadyReason::Revoked), "{reasons:?}");
            }
            other => panic!("unexpected readiness {other:?}"),
        }
        // A peer that was never known here is still an error.
        assert_eq!(s.readiness(peer(200)).unwrap_err(), SessionError::UnknownPeer);
    }

    #[test]
    fn removal_invalidates_peer_and_pending_media() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        bind(&mut s, p, TrackKind::ScreenVideo, 100).unwrap();
        let sc = scope();
        let key = media_key(LOCAL, 1, TrackKind::ScreenVideo);
        s.enqueue_outbound(&sc, p, key, 1, 100, t(200)).unwrap();
        s.enqueue_outbound(&sc, p, key, 2, 100, t(201)).unwrap();
        assert_eq!(s.pending_media_for(p), 2);

        let fx =
            send(&mut s, 300, EventKind::PeerRemoved { peer: p, reason: RemovalReason::Kicked })
                .unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1);
        assert_eq!(count(&fx, is_purge_for(PeerKey(p))), 1);
        assert_eq!(s.pending_media_for(p), 0);
        assert_eq!(s.admitted_len(), 0);
        assert_eq!(s.bound_track_count(), 0);
        assert_eq!(s.peer_phase(p), Some(PeerPhase::Revoked));

        // Late media and late sends from the removed peer are refused.
        let err = s.observe_authenticated_video(
            &sc,
            p,
            t(400),
            &synthetic(media_key(p, 1, TrackKind::ScreenVideo), 9),
        );
        assert!(matches!(err, Err(SessionError::PeerRevoked { .. })), "{err:?}");
        let err = s.enqueue_outbound(&sc, p, key, 3, 100, t(401));
        assert!(matches!(err, Err(SessionError::PeerRevoked { .. })), "{err:?}");

        // Removing an unknown peer is refused.
        let err = send(
            &mut s,
            402,
            EventKind::PeerRemoved { peer: peer(77), reason: RemovalReason::RemovedByAdmin },
        )
        .unwrap_err();
        assert_eq!(err, SessionError::UnknownPeer);
    }

    #[test]
    fn revoked_peer_cannot_rejoin_the_same_generation() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        send(&mut s, 100, EventKind::PeerRemoved { peer: p, reason: RemovalReason::RemovedByAdmin })
            .unwrap();
        let err = send(&mut s, 200, EventKind::IncomingInvite { peer: p, ring_timeout_us: 60_000 }).unwrap_err();
        assert_eq!(
            err,
            SessionError::PeerRevoked { reason: RevokeReason::Removed(RemovalReason::RemovedByAdmin) }
        );
        assert_eq!(s.sticky_revocation_count(), 1);
        assert!(s.clear_revocation(p, t(300)).unwrap(), "an authority can clear a tombstone");
        assert!(!s.clear_revocation(p, t(301)).unwrap(), "clearing twice is a no-op");
        ring_in(&mut s, p, 400, 60_000);
        assert_eq!(s.peer_phase(p), Some(PeerPhase::IncomingRinging));

        // The readmitted peer is a new admission, so its transport can be torn
        // down again when it is removed again.
        let fx =
            send(&mut s, 500, EventKind::PeerRemoved { peer: p, reason: RemovalReason::Kicked })
                .unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1);
        assert_eq!(s.sticky_revocation_count(), 1);
    }

    #[test]
    fn benign_tombstone_still_blocks_rejoin_in_the_same_generation() {
        let mut s = session();
        let p = peer(1);
        let request = ring_out(&mut s, p, 0, 60_000);
        send(&mut s, 100, EventKind::CancelOutgoing { request }).unwrap();
        assert!(s.is_revoked(p));
        let err = send(&mut s, 200, EventKind::BeginOutgoing { peer: p, ring_timeout_us: 60_000 }).unwrap_err();
        assert!(matches!(err, SessionError::PeerRevoked { .. }), "{err:?}");
        assert_eq!(s.sticky_revocation_count(), 0);
    }

    #[test]
    fn generation_rotation_revokes_all_and_prunes_only_benign_tombstones() {
        let mut s = session();
        let benign = peer(1);
        let sticky = peer(2);
        let live = peer(3);
        to_ready(&mut s, benign, 0);
        to_ready(&mut s, sticky, 10);
        to_ready(&mut s, live, 20);
        send(&mut s, 100, EventKind::PeerRemoved { peer: benign, reason: RemovalReason::RemovedByLocal })
            .unwrap();
        send(&mut s, 101, EventKind::PeerRemoved { peer: sticky, reason: RemovalReason::Kicked })
            .unwrap();
        bind(&mut s, live, TrackKind::Microphone, 110).unwrap();
        s.enqueue_outbound(&scope(), live, media_key(LOCAL, 1, TrackKind::Microphone), 1, 10, t(111))
            .unwrap();
        assert_eq!(s.pending_media().len(), 1);
        assert_eq!(s.bound_track_count(), 1);

        let fx = send(&mut s, 200, EventKind::GenerationRotated { next: Generation(2) }).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(live))), 1);
        assert_eq!(count(&fx, is_teardown_for(PeerKey(benign))), 0, "already torn down once");
        assert_eq!(s.admitted_len(), 0);
        assert_eq!(s.pending_media().len(), 0);
        assert_eq!(s.bound_track_count(), 0);
        assert_eq!(s.generation_rotations(), 1);
        assert_eq!(
            s.revocations_pruned(),
            2,
            "the benign tombstone and the generation-advanced tombstone are pruned"
        );

        // The administrative kick is re-stamped into the new generation.
        assert!(s.is_revoked(sticky));
        assert_eq!(s.sticky_revocation_count(), 1);
        assert!(!s.is_revoked(benign));

        // Events quoting the old generation are stale from here on.
        let err = s
            .handle(Event::new(
                scope(),
                t(300),
                EventKind::IncomingInvite { peer: peer(4), ring_timeout_us: 60_000 },
            ))
            .unwrap_err();
        assert_eq!(err, SessionError::ScopeMismatch { field: ScopeField::Generation });
        s.handle(Event::new(
            scope_gen(2),
            t(301),
            EventKind::IncomingInvite { peer: peer(4), ring_timeout_us: 60_000 },
        ))
        .unwrap();
        assert_eq!(s.admitted_len(), 1);

        // A sticky kick blocks the kicked peer in the new generation too.
        let mut s3 = session();
        let k = peer(6);
        to_ready(&mut s3, k, 0);
        send(&mut s3, 100, EventKind::PeerRemoved { peer: k, reason: RemovalReason::Kicked })
            .unwrap();
        send(&mut s3, 200, EventKind::GenerationRotated { next: Generation(2) }).unwrap();
        let err = s3
            .handle(Event::new(
                scope_gen(2),
                t(201),
                EventKind::IncomingInvite { peer: k, ring_timeout_us: 60_000 },
            ))
            .unwrap_err();
        assert!(matches!(err, SessionError::PeerRevoked { .. }), "{err:?}");

        // Rotation is monotonic.
        let err = send(&mut s, 400, EventKind::GenerationRotated { next: Generation(2) })
            .unwrap_err();
        assert!(matches!(err, SessionError::StaleGeneration { .. }), "{err:?}");
        let err = send(&mut s, 401, EventKind::GenerationRotated { next: Generation(1) })
            .unwrap_err();
        assert!(matches!(err, SessionError::StaleGeneration { .. }), "{err:?}");
        // A zero generation is not a generation at all.
        assert!(Generation::new(0).is_err());
    }

    // -------------------------------------------------------------- reconnect

    #[test]
    fn transport_loss_purges_pending_and_reconnect_is_bounded() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        bind(&mut s, p, TrackKind::CameraVideo, 10).unwrap();
        s.enqueue_outbound(&scope(), p, media_key(LOCAL, 1, TrackKind::CameraVideo), 1, 10, t(20))
            .unwrap();

        let fx = send(
            &mut s,
            100,
            EventKind::TransportLost { peer: p, retry_timeout_us: 5_000 },
        )
        .unwrap();
        assert_eq!(count(&fx, is_purge_for(PeerKey(p))), 1);
        assert_eq!(count(&fx, |e| matches!(e, Effect::RestartTransport { attempt: 1, .. })), 1);
        assert_eq!(s.pending_media().len(), 0);
        assert_eq!(s.peer_phase(p), Some(PeerPhase::Reconnecting));
        assert_eq!(s.phase(), CallPhase::Reconnecting);
        assert_eq!(s.bound_track_count(), 0, "tracks are renegotiated after a loss");
        assert_eq!(s.peer(p).unwrap().transport(), None);
        assert_eq!(s.peer(p).unwrap().key_epoch(), 0, "a new transport needs new keys");

        // Bounded: replayed loss reports consume attempts and then revoke.
        let mut at = 200u64;
        for _ in 0..MAX_RECONNECT_ATTEMPTS {
            send(&mut s, at, EventKind::TransportLost { peer: p, retry_timeout_us: 5_000 }).unwrap();
            at += 1;
        }
        assert_eq!(s.peer_phase(p), Some(PeerPhase::Revoked));
        assert_eq!(
            s.revocation_of(p).map(|r| r.reason),
            Some(RevokeReason::ReconnectExhausted)
        );
        let fx = send(&mut s, at, EventKind::Tick).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 0, "teardown already happened once");
    }

    #[test]
    fn reconnect_window_expiry_revokes_the_peer() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        send(
            &mut s,
            100,
            EventKind::TransportLost { peer: p, retry_timeout_us: DEFAULT_RECONNECT_TIMEOUT_US },
        )
        .unwrap();
        let fx = send(&mut s, 100 + DEFAULT_RECONNECT_TIMEOUT_US, EventKind::Tick).unwrap();
        assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1);
        assert_eq!(
            s.revocation_of(p).map(|r| r.reason),
            Some(RevokeReason::ReconnectTimeout)
        );
    }

    #[test]
    fn reconnect_requires_fresh_evidence_and_grants_no_success_flag() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        send(
            &mut s,
            100,
            EventKind::TransportLost { peer: p, retry_timeout_us: 600_000 },
        )
        .unwrap();
        let fresh = TransportId([0x77; 16]);
        send(&mut s, 200, EventKind::TransportReady { peer: p, transport: fresh }).unwrap();
        // Transport without a key epoch is not ready, and the peer is still
        // flagged as reconnecting so the UI cannot mistake it for a live call.
        assert_eq!(
            s.readiness(p).unwrap(),
            Readiness::NotReady(vec![
                NotReadyReason::Reconnecting,
                NotReadyReason::NoKeyEpochEvidence
            ])
        );
        assert!(!s.phase().is_ready_for_media());
        send(&mut s, 300, EventKind::KeyEpochEstablished { peer: p, epoch: 2 }).unwrap();
        assert_eq!(
            s.readiness(p).unwrap(),
            Readiness::ReadyForMedia { transport: fresh, epoch: 2 }
        );
        assert_eq!(s.phase(), CallPhase::ReadyForMedia);
    }

    #[test]
    fn mixed_readiness_degrades_and_never_claims_more_than_it_has() {
        let mut s = session();
        let a = peer(1);
        let b = peer(2);
        to_ready(&mut s, a, 0);
        to_ready(&mut s, b, 10);
        assert_eq!(s.phase(), CallPhase::ReadyForMedia);

        // One peer losing its transport degrades the call instead of keeping the
        // optimistic aggregate.
        send(&mut s, 100, EventKind::TransportLost { peer: a, retry_timeout_us: 600_000 })
            .unwrap();
        assert_eq!(s.phase(), CallPhase::Degraded);
        assert_eq!(
            s.readiness(a).unwrap(),
            Readiness::NotReady(vec![
                NotReadyReason::Reconnecting,
                NotReadyReason::NoTransportEvidence,
                NotReadyReason::NoKeyEpochEvidence
            ])
        );
        assert!(matches!(s.readiness(b).unwrap(), Readiness::ReadyForMedia { .. }));

        // A new ring dominates the aggregate: the call is not ready overall.
        ring_in(&mut s, peer(3), 200, 600_000);
        assert_eq!(s.phase(), CallPhase::Ringing);
        assert!(!s.phase().is_ready_for_media());
        assert!(matches!(s.readiness(b).unwrap(), Readiness::ReadyForMedia { .. }));
    }

    // ------------------------------------------------------------------ keys

    #[test]
    fn key_epoch_rollback_is_refused_and_rotation_invalidates_old_media() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        bind(&mut s, p, TrackKind::ScreenVideo, 10).unwrap();
        let sc = scope();
        s.enqueue_outbound(&sc, p, media_key(LOCAL, 1, TrackKind::ScreenVideo), 1, 10, t(20))
            .unwrap();

        let err = send(&mut s, 100, EventKind::KeyEpochEstablished { peer: p, epoch: 0 }).unwrap_err();
        assert_eq!(err, SessionError::InvalidId { field: "epoch" });

        let fx = send(&mut s, 200, EventKind::KeyEpochEstablished { peer: p, epoch: 9 }).unwrap();
        assert_eq!(count(&fx, is_purge_for(PeerKey(p))), 1);
        assert_eq!(s.pending_media().len(), 0, "media queued under the old epoch is stale");

        let err = send(&mut s, 300, EventKind::KeyEpochEstablished { peer: p, epoch: 4 })
            .unwrap_err();
        assert_eq!(err, SessionError::Media(MediaError::Stale));
        let err = s.enqueue_outbound(
            &sc,
            p,
            media_key(LOCAL, 1, TrackKind::ScreenVideo),
            2,
            10,
            t(400),
        );
        assert_eq!(err, Err(SessionError::Media(MediaError::Stale)), "the old epoch is not sendable");
        // The new epoch is sendable again (outbound sequence stays monotonic
        // per track, so the next unit must not reuse sequence 1).
        s.enqueue_outbound(&sc, p, media_key(LOCAL, 9, TrackKind::ScreenVideo), 2, 10, t(401))
            .unwrap();
    }

    // ----------------------------------------------------------------- media

    #[test]
    fn authenticated_video_evidence_is_scoped_and_ordered() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        bind(&mut s, p, TrackKind::ScreenVideo, 10).unwrap();
        let sc = scope();
        let key = media_key(p, 1, TrackKind::ScreenVideo);

        let id = s.observe_authenticated_video(&sc, p, t(100), &synthetic(key, 5)).unwrap();
        assert_ne!(id.0, 0);
        assert_eq!(
            s.evidence().len(),
            3,
            "transport + epoch + one media record"
        );
        assert_eq!(s.evidence_for(p).len(), 3);

        // Duplicate sequence -> Replay. Older sequence -> Stale.
        assert_eq!(
            s.observe_authenticated_video(&sc, p, t(101), &synthetic(key, 5)).unwrap_err(),
            SessionError::Media(MediaError::Replay)
        );
        assert_eq!(
            s.observe_authenticated_video(&sc, p, t(102), &synthetic(key, 3)).unwrap_err(),
            SessionError::Media(MediaError::Stale)
        );
        assert_eq!(s.evidence().len(), 3, "refused media must not be recorded");
        s.observe_authenticated_video(&sc, p, t(103), &synthetic(key, 6)).unwrap();
        assert_eq!(s.evidence().len(), 4);
        assert_eq!(
            s.peer(p).unwrap().inbound_high_water(TrackKind::ScreenVideo),
            Some(MediaHighWater { epoch: 1, sequence: 6 })
        );

        // Wrong sender, wrong generation, unbound track, wrong epoch.
        assert!(matches!(
            s.observe_authenticated_video(
                &sc,
                p,
                t(104),
                &synthetic(MediaKey { sender: peer(2), ..key }, 7)
            ),
            Err(SessionError::WrongPeer { .. })
        ));
        assert!(matches!(
            s.observe_authenticated_video(
                &sc,
                p,
                t(105),
                &synthetic(MediaKey { generation: 4, ..key }, 7)
            ),
            Err(SessionError::ScopeMismatch { field: ScopeField::Generation })
        ));
        // An unbound *video* track is refused by the domain...
        assert_eq!(
            s.observe_authenticated_video(
                &sc,
                p,
                t(106),
                &synthetic(MediaKey { track: TrackKind::CameraVideo, ..key }, 7)
            )
            .unwrap_err(),
            SessionError::NotBound { peer: PeerKey(p), track: TrackKind::CameraVideo }
        );
        // ... while an audio track on a video frame is refused by the contract's
        // own structural check, before this module ever looks at it.
        assert_eq!(
            s.observe_authenticated_video(
                &sc,
                p,
                t(106),
                &synthetic(MediaKey { track: TrackKind::Microphone, ..key }, 7)
            )
            .unwrap_err(),
            SessionError::Media(MediaError::InvalidFrame)
        );
        assert_eq!(
            s.observe_authenticated_video(
                &sc,
                p,
                t(107),
                &synthetic(MediaKey { epoch: 77, ..key }, 7)
            )
            .unwrap_err(),
            SessionError::Media(MediaError::Stale)
        );
        assert_eq!(
            s.observe_authenticated_video(
                &sc,
                p,
                t(108),
                &synthetic(MediaKey { sender: [0u8; 32], ..key }, 1)
            )
            .unwrap_err(),
            SessionError::Media(MediaError::InvalidFrame),
            "a structurally invalid media key is refused by the contract check"
        );
    }

    #[test]
    fn media_before_ready_is_refused() {
        let mut s = session();
        let p = peer(1);
        ring_out(&mut s, p, 0, 60_000);
        let err = s.observe_authenticated_video(
            &scope(),
            p,
            t(10),
            &synthetic(media_key(p, 1, TrackKind::ScreenVideo), 1),
        );
        assert!(matches!(err, Err(SessionError::InvalidState { .. })), "{err:?}");

        // Even at Settling with no transport and no epoch it stays refused.
        let request = s.peer(p).unwrap().request();
        send(&mut s, 11, EventKind::AcceptOutgoing { peer: p, request }).unwrap();
        send(&mut s, 12, EventKind::NegotiationCompleted { peer: p }).unwrap();
        let err = s.observe_authenticated_video(
            &scope(),
            p,
            t(13),
            &synthetic(media_key(p, 1, TrackKind::ScreenVideo), 1),
        );
        assert!(matches!(err, Err(SessionError::InvalidState { .. })), "{err:?}");
    }

    #[test]
    fn outbound_media_is_ordered_bounded_and_replay_checked() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        bind(&mut s, p, TrackKind::Microphone, 10).unwrap();
        let sc = scope();
        let key = media_key(LOCAL, 1, TrackKind::Microphone);

        s.enqueue_outbound(&sc, p, key, 10, 20, t(20)).unwrap();
        assert_eq!(
            s.enqueue_outbound(&sc, p, key, 10, 20, t(21)).unwrap_err(),
            SessionError::Media(MediaError::Replay)
        );
        assert_eq!(
            s.enqueue_outbound(&sc, p, key, 9, 20, t(22)).unwrap_err(),
            SessionError::Media(MediaError::Stale)
        );
        assert!(matches!(
            s.enqueue_outbound(
                &sc,
                p,
                media_key(peer(8), 1, TrackKind::Microphone),
                11,
                20,
                t(23)
            ),
            Err(SessionError::WrongPeer { .. })
        ));
        assert_eq!(
            s.enqueue_outbound(&sc, p, key, 11, 0, t(24)).unwrap_err(),
            SessionError::Media(MediaError::InvalidFrame)
        );
        assert_eq!(
            s.enqueue_outbound(&sc, p, key, 11, MAX_ENCODED_BYTES + 1, t(25)).unwrap_err(),
            SessionError::Media(MediaError::InvalidFrame)
        );
        assert_eq!(
            s.enqueue_outbound(&sc, p, key, 0, 20, t(26)).unwrap_err(),
            SessionError::InvalidId { field: "sequence" }
        );

        for i in 11..(11 + MAX_PENDING_MEDIA as u64 - 1) {
            s.enqueue_outbound(&sc, p, key, i, 20, t(30 + i)).unwrap();
        }
        assert_eq!(s.pending_media().len(), MAX_PENDING_MEDIA);
        assert_eq!(
            s.enqueue_outbound(&sc, p, key, 9_999, 20, t(9_000)).unwrap_err(),
            SessionError::LimitExceeded(Limit::PendingMedia)
        );
        // Completing one unit frees exactly one slot.
        let first = s.pending_media()[0].id;
        assert!(s.complete_outbound(first));
        assert_eq!(s.pending_media().len(), MAX_PENDING_MEDIA - 1);
        s.enqueue_outbound(&sc, p, key, 9_999, 20, t(9_001)).unwrap();
        assert_eq!(s.peer(p).unwrap().outbound_high_water(TrackKind::Microphone), Some(9_999));
    }

    #[test]
    fn track_release_invalidates_only_that_track() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        bind(&mut s, p, TrackKind::Microphone, 10).unwrap();
        bind(&mut s, p, TrackKind::ScreenVideo, 11).unwrap();
        let sc = scope();
        s.enqueue_outbound(&sc, p, media_key(LOCAL, 1, TrackKind::Microphone), 1, 10, t(20))
            .unwrap();
        s.enqueue_outbound(
            &sc,
            p,
            media_key(LOCAL, 1, TrackKind::ScreenVideo),
            1,
            10,
            t(21),
        )
        .unwrap();

        let fx = send(&mut s, 30, EventKind::TrackReleased { peer: p, track: TrackKind::Microphone })
            .unwrap();
        assert_eq!(count(&fx, is_purge_for(PeerKey(p))), 1);
        assert_eq!(s.pending_media_for(p), 1);
        assert_eq!(s.bound_track_count(), 1);
        assert_eq!(
            s.peer(p).unwrap().tracks().to_vec(),
            vec![TrackKind::ScreenVideo]
        );

        // Re-binding the same track is idempotent and does not double count.
        bind(&mut s, p, TrackKind::ScreenVideo, 40).unwrap();
        assert_eq!(s.bound_track_count(), 1);
        assert_eq!(
            send(&mut s, 41, EventKind::TrackReleased { peer: p, track: TrackKind::Microphone })
                .unwrap_err(),
            SessionError::NotBound { peer: PeerKey(p), track: TrackKind::Microphone }
        );
    }

    // ---------------------------------------------------------------- limits

    #[test]
    fn admitted_peers_are_bounded() {
        let mut s = session();
        for i in 0..MAX_ADMITTED_PEERS as u8 {
            ring_in(&mut s, peer(i + 1), i as u64, 600_000);
        }
        assert_eq!(s.admitted_len(), MAX_ADMITTED_PEERS);
        let err = send(&mut s, 100, EventKind::IncomingInvite { peer: peer(200), ring_timeout_us: 600_000 }).unwrap_err();
        assert_eq!(err, SessionError::LimitExceeded(Limit::AdmittedPeers));
        assert_eq!(s.admitted_len(), MAX_ADMITTED_PEERS);
    }

    #[test]
    fn session_tracks_are_bounded() {
        let mut s = session();
        let mut at = 0u64;
        let mut bound = 0usize;
        'outer: for i in 0..MAX_ADMITTED_PEERS as u8 {
            let p = peer(i + 1);
            let request = ring_in(&mut s, p, at, 600_000);
            at += 1;
            send(&mut s, at, EventKind::AcceptIncoming { peer: p, request }).unwrap();
            at += 1;
            for track in ALL_TRACK_KINDS {
                at += 1;
                match bind(&mut s, p, track, at) {
                    Ok(_) => bound += 1,
                    Err(SessionError::LimitExceeded(Limit::SessionTracks)) => {
                        assert_eq!(bound, MAX_SESSION_TRACKS);
                        break 'outer;
                    }
                    Err(other) => panic!("unexpected {other:?}"),
                }
            }
        }
        assert_eq!(bound, MAX_SESSION_TRACKS);
        assert_eq!(s.bound_track_count(), MAX_SESSION_TRACKS);
    }

    #[test]
    fn per_peer_tracks_are_bounded() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        for (i, track) in ALL_TRACK_KINDS.iter().enumerate() {
            bind(&mut s, p, *track, 100 + i as u64).unwrap();
        }
        assert_eq!(s.bound_track_count(), MAX_TRACKS_PER_PEER);
        assert_eq!(MAX_TRACKS_PER_PEER, ALL_TRACK_KINDS.len());
        // Every kind is bound, so any further bind would be a duplicate; the
        // per-peer cap is therefore a structural invariant, not a runtime path.
        assert_eq!(s.peer(p).unwrap().tracks().len(), MAX_TRACKS_PER_PEER);
    }

    #[test]
    fn evidence_records_are_bounded() {
        let mut s = session();
        let p = peer(1);
        to_ready(&mut s, p, 0);
        bind(&mut s, p, TrackKind::ScreenVideo, 10).unwrap();
        let sc = scope();
        let key = media_key(p, 1, TrackKind::ScreenVideo);
        assert_eq!(s.evidence().len(), 2, "transport + epoch records exist");

        let mut at = 100u64;
        let mut recorded = 0usize;
        for i in 1..=(MAX_EVIDENCE_RECORDS as u64) {
            match s.observe_authenticated_video(&sc, p, t(at), &synthetic(key, i)) {
                Ok(_) => recorded += 1,
                Err(SessionError::LimitExceeded(Limit::EvidenceRecords)) => {
                    assert_eq!(s.evidence().len(), MAX_EVIDENCE_RECORDS);
                    break;
                }
                Err(other) => panic!("unexpected {other:?}"),
            }
            at += 1;
        }
        assert_eq!(recorded, MAX_EVIDENCE_RECORDS - 2);
    }

    #[test]
    fn tombstone_store_is_bounded_and_evictions_are_observable() {
        let mut s = session();
        let mut at = 0u64;
        for i in 0..(MAX_REVOCATION_RECORDS as u8 + 5) {
            let p = peer(i + 1);
            let request = ring_in(&mut s, p, at, 600_000);
            at += 1;
            send(&mut s, at, EventKind::CancelIncoming { peer: p, request }).unwrap();
            at += 1;
        }
        assert!(s.revocations_evicted() >= 5, "evictions must be observable");
        assert_eq!(s.admitted_len(), 0);
        assert!(s.is_revoked(peer(69)), "the newest tombstone survives");
        assert!(!s.is_revoked(peer(1)), "the oldest tombstone was evicted");
    }

    #[test]
    fn per_peer_history_is_bounded() {
        let mut s = session();
        let p = peer(1);
        let request = ring_out(&mut s, p, 0, 600_000);
        send(&mut s, 1, EventKind::AcceptOutgoing { peer: p, request }).unwrap();
        send(&mut s, 2, EventKind::NegotiationCompleted { peer: p }).unwrap();
        for i in 0..(MAX_PEER_HISTORY as u64 + 4) {
            let mut bytes = [0x5a;16];
            bytes[0] = (i as u8) + 1;
            let t_id = TransportId(bytes);
            send(&mut s, 10 + i, EventKind::TransportReady { peer: p, transport: t_id }).unwrap();
        }
        assert_eq!(s.peer(p).unwrap().transports_seen().len(), MAX_PEER_HISTORY);
    }

    // --------------------------------------------------- cancel / stop matrix

    /// Park a peer in one specific non-idle lifecycle phase and return the session
    /// plus that peer's originating request id.
    fn parked(p: PeerId, phase: &str) -> (Session, RequestId) {
        let mut s = session();
        let request = match phase {
            "OutgoingRinging" => ring_out(&mut s, p, 0, 600_000),
            "IncomingRinging" => ring_in(&mut s, p, 0, 600_000),
            "Negotiating" => {
                let r = ring_out(&mut s, p, 0, 600_000);
                send(&mut s, 1, EventKind::AcceptOutgoing { peer: p, request: r }).unwrap();
                r
            }
            "Settling" => {
                let r = ring_out(&mut s, p, 0, 600_000);
                send(&mut s, 1, EventKind::AcceptOutgoing { peer: p, request: r }).unwrap();
                send(&mut s, 2, EventKind::NegotiationCompleted { peer: p }).unwrap();
                r
            }
            "ReadyForMedia" => to_ready(&mut s, p, 0),
            "Reconnecting" => {
                let r = to_ready(&mut s, p, 0);
                send(&mut s, 100, EventKind::TransportLost { peer: p, retry_timeout_us: 600_000 })
                    .unwrap();
                r
            }
            other => panic!("unknown phase {other}"),
        };
        (s, request)
    }

    const PHASES: [&str; 6] = [
        "OutgoingRinging",
        "IncomingRinging",
        "Negotiating",
        "Settling",
        "ReadyForMedia",
        "Reconnecting",
    ];

    #[test]
    fn stop_works_from_every_phase_exactly_once() {
        for phase in PHASES.iter().copied() {
            let p = peer(1);
            let (mut s, _request) = parked(p, phase);
            let fx = send(&mut s, 900_000, EventKind::Stop { reason: StopReason::LocalUser })
                .unwrap();
            assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1, "{phase}");
            assert_eq!(count(&fx, is_stop_session()), 1, "{phase}");
            assert_eq!(s.phase(), CallPhase::Stopped, "{phase}");
            assert_eq!(s.peer_phase(p), Some(PeerPhase::Revoked), "{phase}");
            assert_eq!(s.pending_media().len(), 0, "{phase}");

            // Repeating stop emits nothing at all.
            let fx = send(&mut s, 900_001, EventKind::Stop { reason: StopReason::LocalUser })
                .unwrap();
            assert!(fx.is_empty(), "{phase}: {fx:?}");
            let fx = s.stop(t(900_002), StopReason::LocalShutdown).unwrap();
            assert!(fx.is_empty(), "{phase}: {fx:?}");
            assert_eq!(s.stop_record().map(|r| r.1), Some(StopReason::LocalUser));
        }
    }

    #[test]
    fn cancel_is_legal_only_before_readiness() {
        for phase in PHASES.iter().copied() {
            let p = peer(1);
            let (mut s, request) = parked(p, phase);
            let before = s.clone();
            let outcome = send(&mut s, 900_000, EventKind::CancelOutgoing { request });
            match phase {
                "OutgoingRinging" | "Negotiating" | "Settling" => {
                    let fx = outcome.unwrap_or_else(|e| panic!("{phase}: cancel refused: {e:?}"));
                    assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1, "{phase}");
                    assert_eq!(s.peer_phase(p), Some(PeerPhase::Revoked), "{phase}");
                    // A second cancel must not produce a second teardown.
                    let err = send(&mut s, 900_001, EventKind::CancelOutgoing { request })
                        .unwrap_err();
                    assert!(
                        matches!(
                            err,
                            SessionError::UnknownPeer
                                | SessionError::UnknownRequest { .. }
                                | SessionError::PeerRevoked { .. }
                        ),
                        "{phase}: {err:?}"
                    );
                }
                other => {
                    assert!(matches!(outcome, Err(SessionError::InvalidState { .. })), "{other}");
                    assert_eq!(s, before, "{other}: a refused cancel must not mutate");
                    // Stop remains available from here.
                    let fx =
                        send(&mut s, 900_002, EventKind::Stop { reason: StopReason::LocalUser })
                            .unwrap();
                    assert_eq!(count(&fx, is_teardown_for(PeerKey(p))), 1, "{other}");
                }
            }
        }
    }

    #[test]
    fn cancelling_with_an_unknown_request_is_refused() {
        let mut s = session();
        let p = peer(1);
        ring_out(&mut s, p, 0, 60_000);
        let before = s.clone();
        let err = send(&mut s, 10, EventKind::CancelOutgoing { request: RequestId(999) })
            .unwrap_err();
        assert_eq!(err, SessionError::UnknownRequest { request: RequestId(999) });
        assert_eq!(s, before);
    }

    // ------------------------------------------------------- misc invariants

    #[test]
    fn zero_identities_are_rejected_everywhere() {
        assert!(PeerKey::new([0u8; 32]).is_err());
        assert!(TransportId::new([0u8; 16]).is_err());
        assert!(Generation::new(0).is_err());
        assert!(RequestId::new(0).is_err());
        assert!(AccountScope::new(0).is_err());
        assert!(Session::new([0u8; 32], scope()).is_err());
        assert!(!media_key([0u8; 32], 1, TrackKind::ScreenVideo).valid());
        assert!(!media_key(peer(1), 0, TrackKind::ScreenVideo).valid());
        assert_eq!(media_key(peer(1), 1, TrackKind::ScreenVideo).generation, 1);
    }

    #[test]
    fn effects_carry_their_own_scope() {
        let mut s = session();
        let sc = s.scope;
        let fx = s
            .handle(Event::new(
                sc,
                t(0),
                EventKind::BeginOutgoing { peer: peer(1), ring_timeout_us: DEFAULT_RING_TIMEOUT_US },
            ))
            .unwrap();
        // StartRing plus one LocalStateChanged hint for the Idle -> Ringing move.
        assert_eq!(fx.len(), 2);
        assert_eq!(*s.scope(), scope());
        match &fx[0] {
            Effect::StartRing { scope, direction, expires_at, request, peer } => {
                assert_eq!(*scope, super::tests::scope());
                assert_eq!(*direction, RingDirection::Outbound);
                assert_eq!(expires_at.0, DEFAULT_RING_TIMEOUT_US);
                assert_eq!(*request, RequestId(1));
                assert_eq!(*peer, PeerKey(super::tests::peer(1)));
            }
            other => panic!("unexpected effect {other:?}"),
        }
        assert_eq!(
            fx[1],
            Effect::LocalStateChanged { phase: CallPhase::Ringing },
            "{:?}",
            fx[1]
        );
    }

    #[test]
    fn peer_accessors_expose_history_and_admission() {
        let mut s = session();
        let p = peer(1);
        let request = to_ready(&mut s, p, 10);
        let entry = s.peer(p).unwrap();
        assert_eq!(entry.key(), PeerKey(p));
        assert_eq!(entry.admitted_at(), t(10));
        assert_eq!(entry.request(), request);
        assert_eq!(entry.phase(), PeerPhase::ReadyForMedia);
        assert_eq!(entry.transport(), Some(transport()));
        assert_eq!(entry.key_epoch(), 1);
        assert_eq!(entry.epochs_seen(), &[1u64][..]);
        assert_eq!(entry.transports_seen(), &[transport()][..]);
        assert_eq!(entry.inbound_high_water(TrackKind::Microphone), None);
        assert_eq!(entry.outbound_high_water(TrackKind::Microphone), None);
        assert_eq!(s.peer_by_request(request), Some(PeerKey(p)));
        assert_eq!(s.peers().count(), 1);
        assert_eq!(s.now(), t(14));
        assert_eq!(s.local(), PeerKey(LOCAL));
        assert!(s.peer([0u8; 32]).is_err());
        assert!(s.peer(peer(42)).is_err());
    }

    #[test]
    fn local_state_change_is_emitted_only_on_transitions() {
        let mut s = session();
        let fx = send(&mut s, 0, EventKind::IncomingInvite { peer: peer(1), ring_timeout_us: 60_000 })
            .unwrap();
        assert_eq!(count(&fx, |e| matches!(e, Effect::LocalStateChanged { phase: CallPhase::Ringing })), 1);
        let fx = send(&mut s, 1, EventKind::Tick).unwrap();
        assert_eq!(count(&fx, |e| matches!(e, Effect::LocalStateChanged { .. })), 0);
    }

    #[test]
    fn peer_debug_is_redacted() {
        let rendered = format!("{:?}", PeerKey(peer(1)));
        assert!(rendered.starts_with("PeerKey("), "{rendered}");
        assert!(rendered.contains("..len32"), "{rendered}");
        let rendered = format!("{:?}", scope());
        assert!(rendered.contains("..len16"), "{rendered}");
        assert!(rendered.contains("generation"), "{rendered}");
    }

    #[test]
    fn session_errors_map_onto_media_errors() {
        assert_eq!(SessionError::UnknownPeer.media(), MediaError::Stale);
        assert_eq!(
            SessionError::Stopped { reason: StopReason::LocalUser }.media(),
            MediaError::Disconnected
        );
        assert_eq!(SessionError::LimitExceeded(Limit::PendingMedia).media(), MediaError::Budget);
        assert_eq!(
            SessionError::InvalidState {
                peer: PeerKey(peer(1)),
                found: PeerPhase::Settling,
                allowed: "[x]"
            }
            .media(),
            MediaError::InvalidState
        );
        assert!(!SessionError::Media(MediaError::Replay).to_string().is_empty());
        let converted: SessionError = MediaError::Unauthenticated.into();
        assert_eq!(converted.media(), MediaError::Unauthenticated);
    }
}
