//! `budget.rs` — bounded queue with hard ceilings on item count AND retained
//! allocation bytes, plus expiry / DropOldest accounting.
//!
//! Provenance: original code written for this project. No third-party code, no
//! copied tables, no network access, no OS capture, no credentials, no codec.
//! `std` only. Nothing in this file can perform or fake a transmission.
//!
//! # Byte accounting rules (the important part)
//!
//! * Retained bytes are measured with [`std::vec::Vec::capacity`], never with
//!   `len()`. A producer can hand us a `Vec` whose capacity is far larger than
//!   its length; the allocator keeps that whole block alive, so the queue
//!   charges it in full.
//! * [`RetainedBytes::retained_bytes`] = `size_of::<T>()` (the retained queue
//!   entry itself) + `payload_bytes()` (capacity of the dominant heap
//!   buffers). The header term is deliberately included so that a flood of
//!   tiny frames cannot evade the byte ceiling by paying almost no data bytes.
//! * All growth arithmetic is checked (`checked_add`). Accounting overflow is
//!   reported as `MediaError::Budget` and leaves the queue untouched.
//! * Removal accounting subtracts the exact per-entry byte figure recorded at
//!   admission time, using `saturating_sub` so that a corrupted counter can
//!   never wrap into a bogus (huge) value.
//!
//! # Limits
//!
//! * `max_items == 0` or `max_bytes == 0` is rejected (`MediaError::Budget`).
//! * `max_items > MAX_QUEUE_ITEMS_CEILING` is rejected: per-entry bookkeeping
//!   stays bounded and no index/count arithmetic can overflow.
//! * An item whose own retained bytes exceed `max_bytes` is ALWAYS rejected and
//!   never admitted. The queue is deliberately *not* flushed to make room for a
//!   single oversized frame: one hostile frame must not destroy the backlog.
//!
//! # Time
//!
//! Nothing here sleeps or polls a wall clock on its own. Every expiry-capable
//! entry point has an explicit `_at(now_us)` variant, and the [`Clock`] trait
//! lets a caller (or a test) inject time deterministically. `ttl_us == 0` means
//! "this entry never expires" (documented, not accidental).

use std::collections::VecDeque;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::contract::{AudioPcm, DecodedVideo, I420Frame, MediaError, MediaResult};

/// Upper bound accepted for `QueueLimits::max_items`.
///
/// Keeps per-entry bookkeeping bounded and keeps `len()`-derived arithmetic far
/// away from `usize` overflow. Exceeding it is a configuration error, not a
/// runtime condition, so it is rejected at construction time.
pub const MAX_QUEUE_ITEMS_CEILING: usize = 1 << 20;

/// Hard item-count and retained-byte ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueLimits {
    /// Maximum number of retained entries.
    pub max_items: usize,
    /// Maximum total retained allocation bytes (see module docs).
    pub max_bytes: usize,
}

impl QueueLimits {
    /// Validates limits. Zero in either field, or an absurd item ceiling, is
    /// rejected. There is no "unlimited" spelling: a queue without a ceiling is
    /// exactly the failure mode this type exists to prevent.
    pub fn new(max_items: usize, max_bytes: usize) -> MediaResult<Self> {
        if max_items == 0 || max_bytes == 0 {
            return Err(MediaError::Budget);
        }
        if max_items > MAX_QUEUE_ITEMS_CEILING {
            return Err(MediaError::Budget);
        }
        Ok(Self {
            max_items,
            max_bytes,
        })
    }

    pub fn items(&self) -> usize {
        self.max_items
    }

    pub fn bytes(&self) -> usize {
        self.max_bytes
    }
}

/// What happens when a new item does not fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverflowPolicy {
    /// Evict the oldest retained entries until the new item fits.
    DropOldest,
    /// Keep the backlog intact and reject the arriving item.
    RejectNew,
}

/// Immutable-after-construction queue configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueConfig {
    pub limits: QueueLimits,
    /// Default time-to-live applied by `push`/`push_at`. `0` = never expires.
    pub ttl_us: u64,
    pub policy: OverflowPolicy,
}

impl QueueConfig {
    /// `QueueConfig` over already-validated limits.
    pub fn new(limits: QueueLimits, ttl_us: u64, policy: OverflowPolicy) -> Self {
        Self {
            limits,
            ttl_us,
            policy,
        }
    }

    /// Convenience constructor that validates raw limits. Rejects zero and
    /// over-ceiling limits with `MediaError::Budget`.
    pub fn checked(max_items: usize, max_bytes: usize, ttl_us: u64, policy: OverflowPolicy) -> MediaResult<Self> {
        let limits = QueueLimits::new(max_items, max_bytes)?;
        Ok(Self::new(limits, ttl_us, policy))
    }
}

/// Monotonic microsecond time source.
pub trait Clock {
    fn now_us(&self) -> u64;
}

/// Default clock: microseconds since this clock was constructed.
///
/// Monotonic by construction (`Instant`). Not synchronized across processes and
/// not synchronized with wall clock; only differences are meaningful.
pub struct MonotonicClock {
    start: Instant,
}

impl MonotonicClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now_us(&self) -> u64 {
        // `as_micros` is u128; saturate instead of truncating/wrapping.
        self.start.elapsed().as_micros().min(u64::MAX as u128) as u64
    }
}

/// Caller-driven clock for deterministic tests and for embedding.
///
/// This is an explicit time source, not a simulated success path: the queue
/// still performs all of its accounting, it just reads time from here.
pub struct ManualClock {
    now_us: AtomicU64,
}

impl ManualClock {
    pub fn new(now_us: u64) -> Self {
        Self {
            now_us: AtomicU64::new(now_us),
        }
    }

    pub fn now_us(&self) -> u64 {
        self.now_us.load(Ordering::SeqCst)
    }

    /// Advances by `delta_us` (saturating) and returns the new value.
    pub fn advance(&self, delta_us: u64) -> u64 {
        let next = self.now_us().saturating_add(delta_us);
        self.now_us.store(next, Ordering::SeqCst);
        next
    }

    /// Jumps to an absolute time. Moving backwards is allowed; it only makes
    /// pending deadlines look further away.
    pub fn set(&self, now_us: u64) {
        self.now_us.store(now_us, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_us(&self) -> u64 {
        self.now_us()
    }
}

/// Lets one clock be shared between a producer and a consumer without handing
/// either of them ownership (useful for injected time, and for an embedder that
/// wants a single source of truth across threads).
impl<C: Clock + ?Sized> Clock for std::sync::Arc<C> {
    fn now_us(&self) -> u64 {
        (**self).now_us()
    }
}

/// Retained-allocation accounting for queue payloads.
pub trait RetainedBytes: Sized {
    /// Bytes the heap blocks for this value actually occupy right now
    /// (capacity, not length).
    fn payload_bytes(&self) -> usize;

    /// Total cost of retaining this value in the queue, including the struct
    /// itself. Saturating so a hostile payload cannot wrap the figure.
    fn retained_bytes(&self) -> usize {
        size_of::<Self>().saturating_add(self.payload_bytes())
    }
}

impl RetainedBytes for Vec<u8> {
    fn payload_bytes(&self) -> usize {
        self.capacity()
    }
}

impl RetainedBytes for Vec<i16> {
    fn payload_bytes(&self) -> usize {
        self.capacity().saturating_mul(size_of::<i16>())
    }
}

impl RetainedBytes for I420Frame {
    fn payload_bytes(&self) -> usize {
        self.data.capacity()
    }
}

impl RetainedBytes for DecodedVideo {
    fn payload_bytes(&self) -> usize {
        self.rgba.capacity()
    }
}

impl RetainedBytes for AudioPcm {
    fn payload_bytes(&self) -> usize {
        self.samples.capacity().saturating_mul(size_of::<i16>())
    }
}

/// Result of one admission attempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushOutcome {
    /// True when the item is now retained by the queue.
    pub admitted: bool,
    /// How many older entries were evicted to make room (always 0 when the
    /// policy is `RejectNew`).
    pub dropped_oldest: usize,
    /// Retained bytes released by those evictions.
    pub bytes_freed: usize,
}

/// Cumulative and instantaneous queue statistics.
///
/// Counters are saturating `u64` totals: a long-lived queue must never wrap
/// into a small number and mislead a caller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub items: usize,
    pub bytes: usize,
    pub admitted: u64,
    pub popped: u64,
    /// Items refused because they did not fit and the policy is `RejectNew`,
    /// or because a single item was oversized, or because accounting overflowed.
    pub rejected: u64,
    pub dropped_oldest: u64,
    /// Entries removed because their deadline passed (counted exactly once per
    /// entry, whether noticed by `expire_at`, `pop`, `push` or `clear`).
    pub expired: u64,
    pub cleared: u64,
    pub high_water_items: usize,
    pub high_water_bytes: usize,
    pub stopped: bool,
}

struct Entry<T> {
    item: T,
    bytes: usize,
    /// `None` == never expires.
    expires_at_us: Option<u64>,
    #[allow(dead_code)]
    enqueued_us: u64,
}

impl<T> Entry<T> {
    fn is_expired(&self, now_us: u64) -> bool {
        match self.expires_at_us {
            Some(deadline) => deadline <= now_us,
            None => false,
        }
    }
}

/// Bounded FIFO queue with item and retained-byte ceilings.
///
/// Not `Sync` by itself; wrap in a `Mutex` if a producer and a consumer live on
/// different threads. Admission is single-threaded and checked; no interior
/// mutability, no `unsafe`, no lock-free tricks to get wrong.
pub struct BoundedQueue<T, C: Clock = MonotonicClock> {
    config: QueueConfig,
    clock: C,
    entries: VecDeque<Entry<T>>,
    bytes: usize,
    stats: QueueStats,
    stopped: bool,
}

impl<T: RetainedBytes> BoundedQueue<T, MonotonicClock> {
    /// Queue driven by the process monotonic clock.
    pub fn new(config: QueueConfig) -> Self {
        Self::with_clock(config, MonotonicClock::new())
    }
}

impl<T: RetainedBytes, C: Clock> BoundedQueue<T, C> {
    pub fn with_clock(config: QueueConfig, clock: C) -> Self {
        Self {
            config,
            clock,
            entries: VecDeque::new(),
            bytes: 0,
            stats: QueueStats::default(),
            stopped: false,
        }
    }

    pub fn config(&self) -> QueueConfig {
        self.config
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }

    pub fn limits(&self) -> QueueLimits {
        self.config.limits
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total retained allocation bytes currently charged to this queue.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// True once `stop` has been called. Stop is terminal.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    pub fn stats(&self) -> QueueStats {
        QueueStats {
            items: self.entries.len(),
            bytes: self.bytes,
            admitted: self.stats.admitted,
            popped: self.stats.popped,
            rejected: self.stats.rejected,
            dropped_oldest: self.stats.dropped_oldest,
            expired: self.stats.expired,
            cleared: self.stats.cleared,
            high_water_items: self.stats.high_water_items,
            high_water_bytes: self.stats.high_water_bytes,
            stopped: self.stopped,
        }
    }

    pub fn oldest(&self) -> Option<&T> {
        self.entries.front().map(|e| &e.item)
    }

    pub fn newest(&self) -> Option<&T> {
        self.entries.back().map(|e| &e.item)
    }

    /// Push using the injected clock and the configured default TTL.
    pub fn push(&mut self, item: T) -> MediaResult<PushOutcome> {
        let now_us = self.clock.now_us();
        self.push_expiring_at(now_us, self.config.ttl_us, item)
    }

    /// Push with an explicit "now" (microseconds). Expired entries are swept
    /// first, so a caller that drives time explicitly gets fully deterministic
    /// behaviour.
    pub fn push_at(&mut self, now_us: u64, item: T) -> MediaResult<PushOutcome> {
        self.push_expiring_at(now_us, self.config.ttl_us, item)
    }

    /// Push with an explicit "now" and an explicit TTL. `ttl_us == 0` means the
    /// entry never expires.
    pub fn push_expiring_at(&mut self, now_us: u64, ttl_us: u64, item: T) -> MediaResult<PushOutcome> {
        if self.stopped {
            return Err(MediaError::InvalidState);
        }

        // Lazy expiry: noticing a deadline must never be a separate obligation.
        self.expire_at(now_us);

        let bytes = item.retained_bytes();

        // Oversized single item: rejected outright, backlog untouched.
        if bytes > self.config.limits.max_bytes {
            self.bump_rejected();
            return Err(MediaError::Budget);
        }

        let mut outcome = PushOutcome {
            admitted: false,
            dropped_oldest: 0,
            bytes_freed: 0,
        };

        // Make room. Both ceilings are enforced in the same loop.
        loop {
            let over_items = self.entries.len() >= self.config.limits.max_items;
            let projected = self.bytes.saturating_add(bytes);
            let over_bytes = projected > self.config.limits.max_bytes;
            if !over_items && !over_bytes {
                break;
            }
            if self.config.policy == OverflowPolicy::RejectNew || self.entries.is_empty() {
                self.bump_rejected();
                return Err(MediaError::Budget);
            }
            match self.drop_oldest_one() {
                Some(freed) => {
                    outcome.dropped_oldest += 1;
                    outcome.bytes_freed = outcome.bytes_freed.saturating_add(freed);
                }
                // Unreachable: the queue is non-empty and the policy allows
                // eviction. Treated as a rejection rather than a silent drop.
                None => {
                    self.bump_rejected();
                    return Err(MediaError::Budget);
                }
            }
        }

        // Checked growth. Overflow must not leave a half-updated queue.
        let new_bytes = match self.bytes.checked_add(bytes) {
            Some(value) => value,
            None => {
                self.bump_rejected();
                return Err(MediaError::Budget);
            }
        };

        // Saturating deadline: a TTL that overflows u64 microseconds simply
        // means "practically never expires".
        let expires_at_us = if ttl_us == 0 {
            None
        } else {
            Some(now_us.saturating_add(ttl_us))
        };

        self.entries.push_back(Entry {
            item,
            bytes,
            expires_at_us,
            enqueued_us: now_us,
        });
        self.bytes = new_bytes;

        self.stats.admitted = self.stats.admitted.saturating_add(1);
        self.stats.high_water_items = self.stats.high_water_items.max(self.entries.len());
        self.stats.high_water_bytes = self.stats.high_water_bytes.max(self.bytes);

        outcome.admitted = true;
        Ok(outcome)
    }

    /// Pops the oldest non-expired entry, sweeping expiry first.
    ///
    /// After `stop` the queue is already drained, so this returns `Ok(None)`.
    pub fn pop(&mut self) -> MediaResult<Option<T>> {
        let now_us = self.clock.now_us();
        self.pop_at(now_us)
    }

    /// Pop with an explicit "now".
    pub fn pop_at(&mut self, now_us: u64) -> MediaResult<Option<T>> {
        if self.entries.is_empty() {
            return Ok(None);
        }
        self.expire_at(now_us);
        match self.entries.pop_front() {
            Some(entry) => {
                self.bytes = self.bytes.saturating_sub(entry.bytes);
                self.stats.popped = self.stats.popped.saturating_add(1);
                Ok(Some(entry.item))
            }
            None => Ok(None),
        }
    }

    /// Removes every entry whose deadline has passed, returning how many were
    /// removed. Each removed entry increments the `expired` counter exactly
    /// once. `O(n)` scan, allocation-free unless something actually expired.
    pub fn expire_at(&mut self, now_us: u64) -> usize {
        if self.entries.is_empty() {
            return 0;
        }
        // Cheap pre-check: with per-item TTLs the deadlines are not guaranteed
        // to be sorted, so a front-only test would be wrong.
        if !self.entries.iter().any(|entry| entry.is_expired(now_us)) {
            return 0;
        }
        let before = self.entries.len();
        let mut kept: VecDeque<Entry<T>> = VecDeque::with_capacity(before);
        let mut removed = 0usize;
        let mut freed = 0usize;
        while let Some(entry) = self.entries.pop_front() {
            if entry.is_expired(now_us) {
                removed += 1;
                freed = freed.saturating_add(entry.bytes);
            } else {
                kept.push_back(entry);
            }
        }
        self.entries = kept;
        self.bytes = self.bytes.saturating_sub(freed);
        self.stats.expired = self.stats.expired.saturating_add(removed as u64);
        removed
    }

    /// Drops the whole backlog, returning how many entries were dropped.
    /// Rejected after `stop` (terminal).
    pub fn clear(&mut self) -> MediaResult<usize> {
        if self.stopped {
            return Err(MediaError::InvalidState);
        }
        let dropped = self.entries.len();
        self.entries.clear();
        self.bytes = 0;
        self.stats.cleared = self.stats.cleared.saturating_add(dropped as u64);
        Ok(dropped)
    }

    /// Terminal stop: drains the backlog, refuses further mutations.
    ///
    /// Idempotent — calling it again returns `Ok(0)` rather than an error, so
    /// teardown paths can call it unconditionally.
    pub fn stop(&mut self) -> MediaResult<usize> {
        if self.stopped {
            return Ok(0);
        }
        let dropped = self.entries.len();
        self.entries.clear();
        self.bytes = 0;
        self.stopped = true;
        self.stats.cleared = self.stats.cleared.saturating_add(dropped as u64);
        Ok(dropped)
    }

    /// Applies new ceilings to an existing backlog.
    ///
    /// Under `DropOldest` the backlog is trimmed from the oldest end and the
    /// number trimmed is returned. Under `RejectNew` a backlog that cannot fit
    /// is refused with `MediaError::InvalidState` and the old limits stay in
    /// force (no partial application).
    pub fn set_limits(&mut self, limits: QueueLimits) -> MediaResult<usize> {
        if self.stopped {
            return Err(MediaError::InvalidState);
        }
        let fits = self.entries.len() <= limits.max_items && self.bytes <= limits.max_bytes;
        if !fits && self.config.policy == OverflowPolicy::RejectNew {
            return Err(MediaError::InvalidState);
        }
        self.config.limits = limits;
        let mut trimmed = 0usize;
        while self.entries.len() > limits.max_items || self.bytes > limits.max_bytes {
            if self.drop_oldest_one().is_none() {
                break;
            }
            trimmed += 1;
        }
        Ok(trimmed)
    }

    /// Evicts the oldest entry; returns the retained bytes released.
    fn drop_oldest_one(&mut self) -> Option<usize> {
        match self.entries.pop_front() {
            Some(entry) => {
                let freed = entry.bytes;
                self.bytes = self.bytes.saturating_sub(freed);
                self.stats.dropped_oldest = self.stats.dropped_oldest.saturating_add(1);
                Some(freed)
            }
            None => None,
        }
    }

    fn bump_rejected(&mut self) {
        self.stats.rejected = self.stats.rejected.saturating_add(1);
    }
}

/// Convenience alias for a queue of raw I420 frames.
pub type FrameQueue<C = MonotonicClock> = BoundedQueue<I420Frame, C>;
/// Convenience alias for a queue of decoded RGBA frames.
pub type DecodedQueue<C = MonotonicClock> = BoundedQueue<DecodedVideo, C>;
/// Convenience alias for a queue of PCM chunks.
pub type AudioQueue<C = MonotonicClock> = BoundedQueue<AudioPcm, C>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::contract::{MediaKey, Stamp, TrackKind, VideoFormat};

    // Structural fixtures only. These are NOT keys, NOT credentials and NOT
    // authorization; `MediaKey::valid()` is a structural predicate. Nothing in
    // this file constructs `AuthenticatedVideo`.
    fn fixture_key(track: TrackKind) -> MediaKey {
        MediaKey {
            room: [1u8; 16],
            call: [2u8; 16],
            generation: 1,
            sender: [3u8; 32],
            epoch: 7,
            track,
        }
    }

    fn config(max_items: usize, max_bytes: usize, ttl_us: u64, policy: OverflowPolicy) -> QueueConfig {
        QueueConfig::checked(max_items, max_bytes, ttl_us, policy).expect("config")
    }

    /// Hostile payload: reports an arbitrary retained size, including sizes no
    /// real allocation could reach. Used to exercise accounting overflow.
    #[derive(Debug, PartialEq, Eq)]
    struct HostilePayload(usize);

    impl RetainedBytes for HostilePayload {
        fn payload_bytes(&self) -> usize {
            self.0
        }
    }

    #[test]
    fn limits_reject_zero_and_over_ceiling() {
        assert_eq!(QueueLimits::new(0, 1024).err(), Some(MediaError::Budget));
        assert_eq!(QueueLimits::new(1024, 0).err(), Some(MediaError::Budget));
        assert_eq!(
            QueueLimits::new(MAX_QUEUE_ITEMS_CEILING + 1, 1024).err(),
            Some(MediaError::Budget)
        );
        let ok = QueueLimits::new(1, 1).expect("minimal limits must be legal");
        assert_eq!(ok.items(), 1);
        assert_eq!(ok.bytes(), 1);
        assert_eq!(ok, QueueLimits::new(1, 1).expect("deterministic"));
    }

    #[test]
    fn retained_bytes_uses_capacity_not_length() {
        let mut small_len_big_cap = Vec::<u8>::with_capacity(4096);
        small_len_big_cap.extend_from_slice(&[1, 2, 3]);
        assert_eq!(small_len_big_cap.len(), 3);
        assert_eq!(small_len_big_cap.capacity(), 4096);
        assert_eq!(
            small_len_big_cap.retained_bytes(),
            size_of::<Vec<u8>>() + 4096,
            "capacity, not length, must be charged"
        );

        let pcm_samples = vec![0i16; 2];
        assert_eq!(
            pcm_samples.retained_bytes(),
            size_of::<Vec<i16>>() + 2 * size_of::<i16>()
        );
        // A Vec<u8> is charged for its own header, not for a media struct.
        assert!(pcm_samples.retained_bytes() < size_of::<AudioPcm>());
    }

    #[test]
    fn frame_byte_accounting_counts_capacity() {
        let mut frame = I420Frame {
            key: fixture_key(TrackKind::CameraVideo),
            stamp: Stamp {
                sequence: 1,
                pts_us: 0,
                duration_us: 33_333,
            },
            format: VideoFormat {
                width: 16,
                height: 16,
            },
            data: Vec::with_capacity(8192),
        };
        frame.data.resize(384, 0u8); // valid i420 length for 16x16, tiny capacity
        assert_eq!(frame.data.len(), 384);
        assert_eq!(
            frame.retained_bytes(),
            size_of::<I420Frame>() + 8192,
            "an oversized-capacity frame must be charged for the capacity"
        );
    }

    #[test]
    fn push_respects_item_ceiling() {
        let cfg = config(2, 1 << 20, 0, OverflowPolicy::RejectNew);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        assert!(q.push(vec![1u8, 1, 1]).expect("first").admitted);
        assert!(q.push(vec![2u8, 2, 2]).expect("second").admitted);
        assert_eq!(q.len(), 2);
        let rejected = q.push(vec![3u8, 3, 3]).err();
        assert_eq!(rejected, Some(MediaError::Budget));
        let stats = q.stats();
        assert_eq!(stats.admitted, 2);
        assert_eq!(stats.rejected, 1);
        assert_eq!(stats.dropped_oldest, 0);
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn push_respects_byte_ceiling() {
        // Each Vec<u8> with capacity 8 costs size_of::<Vec<u8>>() + 8 bytes.
        let per_item = size_of::<Vec<u8>>() + 8;
        let cfg = config(16, per_item * 2, 0, OverflowPolicy::RejectNew);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        q.push(Vec::with_capacity(8)).expect("first");
        assert_eq!(q.bytes(), per_item);
        q.push(Vec::with_capacity(8)).expect("second");
        assert_eq!(q.bytes(), per_item * 2);
        assert!(q.bytes() <= cfg.limits.max_bytes);
        assert_eq!(q.push(Vec::with_capacity(8)).err(), Some(MediaError::Budget));
        assert_eq!(q.len(), 2, "backlog must survive a rejected push");
    }

    #[test]
    fn oversized_item_is_rejected_without_eviction() {
        let cfg = config(8, 4096, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        q.push(vec![7u8; 64]).expect("backlog item");
        q.push(vec![9u8; 64]).expect("backlog item");

        let hostile = Vec::with_capacity(1 << 20); // 1 MiB capacity, len 0
        assert_eq!(q.push(hostile).err(), Some(MediaError::Budget));
        assert_eq!(q.len(), 2, "oversized item must not flush the backlog");
        assert_eq!(q.oldest().map(|v| v[0]), Some(7));
        let stats = q.stats();
        assert_eq!(stats.rejected, 1);
        assert_eq!(stats.dropped_oldest, 0);
    }

    #[test]
    fn drop_oldest_policy_evicts_and_counts() {
        let cfg = config(3, 1 << 20, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        for value in 0u8..6 {
            let outcome = q.push(vec![value]).expect("admitted");
            assert!(outcome.admitted);
        }
        assert_eq!(q.len(), 3);
        assert_eq!(q.oldest().map(|v| v[0]), Some(3));
        assert_eq!(q.newest().map(|v| v[0]), Some(5));
        let stats = q.stats();
        assert_eq!(stats.admitted, 6);
        assert_eq!(stats.dropped_oldest, 3);
        assert_eq!(stats.rejected, 0);
        assert_eq!(stats.high_water_items, 3);
    }

    #[test]
    fn byte_pressure_evicts_oldest_even_below_item_ceiling() {
        let per_item = size_of::<Vec<u8>>() + 64;
        // Room for 3 items but only 2 x per_item bytes.
        let cfg = config(16, per_item * 2, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        for value in 0u8..5 {
            q.push(vec![value; 64]).expect("admitted");
        }
        assert!(q.bytes() <= per_item * 2);
        assert!(q.len() <= 2);
        assert_eq!(q.stats().dropped_oldest, 3);
        assert_eq!(q.oldest().map(|v| v[0]), Some(3));
        assert_eq!(q.newest().map(|v| v[0]), Some(4));
    }

    #[test]
    fn reject_new_policy_keeps_backlog() {
        let cfg = config(2, 1 << 20, 0, OverflowPolicy::RejectNew);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        q.push(vec![1u8]).expect("first");
        q.push(vec![2u8]).expect("second");
        assert_eq!(q.push(vec![3u8]).err(), Some(MediaError::Budget));
        assert_eq!(q.oldest().map(|v| v[0]), Some(1));
        assert_eq!(q.newest().map(|v| v[0]), Some(2));
        assert_eq!(q.stats().dropped_oldest, 0);
        assert_eq!(q.stats().rejected, 1);
    }

    #[test]
    fn checked_arithmetic_refuses_accounting_overflow() {
        // max_bytes == usize::MAX so the single-item size check cannot fire;
        // only the checked_add path can reject the second item.
        let cfg = config(4, usize::MAX, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<HostilePayload> = BoundedQueue::new(cfg);
        assert!(q.push(HostilePayload(usize::MAX)).expect("first fits").admitted);
        assert_eq!(q.bytes(), usize::MAX, "retained_bytes saturates, not wraps");
        assert_eq!(q.push(HostilePayload(0)).err(), Some(MediaError::Budget));
        assert_eq!(q.len(), 1, "a rejected push must not mutate the queue");
        assert_eq!(q.bytes(), usize::MAX);
        assert_eq!(q.stats().rejected, 1);
    }

    #[test]
    fn burst_of_1000_frames_is_bounded_and_counted() {
        let per_item = size_of::<Vec<u8>>() + 64;
        let cfg = config(32, per_item * 32, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        for index in 0u32..1000 {
            let outcome = q.push(vec![(index & 0xff) as u8; 64]).expect("admitted");
            assert!(outcome.admitted);
            assert!(q.len() <= 32);
            assert!(q.bytes() <= per_item * 32);
        }
        let stats = q.stats();
        assert_eq!(stats.admitted, 1000);
        assert_eq!(stats.dropped_oldest, 968);
        assert_eq!(q.len(), 32);
        assert_eq!(stats.high_water_items, 32);
        assert_eq!(stats.high_water_bytes, per_item * 32);
        // Survivors are the newest 32, in order.
        assert_eq!(q.oldest().map(|v| v[0]), Some((968u32 & 0xff) as u8));
        assert_eq!(q.newest().map(|v| v[0]), Some(999u32 as u8));
    }

    #[test]
    fn burst_with_tiny_payloads_is_still_item_bounded() {
        let cfg = config(64, usize::MAX, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        for index in 0u32..5000 {
            q.push(Vec::<u8>::with_capacity(0)).expect("admitted");
            assert!(q.len() <= 64);
        }
        assert_eq!(q.len(), 64);
        assert_eq!(q.stats().admitted, 5000);
        assert_eq!(q.stats().dropped_oldest, 4936);
        // Zero-capacity payloads still carry the struct header cost.
        assert_eq!(q.bytes(), 64 * size_of::<Vec<u8>>());
    }

    #[test]
    fn expiry_is_counted_once_and_deadline_is_inclusive() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = config(8, 1 << 20, 1000, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>, Arc<ManualClock>> =
            BoundedQueue::with_clock(cfg, Arc::clone(&clock));
        q.push(vec![1u8]).expect("admitted");
        clock.advance(999);
        assert_eq!(q.expire_at(clock.now_us()), 0);
        assert_eq!(q.len(), 1);
        clock.advance(1); // now == deadline
        assert_eq!(q.expire_at(clock.now_us()), 1);
        assert_eq!(q.len(), 0);
        assert_eq!(q.bytes(), 0);
        assert_eq!(q.stats().expired, 1);
        assert_eq!(q.expire_at(clock.now_us()), 0, "already-swept entries must not recount");
        assert_eq!(q.stats().expired, 1);
    }

    #[test]
    fn zero_ttl_means_never_expires() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = config(8, 1 << 20, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>, Arc<ManualClock>> =
            BoundedQueue::with_clock(cfg, Arc::clone(&clock));
        q.push(vec![1u8]).expect("admitted");
        clock.set(u64::MAX / 2);
        assert_eq!(q.expire_at(clock.now_us()), 0);
        assert_eq!(q.len(), 1);
        assert_eq!(q.stats().expired, 0);
    }

    #[test]
    fn ttl_overflow_saturates_instead_of_wrapping() {
        let cfg = config(2, 1 << 20, u64::MAX, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>, ManualClock> = BoundedQueue::with_clock(cfg, ManualClock::new(u64::MAX - 10));
        q.push(vec![1u8]).expect("admitted");
        assert_eq!(q.len(), 1);
        assert_eq!(
            q.expire_at(u64::MAX - 1),
            0,
            "saturated deadline is one microsecond away, not reached"
        );
        assert_eq!(q.expire_at(u64::MAX), 1, "the saturated deadline itself expires");
    }

    #[test]
    fn push_and_pop_sweep_expiry() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = config(8, 1 << 20, 500, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>, Arc<ManualClock>> =
            BoundedQueue::with_clock(cfg, Arc::clone(&clock));
        q.push(vec![1u8]).expect("admitted");
        clock.advance(500);
        // Push sweeps lazily: the dead entry is dropped before the new one fits.
        q.push(vec![2u8]).expect("admitted");
        assert_eq!(q.stats().expired, 1);
        assert_eq!(q.len(), 1);
        assert_eq!(q.oldest().map(|v| v[0]), Some(2));

        clock.advance(500);
        assert!(q.pop().expect("pop").is_none(), "expired front must not be returned");
        assert_eq!(q.stats().expired, 2);
        assert_eq!(q.bytes(), 0);
    }

    #[test]
    fn pop_returns_oldest_first_and_accounts() {
        let cfg = config(4, 1 << 20, 0, OverflowPolicy::RejectNew);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        q.push(vec![1u8, 1]).expect("first");
        q.push(vec![2u8, 2]).expect("second");
        let per_item = size_of::<Vec<u8>>() + 2;
        assert_eq!(q.bytes(), per_item * 2);
        assert_eq!(q.pop().expect("pop").map(|v| v[0]), Some(1));
        assert_eq!(q.bytes(), per_item);
        assert_eq!(q.pop().expect("pop").map(|v| v[0]), Some(2));
        assert_eq!(q.bytes(), 0);
        assert!(q.pop().expect("pop").is_none());
        assert_eq!(q.stats().popped, 2);
    }

    #[test]
    fn clear_drains_and_counts() {
        let cfg = config(8, 1 << 20, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        for value in 0u8..5 {
            q.push(vec![value]).expect("admitted");
        }
        assert_eq!(q.clear().expect("clear"), 5);
        assert_eq!(q.len(), 0);
        assert_eq!(q.bytes(), 0);
        assert_eq!(q.stats().cleared, 5);
        assert_eq!(q.clear().expect("clear"), 0);
        assert_eq!(q.stats().cleared, 5, "clearing an empty queue adds nothing");
        // Usable again after a clear.
        assert!(q.push(vec![42u8]).expect("admitted").admitted);
    }

    #[test]
    fn stop_is_terminal_and_idempotent() {
        let cfg = config(8, 1 << 20, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        q.push(vec![1u8]).expect("admitted");
        q.push(vec![2u8]).expect("admitted");
        assert_eq!(q.stop().expect("stop"), 2);
        assert!(q.is_stopped());
        assert_eq!(q.len(), 0);
        assert_eq!(q.bytes(), 0);
        assert_eq!(q.stop().expect("stop again"), 0, "stop is idempotent");
        assert_eq!(q.push(vec![3u8]).err(), Some(MediaError::InvalidState));
        assert_eq!(q.clear().err(), Some(MediaError::InvalidState));
        assert_eq!(
            q.set_limits(QueueLimits::new(1, 1).expect("limits")).err(),
            Some(MediaError::InvalidState)
        );
        assert!(q.pop().expect("pop after stop").is_none());
        assert!(q.stats().stopped);
    }

    #[test]
    fn set_limits_trims_or_refuses_without_partial_application() {
        let cfg = config(8, 1 << 20, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        for value in 0u8..6 {
            q.push(vec![value]).expect("admitted");
        }
        assert_eq!(q.set_limits(QueueLimits::new(2, 1 << 20).expect("limits")).expect("trim"), 4);
        assert_eq!(q.len(), 2);
        assert_eq!(q.oldest().map(|v| v[0]), Some(4));
        assert_eq!(q.stats().dropped_oldest, 4);

        let mut reject_q: BoundedQueue<Vec<u8>> = BoundedQueue::new(config(8, 1 << 20, 0, OverflowPolicy::RejectNew));
        for value in 0u8..4 {
            reject_q.push(vec![value]).expect("admitted");
        }
        assert_eq!(
            reject_q
                .set_limits(QueueLimits::new(1, 1 << 20).expect("limits"))
                .err(),
            Some(MediaError::InvalidState)
        );
        assert_eq!(reject_q.len(), 4, "refused set_limits must not trim");
        assert_eq!(reject_q.limits().max_items, 8);
    }

    #[test]
    fn explicit_time_entry_points_are_deterministic() {
        let cfg = config(4, 1 << 20, 100, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::with_clock(cfg, MonotonicClock::new());
        q.push_expiring_at(1_000, 50, vec![1u8]).expect("admitted");
        assert_eq!(q.len(), 1);
        assert_eq!(q.expire_at(1_049), 0);
        assert_eq!(q.expire_at(1_050), 1);
        // The injected clock is not consulted by the `_at` variants.
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn clocks_behave_as_documented() {
        let mono = MonotonicClock::new();
        let first = mono.now_us();
        let second = mono.now_us();
        assert!(second >= first, "monotonic clock must not go backwards");

        let manual = ManualClock::new(10);
        assert_eq!(manual.now_us(), 10);
        assert_eq!(manual.advance(5), 15);
        manual.set(3);
        assert_eq!(manual.now_us(), 3);
        manual.set(u64::MAX);
        assert_eq!(manual.advance(10), u64::MAX, "advance must saturate");
    }

    #[test]
    fn high_water_bytes_tracks_peak_not_current() {
        let per_item = size_of::<Vec<u8>>() + 32;
        let cfg = config(8, per_item * 8, 0, OverflowPolicy::DropOldest);
        let mut q: BoundedQueue<Vec<u8>> = BoundedQueue::new(cfg);
        q.push(vec![1u8; 32]).expect("admitted");
        q.push(vec![2u8; 32]).expect("admitted");
        assert_eq!(q.stats().high_water_bytes, per_item * 2);
        q.pop().expect("pop");
        assert_eq!(q.bytes(), per_item);
        assert_eq!(q.stats().high_water_bytes, per_item * 2, "peak must not decay");
    }

    #[test]
    fn mixed_media_types_are_accounted_by_capacity() {
        let cfg = config(8, 1 << 20, 0, OverflowPolicy::DropOldest);
        let mut q: AudioQueue = BoundedQueue::new(cfg);
        let mut pcm = AudioPcm {
            key: fixture_key(TrackKind::Microphone),
            stamp: Stamp {
                sequence: 0,
                pts_us: 0,
                duration_us: 20_000,
            },
            channels: 1,
            samples: Vec::with_capacity(960),
        };
        pcm.samples.resize(960, 0);
        let expected = size_of::<AudioPcm>() + 960 * size_of::<i16>();
        q.push(pcm).expect("admitted");
        assert_eq!(q.bytes(), expected);
        assert_eq!(q.len(), 1);
    }
}