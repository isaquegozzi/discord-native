//! Bounded, client-local REST rate-limit policy.
//!
//! Contract (see `contracts/deepseek.md` in the shared folder):
//! - **No automatic retries.** A request is only ever delayed *before* it is
//!   sent; a 429/timeout/transport failure is surfaced unchanged.
//! - Monotonic clock ([`Instant`]) and relative seconds only
//!   (`Retry-After`, `retry_after`, `X-RateLimit-Reset-After`).
//!   `X-RateLimit-Reset` (epoch) is deliberately ignored.
//! - **Bounded memory**: at most [`MAX_BUCKET_ENTRIES`] active bucket slots and
//!   [`MAX_ROUTE_HASH_ENTRIES`] learned route hashes. When the bucket map is
//!   full, a new cooldown is raised to the conservative global fallback
//!   instead of being silently forgotten.
//! - Hostile input (NaN, ±inf, negative, overflow, gigantic strings, missing or
//!   contradictory fields) is discarded; if no valid wait remains, a
//!   conservative [`FALLBACK_WAIT`] is used instead of retrying early.
//! - No hardcoded request quotas: `X-RateLimit-Limit` never decides anything.
//! - Scope is per `RestClient` instance (account/session); clones share it.

use std::time::{Duration, Instant};

/// Maximum number of active bucket cooldowns kept in memory.
pub(crate) const MAX_BUCKET_ENTRIES: usize = 32;
/// Maximum number of learned `route -> bucket hash` associations.
pub(crate) const MAX_ROUTE_HASH_ENTRIES: usize = 64;
/// Conservative wait used when a 429 carries no usable retry information.
pub(crate) const FALLBACK_WAIT: Duration = Duration::from_secs(1);
/// Upper bound for a single stored wait; absurd values saturate here rather
/// than being shortened.
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);
/// A stored wait only starts if this much room is left for the request itself.
pub(crate) const WAIT_MARGIN: Duration = Duration::from_millis(100);
/// Numeric header fields longer than this are treated as hostile.
const MAX_NUMBER_FIELD_LEN: usize = 64;
/// Maximum stored bucket hash length.
const MAX_BUCKET_HASH_LEN: usize = 128;
/// A 429 body larger than this is not inspected for `retry_after`/`global`.
const MAX_BODY_INSPECTION: usize = 64 * 1024;

/// Normalized route identity used for bucket keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RouteKey {
    template: String,
    major: Option<String>,
}

impl RouteKey {
    /// Derive the route template (method + path with numeric IDs replaced by
    /// `#`) and the top-level resource (channels/guilds/webhooks) used as the
    /// major parameter. The base may carry a prefix (`/api/v10/...`).
    pub(crate) fn from_request(method: &str, path: &str) -> Self {
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let anchor = segments
            .iter()
            .position(|s| matches!(*s, "channels" | "guilds" | "webhooks"));
        let major = anchor
            .and_then(|index| segments.get(index + 1).copied())
            .filter(|s| is_snowflake(s))
            .map(str::to_owned);
        let template = segments
            .iter()
            .map(|s| if is_snowflake(s) { "#" } else { *s })
            .collect::<Vec<_>>()
            .join("/");
        Self {
            template: format!("{method} /{template}"),
            major,
        }
    }

    fn route_slot(&self) -> String {
        format!("r\u{1}{}|{}", self.template, self.major.as_deref().unwrap_or(""))
    }

    fn bucket_slot(&self, hash: &str) -> String {
        format!("h\u{1}{hash}|{}", self.major.as_deref().unwrap_or(""))
    }
}

fn is_snowflake(value: &str) -> bool {
    !value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit())
}

/// Header slice extracted from one response before its body is consumed.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RawHeaders<'a> {
    pub retry_after: Option<&'a str>,
    pub bucket: Option<&'a str>,
    pub global: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub remaining: Option<&'a str>,
    pub reset_after: Option<&'a str>,
}

/// What one response tells us about future requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservedLimit {
    /// `None` when this response implies no cooldown.
    pub wait: Option<Duration>,
    pub global: bool,
    /// Sanitized `X-RateLimit-Bucket` value, when present and plausible.
    pub hash: Option<String>,
}

#[derive(Default)]
struct BodySignals {
    retry_after: Option<Duration>,
    global: Option<bool>,
}

/// Interpret rate-limit headers (and a bounded 429 body) into an
/// [`ObservedLimit`]. Never panics on hostile input.
pub(crate) fn interpret(headers: &RawHeaders<'_>, body: &[u8], is_429: bool) -> ObservedLimit {
    let body_signals = if is_429 && body.len() <= MAX_BODY_INSPECTION {
        parse_body_signals(body)
    } else {
        BodySignals::default()
    };
    let global = header_is_true(headers.global)
        || headers
            .scope
            .is_some_and(|scope| scope.trim().eq_ignore_ascii_case("global"))
        || body_signals.global == Some(true);
    let hash = sanitize_hash(headers.bucket);
    let wait = if is_429 {
        let mut best: Option<Duration> = None;
        for candidate in [
            headers.retry_after.and_then(parse_seconds_field),
            body_signals.retry_after,
            headers.reset_after.and_then(parse_seconds_field),
        ]
        .into_iter()
        .flatten()
        {
            best = Some(best.map_or(candidate, |previous| previous.max(candidate)));
        }
        // Contradictory/absent/hostile waits: conservative bounded fallback.
        Some(best.unwrap_or(FALLBACK_WAIT))
    } else if headers.remaining.is_some_and(remaining_is_zero) {
        Some(
            headers
                .reset_after
                .and_then(parse_seconds_field)
                .unwrap_or(FALLBACK_WAIT),
        )
    } else {
        None
    };
    ObservedLimit { wait, global, hash }
}

fn header_is_true(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

fn remaining_is_zero(value: &str) -> bool {
    value.trim().parse::<u64>().is_ok_and(|n| n == 0)
}

fn sanitize_hash(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    if value.is_empty() || value.len() > MAX_BUCKET_HASH_LEN {
        return None;
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(value.to_owned())
}

fn parse_body_signals(body: &[u8]) -> BodySignals {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return BodySignals::default();
    };
    BodySignals {
        retry_after: value
            .get("retry_after")
            .and_then(serde_json::Value::as_f64)
            .and_then(wait_from_seconds),
        global: value.get("global").and_then(serde_json::Value::as_bool),
    }
}

/// Strict decimal seconds: digits, one optional `.`, no sign/exponent/space.
/// Values beyond [`MAX_WAIT`] saturate conservatively; overflow of the integer
/// part also saturates. Non-decimal or oversized strings are rejected.
pub(crate) fn parse_seconds_field(raw: &str) -> Option<Duration> {
    let text = raw.trim();
    if text.is_empty() || text.len() > MAX_NUMBER_FIELD_LEN {
        return None;
    }
    let (int_part, frac_part) = match text.split_once('.') {
        Some((int, frac)) => (int, frac),
        None => (text, ""),
    };
    if frac_part.contains('.') {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    let max_ms = MAX_WAIT.as_millis();
    let mut int_ms: u128 = 0;
    for digit in int_part.bytes() {
        int_ms = match int_ms
            .checked_mul(10)
            .and_then(|value| value.checked_add(u128::from(digit - b'0')))
        {
            Some(value) => value,
            None => return Some(MAX_WAIT),
        };
        if int_ms > max_ms {
            return Some(MAX_WAIT);
        }
    }
    int_ms = match int_ms.checked_mul(1000) {
        Some(value) if value <= max_ms => value,
        _ => return Some(MAX_WAIT),
    };
    let mut nanos: u64 = 0;
    let mut overflow_digit = false;
    for (index, digit) in frac_part.bytes().enumerate() {
        if index < 9 {
            nanos = nanos * 10 + u64::from(digit - b'0');
        } else if digit != b'0' {
            overflow_digit = true;
        }
    }
    let used = frac_part.len().min(9) as u32;
    nanos *= 10u64.pow(9 - used);
    if overflow_digit {
        // Keep sub-millisecond precision conservative (round up).
        nanos = nanos.saturating_add(1);
    }
    let frac_ms = nanos.div_ceil(1_000_000);
    let total = int_ms + u128::from(frac_ms);
    if total > max_ms {
        return Some(MAX_WAIT);
    }
    Some(Duration::from_millis(u64::try_from(total).ok()?))
}

fn wait_from_seconds(seconds: f64) -> Option<Duration> {
    if !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    let ms = seconds * 1000.0;
    if !ms.is_finite() {
        // Finite seconds whose millisecond conversion overflowed: saturate
        // conservatively instead of falling back to a shorter wait.
        return Some(MAX_WAIT);
    }
    wait_from_millis(ms.ceil())
}

fn wait_from_millis(ms: f64) -> Option<Duration> {
    if !ms.is_finite() || ms < 0.0 {
        return None;
    }
    if ms >= MAX_WAIT.as_millis() as f64 {
        return Some(MAX_WAIT);
    }
    Some(Duration::from_millis(ms as u64))
}

#[derive(Default)]
struct RateLimitState {
    global_until: Option<Instant>,
    buckets: Vec<(String, Instant)>,
    route_hashes: Vec<(String, String)>,
}

impl RateLimitState {
    fn purge(&mut self, now: Instant) {
        self.buckets.retain(|(_, deadline)| *deadline > now);
        if self.global_until.is_some_and(|deadline| deadline <= now) {
            self.global_until = None;
        }
    }

    fn deadline_for(&self, slot: &str) -> Option<Instant> {
        self.buckets
            .iter()
            .find(|(key, _)| key == slot)
            .map(|(_, deadline)| *deadline)
    }

    fn raise_global(&mut self, deadline: Instant) {
        self.global_until = Some(self.global_until.map_or(deadline, |d| d.max(deadline)));
    }

    fn insert_bucket(&mut self, slot: String, deadline: Instant, now: Instant) {
        self.purge(now);
        if let Some((_, existing)) = self.buckets.iter_mut().find(|(key, _)| *key == slot) {
            *existing = (*existing).max(deadline);
            return;
        }
        if self.buckets.len() >= MAX_BUCKET_ENTRIES {
            // Conservative fallback: never forget an active cooldown. Blocking
            // every route until this deadline is bounded by MAX_WAIT.
            self.raise_global(deadline);
            return;
        }
        self.buckets.push((slot, deadline));
    }

    fn note_hash(&mut self, template: &str, hash: &str) {
        if let Some((_, existing)) = self
            .route_hashes
            .iter_mut()
            .find(|(key, _)| key == template)
        {
            *existing = hash.to_owned();
            return;
        }
        if self.route_hashes.len() >= MAX_ROUTE_HASH_ENTRIES {
            self.route_hashes.remove(0);
        }
        self.route_hashes
            .push((template.to_owned(), hash.to_owned()));
    }

    fn hash_for(&self, template: &str) -> Option<&str> {
        self.route_hashes
            .iter()
            .find(|(key, _)| key == template)
            .map(|(_, hash)| hash.as_str())
    }
}

/// Per-client bounded cooldown state. All methods are synchronous and never
/// await; callers hold their serialization guard while deciding.
pub(crate) struct RateLimitPolicy {
    state: std::sync::Mutex<RateLimitState>,
}

impl RateLimitPolicy {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(RateLimitState::default()),
        }
    }

    /// Remaining wait a request to `route` must observe, if any. Expired
    /// entries are purged; never waits for a past deadline.
    pub(crate) fn cooldown(&self, route: &RouteKey, now: Instant) -> Option<Duration> {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        state.purge(now);
        let mut wait: Option<Duration> = None;
        let mut consider = |deadline: Option<Instant>| {
            if let Some(deadline) = deadline {
                if deadline > now {
                    let remaining = deadline - now;
                    wait = Some(wait.map_or(remaining, |current| current.max(remaining)));
                }
            }
        };
        consider(state.global_until);
        consider(state.deadline_for(&route.route_slot()));
        if let Some(hash) = state.hash_for(&route.template) {
            consider(state.deadline_for(&route.bucket_slot(hash)));
        }
        wait
    }

    /// Record what a response implied for future requests.
    pub(crate) fn observe(&self, route: &RouteKey, observed: &ObservedLimit, now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(hash) = &observed.hash {
            state.note_hash(&route.template, hash);
        }
        let Some(wait) = observed.wait else {
            return;
        };
        if wait.is_zero() {
            return;
        }
        // Saturate: the parser already caps waits at MAX_WAIT, but the policy
        // must stay conservative for any caller.
        let wait = wait.min(MAX_WAIT);
        // The last fallback is unreachable with a monotonic clock and a capped
        // wait; it can never silently drop a cooldown for a representable time.
        let deadline = now
            .checked_add(wait)
            .or_else(|| now.checked_add(MAX_WAIT))
            .unwrap_or(now);
        if observed.global {
            state.raise_global(deadline);
            return;
        }
        state.insert_bucket(route.route_slot(), deadline, now);
        if let Some(hash) = &observed.hash {
            state.insert_bucket(route.bucket_slot(hash), deadline, now);
        }
    }
}

/// Whether a stored wait fits in the remaining operation budget with room to
/// complete the request itself. A wait that does not fit must fail locally
/// instead of being shortened.
pub(crate) fn fits_budget(wait: Duration, budget: Duration) -> bool {
    wait.saturating_add(WAIT_MARGIN) <= budget
}

/// Convert a wait to whole milliseconds, rounding up (never down) and never
/// returning zero for a positive wait.
pub(crate) fn millis_ceil(wait: Duration) -> u64 {
    u64::try_from(wait.as_nanos().div_ceil(1_000_000))
        .unwrap_or(u64::MAX)
        .max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers<'a>(
        retry_after: Option<&'a str>,
        bucket: Option<&'a str>,
        global: Option<&'a str>,
        scope: Option<&'a str>,
        remaining: Option<&'a str>,
        reset_after: Option<&'a str>,
    ) -> RawHeaders<'a> {
        RawHeaders {
            retry_after,
            bucket,
            global,
            scope,
            remaining,
            reset_after,
        }
    }

    #[test]
    fn seconds_fields_are_strict_and_fractional() {
        assert_eq!(parse_seconds_field("1"), Some(Duration::from_secs(1)));
        assert_eq!(parse_seconds_field("0.529"), Some(Duration::from_millis(529)));
        assert_eq!(parse_seconds_field("1.5"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_seconds_field(" 2.000001 "), Some(Duration::from_millis(2001)));
        assert_eq!(parse_seconds_field(".5"), Some(Duration::from_millis(500)));
        assert_eq!(parse_seconds_field("5."), Some(Duration::from_secs(5)));
        assert_eq!(parse_seconds_field("0.0000000001"), Some(Duration::from_millis(1)));
        assert_eq!(parse_seconds_field("0"), Some(Duration::ZERO));
    }

    #[test]
    fn hostile_seconds_fields_are_rejected_or_saturated() {
        for hostile in ["", " ", "NaN", "nan", "inf", "-inf", "-1", "+1", "1e3", "0x10", "1,5", "1.2.3", "١", "9 9"] {
            assert_eq!(parse_seconds_field(hostile), None, "{hostile}");
        }
        let huge = "9".repeat(MAX_NUMBER_FIELD_LEN);
        assert_eq!(parse_seconds_field(&huge), Some(MAX_WAIT));
        assert_eq!(parse_seconds_field("99999999999999999999"), Some(MAX_WAIT));
        assert_eq!(parse_seconds_field("86399.999"), Some(Duration::from_millis(86_399_999)));
        // A single gigantic token is not a number at all.
        assert_eq!(parse_seconds_field(&"9".repeat(MAX_NUMBER_FIELD_LEN + 1)), None);
    }

    #[test]
    fn a_429_uses_the_valid_maximum_and_falls_back_conservatively() {
        let observed = interpret(
            &headers(Some("1"), Some("abcd1234"), None, None, None, None),
            br#"{"message":"limited","retry_after":5.5,"global":false}"#,
            true,
        );
        assert_eq!(observed.wait, Some(Duration::from_millis(5500)));
        assert!(!observed.global);
        assert_eq!(observed.hash.as_deref(), Some("abcd1234"));

        let contradicting = interpret(
            &headers(Some("2"), None, None, None, None, Some("9")),
            br#"{"retry_after":1}"#,
            true,
        );
        assert_eq!(contradicting.wait, Some(Duration::from_secs(9)));

        let hostile = interpret(
            &headers(Some("NaN"), None, None, None, None, Some("inf")),
            br#"{"retry_after":"inf"}"#,
            true,
        );
        assert_eq!(hostile.wait, Some(FALLBACK_WAIT));

        let missing = interpret(&headers(None, None, None, None, None, None), b"", true);
        assert_eq!(missing.wait, Some(FALLBACK_WAIT));
    }

    #[test]
    fn global_is_only_explicit_never_inferred_from_status() {
        assert!(!interpret(&headers(None, None, None, None, None, None), b"", true).global);
        assert!(
            interpret(&headers(None, None, Some("true"), None, None, None), b"", true).global
        );
        assert!(
            interpret(&headers(None, None, None, Some("global"), None, None), b"", true).global
        );
        assert!(
            interpret(&headers(None, None, None, Some("user"), None, None), b"", true).global
                == false
        );
        assert!(
            interpret(&headers(None, None, None, Some("shared"), None, None), b"", true).global
                == false
        );
        let body_global = interpret(
            &headers(None, None, None, None, None, None),
            br#"{"retry_after":60,"global":true}"#,
            true,
        );
        assert!(body_global.global);
        // Contradiction between scope and global flag resolves conservatively.
        assert!(
            interpret(
                &headers(None, None, Some("true"), Some("user"), None, None),
                b"",
                true
            )
            .global
        );
    }

    #[test]
    fn success_with_exhausted_bucket_records_reset_after() {
        let observed = interpret(
            &headers(None, Some("bkt"), None, None, Some("0"), Some("0.25")),
            b"",
            false,
        );
        assert_eq!(observed.wait, Some(Duration::from_millis(250)));
        let fallback = interpret(
            &headers(None, Some("bkt"), None, None, Some("0"), None),
            b"",
            false,
        );
        assert_eq!(fallback.wait, Some(FALLBACK_WAIT));
        assert_eq!(
            interpret(
                &headers(None, None, None, None, Some("1"), Some("5")),
                b"",
                false
            )
            .wait,
            None
        );
        assert_eq!(
            interpret(
                &headers(None, None, None, None, Some("-1"), Some("5")),
                b"",
                false
            )
            .wait,
            None
        );
    }

    #[test]
    fn hostile_bucket_hashes_are_rejected() {
        let long = "a".repeat(MAX_BUCKET_HASH_LEN + 1);
        for hostile in [long.as_str(), "with space", "a|b", "\u{1}bad", ""] {
            assert_eq!(
                interpret(&headers(None, Some(hostile), None, None, None, None), b"", true).hash,
                None,
                "{hostile:?}"
            );
        }
        assert_eq!(
            interpret(&headers(None, Some(" ab-C_12 "), None, None, None, None), b"", true)
                .hash
                .as_deref(),
            Some("ab-C_12")
        );
    }

    #[test]
    fn route_keys_split_major_parameters() {
        let one = RouteKey::from_request("GET", "/channels/123/messages");
        let two = RouteKey::from_request("GET", "/channels/456/messages");
        assert_eq!(one.template, "GET /channels/#/messages");
        assert_eq!(one.major.as_deref(), Some("123"));
        assert_ne!(one.route_slot(), two.route_slot());
        assert_ne!(one.bucket_slot("h"), two.bucket_slot("h"));
        let guild = RouteKey::from_request("POST", "/guilds/9/channels");
        assert_eq!(guild.major.as_deref(), Some("9"));
        let me = RouteKey::from_request("GET", "/users/@me/channels");
        assert_eq!(me.major, None);
        assert_eq!(me.template, "GET /users/@me/channels");
        let prefixed = RouteKey::from_request("GET", "/api/v10/channels/123/messages");
        assert_eq!(prefixed.major.as_deref(), Some("123"));
        assert_eq!(prefixed.template, "GET /api/v10/channels/#/messages");
        assert_ne!(RouteKey::from_request("POST", "/channels/1/messages").route_slot(),
            RouteKey::from_request("GET", "/channels/1/messages").route_slot());
    }

    #[test]
    fn cooldowns_are_bounded_monotonic_and_scoped() {
        let policy = RateLimitPolicy::new();
        let base = Instant::now();
        let route = RouteKey::from_request("GET", "/channels/100/messages");
        let other_major = RouteKey::from_request("GET", "/channels/200/messages");
        let observed = interpret(
            &headers(Some("0.5"), Some("bkt"), None, None, None, None),
            b"",
            true,
        );
        policy.observe(&route, &observed, base);
        assert_eq!(policy.cooldown(&route, base + Duration::from_millis(100)),
            Some(Duration::from_millis(400)));
        assert_eq!(policy.cooldown(&other_major, base + Duration::from_millis(100)), None);
        assert_eq!(policy.cooldown(&route, base + Duration::from_millis(600)), None);
    }

    #[test]
    fn global_and_learned_hash_cooldowns_block_without_network() {
        let policy = RateLimitPolicy::new();
        let base = Instant::now();
        let route = RouteKey::from_request("GET", "/channels/1/messages");
        let global = interpret(
            &headers(Some("30"), None, Some("true"), None, None, None),
            b"",
            true,
        );
        policy.observe(&route, &global, base);
        let unrelated = RouteKey::from_request("GET", "/users/@me/channels");
        assert_eq!(
            policy.cooldown(&unrelated, base + Duration::from_millis(100)),
            Some(Duration::from_millis(29_900))
        );

        // A hash learned from another template still blocks the same major
        // parameter through the bucket slot.
        let policy = RateLimitPolicy::new();
        let route = RouteKey::from_request("GET", "/channels/7/messages");
        let observed = interpret(
            &headers(Some("10"), Some("shared"), None, None, None, None),
            b"",
            true,
        );
        policy.observe(&route, &observed, base);
        {
            let mut state = policy.state.lock().unwrap();
            state.buckets.retain(|(slot, _)| !slot.starts_with("r\u{1}"));
        }
        assert!(
            policy
                .cooldown(&route, base + Duration::from_millis(1))
                .is_some(),
            "hash slot must be consulted"
        );
    }

    #[test]
    fn a_full_bucket_map_degrades_to_a_conservative_global_wait() {
        let policy = RateLimitPolicy::new();
        let base = Instant::now();
        for index in 0..(MAX_BUCKET_ENTRIES + 8) {
            let route = RouteKey::from_request("GET", &format!("/channels/{}/messages", index + 1));
            let observed = interpret(
                &headers(Some("60"), None, None, None, None, None),
                b"",
                true,
            );
            policy.observe(&route, &observed, base);
        }
        let fresh = RouteKey::from_request("GET", "/users/@me/channels");
        assert!(
            policy.cooldown(&fresh, base + Duration::from_millis(1)).is_some(),
            "overflow must not forget the cooldown"
        );
        let state = policy.state.lock().unwrap();
        assert!(state.buckets.len() <= MAX_BUCKET_ENTRIES);
    }

    #[test]
    fn budget_and_millisecond_helpers_round_conservatively() {
        assert!(fits_budget(Duration::from_millis(0), Duration::from_millis(100)));
        assert!(!fits_budget(Duration::from_millis(50), Duration::from_millis(100)));
        assert!(fits_budget(Duration::from_millis(1), Duration::from_millis(101)));
        assert_eq!(millis_ceil(Duration::from_micros(1)), 1);
        assert_eq!(millis_ceil(Duration::from_millis(1_500)), 1_500);
        assert_eq!(millis_ceil(Duration::from_nanos(1_500_001)), 2);
    }

    #[test]
    fn zero_wait_429_does_not_block_and_malformed_bodies_do_not_panic() {
        let observed = interpret(
            &headers(Some("0"), Some("bkt"), None, None, None, None),
            b"",
            true,
        );
        assert_eq!(observed.wait, Some(Duration::ZERO));
        let policy = RateLimitPolicy::new();
        let base = Instant::now();
        let route = RouteKey::from_request("GET", "/channels/1");
        policy.observe(&route, &observed, base);
        assert_eq!(policy.cooldown(&route, base), None);
        let _ = interpret(&headers(None, None, None, None, None, None), b"\xff\xfe{{{", true);
        let _ = interpret(
            &headers(None, None, None, None, None, None),
            &[b'x'; MAX_BODY_INSPECTION + 1],
            true,
        );
    }
}
