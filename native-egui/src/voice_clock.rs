//! Per-channel user-session call duration. Pure std, no I/O, no timers.
//!
//! The parent owns every event: `request` is called only after an explicit user
//! command was queued successfully, and `observe` only for authoritative SELF
//! voice *incremental* events. Ready snapshots carry no transition and never
//! start a timer. This module holds no user ids and never derives total or
//! global channel age; a session starts only at a first confirmed observation.

use std::time::{Duration, Instant};

/// Outcome of one authoritative incremental event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    /// Same channel as before: repeated flag update, elapsed is preserved.
    Unchanged,
    /// Session started at the event instant.
    Started,
    /// Session (or pending request) dropped.
    Ended,
}

/// One account's at-most-one in-call session.
#[derive(Default)]
pub struct VoiceClock {
    /// Channel the user explicitly asked for, awaiting confirmation.
    pending: Option<(String, String)>,
    /// Confirmed session: (guild, channel, join instant).
    active: Option<(String, String, Instant)>,
}

impl VoiceClock {
    /// Record an explicit request. An existing session on a different channel
    /// is dropped, since the move only counts once the stream confirms it.
    pub fn request(&mut self, guild: &str, channel: &str) {
        if let Some(a) = &self.active {
            if a.0 != guild || a.1 != channel {
                self.active = None;
            }
        }
        self.pending = Some((guild.to_string(), channel.to_string()));
    }

    /// Feed one authoritative SELF voice incremental event; `None` means leave.
    ///
    /// Starts only on an exact `pending` match, or continues an existing
    /// session on the same channel. Any other channel (unrequested, or stale
    /// after a retarget) and every leave clear state.
    pub fn observe(
        &mut self,
        guild: Option<&str>,
        channel: Option<&str>,
        now: Instant,
    ) -> Observed {
        let (g, c) = match (guild, channel) {
            (Some(g), Some(c)) => (g, c),
            _ => {
                let had = self.active.is_some() || self.pending.is_some();
                self.clear();
                return if had {
                    Observed::Ended
                } else {
                    Observed::Unchanged
                };
            }
        };
        if self.active.as_ref().is_some_and(|a| a.0 == g && a.1 == c) {
            self.pending = None;
            return Observed::Unchanged;
        }
        if self.pending.as_ref().is_some_and(|p| p.0 == g && p.1 == c) {
            self.active = Some((g.to_string(), c.to_string(), now));
            self.pending = None;
            Observed::Started
        } else {
            self.clear();
            Observed::Ended
        }
    }

    /// Elapsed for an active session on exactly this channel; `None` otherwise.
    /// Saturates at zero if `now` precedes the recorded start.
    pub fn elapsed(&self, guild: &str, channel: &str, now: Instant) -> Option<Duration> {
        self.active
            .as_ref()
            .filter(|a| a.0 == guild && a.1 == channel)
            .map(|a| now.saturating_duration_since(a.2))
    }

    /// Whether a session is confirmed active on exactly this channel.
    #[cfg(test)]
    pub fn is_active(&self, guild: &str, channel: &str) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| a.0 == guild && a.1 == channel)
    }

    /// Whether an explicit request still awaits confirmation.
    #[cfg(test)]
    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Drop all session state: reconnect, logout, account change, failure.
    pub fn clear(&mut self) {
        self.active = None;
        self.pending = None;
    }
}

/// `03:07`, or `1:03:07` past an hour. Formats one duration only.
pub fn duration_label(d: Duration) -> String {
    let s = d.as_secs();
    let (h, m, s) = (s / 3600, s / 60 % 60, s % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "guild-1";
    const A: &str = "chan-a";
    const B: &str = "chan-b";

    fn join(c: &mut VoiceClock, ch: &str, t: Instant) -> Observed {
        c.observe(Some(G), Some(ch), t)
    }

    #[test]
    fn repeated_update_preserves_elapsed() {
        let (mut c, t0) = (VoiceClock::default(), Instant::now());
        c.request(G, A);
        assert_eq!(join(&mut c, A, t0), Observed::Started);
        for d in [30, 60, 90] {
            assert_eq!(
                join(&mut c, A, t0 + Duration::from_secs(d)),
                Observed::Unchanged
            );
        }
        assert_eq!(
            c.elapsed(G, A, t0 + Duration::from_secs(90)),
            Some(Duration::from_secs(90))
        );
        assert_eq!(c.elapsed(G, B, t0 + Duration::from_secs(90)), None);
    }

    #[test]
    fn stale_channel_after_new_request_never_starts() {
        let (mut c, t0) = (VoiceClock::default(), Instant::now());
        c.request(G, A);
        c.request(G, B); // retarget before any event arrived
        assert_eq!(join(&mut c, A, t0), Observed::Ended);
        assert!(!c.is_active(G, A) && !c.is_pending());
        assert_eq!(c.elapsed(G, A, t0 + Duration::from_secs(99)), None);
    }

    #[test]
    fn leave_and_reconnect_clear() {
        let (mut c, t0) = (VoiceClock::default(), Instant::now());
        c.request(G, A);
        join(&mut c, A, t0);
        assert_eq!(
            c.observe(None, None, t0 + Duration::from_secs(5)),
            Observed::Ended
        );
        assert_eq!(c.elapsed(G, A, t0 + Duration::from_secs(5)), None);
        c.request(G, A);
        join(&mut c, A, t0 + Duration::from_secs(10));
        c.clear();
        assert!(!c.is_active(G, A) && !c.is_pending());
        assert_eq!(
            join(&mut c, A, t0 + Duration::from_secs(20)),
            Observed::Ended
        );
    }

    #[test]
    fn unsolicited_snapshot_never_starts_timer() {
        let (mut c, t0) = (VoiceClock::default(), Instant::now());
        assert_eq!(join(&mut c, A, t0), Observed::Ended);
        assert_eq!(c.elapsed(G, A, t0 + Duration::from_secs(99)), None);
        assert_eq!(
            join(&mut c, A, t0 + Duration::from_secs(100)),
            Observed::Ended
        );
    }

    #[test]
    fn switch_starts_at_observed_instant_and_saturates() {
        let (mut c, t0) = (VoiceClock::default(), Instant::now());
        c.request(G, A);
        join(&mut c, A, t0);
        c.request(G, B);
        assert!(!c.is_active(G, A));
        let t1 = t0 + Duration::from_secs(500);
        assert_eq!(join(&mut c, B, t1), Observed::Started);
        assert_eq!(
            c.elapsed(G, B, t1 + Duration::from_secs(65)),
            Some(Duration::from_secs(65))
        );
        assert_eq!(c.elapsed(G, A, t1 + Duration::from_secs(65)), None);
        assert_eq!(c.elapsed(G, B, t0), Some(Duration::ZERO)); // now before start
    }

    #[test]
    fn labels_do_not_invent_global_channel_age() {
        assert_eq!(duration_label(Duration::from_secs(187)), "03:07");
        assert_eq!(duration_label(Duration::from_secs(3787)), "1:03:07");
    }
}
