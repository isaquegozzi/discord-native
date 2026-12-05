//! Ephemeral, bounded audio activity. No PCM, levels or activity history leave
//! the owner thread; the UI receives only current member IDs already in memory.
use std::time::{Duration, Instant};

const LIMIT: usize = 64;
const HOLD: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SpeechActivity { pub channel: u64, users: [u64; LIMIT], length: usize }
impl Default for SpeechActivity {
    fn default() -> Self { Self { channel: 0, users: [0; LIMIT], length: 0 } }
}
impl SpeechActivity {
    pub fn speaking(&self, channel: &str, user: &str) -> bool {
        channel.parse::<u64>().ok() == Some(self.channel)
            && user.parse::<u64>().ok().is_some_and(|id| id != 0 && self.users[..self.length].contains(&id))
    }
    /// Deterministic synthetic preview; never used for a live session.
    pub fn offline_preview(channel: u64, users: &[u64]) -> Self {
        let mut out = Self { channel, ..Default::default() };
        for &user in users.iter().filter(|id| **id != 0).take(LIMIT) {
            if !out.users[..out.length].contains(&user) { out.users[out.length] = user; out.length += 1; }
        }
        out
    }
}
pub(crate) struct SpeechTracker { channel: u64, recent: [Option<(u64, Instant)>; LIMIT] }
impl SpeechTracker {
    pub fn new(channel: u64) -> Self { Self { channel, recent: [None; LIMIT] } }
    pub fn observe(&mut self, user: u64, pcm: &[i16], now: Instant) {
        if user == 0 || pcm.is_empty() { return; }
        let energy: u64 = pcm.iter().map(|&x| { let x = i64::from(x); (x * x) as u64 }).sum();
        if energy / (pcm.len() as u64) < 200 * 200 { return; }
        for entry in &mut self.recent {
            if entry.is_some_and(|(id, _)| id == user) { *entry = Some((user, now)); return; }
        }
        if let Some(entry) = self.recent.iter_mut().find(|entry| entry.is_none_or(|(_, last)| now.saturating_duration_since(last) >= HOLD)) {
            *entry = Some((user, now));
        }
    }
    pub fn snapshot(&mut self, now: Instant) -> SpeechActivity {
        let mut out = SpeechActivity { channel: self.channel, ..Default::default() };
        for entry in &mut self.recent {
            if entry.is_some_and(|(_, last)| now.saturating_duration_since(last) >= HOLD) { *entry = None; }
            if let Some((user, _)) = entry { out.users[out.length] = *user; out.length += 1; }
        }
        out.users[..out.length].sort_unstable();
        out
    }
    pub fn clear(&mut self) { self.recent.fill(None); }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn speech_is_bounded_channel_scoped_and_expires_without_audio_history() {
        let now = Instant::now(); let mut tracker = SpeechTracker::new(99);
        tracker.observe(1001, &[0; 20], now);
        assert!(!tracker.snapshot(now).speaking("99", "1001"));
        tracker.observe(1001, &[1000; 20], now);
        let active = tracker.snapshot(now);
        assert!(active.speaking("99", "1001")); assert!(!active.speaking("88", "1001"));
        assert!(tracker.snapshot(now + Duration::from_millis(199)).speaking("99", "1001"));
        assert!(!tracker.snapshot(now + HOLD).speaking("99", "1001"));
        for id in 1..=100 { tracker.observe(id, &[i16::MIN; 20], now + HOLD); }
        assert_eq!(tracker.snapshot(now + HOLD).length, LIMIT);
        tracker.clear(); assert_eq!(tracker.snapshot(now + HOLD).length, 0);
    }
}
