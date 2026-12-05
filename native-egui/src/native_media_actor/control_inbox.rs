//! Bounded handoff of already verified relay controls between actor phases.
//! Selection never implies trust: each phase still validates its room, peer,
//! signature, stream and current authority at the time it consumes a message.
use crate::signalling_client::{MAX_DELIVERIES, MAX_RELAY_ENVELOPE};
use discord_native_media::contract::{MediaError, MediaResult};
use std::{
    collections::VecDeque,
    future::Future,
    time::{Duration, Instant},
};

pub(super) struct ControlInbox<T> {
    pending: VecDeque<T>,
}
impl<T> Default for ControlInbox<T> {
    fn default() -> Self {
        Self {
            pending: VecDeque::new(),
        }
    }
}
impl<T> ControlInbox<T> {
    pub fn pop(&mut self) -> Option<T> {
        self.pending.pop_front()
    }
    pub fn take_pending(&mut self) -> Vec<T> {
        self.pending.drain(..).collect()
    }

    /// Never fetch a new batch over messages left by the previous phase.
    /// `wire_len` enforces a second local bound in addition to Core's decoder.
    pub async fn refill<P, F, W>(&mut self, mut poll: P, wire_len: W) -> MediaResult<()>
    where
        P: FnMut() -> F,
        F: Future<Output = MediaResult<Vec<T>>>,
        W: Fn(&T) -> usize,
    {
        if !self.pending.is_empty() {
            return Ok(());
        }
        let batch = poll().await?;
        if batch.len() > MAX_DELIVERIES
            || batch
                .iter()
                .try_fold(0usize, |n, item| n.checked_add(wire_len(item)))
                .is_none_or(|n| n > MAX_RELAY_ENVELOPE)
        {
            return Err(MediaError::Budget);
        }
        self.pending.extend(batch);
        Ok(())
    }

    /// The same monotonic deadline bounds the HTTP future, empty-poll delay,
    /// and selection. A late response cannot advance an expired handshake.
    pub async fn receive_until<R, P, F, S, W>(
        &mut self,
        deadline: Instant,
        retry_delay: Duration,
        poll: P,
        wire_len: W,
        mut select: S,
    ) -> MediaResult<R>
    where
        P: FnMut() -> F,
        F: Future<Output = MediaResult<Vec<T>>>,
        S: FnMut(T) -> MediaResult<Option<R>>,
        W: Fn(&T) -> usize,
    {
        let mut poll = poll;
        loop {
            if Instant::now() >= deadline {
                return Err(MediaError::Stale);
            }
            tokio::time::timeout_at(deadline.into(), self.refill(&mut poll, &wire_len))
                .await
                .map_err(|_| MediaError::Stale)??;
            while let Some(delivery) = self.pop() {
                if Instant::now() >= deadline {
                    return Err(MediaError::Stale);
                }
                let selected = select(delivery)?;
                if Instant::now() >= deadline {
                    return Err(MediaError::Stale);
                }
                if let Some(value) = selected {
                    return Ok(value);
                }
            }
            tokio::time::timeout_at(deadline.into(), tokio::time::sleep(retry_delay))
                .await
                .map_err(|_| MediaError::Stale)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }
    #[tokio::test]
    async fn phase_handoff_preserves_order_without_another_http_poll() {
        let polls = Arc::new(AtomicUsize::new(0));
        let mut inbox = ControlInbox::default();
        let first = inbox
            .receive_until(
                deadline(),
                Duration::ZERO,
                || {
                    polls.fetch_add(1, Ordering::SeqCst);
                    async { Ok(vec![1u8, 2, 3, 4]) }
                },
                |_| 1,
                |n| Ok((n == 2).then_some(n)),
            )
            .await
            .unwrap();
        assert_eq!(first, 2);
        let second = inbox
            .receive_until(
                deadline(),
                Duration::ZERO,
                || {
                    polls.fetch_add(1, Ordering::SeqCst);
                    async { Err(MediaError::Transport) }
                },
                |_| 1,
                |n| Ok(Some(n)),
            )
            .await
            .unwrap();
        assert_eq!(second, 3);
        assert_eq!(inbox.take_pending(), vec![4]);
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn expired_stage_never_polls_or_selects_queued_controls() {
        let mut inbox = ControlInbox::default();
        inbox
            .refill(|| async { Ok(vec![1u8]) }, |_| 1)
            .await
            .unwrap();
        let result = inbox
            .receive_until(
                Instant::now(),
                Duration::ZERO,
                || async { panic!("expired stage must not poll") },
                |_| 1,
                |_| -> MediaResult<Option<u8>> { panic!("expired stage must not select") },
            )
            .await;
        assert_eq!(result, Err(MediaError::Stale));
    }
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    #[tokio::test]
    async fn deadline_cancels_pending_poll_instead_of_accepting_a_late_response() {
        let dropped = Arc::new(AtomicBool::new(false));
        let mut inbox = ControlInbox::<u8>::default();
        let result = inbox
            .receive_until(
                Instant::now() + Duration::from_millis(10),
                Duration::ZERO,
                || {
                    let guard = Dropped(dropped.clone());
                    async move {
                        let _guard = guard;
                        std::future::pending::<MediaResult<Vec<u8>>>().await
                    }
                },
                |_| 1,
                |_| -> MediaResult<Option<()>> { panic!("pending response cannot select") },
            )
            .await;
        assert_eq!(result, Err(MediaError::Stale));
        assert!(dropped.load(Ordering::SeqCst));
    }
    #[tokio::test]
    async fn empty_poll_sleep_also_obeys_the_stage_deadline() {
        let mut inbox = ControlInbox::<u8>::default();
        let polls = AtomicUsize::new(0);
        let result = inbox
            .receive_until(
                Instant::now() + Duration::from_millis(10),
                Duration::from_secs(60),
                || {
                    polls.fetch_add(1, Ordering::SeqCst);
                    async { Ok(vec![]) }
                },
                |_| 1,
                |_| Ok(Some(())),
            )
            .await;
        assert_eq!(result, Err(MediaError::Stale));
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn errors_fail_closed_and_selection_cannot_run_after_its_deadline() {
        let mut inbox = ControlInbox::<u8>::default();
        assert_eq!(
            inbox
                .receive_until(
                    deadline(),
                    Duration::ZERO,
                    || async { Err(MediaError::Transport) },
                    |_| 1,
                    |_| Ok(Some(()))
                )
                .await,
            Err(MediaError::Transport)
        );
        assert_eq!(
            inbox
                .receive_until(
                    deadline(),
                    Duration::ZERO,
                    || async { Ok(vec![1]) },
                    |_| 1,
                    |_| Err::<Option<()>, _>(MediaError::Unauthenticated)
                )
                .await,
            Err(MediaError::Unauthenticated)
        );
        assert_eq!(
            inbox
                .receive_until(
                    Instant::now() + Duration::from_millis(5),
                    Duration::ZERO,
                    || async { Ok(vec![1]) },
                    |_| 1,
                    |_| {
                        std::thread::sleep(Duration::from_millis(10));
                        Ok(Some(()))
                    }
                )
                .await,
            Err(MediaError::Stale)
        );
    }
    #[tokio::test]
    async fn oversized_counts_bytes_and_overflow_are_rejected_without_retention() {
        for (count, size) in [
            (MAX_DELIVERIES + 1, 1),
            (1, MAX_RELAY_ENVELOPE + 1),
            (2, usize::MAX),
        ] {
            let mut inbox = ControlInbox::default();
            assert_eq!(
                inbox
                    .refill(|| async { Ok(vec![0u8; count]) }, |_| size)
                    .await,
                Err(MediaError::Budget)
            );
            assert!(inbox.take_pending().is_empty());
        }
    }
    #[tokio::test]
    async fn exact_limits_and_existing_pending_batch_are_preserved() {
        let mut inbox = ControlInbox::default();
        inbox
            .refill(
                || async { Ok(vec![1u8; MAX_DELIVERIES]) },
                |_| MAX_RELAY_ENVELOPE / MAX_DELIVERIES,
            )
            .await
            .unwrap();
        inbox
            .refill(|| async { panic!("must drain current batch first") }, |_| 1)
            .await
            .unwrap();
        assert_eq!(inbox.take_pending().len(), MAX_DELIVERIES);
    }
}
