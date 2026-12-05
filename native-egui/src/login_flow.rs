//! One initial QR request per manually launched live process. No I/O or credentials.
pub struct StartupQr {
    pending: bool,
}
impl Default for StartupQr {
    fn default() -> Self {
        Self { pending: true }
    }
}
impl StartupQr {
    pub fn take(&mut self, live: bool, automated: bool, saved_account: bool) -> bool {
        // Consume even when ineligible: errors, cancellation and later frames
        // must never silently rearm a request or restore a saved credential.
        std::mem::take(&mut self.pending) && live && !automated && !saved_account
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn initial_qr_is_once_only_and_never_rearmed_by_cancel_or_error() {
        let mut start = StartupQr::default();
        assert!(start.take(true, false, false));
        for _ in 0..20 {
            assert!(!start.take(true, false, false));
        }
    }
    #[test]
    fn saved_account_offline_and_automated_startups_never_request_qr() {
        for (live, automated, saved) in [
            (true, false, true),
            (false, false, false),
            (true, true, false),
        ] {
            let mut start = StartupQr::default();
            assert!(!start.take(live, automated, saved));
            assert!(
                !start.take(true, false, false),
                "a later frame cannot authorize a skipped startup"
            );
        }
    }
}
