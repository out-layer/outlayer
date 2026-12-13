//! How a WASI P2 run is stopped before it ends by itself, and why.
//!
//! The runtime watches one [`CancelToken`] per run: while wasm executes, its
//! epoch check traps; a guest asleep in our clock or waiting on our HTTP wakes
//! and fails. Two things stop a run: its time limit ([`StopReason::TimeLimit`],
//! a timer the executor starts) and too many timed-out HTTP requests
//! ([`StopReason::HttpTimeouts`], `guest_http`). The first reason recorded is
//! the one the run reports.

use std::sync::{Arc, Mutex, OnceLock};

use defuse_outlayer_vm_runner::{CancelGuard, CancelToken};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopReason {
    /// The run reached `max_execution_seconds`.
    TimeLimit,
    /// `guest_http::HTTP_TIMEOUT_ABORT_THRESHOLD` requests timed out.
    HttpTimeouts,
}

/// The stopping side of one run's cancellation, shared by whoever may stop it.
#[derive(Clone)]
pub(crate) struct RunStop(Arc<Inner>);

struct Inner {
    guard: Mutex<Option<CancelGuard>>,
    reason: OnceLock<StopReason>,
}

impl RunStop {
    /// A stop and the token the run watches.
    pub(crate) fn new() -> (Self, CancelToken) {
        let (token, guard) = CancelToken::new();
        let stop = Self(Arc::new(Inner { guard: Mutex::new(Some(guard)), reason: OnceLock::new() }));
        (stop, token)
    }

    /// Stop the run for `reason`; a later call changes nothing.
    pub(crate) fn stop(&self, reason: StopReason) {
        let _ = self.0.reason.set(reason);
        let guard = self.0.guard.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        drop(guard);
    }

    /// Why the run was stopped, if it was.
    pub(crate) fn reason(&self) -> Option<StopReason> {
        self.0.reason.get().copied()
    }

    /// Stop the run for [`StopReason::TimeLimit`] once `limit` has passed,
    /// unless the returned timer is dropped first. The timer is an OS thread,
    /// as the runtime's epoch ticker is: a guest busy in wasm holds the task
    /// that runs it, and a timer on the same async runtime could wait behind
    /// it for ever.
    pub(crate) fn after(&self, limit: std::time::Duration) -> anyhow::Result<TimeLimit> {
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let stop = self.clone();
        std::thread::Builder::new()
            .name("run-time-limit".into())
            .spawn(move || {
                if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = wait.recv_timeout(limit) {
                    stop.stop(StopReason::TimeLimit);
                }
            })
            .map_err(|e| anyhow::anyhow!("The run's time-limit thread did not start: {e}"))?;
        Ok(TimeLimit(done))
    }
}

/// A run's time limit, ended without effect when dropped.
pub(crate) struct TimeLimit(#[allow(dead_code)] std::sync::mpsc::Sender<()>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_limit_stops_the_run_and_a_dropped_one_does_not() {
        let (stop, token) = RunStop::new();
        let _limit = stop.after(std::time::Duration::from_millis(20)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(token.is_cancelled());
        assert_eq!(stop.reason(), Some(StopReason::TimeLimit));

        let (stop, token) = RunStop::new();
        drop(stop.after(std::time::Duration::from_millis(20)).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!token.is_cancelled());
        assert_eq!(stop.reason(), None);
    }

    #[test]
    fn the_first_reason_stays_and_the_token_fires() {
        let (stop, token) = RunStop::new();
        assert!(!token.is_cancelled());
        assert_eq!(stop.reason(), None);
        stop.stop(StopReason::HttpTimeouts);
        stop.stop(StopReason::TimeLimit);
        assert!(token.is_cancelled());
        assert_eq!(stop.reason(), Some(StopReason::HttpTimeouts));
    }
}
