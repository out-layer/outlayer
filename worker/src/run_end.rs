//! When a run's time is up, for the host calls made on its behalf.
//!
//! A host function that asks another service (the RPC node, the coordinator,
//! the keystore) blocks the run's thread until the answer comes. The run's
//! time limit cannot interrupt it there, so the call itself waits no longer
//! than the run has left: a service that never answers holds the worker to
//! the end of the run, not to the end of the client's own timeout. A run
//! stopped at its limit is a timeout whatever the call returned.

use std::time::{Duration, Instant};

/// The moment a run ends, or none for a client used outside a run.
#[derive(Clone, Copy, Debug, Default)]
pub struct RunEnd(Option<Instant>);

impl RunEnd {
    /// A run that ends at `end`.
    pub fn at(end: Instant) -> Self {
        Self(Some(end))
    }

    /// The time a request may take: the client's own `timeout`, or what the
    /// run has left if that is less. Never zero, which a client reads as "no
    /// timeout".
    pub fn cap(&self, timeout: Duration) -> Duration {
        match self.0 {
            Some(end) => timeout.min(end.saturating_duration_since(Instant::now())).max(Duration::from_millis(1)),
            None => timeout,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_takes_the_lesser_of_its_timeout_and_the_runs_rest() {
        let thirty = Duration::from_secs(30);
        assert_eq!(RunEnd::default().cap(thirty), thirty);
        assert_eq!(RunEnd::at(Instant::now() + Duration::from_secs(600)).cap(thirty), thirty);
        let left = RunEnd::at(Instant::now() + Duration::from_secs(5)).cap(thirty);
        assert!(left <= Duration::from_secs(5) && left > Duration::from_secs(4), "{left:?}");
        assert_eq!(RunEnd::at(Instant::now() - Duration::from_secs(1)).cap(thirty), Duration::from_millis(1));
    }
}
