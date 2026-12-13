//! `wasi:clocks/monotonic-clock` for a WASI P2 guest: the real clock, with
//! sleeps that end when the run is cancelled.
//!
//! The runtime's own monotonic clock traps on every call. Our guests read the
//! clock and sleep (retries, rate limits, `std::thread::sleep`), so the worker
//! links this one over it (`p2_host::link_imports`). A sleep ends at its
//! deadline or when the run's [`CancelToken`] fires — the run's time limit or
//! an abuse stop — whichever comes first, so a sleeping guest never holds a
//! run past its end.

use std::sync::OnceLock;
use std::time::Duration as StdDuration;

use defuse_outlayer_vm_runner::CancelToken;
use wasmtime::component::{HasData, Resource, ResourceTable};
use wasmtime_wasi::p2::bindings::clocks::monotonic_clock::{self, Duration, Instant};
use wasmtime_wasi::p2::{DynPollable, Pollable, subscribe};

/// The clock's view of one run: its resource table and its cancellation.
pub struct GuestClock<'a> {
    pub table: &'a mut ResourceTable,
    pub cancel: &'a CancelToken,
}

/// The `HasData` the clock's bindings are linked with.
pub struct HasGuestClock;

impl HasData for HasGuestClock {
    type Data<'a> = GuestClock<'a>;
}

/// The clock's zero: the first time any run in this process reads it.
fn origin() -> std::time::Instant {
    static ORIGIN: OnceLock<std::time::Instant> = OnceLock::new();
    *ORIGIN.get_or_init(std::time::Instant::now)
}

fn now() -> Instant {
    u64::try_from(origin().elapsed().as_nanos()).unwrap_or(u64::MAX)
}

impl GuestClock<'_> {
    fn sleep(&mut self, duration: StdDuration) -> wasmtime::Result<Resource<DynPollable>> {
        let deadline = if duration.is_zero() {
            Deadline::Now { yielded: false }
        } else {
            tokio::time::Instant::now()
                .checked_add(duration)
                .map_or(Deadline::Never, Deadline::At)
        };
        let sleep = self.table.push(Sleep { deadline, cancel: self.cancel.clone() })?;
        subscribe(self.table, sleep)
    }
}

impl monotonic_clock::Host for GuestClock<'_> {
    fn now(&mut self) -> wasmtime::Result<Instant> {
        Ok(now())
    }

    fn resolution(&mut self) -> wasmtime::Result<Instant> {
        Ok(1)
    }

    fn subscribe_instant(&mut self, when: Instant) -> wasmtime::Result<Resource<DynPollable>> {
        self.sleep(StdDuration::from_nanos(when.saturating_sub(now())))
    }

    fn subscribe_duration(&mut self, duration: Duration) -> wasmtime::Result<Resource<DynPollable>> {
        self.sleep(StdDuration::from_nanos(duration))
    }
}

enum Deadline {
    /// A zero sleep: ready after one yield, so a guest polling in a loop with
    /// a zero timeout does not starve the worker's other tasks.
    Now { yielded: bool },
    At(tokio::time::Instant),
    /// Further away than the clock can represent: only cancellation ends it.
    Never,
}

struct Sleep {
    deadline: Deadline,
    cancel: CancelToken,
}

#[wasmtime_wasi::async_trait]
impl Pollable for Sleep {
    async fn ready(&mut self) {
        match &mut self.deadline {
            Deadline::Now { yielded: true } => {}
            Deadline::Now { yielded } => {
                *yielded = true;
                tokio::task::yield_now().await;
            }
            Deadline::At(at) => {
                let at = *at;
                tokio::select! {
                    () = tokio::time::sleep_until(at) => {}
                    () = self.cancel.cancelled() => {}
                }
            }
            Deadline::Never => self.cancel.cancelled().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_sleep_ends_when_the_run_is_cancelled() {
        let (cancel, guard) = CancelToken::new();
        // An hour: the test finishes only because cancellation wakes the sleep.
        let mut sleep = Sleep {
            deadline: Deadline::At(tokio::time::Instant::now() + StdDuration::from_secs(3600)),
            cancel,
        };
        drop(guard);
        tokio::time::timeout(StdDuration::from_secs(5), sleep.ready())
            .await
            .expect("cancellation ends the sleep");
    }

    #[tokio::test]
    async fn a_sleep_ends_at_its_deadline() {
        let mut sleep = Sleep {
            deadline: Deadline::At(tokio::time::Instant::now() + StdDuration::from_millis(1)),
            cancel: CancelToken::never(),
        };
        tokio::time::timeout(StdDuration::from_secs(5), sleep.ready())
            .await
            .expect("the sleep ends by itself");
    }

    #[test]
    fn the_clock_moves_forward() {
        let mut table = ResourceTable::new();
        let cancel = CancelToken::never();
        let mut clock = GuestClock { table: &mut table, cancel: &cancel };
        let a = monotonic_clock::Host::now(&mut clock).unwrap();
        std::thread::sleep(StdDuration::from_millis(2));
        let b = monotonic_clock::Host::now(&mut clock).unwrap();
        assert!(b > a);
    }
}
