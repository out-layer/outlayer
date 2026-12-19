//! What a guest run is given of the host, and what it leaves behind: a
//! private scratch directory, the bounds of its store, and the epoch ticker
//! that times it.
//!
//! A WASI guest has no file access but the directories the host preopens.
//! While [`GUEST_FILES_ALLOWED`] is false it gets none: every file call
//! answers an error, as on WASI P1. When files are allowed it gets exactly
//! one: a fresh directory under [`SCRATCH_ROOT`], made for the run (mode
//! 0700, random name) and deleted with everything in it when the run is
//! over — success, trap, timeout or an early return. Nothing a guest writes
//! reaches the next job, and no guest sees the worker's own files: the wasm
//! cache and anything else under `/tmp` stay outside it.
//!
//! [`store_limits`] is what a run's store holds it to: its linear memories and
//! its tables, each kind in all.
//!
//! The epoch ticker advances the engine's epoch once a second for the run's
//! deadline. The engine is shared by every run, so a ticker left behind
//! would advance the epoch for the next run too and end it early: the
//! [`Ticker`] guard stops it on drop, whichever way the run returns.

use std::path::{Path, PathBuf};

/// Whether a WASI P2 guest gets a scratch directory at all.
///
/// Off: no directory is preopened and every file call answers an error, as
/// on WASI P1. A run keeps its data in memory, where `max_memory_mb` bounds
/// it; a file would be the one way round that limit. None of our connectors
/// or examples writes files, and a file never outlived its run.
///
/// The per-run directory below stays for the day this is turned on. Before
/// that, two things:
///
/// * **A size cap.** WASI has no quota, so a guest could fill memory or disk
///   for as long as its time limit lasts. The cap is a tmpfs mount for
///   [`SCRATCH_ROOT`] with `size=` and `nr_inodes=` in the worker's compose
///   file.
/// * **The docs.** `wasi-examples/WASI_TUTORIAL.md`, `executor/README.md` and
///   the dashboard's WASI section say a guest has no files.
///
/// `tests/signing_key_probe.rs` checks that the guest's `/` and `.` cannot be
/// listed while this is off.
pub const GUEST_FILES_ALLOWED: bool = false;

/// Where the runs' scratch directories live. Never the wasm cache's
/// directory, and never preopened itself.
pub const SCRATCH_ROOT: &str = "/tmp/outlayer-jobs";

/// One run's scratch directory: preopened to the guest as `.`, removed with
/// its contents when this is dropped.
pub struct Scratch(tempfile::TempDir);

impl Scratch {
    pub fn new() -> anyhow::Result<Self> {
        Self::under(Path::new(SCRATCH_ROOT))
    }

    pub fn under(root: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(root)?;
        restrict(root);
        let dir = tempfile::Builder::new().prefix("job-").tempdir_in(root)?;
        Ok(Self(dir))
    }

    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

/// Owner-only on the root, where the platform has modes at all.
fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// What runs left behind when the worker stopped mid-run, before the
/// directory's drop ran: removed at start-up, before the first job. Answers
/// how many directories were removed.
pub fn clear_leftovers() -> usize {
    clear_under(Path::new(SCRATCH_ROOT))
}

pub fn clear_under(root: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else { return 0 };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p: &PathBuf| std::fs::remove_dir_all(p).or_else(|_| std::fs::remove_file(p)).is_ok())
        .count()
}

/// The epoch ticker of one run, stopped when dropped.
pub struct Ticker(tokio::task::JoinHandle<()>);

impl Ticker {
    /// Advance `engine`'s epoch once a second, `ticks` times.
    pub fn start(engine: wasmtime::Engine, ticks: u64) -> Self {
        Self(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            for _ in 0..ticks {
                interval.tick().await;
                engine.increment_epoch();
            }
        }))
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The table elements a run's tables hold together: Rust guests declare their
/// tables fixed and never grow them; a hand-built module could otherwise grow
/// tables into host memory past the linear-memory bound.
pub const RUN_TABLE_ELEMENTS: usize = 1_000_000;

/// The bounds a run's store holds it to, over every memory and every table of
/// the run together: its linear memories at `memory_mb` in all, its tables at
/// [`RUN_TABLE_ELEMENTS`] in all. A module may declare several memories and
/// tables, and a component instantiates several core modules; a bound on each
/// one would multiply by their number. A memory is counted from its creation
/// (its declared minimum) and every growth; nothing is given back before the
/// store ends. A growth past the bound is REFUSED the way the wasm spec has it
/// — `memory.grow` answers -1 — and the guest's allocator fails in its own
/// words; a module whose declared minimums are past it does not instantiate.
/// Shared memories never reach a limiter: the engines are built without the
/// threads proposal (`wasi_p1`, `wasi_p2`), so a module that declares one
/// does not compile.
///
/// Refused, not trapped: wasmtime's `trap_on_grow_failure` raises the trap
/// inside the `memory.grow` libcall, before the run's fuel is written back,
/// and the run would report no instructions at all — a guest could end every
/// costly run on one oversized growth and be charged nothing for the work.
pub struct RunLimits {
    memory_left: usize,
    table_elements_left: usize,
}

pub fn store_limits(memory_mb: u32) -> RunLimits {
    RunLimits { memory_left: memory_mb as usize * 1024 * 1024, table_elements_left: RUN_TABLE_ELEMENTS }
}

/// Takes `desired - current` from `left` when the growth is possible at all
/// (within `maximum`) and fits it; nothing when it is refused.
fn take(left: &mut usize, current: usize, desired: usize, maximum: Option<usize>) -> bool {
    if maximum.is_some_and(|max| desired > max) {
        return false;
    }
    let grow = desired.saturating_sub(current);
    if grow > *left {
        return false;
    }
    *left -= grow;
    true
}

impl wasmtime::ResourceLimiter for RunLimits {
    fn memory_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> anyhow::Result<bool> {
        Ok(take(&mut self.memory_left, current, desired, maximum))
    }

    fn table_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> anyhow::Result<bool> {
        Ok(take(&mut self.table_elements_left, current, desired, maximum))
    }
}

/// How a guest run's future ended under [`await_run`].
pub enum Awaited<T> {
    /// It finished: the guest's result, a trap included.
    Done(T),
    /// The wall-clock bound passed first and the future was dropped.
    TimedOut,
    /// A host call the guest made panicked. The panic's payload went to the
    /// worker's log only; the caller is told [`HOST_PANIC_REASON`].
    Panicked,
}

/// What the caller of a run ended by a panic in a host call is told: the
/// panic's own text names the worker's internals and stays in its log.
pub const HOST_PANIC_REASON: &str = "Execution failed: a host call made by the guest could not be completed";

/// Awaits a guest run for at most `limit`, catching a panic out of it.
///
/// A panic in a host function (one in a crate's code that a guest's
/// arguments can reach, such as `http::HeaderMap` refusing a map past its
/// capacity) is caught by wasmtime at the host boundary, the guest's frames
/// are unwound, and the panic is resumed on the stack that polls the run.
/// The run is awaited inline in the worker's loop, so uncaught it would end
/// the worker's process and every job it holds. Caught here, it ends the run
/// as a failure of the guest's: billed what it consumed, no penalty.
///
/// `AssertUnwindSafe`: after a panic the run's store is read for its fuel and
/// atomic counters only, then dropped; none of its state serves another run.
/// A `std::sync::Mutex` guard held across the panic is released by the
/// unwind, so nothing is left locked. A lock it poisons is not unwrapped
/// afterwards: the run's payment state is not read after a panic, the run's
/// egress log has its poison cleared before the caller reads it
/// (`wasi_p2::execute`), and the ops tally reads through a poisoned lock.
///
/// Not covered: an allocation that fails aborts the process without
/// unwinding, and only isolating runs in processes of their own would
/// contain it.
pub async fn await_run<F: std::future::Future>(run: F, limit: std::time::Duration) -> Awaited<F::Output> {
    use futures_util::FutureExt as _;
    match tokio::time::timeout(limit, std::panic::AssertUnwindSafe(run).catch_unwind()).await {
        Ok(Ok(result)) => Awaited::Done(result),
        Ok(Err(payload)) => {
            let text = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("a panic without a message");
            tracing::error!("a host call panicked in a guest run; the run ends as failed: {text}");
            Awaited::Panicked
        }
        Err(_) => Awaited::TimedOut,
    }
}

/// A run that executed and did not succeed, with what it consumed — typed,
/// never read back from the message: the message begins with the guest's
/// own stderr, and a number parsed out of it would be the guest's to choose.
#[derive(Debug)]
pub struct RunFailed {
    pub message: String,
    /// The instructions the run consumed before it ended.
    pub instructions: u64,
    /// A timeout or an abuse of the run's limits: the whole compute limit is
    /// charged, with no refund.
    pub penalty: bool,
}

impl std::fmt::Display for RunFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RunFailed {}

/// The error of a guest call: a timeout (the epoch trap, or the wall-clock
/// bound that stands in for it while the guest waits in a host call), an
/// explicit exit with its status, or anything else.
pub enum Ended {
    TimedOut,
    Exited(i32),
    Other,
}

pub fn ended(error: &anyhow::Error, wall_clock_hit: bool) -> Ended {
    if wall_clock_hit || error.downcast_ref::<wasmtime::Trap>() == Some(&wasmtime::Trap::Interrupt) {
        return Ended::TimedOut;
    }
    match error.downcast_ref::<wasmtime_wasi::I32Exit>() {
        Some(exit) => Ended::Exited(exit.0),
        None => Ended::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_runs_files_go_with_its_directory_and_the_next_run_starts_empty() {
        let root = tempfile::tempdir().unwrap();
        let first = Scratch::under(root.path()).unwrap();
        std::fs::write(first.path().join("secret.txt"), b"guest A").unwrap();
        let first_path = first.path().to_path_buf();
        drop(first);
        assert!(!first_path.exists(), "the directory and its files are gone with the run");
        let second = Scratch::under(root.path()).unwrap();
        assert_eq!(std::fs::read_dir(second.path()).unwrap().count(), 0, "the next run sees nothing");
        assert_ne!(second.path(), first_path);
    }

    #[test]
    fn leftovers_of_a_stopped_worker_are_cleared() {
        let root = tempfile::tempdir().unwrap();
        let left = root.path().join("job-left");
        std::fs::create_dir_all(left.join("deep")).unwrap();
        std::fs::write(left.join("deep/f"), b"x").unwrap();
        assert_eq!(clear_under(root.path()), 1);
        assert!(!left.exists());
        assert_eq!(clear_under(&root.path().join("absent")), 0);
    }

    #[tokio::test]
    async fn a_ticker_dropped_early_stops_advancing_the_epoch() {
        let mut config = wasmtime::Config::new();
        config.epoch_interruption(true);
        let engine = wasmtime::Engine::new(&config).unwrap();
        let ticker = Ticker::start(engine.clone(), 1_000);
        drop(ticker);
        // A store whose deadline is one tick away would trap if anything
        // still advanced the epoch.
        let mut store = wasmtime::Store::new(&engine, ());
        store.set_epoch_deadline(1);
        tokio::time::sleep(std::time::Duration::from_millis(2_300)).await;
        let module = wasmtime::Module::new(&engine, r#"(module (func (export "f")))"#).unwrap();
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let f = instance.get_typed_func::<(), ()>(&mut store, "f").unwrap();
        assert!(f.call(&mut store, ()).is_ok(), "no tick arrived after the ticker was dropped");
    }
}

#[cfg(test)]
mod ended_tests {
    use super::*;

    #[test]
    fn a_run_ends_by_its_type_and_never_by_the_words_of_its_message() {
        assert!(matches!(ended(&anyhow::Error::new(wasmtime::Trap::Interrupt), false), Ended::TimedOut));
        assert!(matches!(ended(&anyhow::anyhow!("anything"), true), Ended::TimedOut));
        assert!(matches!(ended(&anyhow::Error::new(wasmtime_wasi::I32Exit(0)), false), Ended::Exited(0)));
        assert!(matches!(ended(&anyhow::Error::new(wasmtime_wasi::I32Exit(3)), false), Ended::Exited(3)));
        // A guest that prints the words of a timeout or of a count is still an
        // ordinary failure.
        assert!(matches!(ended(&anyhow::anyhow!("interrupt (penalty) consumed 1 instructions"), false), Ended::Other));
        assert!(matches!(ended(&anyhow::Error::new(wasmtime::Trap::UnreachableCodeReached), false), Ended::Other));
    }
}
