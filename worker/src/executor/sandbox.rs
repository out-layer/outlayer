//! What a guest run is given of the host, and what it leaves behind: a
//! private scratch directory, and the typed failure of a run that executed.
//!
//! A WASI guest has no file access but the directories the host preopens.
//! While [`GUEST_FILES_ALLOWED`] is false it gets none: every file call
//! answers an error. When files are allowed it gets exactly
//! one: a fresh directory under [`SCRATCH_ROOT`], made for the run (mode
//! 0700, random name) and deleted with everything in it when the run is
//! over — success, trap, timeout or an early return. Nothing a guest writes
//! reaches the next job, and no guest sees the worker's own files: the wasm
//! cache and anything else under `/tmp` stay outside it.

use std::path::{Path, PathBuf};

/// Whether a WASI P2 guest gets a scratch directory at all.
///
/// Off: no directory is preopened and every file call answers an error. A run keeps its data in memory, where `max_memory_mb` bounds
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
/// as a failure of the guest's, not a penalty; the runtime drops the run's
/// store with its fuel, so the caller charges the whole limit
/// (`wasi_p2::execute`).
///
/// `AssertUnwindSafe`: after a panic the run's future, its store with it, is
/// dropped; none of its state serves another run. A `std::sync::Mutex` guard
/// held across the panic is released by the unwind, so nothing is left
/// locked. A lock it poisons is not unwrapped afterwards: the run's payment
/// state is not read after a panic, and the run's egress log has its poison
/// cleared before the caller reads it (`wasi_p2::execute`).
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
}

#[cfg(test)]
mod await_run_tests {
    use super::{await_run, Awaited};
    use std::time::Duration;

    /// A run that panics ends as `Panicked` and the caller goes on; one that
    /// finishes is `Done` with its result; one past its bound is `TimedOut`.
    #[tokio::test]
    async fn a_panic_in_a_run_is_caught_and_the_caller_goes_on() {
        let panicked = await_run(async { panic!("a host call gave up") }, Duration::from_secs(5)).await;
        assert!(matches!(panicked, Awaited::<()>::Panicked));
        assert!(matches!(await_run(async { 7 }, Duration::from_secs(5)).await, Awaited::Done(7)));
        let late = await_run(tokio::time::sleep(Duration::from_secs(60)), Duration::from_millis(20)).await;
        assert!(matches!(late, Awaited::TimedOut));
    }
}
