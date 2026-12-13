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
