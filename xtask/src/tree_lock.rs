// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lock between the runs of xtask in one tree (#1809).
//!
//! Runs of one tree write the same files under the target directory: cargo's output of a
//! program, the ELF files of an image, the kernels, libc.so. The in-process locks
//! (`BUILD_LOCK` and the others) keep the jobs of one run apart; this advisory lock on a
//! file of the target directory keeps runs apart. A run holds it from a build to its own
//! copy of what was built, and never while a guest of the same job runs.
//!
//! The threads of one run share the lock: the first guard takes it and the last one gives it
//! up, so the builds of one run go side by side as before. It is taken before every
//! in-process lock of the builds, and the kernel gives it up when the process dies.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, PoisonError};

/// One lock file and this process's share in it.
pub struct TreeLock {
    path: PathBuf,
    /// What this process writes into the file while it holds the lock.
    owner: String,
    /// Called when another process has held the lock since this one last did.
    foreign: fn(),
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    guards: usize,
    file: Option<File>,
    held_before: bool,
}

/// A share in the lock; the last one dropped gives it up.
#[must_use]
pub struct Guard<'a>(&'a TreeLock);

impl TreeLock {
    pub fn new(path: PathBuf, owner: String, foreign: fn()) -> TreeLock {
        TreeLock {
            path,
            owner,
            foreign,
            state: Mutex::default(),
        }
    }

    /// Takes a share, and the lock itself when the process has none: that waits for the
    /// other run and says so once.
    pub fn hold(&self) -> Result<Guard<'_>, String> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.guards == 0 {
            let file = self
                .take(state.held_before)
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            state.file = Some(file);
            state.held_before = true;
        }
        state.guards += 1;
        Ok(Guard(self))
    }

    fn take(&self, held_before: bool) -> std::io::Result<File> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                let mut by = String::new();
                let _ = file.read_to_string(&mut by);
                println!(
                    "xtask: waiting for the builds of another run of this tree ({}), held by {}",
                    self.path.display(),
                    by.trim()
                );
                file.lock()?;
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
        let mut last = String::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_string(&mut last)?;
        if held_before && last != self.owner {
            (self.foreign)();
        }
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(self.owner.as_bytes())?;
        Ok(file)
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.guards -= 1;
        if state.guards == 0 {
            // Closing the file gives the lock up.
            state.file = None;
        }
    }
}

/// A share in the lock of this tree's target directory.
pub fn hold() -> Result<Guard<'static>, String> {
    static TREE: LazyLock<TreeLock> = LazyLock::new(|| {
        let words = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
        TreeLock::new(
            crate::target_dir().join("xtask-build.lock"),
            format!("`xtask {words}` (process and count {})", crate::unique_id()),
            crate::forget_shared_builds,
        )
    });
    TREE.hold()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    /// Two `TreeLock`s on one file stand for two processes: each opens the file itself, and
    /// the lock of one keeps the other out.
    #[test]
    fn the_lock_keeps_another_run_out_until_the_last_guard() {
        static FOREIGN: AtomicUsize = AtomicUsize::new(0);
        fn foreign() {
            FOREIGN.fetch_add(1, Ordering::SeqCst);
        }
        let dir = crate::target_dir().join(format!("tree-lock-test-{}", crate::unique_id()));
        let path = dir.join("lock");
        let first = TreeLock::new(path.clone(), "first".to_owned(), foreign);
        let second = TreeLock::new(path.clone(), "second".to_owned(), || {});
        let one = first.hold().unwrap();
        let two = first.hold().unwrap();
        let (sent, got) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let held = second.hold().unwrap();
                sent.send(std::fs::read_to_string(&path).unwrap()).unwrap();
                drop(held);
            });
            let wait = Duration::from_millis(300);
            assert!(got.recv_timeout(wait).is_err(), "taken beside two guards");
            drop(one);
            assert!(got.recv_timeout(wait).is_err(), "taken beside one guard");
            drop(two);
            assert_eq!(got.recv_timeout(Duration::from_secs(30)).unwrap(), "second");
        });
        // The second run held it in between: the first one is told, once.
        drop(first.hold().unwrap());
        drop(first.hold().unwrap());
        assert_eq!(FOREIGN.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
