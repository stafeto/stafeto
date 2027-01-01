// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lock of a row on a disk or a folder of a fixed name under the target directory
//! (stafeto#1812).
//!
//! A row writes its disk, the variables of its firmware beside it, or its folder, and boots
//! from them. `own` gives the path together with an advisory lock of that name, so a second run
//! of the tree that wants the name while the first has it ends at once with a line that says
//! who has it. Within one run the name belongs to the thread that took it, which is its job:
//! the jobs of `ci` run on threads of one process, and another job that asks for the name is
//! refused at once. No job waits for a name, so two jobs cannot block each other. The kernel
//! gives the lock up when the process dies.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

/// How long `own` tries a lock that is held before it refuses the name.
const AGAIN_FOR: Duration = Duration::from_secs(1);

/// The locks of one directory and this process's share in them.
struct Rows {
    dir: PathBuf,
    /// What this process writes into a lock file it holds.
    owner: String,
    /// For each name held: the guards of it, the open lock file and the thread that took it.
    held: Mutex<HashMap<String, (usize, File, ThreadId)>>,
}

/// A path under the directory, with its lock held until the value is dropped.
#[must_use]
pub struct Owned {
    rows: Arc<Rows>,
    name: String,
    path: PathBuf,
}

impl Rows {
    fn new(dir: PathBuf, owner: String) -> Arc<Rows> {
        Arc::new(Rows {
            dir,
            owner,
            held: Mutex::default(),
        })
    }

    fn own(self: &Arc<Rows>, name: &str) -> Result<Owned, String> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let job = std::thread::current().id();
        match held.get_mut(name) {
            Some((guards, _, taken_by))
                if *taken_by == job || cfg!(feature = "break-row-shared") =>
            {
                *guards += 1;
            }
            Some(_) => {
                let mine: Vec<&str> = held
                    .iter()
                    .filter(|(_, (_, _, taken_by))| *taken_by == job)
                    .map(|(name, _)| name.as_str())
                    .collect();
                return Err(format!(
                    "another job of this run has {}, which this job asks for while it has [{}]: \
                     each job needs names of its own",
                    self.dir.join(name).display(),
                    mine.join(", ")
                ));
            }
            None => {
                held.insert(name.to_owned(), (1, self.take(name)?, job));
            }
        }
        Ok(Owned {
            rows: Arc::clone(self),
            name: name.to_owned(),
            path: self.dir.join(name),
        })
    }

    fn take(&self, name: &str) -> Result<File, String> {
        let locks = self.dir.join("row-locks");
        let path = locks.join(format!("{}.lock", name.replace('/', "+")));
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        std::fs::create_dir_all(&locks).map_err(err)?;
        let mut file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(err)?;
        // A child of this run that stands between fork and exec has a copy of every open
        // file, so a lock this run just dropped can be held for a moment more.
        let until = Instant::now() + AGAIN_FOR;
        let locked = loop {
            match file.try_lock() {
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                locked => break locked,
            }
        };
        match locked {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                let mut by = String::new();
                let _ = file.read_to_string(&mut by);
                return Err(format!(
                    "another run of this tree is using {}, held by {}: let it end, or run this \
                     in another tree",
                    self.dir.join(name).display(),
                    by.trim()
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(err(e)),
        }
        file.set_len(0).map_err(err)?;
        file.write_all(self.owner.as_bytes()).map_err(err)?;
        Ok(file)
    }
}

impl Deref for Owned {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Owned {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<OsStr> for Owned {
    fn as_ref(&self) -> &OsStr {
        self.path.as_os_str()
    }
}

/// Another guard of the same name.
impl Clone for Owned {
    fn clone(&self) -> Owned {
        let mut held = self
            .rows
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((guards, _, _)) = held.get_mut(&self.name) {
            *guards += 1;
        }
        Owned {
            rows: Arc::clone(&self.rows),
            name: self.name.clone(),
            path: self.path.clone(),
        }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let mut held = self
            .rows
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((guards, _, _)) = held.get_mut(&self.name) {
            *guards -= 1;
            if *guards == 0 {
                // Closing the file gives the lock up.
                held.remove(&self.name);
            }
        }
    }
}

/// `name` under the target directory, locked for this run.
pub fn own(name: &str) -> Result<Owned, String> {
    static ROWS: LazyLock<Arc<Rows>> = LazyLock::new(|| {
        let words = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
        Rows::new(
            crate::target_dir(),
            format!("`xtask {words}` (process and count {})", crate::unique_id()),
        )
    });
    ROWS.own(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two `Rows` on one directory stand for two runs: each opens the lock file itself.
    #[test]
    fn a_second_run_is_refused_a_name_in_use() {
        let dir = crate::target_dir().join(format!("row-lock-test-{}", crate::unique_id()));
        let first = Rows::new(dir.clone(), "the first run".to_owned());
        let second = Rows::new(dir.clone(), "the second run".to_owned());
        let one = first.own("efi-disk-x.raw").unwrap();
        let two = first.own("efi-disk-x.raw").unwrap();
        assert_eq!(&*one, dir.join("efi-disk-x.raw"));
        let refused = second.own("efi-disk-x.raw").err().unwrap();
        assert!(
            refused.contains("efi-disk-x.raw") && refused.contains("the first run"),
            "{refused}"
        );
        drop(second.own("efi-disk-y.raw").unwrap());
        drop(one);
        assert!(second.own("efi-disk-x.raw").is_err());
        drop(two);
        drop(second.own("efi-disk-x.raw").unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Two threads stand for two jobs of one run.
    #[test]
    fn a_second_job_is_refused_a_name_in_use() {
        let dir = crate::target_dir().join(format!("row-lock-test-{}", crate::unique_id()));
        let rows = Rows::new(dir.clone(), "the run".to_owned());
        let held = rows.own("efi-disk-x.raw").unwrap();
        let other = || {
            let rows = Arc::clone(&rows);
            std::thread::spawn(move || {
                let _own = rows.own("efi-disk-y.raw").unwrap();
                rows.own("efi-disk-x.raw").map(drop)
            })
            .join()
            .unwrap()
        };
        let refused = other().expect_err("two jobs have one name");
        assert!(
            refused.contains("efi-disk-x.raw") && refused.contains("[efi-disk-y.raw]"),
            "{refused}"
        );
        drop(held);
        other().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lock_given_up_a_moment_later_is_taken() {
        let dir = crate::target_dir().join(format!("row-lock-test-{}", crate::unique_id()));
        let first = Rows::new(dir.clone(), "the first run".to_owned());
        let second = Rows::new(dir.clone(), "the second run".to_owned());
        let held = first.own("efi-disk-x.raw").unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                drop(held);
            });
            drop(second.own("efi-disk-x.raw").unwrap());
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The names of `NAMES` that `text`, a source with no white space, joins to the target
    /// directory: written in the call, or held in a variable bound before it.
    fn bare_joins(text: &str) -> Vec<&'static str> {
        const NAMES: [&str; 5] = [
            "\"efi-disk",
            "\"vpn-writes",
            "\"net-try",
            "\"layer-",
            "\"sched-load-{",
        ];
        let mut bare = Vec::new();
        for (at, lead) in text.match_indices("target_dir().join(") {
            let argument = &text[at + lead.len()..];
            let written = argument.strip_prefix("format!(").unwrap_or(argument);
            if let Some(name) = NAMES.iter().find(|n| written.starts_with(*n)) {
                bare.push(*name);
                continue;
            }
            let variable: String = argument
                .trim_start_matches('&')
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if variable.is_empty()
                || !argument.trim_start_matches('&')[variable.len()..].starts_with(')')
            {
                continue;
            }
            let Some(bound) = text[..at].rfind(&format!("let{variable}=")) else {
                continue;
            };
            let value = &text[bound + variable.len() + 4..at];
            let value = value.split(';').next().unwrap_or_default();
            // A name with the number of the run is the run's own.
            if value.contains("unique_id()") {
                continue;
            }
            bare.extend(NAMES.iter().find(|n| value.contains(*n)));
        }
        bare
    }

    #[test]
    fn a_name_held_in_a_variable_is_found() {
        let held = "lettag=1;letesp_name=format!(\"efi-disk-x{tag}.raw\");letesp=target_dir().join(&esp_name);";
        assert_eq!(bare_joins(held), ["\"efi-disk"]);
        let locked = "letesp_name=format!(\"efi-disk-x.raw\");letesp=row_lock::own(&esp_name)?;";
        assert!(bare_joins(locked).is_empty());
        let own =
            "lettag=format!(\"layer-x-{}\",crate::unique_id());letdir=target_dir().join(&tag);";
        assert!(bare_joins(own).is_empty());
    }

    /// Every disk of the loader that a row writes under the target directory comes from `own`.
    #[test]
    fn every_disk_of_a_row_is_locked() {
        let mut folders = vec![crate::root().join("xtask/src")];
        let mut bare = Vec::new();
        while let Some(path) = folders.pop() {
            if path.is_dir() {
                folders.extend(std::fs::read_dir(path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") || path.ends_with("row_lock.rs") {
                continue;
            }
            let text: String = std::fs::read_to_string(&path)
                .unwrap()
                .split_whitespace()
                .collect();
            for name in bare_joins(&text) {
                bare.push(format!("{}: {name}", path.display()));
            }
        }
        assert!(bare.is_empty(), "take these from row_lock::own: {bare:?}");
    }
}
