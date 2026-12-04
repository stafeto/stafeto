// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The memory of the volumes that the host tests make.
//!
//! A `Fs` borrows its `Storage` for `'static`, and the tests used to leak one for every volume they
//! attached. A test that cuts the power at every sector of a long operation attaches a volume for
//! each cut and each way the cache survives, so the leaks add up: every `Storage` is written up
//! to the blocks of the metadata cache by `datafs_setup` (about 650 KiB, more where the cache is
//! on), and a test of 20,000 attaches held gigabytes that no test ever read again.
//!
//! `take` hands out a `Storage` and `scope` takes back all the `Storage`s that were handed out
//! inside it, to be handed out again (`datafs_setup` clears all but the cache blocks, which hold a
//! stamp that says whether a block is there, so a reused `Storage` is as good as a new one). Only a
//! loop body whose volumes all end inside it may be a scope. The environment variable
//! `DATAFS_STORAGE_POOL=0` turns the reuse off (a `Storage` for every attach, as before), and
//! `DATAFS_STORAGE_REPORT=1` prints, at the end of a test that calls `report`, how many volumes
//! the test attached, how many `Storage`s it made and the resident size of the process.

use crate::fs::Storage;
use std::boxed::Box;
use std::cell::RefCell;
use std::vec::Vec;

#[derive(Default)]
struct Pool {
    /// The `Storage`s handed back, ready to be handed out again.
    free: Vec<*mut Storage>,
    /// The `Storage`s handed out and not yet taken back, in the order they were handed out.
    out: Vec<*mut Storage>,
    /// The volumes attached and the `Storage`s made for them.
    taken: u64,
    made: u64,
}

thread_local! {
    static POOL: RefCell<Pool> = RefCell::new(Pool::default());
}

fn reuse() -> bool {
    !std::env::var("DATAFS_STORAGE_POOL").is_ok_and(|v| v == "0")
}

/// A `Storage` for a volume, from the pool when one is free.
pub(crate) fn take() -> &'static mut Storage {
    let reuse = reuse();
    POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        pool.taken += 1;
        let at = match reuse.then(|| pool.free.pop()).flatten() {
            Some(at) => at,
            None => {
                pool.made += 1;
                Box::into_raw(Storage::boxed())
            }
        };
        pool.out.push(at);
        // SAFETY: `at` came from `Box::into_raw` and is out of the pool: nobody else holds it, and
        // `scope` takes it back only after the volume that holds it has ended.
        unsafe { &mut *at }
    })
}

/// Runs `body`, then takes back every `Storage` handed out inside it. Every volume made inside must
/// have ended when `body` returns.
pub(crate) fn scope<T>(body: impl FnOnce() -> T) -> T {
    let mark = POOL.with(|pool| pool.borrow().out.len());
    let result = body();
    let reuse = reuse();
    POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let back: Vec<*mut Storage> = pool.out.drain(mark..).collect();
        if reuse {
            pool.free.extend(back);
        }
    });
    result
}

/// With `DATAFS_STORAGE_REPORT=1`: the volumes this test attached, the `Storage`s it made and the
/// resident size of the process, in one line.
pub(crate) fn report(test: &str) {
    if std::env::var_os("DATAFS_STORAGE_REPORT").is_none() {
        return;
    }
    let (taken, made) = POOL.with(|pool| {
        let pool = pool.borrow();
        (pool.taken, pool.made)
    });
    let rss = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|t| t.trim().parse::<u64>().ok())
        .unwrap_or(0);
    std::println!(
        "storage report: {test}: {taken} volumes attached, {made} Storages made ({} MiB asked), {} MiB resident at the end",
        (made * crate::fs::STORAGE_BYTES as u64) >> 20,
        rss >> 10
    );
}
