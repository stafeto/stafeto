// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The check of the probe images (feature `check-retries`) for a loop that
//! asks again while the entries of its thread are deferred: a requested entry
//! cannot run there, the kernel ends every send and receive at once with
//! INTERRUPTED, and the loop spins at its level. A thread that gets
//! INTERRUPTED `LIMIT` times under a deferral it never leaves, with no send or
//! receive between that ended otherwise, panics.

use abi::Error;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

const LIMIT: u32 = 1000;

/// The count of each thread, by the page of its message buffer. Two threads
/// that share a place add up, and a call of either that ends otherwise starts
/// the count again.
static COUNTS: [AtomicU32; 64] = [const { AtomicU32::new(0) }; 64];

fn count() -> &'static AtomicU32 {
    &COUNTS[(crate::msgbuf::address() >> 12) % COUNTS.len()]
}

/// After a send or a receive that waits.
pub(crate) fn note<T>(result: &Result<T, Error>) {
    if !matches!(result, Err(Error::Interrupted)) {
        count().store(0, Relaxed);
    } else if crate::upcall::entries_deferred() && count().fetch_add(1, Relaxed) + 1 == LIMIT {
        panic!("a call was asked again {LIMIT} times under deferred entries");
    }
}

/// After a deferral ended one of its levels: a thread with none left may run
/// its handler, so the count starts again.
pub(crate) fn resumed() {
    if count().load(Relaxed) != 0 && !crate::upcall::entries_deferred() {
        count().store(0, Relaxed);
    }
}
