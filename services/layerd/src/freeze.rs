// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! FREEZE (the layered file system, step C5 part A): the live layer becomes a frozen layer and a
//! new, empty live layer stands on it. The job is the worker thread's: it makes the directory of the
//! new live layer, reads the time from that directory (the clock the data file service stamps files
//! with), writes COMPOSITION under a temporary name, syncs it and renames it over the old one.
//! The rename is the point of commit: a cut before it leaves the old composition and an empty
//! directory that no row names (the next start removes it), a cut after it leaves the new one.
//!
//! The writes themselves are `commit::run`. The loop decides first, under the lock of the
//! changes (`Core::freeze_begin`): BUSY when a
//! description is open for writing in the live layer (WRITERS of the data file service), when a
//! copy up is in work, or when a change job runs. The loop switches the live layer in memory when
//! the worker reports the job (`Core::freeze_done`): no name of the index changes, since the names
//! of the layer that was live keep its number and the layer is frozen now.

use crate::volume::Bulk;

pub use crate::commit::{Ended, Order};

/// What a CANCEL gets when it comes: the worker has not taken the order (`withdrawn`: nothing is
/// done), has ended it (the result), or has it still (the answer comes when it ends).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancel {
    Cancelled,
    Ready((u8, u8)),
    /// The job failed before its commit: nothing was done.
    Failed(u32),
    Later,
}

pub fn cancel_now(withdrawn: bool, ended: Option<Result<(u8, u8), u32>>) -> Cancel {
    match (withdrawn, ended) {
        (_, Some(Ok(done))) => Cancel::Ready(done),
        (_, Some(Err(code))) => Cancel::Failed(code),
        (true, None) => Cancel::Cancelled,
        (false, None) => Cancel::Later,
    }
}

/// The answer to a CANCEL that waited for the end of the job: READY with what is done, or
/// CANCELLED when the job failed before its commit.
pub fn cancel_later(result: Result<(u8, u8), u32>) -> Cancel {
    match result {
        Ok(done) => Cancel::Ready(done),
        Err(_) => Cancel::Cancelled,
    }
}

/// Runs the order of a FREEZE over `bulk` (`commit::run`).
pub fn commit<B: Bulk>(bulk: &mut B, order: &Order) -> Ended {
    crate::commit::run(bulk, order)
}
