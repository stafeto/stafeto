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

/// What the loop looks at to decide whether the worker thread stands at the level of the programs
/// (`worker::press`): the thread has no budget and stands below them, so every client that waits
/// for its work lends it the level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waits {
    /// A program waits for a copy up (a WAIT is held).
    pub copy: bool,
    /// The table of the copies is full, or the counter of numbers waits for a write.
    pub copies_full: bool,
    pub counter: bool,
    /// A change job waits for the lock while a write of COMPOSITION holds it.
    pub change_lock: bool,
    /// A client waits for the write of COMPOSITION of its FREEZE, ROLLBACK or REMOVE: the order is
    /// ordered or at the thread.
    pub order: bool,
    /// An order waits in the queue for its turn (`queue`): the client holds its place and the
    /// service starts the order when the write or the job in the way ends, so the worker stands
    /// at the level of the programs for the whole wait.
    pub queued: bool,
    /// A write of COMPOSITION that the hasher asked for (a seal, the flags of a check, the counter
    /// of numbers, a drop, the raise of the root) is ordered or at the thread: the job of the
    /// hasher goes on only when the write has ended, and a seal ends with it.
    pub commit: bool,
}

impl Waits {
    /// Whether the worker is to stand at the level of the programs. The break
    /// `break-layerd-freeze-unpressed` leaves out the clients that wait for an order.
    pub fn press(self) -> bool {
        let order = self.order && !cfg!(feature = "break-layerd-freeze-unpressed");
        let commit = self.commit && !cfg!(feature = "break-layerd-seal-commit-unpressed");
        self.copy
            || self.copies_full
            || self.counter
            || self.change_lock
            || order
            || commit
            || self.queued
    }
}

#[cfg(test)]
mod tests {
    use super::Waits;

    #[test]
    fn nobody_waiting_leaves_the_worker_low() {
        assert!(!Waits::default().press());
    }

    #[cfg(not(feature = "break-layerd-freeze-unpressed"))]
    #[test]
    fn a_freeze_order_with_no_other_waiter_presses_the_worker() {
        let freeze = Waits {
            order: true,
            ..Waits::default()
        };
        assert!(freeze.press());
    }

    #[cfg(not(feature = "break-layerd-seal-commit-unpressed"))]
    #[test]
    fn a_commit_alone_presses_the_worker_and_its_end_lowers_it() {
        let commit = Waits {
            commit: true,
            ..Waits::default()
        };
        assert!(commit.press());
        // The write has ended and nothing else waits: the worker goes down again.
        assert!(!Waits::default().press());
    }

    #[test]
    fn an_order_in_the_queue_presses_the_worker_until_it_starts() {
        let queued = Waits {
            queued: true,
            ..Waits::default()
        };
        assert!(queued.press());
        assert!(!Waits::default().press());
    }

    #[test]
    fn each_other_waiter_presses_the_worker() {
        for waits in [
            Waits {
                copy: true,
                ..Waits::default()
            },
            Waits {
                copies_full: true,
                ..Waits::default()
            },
            Waits {
                counter: true,
                ..Waits::default()
            },
            Waits {
                change_lock: true,
                ..Waits::default()
            },
        ] {
            assert!(waits.press(), "{waits:?}");
        }
    }
}
