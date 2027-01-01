// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The descriptions of the data file service this process has written since their last good sync
//! (stafeto#1861). A close that gets no answer of the volume's instance (the service ended, or the
//! description is of an instance before) says EIO for such a description and succeeds for any
//! other. The table is the process's memory: a child of a fork takes a copy, an image after an
//! exec starts with none, and a write of another process that shares the description is not here.
//!
//! A write marks before the request goes and again after the answer, so that a sync of another
//! thread that clears the mark between the two leaves it set.

use crate::FsError;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The places of the table. The service holds at most 128 descriptions for all its clients.
pub const PLACES: usize = 256;

/// The description has a write with no sync after it.
const DIRTY: u64 = 1 << 62;
/// The description was opened with O_SYNC: every write of it is durable when it answers.
const SYNC: u64 = 1 << 63;
const FLAGS: u64 = DIRTY | SYNC;

/// The table of the descriptions with writes. A place holds the handle plus one and the flags, 0
/// when it is free.
pub struct Written {
    places: [AtomicU64; PLACES],
    /// A write found no place: every close from then on counts as one of a written description.
    full: AtomicBool,
}

impl Written {
    pub const fn new() -> Written {
        Written {
            places: [const { AtomicU64::new(0) }; PLACES],
            full: AtomicBool::new(false),
        }
    }

    fn of(&self, handle: u32) -> impl Iterator<Item = &AtomicU64> {
        let key = u64::from(handle) + 1;
        self.places
            .iter()
            .filter(move |place| place.load(Ordering::Acquire) & !FLAGS == key)
    }

    fn claim(&self, value: u64) {
        let claimed = self.places.iter().any(|place| {
            place
                .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        });
        if !claimed {
            self.full.store(true, Ordering::Release);
        }
    }

    /// A new description `handle`: what an earlier one of the number left goes.
    pub fn opened(&self, handle: u32, synchronous: bool) {
        self.of(handle)
            .for_each(|place| place.store(0, Ordering::Release));
        if synchronous {
            self.claim((u64::from(handle) + 1) | SYNC);
        }
    }

    /// A request that changes the file of `handle`. True when this call set the mark.
    pub fn wrote(&self, handle: u32) -> bool {
        if cfg!(feature = "break-posix-close-unmarked") {
            return false;
        }
        let mut found = false;
        let mut set = false;
        for place in self.of(handle) {
            found = true;
            if place.load(Ordering::Acquire) & SYNC == 0 {
                set |= place.fetch_or(DIRTY, Ordering::AcqRel) & DIRTY == 0;
            }
        }
        if !found {
            self.claim((u64::from(handle) + 1) | DIRTY);
            set = true;
        }
        set
    }

    /// Takes the mark of `handle` away and says whether it was there: a sync is about to be sent
    /// (the caller gives the mark back with `wrote` when it fails), or a request that marked
    /// was refused for a description of an instance before, which changed nothing.
    pub fn syncing(&self, handle: u32) -> bool {
        let mut had = false;
        for place in self.of(handle) {
            had |= place.fetch_and(!DIRTY, Ordering::AcqRel) & DIRTY != 0;
        }
        had
    }

    /// The last close of `handle` in this process: whether it has a write with no sync after it.
    pub fn closed(&self, handle: u32) -> bool {
        let mut dirty = self.full.load(Ordering::Acquire);
        for place in self.of(handle) {
            dirty |= place.swap(0, Ordering::AcqRel) & DIRTY != 0;
        }
        dirty
    }
}

impl Default for Written {
    fn default() -> Written {
        Written::new()
    }
}

/// How the CLOSE of a description ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseReply {
    /// The service closed it.
    Done,
    /// Nothing says what became of its writes: no session, the service went before it answered,
    /// the description is of an instance before (STALE), or the service knows no such handle.
    Unknown,
    /// The service closed it and the last sync failed, with this errno.
    Failed(i32),
}

/// What `close` says for a description that ended as `reply`, `dirty` being what `Written::closed`
/// answered. A failure is ENOSPC where there was no room and EIO for anything else.
pub fn close_result(reply: CloseReply, dirty: bool) -> Result<(), FsError> {
    match reply {
        CloseReply::Done => Ok(()),
        CloseReply::Unknown if dirty => Err(FsError::Io),
        CloseReply::Unknown => Ok(()),
        CloseReply::Failed(errno) if errno == crate::data::errno::ENOSPC => Err(FsError::NoSpace),
        CloseReply::Failed(_) => Err(FsError::Io),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_close_is_dirty_after_a_write_and_clean_after_a_sync() {
        let table = Written::new();
        assert!(!table.closed(0));
        table.wrote(0);
        assert!(table.closed(0));
        assert!(!table.closed(0));
        table.wrote(7);
        assert!(table.syncing(7));
        assert!(!table.closed(7));
        table.wrote(7);
        assert!(table.syncing(7));
        table.wrote(7); // the sync failed
        assert!(table.closed(7));
    }

    #[test]
    fn a_synchronous_description_is_never_dirty_and_a_new_one_of_its_number_is_fresh() {
        let table = Written::new();
        table.opened(3, true);
        table.wrote(3);
        assert!(!table.closed(3));
        table.wrote(3);
        table.opened(3, false);
        assert!(!table.closed(3));
    }

    #[test]
    fn a_full_table_counts_every_close_as_written() {
        let table = Written::new();
        for handle in 0..PLACES as u32 {
            table.wrote(handle);
        }
        assert!(!table.closed(1000));
        table.wrote(1000);
        assert!(table.closed(1001));
    }

    #[test]
    fn the_answer_of_a_close() {
        use CloseReply::{Done, Failed, Unknown};
        assert_eq!(close_result(Done, true), Ok(()));
        assert_eq!(close_result(Unknown, false), Ok(()));
        assert_eq!(close_result(Unknown, true), Err(FsError::Io));
        let full = crate::data::errno::ENOSPC;
        assert_eq!(close_result(Failed(full), false), Err(FsError::NoSpace));
        assert_eq!(close_result(Failed(5), false), Err(FsError::Io));
    }
}
