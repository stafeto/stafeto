// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The descriptions of the data file service this process has written since their last good sync
//! (stafeto#1861). A close that gets no answer of the volume's instance (the service ended, or the
//! description is of an instance before) says EIO for such a description and succeeds for any
//! other. The table is the process's memory: a child of a fork takes a copy, an image after an
//! exec starts with none, and a write of another process that shares the description is not here.
//!
//! A handle of the service is never 0 (its high half is the instance's epoch).
//!
//! A write marks before the request goes and again after the answer, so that a sync of another
//! thread that clears the mark between the two leaves it set.

use crate::FsError;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// The places of the table: the descriptions the service holds for all its clients at most.
pub const PLACES: usize = 128;

/// The table of the descriptions with writes. The layer client has few pages of a program, so a
/// place is the handle (0 when it is free: no handle of the service is 0) and two bits.
pub struct Written {
    handles: [AtomicU32; PLACES],
    /// The description has a write with no sync after it.
    dirty: Bits,
    /// The description was opened with O_SYNC: every write of it is durable when it answers.
    synchronous: Bits,
    /// A write found no place: every close from then on counts as one of a written description.
    full: AtomicBool,
}

/// A bit for each place.
struct Bits([AtomicU64; PLACES / 64]);

impl Bits {
    const fn new() -> Bits {
        Bits([const { AtomicU64::new(0) }; PLACES / 64])
    }

    fn get(&self, at: usize) -> bool {
        self.0[at / 64].load(Ordering::Acquire) & (1 << (at % 64)) != 0
    }

    /// Sets the bit; true when it was clear.
    fn set(&self, at: usize) -> bool {
        self.0[at / 64].fetch_or(1 << (at % 64), Ordering::AcqRel) & (1 << (at % 64)) == 0
    }

    /// Clears the bit; true when it was set.
    fn clear(&self, at: usize) -> bool {
        self.0[at / 64].fetch_and(!(1 << (at % 64)), Ordering::AcqRel) & (1 << (at % 64)) != 0
    }
}

impl Written {
    pub const fn new() -> Written {
        Written {
            handles: [const { AtomicU32::new(0) }; PLACES],
            dirty: Bits::new(),
            synchronous: Bits::new(),
            full: AtomicBool::new(false),
        }
    }

    /// The places of `handle` (two threads that wrote at once may have taken two).
    fn of(&self, handle: u32) -> impl Iterator<Item = usize> {
        (0..PLACES).filter(move |&at| self.handles[at].load(Ordering::Acquire) == handle)
    }

    /// A free place for `handle`.
    fn claim(&self, handle: u32) -> Option<usize> {
        let at = self.handles.iter().position(|place| {
            place
                .compare_exchange(0, handle, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        });
        if at.is_none() {
            self.full.store(true, Ordering::Release);
        }
        at
    }

    /// Frees the place `at`; true when it had a write with no sync after it.
    fn free(&self, at: usize) -> bool {
        let dirty = self.dirty.clear(at);
        self.synchronous.clear(at);
        self.handles[at].store(0, Ordering::Release);
        dirty
    }

    /// A new description `handle`: what an earlier one of the number left goes.
    #[inline(never)]
    pub fn opened(&self, handle: u32, synchronous: bool) {
        for at in self.of(handle) {
            self.free(at);
        }
        if synchronous && let Some(at) = self.claim(handle) {
            self.synchronous.set(at);
        }
    }

    /// A request that changes the file of `handle`. True when this call set the mark.
    #[inline(never)]
    pub fn wrote(&self, handle: u32) -> bool {
        if cfg!(feature = "break-posix-close-unmarked") {
            return false;
        }
        let mut found = false;
        let mut set = false;
        for at in self.of(handle) {
            found = true;
            set |= !self.synchronous.get(at) && self.dirty.set(at);
        }
        if !found && let Some(at) = self.claim(handle) {
            self.dirty.set(at);
            set = true;
        }
        set
    }

    /// Takes the mark of `handle` away and says whether it was there: a sync is about to be sent
    /// (the caller gives the mark back with `wrote` when it fails), or a request that marked
    /// was refused for a description of an instance before, which changed nothing.
    #[inline(never)]
    pub fn syncing(&self, handle: u32) -> bool {
        let mut had = false;
        for at in self.of(handle) {
            had |= self.dirty.clear(at);
        }
        had
    }

    /// The last close of `handle` in this process: whether it has a write with no sync after it.
    #[inline(never)]
    pub fn closed(&self, handle: u32) -> bool {
        let mut dirty = self.full.load(Ordering::Acquire);
        for at in self.of(handle) {
            dirty |= self.free(at);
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
        assert!(!table.closed(1));
        table.wrote(1);
        assert!(table.closed(1));
        assert!(!table.closed(1));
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
        for handle in 1..=PLACES as u32 {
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
