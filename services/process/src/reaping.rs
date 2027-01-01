// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The places the loop and the reaper thread pass image objects through
//! (reaper.rs makes the calls): one place for each entry of the table of
//! images. The loop gives a place a raw handle, the level of the process that
//! freed it (read by a deliberate break alone) and the record it is for, and
//! tells the thread (a bit of the place). The objects one process let go of carry
//! its number, which is never used again: the account of the process holds the
//! pages of them all, so the last of them to close waits for the pages, if
//! the end of the process waits for any of them. The thread
//! takes the handle, closes it and sets `done`; the loop takes the place back
//! (`take`). The logic is here with no kernel call in it, so that the host
//! tests it.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};

pub struct Place {
    /// The place is given and not taken yet.
    used: AtomicBool,
    /// The raw handle of the object, 0 once the thread took it.
    handle: AtomicU64,
    /// The number of the process that let go of the object.
    number: AtomicU64,
    /// The handle of the process whose end waits for the object (0 for none):
    /// its memory account is what the thread watches after the close.
    child: AtomicU64,
    level: AtomicU8,
    record: AtomicU16,
    /// The object is for the exit of the record: the loop reports its end
    /// when the last of its objects is back.
    exit: AtomicBool,
    done: AtomicBool,
}

impl Place {
    const fn new() -> Place {
        Place {
            used: AtomicBool::new(false),
            handle: AtomicU64::new(0),
            number: AtomicU64::new(0),
            child: AtomicU64::new(0),
            level: AtomicU8::new(1),
            record: AtomicU16::new(0),
            exit: AtomicBool::new(false),
            done: AtomicBool::new(false),
        }
    }
}

/// What a place holds for the thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Work {
    pub handle: u64,
    pub level: u8,
}

pub struct Places<const N: usize> {
    places: [Place; N],
}

impl<const N: usize> Places<N> {
    pub const fn new() -> Places<N> {
        Places {
            places: [const { Place::new() }; N],
        }
    }

    /// Gives a free place the object `handle` for `record`, which the process of
    /// `number` let go of at `level` (at least 1), and whose
    /// handle is `child` for an object its end waits for (`exit`); the place,
    /// which the thread is to be told. None when no place is free. Once one
    /// object of a process is for its end, all of that process that are here
    /// are (`exits` counts them).
    #[allow(clippy::too_many_arguments)]
    pub fn give(
        &self,
        handle: u64,
        number: u64,
        child: u64,
        level: u8,
        record: usize,
        exit: bool,
    ) -> Option<usize> {
        let at = self.places.iter().position(|p| {
            p.used
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })?;
        let p = &self.places[at];
        // Deliberate breakage `break-reaper-number-zero`: an object no end
        // waits for is not named.
        let number = if cfg!(feature = "break-reaper-number-zero") && !exit {
            0
        } else {
            number
        };
        p.done.store(false, Ordering::Release);
        p.number.store(number, Ordering::Release);
        p.child.store(child, Ordering::Release);
        p.level.store(level.max(1), Ordering::Release);
        p.record.store(record as u16, Ordering::Release);
        p.exit.store(exit, Ordering::Release);
        p.handle.store(handle, Ordering::Release);
        // Deliberate breakage `break-reaper-wait-exit-only`: each object keeps
        // what it was given with.
        if !cfg!(feature = "break-reaper-wait-exit-only") {
            self.join(at, number);
        }
        Some(at)
    }

    /// Brings the places of the process of `number` to one answer about its
    /// end, after `at` was given.
    fn join(&self, at: usize, number: u64) {
        let same = |p: &Place| {
            p.used.load(Ordering::Acquire) && p.number.load(Ordering::Acquire) == number
        };
        let Some(ending) = self
            .places
            .iter()
            .find(|p| same(p) && p.exit.load(Ordering::Acquire))
        else {
            return;
        };
        let (child, record) = (
            ending.child.load(Ordering::Acquire),
            ending.record.load(Ordering::Acquire),
        );
        debug_assert!(same(&self.places[at]));
        for p in self.places.iter().filter(|p| same(p)) {
            p.child.store(child, Ordering::Release);
            p.record.store(record, Ordering::Release);
            p.exit.store(true, Ordering::Release);
        }
    }

    /// The end of the record in `record`: the process of `number`, whose handle
    /// is `child`, waits for every object of it that is here, given before now.
    /// The end may come with no object of its own to give.
    pub fn end(&self, number: u64, child: u64, record: usize) {
        // Deliberate breakage `break-reaper-end-joins-nothing`: the end waits
        // only for what it gives itself.
        if cfg!(feature = "break-reaper-end-joins-nothing") {
            return;
        }
        for p in self.places.iter().filter(|p| {
            p.used.load(Ordering::Acquire) && p.number.load(Ordering::Acquire) == number
        }) {
            p.child.store(child, Ordering::Release);
            p.record.store(record as u16, Ordering::Release);
            p.exit.store(true, Ordering::Release);
        }
    }

    /// Whether an object given for a higher level than that of `place` is here
    /// and not taken by the thread: the wait for the pages of `place` would hold
    /// its release.
    pub fn higher_open(&self, place: usize) -> bool {
        // Deliberate breakage `break-reaper-no-higher`.
        if cfg!(feature = "break-reaper-no-higher") {
            return false;
        }
        let own = self.places[place].level.load(Ordering::Acquire);
        self.places.iter().any(|p| {
            p.used.load(Ordering::Acquire)
                && p.handle.load(Ordering::Acquire) != 0
                && p.level.load(Ordering::Acquire) > own
        })
    }

    /// Marks every place in use as closed: the thread is gone, and the loop
    /// closed what it had not taken. A place the thread had taken is closed by
    /// the kernel with the thread, and no end waits for it.
    pub fn finish_all(&self) {
        // Deliberate breakage `break-reaper-keeps-taken`.
        if cfg!(feature = "break-reaper-keeps-taken") {
            return;
        }
        for (at, p) in self.places.iter().enumerate() {
            if p.used.load(Ordering::Acquire) {
                self.finish(at);
            }
        }
    }

    /// The handle of the process of `place` (0 when no end waits for an object
    /// of that process): read after `another_open`, since an object given in
    /// between may have brought the end.
    pub fn child(&self, place: usize) -> u64 {
        self.places[place].child.load(Ordering::Acquire)
    }

    /// The places of `record` not taken yet whose end waits for them.
    pub fn exits(&self, record: usize) -> usize {
        self.places
            .iter()
            .filter(|p| {
                p.used.load(Ordering::Acquire)
                    && p.exit.load(Ordering::Acquire)
                    && usize::from(p.record.load(Ordering::Acquire)) == record
            })
            .count()
    }

    /// The thread could not be told: the place is free again and the handle
    /// comes back.
    pub fn undo(&self, place: usize) -> u64 {
        let p = &self.places[place];
        let handle = p.handle.swap(0, Ordering::AcqRel);
        p.used.store(false, Ordering::Release);
        handle
    }

    /// The thread takes the object of `place`; None when it holds none (a
    /// notice of a place that was done or never given).
    pub fn start(&self, place: usize) -> Option<Work> {
        let p = self.places.get(place)?;
        let handle = p.handle.swap(0, Ordering::AcqRel);
        if handle == 0 {
            return None;
        }
        Some(Work {
            handle,
            level: p.level.load(Ordering::Acquire),
        })
    }

    /// The thread closed the object of `place`.
    pub fn finish(&self, place: usize) {
        self.places[place].done.store(true, Ordering::Release);
    }

    /// A place the thread is done with: the record it was given for and whether
    /// its end waits for it; the place is free again. None when no place is done.
    pub fn take(&self) -> Option<(usize, bool)> {
        for p in &self.places {
            if p.used.load(Ordering::Acquire) && p.done.load(Ordering::Acquire) {
                let taken = (
                    usize::from(p.record.load(Ordering::Acquire)),
                    p.exit.load(Ordering::Acquire),
                );
                p.done.store(false, Ordering::Relaxed);
                p.used.store(false, Ordering::Release);
                return Some(taken);
            }
        }
        None
    }

    /// Whether a place is done and not taken.
    pub fn waiting(&self) -> bool {
        self.places
            .iter()
            .any(|p| p.used.load(Ordering::Acquire) && p.done.load(Ordering::Acquire))
    }

    /// Whether another place of the process of `place` is given and not closed
    /// yet: only the last object of a process waits for its pages.
    pub fn another_open(&self, place: usize) -> bool {
        let number = self.places[place].number.load(Ordering::Acquire);
        self.places.iter().enumerate().any(|(i, p)| {
            i != place
                && p.used.load(Ordering::Acquire)
                && p.handle.load(Ordering::Acquire) != 0
                && p.number.load(Ordering::Acquire) == number
        })
    }

    /// Takes the object of every place given and not closed (the thread is gone):
    /// each is `(place, handle)`, and the caller closes it and calls `finish`.
    pub fn open(&self) -> impl Iterator<Item = (usize, u64)> + '_ {
        self.places.iter().enumerate().filter_map(|(i, p)| {
            if !p.used.load(Ordering::Acquire) {
                return None;
            }
            let handle = p.handle.swap(0, Ordering::AcqRel);
            (handle != 0).then_some((i, handle))
        })
    }
}

impl<const N: usize> Default for Places<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_goes_from_the_loop_to_the_thread_and_back() {
        let places = Places::<4>::new();
        let at = places.give(7, 40, 99, 28, 3, true).unwrap();
        assert!(places.take().is_none(), "not done yet");
        assert_eq!(
            places.start(at),
            Some(Work {
                handle: 7,
                level: 28
            })
        );
        assert_eq!(places.child(at), 99);
        assert_eq!(places.start(at), None, "a second notice finds nothing");
        places.finish(at);
        assert!(places.waiting());
        assert_eq!(places.take(), Some((3, true)));
        assert!(!places.waiting());
        assert!(places.take().is_none());
        // The place is free again.
        assert!(places.give(8, 41, 0, 1, 0, false).is_some());
    }

    #[test]
    fn the_places_run_out_and_a_failed_tell_gives_the_handle_back() {
        let places = Places::<2>::new();
        let a = places.give(1, 40, 5, 10, 0, true).unwrap();
        let b = places.give(2, 40, 5, 20, 1, true).unwrap();
        assert!(places.give(3, 40, 5, 30, 2, true).is_none());
        assert_eq!(places.undo(b), 2);
        assert!(places.give(3, 40, 5, 30, 2, true).is_some());
        assert_eq!(places.undo(a), 1);
    }

    #[test]
    fn the_last_object_of_a_process() {
        let places = Places::<4>::new();
        let a = places.give(1, 40, 5, 10, 0, true).unwrap();
        let b = places.give(2, 40, 5, 28, 0, true).unwrap();
        let c = places.give(3, 41, 6, 20, 1, true).unwrap();
        assert!(places.another_open(a), "b is open for the same process");
        assert!(!places.another_open(c));
        places.start(b).unwrap();
        assert!(!places.another_open(a), "b is being closed");
    }

    /// An aborted load gives an object that no end waits for, and the end of
    /// the process gives another: whichever closes last waits, in both orders
    /// of the giving and of the closing.
    #[test]
    fn the_last_object_of_a_process_waits_once_any_was_for_its_end() {
        for exit_first in [false, true] {
            for order in [[0, 1], [1, 0]] {
                let places = Places::<4>::new();
                // Another process has an object here, which none of this joins.
                let other = places.give(9, 50, 0, 10, 3, false).unwrap();
                let give = |exit: bool| {
                    let child = if exit { 99 } else { 0 };
                    places.give(1, 40, child, 10, 2, exit).unwrap()
                };
                let given = [give(exit_first), give(!exit_first)];
                assert_eq!(places.exits(2), 2, "both count for the end");
                assert_eq!(places.exits(3), 0);
                let [first, last] = order.map(|i| given[i]);
                places.start(first).unwrap();
                assert!(places.another_open(first), "the other is to be closed");
                places.finish(first);
                places.start(last).unwrap();
                assert!(!places.another_open(last));
                assert_eq!(places.child(last), 99, "the last one waits");
                places.finish(last);
                assert_eq!(places.take(), Some((2, true)));
                assert_eq!(places.take(), Some((2, true)));
                assert_eq!(places.start(other).map(|w| w.handle), Some(9));
                assert_eq!(places.child(other), 0);
            }
        }
    }

    /// A load that ends with its process gives its objects with no end to
    /// wait for them; the end of the process then gives none, and must still
    /// wait for those.
    #[test]
    fn an_end_waits_for_the_objects_given_before_it() {
        let places = Places::<4>::new();
        let other = places.give(9, 50, 0, 10, 3, false).unwrap();
        let at = places.give(1, 40, 0, 10, 2, false).unwrap();
        places.end(40, 99, 2);
        assert_eq!(places.exits(2), 1);
        assert_eq!(places.exits(3), 0);
        places.start(at).unwrap();
        assert!(!places.another_open(at));
        assert_eq!(places.child(at), 99, "the last one waits");
        places.finish(at);
        assert_eq!(places.take(), Some((2, true)));
        assert_eq!(places.start(other).map(|w| w.handle), Some(9));
        assert_eq!(places.child(other), 0);
    }

    /// The wait for the pages of a low process ends when a higher one has an
    /// object to close.
    #[test]
    fn a_higher_object_is_seen_by_the_lower_one() {
        let places = Places::<4>::new();
        let low = places.give(1, 40, 99, 10, 2, true).unwrap();
        places.start(low).unwrap();
        assert!(!places.higher_open(low));
        let equal = places.give(2, 41, 98, 10, 3, true).unwrap();
        assert!(!places.higher_open(low));
        let high = places.give(3, 42, 97, 20, 1, true).unwrap();
        assert!(places.higher_open(low));
        assert!(!places.higher_open(high));
        places.start(high).unwrap();
        assert!(!places.higher_open(low), "closed or being closed");
        let _ = equal;
    }

    /// A thread that ended in the middle of a close leaves no end waiting.
    #[test]
    fn a_place_the_thread_had_taken_is_finished_when_it_is_gone() {
        let places = Places::<4>::new();
        let taken = places.give(1, 40, 99, 10, 2, true).unwrap();
        let given = places.give(2, 40, 99, 10, 2, true).unwrap();
        places.start(taken).unwrap();
        assert_eq!(places.open().collect::<Vec<_>>(), [(given, 2)]);
        places.finish_all();
        assert_eq!(places.take(), Some((2, true)));
        assert_eq!(places.take(), Some((2, true)));
        assert_eq!(places.exits(2), 0);
    }

    #[test]
    fn the_objects_of_a_thread_that_is_gone_are_taken_for_the_loop_to_close() {
        let places = Places::<4>::new();
        places.give(1, 40, 5, 10, 0, true).unwrap();
        let b = places.give(2, 40, 5, 28, 0, true).unwrap();
        places.start(b).unwrap();
        let open: Vec<(usize, u64)> = places.open().collect();
        assert_eq!(open, vec![(0, 1)]);
        assert_eq!(places.open().count(), 0, "taken once");
    }
}
