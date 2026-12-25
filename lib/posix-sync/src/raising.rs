// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! When the holder of a lock of the layer is at the ceiling of the process.
//!
//! The locks of the layer raise their holder to the ceiling so that no
//! application thread of a level between delays it (immediate ceiling). A
//! process with one thread has no such thread: nobody else can take the lock
//! or run between the holder and its release, so the two calls of the kernel
//! of a section (up, down) buy nothing. The process is `solo` until its first
//! `pthread_create` (`second_thread`), and a section that stands at that
//! moment is lifted there, once, since the thread it made may wait for its
//! lock. The functions here decide; the caller of `lib.rs` makes the calls.
//!
//! The state that decides is whether the thread is in a section (its count of
//! raising locks, `flag::RAISED_MASK`, kept in every case so that the nesting and
//! the reading of other code do not depend on `solo`, is not 0, or it holds the
//! lock of a bucket) and `solo`, which only goes from true to false. A thread is at
//! the ceiling exactly when it is in a section and the process is not `solo`. The
//! functions take those facts and no flag, so that the host tests (`xtask`) run them.

/// The first lock of a section is taken (`in_section` before it): the thread goes to the ceiling
/// when the process has more than its thread.
pub(crate) fn lifts_at_enter(in_section: bool, solo: bool, ceiling: u8) -> bool {
    !in_section && ceiling != 0 && !solo
}

/// The last lock of a section is let go (`last`: the count was one): the thread goes back to its
/// level when it was lifted, that is when the process is not `solo`.
pub(crate) fn lowers_at_leave(last: bool, solo: bool, ceiling: u8) -> bool {
    last && ceiling != 0 && !solo
}

/// The process gets its second thread (`in_section` of the creator, the only thread so far): a
/// section that stands is lifted now, since a lock that began with no rival has one from here.
pub(crate) fn lifts_at_second_thread(in_section: bool, ceiling: u8) -> bool {
    ceiling != 0 && in_section
}

/// Whether a thread in a section (`in_section`) runs at the ceiling for it, so that a change of
/// its level waits for the section's end.
pub(crate) fn at_ceiling(in_section: bool, solo: bool) -> bool {
    !solo && in_section
}

/// What the two sides of a change of a level touch: the thread that leaves a section of the
/// layer, and a thread that changes that thread's level from outside. Each side writes its word
/// (the mark of the section, the new level), passes a fence, and reads the other's word, so that
/// one of the two sees the other whatever order the processors give the accesses. A side that has
/// set a level looks again: the other may have written since it read, and have set its level
/// before this one's call landed. Both look at one counter of the changes from outside.
///
/// The kernel applies a level for a thread of another CPU later, when that CPU serves the ask; a
/// level the thread gives itself cancels an ask not yet served, so that the last call stands.
pub trait Levels {
    /// A sequentially consistent fence.
    fn fence(&mut self);
    /// Whether the thread runs at the ceiling for a section (`at_ceiling`).
    fn inside(&mut self) -> bool;
    /// The level the thread ought to run at outside its sections.
    fn own(&mut self) -> u8;
    /// The count of the changes of a level from outside.
    fn changes(&mut self) -> u32;
    /// Counts one.
    fn changed(&mut self);
    /// The ceiling of the process.
    fn ceiling(&mut self) -> u8;
    /// Sets the level of the thread, by a call of the kernel.
    fn set(&mut self, level: u8);
}

/// The side of the thread that leaves: it has taken the mark of its section off. The call that
/// sets the level orders the second read of the counter after whatever the other side wrote
/// before its own call.
///
/// Every unlock of the layer of a thread that was lifted comes here, so the pass with no change
/// from outside stands in line (a fence, two loads of the counter and one branch beside the call
/// that sets the level), and the passes after a change stand in a function of their own.
#[inline(always)]
pub(crate) fn leave<L: Levels>(levels: &mut L) {
    levels.fence();
    let seen = levels.changes();
    let level = levels.own();
    levels.set(level);
    let again = levels.changes();
    if again != seen {
        look_again(levels, again);
    }
}

/// The side that leaves, after a change from outside came between its two looks at the counter.
#[cold]
#[inline(never)]
fn look_again<L: Levels>(levels: &mut L, mut seen: u32) {
    loop {
        let level = levels.own();
        levels.set(level);
        let again = levels.changes();
        if again == seen {
            return;
        }
        seen = again;
    }
}

/// The side that changes the level from outside: it has written the new level. A thread in a
/// section takes it at the section's end. A thread that entered a section while the change was
/// made goes back to the ceiling, and one that left it meanwhile gets its level again.
pub(crate) fn settle<L: Levels>(levels: &mut L) {
    levels.changed();
    levels.fence();
    if levels.inside() {
        return;
    }
    loop {
        let seen = levels.changes();
        let level = levels.own();
        levels.set(level);
        levels.fence();
        if levels.inside() {
            let ceiling = levels.ceiling();
            levels.set(ceiling);
            levels.fence();
            if levels.inside() {
                return;
            }
        } else if levels.changes() == seen {
            return;
        }
    }
}

#[cfg(test)]
#[path = "raising_model.rs"]
mod model;

#[cfg(test)]
mod tests {
    use super::*;

    /// One thread and the calls of the kernel it would have made: the same functions as the
    /// layer's, over a count and a level.
    struct Thread {
        count: u32,
        solo: bool,
        level: u8,
        base: u8,
        calls: u32,
    }

    const CEILING: u8 = 9;

    impl Thread {
        fn new() -> Self {
            Thread {
                count: 0,
                solo: true,
                level: 5,
                base: 5,
                calls: 0,
            }
        }
        fn enter(&mut self) {
            let before = self.count;
            self.count += 1;
            if lifts_at_enter(before != 0, self.solo, CEILING) {
                self.level = CEILING;
                self.calls += 1;
            }
        }
        fn leave(&mut self) {
            let before = self.count;
            self.count -= 1;
            if lowers_at_leave(before == 1, self.solo, CEILING) {
                self.level = self.base;
                self.calls += 1;
            }
        }
        fn second_thread(&mut self) {
            if core::mem::replace(&mut self.solo, false)
                && lifts_at_second_thread(self.count != 0, CEILING)
            {
                self.level = CEILING;
                self.calls += 1;
            }
        }
        /// What a rival would find: the holder must stand at the ceiling whenever a second
        /// thread exists and a section is open.
        fn exposed(&self) -> bool {
            !self.solo && self.count != 0 && self.level != CEILING
        }
    }

    #[test]
    fn a_process_with_one_thread_makes_no_call_for_a_section() {
        let mut t = Thread::new();
        for _ in 0..10 {
            t.enter();
            t.enter();
            t.leave();
            t.leave();
        }
        assert_eq!((t.calls, t.level, t.count), (0, 5, 0));
    }

    #[test]
    fn a_process_with_a_second_thread_makes_two_calls_for_a_section_and_one_for_a_nest() {
        let mut t = Thread::new();
        t.second_thread();
        t.enter();
        assert!(!t.exposed());
        t.enter();
        t.leave();
        t.leave();
        assert_eq!((t.calls, t.level), (2, 5));
    }

    #[test]
    fn a_section_that_stands_when_the_second_thread_comes_is_lifted_and_lowered_once() {
        let mut t = Thread::new();
        t.enter();
        assert_eq!(t.calls, 0);
        t.second_thread();
        assert!(
            !t.exposed(),
            "the holder is at the ceiling for the new thread"
        );
        t.enter();
        t.leave();
        assert!(!t.exposed(), "a nest inside it stays lifted");
        t.leave();
        assert_eq!((t.calls, t.level, t.count), (2, 5, 0));
    }

    #[test]
    fn a_second_thread_made_outside_a_section_lifts_nothing() {
        let mut t = Thread::new();
        t.second_thread();
        assert_eq!(t.calls, 0);
        t.second_thread();
        assert_eq!(t.calls, 0, "the process is never solo again");
    }

    #[test]
    fn a_change_of_level_waits_for_a_section_only_when_the_thread_is_at_the_ceiling() {
        assert!(!at_ceiling(true, true), "solo: the section lifted nothing");
        assert!(at_ceiling(true, false));
        assert!(!at_ceiling(false, false));
    }

    #[test]
    fn a_process_with_no_ceiling_never_calls() {
        assert!(!lifts_at_enter(false, false, 0));
        assert!(!lowers_at_leave(true, false, 0));
        assert!(!lifts_at_second_thread(true, 0));
    }
}
