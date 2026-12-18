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
