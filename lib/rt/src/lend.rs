// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Lending a level to a thread that works for requests (the levels map of stafeto#752, 4.3).
//!
//! A thread of a service that has no deadline of its own (a worker, a hasher, the loop between two
//! requests) stands at its base level, the floor of the services. The work queued for it came from
//! requests, and each request has the level of its client (`Request::level`). While work is
//! queued, the thread runs at the highest level among the requests it serves, and it goes back to
//! the base when the queue is empty. The kernel does this for a request that is being served
//! (the receiver is raised to the level of its client when it takes the request); `Lend` does it
//! for the work a service queues inside itself.
//!
//! `Lend` counts the levels of the queued work: `add(level)` when a piece of work is queued,
//! `remove(level)` when it ends. A count for each level 1 to 63 and a mask of 64 bits give the
//! highest level in one `clz`. The level of the thread changes only when the highest level
//! changes (`add` and `remove` return the new level then, and nothing otherwise), never above the
//! ceiling of the process of the thread, and never below the base. The counts have one owner: the
//! thread that queues and ends the work (the loop of the service). `Lend::apply` makes the call
//! `thread_set_priority`.
//!
//! Rules for the users of `Lend`:
//! - The thread is created at its base level, the base given to `Lend::new` (`verify` reads it
//!   back); `applied` starts there.
//! - The ceiling given to `Lend::new` is the ceiling of the record of the process (the service
//!   takes it from the row of `lib/levels` that init also takes the record from, and a host test of
//!   xtask holds the two equal). A change the kernel refuses lowers the ceiling to the level below
//!   it (`apply`), so a ceiling that is too high costs one refused call and no more.
//! - A change the kernel refused stays pending (`pending`). The owner calls `apply` in every step
//!   of its loop while `pending()` is set, so a thread is never left lower than the work it serves
//!   for longer than one step, with no `add` or `remove` to trigger the retry.
//! - `remove` ends a piece of work that `add` queued at the same level: an end with no work at the
//!   level, and a count past `u16::MAX`, are faults of the owner (`debug_assert!`).

use crate::Handle;
use crate::handle::Thread;
use crate::sys;

/// The levels a thread can stand at: 1 to 63.
const LEVELS: usize = 64;

/// The counts of the levels of the work queued for one thread.
#[derive(Clone, Debug)]
pub struct Lend {
    /// The level of the thread with nothing queued.
    base: u8,
    /// The highest level the thread may be given (the ceiling of its process).
    ceiling: u8,
    /// The pieces of work queued at each level.
    counts: [u16; LEVELS],
    /// Bit `n` is set while `counts[n]` is not 0.
    mask: u64,
    /// The level the counts ask for.
    target: u8,
    /// The level the kernel has been told (0 until the first `apply`).
    applied: u8,
    /// The calls of `thread_set_priority` that went through.
    changes: u32,
}

impl Lend {
    /// A thread standing at `base`, never lent above `ceiling` (a ceiling below the base is the
    /// base).
    pub const fn new(base: u8, ceiling: u8) -> Lend {
        let ceiling = if ceiling < base { base } else { ceiling };
        Lend {
            base,
            ceiling,
            counts: [0; LEVELS],
            mask: 0,
            target: base,
            applied: base,
            changes: 0,
        }
    }

    /// The level of a piece of work, in the range the counts hold: a level of 0 asks for nothing
    /// (None), one above 63 is 63.
    fn slot(level: u8) -> Option<usize> {
        (level != 0).then(|| usize::from(level).min(LEVELS - 1))
    }

    /// The highest level of the queued work, cut at the ceiling and not below the base.
    pub fn highest(&self) -> u8 {
        if self.mask == 0 {
            return self.base;
        }
        let top = (LEVELS as u32 - 1 - self.mask.leading_zeros()) as u8;
        top.min(self.ceiling).max(self.base)
    }

    /// The level the thread is to stand at now.
    pub fn level(&self) -> u8 {
        self.target
    }

    /// The pieces of work queued, all levels together.
    pub fn queued(&self) -> u32 {
        self.counts.iter().map(|&c| u32::from(c)).sum()
    }

    /// The pieces of work queued at `level`.
    pub fn count(&self, level: u8) -> u16 {
        Lend::slot(level).map_or(0, |s| self.counts[s])
    }

    /// The changes of the level the kernel took.
    pub fn changes(&self) -> u32 {
        self.changes
    }

    /// A piece of work at `level` is queued. The new level of the thread when the highest level
    /// changed.
    pub fn add(&mut self, level: u8) -> Option<u8> {
        let slot = Lend::slot(level)?;
        debug_assert!(
            self.counts[slot] < u16::MAX,
            "more than 65535 pieces of work at the level {level}"
        );
        self.counts[slot] = self.counts[slot].saturating_add(1);
        self.mask |= 1 << slot;
        self.moved()
    }

    /// A piece of work at `level` ended. A level with no work queued is left as it is. The new
    /// level of the thread when the highest level changed.
    pub fn remove(&mut self, level: u8) -> Option<u8> {
        let slot = Lend::slot(level)?;
        debug_assert!(
            self.counts[slot] != 0,
            "the end of a piece of work at the level {level} that was not queued"
        );
        if self.counts[slot] == 0 {
            return None;
        }
        self.counts[slot] -= 1;
        if self.counts[slot] == 0 {
            self.mask &= !(1 << slot);
        }
        self.moved()
    }

    /// The level the counts ask for, and whether it is a change.
    fn moved(&mut self) -> Option<u8> {
        let now = self.highest();
        (now != core::mem::replace(&mut self.target, now)).then_some(now)
    }

    /// What the kernel is to be told: the level the counts ask for when it differs from the one
    /// told last.
    pub fn pending(&self) -> Option<u8> {
        (self.applied != self.target).then_some(self.target)
    }

    /// A change to `level` the kernel refused: the ceiling of the record is lower than the one
    /// given, so the ceiling becomes the level below (never under the base) and the target is
    /// worked out again from the counts. True when the target moved.
    pub fn refused(&mut self, level: u8) -> bool {
        if level <= self.base {
            return false;
        }
        self.ceiling = (level - 1).max(self.base);
        let before = self.target;
        self.target = self.highest();
        self.target != before
    }

    /// The kernel refused the change to `level` with `error`. Only the check of the ceilings
    /// (`under_ceilings`, ACCESS_DENIED) says the ceiling is too high, and it lowers the ceiling
    /// (`refused`); any other refusal (BAD_STATE of the scheduler, a thread that ended, a handle
    /// that went) says nothing of the ceiling and leaves the change pending for the next try.
    /// True when the ceiling was lowered.
    pub fn refusal(&mut self, level: u8, error: abi::Error) -> bool {
        if error != abi::Error::AccessDenied {
            return false;
        }
        self.refused(level);
        true
    }

    /// Makes the pending change on `thread` (a policy of round robin, as the threads of the
    /// services have). True when the kernel took it, or nothing was pending. A refusal leaves the
    /// change pending (with the ceiling lowered, `refused`): call again in the next step.
    pub fn apply(&mut self, thread: &Handle<Thread>) -> bool {
        let Some(level) = self.pending() else {
            return true;
        };
        if let Err(error) = sys::thread_set_priority(thread, level, abi::Policy::RoundRobin) {
            if !self.refusal(level, error) {
                crate::println!(
                    "lend: thread_set_priority to the level {level} failed with {error:?}, kept pending"
                );
            }
            return false;
        }
        self.applied = level;
        self.changes += 1;
        true
    }

    /// Whether `thread` stands at the base the counts assume (`applied` starts there): read back
    /// from the kernel. True when the kernel says so.
    pub fn verify(&self, thread: &Handle<Thread>) -> bool {
        sys::thread_info(thread).is_ok_and(|info| info.base == self.applied)
    }

    /// `add`, then `apply`.
    pub fn add_to(&mut self, thread: &Handle<Thread>, level: u8) -> bool {
        self.add(level);
        self.apply(thread)
    }

    /// `remove`, then `apply`.
    pub fn remove_from(&mut self, thread: &Handle<Thread>, level: u8) -> bool {
        self.remove(level);
        self.apply(thread)
    }
}

#[cfg(test)]
mod tests {
    use super::Lend;

    #[test]
    fn an_empty_set_stands_at_the_base() {
        let l = Lend::new(33, 34);
        assert_eq!(l.highest(), 33);
        assert_eq!(l.level(), 33);
        assert_eq!(l.queued(), 0);
        assert_eq!(l.pending(), None);
    }

    #[test]
    fn work_below_the_base_changes_nothing() {
        let mut l = Lend::new(33, 34);
        assert_eq!(l.add(31), None);
        assert_eq!(l.add(1), None);
        assert_eq!(l.level(), 33);
        assert_eq!(l.queued(), 2);
        assert_eq!(l.remove(31), None);
        assert_eq!(l.remove(1), None);
        assert_eq!(l.queued(), 0);
    }

    #[test]
    fn the_highest_level_lifts_the_thread_and_the_end_of_it_lowers_it() {
        let mut l = Lend::new(29, 40);
        assert_eq!(l.add(31), Some(31));
        // A lower one changes nothing.
        assert_eq!(l.add(30), None);
        // A higher one lifts.
        assert_eq!(l.add(36), Some(36));
        assert_eq!(l.remove(36), Some(31));
        assert_eq!(l.remove(31), Some(30));
        assert_eq!(l.remove(30), Some(29));
        assert_eq!(l.level(), 29);
        assert_eq!(l.queued(), 0);
    }

    #[test]
    fn several_pieces_at_one_level_hold_the_level_until_the_last_ends() {
        let mut l = Lend::new(29, 40);
        assert_eq!(l.add(31), Some(31));
        assert_eq!(l.add(31), None);
        assert_eq!(l.add(31), None);
        assert_eq!(l.count(31), 3);
        assert_eq!(l.remove(31), None);
        assert_eq!(l.remove(31), None);
        assert_eq!(l.level(), 31);
        assert_eq!(l.remove(31), Some(29));
        assert_eq!(l.count(31), 0);
    }

    #[test]
    fn the_ceiling_of_the_process_cuts_the_level() {
        let mut l = Lend::new(29, 34);
        assert_eq!(l.add(50), Some(34));
        // Another high piece: the level is the ceiling still.
        assert_eq!(l.add(60), None);
        assert_eq!(l.add(63), None);
        assert_eq!(l.level(), 34);
        assert_eq!(l.remove(63), None);
        assert_eq!(l.remove(60), None);
        // A piece below the ceiling is the highest once the high ones are gone.
        assert_eq!(l.add(31), None);
        assert_eq!(l.remove(50), Some(31));
        assert_eq!(l.remove(31), Some(29));
    }

    #[test]
    fn a_ceiling_below_the_base_is_the_base() {
        let mut l = Lend::new(33, 20);
        assert_eq!(l.add(50), None);
        assert_eq!(l.level(), 33);
    }

    #[test]
    fn levels_out_of_range_are_taken_as_the_edges() {
        let mut l = Lend::new(10, 63);
        // 0 asks for nothing and has nothing to end.
        assert_eq!(l.add(0), None);
        assert_eq!(l.queued(), 0);
        assert_eq!(l.remove(0), None);
        // 255 is 63.
        assert_eq!(l.add(255), Some(63));
        assert_eq!(l.count(63), 1);
        assert_eq!(l.remove(255), Some(10));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "was not queued")]
    fn an_end_with_nothing_queued_at_the_level_is_a_fault_of_the_owner() {
        let mut l = Lend::new(29, 40);
        l.add(31);
        l.remove(35);
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn an_end_with_nothing_queued_at_the_level_is_ignored() {
        let mut l = Lend::new(29, 40);
        assert_eq!(l.add(31), Some(31));
        assert_eq!(l.remove(35), None);
        assert_eq!(l.remove(31), Some(29));
        assert_eq!(l.remove(31), None);
        assert_eq!(l.level(), 29);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "more than 65535")]
    fn a_count_that_would_saturate_is_a_fault_of_the_owner() {
        let mut l = Lend::new(1, 63);
        for _ in 0..=u32::from(u16::MAX) {
            l.add(5);
        }
    }

    #[test]
    fn a_refused_change_lowers_the_ceiling_and_goes_on() {
        // The ceiling given is 50, the record's is 34: the kernel refuses 40, then 34 is the cut.
        let mut l = Lend::new(29, 50);
        assert_eq!(l.add(40), Some(40));
        assert!(l.refused(40));
        assert_eq!(l.level(), 39);
        assert_eq!(l.pending(), Some(39));
        // A refusal of a level at or under the base moves nothing.
        assert!(!l.refused(29));
        // The work ends: back to the base, whatever the ceiling.
        assert_eq!(l.remove(40), Some(29));
    }

    #[test]
    fn only_the_check_of_the_ceilings_lowers_the_ceiling() {
        // Each error the kernel knows: ACCESS_DENIED is the check of the ceilings and lowers it,
        // the others leave the ceiling and the change as they were.
        for error in abi::Error::KNOWN {
            let mut l = Lend::new(29, 50);
            assert_eq!(l.add(40), Some(40));
            let lowered = l.refusal(40, error);
            if error == abi::Error::AccessDenied {
                assert!(lowered, "{error:?}");
                assert_eq!(l.level(), 39, "{error:?}");
            } else {
                assert!(!lowered, "{error:?}");
                assert_eq!(l.level(), 40, "{error:?}");
                assert_eq!(l.pending(), Some(40), "{error:?}");
            }
        }
        // An error the abi does not know is no check of the ceilings either.
        let mut l = Lend::new(29, 50);
        l.add(40);
        assert!(!l.refusal(40, abi::Error::Unknown(99)));
        assert_eq!(l.level(), 40);
    }

    #[test]
    fn a_pending_change_stays_until_it_is_taken() {
        let mut l = Lend::new(29, 40);
        l.add(31);
        // Nothing took it (the kernel refused): still pending at the next look, with no add or remove.
        assert_eq!(l.pending(), Some(31));
        assert_eq!(l.pending(), Some(31));
    }

    #[test]
    fn the_mask_follows_the_counts_through_a_long_run() {
        let mut l = Lend::new(1, 63);
        let mut model = [0u16; 64];
        // A fixed pseudo-random walk of adds and removes against a model that scans the counts.
        let mut x = 12345u32;
        for _ in 0..5000 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let level = ((x >> 16) % 63 + 1) as u8;
            if (x >> 8) & 1 == 0 || model[usize::from(level)] == 0 {
                l.add(level);
                model[usize::from(level)] += 1;
            } else {
                l.remove(level);
                model[usize::from(level)] -= 1;
            }
            let top = (1..64).rev().find(|&s| model[s] != 0).unwrap_or(0) as u8;
            assert_eq!(l.highest(), top.max(1));
            assert_eq!(l.level(), top.max(1));
        }
    }

    #[test]
    fn a_change_the_kernel_has_not_taken_stays_pending() {
        let mut l = Lend::new(29, 40);
        assert_eq!(l.pending(), None);
        l.add(31);
        assert_eq!(l.pending(), Some(31));
        // The level asked for goes back before the kernel was told: nothing is pending.
        l.remove(31);
        assert_eq!(l.pending(), None);
        assert_eq!(l.changes(), 0);
    }
}
