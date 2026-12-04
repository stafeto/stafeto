// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The synchronous calls of the loop to the data file service, counted for each kind of step (#663).
//! A step of the loop that sends a request to the data file service waits in `send` until the
//! worker of that service has run every job queued before it and then its own, so the wait is the
//! longest job there plus the work of the request, and the gate of the steps, which counts the CPU
//! ticks of the step, does not see it. The tally says how many such calls each kind of step made,
//! so that the number can be judged (and gated) before the calls leave the loop. It is read by the
//! build with the feature `steps` only.
//!
//! One thread (the loop) records into a tally, so the cells are relaxed atomics for the static the
//! program keeps and the host tests use a value of their own.

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed};

/// The kinds of step the tally tells apart: the methods below 63, then the slots below.
pub const SLOTS: usize = 76;
/// The methods from 63 on of the protocols share the kind 63 (as `rt::service` counts them).
pub const LAST_METHOD: usize = 63;
/// The notification steps, told apart by the number the loop gives as the detail of the step.
pub const WALK: usize = 64;
pub const ORDER: usize = 65;
pub const GONE: usize = 66;
pub const COPY: usize = 67;
pub const LOOP: usize = 68;
/// Every other step (a heartbeat, a call of the maintenance with no notice of ours).
pub const OTHER: usize = 69;
/// The start of the service, before the loop runs: the read of COMPOSITION and the check of the layers.
pub const PREPARE: usize = 70;
/// The parts of a step of a walk job, each its own slot from slice 3 of #663 on, so the ratchet can
/// hold the jobs that open and stat at no call while the changes keep theirs: the reaper, the moves
/// of a SQUASH, the commit job of a copy up, the change jobs, the open and stat jobs.
pub const REAP: usize = 71;
pub const MOVES: usize = 72;
pub const COMMIT: usize = 73;
pub const CHANGE: usize = 74;
pub const ADVANCE: usize = 75;

/// The parts of a step of a walk job (`WALK`) that call the data file service.
pub const D_SQUASH: u32 = 1400;
pub const D_REAP: u32 = 1300;
pub const D_COMMIT: u32 = 1500;
pub const D_CHANGE: u32 = 1600;
pub const D_ADVANCE: u32 = 1700;

/// The slot of a request of `method`.
pub const fn slot_of_method(method: u16) -> usize {
    if (method as usize) < LAST_METHOD {
        method as usize
    } else {
        LAST_METHOD
    }
}

/// The name of a slot for a line of the measurement.
pub const fn slot_name(slot: usize) -> &'static str {
    match slot {
        WALK => "walk job",
        ORDER => "order",
        GONE => "gone",
        COPY => "copies ended",
        LOOP => "loop step",
        OTHER => "other",
        PREPARE => "start, before the loop",
        REAP => "reaper",
        MOVES => "moves of a squash",
        COMMIT => "commit job",
        CHANGE => "change job",
        ADVANCE => "open and stat job",
        LAST_METHOD => "method 63 and up",
        _ => "method",
    }
}

/// What a step that set a new longest count of calls tells.
#[derive(Debug, PartialEq, Eq)]
pub struct Line {
    pub slot: usize,
    /// The calls of the step, the ticks it waited for them, and the longest wait of one call with
    /// its method.
    pub calls: u32,
    pub waited: u64,
    pub longest: u64,
    pub method: u16,
    /// What the step said it was (`Tally::detail`): the method of a request, or the part of a
    /// notification step that made the call.
    pub detail: u32,
    /// The steps of the slot so far and the calls of all of them.
    pub steps: u64,
    pub total: u64,
}

pub struct Tally {
    slot: AtomicU32,
    calls: AtomicU32,
    waited: AtomicU64,
    longest: AtomicU64,
    method: AtomicU16,
    detail: AtomicU32,
    max_calls: [AtomicU32; SLOTS],
    steps: [AtomicU64; SLOTS],
    total: [AtomicU64; SLOTS],
    /// The total of calls of a slot that tells the next line (it grows by half each time), so that the
    /// count of a slot is known within a third without a line for each step.
    next: [AtomicU64; SLOTS],
}

impl Tally {
    pub const fn new() -> Tally {
        Tally {
            slot: AtomicU32::new(OTHER as u32),
            calls: AtomicU32::new(0),
            waited: AtomicU64::new(0),
            longest: AtomicU64::new(0),
            method: AtomicU16::new(0),
            detail: AtomicU32::new(0),
            max_calls: [const { AtomicU32::new(0) }; SLOTS],
            steps: [const { AtomicU64::new(0) }; SLOTS],
            total: [const { AtomicU64::new(0) }; SLOTS],
            next: [const { AtomicU64::new(1) }; SLOTS],
        }
    }

    /// The step in progress is of this slot.
    pub fn begin(&self, slot: usize) {
        self.slot.store(slot.min(SLOTS - 1) as u32, Relaxed);
    }

    /// The step in progress is this part of its kind (the method of a request, a code of the loop for
    /// the parts of a notification step); the last one said before the step ends is told.
    pub fn detail(&self, detail: u32) {
        self.detail.store(detail, Relaxed);
    }

    /// A call of `method` waited `ticks` for its answer.
    pub fn call(&self, method: u16, ticks: u64) {
        self.calls
            .store(self.calls.load(Relaxed).saturating_add(1), Relaxed);
        self.waited
            .store(self.waited.load(Relaxed).saturating_add(ticks), Relaxed);
        if ticks >= self.longest.load(Relaxed) {
            self.longest.store(ticks, Relaxed);
            self.method.store(method, Relaxed);
        }
    }

    /// The step ends: it is added to its slot, and the line comes back when it made more calls than
    /// any step of the slot before, or when the calls of the slot have grown by half since the last
    /// line. The next step is of no slot until `begin` says.
    pub fn end(&self) -> Option<Line> {
        let slot = self.slot.load(Relaxed) as usize;
        let calls = self.calls.load(Relaxed);
        let line = Line {
            slot,
            calls,
            waited: self.waited.load(Relaxed),
            longest: self.longest.load(Relaxed),
            method: self.method.load(Relaxed),
            detail: self.detail.load(Relaxed),
            steps: self.steps[slot].load(Relaxed) + 1,
            total: self.total[slot].load(Relaxed) + u64::from(calls),
        };
        self.steps[slot].store(line.steps, Relaxed);
        self.total[slot].store(line.total, Relaxed);
        self.slot.store(OTHER as u32, Relaxed);
        self.calls.store(0, Relaxed);
        self.waited.store(0, Relaxed);
        self.longest.store(0, Relaxed);
        self.method.store(0, Relaxed);
        self.detail.store(0, Relaxed);
        let longer = calls > self.max_calls[slot].load(Relaxed);
        if longer {
            self.max_calls[slot].store(calls, Relaxed);
        }
        let due = line.total >= self.next[slot].load(Relaxed);
        if due {
            self.next[slot].store(line.total + (line.total / 2).max(1), Relaxed);
        }
        (longer || due).then_some(line)
    }

    /// The most calls one step of the slot made.
    pub fn max_calls(&self, slot: usize) -> u32 {
        self.max_calls[slot].load(Relaxed)
    }
}

impl Default for Tally {
    fn default() -> Tally {
        Tally::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_with_no_call_tells_nothing_and_is_counted() {
        let t = Tally::new();
        t.begin(5);
        assert_eq!(t.end(), None);
        assert_eq!(t.steps[5].load(Relaxed), 1);
        assert_eq!(t.max_calls(5), 0);
    }

    #[test]
    fn the_calls_of_a_step_go_to_its_slot_and_a_new_longest_count_tells() {
        let t = Tally::new();
        t.begin(WALK);
        t.call(1, 10);
        t.call(2, 30);
        t.call(3, 20);
        let line = t.end().unwrap();
        assert_eq!(
            line,
            Line {
                slot: WALK,
                calls: 3,
                waited: 60,
                longest: 30,
                method: 2,
                detail: 0,
                steps: 1,
                total: 3
            }
        );
        // Two calls are no new longest, and the total (5) is past the next line (3 + 1).
        t.begin(WALK);
        t.call(1, 1);
        t.call(1, 1);
        assert_eq!(t.end().map(|l| l.total), Some(5));
        t.begin(WALK);
        for _ in 0..4 {
            t.call(7, 5);
        }
        let line = t.end().unwrap();
        assert_eq!((line.calls, line.steps, line.total), (4, 3, 9));
        // The total tells again when it has grown by half: 9 + 4 = 13 is the next line.
        t.begin(WALK);
        t.call(1, 1);
        assert_eq!(t.end(), None);
        t.begin(WALK);
        t.call(1, 1);
        t.call(1, 1);
        assert_eq!(t.end().map(|l| l.total), None);
        t.begin(WALK);
        t.call(1, 1);
        assert_eq!(t.end().map(|l| l.total), Some(13));
        assert_eq!(t.max_calls(WALK), 4);
        assert_eq!(t.max_calls(ORDER), 0);
    }

    #[test]
    fn a_step_that_begins_no_slot_is_counted_as_other_and_the_slot_does_not_carry_over() {
        let t = Tally::new();
        t.begin(3);
        t.call(0, 1);
        assert_eq!(t.end().unwrap().slot, 3);
        t.call(0, 1);
        assert_eq!(t.end().unwrap().slot, OTHER);
    }

    #[test]
    fn the_detail_is_the_last_said_and_does_not_carry_over() {
        let t = Tally::new();
        t.begin(WALK);
        t.detail(1400);
        t.call(1, 1);
        t.detail(1500);
        assert_eq!(t.end().unwrap().detail, 1500);
        t.begin(WALK);
        t.call(1, 1);
        t.call(1, 1);
        assert_eq!(t.end().unwrap().detail, 0);
    }

    #[test]
    fn the_methods_from_63_on_share_a_slot() {
        assert_eq!(slot_of_method(20), 20);
        assert_eq!(slot_of_method(63), LAST_METHOD);
        assert_eq!(slot_of_method(200), LAST_METHOD);
    }
}
