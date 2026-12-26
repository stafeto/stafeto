// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The steps of the switch thread around a renewal of the neighbour entries and in 5 ms of rest
//! with no renewal, for the diagnosis of the budget overruns (the feature
//! `switch-renewal-record`, issue 1310). A diagnostic build alone has it. The records stay in
//! memory and the report of the phase prints them.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The two records.
pub const RENEWAL: usize = 0;
pub const REST: usize = 1;
/// The steps a record holds.
pub const STEPS: usize = 64;
/// From a request for a report to the start of the record of rest.
pub const REST_AFTER_NS: u64 = 2_500_000_000;
/// The length of the record of rest.
pub const REST_NS: u64 = 5_000_000;

/// What the kernel says of the thread's budget.
#[derive(Clone, Copy, Default)]
pub struct Budget {
    pub overruns: u64,
    pub left: u64,
    pub pending: u64,
}

/// One step.
#[derive(Clone, Copy, Default)]
pub struct Step {
    /// Its start, ns of the counter.
    pub start: u64,
    /// The ticks the thread ran in it.
    pub own: u64,
    /// What woke it (0: the step before went on; 1 timer, 2 interrupt, 3 stack's sending,
    /// 4 stack's receiving, 5 buffers given back, 6 another notification, 7 unlabeled).
    pub cause: u64,
    /// Frames of the wire received and sent in it.
    pub rx: u64,
    pub tx: u64,
    /// The budget before and after it.
    pub before: Budget,
    pub after: Budget,
}

const WORDS: usize = 11;

struct Record {
    /// The time the record began, 0 while there is none.
    open: AtomicU64,
    /// The time of the closing step's end, 0 while it is open.
    end: AtomicU64,
    /// The budget at the opening: overruns, left, pending.
    at_open: [AtomicU64; 3],
    steps: [[AtomicU64; WORDS]; STEPS],
    count: AtomicU64,
}

impl Record {
    const fn new() -> Record {
        Record {
            open: AtomicU64::new(0),
            end: AtomicU64::new(0),
            at_open: [const { AtomicU64::new(0) }; 3],
            steps: [const { [const { AtomicU64::new(0) }; WORDS] }; STEPS],
            count: AtomicU64::new(0),
        }
    }
}

static RECORDS: [Record; 2] = [Record::new(), Record::new()];
/// When the record of rest begins, 0 while none is asked for.
static REST_AT: AtomicU64 = AtomicU64::new(0);
/// The ticks two reads of the budget's state took, as the first recorded step measured them.
static READ_TICKS: AtomicU64 = AtomicU64::new(0);

/// Opens record `which` at `now`. One already begun stays.
pub fn open(which: usize, now: u64, at: Budget) {
    let r = &RECORDS[which];
    if r.open.load(Relaxed) != 0 {
        return;
    }
    for (word, value) in r.at_open.iter().zip([at.overruns, at.left, at.pending]) {
        word.store(value, Relaxed);
    }
    r.end.store(0, Relaxed);
    r.count.store(0, Relaxed);
    r.open.store(now, Relaxed);
}

/// Asks for the record of rest `REST_AFTER_NS` after `now`.
pub fn ask_rest(now: u64) {
    REST_AT.store(now.saturating_add(REST_AFTER_NS), Relaxed);
}

/// Whether the record of rest begins with a step that starts at `now`.
pub fn rest_due(now: u64) -> bool {
    let at = REST_AT.load(Relaxed);
    at != 0 && now >= at && REST_AT.swap(0, Relaxed) != 0
}

/// Whether record `which` takes steps.
pub fn taking(which: usize) -> bool {
    let r = &RECORDS[which];
    r.open.load(Relaxed) != 0 && r.end.load(Relaxed) == 0
}

/// Adds `step` to record `which`; a step past `STEPS` is counted and dropped.
pub fn add(which: usize, step: &Step) {
    let r = &RECORDS[which];
    let n = r.count.fetch_add(1, Relaxed) as usize;
    let Some(words) = r.steps.get(n) else {
        return;
    };
    let values = [
        step.start,
        step.own,
        step.cause,
        step.rx,
        step.tx,
        step.before.overruns,
        step.before.left,
        step.before.pending,
        step.after.overruns,
        step.after.left,
        step.after.pending,
    ];
    for (word, value) in words.iter().zip(values) {
        word.store(value, Relaxed);
    }
}

/// The record of rest ends with the first step that ends `REST_NS` after it began.
pub fn rest_over(end: u64) -> bool {
    end >= RECORDS[REST].open.load(Relaxed).saturating_add(REST_NS)
}

/// Closes record `which` at `end`.
pub fn close(which: usize, end: u64) {
    if taking(which) {
        RECORDS[which].end.store(end, Relaxed);
    }
}

/// Whether the cost of the read is still unmeasured, and its setting.
pub fn read_unmeasured() -> bool {
    READ_TICKS.load(Relaxed) == 0
}

pub fn set_read_ticks(ticks: u64) {
    READ_TICKS.store(ticks.max(1), Relaxed);
}

/// Prints record `which` with the report `seq` and clears it.
pub fn print(seq: u64, which: usize) {
    let r = &RECORDS[which];
    let open = r.open.swap(0, Relaxed);
    if open == 0 {
        return;
    }
    let name = ["renewal", "rest"][which];
    let count = r.count.load(Relaxed) as usize;
    let at: [u64; 3] = core::array::from_fn(|i| r.at_open[i].load(Relaxed));
    rt::println!(
        "netd: renewal record seq {seq} {name}: length_us {} steps {count} read_ticks {} at_open overruns {} left {} pending {}",
        r.end.load(Relaxed).saturating_sub(open).div_ceil(1000),
        READ_TICKS.load(Relaxed),
        at[0],
        at[1],
        at[2],
    );
    for (i, words) in r.steps.iter().take(count).enumerate() {
        let w: [u64; WORDS] = core::array::from_fn(|k| words[k].load(Relaxed));
        rt::println!(
            "netd: renewal record seq {seq} {name} step {i}: at_us {} own_ticks {} cause {} rx {} tx {} overruns {}+{} left {}>{} pending {}>{}",
            w[0].saturating_sub(open) / 1000,
            w[1],
            w[2],
            w[3],
            w[4],
            w[5].saturating_sub(at[0]),
            w[8].saturating_sub(w[5]),
            w[6],
            w[9],
            w[7],
            w[10],
        );
    }
}
