// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The response of the switch thread, measured for the map of levels (issue 752, measurement
//! M1): for every period of the switch, the time from its release to the moment the thread
//! blocks in `receive` again. The release of a period that the timer began is the absolute
//! deadline the timer was set for (the thread cannot read the clock at that moment: it was not
//! running); the release of a period that an interrupt or a notification began is the time the
//! thread took the notification, so that such a period is a lower bound of the true response and
//! is counted in a histogram of its own.
//!
//! A third record, `STEP`, is the same measure for every step of the thread: from the moment the
//! thread was free to run it (the release of the period for the first step of a run, the end of
//! the step before for the others) to the end of the step. A thread that has work at every moment
//! (a flood on the wire, a consumer that keeps its ring full) never blocks, so its periods run
//! for seconds and say only that it was busy; its steps say how long it waited for the processor
//! between two of them.
//!
//! The record is a histogram of `BUCKETS` buckets of `BUCKET_NS` each (the last holds everything
//! from `BUCKETS - 1` buckets up), the longest response, the periods that ended after the next
//! release (`late`, the response above `PERIOD_NS`) and the samples that could not be taken
//! (`skipped`: a release that is unknown or after the end). Only the switch thread writes (with
//! atomic adds, so that the reader's reset between phases loses nothing); the service's main
//! thread reads and resets it when the probe asks, outside the thread's path. Nothing here
//! prints, allocates or takes a lock. The build feature `switch-response` of the service is the
//! only user; the arithmetic builds for the host, where it is tested.

use core::fmt::Write;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The buckets of a histogram.
pub const BUCKETS: usize = 32;
/// The width of a bucket, in nanoseconds.
pub const BUCKET_NS: u64 = 25_000;
/// The period of the switch (its budget's period), the deadline of a period's work: a response
/// above it is late.
pub const PERIOD_NS: u64 = 1_000_000;
/// The kinds of record: a period begun by the timer, a period begun by an interrupt or a
/// notification, a step.
pub const KINDS: usize = 3;
pub const TIMER: usize = 0;
pub const EVENT: usize = 1;
pub const STEP: usize = 2;
/// The names of the kinds in the line.
pub const NAMES: [&str; KINDS] = ["timer", "event", "step"];

/// The grid the sweep timer of the switch is set on in the measurement build: a multiple of this
/// many nanoseconds of the clock. The program `switch-probe aligned` knows the grid and releases
/// its clients just before one of its points, so that the worst coincidence of the budgets of the
/// services above the switch falls on the switch's deadline. 100 ms is the idle sweep's period.
pub const GRID_NS: u64 = 100_000_000;
/// The deadlines the probe `aligned` of the mode `two` aims its clients at: every second point of
/// the grid. The periods the timer began at them are counted apart (`window`), so that the periods
/// of the clients' repetitions are told from the idle points between.
pub const WINDOW_NS: u64 = 2 * GRID_NS;
/// How long after a report the records stay blind, in nanoseconds: the report itself is output of
/// the service's main thread through the console driver, which stands above the switch, and the
/// periods it delays are the report's own doing. The periods that end in this time are counted as
/// skipped.
pub const BLIND_NS: u64 = 100_000_000;
/// The least time to a deadline on the grid.
pub const GRID_LEAD_NS: u64 = 10_000_000;

/// The first point of the grid at least `GRID_LEAD_NS` after `now`.
pub const fn next_grid(now: u64) -> u64 {
    let at = (now / GRID_NS + 1) * GRID_NS;
    if at - now < GRID_LEAD_NS {
        at + GRID_NS
    } else {
        at
    }
}

/// The bucket of a response of `ns` nanoseconds: `ns / BUCKET_NS`, the last bucket for all
/// above.
pub const fn bucket(ns: u64) -> usize {
    let at = ns / BUCKET_NS;
    if at >= BUCKETS as u64 {
        BUCKETS - 1
    } else {
        at as usize
    }
}

/// The response of a period released at `release_ns` that ended at `end_ns` (both on the scale
/// of `clock_now`), or none when the sample is no sample: the release is 0 (no timer was set
/// yet), or the end lies before it (the difference, taken modulo 2^64, is past 2^63; this also
/// holds for a clock that wrapped between the two).
pub const fn response(release_ns: u64, end_ns: u64) -> Option<u64> {
    if release_ns == 0 {
        return None;
    }
    let diff = end_ns.wrapping_sub(release_ns);
    if diff >= 1 << 63 { None } else { Some(diff) }
}

/// The records of one kind of period.
struct Record {
    hist: [AtomicU32; BUCKETS],
    max: AtomicU64,
    /// When the longest response ended (the clock in nanoseconds), to tell where in a phase it was.
    max_end: AtomicU64,
    late: AtomicU32,
    skipped: AtomicU32,
    /// The periods the timer began with its deadline on the grid (`GRID_NS`) and the longest
    /// response of them, nanoseconds: the periods the probe `aligned` aims at.
    grid: AtomicU32,
    grid_max: AtomicU64,
    /// The same for the deadlines at every second point of the grid (`WINDOW_NS`), with the
    /// periods of them that were late.
    window: AtomicU32,
    window_late: AtomicU32,
    window_max: AtomicU64,
}

impl Record {
    const fn new() -> Record {
        Record {
            hist: [const { AtomicU32::new(0) }; BUCKETS],
            max: AtomicU64::new(0),
            max_end: AtomicU64::new(0),
            late: AtomicU32::new(0),
            skipped: AtomicU32::new(0),
            grid: AtomicU32::new(0),
            grid_max: AtomicU64::new(0),
            window: AtomicU32::new(0),
            window_late: AtomicU32::new(0),
            window_max: AtomicU64::new(0),
        }
    }
}

/// What a read of the records takes: the histogram, the longest response, the late and the
/// skipped periods of one kind, since the last read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub hist: [u32; BUCKETS],
    pub max_ns: u64,
    /// When the longest response ended, on the clock (nanoseconds), 0 for none.
    pub max_end_ns: u64,
    pub late: u32,
    pub skipped: u32,
    /// The periods begun by the timer with the deadline on the grid, and the longest response of
    /// them in nanoseconds.
    pub grid: u32,
    pub grid_max_ns: u64,
    /// The same for the deadlines at every second point of the grid: the periods, the late ones
    /// among them, and the longest response in nanoseconds.
    pub window: u32,
    pub window_late: u32,
    pub window_max_ns: u64,
}

impl Snapshot {
    /// The periods taken (the sum of the buckets).
    pub fn periods(&self) -> u64 {
        self.hist.iter().map(|&n| u64::from(n)).sum()
    }

    /// The 99th percentile as the upper edge of the bucket that holds it, in nanoseconds; for the
    /// last bucket the longest response; 0 for no period.
    pub fn p99_ns(&self) -> u64 {
        let total = self.periods();
        if total == 0 {
            return 0;
        }
        // The least count of periods at or under the answer: ceil(0.99 * total).
        let need = (total * 99).div_ceil(100);
        let mut seen = 0;
        for (i, &n) in self.hist.iter().enumerate() {
            seen += u64::from(n);
            if seen >= need {
                return if i == BUCKETS - 1 {
                    self.max_ns
                } else {
                    (i as u64 + 1) * BUCKET_NS
                };
            }
        }
        self.max_ns
    }
}

/// The step limit of the service, in ticks of the counter: the longest step of the switch the
/// probes of the steps allow, counted in the ticks the thread ran in it (`ring.rs`, term B).
pub const STEP_LIMIT_TICKS: u64 = 18_369;

/// The step that took longest in wall time since the last read, with what the kernel said of the
/// thread's budget at its end (the feature `switch-budget-state`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Worst {
    /// The wall time of the step and the ticks the thread ran in it, in nanoseconds and ticks.
    pub wall_ns: u64,
    pub own_ticks: u64,
    /// The step was the first of a run: the time before it includes the wait for the notification.
    pub first: bool,
    /// The budget at the end of the step (`abi::BudgetInfo`): the ticks left, the state
    /// (`BUDGET_FULL`, `BUDGET_GONE`), the replenishments pending, the overruns so far.
    pub left: u64,
    pub state: u64,
    pub pending: u64,
    pub overruns: u64,
}

/// The records of both kinds of period, and the longest step in the thread's own time.
pub struct Recorder {
    kinds: [Record; KINDS],
    own_max: AtomicU64,
    own_over: AtomicU32,
    worst: [[AtomicU64; 7]; 2],
    /// Periods that end before this time (the clock in nanoseconds) are not recorded.
    blind: AtomicU64,
}

impl Recorder {
    pub const fn new() -> Recorder {
        Recorder {
            kinds: [Record::new(), Record::new(), Record::new()],
            own_max: AtomicU64::new(0),
            own_over: AtomicU32::new(0),
            worst: [const { [const { AtomicU64::new(0) }; 7] }; 2],
            blind: AtomicU64::new(0),
        }
    }

    /// Periods that end before `ns` are counted as skipped and not recorded (`BLIND_NS`).
    pub fn blind_until(&self, ns: u64) {
        self.blind.store(ns, Ordering::Relaxed);
    }

    /// The longest wall time so far of a step of the kind `first` (the first step of a run, or
    /// a later one), which a step that wants to be the worst compares with before it reads the
    /// budget.
    pub fn worst_wall_ns(&self, first: bool) -> u64 {
        self.worst[usize::from(first)][0].load(Ordering::Relaxed)
    }

    /// A step longer than the worst of its kind so far in wall time. The switch thread alone
    /// writes; the reader may see the fields of two steps together, which a line of information
    /// survives.
    pub fn note_worst(&self, w: Worst) {
        let slots = &self.worst[usize::from(w.first)];
        if w.wall_ns <= slots[0].load(Ordering::Relaxed) {
            return;
        }
        let words = [
            w.wall_ns,
            w.own_ticks,
            u64::from(w.first),
            w.left,
            w.state,
            w.pending,
            w.overruns,
        ];
        for (slot, v) in slots.iter().zip(words).skip(1) {
            slot.store(v, Ordering::Relaxed);
        }
        slots[0].store(w.wall_ns, Ordering::Relaxed);
    }

    /// The worst step of each kind since the last read (the first step of a run, a later step),
    /// which resets them.
    pub fn take_worst(&self) -> [Worst; 2] {
        [true, false].map(|first| {
            let w: [u64; 7] = core::array::from_fn(|i| {
                self.worst[usize::from(first)][i].swap(0, Ordering::Relaxed)
            });
            Worst {
                wall_ns: w[0],
                own_ticks: w[1],
                first,
                left: w[3],
                state: w[4],
                pending: w[5],
                overruns: w[6],
            }
        })
    }

    /// A step that took `ticks` of the thread's own time (the counter's ticks the thread ran in
    /// it): the longest, and how many passed `STEP_LIMIT_TICKS`. The switch thread alone writes.
    pub fn own(&self, ticks: u64) {
        self.own_max.fetch_max(ticks, Ordering::Relaxed);
        if ticks > STEP_LIMIT_TICKS {
            self.own_over.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The longest step in the thread's own time and the steps over the limit since the last
    /// read, which resets them.
    pub fn take_own(&self) -> (u64, u32) {
        (
            self.own_max.swap(0, Ordering::Relaxed),
            self.own_over.swap(0, Ordering::Relaxed),
        )
    }

    /// One period of `kind`, released at `release_ns` and ended at `end_ns`. Called by the switch
    /// thread alone, once a period, just before it blocks in `receive`. Not inlined, so that
    /// its cost in instructions can be counted in the image (the probe's note gives it).
    #[inline(never)]
    pub fn record(&self, kind: usize, release_ns: u64, end_ns: u64) {
        let r = &self.kinds[kind];
        if end_ns < self.blind.load(Ordering::Relaxed) {
            r.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(took) = response(release_ns, end_ns) else {
            r.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        r.hist[bucket(took)].fetch_add(1, Ordering::Relaxed);
        // A longest one that is new says when it ended (a plain store: the reader may see the end
        // of the one before with this maximum, which a note of where it was does not need).
        if r.max.fetch_max(took, Ordering::Relaxed) < took {
            r.max_end.store(end_ns, Ordering::Relaxed);
        }
        if took > PERIOD_NS {
            r.late.fetch_add(1, Ordering::Relaxed);
        }
        if kind == TIMER && release_ns.is_multiple_of(GRID_NS) {
            r.grid.fetch_add(1, Ordering::Relaxed);
            r.grid_max.fetch_max(took, Ordering::Relaxed);
            if release_ns.is_multiple_of(WINDOW_NS) {
                r.window.fetch_add(1, Ordering::Relaxed);
                r.window_max.fetch_max(took, Ordering::Relaxed);
                if took > PERIOD_NS {
                    r.window_late.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Takes the records of `kind` and resets them. The reader's call, from another thread than
    /// the writer's: each field is swapped to 0, so that a period the writer adds meanwhile is in
    /// this snapshot or the next, and none is lost (a snapshot may hold the buckets of one period
    /// and not its maximum, which the next one has).
    pub fn take(&self, kind: usize) -> Snapshot {
        let r = &self.kinds[kind];
        let mut hist = [0; BUCKETS];
        for (h, a) in hist.iter_mut().zip(r.hist.iter()) {
            *h = a.swap(0, Ordering::Relaxed);
        }
        Snapshot {
            hist,
            max_ns: r.max.swap(0, Ordering::Relaxed),
            max_end_ns: r.max_end.swap(0, Ordering::Relaxed),
            late: r.late.swap(0, Ordering::Relaxed),
            skipped: r.skipped.swap(0, Ordering::Relaxed),
            grid: r.grid.swap(0, Ordering::Relaxed),
            grid_max_ns: r.grid_max.swap(0, Ordering::Relaxed),
            window: r.window.swap(0, Ordering::Relaxed),
            window_late: r.window_late.swap(0, Ordering::Relaxed),
            window_max_ns: r.window_max.swap(0, Ordering::Relaxed),
        }
    }
}

impl Default for Recorder {
    fn default() -> Recorder {
        Recorder::new()
    }
}

/// The period the switch thread is in: the kind and the release, set when it takes a
/// notification and read when it is about to block.
#[derive(Clone, Copy, Debug)]
pub struct Mark {
    kind: usize,
    release_ns: u64,
}

impl Mark {
    pub const fn none() -> Mark {
        Mark {
            kind: EVENT,
            release_ns: 0,
        }
    }

    /// A period the timer began: released at the deadline `timer_at_ns` it was set for.
    pub const fn timer(timer_at_ns: u64) -> Mark {
        Mark {
            kind: TIMER,
            release_ns: timer_at_ns,
        }
    }

    /// A period an interrupt or a notification began: released when the thread took it.
    pub const fn event(taken_ns: u64) -> Mark {
        Mark {
            kind: EVENT,
            release_ns: taken_ns,
        }
    }

    /// Records the period, ended at `end_ns`, in `recorder`.
    pub fn end(self, recorder: &Recorder, end_ns: u64) {
        recorder.record(self.kind, self.release_ns, end_ns);
    }

    /// When the period was released: the first step of its run was free to start then.
    pub const fn release(self) -> u64 {
        self.release_ns
    }
}

/// The buckets a line of the report holds: a line of the console stays under 128 bytes (the longest
/// one the console's driver puts out in one part), so a histogram goes out in `BUCKETS / ROW` lines.
pub const ROW: usize = 4;

/// The head of the report of one kind, after the prefix `netd: switch response seq N `:
/// `KIND periods N max X p99 Y late L skipped S drops D ago A`, the times in whole microseconds
/// and `ago` the milliseconds from the end of the longest response to the report.
pub fn head_text(kind: usize, snap: &Snapshot, drops: u64, now_ns: u64, out: &mut impl Write) {
    // How long before the report the longest response ended, in milliseconds.
    let ago = if snap.max_end_ns == 0 {
        0
    } else {
        now_ns.saturating_sub(snap.max_end_ns) / 1_000_000
    };
    let _ = write!(
        out,
        "{} periods {} max {} p99 {} late {} skipped {} drops {} ago {}",
        NAMES[kind],
        snap.periods(),
        snap.max_ns / 1_000,
        snap.p99_ns() / 1_000,
        snap.late,
        snap.skipped,
        drops,
        ago
    );
}

/// The line of the times the switch's own time budget ran out since the last report (the kernel's
/// count of the budget, read at the report) and of the periods the timer began on the grid, after
/// the same prefix: `timer spent N grid G gridmax M window W windowlate L windowmax X` (M and X in
/// microseconds). A separate
/// line, so that the head stays within a part of the console.
pub fn spent_text(spent: u64, snap: &Snapshot, out: &mut impl Write) {
    let _ = write!(
        out,
        "{} spent {spent} grid {} gridmax {} window {} windowlate {} windowmax {}",
        NAMES[TIMER],
        snap.grid,
        snap.grid_max_ns / 1_000,
        snap.window,
        snap.window_late,
        snap.window_max_ns / 1_000
    );
}

/// The line of the renewals of the neighbour entries since the last report and of what their
/// windows hold (`netd::renewal`), after the same prefix:
/// `timer renewals N renewalspent M renewalus L renewalown W`, L the length of the windows and W
/// the own time of the switch in them (`own_ns`), both in us.
pub fn renewals_text(held: &crate::renewal::Held, own_ns: u64, out: &mut impl Write) {
    let _ = write!(
        out,
        "{} renewals {} renewalspent {} renewalus {} renewalown {}",
        NAMES[TIMER],
        held.renewals,
        held.spent,
        held.length_ns / 1_000,
        own_ns / 1_000
    );
}

/// The line of the longest step in the thread's own time, after the same prefix: `step own max T
/// over N` (T in ticks of the counter, N the steps over `STEP_LIMIT_TICKS`).
pub fn own_text(max_ticks: u64, over: u32, out: &mut impl Write) {
    let _ = write!(out, "{} own max {max_ticks} over {over}", NAMES[STEP]);
}

/// The line of the worst step of a kind in wall time, after the same prefix (`step worst ...` the
/// first step of a run, `step inrun ...` a later one): `step worst wall W own O first F
/// left L state S pending P overruns R` (W in microseconds, O and L in ticks of the counter, F 1
/// for the first step of a run, S 1 when the thread works at its own level and 2 at the level
/// `low`).
pub fn worst_text(w: &Worst, out: &mut impl Write) {
    let _ = write!(
        out,
        "{} {} wall {} own {} first {} left {} state {} pending {} overruns {}",
        NAMES[STEP],
        if w.first { "worst" } else { "inrun" },
        w.wall_ns / 1_000,
        w.own_ticks,
        u8::from(w.first),
        w.left,
        w.state,
        w.pending,
        w.overruns
    );
}

/// The row `row` of the histogram, after the same prefix: `KIND hist FIRST a,b,...` with the
/// number of the first bucket of the row.
pub fn row_text(kind: usize, snap: &Snapshot, row: usize, out: &mut impl Write) {
    let _ = write!(out, "{} hist {} ", NAMES[kind], row * ROW);
    for (i, n) in snap.hist[row * ROW..(row + 1) * ROW].iter().enumerate() {
        let _ = write!(out, "{}{n}", if i == 0 { "" } else { "," });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buckets_are_25_us_wide_and_the_last_takes_all_above() {
        assert_eq!(bucket(0), 0);
        assert_eq!(bucket(24_999), 0);
        assert_eq!(bucket(25_000), 1);
        assert_eq!(bucket(49_999), 1);
        assert_eq!(bucket(774_999), 30);
        // The last bucket starts at 775 us: "more than 775 us" in the note.
        assert_eq!(bucket(775_000), 31);
        assert_eq!(bucket(1_000_000), 31);
        assert_eq!(bucket(u64::MAX), 31);
        assert_eq!(BUCKETS as u64 * BUCKET_NS - BUCKET_NS, 775_000);
    }

    #[test]
    fn the_sweep_deadline_is_on_the_grid_and_ten_ms_away_at_least() {
        assert_eq!(next_grid(0), GRID_NS);
        assert_eq!(next_grid(1), GRID_NS);
        assert_eq!(next_grid(GRID_NS - GRID_LEAD_NS), GRID_NS);
        // Too near: the point after.
        assert_eq!(next_grid(GRID_NS - GRID_LEAD_NS + 1), 2 * GRID_NS);
        assert_eq!(next_grid(GRID_NS), 2 * GRID_NS);
        for now in [5, 123_456_789, 9_999_999_999] {
            let at = next_grid(now);
            assert_eq!(at % GRID_NS, 0);
            assert!(at - now >= GRID_LEAD_NS && at - now <= GRID_NS + GRID_LEAD_NS);
        }
    }

    #[test]
    fn the_response_is_the_end_less_the_release() {
        assert_eq!(response(1_000, 1_000), Some(0));
        assert_eq!(response(1_000, 26_000), Some(25_000));
        // A release of 0 is no release (no timer was set yet).
        assert_eq!(response(0, 5_000), None);
        // An end before the release (a stale expiry) is no sample.
        assert_eq!(response(5_000, 4_999), None);
    }

    #[test]
    fn the_response_survives_a_wrapped_clock() {
        // The clock wrapped between the release and the end: 100 ns before the wrap, 200 after.
        assert_eq!(response(u64::MAX - 99, 100), Some(200));
        // And an end that lies before the release across the wrap is no sample.
        assert_eq!(response(100, u64::MAX - 99), None);
    }

    #[test]
    fn a_period_goes_to_its_bucket_with_the_maximum_and_the_late_count() {
        let r = Recorder::new();
        r.record(TIMER, 10, 10 + 30_000);
        r.record(TIMER, 10, 10 + 60_000);
        r.record(TIMER, 10, 10 + 999_999);
        // Exactly one period is on time, one microsecond past it is late.
        r.record(TIMER, 10, 10 + PERIOD_NS);
        r.record(TIMER, 10, 10 + PERIOD_NS + 1);
        let s = r.take(TIMER);
        assert_eq!(s.hist[1], 1);
        assert_eq!(s.hist[2], 1);
        assert_eq!(s.hist[31], 3);
        assert_eq!(s.periods(), 5);
        assert_eq!(s.max_ns, PERIOD_NS + 1);
        assert_eq!(s.late, 1);
        assert_eq!(s.skipped, 0);
        // The other kind saw nothing.
        assert_eq!(r.take(EVENT).periods(), 0);
    }

    #[test]
    fn a_sample_with_no_release_is_skipped_and_counted_apart() {
        let r = Recorder::new();
        r.record(EVENT, 0, 5_000);
        r.record(EVENT, 9_000, 8_000);
        r.record(EVENT, 1_000, 2_000);
        let s = r.take(EVENT);
        assert_eq!(s.skipped, 2);
        assert_eq!(s.periods(), 1);
        assert_eq!(s.late, 0);
    }

    #[test]
    fn a_step_is_recorded_from_the_end_of_the_step_before() {
        let r = Recorder::new();
        // Three steps in a run released at 1000 ns: ends at 11 us, 30 us and 1.2 ms.
        let mut free = 1_000;
        for end in [11_000, 30_000, 1_200_000] {
            r.record(STEP, free, end);
            free = end;
        }
        let s = r.take(STEP);
        assert_eq!(s.periods(), 3);
        assert_eq!(s.hist[0], 2);
        assert_eq!(s.hist[31], 1);
        // The longest step is the one that waited: 1.17 ms, late by the period's measure.
        assert_eq!(s.max_ns, 1_170_000);
        assert_eq!(s.late, 1);
        assert_eq!(r.take(TIMER).periods(), 0);
    }

    #[test]
    fn the_periods_on_the_grid_are_counted_with_their_longest_response() {
        let r = Recorder::new();
        // Even points of the grid are the windows of the clients.
        r.record(TIMER, 4 * GRID_NS, 4 * GRID_NS + 1_400_000);
        r.record(TIMER, 6 * GRID_NS, 6 * GRID_NS + 400_000);
        let w = r.take(TIMER);
        assert_eq!(
            (w.window, w.window_late, w.window_max_ns),
            (2, 1, 1_400_000)
        );
        assert_eq!(w.grid, 2);
        r.record(TIMER, 3 * GRID_NS, 3 * GRID_NS + 400_000);
        r.record(TIMER, 4 * GRID_NS, 4 * GRID_NS + 900_000);
        // Off the grid, and not a timer period: not counted.
        r.record(TIMER, 4 * GRID_NS + 1, 4 * GRID_NS + 2_000_000);
        r.record(EVENT, 5 * GRID_NS, 5 * GRID_NS + 3_000_000);
        let s = r.take(TIMER);
        assert_eq!((s.grid, s.grid_max_ns), (2, 900_000));
        assert_eq!(r.take(EVENT).grid, 0);
        assert_eq!(r.take(TIMER).grid, 0);
    }

    #[test]
    fn the_own_time_of_a_step_is_the_longest_and_the_count_over_the_limit() {
        let r = Recorder::new();
        r.own(5_000);
        r.own(STEP_LIMIT_TICKS);
        r.own(STEP_LIMIT_TICKS + 1);
        r.own(9_000);
        assert_eq!(r.take_own(), (STEP_LIMIT_TICKS + 1, 1));
        assert_eq!(r.take_own(), (0, 0));
        let mut line = std::string::String::new();
        own_text(13_374, 2, &mut line);
        assert_eq!(line, "step own max 13374 over 2");
    }

    #[test]
    fn the_worst_step_of_each_kind_is_the_longest_in_wall_time_and_a_read_resets_it() {
        let r = Recorder::new();
        let step = |wall_ns, left, first| Worst {
            wall_ns,
            own_ticks: 9_000,
            first,
            left,
            state: 2,
            pending: 3,
            overruns: 5,
        };
        r.note_worst(step(2_000_000, 7, true));
        r.note_worst(step(1_000_000, 8, true));
        r.note_worst(step(3_000_000, 9, true));
        r.note_worst(step(2_500_000, 4, false));
        assert_eq!(r.worst_wall_ns(true), 3_000_000);
        assert_eq!(r.worst_wall_ns(false), 2_500_000);
        let [first, later] = r.take_worst();
        assert_eq!(
            (first.wall_ns, first.left, first.first),
            (3_000_000, 9, true)
        );
        assert_eq!(
            (later.wall_ns, later.left, later.first),
            (2_500_000, 4, false)
        );
        assert_eq!(r.take_worst().map(|w| w.wall_ns), [0, 0]);
        let mut line = std::string::String::new();
        worst_text(&first, &mut line);
        assert_eq!(
            line,
            "step worst wall 3000 own 9000 first 1 left 9 state 2 pending 3 overruns 5"
        );
        line.clear();
        worst_text(&later, &mut line);
        assert!(line.starts_with("step inrun wall 2500 "), "{line}");
    }

    #[test]
    fn the_periods_that_end_in_the_blind_time_after_a_report_are_skipped() {
        let r = Recorder::new();
        r.blind_until(1_000);
        r.record(TIMER, 100, 999);
        r.record(EVENT, 900, 1_000);
        let t = r.take(TIMER);
        assert_eq!((t.periods(), t.skipped), (0, 1));
        assert_eq!(r.take(EVENT).periods(), 1);
    }

    #[test]
    fn a_read_resets_the_records() {
        let r = Recorder::new();
        r.record(TIMER, 1, 2_000_000);
        let first = r.take(TIMER);
        assert_eq!((first.periods(), first.late), (1, 1));
        let second = r.take(TIMER);
        assert_eq!(second.periods(), 0);
        assert_eq!(second.max_ns, 0);
        assert_eq!(second.late, 0);
        r.record(TIMER, 1, 1_001);
        assert_eq!(r.take(TIMER).periods(), 1);
    }

    #[test]
    fn a_counter_that_wraps_stays_a_counter() {
        // The bucket counters are 32 bits; the sum of the snapshot is 64.
        let r = Recorder::new();
        r.kinds[TIMER].hist[3].store(u32::MAX, Ordering::Relaxed);
        r.record(TIMER, 1, 1 + 3 * BUCKET_NS);
        let s = r.take(TIMER);
        assert_eq!(s.hist[3], 0, "the counter wrapped to zero");
        let full = Snapshot {
            hist: [u32::MAX; BUCKETS],
            max_ns: 0,
            max_end_ns: 0,
            late: 0,
            skipped: 0,
            grid: 0,
            grid_max_ns: 0,
            window: 0,
            window_late: 0,
            window_max_ns: 0,
        };
        assert_eq!(full.periods(), BUCKETS as u64 * u64::from(u32::MAX));
    }

    #[test]
    fn the_p99_is_the_upper_edge_of_the_bucket_with_the_99th_period() {
        let mut s = Snapshot {
            hist: [0; BUCKETS],
            max_ns: 123_456,
            max_end_ns: 0,
            late: 0,
            skipped: 0,
            grid: 0,
            grid_max_ns: 0,
            window: 0,
            window_late: 0,
            window_max_ns: 0,
        };
        assert_eq!(s.p99_ns(), 0);
        s.hist[0] = 99;
        s.hist[4] = 1;
        // 99 of 100 are in bucket 0: the p99 is the edge of bucket 0.
        assert_eq!(s.p99_ns(), BUCKET_NS);
        s.hist[0] = 98;
        s.hist[4] = 2;
        assert_eq!(s.p99_ns(), 5 * BUCKET_NS);
        // The last bucket answers with the longest response.
        s.hist = [0; BUCKETS];
        s.hist[31] = 5;
        assert_eq!(s.p99_ns(), 123_456);
    }

    #[test]
    fn a_mark_records_in_its_kind() {
        let r = Recorder::new();
        Mark::timer(100).end(&r, 100 + 26_000);
        Mark::event(100).end(&r, 100 + 51_000);
        Mark::none().end(&r, 7);
        assert_eq!(r.take(TIMER).hist[1], 1);
        let e = r.take(EVENT);
        assert_eq!(e.hist[2], 1);
        assert_eq!(e.skipped, 1);
    }

    #[test]
    fn the_head_names_the_kind_and_the_rows_list_the_buckets() {
        let mut s = Snapshot {
            hist: [0; BUCKETS],
            max_ns: 1_234_567,
            max_end_ns: 9_000_000,
            late: 2,
            skipped: 1,
            grid: 0,
            grid_max_ns: 0,
            window: 0,
            window_late: 0,
            window_max_ns: 0,
        };
        s.hist[0] = 3;
        s.hist[31] = 4;
        let mut head = std::string::String::new();
        head_text(TIMER, &s, 9, 12_000_000, &mut head);
        assert_eq!(
            head,
            "timer periods 7 max 1234 p99 1234 late 2 skipped 1 drops 9 ago 3"
        );
        let mut spent = std::string::String::new();
        let mut grid = s;
        grid.grid = 7;
        grid.grid_max_ns = 456_789;
        spent_text(4, &grid, &mut spent);
        assert_eq!(
            spent,
            "timer spent 4 grid 7 gridmax 456 window 0 windowlate 0 windowmax 0"
        );
        spent.clear();
        // A phase of a few minutes: under 10^6 overruns, under 10^5 periods on the grid and in
        // the windows, responses under 10 s.
        grid.grid = 99_999;
        grid.grid_max_ns = 9_999_999_000;
        grid.window = 99_999;
        grid.window_late = 99_999;
        grid.window_max_ns = 9_999_999_000;
        spent_text(999_999, &grid, &mut spent);
        assert!(spent.len() + "netd: switch response seq 99 ".len() < 128);
        let mut first = std::string::String::new();
        row_text(TIMER, &s, 0, &mut first);
        assert_eq!(first, "timer hist 0 3,0,0,0");
        let mut last = std::string::String::new();
        row_text(EVENT, &s, BUCKETS / ROW - 1, &mut last);
        assert_eq!(last, "event hist 28 0,0,0,4");
        // The longest line stays under the 128 bytes of a part of the console.
        let mut worst = std::string::String::new();
        let full = Snapshot {
            hist: [u32::MAX; BUCKETS],
            max_ns: 10_000_000_000_000,
            max_end_ns: 1,
            late: u32::MAX,
            skipped: u32::MAX,
            grid: 0,
            grid_max_ns: 0,
            window: 0,
            window_late: 0,
            window_max_ns: 0,
        };
        row_text(TIMER, &full, 3, &mut worst);
        assert!(worst.len() + "netd: switch response seq 99 ".len() < 128);
        // A phase of a few minutes: under 10^7 periods, under 10^6 late, skipped, dropped or
        // milliseconds ago, responses under 100 s, and fewer than 100 reports.
        let long = Snapshot {
            hist: [100_000; BUCKETS],
            max_ns: 99_000_000_000,
            max_end_ns: 1,
            late: 999_999,
            skipped: 999_999,
            grid: 0,
            grid_max_ns: 0,
            window: 0,
            window_late: 0,
            window_max_ns: 0,
        };
        let mut head = std::string::String::new();
        head_text(TIMER, &long, 999_999, 999_999_000_000, &mut head);
        assert!(head.len() + "netd: switch response seq 99 ".len() < 128);
    }
}
