// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the steps of the switch thread do in each period of 1 ms, for the measurement of the
//! overload (issue 877, the feature `switch-period-trace`). The switch thread notes every step
//! (`Acc::step`): what woke it, its own time, the time of the consumers' entries, whether it did
//! any work, and what the kernel says of the thread's budget after it. A period of the grid of
//! 1 ms closes when a step ends in the next one; the closed period goes into counters that the
//! service's main thread reads and resets when the probe asks, outside the thread's path
//! (`Recorder`). Nothing here prints, allocates or takes a lock.

use core::fmt::Write;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The length of a period.
pub const PERIOD_NS: u64 = 1_000_000;
/// The wake classes: a step the thread went on with (no `receive`), the timer, an interrupt, and
/// the notifications by their label (0 to 3 and above).
pub const WAKES: usize = 8;
pub const WAKE_NAMES: [&str; WAKES] = [
    "cont",
    "timer",
    "irq",
    "tx",
    "rx",
    "back",
    "other",
    "unlabeled",
];
/// The buckets of the histograms of counts (the last holds all above).
pub const COUNTS: usize = 16;
/// The pending replenishments the kernel can hold (`SS_REPL_MAX`) and one more bucket.
pub const PENDING: usize = 6;

/// What one step did, for the accumulator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StepNote {
    /// The clock at the end of the step, nanoseconds.
    pub end_ns: u64,
    /// The wall time from the moment the thread was free to the end of the step.
    pub wall_ns: u64,
    pub wake: u8,
    /// The thread's own time in the step, and the part of it the consumers' entries took by the
    /// service's own count (`Period`).
    pub own_ns: u64,
    pub consumers_ns: u64,
    /// The entries of the consumers, and the other work items (buffers taken from the wire,
    /// frames of the stack, buffers given back, commands): none of them makes a step without work.
    pub entries: u32,
    pub work: u32,
    /// The share of the period was spent when the step ended.
    pub share_spent: bool,
    /// The kernel's budget after the step: the overruns so far, the state, the replenishments
    /// pending; `known` is false when the read failed.
    pub known: bool,
    pub overruns: u64,
    pub state: u64,
    pub pending: u64,
}

/// The period being built.
#[derive(Clone, Copy, Debug, Default)]
struct Open {
    index: u64,
    steps: u32,
    idle: u32,
    idle_after_spent: u32,
    own_ns: u64,
    consumers_ns: u64,
    idle_own_ns: u64,
    entries: u32,
    ran_out: bool,
    pending_max: u64,
    wait_max_ns: u64,
    /// The steps of each wake class (`WAKE_NAMES`).
    wakes: [u32; WAKES],
}

/// The accumulator the switch thread keeps: the open period and the overruns seen.
#[derive(Clone, Copy, Debug, Default)]
pub struct Acc {
    open: Open,
    seen_overruns: Option<u64>,
}

impl Acc {
    pub const fn new() -> Acc {
        Acc {
            open: Open {
                index: 0,
                steps: 0,
                idle: 0,
                idle_after_spent: 0,
                own_ns: 0,
                consumers_ns: 0,
                idle_own_ns: 0,
                entries: 0,
                ran_out: false,
                pending_max: 0,
                wait_max_ns: 0,
                wakes: [0; WAKES],
            },
            seen_overruns: None,
        }
    }

    /// A step ended. The period that was open closes into `into` when this step ends in a later
    /// one.
    pub fn step(&mut self, n: StepNote, into: &Recorder) {
        let index = n.end_ns / PERIOD_NS;
        if index != self.open.index && self.open.steps > 0 {
            into.close(&self.open);
            self.open = Open::default();
        }
        self.open.index = index;
        let idle = n.work == 0 && n.entries == 0;
        let o = &mut self.open;
        o.steps += 1;
        o.wakes[(n.wake as usize).min(WAKES - 1)] += 1;
        o.own_ns += n.own_ns;
        o.consumers_ns += n.consumers_ns;
        o.entries += n.entries;
        if idle {
            o.idle += 1;
            o.idle_own_ns += n.own_ns;
            if n.share_spent {
                o.idle_after_spent += 1;
            }
        }
        o.wait_max_ns = o.wait_max_ns.max(n.wall_ns.saturating_sub(n.own_ns));
        if n.known {
            if let Some(before) = self.seen_overruns
                && n.overruns > before
            {
                o.ran_out = true;
                o.pending_max = o.pending_max.max(n.pending);
            }
            self.seen_overruns = Some(n.overruns);
        }
        into.wake(n.wake, n.own_ns, idle);
    }
}

/// The counters of the closed periods, written by the switch thread alone and read and reset by
/// the main thread.
pub struct Recorder {
    periods: AtomicU32,
    steps_hist: [AtomicU32; COUNTS],
    idle_hist: [AtomicU32; COUNTS],
    idle_after_spent_hist: [AtomicU32; COUNTS],
    /// Periods in which the budget ran out, and in them: the sums of the steps' own time, the
    /// consumers' time, the own time of the steps with no work, the steps and the idle steps.
    out_periods: AtomicU32,
    out_own_ns: AtomicU64,
    out_consumers_ns: AtomicU64,
    out_idle_own_ns: AtomicU64,
    out_steps: AtomicU32,
    out_idle_steps: AtomicU32,
    /// Of those, the periods whose steps ran less than the budget `c_ns`, and those that waited
    /// longer than a period at the kernel's low level.
    out_below_c: AtomicU32,
    out_wait_over: AtomicU32,
    /// The pending replenishments at the run-out, by count, and with four pending a wait over T.
    out_pending: [AtomicU32; PENDING],
    out_full_and_waited: AtomicU32,
    /// The steps of the run-out periods by wake class.
    out_wakes: [AtomicU32; WAKES],
    /// The periods with no run-out: their sum of own time and their count of steps.
    ok_periods: AtomicU32,
    ok_own_ns: AtomicU64,
    ok_steps: AtomicU32,
    wake_count: [AtomicU32; WAKES],
    wake_idle: [AtomicU32; WAKES],
    wake_own_ns: [AtomicU64; WAKES],
    wake_own_max_ns: [AtomicU64; WAKES],
    c_ns: AtomicU64,
}

macro_rules! zeros {
    ($t:ident, $n:expr) => {
        [const { $t::new(0) }; $n]
    };
}

impl Recorder {
    pub const fn new() -> Recorder {
        Recorder {
            periods: AtomicU32::new(0),
            steps_hist: zeros!(AtomicU32, COUNTS),
            idle_hist: zeros!(AtomicU32, COUNTS),
            idle_after_spent_hist: zeros!(AtomicU32, COUNTS),
            out_periods: AtomicU32::new(0),
            out_own_ns: AtomicU64::new(0),
            out_consumers_ns: AtomicU64::new(0),
            out_idle_own_ns: AtomicU64::new(0),
            out_steps: AtomicU32::new(0),
            out_idle_steps: AtomicU32::new(0),
            out_below_c: AtomicU32::new(0),
            out_wait_over: AtomicU32::new(0),
            out_pending: zeros!(AtomicU32, PENDING),
            out_full_and_waited: AtomicU32::new(0),
            out_wakes: zeros!(AtomicU32, WAKES),
            ok_periods: AtomicU32::new(0),
            ok_own_ns: AtomicU64::new(0),
            ok_steps: AtomicU32::new(0),
            wake_count: zeros!(AtomicU32, WAKES),
            wake_idle: zeros!(AtomicU32, WAKES),
            wake_own_ns: zeros!(AtomicU64, WAKES),
            wake_own_max_ns: zeros!(AtomicU64, WAKES),
            c_ns: AtomicU64::new(0),
        }
    }

    /// The budget of the thread in each period, for the comparison of a period's own time with it.
    pub fn set_budget_ns(&self, c_ns: u64) {
        self.c_ns.store(c_ns, Ordering::Relaxed);
    }

    fn wake(&self, wake: u8, own_ns: u64, idle: bool) {
        let w = usize::from(wake).min(WAKES - 1);
        self.wake_count[w].fetch_add(1, Ordering::Relaxed);
        if idle {
            self.wake_idle[w].fetch_add(1, Ordering::Relaxed);
        }
        self.wake_own_ns[w].fetch_add(own_ns, Ordering::Relaxed);
        self.wake_own_max_ns[w].fetch_max(own_ns, Ordering::Relaxed);
    }

    fn close(&self, o: &Open) {
        let bin = |n: u32| (n as usize).min(COUNTS - 1);
        self.periods.fetch_add(1, Ordering::Relaxed);
        self.steps_hist[bin(o.steps)].fetch_add(1, Ordering::Relaxed);
        self.idle_hist[bin(o.idle)].fetch_add(1, Ordering::Relaxed);
        self.idle_after_spent_hist[bin(o.idle_after_spent)].fetch_add(1, Ordering::Relaxed);
        if o.ran_out {
            self.out_periods.fetch_add(1, Ordering::Relaxed);
            self.out_own_ns.fetch_add(o.own_ns, Ordering::Relaxed);
            self.out_consumers_ns
                .fetch_add(o.consumers_ns, Ordering::Relaxed);
            self.out_idle_own_ns
                .fetch_add(o.idle_own_ns, Ordering::Relaxed);
            self.out_steps.fetch_add(o.steps, Ordering::Relaxed);
            self.out_idle_steps.fetch_add(o.idle, Ordering::Relaxed);
            for (sum, n) in self.out_wakes.iter().zip(o.wakes) {
                sum.fetch_add(n, Ordering::Relaxed);
            }
            let c = self.c_ns.load(Ordering::Relaxed);
            if o.own_ns < c {
                self.out_below_c.fetch_add(1, Ordering::Relaxed);
            }
            let waited = o.wait_max_ns > PERIOD_NS;
            if waited {
                self.out_wait_over.fetch_add(1, Ordering::Relaxed);
            }
            let p = (o.pending_max as usize).min(PENDING - 1);
            self.out_pending[p].fetch_add(1, Ordering::Relaxed);
            if o.pending_max >= 4 && waited {
                self.out_full_and_waited.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.ok_periods.fetch_add(1, Ordering::Relaxed);
            self.ok_own_ns.fetch_add(o.own_ns, Ordering::Relaxed);
            self.ok_steps.fetch_add(o.steps, Ordering::Relaxed);
        }
    }

    /// The report of the phase since the last read, which resets the counters. Each line goes to
    /// `emit` and stays under 128 bytes.
    pub fn report(&self, emit: &mut dyn FnMut(core::fmt::Arguments<'_>)) {
        let take = |a: &AtomicU32| a.swap(0, Ordering::Relaxed);
        let take64 = |a: &AtomicU64| a.swap(0, Ordering::Relaxed);
        let hist =
            |a: &[AtomicU32; COUNTS]| -> [u32; COUNTS] { core::array::from_fn(|i| take(&a[i])) };
        let periods = take(&self.periods);
        let steps = hist(&self.steps_hist);
        let idle = hist(&self.idle_hist);
        let idle_spent = hist(&self.idle_after_spent_hist);
        let out_periods = take(&self.out_periods);
        let out_steps = take(&self.out_steps);
        let out_idle_steps = take(&self.out_idle_steps);
        let ok_periods = take(&self.ok_periods);
        let ok_steps = take(&self.ok_steps);
        emit(format_args!(
            "periods {periods} runout {out_periods} ok {ok_periods} c {} us",
            self.c_ns.load(Ordering::Relaxed) / 1_000
        ));
        emit(format_args!("steps per period {:?}", &steps[..8]));
        emit(format_args!("steps per period 8+ {:?}", &steps[8..]));
        emit(format_args!("idle steps per period {:?}", &idle[..8]));
        emit(format_args!(
            "idle steps after the share {:?}",
            &idle_spent[..8]
        ));
        let over2: u32 = idle[3..].iter().sum();
        let over2_spent: u32 = idle_spent[3..].iter().sum();
        emit(format_args!(
            "periods with more than 2 idle steps {over2}, after the share {over2_spent}"
        ));
        emit(format_args!(
            "runout periods: steps {out_steps} idle {out_idle_steps} own {} us consumers {} us idle own {} us",
            take64(&self.out_own_ns) / 1_000,
            take64(&self.out_consumers_ns) / 1_000,
            take64(&self.out_idle_own_ns) / 1_000
        ));
        emit(format_args!(
            "runout periods: own below c {} wait over t {} pending {:?} pending 4 and waited {}",
            take(&self.out_below_c),
            take(&self.out_wait_over),
            core::array::from_fn::<u32, PENDING, _>(|i| take(&self.out_pending[i])),
            take(&self.out_full_and_waited)
        ));
        // The order of `WAKE_NAMES`.
        emit(format_args!(
            "runout wakes cont/timer/irq/tx/rx/back/other/unlabeled {:?}",
            core::array::from_fn::<u32, WAKES, _>(|i| take(&self.out_wakes[i]))
        ));
        emit(format_args!(
            "other periods: steps {ok_steps} own {} us",
            take64(&self.ok_own_ns) / 1_000
        ));
        for (w, name) in WAKE_NAMES.iter().enumerate() {
            let n = take(&self.wake_count[w]);
            let idle_n = take(&self.wake_idle[w]);
            let own = take64(&self.wake_own_ns[w]);
            let max = take64(&self.wake_own_max_ns[w]);
            emit(format_args!(
                "wake {} steps {n} idle {idle_n} own sum {} us max {} us",
                name,
                own / 1_000,
                max / 1_000
            ));
        }
    }
}

impl Default for Recorder {
    fn default() -> Recorder {
        Recorder::new()
    }
}

/// A line of the report as text, for the tests and for the service's printing.
pub fn collect(r: &Recorder) -> alloc_free::Lines {
    let mut lines = alloc_free::Lines::default();
    r.report(&mut |a| {
        let _ = lines.push(a);
    });
    lines
}

/// Fixed-size storage for the lines of a report, so that the host test needs no allocation here.
pub mod alloc_free {
    use super::Write;

    pub struct Lines {
        text: [[u8; 128]; 24],
        len: [usize; 24],
        count: usize,
    }

    struct Cursor<'a>(&'a mut [u8], usize);

    impl Write for Cursor<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let b = s.as_bytes();
            let room = self.0.len() - self.1;
            let n = b.len().min(room);
            self.0[self.1..self.1 + n].copy_from_slice(&b[..n]);
            self.1 += n;
            if n < b.len() {
                Err(core::fmt::Error)
            } else {
                Ok(())
            }
        }
    }

    impl Default for Lines {
        fn default() -> Lines {
            Lines {
                text: [[0; 128]; 24],
                len: [0; 24],
                count: 0,
            }
        }
    }

    impl Lines {
        pub fn push(&mut self, a: core::fmt::Arguments<'_>) -> core::fmt::Result {
            let i = self.count;
            if i >= self.text.len() {
                return Err(core::fmt::Error);
            }
            let mut c = Cursor(&mut self.text[i], 0);
            let r = c.write_fmt(a);
            self.len[i] = c.1;
            self.count += 1;
            r
        }

        pub fn len(&self) -> usize {
            self.count
        }

        pub fn is_empty(&self) -> bool {
            self.count == 0
        }

        pub fn get(&self, i: usize) -> &str {
            core::str::from_utf8(&self.text[i][..self.len[i]]).unwrap_or("")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(end_ms: u64, work: u32, spent: bool, overruns: u64, pending: u64) -> StepNote {
        StepNote {
            end_ns: end_ms * PERIOD_NS + 500,
            wall_ns: 150_000,
            wake: 1,
            own_ns: 150_000,
            consumers_ns: if work > 0 { 100_000 } else { 0 },
            entries: work,
            work,
            share_spent: spent,
            known: true,
            overruns,
            state: 1,
            pending,
        }
    }

    #[test]
    fn a_period_closes_when_a_step_ends_in_the_next_and_counts_its_steps() {
        let rec = Recorder::new();
        rec.set_budget_ns(400_000);
        let mut acc = Acc::new();
        for _ in 0..3 {
            acc.step(note(5, 2, false, 0, 0), &rec);
        }
        acc.step(note(6, 0, false, 0, 0), &rec);
        // The period 6 is still open: one closed period of 3 steps.
        let lines = collect(&rec);
        assert!(lines.get(0).starts_with("periods 1 runout 0 ok 1"));
        assert!(lines.get(1).contains("[0, 0, 0, 1,"), "{}", lines.get(1));
    }

    #[test]
    fn idle_steps_after_the_share_and_a_runout_period_are_told() {
        let rec = Recorder::new();
        rec.set_budget_ns(400_000);
        let mut acc = Acc::new();
        acc.step(note(1, 0, false, 0, 0), &rec);
        // The period 2: a step with work, then three idle steps after the share, a run-out.
        acc.step(note(2, 4, true, 0, 0), &rec);
        for _ in 0..3 {
            acc.step(note(2, 0, true, 1, 4), &rec);
        }
        acc.step(note(3, 0, false, 1, 0), &rec);
        let lines = collect(&rec);
        assert!(
            lines.get(0).starts_with("periods 2 runout 1 ok 1"),
            "{}",
            lines.get(0)
        );
        assert!(
            lines
                .get(5)
                .contains("more than 2 idle steps 1, after the share 1"),
            "{}",
            lines.get(5)
        );
        // The four steps of the run-out period came by the timer (`note`).
        assert!(
            lines.get(8).ends_with("[0, 4, 0, 0, 0, 0, 0, 0]"),
            "{}",
            lines.get(8)
        );
        // Own time 600 us in the run-out period is above c: not counted as below it.
        assert!(lines.get(7).contains("own below c 0"), "{}", lines.get(7));
        assert!(
            lines.get(7).contains("pending [0, 0, 0, 0, 1, 0]"),
            "{}",
            lines.get(7)
        );
    }

    #[test]
    fn the_report_resets_the_counters() {
        let rec = Recorder::new();
        let mut acc = Acc::new();
        acc.step(note(1, 1, false, 0, 0), &rec);
        acc.step(note(2, 1, false, 0, 0), &rec);
        assert!(collect(&rec).get(0).starts_with("periods 1"));
        assert!(collect(&rec).get(0).starts_with("periods 0"));
    }
}
