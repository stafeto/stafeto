// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The counters of SMP stage 6 (feature `smp-measure`, xtask smp-measure):
//! for each CPU, the time its stretches in the kernel took, the longest of
//! them (the blocking a high-priority thread meets, OBJ waits included), and
//! the waits for `OBJ`; for each kind of section, how often `OBJ` was taken
//! and how long it was held and waited for. A stretch begins at an entry from
//! EL0 or at the wake from the idle sleep, and ends at the way to EL0 or
//! where the CPU goes idle: idle time is no kernel time. A program resets them and has the
//! kernel print them with two writes to the debug resource
//! (`smp-measure reset`, `smp-measure report`), so that a number covers one
//! storm of calls alone. Ticks of the counter, instructions under `-icount`.
//!
//! Each hold goes into a histogram, the longest and the windows of its CPU
//! after the lock is free (`smp-measure holds P`, stafeto#1761).

use crate::arch::cpu;
use crate::obj::{self, KINDS};
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// CPUs the table has rows for.
const CPUS: usize = kboot::bootinfo::MAX_CPUS;

/// The numbers of one CPU, written by that CPU alone, on lines of its own.
#[repr(align(128))]
struct Row {
    /// The counter at the start of the stretch in the kernel the CPU is in,
    /// 0 outside one.
    entered: AtomicU64,
    entries: AtomicU64,
    kernel: AtomicU64,
    longest: AtomicU64,
    acquires: AtomicU64,
    wait: AtomicU64,
    longest_wait: AtomicU64,
    /// The wait of the section this CPU holds, until its release counts it.
    waiting: AtomicU64,
    /// The sections of each kind (`obj::serving`): takes, ticks held, ticks
    /// waited for.
    kinds: [Sections; KINDS],
    holds: [Holds; KINDS],
    /// The holds of no name (kind 0, a later section of a call) by the kind
    /// of the last named hold on this CPU, a hint alone: an interrupt may
    /// have come between. Their number and the longest.
    after: [[AtomicU64; 2]; KINDS],
    /// The kind of the last named hold of this CPU.
    named: AtomicU64,
    windows: [Window; 2],
    /// The section that reads or resets the counters counts in none.
    quiet: AtomicU64,
    /// The idle poll (idle.rs): windows that ended with an interrupt or a
    /// bell, windows that ran out, ticks in windows, the window now, bells
    /// this CPU rang that needed no SGI, and those that did.
    hits: AtomicU64,
    naps: AtomicU64,
    misses: AtomicU64,
    polled: AtomicU64,
    window: AtomicU64,
    saved: AtomicU64,
    sent: AtomicU64,
}

/// The buckets of a histogram of holds: bucket n counts those of 2^n ticks up
/// to 2^(n+1), the last one all from 2^23 on.
const BUCKETS: usize = 24;
/// A hold from this long counts as long in a window, in microseconds.
const LONG_US: u64 = 8;
/// The windows the held time is summed over, in microseconds.
const WINDOWS_US: [u64; 2] = [1_000, 10_000];

/// The holds of one kind on one CPU: the histogram, the longest, and where
/// that one was (the counter at its end and the thread number).
struct Holds {
    buckets: [AtomicU64; BUCKETS],
    longest: AtomicU64,
    at: AtomicU64,
    thread: AtomicU64,
}

/// The time `OBJ` was held by one CPU in a window of the counter, and the
/// long holds in it: the window now, and the most of any window. The windows
/// are fixed, so a sliding one holds at most twice the figure; a hold counts
/// in the window of its end.
struct Window {
    number: AtomicU64,
    sum: AtomicU64,
    long: AtomicU64,
    most_sum: AtomicU64,
    most_long: AtomicU64,
}

/// The sections of one kind on one CPU.
struct Sections {
    takes: AtomicU64,
    hold: AtomicU64,
    wait: AtomicU64,
}

impl Row {
    const fn new() -> Self {
        Self {
            entered: AtomicU64::new(0),
            entries: AtomicU64::new(0),
            kernel: AtomicU64::new(0),
            longest: AtomicU64::new(0),
            acquires: AtomicU64::new(0),
            wait: AtomicU64::new(0),
            longest_wait: AtomicU64::new(0),
            waiting: AtomicU64::new(0),
            kinds: [const {
                Sections {
                    takes: AtomicU64::new(0),
                    hold: AtomicU64::new(0),
                    wait: AtomicU64::new(0),
                }
            }; KINDS],
            holds: [const {
                Holds {
                    buckets: [const { AtomicU64::new(0) }; BUCKETS],
                    longest: AtomicU64::new(0),
                    at: AtomicU64::new(0),
                    thread: AtomicU64::new(0),
                }
            }; KINDS],
            after: [const { [const { AtomicU64::new(0) }; 2] }; KINDS],
            windows: [const {
                Window {
                    number: AtomicU64::new(0),
                    sum: AtomicU64::new(0),
                    long: AtomicU64::new(0),
                    most_sum: AtomicU64::new(0),
                    most_long: AtomicU64::new(0),
                }
            }; 2],
            named: AtomicU64::new(0),
            quiet: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            naps: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            polled: AtomicU64::new(0),
            window: AtomicU64::new(0),
            saved: AtomicU64::new(0),
            sent: AtomicU64::new(0),
        }
    }

    fn clear(&self) {
        for kind in &self.kinds {
            kind.takes.store(0, Relaxed);
            kind.hold.store(0, Relaxed);
            kind.wait.store(0, Relaxed);
        }
        for holds in &self.holds {
            for bucket in &holds.buckets {
                bucket.store(0, Relaxed);
            }
            holds.longest.store(0, Relaxed);
        }
        for after in self.after.iter().flatten() {
            after.store(0, Relaxed);
        }
        for window in &self.windows {
            window.number.store(0, Relaxed);
            window.sum.store(0, Relaxed);
            window.long.store(0, Relaxed);
            window.most_sum.store(0, Relaxed);
            window.most_long.store(0, Relaxed);
        }
        for word in [
            &self.entered,
            &self.entries,
            &self.kernel,
            &self.longest,
            &self.acquires,
            &self.wait,
            &self.longest_wait,
            &self.hits,
            &self.naps,
            &self.misses,
            &self.polled,
            &self.saved,
            &self.sent,
        ] {
            word.store(0, Relaxed);
        }
    }
}

/// Set by `smp-measure stop` until the next reset: nothing is counted, so
/// that the parts of a report describe one window.
static STOPPED: AtomicBool = AtomicBool::new(false);
/// The counter at the last stop.
static STOPPED_AT: AtomicU64 = AtomicU64::new(0);
/// The counter at the end of the last reset. The reset holds `OBJ` for long,
/// and a wait that began before this counts as no wait.
static RESET_DONE: AtomicU64 = AtomicU64::new(0);

static ROWS: [Row; CPUS] = [const { Row::new() }; CPUS];

fn row() -> &'static Row {
    &ROWS[cpu::this().index().min(CPUS - 1)]
}

/// An entry from EL0 at `now` (`thread::user_ran`), or the wake from the idle
/// sleep (`sched::sleep`): a stretch in the kernel begins.
pub fn entered(now: u64) {
    row().entered.store(now, Relaxed);
}

/// The way out to EL0 at `now` (`thread::user_resumes`), or the start of the
/// idle sleep (`sched::sleep`): the stretch ends.
pub fn resumed(now: u64) {
    let row = row();
    let since = row.entered.swap(0, Relaxed);
    if since != 0 && !STOPPED.load(Relaxed) {
        let took = now.wrapping_sub(since);
        row.entries.fetch_add(1, Relaxed);
        row.kernel.fetch_add(took, Relaxed);
        if took > row.longest.load(Relaxed) {
            row.longest.store(took, Relaxed);
        }
    }
}

/// A CPU waited `ticks` for `OBJ` (`obj::acquire`), which it now holds: the
/// number is kept and counted when the section is over (`held`).
pub fn waited(ticks: u64) {
    let began = crate::arch::timer::now_unordered().wrapping_sub(ticks);
    let ticks = if began < RESET_DONE.load(Relaxed) {
        0
    } else {
        ticks
    };
    row().waiting.store(ticks, Relaxed);
}

/// Whether the section of this CPU that is ending counts: asked once, under
/// `OBJ`, so that a stop or a reset of another CPU falls wholly before it or
/// after it.
pub fn counting() -> bool {
    row().quiet.swap(0, Relaxed) == 0 && !STOPPED.load(Relaxed)
}

/// A section of the kind `kind` ended after `held` ticks (`obj::release`),
/// and `counts` as `counting` said. Called with `OBJ` free, so that the count
/// makes no other CPU wait.
pub fn held(kind: usize, held: u64, counts: bool) {
    let row = row();
    let waited = row.waiting.swap(0, Relaxed);
    if !counts {
        return;
    }
    record(row, kind, held);
    row.acquires.fetch_add(1, Relaxed);
    row.wait.fetch_add(waited, Relaxed);
    if waited > row.longest_wait.load(Relaxed) {
        row.longest_wait.store(waited, Relaxed);
    }
    let sections = &row.kinds[kind];
    sections.takes.fetch_add(1, Relaxed);
    sections.hold.fetch_add(held, Relaxed);
    sections.wait.fetch_add(waited, Relaxed);
}

/// Puts one hold of `kind` into the histogram, the longest and the windows
/// of this CPU. Only this CPU adds; a reset of another CPU may zero a word
/// meanwhile, so the maxima are taken with `fetch_max`.
fn record(row: &Row, kind: usize, held: u64) {
    let now = crate::arch::timer::now_unordered();
    let hz = crate::arch::timer::frequency();
    let holds = &row.holds[kind];
    let bucket = ((held | 1).ilog2() as usize).min(BUCKETS - 1);
    holds.buckets[bucket].fetch_add(1, Relaxed);
    if held > holds.longest.fetch_max(held, Relaxed) {
        holds.at.store(now, Relaxed);
        let thread = crate::thread::current().map_or(0, crate::thread::number);
        holds.thread.store(u64::from(thread), Relaxed);
    }
    if kind != 0 {
        row.named.store(kind as u64, Relaxed);
    } else {
        let after = &row.after[(row.named.load(Relaxed) as usize).min(KINDS - 1)];
        after[0].fetch_add(1, Relaxed);
        after[1].fetch_max(held, Relaxed);
    }
    let long = held >= ticks(hz, LONG_US);
    for (window, us) in row.windows.iter().zip(WINDOWS_US) {
        let number = now / ticks(hz, us);
        if window.number.swap(number, Relaxed) != number {
            window.sum.store(0, Relaxed);
            window.long.store(0, Relaxed);
        }
        let sum = window.sum.fetch_add(held, Relaxed) + held;
        window.most_sum.fetch_max(sum, Relaxed);
        if long {
            let count = window.long.fetch_add(1, Relaxed) + 1;
            window.most_long.fetch_max(count, Relaxed);
        }
    }
}

/// The ticks of `us` microseconds at `hz`, one at least.
fn ticks(hz: u64, us: u64) -> u64 {
    (hz.saturating_mul(us) / 1_000_000).max(1)
}

/// The counter at the end of a hold, read after all before it.
#[inline(always)]
pub fn end_of_hold() -> u64 {
    #[cfg(feature = "obj-hold-plant")]
    plant();
    crate::arch::timer::now()
}

/// The planted holds of the images that prove the counters: 100 us in every
/// section of handle_close, and in every section of no name after a
/// reply_receive, which is its receive half.
#[cfg(feature = "obj-hold-plant")]
fn plant() {
    let named = crate::local::local().measure.named.load(Relaxed);
    let last = row().named.load(Relaxed);
    let close = obj::call_kind(abi::Call::HandleClose.number());
    if named == close || (named == 0 && last == obj::CALL_REPLY_RECEIVE) {
        let began = crate::arch::timer::now();
        let lasts = ticks(crate::arch::timer::frequency(), 100);
        while crate::arch::timer::now().wrapping_sub(began) < lasts {
            core::hint::spin_loop();
        }
    }
}

/// The section of this CPU counts in no counter: it reads or resets them,
/// and prints for a time no other section takes. Called inside that section.
pub fn quiet() {
    let row = row();
    row.quiet.store(1, Relaxed);
    crate::obj::restart_hold();
}

/// The name of a kind of section.
struct Kind(usize);

impl core::fmt::Display for Kind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self.0 as u64 {
            0 => "unnamed",
            obj::CALL_REPLY_RECEIVE => "ReplyReceive",
            obj::ENTRY_INTERRUPT => "interrupt",
            obj::ENTRY_CLEANUP => "cleanup",
            obj::ENTRY_FAULT => "fault",
            obj::ENTRY_PARK => "park",
            obj::ENTRY_ASID => "asid",
            obj::CLEAN_THREAD => "clean-thread",
            obj::CLEAN_CHANNEL => "clean-channel",
            obj::CLEAN_SESSION => "clean-session",
            obj::CLEAN_TIMER => "clean-timer",
            obj::CLEAN_IRQ => "clean-irq",
            obj::CLEAN_FIRE => "clean-fire",
            obj::CLEAN_MEMORY => "clean-memory",
            obj::CLEAN_PROCESS => "clean-process",
            obj::ENTRY_RECLAIM => "reclaim",
            obj::ENTRY_DRAIN => "drain",
            obj::CLEAN_MSI => "clean-msi",
            obj::CLEAN_BUDGET => "clean-budget",
            obj::CALL_DMA_PIN => "DmaPin",
            obj::CALL_DMA_UNPIN => "DmaUnpin",
            obj::ENTRY_LAZY_FAULT => "lazy-fault",
            obj::CALL_MEM_COMMIT => "MemCommit",
            obj::CALL_WATCHDOG => "Watchdog-shared",
            obj::KIND_DEBUG => "debug-shared",
            kind => {
                return match abi::Call::ALL
                    .iter()
                    .find(|c| u64::from(c.number()) == kind)
                {
                    Some(call) => write!(f, "{call:?}"),
                    None => write!(f, "kind-{kind}"),
                };
            }
        };
        f.write_str(name)
    }
}

/// The kinds in one part of the report of the holds: a part fits the ring of
/// the log, which nothing drains while it is printed.
const PART: usize = 16;

/// `smp-measure holds P`: the histograms, the longest holds and their places
/// of the kinds P * 16 and up, and in part 0 the windows of each CPU. Ends
/// with a line that counts the others, so that a lost record shows.
pub fn report_holds(part: usize) {
    let mut lines = 0;
    if part == 0 {
        kprintln!(
            "smp-measure holds counter {} Hz, long from {LONG_US} us; a sliding window holds at most twice a fixed one, a hold counts in the window of its end",
            crate::arch::timer::frequency()
        );
        lines += 1;
        for (i, row) in ROWS.iter().enumerate() {
            let [short, long] = &row.windows;
            if long.most_sum.load(Relaxed) == 0 {
                continue;
            }
            kprintln!(
                "smp-measure holds cpu {i}: 1 ms held most {} ticks, long holds most {}; 10 ms held most {} ticks, long holds most {}",
                short.most_sum.load(Relaxed),
                short.most_long.load(Relaxed),
                long.most_sum.load(Relaxed),
                long.most_long.load(Relaxed)
            );
            lines += 1;
        }
    }
    let by_kind = crate::obj::holds_by_kind();
    let from = part.saturating_mul(PART).min(KINDS);
    for (kind, &one) in by_kind.iter().enumerate().skip(from).take(PART) {
        let mut buckets = [0u64; BUCKETS];
        let mut longest = (0, 0, 0, 0);
        for (cpu, row) in ROWS.iter().enumerate() {
            let holds = &row.holds[kind];
            for (sum, bucket) in buckets.iter_mut().zip(&holds.buckets) {
                *sum += bucket.load(Relaxed);
            }
            let most = holds.longest.load(Relaxed);
            if most >= longest.0 {
                longest = (
                    most,
                    holds.at.load(Relaxed),
                    cpu,
                    holds.thread.load(Relaxed),
                );
            }
        }
        let count: u64 = buckets.iter().sum();
        if count == 0 {
            continue;
        }
        let (most, at, cpu, thread) = longest;
        kprintln!(
            "smp-measure holds kind {kind} {}: count {count}, longest {most} ticks at {at} cpu {cpu} thread {thread}, by kind {one}, buckets{}",
            Kind(kind),
            Buckets(&buckets)
        );
        lines += 1;
        if kind == 0 {
            for after in 0..KINDS {
                let count: u64 = ROWS.iter().map(|r| r.after[after][0].load(Relaxed)).sum();
                if count != 0 {
                    let most = ROWS
                        .iter()
                        .map(|r| r.after[after][1].load(Relaxed))
                        .max()
                        .unwrap_or(0);
                    kprintln!(
                        "smp-measure holds unnamed after {}: count {count}, longest {most} ticks",
                        Kind(after)
                    );
                    lines += 1;
                }
            }
        }
    }
    kprintln!("smp-measure holds part {part} end: {lines} lines");
}

/// The buckets that are not empty, as `n:count`.
struct Buckets<'a>(&'a [u64; BUCKETS]);

impl core::fmt::Display for Buckets<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (n, &count) in self.0.iter().enumerate() {
            if count != 0 {
                write!(f, " {n}:{count}")?;
            }
        }
        Ok(())
    }
}

/// The idle loop slept: with a `window` of poll in ticks (0 for none), the
/// window ended with an interrupt or a bell (`hit`), and the whole wait took
/// `ticks`.
pub fn polled(window: u64, hit: bool, ticks: u64) {
    let row = row();
    row.window.store(window, Relaxed);
    if window == 0 {
        row.naps.fetch_add(1, Relaxed);
    } else {
        row.polled.fetch_add(ticks.min(window), Relaxed);
        let which = if hit { &row.hits } else { &row.misses };
        which.fetch_add(1, Relaxed);
    }
}

/// The counter at the last periodic print of the poll counters.
static LAST_PRINT: AtomicU64 = AtomicU64::new(0);

/// CPU 0 prints the counters of the poll every 5 s, so that a run on a
/// machine that cannot send the request to report (VZ) shows them in the
/// kernel log: the counts are since the start of the kernel.
pub fn periodic(now: u64) {
    if cpu::this().index() != 0 {
        return;
    }
    let last = LAST_PRINT.load(Relaxed);
    if now.wrapping_sub(last) > 5 * crate::arch::timer::frequency() {
        LAST_PRINT.store(now, Relaxed);
        kprintln!(
            "smp-measure poll at {} s",
            now / crate::arch::timer::frequency()
        );
        report_poll();
    }
}

/// This CPU rang another one; `sgi` when the SGI went too.
pub fn rang(sgi: bool) {
    let which = if sgi { &row().sent } else { &row().saved };
    which.fetch_add(1, Relaxed);
}

/// The counter at the last reset.
static SINCE_RESET: AtomicU64 = AtomicU64::new(0);

/// Stops the count until the next reset.
pub fn stop() {
    if !STOPPED.swap(true, Relaxed) {
        STOPPED_AT.store(crate::arch::timer::now_unordered(), Relaxed);
    }
}

/// Starts a new count.
pub fn reset() {
    SINCE_RESET.store(crate::arch::timer::now_unordered(), Relaxed);
    for row in &ROWS {
        row.clear();
    }
    crate::obj::reset_holds();
    crate::obj::reset_stretches();
    STOPPED.store(false, Relaxed);
    RESET_DONE.store(crate::arch::timer::now(), Relaxed);
}

/// Prints the counters of the idle poll, a line for each CPU that polled or
/// rang.
pub fn report_poll() {
    for (i, row) in ROWS.iter().enumerate() {
        let rings = row.saved.load(Relaxed) + row.sent.load(Relaxed);
        if rings + row.hits.load(Relaxed) + row.misses.load(Relaxed) + row.naps.load(Relaxed) != 0 {
            kprintln!(
                "smp-measure poll cpu {i}: windows hit {}, missed {}, sleeps without a window {}, {} ticks polled, window {} ticks, bells without SGI {}, with SGI {}",
                row.hits.load(Relaxed),
                row.misses.load(Relaxed),
                row.naps.load(Relaxed),
                row.polled.load(Relaxed),
                row.window.load(Relaxed),
                row.saved.load(Relaxed),
                row.sent.load(Relaxed),
            );
        }
    }
}

/// Prints the count, a line for each CPU that entered the kernel.
pub fn report() {
    kprintln!("smp-measure counter {} Hz", crate::arch::timer::frequency());
    report_poll();
    for (i, row) in ROWS.iter().enumerate() {
        let entries = row.entries.load(Relaxed);
        if entries == 0 {
            continue;
        }
        kprintln!(
            "smp-measure cpu {i}: entries {entries}, kernel {} ticks, longest entry {}, OBJ taken {} times, wait {} ticks, longest wait {}",
            row.kernel.load(Relaxed),
            row.longest.load(Relaxed),
            row.acquires.load(Relaxed),
            row.wait.load(Relaxed),
            row.longest_wait.load(Relaxed),
        );
    }
    let end = if STOPPED.load(Relaxed) {
        STOPPED_AT.load(Relaxed)
    } else {
        crate::arch::timer::now_unordered()
    };
    kprintln!(
        "smp-measure window {} ticks",
        end.wrapping_sub(SINCE_RESET.load(Relaxed))
    );
    for kind in 0..KINDS {
        let sum = |word: fn(&Sections) -> &AtomicU64| -> u64 {
            ROWS.iter()
                .map(|row| word(&row.kinds[kind]).load(Relaxed))
                .sum()
        };
        let takes = sum(|s| &s.takes);
        if takes != 0 {
            kprintln!(
                "smp-measure kind {kind}: taken {takes} times, hold {} ticks, wait {} ticks",
                sum(|s| &s.hold),
                sum(|s| &s.wait),
            );
        }
    }
    let (held, kind) = crate::obj::longest_hold();
    kprintln!("smp-measure OBJ longest hold {held} ticks (kind {kind})");
    let stretches = crate::obj::stretches_by_takes();
    let most = stretches
        .iter()
        .rposition(|&(took, _)| took != 0)
        .unwrap_or(0);
    kprintln!(
        "smp-measure OBJ takes in a stretch {most}={}",
        stretches[most].0
    );
}
