// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The capture of the sampler of the program counter (kernel feature `stamps-pc`) on a machine
//! with no way out but its console (`cargo xtask aws bench --profile`, stafeto#953). The program
//! is a client of init that has the kernel's counters (KSTATS, under the name `log`). It watches
//! the count of samples taken (`pcfold::Trigger`): after a load of 8 s or more, and then quiet,
//! it stops the rings of the kernel, folds the samples by (CPU, process, thread, address) and
//! writes the fold to the console as the record `profile.pcf` between `STAFETO-BEGIN` and
//! `STAFETO-END`, gzip and base64, the framing `cargo xtask aws bench` reads. The record goes
//! out three times, 30 s apart, because the console of an instance keeps its last 64 KiB. The
//! process serials of the records of init come from init's own report of the CPU time
//! (`init: cost pcserial <program> <serial>`), and those of POSIX processes are for the host to
//! name.
//!
//! The feature `check` makes the program spin in two functions for 1.5 s and capture at once,
//! once, for `cargo xtask pc-capture` on QEMU.

#![no_std]
#![no_main]

use core::cell::UnsafeCell;
#[cfg(feature = "timeline")]
mod timeline;
#[cfg(not(any(feature = "check", feature = "timeline")))]
use pcfold::Trigger;
#[cfg(not(feature = "timeline"))]
use pcfold::{Counters, Header, Rec};
use rt::handle::{Channel, Resource};
use rt::{Handle, sys, time};

rt::entry!(main);

/// The samples the program has room for: two rings of the kernel.
#[cfg(not(feature = "timeline"))]
const RECS: usize = 2 * 16_384;
/// The longest record, before the gzip and the base64: 40 KiB, so that a copy of it (a third
/// more as base64) is well inside the 64 KiB the console of an instance keeps.
#[cfg(not(feature = "timeline"))]
const RECORD_MAX: usize = 40 * 1024;
/// The characters of a line of base64: one write of the console (abi::INLINE_MAX is 64).
const LINE: usize = 60;
/// The pause after each line: the console's driver takes the kernel's log at a few records a
/// millisecond.
const PACE_NS: u64 = 2_000_000;
/// How often the program looks at the counters of the sampler.
#[cfg(not(any(feature = "check", feature = "timeline")))]
const STEP_NS: u64 = 100_000_000;
/// The times the record goes out and the time between them.
const COPIES: u32 = 3;
const COPY_GAP_NS: u64 = 30_000_000_000;
/// The CPUs the program reads at most.
const CPUS_MAX: usize = 32;

/// Everything the program keeps in memory, in `.bss`.
#[cfg(not(feature = "timeline"))]
struct Work {
    recs: [Rec; RECS],
    record: [u8; RECORD_MAX],
    zipped: [u8; pcfold::gzip_len(RECORD_MAX)],
}

struct Shared<T>(UnsafeCell<T>);

// SAFETY: the program has one thread, which is the only one to touch the memory.
unsafe impl<T> Sync for Shared<T> {}

#[cfg(not(feature = "timeline"))]
static WORK: Shared<Work> = Shared(UnsafeCell::new(Work {
    recs: [[0; 2]; RECS],
    record: [0; RECORD_MAX],
    zipped: [0; pcfold::gzip_len(RECORD_MAX)],
}));

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

/// A thread's sleep: a timer of its own wait channel.
struct Sleeper {
    channel: Handle<Channel>,
    timer: Handle<rt::handle::Timer>,
}

impl Sleeper {
    fn new() -> Option<Sleeper> {
        let level = if cfg!(feature = "timeline") { 2 } else { 30 };
        let channel = sys::channel_create_wait(level).ok()?;
        let timer = sys::timer_create(&channel, level).ok()?;
        Some(Sleeper { channel, timer })
    }

    fn sleep(&self, ns: u64) {
        if sys::timer_set(&self.timer, now_ns() + ns).is_ok() {
            let _ = sys::receive(&self.channel);
        }
    }
}

/// The samples taken so far, on all CPUs.
#[cfg(not(any(feature = "check", feature = "timeline")))]
fn taken(log: &Handle<Resource>) -> u64 {
    (0..CPUS_MAX as u64)
        .map_while(|cpu| sys::pc_stats(log, cpu).ok())
        .map(|c| c[0])
        .sum()
}

/// Stops the rings of the kernel and reads the samples into `work.recs`; the number read, the
/// counters of the CPUs and the samples left out.
#[cfg(not(feature = "timeline"))]
fn read(log: &Handle<Resource>, work: &mut Work) -> (usize, [Counters; CPUS_MAX], usize, u64) {
    // Stops every ring, so that what the reading finds is what the load made.
    let mut batch = [[0u64; 2]; abi::STAMPS_BATCH];
    let _ = sys::stamps_read(log, 0, 0, true, &mut batch);
    let (mut n, mut dropped) = (0usize, 0u64);
    let mut counters = [Counters::default(); CPUS_MAX];
    let mut cpus = 0;
    for cpu in 0..CPUS_MAX as u64 {
        let Ok([taken, kernel, idle, period]) = sys::pc_stats(log, cpu) else {
            break;
        };
        let (mut next, mut head) = (0, 0);
        while let Ok(b) = sys::pc_read(log, cpu, next, &mut batch) {
            head = b.head;
            for w in batch.iter().take(b.count as usize).skip(b.torn as usize) {
                match work.recs.get_mut(n) {
                    Some(slot) => {
                        *slot = pcfold::from_words(cpu, *w);
                        n += 1;
                    }
                    None => dropped += 1,
                }
            }
            next = b.next;
            if b.count == 0 || b.next >= b.head {
                break;
            }
        }
        counters[cpus] = Counters {
            taken,
            kernel,
            idle,
            period,
            head,
        };
        cpus += 1;
    }
    (n, counters, cpus, dropped)
}

/// Folds `work.recs[..n]` and writes the record at the shortest shift that fits `RECORD_MAX`;
/// the gzip of it is in `work.zipped` and its length and the shift are returned.
#[cfg(not(feature = "timeline"))]
fn make(work: &mut Work, n: usize, header: &Header<'_>) -> Option<(usize, u32)> {
    pcfold::sort(&mut work.recs[..n]);
    let mut shift = 2;
    while shift <= 12 {
        pcfold::coarsen(&mut work.recs[..n], shift);
        if let Some(len) = pcfold::encode(header, &work.recs[..n], shift, &mut work.record) {
            let z = pcfold::gzip_stored(&work.record[..len], &mut work.zipped)?;
            return Some((z, shift));
        }
        shift += 2;
    }
    None
}

/// Writes the record to the console.
fn emit(sleeper: &Sleeper, zipped: &[u8]) {
    let name = if cfg!(feature = "timeline") {
        "timeline.tl"
    } else {
        "profile.pcf"
    };
    rt::println!("STAFETO-BEGIN {name}");
    pcfold::base64_lines(zipped, LINE, |line| {
        rt::println!("{line}");
        sleeper.sleep(PACE_NS);
    });
    rt::println!("STAFETO-END {name}");
}

#[cfg(all(feature = "check", not(feature = "timeline")))]
mod spin {
    use core::hint::black_box;
    use rt::time;

    /// The work of one round of a function, in steps of the loop.
    const ROUND: u64 = 4000;

    #[inline(never)]
    fn pc_probe_hot(n: u64) -> u64 {
        let mut x = black_box(n) | 1;
        for _ in 0..ROUND {
            x = black_box(
                x.wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407),
            );
        }
        x
    }

    #[inline(never)]
    fn pc_probe_cold(n: u64) -> u64 {
        let mut x = black_box(n) | 1;
        for _ in 0..ROUND {
            x = black_box(x.rotate_left(7) ^ 0x9e37_79b9_7f4a_7c15);
        }
        x
    }

    /// Spins for about 1.5 s, nine rounds in ten in the hot function.
    pub fn run() {
        let end = time::now() + time::ns_to_ticks(1_500_000_000);
        let (mut sink, mut round) = (0u64, 0u64);
        while time::now() < end {
            sink ^= if round % 10 == 9 {
                pc_probe_cold(round)
            } else {
                pc_probe_hot(round)
            };
            round += 1;
        }
        black_box(sink);
    }
}

#[cfg(feature = "timeline")]
fn main(_: u64) -> u64 {
    if timeline::run().is_none() {
        rt::println!("timeline: incomplete capture");
        return 1;
    }
    0
}

#[cfg(not(feature = "timeline"))]
fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(log) = start.take::<Resource>("log") else {
        rt::println!("pcp error no resource with KSTATS");
        return 1;
    };
    let Some(sleeper) = Sleeper::new() else {
        rt::println!("pcp error no timer");
        return 1;
    };
    #[cfg(feature = "check")]
    spin::run();
    #[cfg(not(feature = "check"))]
    {
        let mut trigger = Trigger::new();
        let begun = now_ns();
        loop {
            sleeper.sleep(STEP_NS);
            if trigger.observe((now_ns() - begun) / 1_000_000, taken(&log)) {
                break;
            }
        }
    }
    // SAFETY: the one thread of the program is the only one that touches the memory, and
    // nothing else of it is borrowed.
    let work = unsafe { &mut *WORK.0.get() };
    let (n, counters, cpus, dropped) = read(&log, work);
    let header = Header {
        hz: time::frequency(),
        cpus: &counters[..cpus],
        dropped,
    };
    let Some((z, shift)) = make(work, n, &header) else {
        rt::println!("pcp error the record does not fit");
        return 1;
    };
    rt::println!(
        "pcp capture samples {n} dropped {dropped} cpus {cpus} shift {shift} gzip {z} bytes"
    );
    for copy in 0..COPIES {
        emit(&sleeper, &work.zipped[..z]);
        if cfg!(feature = "check") {
            break;
        }
        if copy + 1 < COPIES {
            sleeper.sleep(COPY_GAP_NS);
        }
    }
    rt::println!("pcp done");
    0
}
