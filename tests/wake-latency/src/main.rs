// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wake-up latency of a periodic thread under a hostile load (stafeto#997), the stafeto side
//! of `cargo xtask aws bench --latency`. The measuring thread runs at level 30, sleeps to
//! absolute deadlines 1 ms apart on a timer of its own channel, and records how late each
//! wake-up came, in a histogram of 1 us buckets (10 us buckets above 1 ms, and a count above
//! 10 ms) together with the minimum, the maximum, the sum and the worst eight. It runs two
//! phases: idle, and under the load, which is one hog (a spinning thread) and one churn thread
//! (processes of the most threads, killed, and large memory objects, the load of rtbench 2) on
//! every CPU of the machine, all at level 5. Each phase ends with a record `wake-<phase>.txt`
//! between `STAFETO-BEGIN` and `STAFETO-END` (gzip and base64, the framing `cargo xtask aws
//! bench` reads); after the last phase the records go out again twice, 30 s apart, because the
//! console of an instance keeps its last 64 KiB. The line `wake done` ends the run.
//!
//! A deadline missed by whole periods is counted (`missed`) and the next deadline is the first
//! one after now, the rule of cyclictest without `-i` drift. The feature `check` shortens the
//! phases for QEMU.

#![no_std]
#![no_main]

use abi::{MAX_THREADS, Policy};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::hint::black_box;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use rt::handle::{Channel, Process, Resource, Thread};
use rt::{Handle, Stack, println, sys, time};

rt::entry!(main);

const PAGE: u64 = 4096;
const PERIOD_NS: u64 = 1_000_000;
/// The level of the measuring thread and the level of the load.
const MEASURE_LEVEL: u8 = if cfg!(feature = "break-low-measure") {
    3
} else {
    30
};
const LOAD_LEVEL: u8 = 5;
/// The seconds of the phases.
const IDLE_SECS: u64 = if cfg!(feature = "check") { 1 } else { 60 };
const LOAD_SECS: u64 = if cfg!(feature = "check") { 2 } else { 300 };
/// Most CPUs the load covers.
const CPUS_MAX: usize = 4;
/// The quota of a child of the churn and its large object.
const CHILD_QUOTA: u64 = 512 * PAGE;
const LARGE: u64 = 1024 * PAGE;
const STACK_AT: usize = 0x1000_0000;
const BUFFERS_AT: usize = 0x2000_0000;
/// The histogram: 1 us buckets to 1 ms, then 10 us buckets to 10 ms.
const FINE: usize = 1000;
const COARSE: usize = 900;
const OVER_US: u64 = 10_000;
const WORST: usize = 8;
const LINE: usize = 60;
const PACE_NS: u64 = 2_000_000;
const COPIES: u32 = 2;
const COPY_GAP_NS: u64 = 30_000_000_000;
const TEXT_MAX: usize = 48 * 1024;

static RUN: AtomicBool = AtomicBool::new(false);
static HOGS: [AtomicU64; CPUS_MAX] = [const { AtomicU64::new(0) }; CPUS_MAX];
static CHURN: [AtomicU64; CPUS_MAX] = [const { AtomicU64::new(0) }; CPUS_MAX];
static CHURN_FAILED: AtomicU64 = AtomicU64::new(0);
static STACKS: [Stack<16384>; 2 * CPUS_MAX] = [const { Stack::new() }; 2 * CPUS_MAX];

struct Shared<T>(UnsafeCell<T>);
// SAFETY: the measuring thread is the only one that touches the memory.
unsafe impl<T> Sync for Shared<T> {}

struct Work {
    fine: [u32; FINE],
    coarse: [u32; COARSE],
    text: [[u8; TEXT_MAX]; 2],
    zipped: [u8; pcfold::gzip_len(TEXT_MAX)],
}

static WORK: Shared<Work> = Shared(UnsafeCell::new(Work {
    fine: [0; FINE],
    coarse: [0; COARSE],
    text: [[0; TEXT_MAX]; 2],
    zipped: [0; pcfold::gzip_len(TEXT_MAX)],
}));

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

struct Buf<'a> {
    bytes: &'a mut [u8],
    len: usize,
}

impl Write for Buf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(core::fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// What a load thread gets as its argument: the raw handle of its channel in the low 32 bits and
/// its slot above them. It waits on the channel between the phases, so the CPU goes idle.
fn parts(arg: u64) -> (core::mem::ManuallyDrop<Handle<Channel>>, usize) {
    (
        Handle::<Channel>::borrowed(abi::Handle(arg & 0xffff_ffff)),
        (arg >> 32) as usize,
    )
}

extern "C" fn hog(arg: u64) -> ! {
    let (channel, slot) = parts(arg);
    let mut value = 1u64;
    loop {
        let _ = sys::receive(&channel);
        while RUN.load(Ordering::Acquire) {
            for _ in 0..4096 {
                value = black_box(value.wrapping_mul(6364136223846793005).wrapping_add(1));
            }
            HOGS[slot].fetch_add(1, Ordering::Relaxed);
            // The hog and the churn thread of a CPU have one level: the yield lets the other run.
            let _ = sys::yield_now();
        }
    }
}

extern "C" fn idle_child(_: u64) -> ! {
    sys::thread_exit()
}

fn churn_round() -> Result<(), abi::Error> {
    let child = sys::process_create(CHILD_QUOTA, 8, LOAD_LEVEL)?;
    for index in 0..MAX_THREADS as usize {
        // SAFETY: the threads stay stopped and the child dies before any of them could run.
        let thread = unsafe {
            sys::thread_create(
                &child,
                idle_child,
                STACK_AT,
                0,
                LOAD_LEVEL,
                Policy::Fifo,
                BUFFERS_AT + index * PAGE as usize,
            )
        }?;
        drop(thread);
    }
    sys::process_kill(&child)?;
    drop(child);
    drop(sys::mem_create(LARGE)?);
    Ok(())
}

extern "C" fn churn(arg: u64) -> ! {
    let (channel, slot) = parts(arg);
    loop {
        let _ = sys::receive(&channel);
        while RUN.load(Ordering::Acquire) {
            if churn_round().is_err() {
                CHURN_FAILED.fetch_add(1, Ordering::Relaxed);
                break;
            }
            CHURN[slot].fetch_add(1, Ordering::Relaxed);
            let _ = sys::yield_now();
        }
    }
}

/// Starts the threads of the load, one hog and one churn thread on each CPU that is up; the
/// number of CPUs and the channels that start a phase of them.
fn start_load(
    process: &Handle<Process>,
    gates: &mut [Option<Handle<Channel>>; 2 * CPUS_MAX],
) -> usize {
    let mut cpus = 0;
    for cpu in 0..CPUS_MAX {
        let mut started = 0;
        for (kind, entry) in [hog as extern "C" fn(u64) -> !, churn]
            .into_iter()
            .enumerate()
        {
            let slot = kind * CPUS_MAX + cpu;
            let Ok(gate) = sys::channel_create(LOAD_LEVEL) else {
                break;
            };
            let arg = gate.raw().0 | (cpu as u64) << 32;
            // SAFETY: each thread has its own stack and message-buffer page, and none ever ends.
            let made = unsafe {
                sys::thread_create_on(
                    process,
                    entry,
                    STACKS[slot].top(),
                    arg,
                    LOAD_LEVEL,
                    Policy::Fifo,
                    abi::INIT_MSGBUF as usize + (slot + 1) * PAGE as usize,
                    None,
                    cpu as u8 + 1,
                )
            };
            match made {
                Ok(thread) => {
                    if sys::thread_start(&thread).is_ok() {
                        started += 1;
                        gates[slot] = Some(gate);
                    }
                    core::mem::forget(thread);
                }
                Err(_) => break,
            }
        }
        if started == 0 {
            break;
        }
        cpus += 1;
    }
    cpus
}

struct Phase {
    n: u64,
    missed: u64,
    over: u64,
    min: u64,
    max: u64,
    sum: u128,
    worst: [u64; WORST],
}

/// One phase of `secs` seconds of periodic wake-ups.
fn measure(work: &mut Work, secs: u64) -> Phase {
    work.fine.fill(0);
    work.coarse.fill(0);
    let channel = sys::channel_create(MEASURE_LEVEL).expect("measuring channel");
    let timer = sys::timer_create(&channel, MEASURE_LEVEL).expect("measuring timer");
    let mut p = Phase {
        n: 0,
        missed: 0,
        over: 0,
        min: u64::MAX,
        max: 0,
        sum: 0,
        worst: [0; WORST],
    };
    let end = now_ns() + secs * 1_000_000_000;
    let mut deadline = now_ns() + PERIOD_NS;
    while deadline < end {
        sys::timer_set(&timer, deadline).expect("arm the timer");
        let _ = sys::receive(&channel).expect("wait for the timer");
        let late = now_ns().saturating_sub(deadline);
        p.n += 1;
        p.min = p.min.min(late);
        p.max = p.max.max(late);
        p.sum += u128::from(late);
        let us = late / 1000;
        if us < FINE as u64 {
            work.fine[us as usize] += 1;
        } else if us < OVER_US {
            work.coarse[((us - FINE as u64) / 10) as usize] += 1;
        } else {
            p.over += 1;
        }
        if late > p.worst[WORST - 1] {
            let mut at = WORST - 1;
            while at > 0 && p.worst[at - 1] < late {
                p.worst[at] = p.worst[at - 1];
                at -= 1;
            }
            p.worst[at] = late;
        }
        p.missed += late / PERIOD_NS;
        deadline += (late / PERIOD_NS + 1) * PERIOD_NS;
    }
    p
}

fn write_record(
    work: &mut Work,
    at: usize,
    name: &str,
    p: &Phase,
    cpus: usize,
    rounds: (u64, u64),
) -> usize {
    let (fine, coarse) = (&work.fine, &work.coarse);
    let mut b = Buf {
        bytes: &mut work.text[at],
        len: 0,
    };
    let _ = writeln!(b, "system=stafeto");
    let _ = writeln!(b, "phase={name}");
    let _ = writeln!(b, "hz={}", time::frequency());
    let _ = writeln!(b, "period_us={}", PERIOD_NS / 1000);
    let _ = writeln!(b, "level={MEASURE_LEVEL}");
    let _ = writeln!(b, "load_level={LOAD_LEVEL}");
    let _ = writeln!(b, "cpus={cpus}");
    let _ = writeln!(b, "n={}", p.n);
    let _ = writeln!(b, "missed={}", p.missed);
    let _ = writeln!(b, "min_ns={}", if p.n == 0 { 0 } else { p.min });
    let _ = writeln!(b, "max_ns={}", p.max);
    let _ = writeln!(b, "sum_ns={}", p.sum);
    let _ = writeln!(b, "over_10ms={}", p.over);
    let _ = writeln!(b, "hog_rounds={}", rounds.0);
    let _ = writeln!(b, "churn_rounds={}", rounds.1);
    let _ = writeln!(b, "churn_failed={}", CHURN_FAILED.load(Ordering::Relaxed));
    for w in p.worst.iter().filter(|w| **w != 0) {
        let _ = writeln!(b, "worst_ns={w}");
    }
    let _ = writeln!(b, "hist=1us<1ms,10us<10ms");
    for (us, c) in fine.iter().enumerate().filter(|(_, c)| **c != 0) {
        let _ = writeln!(b, "{us} {c}");
    }
    for (i, c) in coarse.iter().enumerate().filter(|(_, c)| **c != 0) {
        let _ = writeln!(b, "{} {c}", FINE + i * 10);
    }
    b.len
}

fn sleep(channel: &Handle<Channel>, timer: &Handle<rt::handle::Timer>, ns: u64) {
    if sys::timer_set(timer, now_ns() + ns).is_ok() {
        let _ = sys::receive(channel);
    }
}

fn emit(
    work: &mut Work,
    at: usize,
    name: &str,
    len: usize,
    sleeper: (&Handle<Channel>, &Handle<rt::handle::Timer>),
) {
    let Some(z) = pcfold::gzip_stored(&work.text[at][..len], &mut work.zipped) else {
        println!("wake error the record {name} does not fit");
        return;
    };
    println!("STAFETO-BEGIN {name}");
    pcfold::base64_lines(&work.zipped[..z], LINE, |line| {
        println!("{line}");
        sleep(sleeper.0, sleeper.1, PACE_NS);
    });
    println!("STAFETO-END {name}");
}

fn rounds() -> (u64, u64) {
    (
        HOGS.iter().map(|c| c.load(Ordering::Relaxed)).sum(),
        CHURN.iter().map(|c| c.load(Ordering::Relaxed)).sum(),
    )
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    let me: &Handle<Thread> = &start.thread;
    let _ = sys::thread_set_priority(me, MEASURE_LEVEL, Policy::Fifo);
    let mut gates: [Option<Handle<Channel>>; 2 * CPUS_MAX] = [const { None }; 2 * CPUS_MAX];
    let cpus = start_load(&start.process, &mut gates);
    println!(
        "wake start hz {} cpus {cpus} level {MEASURE_LEVEL} load {LOAD_LEVEL}",
        time::frequency()
    );
    // SAFETY: this thread is the only one that touches the memory.
    let work = unsafe { &mut *WORK.0.get() };
    let pace_channel = sys::channel_create(MEASURE_LEVEL).expect("pacing channel");
    let pace_timer = sys::timer_create(&pace_channel, MEASURE_LEVEL).expect("pacing timer");
    // Let the load threads settle into their parked loops.
    sleep(&pace_channel, &pace_timer, 500_000_000);
    let mut lens = [(0usize, ""); 2];
    for (i, (name, secs, load)) in [("idle", IDLE_SECS, false), ("hostile", LOAD_SECS, true)]
        .into_iter()
        .enumerate()
    {
        let before = rounds();
        RUN.store(load, Ordering::Release);
        if load {
            for gate in gates.iter().flatten() {
                let _ = sys::notify(gate, 1);
            }
        }
        let p = measure(work, secs);
        RUN.store(false, Ordering::Release);
        let after = rounds();
        let file = if i == 0 {
            "wake-idle.txt"
        } else {
            "wake-hostile.txt"
        };
        let len = write_record(
            work,
            i,
            name,
            &p,
            cpus,
            (after.0 - before.0, after.1 - before.1),
        );
        lens[i] = (len, file);
        println!(
            "wake phase {name} n {} missed {} min {} max {} over {} hog {} churn {} failed {}",
            p.n,
            p.missed,
            if p.n == 0 { 0 } else { p.min },
            p.max,
            p.over,
            after.0 - before.0,
            after.1 - before.1,
            CHURN_FAILED.load(Ordering::Relaxed)
        );
        emit(work, i, file, len, (&pace_channel, &pace_timer));
    }
    for _ in 0..COPIES {
        sleep(
            &pace_channel,
            &pace_timer,
            COPY_GAP_NS / if cfg!(feature = "check") { 100 } else { 1 },
        );
        for (i, (len, file)) in lens.into_iter().enumerate() {
            emit(work, i, file, len, (&pace_channel, &pace_timer));
        }
    }
    println!("wake done");
    0
}
