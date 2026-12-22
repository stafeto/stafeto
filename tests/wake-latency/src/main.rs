// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wake-up latency of a periodic thread under a hostile load (stafeto#997), the stafeto side
//! of `cargo xtask aws bench --latency`. The measuring thread sleeps to absolute deadlines 1 ms
//! apart on a timer of its own channel, and records how late each wake-up came, in a histogram
//! of 1 us buckets (10 us buckets above 1 ms, and a count above 10 ms) together with the
//! minimum, the maximum, the sum, the worst eight, and the time in the phase of the first
//! wake-ups later than 50 us.
//!
//! The phases (`PHASES`) run at two levels. Level 30 is the highest level of a program the
//! tables of init allow and stands below every service (`lib/levels`: the console's driver at
//! 60, the network service at 48 and 58, the disk and file services at 33 to 39); level 61 is
//! the highest ceiling a record of init may have, above all of them, the place of SCHED_FIFO 80
//! on Linux, which only a few kernel threads outrank. `boot` starts as soon as init starts the program, while the
//! services still come up (the idle phase of the first sessions); `idle` follows the boot by a
//! minute; `console` runs a talker thread at level 5 that writes a line to the console every
//! 100 ms, so the console's driver works during the phase; `hostile` runs the load, which is
//! one hog (a spinning thread) and one churn thread (processes of the most threads, killed, and
//! large memory objects, the load of rtbench 2) on every CPU of the machine, all at level 5. Each
//! phase ends with a record `wake-<phase>.txt` between `STAFETO-BEGIN` and `STAFETO-END` (gzip
//! and base64, the framing `cargo xtask aws bench` reads), and a pause lets the console's driver
//! write it out before the next phase begins; after the last phase the records go out again
//! twice, 30 s apart, because the console of an instance keeps its last 64 KiB. The line `wake
//! done` ends the run.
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
/// The levels of the measuring thread: the highest of a program, below the services, and the
/// highest ceiling of a record, above them (the ceiling of the record, `aws::WAKE_LATENCY`). The break
/// puts both under the load.
const BREAK: bool = cfg!(feature = "break-low-measure");
const LOW: u8 = if BREAK { 3 } else { 30 };
const HIGH: u8 = if BREAK { 3 } else { 61 };
const LOAD_LEVEL: u8 = 5;
/// The seconds of the phases.
const IDLE_SECS: u64 = if cfg!(feature = "check") { 1 } else { 60 };
const LOAD_SECS: u64 = if cfg!(feature = "check") { 2 } else { 300 };
/// The pause after the record of a phase, for the console's driver to write it out.
const GAP_NS: u64 = if cfg!(feature = "check") {
    100_000_000
} else {
    10_000_000_000
};
/// The period of the talker's lines in the phases `console`.
const TALK_NS: u64 = 100_000_000;
/// A wake-up later than this has its time in the phase recorded, the first LATE of them.
const LATE_NS: u64 = 50_000;
const LATE: usize = 64;

/// What a phase does: its name, its seconds, the load, the talker, the level.
struct Spec {
    name: &'static str,
    secs: u64,
    load: bool,
    talk: bool,
    level: u8,
}

const fn spec(name: &'static str, secs: u64, load: bool, talk: bool, level: u8) -> Spec {
    Spec {
        name,
        secs,
        load,
        talk,
        level,
    }
}

/// The comparison with Linux on a board (`cargo xtask pi5 --wake --compare`): the phases of the
/// two levels that Linux has an equivalent of, without the boot and console phases.
#[cfg(feature = "compare")]
const PHASES: [Spec; 4] = [
    spec("idle", IDLE_SECS, false, false, LOW),
    spec("hostile", LOAD_SECS, true, false, LOW),
    spec("high-idle", IDLE_SECS, false, false, HIGH),
    spec("high-hostile", LOAD_SECS, true, false, HIGH),
];
#[cfg(not(feature = "compare"))]
const PHASES: [Spec; 7] = [
    spec("boot", IDLE_SECS, false, false, LOW),
    spec("idle", IDLE_SECS, false, false, LOW),
    spec("console", IDLE_SECS, false, true, LOW),
    spec("hostile", LOAD_SECS, true, false, LOW),
    spec("high-idle", IDLE_SECS, false, false, HIGH),
    spec("high-console", IDLE_SECS, false, true, HIGH),
    spec("high-hostile", LOAD_SECS, true, false, HIGH),
];
/// The seconds between the boot phase and the idle phase.
const SETTLE_NS: u64 = if cfg!(feature = "check") || cfg!(feature = "compare") {
    100_000_000
} else {
    60_000_000_000
};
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
const COPY_GAP_NS: u64 = if cfg!(feature = "compare") {
    3_000_000_000
} else {
    30_000_000_000
};
/// A wake-up later than this has its time in the phase recorded, the first BIG of them (the
/// `big_at` lines of the record), to see which of them a service at a higher level explains.
const BIG_NS: u64 = 200_000;
const BIG: usize = 512;
/// The paced load (feature `paced`, for the comparison with Linux at an equal load): each hog
/// and each churn thread does one round at each absolute deadline of its own, this many rounds a
/// second on each CPU, as `tools/pi5-latency/lat-load.c` does with its two rates.
const HOG_HZ: u64 = 50;
const CHURN_HZ: u64 = 20;
const PACED: bool = cfg!(feature = "paced");
/// The CPU the measuring thread is pinned to (feature `compare`, which makes a thread of its own
/// for the whole run on this CPU; Linux's `lat-measure` is pinned to the same). Without the
/// feature the thread stays where the loader started it, which the record does not tell: -1.
const MEASURE_CPU: i32 = if cfg!(feature = "compare") { 0 } else { -1 };
const TEXT_MAX: usize = 48 * 1024;

static RUN: AtomicBool = AtomicBool::new(false);
static TALK: AtomicBool = AtomicBool::new(false);
static TALKED: AtomicU64 = AtomicU64::new(0);
static HOGS: [AtomicU64; CPUS_MAX] = [const { AtomicU64::new(0) }; CPUS_MAX];
static CHURN: [AtomicU64; CPUS_MAX] = [const { AtomicU64::new(0) }; CPUS_MAX];
static CHURN_FAILED: AtomicU64 = AtomicU64::new(0);
/// The deadlines of the paced load that were already past when the round ended (skipped).
static HOG_MISSED: AtomicU64 = AtomicU64::new(0);
static CHURN_MISSED: AtomicU64 = AtomicU64::new(0);
static STACKS: [Stack<16384>; 2 * CPUS_MAX + 1] = [const { Stack::new() }; 2 * CPUS_MAX + 1];
/// The slot of the talker: after the hogs and the churn threads.
const TALKER: usize = 2 * CPUS_MAX;

struct Shared<T>(UnsafeCell<T>);
// SAFETY: the measuring thread is the only one that touches the memory.
unsafe impl<T> Sync for Shared<T> {}

struct Work {
    fine: [u32; FINE],
    coarse: [u32; COARSE],
    text: [[u8; TEXT_MAX]; PHASES.len()],
    zipped: [u8; pcfold::gzip_len(TEXT_MAX)],
}

static WORK: Shared<Work> = Shared(UnsafeCell::new(Work {
    fine: [0; FINE],
    coarse: [0; COARSE],
    text: [[0; TEXT_MAX]; PHASES.len()],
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

/// A thread's own pacing: a channel and a timer at the load's level.
struct Pace {
    channel: Handle<Channel>,
    timer: Handle<rt::handle::Timer>,
    period: u64,
    deadline: u64,
}

impl Pace {
    fn new(hz: u64) -> Pace {
        let channel = sys::channel_create(LOAD_LEVEL).expect("pacing channel");
        let timer = sys::timer_create(&channel, LOAD_LEVEL).expect("pacing timer");
        Pace {
            channel,
            timer,
            period: 1_000_000_000 / hz,
            deadline: 0,
        }
    }

    /// The first deadline of a phase: one period from now.
    fn begin(&mut self) {
        self.deadline = now_ns() + self.period;
    }

    /// Sleeps to the deadline.
    fn wait(&self) {
        if sys::timer_set(&self.timer, self.deadline).is_ok() {
            let _ = sys::receive(&self.channel);
        }
    }

    /// The next deadline after a round: one period on; the periods already past are skipped and
    /// counted in `missed`.
    fn next(&mut self, missed: &AtomicU64) {
        self.deadline += self.period;
        let now = now_ns();
        if now > self.deadline {
            let skipped = (now - self.deadline) / self.period + 1;
            missed.fetch_add(skipped, Ordering::Relaxed);
            self.deadline += skipped * self.period;
        }
    }
}

extern "C" fn hog(arg: u64) -> ! {
    let (channel, slot) = parts(arg);
    let mut value = 1u64;
    let mut pace = PACED.then(|| Pace::new(HOG_HZ));
    loop {
        let _ = sys::receive(&channel);
        if let Some(p) = pace.as_mut() {
            p.begin();
        }
        while RUN.load(Ordering::Acquire) {
            if let Some(p) = pace.as_ref() {
                p.wait();
            }
            for _ in 0..4096 {
                value = black_box(value.wrapping_mul(6364136223846793005).wrapping_add(1));
            }
            HOGS[slot].fetch_add(1, Ordering::Relaxed);
            match pace.as_mut() {
                Some(p) => p.next(&HOG_MISSED),
                // The hog and the churn thread of a CPU have one level: the yield lets the other run.
                None => {
                    let _ = sys::yield_now();
                }
            }
        }
    }
}

/// The talker: while TALK holds, a line on the console every TALK_NS, from level 5, so that the
/// console's driver works during the phase.
extern "C" fn talker(arg: u64) -> ! {
    let (channel, _) = parts(arg);
    let pace = sys::channel_create(LOAD_LEVEL).expect("talker channel");
    let timer = sys::timer_create(&pace, LOAD_LEVEL).expect("talker timer");
    loop {
        let _ = sys::receive(&channel);
        while TALK.load(Ordering::Acquire) {
            let n = TALKED.fetch_add(1, Ordering::Relaxed);
            println!("wake talk {n:08} abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMN");
            sleep(&pace, &timer, TALK_NS);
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
    let mut pace = PACED.then(|| Pace::new(CHURN_HZ));
    loop {
        let _ = sys::receive(&channel);
        if let Some(p) = pace.as_mut() {
            p.begin();
        }
        while RUN.load(Ordering::Acquire) {
            if let Some(p) = pace.as_ref() {
                p.wait();
            }
            if let Err(e) = churn_round() {
                if CHURN_FAILED.fetch_add(1, Ordering::Relaxed) == 0 {
                    println!("wake churn round failed: {e:?} (slot {slot})");
                }
                match pace.as_mut() {
                    // The paced load goes on with the next deadline: a thread that stopped at its
                    // first failure would make the rate of the phase lower than the target.
                    Some(p) => {
                        p.next(&CHURN_MISSED);
                        continue;
                    }
                    None => break,
                }
            }
            CHURN[slot].fetch_add(1, Ordering::Relaxed);
            match pace.as_mut() {
                Some(p) => p.next(&CHURN_MISSED),
                None => {
                    let _ = sys::yield_now();
                }
            }
        }
    }
}

/// Starts the threads of the load, one hog and one churn thread on each CPU that is up; the
/// number of CPUs and the channels that start a phase of them.
fn start_load(
    process: &Handle<Process>,
    gates: &mut [Option<Handle<Channel>>; 2 * CPUS_MAX + 1],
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
    if let Ok(gate) = sys::channel_create(LOAD_LEVEL) {
        // SAFETY: the talker has its own stack and message-buffer page, and never ends.
        let made = unsafe {
            sys::thread_create_on(
                process,
                talker,
                STACKS[TALKER].top(),
                gate.raw().0,
                LOAD_LEVEL,
                Policy::Fifo,
                abi::INIT_MSGBUF as usize + (TALKER + 1) * PAGE as usize,
                None,
                1,
            )
        };
        if let Ok(thread) = made {
            if sys::thread_start(&thread).is_ok() {
                gates[TALKER] = Some(gate);
            }
            core::mem::forget(thread);
        }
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
    /// The wake-ups later than LATE_NS: their count, and the first LATE of them as the
    /// microseconds since the phase began and the lateness in microseconds.
    late_n: u64,
    late: [(u64, u64); LATE],
    /// The wake-ups later than BIG_NS, as `late`.
    big_n: u64,
    big: [(u64, u64); BIG],
    /// The nanoseconds from the start of the phase to its end.
    elapsed: u64,
    /// The clock (nanoseconds, the scale of the timers) at the start of the phase.
    begun: u64,
}

/// One phase of `secs` seconds of periodic wake-ups at `level`.
fn measure(work: &mut Work, secs: u64, level: u8) -> Phase {
    work.fine.fill(0);
    work.coarse.fill(0);
    let channel = sys::channel_create(level).expect("measuring channel");
    let timer = sys::timer_create(&channel, level).expect("measuring timer");
    let mut p = Phase {
        n: 0,
        missed: 0,
        over: 0,
        min: u64::MAX,
        max: 0,
        sum: 0,
        worst: [0; WORST],
        late_n: 0,
        late: [(0, 0); LATE],
        big_n: 0,
        big: [(0, 0); BIG],
        elapsed: 0,
        begun: 0,
    };
    let begun = now_ns();
    let end = begun + secs * 1_000_000_000;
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
        if late > LATE_NS {
            if (p.late_n as usize) < LATE {
                p.late[p.late_n as usize] = ((deadline - begun) / 1000, us);
            }
            p.late_n += 1;
        }
        if late > BIG_NS {
            if (p.big_n as usize) < BIG {
                p.big[p.big_n as usize] = ((deadline - begun) / 1000, us);
            }
            p.big_n += 1;
        }
        p.missed += late / PERIOD_NS;
        deadline += (late / PERIOD_NS + 1) * PERIOD_NS;
    }
    p.elapsed = now_ns() - begun;
    p.begun = begun;
    p
}

#[allow(clippy::too_many_arguments)]
fn write_record(
    work: &mut Work,
    at: usize,
    s: &Spec,
    p: &Phase,
    cpus: usize,
    rounds: (u64, u64),
    talked: u64,
    mhz: Option<(u64, u64, u64)>,
) -> usize {
    let name = s.name;
    let (fine, coarse) = (&work.fine, &work.coarse);
    let mut b = Buf {
        bytes: &mut work.text[at],
        len: 0,
    };
    let _ = writeln!(b, "system=stafeto");
    let _ = writeln!(b, "phase={name}");
    let _ = writeln!(b, "hz={}", time::frequency());
    let _ = writeln!(b, "period_us={}", PERIOD_NS / 1000);
    let _ = writeln!(b, "level={}", s.level);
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
    let _ = writeln!(b, "elapsed_ns={}", p.elapsed);
    let _ = writeln!(b, "begun_ns={}", p.begun);
    let _ = writeln!(
        b,
        "load_mode={}",
        if PACED { "paced" } else { "saturating" }
    );
    if PACED {
        let _ = writeln!(b, "hog_hz_target={HOG_HZ}");
        let _ = writeln!(b, "churn_hz_target={CHURN_HZ}");
        let _ = writeln!(b, "hog_missed={}", HOG_MISSED.load(Ordering::Relaxed));
        let _ = writeln!(b, "churn_missed={}", CHURN_MISSED.load(Ordering::Relaxed));
    }
    let _ = writeln!(b, "measure_cpu={}", MEASURE_CPU);
    let _ = writeln!(b, "talk_lines={talked}");
    for w in p.worst.iter().filter(|w| **w != 0) {
        let _ = writeln!(b, "worst_ns={w}");
    }
    let _ = writeln!(b, "late_over_us={}", LATE_NS / 1000);
    let _ = writeln!(b, "late_n={}", p.late_n);
    for (at_us, us) in p.late.iter().take(p.late_n as usize) {
        let _ = writeln!(b, "late_at={}.{:03} {us}", at_us / 1000, at_us % 1000);
    }
    let _ = writeln!(b, "big_over_us={}", BIG_NS / 1000);
    let _ = writeln!(b, "big_n={}", p.big_n);
    for (at_us, us) in p.big.iter().take((p.big_n as usize).min(BIG)) {
        let _ = writeln!(b, "big_at={}.{:03} {us}", at_us / 1000, at_us % 1000);
    }
    if let Some((least, mean, most)) = mhz {
        let _ = writeln!(b, "cpu_mhz_under_load={least} {mean} {most}");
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

/// 16 dependent additions a round, `rounds` rounds: one cycle each on a core whose integer
/// addition has a latency of one (the Cortex-A76 and the Neoverse cores), the loop's own counter
/// off the chain.
fn add_chain(rounds: u64) -> u64 {
    let mut x: u64 = 0;
    // SAFETY: register arithmetic only.
    unsafe {
        core::arch::asm!(
            "2:",
            "add {x}, {x}, #1", "add {x}, {x}, #1", "add {x}, {x}, #1", "add {x}, {x}, #1",
            "add {x}, {x}, #1", "add {x}, {x}, #1", "add {x}, {x}, #1", "add {x}, {x}, #1",
            "add {x}, {x}, #1", "add {x}, {x}, #1", "add {x}, {x}, #1", "add {x}, {x}, #1",
            "add {x}, {x}, #1", "add {x}, {x}, #1", "add {x}, {x}, #1", "add {x}, {x}, #1",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            x = inout(reg) x,
            n = inout(reg) rounds => _,
            options(nomem, nostack),
        );
    }
    x
}

/// The clock of the CPU in MHz from 50 runs of `add_chain` against the counter: the least, the
/// mean and the greatest (a run that a wake-up of the load cut in two reads low).
fn cpu_mhz() -> (u64, u64, u64) {
    let hz = time::frequency();
    let (mut least, mut most, mut sum) = (u64::MAX, 0, 0);
    const RUNS: u64 = 50;
    for _ in 0..RUNS {
        let from = time::now();
        let cycles = black_box(add_chain(500_000));
        let ticks = time::now().saturating_sub(from).max(1);
        // cycles / (ticks / hz) / 1e6
        let mhz = cycles * hz / ticks / 1_000_000;
        least = least.min(mhz);
        most = most.max(mhz);
        sum += mhz;
    }
    (least, sum / RUNS, most)
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    #[cfg(not(feature = "compare"))]
    {
        let me: &Handle<Thread> = &start.thread;
        run(&start.process, me)
    }
    // The comparison pins the measuring thread: the whole run is a thread of its own on CPU 0,
    // as the Linux program's is, and this thread waits for ever.
    #[cfg(feature = "compare")]
    {
        // SAFETY: the stack and the message buffer are the thread's own, and it never ends but
        // with the process.
        let made = unsafe {
            sys::thread_create_on(
                &start.process,
                measurer,
                MEASURE_STACK.top(),
                start.process.raw().0,
                LOW,
                Policy::Fifo,
                abi::INIT_MSGBUF as usize + (2 * CPUS_MAX + 2) * PAGE as usize,
                None,
                1,
            )
        };
        let Ok(thread) = made else {
            return 2;
        };
        if sys::thread_start(&thread).is_err() {
            return 3;
        }
        core::mem::forget(thread);
        let park = sys::channel_create(LOW).expect("parking channel");
        loop {
            let _ = sys::receive(&park);
        }
    }
}

/// The stack of the measuring thread of the comparison.
#[cfg(feature = "compare")]
static MEASURE_STACK: Stack<{ 128 * 1024 }> = Stack::new();

/// The measuring thread of the comparison: the run, on its own thread and CPU, then the end of the
/// process with its code.
#[cfg(feature = "compare")]
extern "C" fn measurer(arg: u64) -> ! {
    let process = Handle::<Process>::borrowed(abi::Handle(arg));
    let Ok(me) = sys::self_thread() else {
        sys::process_exit(4)
    };
    let code = run(&process, &me);
    sys::process_exit(code)
}

fn run(process: &Handle<Process>, me: &Handle<Thread>) -> u64 {
    let _ = sys::thread_set_priority(me, LOW, Policy::Fifo);
    let (least, mean, most) = cpu_mhz();
    println!("wake cpu-mhz least {least} mean {mean} greatest {most} (dependent addition chain)");
    let mut gates: [Option<Handle<Channel>>; 2 * CPUS_MAX + 1] = [const { None }; 2 * CPUS_MAX + 1];
    let cpus = start_load(process, &mut gates);
    println!(
        "wake start hz {} cpus {cpus} levels {LOW} {HIGH} load {LOAD_LEVEL} talker {}",
        time::frequency(),
        gates[TALKER].is_some()
    );
    // SAFETY: this thread is the only one that touches the memory.
    let work = unsafe { &mut *WORK.0.get() };
    let pace_channel = sys::channel_create(LOW).expect("pacing channel");
    let pace_timer = sys::timer_create(&pace_channel, LOW).expect("pacing timer");
    // Let the load threads settle into their parked loops.
    sleep(&pace_channel, &pace_timer, 500_000_000);
    let mut lens = [(0usize, ""); PHASES.len()];
    for (i, s) in PHASES.iter().enumerate() {
        if i == 1 {
            sleep(&pace_channel, &pace_timer, SETTLE_NS);
        }
        let _ = sys::thread_set_priority(me, s.level, Policy::Fifo);
        let before = rounds();
        let talked = TALKED.load(Ordering::Relaxed);
        HOG_MISSED.store(0, Ordering::Relaxed);
        CHURN_MISSED.store(0, Ordering::Relaxed);
        RUN.store(s.load, Ordering::Release);
        TALK.store(s.talk, Ordering::Release);
        if s.load {
            for gate in gates[..TALKER].iter().flatten() {
                let _ = sys::notify(gate, 1);
            }
        }
        if s.talk
            && let Some(gate) = &gates[TALKER]
        {
            let _ = sys::notify(gate, 1);
        }
        let p = measure(work, s.secs, s.level);
        // The clock of the CPU while the load still runs (at the phase's level, so the load
        // does not take the chain's time).
        let mhz = s.load.then(cpu_mhz);
        RUN.store(false, Ordering::Release);
        TALK.store(false, Ordering::Release);
        let after = rounds();
        let talked = TALKED.load(Ordering::Relaxed) - talked;
        // The record goes out from the level of the services' clients, as it did before.
        let _ = sys::thread_set_priority(me, LOW, Policy::Fifo);
        let len = write_record(
            work,
            i,
            s,
            &p,
            cpus,
            (after.0 - before.0, after.1 - before.1),
            talked,
            mhz,
        );
        let file = FILES[i];
        lens[i] = (len, file);
        println!(
            "wake phase {} level {} n {} missed {} min {} max {} late {} over {} hog {} churn {} talk {} failed {}",
            s.name,
            s.level,
            p.n,
            p.missed,
            if p.n == 0 { 0 } else { p.min },
            p.max,
            p.late_n,
            p.over,
            after.0 - before.0,
            after.1 - before.1,
            talked,
            CHURN_FAILED.load(Ordering::Relaxed)
        );
        emit(work, i, file, len, (&pace_channel, &pace_timer));
        sleep(&pace_channel, &pace_timer, GAP_NS);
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

/// The record files of the phases, in the order of PHASES.
#[cfg(feature = "compare")]
const FILES: [&str; PHASES.len()] = [
    "wake-idle.txt",
    "wake-hostile.txt",
    "wake-high-idle.txt",
    "wake-high-hostile.txt",
];
#[cfg(not(feature = "compare"))]
const FILES: [&str; PHASES.len()] = [
    "wake-boot.txt",
    "wake-idle.txt",
    "wake-console.txt",
    "wake-hostile.txt",
    "wake-high-idle.txt",
    "wake-high-console.txt",
    "wake-high-hostile.txt",
];
