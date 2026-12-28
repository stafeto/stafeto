// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the experiment of the stuck controller leaves behind a silent machine (stafeto#1747):
//! the last register access in memory, begun or done, and a witness thread on CPU 2 that prints it
//! with the beats of every CPU when the accesses or the beats of a CPU stop for 500 ms. The
//! witness prints through debug_write, which needs no service and no other CPU. A machine that
//! stops as a whole, the witness with it, leaves no line.

use super::*;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const CPUS: usize = 4;
/// The level of the experiment: the free level, where the driver runs before it binds its budget.
const DRIVER_LEVEL: u8 = 31;
/// Above the experiment and below the power service.
const LEVEL: u8 = 44;
/// Below the experiment: the probe that stops while the driver spins shares its CPU.
const PROBE_LEVEL: u8 = 30;
const TICK_NS: u64 = 50_000_000;
/// The ticks with no change that count as a stop: 500 ms.
const STILL: u32 = 10;
const REPORTS: u32 = 5;

/// Odd while an access is under way, even once it is done.
static SEQ: AtomicU64 = AtomicU64::new(0);
/// The offset of the last access, bit 32 set for a write.
static ACCESS: AtomicU64 = AtomicU64::new(0);
/// The cycle (bits 32-63), the kind of stop (24-31), the phase (16-23) and the delay in µs.
static TURN: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicU32 = AtomicU32::new(0);
static BEATS: [AtomicU64; CPUS] = [const { AtomicU64::new(0) }; CPUS];
static PROBES: [AtomicU64; CPUS] = [const { AtomicU64::new(0) }; CPUS];
static PROBING: AtomicU32 = AtomicU32::new(1);
/// The CPU the driver's thread runs on; CPUS before `start` found it.
static DRIVER: AtomicU32 = AtomicU32::new(CPUS as u32);
#[cfg(feature = "plant-stuck-access")]
static STUCK: AtomicU32 = AtomicU32::new(0);

const THREADS: usize = 2 * CPUS + 2;
static STACKS: [rt::Stack<{ 16 * 1024 }>; THREADS] = [const { rt::Stack::new() }; THREADS];

/// The phases of one turn.
pub const ABANDON: u64 = 1;
pub const START: u64 = 2;
pub const UNSTICK: u64 = 3;
pub const TRIAL: u64 = 4;

pub fn turn(cycle: u32, kind: usize, phase: u64, delay_us: u64) {
    TURN.store(
        u64::from(cycle) << 32 | (kind as u64) << 24 | phase << 16 | delay_us,
        Ordering::Relaxed,
    );
}

pub fn active(on: bool) {
    ACTIVE.store(u32::from(on), Ordering::Relaxed);
}

fn barrier() {
    // SAFETY: a barrier; the record is in memory before the access that may never end.
    unsafe { core::arch::asm!("dsb ish", options(nostack, preserves_flags)) };
}

/// Marks the access begun, runs it and marks it done.
pub fn access<T>(offset: u32, write: bool, run: impl FnOnce() -> T) -> T {
    ACCESS.store(
        u64::from(offset) | u64::from(write) << 32,
        Ordering::Relaxed,
    );
    let seq = SEQ.load(Ordering::Relaxed);
    SEQ.store(seq + 1, Ordering::Release);
    barrier();
    #[cfg(feature = "plant-stuck-access")]
    if STUCK.load(Ordering::Relaxed) != 0 {
        loop {
            core::hint::spin_loop();
        }
    }
    let value = run();
    SEQ.store(seq + 2, Ordering::Release);
    value
}

fn spawn(
    process: &Handle<Process>,
    slot: usize,
    entry: extern "C" fn(u64) -> !,
    arg: u64,
    level: u8,
    cpu: usize,
) -> bool {
    // SAFETY: each slot is one thread's own stack and message buffer; the threads end only with
    // the process or, for the probes, never touch their stack again.
    let made = unsafe {
        sys::thread_create_on(
            process,
            entry,
            STACKS[slot].top(),
            arg,
            level,
            abi::Policy::Fifo,
            abi::INIT_MSGBUF as usize + (8 + slot) * PAGE as usize,
            None,
            (cpu + 1) as u8,
        )
    };
    let Ok(thread) = made else {
        return false;
    };
    let started = sys::thread_start(&thread).is_ok();
    core::mem::forget(thread);
    started
}

extern "C" fn beat(cpu: u64) -> ! {
    let sleeper = Sleeper::new(LEVEL).expect("the sleeper of a beat");
    loop {
        sleeper.sleep_until(now_ns() + TICK_NS);
        BEATS[cpu as usize].fetch_add(1, Ordering::Relaxed);
    }
}

extern "C" fn probe(cpu: u64) -> ! {
    let sleeper = Sleeper::new(PROBE_LEVEL).expect("the sleeper of a probe");
    while PROBING.load(Ordering::Relaxed) != 0 {
        PROBES[cpu as usize].fetch_add(1, Ordering::Relaxed);
        sleeper.sleep_until(now_ns() + 5_000_000);
    }
    sys::thread_exit()
}

/// Starts the beats and the witness, and finds the CPU of the caller: the probe below its level
/// that stands still while it spins.
pub fn start(process: &Handle<Process>, thread: &Handle<rt::handle::Thread>, sleeper: &Sleeper) {
    // The record of this image has no free level, so the witness's threads run at their own
    // priorities; the driver takes the free level by itself.
    let lowered = sys::thread_set_priority(thread, DRIVER_LEVEL, abi::Policy::Fifo).is_ok();
    let mut up = 0;
    for cpu in 0..CPUS {
        if spawn(process, cpu, beat, cpu as u64, LEVEL, cpu) {
            up |= 1 << cpu;
        }
        spawn(process, CPUS + cpu, probe, cpu as u64, PROBE_LEVEL, cpu);
    }
    sleeper.sleep_until(now_ns() + 50_000_000);
    let before: [u64; CPUS] = core::array::from_fn(|i| PROBES[i].load(Ordering::Relaxed));
    let until = now_ns() + 100_000_000;
    while now_ns() < until {}
    let still =
        (0..CPUS).find(|&i| up & 1 << i != 0 && PROBES[i].load(Ordering::Relaxed) == before[i]);
    PROBING.store(0, Ordering::Relaxed);
    let driver = still.unwrap_or(CPUS);
    DRIVER.store(driver as u32, Ordering::Relaxed);
    let watching = spawn(process, 2 * CPUS, watch, up, LEVEL, 2);
    rt::println!(
        "sd-witness: CPUs {up:#06b} beat, the driver runs on CPU {driver} at {DRIVER_LEVEL} ({lowered}), watching {watching}"
    );
}

extern "C" fn watch(up: u64) -> ! {
    let sleeper = Sleeper::new(LEVEL).expect("the sleeper of the witness");
    let mut seq = 0;
    let mut quiet = 0;
    let mut beats = [0u64; CPUS];
    let mut still = [0u32; CPUS];
    let mut reports = 0;
    let mut told_at = 0;
    loop {
        sleeper.sleep_until(now_ns() + TICK_NS);
        let now_seq = SEQ.load(Ordering::Acquire);
        quiet = if now_seq == seq { quiet + 1 } else { 0 };
        seq = now_seq;
        for cpu in 0..CPUS {
            let n = BEATS[cpu].load(Ordering::Relaxed);
            still[cpu] = if n == beats[cpu] { still[cpu] + 1 } else { 0 };
            beats[cpu] = n;
        }
        if ACTIVE.load(Ordering::Relaxed) == 0 {
            quiet = 0;
            continue;
        }
        let dead = (0..CPUS).any(|i| up & 1 << i != 0 && still[i] >= STILL);
        if (quiet < STILL && !dead) || reports == REPORTS || now_ns() - told_at < 1_000_000_000 {
            continue;
        }
        reports += 1;
        told_at = now_ns();
        let access = ACCESS.load(Ordering::Relaxed);
        let turn = TURN.load(Ordering::Relaxed);
        rt::println!(
            "sd-witness: no access for {} ms; last: cycle {} stop {} phase {} delay {} us, {} {:#04x} {}; driver on CPU {}",
            quiet * (TICK_NS / 1_000_000) as u32,
            turn >> 32,
            ["Z", "K"][(turn >> 24 & 1) as usize],
            turn >> 16 & 0xFF,
            turn & 0xFFFF,
            if access >> 32 == 0 { "read" } else { "write" },
            access as u32,
            if seq % 2 == 1 { "begun" } else { "done" },
            DRIVER.load(Ordering::Relaxed),
        );
        rt::println!(
            "sd-witness: still for (ticks of 50 ms) CPU0 {} CPU1 {} CPU2 {} CPU3 {}, up {up:#06b}",
            still[0],
            still[1],
            still[2],
            still[3],
        );
    }
}

/// Gives the driver its level back once the experiment ended.
pub fn end(thread: &Handle<rt::handle::Thread>, level: u8) {
    active(false);
    let _ = sys::thread_set_priority(thread, level, abi::Policy::Fifo);
}

/// The planted stuck register access: the next one never ends.
#[cfg(feature = "plant-stuck-access")]
pub fn plant(_: &Handle<Process>) {
    rt::println!("sd-witness: planted a stuck access");
    STUCK.store(1, Ordering::Relaxed);
}

/// The planted stopped CPU: a thread above the beats of CPU 0 that never gives it up.
#[cfg(feature = "plant-cpu-hog")]
pub fn plant(process: &Handle<Process>) {
    extern "C" fn hog(_: u64) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
    rt::println!("sd-witness: planted a stopped CPU 0");
    spawn(process, 2 * CPUS + 1, hog, 0, LEVEL, 0);
}
