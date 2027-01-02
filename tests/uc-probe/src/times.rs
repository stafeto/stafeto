// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What `dc cvac` and `dc civac` over a buffer cost from EL0 (stafeto#1900). The buffer is an
//! ordinary object of the program. Each row is `ROUNDS` rounds of one operation over one size,
//! with the lines of the buffer in one state before each round: `dirty` (every word written just
//! before), `clean` (cleaned, then every line read) or `absent` (cleaned and invalidated). A row
//! says the smallest, the median and the longest time, with the `dsb sy` after the last line, and
//! the longest lateness of a loop of 1 ms during the row, preparation included.
//!
//! CPU 1 measures. The loop of 1 ms stands on CPU 3, above everything else of the program. In the
//! `busy` half, a thread on each of CPUs 0, 2 and 3 writes its own 4 MiB over and over, the one
//! on CPU 3 in the time the loop leaves. `STAFETO_UC_LOAD=idle` or `busy` builds one half alone.

use abi::Access;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use rt::handle::{Channel, Process};
use rt::{Handle, Stack, println, sys, time};

const MIB: usize = 1 << 20;
/// The sizes of the rows, whole lines each: 1920 x 1080 x 4 bytes is a frame.
const SIZES: [usize; 4] = [4 * MIB, 1920 * 1080 * 4, 8 * MIB, 16 * MIB];
const BUFFER_LEN: usize = 16 * MIB;
const WRITERS: usize = 3;
const WRITER_LEN: usize = 4 * MIB;
const BUFFER_AT: usize = 0x11_0000_0000;
const WRITERS_AT: usize = 0x12_0000_0000;
const ROUNDS: usize = 20;
const PERIOD_NS: u64 = 1_000_000;

const MEASURE_CPU: u8 = 1;
const LOOP_CPU: u8 = 3;
const WRITER_CPUS: [u8; WRITERS] = [0, 2, 3];
const MEASURE_PRIORITY: u8 = 32;
const LOOP_PRIORITY: u8 = 40;
const WRITER_PRIORITY: u8 = 20;

static MEASURE_STACK: Stack<8192> = Stack::new();
static LOOP_STACK: Stack<8192> = Stack::new();
static WRITER_STACKS: [Stack<8192>; WRITERS] = [const { Stack::new() }; WRITERS];
static LATE_NS: AtomicU64 = AtomicU64::new(0);
static TICKS: AtomicU64 = AtomicU64::new(0);
static WRITING: AtomicU32 = AtomicU32::new(0);
static OVER: AtomicBool = AtomicBool::new(false);

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

extern "C" fn every_millisecond(_: u64) -> ! {
    if let Ok(channel) = sys::channel_create(1)
        && let Ok(timer) = sys::timer_create(&channel, LOOP_PRIORITY)
    {
        let mut deadline = now_ns() + PERIOD_NS;
        while sys::timer_set(&timer, deadline).is_ok() {
            if sys::receive(&channel).is_err() {
                break;
            }
            let now = now_ns();
            LATE_NS.fetch_max(now.saturating_sub(deadline), SeqCst);
            TICKS.fetch_add(1, SeqCst);
            deadline += PERIOD_NS;
            while deadline <= now {
                deadline += PERIOD_NS;
            }
        }
    }
    sys::thread_exit()
}

/// Writes every word of `len` bytes at `at` with `value`, 64 bytes a step.
fn fill(at: usize, len: usize, value: u64) {
    // SAFETY: the range is mapped, writable, whole lines of 64 bytes, and the caller's own.
    unsafe {
        asm!(
            "2:",
            "stp {v}, {v}, [{p}]",
            "stp {v}, {v}, [{p}, #16]",
            "stp {v}, {v}, [{p}, #32]",
            "stp {v}, {v}, [{p}, #48]",
            "add {p}, {p}, #64",
            "cmp {p}, {end}",
            "b.lo 2b",
            p = inout(reg) at => _, end = in(reg) at + len, v = in(reg) value,
            options(nostack),
        )
    }
}

extern "C" fn write(number: u64) -> ! {
    let at = WRITERS_AT + number as usize * WRITER_LEN;
    let mut value = number;
    while !OVER.load(SeqCst) {
        WRITING.fetch_or(1 << number, SeqCst);
        value = value.wrapping_add(1);
        fill(at, WRITER_LEN, value);
    }
    sys::thread_exit()
}

/// The bytes of the smallest data cache line (CTR_EL0.DminLine).
fn line() -> usize {
    let ctr: u64;
    // SAFETY: a read of a register EL0 may read.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    4 << ((ctr >> 16) & 15)
}

#[derive(Clone, Copy)]
enum Op {
    Cvac,
    Civac,
}

fn maintain(op: Op, len: usize, line: usize) {
    let mut at = BUFFER_AT;
    while at < BUFFER_AT + len {
        // SAFETY: a clean, or a clean and invalidate, of a line of the mapped buffer.
        unsafe {
            match op {
                Op::Cvac => asm!("dc cvac, {}", in(reg) at, options(nostack, preserves_flags)),
                Op::Civac => asm!("dc civac, {}", in(reg) at, options(nostack, preserves_flags)),
            }
        }
        at += line;
    }
    crate::barrier();
}

#[derive(Clone, Copy)]
enum State {
    Dirty,
    Clean,
    Absent,
}

fn prepare(state: State, len: usize, line: usize, round: u64) {
    match state {
        State::Dirty => fill(BUFFER_AT, len, round),
        State::Clean => {
            maintain(Op::Cvac, len, line);
            let mut at = BUFFER_AT;
            while at < BUFFER_AT + len {
                // SAFETY: a word of the mapped buffer.
                unsafe { core::ptr::read_volatile(at as *const u64) };
                at += line;
            }
        }
        State::Absent => maintain(Op::Civac, len, line),
    }
    crate::barrier();
}

fn rows(load: &str) {
    let line = line();
    let us = |ticks: u64| ticks * 1_000_000 / time::frequency();
    for (op, op_name) in [(Op::Cvac, "cvac"), (Op::Civac, "civac")] {
        for (state, state_name) in [
            (State::Dirty, "dirty"),
            (State::Clean, "clean"),
            (State::Absent, "absent"),
        ] {
            for len in SIZES {
                LATE_NS.store(0, SeqCst);
                let ticks_before = TICKS.load(SeqCst);
                let mut times = [0u64; ROUNDS];
                for (round, took) in times.iter_mut().enumerate() {
                    prepare(state, len, line, round as u64);
                    let begun = time::now();
                    maintain(op, len, line);
                    *took = time::now() - begun;
                }
                times.sort_unstable();
                println!(
                    "uc time {load} {op_name} {state_name} {len}: us min {} med {} max {}, loop late max {} us of {}",
                    us(times[0]),
                    us(times[ROUNDS / 2]),
                    us(times[ROUNDS - 1]),
                    LATE_NS.load(SeqCst) / 1000,
                    TICKS.load(SeqCst) - ticks_before,
                );
            }
        }
    }
}

extern "C" fn measure(process: u64) -> ! {
    let load = option_env!("STAFETO_UC_LOAD").unwrap_or("both");
    println!(
        "uc time: begin, line {} bytes, counter {} Hz, load {load}",
        line(),
        time::frequency()
    );
    if load != "busy" {
        rows("idle");
    }
    if load != "idle" {
        // SAFETY: `run` passes the process of its caller, which lives as long as the program.
        let process = unsafe { &*(process as *const Handle<Process>) };
        let started = (0..WRITERS).all(|n| {
            crate::spawn(
                process,
                write,
                n as u64,
                &WRITER_STACKS[n],
                WRITER_PRIORITY,
                WRITER_CPUS[n],
            )
        });
        if !started {
            println!("uc time: no writer on each of three CPUs");
            sys::process_exit(1)
        }
        while WRITING.load(SeqCst) != (1 << WRITERS) - 1 {
            core::hint::spin_loop();
        }
        rows("busy");
    }
    OVER.store(true, SeqCst);
    println!("uc time: done");
    sys::process_exit(0)
}

/// Makes the buffers, starts the threads and waits: the measuring thread ends the process.
pub fn run(process: &Handle<Process>, channel: &Handle<Channel>) -> u64 {
    for (at, len) in [(BUFFER_AT, BUFFER_LEN), (WRITERS_AT, WRITERS * WRITER_LEN)] {
        let mapped = sys::mem_create(len as u64).and_then(|object| {
            sys::mem_map(process, &object, 0, len as u64, at, Access::ReadWrite)
        });
        if let Err(e) = mapped {
            println!("uc time: no buffer of {len} bytes: {e:?}");
            return 1;
        }
    }
    // The boot's other work is over before the first row.
    let Ok(timer) = sys::timer_create(channel, crate::PRIORITY) else {
        return 1;
    };
    crate::sleep(channel, &timer, crate::START_MS);
    let started = crate::spawn(
        process,
        every_millisecond,
        0,
        &LOOP_STACK,
        LOOP_PRIORITY,
        LOOP_CPU,
    ) && crate::spawn(
        process,
        measure,
        core::ptr::from_ref(process) as u64,
        &MEASURE_STACK,
        MEASURE_PRIORITY,
        MEASURE_CPU,
    );
    if !started {
        println!("uc time: no thread on each of four CPUs");
        return 1;
    }
    // Nothing comes: the process ends with the measuring thread.
    loop {
        let _ = sys::receive(channel);
    }
}
