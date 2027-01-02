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
//!
//! `STAFETO_UC_LOAD=portion` times `mem_create` of the pages of one portion, 100 000 calls of
//! each kind: cleaned (abi::MEM_CLEANED, 2 pages) and plain (6 pages). The frames a call takes
//! are those the program just wrote and gave back, so their lines are dirty. A call is an entry,
//! the portion and the handle, so its time is a bound on the portion from above.
//!
//! `STAFETO_UC_LOAD=ranges` measures ranges the caches hold, dirty, with the loop of 1 ms on the
//! CPU that cleans and writers of 256 KiB each, which stay in their own L2, and then the `clean`
//! rows of the large sizes again.

use abi::Access;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::SeqCst};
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
/// The sizes the caches hold. A row of them has `SMALL_ROUNDS` rounds at least and lasts
/// `SMALL_ROW_NS` at least, for the loop of 1 ms to come many times.
const SMALL: [usize; 3] = [64 << 10, 256 << 10, MIB];
const SMALL_ROUNDS: u32 = 1000;
const SMALL_ROW_NS: u64 = 50_000_000;
const SMALL_WRITER_LEN: usize = 256 << 10;
/// The calls of each kind of a `portion` row.
const PORTIONS: u32 = 100_000;
/// Where a `portion` row maps the pages it dirties.
const SCRATCH_AT: usize = 0x13_0000_0000;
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
/// The bytes each writer writes over and over.
static WRITER_BYTES: AtomicUsize = AtomicUsize::new(WRITER_LEN);
/// The times of a row, one count for each number of counter ticks; the last holds the longer.
static SEEN: [AtomicU32; 4096] = [const { AtomicU32::new(0) }; 4096];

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
        fill(at, WRITER_BYTES.load(SeqCst), value);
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
    rows_of(load, false)
}

fn clean_rows(load: &str) {
    rows_of(load, true)
}

fn rows_of(load: &str, clean_alone: bool) {
    let line = line();
    let us = |ticks: u64| ticks * 1_000_000 / time::frequency();
    for (op, op_name) in [(Op::Cvac, "cvac"), (Op::Civac, "civac")] {
        for (state, state_name) in [
            (State::Dirty, "dirty"),
            (State::Clean, "clean"),
            (State::Absent, "absent"),
        ] {
            if clean_alone && !matches!(state, State::Clean) {
                continue;
            }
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

/// The tick count below which `part` of `count` samples of `SEEN` lie.
fn below(part: u32) -> u64 {
    let mut sum = 0;
    for (ticks, n) in SEEN.iter().enumerate() {
        sum += n.load(SeqCst);
        if sum >= part {
            return ticks as u64;
        }
    }
    SEEN.len() as u64
}

/// One row of each kind of portion: `PORTIONS` calls of `mem_create`, each object written over
/// its whole length before it goes, so the frames come back to the next call dirty.
fn portions(process: &Handle<Process>, load: &str) {
    let ns = |ticks: u64| ticks * 1_000_000_000 / time::frequency();
    for (kind, pages) in [("cleaned", 2), ("plain", 6)] {
        let len = pages * 4096;
        SEEN.iter().for_each(|n| n.store(0, SeqCst));
        let mut longest = 0;
        for round in 0..PORTIONS {
            let begun = time::now();
            let object = if kind == "cleaned" {
                sys::mem_create_cleaned(len as u64)
            } else {
                sys::mem_create(len as u64)
            };
            let took = time::now() - begun;
            let written = object.and_then(|object| {
                sys::mem_map(
                    process,
                    &object,
                    0,
                    len as u64,
                    SCRATCH_AT,
                    Access::ReadWrite,
                )?;
                fill(SCRATCH_AT, len, u64::from(round));
                // SAFETY: the range is the mapping just made, which nothing else uses.
                unsafe { sys::mem_unmap(process, SCRATCH_AT, len as u64) }
            });
            if let Err(e) = written {
                println!("uc portion {load} {kind}: call {round} failed: {e:?}");
                return;
            }
            longest = longest.max(took);
            SEEN[(took as usize).min(SEEN.len() - 1)].fetch_add(1, SeqCst);
        }
        println!(
            "uc portion {load} {kind} {pages} pages: ns med {} p99.999 {} max {} of {PORTIONS}",
            ns(below(PORTIONS / 2)),
            ns(below(PORTIONS - PORTIONS / 100_000)),
            ns(longest),
        );
    }
}

/// The rows of the sizes the caches hold, every line dirty before each round.
fn small_rows(load: &str) {
    let line = line();
    let us = |ticks: u64| ticks * 1_000_000 / time::frequency();
    for (op, op_name) in [(Op::Cvac, "cvac"), (Op::Civac, "civac")] {
        for len in SMALL {
            SEEN.iter().for_each(|n| n.store(0, SeqCst));
            LATE_NS.store(0, SeqCst);
            let ticks_before = TICKS.load(SeqCst);
            let (mut shortest, mut longest) = (u64::MAX, 0);
            let row = now_ns();
            let mut rounds = 0;
            while rounds < SMALL_ROUNDS || now_ns() - row < SMALL_ROW_NS {
                let round = rounds;
                rounds += 1;
                prepare(State::Dirty, len, line, round as u64);
                let begun = time::now();
                maintain(op, len, line);
                let took = time::now() - begun;
                shortest = shortest.min(took);
                longest = longest.max(took);
                SEEN[(took as usize).min(SEEN.len() - 1)].fetch_add(1, SeqCst);
            }
            println!(
                "uc range {load} {op_name} dirty {len}: us min {} med {} max {} of {rounds}, loop late max {} us of {}",
                us(shortest),
                us(below(rounds / 2)),
                us(longest),
                LATE_NS.load(SeqCst) / 1000,
                TICKS.load(SeqCst) - ticks_before,
            );
        }
    }
}

/// Starts a writer on each of `WRITER_CPUS` and waits for all of them to write.
fn start_writers(process: &Handle<Process>) {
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
}

extern "C" fn measure(process: u64) -> ! {
    let load = option_env!("STAFETO_UC_LOAD").unwrap_or("both");
    println!(
        "uc time: begin, line {} bytes, counter {} Hz, load {load}",
        line(),
        time::frequency()
    );
    // SAFETY: `run` passes the process of its caller, which lives as long as the program.
    let process = unsafe { &*(process as *const Handle<Process>) };
    match load {
        "portion" => {
            // The rows beside the writers first: the image has a time limit.
            start_writers(process);
            portions(process, "busy");
            OVER.store(true, SeqCst);
            portions(process, "idle");
        }
        "ranges" => {
            small_rows("idle");
            WRITER_BYTES.store(SMALL_WRITER_LEN, SeqCst);
            start_writers(process);
            small_rows("busy");
            OVER.store(true, SeqCst);
            clean_rows("idle");
        }
        _ => {
            if load != "busy" {
                rows("idle");
            }
            if load != "idle" {
                start_writers(process);
                rows("busy");
            }
        }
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
        if option_env!("STAFETO_UC_LOAD") == Some("ranges") {
            MEASURE_CPU
        } else {
            LOOP_CPU
        },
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
