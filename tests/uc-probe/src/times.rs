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
//! `STAFETO_UC_LOAD=portion` times `mem_create` of the pages of one object, 100 000 calls a row
//! after a warm-up: plain (2 pages and 6 pages) and cleaned (abi::MEM_CLEANED, 2 pages), then
//! the same rows in the reverse order; the six rows run beside the writers and again once the
//! writers have ended. The frames a call takes are those the program just wrote and gave back,
//! so their lines are dirty. A row says the calls over 35 us and its five longest calls, with
//! their number in the row and the milliseconds since the program began. The kernel of the probe
//! times the portions themselves (kernel feature `uc-portion-time`). `STAFETO_UC_FROM=N` begins
//! at the row N of the twelve.
//!
//! `STAFETO_UC_LOAD=smp` makes cleaned objects of 2 pages in a loop on several CPUs at once,
//! 3 s a phase: on all four, then on CPUs 0 to 2, which leaves CPU 3 to the loop of 1 ms alone.
//! The loop stands on CPU 3 above the threads that make the objects. One object of 1025
//! pages follows, made with nothing beside it.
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
/// The calls of a `portion` row, and of its warm-up.
const PORTIONS: u32 = 100_000;
const WARM_UP: u32 = 3000;
/// The rows of `portion`: the pages of the object and whether it is cleaned.
const ROWS: [(usize, bool); 6] = [
    (2, false),
    (6, false),
    (2, true),
    (2, true),
    (6, false),
    (2, false),
];
/// The calls a `portion` row names, and the time a call may take before the row counts it.
const LONGEST: usize = 5;
const LIMIT_US: u64 = 35;
/// The pages of the plain object that makes the kernel of the probe print and count anew.
const TRIGGER_PAGES: usize = 5;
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
static SEEN: [AtomicU32; 1 << 15] = [const { AtomicU32::new(0) }; 1 << 15];
/// The process of the program, for the creators of `smp`.
static PROCESS: AtomicUsize = AtomicUsize::new(0);
/// The end of a phase of `smp`: its time and the word the other creators read.
static STOP_AT: AtomicU64 = AtomicU64::new(0);
static PHASE_OVER: AtomicBool = AtomicBool::new(false);
/// The pages of the large object: the fewest above 1024 that the quota of the program holds
/// beside its buffers.
const LARGE_PAGES: usize = 1025;
const PHASE_NS: u64 = 3_000_000_000;
/// The calls, the longest ticks and the calls over `LIMIT_US` of the creator of each CPU.
static CREATED: [[AtomicU64; 3]; 4] = [const { [const { AtomicU64::new(0) }; 3] }; 4];
/// The writers, or the creators, that have ended.
static ENDED: AtomicU32 = AtomicU32::new(0);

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
    ENDED.fetch_add(1, SeqCst);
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

/// One `mem_create` of `pages` pages, timed; the object is then written over its whole length
/// and let go, so the frames come back to the next call dirty.
fn made(process: &Handle<Process>, pages: usize, cleaned: bool, value: u64) -> Option<u64> {
    let len = pages * 4096;
    let begun = time::now();
    let object = if cleaned {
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
        fill(SCRATCH_AT, len, value);
        // SAFETY: the range is the mapping just made, which nothing else uses.
        unsafe { sys::mem_unmap(process, SCRATCH_AT, len as u64) }
    });
    match written {
        Ok(()) => Some(took),
        Err(e) => {
            println!("uc portion: a call of {pages} pages failed: {e:?}");
            None
        }
    }
}

/// The row `row` of the twelve: rows 0 to 5 stand beside the writers, 6 to 11 without them.
fn portion_row(process: &Handle<Process>, row: usize, began: u64) {
    let us = |ticks: u64| ticks * 1_000_000 / time::frequency();
    let ns = |ticks: u64| ticks * 1_000_000_000 / time::frequency();
    let load = if row < ROWS.len() { "busy" } else { "idle" };
    let (pages, cleaned) = ROWS[row % ROWS.len()];
    let kind = if cleaned { "cleaned" } else { "plain" };
    for round in 0..WARM_UP {
        if made(process, pages, cleaned, u64::from(round)).is_none() {
            return;
        }
    }
    // The kernel counts anew.
    if made(process, TRIGGER_PAGES, false, 0).is_none() {
        return;
    }
    SEEN.iter().for_each(|n| n.store(0, SeqCst));
    let mut over = 0;
    // The longest calls: their ticks, number and milliseconds, longest first.
    let mut longest = [(0u64, 0u32, 0u64); LONGEST];
    for round in 0..PORTIONS {
        let Some(took) = made(process, pages, cleaned, u64::from(round)) else {
            return;
        };
        SEEN[(took as usize).min(SEEN.len() - 1)].fetch_add(1, SeqCst);
        if us(took) >= LIMIT_US {
            over += 1;
        }
        if took > longest[LONGEST - 1].0 {
            let at = (now_ns() - began) / 1_000_000;
            longest[LONGEST - 1] = (took, round, at);
            longest.sort_unstable_by_key(|a| core::cmp::Reverse(a.0));
        }
    }
    // The kernel prints what it counted in the row.
    if made(process, TRIGGER_PAGES, false, 0).is_none() {
        return;
    }
    println!(
        "uc row {row} {load} {kind} {pages}: ns med {} p99.999 {} over {LIMIT_US} us {over} of {PORTIONS}",
        ns(below(PORTIONS / 2)),
        ns(below(PORTIONS - PORTIONS / 100_000)),
    );
    for (took, round, at) in longest {
        println!(
            "uc row {row} longest ns {} call {round} at {at} ms",
            ns(took)
        );
    }
}

/// The rows of `portion` from `STAFETO_UC_FROM` on.
fn portions(process: &Handle<Process>) {
    let began = now_ns();
    let first = crate::first();
    if first < ROWS.len() {
        start_writers(process);
        for row in first..ROWS.len() {
            portion_row(process, row, began);
        }
        OVER.store(true, SeqCst);
        while ENDED.load(SeqCst) < WRITERS as u32 {
            core::hint::spin_loop();
        }
        println!("uc portion: the writers have ended");
    }
    for row in first.max(ROWS.len())..2 * ROWS.len() {
        portion_row(process, row, began);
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
        "portion" => portions(process),
        "smp" => {
            PROCESS.store(core::ptr::from_ref(process) as usize, SeqCst);
            phase(process, 4);
            // The thread of CPU 3 has ended, so its stack is free again.
            phase(process, 3);
            large(process);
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

/// A thread that makes cleaned objects of 2 pages until the phase is over.
extern "C" fn create(number: u64) -> ! {
    // SAFETY: `smp` stores the process of its caller, which lives as long as the program,
    // before it starts a creator.
    let process = unsafe { &*(PROCESS.load(SeqCst) as *const Handle<Process>) };
    creations(process, number as usize);
    ENDED.fetch_add(1, SeqCst);
    sys::thread_exit()
}

/// Creations on the calling CPU, number `number`, until the phase is over; what they took
/// goes into `CREATED`.
fn creations(process: &Handle<Process>, number: usize) {
    let len = 2 * 4096;
    let at = SCRATCH_AT + number * MIB;
    let (mut calls, mut longest, mut over) = (0u32, 0, 0u32);
    while !PHASE_OVER.load(SeqCst) {
        if number == usize::from(MEASURE_CPU) && now_ns() >= STOP_AT.load(SeqCst) {
            PHASE_OVER.store(true, SeqCst);
            break;
        }
        let begun = time::now();
        let object = sys::mem_create_cleaned(len as u64);
        let took = time::now() - begun;
        let written = object.and_then(|object| {
            sys::mem_map(process, &object, 0, len as u64, at, Access::ReadWrite)?;
            fill(at, len, u64::from(calls));
            // SAFETY: the range is the mapping just made, which this thread alone uses.
            unsafe { sys::mem_unmap(process, at, len as u64) }
        });
        if let Err(e) = written {
            println!("uc smp: CPU {number}: call {calls} failed: {e:?}");
            break;
        }
        calls += 1;
        longest = longest.max(took);
        if took * 1_000_000 / time::frequency() >= LIMIT_US {
            over += 1;
        }
    }
    CREATED[number][0].store(u64::from(calls), SeqCst);
    CREATED[number][1].store(longest, SeqCst);
    CREATED[number][2].store(u64::from(over), SeqCst);
}

/// The phase in which the first `cpus` CPUs make objects, CPU 1 being the caller's.
fn phase(process: &Handle<Process>, cpus: usize) {
    const OTHERS: [u8; 3] = [0, 2, 3];
    CREATED.iter().flatten().for_each(|n| n.store(0, SeqCst));
    ENDED.store(0, SeqCst);
    PHASE_OVER.store(false, SeqCst);
    // The kernel counts anew.
    let _ = made(process, TRIGGER_PAGES, false, 0);
    LATE_NS.store(0, SeqCst);
    let ticks_before = TICKS.load(SeqCst);
    for (n, &cpu) in OTHERS.iter().take(cpus - 1).enumerate() {
        let number = usize::from(cpu);
        if !crate::spawn(
            process,
            create,
            number as u64,
            &WRITER_STACKS[n],
            MEASURE_PRIORITY,
            cpu,
        ) {
            println!("uc smp: no thread on CPU {cpu}");
            sys::process_exit(1)
        }
    }
    // The caller's own creations, with the end of the phase looked for between them.
    STOP_AT.store(now_ns() + PHASE_NS, SeqCst);
    creations(process, usize::from(MEASURE_CPU));
    while ENDED.load(SeqCst) < cpus as u32 - 1 {
        core::hint::spin_loop();
    }
    let late = LATE_NS.load(SeqCst) / 1000;
    let ticks = TICKS.load(SeqCst) - ticks_before;
    // The kernel prints what it counted in the phase.
    let _ = made(process, TRIGGER_PAGES, false, 0);
    println!("uc smp {cpus} CPUs: loop late max {late} us of {ticks}");
    let ns = |t: u64| t * 1_000_000_000 / time::frequency();
    for (number, seen) in CREATED.iter().enumerate() {
        if seen[0].load(SeqCst) > 0 {
            println!(
                "uc smp {cpus} CPUs: CPU {number} calls {} longest ns {} over {LIMIT_US} us {}",
                seen[0].load(SeqCst),
                ns(seen[1].load(SeqCst)),
                seen[2].load(SeqCst),
            );
        }
    }
}

/// One cleaned object of `LARGE_PAGES` pages, made with nothing beside it: the time of the
/// whole call, and the portions of it that the kernel counted, the first of which takes two
/// nodes of the list.
fn large(process: &Handle<Process>) {
    // The kernel counts anew.
    let _ = made(process, TRIGGER_PAGES, false, 0);
    let Some(took) = made(process, LARGE_PAGES, true, 0) else {
        sys::process_exit(1)
    };
    let _ = made(process, TRIGGER_PAGES, false, 0);
    println!(
        "uc smp large: {LARGE_PAGES} pages, call {} us",
        took * 1_000_000 / time::frequency()
    );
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
    let wait = if option_env!("STAFETO_UC_LOAD") == Some("portion") {
        500
    } else {
        crate::START_MS
    };
    crate::sleep(channel, &timer, wait);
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
