// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the instructions of `CASES` do at EL0 on a contiguous object of one page, Normal
//! Non-cacheable or cacheable as the record of init's table says, and what cache maintenance by
//! address costs from EL0 (`time.rs`) (stafeto#1900; `cargo xtask uc-probe`,
//! `cargo xtask pi5 --uc-probe`). Init starts one process of this program for each case, with the
//! number of the case in its arguments and the object under the name `uc`; the number `TIMES`
//! asks for the times. A process says `begin`, runs its case and says `done` with what it saw. A
//! fault ends that process alone, and the kernel's log names the ESR. An SError stops the
//! machine: the last `begin` names the case, and a build with `STAFETO_UC_FROM=N` starts again
//! with the cases from N on.

#![no_std]
#![no_main]

mod four;
mod times;

use abi::{Access, Policy};
use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use rt::handle::{Channel, Memory, Process, Resource, Timer};
use rt::{Handle, Stack, println, sys, time};

rt::entry!(main);

const CASES: [&str; 10] = [
    "ldr-str",
    "ldxr-stxr",
    "ldaxr-stlxr",
    "swp",
    "cas",
    "ldadd",
    "stadd",
    "dc-zva",
    "unaligned",
    "stadd-4cpu",
];
/// The case of `four.rs`.
const FOUR: usize = 9;
/// The number of the record that measures the cache maintenance.
const TIMES: usize = 255;

const AT: usize = 0x10_0000_0000;
const PAGE: u64 = 4096;
/// The wait before the first case, and the room of each case in the run, so that the lines of two
/// processes do not mix.
const START_MS: u64 = 1500;
const STEP_MS: u64 = 500;
/// The wait on each side of the instruction, for the console to send the line before it and for a
/// late SError to arrive before the line after it.
const SETTLE_MS: u64 = 150;

/// The priority of the record, and of the timer.
const PRIORITY: u8 = 30;

const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_OBJECT: u64 = 3;

/// The first case this build runs.
fn first() -> usize {
    option_env!("STAFETO_UC_FROM")
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Waits `ms` milliseconds on a timer of the process's channel.
fn sleep(channel: &Handle<Channel>, timer: &Handle<Timer>, ms: u64) {
    // The deadline of a timer is in nanoseconds.
    let deadline = time::ticks_to_ns(time::now()) + ms * 1_000_000;
    if sys::timer_set(timer, deadline).is_ok() {
        let _ = sys::receive(channel);
    }
}

/// The threads started so far.
static THREADS: AtomicUsize = AtomicUsize::new(0);

/// Starts `entry` with `x0` on CPU `cpu` at `priority` on `stack`: false when the CPU is not up
/// or the thread cannot be made.
fn spawn(
    process: &Handle<Process>,
    entry: extern "C" fn(u64) -> !,
    x0: u64,
    stack: &'static Stack<8192>,
    priority: u8,
    cpu: u8,
) -> bool {
    // The message buffer of each thread is a page of its own after the first thread's.
    let buffer = abi::INIT_MSGBUF as usize + 4096 * (1 + THREADS.fetch_add(1, SeqCst));
    // SAFETY: each stack is one thread's alone.
    let made = unsafe {
        sys::thread_create_on(
            process,
            entry,
            stack.top(),
            x0,
            priority,
            Policy::Fifo,
            buffer,
            None,
            cpu + 1,
        )
    };
    let Ok(thread) = made else {
        return false;
    };
    let started = sys::thread_start(&thread).is_ok();
    // The thread runs on after its handle closes.
    drop(thread);
    started
}

fn barrier() {
    // SAFETY: a barrier.
    unsafe { asm!("dsb sy", "isb", options(nostack)) }
}

/// Puts `value` at `at`.
fn put(at: *mut u64, value: u64) {
    // SAFETY: `at` lies in the mapped page and is aligned.
    unsafe { write_volatile(at, value) };
    barrier();
}

fn get(at: *const u64) -> u64 {
    // SAFETY: as in `put`.
    unsafe { read_volatile(at) }
}

/// A load and a store exclusive, tried until the store passes, 1000 times at most: the value read,
/// the status of the last store and the count of tries.
macro_rules! exclusive {
    ($load:literal, $store:literal, $at:expr) => {{
        let (mut old, mut status, mut tries) = (0u64, 1u32, 0u32);
        while status != 0 && tries < 1000 {
            // SAFETY: `at` is an aligned word of the mapped page.
            unsafe {
                asm!(
                    concat!($load, " {old}, [{at}]"),
                    concat!($store, " {status:w}, {new}, [{at}]"),
                    at = in(reg) $at,
                    new = in(reg) 2u64,
                    old = out(reg) old,
                    status = out(reg) status,
                    options(nostack),
                );
            }
            tries += 1;
        }
        (old, status, tries)
    }};
}

fn case(number: usize) {
    let word = AT as *mut u64;
    let name = CASES[number];
    put(word, 1);
    match number {
        0 => {
            let read = get(word);
            put(word, 2);
            println!("uc {number} {name}: done, read {read} then {}", get(word));
        }
        1 | 2 => {
            let (old, status, tries) = if number == 1 {
                exclusive!("ldxr", "stxr", word)
            } else {
                exclusive!("ldaxr", "stlxr", word)
            };
            barrier();
            println!(
                "uc {number} {name}: done, status {status} tries {tries} old {old} now {}",
                get(word)
            );
        }
        3..=5 => {
            let old: u64;
            // SAFETY: `word` is an aligned word of the mapped page; the machine has FEAT_LSE or
            // the instruction ends the process.
            unsafe {
                match number {
                    3 => asm!(
                        ".arch_extension lse",
                        "swp {new}, {old}, [{at}]",
                        at = in(reg) word, new = in(reg) 2u64, old = out(reg) old,
                        options(nostack),
                    ),
                    4 => asm!(
                        ".arch_extension lse",
                        "cas {old}, {new}, [{at}]",
                        at = in(reg) word, new = in(reg) 2u64, old = inout(reg) 1u64 => old,
                        options(nostack),
                    ),
                    _ => asm!(
                        ".arch_extension lse",
                        "ldadd {new}, {old}, [{at}]",
                        at = in(reg) word, new = in(reg) 2u64, old = out(reg) old,
                        options(nostack),
                    ),
                }
            }
            barrier();
            println!("uc {number} {name}: done, old {old} now {}", get(word));
        }
        6 => {
            // SAFETY: as in the cases above.
            unsafe {
                asm!(
                    ".arch_extension lse",
                    "stadd {new}, [{at}]",
                    at = in(reg) word, new = in(reg) 2u64,
                    options(nostack),
                )
            }
            barrier();
            println!("uc {number} {name}: done, now {}", get(word));
        }
        7 => {
            let id: u64;
            // SAFETY: a read of a register EL0 may read.
            unsafe { asm!("mrs {}, dczid_el0", out(reg) id, options(nomem, nostack)) };
            let block = 4usize << (id & 15);
            for i in 0..2 * block / 8 {
                put(word.wrapping_add(i), u64::MAX);
            }
            // SAFETY: the block at the start of the page is the program's.
            unsafe { asm!("dc zva, {}", in(reg) word, options(nostack)) };
            barrier();
            let zero = (0..block / 8).all(|i| get(word.wrapping_add(i)) == 0);
            let next = get(word.wrapping_add(block / 8)) == u64::MAX;
            println!("uc {number} {name}: done, dczid {id:#x} block zero {zero} next kept {next}");
        }
        _ => {
            for i in 0..16 {
                put(word.wrapping_add(i), 0x0807_0605_0403_0201);
            }
            let (low, across): (u64, u64);
            // SAFETY: both loads stay within the 128 bytes written above.
            unsafe {
                asm!(
                    "ldr {low}, [{at}, #1]",
                    "ldr {across}, [{at}, #61]",
                    at = in(reg) word, low = out(reg) low, across = out(reg) across,
                    options(nostack),
                )
            }
            barrier();
            println!("uc {number} {name}: done, at 1 {low:#x} at 61 {across:#x}");
        }
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    // The address of the object and the number of the case.
    let number = proto_init::ServiceArgs::read(s.args())
        .ok()
        .and_then(|a| a.own.get(8).copied())
        .map_or(CASES.len(), usize::from);
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return NOT_REGISTERED;
    }
    if number == TIMES {
        return times::run(&s.process, &channel);
    }
    if number >= CASES.len() || number < first() {
        return 0;
    }
    let Ok(object) = s.take::<Memory>("uc") else {
        return NO_OBJECT;
    };
    if sys::mem_map(&s.process, &object, 0, PAGE, AT, Access::ReadWrite).is_err() {
        return NO_OBJECT;
    }
    let Ok(timer) = sys::timer_create(&channel, PRIORITY) else {
        return NO_OBJECT;
    };
    sleep(&channel, &timer, START_MS + STEP_MS * number as u64);
    println!("uc {number} {}: begin", CASES[number]);
    sleep(&channel, &timer, SETTLE_MS);
    barrier();
    if number == FOUR {
        // The word is zero before the threads add to it.
        put(AT as *mut u64, 0);
        if !four::start(&s.process, AT as *mut u64) {
            println!(
                "uc {number} {}: no thread on each of four CPUs",
                CASES[number]
            );
            return 0;
        }
        four::run(CASES[number], AT as *mut u64, &channel, &timer);
    } else {
        case(number);
    }
    sleep(&channel, &timer, SETTLE_MS);
    println!("uc {number} {}: still running", CASES[number]);
    0
}
