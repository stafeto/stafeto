// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `stadd` from four CPUs on one word: a thread on each CPU adds 1 `ADDS` times, and the word
//! holds the sum of all at the end.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use rt::handle::{Channel, Process, Timer};
use rt::{Handle, Stack, println, sys, time};

const ADDS: u64 = 100_000;
const CPUS: u32 = 4;
/// Below the record's priority: the caller starts all four before the one on its own CPU runs.
const PRIORITY: u8 = 25;

static STACKS: [Stack<8192>; CPUS as usize] = [const { Stack::new() }; CPUS as usize];
static READY: AtomicU32 = AtomicU32::new(0);
static BEGUN: AtomicU64 = AtomicU64::new(0);
static ENDED: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);

extern "C" fn add(at: u64) -> ! {
    // The last to arrive takes the time, and all four start together.
    if READY.fetch_add(1, SeqCst) == CPUS - 1 {
        BEGUN.store(time::now(), SeqCst);
    }
    while BEGUN.load(SeqCst) == 0 {
        core::hint::spin_loop();
    }
    for _ in 0..ADDS {
        // SAFETY: `at` is an aligned word of the mapped page.
        unsafe {
            asm!(
                ".arch_extension lse",
                "stadd {one}, [{at}]",
                at = in(reg) at, one = in(reg) 1u64,
                options(nostack),
            )
        }
    }
    ENDED.fetch_max(time::now(), SeqCst);
    DONE.fetch_add(1, SeqCst);
    sys::thread_exit()
}

/// A thread on each CPU; they run once the caller waits in `run`.
pub fn start(process: &Handle<Process>, word: *mut u64) -> bool {
    (0..CPUS).all(|cpu| {
        crate::spawn(
            process,
            add,
            word as u64,
            &STACKS[cpu as usize],
            PRIORITY,
            cpu as u8,
        )
    })
}

pub fn run(name: &str, word: *mut u64, channel: &Handle<Channel>, timer: &Handle<Timer>) {
    while DONE.load(SeqCst) < CPUS {
        crate::sleep(channel, timer, 10);
    }
    let ticks = ENDED.load(SeqCst) - BEGUN.load(SeqCst);
    let us = ticks * 1_000_000 / time::frequency();
    crate::barrier();
    println!(
        "uc 9 {name}: done, word {} wanted {} in {us} us",
        crate::get(word),
        u64::from(CPUS) * ADDS
    );
}
