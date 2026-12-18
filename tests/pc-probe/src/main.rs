// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The guest probe of the sampler of the program counter (the kernel feature
//! `stamps-pc`, `cargo xtask pc-profile`): the program spins in two
//! functions for about 1.5 s, `pc_probe_hot` nine rounds in ten and
//! `pc_probe_cold` the tenth, then stops the rings of the kernel and writes
//! what the sampler gathered to the console, as lines xtask turns into a flat
//! profile (`cargo xtask profile`):
//!
//! - `pcp hz <ticks per second>`;
//! - `pcp proc <serial> pc-probe`, the serial of this process in the samples;
//! - `pcp stats <cpu> <taken> <kernel> <idle> <period ticks> <head> <written>` for each CPU,
//!   `written` being the `pcp rec` lines of that CPU, which the reader checks against what came;
//! - `pcp rec <cpu> <word 0> <word 1>` in hex, a sample each (abi::pack_pc);
//! - `pcp done`.

#![no_std]
#![no_main]

use core::hint::black_box;
use rt::handle::Resource;
use rt::time;

rt::entry!(main);

/// How long the program spins.
const SPIN_NS: u64 = 1_500_000_000;
/// The pause after each line of the dump: the console's driver takes the kernel's log at a few records a millisecond.
const PACE_NS: u64 = 1_500_000;

fn spin(ns: u64) {
    let end = time::now() + time::ns_to_ticks(ns);
    while time::now() < end {
        core::hint::spin_loop();
    }
}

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
    let Ok(me) = rt::sys::self_thread() else {
        rt::println!("pcp error no thread handle");
        return 1;
    };
    let serial = rt::sys::pc_process(&log, me.raw().0);
    let end = time::now() + time::ns_to_ticks(SPIN_NS);
    let mut sink = 0u64;
    let mut round = 0u64;
    while time::now() < end {
        sink ^= if round % 10 == 9 {
            pc_probe_cold(round)
        } else {
            pc_probe_hot(round)
        };
        round += 1;
    }
    black_box(sink);
    // Stops every ring, so that the dump that follows holds what the spin made.
    let mut records = [[0u64; 2]; abi::STAMPS_BATCH];
    let _ = rt::sys::stamps_read(&log, 0, 0, true, &mut records);
    rt::println!("pcp hz {}", time::frequency());
    match serial {
        Ok(s) => rt::println!("pcp proc {s} pc-probe"),
        Err(e) => rt::println!("pcp error serial {e:?}"),
    }
    let mut cpu = 0u64;
    while let Ok([taken, kernel, idle, period]) = rt::sys::pc_stats(&log, cpu) {
        let mut next = 0;
        let mut head = 0;
        let mut written = 0u64;
        while let Ok(b) = rt::sys::pc_read(&log, cpu, next, &mut records) {
            head = b.head;
            for w in records.iter().take(b.count as usize).skip(b.torn as usize) {
                rt::println!("pcp rec {cpu} {:x} {:x}", w[0], w[1]);
                written += 1;
                // The kernel's log holds 64 records between two takes of the console's driver.
                spin(PACE_NS);
            }
            next = b.next;
            if b.count == 0 || b.next >= b.head {
                break;
            }
        }
        rt::println!("pcp stats {cpu} {taken} {kernel} {idle} {period} {head} {written}");
        cpu += 1;
    }
    rt::println!("pcp done");
    0
}
