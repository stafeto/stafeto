// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The test init (spec 15.2). It runs in place of init on the normal
//! build of the kernel, the one that ships, and tests the system calls
//! from EL0, in its own process, in children with no code and in children
//! it loads from the boot image, the child program (tests/child). The
//! contract of the calls is checked here and only here: the order of
//! their checks, their rights, and that on an error x0 alone changes
//! (spec 11), the caller's own ceiling among them, which a child under a
//! lower ceiling checks; the kernel tests keep what a program cannot see
//! or reach, such as a caller's full table or the kernel's own state after
//! a call. It prints `TEST <name> ok` or `TEST <name> FAIL <why>`
//! for each test, then `TESTS DONE total=<n> failed=<m>`, and exits with
//! the number of failures; the kernel ends the run with a panic that names
//! that code (spec 7.9). xtask reads the lines and takes that one panic
//! after `TESTS DONE`, with the code it expects, as the end of the run.
//!
//! Its first line gives the counter ticks of a counted loop, which xtask
//! checks in the runs under -icount. The first test runs with the
//! priority the kernel gave init; the others with init at TEST_PRIORITY.
//! A thread above it runs at once; threads below it run when init lowers
//! itself to 1 (`let_run`), and init runs again once they all have ended
//! or wait: the order of priorities joins threads. Init hears of the end
//! of a child through the child's exit channel (`wait_exit`, `Kid::end`,
//! spec 7.9).
//! Notifications that init takes in its own thread have priority 1
//! (QUIET), and init asks once more afterwards: their boost never lifts
//! init above its threads (spec 6.6).

#![no_std]
#![no_main]
// The probe of a real machine (`smp-only`) runs the tests of SMP alone; the other modules stay
// for their helpers.
#![cfg_attr(feature = "smp-only", allow(dead_code))]
// The probe of the holds of OBJ returns before the tests.
#![cfg_attr(feature = "obj-holds-probe", allow(dead_code, unreachable_code))]

mod calls;
mod channels;
mod debug;
mod devices;
mod harness;
#[cfg(feature = "smp-only")]
mod keep;
mod memory;
mod messages;
mod processes;
mod runtime;
mod smp;
mod timers;
mod transfers;

use harness::{LOOP_TICKS, Policy, Relaxed, TEST_PRIORITY, Test, keep, me, println, sys};
use processes::prepare;

rt::entry!(main);

/// The tests of each module, in the order they run. With `smp-only` (the probe of the CPUs of a
/// real machine, `cargo xtask aws image --smp-check`) the tests of SMP alone: the others ask for
/// devices of QEMU.
#[cfg(feature = "smp-only")]
const MODULES: [&[Test]; 1] = [&smp::TESTS];
#[cfg(not(feature = "smp-only"))]
const MODULES: [&[Test]; 11] = [
    &calls::TESTS,
    &channels::TESTS,
    &timers::TESTS,
    &memory::TESTS,
    &processes::TESTS,
    &messages::TESTS,
    &transfers::TESTS,
    &devices::TESTS,
    &runtime::TESTS,
    &smp::TESTS,
    &debug::TESTS,
];

fn main(_: u64) -> u64 {
    keep(rt::init_handles().expect("init's first handles come once"));
    #[cfg(feature = "obj-holds-probe")]
    {
        sys::thread_set_priority(&me(), TEST_PRIORITY, Policy::Fifo)
            .expect("init takes the priority of the tests");
        let ran = smp::obj_holds_probe();
        if let Err(why) = ran {
            println!("obj holds probe: {why}");
        }
        println!("TESTS DONE total=1 failed={}", u64::from(ran.is_err()));
        return u64::from(ran.is_err());
    }
    #[cfg(feature = "smp-only")]
    {
        keep::hold_panics();
        keep::start();
    }
    let ticks = loop_ticks();
    LOOP_TICKS.store(ticks, Relaxed);
    println!("counter ticks of 10000 turns: {ticks}");
    if let Err(why) = prepare() {
        println!("test init: no children with code: {why}");
    }
    if let Err(why) = harness::find_board() {
        println!("test init: the board is not known: {why}");
    }
    while cfg!(feature = "break-test-hang") {
        core::hint::spin_loop();
    }
    let mut failed = 0;
    let tests = MODULES.into_iter().flatten();
    for (i, &(name, test)) in tests.enumerate() {
        // The first test of the full run keeps the priority the kernel gave init.
        if i == usize::from(!cfg!(feature = "smp-only")) {
            sys::thread_set_priority(&me(), TEST_PRIORITY, Policy::Fifo)
                .expect("init takes the priority of the tests");
        }
        match test() {
            Ok(()) => println!("TEST {name} ok"),
            Err(why) => {
                failed += 1;
                println!("TEST {name} FAIL {why}");
            }
        }
    }
    #[cfg(feature = "obj-soak")]
    if let Err(why) = smp::soak() {
        failed += 1;
        println!("TEST smp_soak_of_the_lock FAIL {why}");
    }
    let total: usize = MODULES.iter().map(|m| m.len()).sum();
    if let Ok(stats) = sys::kernel_stats(&harness::resource()) {
        println!(
            "KERNEL_STATS: idle={} idle_latency={} irq_latency={} cleanup={} portion={} frames={} pools={} firing={} entry_to_poll={}",
            stats.idle,
            stats.idle_latency,
            stats.irq_latency,
            stats.cleanup_queue,
            stats.longest_portion,
            stats.free_frames,
            stats.pool_pages,
            stats.longest_firing,
            stats.entry_to_poll
        );
    }
    println!("TESTS DONE total={total} failed={failed}");
    #[cfg(feature = "smp-only")]
    keep::hold(format_args!("TESTS DONE total={total} failed={failed}"));
    failed
}

/// Counter ticks of 10 000 turns of a two-instruction loop: 20 000 and a
/// few more under `-icount shift=4`, one instruction per tick of the
/// 62.5 MHz counter.
fn loop_ticks() -> u64 {
    let (start, end): (u64, u64);
    // SAFETY: a counted loop between two counter reads; no memory access.
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {start}, cntvct_el0",
            "mov {n}, #10000",
            "1: subs {n}, {n}, #1",
            "b.ne 1b",
            "isb",
            "mrs {end}, cntvct_el0",
            start = out(reg) start,
            end = out(reg) end,
            n = out(reg) _,
            options(nomem, nostack),
        )
    };
    end - start
}
