// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The guest probe of the console driver's watchdog (stafeto#1033): one copy spins at level 31 on
//! the driver's CPU (argument 's', for ever), another floods the console from the other CPU
//! (argument 'f') for FLOOD_NS with numbered lines
//! `console-flood n<NNNNNN> <filler> end` and then says `console-flood: done <N>`. xtask checks
//! that init never marks the driver suspect or silent and that every line that came is whole and
//! in order. The role `y` writes "y" without a pause for the probe of the console on the
//! screen, and the role `n` writes numbered lines for it.

#![no_std]
#![no_main]

use proto_init::ServiceArgs;
use rt::handle::Resource;
use rt::time;

rt::entry!(main);

/// How long the flood lasts.
const FLOOD_NS: u64 = 60_000_000_000;
/// The pause after each line: a line of 100 bytes every 100 ms, 1 KB/s, under what the driver moves
/// with its budget alone (150 us of each 10 ms) on QEMU, so that no record is thrown away at the
/// ring of the log and a line cut would mean a fault of the driver.
const PACE_NS: u64 = 100_000_000;

/// The lines of the role `n`, and the pause after each.
const COUNTED: u32 = 400;
const COUNT_PACE_NS: u64 = 5_000_000;

fn spin(ns: u64) {
    let end = time::now() + time::ns_to_ticks(ns);
    while time::now() < end {
        core::hint::spin_loop();
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    let role =
        ServiceArgs::read(start.args()).map_or(b'?', |a| a.own.first().copied().unwrap_or(b'?'));
    if role == b's' {
        loop {
            core::hint::spin_loop();
        }
    }
    let end = time::now() + time::ns_to_ticks(FLOOD_NS);
    // The role `y` writes as `yes` does, with no pause (`cargo xtask screen-probe`).
    if role == b'y' {
        while time::now() < end {
            rt::println!("y");
        }
        return 0;
    }
    // The role `n` writes COUNTED numbered lines at a pace the serial port carries.
    if role == b'n' {
        for n in 0..COUNTED {
            rt::println!("screen-count n{n:04}");
            spin(COUNT_PACE_NS);
        }
        rt::println!("screen-count done");
        return 0;
    }
    let mut n = 0u32;
    while time::now() < end {
        rt::println!(
            "console-flood n{n:06} xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx end"
        );
        n += 1;
        spin(PACE_NS);
    }
    rt::println!("console-flood: done {n}");
    0
}
