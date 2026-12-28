// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The counters of `OBJ` under load (`cargo xtask aws image --obj-watch`, a kernel with the
//! feature `smp-measure`). The program is a client of init with the console and the kernel's
//! counters (KSTATS, under the name `log`) on CPU 0, above the network service. While CPU 0 has
//! load it takes windows of the count one after the other: it has the kernel reset the counters,
//! waits, and has it print them, between two lines of its own. `cargo xtask aws bench
//! --obj-watch` marks the console where each load begins and ends, and reads the windows that
//! fall inside one load. The image is private and no release takes it.

#![no_std]
#![no_main]

use pcfold::watch::{Step, Watch, busy_percent};
use rt::handle::{Channel, Resource, Timer};
use rt::{Handle, sys, time};

rt::entry!(main);

/// The time between two looks at the load.
const STEP_NS: u64 = 1_000_000_000;
/// The level of the program: above the network service, so that a step comes on time when
/// CPU 0 is full.
const LEVEL: u8 = 59;
/// The pause after each part of a report: the log holds 256 records and drains only while the
/// program sleeps, and a full one takes 1.4 s of a port at 115200 baud; a part is under a third
/// of it.
const DRAIN_NS: u64 = 500_000_000;

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

struct Sleeper {
    channel: Handle<Channel>,
    timer: Handle<Timer>,
}

impl Sleeper {
    fn new() -> Option<Sleeper> {
        let channel = sys::channel_create_wait(LEVEL).ok()?;
        let timer = sys::timer_create(&channel, LEVEL).ok()?;
        Some(Sleeper { channel, timer })
    }

    fn sleep(&self, ns: u64) {
        if sys::timer_set(&self.timer, now_ns() + ns).is_ok() {
            let _ = sys::receive(&self.channel);
        }
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    let Ok(console) = start.take::<Resource>("console") else {
        return 1;
    };
    // One handle for the program's lines and for the requests to the kernel: init's copy of the
    // console has no DUPLICATE. The console owns it from here to the end of the process.
    let raw = console.raw();
    rt::console::set(console);
    let console = Handle::<Resource>::borrowed(raw);
    let Ok(log) = start.take::<Resource>("log") else {
        rt::println!("obj-watch: no resource with KSTATS");
        return 1;
    };
    let Some(sleeper) = Sleeper::new() else {
        rt::println!("obj-watch: no timer");
        return 1;
    };
    let Ok(mut last) = sys::kernel_stats(&log) else {
        rt::println!("obj-watch: no counters");
        return 1;
    };
    let mut at = time::now();
    let mut watch = Watch::new();
    let mut window = 0u32;
    loop {
        sleeper.sleep(STEP_NS);
        let Ok(stats) = sys::kernel_stats(&log) else {
            continue;
        };
        let now = time::now();
        let busy = busy_percent(stats.idle.wrapping_sub(last.idle), now.wrapping_sub(at));
        (last, at) = (stats, now);
        match watch.step(busy) {
            Step::None => {}
            Step::Begin => begin(&console, &mut window),
            Step::Drop => rt::println!("obj-watch: window {window} dropped"),
            Step::Report => {
                report(&console, &sleeper);
                rt::println!("obj-watch: window {window} end");
                begin(&console, &mut window);
            }
        }
    }
}

/// Stops the count and has the kernel print it: the report, then the holds in their four parts,
/// with time for the log to drain after each.
fn report(console: &Handle<Resource>, sleeper: &Sleeper) {
    let _ = sys::debug_write(console, b"smp-measure stop");
    let requests: [&[u8]; 5] = [
        b"smp-measure report",
        b"smp-measure holds 0",
        b"smp-measure holds 1",
        b"smp-measure holds 2",
        b"smp-measure holds 3",
    ];
    for request in requests {
        let _ = sys::debug_write(console, request);
        sleeper.sleep(DRAIN_NS);
    }
}

fn begin(console: &Handle<Resource>, window: &mut u32) {
    *window += 1;
    rt::println!("obj-watch: window {window} begin");
    let _ = sys::debug_write(console, b"smp-measure reset");
}
