// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The client of the probe of PING (`cargo xtask ping-flood`, stafeto#1633): what threads of one
//! program on other CPUs take from CPU 0 when they send PING to init without a pause. Init
//! answers at 63 on CPU 0, above every service there.
//!
//! The victim, a thread at 40 on CPU 0, spins and counts the time it ran in two windows of the
//! clock, one quiet and one with four pingers at 30 on each other CPU. Both windows and the end of
//! the pingers are times of the counter fixed before the threads start, so that nothing that
//! CPU 0 has to do ends the flood. The line at the end gives the share of CPU 0 the victim got in
//! each window, per mille, and the PINGs answered in the second.

use crate::{FAILED, late};
use abi::{MESSAGE_MAX, Policy};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use proto_init::Method;
use rt::startup::Startup;
use rt::{Handle, Stack, println, sys, time};

const MS: u64 = 1_000_000;
/// The length of each window.
const WINDOW_NS: u64 = 500 * MS;
/// From the start of the probe to the quiet window, between the windows, and from the start of
/// the pingers to the second window.
const SETTLE_NS: u64 = 200 * MS;
/// A gap between two looks of the victim at the counter longer than this is time it did not run.
const GAP_NS: u64 = 20_000;
const VICTIM_LEVEL: u8 = 40;
const PINGER_LEVEL: u8 = 30;
/// The CPUs past CPU 0 that a machine of up to four CPUs has, and the pingers on each: enough
/// that one of them has a PING on the way while the reply of another wakes it.
const OTHERS: usize = 3;
const EACH: usize = 4;
const PINGERS: usize = OTHERS * EACH;
const PAGE: usize = 4096;

static VICTIM_STACK: Stack<8192> = Stack::new();
static STACKS: [Stack<8192>; PINGERS] = [const { Stack::new() }; PINGERS];
/// The handle of the channel to init, for the pingers.
static INIT: AtomicU64 = AtomicU64::new(0);
/// The times of the counter, in ns: the start of each window, and the start of the pingers.
static QUIET_AT: AtomicU64 = AtomicU64::new(0);
static FLOOD_AT: AtomicU64 = AtomicU64::new(0);
static PINGERS_AT: AtomicU64 = AtomicU64::new(0);
/// The ns the victim ran in each window.
static RAN: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// The PINGs answered in the second window.
static PINGS: AtomicU64 = AtomicU64::new(0);

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

extern "C" fn victim(_: u64) -> ! {
    let windows = [QUIET_AT.load(Relaxed), FLOOD_AT.load(Relaxed)];
    let end = windows[1] + WINDOW_NS;
    let mut last = now_ns();
    while last < end {
        let t = now_ns();
        for (from, ran) in windows.iter().zip(&RAN) {
            if last >= *from && t <= *from + WINDOW_NS && t - last <= GAP_NS {
                ran.fetch_add(t - last, Relaxed);
            }
        }
        last = t;
    }
    sys::thread_exit()
}

extern "C" fn pinger(_: u64) -> ! {
    let init = Handle::borrowed(abi::Handle(INIT.load(Relaxed)));
    let request = Method::Ping.header().bytes();
    let from = PINGERS_AT.load(Relaxed);
    while now_ns() < from {
        core::hint::spin_loop();
    }
    let window = FLOOD_AT.load(Relaxed);
    let end = window + WINDOW_NS;
    let mut buffer = [0; MESSAGE_MAX];
    loop {
        let sent = now_ns();
        if sent >= end {
            break;
        }
        let Ok(reply) = sys::send(&init, &request) else {
            break;
        };
        // The status of the reply is all PING says.
        if reply.bytes(&mut buffer).starts_with(&[0; 4]) && sent >= window {
            PINGS.fetch_add(1, Relaxed);
        }
    }
    sys::thread_exit()
}

pub fn run(mut s: Startup) -> u64 {
    late::console(&mut s);
    INIT.store(s.parent.raw().0, Relaxed);
    let start = now_ns();
    QUIET_AT.store(start + SETTLE_NS, Relaxed);
    PINGERS_AT.store(start + 2 * SETTLE_NS + WINDOW_NS, Relaxed);
    FLOOD_AT.store(start + 3 * SETTLE_NS + WINDOW_NS, Relaxed);
    let thread = |entry: extern "C" fn(u64) -> !, stack, level, at: usize, cpu: u8| {
        let buffer = abi::INIT_MSGBUF as usize + (at + 1) * PAGE;
        // SAFETY: each thread has a stack and a message buffer of its own.
        let t = unsafe {
            sys::thread_create_on(
                &s.process,
                entry,
                stack,
                0,
                level,
                Policy::Fifo,
                buffer,
                None,
                cpu + 1,
            )
        }?;
        sys::thread_start(&t)
    };
    if thread(victim, VICTIM_STACK.top(), VICTIM_LEVEL, 0, 0).is_err() {
        println!("ping-flood: no victim");
        return FAILED;
    }
    let mut pingers = 0;
    for (i, stack) in STACKS.iter().enumerate() {
        // A machine of fewer CPUs gets fewer pingers.
        let cpu = (i % OTHERS) as u8 + 1;
        if thread(pinger, stack.top(), PINGER_LEVEL, i + 1, cpu).is_ok() {
            pingers += 1;
        }
    }
    if !late::sleep(&s, 3 * SETTLE_NS + 2 * WINDOW_NS + SETTLE_NS) {
        return FAILED;
    }
    let share = |ran: &AtomicU64| ran.load(Relaxed) / (WINDOW_NS / 1000);
    println!(
        "ping-flood: quiet {} flood {} pings {} pingers {pingers}",
        share(&RAN[0]),
        share(&RAN[1]),
        PINGS.load(Relaxed)
    );
    println!("ping-flood: over");
    0
}
