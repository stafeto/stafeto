// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The client of the probe of PING (`cargo xtask ping-flood`, stafeto#1633): what threads of one
//! program on other CPUs take from CPU 0 when they send requests to init without a pause. Init
//! answers at 63 on CPU 0, above every service there.
//!
//! The victim, a thread at 40 on CPU 0, spins and counts the time it ran in four windows of the
//! clock: one quiet and three with eight pingers at 30 on each other CPU, which send PING, then a
//! PING of another version, then LIST. The windows and the end of the pingers are times of the
//! counter fixed before the threads start, so that nothing that CPU 0 has to do ends the flood.
//! The line at the end gives the share of CPU 0 the victim got in each window, per mille, the
//! requests of each flooded window that got a reply, and the pingers that ended.

use crate::{FAILED, late};
use abi::Policy;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use proto_init::{ListRequest, Method};
use proto_wire::{Header, Writer};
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
/// The looks at the pingers that have not ended, `SETTLE_NS` apart: 10 s.
const END_TRIES: usize = 50;
const VICTIM_LEVEL: u8 = 40;
const PINGER_LEVEL: u8 = 30;
/// The CPUs past CPU 0 that a machine of up to four CPUs has, and the pingers on each: enough
/// that one of them has a PING on the way while the reply of another wakes it.
const OTHERS: usize = 3;
const EACH: usize = 8;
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
/// The requests of the flooded windows: PING, a PING of another version, LIST.
const KINDS: usize = 3;
/// From one flooded window to the next.
const EVERY_NS: u64 = WINDOW_NS + 2 * SETTLE_NS;
/// The ns the victim ran in each window.
static RAN: [AtomicU64; 1 + KINDS] = [const { AtomicU64::new(0) }; 1 + KINDS];
/// The requests of each flooded window that got a reply.
static ANSWERED: [AtomicU64; KINDS] = [const { AtomicU64::new(0) }; KINDS];
/// The pingers that ended: each got the reply of its last request.
static ENDED: AtomicU64 = AtomicU64::new(0);

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

extern "C" fn victim(_: u64) -> ! {
    let first = FLOOD_AT.load(Relaxed);
    let windows: [u64; 1 + KINDS] = core::array::from_fn(|i| match i.checked_sub(1) {
        None => QUIET_AT.load(Relaxed),
        Some(k) => first + k as u64 * EVERY_NS,
    });
    let end = windows[KINDS] + WINDOW_NS;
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
    let ping = Method::Ping.header();
    let other = Header::new(ping.method, ping.version + 1).bytes();
    let ping = ping.bytes();
    let mut list = Writer::new();
    if (ListRequest { first: 0 }).write(&mut list).is_err() {
        sys::thread_exit()
    }
    let requests: [&[u8]; KINDS] = [&ping, &other, list.as_bytes()];
    let from = PINGERS_AT.load(Relaxed);
    while now_ns() < from {
        core::hint::spin_loop();
    }
    let first = FLOOD_AT.load(Relaxed);
    let end = first + (KINDS as u64 - 1) * EVERY_NS + WINDOW_NS;
    loop {
        let sent = now_ns();
        if sent >= end {
            break;
        }
        // The kind changes SETTLE_NS before its window.
        let kind = ((sent.saturating_sub(first - SETTLE_NS) / EVERY_NS) as usize).min(KINDS - 1);
        if sys::send(&init, requests[kind]).is_err() {
            break;
        }
        let window = first + kind as u64 * EVERY_NS;
        if sent >= window && sent < window + WINDOW_NS {
            ANSWERED[kind].fetch_add(1, Relaxed);
        }
    }
    ENDED.fetch_add(1, Relaxed);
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
    let mut pingers: u64 = 0;
    for (i, stack) in STACKS.iter().enumerate() {
        // A machine of fewer CPUs gets fewer pingers.
        let cpu = (i % OTHERS) as u8 + 1;
        if thread(pinger, stack.top(), PINGER_LEVEL, i + 1, cpu).is_ok() {
            pingers += 1;
        }
    }
    let last_window = (KINDS as u64 - 1) * EVERY_NS + WINDOW_NS;
    if !late::sleep(&s, 3 * SETTLE_NS + WINDOW_NS + last_window + SETTLE_NS) {
        return FAILED;
    }
    // A busy host holds a CPU of the machine for longer than the settle time: only a request with
    // no reply after all of this waits for ever.
    for _ in 0..END_TRIES {
        if ENDED.load(Relaxed) >= pingers {
            break;
        }
        if !late::sleep(&s, SETTLE_NS) {
            return FAILED;
        }
    }
    let share = |i: usize| RAN[i].load(Relaxed) / (WINDOW_NS / 1000);
    let answered = |i: usize| ANSWERED[i].load(Relaxed);
    println!(
        "ping-flood: quiet {} flood {} {} {} answered {} {} {} pingers {pingers} ended {}",
        share(0),
        share(1),
        share(2),
        share(3),
        answered(0),
        answered(1),
        answered(2),
        ENDED.load(Relaxed)
    );
    println!("ping-flood: over");
    0
}
