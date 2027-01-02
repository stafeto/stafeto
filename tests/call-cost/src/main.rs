// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The cost of a call to a service: the client on CPU 2 sends the smallest request, the service
//! answers with the counter at its first instruction after `receive` and at its reply. The
//! service stands on the client's CPU, or on CPU 3, which is idle or runs a thread of a lower
//! level that never waits. Between two calls the client spins on the counter for the gap of the
//! row, so its CPU stays busy and the gap is how long CPU 3 has had nothing to do. CPUs 2 and 3
//! hold no service of the image.
//!
//! A row gives the median, the 99th percentile and the longest of three times in nanoseconds:
//! `total` from before `send` to its return, `out` from before `send` to the service after
//! `receive`, `back` from the service before its reply to the client after `send`. The counter is
//! one for all CPUs. The feature `check` takes a few calls a row, for QEMU.

#![no_std]
#![no_main]

use abi::Policy;
use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use rt::handle::{Channel, Process, Resource};
use rt::{Handle, Stack, println, sys, time};

rt::entry!(main);

const PAGE: u64 = 4096;
const CHECK: bool = cfg!(feature = "check");
/// The calls of a row, and of a row with the longest gap, which takes a millisecond a call.
const CALLS: usize = if CHECK { 200 } else { 100_000 };
const SLOW_CALLS: usize = if CHECK { 50 } else { 20_000 };
/// The calls before the first sample of a row.
const WARM: usize = if CHECK { 10 } else { 200 };
/// The wait for the boot of the image to end, and for a line to leave the console.
const SETTLE_NS: u64 = if CHECK { 200_000_000 } else { 5_000_000_000 };
const LINE_NS: u64 = if CHECK { 10_000_000 } else { 200_000_000 };
/// The level of the client and of the service, and of the thread that keeps CPU 3 busy.
const LEVEL: u8 = 30;
const LOW: u8 = 5;
/// The CPUs, as `thread_create_on` takes them (the number of the CPU and one).
const CLIENT_CPU: u8 = 2 + 1;
const OTHER_CPU: u8 = 3 + 1;

const THREADS: usize = 4;
static STACKS: [Stack<16384>; THREADS] = [const { Stack::new() }; THREADS];

static BUSY: AtomicBool = AtomicBool::new(false);
static SPINS: AtomicU64 = AtomicU64::new(0);
static SAME: AtomicU64 = AtomicU64::new(0);
static OTHER: AtomicU64 = AtomicU64::new(0);
static GATE: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU64 = AtomicU64::new(0);

/// The samples of a row in ticks, which the client alone touches.
struct Samples(UnsafeCell<[[u32; CALLS]; 3]>);

// SAFETY: only the client thread reads and writes the arrays.
unsafe impl Sync for Samples {}

static SAMPLES: Samples = Samples(UnsafeCell::new([[0; CALLS]; 3]));

fn channel(word: &AtomicU64) -> core::mem::ManuallyDrop<Handle<Channel>> {
    Handle::<Channel>::borrowed(abi::Handle(word.load(Ordering::Acquire)))
}

extern "C" fn server(word: u64) -> ! {
    let own = channel(if word == 0 { &SAME } else { &OTHER });
    let mut got = sys::receive(&own);
    loop {
        got = match got {
            Ok(sys::Received::Message { token, .. }) => {
                let first = time::now();
                let mut answer = [0u8; 16];
                answer[..8].copy_from_slice(&first.to_le_bytes());
                answer[8..].copy_from_slice(&time::now().to_le_bytes());
                token.reply_receive(&own, &answer)
            }
            _ => sys::receive(&own),
        };
    }
}

extern "C" fn spinner(_: u64) -> ! {
    let gate = channel(&GATE);
    loop {
        let _ = sys::receive(&gate);
        while BUSY.load(Ordering::Acquire) {
            SPINS.fetch_add(1, Ordering::Relaxed);
            spin_loop();
        }
    }
}

fn spin_ticks(ticks: u64) {
    let until = time::now() + ticks;
    while time::now() < until {
        spin_loop();
    }
}

fn pause(ns: u64) {
    spin_ticks(time::ns_to_ticks(ns));
}

/// The median, the 99th percentile and the longest of `ticks`, in nanoseconds.
fn summary(ticks: &mut [u32]) -> [u64; 3] {
    ticks.sort_unstable();
    let at = |i: usize| time::ticks_to_ns(ticks[i].into());
    let n = ticks.len();
    [at(n / 2), at((n * 99).div_ceil(100) - 1), at(n - 1)]
}

struct Row {
    name: &'static str,
    to: &'static AtomicU64,
    gap_us: u64,
    busy: bool,
    calls: usize,
}

fn run(row: &Row) -> Result<(), &'static str> {
    let service = channel(row.to);
    let gate = channel(&GATE);
    if row.busy {
        BUSY.store(true, Ordering::Release);
        let before = SPINS.load(Ordering::Relaxed);
        sys::notify(&gate, 1).map_err(|_| "no spinner")?;
        let until = time::now() + time::ns_to_ticks(1_000_000_000);
        while SPINS.load(Ordering::Relaxed) == before {
            if time::now() > until {
                return Err("the spinner did not start");
            }
        }
    }
    pause(10_000_000);
    let spins = SPINS.load(Ordering::Relaxed);
    let gap = time::ns_to_ticks(row.gap_us * 1000);
    // SAFETY: the client alone uses the samples (`Samples`).
    let samples = unsafe { &mut *SAMPLES.0.get() };
    for i in 0..WARM + row.calls {
        spin_ticks(gap);
        let sent = time::now();
        let reply = sys::send(&service, &[1]).map_err(|_| "send failed")?;
        let back = time::now();
        if let Some(at) = i.checked_sub(WARM) {
            let (first, last) = (reply.words[0], reply.words[1]);
            let ticks = |from: u64, to: u64| u32::try_from(to.saturating_sub(from)).unwrap_or(!0);
            samples[0][at] = ticks(sent, back);
            samples[1][at] = ticks(sent, first);
            samples[2][at] = ticks(last, back);
        }
    }
    let ran = SPINS.load(Ordering::Relaxed) != spins;
    BUSY.store(false, Ordering::Release);
    if row.busy && !ran {
        return Err("the spinner did not run during the row");
    }
    let [total, out, back] = samples.each_mut().map(|s| summary(&mut s[..row.calls]));
    println!(
        "call-cost row {} gap-us {} target {} calls {} total {} {} {} out {} {} {} back {} {} {}",
        row.name,
        row.gap_us,
        if row.busy { "low" } else { "idle" },
        row.calls,
        total[0],
        total[1],
        total[2],
        out[0],
        out[1],
        out[2],
        back[0],
        back[1],
        back[2],
    );
    pause(LINE_NS);
    Ok(())
}

extern "C" fn client(_: u64) -> ! {
    let row = |name, to, gap_us, busy, calls| Row {
        name,
        to,
        gap_us,
        busy,
        calls,
    };
    let rows = [
        row("same-cpu", &SAME, 0, false, CALLS),
        row("other-cpu", &OTHER, 0, false, CALLS),
        row("other-cpu", &OTHER, 0, true, CALLS),
        row("other-cpu", &OTHER, 50, false, CALLS),
        row("other-cpu", &OTHER, 50, true, CALLS),
        row("other-cpu", &OTHER, 1000, false, SLOW_CALLS),
        row("other-cpu", &OTHER, 1000, true, SLOW_CALLS),
    ];
    println!(
        "call-cost start hz {} client-cpu 2 other-cpu 3, times in ns: median p99 longest",
        time::frequency()
    );
    pause(LINE_NS);
    let mut ran = true;
    for r in &rows {
        if let Err(why) = run(r) {
            println!("call-cost error {why}");
            ran = false;
            break;
        }
    }
    if ran {
        println!("call-cost done");
    }
    let _ = sys::notify(&channel(&DONE), 1);
    sys::thread_exit()
}

fn start(
    process: &Handle<Process>,
    slot: usize,
    entry: extern "C" fn(u64) -> !,
    arg: u64,
    level: u8,
    cpu: u8,
) -> Result<(), abi::Error> {
    // SAFETY: each thread has its own stack and message-buffer page.
    let thread = unsafe {
        sys::thread_create_on(
            process,
            entry,
            STACKS[slot].top(),
            arg,
            level,
            Policy::Fifo,
            abi::INIT_MSGBUF as usize + (slot + 1) * PAGE as usize,
            None,
            cpu,
        )
    }?;
    sys::thread_start(&thread)
}

fn setup(process: &Handle<Process>) -> Result<Handle<Channel>, abi::Error> {
    // The gate lends the spinner its level, so it has the spinner's own.
    for (word, level) in [(&SAME, LEVEL), (&OTHER, LEVEL), (&GATE, LOW)] {
        word.store(sys::channel_create(level)?.into_raw().0, Ordering::Release);
    }
    let done = sys::channel_create(LEVEL)?;
    DONE.store(done.raw().0, Ordering::Release);
    start(process, 0, server, 0, LEVEL, CLIENT_CPU)?;
    start(process, 1, server, 1, LEVEL, OTHER_CPU)?;
    start(process, 2, spinner, 0, LOW, OTHER_CPU)?;
    // The boot of the image ends before the first row.
    let timer = sys::timer_create(&done, LEVEL)?;
    sys::timer_set(&timer, time::ticks_to_ns(time::now()) + SETTLE_NS)?;
    let _ = sys::receive(&done)?;
    start(process, 3, client, 0, LEVEL, CLIENT_CPU)?;
    Ok(done)
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    match setup(&start.process) {
        Ok(done) => {
            // The client's notification, then nothing: the threads stay as they are.
            loop {
                let _ = sys::receive(&done);
            }
        }
        Err(e) => {
            println!("call-cost error no threads on CPUs 2 and 3: {e:?}");
            1
        }
    }
}
