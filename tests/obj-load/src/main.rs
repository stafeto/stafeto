// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A load on `OBJ` for a machine with no hypervisor (`cargo xtask pi5-obj-load`, a kernel with
//! `smp-measure`, stafeto#1761). CPUs stand in pairs (0 and 1, 2 and 3). On each CPU a client
//! asks for cpu_info and channel_info (the two questions the network service and the programs of
//! POSIX ask most), arms one of its many timers, arms an alarm, calls its service on the other
//! CPU of the pair (which answers with reply_receive) and notifies it; one round in 16 it waits
//! for the alarm, so that timers fire. The main thread counts windows on two CPUs and on all of
//! them in turn. In a warm window the rounds follow one another, for the count of takes; in a
//! cold one each round walks a buffer of 4 MiB first, so that sections meet cold lines of the
//! caches, for the tail.
//!
#![no_std]
#![no_main]

use abi::Policy;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use rt::handle::{Channel, Process, Resource, Thread, Timer};
use rt::sys::Received;
use rt::{Handle, Stack, println, sys, time};

rt::entry!(main);

const PAGE: usize = 4096;
const CPUS: usize = 4;
/// The level of the main thread, above the load.
const LEVEL: u8 = 30;
/// The services stand above their clients.
const SERVER: u8 = 22;
const CLIENT: u8 = 20;
const CHECK: bool = cfg!(feature = "check");
/// Each window: whether it is cold, and whether it has all the CPUs or two.
const PATTERN: [(bool, bool); 6] = [
    (false, false),
    (false, true),
    (true, false),
    (false, false),
    (false, true),
    (true, true),
];
const WINDOWS: u32 = if CHECK { 2 } else { 30 };
const WINDOW_NS: u64 = if CHECK { 1_000_000_000 } else { 30_000_000_000 };
/// The pause before the first window, for the boot's services to settle.
const SETTLE_NS: u64 = if CHECK { 0 } else { 30_000_000_000 };
/// The pause after each part of a report, for the console's driver to drain the log.
const DRAIN_NS: u64 = 500_000_000;
/// How often a client with nothing to do looks again.
const PARKED_NS: u64 = 100_000_000;
const TIMER_NS: u64 = 50_000;
/// The timers a client keeps armed, far ahead, and how far. A process has at most 192
/// (`abi::MAX_TIMERS`): 176 of these, an alarm and a sleeper for each client and one of main.
const TIMERS: usize = 44;
const FAR_NS: u64 = 10_000_000_000;
/// The iterations of the loop that shows the CPU clock: 10 ms at 2.4 GHz and one iteration a
/// cycle.
const PROBE_LOOPS: u64 = 24_000_000;
/// The bytes a client of a cold window walks, a byte of each cache line.
const BUFFER: usize = 4 << 20;
const LINE: usize = 64;

/// Whether the window now is cold.
static COLD: AtomicBool = AtomicBool::new(false);
/// The CPUs that carry load now.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
/// The channel of each service, as a raw handle.
static CHANNELS: [AtomicU64; CPUS] = [const { AtomicU64::new(0) }; CPUS];
static ROUNDS: [AtomicU64; CPUS] = [const { AtomicU64::new(0) }; CPUS];
static FAILED: AtomicU64 = AtomicU64::new(0);
static STACKS: [Stack<16384>; 2 * CPUS] = [const { Stack::new() }; 2 * CPUS];
static BUFFERS: [[AtomicU8; BUFFER]; CPUS] = [const { [const { AtomicU8::new(0) }; BUFFER] }; CPUS];

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

struct Sleeper {
    channel: Handle<Channel>,
    timer: Handle<Timer>,
}

impl Sleeper {
    fn new(level: u8) -> Option<Sleeper> {
        let channel = sys::channel_create(level).ok()?;
        let timer = sys::timer_create(&channel, level).ok()?;
        Some(Sleeper { channel, timer })
    }

    fn sleep(&self, ns: u64) {
        if sys::timer_set(&self.timer, now_ns() + ns).is_ok() {
            let _ = sys::receive(&self.channel);
        }
    }
}

fn failed() {
    FAILED.fetch_add(1, Ordering::Relaxed);
}

extern "C" fn server(slot: u64) -> ! {
    let channel =
        Handle::<Channel>::borrowed(abi::Handle(CHANNELS[slot as usize].load(Ordering::Acquire)));
    let mut next = sys::receive(&channel);
    loop {
        next = match next {
            Ok(Received::Message { token, .. }) => token.reply_receive(&channel, &[1]),
            Ok(_) => sys::receive(&channel),
            Err(_) => {
                failed();
                sys::receive(&channel)
            }
        };
    }
}

extern "C" fn client(slot: u64) -> ! {
    let slot = slot as usize;
    let service = slot ^ 1;
    let channel =
        Handle::<Channel>::borrowed(abi::Handle(CHANNELS[service].load(Ordering::Acquire)));
    let (Some(parked), Some(alarm), Ok(far)) = (
        Sleeper::new(CLIENT),
        Sleeper::new(CLIENT),
        sys::channel_create(CLIENT),
    ) else {
        failed();
        sys::thread_exit();
    };
    let mut refused = None;
    let timers: [Option<Handle<Timer>>; TIMERS] = core::array::from_fn(|n| {
        let made = sys::timer_create(&far, CLIENT).and_then(|timer| {
            sys::timer_set(&timer, now_ns() + FAR_NS + n as u64)?;
            Ok(timer)
        });
        made.inspect_err(|&e| {
            failed();
            refused.get_or_insert((n, e));
        })
        .ok()
    });
    if let Some((n, e)) = refused {
        println!("obj-load: client {slot}: timer {n} refused: {e:?}");
    }
    let mut round = 0u64;
    loop {
        if slot >= ACTIVE.load(Ordering::Acquire) {
            parked.sleep(PARKED_NS);
            continue;
        }
        round += 1;
        if COLD.load(Ordering::Relaxed) {
            for line in (0..BUFFER).step_by(LINE) {
                BUFFERS[slot][line].fetch_add(1, Ordering::Relaxed);
            }
        }
        let far_timer = &timers[round as usize % TIMERS];
        let results = [
            sys::cpu_info(0).err(),
            sys::channel_info(&channel).err(),
            far_timer
                .as_ref()
                .and_then(|t| sys::timer_set(t, now_ns() + FAR_NS).err()),
            sys::timer_set(&alarm.timer, now_ns() + TIMER_NS).err(),
            sys::send(&channel, &[0]).err(),
            sys::notify(&channel, 1).err(),
        ];
        for (call, error) in results.iter().enumerate() {
            if let Some(error) = error
                && FAILED.fetch_add(1, Ordering::Relaxed) < 8
            {
                println!("obj-load: client {slot} round {round} call {call}: {error:?}");
            }
        }
        if round.is_multiple_of(16) {
            alarm.sleep(TIMER_NS);
        }
        ROUNDS[slot].store(round, Ordering::Relaxed);
    }
}

fn spawn(
    process: &Handle<Process>,
    index: usize,
    cpu: usize,
    entry: extern "C" fn(u64) -> !,
    arg: u64,
    level: u8,
) -> Option<Handle<Thread>> {
    // SAFETY: each thread has its own stack and message-buffer page, and none ever ends.
    let thread = unsafe {
        sys::thread_create_on(
            process,
            entry,
            STACKS[index].top(),
            arg,
            level,
            Policy::Fifo,
            abi::INIT_MSGBUF as usize + (index + 1) * PAGE,
            None,
            cpu as u8 + 1,
        )
    }
    .ok()?;
    sys::thread_start(&thread).ok()?;
    Some(thread)
}

/// The services and clients, a pair of CPUs at a time; how many CPUs carry them.
fn start(process: &Handle<Process>) -> Option<usize> {
    let cpus = (sys::cpu_info(0).ok()?.cpus as usize).min(CPUS) & !1;
    for (slot, raw) in CHANNELS.iter().enumerate().take(cpus) {
        let channel = sys::channel_create(SERVER).ok()?;
        raw.store(channel.raw().0, Ordering::Release);
        core::mem::forget(channel);
        core::mem::forget(spawn(process, slot, slot, server, slot as u64, SERVER)?);
    }
    for slot in 0..cpus {
        let index = CPUS + slot;
        core::mem::forget(spawn(process, index, slot, client, slot as u64, CLIENT)?);
    }
    (cpus >= 2).then_some(cpus)
}

/// The nanoseconds of a loop of known cycles: a slow or throttled clock shows.
fn clock_probe() -> u64 {
    let from = now_ns();
    // SAFETY: the loop reads and writes its register alone.
    unsafe {
        core::arch::asm!("2:", "subs {n}, {n}, #1", "b.ne 2b", n = inout(reg) PROBE_LOOPS => _);
    }
    now_ns() - from
}

/// Stops the count and has the kernel print it: the report, then the holds in their four parts.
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

fn main(_: u64) -> u64 {
    let Ok(mut start_handles) = rt::startup() else {
        return 1;
    };
    let Ok(console) = start_handles.take::<Resource>("console") else {
        return 1;
    };
    // One handle for the program's lines and for the requests to the kernel: init's copy of the
    // console has no DUPLICATE. The console owns it from here to the end of the process.
    let raw = console.raw();
    rt::console::set(console);
    let console = Handle::<Resource>::borrowed(raw);
    let Some(sleeper) = Sleeper::new(LEVEL) else {
        println!("obj-load: no timer");
        return 1;
    };
    let Some(cpus) = start(&start_handles.process) else {
        println!("obj-load: the load did not start");
        return 1;
    };
    sleeper.sleep(SETTLE_NS);
    println!(
        "obj-load: {cpus} CPUs, {WINDOWS} windows of {} s",
        WINDOW_NS / 1_000_000_000
    );
    for window in 1..=WINDOWS {
        let at = if CHECK {
            // A warm window on two CPUs and a cold one on all.
            [0, 5][window as usize - 1]
        } else {
            (window as usize - 1) % PATTERN.len()
        };
        let (cold, all) = PATTERN[at];
        let active = if all { cpus } else { 2 };
        COLD.store(cold, Ordering::Release);
        ACTIVE.store(active, Ordering::Release);
        sleeper.sleep(2 * PARKED_NS);
        println!("obj-load: window {window} clock probe {} ns", clock_probe());
        let heat = if cold { "cold" } else { "warm" };
        println!("obj-mark: stafeto {window} {heat}{active} begin");
        println!("obj-watch: window {window} begin");
        let _ = sys::debug_write(&console, b"smp-measure reset");
        sleeper.sleep(WINDOW_NS);
        report(&console, &sleeper);
        println!("obj-watch: window {window} end");
        let rounds: [u64; CPUS] = core::array::from_fn(|i| ROUNDS[i].load(Ordering::Relaxed));
        println!(
            "obj-load: window {window} rounds since the start {rounds:?}, failed {}",
            FAILED.load(Ordering::Relaxed)
        );
    }
    ACTIVE.store(0, Ordering::Release);
    println!("obj-load: done");
    loop {
        sleeper.sleep(1_000_000_000);
    }
}
