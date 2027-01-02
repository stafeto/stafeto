// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The threads the probes of the feed of the watchdog start in init's process
//! (xtask watchdog; features `wdog-load`, `break-wdog-feed-thread` and
//! `wdog-starve-worker`) and the job the probes of the worker's watch give the
//! worker (`wdog-worker-job`). No image that ships has them.

#[cfg(any(
    feature = "wdog-load",
    feature = "break-wdog-feed-thread",
    feature = "wdog-starve-worker"
))]
use rt::handle::{Process, Resource};
#[cfg(any(
    feature = "wdog-load",
    feature = "break-wdog-feed-thread",
    feature = "wdog-starve-worker"
))]
use rt::{GuardedStack, Handle};
use rt::{println, sys, time};

#[cfg(any(
    feature = "wdog-load",
    feature = "break-wdog-feed-thread",
    feature = "wdog-starve-worker"
))]
const STACK_SIZE: usize = 8 * 1024;
#[cfg(any(
    feature = "wdog-load",
    feature = "break-wdog-feed-thread",
    feature = "wdog-starve-worker"
))]
/// A message buffer above those of the main thread and the worker.
const BUFFER: usize = abi::INIT_MSGBUF as usize + 3 * 4096;
const S: u64 = 1_000_000_000;

#[cfg(any(
    feature = "wdog-load",
    feature = "break-wdog-feed-thread",
    feature = "wdog-starve-worker"
))]
static STACK: GuardedStack<STACK_SIZE> = GuardedStack::new();

/// The job of the worker has begun: the load of `wdog-starve-worker` begins.
#[cfg(feature = "wdog-starve-worker")]
static JOB_BEGUN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// How long the jobs of the controls last: past the reset a wrong watch would make.
#[cfg(feature = "wdog-worker-job")]
const JOB_NS: u64 = 30 * S;

/// The job of the worker's probes: a wait nothing ends (`wdog-hang-worker`), a long job that
/// waits and runs in turn (`wdog-slow-worker`), or work that a thread above takes the CPU from
/// (`wdog-starve-worker`).
#[cfg(feature = "wdog-worker-job")]
pub fn worker_job() {
    let ns = || time::ticks_to_ns(time::now());
    let channel = sys::channel_create(1).expect("a channel of the probe");
    let timer = sys::timer_create(&channel, 1).expect("a timer of the probe");
    let sleep = |for_ns: u64| {
        sys::timer_set(&timer, ns() + for_ns).expect("the probe's timer");
        sys::receive(&channel).expect("the probe's channel");
    };
    println!("init: the probe's job begins");
    #[cfg(feature = "probe-hold-worker")]
    sys::probe_hold_cpu(0);
    if cfg!(feature = "wdog-hang-worker") {
        let _ = sys::receive(&channel);
    }
    #[cfg(feature = "wdog-starve-worker")]
    JOB_BEGUN.store(true, core::sync::atomic::Ordering::Release);
    let until = ns() + JOB_NS;
    while ns() < until {
        if cfg!(feature = "wdog-slow-worker") {
            sleep(S / 4);
        } else {
            core::hint::spin_loop();
        }
    }
    println!("init: the probe's job ends");
}

#[cfg(any(
    feature = "wdog-load",
    feature = "break-wdog-feed-thread",
    feature = "wdog-starve-worker"
))]
/// Starts the thread of this build's probe at `level`, with the raw handle of
/// the resource: a process's handles are its threads' alike.
pub fn start(own: &Handle<Process>, resource: &Handle<Resource>) {
    let level = if cfg!(any(feature = "wdog-load", feature = "wdog-starve-worker")) {
        57
    } else {
        63
    };
    // SAFETY: STACK is the probe's thread's alone, and it is started once.
    let thread = unsafe {
        sys::thread_create(
            own,
            run,
            STACK.guard(own).expect("the guard of the probe's stack"),
            resource.raw().0,
            level,
            abi::Policy::Fifo,
            BUFFER,
        )
    }
    .expect("the thread of the probe");
    sys::thread_start(&thread).expect("the thread of the probe starts");
}

#[cfg(all(
    any(feature = "wdog-load", feature = "break-wdog-feed-thread"),
    not(feature = "wdog-starve-worker")
))]
extern "C" fn run(resource: u64) -> ! {
    let ns = || time::ticks_to_ns(time::now());
    if cfg!(feature = "wdog-load") {
        println!("init: the load of the probe begins");
        let until = ns() + 15 * S;
        while ns() < until {
            core::hint::spin_loop();
        }
        println!("init: the load of the probe ends");
        sys::thread_exit()
    }
    // The planted fault: the feed comes from a thread that answers for no
    // loop.
    let resource = Handle::<Resource>::borrowed(abi::Handle(resource));
    let channel = sys::channel_create(1).expect("a channel of the probe");
    let timer = sys::timer_create(&channel, 63).expect("a timer of the probe");
    loop {
        let _ = sys::watchdog(&resource, init::feed::PERIOD_NS);
        let _ = sys::timer_set(&timer, ns() + init::feed::INTERVAL_NS);
        let _ = sys::receive(&channel);
    }
}

/// The load of `wdog-starve-worker`: once the worker's job has begun, this thread, above the
/// worker, takes the CPU for as long as the job lasts.
#[cfg(feature = "wdog-starve-worker")]
extern "C" fn run(_: u64) -> ! {
    let ns = || time::ticks_to_ns(time::now());
    let channel = sys::channel_create(1).expect("a channel of the probe");
    let timer = sys::timer_create(&channel, 57).expect("a timer of the probe");
    while !JOB_BEGUN.load(core::sync::atomic::Ordering::Acquire) {
        let _ = sys::timer_set(&timer, ns() + S / 10);
        let _ = sys::receive(&channel);
    }
    println!("init: the load over the worker begins");
    let until = ns() + JOB_NS;
    while ns() < until {
        core::hint::spin_loop();
    }
    sys::thread_exit()
}
