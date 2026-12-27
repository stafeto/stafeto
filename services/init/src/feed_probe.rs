// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The threads the probes of the feed of the watchdog start in init's process
//! (xtask watchdog; features `wdog-load` and `break-wdog-feed-thread`). No
//! image that ships has them.

use rt::handle::{Process, Resource};
use rt::{GuardedStack, Handle, println, sys, time};

const STACK_SIZE: usize = 8 * 1024;
/// A message buffer above those of the main thread and the worker.
const BUFFER: usize = abi::INIT_MSGBUF as usize + 3 * 4096;
const S: u64 = 1_000_000_000;

static STACK: GuardedStack<STACK_SIZE> = GuardedStack::new();

/// Starts the thread of this build's probe at `level`, with the raw handle of
/// the resource: a process's handles are its threads' alike.
pub fn start(own: &Handle<Process>, resource: &Handle<Resource>) {
    let level = if cfg!(feature = "wdog-load") { 57 } else { 63 };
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
