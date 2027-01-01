// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The roles `abort` and `abort-flood` (stafeto#1855): the end of an aborted exec under a flood.
//! Role `abort` starts an exec of its own record by the raw protocol (ExecStart), keeps the
//! channel of the new process's loader and never sends it a block, so the loader stays. It then
//! sends ExecAbort from CPU 1 and asks the channel until it says PEER_CLOSED: the new process is
//! killed and its teardown closed the loader's handles. It does so twice, on a quiet machine and
//! under the phase `close-posix-4`, and says both times. The phase runs in a program of its own
//! (`abort-flood`), whose record has the memory for its objects; an exec of that record would
//! ask the process service for as much again.

use core::ffi::c_void;
use core::sync::atomic::Ordering::Relaxed;
use proto_process::{Method, SpawnStart};
use rt::handle::Channel;
use rt::{Handle, println, sys};

use super::{
    ANSWERED, FAILED, FROM, MS, OTHERS, PHASES, THREADS, TO, now_ns, pin, pthread_attr_init,
    pthread_attr_setstacksize, pthread_create, pthread_join, sender, usleep,
};

/// The level the new process's loader starts at: that of an ordinary program.
const LEVEL: u8 = 10;
/// How long the channel is asked before the program gives up.
const GIVE_UP_NS: u64 = 5000 * MS;
/// The flood starts at this time of the counter from the start of the machine and goes on this
/// long; the abort comes this long after its start.
const FLOOD_AT_NS: u64 = 14_000 * MS;
const FLOOD_NS: u64 = 8000 * MS;
const SETTLED_NS: u64 = 500 * MS;

/// ExecStart: the channel of the loader of the new process.
fn start() -> Option<Handle<Channel>> {
    let client = posix_abi::process::client();
    let mut w = proto_wire::Writer::new();
    Method::ExecStart.header().write(&mut w).ok()?;
    SpawnStart {
        flags: 0,
        pgroup: 0,
        level: LEVEL,
        mask: 0,
        default: 0,
        sched: 0,
        name: [0; proto_process::NAME_LEN],
    }
    .write(&mut w)
    .ok()?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let mut reply = sys::send(client.session(), w.as_bytes()).ok()?;
    let status = proto_wire::Reader::new(reply.bytes(&mut buffer))
        .u32()
        .ok()?;
    if status != 0 {
        println!("user-flood: ExecStart answered {status}");
        return None;
    }
    reply.handles.take::<Channel>(0).ok()
}

/// ExecAbort, then the microseconds until the loader's channel says PEER_CLOSED, or None when it
/// did not within `GIVE_UP_NS`.
fn abort(loader: &Handle<Channel>) -> Option<u64> {
    let began = now_ns();
    let bytes = Method::ExecAbort.header().bytes();
    if sys::send(posix_abi::process::client().session(), &bytes).is_err() {
        println!("user-flood: ExecAbort was not sent");
        return None;
    }
    while now_ns() - began < GIVE_UP_NS {
        // A loader that lives answers this message of no method with an error.
        if let Err(rt::abi::Error::PeerClosed) = sys::try_send(loader, &[]) {
            return Some((now_ns() - began) / 1000);
        }
        // SAFETY: a pause of the thread.
        unsafe { usleep(1000) };
    }
    None
}

fn microseconds(took: Option<u64>) -> u64 {
    took.unwrap_or(u64::MAX)
}

pub fn run() -> i32 {
    // A thread made after the mask is set runs on CPU 1: the main thread may stay on CPU 0
    // (stafeto#670), which the flood holds.
    let mut thread = core::ptr::null_mut();
    // SAFETY: the entry takes no argument.
    if !pin(1)
        || unsafe { pthread_create(&mut thread, core::ptr::null(), ended, core::ptr::null_mut()) }
            != 0
    {
        println!("user-flood: no thread on CPU 1");
        return 1;
    }
    // SAFETY: the thread was made above and is joined once.
    unsafe { pthread_join(thread, core::ptr::null_mut()) };
    0
}

extern "C" fn ended(_: *mut c_void) -> *mut c_void {
    both();
    core::ptr::null_mut()
}

/// The two aborts, quiet and under the flood.
fn both() -> i32 {
    let Some(loader) = start() else { return 1 };
    let quiet = abort(&loader);
    drop(loader);
    let Some(loader) = start() else { return 1 };
    if now_ns() >= FLOOD_AT_NS {
        println!("user-flood: the quiet run ended after the flood began");
        return 1;
    }
    // A spin: this thread waits for no service while the flood holds them.
    while now_ns() < FLOOD_AT_NS + SETTLED_NS {
        core::hint::spin_loop();
    }
    let flood = abort(&loader);
    let left = (FLOOD_AT_NS + FLOOD_NS).saturating_sub(now_ns()) / MS;
    println!(
        "user-flood: aborted exec: closed in {} us quiet, {} us under the flood, {left} ms of the \
         flood left",
        microseconds(quiet),
        microseconds(flood)
    );
    println!("user-flood: abort over");
    0
}

pub fn flood() -> i32 {
    let Some(phase) = PHASES.iter().position(|p| p.name == "close-posix-4") else {
        return 1;
    };
    let mut attr = [0u64; 16];
    // SAFETY: the attribute lives through the calls.
    unsafe {
        pthread_attr_init(attr.as_mut_ptr().cast());
        pthread_attr_setstacksize(attr.as_mut_ptr().cast(), 64 << 10);
    }
    FROM.store(FLOOD_AT_NS, Relaxed);
    TO.store(FLOOD_AT_NS + FLOOD_NS, Relaxed);
    // The threads wait for the start asleep, so that the quiet run has the machine.
    while now_ns() < FLOOD_AT_NS {
        // SAFETY: a pause of the thread.
        unsafe { usleep(1000) };
    }
    let mut threads = [core::ptr::null_mut(); THREADS];
    let count = PHASES[phase].threads;
    for (at, thread) in threads.iter_mut().take(count).enumerate() {
        let arg = ((phase << 8) | at) as *mut c_void;
        // SAFETY: the entry takes the numbers of a phase and a thread as its argument.
        if !pin(1 + at % OTHERS)
            || unsafe { pthread_create(thread, attr.as_ptr().cast(), sender, arg) } != 0
        {
            println!("user-flood: no thread {at} of the flood");
            return 1;
        }
    }
    for thread in threads.iter().take(count) {
        // SAFETY: each thread was made above and is joined once.
        unsafe { pthread_join(*thread, core::ptr::null_mut()) };
    }
    println!(
        "user-flood: the flood answered {} failed {}",
        ANSWERED.load(Relaxed),
        FAILED.load(Relaxed)
    );
    0
}
