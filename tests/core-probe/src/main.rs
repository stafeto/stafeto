// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A C program on relibc whose children crash: core.c.

#![no_std]
#![no_main]

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// Enters a critical section of the layer, says so in `holding` and stays:
/// no signal and no request of a dump reaches the thread.
///
/// # Safety
/// `holding` points to an int that lives for the program's life.
#[unsafe(no_mangle)]
unsafe extern "C" fn probe_hold(holding: *mut core::ffi::c_int) {
    posix_sync::enter();
    // SAFETY: the caller's promise.
    unsafe { holding.write_volatile(1) };
    loop {
        core::hint::spin_loop();
    }
}

/// Makes kernel timers on one channel until the kernel refuses one, and
/// keeps them all.
#[unsafe(no_mangle)]
extern "C" fn probe_spend_timers() {
    use rt::sys;
    let Ok(channel) = sys::channel_create_wait(1) else {
        return;
    };
    while let Ok(timer) = sys::timer_create(&channel, 1) {
        core::mem::forget(timer);
    }
    core::mem::forget(channel);
}

/// The int that tells the thread which is to crash.
static GO: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// With a value, the other thread crashes once two threads are parked; the
/// function sends a signal to one of them.
static POKE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Waits for a stop of another thread and parks for it.
#[unsafe(no_mangle)]
extern "C" fn probe_park_third() {
    posix_abi::signals::probe_park_now();
}

/// Lets the other thread crash and holds the caller until that thread takes
/// its core, and some naps more, in which it comes to wait for the caller.
extern "C" fn crash_beside() {
    let go = GO.load(core::sync::atomic::Ordering::Acquire) as *mut core::ffi::c_int;
    let poke = POKE.load(core::sync::atomic::Ordering::Acquire);
    if poke != 0 {
        // SAFETY: `probe_want_parked` stores this signature alone.
        unsafe { core::mem::transmute::<usize, extern "C" fn()>(poke)() };
        while posix_abi::signals::races::parked() < 2 {
            nap();
        }
    }
    // SAFETY: the setter's caller keeps the int for the program's life.
    unsafe { go.write_volatile(1) };
    while !posix_abi::signals::races::dumping() {
        nap();
    }
    for _ in 0..10 {
        nap();
    }
}

/// Blocks for 5 ms: the other threads run whatever their priority. A receive
/// that an entry cuts short is a shorter nap.
fn nap() {
    let channel = rt::sys::channel_create_wait(1).unwrap();
    let timer = rt::sys::timer_create(&channel, 1).unwrap();
    let until = rt::time::ticks_to_ns(rt::time::now()) + 5_000_000;
    rt::sys::timer_set(&timer, until).unwrap();
    let _ = rt::sys::receive(&channel);
}

/// Has `crash_beside` call `poke`, which sends a signal to a thread, and then
/// wait until two threads are parked.
#[unsafe(no_mangle)]
extern "C" fn probe_want_parked(poke: extern "C" fn()) {
    POKE.store(poke as usize, core::sync::atomic::Ordering::Release);
}

/// `crash_beside` before a scan, which then finds the dumper in its wait.
extern "C" fn crash_before_scan() {
    crash_beside();
    posix_abi::signals::races::settle_next_scan();
}

/// Arms `crash_beside` for the next exec or fork: before its scan of the
/// threads with `release` 0, before the release of its stop otherwise.
///
/// # Safety
/// `go` points to an int that lives for the program's life.
#[unsafe(no_mangle)]
unsafe extern "C" fn probe_crash_beside(go: *mut core::ffi::c_int, release: core::ffi::c_int) {
    GO.store(go as usize, core::sync::atomic::Ordering::Release);
    if release == 0 {
        posix_abi::signals::races::before_scan(crash_before_scan);
    } else {
        posix_abi::signals::races::before_release(crash_beside);
    }
}
