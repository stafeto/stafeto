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
