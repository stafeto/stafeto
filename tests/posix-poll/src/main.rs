// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The C readiness probe, entered through relibc.
#![no_std]
#![no_main]

mod watch;
#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_poll_level(level: u32) -> i32 {
    let Ok(level) = u8::try_from(level) else {
        return -1;
    };
    posix_abi::threads::set_level(level).map_or(-1, |()| 0)
}

/// The notifications queued on this thread's channel.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_poll_queued() -> u64 {
    posix_abi::probe_queued()
}

/// Makes a notice of another session pending on this thread's channel.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_poll_post() -> i32 {
    if posix_abi::probe_post() { 0 } else { -1 }
}

/// The sleeps of waits so far: each `receive` of the engine that returned.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_poll_sleeps() -> u64 {
    posix_abi::wait::probe_sleeps()
}

/// The timers waits made to arm their timeouts so far.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_poll_timer_creates() -> u64 {
    posix_abi::wait::probe_timer_creates()
}

/// Whether the thread's own timer exists (`block.timer` is not 0), which a timed wait needs.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_poll_has_timer() -> i32 {
    i32::from(posix_abi::probe_has_timer())
}

/// Replaces the thread's timer through a change of its base level, as a handler may: returns 0
/// when the timer number changed.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_poll_replace_timer() -> i32 {
    if posix_abi::probe_replace_timer() {
        0
    } else {
        -1
    }
}

/// The subscriptions dropped with a cleanup that was not confirmed.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_poll_leaks() -> u64 {
    posix_abi::wait::probe_watch_leaks()
}
