// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The C probe of the POSIX layer on the layered root (layer.c) on relibc: posix-crt starts the
//! layer (with the layer service, feature `layer`), relibc starts C. The functions below give C the
//! layer's session with the layer service.

#![no_std]
#![no_main]

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// The waits of the layer client that the service held and that ended by its notification
/// (`how` 0) or by the timer of the recheck (`how` 1): `event` 1 for the event READY, 0 for a copy.
#[unsafe(no_mangle)]
pub extern "C" fn lp_wait_ends(event: i32, how: i32) -> u32 {
    let (notified, timed) = posix_abi::layer::wait_ends(event != 0);
    if how == 0 { notified } else { timed }
}

/// The held waits that found the service's telling pending behind the timer of the recheck.
#[unsafe(no_mangle)]
pub extern "C" fn lp_told_late() -> u32 {
    posix_abi::layer::told_late()
}

/// The answers WALKING the layer client of this process has had (every one was asked again, 20 ms
/// later, unless the break `break-posix-walking-no-retry` is on).
#[unsafe(no_mangle)]
pub extern "C" fn lp_walking_answers() -> u32 {
    posix_abi::layer::walking_answers()
}

/// The waits for the end of a walk that the service held and that ended by its notification (`how`
/// 0) or by the timer of the recheck (`how` 1).
#[unsafe(no_mangle)]
pub extern "C" fn lp_walk_wait_ends(how: i32) -> u32 {
    let (notified, timed) = posix_abi::layer::walk_wait_ends();
    if how == 0 { notified } else { timed }
}

/// The ticket and the time (ms of the clock of the system) of the `index`th copy wait that ended by
/// the timer of the recheck: 1 and the two values written, or 0 when there is none.
///
/// # Safety
/// `ticket`, `armed` and `fired` point to a `u64` each.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_timer_end(
    index: u32,
    ticket: *mut u64,
    armed: *mut u64,
    fired: *mut u64,
) -> i32 {
    match posix_abi::layer::timer_end(index as usize) {
        Some((t, a, f)) => {
            // SAFETY: the caller's pointers.
            unsafe {
                *ticket = t;
                *armed = a;
                *fired = f;
            }
            1
        }
        None => 0,
    }
}

/// The calls the layer client sent again for a limit of the data file service (a stat, an access or a
/// readlink that got TOO_MANY_OPEN).
#[unsafe(no_mangle)]
pub extern "C" fn lp_retries() -> u32 {
    posix_abi::layer::limit_retries()
}

/// The questions about a session that a changing request of the data client put to the kernel
/// before it was sent (a request that carries a description puts none).
#[unsafe(no_mangle)]
pub extern "C" fn lp_stale_looks() -> u32 {
    posix_abi::data::stale_looks()
}

/// 1 when the process has a session with the layer service (one taken, or one that came in the
/// slot), 0 when it has none yet.
#[unsafe(no_mangle)]
pub extern "C" fn lp_session() -> i32 {
    i32::from(posix_abi::layer::session().is_some())
}

/// The probe of the users' shares: `posix_abi::layer::probe_fill`.
///
/// # Safety
/// `refusal` points at an int the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lp_fill(kind: u32, refusal: *mut i32) -> i32 {
    // SAFETY: the caller's promise.
    posix_abi::loader_probe::layer_fill::probe_fill(kind, unsafe { &mut *refusal })
}

/// The next call that routes a path of the layer raises SIGUSR1 in its own thread, inside the call and
/// outside any wait (the feature `probe-signal-in-route`; no more than a call of nothing without it).
#[unsafe(no_mangle)]
pub extern "C" fn lp_arm_signal_in_route() {
    #[cfg(feature = "probe-signal-in-route")]
    posix_abi::layer::arm_signal_in_route();
}

/// The waits that came to set the timer of the recheck.
#[unsafe(no_mangle)]
pub extern "C" fn lp_recheck_waits() -> u32 {
    posix_abi::layer::recheck_counts().0
}

/// The timers of the recheck that were set (fewer than the waits only under the break
/// `break-posix-wait-no-recheck`).
#[unsafe(no_mangle)]
pub extern "C" fn lp_recheck_armed() -> u32 {
    posix_abi::layer::recheck_counts().1
}
