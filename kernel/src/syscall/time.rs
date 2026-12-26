// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of time (spec 10, 11): clock_now and the timers of programs.

use super::{Args, Values, caller, caller_ceiling, cause, channel_of, lookup};
use crate::arch::timer as clock;
use crate::object::Object;
use crate::process;
use crate::thread::Thread;
use crate::timer;
use abi::{Error, OWNER_RIGHTS, Rights, WATCHDOG_MAX_NS, WATCHDOG_MIN_NS};
use core::ptr::NonNull;
use kcore::args::{priority_arg, under_ceilings};

/// clock_now(): x1 returns the counter in nanoseconds, rounded down
/// (spec 10): the scale of the deadlines of timer_set.
pub(super) fn clock_now() -> Result<Values, Error> {
    Ok(Values::new(&[clock::clock().ticks_to_ns(clock::now())]))
}

/// watchdog(x0 system resource with WATCHDOG, x1 period in ns, x2 0): arms
/// the watchdog of the machine, or feeds it: without another call within the
/// period, and a quarter more, the machine is reset (stafeto#998). The right
/// is the right to reset the machine. INVALID_ARGS for x2 other than 0 or a
/// period outside abi::WATCHDOG_MIN_NS to abi::WATCHDOG_MAX_NS; then the
/// handle (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without WATCHDOG). There is
/// no way back to unarmed. Returns in x1 whether the watchdog is armed: 0,
/// with nothing armed, under `stafeto.watchdog=off` and on a machine with no
/// PSCI. O(1).
#[inline(never)]
pub(super) fn watchdog(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    if a[2] != 0 || !(WATCHDOG_MIN_NS..=WATCHDOG_MAX_NS).contains(&a[1]) {
        return Err(Error::InvalidArgs);
    }
    let right = if cfg!(feature = "break-watchdog-no-right") {
        Rights::NONE
    } else {
        Rights::WATCHDOG
    };
    lookup(thread, a[0], right, Object::resource)?;
    match crate::watchdog::feed(clock::clock().ns_to_ticks(a[1])) {
        Some(armed) => Ok(Values::new(&[armed.into()])),
        None => Err(Error::WouldBlock),
    }
}

/// timer_create(x0 channel with RECEIVE, x1 priority): an unarmed timer on
/// the channel, whose notifications have the priority and the
/// label of the handle (spec 10); x1 returns a handle to it with
/// DUPLICATE, TRANSFER and MANAGE (abi::OWNER_RIGHTS). The channel is the
/// caller's own to receive from: its slots and the priorities that lift
/// its receivers are the receiver's. The checks in the order of spec 11:
/// the priority, 1-63 (INVALID_ARGS); the handle (BAD_HANDLE, WRONG_TYPE,
/// ACCESS_DENIED without RECEIVE); the priority above the caller's ceiling
/// (ACCESS_DENIED); then the resources in the order the call takes them:
/// room in the caller's table (LIMIT_REACHED), abi::MAX_TIMERS timers the
/// caller pays for (LIMIT_REACHED), abi::MAX_SYSTEM_TIMERS timers in the
/// system (LIMIT_REACHED), a slot of the channel (LIMIT_REACHED,
/// spec 6.5), a page of the caller's pool of timers and a block of its
/// table (NO_MEMORY). A channel with a handle with RECEIVE is open. A
/// timer whose handle did not go in goes again.
#[inline(never)]
pub(super) fn timer_create(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let priority = priority_arg(a[1])?;
    let (c, label) = channel_of(thread, a[0], Rights::RECEIVE)?;
    under_ceilings(priority, &[caller_ceiling(thread)])?;
    process::handle_room(caller(thread))?;
    let t = timer::create(caller(thread), c, label, priority)?;
    let h = process::insert_handle(caller(thread), Object::Timer(t), OWNER_RIGHTS);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the timer, and without it the timer goes.
    unsafe { timer::release(t, cause(thread)) };
    Ok(Values::new(&[h?.0]))
}

/// timer_set(x0 timer with MANAGE, x1 deadline): the timer fires at the
/// deadline, nanoseconds on the scale of clock_now, rounded up to counter
/// ticks so that it never fires early (spec 10). A deadline the counter
/// reached fires in the call: bit 0 into the timer's slot, which goes to
/// the top receiver that waits or into the channel's queue, as notify
/// puts it; any other arms the timer, and an armed one moves. PEER_CLOSED
/// once the channel closed, and the timer stays as it was. BAD_STATE for
/// a timer that another CPU armed: a timer belongs to the CPU that armed it
/// first, whose heap holds it, and only that CPU arms or cancels it
/// (SMP stage 4, a change of the ABI). No memory is taken.
#[inline(never)]
pub(super) fn timer_set(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let t = lookup(thread, a[0], Rights::MANAGE, Object::timer)?;
    let deadline = clock::clock().ns_to_ticks(a[1]);
    timer::set(t, deadline, cause(thread))?;
    Ok(Values::none())
}

/// timer_cancel(x0 timer with MANAGE): the timer is armed no more; bits it
/// posted stay in its slot until receive takes them (spec 10). A timer
/// that is not armed is left as it is: 0. BAD_STATE for a timer that
/// another CPU armed, as for timer_set.
#[inline(never)]
pub(super) fn timer_cancel(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let t = lookup(thread, a[0], Rights::MANAGE, Object::timer)?;
    timer::cancel(t)?;
    Ok(Values::none())
}
