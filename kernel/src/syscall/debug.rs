// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of a debug session (crate::debug, spec 7.7): debug_attach,
//! debug_control and the object_info kinds of a session.

use super::{
    Args, Values, caller, caller_ceiling, cause, lookup, notify_channel, objects, restart,
    set_result,
};
use crate::debug::{self, Stopped};
use crate::object::Object;
use crate::thread::{self, Long, Thread};
use crate::{channel, process, qsbr};
use abi::{Error, Rights, SESSION_RIGHTS};
use core::ptr::NonNull;
use kcore::args::{priority_arg, reserved_arg, under_ceilings};
use kcore::debug::{Step, wait_step};

/// debug_attach(x0 process with DEBUG, x1 channel with NOTIFY, x2 priority,
/// x3 flags (abi::DEBUG_LAST is reserved and refused) and x4 reserved,
/// both 0): the session, with a slot of the channel and a
/// place in the caller's pool; the process goes on running. The order of the
/// checks of spec 11: values, handles, the ceiling of the caller, its own
/// process and init (ACCESS_DENIED), a process that ended or has a session
/// (BAD_STATE), the channel (PEER_CLOSED), then the caller's table, the
/// channel's slots and the quota. O(1).
#[inline(never)]
pub(super) fn debug_attach(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[3])?;
    reserved_arg(a[4])?;
    let priority = priority_arg(a[2])?;
    let right = if cfg!(feature = "break-debug-no-right") {
        Rights::NONE
    } else {
        Rights::DEBUG
    };
    let target = lookup(thread, a[0], right, Object::process)?;
    let (c, label) = notify_channel(thread, a[1])?;
    under_ceilings(priority, &[caller_ceiling(thread)])?;
    let me = caller(thread);
    if target == me || process::is_init(target) {
        return Err(Error::AccessDenied);
    }
    process::check_alive(target)?;
    if process::debug_session(target).is_some() {
        return Err(Error::BadState);
    }
    if channel::is_closed(c) {
        return Err(Error::PeerClosed);
    }
    process::handle_room(me)?;
    let s = debug::create(me, target, c, label, priority)?;
    let made = process::insert_handle(me, Object::Debug(s), SESSION_RIGHTS);
    if made.is_ok() {
        debug::link(s);
    }
    // SAFETY: the reference `create` handed out goes; the handle holds the
    // session, or nothing does.
    unsafe { debug::unref(s, cause(thread)) };
    made.map(|h| Values::new(&[h.0]))
}

/// What a debug_control leaves to do: its result, or the wait of a STOP.
enum Control {
    Done,
    Wait,
}

fn control(thread: NonNull<Thread>, a: &Args) -> Result<Control, Error> {
    let (action, number, flags) = (a[1], a[2], a[3]);
    reserved_arg(a[4])?;
    match action {
        abi::DEBUG_STOP if number == 0 && flags == 0 => {}
        abi::DEBUG_RESUME
            if flags & !(abi::DEBUG_ONLY | abi::DEBUG_PASS) == 0
                && (flags != 0) == (number != 0) => {}
        _ => return Err(Error::InvalidArgs),
    }
    let s = lookup(thread, a[0], Rights::MANAGE, Object::debug)?;
    // A process cannot stop itself: the STOP would wait for good.
    if debug::target(s) == caller(thread) {
        return Err(Error::AccessDenied);
    }
    if action == abi::DEBUG_RESUME {
        debug::resume(s, number, flags, cause(thread))?;
        return Ok(Control::Done);
    }
    Ok(match debug::stop(s, cause(thread))? {
        Stopped::Done => Control::Done,
        Stopped::Wait { cpus } => {
            debug::hold_wait(s);
            thread::begin_long(
                thread,
                Long::DebugStop {
                    session: s,
                    cpus: cpus as u8,
                },
            );
            Control::Wait
        }
    })
}

/// debug_control(x0 session with MANAGE, x1 action, x2 thread, x3 flags, x4
/// reserved and 0). ACCESS_DENIED for a process that holds its own session. A
/// STOP that waits for other CPUs is a long call (`Long::DebugStop`), which
/// writes its result once they passed.
#[inline(never)]
pub(super) fn debug_control(thread: NonNull<Thread>, a: &Args) {
    match objects(|| control(thread, a)) {
        Ok(Control::Done) => set_result(thread, Ok(Values::none())),
        Ok(Control::Wait) => restart(thread),
        Err(e) => set_result(thread, Err(e)),
    }
}

/// The next entry of a waiting STOP: over once every CPU of `cpus` passed a
/// quiescent point since the epoch of the latest STOP of the session;
/// otherwise the laggards are asked again. WOULD_BLOCK when a CPU has not
/// answered in time: the gate stays up, and another STOP waits anew.
pub(super) fn stop_wait(thread: NonNull<Thread>, session: NonNull<debug::Session>, cpus: u8) {
    let cpus = u32::from(cpus);
    // One section reads the pair and ends the wait. A RESUME of another
    // thread sets epoch 0, which every CPU passed.
    let step = objects(|| {
        let step = wait_step(
            || debug::wait_of(session),
            |epoch| qsbr::passed_in(epoch, cpus),
            crate::arch::timer::now(),
        );
        if let Step::Again { .. } = step {
            return step;
        }
        qsbr::end_wait_in();
        thread::end_long(thread);
        if step == Step::Over {
            debug::waited(session);
        }
        // SAFETY: the call held a reference to the session, which goes.
        unsafe { debug::unref(session, cause(thread)) };
        step
    });
    match step {
        Step::Over => set_result(thread, Ok(Values::none())),
        Step::Late => set_result(thread, Err(Error::WouldBlock)),
        Step::Again { epoch } => {
            qsbr::kick_in(epoch, cpus);
            restart(thread)
        }
    }
}
