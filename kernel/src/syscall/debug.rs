// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of a debug session (crate::debug, spec 7.7): debug_attach,
//! debug_control, debug_registers, debug_memory and the object_info kinds of
//! a session.

use super::{
    Args, Values, caller, caller_ceiling, cause, lookup, notify_channel, objects, restart,
    set_result,
};
use crate::debug::Session as Debugger;
use crate::debug::{self, Stopped};
use crate::memory::{self, Memory};
use crate::object::Object;
use crate::thread::{self, Long, Thread};
use crate::{channel, process, qsbr};
use abi::{
    DEBUG_COPIES, DEBUG_MEM_PATCH, DEBUG_MEM_READ, DEBUG_MEM_UNPATCH, DEBUG_MEM_WRITE,
    DEBUG_MEMORY_MAX, DEBUG_REGS_FP, DEBUG_REGS_GET, DEBUG_REGS_SET, Error, Rights, SESSION_RIGHTS,
    UPCALL_CONTEXT_SIZE,
};
use core::ptr::NonNull;
use kcore::PAGE_SIZE;
use kcore::args::{priority_arg, reserved_arg, under_ceilings};
use kcore::debug::{Step, wait_step};

/// debug_attach(x0 process with DEBUG, x1 channel with NOTIFY, x2 priority,
/// x3 flags (abi::DEBUG_LAST is reserved and refused, so 0), x4 an object for
/// the copies of pages with MAP_EXEC or 0): the session, with a slot of the channel and a
/// place in the caller's pool; the process goes on running. The order of the
/// checks of spec 11: values, handles, the ceiling of the caller, its own
/// process and init (ACCESS_DENIED), a process that ended or has a session
/// (BAD_STATE), the channel (PEER_CLOSED), then the caller's table, the
/// channel's slots and the quota. O(1).
#[inline(never)]
pub(super) fn debug_attach(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[3])?;
    let priority = priority_arg(a[2])?;
    let right = if cfg!(feature = "break-debug-no-right") {
        Rights::NONE
    } else {
        Rights::DEBUG
    };
    let target = lookup(thread, a[0], right, Object::process)?;
    let (c, label) = notify_channel(thread, a[1])?;
    let copy = copy_object(thread, a[4])?;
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
    let s = debug::create(me, target, c, label, priority, copy)?;
    let made = process::insert_handle(me, Object::Debug(s), SESSION_RIGHTS);
    if made.is_ok() {
        debug::link(s);
    }
    // SAFETY: the reference `create` handed out goes; the handle holds the
    // session, or nothing does.
    unsafe { debug::unref(s, cause(thread)) };
    made.map(|h| Values::new(&[h.0]))
}

/// The object of the copies of handle `h`, none for 0: plain memory, not
/// lazy, of at most DEBUG_COPIES pages (INVALID_ARGS).
fn copy_object(thread: NonNull<Thread>, h: u64) -> Result<Option<NonNull<Memory>>, Error> {
    if h == 0 {
        return Ok(None);
    }
    let m = lookup(thread, h, Rights::MAP_EXEC, Object::memory)?;
    if memory::is_lazy(m) || !memory::is_plain(m) || memory::pages(m) > DEBUG_COPIES {
        return Err(Error::InvalidArgs);
    }
    Ok(Some(m))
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

/// The words of the registers of a thread in the layout of the upcall context.
const WORDS: usize = UPCALL_CONTEXT_SIZE / 8;

/// debug_registers(x0 session with MANAGE, x1 thread, x2 GET or SET): the
/// registers move between the thread and the data of the caller's buffer.
/// The result in x1 says whether FP and SIMD moved too: those of a thread of
/// another CPU may still be in its registers. Under OBJ, O(1).
#[inline(never)]
pub(super) fn debug_registers(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    if a[2] != DEBUG_REGS_GET && a[2] != DEBUG_REGS_SET {
        return Err(Error::InvalidArgs);
    }
    reserved_arg(a[3])?;
    reserved_arg(a[4])?;
    let s = foreign_session(thread, a[0])?;
    if thread::buffer_page(thread).is_none() {
        return Err(Error::BadState);
    }
    let target = debug::stands(s)?;
    let mut t = process::thread_numbered(target, a[1]).ok_or(Error::BadState)?;
    // The reply of a server writes the registers of a waiting thread once
    // the bytes of its message are copied.
    thread::wait_copies(t);
    let fp = thread::cpu_of(t) == crate::arch::cpu::this().index();
    let mut words = [0u64; WORDS];
    if a[2] == DEBUG_REGS_GET {
        // SAFETY: the thread stands, and nothing else refers to it now.
        let t = unsafe { t.as_ref() };
        words[..31].copy_from_slice(&t.regs.x);
        words[31] = t.regs.sp;
        words[32] = t.regs.elr;
        words[33] = t.regs.spsr;
        words[34] = t.regs.tpidr;
        words[35] = t.regs.tpidrro;
        if fp {
            for (i, v) in t.fp.v.iter().enumerate() {
                words[36 + 2 * i] = *v as u64;
                words[37 + 2 * i] = (*v >> 64) as u64;
            }
            words[100] = t.fp.fpcr;
            words[101] = t.fp.fpsr;
        }
        thread::write_words(thread, 0, &words);
    } else {
        // A waiting thread gets its registers from the end of its wait, and
        // a long call goes on from them.
        let long = thread::long(t).is_some_and(|l| !matches!(l, Long::Pass { .. }));
        if (thread::waits(t) && !cfg!(feature = "break-debug-regs-waiting")) || long {
            return Err(Error::BadState);
        }
        thread::read_words(thread, 0, &mut words);
        // SAFETY: as above.
        let t = unsafe { t.as_mut() };
        kcore::upcall::validate_context(
            words[32],
            words[31],
            words[33],
            crate::arch::user::user_pstate(),
            words[35],
            t.regs.tpidrro,
        )?;
        t.regs.x.copy_from_slice(&words[..31]);
        t.regs.sp = words[31];
        t.regs.elr = words[32];
        t.regs.spsr = words[33];
        t.regs.tpidr = words[34];
        if fp {
            for (i, v) in t.fp.v.iter_mut().enumerate() {
                *v = u128::from(words[36 + 2 * i]) | (u128::from(words[37 + 2 * i]) << 64);
            }
            t.fp.fpcr = words[100];
            t.fp.fpsr = words[101];
        }
    }
    Ok(Values::new(&[if fp { DEBUG_REGS_FP } else { 0 }]))
}

/// READ and WRITE of debug_memory: `len` bytes at `va`, in one page, between
/// the process and the data of the caller's buffer. Under OBJ, O(1).
fn move_bytes(thread: NonNull<Thread>, a: &Args) -> Result<(), Error> {
    let (action, va, len) = (a[1], a[2], a[3]);
    let s = foreign_session(thread, a[0])?;
    let buffer = thread::buffer_bytes(thread).ok_or(Error::BadState)?;
    let offset = va % PAGE_SIZE;
    if len == 0
        || len > DEBUG_MEMORY_MAX as u64
        || offset + len > PAGE_SIZE
        || va >= kcore::layout::USER_END as u64
    {
        return Err(Error::InvalidArgs);
    }
    let write = action == DEBUG_MEM_WRITE;
    let target = debug::target(s);
    process::check_alive(target)?;
    if write {
        debug::stands(s)?;
    }
    let frame = process::debug_page(target, va, write)?;
    let len = len as usize;
    // SAFETY: the caller's buffer is its own page, the frame is a page of the
    // process, which OBJ keeps, and the two do not overlap: a buffer of the
    // caller is no memory of the process it debugs.
    unsafe {
        match frame {
            Some(pa) => {
                let page = crate::mm::phys::linear(pa + offset);
                if write {
                    core::ptr::copy_nonoverlapping(buffer, page, len);
                } else {
                    core::ptr::copy_nonoverlapping(page, buffer, len);
                }
            }
            None => core::ptr::write_bytes(buffer, 0, len),
        }
    }
    Ok(())
}

/// The session of handle `h` with MANAGE, of another process than the
/// caller's (ACCESS_DENIED): a session may travel to the process it debugs,
/// whose memory and registers these calls then would share with their own.
fn foreign_session(thread: NonNull<Thread>, h: u64) -> Result<NonNull<Debugger>, Error> {
    let s = lookup(thread, h, Rights::MANAGE, Object::debug)?;
    if debug::target(s) == caller(thread) && !cfg!(feature = "break-debug-own") {
        return Err(Error::AccessDenied);
    }
    Ok(s)
}

/// PATCH of debug_memory: the page of the copy is checked in one section,
/// the instruction cache is made coherent with its frame outside any (rule 3
/// of crate::obj), and the next section checks again and shows it. The call
/// holds the copy object in between, so that its frame stays. O(1).
fn patch_page(thread: NonNull<Thread>, a: &Args) -> Result<(), Error> {
    let (va, page) = (a[2], a[3]);
    let find = || {
        let s = foreign_session(thread, a[0])?;
        Ok::<_, Error>((s, debug::patch_frame(s, va, page)?))
    };
    let coherent = |frame| {
        if !cfg!(feature = "break-debug-no-icache") {
            crate::arch::cache::sync_icache_frames(&[frame]);
        }
    };
    let (first, copy, frame) = objects(|| {
        let (s, frame) = find()?;
        let copy = debug::copy(s);
        memory::retain(copy);
        if cfg!(feature = "break-debug-icache-under-obj") {
            coherent(frame);
        }
        Ok::<_, Error>((s, copy, frame))
    })?;
    if !cfg!(feature = "break-debug-icache-under-obj") {
        coherent(frame);
    }
    objects(|| {
        // The process may run again, or the session be gone.
        let now = if cfg!(feature = "break-debug-patch-unchecked") {
            Ok((first, frame))
        } else {
            find()
        };
        let shown = now.and_then(|(s, now)| {
            if now != frame {
                return Err(Error::BadState);
            }
            debug::patch(s, va, page, frame);
            Ok(())
        });
        // SAFETY: the reference is the one taken above.
        unsafe { memory::release(copy, thread::priority_of(thread)) };
        shown
    })
}

/// debug_memory(x0 session with MANAGE, x1 action, x2 address, x3 length or
/// page of the copy object).
#[inline(never)]
pub(super) fn debug_memory(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[4])?;
    match a[1] {
        DEBUG_MEM_READ | DEBUG_MEM_WRITE => objects(|| move_bytes(thread, a))?,
        DEBUG_MEM_PATCH => patch_page(thread, a)?,
        DEBUG_MEM_UNPATCH => objects(|| {
            if a[3] != 0 {
                return Err(Error::InvalidArgs);
            }
            let s = foreign_session(thread, a[0])?;
            debug::unpatch(s, a[2])
        })?,
        _ => return Err(Error::InvalidArgs),
    }
    Ok(Values::none())
}
