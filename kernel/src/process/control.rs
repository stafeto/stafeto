// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Process suspension at the last decision before EL0 (spec 7.7).

use super::{Process, Stage, release, retain};
use crate::cleanup;
use crate::object::Object;
use crate::sched::{self, Locked};
use crate::thread::Thread;
use abi::Error;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

/// The bit of `Process::gate` that process_control sets and clears.
const SUSPENDED: u8 = kcore::debug::GATE_SUSPENDED;
/// The bit of `Process::gate` that the end of the process sets, for good:
/// its threads leave the scheduler a portion at a time (stage Threads), and
/// none of them enters EL0 meanwhile.
const ENDING: u8 = kcore::debug::GATE_ENDING;
/// The bit of `Process::gate` that a debug session sets and clears
/// (crate::debug).
const DEBUG: u8 = kcore::debug::GATE_DEBUG;

/// The process ends: its threads stop at the gate from now on (`ENDING`).
///
/// # Safety
/// `process` is alive.
pub(super) unsafe fn mark_ending(process: NonNull<Process>) {
    // SAFETY: the caller's promise; the gate is atomic.
    unsafe { &(*process.as_ptr()).gate }.fetch_or(ENDING, Ordering::Release);
    // Its threads on other CPUs stop at the gate on their next entry into
    // the kernel: the stage Threads waits for every CPU to have made one.
    // SAFETY: as above; OBJ guards the field.
    unsafe {
        let p = process.as_ptr();
        if (*p).threads.is_some() && crate::smp::cpus() > 1 && (*p).stop_epoch == 0 {
            (*p).stop_epoch = crate::qsbr::begin_wait();
        }
    }
}

/// The wait `mark_ending` began is over without the stage Threads asking
/// for it: the process has no thread left to stop (its running thread left
/// in the call that ended it), so the stage was skipped. Without this the
/// wait would stay open for good.
///
/// # Safety
/// `process` is alive; OBJ is held.
pub(super) unsafe fn drop_wait(process: NonNull<Process>) {
    // SAFETY: the caller's promise; OBJ guards the field.
    unsafe {
        let p = process.as_ptr();
        if (*p).stop_epoch != 0 {
            crate::qsbr::end_wait();
            (*p).stop_epoch = 0;
        }
    }
}

/// Whether the CPUs have seen the gate of an ending process: true at once
/// when nothing waits. Otherwise asks the laggards again and says no.
///
/// # Safety
/// `process` is alive and at its stage Threads; OBJ is held.
pub(super) unsafe fn gate_seen(process: NonNull<Process>) -> bool {
    // SAFETY: the caller's promise.
    unsafe {
        let p = process.as_ptr();
        let epoch = (*p).stop_epoch;
        if epoch == 0 {
            return true;
        }
        if !crate::qsbr::passed(epoch) {
            crate::qsbr::kick(epoch);
            return false;
        }
        crate::qsbr::end_wait();
        (*p).stop_epoch = 0;
        true
    }
}

/// Whether the threads of `p` stop at the gate, with `order` for the read.
///
/// # Safety
/// `p` is alive.
#[inline(always)]
unsafe fn gated(p: *const Process, order: Ordering) -> bool {
    // SAFETY: the caller's promise; the gate is atomic.
    unsafe { &(*p).gate }.load(order) != 0
}

/// Whether the thread `t` of `p` stops at the gate (kcore::debug::holds): the
/// flags of the thread are read only when the gate is up.
///
/// # Safety
/// `p` is alive, and `t` is a thread of it.
#[inline(always)]
unsafe fn stops(p: *const Process, t: NonNull<Thread>, order: Ordering) -> bool {
    // SAFETY: the caller's promise; the gate is atomic.
    let gate = unsafe { &(*p).gate }.load(order);
    gate != 0 && holds(gate, t)
}

/// kcore::debug::holds for a gate that is up. Out of line, so that the path
/// of every thread of a process with no gate up is one test.
#[cold]
#[inline(never)]
fn holds(gate: u8, t: NonNull<Thread>) -> bool {
    kcore::debug::holds(gate, crate::thread::flags(t))
}

/// Set suspension in O(1). Continuation uses the existing cleanup item,
/// retaining the process until its last portion or cancellation.
pub fn control(process: NonNull<Process>, suspend: bool, cause: u8) -> Result<(), Error> {
    let cancelled = sched::locked(|_| {
        // SAFETY: the caller holds the process; OBJ guards
        // suspension, the parked list and its continuation state.
        unsafe {
            let p = process.as_ptr();
            if (*p).stage != Stage::Whole {
                return Err(Error::BadState);
            }
            let gate = &(*p).gate;
            if (gate.load(Ordering::Relaxed) & SUSPENDED != 0) == suspend {
                return Ok(false);
            }
            if suspend {
                gate.fetch_or(SUSPENDED, Ordering::Release);
            } else {
                gate.fetch_and(!SUSPENDED, Ordering::Release);
            }
            if suspend {
                return Ok(cancel(process) == Continuation::Cancelled);
            }
            // A continuation whose portion runs (`cancel` left it) reads the
            // parked list and the gate in its next section: it needs no
            // second item, and it queues itself again at the level of this
            // cause when that is higher.
            queue_continuation(process, cause);
            Ok(false)
        }
    })?;
    if !suspend {
        unpark_alone(process);
    }
    if cancelled {
        // SAFETY: cancel gave up the continuation's reference.
        unsafe { release(process, cause) };
    }
    Ok(())
}

/// Queues the continuation of the parked threads of `process` at the higher
/// of `cause` and the level of its teardown, unless one is under way.
///
/// # Safety
/// `process` is alive and whole; OBJ is held.
unsafe fn queue_continuation(process: NonNull<Process>, cause: u8) {
    // SAFETY: the caller's promise.
    unsafe {
        let p = process.as_ptr();
        // The break: the queue forgets the top level of the parked.
        let top = if cfg!(feature = "break-parked-top") {
            0
        } else {
            (*p).parked_top
        };
        if (*p).resume_level != 0 {
            // A continuation whose portion runs needs no second item: it
            // only queues itself again at the level of this cause when
            // that is higher.
            (*p).resume_level = (*p).resume_level.max(cause).max((*p).level).max(top);
        } else if (*p).parked.first().is_some() {
            (*p).resume_level = cause.max((*p).level).max(top);
            retain(process);
            let item = NonNull::new_unchecked(&raw mut (*p).cleanup);
            cleanup::enqueue(item, Object::Process(process), (*p).resume_level);
        }
    }
}

/// Puts the bit of the debugger in the gate of `process`, which lives, and
/// gives up its continuation.
pub fn close_debug_gate(process: NonNull<Process>, cause: u8) {
    let cancelled = sched::locked(|_| {
        // SAFETY: the caller holds the process; OBJ guards these fields.
        unsafe {
            let p = process.as_ptr();
            if (*p).stage != Stage::Whole {
                return false;
            }
            (*p).gate.fetch_or(DEBUG, Ordering::Release);
            cancel(process) == Continuation::Cancelled
        }
    });
    if cancelled {
        // SAFETY: cancel gave up the continuation's reference.
        unsafe { release(process, cause) };
    }
}

/// Takes the bit of the debugger out of the gate of `process`: the parked
/// threads continue in portions, unless another bit holds them.
pub fn open_debug_gate(process: NonNull<Process>, cause: u8) {
    sched::locked(|_| {
        // SAFETY: the caller holds the process; OBJ guards these fields.
        unsafe {
            let p = process.as_ptr();
            if (*p).stage != Stage::Whole {
                return;
            }
            (*p).gate.fetch_and(!DEBUG, Ordering::Release);
            if (*p).gate.load(Ordering::Relaxed) == 0 {
                queue_continuation(process, cause);
            }
        }
    });
}

/// Whether the bit of the debugger is in the gate of `process`.
pub fn debug_gate_closed(process: NonNull<Process>) -> bool {
    // SAFETY: the caller holds the process; the gate is atomic.
    unsafe { &(*process.as_ptr()).gate }.load(Ordering::Relaxed) & DEBUG != 0
}

/// The parked thread `t` of `process` continues when the gate lets it pass
/// (a thread that runs alone). O(1).
pub fn unpark_passing(process: NonNull<Process>, t: NonNull<Thread>) {
    sched::locked(|k| {
        // SAFETY: the caller holds the process; OBJ guards the parked list,
        // and a listed thread is in it.
        unsafe {
            let p = process.as_ptr();
            if (*p).stage == Stage::Whole
                && crate::thread::is_listed(t)
                && !stops(p, t, Ordering::Relaxed)
            {
                (*p).parked.remove(t);
                forget_top(p);
                crate::thread::set_listed(t, false);
                sched::unpark(k, t);
            }
        }
    });
}

/// After a bit of the gate went: the thread that runs alone continues, if
/// nothing else holds it.
fn unpark_alone(process: NonNull<Process>) {
    if let Some(t) = crate::debug::alone_thread(process) {
        unpark_passing(process, t);
    }
}

/// What `cancel` found of a process's continuation.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Continuation {
    /// None: the process has no continuation.
    None,
    /// It was queued: `cancel` took the item out and passes the
    /// continuation's reference to the caller.
    Cancelled,
    /// Its portion took the item off the queue and runs (with no hold of
    /// `OBJ` between its sections): the caller leaves the item alone and
    /// the portion's reference stays with the portion, which sees the
    /// teardown under `OBJ` and queues the process for it.
    Running,
}

/// Cancel a continuation of the process. Teardown reuses the reference
/// and the cleanup item of a queued one (`Cancelled`); of one whose
/// portion runs (`Running`) the portion hands both over (`portion`).
/// `resume_level` is nonzero exactly while a continuation holds its
/// reference, queued or in its portion: it goes to 0 here only with a
/// queued item, and otherwise in the portion that ends the continuation.
///
/// # Safety
/// The process is alive and `OBJ` is held; a portion of the continuation
/// may run, and no other portion of the process does.
pub(super) unsafe fn cancel(process: NonNull<Process>) -> Continuation {
    // SAFETY: the caller's promise; only continuation fields are touched.
    unsafe {
        let p = process.as_ptr();
        if (*p).resume_level == 0 {
            return Continuation::None;
        }
        if cfg!(feature = "break-suspend-continuation") {
            (*p).resume_level = 0;
        }
        if cleanup::remove(NonNull::new_unchecked(&raw mut (*p).cleanup)) {
            (*p).resume_level = 0;
            Continuation::Cancelled
        } else {
            Continuation::Running
        }
    }
}

/// Park the selected thread, if its process is suspended or ending, under
/// OBJ, before counting a fired deadline as an EL0 return.
/// One thread per exit-loop iteration.
#[inline(always)]
pub fn park_selected(t: NonNull<Thread>, k: &mut Locked<'_>) -> bool {
    // SAFETY: the scheduler holds the selected thread, which holds its
    // process; the lock guards both its state and its process list.
    unsafe {
        let p = t.as_ref().process().as_ptr();
        if !stops(p, t, Ordering::Acquire) {
            return false;
        }
        k.s.park(t, crate::arch::timer::now());
        (*p).parked.push(t);
        crate::thread::set_listed(t, true);
        (*p).parked_top = (*p).parked_top.max(t.as_ref().sched.priority());
        true
    }
}

/// Whether the process of `t` is gated, as `park_selected` reads it first.
#[inline(always)]
pub fn gated_thread(t: NonNull<Thread>) -> bool {
    // SAFETY: the scheduler holds the selected thread, which holds its
    // process; the gate is atomic.
    unsafe { stops(t.as_ref().process().as_ptr(), t, Ordering::Acquire) }
}

/// The common EL0 return, including the fast send path: `t` runs next, and
/// `process` is its process. The hot path reads the gate without the lock
/// as a hint (one byte, never torn); `park_selected` decides under the
/// OBJ. A change after the hint is caught at the next EL0
/// return of the thread.
#[inline(always)]
pub fn park_if_suspended(t: NonNull<Thread>, process: NonNull<Process>) -> bool {
    // SAFETY: thread::run owns the selected thread and its process. A
    // change of the gate after this read is caught at the next EL0 return.
    if unsafe { !stops(process.as_ptr(), t, Ordering::Acquire) } {
        return false;
    }
    crate::obj::serving(crate::obj::ENTRY_PARK);
    let _section = crate::obj::lock();
    sched::locked(|k| park_selected(t, k))
}

/// A parked thread exits: unlink it before the scheduler marks it dead.
///
/// # Safety
/// `t` is alive and parked; `k` holds OBJ.
pub(crate) unsafe fn unlist(t: NonNull<Thread>, _k: &mut Locked<'_>) {
    // SAFETY: the caller's promise; its process owns this parked link.
    unsafe {
        let p = t.as_ref().process().as_ptr();
        (*p).parked.remove(t);
        forget_top(p);
    }
    crate::thread::set_listed(t, false);
}

/// An empty list of parked threads has no top level.
///
/// # Safety
/// `p` is alive; `OBJ` is held.
unsafe fn forget_top(p: *mut Process) {
    // SAFETY: the caller's promise.
    unsafe {
        if (*p).parked.first().is_none() {
            (*p).parked_top = 0;
        }
    }
}

/// The parked thread `t` rose to `level`: its process's continuation,
/// queued or to come, runs no lower (spec 7.7).
///
/// # Safety
/// `t` is alive and parked; `OBJ` is held.
pub(crate) unsafe fn parked_rose(t: NonNull<Thread>, level: u8) {
    // SAFETY: the caller's promise; a parked thread holds its process.
    unsafe {
        let p = t.as_ref().process().as_ptr();
        (*p).parked_top = (*p).parked_top.max(level);
        if (*p).resume_level != 0 && level > (*p).resume_level {
            (*p).resume_level = level;
            cleanup::raise_above(NonNull::new_unchecked(&raw mut (*p).cleanup), level);
        }
    }
}

/// The units of the parked threads that continue in a portion, under one hold
/// of OBJ (`sched::wake_units` with CROWD_UNITS).
pub(crate) const UNPARK_PORTION: usize = 32;
// The heaviest thread fits a portion.
const _: () = ::core::assert!(sched::CROWD_UNITS[2] <= UNPARK_PORTION);

/// Parked threads, up to UNPARK_PORTION units of them and the first whatever
/// it weighs, continue at their current levels with fresh quanta, in one
/// section. A new suspension ends the work before
/// any thread is released. A section that finds the process ended
/// (`teardown::begin` found this portion running) queues the process for its
/// first stage with the reference and the item of the continuation; a
/// portion that leaves work queues the continuation again in its section, so
/// that no gap without `OBJ` lies between the last look and the queue. The
/// last portion lets the queue's reference go in the same section.
///
/// # Safety
/// The cleanup queue just took the process, holding its reference.
pub(crate) unsafe fn portion(process: NonNull<Process>, level: u8) {
    /// What a section found.
    #[derive(Clone, Copy, PartialEq)]
    enum Step {
        /// The continuation ended: the parked list is empty or a new
        /// suspension holds the rest.
        Done,
        /// Parked threads are left, and the process stands in the queue
        /// again.
        Left,
        /// The process ended: it stands in the queue for its teardown.
        Ended,
    }
    let held = crate::obj::lock();
    let step = sched::locked(|k| {
        // SAFETY: the queue holds the process and each parked thread is
        // held by the scheduler; the lock guards their shared links.
        unsafe {
            let p = process.as_ptr();
            let item = NonNull::new_unchecked(&raw mut (*p).cleanup);
            if (*p).stage != Stage::Whole {
                // The teardown began while this portion ran and left
                // the item and the reference to it.
                (*p).resume_level = 0;
                return Step::Ended;
            }
            assert!((*p).resume_level != 0, "a continuation has no reference");
            if !gated(p, Ordering::Relaxed) {
                let mut work = 0;
                while let Some(t) = (*p).parked.first() {
                    let first = work == 0;
                    work += sched::wake_units(t, sched::CROWD_UNITS);
                    if !first && work > UNPARK_PORTION {
                        break;
                    }
                    (*p).parked.remove(t);
                    crate::thread::set_listed(t, false);
                    sched::unpark(k, t);
                }
                forget_top(p);
            }
            let left = !gated(p, Ordering::Relaxed) && (*p).parked.first().is_some();
            if !left {
                // The last look at the list and the end of the
                // continuation are one section: a resume after it
                // queues a continuation of its own, one before it is
                // seen here.
                (*p).resume_level = 0;
                return Step::Done;
            }
            // The last look and the queue are one section: a kill after it
            // cancels the item.
            // A resume since the portion began may have raised the level.
            let at = level.max((*p).resume_level);
            cleanup::requeue(item, Object::Process(process), at);
            Step::Left
        }
    });
    if step == Step::Ended {
        // SAFETY: the item is the process's own and in no queue.
        unsafe {
            let item = NonNull::new_unchecked(&raw mut (*process.as_ptr()).cleanup);
            let at = super::teardown::stage_level(process);
            cleanup::requeue(item, Object::Process(process), at);
        }
    }
    if step == Step::Done {
        // SAFETY: the queue's reference goes only after the work ends.
        unsafe { release(process, level) };
    }
    drop(held);
    crate::testpoint::section_done(0);
}
