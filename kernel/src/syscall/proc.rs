// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of processes and threads (spec 4, 8, 11).

use super::{
    Args, Values, args_of, caller, caller_ceiling, cause, ceiling_of, lookup, notify_channel,
    objects, record_call, restart, set_result,
};
use crate::arch::timer as clock;
use crate::obj::Section;
use crate::object::Object;
use crate::process::{self, Process};
use crate::thread::{self, Long, Thread};
use crate::{arch, channel, cleanup, sched};
use abi::{Call, Error, Handle, OWNER_RIGHTS, PROCESS_RIGHTS, Policy, ProcessState, Rights};
use core::ptr::NonNull;
use kcore::args::{
    check_buffer, check_start, child_free, free_arg, handle_limit_arg, notify_priority_arg,
    policy_arg, policy_tail_arg, policy_under_ceilings, priority_arg, quota_arg, shares_arg,
    under_ceilings,
};

/// process_create(x0 memory quota, x1 handle limit, x2 priority ceiling and
/// free level, x3 exit channel, x4 notification priority, x5 start channel,
/// x6 thread numbers, x7 timer places, x8 CPU mask): a new
/// process with an empty address space and handle table; x1 returns a
/// handle to it with DUPLICATE, TRANSFER, MANAGE and DEBUG
/// (abi::PROCESS_RIGHTS),
/// the first two for milestone 1.3, so that the set never changes. The
/// quota is whole pages, at least one; the limit 1-16384; the ceiling 1-63
/// and no higher than the caller's (ACCESS_DENIED). x6 and x7 are both 0,
/// and the child pays for its thread numbers and timers from the shares of
/// its creator's payer, or they are 1 up to the system's thread numbers and
/// timer places, taken off that payer for the child's own shares (spec
/// 7.5; INVALID_ARGS for one alone or a value above). x8, the CPUs of the
/// child's threads, is 0 for the caller's own, else a subset of the caller's
/// set (`abi::first_cpus`), ACCESS_DENIED for any other bit. x2 holds the
/// ceiling in bits 0-7 and in bits 8-15 the level a thread of the child works
/// at most while it has no time budget (spec 8): 0 for the child's ceiling,
/// or a priority 1-63 no higher than it (INVALID_ARGS); either is cut to the
/// creator's own `free`, and a level above that is ACCESS_DENIED. x3, a channel handle
/// with NOTIFY, with a label or none, or 0, hears of the child's end once
/// the child gave its quota back (spec 7.9): a notification of priority
/// x4, 1-63 and no higher than the caller's ceiling, exactly 0 without x3,
/// bit 0, with the label of the handle; the child's teardown runs at x4 at
/// least (spec 7.7). x5, a channel handle with TRANSFER or 0, moves into
/// entry 0 of the child's table with its rights (spec 13.3): the child
/// takes it first, and the caller's handle goes once the child is made;
/// without x5 entry 0 holds a stub that goes at once
/// (process::reserve_start). x3 and x5 may be one handle: the label is
/// read before the move. The child is the caller's process's (spec 4): it
/// ends when its parent does. The checks in the order of spec 11: the
/// values; x3, then x5 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED); the
/// ceilings; x3 on a channel that closed (PEER_CLOSED); the caller's process
/// lives (BAD_STATE: a thread of it that entered before another CPU ended
/// it takes its section after); then the resources
/// in the order the call occupies them, a limit that needs no allocation
/// first: the caller's own table has room for the new handle
/// (LIMIT_REACHED), the channel of x3 a slot for the exit notification
/// (LIMIT_REACHED, spec 6.5), then the shares, thread numbers before
/// timers (LIMIT_REACHED), then the quota comes off the caller's
/// (spec 7.5), the child pays from it for its root table, the caller for a
/// page of its pool of shells when the pool grows (spec 7.8), and the
/// child for the page of its pool of blocks with the chunk of entry 0
/// (NO_MEMORY when either quota falls short): the least quota is 8 KiB. A
/// full caller table fails before the child is built, so nothing is made
/// and torn down for it; a child that fails later goes again, hears of
/// nothing and leaves x5 with the caller. The quota comes back to the
/// caller in full once the child and whatever holds its shell went; the
/// page of shells stays the caller's. The call has two sections, and a
/// thread of the caller may close x3 or x5, or end the process, between
/// them: the second looks again, and the call fails with BAD_HANDLE for a
/// handle that went and BAD_STATE for a caller that ended, as a late
/// LIMIT_REACHED or NO_MEMORY of the caller's table does, the child going
/// again.
pub(super) fn process_create(thread: NonNull<Thread>, a: &Args) {
    let entry = clock::now();
    // A long call of two portions, so that no stretch between two polls for
    // an interrupt takes OBJ twice: the first section has the checks, the
    // resources and the child, which is known to nothing but this call when
    // it ends, and the poll follows. The child holds what the call took of
    // x3 and x5 (the channel of its exit notification and its entry 0); the
    // second portion looks at the caller's arguments again.
    match objects(|| make_child(thread, a)) {
        Ok(child) => {
            thread::begin_long(thread, Long::Spawn(child));
            #[cfg(feature = "window-probe")]
            crate::window::spawn_gap(thread, child);
            cleanup::count_portion(entry);
            sched::entry_polled();
            if arch::irq_pending() {
                return restart(thread);
            }
            sched::entry_started();
            process_create_second(thread, child, clock::now())
        }
        Err(e) => set_result(thread, Err(e)),
    }
}

/// The second portion of process_create for `child` (`Long::Spawn`), from
/// `entry`, the counter when the kernel took this entry: in one section,
/// `link_child`, and the result.
#[inline(never)]
pub(super) fn process_create_second(thread: NonNull<Thread>, child: NonNull<Process>, entry: u64) {
    let a = args_of(thread);
    let _section = crate::obj::lock();
    thread::end_long(thread);
    set_result(thread, link_child(thread, child, &a));
    cleanup::count_portion(entry);
}

/// The first section of process_create: the checks, the resources the
/// caller pays for, the child itself, its start channel and its exit
/// notification. The channels of x3 and x5 are the child's own references
/// from here on (the source of the exit slot and entry 0 of the table), so
/// whatever the caller's other threads do with the handles meanwhile, the
/// objects stay.
fn make_child(thread: NonNull<Thread>, a: &Args) -> Result<NonNull<Process>, Error> {
    let quota = quota_arg(a[0])?;
    let limit = handle_limit_arg(a[1])?;
    // x2: the ceiling in bits 0-7 and the level `free` in bits 8-15 (0 for
    // the ceiling); a bit above them is INVALID_ARGS.
    let ceiling = priority_arg(a[2] & 0xff)?;
    free_arg(a[2] >> 8, ceiling)?;
    let notify = notify_priority_arg(a[4], a[3] != 0)?;
    let shares = shares_arg(
        a[6],
        a[7],
        crate::thread::THREADS as u32,
        abi::MAX_SYSTEM_TIMERS,
    )?;
    // The CPUs of the child (spec 8, 11), 0 for the caller's own.
    let mask = a[8];
    let exit = match a[3] {
        0 => None,
        h => Some(notify_channel(thread, h)?),
    };
    let start = match a[5] {
        0 => None,
        h => {
            // SAFETY: the calling thread holds its process.
            let table = unsafe { caller(thread).as_ref() };
            let (object, rights) = table
                .lookup_with_rights(Handle(h), Rights::TRANSFER, |o| o.channel().map(|_| *o))?;
            Some((object, rights))
        }
    };
    let own = caller_ceiling(thread);
    under_ceilings(ceiling, &[own])?;
    // A child with no budget works at its creator's level at most, or the
    // creator would raise it by making a child (spec 8).
    // SAFETY: the calling thread holds its process.
    let free = child_free(
        a[2] >> 8,
        ceiling,
        unsafe { caller(thread).as_ref() }.free(),
    )?;
    under_ceilings(notify, &[own])?;
    // The CPU mask is a ceiling too: the child runs on CPUs of its
    // creator's only (spec 8).
    if mask & !process::cpus(caller(thread)) != 0 {
        return Err(Error::AccessDenied);
    }
    if let Some((c, _)) = exit
        && channel::is_closed(c)
    {
        return Err(Error::PeerClosed);
    }
    // The caller's table first: it needs no allocation, and the call would
    // insert the child's handle there last (spec 11).
    // A thread of a process that another CPU ended since this call began
    // finds it ended here: nothing is made for it.
    process::check_alive(caller(thread))?;
    process::handle_room(caller(thread))?;
    if let Some((c, _)) = exit {
        channel::reserve_source(c)?;
    }
    let child =
        match process::create_child_with(caller(thread), quota, limit, ceiling, shares, mask) {
            Ok(child) => child,
            Err(e) => {
                if let Some((c, _)) = exit {
                    channel::remove_source(c);
                }
                return Err(e);
            }
        };
    process::set_free(child, free);
    match start {
        Some((object, rights)) => process::move_start(child, object, rights),
        None => process::reserve_start(child),
    }
    .inspect_err(|_| {
        if let Some((c, _)) = exit {
            channel::remove_source(c);
        }
        // SAFETY: the reference `create` handed out goes, and nothing else
        // holds the child, which goes again.
        unsafe { process::release(child, cause(thread)) }
    })?;
    if let Some((c, label)) = exit {
        process::set_exit(child, c, label, notify);
    }
    Ok(child)
}

/// The second section of process_create: the caller lives, x3 and x5 still
/// name the channels the child took, and the caller's handle to the child
/// goes in; then the start channel's handle goes. A call that fails here
/// lets the child go again, hears of nothing, and leaves x5 with the
/// caller: BAD_STATE for a caller that ended meanwhile, BAD_HANDLE for an x3
/// or x5 that another thread closed, LIMIT_REACHED or NO_MEMORY when the
/// threads of the caller took the room of its table.
fn link_child(thread: NonNull<Thread>, child: NonNull<Process>, a: &Args) -> Result<Values, Error> {
    let made = look_again(thread, child, a).and_then(|()| {
        process::insert_handle(caller(thread), Object::Process(child), PROCESS_RIGHTS)
    });
    match made {
        Ok(h) => {
            if a[5] != 0 {
                // The child holds the channel now; the caller's handle goes.
                let closed = process::close_handle(caller(thread), Handle(a[5]), cause(thread));
                assert!(closed.is_ok(), "the start channel's handle went on the way");
            }
            // SAFETY: the reference `create` handed out goes; the handle
            // holds the child.
            unsafe { process::release(child, cause(thread)) };
            Ok(Values::new(&[h.0]))
        }
        Err(e) => {
            // SAFETY: the reference `create` handed out goes, and nothing
            // else holds the child, which goes again.
            unsafe {
                process::unset_exit(child, cause(thread));
                process::release(child, cause(thread));
            }
            Err(e)
        }
    }
}

/// The looks of `link_child`: the caller lives, and its x3 and x5 name
/// the channels that the child holds. A handle that went, or a name for
/// another object, is BAD_HANDLE.
fn look_again(thread: NonNull<Thread>, child: NonNull<Process>, a: &Args) -> Result<(), Error> {
    process::check_alive(caller(thread))?;
    // The probe kernel of `break-spawn-check` looks no further.
    if cfg!(feature = "break-spawn-check") {
        return Ok(());
    }
    if a[3] != 0 {
        let c = lookup(thread, a[3], Rights::NOTIFY, Object::channel)?;
        if process::exit_channel(child) != Some(c) {
            return Err(Error::BadHandle);
        }
    }
    if a[5] != 0 {
        let c = lookup(thread, a[5], Rights::TRANSFER, Object::channel)?;
        if process::start_channel(child) != Some(c) {
            return Err(Error::BadHandle);
        }
    }
    Ok(())
}

/// process_control(x0 process with MANAGE, x1 action, x2 level), spec 7.7.
pub(super) fn process_control(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let suspend = match a[1] {
        0 => true,
        1 => false,
        _ => return Err(Error::InvalidArgs),
    };
    let level = match a[2] {
        0 => None,
        l => Some(kcore::args::priority_arg(l)?),
    };
    let target = lookup(thread, a[0], Rights::MANAGE, Object::process)?;
    let cause = level.unwrap_or_else(|| cause(thread));
    under_ceilings(cause, &[ceiling_of(thread)])?;
    process::control(target, suspend, cause)?;
    Ok(Values::none())
}

/// process_kill(x0 process with MANAGE, x1 level): the process ends, reason
/// «killed» (spec 11): its threads stop in whatever state they are and its
/// descendants in a wave, both at S, and the cleanup queue takes what it
/// holds apart at R, the higher of the level and the priority of its exit
/// notification (spec 7.7). Until the stage Threads took them, object_info
/// shows its threads as they were, and thread_interrupt and
/// thread_set_priority still act on them, though none runs. Level 0 is the
/// caller's cleanup level (Node::cleanup_level): for a thread with no
/// budget its effective priority, and the teardown runs before the caller
/// runs again; for a thread with a budget at most 32, and above that the
/// call returns once its own part is done. A level of 1-63 no higher than the
/// caller's effective priority returns once the part in the call is done
/// when it is lower; the exit notification tells of the end. A process that
/// ended already: 0, and its teardown is raised to the level
/// (process::hasten). Killing the caller's own process never returns. The
/// checks in the order of spec 11: a level above 63 (INVALID_ARGS), the
/// handle, then a level above the caller's effective priority
/// (ACCESS_DENIED). O(1).
pub(super) fn process_kill(
    thread: NonNull<Thread>,
    a: &Args,
    section: Section,
) -> Result<Values, Error> {
    let level = match a[1] {
        0 => None,
        l => Some(kcore::args::priority_arg(l)?),
    };
    let target = lookup(thread, a[0], Rights::MANAGE, Object::process)?;
    let cause = match level {
        None => cause(thread),
        Some(l) => {
            under_ceilings(l, &[ceiling_of(thread)])?;
            l
        }
    };
    let own = target == caller(thread);
    // SAFETY: the handle holds the process; the end takes its own
    // reference before the table that holds the handle may go.
    let ended = unsafe { process::end(target, ProcessState::Killed, cause) };
    if own {
        // The caller ended with its process and may be gone.
        record_call(Call::ProcessKill.number());
        sched::resume_from(section)
    }
    if !ended {
        // SAFETY: the handle holds the process, which ended before; no
        // portion runs during a call.
        unsafe { process::hasten(target, cause) };
    }
    Ok(Values::none())
}

/// process_exit(x0 code): the caller's process ends with `code`. Never
/// returns.
pub(super) fn process_exit(thread: NonNull<Thread>, a: &Args, section: Section) -> ! {
    // A debugger holds the process here: the thread stands on its `svc` and
    // makes the call again once the holder passes it, or goes.
    if crate::debug::holds_exit(thread, a[0]) {
        restart(thread);
        sched::resume_from(section)
    }
    let exited = ProcessState::Exited { code: a[0] };
    // SAFETY: the calling thread holds its process until the end takes
    // its own reference.
    unsafe { process::end(caller(thread), exited, cause(thread)) };
    record_call(Call::ProcessExit.number());
    sched::resume_from(section)
}

/// thread_create(x0 process with MANAGE, x1 entry, x2 stack, x3 argument,
/// x4 priority, x5 policy (FIFO under a ceiling of the ordinary level or
/// below: ACCESS_DENIED), x6 message buffer address, x7 exit channel, x8
/// its priority): a stopped thread in the process with its message buffer
/// mapped at x6, whose address its TPIDRRO_EL0 holds (spec 6.2); x1
/// returns a handle to it with DUPLICATE, TRANSFER and MANAGE. The entry is
/// in the lower half and 4-byte aligned, the stack no higher than its top
/// and 16-byte aligned, the buffer a whole page there, x8 1-63 with x7 and
/// exactly 0 without (INVALID_ARGS); x7, a channel handle with NOTIFY, with
/// a label or none, or 0 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED); the
/// priority no higher than the ceiling of the process nor than the
/// caller's, x8 no higher than the caller's (ACCESS_DENIED); the process
/// has not ended (BAD_STATE); x7 on a channel that closed (PEER_CLOSED);
/// the buffer's page is free there and outside its mappings, mapped or not
/// yet (INVALID_ARGS, spec 6.2). Resources come last and in the order the
/// call occupies them, a limit that needs no allocation first (spec 11):
/// the caller's own table has room for the new handle (LIMIT_REACHED),
/// then the target has fewer than abi::MAX_THREADS threads that have not
/// ended and the system a free thread number, then the channel of x7 a slot
/// (LIMIT_REACHED, checked inside thread::create before it charges
/// anything), then the target's quota (NO_MEMORY). With x7 the thread's
/// end through thread_exit posts bit 0 at x8 with the label of the handle
/// (source Exit), unless that exit ended the process (thread::exit).
#[inline(never)]
pub(super) fn thread_create(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let priority = priority_arg(a[4])?;
    // The policy in bits 0-15 and the CPU plus one in bits 16-23, 0 for the
    // CPU of the caller (abi::THREAD_CPU_SHIFT).
    let policy = policy_arg(a[5] & 0xffff)?;
    let cpu = match a[5] >> abi::THREAD_CPU_SHIFT {
        0 => None,
        n if n <= crate::smp::cpus() as u64 => Some(n as usize - 1),
        _ => return Err(Error::InvalidArgs),
    };
    check_start(a[1], a[2], priority)?;
    check_buffer(a[6])?;
    let notice = notify_priority_arg(a[8], a[7] != 0)?;
    let target = lookup(thread, a[0], Rights::MANAGE, Object::process)?;
    let exit = match a[7] {
        0 => None,
        h => Some(notify_channel(thread, h)?),
    };
    // SAFETY: the handle holds the target process.
    let target_ceiling = unsafe { target.as_ref() }.ceiling();
    under_ceilings(priority, &[target_ceiling, caller_ceiling(thread)])?;
    ordinary_is_round_robin(policy, target_ceiling, caller_ceiling(thread))?;
    under_ceilings(notice, &[caller_ceiling(thread)])?;
    // The CPU: an explicit one outside the CPU mask of the target is a
    // ceiling like the others; the default is the caller's CPU when the
    // mask has it, otherwise the lowest CPU of the mask (spec 8). The
    // mask never changes, so every thread of the process stays inside it.
    let mask = process::cpus(target);
    let cpu = match cpu {
        Some(c) if mask & (1 << c) == 0 => return Err(Error::AccessDenied),
        Some(c) => Some(c),
        None if mask & (1 << crate::arch::cpu::this().index()) != 0 => None,
        None => Some(mask.trailing_zeros() as usize),
    };
    process::check_alive(target)?;
    if let Some((c, _)) = exit
        && channel::is_closed(c)
    {
        return Err(Error::PeerClosed);
    }
    let buffer = a[6] as usize;
    if process::translate(target, buffer).is_some() || process::in_mapping(target, buffer) {
        return Err(Error::InvalidArgs);
    }
    // The caller's table first: it needs no allocation, and the call would
    // insert the new thread's handle there last (spec 11).
    process::handle_room(caller(thread))?;
    let exit = exit.map(|(c, label)| (c, label, notice));
    let (entry, stack) = (a[1] as usize, a[2] as usize);
    let t = thread::create_with_exit(target, entry, stack, a[3], priority, policy, exit)?;
    if let Some(cpu) = cpu {
        thread::set_cpu(t, cpu);
    }
    let h = thread::give_buffer(t, buffer)
        .and_then(|()| process::insert_handle(caller(thread), Object::Thread(t), OWNER_RIGHTS));
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the thread, and without it the thread is queued for
    // cleanup and goes with its buffer.
    unsafe { thread::release(t, cause(thread)) };
    Ok(Values::new(&[h?.0]))
}

/// No FIFO thread for a process of the ordinary ceiling or by one
/// (kcore::args::policy_under_ceilings). `break-fifo-ordinary` leaves the
/// check out.
fn ordinary_is_round_robin(policy: Policy, target: u8, caller: u8) -> Result<(), Error> {
    if cfg!(feature = "break-fifo-ordinary") {
        return Ok(());
    }
    policy_under_ceilings(policy, &[target, caller])
}

/// thread_start(x0 thread with MANAGE): the stopped thread becomes ready
/// at the tail of its level; above the caller, it runs before the call
/// returns. BAD_STATE for a thread that started before or whose process
/// has ended.
#[inline(never)]
pub(super) fn thread_start(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let t = lookup(thread, a[0], Rights::MANAGE, Object::thread)?;
    thread::start(t)?;
    Ok(Values::none())
}

/// thread_exit(): the caller ends; the last started thread of a process
/// ends the process with code 0. Never returns.
pub(super) fn thread_exit(thread: NonNull<Thread>, section: Section) -> ! {
    // SAFETY: the running thread made the call and is not used afterwards.
    unsafe { thread::exit(thread) };
    record_call(Call::ThreadExit.number());
    sched::resume_from(section)
}

/// thread_set_priority(x0 thread with MANAGE, x1 priority 1-63, x2
/// policy, with abi::POLICY_TAIL in bit 8 for the tail of the new level):
/// the thread's base priority and policy change. The priority is
/// no higher than the ceiling of the thread's process nor than the
/// caller's (ACCESS_DENIED), and the policy is not FIFO under a ceiling of
/// the ordinary level or below (ACCESS_DENIED): a handle to another process's thread does not
/// lift the thread above the caller's own ceiling. BAD_STATE for a thread
/// that ended. The thread moves by the rules of `pthread_setschedprio`; a
/// thread raised above the caller runs before the call returns, and so
/// does a thread the caller lowered itself below.
#[inline(never)]
pub(super) fn thread_set_priority(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let priority = priority_arg(a[1])?;
    let (policy, tail) = policy_tail_arg(a[2])?;
    let target = lookup(thread, a[0], Rights::MANAGE, Object::thread)?;
    // SAFETY: the handle holds the target thread, which holds its process.
    let target_ceiling = unsafe { target.as_ref().process().as_ref() }.ceiling();
    under_ceilings(priority, &[target_ceiling, caller_ceiling(thread)])?;
    ordinary_is_round_robin(policy, target_ceiling, caller_ceiling(thread))?;
    sched::set_priority(target, priority, policy, tail)?;
    Ok(Values::none())
}

/// thread_interrupt(x0 thread with MANAGE): withdraw its current send or
/// receive and wake it with INTERRUPTED. BAD_STATE for any thread without
/// such a wait, a thread that waits for the reply to an accepted request
/// included, whose reply comes once (spec 6.1). Stopped, runnable, ended
/// and long-call threads are unaffected.
#[inline(never)]
pub(super) fn thread_interrupt(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let target = lookup(thread, a[0], Rights::MANAGE, Object::thread)?;
    // SAFETY: the caller's handle holds the target through interruption.
    unsafe { sched::interrupt(target, cause(thread)) }?;
    Ok(Values::none())
}

/// yield(): the caller goes to the tail of its level with a new quantum,
/// and the next thread of that level runs; alone there, the caller goes on
/// at once. Lower levels never run through yield.
pub(super) fn yield_now() -> Result<Values, Error> {
    sched::yield_running();
    Ok(Values::none())
}
