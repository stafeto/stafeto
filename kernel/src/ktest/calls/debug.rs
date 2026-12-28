// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The debug sessions (crate::debug): the checks of the calls, the gate with
//! its bits and the thread that runs alone, the faults and the exit that the
//! holder passes, and every way a session lets its process go.

mod patch;
pub use patch::*;

use super::*;
use crate::debug;
use abi::ThreadState;
use abi::{
    DEBUG_BIT_ENDED, DEBUG_BIT_STOPPED, DEBUG_EVENT_ENDED, DEBUG_EVENT_FAULT, DEBUG_EVENT_NONE,
    DEBUG_EVENT_PROCESS_EXIT, DEBUG_EVENT_THREAD_EXIT, DEBUG_ONLY, DEBUG_PASS, DEBUG_RESUME,
    DEBUG_RUNNING, DEBUG_STOP, DEBUG_STOPPED, DEBUG_STOPPING, DebugEvent, PROCESS_RIGHTS,
    SESSION_RIGHTS,
};

/// The priority of the sessions' notifications and of the started threads.
const LEVEL: u8 = 10;
/// ESR of a BRK from EL0 with immediate 1, and of a data abort.
const BRK: u64 = 0xF200_0001;
const DATA_ABORT: u64 = 0x9200_0046;

const ATTACH: u16 = Call::DebugAttach.number();
const CONTROL: u16 = Call::DebugControl.number();

/// A debugger, a target with a started thread, and the channel the session
/// notifies.
struct Fixture {
    holder: Caller,
    target: Caller,
    session: Handle,
    channel: Handle,
}

impl Fixture {
    fn new() -> Result<Fixture, &'static str> {
        let holder = Caller::new()?;
        let target = Caller::new()?;
        let p = holder.insert(Object::Process(target.process), Rights::DEBUG)?;
        let channel = holder.created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
        let session = holder.created(ATTACH, &[p.0, channel.0, LEVEL.into(), 0, 0])?;
        holder.close(p)?;
        Ok(Fixture {
            holder,
            target,
            session,
            channel,
        })
    }

    fn control(&self, action: u64, thread: u64, flags: u64) -> Result<(), &'static str> {
        self.holder
            .succeeds_waiting(CONTROL, &[self.session.0, action, thread, flags, 0], &[])
    }

    fn stop(&self) -> Result<(), &'static str> {
        self.control(DEBUG_STOP, 0, 0)
    }

    fn resume(&self) -> Result<(), &'static str> {
        self.control(DEBUG_RESUME, 0, 0)
    }

    fn event(&self) -> Result<DebugEvent, &'static str> {
        let got = self.holder.call(
            Call::ObjectInfo.number(),
            &[self.session.0, abi::INFO_DEBUG_EVENT, 0],
        );
        check(got[0] == 0, "DEBUG_EVENT failed")?;
        Ok(DebugEvent::from_words([
            got[1], got[2], got[3], got[4], got[5], got[6],
        ]))
    }

    /// The bits of the session's notification, taken without waiting: 0 for
    /// none.
    fn notified(&self) -> Result<u64, &'static str> {
        let got = self
            .holder
            .call(Call::Receive.number(), &[self.channel.0, abi::NO_WAIT]);
        match Error::from_code(got[0]) {
            None => {
                check(
                    got[1] >> abi::SOURCE_SHIFT & 0xF == 7,
                    "the notification does not name a debug session",
                )?;
                Ok(got[2])
            }
            Some(Error::WouldBlock) => Ok(0),
            Some(_) => Err("receive failed"),
        }
    }

    fn number(&self) -> u64 {
        u64::from(thread::number(self.target.thread))
    }

    /// Starts the target's thread and lets the scheduler park it at the gate
    /// (`park_selected`), as the way out of the kernel does.
    fn start_and_park(&self) -> Result<(), &'static str> {
        thread::start(self.target.thread).map_err(|_| "the target did not start")?;
        check(park_one()?, "the target did not park at the gate")
    }

    fn state(&self) -> ThreadState {
        thread::info(self.target.thread).0.state
    }

    fn release(self) {
        let _ = self.holder.close(self.session);
        let _ = self.holder.close(self.channel);
        self.holder.release();
        release_target(self.target);
    }
}

/// Parks the thread the scheduler would run next, if its process is gated.
fn park_one() -> Result<bool, &'static str> {
    let section = crate::obj::lock();
    let parked = sched::locked(|k| {
        // SAFETY: the scheduler owns its threads.
        let kcore::sched::Decision::Run(t) = (unsafe { k.s.pick(timer::now(), None) }) else {
            return false;
        };
        process::park_selected(t, k)
    });
    drop(section);
    Ok(parked)
}

/// Ends the process of `target`, so that no thread a test started stays in
/// the scheduler, and releases it.
fn release_target(target: Caller) {
    if process::check_alive(target.process).is_ok() {
        // SAFETY: the test holds its target.
        unsafe { process::end(target.process, ProcessState::Killed, CAUSE) };
    }
    cleanup::drain();
    target.release();
}

/// Runs `body` with a fresh fixture and checks that no session is left.
fn with_fixture(
    body: impl FnOnce(&Fixture) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let sessions = debug::in_use();
    let f = Fixture::new()?;
    let result = body(&f);
    f.release();
    check(
        result.is_err() || debug::in_use() == sessions,
        "a session did not go",
    )?;
    result
}

/// debug_attach and debug_control check their arguments in the order of
/// spec 11, and the rights of the handles they give.
pub fn debug_calls_check_their_arguments(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let target = Caller::new()?;
        let other = Caller::new()?;
        let result = attach_cases(c, &target, &other);
        target.release();
        other.release();
        result
    })
}

fn attach_cases(c: &Caller, target: &Caller, other: &Caller) -> Result<(), &'static str> {
    let p = c.insert(Object::Process(target.process), Rights::DEBUG)?;
    let managed = c.insert(Object::Process(target.process), Rights::MANAGE)?;
    let own = c.insert(Object::Process(c.process), Rights::DEBUG)?;
    let ch = c.created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
    let deaf = c.insert(
        Object::Channel(channel_of(c, ch)?),
        Rights::DUPLICATE | Rights::TRANSFER,
    )?;
    // The reserved flag of the dumps is refused like any other until it
    // is built.
    let last = [p.0, ch.0, LEVEL.into(), abi::DEBUG_LAST, 0];
    c.fails(ATTACH, &last, Error::InvalidArgs)?;
    c.fails(
        ATTACH,
        &[p.0, ch.0, LEVEL.into(), 0, ch.0],
        Error::WrongType,
    )?;
    c.fails(ATTACH, &[p.0, ch.0, 0, 0, 0], Error::InvalidArgs)?;
    c.fails(ATTACH, &[0, ch.0, LEVEL.into(), 0, 0], Error::BadHandle)?;
    c.fails(ATTACH, &[ch.0, ch.0, LEVEL.into(), 0, 0], Error::WrongType)?;
    c.fails(
        ATTACH,
        &[managed.0, ch.0, LEVEL.into(), 0, 0],
        Error::AccessDenied,
    )?;
    c.fails(ATTACH, &[p.0, p.0, LEVEL.into(), 0, 0], Error::WrongType)?;
    c.fails(
        ATTACH,
        &[p.0, deaf.0, LEVEL.into(), 0, 0],
        Error::AccessDenied,
    )?;
    c.fails(
        ATTACH,
        &[own.0, ch.0, LEVEL.into(), 0, 0],
        Error::AccessDenied,
    )?;
    let low = Caller::with_ceiling(20)?;
    let lp = low.insert(Object::Process(target.process), Rights::DEBUG)?;
    let lch = low.created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
    let above = low.fails(ATTACH, &[lp.0, lch.0, 21, 0, 0], Error::AccessDenied);
    low.release();
    above?;
    process::set_init(other.process);
    let init = c.insert(Object::Process(other.process), Rights::DEBUG)?;
    let denied = c.fails(
        ATTACH,
        &[init.0, ch.0, LEVEL.into(), 0, 0],
        Error::AccessDenied,
    );
    process::clear_init(other.process);
    denied?;
    let s = c.created(ATTACH, &[p.0, ch.0, LEVEL.into(), 0, 0])?;
    check(
        // SAFETY: the caller holds its process.
        unsafe { c.process.as_ref() }
            .lookup(s, SESSION_RIGHTS, Object::debug)
            .is_ok()
            // SAFETY: as above.
            && unsafe { c.process.as_ref() }
                .lookup(s, Rights::DUPLICATE, Object::debug)
                .is_err(),
        "the handle of a session does not carry SESSION_RIGHTS alone",
    )?;
    // The kinds of object_info of a session ask for MANAGE.
    {
        // SAFETY: the caller holds its process, which holds the session.
        let session = unsafe { c.process.as_ref() }
            .lookup(s, SESSION_RIGHTS, Object::debug)
            .map_err(|_| "the handle does not name a session")?;
        let passing = c.insert(Object::Debug(session), Rights::TRANSFER)?;
        let info = Call::ObjectInfo.number();
        for kind in [
            abi::INFO_DEBUG_EVENT,
            abi::INFO_DEBUG_THREAD,
            abi::INFO_DEBUG_MAPPING,
        ] {
            c.fails(info, &[passing.0, kind, 0], Error::AccessDenied)?;
            check(
                c.call(info, &[s.0, kind, 0])[0] == 0,
                "a session's kind failed with SESSION_RIGHTS",
            )?;
        }
        c.close(passing)?;
    }
    c.fails(ATTACH, &[p.0, ch.0, LEVEL.into(), 0, 0], Error::BadState)?;
    for (action, thread, flags) in [
        (0, 0, 0),
        (3, 0, 0),
        (DEBUG_STOP, 1, 0),
        (DEBUG_STOP, 0, DEBUG_ONLY),
        (DEBUG_RESUME, 0, 4),
        (DEBUG_RESUME, 0, DEBUG_ONLY),
        (DEBUG_RESUME, 0, DEBUG_PASS),
        (DEBUG_RESUME, 1, 0),
    ] {
        c.fails(
            CONTROL,
            &[s.0, action, thread, flags, 0],
            Error::InvalidArgs,
        )?;
    }
    c.fails(CONTROL, &[s.0, DEBUG_STOP, 0, 0, 1], Error::InvalidArgs)?;
    c.fails(CONTROL, &[p.0, DEBUG_STOP, 0, 0, 0], Error::WrongType)?;
    c.fails(
        CONTROL,
        &[s.0, DEBUG_RESUME, 1000, DEBUG_ONLY, 0],
        Error::BadState,
    )?;
    // Running: ONLY needs a stopped process.
    let n = u64::from(thread::number(target.thread));
    c.fails(
        CONTROL,
        &[s.0, DEBUG_RESUME, n, DEBUG_ONLY, 0],
        Error::BadState,
    )?;
    // PASS needs an event of the thread.
    c.fails(
        CONTROL,
        &[s.0, DEBUG_RESUME, n, DEBUG_PASS, 0],
        Error::BadState,
    )?;
    c.close(s)?;
    // Closed: the process takes a session again.
    let s = c.created(ATTACH, &[p.0, ch.0, LEVEL.into(), 0, 0])?;
    // SAFETY: the handles and the test hold the target.
    unsafe { process::end(target.process, ProcessState::Killed, CAUSE) };
    c.fails(CONTROL, &[s.0, DEBUG_STOP, 0, 0, 0], Error::BadState)?;
    c.fails(CONTROL, &[s.0, DEBUG_RESUME, 0, 0, 0], Error::BadState)?;
    c.close(s)?;
    c.fails(ATTACH, &[p.0, ch.0, LEVEL.into(), 0, 0], Error::BadState)?;
    for h in [p, managed, own, ch, deaf, init] {
        c.close(h)?;
    }
    child_rights(c)
}

/// The handle process_create gives carries PROCESS_RIGHTS, DEBUG among them.
fn child_rights(c: &Caller) -> Result<(), &'static str> {
    let child = c.created(
        Call::ProcessCreate.number(),
        &[64 * 1024, 16, 10, 0, 0, 0, 0, 0, 0],
    )?;
    // SAFETY: the caller holds its process.
    let found = unsafe { c.process.as_ref() }.lookup(child, PROCESS_RIGHTS, Object::process);
    check(
        found.is_ok(),
        "a child's handle does not carry PROCESS_RIGHTS",
    )?;
    c.close(child)
}

/// STOP asks the CPUs of the process's mask alone: the others get no
/// interrupt, no wait and no mark (spec 7.7).
pub fn debug_stop_waits_for_the_mask_alone(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() < 3 {
        return Err(crate::ktest::NEEDS_THREE_CPUS);
    }
    with_caller(|c| {
        let ch = c.created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
        let child = c.created(
            Call::ProcessCreate.number(),
            &[64 * 1024, 16, 10, 0, 0, 0, 0, 0, 0b11],
        )?;
        let s = c.created(ATTACH, &[child.0, ch.0, LEVEL.into(), 0, 0])?;
        let count = |a: &[core::sync::atomic::AtomicU32; arch::cpu::MAX_CPUS], cpu: usize| {
            a[cpu].load(core::sync::atomic::Ordering::Relaxed)
        };
        use crate::qsbr::counts::{MARKS, RAISED, RINGS};
        let before: [[u32; 3]; arch::cpu::MAX_CPUS] =
            core::array::from_fn(|i| [count(&RINGS, i), count(&RAISED, i), count(&MARKS, i)]);
        let first = c.call(CONTROL, &[s.0, DEBUG_STOP, 0, 0, 0]);
        let waits = matches!(
            thread::long(c.thread),
            Some(Long::DebugStop { cpus: 0b10, .. })
        );
        check(waits, "STOP did not wait for the other CPU of the mask")?;
        let until = timer::now() + 2 * timer::frequency();
        let mut got = first;
        while thread::long(c.thread).is_some() && timer::now() < until {
            crate::qsbr::mark();
            got = c.again(CONTROL);
        }
        check(
            thread::long(c.thread).is_none() && got[0] == 0,
            "STOP did not end",
        )?;
        check(
            count(&RAISED, 1) == before[1][1] + 1,
            "the CPU of the mask was not asked",
        )?;
        for (cpu, was) in before.iter().enumerate().take(crate::smp::cpus()).skip(2) {
            check(
                [count(&RINGS, cpu), count(&RAISED, cpu), count(&MARKS, cpu)] == *was,
                "a CPU outside the mask was interrupted, waited for or marked",
            )?;
        }
        c.close(s)?;
        c.close(child)?;
        c.close(ch)
    })
}

/// STOP parks the threads that reach the gate, RESUME lets all go, ONLY
/// lets one run, whose end gives an event, and the end of the process beats
/// ONLY.
pub fn debug_gate_stops_and_lets_one_thread_run(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        let n = f.number();
        f.stop()?;
        check(
            f.event()?.state == DEBUG_STOPPED,
            "the process does not stand after STOP",
        )?;
        f.stop()?;
        f.start_and_park()?;
        check(f.state() == ThreadState::Parked, "the thread is not parked")?;
        f.resume()?;
        cleanup::drain();
        check(
            f.state() == ThreadState::Ready,
            "RESUME did not let the thread go",
        )?;
        check(
            f.event()?.state == DEBUG_RUNNING,
            "the process does not run after RESUME",
        )?;
        f.stop()?;
        check(park_one()?, "the thread did not park again")?;
        f.control(DEBUG_RESUME, n, DEBUG_ONLY)?;
        check(
            f.state() == ThreadState::Ready && !park_one()?,
            "ONLY did not let the thread run alone",
        )?;
        // STOP takes it back.
        f.stop()?;
        check(park_one()?, "STOP did not stop the thread that ran alone")?;
        f.control(DEBUG_RESUME, n, DEBUG_ONLY)?;
        // Its end gives an event, and the gate stays up.
        // SAFETY: the thread is the test's and does not run.
        unsafe { thread::exit(f.target.thread) };
        cleanup::drain();
        Ok(())
    })?;
    only_ends(false)?;
    only_ends(true)
}

/// A thread that runs alone, and then ends (`kill` false: thread_exit gives
/// an event) or its process ends (`kill`: it stops at the gate).
fn only_ends(kill: bool) -> Result<(), &'static str> {
    with_fixture(|f| {
        let n = f.number();
        f.stop()?;
        f.start_and_park()?;
        f.control(DEBUG_RESUME, n, DEBUG_ONLY)?;
        check(!park_one()?, "the thread does not run alone")?;
        if kill {
            // A second thread keeps the process alive through the check.
            // SAFETY: the handle of the test holds the target.
            unsafe { process::end(f.target.process, ProcessState::Killed, CAUSE) };
            check(
                process::gated_thread(f.target.thread),
                "a thread that runs alone passes the gate of a process that ends",
            )?;
            cleanup::drain();
            check(
                f.event()?.kind == DEBUG_EVENT_ENDED,
                "the end of the process is no event",
            )?;
            check(
                f.notified()? & DEBUG_BIT_ENDED != 0,
                "the holder was not told of the end",
            )?;
        } else {
            // Above the thread that runs alone, so that the scheduler picks it.
            let other = thread::create(
                f.target.process,
                USER_VA,
                USER_VA,
                0,
                LEVEL + 1,
                Policy::Fifo,
            )
            .map_err(|_| "no second thread")?;
            thread::start(other).map_err(|_| "the second thread did not start")?;
            check(park_one()?, "the second thread did not park")?;
            // SAFETY: the thread is the test's and does not run.
            unsafe { thread::exit(f.target.thread) };
            let event = f.event()?;
            check(
                event.kind == DEBUG_EVENT_THREAD_EXIT && event.thread == n,
                "the end of the thread that ran alone is no event",
            )?;
            check(
                f.notified()? & DEBUG_BIT_STOPPED != 0,
                "the holder was not told of the event",
            )?;
            // SAFETY: the test's reference goes.
            unsafe { thread::release(other, CAUSE) };
            // SAFETY: the handle of the test holds the target.
            unsafe { process::end(f.target.process, ProcessState::Killed, CAUSE) };
        }
        cleanup::drain();
        Ok(())
    })
}

/// SIGSTOP (SUSPENDED) and the debugger hold the process on their own bits:
/// the process runs when both are lifted, in either order.
pub fn debug_and_suspension_lift_in_either_order(_: &Boot) -> Result<(), &'static str> {
    for debugger_first in [false, true] {
        with_fixture(|f| {
            f.stop()?;
            process::control(f.target.process, true, CAUSE).map_err(|_| "no suspension")?;
            f.start_and_park()?;
            if debugger_first {
                f.resume()?;
            } else {
                process::control(f.target.process, false, CAUSE).map_err(|_| "no resume")?;
            }
            cleanup::drain();
            check(
                f.state() == ThreadState::Parked,
                "one bit lifted both stops",
            )?;
            if debugger_first {
                process::control(f.target.process, false, CAUSE).map_err(|_| "no resume")?;
            } else {
                f.resume()?;
            }
            cleanup::drain();
            check(
                f.state() == ThreadState::Ready,
                "both bits lifted and the thread did not go",
            )
        })?;
    }
    // ONLY under SIGSTOP: the thread goes once SIGCONT lifts its bit.
    with_fixture(|f| {
        f.stop()?;
        f.start_and_park()?;
        process::control(f.target.process, true, CAUSE).map_err(|_| "no suspension")?;
        f.control(DEBUG_RESUME, f.number(), DEBUG_ONLY)?;
        check(f.state() == ThreadState::Parked, "ONLY beat the suspension")?;
        process::control(f.target.process, false, CAUSE).map_err(|_| "no resume")?;
        cleanup::drain();
        check(
            f.state() == ThreadState::Ready,
            "the thread that runs alone did not go with SIGCONT",
        )
    })
}

/// Closing the session, or the end of the process that holds it, lets the
/// process go from every state: running, stopping, stopped, with a thread
/// alone and with an event.
pub fn debug_close_lets_the_process_go(_: &Boot) -> Result<(), &'static str> {
    for case in 0..5 {
        for holder_dies in [false, true] {
            close_case(case, holder_dies)?;
        }
    }
    Ok(())
}

fn close_case(case: u32, holder_dies: bool) -> Result<(), &'static str> {
    let sessions = debug::in_use();
    let f = Fixture::new()?;
    let result = (|| {
        thread::start(f.target.thread).map_err(|_| "the target did not start")?;
        match case {
            // Running: nothing to undo.
            0 => {}
            // Stopping: a fault raised the gate, and no STOP waited.
            1 => check(
                debug::fault(f.target.thread, BRK, 0, USER_VA as u64),
                "the fault was not taken",
            )?,
            2 => f.stop()?,
            // A thread alone.
            3 => {
                f.stop()?;
                check(park_one()?, "the thread did not park")?;
                f.control(DEBUG_RESUME, f.number(), DEBUG_ONLY)?;
            }
            // An event that waits.
            _ => {
                f.stop()?;
                check(
                    debug::fault(f.target.thread, BRK, 0, USER_VA as u64),
                    "the fault was not taken",
                )?;
            }
        }
        if case == 1 || case == 2 || case == 4 {
            check(park_one()?, "the thread did not park")?;
        }
        if case == 1 {
            check(
                f.event()?.state == DEBUG_STOPPING,
                "a fault does not leave the process stopping",
            )?;
        }
        if holder_dies {
            // SAFETY: the test holds its caller.
            unsafe { process::end(f.holder.process, ProcessState::Killed, CAUSE) };
        } else {
            f.holder.close(f.session)?;
        }
        cleanup::drain();
        check(
            f.state() == ThreadState::Ready || f.state() == ThreadState::Running,
            "the thread stayed stopped after the session went",
        )?;
        check(
            !process::gated_thread(f.target.thread),
            "the gate stayed up after the session went",
        )
    })();
    // The notification the channel still holds goes with the channel.
    f.holder.release();
    release_target(f.target);
    check(
        result.is_err() || debug::in_use() == sessions,
        "the session did not go",
    )?;
    result
}

/// A fault gives one event with the thread, ESR, FAR and PC. A second fault
/// while it waits only stops the thread; PASS lets exactly the event's fault
/// through, once; a call, a STOP and another PC erase it.
pub fn debug_faults_give_events_and_pass_exactly_once(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        let t = f.target.thread;
        let n = f.number();
        let second = thread::create(f.target.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
            .map_err(|_| "no second thread")?;
        let result = fault_cases(f, t, second, n);
        // SAFETY: the test's reference goes.
        unsafe { thread::release(second, CAUSE) };
        result
    })
}

fn fault_cases(
    f: &Fixture,
    t: NonNull<Thread>,
    second: NonNull<Thread>,
    n: u64,
) -> Result<(), &'static str> {
    let pc = USER_VA as u64 + 8;
    let far = 0x1234;
    check(
        debug::fault(t, DATA_ABORT, far, pc),
        "the fault was not taken",
    )?;
    let want = DebugEvent {
        kind: DEBUG_EVENT_FAULT,
        thread: n,
        syndrome: DATA_ABORT,
        address: far,
        pc,
        state: DEBUG_STOPPING,
    };
    check(f.event()? == want, "the event of the fault is wrong")?;
    check(
        f.notified()? == DEBUG_BIT_STOPPED,
        "the holder was not told of the fault",
    )?;
    check(f.notified()? == 0, "the fault was told twice")?;
    check(
        debug::fault(second, BRK, 0, pc + 4) && f.event()? == want,
        "a second fault took the place of the first",
    )?;
    f.resume()?;
    check(
        f.event()?.kind == DEBUG_EVENT_NONE,
        "RESUME did not clear the event",
    )?;
    // The second thread faults again after the RESUME: a second event.
    check(debug::fault(second, BRK, 0, pc + 4), "not taken")?;
    let m = u64::from(thread::number(second));
    check(
        f.event()?.thread == m && f.notified()? == DEBUG_BIT_STOPPED,
        "no second event",
    )?;
    f.resume()?;
    check(debug::fault(t, BRK, 0, pc), "not taken")?;
    f.stop()?;
    f.control(DEBUG_RESUME, n, DEBUG_PASS)?;
    check(
        !debug::fault(t, BRK, 0, pc),
        "PASS did not let the fault go the usual way",
    )?;
    check(
        debug::fault(t, BRK, 0, pc),
        "PASS let a second fault through",
    )?;
    f.resume()?;
    // Another PC or another class of exception is another fault.
    for (syndrome, at) in [(BRK, pc + 4), (DATA_ABORT, pc)] {
        check(debug::fault(t, BRK, 0, pc), "not taken")?;
        f.control(DEBUG_RESUME, n, DEBUG_PASS)?;
        check(
            debug::fault(t, syndrome, 0, at),
            "PASS let another fault through",
        )?;
        f.resume()?;
    }
    // A STOP erases it.
    check(debug::fault(t, BRK, 0, pc), "not taken")?;
    f.control(DEBUG_RESUME, n, DEBUG_PASS)?;
    f.stop()?;
    check(debug::fault(t, BRK, 0, pc), "PASS outlived a STOP")?;
    f.resume()?;
    // A call of the thread erases it: the call starts over, and runs on its
    // next entry.
    check(debug::fault(t, BRK, 0, pc), "not taken")?;
    f.control(DEBUG_RESUME, n, DEBUG_PASS)?;
    f.target.call(Call::HandleClose.number(), &[0]);
    check(
        f.target.again(Call::HandleClose.number())[0] == Error::BadHandle.code(),
        "the call that erased the PASS did not run",
    )?;
    check(debug::fault(t, BRK, 0, pc), "PASS outlived a call")?;
    f.resume()
}

/// process_exit of a debugged process stops it with the code; PASS lets it
/// end.
pub fn debug_holds_a_process_at_its_exit(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        let t = f.target.thread;
        let n = f.number();
        let held = |code| {
            let _section = crate::obj::lock();
            debug::holds_exit(t, code)
        };
        check(held(7), "the debugger did not hold the exit")?;
        let event = f.event()?;
        check(
            event.kind == DEBUG_EVENT_PROCESS_EXIT && event.thread == n && event.syndrome == 7,
            "the event of the exit is wrong",
        )?;
        f.resume()?;
        check(held(7), "a plain RESUME let the process end")?;
        f.control(DEBUG_RESUME, n, DEBUG_PASS)?;
        check(!held(7), "PASS did not let the process end")
    })
}

/// The budget of the next two tests, 100 us for each 1 ms at 62.5 MHz.
const BUDGET_C: u64 = 6_250;

/// A thread whose budget ran out stops and goes like any other: it stays at
/// the gate when its replenishment comes due, and runs at its own level
/// once the budget is back.
pub fn debug_stop_and_resume_with_an_empty_budget(_: &Boot) -> Result<(), &'static str> {
    for replenished_while_stopped in [false, true] {
        let budgets = crate::budget::in_use();
        let mut made = None;
        let result = with_fixture(|f| {
            let t = f.target.thread;
            let b = crate::budget::create(f.target.process, 0, BUDGET_C, 10 * BUDGET_C, 1, 4, None)
                .map_err(|_| "no budget")?;
            made = Some(b);
            crate::budget::bind(t, b).map_err(|_| "the budget did not bind")?;
            // One time for the activation and the stint: the replenishment
            // stays ahead of the tick below however long the host stops
            // this CPU.
            let base = timer::now();
            thread::start_at(t, base).map_err(|_| "the target did not start")?;
            pick_at(t, base)?;
            // SAFETY: the scheduler's threads are alive.
            sched::locked(|k| unsafe { k.s.tick(base + 4 * BUDGET_C) });
            check(is_demoted(t), "the budget did not run out")?;
            f.stop()?;
            check(park_one()?, "the thread with no budget did not stop")?;
            // Spins past the replenishment and fires it.
            let replenish = || {
                if let Some(due) = crate::budget::entry_deadline(b) {
                    spin(due.saturating_sub(timer::now()) + BUDGET_C);
                    timers::fire_at(level_of_entry(b), timer::now());
                }
            };
            if replenished_while_stopped {
                replenish();
                check(!is_demoted(t), "the replenishment did not come")?;
                check(
                    f.state() == ThreadState::Parked,
                    "a replenishment let a stopped thread go",
                )?;
            }
            f.resume()?;
            cleanup::drain();
            check(
                f.state() == ThreadState::Ready,
                "RESUME did not let the thread with a budget go",
            )?;
            replenish();
            check(
                !is_demoted(t) && level_of(t) == LEVEL,
                "the thread did not come back to its level",
            )
        });
        if let Some(b) = made {
            // SAFETY: the test's reference goes.
            unsafe { crate::budget::release(b, CAUSE) };
        }
        cleanup::drain();
        timer::disarm();
        result?;
        check(
            crate::budget::in_use() == budgets,
            "a budget of the test stayed",
        )?;
    }
    Ok(())
}

/// The budget of a client is replenished while the service that works on its
/// request is stopped by a debugger: the client comes back to its level and
/// the service takes it and stays stopped, and RESUME lets it go at that
/// level.
pub fn debug_a_stopped_service_stays_stopped_as_its_client_is_replenished(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(false, |h, _| {
        server_waits(h)?;
        with_spent_client(h, 40, |t, b| {
            send_taken(h, t)?;
            check(
                is_demoted(t) && level_of(h.r) == 5,
                "the budget of the client did not run out in its send",
            )?;
            let holder = Caller::new()?;
            let result = (|| {
                let p = holder.insert(Object::Process(h.service), Rights::DEBUG)?;
                let c = holder.created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
                let s = holder.created(ATTACH, &[p.0, c.0, LEVEL.into(), 0, 0])?;
                holder.succeeds_waiting(CONTROL, &[s.0, DEBUG_STOP, 0, 0, 0], &[])?;
                check(park_one()?, "the service did not stop")?;
                fire_replenishment(b)?;
                let state = || thread::info(h.r).0.state;
                check(
                    !is_demoted(t) && level_of(t) == 40,
                    "the replenishment did not give the waiting client its level",
                )?;
                check(
                    state() == ThreadState::Parked,
                    "the replenishment of its client let a stopped service go",
                )?;
                holder.succeeds_waiting(CONTROL, &[s.0, DEBUG_RESUME, 0, 0, 0], &[])?;
                cleanup::drain();
                check(
                    state() == ThreadState::Ready && level_of(h.r) == 40,
                    "the service did not go at the level of its client",
                )?;
                for handle in [s, c, p] {
                    holder.close(handle)?;
                }
                Ok(())
            })();
            holder.release();
            result
        })
    })
}

/// Opens a session on `p`, stops it, and returns the debugger with its
/// session.
fn stopped(p: NonNull<Process>) -> Result<(Caller, Handle, Handle), &'static str> {
    let holder = Caller::new()?;
    let target = holder.insert(Object::Process(p), Rights::DEBUG)?;
    let c = holder.created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
    let s = holder.created(ATTACH, &[target.0, c.0, LEVEL.into(), 0, 0])?;
    holder.close(target)?;
    holder.succeeds_waiting(CONTROL, &[s.0, DEBUG_STOP, 0, 0, 0], &[])?;
    Ok((holder, s, c))
}

/// RESUME of the session `s`, which goes with its channel `c`.
fn resumed(holder: Caller, s: Handle, c: Handle) -> Result<(), &'static str> {
    holder.succeeds_waiting(CONTROL, &[s.0, DEBUG_RESUME, 0, 0, 0], &[])?;
    cleanup::drain();
    holder.close(s)?;
    holder.close(c)?;
    holder.release();
    Ok(())
}

/// `t`, woken while its process stands, stops at the gate with what woke it
/// in its registers; the caller has put it ahead of the test's other
/// threads.
fn parks(t: NonNull<Thread>) -> Result<(), &'static str> {
    check(park_one()?, "the woken thread did not stop")?;
    check(
        thread::info(t).0.state == ThreadState::Parked,
        "another thread stopped at the gate",
    )
}

/// A thread of a stopped process that waits for a reply or in send gets its
/// reply once, and one that waits in receive its message once: each stops at
/// the gate as it wakes, and RESUME lets it go with the registers it has.
pub fn debug_a_stopped_thread_gets_its_message_once(_: &Boot) -> Result<(), &'static str> {
    // The client waits for the reply to an accepted request.
    with_reply_wait(false, |w| {
        let (holder, s, c) = stopped(w.client)?;
        sched::set_priority(w.t, 40, Policy::Fifo, false).map_err(|_| "no priority 40")?;
        check(w.reply(w.r, w.token) == Ok(()), "the reply did not go")?;
        parks(w.t)?;
        resumed(holder, s, c)?;
        check(w.has_reply(w.t), "the reply did not come whole")?;
        check(w.reply(w.r, w.token).is_err(), "a second reply went")
    })?;
    // The client waits in send: no receiver has taken its request.
    with_reply_wait(false, |w| {
        let channel = owned_channel(w.service)?;
        let sender = running_at(w.client, 45)?;
        let sent = channel::send(
            sender,
            Via::Channel(channel),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(sent == Ok(None), "the request did not queue")?;
        let (holder, s, c) = stopped(w.client)?;
        sched::set_priority(sender, 50, Policy::Fifo, false).map_err(|_| "no priority 50")?;
        let receiver = running_at(w.service, 45)?;
        channel::receive(receiver, channel, true).map_err(|_| "the receive failed")?;
        // SAFETY: the test holds the receiver.
        let token = unsafe { receiver.as_ref() }.regs.x[11];
        check(w.reply(receiver, token) == Ok(()), "the reply did not go")?;
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(receiver, CAUSE);
            thread::release(receiver, CAUSE);
        }
        parks(sender)?;
        resumed(holder, s, c)?;
        check(w.has_reply(sender), "the reply did not come whole")?;
        // SAFETY: as above.
        unsafe {
            sched::exit(sender, CAUSE);
            thread::release(sender, CAUSE);
        }
        Ok(())
    })?;
    // A thread of the service waits in receive.
    with_reply_wait(false, |w| {
        let (holder, s, c) = stopped(w.service)?;
        sched::set_priority(w.spare, 50, Policy::Fifo, false).map_err(|_| "no priority 50")?;
        let sender = running_at(w.client, 45)?;
        let sent = channel::send(
            sender,
            Via::Channel(w.channel),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(
            sent == Ok(Some(w.spare)),
            "the receiver did not take the request",
        )?;
        // SAFETY: the test holds the receiver.
        let token = unsafe { w.spare.as_ref() }.regs.x[11];
        parks(w.spare)?;
        resumed(holder, s, c)?;
        check(
            thread::info(w.spare).0.state == ThreadState::Ready
                // SAFETY: as above.
                && unsafe { w.spare.as_ref() }.regs.x[11] == token,
            "the message did not stay with the receiver",
        )?;
        check(w.reply(w.spare, token) == Ok(()), "the reply did not go")?;
        check(w.reply(w.spare, token).is_err(), "a second reply went")?;
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(sender, CAUSE);
            thread::release(sender, CAUSE);
        }
        Ok(())
    })
}

/// A long call of a thread that stops between two portions goes on after
/// RESUME and ends once, with one object.
pub fn debug_a_long_call_goes_on_after_resume(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        let n = Call::MemCreate.number();
        let pages = 20 * PAGE_SIZE;
        with_interrupt_pending(|| {
            f.target.call(n, &[pages, 0]);
            check(
                thread::long(f.target.thread).is_some(),
                "mem_create did not stop after a portion",
            )?;
            f.stop()?;
            f.start_and_park()?;
            f.resume()?;
            cleanup::drain();
            check(
                f.state() == ThreadState::Ready,
                "RESUME did not let the thread go",
            )?;
            let mut got = [0; 10];
            let mut entries = 0;
            while thread::long(f.target.thread).is_some() && entries < 16 {
                got = f.target.again(n);
                entries += 1;
            }
            check(
                thread::long(f.target.thread).is_none() && got[0] == 0 && got[1] != 0,
                "the long call did not end with its object",
            )?;
            f.target.close(Handle(got[1]))
        })
    })
}

/// A process that holds the session of itself can neither stop nor resume.
pub fn debug_a_session_of_oneself_is_refused(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        // SAFETY: the holder's process holds the session.
        let session = unsafe { f.holder.process.as_ref() }
            .lookup(f.session, SESSION_RIGHTS, Object::debug)
            .map_err(|_| "the handle does not name a session")?;
        let own = f.target.insert(Object::Debug(session), SESSION_RIGHTS)?;
        for action in [DEBUG_STOP, DEBUG_RESUME] {
            f.target
                .fails(CONTROL, &[own.0, action, 0, 0, 0], Error::AccessDenied)?;
        }
        f.target.close(own)
    })
}

/// The event of an ended process says how it ended.
pub fn debug_the_end_of_a_process_is_told(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        // SAFETY: the test holds its target.
        unsafe { process::end(f.target.process, ProcessState::Killed, CAUSE) };
        cleanup::drain();
        let event = f.event()?;
        check(
            event.kind == abi::DEBUG_EVENT_ENDED
                && [event.thread, event.syndrome, event.address, event.pc]
                    == ProcessState::Killed.to_words(),
            "the event does not say that the process was killed",
        )
    })
}

/// Goes on with the STOP of each of `callers` until none of them waits.
fn end_stops(callers: &[&Caller]) -> Result<(), &'static str> {
    let until = timer::now() + 2 * timer::frequency();
    for c in callers {
        while thread::long(c.thread).is_some() && timer::now() < until {
            crate::qsbr::mark();
            c.again(CONTROL);
        }
        check(thread::long(c.thread).is_none(), "a STOP did not end")?;
        // SAFETY: the thread is the test's and never runs.
        let result = unsafe { c.thread.as_ref() }.regs.x[0];
        check(result == 0, "a STOP failed")?;
    }
    Ok(())
}

/// Two threads of holders stop one process at once: each STOP ends.
pub fn debug_two_stops_at_once_both_end(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        // SAFETY: the holder's process holds the session.
        let session = unsafe { f.holder.process.as_ref() }
            .lookup(f.session, SESSION_RIGHTS, Object::debug)
            .map_err(|_| "the handle does not name a session")?;
        let other = Caller::new()?;
        let result = (|| {
            let second = other.insert(Object::Debug(session), SESSION_RIGHTS)?;
            f.holder.call(CONTROL, &[f.session.0, DEBUG_STOP, 0, 0, 0]);
            other.call(CONTROL, &[second.0, DEBUG_STOP, 0, 0, 0]);
            end_stops(&[&f.holder, &other])?;
            check(
                f.event()?.state == DEBUG_STOPPED,
                "the process does not stand after two STOPs",
            )?;
            other.close(second)
        })();
        other.release();
        result
    })
}

/// A STOP whose CPU does not answer in time ends in WOULD_BLOCK, and the session
/// goes on: another STOP stands the process.
pub fn debug_a_stop_that_waits_too_long_ends_in_an_error(_: &Boot) -> Result<(), &'static str> {
    // The last CPU the kernel could have: a CPU that did not start passes no
    // epoch, and one that sleeps passes every one.
    let absent = arch::cpu::MAX_CPUS - 1;
    if crate::smp::cpus() < 2 {
        return Err(crate::ktest::NEEDS_TWO_CPUS);
    }
    if crate::smp::cpus() > absent {
        return Err(crate::ktest::NEEDS_A_CPU_NUMBER);
    }
    with_fixture(|f| {
        f.holder.call(CONTROL, &[f.session.0, DEBUG_STOP, 0, 0, 0]);
        check(
            matches!(thread::long(f.holder.thread), Some(Long::DebugStop { .. })),
            "STOP did not wait",
        )?;
        // SAFETY: the holder's process holds the session.
        let session = unsafe { f.holder.process.as_ref() }
            .lookup(f.session, SESSION_RIGHTS, Object::debug)
            .map_err(|_| "the handle does not name a session")?;
        debug::age_wait(session);
        thread::end_long(f.holder.thread);
        thread::begin_long(
            f.holder.thread,
            Long::DebugStop {
                session,
                cpus: 1 << absent,
            },
        );
        let got = f.holder.again(CONTROL);
        check(
            thread::long(f.holder.thread).is_none() && got[0] == Error::WouldBlock.code(),
            "a STOP past its limit did not end in WOULD_BLOCK",
        )?;
        f.holder.call(CONTROL, &[f.session.0, DEBUG_STOP, 0, 0, 0]);
        end_stops(&[&f.holder])?;
        check(
            f.event()?.state == DEBUG_STOPPED,
            "the process does not stand after the second STOP",
        )
    })
}

/// The process ends while a STOP waits for the CPUs: the STOP ends, and the
/// session lets everything go.
pub fn debug_a_process_killed_in_the_middle_of_stop(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        f.holder.call(CONTROL, &[f.session.0, DEBUG_STOP, 0, 0, 0]);
        // SAFETY: the test holds its target.
        unsafe { process::end(f.target.process, ProcessState::Killed, CAUSE) };
        end_stops(&[&f.holder])?;
        check(
            f.event()?.kind == abi::DEBUG_EVENT_ENDED,
            "the end of the process was not told",
        )
    })
}

/// The holder is suspended while its STOP waits, and the STOP ends once the
/// holder goes on.
pub fn debug_a_holder_suspended_in_the_middle_of_stop(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        f.holder.call(CONTROL, &[f.session.0, DEBUG_STOP, 0, 0, 0]);
        process::control(f.holder.process, true, CAUSE).map_err(|_| "no suspension")?;
        for _ in 0..1000 {
            crate::qsbr::mark();
        }
        process::control(f.holder.process, false, CAUSE).map_err(|_| "no resume")?;
        cleanup::drain();
        end_stops(&[&f.holder])?;
        check(
            f.event()?.state == DEBUG_STOPPED,
            "the process does not stand",
        )
    })
}

/// A CPU that a wait names marks one quiescent point for it, however long
/// the waiting thread takes to look (a holder suspended in the middle of
/// STOP).
pub fn debug_a_cpu_marks_once_for_a_wait(_: &Boot) -> Result<(), &'static str> {
    cleanup::drain();
    crate::qsbr::quiesce();
    let me = 1 << arch::cpu::this().index();
    let mut waits = 0;
    let result = (|| {
        for _ in 0..2 {
            crate::qsbr::begin_wait_in(me);
            waits += 1;
            check(crate::qsbr::wanted(), "the CPU of a new wait was not asked")?;
            crate::qsbr::mark();
            check(
                !crate::qsbr::wanted(),
                "the CPU is asked again for a wait it marked",
            )?;
        }
        // A later epoch that a waiting STOP looks at, for a CPU its own wait
        // did not name.
        let epoch = crate::qsbr::begin_wait_in(0);
        waits += 1;
        crate::qsbr::kick_in(epoch, me);
        check(
            crate::qsbr::wanted(),
            "the CPU was not asked for a later epoch",
        )?;
        crate::qsbr::mark();
        check(
            !crate::qsbr::wanted(),
            "the CPU is asked again for a later epoch it marked",
        )
    })();
    for _ in 0..waits {
        crate::qsbr::end_wait_in();
    }
    result
}

/// DEBUG_THREAD and DEBUG_MAPPING give every one of the most threads and
/// mappings a process has, lazy memory with a kind of its own, and zeros past
/// x4.
pub fn debug_walks_reach_the_last_thread_and_mapping(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        let h = &f.holder;
        let t = h.insert(Object::Process(f.target.process), OWNER_RIGHTS)?;
        let (object, _) = make_memory(h, 1)?;
        let lazy = h.created(Call::MemCreate.number(), &[PAGE_SIZE, abi::MEM_LAZY])?;
        for i in 0..u64::from(abi::MAX_MAPPINGS) {
            let memory = if i + 1 == u64::from(abi::MAX_MAPPINGS) {
                lazy
            } else {
                object
            };
            map_whole(
                h,
                t,
                memory,
                1,
                USER_VA + (i as usize) * 2 * PAGE,
                Access::Read,
            )?;
        }
        let walk =
            |kind: u64, after: u64| h.call(Call::ObjectInfo.number(), &[f.session.0, kind, after]);
        let (mut at, mut mappings, mut lazy_kind) = (0, 0, 0);
        loop {
            let x = walk(abi::INFO_DEBUG_MAPPING, at);
            check(x[0] == 0 && x[5] == 0 && x[6] == 0, "DEBUG_MAPPING failed")?;
            if x[2] == 0 {
                break;
            }
            at = x[1] + x[2] * PAGE_SIZE;
            mappings += 1;
            lazy_kind = x[4];
        }
        check(
            mappings == u64::from(abi::MAX_MAPPINGS),
            "DEBUG_MAPPING did not give every mapping",
        )?;
        check(lazy_kind == 2, "lazy memory has no kind of its own")?;
        let mut threads = [None; abi::MAX_THREADS as usize - 1];
        for slot in &mut threads {
            *slot = Some(
                thread::create(f.target.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
                    .map_err(|_| "no thread")?,
            );
        }
        let (mut at, mut count) = (0, 0);
        let result = loop {
            let x = walk(abi::INFO_DEBUG_THREAD, at);
            if x[0] != 0 || x[5] != 0 || x[6] != 0 || (x[1] != 0 && x[1] <= at) {
                break Err("DEBUG_THREAD failed");
            }
            if x[1] == 0 {
                break check(
                    count == abi::MAX_THREADS,
                    "DEBUG_THREAD did not give every thread",
                );
            }
            at = x[1];
            count += 1;
        };
        for thread in threads.into_iter().flatten() {
            // SAFETY: the test's reference goes; the thread never started.
            unsafe { thread::release(thread, CAUSE) };
        }
        h.close(lazy)?;
        h.close(object)?;
        h.close(t)?;
        result
    })
}
