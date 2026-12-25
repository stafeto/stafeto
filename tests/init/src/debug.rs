// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The debug sessions seen from EL0: STOP holds every thread of a process
//! still on every CPU, and a `brk` reaches the debugger with its place,
//! goes to the program's own handler with PASS, and comes back the next
//! time.

use crate::harness::{Outcome, Test, channel, check, close};
use crate::processes::{Gift, Kid, kid_mark, reset_kid_marks, set_kid_mark, sleep};
use child::{FAULT_AT, GO, HELPER, Role};
use rt::abi::{
    self, DEBUG_EVENT_FAULT, DEBUG_EVENT_NONE, DEBUG_PASS, DEBUG_RUNNING, DEBUG_STOPPED, DebugEvent,
};
use rt::handle::{Channel, DebugSession, Handle};
use rt::println;
use rt::sys::{self, Received};

pub(crate) const TESTS: [Test; 2] = [
    (
        "debug_stop_holds_the_threads_of_every_cpu_still",
        stop_holds_every_thread,
    ),
    (
        "debug_fault_goes_to_the_debugger_and_passes_to_the_handler_once",
        fault_and_pass,
    ),
];

/// The level of the child and its threads, below init's.
const LEVEL: u8 = 8;
/// The notification of the session, above init's level.
const NOTICE: u8 = 40;
const QUOTA: u64 = 1024 * 1024;
/// A pause of init in which the threads of the child run.
const PAUSE_NS: u64 = 20_000_000;

/// A child in Role::Debuggee with `cpus` threads, one on each CPU, and a
/// session on it.
struct Debuggee {
    kid: Kid,
    session: Handle<DebugSession>,
    channel: Handle<Channel>,
    cpus: usize,
}

impl Debuggee {
    fn new() -> Result<Debuggee, &'static str> {
        reset_kid_marks();
        let cpus = sys::cpu_info(0)
            .map_err(|_| "object_info CPU failed")?
            .cpus
            .min(4) as usize;
        let kid = Kid::load(QUOTA, 16, LEVEL)?;
        kid.start()?;
        let channel = channel(NOTICE)?;
        let session =
            sys::debug_attach(&kid.process, &channel, NOTICE).map_err(|_| "debug_attach failed")?;
        kid.serve(Role::Debuggee, &[cpus as u64, LEVEL.into()], &[Gift::Own])?;
        let d = Debuggee {
            kid,
            session,
            channel,
            cpus,
        };
        d.moving(
            &[0; 4],
            "the threads of a new child do not run on every CPU",
        )?;
        Ok(d)
    }

    fn counters(&self) -> [u64; 4] {
        core::array::from_fn(|i| if i < self.cpus { kid_mark(i) } else { 0 })
    }

    /// Waits until the counter of every thread passed its `before`.
    fn moving(&self, before: &[u64; 4], stopped: &'static str) -> Outcome {
        for _ in 0..200 {
            if (0..self.cpus).all(|i| kid_mark(i) > before[i]) {
                return Ok(());
            }
            sleep(1_000_000)?;
        }
        Err(stopped)
    }

    /// Checks that no thread of the child runs for a pause.
    fn still(&self) -> Outcome {
        let held = self.counters();
        sleep(PAUSE_NS)?;
        check(
            self.counters() == held,
            "a thread of a stopped process ran on another CPU",
        )
    }

    fn stop(&self) -> Outcome {
        sys::debug_stop(&self.session).map_err(|_| "debug STOP failed")
    }

    fn resume(&self, thread: u64, flags: u64) -> Outcome {
        sys::debug_resume(&self.session, thread, flags).map_err(|_| "debug RESUME failed")
    }

    fn event(&self) -> Result<DebugEvent, &'static str> {
        sys::debug_event(&self.session).map_err(|_| "DEBUG_EVENT failed")
    }

    /// Asks the child for its `brk` and waits for the event of it.
    fn trap(&self) -> Result<DebugEvent, &'static str> {
        set_kid_mark(GO, 1);
        for _ in 0..200 {
            let event = self.event()?;
            if event.kind != DEBUG_EVENT_NONE {
                return Ok(event);
            }
            sleep(1_000_000)?;
        }
        Err("no event of the brk")
    }

    fn close(self) -> Outcome {
        close(self.session)?;
        sys::process_kill(&self.kid.process).map_err(|_| "process_kill failed")?;
        self.kid.close()?;
        close(self.channel)
    }
}

fn stop_holds_every_thread() -> Outcome {
    let d = Debuggee::new()?;
    d.stop()?;
    check(
        d.event()?.state == DEBUG_STOPPED,
        "the process does not stand after STOP",
    )?;
    d.still()?;
    let mut after = 0;
    let mut threads = 0;
    while let Some(t) = sys::debug_thread(&d.session, after).map_err(|_| "DEBUG_THREAD failed")? {
        check(t.number > after, "the threads do not come in order")?;
        after = t.number;
        threads += 1;
    }
    check(threads == d.cpus, "DEBUG_THREAD did not give every thread")?;
    check(
        sys::debug_mapping(&d.session, 0).is_ok_and(|m| m.is_some()),
        "DEBUG_MAPPING gave no mapping",
    )?;
    let held = d.counters();
    d.resume(0, 0)?;
    d.moving(&held, "the threads of the child do not run after a RESUME")?;
    check(
        d.event()?.state == DEBUG_RUNNING,
        "the process does not run after RESUME",
    )?;
    println!(
        "debug: STOP held the threads of the child still on {} CPUs",
        d.cpus
    );
    d.close()
}

fn fault_and_pass() -> Outcome {
    let d = Debuggee::new()?;
    let brk = d.trap()?;
    // The child's first thread runs on CPU 0, and each spinner on a CPU of
    // its own past it; the numbers of threads follow the free places of the
    // kernel's pool.
    let faulted = sys::debug_thread(&d.session, brk.thread.saturating_sub(1))
        .map_err(|_| "DEBUG_THREAD failed")?
        .ok_or("the event names no thread of the child")?;
    let class = brk.syndrome >> 26;
    check(
        brk.kind == DEBUG_EVENT_FAULT && faulted.number == brk.thread && faulted.cpu == 0,
        "the event is not the fault of the first thread",
    )?;
    check(
        class == 0x3c && brk.pc == kid_mark(FAULT_AT),
        "the brk did not give class 0x3c at its instruction",
    )?;
    check(
        matches!(sys::try_receive(&d.channel), Ok(Received::Notification { bits, .. }) if bits & abi::DEBUG_BIT_STOPPED != 0),
        "the debugger was not told of the brk",
    )?;
    d.stop()?;
    d.still()?;
    check(kid_mark(HELPER) == 0, "the handler ran under the debugger")?;
    // PASS: the program's own handler takes this brk, once.
    let held = d.counters();
    d.resume(brk.thread, DEBUG_PASS)?;
    d.moving(
        &held,
        "the threads of the child do not run after a PASS of a brk",
    )?;
    check(
        kid_mark(HELPER) == 1,
        "PASS did not give the brk to the handler",
    )?;
    check(
        d.event()?.kind == DEBUG_EVENT_NONE,
        "PASS gave an event of the brk too",
    )?;
    let again = d.trap()?;
    check(
        again.pc == brk.pc && kid_mark(HELPER) == 1,
        "the next brk did not come to the debugger",
    )?;
    // A plain RESUME runs the brk again: the debugger hears it once more.
    d.resume(0, 0)?;
    for _ in 0..200 {
        if d.event()?.kind == DEBUG_EVENT_FAULT {
            break;
        }
        sleep(1_000_000)?;
    }
    check(
        d.event()?.pc == brk.pc && kid_mark(HELPER) == 1,
        "a plain RESUME did not give the brk again",
    )?;
    d.resume(again.thread, DEBUG_PASS)?;
    d.moving(
        &d.counters(),
        "the threads of the child do not run after the last PASS",
    )?;
    println!("debug: brk from EL0 gave EC {class:#x} at its instruction");
    d.close()
}
