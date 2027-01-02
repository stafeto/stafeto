// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of a ROLLBACK and a FREEZE that meet steady writes (stafeto#853, stafeto#1404;
//! `layer-names quiesce`, and a check of `cargo xtask layer-steps`). A layer is frozen, then `WRITERS` threads, each with a session of
//! its own, make a file, rename it and remove it in a loop and count the answers STARTING they
//! meet. While they run, a session of the probe sends ROLLBACK to the layer just frozen. The
//! service holds no new job once that order waits for the jobs in flight alone (`quiescing`), so
//! the order starts, and the probe requires READY within `READY_WITHIN_NS` of guest time and then
//! requires the writers to go on: the count of their operations grows after READY. The service
//! prints `a rollback holds new jobs` when it met jobs, which the host reads. Then a FREEZE goes the
//! same way beside the same writers: it must be READY within the same bound, the writers go on, and
//! the host reads `a freeze holds new jobs`, once in the `FREEZES` of them.
//!
//! No wait here has a fixed length that decides the result: the probe polls counters and TAKE and
//! ends each wait by a bound of guest time.

use super::{Opened, call, open, say, session, take_root, usleep};
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use libc_ffi::{pthread_create, pthread_join, pthread_t};
use proto_fs::names::{self as n, NameMethod};
use proto_layer as l;
use proto_wire::{Writer, long};
use rt::handle::{Channel, Handle};

/// The threads that write, and the sessions they share (a process holds 16 at most, and a session
/// holds two jobs at once, so two threads make a session's share).
const WRITERS: usize = 12;
const SESSION_COUNT: usize = 6;
/// The bound of the ROLLBACK to READY (the index of 9,628 names is built again in about 6 s of
/// guest time under `-icount`), and of the wait for the writers to go on, in nanoseconds of
/// the guest's clock (which `-icount` ties to the instructions it runs).
const READY_WITHIN_NS: u64 = 12_000_000_000;
/// After that bound the writers are stopped and the order is given this long to end.
const LAST_CHANCE_NS: u64 = 60_000_000_000;
/// The ROLLBACKs to a layer that is none sent to find the service with jobs in flight.
const FINDS: u32 = 400;
/// The operations the writers make before the ROLLBACK is sent, and after READY.
const WARM_OPS: u32 = 12;
const MORE_OPS: u32 = 4;
/// The FREEZEs sent beside the writers.
const FREEZES: u32 = 3;
/// The number of a layer that is none.
const NO_LAYER: u32 = 98;

/// The operations the writers have made (a made file, a rename, a removal each), the answers
/// STARTING they met, the answers that are none of those, and the stop.
static OPS: AtomicU32 = AtomicU32::new(0);
/// The same count for each writer: a writer that was told STARTING sleeps before it asks again.
static ROUNDS: [AtomicU32; WRITERS] = [const { AtomicU32::new(0) }; WRITERS];
static STARTING: AtomicU32 = AtomicU32::new(0);
static ODD: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
/// The raw handle of the session of each writer, and the writers that run.
static SESSIONS: [AtomicU64; SESSION_COUNT] = [const { AtomicU64::new(0) }; SESSION_COUNT];

pub fn now_ns() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

/// The pause between two tries; its length decides nothing (each wait has a bound of guest time).
fn pause() {
    // SAFETY: a plain call of relibc.
    unsafe { usleep(1_000) };
}

/// A path `/qz<writer>-<n>` made without `format!`.
struct Path([u8; 32], usize);

impl Path {
    fn new(writer: usize, tag: u8, n: u32) -> Path {
        let mut p = Path([0; 32], 0);
        for b in *b"/qz" {
            p.push(b);
        }
        p.push(b'0' + writer as u8);
        p.push(tag);
        let mut digits = [0u8; 10];
        let mut at = digits.len();
        let mut rest = n;
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        for &d in &digits[at..] {
            p.push(d);
        }
        p
    }

    fn push(&mut self, b: u8) {
        self.0[self.1] = b;
        self.1 += 1;
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0[..self.1]).unwrap_or("")
    }
}

/// What a step of a writer answered, with STARTING and COPYING asked again: the status, or None when the probe
/// stopped the writers.
fn until_taken(mut step: impl FnMut() -> u32) -> Option<u32> {
    // The pause doubles from a millisecond to 32 ms, as the clients of the layered root do.
    let mut micros = 1_000;
    loop {
        let status = step();
        // COPYING: after the FREEZE a file of the frozen layer is copied up for its change.
        if status != l::STARTING && status != l::BUILDING && status != proto_fs::COPYING {
            return Some(status);
        }
        STARTING.fetch_add(1, Relaxed);
        if STOP.load(Relaxed) {
            return None;
        }
        // SAFETY: a plain call of relibc.
        unsafe { usleep(micros) };
        micros = (micros * 2).min(32_000);
    }
}

fn change(names: &Handle<Channel>, op: n::ChangeOp, first: &str, second: &str) -> u32 {
    let mut w = Writer::new();
    let request = n::Change {
        op,
        a: 0,
        b: 0,
        first: first.as_bytes(),
        second: second.as_bytes(),
    };
    if request.write(&mut w).is_err() {
        return u32::MAX;
    }
    match call(names, w.as_bytes(), rt::handle::Outgoing::new()) {
        Some(answer) => answer.status(),
        None => u32::MAX,
    }
}

/// A status a writer accepts: done, or a name the rollback took with the live layer between two of
/// its requests.
fn fine(status: u32) -> bool {
    status == 0 || status == proto_fs::NO_ENTRY
}

/// The thread of a writer: its loop ends when the probe stops it.
unsafe extern "C" fn writer(arg: *mut c_void) -> *mut c_void {
    let me = arg as usize;
    let view =
        Handle::<Channel>::borrowed(rt::abi::Handle(SESSIONS[me % SESSION_COUNT].load(Relaxed)));
    let names = &*view;
    let mut round = 0u32;
    'rounds: while !STOP.load(Relaxed) {
        round += 1;
        let (a, b) = (Path::new(me, b'a', round), Path::new(me, b'b', round));
        let flags = n::with_permissions(
            proto_fs::WRITE_ONLY | proto_fs::CREATE | proto_fs::EXCLUSIVE,
            0o644,
        );
        let made = until_taken(|| match open(names, flags, a.as_str()) {
            Opened::Pass(_) => 0,
            Opened::Status(status) => status,
            _ => u32::MAX,
        });
        let steps = [
            made,
            until_taken(|| change(names, n::ChangeOp::Rename, a.as_str(), b.as_str())),
            until_taken(|| change(names, n::ChangeOp::Unlink, b.as_str(), "")),
        ];
        for (step, status) in steps.into_iter().enumerate() {
            match status {
                Some(s) if fine(s) => {
                    OPS.fetch_add(1, Relaxed);
                    ROUNDS[me % WRITERS].fetch_add(1, Relaxed);
                }
                Some(odd) => {
                    say(format_args!(
                        "quiesce: writer {me} round {round}: step {step} (0 open, 1 rename, 2 unlink) answered {odd}"
                    ));
                    ODD.fetch_add(1, Relaxed);
                    break 'rounds;
                }
                None => break 'rounds,
            }
        }
    }
    core::ptr::null_mut()
}

/// STATUS through a session of its own: the number of the live layer.
fn live_layer() -> Option<u32> {
    let root = take_root(proto_process::ROOT_LAYER)?;
    let control = session(&root, l::Method::Session.header())?;
    let answer = call(
        &control,
        &l::Method::Status.header().bytes(),
        rt::handle::Outgoing::new(),
    )?;
    l::Stat::read(answer.all()).ok().map(|s| s.live)
}

/// Waits until `done()` or the guest's clock passes `bound` ns from now; whether it was done.
fn wait_for(bound: u64, done: impl Fn() -> bool) -> bool {
    let end = now_ns() + bound;
    while !done() {
        if now_ns() > end {
            return false;
        }
        pause();
    }
    true
}

/// What the service did with a ROLLBACK that was sent.
enum Sent {
    /// It waits in the queue (or runs): the key of the long operation.
    Queued(u64),
    /// It was refused at once, with this status (no job was in the way, so it was decided).
    Refused(u32),
}

fn send_rollback(session: &Handle<Channel>, target: u32) -> Result<Sent, &'static str> {
    let mut w = Writer::new();
    l::write_select(
        l::Method::Rollback,
        &l::Selector::Number(target),
        l::ALLOW_STACK,
        &mut w,
    )
    .map_err(|_| "the request")?;
    let answer = call(session, w.as_bytes(), rt::handle::Outgoing::new()).ok_or("no answer")?;
    match (answer.status(), long::Reply::read(answer.all())) {
        (0, Ok(long::Reply::Wait(key))) => Ok(Sent::Queued(key)),
        (0, _) => Err("the rollback answer is no WAIT"),
        (status, _) => Ok(Sent::Refused(status)),
    }
}

/// What TAKE ended with.
enum Taken {
    Ready,
    Refused(u32),
}

fn send_freeze(session: &Handle<Channel>) -> Result<u64, &'static str> {
    let mut w = Writer::new();
    l::write_freeze(b"quiesce-writes", &mut w).map_err(|_| "the request")?;
    let answer = call(session, w.as_bytes(), rt::handle::Outgoing::new()).ok_or("no answer")?;
    match (answer.status(), long::Reply::read(answer.all())) {
        (0, Ok(long::Reply::Wait(key))) => Ok(key),
        _ => Err("the freeze beside the writers was not taken"),
    }
}

/// TAKE until the operation `key` ends. The wait has a bound of `READY_WITHIN_NS` from `began`; after
/// it the writers are stopped, so that the order that waits for them can start, and the wait goes on
/// to the end: the result is Err (too late), and the service is quiet when the probe returns.
fn take_until(session: &Handle<Channel>, key: u64, began: u64) -> Result<Taken, &'static str> {
    let mut take = Writer::new();
    l::write_key(l::Method::Take, key, &mut take).map_err(|_| "the key")?;
    let mut late = false;
    loop {
        let answer =
            call(session, take.as_bytes(), rt::handle::Outgoing::new()).ok_or("no TAKE")?;
        let taken = match (answer.status(), long::Reply::read(answer.all())) {
            (0, Ok(long::Reply::Ready(_))) => Some(Taken::Ready),
            (l::STARTING, _) | (0, Ok(long::Reply::Armed)) => None,
            (0, _) => return Err("the reply to TAKE"),
            (status, _) => Some(Taken::Refused(status)),
        };
        if let Some(taken) = taken {
            return if late {
                Err("READY came too late")
            } else {
                Ok(taken)
            };
        }
        let up = now_ns() - began;
        if !late && up > READY_WITHIN_NS {
            late = true;
            STOP.store(true, Relaxed);
        }
        if up > READY_WITHIN_NS + LAST_CHANCE_NS {
            return Err("the order did not end");
        }
        pause();
    }
}

/// The check: a layer is frozen, the writers run, a rollback to that layer is sent and must be READY
/// within `READY_WITHIN_NS`, and the writers go on after it. Err is the reason it failed.
pub fn run() -> Result<(), &'static str> {
    OPS.store(0, Relaxed);
    STARTING.store(0, Relaxed);
    ODD.store(0, Relaxed);
    STOP.store(false, Relaxed);
    let target = live_layer().ok_or("no STATUS")?;
    if super::freeze::freeze(b"quiesce") != 0 {
        return Err("the freeze of the layer to return to failed");
    }
    let root = take_root(proto_process::ROOT_LAYER).ok_or("no root")?;
    for slot in &SESSIONS {
        let names = session(&root, NameMethod::Session.header()).ok_or("no session")?;
        slot.store(names.raw().0, Relaxed);
        // The session stays open for the threads: the handle is not closed here.
        core::mem::forget(names);
    }
    let mut threads: [pthread_t; WRITERS] = [0; WRITERS];
    let mut started = 0;
    for (i, thread) in threads.iter_mut().enumerate() {
        // SAFETY: the routine is `extern "C"` and takes its index, no pointer.
        let made =
            unsafe { pthread_create(thread, core::ptr::null(), Some(writer), i as *mut c_void) };
        if made != 0 {
            break;
        }
        started += 1;
    }
    let result = drive(target, started);
    STOP.store(true, Relaxed);
    for thread in threads.iter().take(started) {
        // SAFETY: the thread was created above and is joined once.
        unsafe { pthread_join(*thread, core::ptr::null_mut()) };
    }
    say(format_args!(
        "quiesce: {} writers made {} operations and met {} STARTING answers, {} odd answers",
        started,
        OPS.load(Relaxed),
        STARTING.load(Relaxed),
        ODD.load(Relaxed)
    ));
    result?;
    if ODD.load(Relaxed) != 0 {
        return Err("a writer met an answer that is no STARTING and no success");
    }
    Ok(())
}

fn drive(target: u32, started: usize) -> Result<(), &'static str> {
    if started != WRITERS {
        return Err("the writers did not start");
    }
    if !wait_for(READY_WITHIN_NS, || OPS.load(Relaxed) >= WARM_OPS) {
        return Err("the writers made no progress before the rollback");
    }
    let root = take_root(proto_process::ROOT_LAYER).ok_or("no root")?;
    let finder = session(&root, l::Method::Session.header()).ok_or("no session")?;
    let order = session(&root, l::Method::Session.header()).ok_or("no session")?;
    // The service decides a ROLLBACK at once when no job is in flight. A ROLLBACK to a layer that
    // is none is refused then (NOT_FOUND), and waits in the queue when jobs are in flight: it is
    // sent until it waits, which proves the writers keep the service busy, and the ROLLBACK that
    // counts goes right behind it. The first waits for the jobs in flight alone, so the service
    // holds new jobs; it ends with the refusal, and the second is decided when its turn comes.
    let mut found = None;
    let mut tries = 0;
    while tries < FINDS && found.is_none() {
        tries += 1;
        match send_rollback(&finder, NO_LAYER)? {
            Sent::Queued(key) => found = Some(key),
            Sent::Refused(l::NOT_FOUND | l::STARTING) => pause(),
            Sent::Refused(_) => return Err("the search for jobs in flight was refused"),
        }
    }
    say(format_args!(
        "quiesce: a rollback met jobs in flight after {tries} tries: {}",
        found.is_some()
    ));
    let began = now_ns();
    let Sent::Queued(key) = send_rollback(&order, target)? else {
        return Err("the rollback was refused");
    };
    if let Some(first) = found {
        match take_until(&finder, first, began)? {
            Taken::Refused(l::NOT_FOUND) => {}
            _ => return Err("the rollback to no layer did not end with NOT_FOUND"),
        }
    }
    match take_until(&order, key, began)? {
        Taken::Ready => {}
        Taken::Refused(_) => return Err("the rollback was refused"),
    }
    say(format_args!(
        "quiesce: the rollback was READY after {} ms of guest time, {} operations made",
        (now_ns() - began) / 1_000_000,
        OPS.load(Relaxed)
    ));
    let at = OPS.load(Relaxed);
    if !wait_for(READY_WITHIN_NS, || OPS.load(Relaxed) >= at + MORE_OPS) {
        return Err("the writers made no progress after the rollback");
    }
    // A FREEZE that comes in a moment with no plain change in flight has nothing to hold, so several
    // go, and the host wants one of them to have held new jobs.
    (0..FREEZES).try_for_each(|_| freeze_beside_the_writers(&order))
}

/// One FREEZE beside the writers: READY within the bound, and they go on after it.
fn freeze_beside_the_writers(order: &Handle<Channel>) -> Result<(), &'static str> {
    // It is to meet the writers at work: each session has made a step since the READY before, so
    // they do not all sleep out an answer STARTING of the rebuild. The service keeps a place for
    // the session that waits longest and knows nothing of its threads, so one of two writers of a
    // session may wait on while the other goes through.
    let steps = |session: usize| -> u32 {
        (session..WRITERS)
            .step_by(SESSION_COUNT)
            .fold(0, |sum, i| sum.wrapping_add(ROUNDS[i].load(Relaxed)))
    };
    let ready: [u32; SESSION_COUNT] = core::array::from_fn(steps);
    if !wait_for(READY_WITHIN_NS, || {
        (0..SESSION_COUNT).all(|i| steps(i) != ready[i])
    }) {
        return Err("a session made no progress before the freeze");
    }
    let began = now_ns();
    let key = send_freeze(order)?;
    match take_until(order, key, began)? {
        Taken::Ready => {}
        Taken::Refused(_) => return Err("the freeze beside the writers was refused"),
    }
    say(format_args!(
        "quiesce: the freeze was READY after {} ms of guest time, {} operations made",
        (now_ns() - began) / 1_000_000,
        OPS.load(Relaxed)
    ));
    let at = OPS.load(Relaxed);
    if !wait_for(READY_WITHIN_NS, || OPS.load(Relaxed) >= at + MORE_OPS) {
        return Err("the writers made no progress after the freeze");
    }
    Ok(())
}
