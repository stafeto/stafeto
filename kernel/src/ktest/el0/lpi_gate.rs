// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The limit on the rate of LPIs (spec 9) with threads: a closed gate keeps an
//! LPI until the timer opens it, with the CPU busy or idle, and the fast path
//! of send keeps the timer's deadline. The floods need two CPUs: a thread on
//! CPU 1 raises the event of a binding of CPU 0 as fast as the ITS takes INT.
//! All of them end at once on a machine with no ITS, and the floods on one with
//! fewer CPUs.

use super::{
    DRIVER, FAST_PATH_HITS, FIFO, FIXTURE, Fixture, LPI_GATED, LPI_PEND, LPI_RID, PAGE, PRIORITY,
    call, el0_flood, el0_flood_driver, el0_flood_judge, el0_pend, el0_pend_then_spin,
    el0_receive_then_count, el0_send, el0_serve_snap, interrupt_taken, keep, kept_channel,
    sched_process, sched_thread, set_args, shared, shared_channel, spawn, word,
};
use crate::arch::{self, gic, timer};
use crate::irq;
use crate::object::Object;
use crate::qsbr;
use crate::sched;
use crate::thread::{self, Thread};
use abi::{Call, Notification, Rights};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use kcore::gic::LPI_BATCH;

/// The bindings before a flood, its start, and the LPIs CPU 0 had taken and
/// the times its gate had closed then.
static BEFORE: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// When the flood that runs may end: from this instant on, and once
/// `lpi_closes_anywhere` is at this count.
static END_AFTER: AtomicU64 = AtomicU64::new(0);
static END_CLOSES: AtomicU64 = AtomicU64::new(0);

/// `svc #SVC_FLOOD` of `thread`: INT of the event x0 names, waited for. A
/// flood that has done its work (`END_AFTER`, `END_CLOSES`) gets the deadline
/// 0 in x2, so its sender ends.
pub(super) fn raise(mut thread: NonNull<Thread>) {
    // SAFETY: the running thread is alive.
    let line = unsafe { thread.as_ref() }.regs.x[0];
    int(line);
    if timer::now() >= END_AFTER.load(Relaxed)
        && sched::lpi_closes_anywhere() >= END_CLOSES.load(Relaxed)
    {
        // SAFETY: as above.
        unsafe { thread.as_mut() }.regs.x[2] = 0;
    }
}

fn int(line: u64) {
    let (device, event) = ((line >> 8) as u32 & 0xFFFF, line as u32 & 0xFF);
    let pos = arch::its::send(&[kcore::its::Command::int(device, event)]);
    arch::its::wait(pos, "INT");
}

/// The part of svc #SVC_PEND with LPI_GATED: closes this CPU's gate as a full
/// batch does, with a window that ends a few ms ahead, raises the event twice,
/// and leaves in x1 the time the thread spins to (el0_pend_then_spin).
pub(super) fn close_and_raise(mut thread: NonNull<Thread>, line: u64) {
    let until = close(timer::frequency() / 250);
    FIXTURE.lock().measured[0] = until;
    int(line);
    int(line);
    // SAFETY: the running thread is alive.
    unsafe { thread.as_mut() }.regs.x[1] = until + timer::frequency() / 10;
}

/// Closes this CPU's gate with a window that ends `ahead` ticks and one window
/// from now; returns that end.
fn close(ahead: u64) -> u64 {
    // The LPI is inside the window unless the CPU stands for longer than
    // `ahead` and a window between the two calls, as a vCPU on a loaded host
    // may: then the batch is filled again.
    let closed = (0..10).any(|_| {
        sched::gate_restart(LPI_BATCH - 1, timer::now() + ahead);
        sched::lpi_arrived()
    });
    assert!(closed, "a full batch did not close the gate");
    gic::lpis(false);
    sched::gate_closed_until().expect("the gate is closed")
}

/// A driver that waits on a binding of event 0 of an MSI device in slot 0,
/// and a thread in slot 1 that closes the gate and raises the event twice.
fn start_gated(f: &mut Fixture, raiser: *const u8) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(crate::ktest::NEEDS_ITS);
    }
    sched_process(f)?;
    let driver = sched_thread(f, 0, &raw const el0_receive_then_count, DRIVER, FIFO)?;
    let (h, _) = event(f)?;
    set_args(driver, &[h, 0]);
    spawn(f, 1, raiser, LPI_GATED | LPI_PEND | LPI_RID << 8)?;
    Ok(())
}

/// A channel, the test's MSI device and a binding of its event 0 on CPU 0 at
/// DRIVER: the handles of the channel and of the binding.
fn event(f: &mut Fixture) -> Result<(u64, u64), &'static str> {
    let (_, h) = kept_channel(f)?;
    let r = keep(f, Object::Resource, Rights::DEVICE)?;
    let p = f.processes[0].expect("the test's process");
    let aux = thread::create(p, super::TEXT_VA, super::DATA_VA + PAGE, 0, PRIORITY, FIFO)
        .map_err(|_| "no thread")?;
    f.crowd[0] = Some(aux);
    let m = call(aux, Call::MsiCreate.number(), &[r, LPI_RID, 1]).map_err(|_| "no MSI device")?;
    let b = call(aux, Call::IrqBind.number(), &[m, 0, h, DRIVER.into(), 0, 0])
        .map_err(|_| "irq_bind of an event failed")?;
    Ok((h, b))
}

pub(super) fn start_keeps(f: &mut Fixture) -> Result<(), &'static str> {
    start_gated(f, &raw const el0_pend_then_spin)
}

pub(super) fn start_wakes(f: &mut Fixture) -> Result<(), &'static str> {
    start_gated(f, &raw const el0_pend)
}

/// The driver took one notification, after the window ended.
fn taken_after_the_window(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    super::check(
        t.regs.x[0] == 0 && interrupt_taken(t, Some(DRIVER)),
        "the driver did not take the LPI's notification",
    )?;
    let n = Notification::from_words(t.regs.x[1..12].try_into().expect("x1-x11"));
    super::check(n.count == 1, "two LPIs that waited did not merge into one")?;
    super::check(
        t.regs.x[12] >= f.measured[0],
        "the LPI came before the window of the closed gate ended",
    )
}

pub(super) fn done_keeps(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return Ok(());
    }
    taken_after_the_window(f, t)
}

/// As `done_keeps`, with nothing to run meanwhile: the CPU slept in `wfi`
/// until the timer opened the gate.
pub(super) fn done_wakes(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return Ok(());
    }
    taken_after_the_window(f, t)?;
    super::check(sched::stats().idle > f.idle, "the CPU did not sleep")
}

/// A client sends on the fast path to a service while the gate is closed: the
/// service sees the timer armed for the end of the window.
pub(super) fn start_hand_off(f: &mut Fixture) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(crate::ktest::NEEDS_ITS);
    }
    let server = spawn(f, 0, &raw const el0_serve_snap, 0)?;
    let client = spawn(f, 1, &raw const el0_send, 0)?;
    sched::set_priority(server, PRIORITY + 2, FIFO, false).map_err(|_| "no priority")?;
    let [p, q] = [0, 1].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    set_args(server, &[requests, 1]);
    set_args(client, &[send, super::REQUEST_LEN, super::REQUEST_WORD]);
    // A window that ends a second from now: the test is done long before.
    f.measured[0] = close(timer::frequency());
    Ok(())
}

pub(super) fn done_hand_off(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 1 {
        return Ok(());
    }
    super::check(
        FAST_PATH_HITS.load(Relaxed) == 1,
        "the request did not take the fast path",
    )?;
    let seen = f.snaps[0].as_ref().ok_or("the service noted nothing")?;
    super::check(
        seen.armed.is_some_and(|at| at <= f.measured[0]),
        "the fast path left the end of the window out of the timer's deadline",
    )
}

/// What the flood is about.
#[derive(Clone, Copy, PartialEq)]
enum Flood {
    /// The driver acknowledges on CPU 0.
    One,
    /// The driver closes the binding at the first notification.
    Closed,
    /// The LPI stays mapped and enabled with no binding in the table.
    Unbound,
}

/// The window of the gate during a flood (500 ms), the shortest flood (as
/// long) and the longest one (5 s). The gate closes when LPI_BATCH LPIs come
/// within a window after a batch, so a flood that closes it brings 32 a second
/// or more. A loaded CI runner brought from 235 to 530 a second (one INT of
/// the ITS at a time). A flood runs until the gate has closed, so a runner that
/// stands for a while in it delays the end alone.
const WINDOW_DIV: u64 = 2;
const SHORTEST_DIV: u64 = 2;
const LONGEST_SECONDS: u64 = 5;

/// A flood of the event of a binding on CPU 0 from a thread on CPU 1. A
/// thread at level 1 on CPU 0 counts, and judges at the end. Both ends are
/// finite (`start_flood`), so a broken gate fails by its count.
fn start_flood(f: &mut Fixture, kind: Flood) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(crate::ktest::NEEDS_ITS);
    }
    if crate::smp::cpus() < 2 {
        return Err(crate::ktest::NEEDS_TWO_CPUS);
    }
    sched_process(f)?;
    BEFORE[0].store(irq::in_use() as u64, Relaxed);
    let driver = sched_thread(f, 0, &raw const el0_flood_driver, DRIVER, FIFO)?;
    let (h, b) = event(f)?;
    if kind == Flood::Unbound {
        let aux = f.crowd[0].expect("the caller of the setup");
        let lpi = call(aux, Call::ObjectInfo.number(), &[b, abi::INFO_IRQ, 0])
            .map_err(|_| "object_info IRQ failed")?;
        irq::hide_lpi(lpi as u32);
    }
    let close = u64::from(kind == Flood::Closed);
    set_args(driver, &[h, b, close, word(1)]);
    let judge = sched_thread(f, 1, &raw const el0_flood_judge, 1, FIFO)?;
    let flooder = sched_thread(f, 2, &raw const el0_flood, PRIORITY, FIFO)?;
    thread::set_cpu(flooder, 1);
    // The driver waits for good, the flooder ends with thread_exit: the judge
    // alone ends the test.
    f.ends[0] = true;
    f.ends[2] = true;
    sched::set_lpi_window(timer::frequency() / WINDOW_DIV);
    let now = timer::now();
    BEFORE[1].store(now, Relaxed);
    BEFORE[2].store(sched::lpis_taken(), Relaxed);
    BEFORE[3].store(sched::lpi_closes(), Relaxed);
    END_AFTER.store(now + timer::frequency() / SHORTEST_DIV, Relaxed);
    // A binding that closed in the flood takes no more LPIs, so that flood
    // need not close the gate.
    END_CLOSES.store(
        sched::lpi_closes_anywhere() + u64::from(kind != Flood::Closed),
        Relaxed,
    );
    let longest = LONGEST_SECONDS * timer::frequency();
    // The judge ends when the flood is over (word 3), or a second after the
    // longest flood.
    set_args(
        judge,
        &[
            word(0),
            now + longest + timer::frequency(),
            word(2),
            word(3),
        ],
    );
    // A gate that lets every LPI through leaves the judge no CPU: the flood
    // ends by itself at its longest, and the judge counts what was taken.
    set_args(
        flooder,
        &[LPI_PEND | LPI_RID << 8, word(2), now + longest, word(3)],
    );
    Ok(())
}

pub(super) fn start_flood_one(f: &mut Fixture) -> Result<(), &'static str> {
    start_flood(f, Flood::One)
}

pub(super) fn start_flood_closed(f: &mut Fixture) -> Result<(), &'static str> {
    start_flood(f, Flood::Closed)
}

pub(super) fn start_flood_unbound(f: &mut Fixture) -> Result<(), &'static str> {
    start_flood(f, Flood::Unbound)
}

/// CPU 0 took no more LPIs than the limit allows an interval of the flood's
/// length, and the thread at level 1 ran. Returns the LPIs taken.
fn judge_flood(f: &Fixture) -> Result<u64, &'static str> {
    let elapsed = timer::now() - BEFORE[1].load(Relaxed);
    let taken = sched::lpis_taken() - BEFORE[2].load(Relaxed);
    let windows = elapsed.div_ceil(timer::frequency() / WINDOW_DIV);
    let most = (windows + 1) * u64::from(LPI_BATCH);
    kprintln!(
        "lpi flood: taken={taken} most={most} closes={} window={} elapsed={elapsed} ticks posts={} counted={}",
        sched::lpi_closes() - BEFORE[3].load(Relaxed),
        timer::frequency() / WINDOW_DIV,
        shared(f, 1),
        shared(f, 0)
    );
    super::check(shared(f, 0) > 0, "the thread at level 1 made no progress")?;
    super::check(taken <= most, "CPU 0 took more LPIs than the limit allows")?;
    Ok(taken)
}

/// A flood that goes on: it closed the gate and stayed under the limit.
pub(super) fn done_flood(f: &Fixture, _: &Thread) -> Result<(), &'static str> {
    judge_flood(f)?;
    super::check(
        sched::lpi_closes() > BEFORE[3].load(Relaxed),
        "the flood did not close the gate",
    )
}

/// The binding that closed in the flood is gone, so its portion ran the
/// DISCARD of its event. Its disabled LPI stops coming, so the flood need not
/// reach the limit.
pub(super) fn done_flood_closed(f: &Fixture, _: &Thread) -> Result<(), &'static str> {
    judge_flood(f)?;
    // The portion retired the binding, and the CPU that did gives its memory
    // back on a later way out of the kernel. CPU 0 gets no interrupt once the
    // LPI is off, so that way out may be this call's: pass the point here.
    let held = irq::in_use();
    qsbr::quiesce();
    kprintln!(
        "lpi flood closed: bindings held {held}, after a quiescent point {}",
        irq::in_use()
    );
    super::check(
        irq::in_use() as u64 == BEFORE[0].load(Relaxed),
        "the portion of the closed binding did not finish in the flood",
    )
}
