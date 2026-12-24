// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! POSIX clocks: immutable common counter and a system-wide realtime service.
use crate::constants::*;
use core::cell::UnsafeCell;
use core::ffi::c_int;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use posix_clock::Client;
use posix_time::{Time, resolution, timex};
use posix_types::Timespec;
use proto_clock::page::{self, Anchor};
use proto_wire::Status;
use rt::handle::{Channel, Handle};

/// The monotonic instant the process began at (nanoseconds): `process_time`
/// counts from it.
static PROCESS_START: AtomicU64 = AtomicU64::new(0);

fn restart_process_time() {
    PROCESS_START.store(
        rt::time::ticks_to_ns(rt::time::now()).max(1),
        Ordering::Release,
    );
}

/// The time the process has run, for C `clock`: the kernel accounts no
/// processor time, so this is the time since the process began (its start,
/// or the fork that made it), an upper bound of the processor time used.
pub fn process_time() -> Time {
    let start = PROCESS_START.load(Ordering::Acquire);
    Time::from_mono(rt::time::ticks_to_ns(rt::time::now()).saturating_sub(start))
}

pub const CLOCK_REALTIME: c_int = 0;
pub const CLOCK_MONOTONIC: c_int = 1;
struct State(UnsafeCell<Option<Client>>);
// SAFETY: startup writes once before creating threads. Afterwards only shared
// Client methods run; handles stay owned until the entire process exits.
unsafe impl Sync for State {}
static STATE: State = State(UnsafeCell::new(None));

/// # Safety
/// Called once during single-threaded startup, before any clock ABI call.
pub unsafe fn init(parent: &Handle<Channel>) -> Result<(), Status> {
    // SAFETY: the caller exclusively owns startup initialization.
    let slot = unsafe { &mut *STATE.0.get() };
    if slot.is_some() {
        return Err(Status::Kernel(rt::abi::Error::BadState));
    }
    *slot = Some(Client::connect(parent)?);
    restart_process_time();
    Ok(())
}
/// The clock through `session`, a session the program was given (its
/// loader's start, spec 2, 3.2).
///
/// # Safety
/// As for `init`.
pub unsafe fn init_with(session: Handle<Channel>) -> Result<(), Status> {
    // SAFETY: the caller exclusively owns startup initialization.
    let slot = unsafe { &mut *STATE.0.get() };
    if slot.is_some() {
        return Err(Status::Kernel(rt::abi::Error::BadState));
    }
    *slot = Some(Client::from_session(session));
    restart_process_time();
    Ok(())
}

/// The clock of a forked child (spec 2, 3.2): its own session `session`,
/// a clone of its parent's, in place of the parent's, which names nothing
/// of the child's and goes without a close, and the page of the anchor
/// mapped again into its process `process`, which its loader did not copy.
///
/// # Safety
/// The child's only thread, before anything else of the layer runs.
pub unsafe fn after_fork(
    session: Option<Handle<Channel>>,
    process: &Handle<rt::handle::Process>,
) -> Result<(), Status> {
    // SAFETY: the caller's promise gives this borrow alone.
    let slot = unsafe { &mut *STATE.0.get() };
    if let Some(parent) = core::mem::replace(slot, session.map(Client::from_session)) {
        core::mem::forget(parent);
    }
    // The processor time of a child counts from its fork.
    restart_process_time();
    let attached = PAGE.swap(false, Ordering::AcqRel);
    if attached && slot.is_some() {
        // SAFETY: the caller's promise; the copy left PAGE_ADDRESS free.
        unsafe { attach_page(process) }?;
    }
    Ok(())
}

/// The process's session with the clock service.
pub fn session() -> Option<&'static Handle<Channel>> {
    client().ok().map(Client::session)
}

/// Where a process maps the clock service's page of the anchor.
const PAGE_ADDRESS: usize = 0x0E00_0000;
/// Set once the page is mapped: CLOCK_REALTIME reads it with no IPC.
static PAGE: AtomicBool = AtomicBool::new(false);

/// Maps the clock service's page of the CLOCK_REALTIME anchor for reading
/// (spec 2, 3.6); without it CLOCK_REALTIME asks the service each time.
///
/// # Safety
/// Called once during startup, after `init`; PAGE_ADDRESS is free.
pub unsafe fn attach_page(process: &Handle<rt::handle::Process>) -> Result<(), Status> {
    let memory = client().map_err(|_| Status::BadSize)?.page()?;
    rt::sys::mem_map(
        process,
        &memory,
        0,
        page::SIZE as u64,
        PAGE_ADDRESS,
        rt::abi::Access::Read,
    )
    .map_err(Status::Kernel)?;
    // SAFETY: mapped just above.
    if !unsafe { posix_clock::page::understood(PAGE_ADDRESS) } {
        return Err(Status::BadVersion);
    }
    PAGE.store(true, Ordering::Release);
    Ok(())
}

/// The anchor of the page and the monotonic instant it was current at (proto_clock::page);
/// none without the page.
fn page_read() -> Option<(Anchor, u64)> {
    if !PAGE.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: the page is mapped for reading at PAGE_ADDRESS once PAGE is set, for the
    // process's life.
    Some(unsafe { posix_clock::page::read(PAGE_ADDRESS) })
}

/// CLOCK_REALTIME from the page, and the generation of its anchor.
fn page_realtime() -> Option<Result<(Time, u64), c_int>> {
    let (anchor, now) = page_read()?;
    Some(
        anchor
            .realtime_ns(now)
            .and_then(|value| Time::from_value(value).ok())
            .map(|time| (time, anchor.generation))
            .ok_or(EOVERFLOW),
    )
}

/// CLOCK_REALTIME and the generation of its anchor through the page, for
/// the guest probes; EIO without the page.
#[cfg(feature = "thread-probe")]
pub fn probe_realtime() -> Result<(Time, u64), c_int> {
    page_realtime().unwrap_or(Err(EIO))
}

fn client() -> Result<&'static Client, c_int> {
    // SAFETY: startup finishes initialization before application threads start.
    unsafe { &*STATE.0.get() }.as_ref().ok_or(EIO)
}
/// The calendar as a function of the monotonic time now, and the instant it was read at: the
/// page's anchor, or without the page the answer of the service at the middle of the request.
pub(crate) fn realtime_anchor() -> Result<(Anchor, u64), c_int> {
    if let Some(read) = page_read() {
        return Ok(read);
    }
    let before = rt::time::ticks_to_ns(rt::time::now());
    let snapshot = client()?.get(proto_clock::REALTIME).map_err(error)?;
    let after = rt::time::ticks_to_ns(rt::time::now());
    let value_ns = snapshot.time.value().map_err(|_| EOVERFLOW)?;
    let monotonic_ns = before + (after - before) / 2;
    let anchor = Anchor {
        value_ns,
        monotonic_ns,
        generation: snapshot.generation,
        ..Anchor::default()
    };
    Ok((anchor, after))
}
/// adjtimex(2) and clock_adjtime(2): reads the discipline of CLOCK_REALTIME (`modes` 0) or
/// changes it (effective UID 0, EPERM otherwise), fills `tx` and returns TIME_OK or TIME_ERROR.
/// EOPNOTSUPP for another clock of the system, EINVAL for no clock and for a mode or field that
/// no call takes.
pub fn adjtimex(id: c_int, tx: &mut timex::Timex) -> Result<c_int, c_int> {
    valid(id)?;
    if id != CLOCK_REALTIME {
        return Err(EOPNOTSUPP);
    }
    let client = client()?;
    let nano = timex::nanoseconds(tx, || {
        client
            .adjust(Default::default(), None)
            .map(|reply| reply.state.status)
            .map_err(error)
    })?;
    let request = timex::request(tx, nano).map_err(|_| EINVAL)?;
    // A call that asks for a change and leaves the request empty (ADJ_TICK) needs the right too.
    if request.mask == 0
        && !matches!(tx.modes, 0 | timex::modes::OFFSET_SS_READ)
        && crate::process::geteuid() != 0
    {
        return Err(EPERM);
    }
    let reply = client
        .adjust(request, crate::process::identity())
        .map_err(error)?;
    timex::answer(tx, &reply);
    Ok(reply.state.state as c_int)
}

fn error(status: Status) -> c_int {
    match status.code() {
        proto_clock::INVALID => EINVAL,
        proto_clock::OVERFLOW => EOVERFLOW,
        proto_clock::FULL => EAGAIN,
        proto_clock::PERMISSION => EPERM,
        _ => EIO,
    }
}
fn valid(id: c_int) -> Result<(), c_int> {
    if id == CLOCK_REALTIME || id == CLOCK_MONOTONIC || cpu_clock(id) {
        Ok(())
    } else {
        Err(EINVAL)
    }
}
/// Whether `id` is a CPU-time clock: of the process (2), of the calling
/// thread (3), or of the thread whose number is `id >> 3` (low bits 6).
fn cpu_clock(id: c_int) -> bool {
    id == crate::cpu::CLOCK_PROCESS_CPUTIME_ID
        || id == crate::cpu::CLOCK_THREAD_CPUTIME_ID
        || (id > 0 && id & 7 == 6)
        || (id > 0 && id & 7 == 5)
}
/// The time of clock `id`: MONOTONIC from the counter, REALTIME from the
/// page or the service; no errno.
pub fn gettime(id: c_int) -> Result<Time, c_int> {
    valid(id)?;
    if cpu_clock(id) {
        let ns = match id {
            crate::cpu::CLOCK_PROCESS_CPUTIME_ID => crate::cpu::process_ns()?,
            crate::cpu::CLOCK_THREAD_CPUTIME_ID => crate::cpu::thread_ns()?,
            _ if id & 7 == 5 => crate::cpu::process_ns_of((id >> 3) as u32)?,
            _ => crate::cpu::thread_ns_of((id >> 3) as u64)?,
        };
        Ok(Time::from_mono(ns))
    } else if id == CLOCK_MONOTONIC {
        Ok(Time::from_mono(rt::time::ticks_to_ns(rt::time::now())))
    } else if let Some(read) = page_realtime() {
        read.map(|(time, _)| time)
    } else {
        client()?.get(id as u32).map(|v| v.time).map_err(error)
    }
}

/// The resolution of clock `id`: one tick of the counter.
pub fn getres(id: c_int) -> Result<Time, c_int> {
    valid(id)?;
    resolution(rt::time::frequency())
        .map(Time::from_mono)
        .map_err(|_| EIO)
}

/// Sets CLOCK_REALTIME to `time` through the clock service, which lets
/// only a process whose effective UID is 0 do it (EPERM otherwise, the
/// process's identity session telling who it is); CLOCK_MONOTONIC is never
/// settable.
pub fn settime(id: c_int, time: Timespec) -> Result<(), c_int> {
    if id != CLOCK_REALTIME {
        return Err(EINVAL);
    }
    let value = Time {
        seconds: time.tv_sec,
        nanos: time.tv_nsec,
    };
    value.value().map_err(|_| EINVAL)?;
    client()?
        .set(value, crate::process::identity())
        .map_err(error)?;
    Ok(())
}
