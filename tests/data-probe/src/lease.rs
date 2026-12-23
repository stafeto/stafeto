// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The mode `lease`: a hostile call beside an honest one on the same file, then a call with parts
//! queued ahead beside an honest client on another file.
//!
//! A thread takes a read lease and sends the part at offset 0 again and again, each after the answer
//! to the last, so that no gap ends the lease. The probe writes to the file meanwhile, and each write
//! waits for the lease. The service ends a lease at a part that goes back, so each lease of the
//! thread runs its first part alone. The thread counts the parts one lease ran and stops the probe's
//! wait after `PARTS_MAX` of them, so that a service that lets the lease live fails the probe with a
//! count, with no look at a clock.
//!
//! Then `AHEAD` threads send the parts of one write lease, a cell of the window each, faster than
//! the service writes them, so that a part is always queued. A thread waits for the file with `stat`
//! and the probe writes to another file. Its writes run while the lease is held: the threads stop at
//! `TURNS_MAX` parts, so that a service that runs the lease first fails the probe with a count.

use super::{Client, Fail, LEVEL, p, sleep, wire};
use abi::Policy;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use proto_data::Method;
use proto_wire::Writer;
use rt::handle::Handle;
use rt::sys;

/// The writes of the probe, one after the other.
const WRITES: u32 = 20;
/// The parts of one lease after which the thread gives the lease back.
const PARTS_MAX: u32 = 2_000;

static SESSION: AtomicU64 = AtomicU64::new(0);
static FILE: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);
/// The leases the thread took and the most parts that ran under one of them.
static TAKEN: AtomicU32 = AtomicU32::new(0);
static LONGEST: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicBool = AtomicBool::new(false);

#[repr(C, align(16))]
struct Stack([u8; 32 * 1024]);
static mut STACK: Stack = Stack([0; 32 * 1024]);

/// One part at offset 0 with more to come: the words `count`, `flags`, `lease` of its answer.
fn part(c: &Client, lease: u32) -> Option<(u32, u32, u32)> {
    let head = p::Part {
        handle: FILE.load(Ordering::Acquire),
        count: p::INLINE_READ as u32,
        offset: 0,
        cell: p::INLINE,
        flags: p::MORE,
        lease,
    };
    let mut w = Writer::new();
    p::pread_into(&head, &mut w).ok()?;
    let reply = c.part(w.as_bytes()).ok()?;
    Some((reply.word(0), reply.word(4), reply.word(8)))
}

extern "C" fn hostile(_: u64) -> ! {
    // The probe owns the handle; this copy is forgotten before the thread ends.
    let c = Client {
        session: Handle::from_raw(abi::Handle(SESSION.load(Ordering::Acquire))),
    };
    while !STOP.load(Ordering::Acquire) {
        let Some((_, _, lease)) = part(&c, 0) else {
            FAILED.store(true, Ordering::Release);
            break;
        };
        if lease == 0 {
            FAILED.store(true, Ordering::Release);
            break;
        }
        TAKEN.fetch_add(1, Ordering::AcqRel);
        let mut parts = 1;
        while parts < PARTS_MAX {
            match part(&c, lease) {
                Some((_, 0, next)) if next == lease => parts += 1,
                Some((0, p::LAPSED, 0)) => break,
                _ => {
                    FAILED.store(true, Ordering::Release);
                    STOP.store(true, Ordering::Release);
                    break;
                }
            }
        }
        LONGEST.fetch_max(parts, Ordering::AcqRel);
        if parts == PARTS_MAX {
            let _ = c.call(|w| p::release(lease, w));
            break;
        }
    }
    core::mem::forget(c);
    DONE.store(true, Ordering::Release);
    sys::thread_exit()
}

/// The threads that send parts of the lease queued ahead: the jobs of one session and the one part
/// admitted outside them. The waiter and the honest client have sessions of their own.
const AHEAD: usize = 4;
static mut STACKS: [Stack; AHEAD + 1] = [const { Stack([0; 32 * 1024]) }; AHEAD + 1];
/// The parts after which the threads of the queued call stop: 12.5 MiB.
const TURNS_MAX: u32 = 200;
static LEASE: AtomicU32 = AtomicU32::new(0);
static WAITER: AtomicU64 = AtomicU64::new(0);
/// The parts answered under the lease, the threads that ended and whether the waiter was answered.
static PARTS: AtomicU32 = AtomicU32::new(0);
static ENDED_THREADS: AtomicU32 = AtomicU32::new(0);
static WAITED: AtomicBool = AtomicBool::new(false);

/// A cell of the window written at the position, with more to come: the lease of its answer.
fn append(c: &Client, lease: u32) -> Option<u32> {
    let head = p::Part {
        handle: FILE.load(Ordering::Acquire),
        count: p::CELL_BYTES as u32,
        offset: 0,
        cell: 0,
        flags: p::MORE,
        lease,
    };
    let mut w = Writer::new();
    p::write_from(&head, &[], &mut w).ok()?;
    let reply = c.part(w.as_bytes()).ok()?;
    (reply.word(4) == 0).then(|| reply.word(8))
}

extern "C" fn ahead(_: u64) -> ! {
    // The probe owns the handle; this copy is forgotten before the thread ends.
    let c = Client {
        session: Handle::from_raw(abi::Handle(SESSION.load(Ordering::Acquire))),
    };
    let lease = LEASE.load(Ordering::Acquire);
    while !STOP.load(Ordering::Acquire) && PARTS.load(Ordering::Acquire) < TURNS_MAX {
        if append(&c, lease) != Some(lease) {
            // A part that was on its way when the others stopped finds the lease ended.
            if PARTS.load(Ordering::Acquire) < TURNS_MAX && !STOP.load(Ordering::Acquire) {
                FAILED.store(true, Ordering::Release);
                STOP.store(true, Ordering::Release);
            }
            break;
        }
        PARTS.fetch_add(1, Ordering::AcqRel);
    }
    core::mem::forget(c);
    ENDED_THREADS.fetch_add(1, Ordering::AcqRel);
    sys::thread_exit()
}

extern "C" fn waiter(_: u64) -> ! {
    // As in `ahead`.
    let c = Client {
        session: Handle::from_raw(abi::Handle(WAITER.load(Ordering::Acquire))),
    };
    if c.call(|w| p::path_call(Method::Stat, b"/leased", w))
        .is_err()
    {
        FAILED.store(true, Ordering::Release);
    }
    WAITED.store(true, Ordering::Release);
    core::mem::forget(c);
    ENDED_THREADS.fetch_add(1, Ordering::AcqRel);
    sys::thread_exit()
}

/// A call with parts queued ahead and a waiter, beside writes to another file.
fn turns(c: &Client, start: &rt::startup::Startup, level: u8) -> Result<(), Fail> {
    let create = p::READ | p::WRITE | p::CREATE | p::TRUNCATE;
    let leased = wire(c.open(b"/leased", create), "open the leased file again")?;
    let beside = Client {
        session: rt::service::connect(&start.parent, "datafs")
            .map_err(|_| "no second session with datafs")?,
    };
    let other = wire(beside.open(b"/beside", create), "open the other file")?;
    let waits = rt::service::connect(&start.parent, "datafs")
        .map_err(|_| "no third session with datafs")?;
    WAITER.store(waits.raw().0, Ordering::Release);
    let window = sys::mem_create(p::WINDOW_BYTES as u64).map_err(|_| "no memory for a window")?;
    wire(c.give_window(&window), "WINDOW")?;
    FILE.store(leased, Ordering::Release);
    STOP.store(false, Ordering::Release);
    let lease = append(c, 0).ok_or("no first part of the write call")?;
    if lease == 0 {
        return Err("the write call took no lease");
    }
    LEASE.store(lease, Ordering::Release);
    for k in 0..=AHEAD {
        let top = (&raw mut STACKS).cast::<Stack>().wrapping_add(k + 1) as usize;
        let entry: extern "C" fn(u64) -> ! = if k < AHEAD { ahead } else { waiter };
        // SAFETY: each thread has a stack and a message buffer of its own, and runs once.
        let thread = unsafe {
            sys::thread_create(
                &start.process,
                entry,
                top,
                0,
                level,
                Policy::Fifo,
                abi::INIT_MSGBUF as usize + (k + 2) * 4096,
            )
        }
        .map_err(|_| "no thread for the write call")?;
        sys::thread_start(&thread).map_err(|_| "a thread of the write call did not start")?;
    }
    // The threads queue their parts and the waiter its stat.
    sleep(level, 10_000_000);
    for k in 0..WRITES {
        wire(
            beside.call(|w| p::pwrite(other, u64::from(k), b"beside", w)),
            "a write to another file",
        )?;
    }
    let parts = PARTS.load(Ordering::Acquire);
    let waited = WAITED.load(Ordering::Acquire);
    STOP.store(true, Ordering::Release);
    while ENDED_THREADS.load(Ordering::Acquire) < AHEAD as u32 {
        sleep(level, 1_000_000);
    }
    // Refused when the lease has lapsed already.
    let _ = c.call(|w| p::release(lease, w));
    while ENDED_THREADS.load(Ordering::Acquire) <= AHEAD as u32 {
        sleep(level, 1_000_000);
    }
    rt::println!("data-probe: {parts} parts beside the writes");
    if FAILED.load(Ordering::Acquire) {
        return Err("a call beside the writes had another answer");
    }
    if parts >= TURNS_MAX || waited {
        rt::println!("data-probe: the writes to another file ended after {parts} parts");
        return Err("the writes to another file waited for the lease");
    }
    wire(c.close(leased), "close the leased file")?;
    wire(beside.close(other), "close the other file")?;
    rt::println!("data-probe: lease turns ok: {WRITES} writes to another file beside the lease");
    Ok(())
}

pub(super) fn run(c: &Client, start: &rt::startup::Startup) -> Result<(), Fail> {
    let handle = wire(
        c.open(b"/leased", p::READ | p::WRITE | p::CREATE | p::TRUNCATE),
        "open the leased file",
    )?;
    let bytes = [7u8; 512];
    for k in 0..8u64 {
        wire(
            c.call(|w| p::pwrite(handle, k * 512, &bytes, w)),
            "fill the leased file",
        )?;
    }
    SESSION.store(c.session.raw().0, Ordering::Release);
    FILE.store(handle, Ordering::Release);
    let level = LEVEL.load(Ordering::Relaxed);
    let top = (&raw mut STACK).wrapping_add(1) as usize;
    // SAFETY: the thread has a stack and a message buffer of its own, and runs once.
    let thread = unsafe {
        sys::thread_create(
            &start.process,
            hostile,
            top,
            0,
            level,
            Policy::Fifo,
            abi::INIT_MSGBUF as usize + 4096,
        )
    }
    .map_err(|_| "no thread for the hostile call")?;
    sys::thread_start(&thread).map_err(|_| "the thread did not start")?;
    while TAKEN.load(Ordering::Acquire) == 0 && !DONE.load(Ordering::Acquire) {
        sleep(level, 1_000_000);
    }
    let before = TAKEN.load(Ordering::Acquire);
    for k in 0..WRITES {
        wire(
            c.call(|w| p::pwrite(handle, u64::from(k), &bytes[..16], w)),
            "a write beside the hostile call",
        )?;
    }
    let beside = TAKEN.load(Ordering::Acquire) - before;
    STOP.store(true, Ordering::Release);
    while !DONE.load(Ordering::Acquire) {
        sleep(level, 1_000_000);
    }
    if FAILED.load(Ordering::Acquire) {
        return Err("a part of the hostile call had another answer");
    }
    let longest = LONGEST.load(Ordering::Acquire);
    if longest != 1 {
        rt::println!("data-probe: a lease ran {longest} parts");
        return Err("a lease of the hostile call ran past its first part");
    }
    if beside == 0 {
        return Err("the hostile call took no lease while the writes ran");
    }
    wire(c.close(handle), "close the leased file")?;
    rt::println!("data-probe: lease ok: {WRITES} writes beside a reader of one place");
    turns(c, start, level)
}
