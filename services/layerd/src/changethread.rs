// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The change thread of the layer service (#910). The change jobs, the commit job and the reaper
//! do not wait for the data file service: a step writes an order in its place of the table of
//! orders (`layerd::orders`) and goes on, and this thread sends the order on a session of its own,
//! writes the answer, and tells the loop with the notification `LABEL_DATA`. The session is not the
//! one of the data thread (`datathread.rs`): since the data file service cuts a long job into steps
//! (#749), a read of the other session (a STAT, an OPEN) runs between the steps of a long RENAME of
//! this one.
//!
//! The thread has no work of its own: for an order one `sys::send` and a copy of the answer (at
//! most a message). It stands at the floor of the services (33) on CPU 1 under a budget of 25 us of
//! each 10 ms, and once the budget is spent at `levels::ORDINARY`, round robin with the ordinary programs. The
//! level it works at is lent by the loop (`rt::lend`, the level of the request each order is for;
//! the commit and the reaper lend 33). With no budget (a table with no CPU 1) the base is `levels::ORDINARY`.

use abi::Rights;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering::Acquire, Ordering::Release};
use layerd::orders::{BYTES, Orders};
use proto_wire::Status;
use rt::handle::{Channel, Process, Thread};
use rt::{Handle, sys};

/// The orders of the loop: the loop posts, the thread takes.
pub static ORDERS: Orders = Orders::new();

/// The base of the thread under its budget.
pub const LEVEL: u8 = levels::LAYERD_CHANGES.level;
/// The base of the thread with no budget: below the programs.
pub const LEVEL_UNBUDGETED: u8 = levels::LAYERD_CHANGES.other;
/// The name of its budget in the start data (init's table, `LAYERD_BUDGETS`).
pub const BUDGET: &str = "changes";
/// The thread's message buffer: the page after the hasher's.
const MSGBUF: usize = abi::INIT_MSGBUF as usize + 5 * 4096;
/// The label of the kick the loop gives the thread.
const LABEL_KICK: u64 = 1;

static STACK: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();

static DATA_THREAD: AtomicU64 = AtomicU64::new(0);
static BASE: AtomicU8 = AtomicU8::new(LEVEL_UNBUDGETED);
static JOBS: AtomicU64 = AtomicU64::new(0);
static KICK: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU64 = AtomicU64::new(0);
/// The turns the thread took at its kicks (`witness`).
static TURNS: AtomicU64 = AtomicU64::new(0);
/// The orders the data file service answered (`lent::Told`).
static ANSWERED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static SESSION: AtomicU64 = AtomicU64::new(0);
/// When the thread wrote its last answer, for the line of the time the loop takes to come to it.
#[cfg(feature = "steps")]
pub static FINISHED_AT: AtomicU64 = AtomicU64::new(0);

/// The base level the thread stands at.
pub fn base() -> u8 {
    BASE.load(Acquire)
}

/// How many orders the data file service has answered: the lent level goes with an answered order,
/// so the loop says it again when this moves.
pub fn answered() -> u32 {
    ANSWERED.load(Acquire)
}

/// The level of the orders posted behind the one in flight (`Orders::level_behind`).
pub fn level_behind() -> u8 {
    ORDERS.level_behind()
}

/// Tells the data file service on the session of this thread the level of who waits behind its
/// orders (LEND, stafeto#1784). The loop calls it while the thread is in its `send`, and waits for
/// the answer, which comes at once. 0 takes the level away.
pub fn lend_data(level: u8) {
    let raw = SESSION.load(Acquire);
    if raw == 0 {
        return;
    }
    let session = Handle::<Channel>::borrowed(abi::Handle(raw));
    let mut request = proto_wire::Writer::new();
    if proto_data::lend(level, &mut request).is_err() {
        return;
    }
    let Ok(reply) = sys::send(&session, request.as_bytes()) else {
        return;
    };
    let mut bytes = [0u8; abi::MESSAGE_MAX];
    if reply.bytes(&mut bytes).get(..4) != Some(&[0; 4]) {
        rt::println!("layerd: the data file service refused the level of a waiter");
    }
}

/// Whether the thread runs (the build and the jobs may post).
pub fn running() -> bool {
    DATA_THREAD.load(Acquire) != 0
}

/// Wakes the thread: an order is posted.
pub fn kick() {
    let raw = KICK.load(Acquire);
    if raw != 0 {
        let kick = Handle::<Channel>::borrowed(abi::Handle(raw));
        let _ = sys::notify(&kick, 1);
    }
}

/// The witness of the watch of the build (`buildwatch`): with no budget the thread stands with the
/// ordinary programs, so a turn of it since the last look says that the CPU reached that level.
/// Kicks it for the next look. None when the thread has its budget or does not run.
pub fn witness() -> Option<u64> {
    if !running() || base() >= LEVEL {
        return None;
    }
    let turns = TURNS.load(Acquire);
    kick();
    Some(turns)
}

/// Gives the thread the level `lend` asks for (the call is made by the loop, which owns the
/// counts, and only on a change). The break `break-layerd-data-in-loop` has no thread.
pub fn lend(lend: &mut rt::lend::Lend) -> bool {
    let raw = DATA_THREAD.load(Acquire);
    if raw == 0 {
        return true;
    }
    lend.apply(&Handle::<Thread>::borrowed(abi::Handle(raw)))
}

/// Whether the thread stands at the base `lend` assumes; true when there is no thread.
pub fn verify(lend: &rt::lend::Lend) -> bool {
    let raw = DATA_THREAD.load(Acquire);
    raw == 0 || lend.verify(&Handle::<Thread>::borrowed(abi::Handle(raw)))
}

/// The thread, for the probe of the cost of a change of level.
#[cfg(feature = "probe-lend")]
pub fn thread() -> Option<core::mem::ManuallyDrop<Handle<Thread>>> {
    let raw = DATA_THREAD.load(Acquire);
    (raw != 0).then(|| Handle::<Thread>::borrowed(abi::Handle(raw)))
}

/// What the thread starts with: its session with the data file service (a new CONNECT), the
/// notification it gives the loop when an answer is there, and the budget `data`.
pub struct Start<'a> {
    pub process: &'a Handle<Process>,
    pub data: Handle<Channel>,
    pub done: Handle<Channel>,
    pub budget: Option<Handle<rt::handle::Budget>>,
}

/// Starts the thread, with its budget bound before it begins.
pub fn start(start: Start<'_>) -> Result<(), &'static str> {
    SESSION.store(start.data.into_raw().0, Release);
    DONE.store(start.done.into_raw().0, Release);
    // The thread that has the budget stands on CPU 1 (the budget's CPU); one with none on the CPU
    // of the loop.
    let on = if start.budget.is_some() { 2 } else { 0 };
    // SAFETY: STACK is the thread's alone, and the page after the hasher's message buffer is free.
    let create = |cpu: u8| unsafe {
        sys::thread_create_on(
            start.process,
            run,
            STACK.guard(start.process)?,
            0,
            LEVEL_UNBUDGETED,
            abi::Policy::RoundRobin,
            MSGBUF,
            None,
            cpu,
        )
    };
    let (thread, budget) = match create(on) {
        Ok(thread) => (thread, start.budget),
        // CPU 1 is not up for this process: the thread stands on the loop's CPU and the budget
        // goes unused.
        Err(_) if on != 0 => (create(0).map_err(|_| "no thread")?, None),
        Err(_) => return Err("no thread"),
    };
    let level = if matches!(
        rt::budget::bind("layerd", "the change thread", budget, &thread),
        Ok(Some(_))
    ) && sys::thread_set_priority(&thread, LEVEL, abi::Policy::RoundRobin).is_ok()
    {
        LEVEL
    } else {
        LEVEL_UNBUDGETED
    };
    rt::println!("layerd: the change thread stands at level {level}");
    BASE.store(level, Release);
    let jobs = sys::channel_create(level).map_err(|_| "no channel for the thread")?;
    let kick = sys::handle_label(&jobs, Rights::NOTIFY, LABEL_KICK, level)
        .map_err(|_| "no kick for the thread")?;
    JOBS.store(jobs.into_raw().0, Release);
    KICK.store(kick.into_raw().0, Release);
    DATA_THREAD.store(thread.raw().0, Release);
    sys::thread_start(&thread).map_err(|_| "the thread did not start")?;
    core::mem::forget(thread);
    Ok(())
}

/// The status word of a reply that failed in the kernel: the answer the loop reads as any other.
fn failed(error: abi::Error, out: &mut [u8; BYTES]) -> usize {
    let bytes = proto_wire::reply(Status::Kernel(error));
    let bytes = bytes.as_ref();
    out[..bytes.len()].copy_from_slice(bytes);
    bytes.len()
}

extern "C" fn run(_: u64) -> ! {
    let jobs = Handle::<Channel>::borrowed(abi::Handle(JOBS.load(Acquire)));
    let done = Handle::<Channel>::borrowed(abi::Handle(DONE.load(Acquire)));
    let session = Handle::<Channel>::borrowed(abi::Handle(SESSION.load(Acquire)));
    let me = Handle::<Thread>::borrowed(abi::Handle(DATA_THREAD.load(Acquire)));
    #[cfg(feature = "steps")]
    let mut cost = Cost::default();
    let mut order = [0u8; BYTES];
    let mut answer = [0u8; BYTES];
    loop {
        let Some((place, len, no_reply)) = ORDERS.take(&mut order) else {
            // Nothing posted: wait for the loop's kick (a kick that came since the look at the
            // table is still pending).
            let _ = sys::receive(&jobs);
            TURNS.fetch_add(1, Release);
            continue;
        };
        #[cfg(feature = "steps")]
        let ran = sys::thread_ran(&me).unwrap_or(0);
        #[cfg(feature = "steps")]
        let began = rt::time::now();
        let _ = &me;
        let (n, handle) = match sys::send(&session, &order[..len]) {
            Ok(mut reply) => {
                let n = reply.bytes(&mut answer).len();
                // A pass of a description (EXPORT) comes with the answer.
                let handle = reply.handles.take_any(0).map_or(0, |h| h.into_raw().0);
                (n, handle)
            }
            Err(abi::Error::PeerClosed) => {
                rt::println!("layerd: the data file service went, ending for a new instance");
                sys::process_exit(crate::DATA_GONE)
            }
            Err(e) => (failed(e, &mut answer), 0),
        };
        // A change the data file service holds back for its walk: the thread asks it to tell the
        // loop when the walk ends, so that the loop holds the job without asking again at every
        // notice.
        if n >= 4
            && u32::from_le_bytes([answer[0], answer[1], answer[2], answer[3]])
                == proto_data::WALKING
        {
            walk_end_wait(&session);
            // The break: the end is told to the loop long before it takes the answer.
            #[cfg(feature = "break-layerd-walk-end-lost")]
            pause(2_000_000_000);
        }
        ANSWERED.fetch_add(1, Release);
        ORDERS.finish(place, &answer[..n], handle);
        #[cfg(feature = "steps")]
        FINISHED_AT.store(rt::time::now(), Release);
        let _ = no_reply;
        #[cfg(feature = "steps")]
        {
            // The thread's own CPU for the order: the time it ran, the wait in `send` not in it.
            let took = sys::thread_ran(&me).unwrap_or(ran).saturating_sub(ran);
            cost.record(took, rt::time::now().saturating_sub(began));
        }
        let _ = sys::notify(&done, 1);
    }
}

/// WAIT at the data file service for the end of its walk, with a copy of the loop's channel labelled
/// `LABEL_WALKEND` for it to notify (it answers at once: 0 when no walk is on, WALKING while it is and
/// the copy is held). A walk that is over, a service that does not know WAIT (series 0.8) or any other
/// trouble tells the loop itself, after a pause of 20 ms in the last two cases, so that the loop
/// asks again, never at once.
fn walk_end_wait(session: &Handle<Channel>) {
    let channel = Handle::<Channel>::borrowed(abi::Handle(crate::CHANNEL.load(Acquire)));
    let level = levels::LAYERD.level;
    let copy = || {
        sys::handle_label(
            &channel,
            Rights::NOTIFY | Rights::TRANSFER,
            crate::LABEL_WALKEND,
            level,
        )
    };
    let tell = |pause_first: bool| {
        if pause_first {
            pause(20_000_000);
        }
        if let Ok(copy) = copy() {
            let _ = sys::notify(&copy, 1);
        }
    };
    let mut request = proto_wire::Writer::new();
    if proto_data::wait(proto_data::WALK_TICKET, &mut request).is_err() {
        return tell(true);
    }
    let Ok(held) = copy() else {
        return tell(true);
    };
    let Ok(reply) = sys::send_handles(session, request.as_bytes(), [held.erase()]) else {
        return tell(true);
    };
    let mut bytes = [0u8; abi::MESSAGE_MAX];
    let status = reply
        .bytes(&mut bytes)
        .get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    match status {
        // The walk is over already: the loop is told now (the copy was not kept).
        Some(0) => tell(false),
        // Held: the data file service tells the loop.
        Some(s) if s == proto_data::WALKING => {}
        _ => tell(true),
    }
}

/// A pause of `ns` nanoseconds on a timer of a channel of its own.
fn pause(ns: u64) {
    let level = levels::LAYERD.level;
    let Ok(channel) = sys::channel_create(level) else {
        let _ = sys::yield_now();
        return;
    };
    let Ok(timer) = sys::timer_create(&channel, level) else {
        let _ = sys::yield_now();
        return;
    };
    let until = rt::time::ticks_to_ns(rt::time::now()) + ns;
    if sys::timer_set(&timer, until).is_err() {
        let _ = sys::yield_now();
        return;
    }
    while !rt::time::reached(until) {
        if sys::receive(&channel).is_err() {
            break;
        }
    }
}

/// What the thread's own CPU is for an order (the build with the feature `steps`): told at each
/// 1,024 orders and at each new longest.
#[cfg(feature = "steps")]
#[derive(Default)]
struct Cost {
    orders: u64,
    ticks: u64,
    longest: u64,
    told: u64,
    /// The time from the order taken to its answer written, the wait for the data file service in
    /// it.
    wall: u64,
}

#[cfg(feature = "steps")]
impl Cost {
    fn record(&mut self, took: u64, wall: u64) {
        self.orders += 1;
        self.ticks += took;
        self.wall += wall;
        let again = took > self.longest && took > 4 * self.ticks / self.orders.max(1);
        self.longest = self.longest.max(took);
        if self.orders - self.told >= 256 || (again && self.orders > 16) {
            self.told = self.orders;
            rt::println!(
                "layerd: change thread: {} orders, {} ns of its own CPU for an order, the longest {} ns, {} ns from taken to answered, at {} ms of uptime",
                self.orders,
                rt::time::ticks_to_ns(self.ticks) / self.orders,
                rt::time::ticks_to_ns(self.longest),
                rt::time::ticks_to_ns(self.wall) / self.orders,
                rt::time::ticks_to_ns(rt::time::now()) / 1_000_000
            );
        }
    }
}
