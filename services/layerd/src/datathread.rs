// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The data thread of the layer service (#663, slice 3). The loop does not wait for the data file
//! service in the build of the index and in the jobs that open and stat: it writes an order in the
//! table of orders (`layerd::orders`) and goes on, and this thread sends the order on its own
//! session, writes the answer, and tells the loop with the notification `LABEL_DATA`. One thread
//! and one session: the data file service has one queue, which answers in the order the requests
//! came, so a second thread would only add a second job to the same queue.
//!
//! The thread has no work of its own: for an order one `sys::send` and a copy of the answer (at
//! most a message). It stands at the floor of the services (33) on CPU 1 under a budget of 50 us of
//! each 10 ms (the hasher gave the 5,000 ppm), and once the budget is spent at the level 30, round
//! robin with the programs. The level it works at is lent by the loop (`rt::lend`, the level of
//! the request each order is for; the build has no client and lends nothing when the thread has its
//! budget). With no budget (a table with no CPU 1) the base is 29 and the loop lends the build 31.

use abi::Rights;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering::Acquire, Ordering::Release};
use layerd::orders::{BYTES, Orders};
use proto_wire::Status;
use rt::handle::{Channel, Process, Thread};
use rt::{Handle, sys};

/// The orders of the loop: the loop posts, the thread takes.
pub static ORDERS: Orders = Orders::new();

/// The base of the thread under its budget.
pub const LEVEL: u8 = levels::LAYERD_DATA.level;
/// The base of the thread with no budget: below the programs.
pub const LEVEL_UNBUDGETED: u8 = levels::LAYERD_DATA.other;
/// The name of its budget in the start data (init's table, `LAYERD_BUDGETS`).
pub const BUDGET: &str = "data";
/// The level the build is lent when the thread has no budget: the highest of the programs, so the
/// thread is not behind every spinner (the thread is held at `free` 31 then).
pub const BUILD_LEVEL_UNBUDGETED: u8 = levels::SERVICE_FREE;

/// The thread's message buffer: the page after the hasher's.
const MSGBUF: usize = abi::INIT_MSGBUF as usize + 4 * 4096;
/// The label of the kick the loop gives the thread.
const LABEL_KICK: u64 = 1;

static STACK: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();

static DATA_THREAD: AtomicU64 = AtomicU64::new(0);
static BASE: AtomicU8 = AtomicU8::new(LEVEL_UNBUDGETED);
static JOBS: AtomicU64 = AtomicU64::new(0);
static KICK: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU64 = AtomicU64::new(0);
static SESSION: AtomicU64 = AtomicU64::new(0);
/// When the thread wrote its last answer, for the line of the time the loop takes to come to it.
#[cfg(feature = "steps")]
pub static FINISHED_AT: AtomicU64 = AtomicU64::new(0);

/// The base level the thread stands at.
pub fn base() -> u8 {
    BASE.load(Acquire)
}

/// Whether the thread runs (the build and the jobs may post).
pub fn running() -> bool {
    DATA_THREAD.load(Acquire) != 0
}

/// The level the build is lent: nothing when the thread has its budget (the base is the floor of
/// the services), the level of the highest program when it has none.
pub fn build_level() -> u8 {
    if base() >= LEVEL {
        0
    } else {
        BUILD_LEVEL_UNBUDGETED
    }
}

/// Wakes the thread: an order is posted.
pub fn kick() {
    let raw = KICK.load(Acquire);
    if raw != 0 {
        let kick = Handle::<Channel>::borrowed(abi::Handle(raw));
        let _ = sys::notify(&kick, 1);
    }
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
        rt::budget::bind("layerd", "the data thread", budget, &thread),
        Ok(Some(_))
    ) && sys::thread_set_priority(&thread, LEVEL, abi::Policy::RoundRobin).is_ok()
    {
        LEVEL
    } else {
        LEVEL_UNBUDGETED
    };
    rt::println!("layerd: the data thread stands at level {level}");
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
                "layerd: data thread: {} orders, {} ns of its own CPU for an order, the longest {} ns, {} ns from taken to answered, at {} ms of uptime",
                self.orders,
                rt::time::ticks_to_ns(self.ticks) / self.orders,
                rt::time::ticks_to_ns(self.longest),
                rt::time::ticks_to_ns(self.wall) / self.orders,
                rt::time::ticks_to_ns(rt::time::now()) / 1_000_000
            );
        }
    }
}
