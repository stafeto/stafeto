// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The kernel's scheduler (spec 8, 8.1): the rules of kcore::sched over
//! the kernel's threads, the virtual timer and the cleanup queue. Every
//! entry into the kernel ends in `resume`, the one way out: a loop on the
//! empty kernel stack that handles a pending interrupt, decides, arms the
//! timer for the deadline that decision needs, the nearer of the end of a
//! quantum and the nearest timer of a program whose level's firing is not
//! queued (spec 8, 10), writing the timer only when the deadline changes,
//! and then runs the chosen thread, does one portion of cleanup (spec 7.7)
//! or sleeps in `wfi` with interrupts masked. Idle is that loop with
//! nothing ready: no thread object, and cleanup of every level runs there,
//! the firings of timers included. Between two polls for interrupts the
//! kernel does at most one portion, and it begins one only with no
//! interrupt pending. The kernel holds a reference to every thread
//! the scheduler holds, from `start` until `exit`, a thread that waits in
//! `send` or `receive` too. The queues of channels and of accepted
//! requests change together with the states of the threads that wait in
//! them, and so does the table of thread numbers (spec 6.1, 7.8), which
//! lies here, in memory the kernel takes at boot: the code that changes
//! them runs under OBJ (`locked`, obj.rs). The scheduler itself, with its
//! ready queue, belongs to the CPU that runs it (local.rs): it takes no
//! lock, and the code under OBJ reaches it freely.

use crate::arch::{self, gic, timer};
use crate::channel::{self, Wait};
use crate::local::local;
use crate::thread::{self, THREADS, Thread};
use crate::{cleanup, syscall};
use abi::{Error, Policy};
use core::ptr::NonNull;
use kcore::gic::{LPI_WINDOW_US, LpiGate};
use kcore::sched::{Armed, Decision, Scheduler, Timer};
use kcore::time::Clock;
use kcore::token::Table;

/// The table of thread numbers (spec 6.1, 7.8): THREADS entries of 16
/// bytes.
pub type Tokens = Table<Thread, THREADS>;

pub(crate) struct Sched {
    s: Scheduler<Thread>,
    /// The deadline the timer holds.
    armed: Armed,
    /// Counter ticks spent asleep in `wfi`, for KSTATS and `uptime`
    /// (milestone 1.4).
    idle: u64,
    /// The kernel handles the interrupt that woke it from `wfi`.
    waking: bool,
    /// The deadline of the timer interrupt that came last, and whether it
    /// woke the kernel from `wfi`, until a thread runs after it or the
    /// kernel sleeps again.
    /// The deadline, never 0, and whether it woke the kernel: 0 is none,
    /// all zeros, which keeps a CPU's data in .bss (an `Option` of a pair
    /// with a `bool` would not be zeros).
    fired: (u64, bool),
    /// The longest time from a deadline to the thread run after its
    /// interrupt, in ticks: after `wfi`, and otherwise.
    idle_latency: u64,
    irq_latency: u64,
    /// The window of the poll in the idle loop (idle.rs).
    poll: kcore::idlepoll::Poll,
    /// When the ordinary commands of other CPUs are served (cmd::ordinary_turn).
    commands: kcore::cmdgate::Gate,
    /// The limit on the rate of the LPIs of this CPU (spec 9).
    gate: LpiGate,
    /// The LPIs this CPU took, those with no binding too.
    #[cfg(feature = "ktest")]
    lpis: u64,
    #[cfg(feature = "ktest")]
    lpi_closes: u64,
}

impl Sched {
    /// The quantum is 0 until `init` knows the counter's frequency.
    pub(crate) const fn new() -> Sched {
        Sched {
            s: Scheduler::new(0),
            armed: Armed::new(),
            idle: 0,
            waking: false,
            commands: kcore::cmdgate::Gate::new(),
            fired: (0, false),
            idle_latency: 0,
            irq_latency: 0,
            poll: kcore::idlepoll::Poll::new(),
            gate: LpiGate::new(),
            #[cfg(feature = "ktest")]
            lpis: 0,
            #[cfg(feature = "ktest")]
            lpi_closes: 0,
        }
    }
}

/// Starts the timing of an entry from EL0, which the CPU keeps for itself
/// (`Local::entry`): interrupts stay masked from the exception vector
/// through the first poll, in `exit_loop` or between two portions of a long
/// call (`entry_polled`).
#[inline(always)]
pub fn entry_started() -> u64 {
    // The exception entry synchronized: no ISB before the read.
    let now = timer::now_unordered();
    // SAFETY: the CPU's own field, with interrupts masked, as above.
    unsafe { (*local().entry.get()).0 = now };
    #[cfg(feature = "measure")]
    crate::obj::stretch_begins(now);
    now
}

/// The interval of the entry ends at its first poll for an interrupt:
/// `exit_loop`'s, or one between two portions of a long call (spec 7.7).
#[inline(always)]
pub fn entry_polled() {
    // SAFETY: the CPU's own field, with interrupts masked, as above.
    if unsafe { (*local().entry.get()).0 } != 0 {
        let now = timer::now();
        entry_polled_at(now);
        // The next portion begins a stretch of its own (`entry_started`).
        #[cfg(feature = "measure")]
        crate::obj::stretch_ends(now);
    }
}

/// A poll of the way out of the kernel at `now`: the stretch of the entry,
/// if open, ends, and so does the stretch of OBJ's takes, and a new one
/// begins (obj::stretch_ends).
#[inline(always)]
fn polled_at(now: u64) {
    entry_polled_at(now);
    #[cfg(feature = "measure")]
    {
        crate::obj::stretch_ends(now);
        crate::obj::stretch_begins(now);
    }
}

/// `entry_polled` with the counter value `now`, which the caller read just
/// before the poll: the way out of the kernel reads it once for the poll
/// and the decision.
#[inline(always)]
fn entry_polled_at(now: u64) {
    let cpu = local();
    // SAFETY: the CPU's own field, with interrupts masked, as above.
    let timing = unsafe { &mut *cpu.entry.get() };
    if timing.0 != 0 {
        // `now` was read after the entry's; a counter that steps back (the
        // A64's, #355) gives an interval of 0.
        let elapsed = now.saturating_sub(timing.0);
        if elapsed > timing.1 {
            timing.1 = elapsed;
        }
        timing.0 = 0;
        cpu.time.entered(elapsed);
    }
}

pub fn longest_entry_to_poll() -> u64 {
    // SAFETY: the CPU's own field, with interrupts masked, as above.
    unsafe { (*local().entry.get()).1 }
}

/// Whether an entry started and has not polled yet.
#[cfg(feature = "ktest")]
pub fn entry_unpolled() -> bool {
    // SAFETY: the CPU's own field, with interrupts masked, as above.
    unsafe { (*local().entry.get()).0 != 0 }
}

/// The start of the open entry interval, 0 when it has polled, and the
/// longest interval so far.
#[cfg(feature = "ktest")]
pub fn entry_timing() -> (u64, u64) {
    // SAFETY: the CPU's own field, with interrupts masked, as above.
    unsafe { *local().entry.get() }
}

/// Puts `timing` back, as `entry_timing` read it.
#[cfg(feature = "ktest")]
pub fn set_entry_timing(timing: (u64, u64)) {
    // SAFETY: the CPU's own field, with interrupts masked, as above.
    unsafe { *local().entry.get() = timing };
}

/// The table of thread numbers, which OBJ guards: only
/// `locked` reaches it, while it holds that lock. Zeroed at boot (spec
/// 7.8).
static TOKENS: crate::obj::Guarded<Tokens> = crate::obj::Guarded::new(Table::new());

/// The thread on number `n` of the table of thread numbers, None for a free number or one
/// past the table (object_info STAMPS, a debug session). Under OBJ, O(1).
pub fn thread_on(n: usize) -> Option<NonNull<Thread>> {
    crate::obj::assert_held();
    TOKENS.lock().thread(u16::try_from(n).ok()?)
}

/// What the scheduler counts for KSTATS (spec 16), in counter ticks.
#[derive(Debug, Clone, Copy)]
pub struct Stats {
    /// Asleep in `wfi`.
    pub idle: u64,
    /// The longest time from the deadline of the timer's interrupt, the end
    /// of a quantum or a timer of a program, to the thread run after it,
    /// when the interrupt woke the kernel from `wfi`.
    pub idle_latency: u64,
    /// The same for an interrupt that came while the kernel was awake: at
    /// EL0, or found by the poll on the way out.
    pub irq_latency: u64,
}

/// The scheduler's counters for KSTATS.
pub fn stats() -> Stats {
    let g = local().sched.lock();
    Stats {
        idle: g.idle,
        idle_latency: g.idle_latency,
        irq_latency: g.irq_latency,
    }
}

/// One decision of the way out of the kernel, for the kernel tests: the
/// thread it chose runs as far as the scheduler knows (`view`), and the
/// timer is armed for it.
#[cfg(feature = "ktest")]
pub fn decide_now() {
    let _ = decide(timer::now());
}

/// Turns the timer of this CPU off and makes the scheduler forget what it
/// armed, so that a deadline a test left does not come meanwhile: the next
/// decision arms the timer anew (kernel tests, between tests).
#[cfg(feature = "ktest")]
pub fn forget_deadline() {
    let mut g = local().sched.lock();
    VirtualTimer.disarm();
    g.armed.forget();
    // A timer's interrupt a boot test handled, which no decision followed.
    g.fired = (0, false);
    drop(g);
    // A gate a test left closed, and a window it changed.
    set_lpi_window(timer::clock().ns_to_ticks(LPI_WINDOW_US * 1000));
    gate_restart(0, 0);
}

/// Sets the gate of LPIs of this CPU to `taken` LPIs of a batch counted from
/// `since`, open (kernel tests). A GICv2 has no LPIs and no system register
/// of the mask.
#[cfg(feature = "ktest")]
pub fn gate_restart(taken: u32, since: u64) {
    local().sched.lock().gate.restart(taken, since);
    crate::timer::release_held();
    if gic::version() == kboot::bootinfo::GicVersion::V3 {
        gic::lpis(true);
    }
}

/// The end of the window of this CPU's closed gate (kernel tests).
#[cfg(feature = "ktest")]
pub fn gate_closed_until() -> Option<u64> {
    local().sched.lock().gate.closed_until()
}

/// The window of the gates in ticks (kernel tests).
#[cfg(feature = "ktest")]
pub fn lpi_window() -> u64 {
    LPI_WINDOW.load(core::sync::atomic::Ordering::Relaxed)
}

/// Sets the window of the gates to `ticks` (kernel tests).
#[cfg(feature = "ktest")]
pub fn set_lpi_window(ticks: u64) {
    LPI_WINDOW.store(ticks, core::sync::atomic::Ordering::Relaxed)
}

/// Counts an LPI this CPU took, and whether it closed the gate (kernel tests).
#[cfg(feature = "ktest")]
pub fn lpi_counted(closed: bool) {
    let mut g = local().sched.lock();
    g.lpis += 1;
    g.lpi_closes += u64::from(closed);
    LPI_CLOSES_ANYWHERE.fetch_add(u64::from(closed), core::sync::atomic::Ordering::Release);
}

/// The LPIs that closed a gate, on any CPU: a thread of another CPU reads it
/// (`lpi_closes_anywhere`).
#[cfg(feature = "ktest")]
static LPI_CLOSES_ANYWHERE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[cfg(feature = "ktest")]
pub fn lpi_closes_anywhere() -> u64 {
    LPI_CLOSES_ANYWHERE.load(core::sync::atomic::Ordering::Acquire)
}

/// The LPIs of this CPU that closed its gate (kernel tests).
#[cfg(feature = "ktest")]
pub fn lpi_closes() -> u64 {
    local().sched.lock().lpi_closes
}

/// The LPIs this CPU took (kernel tests).
#[cfg(feature = "ktest")]
pub fn lpis_taken() -> u64 {
    local().sched.lock().lpis
}

/// The EL1 virtual timer as the scheduler writes it.
struct VirtualTimer;

impl Timer for VirtualTimer {
    fn arm(&mut self, deadline: u64) {
        timer::arm(deadline);
    }

    fn disarm(&mut self) {
        timer::disarm();
    }
}

/// Sets the round-robin quantum, abi::RR_QUANTUM_NS, in ticks of `clock`:
/// 250 000 at QEMU's 62.5 MHz, 96 000 at the A64's 24 MHz. Runs at boot,
/// before any thread starts.
pub fn init(clock: Clock) {
    let quantum = clock.ns_to_ticks(abi::RR_QUANTUM_NS);
    QUANTUM.store(quantum, core::sync::atomic::Ordering::Relaxed);
    let window = clock.ns_to_ticks(LPI_WINDOW_US * 1000);
    LPI_WINDOW.store(window, core::sync::atomic::Ordering::Relaxed);
    let mut g = local().sched.lock();
    g.s.set_quantum(quantum);
    g.poll.scale(clock.hz());
}

/// The window of the gate of LPIs in ticks, which every CPU's gate takes.
static LPI_WINDOW: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Whether each CPU takes one LPI a window (`lpi_batch_one`).
#[cfg(feature = "lpi-batch-one")]
static LPI_BATCH_ONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The limit of a measurement image: one LPI a window on every CPU from now on.
/// Runs once, after the boot check of the ITS, whose LPIs the product's limit
/// takes.
#[cfg(feature = "lpi-batch-one")]
pub fn lpi_batch_one() {
    let us = if cfg!(feature = "lpi-window-1ms") {
        1000
    } else {
        LPI_WINDOW_US
    };
    LPI_WINDOW.store(
        timer::clock().ns_to_ticks(us * 1000),
        core::sync::atomic::Ordering::Relaxed,
    );
    LPI_BATCH_ONE.store(true, core::sync::atomic::Ordering::Relaxed);
    log_line!("its: one LPI a window of {us} us, a private measurement image");
}

/// An LPI came to this CPU (spec 9): true when it closes the gate, which the
/// caller does (gic::lpis). The end of the window joins the deadlines of the
/// CPU's timers (timer::hold), so that every way to EL0 or to sleep arms the
/// timer for it at no cost of its own; `timer_fired` opens the gate, and
/// `timer::expire`, with the same `now`, lets the deadline go. O(1).
#[inline(never)]
pub fn lpi_arrived() -> bool {
    let window = LPI_WINDOW.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(not(feature = "lpi-batch-one"))]
    let end = local().sched.lock().gate.arrive(window, timer::now);
    #[cfg(feature = "lpi-batch-one")]
    let end = {
        let mut g = local().sched.lock();
        if LPI_BATCH_ONE.load(core::sync::atomic::Ordering::Relaxed) {
            g.gate.fill();
        }
        g.gate.arrive(window, timer::now)
    };
    if let Some(end) = end {
        crate::timer::hold(end);
    }
    end.is_some()
}

/// The quantum in ticks, which every CPU's scheduler takes (`init_cpu`).
static QUANTUM: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Sets the quantum of the scheduler of the CPU that runs this, which
/// `init` set on CPU 0.
pub fn init_cpu() {
    let quantum = QUANTUM.load(core::sync::atomic::Ordering::Relaxed);
    {
        let mut g = local().sched.lock();
        g.s.set_quantum(quantum);
        g.poll.scale(timer::frequency());
    }
    local().time.started(timer::now());
}

/// What CPU `index` counts about its time (`CpuTime::read`, with the counter
/// read after its words) and
/// the number of CPUs that are up, None for a CPU past them (object_info
/// CPU). Takes no lock: the words are the owner's, read with one load each.
pub fn cpu_time(index: usize) -> Option<(usize, [u64; 3])> {
    let cpus = crate::smp::cpus();
    (index < cpus).then(|| (cpus, arch::cpu::block(index).local.time.read(timer::now)))
}

/// What CPU `index`, which is up, keeps for object_info THREAD_PLACE: the level of the last
/// thread it let go to EL0 (0 while it idles), the ticks since its last drain of commands and since
/// its stint began, and the bits of abi::PLACE_*: idle, polling, bell. Takes no lock: the words are
/// the owner's, read with one load each.
pub fn cpu_place(index: usize) -> (u8, u64, u64, u64) {
    let local = &arch::cpu::block(index).local;
    let (level, drained, stint) = local.place.read(timer::now);
    let idle = if local.time.asleep() {
        abi::PLACE_IDLE
    } else {
        0
    };
    let bits = idle | crate::idle::place_bits(index);
    (level, drained, stint, bits)
}

/// The timers of CPU `index` (object_info CPU_TIMERS), None for a CPU that
/// is not up. Takes no lock: each word is one load of an atomic of the owner.
pub fn cpu_timers(index: usize) -> Option<abi::CpuTimers> {
    if index >= crate::smp::cpus() {
        return None;
    }
    let local = &arch::cpu::block(index).local;
    let (pending, nearest) = crate::timer::unlocked(local);
    let (cleanup_top, cleanup_len) = cleanup::unlocked(local);
    // SAFETY: the scheduler's data is a static; only the atomic word is read.
    let armed = unsafe { Armed::word_unlocked(&raw const (*local.sched.as_ptr()).armed) };
    Some(abi::CpuTimers {
        pending,
        nearest,
        armed,
        cleanup_top,
        cleanup_len,
    })
}

/// A stopped thread becomes ready: the tail of its level with a new
/// quantum. The kernel takes a reference to it, which `exit` drops.
/// BAD_STATE for a thread that started before. thread::start comes here,
/// once it knows the thread's process lives.
pub fn start(t: NonNull<Thread>) -> Result<(), Error> {
    // The flag of START goes into the thread inside the section (cmd::post).
    crate::obj::assert_held();
    if !thread::mark_started(t) {
        return Err(Error::BadState);
    }
    thread::retain(t);
    if is_local(t) {
        // SAFETY: the caller holds a reference to `t`; the one taken above
        // keeps it alive, and a pool object never moves, until `exit`.
        unsafe { local().sched.lock().s.start(t, timer::now()) }
            .expect("a thread that started before");
    } else {
        crate::cmd::post(t, crate::cmd::START);
    }
    Ok(())
}

/// `start` with the time of the start given: the kernel tests that keep their own clock start a
/// thread at a time of theirs. The thread must run on this CPU.
#[cfg(feature = "ktest")]
pub fn start_at(t: NonNull<Thread>, now: u64) -> Result<(), Error> {
    crate::obj::assert_held();
    if !thread::mark_started(t) {
        return Err(Error::BadState);
    }
    thread::retain(t);
    assert!(is_local(t), "start_at: the thread runs on another CPU");
    // SAFETY: as in `start`.
    unsafe { local().sched.lock().s.start(t, now) }.expect("a thread that started before");
    Ok(())
}

/// Whether the thread `t` runs on this CPU, which changes its scheduling
/// state (cmd.rs).
#[inline(always)]
pub fn is_local(t: NonNull<Thread>) -> bool {
    thread::cpu_of(t) == arch::cpu::this().index()
}

/// The end of a wait of `t`, which the section took out of its queue:
/// ready on its own CPU, at once when that is this one, by a command
/// otherwise (cmd::WAKE). `cause` (abi::WAKE_*) is for the time stamps.
///
/// # Safety
/// As for `Scheduler::wake`.
#[inline(always)]
pub unsafe fn wake(k: &mut Locked<'_>, t: NonNull<Thread>, cause: u8) {
    crate::stamps::ready(t, cause);
    if is_local(t) {
        // SAFETY: the caller's promise.
        unsafe { k.s.wake(t, timer::now()) };
    } else {
        crate::cmd::post(t, crate::cmd::WAKE);
    }
}

/// `wake` by the reply to `t`'s own call: a round-robin thread goes to the
/// head of its level with the rest of its quantum
/// (Scheduler::wake_replied). A thread of another CPU wakes as by any other
/// command, at the tail with a new quantum: a thread of its level may run
/// there meanwhile, and the end of the caller's quantum would then pass at the
/// head of the queue and cost it a second round (stafeto#1746).
///
/// # Safety
/// As for `Scheduler::wake`.
#[inline(always)]
pub unsafe fn wake_replied(k: &mut Locked<'_>, t: NonNull<Thread>) {
    crate::stamps::ready(t, abi::WAKE_REPLY);
    if is_local(t) {
        // SAFETY: the caller's promise.
        unsafe { k.s.wake_replied(t, timer::now()) };
    } else {
        crate::cmd::post(t, crate::cmd::WAKE);
    }
}

/// `wake_units` of the sections of 32 units: the stage Replies and the
/// continuation of a process.
pub const CROWD_UNITS: [usize; 3] = [1, 2, 11];

/// The units of the wake of `t` in a section that wakes several threads under
/// one hold of OBJ (spec 7.7, #1325): `[plain, budget, inserts]` are those of
/// a thread with no budget or of another CPU, whose wake is a command, of one
/// with a budget, and of one whose wake puts an event into the heap
/// (`Server::wake_inserts`).
///
/// # Safety
/// `t` is alive and waits or is parked; OBJ is held.
#[inline(always)]
pub unsafe fn wake_units(t: NonNull<Thread>, [plain, budget, inserts]: [usize; 3]) -> usize {
    // SAFETY: the caller's promise; a budget is bound and let go under OBJ,
    // and lives while its thread has it.
    let Some(server) = unsafe { t.as_ref() }.sched.server() else {
        return plain;
    };
    if !is_local(t) {
        return plain;
    }
    // SAFETY: as above; the thread is of this CPU, whose budget no other CPU
    // changes.
    if !unsafe { server.as_ref() }.wake_inserts(timer::now()) {
        return budget;
    }
    if cfg!(feature = "break-wake-weight") {
        plain
    } else {
        inserts
    }
}

/// The thread `t`, parked and out of its process's list, continues: on its
/// CPU, by a command when that is another one (cmd::UNPARK).
///
/// # Safety
/// As for `Scheduler::unpark`.
pub unsafe fn unpark(k: &mut Locked<'_>, t: NonNull<Thread>) {
    if is_local(t) {
        // SAFETY: the caller's promise.
        unsafe { k.s.unpark(t, timer::now()) };
    } else {
        crate::cmd::post(t, crate::cmd::UNPARK);
    }
}

/// A boost of `t` to `level`: on its own CPU at once when that is this one,
/// by a command otherwise, which also moves its slot in the queue it waits
/// in and goes on along the chain of requests (cmd::BOOST, `serve_level`);
/// a thread of another CPU that the scheduler no longer holds is left alone.
/// True when it was done here.
///
/// # Safety
/// As for `Scheduler::boost`.
pub unsafe fn boost(k: &mut Locked<'_>, t: NonNull<Thread>, level: u8, ceiling: u8) -> bool {
    if is_local(t) {
        // SAFETY: the caller's promise.
        unsafe { k.s.boost(t, level, ceiling, true) };
        #[cfg(feature = "break-debug-raise-lets-go")]
        let_go(k, t);
        return true;
    }
    // The owner let the thread go (`exit`) and its end is on its way: the
    // number stays until `serve_exit`, so the chain of requests still finds
    // the thread, but a command posted now would stand in the queue past the
    // release of the kernel's reference.
    if !thread::is_held(t) {
        #[cfg(feature = "window-probe")]
        crate::window::boost_left_alone(t);
        return false;
    }
    // A command raises only: one that asks for no more than one before it for
    // the same request would change nothing and would interrupt the CPU of
    // the thread again.
    if crate::cmd::raises_asked(t, level.min(ceiling)) {
        crate::cmd::ask_boost(t, level, ceiling);
        crate::cmd::post(t, crate::cmd::BOOST);
    }
    false
}

/// What a sender queued behind `t` leaves with it (`Scheduler::expect`): on
/// this CPU at once, by the command BOOST otherwise, as `boost`. True when it
/// was done here.
///
/// # Safety
/// As for `Scheduler::boost`.
pub unsafe fn expect(k: &mut Locked<'_>, t: NonNull<Thread>, level: u8, ceiling: u8) -> bool {
    if !is_local(t) {
        // SAFETY: the caller's promise.
        return unsafe { boost(k, t, level, ceiling) };
    }
    // SAFETY: the caller's promise.
    unsafe { expect_in_place(k, t, level, ceiling) };
    true
}

/// `expect` for a thread that runs on this CPU or waits, as `boost_in_place`.
///
/// # Safety
/// As for `boost_in_place`.
pub unsafe fn expect_in_place(k: &mut Locked<'_>, t: NonNull<Thread>, level: u8, ceiling: u8) {
    // SAFETY: the caller's promise.
    unsafe { k.s.expect(t, level, ceiling) };
    #[cfg(feature = "break-debug-raise-lets-go")]
    let_go(k, t);
}

/// A boost of `t` to `level` with no command, for a thread that runs on this
/// CPU or waits. Another CPU may do it for a thread that waits only: until
/// the end of its wait its CPU touches it in sections under OBJ alone (the
/// event of its budget, and the wake), and a waiting thread stands in no
/// ready queue, so the boost changes its level and nothing else
/// (`Scheduler::boost`).
/// A thread that is ready or runs on another CPU takes a command
/// (`boost`). Checked in the test build.
///
/// # Safety
/// As for `Scheduler::boost`; `t` waits or runs on this CPU.
pub unsafe fn boost_in_place(
    k: &mut Locked<'_>,
    t: NonNull<Thread>,
    level: u8,
    ceiling: u8,
    client: bool,
) {
    debug_assert!(
        // SAFETY: the caller's promise; only the state is read.
        is_local(t) || unsafe { t.as_ref() }.sched.state() == kcore::sched::State::Waiting,
        "a thread of another CPU is boosted with no command while it does not wait"
    );
    // SAFETY: the caller's promise.
    unsafe { k.s.boost(t, level, ceiling, client) };
    #[cfg(feature = "break-debug-raise-lets-go")]
    let_go(k, t);
}

/// The deliberate break: a raise of its level lets a stopped thread go.
#[cfg(feature = "break-debug-raise-lets-go")]
fn let_go(k: &mut Locked<'_>, t: NonNull<Thread>) {
    // SAFETY: the caller's boost holds the thread, which its process lists.
    unsafe {
        if t.as_ref().sched.is_parked_listed() {
            crate::process::unlist_parked(t, k);
            unpark(k, t);
        }
    }
}

/// thread_bind_budget (spec 8): `t`, whose CPU is the budget's, gets the
/// rules `server` of a budget. BAD_STATE for a thread that started on another
/// CPU: that CPU's scheduler holds it, and no command binds a budget, which
/// needs a thread that is stopped or runs here (`budget::bind`). Under OBJ.
pub fn bind_budget(
    t: NonNull<Thread>,
    server: NonNull<kcore::budget::Server>,
) -> Result<(), Error> {
    crate::obj::assert_held();
    if thread::is_started(t) && !is_local(t) {
        return Err(Error::BadState);
    }
    let now = timer::now();
    locked(|k| {
        // SAFETY: the caller holds the thread; the budget lives while the
        // thread has it (`budget::bind` takes the binding's reference when
        // this succeeds), and a thread that has not started stands in no
        // list, so another CPU's scheduler holds nothing of it.
        unsafe { k.s.bind(t, server, now) }
    })
}

/// thread_bind_budget with no budget (spec 8): the budget of `t` leaves it
/// (`budget::unbind`). The same CPU rule as `bind_budget`: BAD_STATE for a
/// thread that started on another CPU, and for one that has no budget or
/// ended. One section of the scheduler's lock closes and charges the stint
/// that runs, takes the budget off the thread, sets its level (min of its
/// base and `free` of its process) and pays what it lent to the client of
/// its request; the servers it lifted follow its level once the lock is
/// gone. Returns the server that was the thread's. Under OBJ.
pub fn unbind_budget(
    t: NonNull<Thread>,
    new: Option<NonNull<kcore::budget::Server>>,
) -> Result<NonNull<kcore::budget::Server>, Error> {
    crate::obj::assert_held();
    if thread::is_started(t) && !is_local(t) {
        return Err(Error::BadState);
    }
    let now = timer::now();
    // SAFETY: the caller holds the thread, which holds its process.
    let free = unsafe { t.as_ref().process().as_ref() }.free();
    let (server, waits) = locked(|k| {
        // SAFETY: the thread is alive and its CPU is this one or it has not
        // started, so no other scheduler holds it; no borrow of its node is
        // alive.
        unsafe {
            let (server, lent) = k.s.unbind_budget(t, free, now)?;
            channel::pay_loan(k, t, lent);
            // A rebind is one section: the level is computed again for the new
            // budget before anyone can see the one at `free`.
            if let Some(new) = new {
                k.s.bind(t, new, now)
                    .unwrap_or_else(|_| kcore::fail_here!("a thread with no budget binds"));
            }
            Ok::<_, Error>((server, channel::requeue(t, k)))
        }
    })?;
    if let Some(w) = waits {
        // SAFETY: the thread still waits in `w`.
        unsafe { channel::raise(w) };
    }
    Ok(server)
}

/// The time a kernel test that keeps a clock of its own gives the replenishments that it fires (0
/// for the counter): `replenish` reads the counter otherwise.
#[cfg(feature = "ktest")]
pub static REPLENISH_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// REPLENISH: the replenishment event of the budget of `t`, a thread of this
/// CPU, fired (budget::fire): the thread goes back to its own level, and the
/// slot of one that waits follows it in its queue, as after a change of its
/// priority. Under OBJ.
// Out of line in the test kernels, whose loops tools/wcet/bounds.toml names
// with this call in them: no test calls it by hand any more.
#[cfg_attr(feature = "ktest", inline(never))]
pub fn replenish(t: NonNull<Thread>) {
    crate::obj::assert_held();
    // The server counts no event once it replenishes: an entry still in its
    // heap would stay there when the budget is freed. The kernels whose loops
    // are counted (icount) stay as they are.
    #[cfg(all(feature = "ktest", not(feature = "icount")))]
    assert!(
        !crate::budget::event_in_heap(t),
        "a replenishment with its event still in the heap"
    );
    let now = timer::now();
    #[cfg(feature = "ktest")]
    let now = match REPLENISH_AT.load(core::sync::atomic::Ordering::Relaxed) {
        0 => now,
        test_now => test_now,
    };
    let waits = locked(|k| {
        // SAFETY: the thread is alive: the budget names it while it is bound,
        // and the scheduler's threads are alive.
        unsafe {
            k.s.replenish(t, now);
            channel::review_level(k, t, now);
            channel::requeue(t, k)
        }
    });
    if let Some(w) = waits {
        // SAFETY: the thread still waits in `w`.
        unsafe { channel::raise(w) };
    }
}

/// START, served by the CPU of the thread, unless the thread ended since:
/// the kernel's reference goes with its EXIT.
pub fn serve_start(t: NonNull<Thread>) {
    crate::obj::assert_held();
    if !thread::is_held(t) {
        return;
    }
    // SAFETY: the kernel's reference, which `start` took, keeps the thread.
    unsafe { local().sched.lock().s.start(t, timer::now()) }.expect("a thread that started before");
}

/// UNPARK, served by the CPU of the thread, unless it ended since.
pub fn serve_unpark(t: NonNull<Thread>) {
    crate::obj::assert_held();
    if !thread::is_held(t) {
        return;
    }
    // SAFETY: as above; the portion that asked took the thread out of its
    // process's list.
    unsafe { local().sched.lock().s.unpark(t, timer::now()) };
}

/// WAKE, served by the CPU of the thread, unless it ended since, once the
/// copy of its message is made (cmd::drain waits for it).
pub fn serve_wake(t: NonNull<Thread>) {
    crate::obj::assert_held();
    if !thread::is_held(t) {
        return;
    }
    crate::stamps::ready(t, abi::WAKE_COMMAND);
    // SAFETY: as above; the section that asked took the thread out of its
    // queue.
    unsafe { local().sched.lock().s.wake(t, timer::now()) };
}

/// LEVEL and BOOST, served by the CPU of the thread, under OBJ: the new
/// level, then the boost, then the slot of a thread that waits follows its
/// level in its queue, and a rise goes on along the chain of requests
/// (`channel::requeue_after_command`).
pub fn serve_level(t: NonNull<Thread>) {
    crate::obj::assert_held();
    // What was asked goes whether or not the thread ended meanwhile: its
    // number is another thread's next, once it gives it back (EXIT).
    let (level, boost) = crate::cmd::take_level(t);
    if !thread::is_held(t) {
        return;
    }
    let now = timer::now();
    // SAFETY: the thread is alive and of this CPU.
    let before = unsafe { t.as_ref() }.priority();
    let waits = locked(|k| {
        // SAFETY: as above; the scheduler's threads are alive.
        unsafe {
            if level != 0 {
                let (priority, policy, tail) = unpack_level(level);
                let _ = k.s.set_priority(t, priority, policy, tail, now);
            }
            // The ask comes from a section that saw the thread hold a request
            // (or sit between the halves of reply_receive); this CPU serves it
            // later, and a thread that replied since works for nobody the
            // ask was made for: it is dropped. One that took its next
            // request meanwhile gets the larger level for that request.
            if boost != 0 {
                if t.as_ref().boost_token != 0
                    || matches!(thread::long(t), Some(thread::Long::Receive(_)))
                {
                    let (level, ceiling) = kcore::sched::unpack_boost(boost);
                    k.s.boost(t, level, ceiling, true);
                } else {
                    crate::cmd::forget_boost(t);
                }
            }
            channel::requeue_after_command(t, k, t.as_ref().priority() > before)
        }
    });
    if let Some(w) = waits {
        // SAFETY: the thread still waits in `w`.
        unsafe { channel::raise(w) };
    }
}

/// EXIT, served by the CPU of the thread: it leaves the scheduler, its
/// registers stop being the CPU's live ones, and the kernel's reference
/// goes when the asker left it to this CPU.
pub fn serve_exit(t: NonNull<Thread>) {
    crate::obj::assert_held();
    // The cause, a priority, in bits 0-7; bit 8 hands the reference over.
    let ask = crate::cmd::take_exit(t);
    let (cause, hand_over) = kcore::sched::unpack_exit(ask);
    let budget = locked(|k| {
        // SAFETY: the thread is alive and of this CPU, so its link is read
        // safely; a thread parked after the asker sent EXIT stands in the
        // ring of its process still, and leaves it before it ends.
        if unsafe { t.as_ref() }.sched.is_parked_listed() {
            // SAFETY: a parked thread belongs to its process list.
            unsafe { crate::process::unlist_parked(t, k) };
        }
        let now = timer::now();
        // SAFETY: as above.
        let ended = unsafe { k.s.exit(t, now) };
        if let Some((_, lent)) = ended {
            // SAFETY: the thread is alive, with no stint open.
            unsafe { channel::pay_loan(k, t, lent) };
        }
        if thread::current() == Some(t) {
            arch::user::clear_current();
        }
        // SAFETY: the thread is alive; its number goes back with its end.
        unsafe { thread::give_number(t, k.tokens) };
        ended.map(|(server, _)| server)
    });
    if let Some(server) = budget {
        // SAFETY: the thread had the budget, and the scheduler let it go.
        unsafe { crate::budget::unbound(server, cause) };
    }
    if hand_over {
        // SAFETY: the reference is the one `start` took, which the ask
        // handed to this CPU.
        unsafe { thread::release(t, cause) };
    }
}

/// The word of `thread_set_priority`'s ask: the priority, the policy and
/// the tail, with a bit that says there is one.
fn pack_level(priority: u8, policy: Policy, tail: bool) -> u16 {
    1 << 15
        | u16::from(tail) << 9
        | u16::from(policy == Policy::RoundRobin) << 8
        | u16::from(priority)
}

fn unpack_level(word: u16) -> (u8, Policy, bool) {
    (
        (word & 0xff) as u8,
        if word & 0x100 != 0 {
            Policy::RoundRobin
        } else {
            Policy::Fifo
        },
        word & 0x200 != 0,
    )
}

/// Ends `t` for the scheduler, whatever its state: it never runs again,
/// its number goes back to the table (thread::give_number), and the
/// reference the kernel took at `start` goes, with `cause` for the cleanup
/// its last reference starts. A thread that waits in `send` or `receive`,
/// or for a reply, first leaves the queue its slot stands in
/// (channel::cancel), and the reference of its wait goes too (spec 6.8,
/// 7.7). When `t` was the running thread, `resume` decides who runs next.
/// A thread that ended before stays as it is. O(1).
///
/// # Safety
/// `t` is alive. When the kernel's reference is its last, `t` is queued
/// for cleanup here, and the caller does not use it afterwards.
pub unsafe fn exit(t: NonNull<Thread>, cause: u8) {
    // A thread that started runs on its CPU, which ends it (cmd::EXIT); one
    // that never started stands in no scheduler. The CPU's own end of a
    // thread with commands on their way leaves the kernel's reference and
    // the number to the command EXIT, which follows them (`serve_exit`).
    let started = thread::is_started(t);
    let remote = started && !is_local(t);
    let (held, waited, budget) = locked(|k| {
        let deferred = remote || (started && crate::cmd::pending(t));
        // SAFETY: `t` is alive. Its link belongs to its own CPU (a ready
        // queue changes it with no OBJ), so only a thread of this CPU is
        // taken off the ring of parked threads here; the CPU of another
        // thread does it in `serve_exit`.
        if !remote && unsafe { t.as_ref() }.sched.is_parked_listed() {
            // SAFETY: a parked thread belongs to its process list.
            unsafe { crate::process::unlist_parked(t, k) };
        }
        // SAFETY: `t` and the scheduler's threads are alive; the queue
        // gives up the thread before the scheduler ends it.
        let waited = unsafe { channel::cancel(t, k) };
        let mut budget = None;
        if !remote {
            let now = timer::now();
            // SAFETY: as above.
            let ended = unsafe { k.s.exit(t, now) };
            if let Some((server, lent)) = ended {
                // SAFETY: the thread is alive, with no stint open.
                unsafe { channel::pay_loan(k, t, lent) };
                budget = Some(server);
            }
        }
        if deferred {
            // The number goes back once the owner ended the thread
            // (`serve_exit`): the arguments of its commands lie under it.
            crate::cmd::ask_exit(t, thread::mark_ended(t), cause);
            crate::cmd::post(t, crate::cmd::EXIT);
            return (false, waited, budget);
        }
        // SAFETY: as above.
        unsafe { thread::give_number(t, k.tokens) };
        (thread::mark_ended(t), waited, budget)
    });
    if let Some(server) = budget {
        // SAFETY: the thread had the budget, and the scheduler let it go.
        unsafe { crate::budget::unbound(server, cause) };
    }
    if let Some(via) = waited {
        // SAFETY: the reference was the wait's.
        unsafe { via.let_go(cause) };
    }
    if thread::current() == Some(t) {
        arch::user::clear_current();
    }
    if held {
        // SAFETY: the reference `start` took ends with the thread.
        unsafe { thread::release(t, cause) };
    }
}

/// The thread on the CPU: the one whose call or fault the kernel serves
/// now; None while the kernel runs a portion of cleanup or idles.
pub fn running() -> Option<NonNull<Thread>> {
    local().sched.lock().s.running()
}

/// Interrupt only an existing send or receive. The thread remains alive,
/// retaining its number and message buffer. No interrupt is queued for a
/// future call. A thread that waits for the reply to an accepted request
/// is not interrupted: BAD_STATE, as for a thread that waits for nothing,
/// and the reply comes once (spec 6.1). Wait references and moved handles
/// are released outside OBJ. O(1), at most four handles.
///
/// # Safety
/// `t` is alive and the caller holds a reference throughout this call.
pub unsafe fn interrupt(t: NonNull<Thread>, cause: u8) -> Result<(), Error> {
    // SAFETY: as the caller promises.
    unsafe {
        interrupt_if(t, Cause::At(cause), |thread| match thread.waits {
            Some(Wait::Receive(_) | Wait::Send(_)) => Ok(true),
            Some(Wait::Reply(_)) | None => Err(Error::BadState),
        })
    }
}

/// The level of the cleanup an interruption may cause: given, or that of the thread that
/// asks, read only where something is released (`interrupt_if`).
pub enum Cause {
    At(u8),
    Of(NonNull<Thread>),
}

impl Cause {
    fn level(self) -> u8 {
        match self {
            Cause::At(level) => level,
            // SAFETY: the thread that asks is alive: it is the caller.
            Cause::Of(t) => unsafe { t.as_ref() }.cleanup_level(),
        }
    }
}

/// thread_upcall_request: the look at the target's state, the request
/// and the look at its wait happen under OBJ with the
/// interruption they decide, so no other path can start or end the wait
/// in between (spec 8.1). BAD_STATE for a stopped or ended thread. A
/// request that enables an entry ends a send or receive as `interrupt`
/// does; otherwise, and for a thread that waits for a reply, it stays
/// pending, and the entry comes on the thread's next way to EL0, after the
/// reply. A thread of another CPU gets an interrupt from the request that
/// raises its `pending`.
///
/// # Safety
/// As for `interrupt`.
pub unsafe fn request_upcall(t: NonNull<Thread>, cause: Cause) -> Result<(), Error> {
    let mut first = false;
    // SAFETY: as the caller promises.
    unsafe {
        interrupt_if(t, cause, |thread| {
            if !thread.is_held() {
                return Err(Error::BadState);
            }
            let asked = thread.upcall.request()?;
            first = asked.first;
            Ok(asked.open && matches!(thread.waits, Some(Wait::Receive(_) | Wait::Send(_))))
        })
    }?;
    if (first || cfg!(feature = "break-ring-every-request")) && !is_local(t) {
        // The thread may be at EL0 on its CPU: that CPU enters the kernel
        // and the way back to EL0 finds the request (thread::run). The
        // request that raised `pending` sends the one interrupt.
        crate::cmd::kick(thread::cpu_of(t));
    }
    Ok(())
}

/// Under the lock, `decide` says whether to end the send or receive of
/// `t`; then the interruption runs in the same critical section.
///
/// # Safety
/// As for `interrupt`.
unsafe fn interrupt_if(
    t: NonNull<Thread>,
    cause: Cause,
    decide: impl FnOnce(&mut Thread) -> Result<bool, Error>,
) -> Result<(), Error> {
    let waited = locked(|k| {
        // SAFETY: the caller holds the thread; waits and queue membership
        // change together under this lock. A live IPC waiter is blocked.
        unsafe {
            if !decide(&mut *t.as_ptr())? {
                return Ok(None);
            }
            // `decide` lets only a send or a receive through: the wait
            // for a reply is never taken back (spec 6.1).
            debug_assert!(matches!(
                t.as_ref().waits,
                Some(Wait::Receive(_) | Wait::Send(_))
            ));
            let waited = channel::withdraw(t, k);
            syscall::set_result(t, Err(Error::Interrupted));
            wake(k, t, abi::WAKE_OTHER);
            Ok::<_, Error>(Some(waited))
        }
    })?;
    let Some(waited) = waited else {
        return Ok(());
    };
    // A wait on a channel holds a reference that is never the last one: an open channel has
    // a handle with RECEIVE, and the queue holds a closed one until its waits end. With no
    // handle in transit nothing can then be queued for cleanup, so the level of the caller
    // stays unread and the priority of the waiter serves.
    let level = match waited {
        Some(channel::Via::Channel(_))
            // SAFETY: the caller holds the thread.
            if !unsafe { thread::in_transit(t) } =>
        {
            // SAFETY: the caller holds the thread.
            unsafe { t.as_ref().priority() }
        }
        _ => cause.level(),
    };
    // SAFETY: queued send handles are still owned by the interrupted thread.
    unsafe { thread::drop_transit(t, level) };
    if let Some(via) = waited {
        // SAFETY: withdraw removed the wait that held this reference.
        unsafe { via.let_go(level) };
    }
    Ok(())
}

/// yield: the running thread goes to the tail of its level with a new
/// quantum; `resume` runs the next thread of that level, or the same one
/// when it is alone there. Lower levels never run through yield.
pub fn yield_running() {
    // SAFETY: the scheduler's threads are alive (`start`).
    unsafe { local().sched.lock().s.yield_running(timer::now()) };
}

/// thread_set_priority: `priority` (1-63) becomes the base priority of
/// `t`, and the effective one follows unless a boost keeps it higher (spec
/// 6.6); the thread moves by the rules of `pthread_setschedprio`
/// (kcore::sched), and the slot of one that waits moves in its queue by
/// the same rules (spec 6.1, 6.3; channel::requeue); then, after the lock,
/// a channel at its stage Close or a process at its stage Replies that it
/// waits in follows its top waiter (channel::raise, spec 7.7). The next
/// `resume` runs a thread raised above the running one, or another one
/// when the running thread lowered itself below it. BAD_STATE for a
/// thread that ended.
pub fn set_priority(
    t: NonNull<Thread>,
    priority: u8,
    policy: Policy,
    tail: bool,
) -> Result<(), Error> {
    let now = timer::now();
    if thread::is_started(t) && !is_local(t) {
        // The CPU of the thread applies it, moves the slot of a thread that
        // waits and goes on along the chain of requests (`serve_level`).
        // A thread that ended is BAD_STATE, as for a local one.
        return locked(|_| {
            if !thread::is_held(t) {
                return Err(Error::BadState);
            }
            crate::cmd::ask_level(t, pack_level(priority, policy, tail));
            crate::cmd::post(t, crate::cmd::LEVEL);
            Ok(())
        });
    }
    let waits = locked(|k| {
        // A level another CPU asked for before this call must not land after it.
        crate::cmd::drop_level(t);
        // SAFETY: the caller holds a reference to `t`; the scheduler's
        // threads are alive, and so is the channel a thread waits in.
        unsafe {
            k.s.set_priority(t, priority, policy, tail, now)?;
            Ok::<_, Error>(channel::requeue(t, k))
        }
    })?;
    if let Some(w) = waits {
        // SAFETY: the thread still waits in `w`.
        unsafe { channel::raise(w) };
    }
    Ok(())
}

/// What OBJ guards for the rest of the kernel: the
/// scheduler, and the table of thread numbers.
pub struct Locked<'a> {
    pub s: &'a mut Scheduler<Thread>,
    pub tokens: &'a mut Tokens,
}

/// Runs `f` under OBJ. The queues of channels and of
/// accepted requests hold the slots of threads that wait
/// (kcore::notify::Queue), and requests take tokens from the table of
/// thread numbers, so the code that changes them, with the threads'
/// states, runs here.
pub fn locked<R>(f: impl FnOnce(&mut Locked<'_>) -> R) -> R {
    crate::obj::assert_held();
    let mut g = local().sched.lock();
    let mut tokens = TOKENS.lock();
    f(&mut Locked {
        s: &mut g.s,
        tokens: &mut tokens,
    })
}

/// The fast path of send (spec 6.4): `meet` runs under OBJ,
/// as under `locked`, given the counter value `hand_off` read before the
/// lock (the sender's stint ends and the receiver's begins at it), and
/// either makes the meeting and returns the receiver, or returns None and
/// changes nothing. The receiver then runs at once in place of the caller,
/// which waits (Scheduler::hand_off), with a new quantum from now, and the
/// timer is armed for the deadline it needs: the nearer of the end of that
/// quantum when the receiver is round robin and the nearest timer of a
/// program (timer::first_for_hand_off), read after the meeting, which may
/// put the event of the sender's budget in its heap (spec 8, 10). The state is the one `wake` and the next decision would
/// leave; the caller runs the receiver (thread::run). The check of the
/// receiver's level is made once more after the budgets' operations of the
/// meeting (Scheduler::hand_off): a receiver that no longer stands above
/// every ready thread and the cleanup `cleanup` is woken as the slow path
/// wakes it, and the result is Some(None): the meeting is made, nothing
/// runs at once. O(1).
pub fn hand_off(
    cleanup: Option<u8>,
    meet: impl FnOnce(&mut Locked<'_>, u64) -> Option<NonNull<Thread>>,
) -> Option<Option<NonNull<Thread>>> {
    let now = timer::now();
    crate::obj::assert_held();
    let mut g = local().sched.lock();
    let g = &mut *g;
    // The decision that ran the caller took the deadline that fired, and
    // no interrupt came since: its latency needs no more.
    #[cfg(feature = "ktest")]
    assert!(g.fired.0 == 0, "a fired deadline waits at the fast path");
    let mut tokens = TOKENS.lock();
    let r = meet(
        &mut Locked {
            s: &mut g.s,
            tokens: &mut tokens,
        },
        now,
    )?;
    // SAFETY: the receiver is alive, and `meet` made it the meeting's: it
    // waits in no queue.
    if !unsafe { g.s.hand_off(r, now, cleanup) } {
        crate::stamps::ready(r, abi::WAKE_REQUEST);
        return Some(None);
    }
    let next_timer = crate::timer::first_for_hand_off();
    // The break: the fast path forgets the deadlines of the heaps, the end
    // of a closed gate among them.
    #[cfg(feature = "break-lpi-gate-hand-off")]
    let next_timer = next_timer.filter(|_| false);
    let deadline =
        crate::stamps::pc_deadline(g.s.running().is_some(), now, g.s.deadline(next_timer));
    g.armed.set(&mut VirtualTimer, deadline);
    Some(Some(r))
}

/// Whether this CPU has no thread to run (the sampler's counters tell a
/// deadline that came due while it idled).
#[cfg(feature = "stamps-pc")]
pub fn is_idle() -> bool {
    local().sched.lock().s.running().is_none()
}

/// The CPU enters the kernel for an interrupt, at `now`: the running
/// thread's stint ends here and begins again when it returns to EL0
/// (`stint_starts`, spec 8). O(1); a second call in the same visit changes
/// nothing.
#[inline(never)]
pub fn interrupt_entered(now: u64) {
    let mut g = local().sched.lock();
    // SAFETY: the scheduler's threads are alive.
    unsafe { g.s.interrupt_entered(now) };
}

/// The handling of an interrupt begins: `interrupt_entered` at the time of
/// now, unless an entry from EL0 closed the stint already (the vector reads
/// the time once, and the second call would change nothing). One section of
/// the scheduler's lock; the counter is read only when it is needed.
#[inline(never)]
pub fn interrupt_handled() {
    let mut g = local().sched.lock();
    if g.s.visit_open() {
        return;
    }
    // SAFETY: the scheduler's threads are alive.
    unsafe { g.s.interrupt_entered(timer::now()) };
}

/// The thread `next` returns to EL0 at `now`: its stint begins, if it
/// waited for this (`Node::stint_pending`).
#[inline(always)]
pub fn stint_starts(next: NonNull<Thread>, now: u64) {
    let mut g = local().sched.lock();
    // SAFETY: `next` is alive and the CPU's running thread.
    unsafe { g.s.stint_starts(next, now) };
}

/// The timer's interrupt, before its EOI: the timer goes off, since its
/// line is level-triggered and must be quiet by the EOI, and a round-robin
/// thread whose quantum is over goes to the tail of its level; an
/// interrupt that came for a timer of a program ends no quantum. Then each
/// level of timers of programs whose top expired queues its firing in the
/// cleanup queue at that level, after OBJ (spec 10).
/// `resume` arms the timer again. The deadline that fired, CNTV_CVAL_EL0,
/// waits for the next thread to run, which measures the latency for
/// KSTATS.
pub fn timer_fired() {
    let now = timer::now();
    // Before any lock: a CPU stuck elsewhere must not stop this look.
    crate::watchdog::check(now);
    {
        let mut g = local().sched.lock();
        let g = &mut *g;
        g.fired = (timer::cval().max(1), g.waking);
        // The line must drop before the EOI whatever `armed` remembers: the
        // hardware said the timer is on.
        VirtualTimer.disarm();
        g.armed.forget();
        // SAFETY: the scheduler's threads are alive.
        unsafe { g.s.tick(now) };
        if g.gate.due(now) {
            gic::lpis(true);
        }
    }
    crate::timer::expire(now);
}

/// This CPU's timer interrupts it `ticks` from now at the latest: the deadline
/// the decision armed stays where it is nearer. Any interrupt brings the
/// thread that runs back into the kernel, and the next decision arms the timer
/// anew.
#[cold]
#[inline(never)]
pub fn interrupt_within(ticks: u64) {
    let at = timer::now() + ticks;
    let mut g = local().sched.lock();
    let at = g.armed.get().map_or(at, |armed| armed.min(at));
    g.armed.set(&mut VirtualTimer, Some(at));
}

/// The way out of the kernel (spec 8.1, 7.7): `exit_loop` on the empty
/// kernel stack, so that neither a portion of cleanup nor the idle wait
/// depends on how deep the caller was. The caller's stack holds nothing
/// with a `Drop`: it is abandoned.
pub fn resume() -> ! {
    resume_inline()
}

/// The body of `resume`, in the caller's code: the way out of a call from
/// EL0 takes it with no call and no frame of its own (null and S5 guards).
#[inline(always)]
pub fn resume_inline() -> ! {
    crate::obj::end_test_scope();
    // A section on the stack would stay open for good.
    crate::obj::assert_not_held();
    // The copy of a message and the commands of the call go out here: every
    // exit of the kernel passes this point, a call that never returns
    // (thread_exit, process_exit, the end of a process by a fault) included.
    crate::thread::flush_copy();
    arch::on_empty_stack!(exit_loop)
}

/// `resume` for a call that holds a section: the section ends here, before
/// the stack is abandoned.
pub fn resume_from(section: crate::obj::Section) -> ! {
    drop(section);
    resume()
}

/// The loop every way out of the kernel takes: an interrupt that is
/// pending is acknowledged and handled first; then the decision, and the
/// chosen thread runs at EL0, one portion of cleanup runs, or the kernel
/// sleeps until an interrupt. A portion begins only with no interrupt
/// pending. TTBR0, TPIDR_EL1 and the FP registers keep
/// the last thread's meanwhile, so going back to that thread costs
/// nothing; the idle wait takes TTBR0 off it (`aspace::leave`). Leaves only through thread::run.
/// A turn of the loop takes OBJ at most once, so that the poll for an
/// interrupt between two takes keeps the wait for it short (spec 8.1): the
/// handling of an interrupt, the freeing of up to qsbr::RECLAIM_BATCH retired
/// objects, the park of a thread of a gated process, or a portion of cleanup,
/// each ends its turn.
extern "C" fn exit_loop() -> ! {
    loop {
        let now = timer::now();
        polled_at(now);
        if arch::irq_pending()
            && let Some(ack) = gic::acknowledge()
        {
            crate::interrupt::handle(ack);
            // The commands the interrupt posted go out before the next turn,
            // which polls again first.
            crate::cmd::flush_posted();
            continue;
        }
        // The probe kernel's line about a new generation of ASIDs is written here, at
        // the start of a turn and never on the way to EL0: a record there would claim the
        // arming of the log's wake after this turn's poll, and its post (the SGI the
        // record sends) would come at the next entry of the kernel.
        #[cfg(feature = "asid-probe")]
        crate::mm::aspace::say_generation();
        // The commands of other CPUs for programs run below the services'
        // levels: a section of them is a turn of its own.
        if crate::cmd::ordinary_hinted() && crate::cmd::ordinary_turn() {
            crate::cmd::flush_posted();
            continue;
        }
        match decide(now) {
            Some(Decision::Run(t)) => {
                // The kernel stack is empty and a way to EL0 follows: a
                // quiescent point for the objects other CPUs retire, and the
                // end of a wait for every CPU to be in the kernel once (qsbr).
                // What this CPU retired and whose period passed goes in a
                // turn of its own, before the thread runs.
                if crate::qsbr::pending() && crate::qsbr::pass() {
                    continue;
                }
                thread::run(t)
            }
            // Another line of the same priority shows only after the EOI
            // of the one just handled (GICv2 running priority): poll again
            // first. Deciding again costs nothing: the running thread went
            // to the head of its level already.
            Some(Decision::Clean) if arch::irq_pending() => {}
            Some(Decision::Clean) => {
                // The kernel stack is empty: a quiescent point, where what
                // this CPU retired and whose period passed goes in a turn of
                // its own, before the portion (qsbr). The way to EL0 is one
                // too, for the objects another CPU retires (stage 4).
                if crate::qsbr::pending() && crate::qsbr::pass() {
                    continue;
                }
                cleanup::portion();
                crate::cmd::flush_posted();
            }
            Some(Decision::Idle) => {
                // Nothing runs: what this CPU retired goes before it sleeps.
                if crate::qsbr::pending() && crate::qsbr::pass() {
                    continue;
                }
                sleep()
            }
            None => {}
        }
    }
}

/// Whether one section of the ordinary commands of other CPUs runs now
/// (cmd::ordinary_turn). `waits`: some wait; `cleanup`: the level of the
/// cleanup queue. They go at once while no thread and no cleanup at the
/// services' levels runs or is ready, and once in a window otherwise.
pub fn command_turn(waits: bool, cleanup: Option<u8>) -> bool {
    let window = timer::clock().ns_to_ticks(kcore::cmdgate::WINDOW_NS);
    let now = timer::now();
    let mut g = local().sched.lock();
    let g = &mut *g;
    let urgent = |level: u8| level >= kcore::cmdgate::URGENT_CEILING;
    // SAFETY: the running thread is alive (the contract of `start`).
    let running =
        g.s.running()
            .is_some_and(|t| urgent(unsafe { t.as_ref() }.sched.priority()));
    let busy = running || g.s.ready().top().is_some_and(urgent) || cleanup.is_some_and(urgent);
    #[cfg(feature = "break-cmd-no-defer")]
    let busy = busy && false;
    let before = g.commands.due();
    let turn = g.commands.turn(waits, busy, now, window);
    let due = g.commands.due();
    // The end of a window joins the deadlines of the CPU's timers, so that
    // a decision arms the timer for it at no cost of its own.
    #[cfg(feature = "break-cmd-no-due")]
    let due = due.filter(|_| false);
    if due != before {
        crate::timer::window(due);
    }
    turn
}

/// Decides what the kernel does from now on and arms the timer for the
/// deadline that needs: the nearer of the end of a round-robin thread's
/// quantum and the nearest timer of a program (timer::first_for_decide); only the
/// timer for a FIFO thread, for cleanup or while idle (spec 8, 10). The
/// nearest timer is read after the choice, which puts events of budgets in
/// the heaps (a preempted thread whose budget is gone has its replenishment
/// armed): under `locked-decide` the lock of the timers is taken under the
/// scheduler's there, as `budget::arm` takes it. A thread chosen
/// after a timer's interrupt ends that interrupt's latency. `now` is the
/// counter as `exit_loop` read it before the poll for an interrupt, or after
/// the one it handled.
fn decide(now: u64) -> Option<Decision<Thread>> {
    #[cfg(feature = "locked-decide")]
    let cleanup = cleanup::top();
    #[cfg(not(feature = "locked-decide"))]
    let cleanup = cleanup::top_for_decide();
    let mut g = local().sched.lock();
    let g = &mut *g;
    // SAFETY: the scheduler's threads are alive.
    let decision = unsafe { g.s.pick(now, cleanup) };
    if let Decision::Run(t) = decision
        && crate::process::gated_thread(t)
    {
        // A gated process parks its thread: the parked list is a link.
        crate::obj::serving(crate::obj::ENTRY_PARK);
        let _obj = crate::obj::lock();
        let mut tokens = TOKENS.lock();
        let mut k = Locked {
            s: &mut g.s,
            tokens: &mut tokens,
        };
        crate::process::park_selected(t, &mut k);
        // The turn ends with the section, whether the thread was parked or
        // the gate opened between the hint and the lock: the next turn polls
        // for an interrupt and decides again (a thread that was not parked
        // is chosen again), so that the turn takes OBJ once.
        return None;
    }
    if let Decision::Run(_) = decision
        && g.fired.0 != 0
    {
        let (deadline, woke) = core::mem::take(&mut g.fired);
        let latency = now.saturating_sub(deadline);
        let max = if woke {
            &mut g.idle_latency
        } else {
            &mut g.irq_latency
        };
        *max = (*max).max(latency);
    }
    if let Decision::Idle = decision {
        // Nothing runs after the interrupt: the sleep that follows is no
        // part of its latency.
        g.fired = (0, false);
    }
    #[cfg(feature = "locked-decide")]
    let next_timer = crate::timer::first();
    #[cfg(not(feature = "locked-decide"))]
    let next_timer = crate::timer::first_for_decide();
    let deadline =
        crate::stamps::pc_deadline(g.s.running().is_some(), now, g.s.deadline(next_timer));
    g.armed.set(&mut VirtualTimer, deadline);
    Some(decision)
}

/// Nothing to do: sleeps in `wfi` with interrupts masked until one is
/// pending, and handles it; the time asleep counts for KSTATS.
fn sleep() {
    crate::mm::aspace::leave();
    crate::testpoint::idle();
    let slept = timer::now();
    #[cfg(feature = "smp-measure")]
    crate::smpm::resumed(slept);
    #[cfg(feature = "measure")]
    crate::obj::stretch_ends(slept);
    local().place.idles(slept);
    local().time.sleeps(slept);
    crate::qsbr::idle();
    // The window of the poll (idle.rs); a bell ends it like an SGI would.
    let window = crate::idle::window(local().sched.lock().poll.window());
    let began = timer::now();
    let (ack, bell, hit) = if window == 0 {
        (gic::wait(), false, false)
    } else {
        let polled = crate::idle::poll(window);
        let ack = if polled.quiet {
            gic::wait()
        } else if arch::irq_pending() {
            gic::acknowledge()
        } else {
            None
        };
        (ack, polled.bell, !polled.quiet)
    };
    crate::qsbr::awake();
    let woke = timer::now();
    #[cfg(feature = "smp-measure")]
    crate::smpm::entered(woke);
    #[cfg(feature = "smp-measure")]
    crate::smpm::polled(window, hit, woke.saturating_sub(began));
    #[cfg(feature = "smp-measure")]
    crate::smpm::periodic(woke);
    #[cfg(not(feature = "smp-measure"))]
    let _ = hit;
    #[cfg(feature = "measure")]
    crate::obj::stretch_begins(woke);
    local().time.woke(woke);
    local().place.woke(woke);
    {
        let mut g = local().sched.lock();
        g.idle += woke.saturating_sub(slept);
        g.waking = true;
        if crate::idle::on() {
            g.poll.woke(woke.saturating_sub(began));
        }
    }
    if let Some(ack) = ack {
        crate::interrupt::handle(ack);
        crate::cmd::flush_posted();
    }
    if bell {
        // The same as the SGI of the commands (smp.rs).
        if !crate::idle::skips_drain() {
            crate::cmd::drain();
        }
        crate::cmd::flush_posted();
    }
    local().sched.lock().waking = false;
}

/// The ready thread that runs next at `level`.
#[cfg(feature = "ktest")]
pub fn first(level: u8) -> Option<NonNull<Thread>> {
    local().sched.lock().s.ready().first(level)
}

/// What the scheduler holds now (test builds).
#[cfg(feature = "ktest")]
pub struct View {
    /// The running thread, and the first ready thread of the top level.
    pub running: Option<NonNull<Thread>>,
    pub ready: Option<NonNull<Thread>>,
    /// The deadline the scheduler needs with no timer of a program: the end
    /// of the running thread's quantum when it is round robin.
    pub slice_end: Option<u64>,
    /// The deadline the timer holds.
    pub armed: Option<u64>,
}

/// The scheduler's `View` now (test builds).
#[cfg(feature = "ktest")]
pub fn view() -> View {
    let g = local().sched.lock();
    View {
        running: g.s.running(),
        ready: g.s.ready().top().and_then(|l| g.s.ready().first(l)),
        slice_end: g.s.deadline(None),
        armed: g.armed.get(),
    }
}

/// Forgets the longest latencies, so that a test measures its own.
#[cfg(feature = "ktest")]
pub fn reset_latencies() {
    let mut g = local().sched.lock();
    g.idle_latency = 0;
    g.irq_latency = 0;
}
