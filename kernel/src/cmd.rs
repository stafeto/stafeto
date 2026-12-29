// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Commands between CPUs (SMP stage 4, decision 1): the state of a thread's
//! scheduling belongs to the CPU the thread runs on (`thread::cpu_of`), and
//! only that CPU changes it. Another CPU that needs a change posts a command
//! for the thread: a flag in the thread (`WAKE`, `START`, `UNPARK`, `LEVEL`,
//! `BOOST`, `EXIT`), the arguments in the thread's own words, and the thread
//! in a queue of commands to the CPU of the thread, then an SGI. Each CPU
//! has two, urgent and ordinary, by the ceiling of the thread's process
//! (kcore::cmdgate): every other CPU writes them, their owner reads them. A
//! writer takes a place and fills it, the reader takes the places in the
//! order they were taken and stops at a place not yet filled, so no sender
//! comes before another by its number. No writer and no reader waits: a
//! thread stands in the queues once at most (the reader clears the flags when
//! it takes the thread, and the first command after that puts the thread in a
//! queue again), so THREADS places are enough and a full queue cannot
//! happen.
//!
//! A section posts into the CPU's outbox (`post`): the flag goes into the
//! thread inside the section, under OBJ, so that the owner's own end of the
//! thread sees a command on its way (`pending`) and hands the kernel's
//! reference to the command (`sched::exit`). The outbox is sent at the top
//! of the loop of the way out of the kernel (`flush`), after the copy of a
//! message that a woken thread reads (thread::flush_copy), and after the
//! section under OBJ ended: the thread goes into the queue and the SGI is no
//! part of its hold. The owner takes the urgent commands where it handles the
//! SGI (`drain`) and the ordinary ones on the way out before it chooses a
//! thread (`ordinary_turn`), on an empty kernel stack, and serves each thread's flags in a
//! fixed order, as many of them in one section as the units of DRAIN_BATCH hold; a thread that
//! ended meanwhile is skipped, and a woken thread waits for the copy of its
//! message first (`drain`).

use crate::arch::cpu::{self, MAX_CPUS};
use crate::arch::gic;
use crate::channel::Wait;
use crate::local::local;
use crate::thread::{self, THREADS, Thread};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use kcore::cmdgate::URGENT_CEILING;
use kcore::gic::SGI_CMD;
use kcore::sched::{pack_boost, pack_exit, unpack_boost, unpack_exit};

/// The thread waits and its wait ended (Scheduler::wake).
pub const WAKE: u8 = 1;
/// The thread started (Scheduler::start); the kernel's reference is held.
pub const START: u8 = 2;
/// The thread leaves the parked list of its process (Scheduler::unpark).
pub const UNPARK: u8 = 4;
/// A new base priority or policy (`ask_level`).
pub const LEVEL: u8 = 8;
/// A boost to a level (`ask_boost`).
pub const BOOST: u8 = 16;
/// The thread ends (`ask_exit`).
pub const EXIT: u8 = 32;

/// The arguments of the commands LEVEL, BOOST and EXIT, by thread number,
/// three words of 16 bits in one: the last value of each stands. Every
/// access is in a section under OBJ (the asker's, the owner's `serve_level`
/// and `serve_exit`, the end of the number's thread), so plain loads and
/// stores do. A thread keeps its number until its EXIT is served.
static ASKED: [AtomicU64; THREADS] = [const { AtomicU64::new(0) }; THREADS];

const LEVEL_SHIFT: u32 = 0;
const BOOST_SHIFT: u32 = 16;
const EXIT_SHIFT: u32 = 32;
/// The highest level a command BOOST has asked for the thread, which counts
/// while the thread is marked (`thread::is_boosted`). The level written here
/// is either the thread's already or stands in a command not yet served, so
/// every place that takes a level a boost gave calls `forget_boost`:
/// `unboost` in `receive` and in `reply_on`, the review of `review_level` and
/// the ask `serve_level` drops.
const RAISED_SHIFT: u32 = 48;
const WORD: u64 = 0xffff;

fn asked<'a>(t: NonNull<Thread>) -> &'a AtomicU64 {
    crate::obj::assert_held();
    &ASKED[usize::from(thread::index(t))]
}

fn put(t: NonNull<Thread>, shift: u32, word: u16) {
    let a = asked(t);
    let all = a.load(Ordering::Relaxed);
    a.store(
        all & !(WORD << shift) | u64::from(word) << shift,
        Ordering::Relaxed,
    );
}

fn peek(t: NonNull<Thread>, shift: u32) -> u16 {
    ((asked(t).load(Ordering::Relaxed) >> shift) & WORD) as u16
}

/// The new priority and policy asked of `t`, a word of `pack_level`.
pub fn ask_level(t: NonNull<Thread>, word: u16) {
    put(t, LEVEL_SHIFT, word);
}

/// The boost asked of `t`: the larger of two asks stands (a boost only
/// raises).
pub fn ask_boost(t: NonNull<Thread>, level: u8, ceiling: u8) {
    let ask = pack_boost(level, ceiling);
    let old = peek(t, BOOST_SHIFT);
    let stands = {
        let (level, ceiling) = unpack_boost(old);
        level.min(ceiling)
    };
    if old == 0 || stands < level.min(ceiling) {
        put(t, BOOST_SHIFT, ask);
    }
}

/// Whether a boost of `t`, a thread of another CPU, to `level` raises what
/// its CPU was asked for and still holds or will serve, which it then
/// records.
pub fn raises_asked(t: NonNull<Thread>, level: u8) -> bool {
    // The breaks: every ask is posted, however many came before it. A lift
    // that goes on with no rise (`break-lift-no-rise`) goes round a cycle of
    // two CPUs only when this record does not stop it either.
    let every = cfg!(any(
        feature = "break-boost-repeat",
        feature = "break-lift-no-rise"
    ));
    if thread::is_boosted(t) && u16::from(level) <= peek(t, RAISED_SHIFT) && !every {
        return false;
    }
    put(t, RAISED_SHIFT, level.into());
    thread::set_boosted(t, true);
    true
}

/// The next boost of `t` is posted whatever its level (`RAISED_SHIFT`), under
/// OBJ. One load for a thread with nothing recorded, on the way of `receive`
/// and of a reply.
#[inline(always)]
pub fn forget_boost(t: NonNull<Thread>) {
    crate::obj::assert_held();
    if thread::is_boosted(t) {
        thread::set_boosted(t, false);
    }
}

/// The end of `t`: the cause in bits 0-7, bit 8 when the owner drops the
/// kernel's reference. A reference that an ask which still stands left to
/// the owner stays with it: the stage Threads of a process meets again the
/// thread whose process_exit or fault ended the process (`sched::exit`).
pub fn ask_exit(t: NonNull<Thread>, held: bool, cause: u8) {
    let (_, left) = unpack_exit(peek(t, EXIT_SHIFT));
    put(t, EXIT_SHIFT, pack_exit(held || left, cause));
}

/// What was asked of `t` as a new level: priority word, boost word; each is
/// 0 when nothing was. The ask of the end stays.
pub fn take_level(t: NonNull<Thread>) -> (u16, u16) {
    let level = peek(t, LEVEL_SHIFT);
    let boost = peek(t, BOOST_SHIFT);
    put(t, LEVEL_SHIFT, 0);
    put(t, BOOST_SHIFT, 0);
    (level, boost)
}

/// Drops a level asked of `t` and not yet served: the CPU of `t` is giving it
/// a newer one, and the last call stands. The command's flag stays
/// (`serve_level` sets no level for a word of 0), and so does a boost asked.
/// Under OBJ, as every access to the word. A level is asked only with the
/// flag `LEVEL` posted, and a thread with a flag on its way holds its number,
/// so a call with no such flag costs one load.
pub fn drop_level(t: NonNull<Thread>) {
    #[cfg(not(feature = "break-level-ask-stands"))]
    if thread_cmds(t).load(Ordering::Relaxed) & LEVEL != 0 {
        put(t, LEVEL_SHIFT, 0);
    }
    #[cfg(feature = "break-level-ask-stands")]
    let _ = t;
}

/// What was asked of `t` as its end: 0 when nothing was.
pub fn take_exit(t: NonNull<Thread>) -> u16 {
    let word = peek(t, EXIT_SHIFT);
    put(t, EXIT_SHIFT, 0);
    word
}

/// Places in a queue: every thread of the system, once.
const RING: usize = 1024;
const _: () = ::core::assert!(THREADS <= RING);
// The positions are `u32` that wrap: a place stays `position % RING` only for
// a power of two.
const _: () = ::core::assert!(RING.is_power_of_two());

/// 128 bytes, as `idle::Word`: cores prefetch a pair of 64-byte lines.
#[repr(align(128))]
struct Line(AtomicU32);

/// The queue of commands to one CPU: many writers, one reader. A place holds
/// a thread's address, or 0 while it is free: taken by no writer, or taken
/// and not yet filled.
struct Queue {
    /// The places the writers took so far, and the places the reader took so
    /// far: on lines of their own.
    tail: Line,
    head: Line,
    slots: [AtomicUsize; RING],
}

impl Queue {
    const fn new() -> Queue {
        Queue {
            tail: Line(AtomicU32::new(0)),
            head: Line(AtomicU32::new(0)),
            slots: [const { AtomicUsize::new(0) }; RING],
        }
    }

    /// A writer's: takes the next position, which no other writer gets.
    fn claim(&self) -> u32 {
        // AcqRel: the read-modify-writes of `tail` form one chain, so a
        // writer has seen all that the writers before it saw, the reader's
        // `head` among it. With the release of the flags of a thread that the
        // reader took (`serve_section`), this keeps the check of `fill` true
        // whenever the queue holds each thread once.
        self.tail.0.fetch_add(1, Ordering::AcqRel)
    }

    /// The writer's that took position `at`: fills its place with `value`, a
    /// thread's address. A thread stands in the queues once at most, so a
    /// queue of THREADS places is never full, and the writer never waits (the
    /// dying timers go by a chain under OBJ, timer::reap).
    fn fill(&self, at: u32, value: usize) {
        // Acquire: a `head` past position `at - RING` was stored after the
        // reader emptied the place, so the store below comes after that
        // emptying and the reader's zero never replaces it.
        assert!(
            at.wrapping_sub(self.head.0.load(Ordering::Acquire)) < RING as u32,
            "a queue of commands is full: a thread stands in it twice"
        );
        // Release: what this CPU wrote before the command, the thread's words
        // among it, is there when the reader sees the address.
        self.slots[at as usize % RING].store(value, Ordering::Release);
    }

    /// A writer's: a position and its value. The caller rings the owner
    /// after this returns (`flush`), so a place filled late is not lost: the
    /// reader that stopped at it comes again.
    fn push(&self, value: usize) {
        let at = self.claim();
        self.fill(at, value);
    }

    /// Whether the reader has nothing it can take now: the queue is empty, or
    /// the oldest position is not yet filled.
    fn is_empty(&self) -> bool {
        // Relaxed: the answer only decides whether the owner sends itself an
        // SGI, and each writer rings after it filled its place.
        let head = self.head.0.load(Ordering::Relaxed);
        self.slots[head as usize % RING].load(Ordering::Relaxed) == 0
    }

    /// The reader's: the value of the oldest position, or None when that
    /// position is free or not yet filled. It never steps over a position.
    fn pop(&self) -> Option<usize> {
        // Relaxed: only the reader writes `head`.
        let head = self.head.0.load(Ordering::Relaxed);
        let slot = &self.slots[head as usize % RING];
        // Acquire: pairs with the release in `fill`.
        let value = slot.load(Ordering::Acquire);
        if value == 0 {
            // The break: the reader steps over a position that a writer took
            // and did not fill.
            if cfg!(feature = "break-cmd-skip") && self.tail.0.load(Ordering::Relaxed) != head {
                self.head.0.fetch_add(1, Ordering::Release);
            }
            return None;
        }
        // Relaxed: the release of `head` below publishes the empty place.
        slot.store(0, Ordering::Relaxed);
        // Release: the writer that reuses the place reads `head` with
        // acquire and fills it after the zero above.
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        Some(value)
    }

    /// The reader's: the value of position `i` from the oldest, or None when
    /// it is free or not yet filled. Takes nothing.
    fn peek(&self, i: usize) -> Option<usize> {
        // Relaxed: only the reader writes `head`.
        let at = self.head.0.load(Ordering::Relaxed).wrapping_add(i as u32);
        // Acquire: pairs with the release in `fill`.
        let value = self.slots[at as usize % RING].load(Ordering::Acquire);
        (value != 0).then_some(value)
    }
}

/// The two queues to a CPU, by the ceiling of the process of the thread,
/// which never changes, so that a thread stands in one of them for life and
/// its commands keep their order: the urgent queue is served where the SGI is
/// handled, the ordinary one as work below the services' levels
/// (`ordinary_turn`).
pub const URGENT: usize = 0;
pub const ORDINARY: usize = 1;

/// The queues of commands, by the CPU that reads them.
static QUEUES: [[Queue; 2]; MAX_CPUS] = [const { [const { Queue::new() }; 2] }; MAX_CPUS];

/// Set by a CPU from the ring that brought ordinary work (`drain`) until a
/// turn of its way out finds none left (`ordinary_turn`): a sender of such
/// commands only sends no SGI meanwhile, so each CPU sends one at most for
/// each time the mark comes down.
static PARKED: [Line; MAX_CPUS] = [const { Line(AtomicU32::new(0)) }; MAX_CPUS];

/// Commands a section posts, until `flush`: the most that one call, one
/// portion of cleanup or one interrupt makes (the stage Threads takes up to
/// THREADS_PORTION threads, the stage Replies up to REPLIES_PORTION).
pub const OUTBOX: usize = 96;

pub struct Outbox {
    n: usize,
    items: [(usize, u8); OUTBOX],
}

impl Outbox {
    pub const fn new() -> Outbox {
        Outbox {
            n: 0,
            items: [(0, 0); OUTBOX],
        }
    }
}

/// The outbox item of a CPU that a dying timer waits for, which is ordinary
/// work.
const REAP: u8 = 64;

/// The outbox item of a thread that goes into the queue to its CPU, with the
/// flag that found it in none.
const PUSH: u8 = 128;

/// Whether commands of `t` are on their way to its CPU: set, and not yet
/// taken by the owner. Read on the owner, under OBJ.
pub fn pending(t: NonNull<Thread>) -> bool {
    thread_cmds(t).load(Ordering::Relaxed) != 0
}

/// Posts `flag` for `t`, a thread of another CPU, under OBJ: the flag goes
/// into the thread now, and the thread into the queue to its CPU at `flush`
/// when no command stood there before (the one that did puts it in). The
/// owner's own end of a thread with a command on its way sets `EXIT` the
/// same way. The kernel's reference keeps the thread until the owner
/// serves the commands.
pub fn post(t: NonNull<Thread>, flag: u8) {
    crate::obj::assert_held();
    // Release: what the section wrote for the owner (the arguments, the
    // delivered message) is there when the owner takes the flag. Acquire: a
    // flag that finds 0 comes after the owner's swap, so the push of this
    // command comes after the owner freed the thread's place (`Queue::fill`).
    #[cfg(feature = "window-probe")]
    crate::window::posted(t, flag);
    let before = thread_cmds(t).fetch_or(flag, Ordering::AcqRel);
    if before != 0 {
        return;
    }
    debug_assert!(thread::cpu_of(t) != cpu::this().index());
    add(t.as_ptr() as usize, PUSH | flag);
}

/// Asks CPU `to` to enter the kernel, with no command: a thread of it at
/// EL0 is to see what changed in its state (`pending` of an upcall).
pub fn kick(to: usize) {
    debug_assert!(to != cpu::this().index());
    add(to, 0);
}

/// `kick` for a dying timer (timer::reap): no SGI while the CPU is marked as
/// deferring its ordinary work.
pub fn kick_reap(to: usize) {
    debug_assert!(to != cpu::this().index());
    add(to, REAP);
}

/// Puts an item in the outbox: a thread with its flags, or a CPU with 0.
fn add(what: usize, flag: u8) {
    let mut o = local().outbox.lock();
    if o.n >= OUTBOX {
        kcore::fail_here!("a section posts more commands than the outbox holds");
    }
    let n = o.n;
    o.items[n] = (what, flag);
    o.n += 1;
    local()
        .deferred
        .fetch_or(crate::local::OUTBOX, Ordering::Relaxed);
}

/// `flush` when the outbox holds commands.
#[inline(always)]
pub fn flush_posted() {
    if local().deferred.load(Ordering::Relaxed) & crate::local::OUTBOX != 0 {
        flush();
    }
}

/// Sends what the sections posted: each thread into the queue to its CPU,
/// and one ring (`idle::ring`: a bell, and an SGI when the CPU does not poll) to each CPU that has something new. Outside OBJ, with the
/// copies of messages made.
#[inline(never)]
pub fn flush() {
    local()
        .deferred
        .fetch_and(!crate::local::OUTBOX, Ordering::Relaxed);
    let mut mask = 0u32;
    // The CPUs that only ordinary work was posted to.
    let mut ordinary = 0u32;
    {
        let mut o = local().outbox.lock();
        for i in 0..o.n {
            let (what, flag) = o.items[i];
            if flag == 0 {
                mask |= 1 << what;
                continue;
            }
            if flag == REAP {
                ordinary |= 1 << what;
                continue;
            }
            debug_assert!(flag & PUSH != 0);
            // SAFETY: the kernel's reference keeps the thread of a command
            // until the owner serves it, and the owner takes it from this
            // queue.
            let t = unsafe { NonNull::new_unchecked(what as *mut Thread) };
            #[cfg(feature = "window-probe")]
            crate::window::open(t, flag & !PUSH);
            let to = thread::cpu_of(t);
            // SAFETY: the same reference keeps the thread.
            let process = unsafe { t.as_ref() }.process();
            // SAFETY: a thread holds its process, whose ceiling never changes.
            let ceiling = unsafe { process.as_ref() }.ceiling();
            if ceiling >= URGENT_CEILING {
                QUEUES[to][URGENT].push(t.as_ptr() as usize);
                mask |= 1 << to;
            } else {
                QUEUES[to][ORDINARY].push(t.as_ptr() as usize);
                ordinary |= 1 << to;
            }
        }
        o.n = 0;
    }
    ordinary &= !mask;
    if ordinary != 0 {
        // Pairs with the fence of `ordinary_turn`: either the owner that stops
        // deferring sees the command, or this CPU sees that it stopped.
        fence(Ordering::SeqCst);
        for to in kcore::cpus::bits(ordinary) {
            let parked = PARKED[to].0.load(Ordering::Relaxed) != 0;
            if !parked {
                mask |= 1 << to;
            }
        }
    }
    for to in kcore::cpus::bits(mask) {
        crate::idle::ring(to);
    }
}

/// Sets or takes down the mark of CPU `to` (kernel tests of the senders).
#[cfg(feature = "ktest")]
pub fn pretend_parked(to: usize, parked: bool) {
    PARKED[to].0.store(u32::from(parked), Ordering::Relaxed);
}

/// Takes the commands out of the queues to CPU `to`, serving none (kernel
/// tests: a CPU the machine has not).
#[cfg(feature = "ktest")]
pub fn take_queued(to: usize) {
    for queue in &QUEUES[to] {
        while let Some(value) = queue.pop() {
            // SAFETY: the test holds the threads it posted to.
            let t = unsafe { NonNull::new_unchecked(value as *mut Thread) };
            thread_cmds(t).store(0, Ordering::Release);
        }
    }
}

/// Whether this CPU is marked as deferring its ordinary commands.
#[cfg(feature = "ktest")]
pub fn is_parked() -> bool {
    PARKED[cpu::this().index()].0.load(Ordering::Relaxed) != 0
}

/// The command flags of `t` (object_info THREAD_PLACE), read in the section that reads its state.
pub fn flags_of(t: NonNull<Thread>) -> u8 {
    crate::obj::assert_held();
    thread_cmds(t).load(Ordering::Relaxed)
}

/// The threads that stand in the queue of commands to CPU `to`, with no lock:
/// the writers' tail and the reader's head, each read once (object_info
/// THREAD_PLACE).
pub fn queued_to(to: usize) -> u64 {
    QUEUES[to].iter().map(queued).sum()
}

fn queued(q: &Queue) -> u64 {
    // A count of the moment. Acquire on `head`: the tail read after it is at
    // least the head, so the difference never goes below zero. Relaxed on
    // `tail`: nothing else is read after it.
    let head = q.head.0.load(Ordering::Acquire);
    u64::from(q.tail.0.load(Ordering::Relaxed).wrapping_sub(head))
}

/// The order of the reader on the queue of the CPU that runs this, to which
/// no other CPU posts while the test runs (ktest): a position taken and not
/// yet filled holds back the ones after it, the positions come out in the
/// order they were taken, and they wrap round the queue.
#[cfg(feature = "ktest")]
pub fn reader_order() -> Result<(), &'static str> {
    let me = cpu::this().index();
    let queue = &QUEUES[me][URGENT];
    // Values that stand for threads: nothing but this function reads them.
    let first = queue.claim();
    queue.push(2);
    let early = queue.pop();
    let held = queued_to(me);
    if held != 2 {
        while queue.pop().is_some() {}
        return Err("the reader went past a position that was not filled");
    }
    queue.fill(first, 1);
    let order = [queue.pop(), queue.pop(), queue.pop()];
    while queue.pop().is_some() {}
    let mut wrapped = true;
    for n in 1..=2 * RING {
        queue.push(n);
        wrapped &= queue.pop() == Some(n);
    }
    if early.is_some() {
        return Err("a position came out before an older one was filled");
    }
    if order != [Some(1), Some(2), None] {
        return Err("the positions did not come out in the order they were taken");
    }
    if !wrapped || !queue.is_empty() || queued_to(me) != 0 {
        return Err("the queue did not wrap round");
    }
    Ok(())
}

fn thread_cmds<'a>(t: NonNull<Thread>) -> &'a AtomicU8 {
    // SAFETY: the thread is alive and in place; the field is atomic.
    unsafe { &(*t.as_ptr()).numbers.cmds }
}

/// The units of one section of `drain`, under one take of OBJ between two
/// polls for an interrupt (decision 3 of the SMP design). A thread
/// weighs at least one, so a section serves at most this many threads; the dying timers fill the units that are left.
pub const DRAIN_BATCH: usize = 8;

// The table of weights (`units`) of a thread, in the units of DRAIN_BATCH:
//
// | flags | weight |
// | --- | --- |
// | EXIT | with a held event HEAVY_UNITS, else 1; the other flags of an ended thread do nothing |
// | START, UNPARK, WAKE | channel::CLOSE_UNITS by sched::wake_units: 1, with a budget 1, a wake that arms an event 3 |
// | LEVEL, BOOST | moves a held event and lifts a chain: WHOLE_UNITS; one of the two: HEAVY_UNITS; else 1 |
//
// The wake and the level of one thread add up, DRAIN_BATCH at most. A portion
// of firings has its own lift weight (kcore::timer::LIFT_WEIGHT, 3 of
// FIRE_PORTION = 4), since one timer stands beside its lift. A lift of a
// section of `drain` leaves room for three plain threads.

/// A thread whose command walks a chain of holders or takes a held event out
/// of its heap.
const HEAVY_UNITS: usize = 5;

/// A thread whose command does both: the whole section.
const WHOLE_UNITS: usize = DRAIN_BATCH;

/// The flags that make a thread ready.
const WAKES: u8 = START | UNPARK | WAKE;

/// The weight of the thread `t` with the flags `flags`, read just before they
/// are served.
///
/// # Safety
/// `t` is alive and of this CPU; under OBJ.
unsafe fn units(t: NonNull<Thread>, flags: u8) -> usize {
    // SAFETY: the caller's promise; a budget lives while its thread has it,
    // and only this CPU arms its event.
    let held = unsafe {
        t.as_ref()
            .sched
            .server()
            .is_some_and(|s| s.as_ref().holds_event())
    };
    if flags & EXIT != 0 {
        return if held { HEAVY_UNITS } else { 1 };
    }
    let wake = if flags & WAKES != 0 {
        // SAFETY: the caller's promise.
        unsafe { crate::sched::wake_units(t, crate::channel::CLOSE_UNITS) }
    } else {
        0
    };
    if flags & (LEVEL | BOOST) == 0 {
        return wake.max(1);
    }
    // The break: a level weighs as a plain command.
    if cfg!(feature = "break-drain-lift-weight") {
        return wake + 1;
    }
    // A wake that arms an event leaves one for the new level to move.
    let moves = flags & LEVEL != 0 && (held || wake == crate::channel::CLOSE_UNITS[2]);
    // A woken thread waits for nothing, so it lifts no chain.
    // SAFETY: the caller's promise; only the field is read.
    let lifts = wake == 0
        && matches!(
            unsafe { (*t.as_ptr()).waits },
            Some(Wait::Send(_) | Wait::Reply(_))
        );
    let level = match (moves, lifts) {
        (true, true) => WHOLE_UNITS,
        (false, false) => 1,
        _ => HEAVY_UNITS,
    };
    (wake + level).clamp(1, DRAIN_BATCH)
}

/// The owner's, where it handles the SGI: serves the urgent queue to this
/// CPU, oldest first, for one section (`serve_section`), after the copies of
/// the messages of the woken threads at its head. What is left waits for the
/// SGI this CPU sends itself, which the next poll for an interrupt takes. The
/// ordinary queue waits for the turn of the way out (`ordinary_turn`). On the
/// empty kernel stack, no lock held.
pub fn drain() {
    local().place.drains(crate::arch::timer::now_unordered());
    let me = cpu::this().index();
    if !QUEUES[me][ORDINARY].is_empty() || crate::timer::reaps_waiting() {
        // The turn of this way out looks at the work (`ordinary_turn`), so
        // the senders need send nothing more until it is done.
        local().ordinary.store(true, Ordering::Relaxed);
        PARKED[me].0.store(1, Ordering::Relaxed);
    }
    if QUEUES[me][URGENT].is_empty() {
        return;
    }
    wait_copies(&QUEUES[me][URGENT]);
    if serve_section(URGENT) {
        gic::send_sgi(me, SGI_CMD);
    }
}

/// The turn of the ordinary commands and the dying timers before the way out
/// chooses a thread (sched::exit_loop): one section of them when
/// sched::command_turn says so, true then. Otherwise they wait for the next
/// turn, and the CPU stays marked, so that their senders spare the SGI: the
/// gate's deadline brings this CPU back. The mark comes down when a turn
/// finds nothing left.
#[inline(never)]
pub fn ordinary_turn() -> bool {
    let me = cpu::this().index();
    let queue = &QUEUES[me][ORDINARY];
    let pending = || !queue.is_empty() || crate::timer::reaps_waiting();
    let waits = pending();
    let parked = PARKED[me].0.load(Ordering::Relaxed) != 0;
    if !waits && !parked {
        // New work comes with a ring, which `drain` sees.
        local().ordinary.store(false, Ordering::Relaxed);
        return false;
    }
    if crate::sched::command_turn(waits, crate::cleanup::top_for_decide()) {
        // A command that still stands after this turn was passed over: a reader of its thread's
        // place is told that the CPU serves (abi::INFO_THREAD_PLACE). Not while an urgent command
        // stands: this turn does not look at those, and one whose SGI was lost has to show.
        if QUEUES[me][URGENT].is_empty() && !cfg!(feature = "break-cmd-turn-unstamped") {
            local().place.drains(crate::arch::timer::now_unordered());
        }
        wait_copies(queue);
        serve_section(ORDINARY);
        // The kernel stack is empty here. A stream of commands takes turn after turn and no way to
        // EL0 between them, and the CPUs that wait for this one to pass a quiescent point do not
        // wait for the end of the stream. What this CPU itself retired waits for its next choice.
        if !cfg!(feature = "break-cmd-turn-unmarked")
            && crate::qsbr::pending()
            && crate::qsbr::wanted()
        {
            crate::qsbr::mark();
        }
        return true;
    }
    if waits {
        PARKED[me].0.store(1, Ordering::Relaxed);
        return false;
    }
    unpark(me);
    // A command posted while the mark stood: serve it at the next turn.
    pending()
}

/// Whether `ordinary_turn` has anything to look at: ordinary work that a
/// ring brought, or a mark to take down. The owner's word alone, so that a
/// turn of the way out with neither costs a load.
#[inline(always)]
pub fn ordinary_hinted() -> bool {
    local().ordinary.load(Ordering::Relaxed)
}

fn unpark(me: usize) {
    if cfg!(feature = "break-cmd-stays-parked") {
        return;
    }
    PARKED[me].0.store(0, Ordering::Relaxed);
    // Pairs with the fence of `flush`.
    fence(Ordering::SeqCst);
}

/// A woken thread reads its message: the copy of the CPU that woke it comes
/// after the flag, takes the time of 960 bytes and needs no OBJ.
#[inline(always)]
fn wait_copies(queue: &Queue) {
    for i in 0..DRAIN_BATCH {
        let Some(value) = queue.peek(i) else { break };
        // SAFETY: a thread of the queue is alive: the kernel's reference
        // keeps it until its commands are served.
        let t = unsafe { NonNull::new_unchecked(value as *mut Thread) };
        let flags = thread_cmds(t).load(Ordering::Relaxed);
        if flags & WAKE != 0 {
            thread::wait_copies(t);
        }
        #[cfg(feature = "window-probe")]
        crate::window::taken(t, flags);
    }
}

/// The section of a drain: takes threads from the head of a queue to this
/// CPU while their weights fit DRAIN_BATCH units (the first whatever it
/// weighs), serves the flags of each, and, on the ordinary queue, reaps
/// timers with the units left, one at least: threads whose commands come without
/// a pause leave none. A woken thread whose message is not yet copied
/// ends the section and stays at the head. True when threads or timers are
/// left.
#[inline(never)]
pub fn serve_section(class: usize) -> bool {
    let queue = &QUEUES[cpu::this().index()][class];
    let timers_left = {
        crate::obj::serving(crate::obj::ENTRY_DRAIN);
        let _section = crate::obj::lock();
        let mut left = DRAIN_BATCH;
        while left > 0 {
            let Some(value) = queue.peek(0) else { break };
            // SAFETY: as in `drain`.
            let t = unsafe { NonNull::new_unchecked(value as *mut Thread) };
            // Acquire: what the posters wrote before their flags is there.
            // The flags change only under OBJ, which this section holds.
            let pending = thread_cmds(t).load(Ordering::Acquire);
            if pending & WAKE != 0 && thread::copy_pending(t) {
                break;
            }
            // SAFETY: a queued thread is of this CPU; under OBJ.
            let weight = unsafe { units(t, pending) };
            if left < DRAIN_BATCH && weight > left {
                break;
            }
            left -= weight.min(left);
            queue.pop();
            // Release: the poster that finds 0 here comes after the free
            // place (`post`).
            let flags = thread_cmds(t).swap(0, Ordering::AcqRel);
            serve(t, flags);
        }
        let timers = if cfg!(feature = "break-cmd-timers-last") {
            left
        } else {
            left.max(1)
        };
        class == ORDINARY && crate::timer::reap(timers)
    };
    // The break: the CPU rings itself only for timers, and the threads left
    // wait for the next ring of another CPU. A position that is taken and not
    // yet filled needs no ring: its writer rings.
    timers_left || !cfg!(feature = "break-drain-ring") && !queue.is_empty()
}

/// The flags of `t` in the order that keeps a thread consistent: start,
/// the end of a park, the end of a wait, a new level, the end.
fn serve(t: NonNull<Thread>, flags: u8) {
    use crate::sched;
    if flags & START != 0 {
        sched::serve_start(t);
    }
    if flags & UNPARK != 0 {
        sched::serve_unpark(t);
    }
    if flags & WAKE != 0 {
        sched::serve_wake(t);
    }
    if flags & (LEVEL | BOOST) != 0 {
        sched::serve_level(t);
    }
    if flags & EXIT != 0 {
        sched::serve_exit(t);
    }
}
