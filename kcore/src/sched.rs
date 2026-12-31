// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The scheduler's rules (spec 8), with no hardware in them: a ready list
//! for each of the 64 priority levels, a bit mask of the levels that have
//! ready threads, round robin with a quantum and FIFO by the POSIX rules,
//! the deadline the timer needs, and the checks of priorities against the
//! ceilings of processes. Every operation takes constant time. Times are
//! counter ticks; the kernel keeps one `Scheduler` and calls it at every
//! decision. The running thread is in no list (Benno scheduling). The same
//! queue of 64 levels holds the kernel's cleanup work (spec 7.7), which
//! the decision treats as one more thread: a portion runs when its level
//! is at least the running thread's and every ready one's. A thread that
//! waits in `send` or `receive` (spec 8.1) is in no list of the scheduler:
//! the kernel keeps it in the queue of what it waits for through a slot of
//! its own (kcore::notify), which moves there by the same rules
//! (ReadyQueue::move_to).
//!
//! A thread has a base priority, which thread_create and
//! thread_set_priority set, and one boost, by the notification slot or by
//! the client of the request it took in `receive` (spec 6.6), never above
//! the ceiling of its process; the effective priority, the higher of the
//! two, picks its level.
//!
//! Where a thread goes; into a tail always with a new quantum, into a head
//! always with the rest of its quantum:
//!
//! | Event | Place | Quantum |
//! |---|---|---|
//! | preempted by a higher level | head of its level | keeps the rest; none left counts as the end |
//! | its quantum ended (the timer's interrupt only) | tail of its level | new |
//! | `yield` | tail of its level | new |
//! | a reply to its own call, round robin, before the end of the quantum it called in, no FIFO thread at the head | head of its level | keeps what is left of it |
//! | became ready otherwise (`thread_start`, the end of a wait) | tail of its level | new |
//! | effective priority raised (base or boost) | tail of the new level | new; a running thread keeps its rest |
//! | priority unchanged | stays | kept; new when FIFO becomes round robin |
//! | effective priority lowered (base, the end of a boost) | head of the new level | keeps the rest |
//! | budget exhausted (kcore::budget) | tail of its low level | new |
//! | budget replenished | tail of the new level | new; a running thread keeps its rest |
//!
//! A round-robin thread that waits keeps the counter value at which its
//! quantum ends, rounded to 64 ticks, and the level it began to wait at: the clock of the quantum runs while it waits for the reply
//! to its call, and while it is ready after it, until `pick` chooses it. A
//! higher level that runs in between uses up the quantum. A reply to a
//! thread whose level is another than the one it began to wait at, a change
//! of its base or policy during the wait and every other end of a wait give
//! the tail and a new quantum.
//!
//! A thread may have a time budget (kcore::budget::Server), a sporadic
//! server of the budget `c` for each period `t`. While the thread has
//! capacity its level is the effective priority above. When the budget is
//! gone the thread falls to the higher of its level `low` and the boost of
//! the client of a request it took (spec 6.6), the boost of a notification
//! slot taken away, and stays there until the server's replenishment
//! (`replenish`). The time charged is always the running thread's own:
//! `charge` is the one place a stint ends. A thread with no budget works
//! at the level `cap` of its process at most (`free`, spec 8).

use crate::budget::Server;
use crate::must::Must;
use abi::{Error, PRIORITY_LEVELS, Policy};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU64, Ordering, fence};

const LEVELS: usize = PRIORITY_LEVELS as usize;

/// The tag of `Node::stamp` that says the thread runs; no counter reaches it.
const RUNNING: u64 = 1 << 63;

/// The tag of `Node::stamp` next to `RUNNING`: the thread was chosen or
/// went on after an entry for an interrupt, and its stint begins when it
/// returns to EL0 (`stint_starts`); until then the word holds no counter
/// value and the thread's time does not run. No counter reaches it either.
const PENDING: u64 = 1 << 62;

/// The tag of `Node::stamp` that says the word holds the counter value at
/// which the thread's quantum ends; no counter reaches it. A waiting
/// round-robin thread keeps the end of its quantum for the reply to its call,
/// and a thread that the reply made ready keeps it until `pick` chooses it.
const ENDS: u64 = 1 << 61;

/// The bits of a waiting thread's word that hold the level it began to wait
/// at; the counter value loses its lowest bits to it (`called`).
const CALLED_LEVEL: u64 = PRIORITY_LEVELS as u64 - 1;

/// The word of a thread that begins to wait at `level` with a quantum that
/// ends at `end`: the end, rounded to 64 ticks, and the level.
#[inline(always)]
const fn called(end: u64, level: u8) -> u64 {
    (end & !CALLED_LEVEL) | level as u64 | ENDS
}

/// The word of a thread that runs and whose stint waits for EL0. With
/// `break-stint-visit` the stint begins at once, at the decision.
#[inline(always)]
const fn begins(now: u64) -> u64 {
    if cfg!(feature = "break-stint-visit") {
        now | RUNNING
    } else {
        RUNNING | PENDING
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Created and waiting for its first start.
    Stopped,
    /// In the list of its level.
    Ready,
    /// On the CPU, in no list.
    Running,
    /// Waits in `send` or `receive` (spec 8.1): off the CPU and in no list
    /// of the scheduler.
    Waiting,
    /// Ended; it never runs again.
    Dead,
    /// Suspended by its process, in its process list through the node link.
    Parked,
}

/// Where an item of a `ReadyQueue` stands: its level and its neighbours
/// there. The item keeps it inside itself; only the queue changes the
/// neighbours, and the level changes only while the item is in no list.
const QUEUED: u8 = 1;

///
/// Ownership: the CPU of the thread reads and changes the link, a ready
/// queue changes it with no lock of the objects, and a `ParkedList` changes
/// it under OBJ. A CPU other than the thread's touches the link only under
/// OBJ and only for a thread that stands in no ready queue and does not
/// run (Parked, Waiting).
pub struct Link<T> {
    level: u8,
    /// Bit 0: the item stands in a queue. Bits 1-7: a tag the owner of the
    /// queue puts in the item, which a section on another CPU reads to find
    /// the queue (kernel cleanup: the CPU, below 8). One byte for both keeps
    /// the link's size and the code that makes one as they were.
    queued: u8,
    prev: Option<NonNull<T>>,
    next: Option<NonNull<T>>,
}

impl<T> Link<T> {
    /// An item at `level`, in no list.
    pub const fn new(level: u8) -> Link<T> {
        Link {
            level,
            queued: 0,
            prev: None,
            next: None,
        }
    }

    pub fn level(&self) -> u8 {
        self.level
    }

    /// The tag of the queue's owner (`set_owner`), 0 until one is set, read
    /// through a pointer while the item may be written on another CPU (a
    /// byte: never torn).
    ///
    /// # Safety
    /// `this` points at a live link.
    pub unsafe fn owner_at(this: *const Link<T>) -> u8 {
        // SAFETY: the caller's promise; a volatile read of one byte.
        unsafe { core::ptr::read_volatile(&raw const (*this).queued) >> 1 }
    }

    /// Sets the tag, `owner` below 128, in a link that is in no list.
    pub fn set_owner(&mut self, owner: u8) {
        assert!(
            !self.is_queued() && owner < 128,
            "the owner of a queued item changes"
        );
        // SAFETY: the field is this link's own byte.
        unsafe { core::ptr::write_volatile(&raw mut self.queued, owner << 1) }
    }

    /// Moves an item that is in no list to `level`.
    pub fn set_level(&mut self, level: u8) {
        assert!(!self.is_queued(), "the level of a queued item changes");
        self.level = level;
    }

    /// Whether the item stands in a queue.
    pub fn is_queued(&self) -> bool {
        self.queued & QUEUED != 0
    }
}

/// The level whose items the probe build (`ready-gap`) holds inside the
/// removal from a ready queue (every level with `ready-gap-all`).
pub const READY_GAP_LEVEL: u8 = 9;

/// The probe build waits here, between the steps of a removal of an item at
/// READY_GAP_LEVEL from a ready queue, so that a CPU that reads the link of
/// the item in that time shows.
#[cfg(feature = "ready-gap")]
#[inline(never)]
fn gap(level: usize) {
    if cfg!(feature = "ready-gap-all") || level == usize::from(READY_GAP_LEVEL) {
        for _ in 0..5000 {
            core::hint::spin_loop();
        }
    }
}

#[cfg(not(feature = "ready-gap"))]
#[inline(always)]
fn gap(_: usize) {}

/// An item a `ReadyQueue` can hold.
///
/// # Safety
/// `link` returns a pointer to a `Link` inside the object `this` points
/// at, valid as long as that object lives.
pub unsafe trait Linked: Sized {
    fn link(this: NonNull<Self>) -> NonNull<Link<Self>>;
}

/// A ring of parked threads, sharing their scheduler links. Membership is
/// separate from ready queues, so a parked thread can change its level.
pub struct ParkedList<T> {
    head: Option<NonNull<T>>,
}

impl<T: Linked> ParkedList<T> {
    pub const fn new() -> Self {
        Self { head: None }
    }

    pub fn first(&self) -> Option<NonNull<T>> {
        self.head
    }

    /// # Safety
    /// `t` is alive, in no list, and stays in place until removed.
    pub unsafe fn push(&mut self, t: NonNull<T>) {
        // SAFETY: the caller's promise; neighbours stay in this ring.
        unsafe {
            let l = link(t);
            assert!(
                !l.is_queued() && l.next.is_none(),
                "a parked link is occupied"
            );
            if let Some(h) = self.head {
                let tail = link(h).prev.must("a parked ring");
                l.prev = Some(tail);
                l.next = Some(h);
                link(tail).next = Some(t);
                link(h).prev = Some(t);
            } else {
                l.prev = Some(t);
                l.next = Some(t);
                self.head = Some(t);
            }
        }
    }

    /// # Safety
    /// `t` is alive and in this list.
    pub unsafe fn remove(&mut self, t: NonNull<T>) {
        // SAFETY: the caller's promise; each link borrow ends before the next.
        unsafe {
            let l = link(t);
            // Checked in the host tests of kcore only: the kernel is built
            // without debug assertions.
            debug_assert!(!l.is_queued(), "a parked link is in a ready queue");
            let prev = l.prev.take().must("a parked ring");
            let next = l.next.take().must("a parked ring");
            if next == t {
                self.head = None;
            } else {
                link(prev).next = Some(next);
                link(next).prev = Some(prev);
                if self.head == Some(t) {
                    self.head = Some(next);
                }
            }
        }
    }
}

impl<T: Linked> Default for ParkedList<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The highest level of the cleanup a thread with a budget causes (spec
/// 7.7): the reservations hold at the levels above it.
pub const BUDGET_CLEANUP_LEVEL: u8 = 32;

/// What the scheduler keeps in each thread.
pub struct Node<T> {
    policy: Policy,
    state: State,
    /// The base priority.
    base: u8,
    /// The boost by a notification slot or a request (spec 6.6), already
    /// cut down to the ceiling of the thread's process; 0 for none.
    boost: u8,
    /// The level of the highest thread that waits for this one's work: the
    /// client of a request (`boost`), or a sender queued in the channel this
    /// thread holds (`expect`); 0 for none. It counts once the thread's
    /// budget is gone, and a boost by a notification does not.
    client: u8,
    /// The level a thread with no budget works at most: `free` of its
    /// process, spec 8. 63 for a thread with a budget.
    cap: u8,
    /// The thread's budget, which lives while the thread is bound to it.
    server: Option<NonNull<Server>>,
    /// Ticks the thread has run, summed over its finished stints on the
    /// CPU (spec 8: the CPU time `object_info` reports).
    ran: u64,
    /// Times a higher level (or the cleanup queue) took the thread off the
    /// CPU while it was ready: counted in `pick`, where it calls `preempt`,
    /// and in `tick`, when the budget's end takes the thread's level. A
    /// block, a `yield` and the end of a quantum do not count. It wraps at 2^16: the field takes the two
    /// spare bytes of the node, so the thread keeps its size, and a reader
    /// takes the difference of two readings modulo 2^16.
    preempts: u16,
    /// While the thread runs, the counter value at which its stint began
    /// with `RUNNING` set, or `RUNNING | PENDING` with no counter value
    /// while the stint waits for the thread's return to EL0; otherwise the ticks left of a round-robin quantum
    /// while it is ready. With `ENDS` set it holds the counter value at
    /// which the quantum ends, its lowest bits holding a level (`called`):
    /// of a waiting thread (an end of 0 for none; a FIFO thread's is never used) and
    /// of a ready one that its reply woke (`wake_replied`). One word for both keeps the node, and so the thread, in the size the pool of threads needs: a page holds three. A
    /// reader on another CPU takes the stint from the tag in the word
    /// itself, never from the state.
    stamp: u64,
    /// The level is the effective priority.
    link: Link<T>,
}

impl<T> Node<T> {
    /// A stopped thread's node with the base priority `priority` and no
    /// boost. The priority is checked by the caller (kcore::args).
    pub const fn new(priority: u8, policy: Policy) -> Node<T> {
        Node {
            policy,
            state: State::Stopped,
            base: priority,
            boost: 0,
            client: 0,
            cap: PRIORITY_LEVELS - 1,
            server: None,
            ran: 0,
            preempts: 0,
            stamp: 0,
            link: Link::new(priority),
        }
    }

    /// The effective priority, which picks the thread's level.
    pub fn priority(&self) -> u8 {
        self.link.level
    }

    /// The level of the cleanup this thread causes (spec 7.7). A thread
    /// with a budget causes it at the higher of its base and its effective
    /// priority, at most `BUDGET_CLEANUP_LEVEL`: the portions are charged
    /// to nobody, so they stay where the budget bounds nothing. The base
    /// keeps the cleanup of a thread whose budget is gone above its `low`.
    /// A thread with no budget causes it at its effective priority.
    pub fn cleanup_level(&self) -> u8 {
        match self.server {
            #[cfg(not(feature = "break-cleanup-budget-level"))]
            Some(_) => {
                #[cfg(not(feature = "break-cleanup-no-floor"))]
                let level = self.base.max(self.priority());
                #[cfg(feature = "break-cleanup-no-floor")]
                let level = self.priority();
                level.min(BUDGET_CLEANUP_LEVEL)
            }
            _ => self.priority(),
        }
    }

    /// The base priority, which thread_set_priority sets.
    pub fn base(&self) -> u8 {
        self.base
    }

    /// The boost by a notification slot or a request; 0 when there is
    /// none.
    pub fn boost(&self) -> u8 {
        self.boost
    }

    /// The level of the highest thread that waits for this one's work
    /// (`boost`, `expect`); 0 for none.
    pub fn client(&self) -> u8 {
        self.client
    }

    /// The level the base and the boost make, which `relevel` gives the
    /// link: with the budget gone, the higher of what waits for the thread
    /// (`client`) and the lower of `low` and that level; never above `cap`.
    fn effective(&self) -> u8 {
        self.level_with(self.boost, self.client)
    }

    /// `effective` with the boost `boost` and the client part `client`.
    fn level_with(&self, boost: u8, client: u8) -> u8 {
        let level = self.base.max(boost);
        #[cfg(not(feature = "break-budget-keep-level"))]
        let level = match self.server {
            // SAFETY: the budget lives while the thread is bound to it.
            Some(s) if unsafe { s.as_ref() }.background() => {
                // SAFETY: as above.
                let low = unsafe { s.as_ref() }.low();
                #[cfg(not(feature = "break-budget-keep-slot"))]
                let kept = client;
                #[cfg(feature = "break-budget-keep-slot")]
                let kept = boost.max(client);
                kept.max(level.min(low))
            }
            _ => level,
        };
        #[cfg(feature = "break-budget-keep-level")]
        let _ = client;
        #[cfg(not(feature = "break-budget-no-free"))]
        let level = level.min(self.cap);
        level
    }

    /// The effective priority after a boost of `level` by the client of a
    /// request, cut to `ceiling` (`Scheduler::boost`): what the thread's
    /// level will be, for the decision that comes before the boost.
    pub fn level_after_client_boost(&self, level: u8, ceiling: u8) -> u8 {
        let level = level.min(ceiling);
        self.level_with(self.boost.max(level), self.client.max(level))
    }

    /// The level a request of the waiting thread tells its receiver (spec
    /// 6.6): the thread's level and, while its budget is gone, at least the
    /// level it called with (`called`). A budget that ends inside `send` takes
    /// the client to `low` before the request reaches anybody. The kernel
    /// lifts the server when the budget comes back, and no word of that
    /// reaches a service that hands the request on to a thread of its own.
    /// A thread that called with its budget gone called at `low`.
    ///
    /// The level of the call counts up to what the thread has by itself now,
    /// its base or its boost: the base may have changed since, and the level
    /// may have been that of a sender that queued for the thread (`client`)
    /// and has left. In that last case the thread called with its budget gone,
    /// and it tells its base: `low` would be exact (stafeto#1826).
    #[inline(always)]
    pub fn asks_at(&self) -> u8 {
        let level = self.link.level;
        if !cfg!(feature = "break-lent-low") && self.is_demoted() {
            // The word of a waiting thread is `called`.
            let called = (self.stamp & CALLED_LEVEL) as u8;
            #[cfg(not(feature = "break-lent-over-claim"))]
            let called = called.min(self.base.max(self.boost));
            level.max(called)
        } else {
            level
        }
    }

    /// Whether the thread's budget is gone and it works at `low`.
    pub fn is_demoted(&self) -> bool {
        // SAFETY: the budget lives while the thread is bound to it.
        self.server
            .is_some_and(|s| unsafe { s.as_ref() }.background())
    }

    /// Whether the thread has a budget.
    pub fn has_budget(&self) -> bool {
        self.server.is_some()
    }

    /// The rules of the thread's budget, while it has one.
    pub fn server(&self) -> Option<NonNull<Server>> {
        self.server
    }

    /// The level a thread with no budget works at most (`free` of its
    /// process), for a thread that has not started: its level follows.
    pub fn set_cap(&mut self, cap: u8) {
        assert!(self.state == State::Stopped, "a started thread's cap moves");
        self.cap = cap;
        let level = self.effective();
        self.link.set_level(level);
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// Ticks of the finished stints on the CPU, without the current one.
    pub fn ran(&self) -> u64 {
        self.ran
    }

    /// One more preemption: the kernel took the thread off the CPU while it
    /// was ready, a higher level or the cleanup queue in `pick`, or the loss
    /// of its level with its budget in `tick`. Kept out of line, and this fixes no defect: with
    /// the increment inline `exit_loop` comes out 128 bytes smaller (12392
    /// to 12264) with other registers and stack slots across the whole
    /// function, and the timer interrupts land elsewhere in the probes. In
    /// posix-lock-core smp 4 one more preemption (about 1500 ticks) then
    /// fell in the step of kind 50 (16986 against the guard of 16500). The
    /// call keeps the measured steps where they were; the follow-up that
    /// subtracts n_preempt times c_sw in the probes removes the dependence.
    #[inline(never)]
    fn count_preemption(&mut self) {
        self.preempts = self.preempts.wrapping_add(1);
    }

    /// Times the thread was preempted by a higher level (the count wraps at
    /// 2^16).
    pub fn preempts(&self) -> u16 {
        self.preempts
    }

    /// The counter value at which the current stint began, for the running
    /// thread.
    pub fn since(&self) -> u64 {
        self.stamp & !(RUNNING | PENDING)
    }

    /// Whether the thread runs and its stint waits for the return to EL0.
    pub fn stint_pending(&self) -> bool {
        // PENDING is set only with RUNNING: one bit to test.
        self.stamp & PENDING != 0
    }

    /// The word of the stint, read with acquire ordering: a reader on another
    /// CPU that sees a value of the owner's release store (`set_stamp`) sees
    /// the `ran` that went before it.
    fn stamp_acquire(&self) -> u64 {
        // SAFETY: the pointer is of a live, aligned word; the owner's CPU
        // stores to it with no lock, and an atomic load of it is the read
        // that tolerates this.
        unsafe {
            AtomicU64::from_ptr(ptr::from_ref(&self.stamp).cast_mut()).load(Ordering::Acquire)
        }
    }

    /// Stores the word of the stint after the change of `ran` that goes with
    /// it, with release ordering (`ran_at` reads in the other order).
    fn set_stamp(&mut self, value: u64) {
        // SAFETY: as in `stamp_acquire`; the node is borrowed mutably.
        unsafe { AtomicU64::from_ptr(&raw mut self.stamp).store(value, Ordering::Release) }
    }

    /// Ticks the thread has run at `now`: the finished stints and, for the
    /// running thread, the current one, which counts from its return to EL0
    /// and stops at an entry for an interrupt (spec 8). O(1). The thread's own CPU changes
    /// these fields with no lock of the objects, so a reader on another CPU,
    /// as object_info and times() are, reads the word of the stint, `ran` and
    /// the word again, and reads once more when the word changed between the
    /// two reads (the owner's stores of the two fields are in the order `ran`,
    /// then the word with release ordering). What stays is the window between
    /// the owner's two stores, a few instructions long, in which a reader may
    /// see a stint that ended while it read counted again; and a second
    /// change of the word during the second read. The sum of two reads can
    /// fall below the first by the length of one stint's end. Each reading is
    /// right to within that, and the sum of a thread that is not running is
    /// exact.
    pub fn ran_at(&self, now: u64) -> u64 {
        let mut stamp = self.stamp_acquire();
        let mut ran = self.ran;
        // The second read of the word is the check; the load above is the
        // one the retry starts from.
        fence(Ordering::Acquire);
        let again = self.stamp_acquire();
        if again != stamp {
            stamp = again;
            ran = self.ran;
        }
        if stamp & (RUNNING | PENDING) == RUNNING {
            ran.saturating_add(now.saturating_sub(stamp & !RUNNING))
        } else {
            ran
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Whether the node stands in a `ParkedList`: linked, in no ready
    /// queue. The link belongs to the CPU of the thread (see `Link`), so
    /// only that CPU, or a CPU under OBJ for a thread outside every ready
    /// queue that does not run, may ask.
    pub fn is_parked_listed(&self) -> bool {
        !self.link.is_queued() && self.link.next.is_some()
    }

    /// Ticks left of the quantum of a ready round-robin thread; 0 for a
    /// thread that runs. For a thread that waits, and for one that its reply
    /// made ready, the counter value at which its quantum ends.
    pub fn slice_left(&self) -> u64 {
        if self.stamp & RUNNING != 0 {
            0
        } else {
            // A quantum left over has no tag, and its low bits count.
            match self.stamp & ENDS {
                0 => self.stamp,
                _ => self.stamp & !(ENDS | CALLED_LEVEL),
            }
        }
    }
}

/// A thread the scheduler can hold.
///
/// # Safety
/// `node` returns a pointer to a `Node` inside the object `this` points
/// at, valid as long as that object lives.
pub unsafe trait Schedulable: Sized {
    fn node(this: NonNull<Self>) -> NonNull<Node<Self>>;

    /// The replenishment event of the budget of `this` is wanted at the
    /// counter value `at` (an earlier one goes), or not at all for None:
    /// the kernel keeps it in the heaps of the timers of its CPU.
    ///
    /// # Safety
    /// `this` is alive and has a budget; no borrow of its node is alive.
    unsafe fn budget_event(_this: NonNull<Self>, _at: Option<u64>) {}

    /// The parked thread `this` rose to `level`: the continuation of its
    /// process runs no lower than its parked threads.
    ///
    /// # Safety
    /// `this` is alive and parked; no borrow of its node is alive.
    unsafe fn parked_rose(_this: NonNull<Self>, _level: u8) {}
}

// SAFETY: the link is a field of the node, which lives as long as the
// thread (Schedulable's contract).
unsafe impl<T: Schedulable> Linked for T {
    fn link(this: NonNull<T>) -> NonNull<Link<T>> {
        // SAFETY: the node is alive while `this` is.
        unsafe { NonNull::new_unchecked(&raw mut (*T::node(this).as_ptr()).link) }
    }
}

/// The node of `t`.
///
/// # Safety
/// `t` is alive, and nothing else refers to its node meanwhile.
unsafe fn node<'a, T: Schedulable>(t: NonNull<T>) -> &'a mut Node<T> {
    // SAFETY: the caller's promise and Schedulable's contract.
    unsafe { T::node(t).as_mut() }
}

/// The link of `t`.
///
/// # Safety
/// As for `node`.
unsafe fn link<'a, T: Linked>(t: NonNull<T>) -> &'a mut Link<T> {
    // SAFETY: the caller's promise and Linked's contract.
    unsafe { T::link(t).as_mut() }
}

/// Items ready at 64 levels: threads ready to run, objects ready to be
/// taken apart (the kernel's cleanup queue), or the slots of a channel
/// (kcore::notify). A ring for each level, its links in the items, of which
/// the queue keeps only the head: the tail is the item before it. A bit for
/// each level with an item in it. Every operation takes constant time.
pub struct ReadyQueue<T> {
    /// Stored with the owner's lock held; `top_unlocked` reads it without.
    mask: AtomicU64,
    heads: [Option<NonNull<T>>; LEVELS],
}

impl<T: Linked> ReadyQueue<T> {
    pub const fn new() -> Self {
        ReadyQueue {
            mask: AtomicU64::new(0),
            heads: [None; LEVELS],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.mask() == 0
    }

    /// The highest level with an item: 63 minus the leading zeros of the
    /// mask, one instruction (CLZ).
    pub fn top(&self) -> Option<u8> {
        // SAFETY: `self` is a valid reference.
        unsafe { Self::top_unlocked(self) }
    }

    fn mask(&self) -> u64 {
        self.mask.load(Ordering::Relaxed)
    }

    /// `top` for a reader that does not hold the lock of the queue: the
    /// scheduler's decision. Only the atomic mask is touched, so a writer
    /// on another core may change the queue meanwhile; the answer is one
    /// that some state of the queue had.
    ///
    /// # Safety
    /// `this` points to a queue that is alive.
    pub unsafe fn top_unlocked(this: *const Self) -> Option<u8> {
        // SAFETY: the caller's promise; no reference to the other fields.
        let mask = unsafe { (*this).mask.load(Ordering::Relaxed) };
        if mask == 0 {
            None
        } else {
            Some(63 - mask.leading_zeros() as u8)
        }
    }

    /// The item at the head of `level`: the next to run or be worked on
    /// there.
    pub fn first(&self, level: u8) -> Option<NonNull<T>> {
        self.heads[usize::from(level)]
    }

    /// The level of `t`, checked: level 0 goes to nothing.
    ///
    /// # Safety
    /// As for `node`.
    unsafe fn level(t: NonNull<T>) -> usize {
        // SAFETY: the caller's promise.
        let level = unsafe { link(t) }.level;
        ::core::assert!(
            (1..PRIORITY_LEVELS).contains(&level),
            "an item at level {level} is queued; level 0 goes to nothing"
        );
        usize::from(level)
    }

    /// Puts `t` at the head of its level.
    ///
    /// # Safety
    /// `t` is alive and in no list, and stays alive and in place until it
    /// leaves this one.
    pub unsafe fn push_head(&mut self, t: NonNull<T>) {
        // SAFETY: the caller's promise.
        unsafe {
            let level = Self::level(t);
            self.link_last(t, level);
            self.heads[level] = Some(t);
        }
    }

    /// Puts `t` at the tail of its level.
    ///
    /// # Safety
    /// As for `push_head`.
    pub unsafe fn push_tail(&mut self, t: NonNull<T>) {
        // SAFETY: the caller's promise.
        unsafe {
            let level = Self::level(t);
            self.link_last(t, level);
        }
    }

    /// Links `t` into the ring of `level` right before its head, where the
    /// tail stands; `t` becomes the head of a level that was empty.
    ///
    /// # Safety
    /// As for `push_head`; `level` is the level of `t`.
    unsafe fn link_last(&mut self, t: NonNull<T>, level: usize) {
        // SAFETY: the caller's promise; the head and the tail are in this
        // ring, and each borrow of a link ends before the next begins.
        unsafe {
            let l = link(t);
            assert!(!l.is_queued(), "an item is queued twice");
            l.queued |= QUEUED;
            let Some(head) = self.heads[level] else {
                l.prev = Some(t);
                l.next = Some(t);
                self.heads[level] = Some(t);
                self.mask.store(self.mask() | 1 << level, Ordering::Relaxed);
                return;
            };
            let tail = link(head)
                .prev
                .unwrap_or_else(|| crate::fail_here!("a ring"));
            l.prev = Some(tail);
            l.next = Some(head);
            link(tail).next = Some(t);
            link(head).prev = Some(t);
            #[cfg(all(kani, feature = "break-kani-fifo"))]
            {
                self.heads[level] = Some(t);
            }
        }
    }

    /// Takes `t` out of its level, wherever it stands; the item after it
    /// becomes the head when `t` was, and an emptied level clears its bit.
    ///
    /// # Safety
    /// `t` is alive and in this queue.
    pub unsafe fn remove(&mut self, t: NonNull<T>) {
        // SAFETY: the caller's promise; its neighbours are in this ring.
        unsafe {
            let level = Self::level(t);
            let l = link(t);
            assert!(l.is_queued(), "an item leaves a queue it is not in");
            l.queued &= !QUEUED;
            gap(level);
            let prev = l.prev.take().unwrap_or_else(|| crate::fail_here!("a ring"));
            gap(level);
            let next = l.next.take().unwrap_or_else(|| crate::fail_here!("a ring"));
            if next == t {
                self.heads[level] = None;
                self.mask
                    .store(self.mask() & !(1 << level), Ordering::Relaxed);
                return;
            }
            link(prev).next = Some(next);
            link(next).prev = Some(prev);
            if self.heads[level] == Some(t) {
                self.heads[level] = Some(next);
            }
        }
    }

    /// Puts `t`, which stands in this queue, at the head of its level. The
    /// head stays where it is, so the bit of the level stays set all the
    /// way. True when the level stood empty on the way, which a reader with
    /// no lock of this queue may have seen (`top_unlocked`).
    ///
    /// # Safety
    /// `t` is alive and in this queue.
    pub unsafe fn to_head(&mut self, t: NonNull<T>) -> bool {
        // SAFETY: the caller's promise; `t` leaves the ring and goes back
        // into it, and the borrow of the link ends before each step.
        unsafe {
            let level = Self::level(t);
            if self.heads[level] == Some(t) && !cfg!(feature = "break-to-head-alone") {
                return false;
            }
            self.remove(t);
            let bare = self.heads[level].is_none();
            self.push_head(t);
            bare
        }
    }

    /// Moves `t`, which stands in this queue, to `level` by the rules of
    /// the ready queue (spec 6.3, 8): raised, to the tail of its new level;
    /// lowered, to the head; at its own level it stays where it is.
    ///
    /// # Safety
    /// `t` is alive and in this queue; `level` is 1-63.
    pub unsafe fn move_to(&mut self, t: NonNull<T>, level: u8) {
        // SAFETY: the caller's promise; the borrow of the link ends before
        // the queue takes the item.
        unsafe {
            let old = link(t).level;
            if level == old {
                return;
            }
            self.remove(t);
            link(t).set_level(level);
            if level > old {
                self.push_tail(t);
            } else {
                self.push_head(t);
            }
        }
    }
}

impl<T: Linked> Default for ReadyQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// What the scheduler does to the budget of a thread (`with_server`).
#[derive(Clone, Copy)]
enum Op {
    Stop(bool),
    Unblock,
    UnblockRun,
    Run,
    Replenish,
    #[cfg_attr(feature = "break-budget-unbind-keeps-event", allow(dead_code))]
    Off,
    /// The base priority changed: the event moves to the heap of the new one.
    #[cfg_attr(feature = "break-budget-event-keeps-level", allow(dead_code))]
    Again,
}

/// How a thread leaves the CPU, for its budget: it waits (a block, a
/// park), it is taken off while it stays ready (the end of a quantum, a
/// higher level, `yield`), or it ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leave {
    Block,
    Preempt,
    Exit,
}

/// A budget that leaves its thread ends the thread's activation (`unbind_budget`,
/// `exit`). The break: the stint is closed as if the thread was preempted, and
/// what it used stays in the head of the queue.
const LEAVING_RETURNS: bool = !cfg!(feature = "break-budget-unbind-no-return");

/// What the kernel does next, from a decision.
pub enum Decision<T> {
    /// This thread runs.
    Run(NonNull<T>),
    /// One portion of the cleanup queue's work, then a new decision.
    Clean,
    /// Nothing to do: the kernel sleeps until an interrupt.
    Idle,
}

/// The ready queue, the running thread and the end of its quantum.
///
/// Every thread handed to an `unsafe` method stays alive and in place from
/// `start` until `exit`; the scheduler keeps pointers to it meanwhile.
pub struct Scheduler<T> {
    ready: ReadyQueue<T>,
    running: Option<NonNull<T>>,
    /// Counter value at which the running thread's quantum ends; used for
    /// a round-robin thread only.
    slice_end: u64,
    quantum: u64,
    /// Ticks the CPU spent in the kernel for no thread's stint: the entries
    /// for interrupts, the switches and cleanup (spec 8). With the threads'
    /// `ran` it makes the time outside idle.
    system: u64,
    /// The counter value at which the time that belongs to no stint began:
    /// the end of a stint, or the entry that woke the CPU; none while the
    /// CPU sleeps, which belongs to nobody. Held complemented (`!value`), so
    /// that 0 is the idle mark and a fresh scheduler is all zero bytes: a
    /// per-CPU static of it stays in `.bss` and out of the flat image. The
    /// earlier of two values is then the larger complement (`gap_min`).
    gap_inv: u64,
}

// SAFETY: the scheduler holds pointers to threads that the kernel hands
// it, and moving it moves them along, as moving the threads would.
unsafe impl<T: Send> Send for Scheduler<T> {}

impl<T: Schedulable> Scheduler<T> {
    /// A scheduler with nothing to run and a round-robin quantum of
    /// `quantum` ticks (Clock::ns_to_ticks(abi::RR_QUANTUM_NS)).
    pub const fn new(quantum: u64) -> Self {
        Scheduler {
            ready: ReadyQueue::new(),
            running: None,
            slice_end: 0,
            quantum,
            system: 0,
            gap_inv: 0,
        }
    }

    /// The gap begins at `now`.
    fn gap_begins(&mut self, now: u64) {
        self.gap_inv = !now;
    }

    /// The CPU sleeps: no gap runs.
    fn gap_idle(&mut self) {
        self.gap_inv = 0;
    }

    /// Whether the CPU sleeps (`gap_idle`).
    fn is_idle(&self) -> bool {
        self.gap_inv == 0
    }

    /// The gap begins at `now` unless it began earlier; an idle CPU's gap
    /// (0, the least complement) begins at `now`.
    fn gap_min(&mut self, now: u64) {
        self.gap_inv = self.gap_inv.max(!now);
    }

    /// The counter value at which the gap began; `u64::MAX` for an idle CPU,
    /// so that a difference from it saturates to 0.
    fn gap_start(&self) -> u64 {
        !self.gap_inv
    }

    /// Ticks of the entries for interrupts, switches and cleanup that no
    /// stint holds, counted at the stints that began (`stint_starts`).
    pub fn system(&self) -> u64 {
        self.system
    }

    /// The CPU enters the kernel for an interrupt at `now`: the stint of
    /// the running thread ends here and the thread's `ran` stops, and the
    /// time up to the thread's return to EL0 (`stint_starts`) is the
    /// system's. A second call in the same visit changes nothing. An entry
    /// that wakes an idle CPU begins the time of the system.
    ///
    /// # Safety
    /// As for `pick`.
    pub unsafe fn interrupt_entered(&mut self, now: u64) {
        if cfg!(feature = "break-stint-visit") {
            return;
        }
        if let Some(r) = self.running {
            // SAFETY: the running thread is alive.
            let n = unsafe { node(r) };
            if n.stamp & PENDING == 0 {
                n.ran = n.ran.saturating_add(now.saturating_sub(n.stamp & !RUNNING));
                n.set_stamp(RUNNING | PENDING);
                self.gap_begins(now);
                return;
            }
        }
        if self.is_idle() {
            self.gap_begins(now);
        }
    }

    /// Whether the running thread's stint is closed already, by an entry for
    /// an interrupt or because it waits for its return to EL0: the visit of
    /// the kernel is open, and `interrupt_entered` would change nothing.
    pub fn visit_open(&self) -> bool {
        // SAFETY: the running thread is alive.
        self.running
            .is_some_and(|r| unsafe { node(r) }.stamp & PENDING != 0)
    }

    /// The running thread `t` returns to EL0 at `now`: its stint begins, if
    /// it waited for this, and the time since the stint before it ended
    /// goes to the system's. Nothing happens for a thread whose stint runs.
    ///
    /// # Safety
    /// `t` is alive.
    pub unsafe fn stint_starts(&mut self, t: NonNull<T>, now: u64) {
        // SAFETY: the caller's promise.
        let n = unsafe { node(t) };
        if n.stamp & PENDING != 0 {
            n.stamp = now | RUNNING;
            self.system = self
                .system
                .saturating_add(now.saturating_sub(self.gap_start()));
            self.gap_idle();
        }
    }

    /// Sets the quantum in ticks, at boot, once the counter's frequency is
    /// known and before any thread starts.
    pub fn set_quantum(&mut self, quantum: u64) {
        assert!(quantum > 0, "a round-robin quantum of 0 ticks");
        self.quantum = quantum;
    }

    pub fn ready(&self) -> &ReadyQueue<T> {
        &self.ready
    }

    /// The stint of the running thread `r` ends at `now`: its length goes
    /// to the thread's `ran`, and to its own budget, if it has one and the
    /// thread ran at its own level, and to nothing else; the time of a
    /// process is the sum of its threads', which the process adds up when it
    /// is asked and when a thread leaves it. Every way off the CPU comes
    /// here, once. True when the budget ran out and the thread's level
    /// changed with it: it goes to the tail of the new level with a new
    /// quantum.
    ///
    /// # Safety
    /// `r` is alive and was the running thread.
    unsafe fn charge(&mut self, r: NonNull<T>, now: u64, leave: Leave) -> bool {
        // SAFETY: the caller's promise.
        unsafe {
            let n = node(r);
            // A stint that waits for EL0 has nothing to add: an entry for an
            // interrupt closed it, or the thread never returned to EL0 since
            // it was chosen; the time since then is the system's.
            if n.stamp & PENDING == 0 {
                n.ran = n.ran.saturating_add(now.saturating_sub(n.stamp & !RUNNING));
                self.gap_begins(now);
            }
            // The stint is over: the word holds the counter value of no stint
            // any more. A thread that leaves to wait keeps the end of its
            // quantum there (`wake_replied`).
            n.set_stamp(match leave {
                Leave::Block if cfg!(feature = "break-reply-own-time") => {
                    called(self.slice_end.saturating_sub(now), n.link.level)
                }
                Leave::Block => called(self.slice_end, n.link.level),
                _ => 0,
            });
            if leave == Leave::Exit {
                return false;
            }
            // The break: a thread that runs above its base, boosted by a
            // client, is charged nothing.
            if cfg!(feature = "break-budget-skip-boosted") && n.effective() > n.base {
                return false;
            }
            let changed = Self::with_server(r, Op::Stop(leave == Leave::Block), now);
            if changed {
                Self::apply_level(r);
            }
            changed
        }
    }

    /// Does `op` to the budget of `t`, if it has one, and passes the change
    /// of the replenishment event on to the kernel. True when the budget went
    /// into the background or came out of it. A thread with no budget costs
    /// a look here; the rest is one function, out of line.
    ///
    /// # Safety
    /// `t` is alive; no borrow of its node is alive.
    #[inline(always)]
    unsafe fn with_server(t: NonNull<T>, op: Op, now: u64) -> bool {
        // SAFETY: the caller's promise.
        if unsafe { node(t) }.server.is_none() {
            return false;
        }
        // SAFETY: as above.
        unsafe { Self::server_op(t, op, now) }
    }

    /// `with_server` for a thread that has a budget.
    ///
    /// # Safety
    /// As for `with_server`; `t` has a budget.
    #[inline(never)]
    unsafe fn server_op(t: NonNull<T>, op: Op, now: u64) -> bool {
        // SAFETY: the caller's promise; the budget lives while `t` is bound.
        unsafe {
            let mut server = node(t).server.must("a budget");
            let s = server.as_mut();
            let was = s.background();
            // A change that takes out or moves a held entry, which
            // `event_change` alone would leave where it stands.
            let mut forced = None;
            match op {
                Op::Stop(blocked) => {
                    // The thread works at its client's level above `low`:
                    // its time in the background is the client's (spec 8).
                    let loan = node(t).client > s.low();
                    s.stop(now, blocked, loan)
                }
                Op::Unblock => s.unblock(now),
                Op::UnblockRun => {
                    s.unblock(now);
                    s.run(now)
                }
                Op::Run => s.run(now),
                Op::Replenish => s.replenish(now),
                Op::Off => forced = s.event_off(),
                Op::Again => forced = s.event_again(),
            }
            let changed = s.background() != was;
            if let Some(at) = forced.or_else(|| s.event_change()) {
                T::budget_event(t, at);
            }
            changed
        }
    }

    /// The level of `t`, which is in no list, from its state.
    ///
    /// # Safety
    /// `t` is alive and stands in no ready queue.
    unsafe fn apply_level(t: NonNull<T>) {
        // SAFETY: the caller's promise.
        unsafe {
            let n = node(t);
            let level = n.effective();
            n.link.set_level(level);
        }
    }

    /// The thread on the CPU; None while the kernel idles.
    pub fn running(&self) -> Option<NonNull<T>> {
        self.running
    }

    /// The deadline the timer needs (spec 8): the nearest of the end of the
    /// running thread's quantum, when it is round robin, the end of its
    /// budget, when it has one and runs at its own level, and `next_timer`,
    /// the earliest timer of a program (timer::Heap::first). For a FIFO
    /// thread with no budget and while idle only `next_timer` counts.
    pub fn deadline(&self, next_timer: Option<u64>) -> Option<u64> {
        let slice = self.running.and_then(|r| {
            // SAFETY: the running thread is alive (the contract of `start`).
            let policy = unsafe { node(r) }.policy;
            (policy == Policy::RoundRobin).then_some(self.slice_end)
        });
        let budget = self.running.and_then(|r| {
            // SAFETY: the running thread is alive, and so is its budget.
            let server = unsafe { node(r) }.server?;
            // SAFETY: as above.
            let server = unsafe { server.as_ref() };
            (!server.background()).then(|| server.exhaust_at())
        });
        let first = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        first(first(slice, budget), next_timer)
    }

    /// A stopped thread becomes ready: the tail of its level with a new
    /// quantum. It runs at the next `pick` only when its level is above the
    /// running thread's. BAD_STATE for a thread that started before.
    ///
    /// # Safety
    /// `t` is alive and stays alive and in place until `exit`.
    pub unsafe fn start(&mut self, t: NonNull<T>, now: u64) -> Result<(), Error> {
        assert!(
            self.quantum > 0,
            "a thread started before the quantum was set"
        );
        // SAFETY: the caller's promise.
        unsafe {
            let n = node(t);
            if n.state != State::Stopped {
                return Err(Error::BadState);
            }
            n.state = State::Ready;
            n.stamp = self.quantum;
            Self::with_server(t, Op::Unblock, now);
            Self::apply_level(t);
            self.ready.push_tail(t);
        }
        Ok(())
    }

    /// The decision at `now`, with `cleanup` the top level of the cleanup
    /// queue (None when it is empty). The running thread goes on unless a
    /// ready thread is above its level or the cleanup is at its level or
    /// above; then it goes back to the head of its level with the rest of
    /// its quantum, so that neither eats into its quantum. Cleanup at a
    /// level no ready thread is above comes next (`Clean`), before a thread
    /// of its own level; else the head of the top level runs (`Run`), its
    /// quantum from `now`; with neither, `Idle`.
    ///
    /// # Safety
    /// Every thread the scheduler holds is alive.
    #[inline(always)]
    pub unsafe fn pick(&mut self, now: u64, cleanup: Option<u8>) -> Decision<T> {
        if let Some(r) = self.running {
            // SAFETY: the running thread is alive.
            let level = unsafe { node(r) }.priority();
            let above = self.ready.top().is_some_and(|top| top > level);
            if !above && cleanup.is_none_or(|c| c < level) {
                return Decision::Run(r);
            }
            // SAFETY: as above.
            unsafe {
                // The one place a higher level (or the cleanup) takes the
                // CPU from a ready thread: a preemption.
                let n = node(r);
                n.count_preemption();
                self.preempt(r, now)
            }
        }
        let top = self.ready.top();
        if let Some(c) = cleanup
            && top.is_none_or(|top| c >= top)
        {
            return Decision::Clean;
        }
        let Some(top) = top else {
            // The time up to here is the system's; sleep belongs to nobody,
            // and the entry that wakes the CPU begins the next gap.
            self.system = self
                .system
                .saturating_add(now.saturating_sub(self.gap_start()));
            self.gap_idle();
            return Decision::Idle;
        };
        let next = self.ready.first(top).must("a level with its bit set");
        // SAFETY: a ready thread is alive and in the queue.
        unsafe {
            self.ready.remove(next);
            let n = node(next);
            n.state = State::Running;
            self.slice_end = if n.stamp & ENDS != 0 {
                n.stamp & !(ENDS | CALLED_LEVEL)
            } else {
                now.saturating_add(n.stamp)
            };
            // The field counts the quantum only while the thread is ready:
            // whatever puts it back gives it a quantum or the rest of this one.
            n.stamp = begins(now);
            Self::with_server(next, Op::Run, now);
        }
        self.gap_min(now);
        self.running = Some(next);
        Decision::Run(next)
    }

    /// Whether a waiting receiver at `level` would be chosen before both
    /// cleanup and ready threads after the sender blocks.
    #[inline(always)]
    pub fn can_hand_off(&self, level: u8, cleanup: Option<u8>) -> bool {
        cleanup.is_none_or(|top| top < level) && self.ready.top().is_none_or(|top| top < level)
    }

    /// The running thread `r` goes back to the head of its level with the
    /// rest of its quantum; with nothing left, to the tail with a new one,
    /// as at the end of a quantum.
    ///
    /// # Safety
    /// `r` is the running thread.
    unsafe fn preempt(&mut self, r: NonNull<T>, now: u64) {
        let rest = self.slice_end.saturating_sub(now);
        // SAFETY: the caller's promise; the node's borrow ends before the
        // list takes the thread.
        unsafe {
            let demoted = self.charge(r, now, Leave::Preempt);
            let n = node(r);
            let ended = demoted || n.policy == Policy::RoundRobin && rest == 0;
            n.state = State::Ready;
            n.stamp = if ended { self.quantum } else { rest };
            if ended {
                self.ready.push_tail(r);
            } else {
                self.ready.push_head(r);
            }
        }
        self.running = None;
    }

    /// The timer's interrupt at `now`: a round-robin thread whose quantum
    /// is over, or a thread whose budget ran out, goes to the tail of its
    /// level with a new quantum, the budget's thread to the level it falls
    /// to. Nothing else looks at the quantum, so a decision elsewhere never
    /// ends it.
    /// `pick` comes next; a thread alone at its level gets itself back.
    ///
    /// # Safety
    /// As for `pick`.
    pub unsafe fn tick(&mut self, now: u64) {
        let Some(r) = self.running else {
            return;
        };
        // SAFETY: the running thread is alive.
        unsafe {
            let n = node(r);
            let slice_over = n.policy == Policy::RoundRobin && now >= self.slice_end;
            let exhausted = n
                .server
                .is_some_and(|s| !s.as_ref().background() && now >= s.as_ref().exhaust_at());
            if !slice_over && !exhausted {
                return;
            }
            let demoted = self.charge(r, now, Leave::Preempt);
            if !slice_over && !demoted {
                // The next replenishment of the budget was due already: the
                // thread goes on, with a budget that ends later.
                Self::with_server(r, Op::Run, now);
                node(r).stamp = begins(now);
                return;
            }
            let n = node(r);
            if demoted {
                // The budget ran out and the thread lost its level: the
                // kernel took it off the CPU while it was ready.
                n.count_preemption();
            }
            n.state = State::Ready;
            n.stamp = self.quantum;
            self.ready.push_tail(r);
        }
        self.running = None;
    }

    /// `yield`: the running thread goes to the tail of its level with a new
    /// quantum, under either policy. `pick` comes next, and a thread alone
    /// at its level gets itself back: lower levels never run through
    /// `yield`.
    ///
    /// # Safety
    /// As for `pick`.
    pub unsafe fn yield_running(&mut self, now: u64) {
        let Some(r) = self.running.take() else {
            return;
        };
        // SAFETY: the running thread is alive.
        unsafe {
            self.charge(r, now, Leave::Preempt);
            let n = node(r);
            n.state = State::Ready;
            n.stamp = self.quantum;
            self.ready.push_tail(r);
        }
    }

    /// thread_set_priority, by the rules of `pthread_setschedprio`:
    /// `priority` becomes the base priority, and the effective one, the
    /// higher of the base and the boost, moves the thread. A ready thread
    /// raised goes to the tail of its new level with a new quantum, lowered
    /// to the head with the rest of its quantum, unchanged stays where it
    /// is; a boost above the new base keeps it where it is. With `tail`
    /// (pthread_setschedparam, sched_setscheduler, sched_setparam: XSH
    /// 2.8.4 puts a thread whose policy or priority changed other than by
    /// pthread_setschedprio at the tail of its new level) a ready thread
    /// goes to the tail of its level with a new quantum whatever the
    /// direction, also at an unchanged level, and a running one gives the
    /// CPU up as by `yield`; a thread whose level a boost holds above its
    /// base does not move. A thread that
    /// turns from FIFO to round robin gets a new quantum, running from
    /// `now` when it runs. A running thread stays on the CPU and keeps its
    /// quantum; lowered below a ready thread, it gives the CPU up at the
    /// next `pick`. A stopped thread only takes the values; so does a
    /// waiting one, whose slot the kernel moves in the queue it waits in
    /// (ReadyQueue::move_to). BAD_STATE for a thread that ended. `priority`
    /// is 1-63, as args::priority_arg checks.
    ///
    /// # Safety
    /// `t` is alive; the scheduler's threads are alive.
    pub unsafe fn set_priority(
        &mut self,
        t: NonNull<T>,
        priority: u8,
        policy: Policy,
        tail: bool,
        now: u64,
    ) -> Result<(), Error> {
        assert!((1..PRIORITY_LEVELS).contains(&priority));
        // SAFETY: the caller's promise.
        let (state, to_round_robin) = unsafe {
            let n = node(t);
            (
                n.state,
                n.policy == Policy::Fifo && policy == Policy::RoundRobin,
            )
        };
        match state {
            State::Dead => return Err(Error::BadState),
            // SAFETY: the caller's promise.
            State::Ready if to_round_robin => unsafe { node(t) }.stamp = self.quantum,
            State::Running if to_round_robin => {
                self.slice_end = now.saturating_add(self.quantum);
            }
            _ => {}
        }
        // A thread that changes its policy or takes a tail by the call ends
        // the quantum it waits in.
        if state == State::Waiting {
            // SAFETY: the caller's promise.
            unsafe {
                let n = node(t);
                if tail || n.policy != policy || n.base != priority {
                    Self::drop_slice(t);
                }
            }
        }
        // SAFETY: the caller's promise; the borrow ends before the move.
        let (level, to_tail, moved) = unsafe {
            let n = node(t);
            let moved = n.base != priority;
            n.policy = policy;
            n.base = priority;
            (n.effective(), tail && n.boost <= n.base, moved)
        };
        // The event of a budget stands in the heap of the thread's base, so
        // that a thread above that level cannot starve the replenishment of
        // a thread whose base was raised: it moves with the base.
        #[cfg(not(feature = "break-budget-event-keeps-level"))]
        if moved {
            // SAFETY: the caller's promise.
            unsafe { Self::with_server(t, Op::Again, now) };
        }
        #[cfg(feature = "break-budget-event-keeps-level")]
        let _ = moved;
        // SAFETY: the caller's promise.
        unsafe {
            match (to_tail, node(t).state) {
                (true, State::Ready) => {
                    self.ready.remove(t);
                    let n = node(t);
                    n.link.set_level(level);
                    n.stamp = self.quantum;
                    self.ready.push_tail(t);
                }
                (true, State::Running) => {
                    self.charge(t, now, Leave::Preempt);
                    let n = node(t);
                    n.link.set_level(n.effective());
                    n.state = State::Ready;
                    n.stamp = self.quantum;
                    self.running = None;
                    self.ready.push_tail(t);
                }
                _ => self.relevel(t, level),
            }
        }
        Ok(())
    }

    /// `receive` hands `t` a notification slot or a request of `level`
    /// (spec 6.6): the effective priority becomes the higher of the base
    /// and `level`, but never above `ceiling`, the priority ceiling of the
    /// thread's process (spec 8). A boost only raises: one below the
    /// thread's boost leaves it as it is. The thread moves as a raised one:
    /// running, it keeps the CPU and its quantum; ready, it goes to the
    /// tail of its new level with a new quantum; waiting and out of every
    /// queue, it takes the level, and `wake` puts it there.
    ///
    /// `client` says the boost is the client of a request's: it stays when
    /// the thread's budget is gone, and a notification's does not.
    ///
    /// # Safety
    /// As for `set_priority`; a waiting `t` stands in no queue.
    pub unsafe fn boost(&mut self, t: NonNull<T>, level: u8, ceiling: u8, client: bool) {
        // SAFETY: the caller's promise; the borrow ends before the move.
        let level = unsafe {
            let n = node(t);
            let cut = level.min(ceiling);
            n.boost = n.boost.max(cut);
            if client {
                n.client = n.client.max(cut);
            }
            n.effective()
        };
        // SAFETY: the caller's promise.
        unsafe { self.relevel(t, level) };
    }

    /// A sender of `level`, cut to `ceiling`, queued in the channel `t`
    /// holds (spec 6.6): `t` keeps its level while it has its budget, and
    /// works at the sender's at least once the budget is gone, until its
    /// boost ends (`unboost`). The thread moves as with `boost`.
    ///
    /// # Safety
    /// As for `boost`.
    pub unsafe fn expect(&mut self, t: NonNull<T>, level: u8, ceiling: u8) {
        // SAFETY: the caller's promise; the borrow ends before the move.
        let level = unsafe {
            let n = node(t);
            n.client = n.client.max(level.min(ceiling));
            n.effective()
        };
        // SAFETY: the caller's promise.
        unsafe { self.relevel(t, level) };
    }

    /// The boost ends (the thread's next `receive`, or its reply with the
    /// token of the boost): the effective priority falls back to the base.
    /// A running thread keeps the CPU and its quantum and gives the CPU up
    /// at the next `pick` to a ready thread above its base; a ready one
    /// goes to the head of its base's level with the rest of its quantum.
    ///
    /// # Safety
    /// As for `boost`.
    pub unsafe fn unboost(&mut self, t: NonNull<T>) {
        // SAFETY: the caller's promise; the borrow ends before the move.
        let level = unsafe {
            let n = node(t);
            n.boost = 0;
            if !cfg!(feature = "break-unboost-keeps-client") {
                n.client = 0;
            }
            n.effective()
        };
        // SAFETY: the caller's promise.
        unsafe { self.relevel(t, level) };
    }

    /// The level left with `t` becomes `level`, cut to `ceiling`, which may
    /// be lower than before: the kernel looks at it again at a
    /// replenishment. With 0 nobody pays for it any more, and the ticks lent
    /// for it go too, so that a later client does not pay for them. The boost
    /// of a notification slot is left alone.
    ///
    /// # Safety
    /// As for `boost`.
    pub unsafe fn review(&mut self, t: NonNull<T>, level: u8, ceiling: u8, now: u64) {
        // SAFETY: the caller's promise; the budget lives while `t` has it,
        // and the borrow ends before the move.
        let level = unsafe {
            let n = node(t);
            if n.state == State::Dead {
                return;
            }
            n.client = level.min(ceiling);
            if level == 0
                && !cfg!(feature = "break-review-keeps-loan")
                && let Some(mut server) = n.server
            {
                server.as_mut().take_loan(now, false);
            }
            n.effective()
        };
        // SAFETY: the caller's promise.
        unsafe { self.relevel(t, level) };
    }

    /// Moves `t` to `level` by the rules of the table above; only a ready
    /// thread changes its list and quantum, and every other one only takes
    /// the level.
    ///
    /// # Safety
    /// As for `set_priority`.
    unsafe fn relevel(&mut self, t: NonNull<T>, level: u8) {
        // SAFETY: the caller's promise; every borrow of the node ends
        // before a list takes the thread.
        unsafe {
            let (state, old) = {
                let n = node(t);
                (n.state, n.link.level)
            };
            if level == old {
                return;
            }
            if state != State::Ready {
                node(t).link.set_level(level);
                if state == State::Parked && level > old {
                    T::parked_rose(t, level);
                }
                return;
            }
            if level > old {
                node(t).stamp = self.quantum;
            }
            self.ready.move_to(t, level);
        }
    }

    /// The quantum that the waiting thread `t` still has is gone: its next
    /// reply puts it at the tail. The word keeps the level of the call for
    /// `asks_at`, with an end of 0, which is never ahead (`wake_replied`).
    ///
    /// # Safety
    /// `t` is alive and waits.
    unsafe fn drop_slice(t: NonNull<T>) {
        if !cfg!(feature = "break-reply-stale-level") {
            // SAFETY: the caller's promise.
            let n = unsafe { node(t) };
            #[cfg(not(feature = "break-lent-forgets"))]
            n.set_stamp(n.stamp & (ENDS | CALLED_LEVEL));
            #[cfg(feature = "break-lent-forgets")]
            n.set_stamp(0);
        }
    }

    /// `send`, or `receive` with nothing to take (spec 8.1): the running
    /// thread waits. It leaves the CPU for no list; the caller puts its
    /// slot in the queue it waits in. Nothing runs until `pick`. A round-robin
    /// thread keeps the end of its quantum for a reply (`wake_replied`);
    /// every other end of the wait gives it a new one.
    ///
    /// # Safety
    /// As for `pick`.
    pub unsafe fn block(&mut self, now: u64) -> NonNull<T> {
        let r = self.running.take().must("no thread runs to wait");
        // SAFETY: the running thread is alive.
        unsafe {
            self.charge(r, now, Leave::Block);
            node(r).state = State::Waiting;
        }
        r
    }

    /// The end of a wait (spec 8): `t`, out of the queue it waited in,
    /// becomes ready at the tail of its level with a new quantum. It runs
    /// at the next `pick` only when its level is above the running
    /// thread's. A reply to the thread's own call is `wake_replied`.
    ///
    /// The activation of the thread's budget is at `now`.
    ///
    /// # Safety
    /// `t` is alive and in no queue; the scheduler's threads are alive.
    pub unsafe fn wake(&mut self, t: NonNull<T>, now: u64) {
        if cfg!(feature = "break-reply-any-wake") {
            // SAFETY: the caller's promise.
            unsafe { self.wake_replied(t, now) };
            return;
        }
        // SAFETY: the caller's promise; the borrow ends before the list
        // takes the thread.
        unsafe {
            let n = node(t);
            assert!(
                n.state == State::Waiting,
                "a thread that does not wait wakes"
            );
            n.state = State::Ready;
            n.stamp = self.quantum;
            Self::with_server(t, Op::Unblock, now);
            Self::apply_level(t);
            self.ready.push_tail(t);
        }
    }

    /// The end of a wait by the reply to the thread's own call: a round-robin
    /// thread whose quantum is not over at `now`, and whose level is the one
    /// it called with, goes to the head of its level with what is left, so
    /// that a chain of calls costs one quantum against the threads of its
    /// level. Else as `wake`: the tail and a new quantum. So too when a FIFO
    /// thread heads the level: one that was preempted goes on before any other.
    ///
    /// # Safety
    /// As for `wake`.
    pub unsafe fn wake_replied(&mut self, t: NonNull<T>, now: u64) {
        // SAFETY: the caller's promise; the borrow ends before the list
        // takes the thread.
        unsafe {
            let n = node(t);
            assert!(
                n.state == State::Waiting,
                "a thread that does not wait wakes"
            );
            let word = n.stamp;
            n.state = State::Ready;
            n.stamp = self.quantum;
            Self::with_server(t, Op::Unblock, now);
            Self::apply_level(t);
            let n = node(t);
            // The word of a waiting thread is `called`, with an end of 0 once
            // its quantum is dropped (`drop_slice`): one comparison says both
            // that it has an end of a quantum and that the end is ahead: the
            // end is a multiple of 64, so it is above `now` when the word is
            // above `now` with its low bits set. The level in it is the one
            // the thread began to wait at.
            let ahead = if cfg!(feature = "break-reply-own-time") {
                word & !(ENDS | CALLED_LEVEL) > 0
            } else {
                word > now | ENDS | CALLED_LEVEL
            };
            let keeps = !cfg!(feature = "break-reply-tail")
                && ahead
                && n.policy == Policy::RoundRobin
                && (cfg!(feature = "break-reply-stale-level")
                    || u64::from(n.link.level) == word & CALLED_LEVEL)
                && (cfg!(feature = "break-reply-over-fifo")
                    || self
                        .ready
                        .first(n.link.level)
                        .is_none_or(|head| node(head).policy == Policy::RoundRobin));
            if !keeps {
                self.ready.push_tail(t);
                return;
            }
            if cfg!(feature = "break-reply-own-time") {
                n.stamp = word & !(ENDS | CALLED_LEVEL);
            } else if cfg!(feature = "break-reply-rest-at-wake") {
                n.stamp = (word & !ENDS) - now;
            } else if !cfg!(feature = "break-reply-renew") {
                n.stamp = word;
            }
            self.ready.push_head(t);
        }
    }

    /// Parks the running thread before EL0. The caller owns its parked list.
    ///
    /// # Safety
    /// The scheduler's threads are alive; `t` is the running thread.
    pub unsafe fn park(&mut self, t: NonNull<T>, now: u64) {
        assert!(self.running == Some(t), "parking a thread off the CPU");
        self.running = None;
        // SAFETY: the caller holds the running thread.
        unsafe {
            self.charge(t, now, Leave::Block);
            node(t).state = State::Parked;
        }
    }

    /// Continues a parked thread at its current level with a new quantum.
    ///
    /// # Safety
    /// `t` is alive, parked, and has left its process list.
    pub unsafe fn unpark(&mut self, t: NonNull<T>, now: u64) {
        // SAFETY: the caller's promise.
        unsafe {
            let n = node(t);
            assert!(n.state == State::Parked, "continuing an active thread");
            n.state = State::Waiting;
            self.wake(t, now);
        }
    }

    /// The fast path of `send` (spec 6.4): `t`, which waits, runs at once
    /// in place of the thread that just began to wait (`block`), with a new
    /// quantum from `now`: the state `wake` and then `pick` at `now` leave
    /// when `t`'s level is above every ready thread's and the cleanup's
    /// (`cleanup`, the top level of the cleanup queue). The caller checked
    /// the level it expected (`can_hand_off`), but the level it works at
    /// is the one the budget of `t` gives it at `now` (the activation can
    /// find no capacity, and the sender's own stop, which came before, can
    /// have put the boost of the request at `low`), so the check is made
    /// here again. True when `t` runs. When a ready thread or the cleanup
    /// stands at or above that level, `t` is ready at the tail of its
    /// level with a new quantum, as `wake` leaves it, and nothing runs
    /// until `pick`: false. A running thread or a `t` that does not wait
    /// stop the kernel.
    ///
    /// # Safety
    /// As for `wake`.
    pub unsafe fn hand_off(&mut self, t: NonNull<T>, now: u64, cleanup: Option<u8>) -> bool {
        assert!(self.running.is_none(), "a thread runs at a hand-off");
        // SAFETY: the caller's promise.
        unsafe {
            assert!(
                node(t).state == State::Waiting,
                "a thread that does not wait takes the CPU"
            );
            Self::with_server(t, Op::Unblock, now);
            Self::apply_level(t);
            let n = node(t);
            #[cfg(not(feature = "break-budget-handoff"))]
            if !self.can_hand_off(n.priority(), cleanup) {
                n.state = State::Ready;
                n.stamp = self.quantum;
                self.ready.push_tail(t);
                return false;
            }
            n.state = State::Running;
            n.stamp = begins(now);
            self.gap_min(now);
            self.slice_end = now.saturating_add(self.quantum);
            self.running = Some(t);
            Self::with_server(t, Op::Run, now);
            true
        }
    }

    /// The thread ends (thread_exit, process_kill, a fault, the stop
    /// wave), whatever its state: it leaves its list and never runs again.
    /// When it was the running one, nothing runs until `pick`. A waiting
    /// thread leaves the queue it waited in first (the caller's). The budget
    /// of the thread is settled as an unbind settles it (`unbind_budget`):
    /// the stint that runs is closed and charged to it, what it lent is
    /// taken, its replenishment event goes, and the thread has no budget.
    /// Returns the server that was the thread's and the ticks it lent that
    /// the client of its request has not paid yet; the kernel pays them and
    /// drops the binding's reference to the budget. An overrun the place was
    /// not told of stays untold in the server.
    ///
    /// # Safety
    /// `t` is alive; after this the scheduler no longer refers to it.
    pub unsafe fn exit(&mut self, t: NonNull<T>, now: u64) -> Option<(NonNull<Server>, u64)> {
        // SAFETY: the caller's promise.
        let (state, queued) = unsafe {
            let n = node(t);
            (n.state, n.link.is_queued())
        };
        match state {
            State::Running => {
                assert!(
                    self.running == Some(t),
                    "a running thread is not the running one"
                );
                self.running = None;
                // SAFETY: the caller's promise.
                unsafe { self.charge(t, now, Leave::Exit) };
            }
            // SAFETY: a ready thread is in the queue.
            State::Ready => unsafe { self.ready.remove(t) },
            State::Waiting | State::Parked => assert!(!queued, "a waiting thread ends in a queue"),
            State::Stopped | State::Dead => {}
        }
        // SAFETY: the caller's promise.
        unsafe {
            let ended = Self::unbind(t, now, state);
            node(t).state = State::Dead;
            ended
        }
    }

    /// The budget of `t`, which was in the state `was`, leaves it: the stint
    /// that runs is closed and charged, what a thread that runs or is ready
    /// used comes back a period after its activation, the loan is taken (the
    /// kernel pays it), and the replenishment event goes. The thread has no
    /// budget. Returns the server and the loan; the kernel drops its reference
    /// to the budget.
    ///
    /// # Safety
    /// `t` is alive, and no borrow of its node is alive.
    #[inline(always)]
    unsafe fn unbind(t: NonNull<T>, now: u64, was: State) -> Option<(NonNull<Server>, u64)> {
        // SAFETY: the caller's promise.
        unsafe { node(t) }.server?;
        // SAFETY: as above; `t` has a budget.
        unsafe { Self::settle_budget(t, now, was) }
    }

    /// `unbind` for a thread that has a budget, out of line: a thread with
    /// none passes `unbind` with one look.
    ///
    /// # Safety
    /// As for `unbind`; `t` has a budget.
    #[inline(never)]
    #[cold]
    unsafe fn settle_budget(t: NonNull<T>, now: u64, was: State) -> Option<(NonNull<Server>, u64)> {
        // SAFETY: the caller's promise; the budget lives while `t` has it.
        unsafe {
            let mut server = node(t).server?;
            let s = server.as_mut();
            // The break: the stint that runs is not charged, as it was before
            // the exit settled the budget like an unbind.
            #[cfg(not(feature = "break-budget-exit-no-charge"))]
            match was {
                State::Running => {
                    let loan = node(t).client > s.low();
                    s.stop(now, LEAVING_RETURNS, loan);
                }
                State::Ready if LEAVING_RETURNS => s.set_aside(now),
                _ => {}
            }
            #[cfg(feature = "break-budget-exit-no-charge")]
            let _ = (was, now);
            let lent = s.take_loan(now, false);
            if let Some(at) = s.event_off() {
                T::budget_event(t, at);
            }
            node(t).server = None;
            Some((server, lent))
        }
    }

    /// The thread `t` gets the budget `server`, which no thread has: it
    /// activates it at `now` with what has come back by then, and the thread
    /// no longer works under the cap `free` gave it. A running thread's time
    /// counts from here. `t` stays in the list it was in, moved to the level
    /// it now has. BAD_STATE for a thread that has a budget or ended.
    ///
    /// # Safety
    /// `t` is alive; `server` is alive until `unbind` (`exit`) and is
    /// bound to no thread.
    pub unsafe fn bind(
        &mut self,
        t: NonNull<T>,
        server: NonNull<Server>,
        now: u64,
    ) -> Result<(), Error> {
        // SAFETY: the caller's promise; the borrow ends before the move.
        let (state, level) = unsafe {
            let n = node(t);
            if n.server.is_some() || n.state == State::Dead {
                return Err(Error::BadState);
            }
            n.server = Some(server);
            n.cap = PRIORITY_LEVELS - 1;
            (n.state, n.effective())
        };
        // SAFETY: the caller's promise.
        unsafe {
            match state {
                State::Stopped | State::Dead => {}
                State::Running => {
                    Self::with_server(t, Op::UnblockRun, now);
                }
                State::Ready | State::Waiting | State::Parked => {
                    Self::with_server(t, Op::Unblock, now);
                }
            }
            self.relevel(t, level);
        }
        Ok(())
    }

    /// The budget of `t` leaves it at `now` (thread_bind_budget with no
    /// budget): the stint that runs is closed and charged first (a thread
    /// that works for a client above `low` lends it), the replenishment
    /// event goes, and the thread works under the cap `cap`, `free` of its
    /// process, from now on, at the higher of what its base and its boost
    /// make, cut to that cap: a thread that fell to `low` comes back to its
    /// own level, and one above `free` goes down to it. `t` stays in the
    /// list it was in, moved to the level it now has. Returns the server
    /// and the ticks the thread lent that the client of its request has not
    /// paid yet; BAD_STATE for a thread that has no budget or ended. The
    /// server is bound to no thread then, and its queue of replenishments
    /// stays as it is.
    ///
    /// # Safety
    /// `t` is alive, and runs on this CPU or has not started; no borrow of
    /// its node is alive.
    pub unsafe fn unbind_budget(
        &mut self,
        t: NonNull<T>,
        cap: u8,
        now: u64,
    ) -> Result<(NonNull<Server>, u64), Error> {
        // SAFETY: the caller's promise; the budget lives while `t` has it.
        let (server, lent, level) = unsafe {
            let n = node(t);
            let Some(mut server) = n.server else {
                return Err(Error::BadState);
            };
            if n.state == State::Dead {
                return Err(Error::BadState);
            }
            // The thread's activation of this budget ends here, as at a
            // block: what it used comes back a period after the activation.
            // A thread that waits used nothing since its block; its usage may
            // be a debt, which the next wake settles (`Server::owe`).
            #[cfg(not(feature = "break-budget-unbind-no-charge"))]
            match n.state {
                State::Running => {
                    Self::with_server(t, Op::Stop(LEAVING_RETURNS), now);
                }
                State::Ready if LEAVING_RETURNS => server.as_mut().set_aside(now),
                _ => {}
            }
            // The stint is closed: what the budget lent stands in `lent`.
            let lent = server.as_mut().take_loan(now, false);
            #[cfg(not(feature = "break-budget-unbind-keeps-event"))]
            Self::with_server(t, Op::Off, 0);
            let n = node(t);
            n.server = None;
            #[cfg(not(feature = "break-budget-unbind-keeps"))]
            {
                n.cap = cap;
            }
            #[cfg(feature = "break-budget-unbind-keeps")]
            let _ = cap;
            (server, lent, n.effective())
        };
        // SAFETY: the caller's promise.
        unsafe { self.relevel(t, level) };
        Ok((server, lent))
    }

    /// The replenishment event of the budget of `t` at `now`: the thread
    /// goes back to its own level when its budget has capacity, to the
    /// tail with a new quantum when it is ready, with the rest of its
    /// quantum and the CPU when it runs.
    ///
    /// # Safety
    /// `t` is alive.
    pub unsafe fn replenish(&mut self, t: NonNull<T>, now: u64) {
        // SAFETY: the caller's promise; the borrow ends before the move.
        let (state, level) = unsafe {
            if node(t).state == State::Dead {
                return;
            }
            let Some(mut server) = node(t).server else {
                return;
            };
            // An entry that stood past its use: the budget is at its level,
            // and neither the stint nor a debt is looked at.
            if !server.as_ref().background() {
                server.as_mut().replenish(now);
                return;
            }
            // A stint that spans the replenishment ends at it: the time
            // before it was the background's, the time after is not.
            if node(t).state == State::Running {
                Self::with_server(t, Op::Stop(false), now);
            }
            Self::with_server(t, Op::Replenish, now);
            (node(t).state, node(t).effective())
        };
        // SAFETY: the caller's promise.
        unsafe {
            self.relevel(t, level);
            if state == State::Running {
                Self::with_server(t, Op::Run, now);
            }
        }
    }
}

impl<T: Schedulable> Scheduler<T> {
    /// The thread `t`, the running one, hands the work of a request back (a
    /// reply, or the receive that takes the next one): what it ran in the
    /// background for its client is the client's debt (`owe`). Zero for a
    /// thread with no budget. Call it before the boost ends.
    ///
    /// # Safety
    /// `t` is alive and runs on this CPU.
    pub unsafe fn take_loan(&mut self, t: NonNull<T>, now: u64) -> u64 {
        // SAFETY: the caller's promise; the budget lives while `t` has it.
        unsafe {
            let n = node(t);
            let Some(mut server) = n.server else {
                return 0;
            };
            let loan = n.client > server.as_ref().low();
            server.as_mut().take_loan(now, loan)
        }
    }

    /// The thread `t`, which waits for a reply, owes `ticks` of its server's
    /// work: its budget adds them to what `t` used, or passes them on when `t`
    /// works for a client in its turn (`passes`, and `t` stands above its
    /// `low` for that client). `passes` says `t` has a request or a
    /// notification whose payer takes the loan; the level a queued sender
    /// left with a thread that has neither gives the debt nowhere to go, so
    /// `t` pays it. Nothing for a thread with no budget.
    /// `t` may be on another CPU while it waits: until the wake its CPU
    /// touches it only when the event of its budget fires, under OBJ in the
    /// kernel, which this call holds too. The level and the event of the
    /// budget stay as they are; the wake settles the debt
    /// (`Server::unblock`).
    ///
    /// # Safety
    /// `t` is alive, waits, and no borrow of its node is alive.
    pub unsafe fn owe(&mut self, t: NonNull<T>, ticks: u64, passes: bool) {
        // SAFETY: the caller's promise; the budget lives while `t` has it.
        unsafe {
            let n = node(t);
            let Some(mut server) = n.server else {
                return;
            };
            let on_loan = passes && n.client > server.as_ref().low();
            server.as_mut().owe(ticks, on_loan);
        }
    }
}

/// A one-shot timer, as the scheduler sees it: the virtual timer's
/// CNTV_CVAL_EL0 and CNTV_CTL_EL0 in the kernel, a fake in tests.
pub trait Timer {
    /// Fires once the counter reaches `deadline`.
    fn arm(&mut self, deadline: u64);
    fn disarm(&mut self);
}

/// The deadline the timer holds, so that the kernel writes the timer only
/// when the deadline changes: a return to the same thread writes nothing.
/// The kernel arms and disarms the timer through `set`; only the timer's
/// interrupt handler turns it off directly, since the line must drop before
/// the EOI whatever this remembers, and then starts over with `forget`.
pub struct Armed {
    deadline: Option<u64>,
    /// `deadline` again, 0 for none, for a CPU that reads it through
    /// `word_unlocked` (object_info CPU_TIMERS).
    word: AtomicU64,
}

impl Armed {
    /// The timer is off, as after boot.
    pub const fn new() -> Armed {
        Armed {
            deadline: None,
            word: AtomicU64::new(0),
        }
    }

    /// The deadline as another CPU sees it, 0 while the timer is off.
    ///
    /// # Safety
    /// `this` points to an `Armed` that is alive.
    pub unsafe fn word_unlocked(this: *const Self) -> u64 {
        // SAFETY: the caller's promise; no reference to the other field.
        unsafe { (*this).word.load(Ordering::Relaxed) }
    }

    /// Forgets the deadline with no word to the timer: after the interrupt
    /// handler turned it off.
    pub fn forget(&mut self) {
        self.deadline = None;
        self.word.store(0, Ordering::Relaxed);
    }

    pub fn get(&self) -> Option<u64> {
        self.deadline
    }

    /// Arms `timer` for `deadline`, or disarms it for None, unless it holds
    /// that already.
    pub fn set(&mut self, timer: &mut impl Timer, deadline: Option<u64>) {
        if deadline == self.deadline {
            return;
        }
        match deadline {
            Some(d) => timer.arm(d),
            None => timer.disarm(),
        }
        self.deadline = deadline;
        self.word.store(deadline.unwrap_or(0), Ordering::Relaxed);
    }
}

impl Default for Armed {
    fn default() -> Self {
        Self::new()
    }
}

/// The word of a boost ask between CPUs: the level in bits 0-5, the ceiling
/// in bits 6-11, and bit 12 that says there is one.
pub const fn pack_boost(level: u8, ceiling: u8) -> u16 {
    1 << 12 | (ceiling as u16 & 0x3f) << 6 | (level as u16 & 0x3f)
}

/// The level and the ceiling of a word of `pack_boost`.
pub const fn unpack_boost(word: u16) -> (u8, u8) {
    ((word & 0x3f) as u8, ((word >> 6) & 0x3f) as u8)
}

/// The word of an ask to end a thread between CPUs: the cause in bits 0-7,
/// bit 8 when the owner drops the kernel's reference, and bit 9 that says
/// there is one.
pub const fn pack_exit(held: bool, cause: u8) -> u16 {
    0x200 | (held as u16) << 8 | cause as u16
}

/// The cause and whether the owner drops the reference, of a word of
/// `pack_exit`.
pub const fn unpack_exit(word: u16) -> (u8, bool) {
    ((word & 0xff) as u8, word & 0x100 != 0)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[repr(transparent)]
    struct Item(Link<Item>);

    // SAFETY: the only field has the item's address and lifetime.
    unsafe impl Linked for Item {
        fn link(this: NonNull<Self>) -> NonNull<Link<Self>> {
            this.cast()
        }
    }

    fn level() -> u8 {
        let l = kani::any();
        kani::assume((1..PRIORITY_LEVELS).contains(&l));
        l
    }

    fn check(q: &ReadyQueue<Item>, probe: u8, a: u8, b: u8) {
        // Zero denotes an absent item.
        let bit = |l: u8| if l == 0 { 0 } else { 1u64 << l };
        assert!(q.mask() == (bit(a) | bit(b)));
        assert!(q.first(probe).is_some() == (q.mask() & (1 << probe) != 0));
        let highest = a.max(b);
        assert!(q.top() == (highest != 0).then_some(highest));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn equal_level_fifo() {
        let priority = level();
        let mut a = Item(Link::new(priority));
        let mut b = Item(Link::new(priority));
        let mut c = Item(Link::new(priority));
        let items = [
            NonNull::from(&mut a),
            NonNull::from(&mut b),
            NonNull::from(&mut c),
        ];
        let mut q = ReadyQueue::new();
        // SAFETY: the three distinct locals stay fixed through removal.
        unsafe {
            for p in items {
                q.push_tail(p);
            }
            for p in items {
                ::core::assert!(q.first(priority) == Some(p));
                q.remove(p);
            }
        }
        ::core::assert!(q.mask() == 0);
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn ready_bitmap() {
        let probe: u8 = kani::any();
        kani::assume(probe < PRIORITY_LEVELS);
        let (a, b, c) = (level(), level(), level());
        let mut x = Item(Link::new(a));
        let mut y = Item(Link::new(b));
        let x = NonNull::from(&mut x);
        let y = NonNull::from(&mut y);
        let mut q = ReadyQueue::new();
        check(&q, probe, 0, 0);
        // SAFETY: both locals stay at fixed addresses until removed, each queued once.
        unsafe {
            q.push_tail(x);
            check(&q, probe, a, 0);
            q.push_head(y);
            check(&q, probe, a, b);
            q.move_to(x, c);
            check(&q, probe, c, b);
            q.remove(y);
            check(&q, probe, c, 0);
            q.remove(x);
            check(&q, probe, 0, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::Lock;
    use crate::time::Clock;
    use abi::RR_QUANTUM_NS;

    /// A scheduler of quantum 0 is all zero bytes, so the per-CPU static of
    /// the kernel stays in `.bss` and out of the flat image (#629).
    #[test]
    fn a_fresh_scheduler_is_all_zero_bytes() {
        let s = Scheduler::<Fake>::new(0);
        // SAFETY: the bytes of `s`, which lives through the view.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw const s).cast::<u8>(),
                core::mem::size_of::<Scheduler<Fake>>(),
            )
        };
        assert!(bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn parked_priorities_preserve_the_list_and_continue_with_new_quanta() {
        let mut w = World::new();
        let threads = [
            w.started('a', 10, RR),
            w.started('b', 20, RR),
            w.started('c', 30, RR),
        ];
        let mut parked = ParkedList::new();
        for _ in 0..3 {
            // SAFETY: the world owns each thread, and park removes its CPU state.
            unsafe {
                let Decision::Run(t) = w.s.pick(0, None) else {
                    panic!("no thread")
                };
                w.s.park(t, 0);
                parked.push(t);
            }
        }
        w.set(threads[0], 40, FIFO, 0);
        w.boost(threads[1], 60, 63);
        w.set(threads[1], 5, RR, 0);
        w.unboost(threads[1]);
        w.boost(threads[2], 63, 45);
        w.set(threads[2], 45, FIFO, 0);
        w.unboost(threads[2]);
        w.set(threads[2], 45, RR, 0);
        assert_eq!(w.s.ready().top(), None);
        assert_eq!(w.s.running(), None);
        assert_eq!(w.s.deadline(None), None);
        // Remove a middle member after level changes; its neighbours stay linked.
        unsafe {
            parked.remove(threads[1]);
        }
        w.exit(threads[1]);
        while let Some(t) = parked.first() {
            // SAFETY: the list holds the thread until remove; unpark queues it.
            unsafe {
                parked.remove(t);
                w.s.unpark(t, 0);
            }
        }
        assert_eq!(w.pick(100), 'c');
        assert_eq!(w.s.deadline(None), Some(100 + Q));
        assert_eq!(w.level(40), "a");
        assert_eq!(node(threads[1]).state(), State::Dead);
        assert_eq!(unsafe { w.s.start(threads[0], 0) }, Err(Error::BadState));
    }

    /// Counter ticks per millisecond at QEMU's 62.5 MHz.
    const MS: u64 = 62_500;
    /// The quantum in ticks: 4 ms.
    const Q: u64 = 4 * MS;
    const RR: Policy = Policy::RoundRobin;
    const FIFO: Policy = Policy::Fifo;

    struct Fake {
        node: Node<Fake>,
        name: char,
        /// The replenishment event of its budget, as the kernel's heap holds it.
        event: Option<u64>,
    }

    // SAFETY: the node is a field of the fake thread.
    unsafe impl Schedulable for Fake {
        fn node(this: NonNull<Fake>) -> NonNull<Node<Fake>> {
            // SAFETY: `this` points at a live fake thread.
            unsafe { NonNull::new_unchecked(&raw mut (*this.as_ptr()).node) }
        }

        unsafe fn budget_event(this: NonNull<Fake>, at: Option<u64>) {
            // SAFETY: `this` points at a live fake thread, and no borrow of
            // its event is alive.
            unsafe { (*this.as_ptr()).event = at };
        }
    }

    /// Fake threads that stay in place while the test runs, and the
    /// scheduler under test.
    struct World {
        #[expect(
            clippy::vec_box,
            reason = "each fake thread keeps its address while the vector grows"
        )]
        threads: Vec<Box<Fake>>,
        #[expect(
            clippy::vec_box,
            reason = "each budget keeps its address while the vector grows"
        )]
        servers: Vec<Box<Server>>,
        s: Scheduler<Fake>,
        /// The time of the last decision, tick or yield: the moment the
        /// helpers that take no time end a stint at.
        now: u64,
    }

    impl World {
        fn new() -> World {
            World {
                threads: Vec::new(),
                servers: Vec::new(),
                s: Scheduler::new(Q),
                now: 0,
            }
        }

        /// A budget of `c` ticks for each `t`, falling to `low`, for `thread`.
        fn budget(&mut self, thread: NonNull<Fake>, c: u64, t: u64, low: u8) {
            let mut server = Box::new(Server::new(c, t, low, self.now));
            let p = NonNull::from(&mut *server);
            self.servers.push(server);
            // SAFETY: the world keeps its budgets and threads alive.
            unsafe { self.s.bind(thread, p, self.now) }.unwrap();
        }

        /// The kernel's heap of replenishment events at `now`: each budget
        /// whose event is due goes back to its level.
        fn events(&mut self, now: u64) {
            self.now = now;
            let due: Vec<_> = self
                .threads
                .iter_mut()
                .filter(|t| t.event.is_some_and(|at| at <= now))
                .map(|t| NonNull::from(&mut **t))
                .collect();
            for t in due {
                // SAFETY: as above; the event leaves the heap as it fires.
                unsafe {
                    (*t.as_ptr()).event = None;
                    self.s.replenish(t, now);
                }
            }
        }

        /// A stopped thread named `name`.
        fn thread(&mut self, name: char, priority: u8, policy: Policy) -> NonNull<Fake> {
            let mut b = Box::new(Fake {
                node: Node::new(priority, policy),
                name,
                event: None,
            });
            let t = NonNull::from(&mut *b);
            self.threads.push(b);
            t
        }

        /// A thread that is ready at once.
        fn started(&mut self, name: char, priority: u8, policy: Policy) -> NonNull<Fake> {
            let t = self.thread(name, priority, policy);
            self.start(t);
            t
        }

        fn start(&mut self, t: NonNull<Fake>) {
            // SAFETY: the world keeps its threads alive.
            unsafe { self.s.start(t, self.now) }.unwrap();
        }

        /// The name of the thread `pick` chooses at `now` with an empty
        /// cleanup queue, '-' for idle.
        fn pick(&mut self, now: u64) -> char {
            self.decide(now, None)
        }

        /// The decision at `now` with the cleanup queue's top level
        /// `cleanup`: the name of the thread that runs, '*' for a portion
        /// of cleanup, '-' for idle.
        fn decide(&mut self, now: u64, cleanup: Option<u8>) -> char {
            self.now = now;
            // SAFETY: as above.
            match unsafe { self.s.pick(now, cleanup) } {
                Decision::Run(t) => {
                    // The tests return to EL0 at the moment they decide.
                    // SAFETY: the thread is alive.
                    unsafe { self.s.stint_starts(t, now) };
                    name(t)
                }
                Decision::Clean => '*',
                Decision::Idle => '-',
            }
        }

        /// The timer's interrupt at `now`, then a decision.
        fn tick(&mut self, now: u64) -> char {
            self.now = now;
            // SAFETY: as above.
            unsafe { self.s.tick(now) };
            self.pick(now)
        }

        fn yield_at(&mut self, now: u64) -> char {
            // SAFETY: as above.
            unsafe { self.s.yield_running(now) };
            self.pick(now)
        }

        fn set(&mut self, t: NonNull<Fake>, priority: u8, policy: Policy, now: u64) {
            // SAFETY: as above.
            unsafe { self.s.set_priority(t, priority, policy, false, now) }.unwrap();
        }

        fn exit(&mut self, t: NonNull<Fake>) {
            // SAFETY: as above.
            unsafe { self.s.exit(t, self.now) };
        }

        /// The running thread waits, as in `receive` with nothing to take.
        fn block(&mut self) -> NonNull<Fake> {
            // SAFETY: as above.
            unsafe { self.s.block(self.now) }
        }

        fn wake(&mut self, t: NonNull<Fake>) {
            // SAFETY: as above; the tests wake threads that are in no queue.
            unsafe { self.s.wake(t, self.now) };
        }

        /// The boost of the client of a request.
        fn boost(&mut self, t: NonNull<Fake>, level: u8, ceiling: u8) {
            // SAFETY: as above.
            unsafe { self.s.boost(t, level, ceiling, true) };
        }

        /// The boost of a notification slot.
        fn boost_slot(&mut self, t: NonNull<Fake>, level: u8) {
            // SAFETY: as above.
            unsafe { self.s.boost(t, level, 63, false) };
        }

        fn unboost(&mut self, t: NonNull<Fake>) {
            // SAFETY: as above.
            unsafe { self.s.unboost(t) };
        }

        /// The names on `level` of the ready queue, head first.
        fn level(&self, level: u8) -> String {
            queued(self.s.ready(), level)
        }
    }

    /// The names on `level` of `q`, head first, once round its ring.
    fn queued(q: &ReadyQueue<Fake>, level: u8) -> String {
        let mut names = String::new();
        let head = q.first(level);
        let mut t = head;
        while let Some(next) = t {
            names.push(name(next));
            t = node(next).link.next.filter(|&n| Some(n) != head);
        }
        names
    }

    fn name(t: NonNull<Fake>) -> char {
        // SAFETY: the world keeps its threads alive.
        unsafe { t.as_ref() }.name
    }

    fn node(t: NonNull<Fake>) -> &'static Node<Fake> {
        // SAFETY: as above; the tests only read through it.
        unsafe { Fake::node(t).as_ref() }
    }

    /// A client of base 28 whose budget of 10 ends as it blocks in `send`.
    fn demoted_in_send(w: &mut World, policy: Policy) -> NonNull<Fake> {
        let t = w.started('t', 28, policy);
        w.budget(t, 10, 1000, 1);
        assert_eq!(w.pick(0), 't');
        w.now = 20;
        w.block();
        assert!(node(t).is_demoted());
        assert_eq!((node(t).priority(), node(t).asks_at()), (1, 28));
        t
    }

    #[test]
    fn a_new_base_during_the_wait_keeps_the_level_of_the_call() {
        for policy in [FIFO, RR] {
            for (base, asks) in [(35, 28), (28, 28), (10, 10)] {
                let mut w = World::new();
                let t = demoted_in_send(&mut w, policy);
                w.set(t, base, policy, 20);
                assert_eq!(node(t).asks_at(), asks, "the base became {base}");
                // The call that takes the tail at an unchanged base.
                // SAFETY: the world keeps its threads alive.
                unsafe { w.s.set_priority(t, base, policy, true, 20) }.unwrap();
                assert_eq!(node(t).asks_at(), asks, "the tail at {base}");
                assert_eq!(node(t).slice_left(), 0, "the quantum stayed");
            }
        }
    }

    #[test]
    fn a_dropped_quantum_puts_the_replied_thread_at_the_tail_at_time_zero_too() {
        let mut w = World::new();
        let t = w.started('t', 28, RR);
        assert_eq!(w.pick(0), 't');
        w.block();
        let _a = w.started('a', 28, RR);
        // SAFETY: the world keeps its threads alive.
        unsafe {
            w.s.set_priority(t, 28, RR, true, 0).unwrap();
            w.s.wake_replied(t, 0);
        }
        assert_eq!(w.level(28), "at");
        assert_eq!(node(t).slice_left(), Q);
    }

    #[test]
    fn a_level_of_a_sender_that_left_is_not_told() {
        let mut w = World::new();
        let t = w.started('t', 20, FIFO);
        w.budget(t, 10, 1000, 1);
        assert_eq!(w.pick(0), 't');
        assert_eq!(w.tick(20), 't');
        // The budget is gone; a sender of 40 queues for the thread, which
        // works at 40 and calls.
        // SAFETY: the world keeps its threads alive.
        unsafe { w.s.expect(t, 40, 63) };
        assert_eq!(node(t).priority(), 40);
        w.block();
        assert_eq!(node(t).asks_at(), 40);
        // SAFETY: as above.
        unsafe { w.s.review(t, 0, 63, 20) };
        assert_eq!(node(t).priority(), 1);
        assert_eq!(node(t).asks_at(), 20, "told a level nobody pays for");
        // A boost is the thread's own while it holds the request.
        w.boost(t, 30, 63);
        assert_eq!(node(t).asks_at(), 30);
    }

    // SAFETY: the tests touch fake threads from one thread at a time.
    unsafe impl Send for Fake {}

    /// The kernel keeps its scheduler in a static behind a lock and sets the
    /// quantum once it knows the counter's frequency.
    #[test]
    fn a_scheduler_fits_a_static_lock() {
        static SCHED: Lock<Scheduler<Fake>> = Lock::new(Scheduler::new(0));
        let mut s = SCHED.lock();
        s.set_quantum(Q);
        let mut a = Box::new(Fake {
            node: Node::new(10, RR),
            name: 'a',
            event: None,
        });
        let t = NonNull::from(&mut *a);
        // SAFETY: the thread outlives its time in the scheduler.
        unsafe {
            s.start(t, 0).unwrap();
            assert!(matches!(s.pick(MS, None), Decision::Run(r) if r == t));
            assert_eq!(s.deadline(None), Some(5 * MS));
            s.exit(t, 2 * MS);
        }
    }

    #[test]
    fn the_quantum_is_4_ms_of_counter_ticks() {
        let qemu = Clock::new(62_500_000).unwrap();
        assert_eq!(qemu.ns_to_ticks(RR_QUANTUM_NS), Q);
        assert_eq!(qemu.ns_to_ticks(RR_QUANTUM_NS), 250_000);
        // At 24 MHz the scale is under the exact division (abi::time), and
        // 4 ms is reached a tick after 96 000.
        let a64 = Clock::new(24_000_000).unwrap();
        assert_eq!(a64.ns_to_ticks(RR_QUANTUM_NS), 96_001);
    }

    /// Runs the ready threads to the end, highest first: the name of each
    /// in the order they ran.
    fn drain(w: &mut World) -> String {
        let mut order = String::new();
        while let Some(t) = w.s.running() {
            order.push(name(t));
            w.exit(t);
            w.pick(0);
        }
        order
    }

    #[test]
    fn ready_queue_picks_highest_level_first() {
        let mut w = World::new();
        assert_eq!(w.s.ready().top(), None);
        for (name, level) in [('a', 1), ('b', 30), ('c', 63), ('d', 5), ('e', 30)] {
            w.started(name, level, FIFO);
        }
        assert_eq!(w.s.ready().top(), Some(63));
        assert_eq!(w.pick(0), 'c');
        assert_eq!(w.s.ready().top(), Some(30));
        assert_eq!(drain(&mut w), "cbeda");
        assert_eq!(w.s.ready().top(), None);
        assert!(w.s.ready().is_empty());
        assert_eq!(w.pick(0), '-');
    }

    #[test]
    fn every_level_from_1_to_63_has_its_bit() {
        let mut w = World::new();
        // 37 and 63 are coprime: every level once, in a scrambled order.
        for i in 0..63u32 {
            let level = (i * 37 % 63 + 1) as u8;
            w.started(
                char::from_u32(0x100 + u32::from(level)).unwrap(),
                level,
                FIFO,
            );
        }
        assert_eq!(w.s.ready().top(), Some(63));
        w.pick(0);
        let levels: Vec<u32> = drain(&mut w).chars().map(|c| c as u32 - 0x100).collect();
        assert_eq!(levels, (1..=63).rev().collect::<Vec<u32>>());
    }

    #[test]
    fn a_level_empties_its_bit() {
        let mut w = World::new();
        let a = w.started('a', 40, FIFO);
        let b = w.started('b', 7, FIFO);
        assert_eq!(w.s.ready().top(), Some(40));
        w.exit(a);
        assert_eq!(w.s.ready().top(), Some(7));
        w.exit(b);
        assert_eq!(w.s.ready().top(), None);
        assert_eq!(w.level(40), "");
        assert_eq!(w.level(7), "");
    }

    #[test]
    #[should_panic(expected = "level 0")]
    fn level_0_is_never_queued() {
        let mut w = World::new();
        w.started('a', 0, FIFO);
    }

    #[test]
    fn ready_queue_head_tail_and_remove() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        let b = w.started('b', 10, RR);
        let c = w.started('c', 10, RR);
        assert_eq!(w.level(10), "abc");
        // Taking the middle one out links its neighbours.
        w.exit(b);
        assert_eq!(w.level(10), "ac");
        // A preempted thread goes to the head.
        assert_eq!(w.pick(0), 'a');
        w.started('h', 20, FIFO);
        assert_eq!(w.pick(MS), 'h');
        assert_eq!(w.level(10), "ac");
        w.exit(c);
        assert_eq!(w.level(10), "a");
        w.exit(a);
        assert_eq!(w.level(10), "");
        assert_eq!(w.s.ready().top(), None);
    }

    #[test]
    fn preempted_thread_keeps_its_place_and_the_rest_of_its_quantum() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.s.deadline(None), Some(4 * MS));
        // At 1 ms a higher thread starts and runs for 2 ms.
        let h = w.started('h', 20, RR);
        assert_eq!(w.pick(MS), 'h');
        assert_eq!(w.level(10), "ab");
        assert_eq!(node(a).slice_left(), 3 * MS);
        w.exit(h);
        // A goes on before B, with the 3 ms it had left.
        assert_eq!(w.pick(3 * MS), 'a');
        assert_eq!(w.s.deadline(None), Some(6 * MS));
        assert_eq!(w.tick(6 * MS), 'b');
        assert_eq!(w.s.deadline(None), Some(10 * MS));
    }

    #[test]
    fn preempted_at_the_end_of_its_quantum_goes_to_the_tail() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'a');
        // The quantum is over, and the timer's interrupt has not come yet.
        w.started('h', 20, FIFO);
        assert_eq!(w.pick(4 * MS + 7), 'h');
        assert_eq!(w.level(10), "ba");
        assert_eq!(node(a).slice_left(), Q);
    }

    #[test]
    fn two_round_robin_threads_switch_every_quantum() {
        let mut w = World::new();
        w.started('a', 10, RR);
        w.started('b', 10, RR);
        let mut now = 0;
        let mut trace = vec![(now, w.pick(now))];
        for _ in 0..4 {
            now = w.s.deadline(None).expect("a round-robin thread runs");
            trace.push((now, w.tick(now)));
        }
        assert_eq!(
            trace,
            [
                (0, 'a'),
                (4 * MS, 'b'),
                (8 * MS, 'a'),
                (12 * MS, 'b'),
                (16 * MS, 'a')
            ]
        );
    }

    #[test]
    fn late_timer_starts_the_next_quantum_when_it_comes() {
        let mut w = World::new();
        w.started('a', 10, RR);
        w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'a');
        // The interrupt comes 1 ms late: B's quantum runs from then.
        assert_eq!(w.tick(5 * MS), 'b');
        assert_eq!(w.s.deadline(None), Some(9 * MS));
    }

    #[test]
    fn early_timer_changes_nothing() {
        let mut w = World::new();
        w.started('a', 10, RR);
        w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.tick(4 * MS - 1), 'a');
        assert_eq!(w.s.deadline(None), Some(4 * MS));
        assert_eq!(w.level(10), "b");
    }

    #[test]
    fn lone_round_robin_thread_gets_a_new_quantum_without_a_switch() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        w.started('l', 5, RR);
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.tick(4 * MS), 'a');
        assert_eq!(w.s.running(), Some(a));
        assert_eq!(w.s.deadline(None), Some(8 * MS));
        assert_eq!(w.tick(8 * MS), 'a');
        assert_eq!(w.s.deadline(None), Some(12 * MS));
    }

    #[test]
    fn fifo_threads_switch_only_on_yield() {
        let mut w = World::new();
        w.started('a', 10, FIFO);
        w.started('b', 10, FIFO);
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.s.deadline(None), None);
        for now in [4 * MS, 100 * MS, 1000 * MS] {
            assert_eq!(w.tick(now), 'a');
        }
        assert_eq!(w.yield_at(1001 * MS), 'b');
        assert_eq!(w.tick(2000 * MS), 'b');
        assert_eq!(w.yield_at(2001 * MS), 'a');
    }

    #[test]
    fn yield_goes_to_the_tail_with_a_new_quantum() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        w.started('b', 10, RR);
        w.started('c', 10, RR);
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.yield_at(MS), 'b');
        assert_eq!(w.level(10), "ca");
        assert_eq!(node(a).slice_left(), Q);
        assert_eq!(w.s.deadline(None), Some(5 * MS));
    }

    #[test]
    fn yield_of_a_lone_thread_returns_to_it_and_never_to_lower_levels() {
        let mut w = World::new();
        let x = w.started('x', 20, RR);
        w.started('l', 5, RR);
        assert_eq!(w.pick(0), 'x');
        assert_eq!(w.yield_at(MS), 'x');
        assert_eq!(w.s.deadline(None), Some(5 * MS));
        w.set(x, 20, FIFO, 2 * MS);
        assert_eq!(w.yield_at(3 * MS), 'x');
        assert_eq!(w.level(5), "l");
    }

    #[test]
    fn set_priority_follows_setschedprio() {
        let mut w = World::new();
        let r = w.started('r', 30, RR);
        let x = w.started('x', 10, RR);
        let a = w.started('a', 10, FIFO);
        let y = w.started('y', 10, RR);
        w.started('d', 20, RR);
        w.started('e', 5, RR);
        assert_eq!(w.pick(0), 'r');
        // Unchanged: the thread keeps its place; from FIFO to round robin
        // it gets a new quantum.
        w.set(a, 10, RR, MS);
        assert_eq!(w.level(10), "xay");
        assert_eq!(node(a).slice_left(), Q);
        // Raised: the tail of the new level, a new quantum.
        w.set(x, 20, RR, MS);
        assert_eq!(w.level(20), "dx");
        assert_eq!(w.level(10), "ay");
        assert_eq!(node(x).slice_left(), Q);
        // Lowered: the head of the new level with the rest it had.
        w.set(y, 5, RR, MS);
        assert_eq!(w.level(5), "ye");
        assert_eq!(w.level(10), "a");
        // None of them is above the running thread.
        assert_eq!(w.pick(MS), 'r');
        // The running thread raised keeps its quantum.
        w.set(r, 40, RR, 2 * MS);
        assert_eq!(w.s.deadline(None), Some(4 * MS));
        assert_eq!(w.pick(2 * MS), 'r');
        // Lowered below a ready thread: it is preempted with its rest and
        // waits at the head of its new level.
        w.set(r, 20, RR, 3 * MS);
        assert_eq!(w.pick(3 * MS), 'r');
        w.set(r, 15, RR, 3 * MS);
        assert_eq!(w.pick(3 * MS), 'd');
        assert_eq!(w.level(15), "r");
        assert_eq!(node(r).slice_left(), MS);
    }

    #[test]
    fn raising_a_ready_thread_above_the_running_one_preempts_it() {
        let mut w = World::new();
        let r = w.started('r', 10, RR);
        let b = w.started('b', 5, RR);
        assert_eq!(w.pick(0), 'r');
        w.set(b, 11, RR, MS);
        assert_eq!(w.pick(MS), 'b');
        assert_eq!(w.level(10), "r");
        assert_eq!(node(r).slice_left(), 3 * MS);
    }

    /// A thread preempted in the middle of its quantum: a FIFO thread above
    /// takes the CPU `used` ticks after `from` and ends at once.
    fn preempt_after(w: &mut World, from: u64, used: u64) {
        let h = w.started('h', 60, FIFO);
        assert_eq!(w.pick(from + used), 'h');
        w.exit(h);
    }

    #[test]
    fn tail_gives_a_whole_quantum_after_a_partly_used_one() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'a');
        preempt_after(&mut w, 0, MS);
        assert_eq!(node(a).slice_left(), 3 * MS);
        assert_eq!(w.pick(3 * MS), 'a');
        // The end of the quantum: a whole new one; the old rest is gone.
        assert_eq!(w.tick(6 * MS), 'b');
        assert_eq!(node(a).slice_left(), Q);
        assert_eq!(w.tick(10 * MS), 'a');
        assert_eq!(w.s.deadline(None), Some(14 * MS));
        // yield after a preemption: a whole new quantum as well.
        preempt_after(&mut w, 10 * MS, MS);
        assert_eq!(w.pick(12 * MS), 'a');
        assert_eq!(w.yield_at(13 * MS), 'b');
        assert_eq!(node(a).slice_left(), Q);
    }

    #[test]
    fn set_priority_of_a_partly_used_quantum() {
        for (to, want_left) in [(20, Q), (5, 3 * MS)] {
            let mut w = World::new();
            let b = w.started('b', 10, RR);
            w.started('c', 10, RR);
            assert_eq!(w.pick(0), 'b');
            let h = w.started('h', 60, FIFO);
            assert_eq!(w.pick(MS), 'h');
            assert_eq!(node(b).slice_left(), 3 * MS);
            // Raised: the tail with a new quantum; lowered: the head with the rest.
            w.set(b, to, RR, 2 * MS);
            assert_eq!(w.level(to), "b");
            assert_eq!(node(b).slice_left(), want_left, "to level {to}");
            w.exit(h);
        }
    }

    #[test]
    fn running_thread_changing_policy() {
        let mut w = World::new();
        let r = w.started('r', 10, FIFO);
        assert_eq!(w.pick(0), 'r');
        assert_eq!(w.s.deadline(None), None);
        // To round robin: a quantum from now.
        w.set(r, 10, RR, 3 * MS);
        assert_eq!(w.s.deadline(None), Some(7 * MS));
        // Back to FIFO: no deadline.
        w.set(r, 10, FIFO, 4 * MS);
        assert_eq!(w.s.deadline(None), None);
    }

    #[test]
    fn stopped_and_dead_threads_and_set_priority() {
        let mut w = World::new();
        let s = w.thread('s', 10, RR);
        w.started('k', 12, RR);
        w.set(s, 14, FIFO, 0);
        assert_eq!(w.level(14), "");
        assert_eq!(node(s).state(), State::Stopped);
        w.start(s);
        assert_eq!(w.level(14), "s");
        assert_eq!(node(s).policy(), FIFO);
        w.exit(s);
        // SAFETY: the world keeps its threads alive.
        let dead = unsafe { w.s.set_priority(s, 20, RR, false, 0) };
        assert_eq!(dead, Err(Error::BadState));
    }

    #[test]
    fn start_of_an_equal_thread_does_not_switch() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        assert_eq!(w.pick(0), 'a');
        let b = w.thread('b', 10, RR);
        w.start(b);
        assert_eq!(w.pick(4 * MS - 1), 'a');
        assert_eq!(w.s.deadline(None), Some(4 * MS));
        // Even past the end of the quantum, only the timer ends it.
        assert_eq!(w.pick(5 * MS), 'a');
        assert_eq!(w.tick(5 * MS), 'b');
        // A higher thread runs at once.
        let h = w.thread('h', 11, FIFO);
        w.start(h);
        assert_eq!(w.pick(5 * MS), 'h');
        // A thread starts once.
        for t in [a, b, h] {
            // SAFETY: the world keeps its threads alive.
            assert_eq!(unsafe { w.s.start(t, 0) }, Err(Error::BadState));
        }
    }

    #[test]
    fn exit_takes_a_thread_out_of_every_state() {
        let mut w = World::new();
        let running = w.started('r', 30, RR);
        let ready = w.started('q', 20, RR);
        let stopped = w.thread('s', 20, RR);
        assert_eq!(w.pick(0), 'r');
        w.exit(ready);
        w.exit(stopped);
        w.exit(running);
        assert_eq!(w.s.running(), None);
        for t in [running, ready, stopped] {
            assert_eq!(node(t).state(), State::Dead);
            // A second exit changes nothing.
            w.exit(t);
        }
        assert_eq!(w.pick(MS), '-');
        assert_eq!(w.s.deadline(None), None);
        // SAFETY: the world keeps its threads alive.
        assert_eq!(unsafe { w.s.start(stopped, 0) }, Err(Error::BadState));
    }

    #[test]
    fn waiting_thread_leaves_the_cpu() {
        let mut w = World::new();
        let a = w.started('a', 20, RR);
        let b = w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.block(), a);
        assert_eq!(node(a).state(), State::Waiting);
        assert_eq!((w.s.running(), w.s.deadline(None)), (None, None));
        assert!(!node(a).link.is_queued() && w.level(20).is_empty());
        // Nothing of A's level is left: a lower thread runs.
        assert_eq!(w.pick(MS), 'b');
        assert_eq!(w.block(), b);
        assert_eq!(w.pick(2 * MS), '-');
    }

    #[test]
    fn woken_thread_goes_to_the_tail_with_a_new_quantum() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        w.started('b', 10, RR);
        w.started('c', 10, RR);
        assert_eq!(w.pick(0), 'a');
        // A waits 1 ms into its quantum; B runs from then.
        w.block();
        assert_eq!(w.pick(MS), 'b');
        // Woken at 2 ms: behind C, with a whole quantum; B goes on.
        w.wake(a);
        assert_eq!(node(a).state(), State::Ready);
        assert_eq!(w.level(10), "ca");
        assert_eq!(node(a).slice_left(), Q);
        assert_eq!(w.pick(2 * MS), 'b');
        assert_eq!(w.s.deadline(None), Some(5 * MS));
        assert_eq!(w.tick(5 * MS), 'c');
        assert_eq!(w.tick(9 * MS), 'a');
        assert_eq!(w.s.deadline(None), Some(13 * MS));
        // Woken above the running thread, it runs at the next decision.
        let h = w.started('h', 20, FIFO);
        assert_eq!(w.pick(10 * MS), 'h');
        w.block();
        assert_eq!(w.pick(11 * MS), 'a');
        w.wake(h);
        assert_eq!(w.pick(12 * MS), 'h');
        assert_eq!(w.level(10), "abc");
    }

    #[test]
    fn waiting_thread_ends_without_a_list() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        let b = w.started('b', 10, RR);
        w.started('c', 10, RR);
        assert_eq!(w.pick(0), 'a');
        w.block();
        assert_eq!(w.pick(MS), 'b');
        // The stop wave or a kill ends A while it waits.
        w.exit(a);
        assert_eq!(node(a).state(), State::Dead);
        assert_eq!((w.level(10), w.s.running()), ("c".into(), Some(b)));
        // SAFETY: the world keeps its threads alive.
        assert_eq!(unsafe { w.s.start(a, 0) }, Err(Error::BadState));
    }

    #[test]
    fn an_item_moves_to_the_head_of_its_level_with_the_bit_set() {
        let mut items = ['a', 'b'].map(|name| Item {
            link: Link::new(5),
            name,
        });
        let [a, b] = items.each_mut().map(NonNull::from);
        let mut q = ReadyQueue::new();
        // SAFETY: the items stay in place while they are queued.
        unsafe {
            q.push_tail(a);
            q.push_tail(b);
            assert!(!q.to_head(b), "the level stood empty on the way");
            assert_eq!((q.first(5), q.top()), (Some(b), Some(5)));
            q.remove(b);
            assert!(!q.to_head(a), "the level of a lone item stood empty");
            assert_eq!((q.first(5), q.top()), (Some(a), Some(5)));
            q.remove(a);
        }
        assert_eq!(q.top(), None);
    }

    #[test]
    #[should_panic(expected = "a waiting thread ends in a queue")]
    fn a_waiting_thread_ends_out_of_its_queue() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        assert_eq!(w.pick(0), 'a');
        w.block();
        let mut q = ReadyQueue::new();
        // SAFETY: the world keeps its threads alive.
        unsafe { q.push_tail(a) };
        w.exit(a);
    }

    /// A waiting thread stands in no list of the scheduler: a new base
    /// priority and a boost give it its level at once, and the end of the
    /// wait puts it at the tail of that level. The kernel moves its slot in
    /// the queue it waits in (ReadyQueue::move_to).
    #[test]
    fn waiting_thread_takes_a_new_priority_at_once() {
        let mut w = World::new();
        let [a, b] = [('a', 10), ('b', 10)].map(|(name, level)| {
            w.started(name, level, RR);
            assert_eq!(w.pick(0), name);
            w.block()
        });
        w.set(a, 30, RR, MS);
        w.set(b, 5, FIFO, MS);
        w.boost(b, 25, 63);
        assert_eq!(
            [a, b].map(|t| (
                node(t).priority(),
                node(t).state(),
                node(t).link.is_queued()
            )),
            [(30, State::Waiting, false), (25, State::Waiting, false)]
        );
        assert!(w.s.ready().is_empty() && w.s.running().is_none());
        w.started('c', 30, RR);
        w.wake(a);
        w.wake(b);
        assert_eq!((w.level(30), w.level(25)), ("ca".into(), "b".into()));
        assert_eq!(node(a).slice_left(), Q);
    }

    #[test]
    fn a_review_lowers_the_level_left_and_drops_it_at_none() {
        let mut w = World::new();
        let s = w.thread('s', 5, FIFO);
        w.budget(s, 10, 1_000, 1);
        w.start(s);
        assert_eq!(w.pick(0), 's');
        // SAFETY: the world keeps its threads alive.
        unsafe { w.s.expect(s, 50, 63) };
        w.now = 10;
        // SAFETY: the running thread is alive.
        unsafe { w.s.tick(10) };
        assert_eq!(node(s).priority(), 50);
        // SAFETY: as above.
        unsafe { w.s.review(s, 30, 63, 20) };
        assert_eq!((node(s).priority(), node(s).client()), (30, 30));
        // SAFETY: as above.
        unsafe { w.s.review(s, 0, 63, 30) };
        assert_eq!((node(s).priority(), node(s).client()), (1, 0));
        // What ran for the dropped level is nobody's: the next payer owes
        // nothing for it.
        // SAFETY: as above.
        assert_eq!(unsafe { w.s.take_loan(s, 30) }, 0);
    }

    #[test]
    fn what_a_queued_sender_leaves_counts_once_the_budget_is_gone() {
        let mut w = World::new();
        let s = w.thread('s', 5, FIFO);
        w.budget(s, 10, 1_000, 1);
        w.start(s);
        assert_eq!(w.pick(0), 's');
        // SAFETY: the world keeps its threads alive.
        unsafe { w.s.expect(s, 50, 40) };
        assert_eq!((node(s).priority(), node(s).boost()), (5, 0));
        w.now = 10;
        // SAFETY: the running thread is alive.
        unsafe { w.s.tick(10) };
        assert!(node(s).is_demoted());
        // The sender's level, cut to the ceiling of the process.
        assert_eq!(node(s).priority(), 40);
        w.unboost(s);
        assert_eq!(node(s).priority(), 1);
    }

    #[test]
    fn boost_raises_until_it_ends() {
        let mut w = World::new();
        let r = w.started('r', 5, RR);
        assert_eq!(w.pick(0), 'r');
        // `receive` hands R a slot of level 25: it goes on at 25 with the
        // quantum it has.
        w.boost(r, 25, 63);
        assert_eq!(
            (node(r).priority(), node(r).base(), node(r).boost()),
            (25, 5, 25)
        );
        // A boost only raises: a lower slot leaves it at 25.
        w.boost(r, 10, 63);
        assert_eq!(node(r).priority(), 25);
        let m = w.started('m', 20, RR);
        assert_eq!(w.pick(MS), 'r');
        assert_eq!(w.s.deadline(None), Some(4 * MS));
        // Its next `receive` ends the boost: M, above its base, takes the
        // CPU, and R waits at the head of its base level with the rest.
        w.unboost(r);
        assert_eq!((node(r).priority(), node(r).boost()), (5, 0));
        assert_eq!(w.pick(2 * MS), 'm');
        assert_eq!(w.level(5), "r");
        assert_eq!(node(r).slice_left(), 2 * MS);
        // M waits; a slot of level 30 raises it out of the queue, and it
        // wakes at the tail of 30 with a new quantum.
        w.block();
        assert_eq!(w.pick(3 * MS), 'r');
        w.boost(m, 30, 63);
        w.wake(m);
        assert_eq!((w.level(30), node(m).slice_left()), ("m".into(), Q));
        assert_eq!(w.pick(3 * MS), 'm');
        assert_eq!(w.level(5), "r");
    }

    #[test]
    fn boost_is_capped_by_the_ceiling() {
        let mut w = World::new();
        let r = w.started('r', 10, FIFO);
        assert_eq!(w.pick(0), 'r');
        // A slot of level 40 for a thread whose process has the ceiling 30.
        w.boost(r, 40, 30);
        assert_eq!((node(r).priority(), node(r).boost()), (30, 30));
        // A thread of level 35 runs first.
        w.started('h', 35, FIFO);
        assert_eq!(w.pick(MS), 'h');
        assert_eq!(w.level(30), "r");
        // Under the ceiling the slot's level counts.
        w.unboost(r);
        w.boost(r, 25, 30);
        assert_eq!((node(r).priority(), w.level(25)), (25, "r".into()));
    }

    #[test]
    fn base_change_keeps_a_higher_boost() {
        let mut w = World::new();
        let r = w.started('r', 5, RR);
        w.started('b', 7, RR);
        assert_eq!(w.pick(0), 'b');
        // A ready thread boosted: the tail of its new level.
        w.boost(r, 25, 63);
        assert_eq!(w.level(25), "r");
        // A new base under the boost: it stays where it is.
        w.set(r, 10, RR, MS);
        assert_eq!(
            (node(r).priority(), node(r).base(), w.level(25)),
            (25, 10, "r".into())
        );
        // A new base above the boost: the base counts.
        w.set(r, 30, RR, MS);
        assert_eq!((node(r).priority(), w.level(30)), (30, "r".into()));
        // The boost ends: the new base stays.
        w.unboost(r);
        assert_eq!((node(r).priority(), node(r).boost()), (30, 0));
        // Its end under a lower base: the head of the base's level.
        w.set(r, 7, RR, MS);
        w.boost(r, 25, 63);
        w.unboost(r);
        assert_eq!((node(r).priority(), w.level(7)), (7, "r".into()));
        assert_eq!(w.pick(MS), 'b');
    }

    #[test]
    fn lowered_running_thread_goes_on_until_a_higher_one() {
        let mut w = World::new();
        let r = w.started('r', 5, RR);
        assert_eq!(w.pick(0), 'r');
        w.boost(r, 25, 63);
        w.started('b', 5, RR);
        w.unboost(r);
        // Nothing above its base: it keeps the CPU and its quantum, ahead of
        // B of its own level.
        assert_eq!(w.pick(MS), 'r');
        assert_eq!(w.s.deadline(None), Some(4 * MS));
        // A thread above it comes: R leaves for the head of its level with
        // the rest.
        w.started('h', 6, RR);
        assert_eq!(w.pick(2 * MS), 'h');
        assert_eq!(w.level(5), "rb");
        assert_eq!(node(r).slice_left(), 2 * MS);
    }

    /// A caller of level 30 beside a loop of its level: it runs `own` ticks,
    /// calls a service of level 40 that runs `before` ticks, replies and runs
    /// `after` more ticks, over and over. The longest time the loop waited
    /// for the CPU, and the loop's share of the time, in ticks.
    fn calls_beside_a_loop(own: u64, before: u64, after: u64) -> (u64, u64, u64) {
        let mut w = World::new();
        let server = w.started('s', 40, FIFO);
        let caller = w.started('c', 30, RR);
        let loop_ = w.started('l', 30, RR);
        assert_eq!(w.pick(0), 's');
        w.block();
        let (mut now, mut left, mut waited, mut worst, mut share) = (0, own, 0, 0, 0);
        let mut who = w.pick(0);
        while now < 100 * Q {
            match who {
                'c' => {
                    // Until the call, or the end of its quantum.
                    let end = w.s.deadline(None).expect("a quantum");
                    let step = left.min(end.saturating_sub(now));
                    now += step;
                    waited += step;
                    left -= step;
                    if left > 0 {
                        who = w.tick(now);
                        continue;
                    }
                    w.now = now;
                    w.block();
                    w.wake(server);
                    assert_eq!(w.pick(now), 's');
                    now += before;
                    waited += before;
                    // SAFETY: the caller waits, in no queue.
                    unsafe { w.s.wake_replied(caller, now) };
                    now += after;
                    waited += after;
                    w.now = now;
                    w.block();
                    left = own;
                    who = w.pick(now);
                }
                'l' => {
                    worst = worst.max(waited);
                    waited = 0;
                    let end = w.s.deadline(None).expect("a quantum");
                    share += end - now;
                    now = end;
                    who = w.tick(now);
                }
                other => panic!("{other} runs"),
            }
        }
        let _ = loop_;
        (worst.max(waited), share, now)
    }

    #[test]
    fn a_chain_of_calls_waits_no_longer_than_a_quantum_and_one_call() {
        let us = MS / 1000;
        for (own, before, after) in [
            (us, us, 0),
            (us, 100 * us, 0),
            (us, us, 100 * us),
            (5 * us, 0, 300 * us),
        ] {
            let (worst, share, all) = calls_beside_a_loop(own, before, after);
            assert!(
                worst <= Q + before + after,
                "the loop waited {worst} ticks: own {own}, service {before} + {after}"
            );
            // The loop's quanta against the caller's and the calls' slack.
            assert!(
                share * 10 >= all * 4,
                "the loop got {share} of {all} ticks: own {own}, service {before} + {after}"
            );
        }
    }

    /// The end `end` of a quantum as a thread of level 30 keeps it over a
    /// call: rounded down to 64 ticks (`called`).
    fn kept(end: u64) -> u64 {
        end & !63
    }

    #[test]
    fn a_reply_puts_the_caller_at_the_head_with_its_quantum() {
        let mut w = World::new();
        let c = w.started('c', 30, RR);
        w.started('l', 30, RR);
        assert_eq!(w.pick(0), 'c');
        w.now = MS;
        w.block();
        assert_eq!(w.pick(MS), 'l');
        // SAFETY: the caller waits, in no queue.
        unsafe { w.s.wake_replied(c, 2 * MS) };
        assert_eq!(w.level(30), "c");
        // `l` goes on: the reply preempts no thread of its level.
        assert_eq!(w.pick(2 * MS), 'l');
        w.block();
        // Picked at 3 ms: its quantum still ends at 4 ms.
        assert_eq!(w.pick(3 * MS), 'c');
        assert_eq!(w.s.deadline(None), Some(kept(Q)));
    }

    #[test]
    fn a_reply_at_the_end_of_the_quantum_or_later_goes_to_the_tail() {
        for at in [kept(Q), Q + MS] {
            let mut w = World::new();
            let c = w.started('c', 30, RR);
            w.started('a', 30, RR);
            w.started('b', 30, RR);
            assert_eq!(w.pick(0), 'c');
            w.block();
            assert_eq!(w.pick(MS), 'a');
            // SAFETY: the caller waits, in no queue.
            unsafe { w.s.wake_replied(c, at) };
            assert_eq!(w.level(30), "bc", "at {at}");
            assert_eq!(node(c).slice_left(), Q);
        }
    }

    #[test]
    fn a_quantum_that_ends_between_reply_and_pick_ends_at_the_first_tick() {
        let mut w = World::new();
        let c = w.started('c', 30, RR);
        w.started('l', 30, RR);
        assert_eq!(w.pick(0), 'c');
        w.block();
        assert_eq!(w.pick(0), 'l');
        // SAFETY: the caller waits, in no queue.
        unsafe { w.s.wake_replied(c, MS) };
        w.block();
        // A higher thread ran until after the end: one tick, then the tail
        // with a new quantum.
        assert_eq!(w.pick(Q + MS), 'c');
        assert_eq!(w.s.deadline(None), Some(kept(Q)));
        w.started('m', 30, RR);
        assert_eq!(w.tick(Q + MS), 'm');
        assert_eq!(w.level(30), "c");
        assert_eq!(node(c).slice_left(), Q);
    }

    /// A FIFO thread that a higher level preempted heads its level and goes on
    /// first; the round-robin caller takes the tail.
    #[test]
    fn a_reply_puts_no_caller_before_a_preempted_fifo_thread() {
        let mut w = World::new();
        let server = w.started('s', 40, FIFO);
        assert_eq!(w.pick(0), 's');
        w.block();
        let c = w.started('c', 30, RR);
        w.started('m', 30, FIFO);
        assert_eq!(w.pick(0), 'c');
        w.block();
        assert_eq!(w.pick(0), 'm');
        w.now = MS;
        w.wake(server);
        assert_eq!(w.pick(MS), 's');
        // SAFETY: the caller waits, in no queue.
        unsafe { w.s.wake_replied(c, MS) };
        w.block();
        assert_eq!(w.pick(MS), 'm', "the caller overtook the FIFO thread");
        assert_eq!(node(c).slice_left(), Q);
    }

    #[test]
    fn a_higher_thread_between_reply_and_pick_uses_the_quantum() {
        let mut w = World::new();
        let c = w.started('c', 30, RR);
        w.started('l', 30, RR);
        assert_eq!(w.pick(0), 'c');
        w.block();
        assert_eq!(w.pick(0), 'l');
        // The service preempts `l`, replies and works on until 3 ms.
        w.started('s', 40, FIFO);
        assert_eq!(w.pick(MS), 's');
        // SAFETY: the caller waits, in no queue.
        unsafe { w.s.wake_replied(c, MS) };
        assert_eq!(w.level(30), "cl");
        w.now = 3 * MS;
        w.block();
        assert_eq!(w.pick(3 * MS), 'c');
        assert_eq!(w.s.deadline(None), Some(kept(Q)));
    }

    #[test]
    fn only_a_reply_keeps_the_quantum() {
        // A plain end of a wait, and a reply to a FIFO thread, go to the tail.
        for (policy, replied) in [(RR, false), (FIFO, true)] {
            let mut w = World::new();
            let c = w.started('c', 30, policy);
            w.started('a', 30, RR);
            w.started('b', 30, RR);
            assert_eq!(w.pick(0), 'c');
            w.block();
            assert_eq!(w.pick(0), 'a');
            if replied {
                // SAFETY: the caller waits, in no queue.
                unsafe { w.s.wake_replied(c, MS) };
            } else {
                w.wake(c);
            }
            assert_eq!(w.level(30), "bc", "{policy:?}");
        }
    }

    #[test]
    fn a_change_of_level_or_policy_during_the_call_drops_the_quantum() {
        for change in 0..4 {
            let mut w = World::new();
            let c = w.started('c', 30, RR);
            w.started('a', 30, RR);
            w.started('b', 30, RR);
            assert_eq!(w.pick(0), 'c');
            w.block();
            assert_eq!(w.pick(0), 'a');
            match change {
                // Lowered and back.
                0 => {
                    w.set(c, 20, RR, 0);
                    w.set(c, 30, RR, 0);
                }
                1 => {
                    w.set(c, 30, FIFO, 0);
                    w.set(c, 30, RR, 0);
                }
                // SAFETY: the thread is alive.
                2 => unsafe { w.s.set_priority(c, 30, RR, true, 0) }.unwrap(),
                // Raised by a request, and not lowered again.
                _ => w.boost(c, 40, 63),
            }
            // SAFETY: the caller waits, in no queue.
            unsafe { w.s.wake_replied(c, MS) };
            let (at, order) = if change == 3 { (40, "c") } else { (30, "bc") };
            assert_eq!(w.level(at), order, "change {change}");
            assert_eq!(node(c).slice_left(), Q, "change {change}");
        }
    }

    /// Callers and loops of one level with services above it, run step by
    /// step by the rules: random own time, work before the reply and after
    /// it. No ready thread of the level waits longer than the other threads'
    /// quanta and one call of each.
    #[test]
    fn no_thread_of_a_level_waits_beyond_the_round_of_quanta_and_calls() {
        let us = MS / 1000;
        let mut seeds = Rng(0x1746_1746_1746_1746);
        for _ in 0..200 {
            let mut rng = Rng(seeds.below(u64::MAX) | 1);
            let mut w = World::new();
            let server = w.started('s', 40, FIFO);
            let n = 2 + rng.below(4) as usize;
            let names = ['a', 'b', 'c', 'd', 'e'];
            let threads: Vec<_> = (0..n).map(|i| w.started(names[i], 30, RR)).collect();
            let caller: Vec<bool> = (0..n).map(|i| i == 0 || rng.below(2) == 0).collect();
            let longest = 1 + rng.below(200) * us;
            assert_eq!(w.pick(0), 's');
            w.block();
            let mut now = 0;
            let mut since = vec![0u64; n];
            let mut left: Vec<u64> = vec![1 + rng.below(50 * us); n];
            let mut who = w.pick(0);
            let bound = (n as u64 - 1) * (Q + 2 * longest) + 2 * longest;
            while now < 60 * Q {
                let i = names
                    .iter()
                    .position(|&c| c == who)
                    .expect("one of the level");
                for (j, &at) in since.iter().enumerate() {
                    assert!(
                        now - at <= bound,
                        "{} waited {} of {bound} ticks",
                        names[j],
                        now - at
                    );
                }
                let end = w.s.deadline(None).expect("a quantum");
                let step = if caller[i] {
                    left[i].min(end.saturating_sub(now))
                } else {
                    end.saturating_sub(now)
                };
                now += step;
                w.now = now;
                since[i] = now;
                if caller[i] {
                    left[i] -= step;
                }
                if caller[i] && left[i] == 0 {
                    w.block();
                    w.wake(server);
                    assert_eq!(w.pick(now), 's');
                    now += rng.below(longest);
                    // SAFETY: the caller waits, in no queue.
                    unsafe { w.s.wake_replied(threads[i], now) };
                    now += rng.below(longest);
                    w.now = now;
                    since[i] = now;
                    w.block();
                    left[i] = 1 + rng.below(50 * us);
                    who = w.pick(now);
                } else {
                    who = w.tick(now);
                }
            }
        }
    }

    /// As above with calls that overlap: the service waits for a device, the
    /// other threads run meanwhile, and the reply comes at a random time, so
    /// several callers hold the ends of their quanta at once.
    #[test]
    fn overlapping_calls_keep_the_round_of_quanta() {
        let us = MS / 1000;
        let mut seeds = Rng(0x1746_0002_1746_0002);
        let mut together = 0;
        for _ in 0..200 {
            let mut rng = Rng(seeds.below(u64::MAX) | 1);
            let mut w = World::new();
            let server = w.started('s', 40, FIFO);
            assert_eq!(w.pick(0), 's');
            w.block();
            let n = 2 + rng.below(4) as usize;
            let names = ['a', 'b', 'c', 'd', 'e'];
            let threads: Vec<_> = (0..n).map(|i| w.started(names[i], 30, RR)).collect();
            // One loop at least, so that the CPU is never idle.
            let caller: Vec<bool> = (0..n).map(|i| i > 0 && rng.below(4) > 0).collect();
            let longest = if rng.below(2) == 0 { 3 * Q } else { 50 * us };
            let device = 1 + rng.below(longest);
            let work = 1 + rng.below(20) * us;
            let mut now = 0;
            // The time a thread became ready, None while it waits or runs.
            let mut since: Vec<Option<u64>> = vec![Some(0); n];
            let mut left: Vec<u64> = (0..n).map(|_| 1 + rng.below(50 * us)).collect();
            let mut replies: Vec<(u64, usize)> = Vec::new();
            let mut who = w.pick(0);
            // Each other thread has one quantum by the clock, and the reply to one call of it may
            // come after its end.
            let bound = (n as u64 - 1) * (Q + work);
            while now < 60 * Q {
                let i = names.iter().position(|&c| c == who).expect("one runs");
                for (j, at) in since.iter().enumerate() {
                    let waited = at.map_or(0, |at| now - at);
                    assert!(
                        waited <= bound,
                        "{} waited {waited} of {bound} ticks",
                        names[j]
                    );
                }
                since[i] = None;
                let end = w.s.deadline(None).expect("a quantum");
                let due = replies.iter().map(|r| r.0).min().unwrap_or(u64::MAX);
                let mut step = end.min(due).saturating_sub(now);
                if caller[i] {
                    step = step.min(left[i]);
                    left[i] -= step;
                }
                now += step;
                w.now = now;
                if caller[i] && left[i] == 0 {
                    w.block();
                    left[i] = 1 + rng.below(50 * us);
                    replies.push((now + rng.below(device), i));
                    together += usize::from(replies.len() > 1);
                    who = w.pick(now);
                } else if due <= now {
                    let at = replies.iter().position(|r| r.0 == due).expect("a reply");
                    let (_, j) = replies.swap_remove(at);
                    w.wake(server);
                    assert_eq!(w.pick(now), 's');
                    now += work;
                    // SAFETY: the caller waits, in no queue.
                    unsafe { w.s.wake_replied(threads[j], now) };
                    since[j] = Some(now);
                    // The thread that ran goes on once those before it have run.
                    since[i] = Some(now);
                    w.now = now;
                    w.block();
                    who = w.pick(now);
                } else {
                    since[i] = Some(now);
                    who = w.tick(now);
                }
            }
        }
        assert!(together > 1000, "calls overlapped {together} times");
    }

    /// A world drawn from `seed` where the fast path of `send` applies
    /// (spec 6.4): the receiver R waits, a client above every ready thread
    /// runs and begins to wait, and R, boosted or not, is above every ready
    /// thread and above the cleanup's level, which comes along. Ready
    /// threads used parts of their quanta on the way. None for a draw that
    /// is no such case.
    fn fast_case(seed: u64) -> Option<(World, NonNull<Fake>, u64, Option<u8>)> {
        let mut rng = Rng(seed);
        let mut w = World::new();
        let policy = |x: u64| if x == 0 { RR } else { FIFO };
        let r = w.started('r', 1 + rng.below(40) as u8, policy(rng.below(2)));
        let mut now = rng.below(Q);
        assert_eq!(w.pick(now), 'r');
        w.block();
        for i in 0..rng.below(6) as u8 {
            let level = 1 + rng.below(40) as u8;
            w.started(char::from(b'a' + i), level, policy(rng.below(2)));
        }
        for _ in 0..rng.below(8) {
            now += rng.below(Q);
            match rng.below(3) {
                0 => w.tick(now),
                1 => w.yield_at(now),
                _ => w.pick(now),
            };
        }
        w.started('c', 41 + rng.below(20) as u8, policy(rng.below(2)));
        now += rng.below(Q);
        assert_eq!(w.pick(now), 'c');
        w.block();
        if rng.below(2) == 0 {
            w.boost(r, 1 + rng.below(63) as u8, 1 + rng.below(63) as u8);
        }
        let level = node(r).priority();
        if w.s.ready().top().is_some_and(|top| top >= level) {
            return None;
        }
        let cleanup = rng.below(u64::from(level)) as u8;
        now += rng.below(Q);
        Some((w, r, now, (cleanup > 0).then_some(cleanup)))
    }

    /// Everything the scheduler keeps: the running thread, the end of its
    /// quantum, each level of the ready queue, and each thread's state,
    /// level and rest of a quantum.
    fn snapshot(w: &World) -> String {
        let mut s = format!("{:?} {} ", w.s.running().map(name), w.s.slice_end);
        for level in 1..PRIORITY_LEVELS {
            s += &w.level(level);
            s.push('|');
        }
        for t in &w.threads {
            let n = &t.node;
            s += &format!(
                "{}{:?}{}/{} ",
                t.name,
                n.state,
                n.priority(),
                n.slice_left()
            );
        }
        s
    }

    /// 10 000 worlds drawn with a fixed seed where the fast path applies:
    /// the receiver woken and then picked leaves the scheduler just as
    /// `hand_off` does (spec 6.4).
    #[test]
    fn hand_off_matches_wake_and_pick() {
        let mut cases = 0;
        let mut seeds = Rng(0x5EED_F00D_2468_1357);
        for _ in 0..10_000 {
            let seed = seeds.below(u64::MAX) | 1;
            let Some((mut slow, r, now, cleanup)) = fast_case(seed) else {
                continue;
            };
            let (mut fast, r2, _, _) = fast_case(seed).expect("the same draw");
            assert!(fast.s.can_hand_off(node(r2).priority(), cleanup));
            slow.wake(r);
            assert_eq!(slow.decide(now, cleanup), 'r', "seed {seed:#x}");
            // SAFETY: the world keeps its threads alive; R waits.
            assert!(unsafe { fast.s.hand_off(r2, now, cleanup) });
            assert_eq!(snapshot(&slow), snapshot(&fast), "seed {seed:#x}");
            cases += 1;
        }
        assert!(
            cases > 2_000,
            "only {cases} worlds where the fast path applies"
        );
    }

    #[test]
    fn hand_off_yields_to_cleanup_at_or_above_the_receiver() {
        let mut w = World::new();
        let receiver = w.started('r', 12, FIFO);
        assert_eq!(w.pick(0), 'r');
        w.block();
        assert!(w.s.can_hand_off(12, Some(11)));
        assert!(!w.s.can_hand_off(12, Some(12)));
        assert!(!w.s.can_hand_off(12, Some(13)));
        w.started('a', 12, FIFO);
        assert!(!w.s.can_hand_off(12, Some(11)));
        assert_eq!(node(receiver).state(), State::Waiting);
    }

    /// A thread handed the CPU runs with a new quantum from then: a
    /// round-robin one sets the deadline a quantum ahead, a FIFO one none.
    #[test]
    fn hand_off_gives_a_new_quantum() {
        for (policy, want) in [(RR, Some(3 * MS + Q)), (FIFO, None)] {
            let mut w = World::new();
            let r = w.started('r', 20, policy);
            assert_eq!(w.pick(0), 'r');
            w.block();
            w.started('l', 5, RR);
            w.started('c', 10, RR);
            assert_eq!(w.pick(MS), 'c');
            w.block();
            // SAFETY: the world keeps its threads alive; R waits.
            assert!(unsafe { w.s.hand_off(r, 3 * MS, None) });
            assert_eq!(
                (w.s.running(), node(r).state(), node(r).slice_left()),
                (Some(r), State::Running, 0)
            );
            assert_eq!((w.s.deadline(None), w.level(5)), (want, "l".into()));
        }
    }

    /// Counts what the scheduler writes to the timer.
    #[derive(Default)]
    struct FakeTimer {
        armed: Option<u64>,
        writes: u32,
    }

    impl Timer for FakeTimer {
        fn arm(&mut self, deadline: u64) {
            self.armed = Some(deadline);
            self.writes += 1;
        }

        fn disarm(&mut self) {
            self.armed = None;
            self.writes += 1;
        }
    }

    #[test]
    fn deadline_is_the_quantum_end_or_none() {
        let mut w = World::new();
        let mut timer = FakeTimer::default();
        let mut armed = Armed::new();
        // Idle: no deadline, and the timer is off already.
        assert_eq!(w.pick(0), '-');
        armed.set(&mut timer, w.s.deadline(None));
        assert_eq!((timer.armed, timer.writes), (None, 0));
        // A round-robin thread: the end of its quantum.
        w.started('a', 10, RR);
        w.started('b', 10, RR);
        assert_eq!(w.pick(MS), 'a');
        armed.set(&mut timer, w.s.deadline(None));
        assert_eq!((timer.armed, timer.writes), (Some(5 * MS), 1));
        // Back to the same thread after a call: nothing written.
        assert_eq!(w.pick(2 * MS), 'a');
        armed.set(&mut timer, w.s.deadline(None));
        assert_eq!(timer.writes, 1);
        // The next quantum: one write.
        assert_eq!(w.tick(5 * MS), 'b');
        armed.set(&mut timer, w.s.deadline(None));
        assert_eq!((timer.armed, timer.writes), (Some(9 * MS), 2));
        // A FIFO thread: the timer goes off.
        let f = w.started('f', 20, FIFO);
        assert_eq!(w.pick(6 * MS), 'f');
        armed.set(&mut timer, w.s.deadline(None));
        assert_eq!((timer.armed, timer.writes), (None, 3));
        assert_eq!(armed.get(), None);
        // B goes on with the 3 ms it had left.
        w.exit(f);
        assert_eq!(w.pick(7 * MS), 'b');
        armed.set(&mut timer, w.s.deadline(None));
        assert_eq!((timer.armed, timer.writes), (Some(10 * MS), 4));
        assert_eq!(armed.get(), Some(10 * MS));
    }

    #[test]
    fn deadline_is_the_nearer_of_quantum_and_timer() {
        let mut w = World::new();
        // Idle: only the timer of a program.
        assert_eq!(w.pick(0), '-');
        assert_eq!(w.s.deadline(None), None);
        assert_eq!(w.s.deadline(Some(7 * MS)), Some(7 * MS));
        // A round-robin thread from 1 ms: its quantum ends at 5 ms.
        w.started('a', 10, RR);
        w.started('b', 10, RR);
        assert_eq!(w.pick(MS), 'a');
        assert_eq!(w.s.deadline(Some(9 * MS)), Some(5 * MS));
        assert_eq!(w.s.deadline(Some(3 * MS)), Some(3 * MS));
        // The interrupt of the nearer timer does not end the quantum.
        assert_eq!(w.tick(3 * MS), 'a');
        assert_eq!(w.s.deadline(None), Some(5 * MS));
        // A FIFO thread: only the timer.
        w.started('f', 20, FIFO);
        assert_eq!(w.pick(4 * MS), 'f');
        assert_eq!(w.s.deadline(None), None);
        assert_eq!(w.s.deadline(Some(9 * MS)), Some(9 * MS));
    }

    #[test]
    fn cleanup_runs_when_its_level_is_highest() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        w.started('b', 5, RR);
        assert_eq!(w.decide(0, Some(20)), '*');
        // Nothing runs while the cleanup works; the thread waits at the
        // head of its level.
        assert_eq!(w.s.running(), None);
        assert_eq!(w.s.deadline(None), None);
        assert_eq!(w.level(10), "a");
        assert_eq!(w.decide(MS, None), 'a');
        // A running thread gives the CPU up to cleanup above it.
        assert_eq!(w.decide(2 * MS, Some(11)), '*');
        assert_eq!(w.level(10), "a");
        assert_eq!(node(a).state(), State::Ready);
        // In idle every level of cleanup runs, 1 too.
        w.exit(a);
        let mut idle = World::new();
        assert_eq!(idle.decide(0, Some(1)), '*');
        assert_eq!(idle.decide(0, None), '-');
    }

    #[test]
    fn equal_level_cleanup_goes_first() {
        let mut w = World::new();
        let a = w.started('a', 10, FIFO);
        w.started('b', 10, FIFO);
        // Before a ready thread of its level.
        assert_eq!(w.decide(0, Some(10)), '*');
        assert_eq!(w.level(10), "ab");
        assert_eq!(w.decide(0, None), 'a');
        // Before the running thread of its level, which waits at the head.
        assert_eq!(w.decide(MS, Some(10)), '*');
        assert_eq!(w.level(10), "ab");
        assert_eq!(node(a).state(), State::Ready);
        assert_eq!(w.decide(2 * MS, None), 'a');
    }

    #[test]
    fn preempted_by_cleanup_keeps_the_rest_of_its_quantum() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        let b = w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.s.deadline(None), Some(4 * MS));
        // 1 ms in, cleanup at the same level takes 2 ms.
        assert_eq!(w.decide(MS, Some(10)), '*');
        assert_eq!(node(a).slice_left(), 3 * MS);
        assert_eq!(w.decide(2 * MS, Some(10)), '*');
        // A goes on before B, with the 3 ms it had left.
        assert_eq!(w.decide(3 * MS, None), 'a');
        assert_eq!(w.s.deadline(None), Some(6 * MS));
        assert_eq!(w.tick(6 * MS), 'b');
        // A quantum that ended under the cleanup starts anew at the tail.
        assert_eq!(w.decide(10 * MS, Some(10)), '*');
        assert_eq!(w.level(10), "ab");
        assert_eq!(node(b).slice_left(), Q);
    }

    #[test]
    fn cleanup_below_a_ready_thread_waits() {
        let mut w = World::new();
        w.started('a', 10, FIFO);
        assert_eq!(w.decide(0, Some(9)), 'a');
        assert_eq!(w.decide(MS, Some(9)), 'a');
        // A thread above the cleanup runs first, the cleanup after it.
        let h = w.started('h', 20, FIFO);
        assert_eq!(w.decide(2 * MS, Some(15)), 'h');
        w.exit(h);
        assert_eq!(w.decide(3 * MS, Some(15)), '*');
        assert_eq!(w.decide(4 * MS, Some(9)), 'a');
    }

    /// Items that are not threads: the cleanup queue's.
    struct Item {
        link: Link<Item>,
        name: char,
    }

    // SAFETY: the link is a field of the item.
    unsafe impl Linked for Item {
        fn link(this: NonNull<Item>) -> NonNull<Link<Item>> {
            // SAFETY: `this` points at a live item.
            unsafe { NonNull::new_unchecked(&raw mut (*this.as_ptr()).link) }
        }
    }

    /// The names on `level` of `q`, head first, once round its ring.
    fn names(q: &ReadyQueue<Item>, level: u8) -> String {
        walk(q, level, |l| l.next)
    }

    /// The names on `level` of `q` from its head through the links `step`
    /// picks, once round its ring.
    fn walk(
        q: &ReadyQueue<Item>,
        level: u8,
        step: impl Fn(&Link<Item>) -> Option<NonNull<Item>>,
    ) -> String {
        let mut names = String::new();
        let head = q.first(level);
        let mut t = head;
        while let Some(i) = t {
            // SAFETY: the test keeps its items alive.
            let item = unsafe { i.as_ref() };
            names.push(item.name);
            t = step(&item.link).filter(|&n| Some(n) != head);
        }
        names
    }

    /// A queue has one head for each level and a bit mask: 520 bytes,
    /// whatever it holds.
    #[test]
    fn ready_queue_is_520_bytes() {
        assert_eq!(core::mem::size_of::<ReadyQueue<Item>>(), 520);
        assert_eq!(core::mem::size_of::<ReadyQueue<Fake>>(), 520);
    }

    /// The scheduler's decision reads the top level without the queue's
    /// lock while another core pushes and removes. The reader sees only
    /// tops that some state of the queue had: none, level 3 or level 7.
    #[test]
    fn top_unlocked_sees_only_states_of_the_queue() {
        struct Shared(*mut ReadyQueue<Item>);
        // SAFETY: the reader touches only the atomic mask.
        unsafe impl Send for Shared {}
        let mut items: Vec<Box<Item>> = [3u8, 7]
            .iter()
            .map(|&level| {
                Box::new(Item {
                    link: Link::new(level),
                    name: 'x',
                })
            })
            .collect();
        let ptrs: Vec<NonNull<Item>> = items.iter_mut().map(|b| NonNull::from(&mut **b)).collect();
        let mut q = ReadyQueue::new();
        let shared = Shared(&raw mut q);
        let stop = core::sync::atomic::AtomicBool::new(false);
        let reads = core::sync::atomic::AtomicBool::new(false);
        let seen = std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let shared = shared;
                let mut seen = [0u32; 3];
                while !stop.load(Ordering::Relaxed) {
                    // SAFETY: the queue outlives the scope.
                    match unsafe { ReadyQueue::top_unlocked(shared.0) } {
                        None => seen[0] += 1,
                        Some(3) => seen[1] += 1,
                        Some(7) => seen[2] += 1,
                        Some(other) => panic!("a top of {other} was never there"),
                    }
                    reads.store(true, Ordering::Relaxed);
                }
                seen
            });
            // On a busy host the writer could end before the reader ran at all.
            while !reads.load(Ordering::Relaxed) && !reader.is_finished() {
                std::thread::yield_now();
            }
            for _ in 0..200_000 {
                // SAFETY: the items stay alive and in place; the levels
                // are theirs.
                unsafe {
                    q.push_tail(ptrs[0]);
                    q.push_tail(ptrs[1]);
                    q.remove(ptrs[1]);
                    q.remove(ptrs[0]);
                }
            }
            stop.store(true, Ordering::Relaxed);
            reader.join().unwrap()
        });
        assert!(seen.iter().sum::<u32>() > 0);
        assert_eq!(q.top(), None);
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// 100 000 random steps on 24 items at four levels against a model, a
    /// list of names for each level: pushes at the head and at the tail,
    /// removals wherever the item stands, moves to another level by the
    /// rules of the ready queue. After every step each level reads as the
    /// model from its head forwards and, reversed, from its head backwards,
    /// and the top level follows.
    #[test]
    fn one_head_per_level_keeps_every_order() {
        let mut items: Vec<Box<Item>> = (0..24u8)
            .map(|i| {
                Box::new(Item {
                    link: Link::new(1),
                    name: char::from(b'a' + i),
                })
            })
            .collect();
        let ptrs: Vec<NonNull<Item>> = items.iter_mut().map(|b| NonNull::from(&mut **b)).collect();
        let mut q = ReadyQueue::new();
        let mut model: [Vec<usize>; 5] = Default::default();
        let mut rng = Rng(0x0DD5_EED5_1357_2468);
        for step in 0..100_000 {
            let i = rng.below(24) as usize;
            let level = 1 + rng.below(4) as u8;
            let at = (1..=4).find(|&l| model[l].contains(&i));
            // SAFETY: the test keeps its items alive and in place; an item
            // changes its level only out of the queue.
            unsafe {
                match (rng.below(2), at) {
                    (0, None) => {
                        (*ptrs[i].as_ptr()).link.set_level(level);
                        q.push_head(ptrs[i]);
                        model[usize::from(level)].insert(0, i);
                    }
                    (_, None) => {
                        (*ptrs[i].as_ptr()).link.set_level(level);
                        q.push_tail(ptrs[i]);
                        model[usize::from(level)].push(i);
                    }
                    (0, Some(l)) => {
                        q.remove(ptrs[i]);
                        model[l].retain(|&x| x != i);
                    }
                    (_, Some(l)) => {
                        q.move_to(ptrs[i], level);
                        let new = usize::from(level);
                        if new > l {
                            model[l].retain(|&x| x != i);
                            model[new].push(i);
                        } else if new < l {
                            model[l].retain(|&x| x != i);
                            model[new].insert(0, i);
                        }
                    }
                }
            }
            for l in 1..=4u8 {
                let want: String = model[usize::from(l)]
                    .iter()
                    .map(|&x| char::from(b'a' + x as u8))
                    .collect();
                let mut back: String = walk(&q, l, |k| k.prev).chars().skip(1).collect();
                back = back.chars().rev().collect();
                let head: String = want.chars().take(1).collect();
                assert_eq!(names(&q, l), want, "step {step}, level {l}");
                assert_eq!(head + &back, want, "step {step}, level {l} backwards");
            }
            let top = (1..=4u8).rev().find(|&l| !model[usize::from(l)].is_empty());
            assert_eq!(q.top(), top, "step {step}");
        }
        for p in ptrs {
            // SAFETY: as above.
            if unsafe { p.as_ref() }.link.is_queued() {
                // SAFETY: as above; the item is queued.
                unsafe { q.remove(p) };
            }
        }
        assert!(q.is_empty());
        drop(items);
    }

    #[test]
    fn ready_queue_holds_any_linked_item() {
        let mut items: Vec<Box<Item>> = [('a', 10), ('b', 10), ('c', 30), ('d', 10)]
            .into_iter()
            .map(|(name, level)| {
                Box::new(Item {
                    link: Link::new(level),
                    name,
                })
            })
            .collect();
        let [a, b, c, d] = [0, 1, 2, 3].map(|i| NonNull::from(&mut *items[i]));
        let mut q = ReadyQueue::new();
        // SAFETY: the items stay alive and in place while queued.
        unsafe {
            q.push_tail(a);
            q.push_tail(b);
            q.push_tail(c);
            q.push_head(d);
        }
        assert_eq!(
            (q.top(), names(&q, 10), names(&q, 30)),
            (Some(30), "dab".into(), "c".into())
        );
        assert!(items[0].link.is_queued());
        // SAFETY: as above.
        unsafe {
            q.remove(c);
            q.remove(a);
        }
        assert_eq!((q.top(), names(&q, 10)), (Some(10), "db".into()));
        // Out of the queue, an item may change its level and come back.
        items[2].link.set_level(5);
        // SAFETY: as above.
        unsafe { q.push_tail(c) };
        assert_eq!((q.first(5), items[2].link.level()), (Some(c), 5));
        // SAFETY: as above.
        unsafe {
            q.remove(b);
            q.remove(d);
            q.remove(c);
        }
        assert!(q.is_empty() && !items[0].link.is_queued());
    }

    #[test]
    #[should_panic(expected = "an item is queued twice")]
    fn an_item_is_queued_once() {
        let mut item = Box::new(Item {
            link: Link::new(3),
            name: 'x',
        });
        let i = NonNull::from(&mut *item);
        let mut q = ReadyQueue::new();
        // SAFETY: the item stays alive and in place while queued.
        unsafe {
            q.push_tail(i);
            q.push_head(i);
        }
    }

    #[test]
    #[should_panic(expected = "the level of a queued item changes")]
    fn a_queued_item_keeps_its_level() {
        let mut item = Box::new(Item {
            link: Link::new(3),
            name: 'x',
        });
        let i = NonNull::from(&mut *item);
        let mut q = ReadyQueue::new();
        // SAFETY: the item stays alive and in place while queued.
        unsafe { q.push_tail(i) };
        item.link.set_level(4);
    }

    /// The CPU time of a thread (spec 8): every stint is charged once, at
    /// the way off the CPU, and what the threads were charged equals the
    /// time something ran. Idle time belongs to nobody.
    fn charged(w: &World) -> u64 {
        w.threads.iter().map(|t| t.node.ran()).sum()
    }

    #[test]
    fn charges_equal_the_time_outside_idle() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        let b = w.started('b', 10, RR);
        // a runs 0..4 ms, then its quantum ends and b runs 4..6 ms and
        // waits; a runs 6..7 ms and exits; then idle 7..9 ms.
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.tick(4 * MS), 'b');
        assert_eq!(node(a).ran(), 4 * MS);
        assert_eq!(node(b).ran_at(5 * MS), MS);
        w.now = 6 * MS;
        let blocked = w.block();
        assert_eq!(blocked, b);
        assert_eq!(w.pick(6 * MS), 'a');
        w.now = 7 * MS;
        w.exit(a);
        assert_eq!(w.pick(7 * MS), '-');
        // Two idle ms later b wakes at 9 ms and runs to 10 ms.
        w.wake(b);
        assert_eq!(w.pick(9 * MS), 'b');
        assert_eq!(node(b).ran_at(10 * MS), 2 * MS + MS);
        w.now = 10 * MS;
        w.exit(b);
        assert_eq!(node(a).ran(), 5 * MS);
        assert_eq!(node(b).ran(), 3 * MS);
        assert_eq!(a_charged(&w, 'a'), 5 * MS);
        // Busy time: 0..7 ms and 9..10 ms.
        assert_eq!(charged(&w), 8 * MS);
    }

    /// A stint begins when the thread returns to EL0 (spec 8): the way from
    /// the decision to EL0 is no one's, and an entry for an interrupt takes
    /// its time out of the stint and gives the rest back at the return.
    #[test]
    fn a_stint_runs_from_the_return_to_el0_and_skips_the_visits() {
        let mut w = World::new();
        let a = w.started('a', 10, FIFO);
        // SAFETY: the world keeps its threads alive.
        assert!(matches!(unsafe { w.s.pick(100, None) }, Decision::Run(_)));
        // SAFETY: as above; the thread returns to EL0 at 160.
        unsafe { w.s.stint_starts(a, 160) };
        assert_eq!(node(a).ran_at(1000), 840);
        // An interrupt enters the kernel from 500 and the thread returns at
        // 650, with no switch in between.
        // SAFETY: as above.
        unsafe { w.s.interrupt_entered(500) };
        assert_eq!(node(a).ran_at(600), 340);
        // A second entry in the visit changes nothing.
        // SAFETY: as above.
        unsafe { w.s.interrupt_entered(520) };
        // SAFETY: as above.
        assert!(matches!(unsafe { w.s.pick(650, None) }, Decision::Run(_)));
        // SAFETY: as above.
        unsafe { w.s.stint_starts(a, 650) };
        assert_eq!(node(a).ran_at(1000), (500 - 160) + (1000 - 650));
        assert_eq!(w.s.system(), 160 - 100 + (650 - 500));
        // A thread that returns while its stint runs changes nothing.
        // SAFETY: as above.
        unsafe { w.s.stint_starts(a, 700) };
        assert_eq!(node(a).ran_at(1000), (500 - 160) + (1000 - 650));
    }

    /// The budget runs out in a visit: the thread is taken off the CPU
    /// ready, counted as a preemption, and what passes before it returns to
    /// EL0 is not its time.
    #[test]
    fn a_budget_that_ends_in_a_visit_counts_a_preemption_and_no_time() {
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, 2 * MS, 10 * MS, 1);
        w.start(hog);
        let other = w.started('o', 10, FIFO);
        assert_eq!(w.pick(0), 'h');
        let e = 2 * MS;
        // SAFETY: the world keeps its threads alive.
        unsafe { w.s.interrupt_entered(e) };
        // SAFETY: as above.
        unsafe { w.s.tick(e + 40) };
        assert_eq!(node(hog).preempts(), 1);
        assert_eq!(node(hog).ran(), e);
        assert_eq!(w.pick(e + 40), 'o');
        w.now = 3 * MS;
        assert_eq!(w.block(), other);
        // The thread is chosen again at the level it fell to, and returns to
        // EL0 at x.
        // SAFETY: as above.
        assert!(matches!(
            unsafe { w.s.pick(3 * MS, None) },
            Decision::Run(_)
        ));
        let x = 3 * MS + 500;
        // SAFETY: as above.
        unsafe { w.s.stint_starts(hog, x) };
        assert_eq!(node(hog).ran_at(x), e);
        assert_eq!(node(hog).ran_at(x + 100), e + 100);
    }

    /// The budget's side of a run: what it was charged, its usage, overruns,
    /// the time its budget ends at, the queue of replenishments and the
    /// event, as the tests read them.
    type BudgetSide = (u64, u64, u32, u64, Vec<(u64, u64)>, Option<u64>);

    fn budget_side(w: &World) -> BudgetSide {
        let server = &w.servers[0];
        (
            server.ran(),
            server.usage(),
            server.overruns(),
            server.exhaust_at(),
            server.queue().iter().map(|r| (r.time, r.amount)).collect(),
            w.threads[0].event,
        )
    }

    /// A visit that spans the end of the budget (spec 8): the timer enters
    /// the kernel just after the budget's end, the budget falls to its low
    /// level and the thread is taken off the CPU. The time of the visit
    /// goes from the thread's `ran` and stays in the budget's, so the
    /// budget's side holds the constants below with the stint of a thread
    /// that begins at the decision as well (`break-stint-visit`); only the
    /// thread's own time tells the two apart.
    #[test]
    fn a_visit_across_exhaustion_leaves_the_budget_as_it_was() {
        let mut w = World::new();
        let t = w.thread('t', 50, FIFO);
        w.budget(t, 2 * MS, 10 * MS, 1);
        w.start(t);
        w.started('o', 10, FIFO);
        assert_eq!(w.pick(0), 't');
        // SAFETY: the world keeps its threads alive.
        unsafe { w.s.interrupt_entered(2 * MS + 100) };
        // SAFETY: as above.
        unsafe { w.s.tick(2 * MS + 400) };
        assert_eq!(w.pick(2 * MS + 400), 'o');
        // The budget was charged to the tick, 400 past the end of its time,
        // fell to its low level (one overrun) and has the replenishment and
        // its event a period after the end of the budget; the usage is the
        // overrun, which the next chunk pays by coming later.
        assert_eq!(
            budget_side(&w),
            (
                2 * MS + 400,
                400,
                1,
                2 * MS,
                vec![(2 * MS + 400 + 8 * MS, 2 * MS)],
                Some(2 * MS + 400 + 8 * MS)
            )
        );
        assert_eq!(node(t).preempts(), 1);
        // The thread's own time ends at the entry: the 300 ticks from there
        // to the tick are the system's, and the budget's.
        assert_eq!(node(t).ran(), 2 * MS + 100);
    }

    /// The tick that finds the budget's end with a replenishment due goes on
    /// with the thread (the continue path of `tick`): the time of the visit
    /// up to the thread's return to EL0 is not its own, and the budget's
    /// side is the one the constants name, with or without the break.
    #[test]
    fn a_tick_that_goes_on_takes_the_visit_out_of_the_thread() {
        let mut w = World::new();
        let t = w.thread('t', 50, FIFO);
        w.budget(t, 2 * MS, 3 * MS, 1);
        w.start(t);
        let h = w.thread('h', 60, FIFO);
        assert_eq!(w.pick(0), 't');
        // The thread runs 0..1 ms and waits. At 1.5 ms it is ready with
        // the head of its queue at 1.5 ms, and the next replenishment, at
        // 3 ms, still ahead; a thread above it holds the CPU until 2.2 ms,
        // so the chunk of the thread ends at 3.2 ms, after that replenishment.
        w.now = MS;
        assert_eq!(w.block(), t);
        assert_eq!(w.pick(MS), '-');
        w.now = MS + MS / 2;
        w.wake(t);
        w.start(h);
        assert_eq!(w.pick(MS + MS / 2), 'h');
        w.now = 2 * MS + MS / 5;
        assert_eq!(w.block(), h);
        assert_eq!(w.pick(w.now), 't');
        assert_eq!(
            budget_side(&w),
            (
                MS,
                0,
                0,
                3 * MS + MS / 5,
                vec![(MS + MS / 2, MS), (3 * MS, MS)],
                None
            )
        );
        assert_eq!(node(t).ran(), MS);
        // The timer enters the kernel at 3.2 ms, at the budget's end.
        let end = 3 * MS + MS / 5;
        // SAFETY: the world keeps its threads alive.
        unsafe { w.s.interrupt_entered(end) };
        // SAFETY: as above.
        unsafe { w.s.tick(end + 200) };
        assert!(w.s.running.is_some());
        // The tick charged the chunk to the tick, found its replenishment
        // due and gave the thread a new chunk: no overrun, no event, one
        // preemption less than a demotion would make.
        assert_eq!(node(t).preempts(), 0);
        assert_eq!(
            budget_side(&w),
            (
                MS + (end + 200 - (2 * MS + MS / 5)),
                200,
                0,
                end + 200 + MS - 200,
                vec![(3 * MS + 200, MS), (4 * MS + MS / 2, MS)],
                None
            )
        );
        // The thread's time stopped at the entry.
        assert_eq!(node(t).ran(), 2 * MS);
        // The kernel returns to the thread 400 ticks after the entry.
        assert_eq!(w.pick(end + 400), 't');
        // The decision at 400 past the entry changes nothing in the budget,
        // and the thread's time counts again from its return to EL0.
        assert_eq!(node(t).ran(), 2 * MS);
        assert_eq!(node(t).ran_at(end + 1000), 2 * MS + 600);
        assert_eq!(budget_side(&w).1, 200);
    }

    /// What the threads were charged and the system's time are the time
    /// outside idle, entries for interrupts and switches included.
    #[test]
    fn charges_and_the_systems_time_are_the_time_outside_idle() {
        let mut w = World::new();
        let a = w.started('a', 10, FIFO);
        // SAFETY: the world keeps its threads alive.
        assert!(matches!(unsafe { w.s.pick(0, None) }, Decision::Run(_)));
        // SAFETY: as above.
        unsafe { w.s.stint_starts(a, 30) };
        // SAFETY: as above.
        unsafe { w.s.interrupt_entered(1000) };
        // SAFETY: as above.
        assert!(matches!(unsafe { w.s.pick(1200, None) }, Decision::Run(_)));
        // SAFETY: as above.
        unsafe { w.s.stint_starts(a, 1250) };
        w.now = 2000;
        w.block();
        // Idle from 2100 to 3000, an interrupt wakes the CPU at 3000.
        w.now = 2100;
        assert_eq!(w.pick(2100), '-');
        // SAFETY: as above.
        unsafe { w.s.interrupt_entered(3000) };
        w.now = 3010;
        w.wake(a);
        // SAFETY: as above.
        assert!(matches!(unsafe { w.s.pick(3050, None) }, Decision::Run(_)));
        // SAFETY: as above.
        unsafe { w.s.stint_starts(a, 3100) };
        w.now = 4000;
        w.exit(a);
        // Outside idle: 0..2100 and 3000..4000.
        assert_eq!(charged(&w) + w.s.system(), 2100 + 1000);
        assert_eq!(charged(&w), (1000 - 30) + (2000 - 1250) + (4000 - 3100));
    }

    fn a_charged(w: &World, name: char) -> u64 {
        w.threads
            .iter()
            .find(|t| t.name == name)
            .unwrap()
            .node
            .ran()
    }

    #[test]
    fn a_preempted_thread_is_charged_once_and_a_picked_one_not_at_all() {
        let mut w = World::new();
        let low = w.started('l', 10, FIFO);
        assert_eq!(w.pick(0), 'l');
        // A thread above it becomes ready at 3 ms; the decision takes the
        // CPU from `low`, which is charged 3 ms; a second decision
        // charges nothing more.
        let high = w.started('h', 20, FIFO);
        assert_eq!(w.pick(3 * MS), 'h');
        assert_eq!(w.pick(3 * MS), 'h');
        assert_eq!(w.pick(4 * MS), 'h');
        assert_eq!(node(low).ran(), 3 * MS);
        assert_eq!(node(high).ran(), 0);
        assert_eq!(node(high).ran_at(4 * MS), MS);
        assert_eq!(charged(&w), 3 * MS);
    }

    #[test]
    fn only_a_higher_level_counts_as_a_preemption() {
        let mut w = World::new();
        let a = w.started('a', 10, RR);
        w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'a');
        // The end of a quantum, a yield: the same level, no count.
        assert_eq!(w.tick(4 * MS), 'b');
        assert_eq!(w.yield_at(5 * MS), 'a');
        assert_eq!(node(a).preempts(), 0);
        // A thread above takes the CPU: one count; picking again adds none.
        let h = w.started('h', 20, FIFO);
        assert_eq!(w.pick(6 * MS), 'h');
        assert_eq!(w.pick(7 * MS), 'h');
        assert_eq!(node(a).preempts(), 1);
        assert_eq!(node(h).preempts(), 0);
        w.exit(h);
        // A park (a way of blocking): no count.
        assert_eq!(w.pick(8 * MS), 'a');
        // SAFETY: the world owns the thread, which runs.
        unsafe { w.s.park(a, 9 * MS) };
        assert_eq!(node(a).preempts(), 1);
    }

    #[test]
    fn parking_and_yielding_charge_the_stint() {
        let mut w = World::new();
        let a = w.started('a', 10, FIFO);
        assert_eq!(w.pick(MS), 'a');
        assert_eq!(w.yield_at(3 * MS), 'a');
        assert_eq!(node(a).ran(), 2 * MS);
        // SAFETY: the world owns the thread, which runs.
        unsafe { w.s.park(a, 5 * MS) };
        assert_eq!(node(a).ran(), 4 * MS);
        assert_eq!(node(a).ran_at(9 * MS), 4 * MS);
        assert_eq!(charged(&w), 4 * MS);
    }

    #[test]
    fn a_hand_off_starts_the_stint_of_the_receiver() {
        let mut w = World::new();
        let sender = w.started('s', 10, FIFO);
        let receiver = w.started('r', 20, FIFO);
        assert_eq!(w.pick(0), 'r');
        w.now = MS;
        assert_eq!(w.block(), receiver);
        assert_eq!(w.pick(MS), 's');
        w.now = 2 * MS;
        assert_eq!(w.block(), sender);
        // The sender sent, so the receiver runs at once.
        // SAFETY: the receiver waits, above every ready thread.
        assert!(unsafe { w.s.hand_off(receiver, 2 * MS, None) });
        // SAFETY: as above; the receiver returns to EL0 at once.
        unsafe { w.s.stint_starts(receiver, 2 * MS) };
        assert_eq!(node(receiver).ran_at(5 * MS), MS + 3 * MS);
        assert_eq!(node(sender).ran(), MS);
    }

    fn set_tail(w: &mut World, t: NonNull<Fake>, priority: u8, policy: Policy, now: u64) {
        // SAFETY: as above.
        unsafe { w.s.set_priority(t, priority, policy, true, now) }.unwrap();
    }

    /// XSH 2.8.4: a thread whose policy or priority changed other than by
    /// pthread_setschedprio goes to the tail of its new level, whichever
    /// way the priority went and also when it stayed.
    #[test]
    fn tail_puts_a_changed_thread_behind_its_equals() {
        let mut w = World::new();
        let r = w.started('r', 30, RR);
        let a = w.started('a', 10, FIFO);
        let b = w.started('b', 10, FIFO);
        let c = w.started('c', 10, FIFO);
        let d = w.started('d', 5, FIFO);
        assert_eq!(w.pick(0), 'r');
        // Unchanged: from the head to the tail.
        set_tail(&mut w, a, 10, FIFO, MS);
        assert_eq!(w.level(10), "bca");
        // Lowered: the tail, not the head `set_priority` gives.
        set_tail(&mut w, b, 5, FIFO, MS);
        assert_eq!(w.level(5), "db");
        // Raised: the tail.
        set_tail(&mut w, d, 10, RR, MS);
        assert_eq!(w.level(10), "cad");
        assert_eq!(node(d).slice_left(), Q);
        // Without the bit the same lowering goes to the head.
        w.set(c, 5, FIFO, MS);
        assert_eq!(w.level(5), "cb");
        let _ = r;
    }

    #[test]
    fn tail_makes_the_running_thread_yield_to_its_equals() {
        let mut w = World::new();
        let r = w.started('r', 10, FIFO);
        w.started('q', 10, FIFO);
        assert_eq!(w.pick(0), 'r');
        set_tail(&mut w, r, 10, FIFO, 2 * MS);
        assert_eq!(w.s.running(), None);
        assert_eq!(node(r).ran(), 2 * MS);
        assert_eq!(w.pick(2 * MS), 'q');
        assert_eq!(w.level(10), "r");
        // Alone at its level, it gets the CPU back.
        let mut w = World::new();
        let r = w.started('r', 10, FIFO);
        assert_eq!(w.pick(0), 'r');
        set_tail(&mut w, r, 12, FIFO, MS);
        assert_eq!(w.pick(MS), 'r');
    }

    #[test]
    fn tail_leaves_a_thread_at_a_boosted_level_alone() {
        let mut w = World::new();
        let r = w.started('r', 30, RR);
        let a = w.started('a', 10, RR);
        let b = w.started('b', 10, RR);
        assert_eq!(w.pick(0), 'r');
        w.boost(a, 20, 63);
        assert_eq!(w.level(20), "a");
        set_tail(&mut w, a, 10, RR, MS);
        assert_eq!(w.level(20), "a");
        // The boost ends: the base level, as a lowering does.
        w.unboost(a);
        assert_eq!(w.level(10), "ab");
        let _ = (r, b);
    }

    // The budgets of threads (kcore::budget): the rules of the scheduler.

    #[test]
    fn a_thread_whose_budget_is_gone_falls_to_low_and_comes_back_with_the_replenishment() {
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, 2 * MS, 10 * MS, 1);
        w.start(hog);
        let victim = w.started('v', 10, FIFO);
        assert_eq!(w.pick(0), 'h');
        // The deadline is the end of the budget.
        assert_eq!(w.s.deadline(None), Some(2 * MS));
        assert_eq!(w.tick(2 * MS), 'v');
        assert_eq!(node(hog).priority(), 1);
        assert_eq!(w.level(1), "h");
        assert!(node(hog).is_demoted());
        // The event is the replenishment of the budget one period after the
        // thread's activation.
        // SAFETY: the world keeps its threads alive; only the event is read.
        assert_eq!(unsafe { hog.as_ref() }.event, Some(10 * MS));
        assert_eq!(w.s.deadline(None), None);
        w.events(10 * MS);
        assert_eq!(w.pick(10 * MS), 'h');
        assert_eq!(node(hog).priority(), 50);
        // SAFETY: the world keeps its threads alive; only the event is read.
        assert_eq!(unsafe { hog.as_ref() }.event, None);
        assert_eq!(w.s.deadline(None), Some(12 * MS));
        let _ = victim;
    }

    #[test]
    fn a_hog_with_a_budget_leaves_the_lower_level_the_rest_of_every_period() {
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, 3 * MS, 10 * MS, 1);
        w.start(hog);
        let victim = w.started('v', 10, FIFO);
        let (mut hog_ticks, mut victim_ticks) = (0, 0);
        let mut now = 0;
        let mut running = w.pick(now);
        while now < 100 * MS {
            // Time passes to the nearer of the deadline and the event.
            // SAFETY: the world keeps its threads alive; only the event is read.
            let event = unsafe { hog.as_ref() }.event;
            let next = [w.s.deadline(None), event]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(now + MS);
            match running {
                'h' => hog_ticks += next - now,
                _ => victim_ticks += next - now,
            }
            now = next;
            w.events(now);
            running = w.tick(now);
        }
        assert_eq!(hog_ticks, 30 * MS, "3 ms of every 10 ms");
        assert_eq!(victim_ticks, 70 * MS);
        let _ = victim;
    }

    #[test]
    fn the_boost_of_a_notification_is_taken_away_with_the_budget_and_a_clients_stays() {
        let mut w = World::new();
        let a = w.thread('a', 20, FIFO);
        w.budget(a, 2 * MS, 10 * MS, 1);
        w.start(a);
        let b = w.thread('b', 20, FIFO);
        w.budget(b, 2 * MS, 10 * MS, 1);
        w.start(b);
        // `a` is boosted by a notification slot to 40, `b` by a client to 30.
        w.boost_slot(a, 40);
        w.boost(b, 30, 63);
        assert_eq!(node(a).priority(), 40);
        assert_eq!(node(b).priority(), 30);
        assert_eq!(w.pick(0), 'a');
        assert_eq!(w.tick(2 * MS), 'b');
        assert_eq!(
            node(a).priority(),
            1,
            "the slot's boost is gone with the budget"
        );
        // `b` runs its 2 ms and its budget is gone too; it still works at
        // the level of its client, above `a`, which is at `low`.
        assert_eq!(w.tick(4 * MS), 'b');
        assert_eq!(node(b).priority(), 30, "the client's boost stays");
        assert!(node(b).is_demoted());
        // The end of the boosts: the thread works at `low`.
        w.unboost(b);
        assert_eq!(node(b).priority(), 1);
        // The replenishment gives the base and the boost back.
        w.events(10 * MS);
        assert_eq!(node(a).priority(), 40);
        assert_eq!(node(b).priority(), 20);
    }

    #[test]
    fn the_time_is_charged_to_the_thread_that_runs() {
        let mut w = World::new();
        // `c` has a budget and sends a request to `s`, which has none and
        // runs at the level of `c`.
        let c = w.thread('c', 50, FIFO);
        w.budget(c, 2 * MS, 10 * MS, 1);
        w.start(c);
        let s = w.started('s', 5, FIFO);
        assert_eq!(w.pick(0), 'c');
        w.now = MS;
        let sent = w.block();
        assert_eq!(sent, c);
        w.boost(s, 50, 63);
        assert_eq!(w.pick(MS), 's');
        // `s` runs 6 ms at the level of `c`.
        assert_eq!(w.yield_at(7 * MS), 's');
        // SAFETY: the world keeps its budgets alive.
        let server = unsafe { c.as_ref() }.node.server.unwrap();
        // SAFETY: as above.
        let server = unsafe { server.as_ref() };
        assert_eq!(server.ran(), MS, "only the ms `c` ran itself");
        assert!(!server.background());
        assert_eq!(node(s).ran(), 6 * MS);
        // And the budget of `c` is its own: it runs the other ms when it wakes.
        w.wake(c);
        w.unboost(s);
        assert_eq!(w.pick(7 * MS), 'c');
        assert_eq!(w.s.deadline(None), Some(8 * MS));
    }

    #[test]
    fn a_thread_with_no_budget_works_at_the_level_of_its_process_at_most() {
        let mut w = World::new();
        let a = w.thread('a', 50, FIFO);
        // SAFETY: the thread is alive and stopped.
        unsafe { (*a.as_ptr()).node.set_cap(40) };
        assert_eq!(node(a).priority(), 40);
        assert_eq!(node(a).base(), 50);
        let b = w.thread('b', 45, FIFO);
        w.start(a);
        w.start(b);
        // `b` has no cap lower than its level; `a` is at 40 and `b` at 63.
        assert_eq!(w.level(40), "a");
        // A boost does not lift it past the cap either.
        w.boost(a, 60, 63);
        assert_eq!(node(a).priority(), 40);
        // With a budget it works at its level: the cap is the budget's.
        w.unboost(a);
        w.budget(a, 2 * MS, 10 * MS, 1);
        assert_eq!(node(a).priority(), 50);
        assert_eq!(w.level(50), "a");
        let _ = b;
    }

    #[test]
    fn the_end_of_a_thread_takes_its_event_off_the_heap() {
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, 2 * MS, 10 * MS, 1);
        w.start(hog);
        w.started('v', 10, FIFO);
        assert_eq!(w.pick(0), 'h');
        assert_eq!(w.tick(2 * MS), 'v');
        // SAFETY: the world keeps its threads alive; only the event is read.
        assert_eq!(unsafe { hog.as_ref() }.event, Some(10 * MS));
        w.exit(hog);
        // SAFETY: the world keeps its threads alive; only the event is read.
        assert_eq!(unsafe { hog.as_ref() }.event, None);
        assert!(!node(hog).has_budget());
    }

    #[test]
    fn a_budget_binds_to_one_thread_at_a_time_and_a_thread_has_one() {
        let mut w = World::new();
        let a = w.started('a', 20, FIFO);
        w.budget(a, 2 * MS, 10 * MS, 1);
        let mut other = Box::new(Server::new(MS, 10 * MS, 1, 0));
        let p = NonNull::from(&mut *other);
        // SAFETY: the world keeps its threads alive.
        assert_eq!(unsafe { w.s.bind(a, p, 0) }, Err(Error::BadState));
        let d = w.thread('d', 20, FIFO);
        w.exit(d);
        // SAFETY: as above.
        assert_eq!(unsafe { w.s.bind(d, p, 0) }, Err(Error::BadState));
    }

    #[test]
    fn a_budget_that_leaves_its_thread_gives_it_min_of_its_base_and_the_cap() {
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, 2 * MS, 10 * MS, 1);
        w.start(hog);
        w.started('v', 10, FIFO);
        assert_eq!(w.pick(0), 'h');
        assert_eq!(w.tick(2 * MS), 'v');
        assert_eq!(node(hog).priority(), 1);
        // The thread has no budget from now on: it works at its base, cut to
        // the cap, and the event of the budget is gone.
        // SAFETY: the world keeps its threads alive.
        let (server, lent) = unsafe { w.s.unbind_budget(hog, 30, 2 * MS) }.unwrap();
        assert_eq!(lent, 0);
        assert_eq!(node(hog).priority(), 30);
        assert!(!node(hog).has_budget() && !node(hog).is_demoted());
        // SAFETY: the world keeps its threads alive; only the event is read.
        assert_eq!(unsafe { hog.as_ref() }.event, None);
        // The server keeps its queue and goes to another thread, whole once
        // its replenishment came.
        // SAFETY: the server is the world's, bound to no thread.
        assert_eq!(unsafe { server.as_ref() }.queue().len(), 1);
        let d = w.started('d', 20, FIFO);
        // SAFETY: as above.
        assert_eq!(unsafe { w.s.bind(d, server, 3 * MS) }, Ok(()));
        // A thread with no budget has nothing to give back.
        // SAFETY: as above.
        assert_eq!(
            unsafe { w.s.unbind_budget(hog, 30, 3 * MS) }.err(),
            Some(Error::BadState)
        );
    }

    #[test]
    fn a_running_stint_is_charged_before_the_budget_goes_and_a_loan_is_handed_back() {
        let mut w = World::new();
        let a = w.thread('a', 50, FIFO);
        w.budget(a, 4 * MS, 10 * MS, 1);
        w.start(a);
        assert_eq!(w.pick(0), 'a');
        // SAFETY: the world keeps its threads alive.
        let (server, lent) = unsafe { w.s.unbind_budget(a, 63, MS) }.unwrap();
        assert_eq!(lent, 0);
        // SAFETY: the server is the world's.
        let server = unsafe { server.as_ref() };
        assert_eq!(server.ran(), MS);
        assert_eq!(server.usage(), 0);
        assert_eq!(server.queue(), returned(MS, 4 * MS, 10 * MS));
    }

    /// A microsecond in ticks.
    const US: u64 = MS / 1000;

    /// The budget of `t` leaves it and comes back in one section, as
    /// thread_bind_budget with x2 does (kernel/src/sched.rs).
    fn rebind(w: &mut World, t: NonNull<Fake>, now: u64) {
        w.now = now;
        // SAFETY: the world keeps its threads and budgets alive; the server is
        // bound to no thread between the two calls.
        unsafe {
            let (server, _) = w.s.unbind_budget(t, 30, now).unwrap();
            w.s.bind(t, server, now).unwrap();
        }
    }

    /// The server of `t`.
    fn server_of<'a>(t: NonNull<Fake>) -> &'a Server {
        // SAFETY: the world keeps its budgets while the tests read them.
        unsafe { node(t).server().unwrap().as_ref() }
    }

    fn pieces(s: &Server) -> u64 {
        s.queue().iter().map(|r| r.amount).sum()
    }

    /// A thread binds its budget for a short pass of work, gives it up and
    /// sleeps for a long pause. What a pass used comes back a period after
    /// it, so no pass finds less than the whole budget.
    #[test]
    fn short_stints_between_rebinds_and_long_pauses_give_no_overrun() {
        let (c, t, pass) = (5500 * US, 50 * MS, 785 * US);
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, c, t, 1);
        w.start(hog);
        assert_eq!(w.pick(0), 'h');
        // SAFETY: the world keeps its threads and budgets alive.
        let (server, _) = unsafe { w.s.unbind_budget(hog, 30, 0) }.unwrap();
        for i in 0..110 {
            let now = i * 1000 * MS;
            w.events(now);
            // SAFETY: the server is the world's, bound to no thread.
            unsafe { w.s.bind(hog, server, now) }.unwrap();
            let left = server_of(hog).capacity(now);
            assert_eq!(left, c, "the used time came back before pass {i}");
            w.tick(now + pass);
            w.now = now + pass;
            // SAFETY: the world keeps its threads and budgets alive.
            unsafe { w.s.unbind_budget(hog, 30, now + pass) }.unwrap();
            // SAFETY: as above.
            let used = unsafe { server.as_ref() };
            assert_eq!(used.overruns(), 0, "no overrun at pass {i}");
            w.block();
            w.now = now + 1000 * MS;
            w.wake(hog);
            assert_eq!(w.pick(w.now), 'h');
        }
    }

    /// The queue of a budget `c` for each `t`, activated at 0, after `used`
    /// ticks of it came back at its end.
    fn returned(used: u64, c: u64, t: u64) -> [crate::budget::Replenishment; 2] {
        use crate::budget::Replenishment;
        [
            Replenishment {
                time: used,
                amount: c - used,
            },
            Replenishment {
                time: t,
                amount: used,
            },
        ]
    }

    #[test]
    fn a_thread_that_was_preempted_before_its_budget_left_gets_the_used_time_back() {
        let (c, t) = (4 * MS, 10 * MS);
        let mut w = World::new();
        let low = w.thread('l', 20, FIFO);
        w.budget(low, c, t, 1);
        w.start(low);
        assert_eq!(w.pick(0), 'l');
        let high = w.thread('h', 50, FIFO);
        w.now = MS;
        w.start(high);
        assert_eq!(w.pick(MS), 'h');
        rebind(&mut w, low, 2 * MS);
        let s = server_of(low);
        assert_eq!((s.usage(), s.ran()), (0, MS));
        // The bind at 2 ms is the next activation: it dates what is left.
        let mut queue = returned(MS, c, t);
        queue[0].time = 2 * MS;
        assert_eq!(
            s.queue(),
            queue,
            "the preempted thread's used time comes back"
        );
    }

    #[test]
    fn a_thread_that_ends_leaves_a_budget_that_gets_its_used_time_back() {
        let (c, t) = (4 * MS, 10 * MS);
        for preempted in [false, true] {
            let mut w = World::new();
            let a = w.thread('a', 20, FIFO);
            w.budget(a, c, t, 1);
            w.start(a);
            assert_eq!(w.pick(0), 'a');
            if preempted {
                let high = w.thread('h', 50, FIFO);
                w.now = MS;
                w.start(high);
                assert_eq!(w.pick(MS), 'h');
            }
            // SAFETY: the world keeps its threads and budgets alive.
            let (server, _) = unsafe { w.s.exit(a, MS) }.unwrap();
            // SAFETY: as above.
            let s = unsafe { server.as_ref() };
            assert_eq!(s.usage(), 0, "preempted: {preempted}");
            assert_eq!(s.queue(), returned(MS, c, t), "preempted: {preempted}");
        }
    }

    #[test]
    fn a_waiting_thread_that_loses_its_budget_keeps_its_debt() {
        let (c, t) = (4 * MS, 10 * MS);
        let mut w = World::new();
        let a = w.thread('a', 20, FIFO);
        w.budget(a, c, t, 1);
        w.start(a);
        assert_eq!(w.pick(0), 'a');
        w.now = MS;
        w.block();
        // The server that served the request hands its work to the client.
        // SAFETY: the world keeps its budgets; no other borrow is alive.
        unsafe { node(a).server().unwrap().as_mut() }.owe(2 * MS, false);
        // SAFETY: as above.
        let (server, _) = unsafe { w.s.unbind_budget(a, 30, 2 * MS) }.unwrap();
        // SAFETY: as above.
        let s = unsafe { server.as_ref() };
        assert_eq!(s.usage(), 2 * MS, "the debt stays for the next wake");
        assert_eq!(pieces(s), c);
    }

    /// The thread that always wants the CPU, alone, rebinds every `every`
    /// steps (0: at random times, and it waits at random times): it never
    /// runs at its own level for more than the bound of a window.
    fn rebinding_stays_within_the_budget(every: u64, seed: u64) {
        let (c, t, step) = (2 * MS, 10 * MS, MS / 10);
        let (c_steps, t_steps) = (c / step, t / step);
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, c, t, 1);
        w.start(hog);
        let mut x = seed;
        let mut random = move |n: u64| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 33) % n
        };
        let mut own = Vec::new();
        let mut asleep = false;
        for i in 0..6000 {
            let now = i * step;
            w.events(now);
            if asleep && random(4 * t_steps / 10) == 0 {
                w.now = now;
                w.wake(hog);
                asleep = false;
            }
            if !asleep {
                w.tick(now);
                let again = if every > 0 {
                    i % every == 0
                } else {
                    random(7) == 0
                };
                if again {
                    rebind(&mut w, hog, now);
                    w.pick(now);
                }
                if every == 0 && random(23) == 0 {
                    w.now = now;
                    w.block();
                    asleep = true;
                }
            }
            own.push(u64::from(!asleep && !node(hog).is_demoted()));
            let s = server_of(hog);
            assert_eq!(pieces(s), c, "the pieces hold the budget at step {i}");
            assert!(s.queue().len() <= crate::budget::MAX_REPLENISHMENTS);
        }
        for periods in 1..=5 {
            let l = (periods * t_steps) as usize;
            let most = own.windows(l).map(|w| w.iter().sum::<u64>()).max().unwrap();
            assert!(
                most <= periods * c_steps + 1,
                "every {every}, seed {seed}: {most} steps in {periods} periods"
            );
        }
        let all: u64 = own.iter().sum();
        assert!(
            all > 20 * c_steps,
            "every {every}, seed {seed}: it ran {all} steps"
        );
    }

    #[test]
    fn a_thread_that_rebinds_in_a_loop_gains_no_time() {
        for every in [1, 2, 3, 7, 19, 101] {
            rebinding_stays_within_the_budget(every, 1);
        }
        for seed in 1..200 {
            rebinding_stays_within_the_budget(0, seed);
        }
    }

    #[test]
    fn a_blocked_thread_wakes_in_the_background_when_it_blocked_with_no_budget() {
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, 2 * MS, 10 * MS, 1);
        w.start(hog);
        w.started('v', 10, FIFO);
        assert_eq!(w.pick(0), 'h');
        // It runs 2 ms and blocks at the end of its budget.
        w.now = 2 * MS;
        let h = w.block();
        assert_eq!(h, hog);
        assert!(node(hog).is_demoted());
        // The wake finds no capacity: the thread is ready at `low`.
        w.wake(hog);
        assert_eq!(node(hog).priority(), 1);
        assert_eq!(w.level(1), "h");
        // SAFETY: the world keeps its threads alive; only the event is read.
        assert_eq!(unsafe { hog.as_ref() }.event, Some(10 * MS));
        w.events(10 * MS);
        assert_eq!(node(hog).priority(), 50);
    }

    /// Random runs of threads with small budgets through every operation of
    /// the scheduler that moves a budget: after each one, a budget in the
    /// background has its event armed (`Server::check`, `unblock`), the debts
    /// of a waiting thread (`owe`) included.
    #[test]
    fn a_budget_in_the_background_has_its_event_armed_after_every_operation() {
        let mut ends_at_block = 0u64;
        let mut ends_at_wake = 0u64;
        for seed in 1..400u64 {
            let mut state = seed | 1;
            let mut below = |n: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state % n
            };
            let mut w = World::new();
            let threads: Vec<_> = ['a', 'b', 'c', 'd']
                .iter()
                .map(|&name| {
                    let t = w.thread(name, 10 + below(30) as u8, FIFO);
                    let period = 8 + below(40);
                    w.budget(t, 1 + below(period / 2), period, 1);
                    w.start(t);
                    t
                })
                .collect();
            let mut now = 0;
            for step in 0..600 {
                now += below(5);
                w.now = now;
                if below(3) > 0 {
                    w.events(now);
                }
                w.pick(now);
                let t = threads[below(4) as usize];
                // SAFETY: the world keeps its threads alive.
                unsafe {
                    match (below(10), node(t).state) {
                        (0, State::Running) => {
                            let was = node(t).is_demoted();
                            w.s.block(now);
                            ends_at_block += u64::from(!was && node(t).is_demoted());
                        }
                        (0 | 1, State::Waiting) => {
                            let was = node(t).is_demoted();
                            w.s.wake(t, now);
                            ends_at_wake += u64::from(!was && node(t).is_demoted());
                        }
                        (8, State::Waiting) => w.s.owe(t, below(30), true),
                        (2, State::Running) => w.s.park(t, now),
                        (2, State::Parked) => w.s.unpark(t, now),
                        (3, _) => w.s.tick(now),
                        (4, State::Running) => w.s.yield_running(now),
                        (5, _) => w.set(t, 10 + below(30) as u8, FIFO, now),
                        (6, _) => w.boost(t, 1 + below(60) as u8, 63),
                        (7, _) => w.unboost(t),
                        (9, _) => w.s.expect(t, 1 + below(60) as u8, 63),
                        _ => {}
                    }
                }
                for &t in &threads {
                    if node(t).is_demoted() {
                        // SAFETY: as above; only the event is read.
                        let event = unsafe { t.as_ref() }.event;
                        assert!(event.is_some(), "seed {seed} step {step} {}", name(t));
                        // What waits for the thread holds its level.
                        assert!(
                            node(t).priority() >= node(t).client(),
                            "seed {seed} step {step} {}",
                            name(t)
                        );
                    } else {
                        assert_eq!(
                            node(t).priority(),
                            node(t).base().max(node(t).boost()),
                            "seed {seed} step {step} {}",
                            name(t)
                        );
                    }
                }
            }
        }
        assert!(
            ends_at_block > 500,
            "budgets ended at blocks: {ends_at_block}"
        );
        assert!(ends_at_wake > 100, "budgets ended at wakes: {ends_at_wake}");
    }

    #[test]
    fn a_server_boosted_by_a_client_is_charged_for_its_own_time() {
        let mut w = World::new();
        // `c` sends a request and waits; `s`, a service with a budget of
        // 2 ms, works on it at the level of `c`, past its budget by 0.3 ms.
        let c = w.started('c', 50, FIFO);
        let s = w.thread('s', 20, FIFO);
        w.budget(s, 2 * MS, 10 * MS, 1);
        w.start(s);
        assert_eq!(w.pick(0), 'c');
        w.now = MS;
        w.block();
        let client_ran = node(c).ran();
        w.boost(s, 50, 63);
        assert_eq!(w.pick(MS), 's');
        assert_eq!(w.s.deadline(None), Some(3 * MS));
        // The timer's interrupt comes 0.3 ms late.
        let late = 3 * MS + MS * 3 / 10;
        assert_eq!(w.tick(late), 's', "the client's boost keeps it running");
        // SAFETY: the world keeps its budgets alive.
        let server = unsafe { s.as_ref() }.node.server().unwrap();
        // SAFETY: as above.
        let server = unsafe { server.as_ref() };
        assert_eq!(server.ran(), 2 * MS + MS * 3 / 10, "C and the overrun");
        assert_eq!(server.overruns(), 1);
        assert_eq!(node(c).ran(), client_ran, "the client is charged nothing");
    }

    /// A thread blocks with a part of its budget used while its queue of
    /// replenishments is full: the remnant merges into a later entry, the
    /// head lies ahead and the budget has no capacity, though its flag says
    /// the thread works at its own level. The activation of the receiver
    /// finds that out after the sender's `send` looked at its level: the
    /// hand-off passes a ready thread unless it checks again.
    #[test]
    fn a_hand_off_to_a_receiver_that_the_activation_demotes_wakes_it_instead_of_running_it() {
        let mut w = World::new();
        let r = w.thread('r', 40, FIFO);
        w.budget(r, 2 * MS, 10 * MS, 1);
        // A queue of one entry: a wait after a stint of 0.1 ms moves the
        // whole chunk to the next period.
        w.servers[0].set_max(1);
        w.start(r);
        let v = w.started('v', 10, FIFO);
        let mut now = 0;
        assert_eq!(w.pick(now), 'r');
        now += MS / 10;
        w.now = now;
        w.block();
        assert!(!node(r).is_demoted(), "the flag is stale");
        // SAFETY: the world keeps its budgets alive.
        let server = unsafe { node(r).server().unwrap().as_ref() };
        assert_eq!(server.capacity(now), 0);
        assert!(w.s.can_hand_off(node(r).priority(), None));
        // SAFETY: the world keeps its threads alive; R waits.
        assert!(!unsafe { w.s.hand_off(r, now, None) });
        assert_eq!(node(r).state(), State::Ready);
        assert_eq!(node(r).priority(), 1);
        assert_eq!(w.level(1), "r");
        assert_eq!(w.s.running(), None);
        assert_eq!(w.pick(now), 'v');
        let _ = v;
    }

    /// The cleanup queue counts at the level the activation leaves.
    #[test]
    fn a_hand_off_yields_to_cleanup_at_the_level_the_budget_leaves() {
        let mut w = World::new();
        let r = w.thread('r', 40, FIFO);
        w.budget(r, 2 * MS, 10 * MS, 1);
        w.start(r);
        assert_eq!(w.pick(0), 'r');
        w.now = 2 * MS;
        w.block();
        // The budget is gone: R works at `low` = 1, and a portion of
        // cleanup at level 1 stands at its level.
        // SAFETY: the world keeps its threads alive; R waits.
        assert!(!unsafe { w.s.hand_off(r, 2 * MS, Some(1)) });
        assert_eq!(node(r).state(), State::Ready);
    }

    /// A replenishment that lands while the receiver of a hand-off waits at
    /// `low` in the ready queue (the second check woke it): it goes to the
    /// tail of its own level once, with a new quantum, and the next decision
    /// takes it above the thread that stood over it at `low`.
    #[test]
    fn a_replenishment_after_a_woken_hand_off_moves_the_receiver_once() {
        let mut w = World::new();
        let r = w.thread('r', 40, FIFO);
        w.budget(r, 2 * MS, 10 * MS, 1);
        w.servers[0].set_max(1);
        w.start(r);
        let v = w.started('v', 10, FIFO);
        let mut now = 0;
        assert_eq!(w.pick(now), 'r');
        now += MS / 10;
        w.now = now;
        w.block();
        w.now = now;
        // SAFETY: the world keeps its threads alive; R waits.
        assert!(!unsafe { w.s.hand_off(r, now, None) });
        assert_eq!((node(r).state(), node(r).priority()), (State::Ready, 1));
        assert_eq!(w.level(1), "r");
        // SAFETY: the world keeps its budgets alive.
        let due = unsafe { node(r).server().unwrap().as_ref() }.queue()[0].time;
        assert_eq!(unsafe { r.as_ref() }.event, Some(due));
        w.events(due);
        assert!(!node(r).is_demoted());
        assert_eq!((node(r).state(), node(r).priority()), (State::Ready, 40));
        assert_eq!((w.level(1), w.level(40)), (String::new(), "r".into()));
        assert_eq!(w.pick(due), 'r');
        assert_eq!(w.level(40), "");
        let _ = v;
    }

    /// A replenishment that lands in the middle of the stint of a receiver
    /// the hand-off put on the CPU at `low`: it keeps the CPU at its own
    /// level, the ready queue holds nothing twice, the time before the
    /// replenishment is not charged, and the budget ends a capacity after
    /// it.
    #[test]
    fn a_replenishment_in_the_middle_of_a_handed_off_stint_is_settled() {
        let mut w = World::new();
        let r = w.thread('r', 40, FIFO);
        w.budget(r, 2 * MS, 10 * MS, 1);
        w.start(r);
        assert_eq!(w.pick(0), 'r');
        // The budget ends at 2 ms; the thread works at `low`, and waits.
        assert_eq!(w.tick(2 * MS), 'r');
        assert!(node(r).is_demoted());
        w.now = 3 * MS;
        w.block();
        // Nothing is ready above `low`: the hand-off takes.
        w.now = 5 * MS;
        // SAFETY: the world keeps its threads alive; R waits.
        assert!(unsafe { w.s.hand_off(r, 5 * MS, None) });
        assert_eq!((node(r).state(), node(r).priority()), (State::Running, 1));
        // The replenishment at 10 ms, in the middle of the stint.
        w.events(10 * MS);
        assert_eq!((node(r).state(), node(r).priority()), (State::Running, 40));
        assert!(!node(r).is_demoted());
        assert_eq!(w.s.deadline(None), Some(12 * MS));
        let u = w.started('u', 30, FIFO);
        assert_eq!(w.pick(11 * MS), 'r');
        assert_eq!(w.level(30), "u");
        // The budget ends at 12 ms; the 5 ms of the stint at `low` were free.
        assert_eq!(w.tick(12 * MS), 'u');
        assert_eq!(w.level(1), "r");
        // SAFETY: the world keeps its budgets alive.
        let server = unsafe { node(r).server().unwrap().as_ref() };
        assert_eq!(server.ran(), 4 * MS);
        let _ = u;
    }

    // The loan: the work of a server whose budget is gone, done for a client
    // with a budget, is the client's time (kcore::budget::Server::take_loan).

    /// The server `t` is exhausted and waits. The client `k` sends it a
    /// request: `k` leaves the CPU and `t` works at the level of `k`.
    fn call(w: &mut World, k: NonNull<Fake>, t: NonNull<Fake>, now: u64) {
        w.now = now;
        assert_eq!(w.block(), k);
        let level = node(k).priority();
        w.boost(t, level, 63);
        w.wake(t);
    }

    /// The server `t` replies to `k`: its loan goes to the client's budget,
    /// the boost ends, the client wakes and `t` waits for the next request.
    fn answer(w: &mut World, t: NonNull<Fake>, k: NonNull<Fake>, now: u64) {
        w.now = now;
        // SAFETY: the world keeps its threads alive; `t` runs, `k` waits.
        unsafe {
            let lent = w.s.take_loan(t, now);
            w.unboost(t);
            w.s.owe(k, lent, true);
        }
        assert_eq!(w.block(), t);
        w.wake(k);
    }

    /// A client at level 40 with a budget of `c` for each 10 ms calls a
    /// server that has none left; a thread at level 10 wants the CPU all the
    /// time. Nothing stands above the client, so in any window of a period the
    /// levels above 10 hold at most the budget and one step of the server (with
    /// a level above the client the window holds up to the lag of the chunk
    /// as well).
    fn loan_window(c: u64, own: u64, step: u64) -> (u64, u64) {
        const STEP: u64 = MS / 10;
        let mut w = World::new();
        let v = w.started('v', 10, FIFO);
        let k = w.thread('k', 40, FIFO);
        w.budget(k, c * MS, 10 * MS, 1);
        let s = w.thread('s', 20, FIFO);
        // A budget of a step that comes back after the whole run: the
        // server is exhausted by its first request.
        w.budget(s, STEP, 100_000 * MS, 1);
        w.start(s);
        assert_eq!(w.pick(0), 's');
        w.block();
        w.start(k);
        let (mut kw, mut sw) = (0, 0);
        let mut high = Vec::new();
        // The thread at level 10 sleeps for 5 steps in every 50, so that a
        // request sent at the level of an exhausted client gets to run.
        let mut asleep = false;
        for n in 0..3_000u64 {
            let now = n * STEP;
            if asleep && n % 50 == 5 {
                asleep = false;
                w.now = now;
                w.wake(v);
            }
            w.events(now);
            let who = w.tick(now);
            let t = match who {
                'k' => k,
                's' => s,
                _ => v,
            };
            high.push(u64::from(who != 'v' && node(t).priority() > 10));
            match who {
                'k' => {
                    kw += 1;
                    if kw == own {
                        kw = 0;
                        call(&mut w, k, s, now + STEP);
                    }
                }
                's' => {
                    sw += 1;
                    if sw == step {
                        sw = 0;
                        answer(&mut w, s, k, now + STEP);
                    }
                }
                _ if n % 50 == 49 => {
                    asleep = true;
                    w.now = now + STEP;
                    assert_eq!(w.block(), v);
                }
                _ => {}
            }
        }
        let window = 100;
        let mut sum: u64 = high[..window].iter().sum();
        let mut most = sum;
        for i in window..high.len() {
            sum += high[i];
            sum -= high[i - window];
            most = most.max(sum);
        }
        (most * STEP, high.iter().sum::<u64>() * STEP)
    }

    #[test]
    fn a_client_gets_at_most_its_budget_and_one_server_step_in_a_period() {
        const STEP: u64 = MS / 10;
        for (c, own, step) in [(2, 3, 10), (2, 1, 20), (3, 5, 5), (1, 2, 7), (4, 2, 30)] {
            let (most, total) = loan_window(c, own, step);
            assert!(
                most <= c * MS + step * STEP,
                "C {c} ms, own {own}, step {step}: {most} ticks in a period"
            );
            assert!(
                total > 10 * MS,
                "C {c} own {own} step {step}: the client ran {total}"
            );
        }
    }

    #[test]
    fn a_loan_goes_to_the_client_through_two_hops() {
        let mut w = World::new();
        let (s1, s2) = (w.thread('1', 20, FIFO), w.thread('2', 20, FIFO));
        for t in [s1, s2] {
            w.budget(t, MS, 1000 * MS, 1);
            w.start(t);
        }
        // Each runs its budget out and waits for a request.
        assert_eq!(w.pick(0), '1');
        assert_eq!(w.tick(MS), '2');
        assert_eq!(w.tick(2 * MS), '1');
        w.now = 3 * MS;
        assert_eq!(w.block(), s1);
        assert_eq!(w.pick(3 * MS), '2');
        assert_eq!(w.block(), s2);
        assert!(node(s1).is_demoted() && node(s2).is_demoted());
        let t0 = 10 * MS;
        w.now = t0;
        let k = w.thread('k', 50, FIFO);
        w.budget(k, 5 * MS, 20 * MS, 1);
        w.start(k);
        assert_eq!(w.pick(t0), 'k');
        // K runs 1 ms, calls S1; S1 works 2 ms and calls S2; S2 works 1 ms.
        call(&mut w, k, s1, t0 + MS);
        assert_eq!(w.pick(t0 + MS), '1');
        call(&mut w, s1, s2, t0 + 3 * MS);
        assert_eq!(w.pick(t0 + 3 * MS), '2');
        answer(&mut w, s2, s1, t0 + 4 * MS);
        // S1 is on loan: it keeps the debt of S2.
        // SAFETY: the world keeps its budgets alive.
        let lent = unsafe { node(s1).server().unwrap().as_ref() }.lent();
        assert_eq!(lent, 3 * MS, "its own 2 ms and the 1 ms of S2");
        assert_eq!(w.pick(t0 + 4 * MS), '1');
        answer(&mut w, s1, k, t0 + 5 * MS);
        // SAFETY: as above.
        let server = unsafe { node(k).server().unwrap().as_ref() };
        assert_eq!(server.lent(), 0);
        // K ran 1 ms itself, and owes the 4 ms of the chain: its 5 ms are
        // gone, and it wakes in the background until its period is over.
        assert!(server.background());
        assert_eq!(server.queue()[0].time, t0 + 20 * MS);
        assert_eq!(w.pick(t0 + 5 * MS), 'k');
        assert_eq!(node(k).priority(), 1);
        // SAFETY: as above.
        for t in [s1, s2] {
            assert_eq!(unsafe { node(t).server().unwrap().as_ref() }.lent(), 0);
        }
    }

    #[test]
    fn the_loan_of_a_server_with_no_client_above_low_is_nobodys_debt() {
        let mut w = World::new();
        let s = w.thread('s', 20, FIFO);
        w.budget(s, MS, 1000 * MS, 1);
        w.start(s);
        assert_eq!(w.pick(0), 's');
        assert_eq!(w.tick(MS), 's');
        w.now = 2 * MS;
        w.block();
        // A client at the level of `low` asks: nothing is lent.
        w.boost(s, 1, 63);
        w.wake(s);
        assert_eq!(w.pick(2 * MS), 's');
        // SAFETY: the world keeps its threads alive; `s` runs.
        assert_eq!(unsafe { w.s.take_loan(s, 9 * MS) }, 0);
    }

    #[test]
    fn a_thread_that_ends_while_it_runs_is_charged_for_its_stint_and_leaves_no_event() {
        let mut w = World::new();
        let a = w.thread('a', 50, FIFO);
        w.budget(a, 4 * MS, 10 * MS, 1);
        w.start(a);
        assert_eq!(w.pick(0), 'a');
        w.now = MS;
        // SAFETY: the world keeps its threads alive; `a` runs.
        let (server, lent) = unsafe { w.s.exit(a, MS) }.expect("the budget of the thread");
        assert_eq!(lent, 0);
        // SAFETY: the server is the world's, bound to no thread.
        let server = unsafe { server.as_ref() };
        assert_eq!(server.ran(), MS, "the last stint is the budget's");
        assert_eq!(server.usage(), 0);
        assert_eq!(server.queue(), returned(MS, 4 * MS, 10 * MS));
        assert!(!node(a).has_budget() && node(a).state() == State::Dead);
        // SAFETY: the world keeps its threads alive; only the event is read.
        assert_eq!(unsafe { a.as_ref() }.event, None);
    }

    #[test]
    fn a_thread_that_ends_in_the_background_takes_its_replenishment_event_with_it() {
        let mut w = World::new();
        let hog = w.thread('h', 50, FIFO);
        w.budget(hog, 2 * MS, 10 * MS, 1);
        w.start(hog);
        w.started('v', 10, FIFO);
        assert_eq!(w.pick(0), 'h');
        assert_eq!(w.tick(2 * MS), 'v');
        assert!(node(hog).is_demoted());
        // SAFETY: the world keeps its threads alive; only the event is read.
        assert_eq!(unsafe { hog.as_ref() }.event, Some(10 * MS));
        // The demoted thread ready at `low` ends: its event is out of the
        // heap, and the budget kept the 2 ms the thread ran at its own level.
        // SAFETY: as above.
        let (server, _) = unsafe { w.s.exit(hog, 3 * MS) }.expect("the budget of the thread");
        // SAFETY: as above.
        assert_eq!(unsafe { hog.as_ref() }.event, None);
        // SAFETY: the server is the world's.
        assert_eq!(unsafe { server.as_ref() }.ran(), 2 * MS);
        assert_eq!(w.pick(3 * MS), 'v');
    }

    #[test]
    fn a_server_that_ends_hands_back_what_it_lent_to_its_client() {
        let mut w = World::new();
        let s = w.thread('s', 20, FIFO);
        w.budget(s, MS, 10 * MS, 1);
        w.start(s);
        assert_eq!(w.pick(0), 's');
        assert_eq!(w.tick(MS), 's');
        w.now = 2 * MS;
        w.block();
        // A request at 3 ms from a client at 50: S works on it at 50, in the
        // background, and ends at 5 ms with the 2 ms it worked for the client.
        w.now = 3 * MS;
        w.boost(s, 50, 63);
        w.wake(s);
        assert_eq!(w.pick(3 * MS), 's');
        // SAFETY: the world keeps its threads alive; `s` runs.
        let (_, lent) = unsafe { w.s.exit(s, 5 * MS) }.expect("the budget of the thread");
        assert_eq!(lent, 2 * MS);
    }

    #[test]
    fn a_replenishment_in_the_middle_of_a_loan_ends_the_stint_of_the_loan() {
        let mut w = World::new();
        let s = w.thread('s', 20, FIFO);
        w.budget(s, MS, 10 * MS, 1);
        w.start(s);
        assert_eq!(w.pick(0), 's');
        assert_eq!(w.tick(MS), 's');
        w.now = 2 * MS;
        w.block();
        // A request at 3 ms from a client at 50: S works on it at 50, in the
        // background, until its budget comes back at 10 ms.
        w.now = 3 * MS;
        w.boost(s, 50, 63);
        w.wake(s);
        assert_eq!(w.pick(3 * MS), 's');
        w.events(10 * MS);
        assert!(!node(s).is_demoted());
        // The 7 ms before the replenishment are lent; the time after is S's.
        // SAFETY: the world keeps its threads alive; `s` runs.
        let lent = unsafe { w.s.take_loan(s, 12 * MS) };
        assert_eq!(lent, 7 * MS);
    }

    #[test]
    fn time_at_low_after_a_reply_is_not_lent_to_the_next_client() {
        let mut w = World::new();
        let s = w.thread('s', 20, FIFO);
        w.budget(s, MS, 1000 * MS, 1);
        w.start(s);
        assert_eq!(w.pick(0), 's');
        assert_eq!(w.tick(MS), 's');
        w.now = 2 * MS;
        w.block();
        // A request at 3 ms from a client at 50, answered at 4 ms.
        w.now = 3 * MS;
        w.boost(s, 50, 63);
        w.wake(s);
        assert_eq!(w.pick(3 * MS), 's');
        // SAFETY: the world keeps its threads alive; `s` runs.
        assert_eq!(unsafe { w.s.take_loan(s, 4 * MS) }, MS);
        w.unboost(s);
        // It runs on at `low` until 14 ms, then takes the next request at
        // once (receive with a request queued): the stint closes first, and
        // the boost comes.
        // SAFETY: as above.
        assert_eq!(unsafe { w.s.take_loan(s, 14 * MS) }, 0);
        w.unboost(s);
        w.boost(s, 50, 63);
        // The next reply, 1 ms later, lends that 1 ms and no more.
        // SAFETY: as above.
        let lent = unsafe { w.s.take_loan(s, 15 * MS) };
        assert_eq!(lent, MS);
    }

    /// The words of the asks between CPUs give back what went in, and a word
    /// that carries one is never 0.
    #[test]
    fn the_words_of_boost_and_exit_asks_round_trip() {
        for level in 0..64u8 {
            for ceiling in 0..64u8 {
                let word = pack_boost(level, ceiling);
                assert_ne!(word, 0);
                assert_eq!(unpack_boost(word), (level, ceiling));
            }
        }
        for cause in 0..=255u8 {
            for held in [false, true] {
                let word = pack_exit(held, cause);
                assert_ne!(word, 0);
                assert_eq!(unpack_exit(word), (cause, held));
            }
        }
    }
}
