// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Threads (spec 4, 8, 8.1): a program's registers, FP and SIMD included,
//! its scheduling parameters, its message buffer, its own slot of a
//! channel's queue, the handles of its request on their way, the long call
//! it is making, its number in the system table and its process, in objects
//! from the pool of threads of their process. The registers come first, so
//! TPIDR_EL1, which points at the running thread, points at them too
//! (vectors.S). The running thread is the one TPIDR_EL1 names; the kernel
//! stack holds nothing of it. A thread lives while references to it are
//! left: handles, the one `create` hands out, and the kernel's while the
//! scheduler holds the thread, from its start until its end, while it waits
//! in `send` or `receive` too (spec 8.1); it holds a reference to its
//! process. A thread that ended stays as a shell without its buffer and its
//! number until its last reference goes, which queues it for cleanup (spec
//! 7.7): its number goes back as it ends, or with its portion when it never
//! started. Its process pays from its quota for the pages of its pool of
//! threads (spec 7.8) and for the buffer while it lasts (spec 7.5). A
//! thread made with an exit channel (thread_create x7) carries the source
//! of its end in itself: thread_exit posts it once the thread left the
//! scheduler, unless that exit ended the process; a thread that ends with
//! its process posts nothing, and its slot goes back with it.

use crate::arch::user::{self, FpRegs, UserRegs};
use crate::channel::{self, Channel, Owner, Source, Wait};
use crate::cleanup::{self, Item};
use crate::debug::Session as Debugger;
use crate::memory::{self, Memory};
use crate::mm::phys::{self, Frame};
use crate::object::{self, Live, Moving, Object, Refs};
use crate::process::{self, Change, Process};
use crate::sched::{self, Tokens};
use abi::{Call, Error, MESSAGE_HANDLES, Policy, ThreadInfo, ThreadState, msgbuf};
use core::ops::Range;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering, Ordering::Relaxed};
use kcore::must::Must;
use kcore::notify::Slot;
use kcore::paging::Attrs;
use kcore::sched::{Node, Schedulable, State};

#[repr(C)]
pub struct Thread {
    /// First: TPIDR_EL1 and vectors.S reach it at the thread's address.
    pub regs: UserRegs,
    /// Saved while the thread does not run.
    pub fp: FpRegs,
    /// The handler entry (spec 11). Every change runs under the scheduler's
    /// lock: a request from another thread (sched::request_upcall), and the
    /// thread's own bind, control, return, fault and the entry in `run`.
    /// `run` looks at `is_pending` first, without the lock.
    pub upcall: kcore::upcall::State,
    /// What the scheduler keeps in the thread: the base priority, which
    /// `create` or thread_set_priority gave, the boost of a notification or
    /// of a request's client (spec 6.6) and the effective priority they
    /// make, the policy, the state, the rest of a quantum and the links of
    /// the ready list. Only the scheduler changes it (sched), and the
    /// channel under OBJ.
    pub sched: Node<Thread>,
    /// What it waits for in `send` or `receive`, and where its slot stands
    /// meanwhile (channel::Wait); only the channel changes it, under the
    /// OBJ.
    pub waits: Option<Wait>,
    /// Its own slot of a channel's queue (spec 6.1): its place there while
    /// it waits in `receive`, its request while it waits in `send`, and its
    /// place in the queue of accepted requests of the process that took
    /// the request, at the level of its effective priority when it began
    /// to wait, and at each thread_set_priority since (channel::requeue,
    /// spec 6.3). Only the channel changes it, under OBJ.
    slot: Slot<Owner>,
    /// The handles of its request or reply on their way (spec 6.1): out of
    /// its process's table, until the meeting puts them into the table of
    /// the receiver, which it does at once for a reply or when a receiver
    /// waits. A request that waits in the queue of a channel keeps them;
    /// they go with PEER_CLOSED at the stage Close, with the buffer when the
    /// thread ends, and when the meeting finds no room for them
    /// (`drop_transit`). Only `set_transit`, `take_transit` and
    /// `drop_transit` change it.
    transit: Moving,
    /// The long call it is making (spec 7.7), from the first entry of its
    /// `svc` to its last portion; a thread that ends midway lets it go with
    /// its buffer (`drop_long`). Only `begin_long`, `update_long`,
    /// `end_long` and `drop_long` change it.
    long: Option<Long>,
    /// Its number in the system table (spec 6.1, 7.8): the tokens of its
    /// requests carry it, and a taken number always names a live thread;
    /// and the number of the thread that serves its request.
    pub(crate) numbers: Numbers,
    /// The token of the request whose client boosts it (spec 6.6): a reply
    /// with it ends the boost. 0 when a notification boosts it, or nothing.
    pub boost_token: u64,
    /// Links in the list of its process's threads that have not ended,
    /// which process::end walks; None once the thread left it. Only
    /// process::{add_thread, remove_thread} change them.
    pub siblings: Option<Siblings>,
    /// The page `give_buffer` mapped for messages (spec 6.2); it goes when
    /// the thread exits (`exit`), at the stage Buffers of its process, or
    /// when the thread goes.
    buffer: Option<Buffer>,
    process: NonNull<Process>,
    /// Handles to the thread, the reference `create` hands out and the
    /// kernel's from `start` to the end.
    refs: Refs,
    /// Pending SVC immediate plus one, owned by the running thread.
    #[cfg(feature = "stamps-detail")]
    pub(crate) stamp_call: u32,
    /// Its place in the cleanup queue once its last reference goes.
    cleanup: Item,
    /// The source of the notification of its end (thread_create x7, spec
    /// 6.5): its slot lies here and holds the thread while it stands in the
    /// channel's queue; the thread holds the channel, with one of its
    /// slots, until its portion. Set once at `create`.
    exit: Option<Source>,
    /// The counter ticks the thread has spent at EL0 (spec 8): the
    /// stretches between a way out of the kernel and the next entry from
    /// EL0. `run` takes the counter from the field as the thread leaves for
    /// EL0 and sets bit 63, and `user_ran` adds it back at the entry and
    /// clears the bit, so that the field holds the whole of the stretches
    /// while the thread is in the kernel; a reader on another CPU sees the
    /// bit and adds its own counter (`user_ticks`).
    /// What the thread ran besides, `Node::ran` less this, it ran in the
    /// kernel. Last, so that it takes the padding the struct ended with.
    /// Only the CPU the thread runs on writes it.
    user_ticks: AtomicU64,
}

/// The two system numbers a thread has, with what other CPUs need to know
/// of it, in one word so that they take the place of the one the thread had
/// (the fields after them keep their offsets).
#[repr(C, align(8))]
pub(crate) struct Numbers {
    /// Its number, from `create` until it ends (sched::exit) or, when it
    /// never started, until its portion of cleanup; NONE once it went
    /// back (`give_number`).
    index: u16,
    /// The number of the thread that accepted the request this thread
    /// waits for the reply to (`accept`, spec 6.1): a rise of this thread's
    /// priority goes on to that thread while its `boost_token` is the
    /// token of the request (`channel::requeue`). Stale once the request is
    /// answered; the token tells.
    served_by: u16,
    /// The CPU the thread runs on, from `create` (the creator's) or the
    /// call that made it (abi::THREAD_CPU_SHIFT), until it ends: only that
    /// CPU changes the thread's scheduling state (cmd.rs). Written before
    /// the thread starts.
    cpu: u8,
    /// STARTED: the thread started; HELD: the scheduler holds it, from its
    /// start until it ends. These stand in for the states Stopped and Dead,
    /// which the scheduler's own field gives only to the CPU of the thread.
    /// ALONE (kcore::debug::FLAG_ALONE): it runs while a debug session
    /// holds the others; LISTED: it stands in its process's parked list;
    /// BOOSTED: a level asked of its CPU by the command BOOST is recorded
    /// (cmd::raises_asked).
    /// Written under OBJ; the gate reads ALONE without it.
    flags: AtomicU8,
    /// What other CPUs asked of the thread's CPU and it has not served
    /// (cmd::WAKE and the like).
    pub(crate) cmds: AtomicU8,
    /// How many copies of a message are being made to or from its buffer
    /// (`copy_later`).
    copying: AtomicU8,
}

const NONE: u16 = u16::MAX;
const STARTED: u8 = 1;
const HELD: u8 = 2;
const ALONE: u8 = kcore::debug::FLAG_ALONE;
const LISTED: u8 = 8;
const BOOSTED: u8 = 16;

/// The bits of the notification of a thread's end (spec 6.5): bit 0, once.
const EXIT_BITS: u64 = 1;

/// A long call a thread is making (spec 7.7): what the next entry of its
/// `svc` goes on with, after the call started over for an interrupt
/// (syscall::restart).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Long {
    /// mem_create: the object being made, whose only reference this is
    /// until the object is whole and a handle takes its place.
    Create(NonNull<Memory>),
    /// mem_map, mem_unmap or mem_protect: the busy entry it changes
    /// (process::maps).
    Change(Change),
    /// process_create between its two sections (spec 7.7): the child it
    /// made, whose reference the call holds until the second section, with
    /// the exit source and the start channel the call took for it.
    Spawn(NonNull<Process>),
    /// process_control, a suspension: the wait for every CPU to have been in
    /// the kernel since the gate went up, for `epoch` (qsbr::begin_wait), until
    /// `limit` on the counter. The call starts over between the looks, so
    /// that the scheduler and the interrupts of this CPU run in between.
    Quiet { epoch: u64, limit: u64 },
    /// reply_receive between its reply and its receive, which an interrupt
    /// that was pending at the poll between them (or the deliberate break)
    /// sent through EL0: the handle value of the channel to receive on.
    Receive(u64),
    /// The PASS of a debug session (debug_control): the next fault of this
    /// thread at `pc` with exception class `class` goes the usual way, when
    /// `stamp` is still the session's. No call: any other call, fault or
    /// STOP erases it.
    Pass { pc: u64, class: u8, stamp: u32 },
    /// debug_control STOP: the wait for the CPUs of `cpus` to have been in
    /// the kernel since the gate went up; the session keeps the epoch and the
    /// limit. The call holds a reference to the session.
    DebugStop {
        session: NonNull<Debugger>,
        cpus: u32,
    },
    /// mem_commit: pages `next` to `end - 1` of the lazy object `object`,
    /// whose reference the call holds, wait for their frames; their price is
    /// charged to the object's payer, and `skipped` pages of those that went
    /// by had a frame already, whose price goes back.
    Commit {
        object: NonNull<Memory>,
        next: u32,
        end: u32,
        skipped: u32,
        /// The page, plus 1, that took its frame and is shown in one mapping
        /// per portion: 0 when none waits for another mapping.
        pending: u32,
    },
    /// debug_memory PATCH between its two sections: the copy object, whose
    /// reference the call holds, and the frame whose instructions are
    /// coherent by now.
    DebugPatch { copy: NonNull<Memory>, frame: u64 },
    /// debug_memory WRITE of a lazy page between its two sections: the index
    /// of the mapping in the table of the debugged process.
    DebugWrite { place: u32 },
}

impl Long {
    /// The call that goes on.
    pub fn call(self) -> Call {
        match self {
            Long::Create(_) => Call::MemCreate,
            Long::Change(on) => on.call(),
            Long::Spawn(_) => Call::ProcessCreate,
            Long::Quiet { .. } => Call::ProcessControl,
            Long::Receive(_) => Call::ReplyReceive,
            Long::Pass { .. } => unreachable!("a pass is no call"),
            Long::DebugStop { .. } => Call::DebugControl,
            Long::Commit { .. } => Call::MemCommit,
            Long::DebugPatch { .. } | Long::DebugWrite { .. } => Call::DebugMemory,
        }
    }
}

/// Neighbours in the list of a process's threads.
#[derive(Clone, Copy)]
pub struct Siblings {
    pub prev: Option<NonNull<Thread>>,
    pub next: Option<NonNull<Thread>>,
}

/// A thread's message buffer: page `va` of its process, backed by `frame`,
/// which belongs to the thread (spec 6.2, 11).
struct Buffer {
    va: usize,
    frame: Frame,
}

const _: () = ::core::assert!(core::mem::offset_of!(Thread, regs) == 0);
// The cold tail of the path of a signal (S5, p99) follows the layout of
// the thread: a field that grows it moves the fields behind it.
const _: () = ::core::assert!(core::mem::size_of::<Numbers>() == 8);
const _: () = ::core::assert!(core::mem::size_of::<Thread>() == 1360);
const _: () = ::core::assert!(
    core::mem::size_of::<UserRegs>() + core::mem::size_of::<FpRegs>() == abi::UPCALL_CONTEXT_SIZE
);

// Three threads to a page of a pool (spec 7.8).
const _: () = ::core::assert!(kcore::slab::Pool::<Thread>::PER_PAGE >= 3);

// SAFETY: threads are reached under the kernel's rules (spec 8.1): the OBJ
// section guards their state, the CPU that runs a thread owns its saved
// registers, and interrupts are masked inside the kernel.
unsafe impl Send for Thread {}

/// Threads the system has at most (spec 8): the entries of the table of
/// thread numbers, which thread_create takes and a thread gives back as it
/// ends, or with its portion of cleanup when it never started.
pub const THREADS: usize = abi::SYSTEM_THREADS as usize;

// SAFETY: the node is a field of the thread and lives as long as it does.
unsafe impl Schedulable for Thread {
    fn node(this: NonNull<Thread>) -> NonNull<Node<Thread>> {
        // SAFETY: `this` points at a live thread.
        unsafe { NonNull::new_unchecked(&raw mut (*this.as_ptr()).sched) }
    }

    unsafe fn budget_event(this: NonNull<Thread>, at: Option<u64>) {
        // SAFETY: the caller's promise.
        unsafe { crate::budget::arm(this, at) };
    }

    unsafe fn parked_rose(this: NonNull<Thread>, level: u8) {
        // SAFETY: the caller's promise.
        unsafe { crate::process::parked_rose(this, level) };
    }
}

/// Threads whose slots have not gone back.
static LIVE: Live = Live::new();

impl Thread {
    /// The thread's process, which the thread holds a reference to.
    pub fn process(&self) -> NonNull<Process> {
        self.process
    }

    /// Whether the scheduler holds the thread (`is_held`).
    pub fn is_held(&self) -> bool {
        self.numbers.flags.load(Relaxed) & HELD != 0
    }

    /// The effective priority.
    pub fn priority(&self) -> u8 {
        self.sched.priority()
    }

    /// The level of the cleanup the thread's calls and faults cause (spec
    /// 7.7, `Node::cleanup_level`).
    pub fn cleanup_level(&self) -> u8 {
        self.sched.cleanup_level()
    }

    /// The level the thread was given, without a boost.
    #[cfg(feature = "window-probe")]
    pub fn base_priority(&self) -> u8 {
        self.sched.base()
    }
}

/// The CPU `t` runs on.
#[inline(always)]
pub fn cpu_of(t: NonNull<Thread>) -> usize {
    // SAFETY: the caller holds the thread; the field is written before it
    // starts.
    usize::from(unsafe { (*t.as_ptr()).numbers.cpu })
}

/// Sets or clears `bits` of the flags of `t`, under OBJ.
fn set_flags(t: NonNull<Thread>, bits: u8, on: bool) {
    // SAFETY: the caller holds the thread; only the field is touched.
    let flags = unsafe { &(*t.as_ptr()).numbers.flags };
    let now = flags.load(Relaxed);
    flags.store(if on { now | bits } else { now & !bits }, Relaxed);
}

/// The flags of `t`, for the gate (kcore::debug::holds).
#[inline(always)]
pub fn flags(t: NonNull<Thread>) -> u8 {
    // SAFETY: the caller holds the thread; the field is atomic.
    unsafe { (*t.as_ptr()).numbers.flags.load(Relaxed) }
}

/// The thread runs alone, or no more.
pub fn set_alone(t: NonNull<Thread>, on: bool) {
    set_flags(t, ALONE, on);
}

/// The thread stands in its process's parked list, or left it.
pub fn set_listed(t: NonNull<Thread>, on: bool) {
    set_flags(t, LISTED, on);
}

pub fn is_listed(t: NonNull<Thread>) -> bool {
    flags(t) & LISTED != 0
}

/// The record of the boost asked of `t` stands, or no more.
pub fn set_boosted(t: NonNull<Thread>, on: bool) {
    set_flags(t, BOOSTED, on);
}

#[inline(always)]
pub fn is_boosted(t: NonNull<Thread>) -> bool {
    flags(t) & BOOSTED != 0
}

/// The number a debugger names `t` by: its thread number plus 1.
pub fn number(t: NonNull<Thread>) -> u16 {
    index(t) + 1
}

/// The effective priority of `t`, which the caller holds.
pub fn priority_of(t: NonNull<Thread>) -> u8 {
    // SAFETY: the caller holds the thread; only the field is read.
    unsafe { t.as_ref() }.priority()
}

/// The thread `t`, which makes no long call and does not run, takes the next
/// fault at `pc` with the class of `syndrome` the usual way (`Long::Pass`).
/// Under OBJ.
pub fn set_pass(t: NonNull<Thread>, pc: u64, syndrome: u64, stamp: u32) {
    // SAFETY: the caller holds the thread; only the field is touched.
    unsafe {
        (*t.as_ptr()).long = Some(Long::Pass {
            pc,
            class: kcore::esr::ec(syndrome) as u8,
            stamp,
        });
    }
}

/// The PASS of the running thread `t`, which its fault takes: the PC, the
/// class of the exception and the stamp.
pub fn take_pass(t: NonNull<Thread>) -> Option<(u64, u8, u32)> {
    // SAFETY: the running thread is alive; only the field is touched.
    let field = unsafe { &mut (*t.as_ptr()).long };
    match *field {
        Some(Long::Pass { pc, class, stamp }) => {
            *field = None;
            Some((pc, class, stamp))
        }
        _ => None,
    }
}

/// Puts the stopped thread `t` on CPU `cpu`, which is up.
pub fn set_cpu(t: NonNull<Thread>, cpu: usize) {
    // SAFETY: the caller holds the thread, which has not started.
    unsafe {
        assert!(
            (*t.as_ptr()).numbers.flags.load(Relaxed) & STARTED == 0,
            "a thread moves after it started"
        );
        (*t.as_ptr()).numbers.cpu = cpu as u8;
    }
}

/// A test thread that waits and stands in no ready queue answers as a
/// thread of CPU `cpu` for the code that tells where a command goes: the
/// scheduler of CPU 0 still holds it.
#[cfg(feature = "ktest")]
pub fn pretend_cpu(t: NonNull<Thread>, cpu: usize) {
    // SAFETY: the caller holds the thread; only the field is written.
    unsafe { (*t.as_ptr()).numbers.cpu = cpu as u8 };
}

/// Whether `t` started, whether or not it ended since. Read under OBJ.
pub fn is_started(t: NonNull<Thread>) -> bool {
    // SAFETY: the caller holds the thread; only the field is read.
    unsafe { (*t.as_ptr()).numbers.flags.load(Relaxed) & STARTED != 0 }
}

/// Whether the scheduler holds `t`: it started and has not ended. Read
/// under OBJ.
pub fn is_held(t: NonNull<Thread>) -> bool {
    // SAFETY: the caller holds the thread; only the field is read.
    unsafe { (*t.as_ptr()).numbers.flags.load(Relaxed) & HELD != 0 }
}

/// Notes under OBJ that `t` started: the scheduler holds it from now on.
/// False when it started before.
pub fn mark_started(t: NonNull<Thread>) -> bool {
    // SAFETY: the caller holds the thread; OBJ guards the fields.
    unsafe {
        let n = &mut (*t.as_ptr()).numbers;
        if n.flags.load(Relaxed) & STARTED != 0 {
            return false;
        }
        set_flags(t, STARTED | HELD, true);
        true
    }
}

/// Notes under OBJ that the scheduler lets `t` go: whether its reference
/// is still the scheduler's to drop.
pub fn mark_ended(t: NonNull<Thread>) -> bool {
    // SAFETY: as above.
    unsafe {
        let n = &mut (*t.as_ptr()).numbers;
        let flags = n.flags.load(Relaxed);
        n.flags.store(flags & !HELD, Relaxed);
        flags & HELD != 0
    }
}

/// A stopped thread of `process` that will start at `entry` with stack
/// pointer `stack` and `arg` in x0, at `priority` under `policy`, once
/// `start` makes it ready. It has no message buffer until `give_buffer`.
/// The caller gets the first reference; the thread holds one to `process`
/// and joins its threads, it takes a number of the system table (spec
/// 6.1, 7.8), and its slot is in the pool of threads of `process`, whose
/// quota pays for a page when the pool grows. INVALID_ARGS for a start
/// outside the lower half, a misaligned one or priority 0, LIMIT_REACHED
/// when the process has abi::MAX_THREADS threads that have not ended and
/// then when the system has THREADS threads, NO_MEMORY when the quota
/// falls short for a page. The limits come first: a thread past them takes
/// nothing (spec 8, 11). `priority` is at most the ceiling of `process`:
/// the call checked it.
pub fn create(
    process: NonNull<Process>,
    entry: usize,
    stack: usize,
    arg: u64,
    priority: u8,
    policy: Policy,
) -> Result<NonNull<Thread>, Error> {
    create_with_exit(process, entry, stack, arg, priority, policy, None)
}

/// `create` with the source of the thread's end on `exit`, an open channel,
/// its label and the priority of its slot, as thread_create checked them
/// (x7, x8): a slot of the channel is taken after the limits of threads,
/// LIMIT_REACHED when it has none left (spec 6.5), and before the quota;
/// it goes back when the thread could not be made.
pub fn create_with_exit(
    process: NonNull<Process>,
    entry: usize,
    stack: usize,
    arg: u64,
    priority: u8,
    policy: Policy,
    exit: Option<(NonNull<Channel>, u64, u8)>,
) -> Result<NonNull<Thread>, Error> {
    kcore::args::check_start(entry as u64, stack as u64, priority)?;
    // SAFETY: the caller holds a reference to the process.
    let ceiling = unsafe { process.as_ref() }.ceiling();
    // SAFETY: as above.
    let free = unsafe { process.as_ref() }.free();
    assert!(
        priority <= ceiling,
        "a thread above the ceiling of its process; the call checks it first"
    );
    process::thread_room(process)?;
    // The number comes off the share of the process's payer before the
    // table is asked (spec 7.5), and goes back with the number
    // (`give_number`) or when the thread is not made.
    process::charge_thread(process)?;
    if sched::locked(|k| k.tokens.available()) == 0 {
        process::refund_thread(process);
        return Err(Error::LimitReached);
    }
    if let Some((c, _, _)) = exit {
        channel::reserve_source(c).inspect_err(|_| process::refund_thread(process))?;
    }
    // A thread with no budget works at `free` of its process at most.
    let mut node = Node::new(priority, policy);
    node.set_cap(free);
    let level = node.priority();
    let thread = Thread {
        regs: UserRegs::start(entry as u64, stack as u64, arg),
        fp: FpRegs::ZERO,
        upcall: kcore::upcall::State::new(),
        sched: node,
        waits: None,
        // The owner is the thread's own place, known once it has one.
        slot: Slot::new(level, Owner::Thread(NonNull::dangling())),
        transit: [None; MESSAGE_HANDLES],
        long: None,
        numbers: Numbers {
            index: NONE,
            served_by: NONE,
            cpu: crate::arch::cpu::this().index() as u8,
            flags: AtomicU8::new(0),
            cmds: AtomicU8::new(0),
            copying: AtomicU8::new(0),
        },
        boost_token: 0,
        siblings: None,
        buffer: None,
        process,
        refs: Refs::one(),
        #[cfg(feature = "stamps-detail")]
        stamp_call: 0,
        cleanup: Item::new(),
        exit: exit.map(|(c, _, _)| Source::new(c)),
        user_ticks: AtomicU64::new(0),
    };
    let thread = process::paid_alloc(process, thread).inspect_err(|_| {
        if let Some((c, _, _)) = exit {
            channel::remove_source(c);
        }
        process::refund_thread(process);
    })?;
    let index = sched::locked(|k| k.tokens.alloc(thread)).expect("a free thread number went");
    // SAFETY: the thread was just made, nothing else refers to it, and its
    // slot is in no queue.
    unsafe {
        (*thread.as_ptr()).slot = Slot::new(level, Owner::Thread(thread));
        (*thread.as_ptr()).numbers.index = index;
        #[cfg(feature = "stamps-detail")]
        {
            (*thread.as_ptr()).upcall.set_stamp_index(index);
        }
        if let (Some(source), Some((_, label, notice))) = ((*thread.as_ptr()).exit.as_mut(), exit) {
            source.attach(Owner::ThreadEnd(thread), notice, label);
        }
    }
    LIVE.made();
    process::retain(process);
    process::add_thread(process, thread);
    Ok(thread)
}

/// The label of the notification of the end of `t`, which receive reports
/// with its slot.
pub fn exit_label(t: NonNull<Thread>) -> u64 {
    // SAFETY: the slot is being taken, and it holds the thread; only the
    // field is read.
    unsafe { (*t.as_ptr()).exit.as_ref() }
        .must("a thread with an exit slot")
        .label()
}

/// The own slot of `t` (Thread::slot), which lives as long as the thread.
pub fn slot(t: NonNull<Thread>) -> NonNull<Slot<Owner>> {
    // SAFETY: the caller holds the thread; only the field's address is
    // taken.
    unsafe { NonNull::new_unchecked(&raw mut (*t.as_ptr()).slot) }
}

/// The number of `t` in the system table (spec 6.1), which a thread that
/// has not ended holds.
pub fn index(t: NonNull<Thread>) -> u16 {
    // SAFETY: the caller holds the thread; only the field is read.
    try_index(t).must("a thread that has not ended holds its number")
}

/// The number of `t`, if it holds one.
pub fn try_index(t: NonNull<Thread>) -> Option<u16> {
    // SAFETY: the caller holds the thread; only the field is read.
    let n = unsafe { (*t.as_ptr()).numbers.index };
    (n != NONE).then_some(n)
}

/// The thread `server` accepted the request of `client`, which waits for
/// the reply (`channel::accept`).
///
/// # Safety
/// Both are alive; `server` holds its number; OBJ is held.
pub unsafe fn set_server(client: NonNull<Thread>, server: NonNull<Thread>) {
    // SAFETY: the caller's promise; only the field is written.
    unsafe { (*client.as_ptr()).numbers.served_by = index(server) };
}

/// The number of the thread that accepted the request `t` waits for the
/// reply to, if `t` ever waited for one.
pub fn served_by(t: NonNull<Thread>) -> Option<u16> {
    // SAFETY: the caller holds the thread; only the field is read.
    let n = unsafe { (*t.as_ptr()).numbers.served_by };
    (n != NONE).then_some(n)
}

/// The queued sender that is named to pay for the level `holder` took from
/// its queue (`channel::live_payer` checks the link): for a notification it
/// holds (`channel::hold_notice`), or for a request, whose client pays while
/// it waits. The word is `served_by`, which a thread that waits for a reply
/// uses for the thread that serves it: it is not written here for such a
/// holder, and a reply's wait sets it again (`accept`).
///
/// # Safety
/// Both are alive; `sender` holds its number; OBJ is held.
#[cfg_attr(
    any(
        feature = "break-notice-payer-none",
        feature = "break-budget-no-queue-lift"
    ),
    allow(dead_code)
)]
pub unsafe fn set_payer(holder: NonNull<Thread>, sender: NonNull<Thread>) {
    // SAFETY: the caller's promise; only the field is written.
    unsafe { (*holder.as_ptr()).numbers.served_by = index(sender) };
}

/// No sender lifted `holder` yet.
///
/// # Safety
/// `holder` is alive; OBJ is held.
pub unsafe fn clear_payer(holder: NonNull<Thread>) {
    // SAFETY: the caller's promise; only the field is written.
    unsafe { (*holder.as_ptr()).numbers.served_by = NONE };
}

/// The number of the sender that lifted `holder` (`set_payer`), if one did.
pub fn payer(holder: NonNull<Thread>) -> Option<u16> {
    served_by(holder)
}

/// Gives the number of `t` back to the table of thread numbers `tokens`,
/// unless it went back before (spec 6.1, 7.7): as the thread ends
/// (sched::exit), or with the portion of a thread that never started.
///
/// # Safety
/// `t` is alive; `tokens` is the locked table (sched::locked).
pub unsafe fn give_number(t: NonNull<Thread>, tokens: &mut Tokens) {
    // SAFETY: the caller's promise; only the field is touched.
    if let Some(index) = try_index(t) {
        // SAFETY: the caller's promise; only the field is written.
        unsafe { (*t.as_ptr()).numbers.index = NONE };
        tokens.free(index);
        // The number came off the share of the payer of the thread's
        // process, which the thread's reference to the process keeps
        // (spec 7.5).
        // SAFETY: the thread is alive and holds its process.
        process::refund_thread(unsafe { (*t.as_ptr()).process });
    }
}

/// Gives `t` its message buffer (spec 6.2, 11): a fresh zeroed frame
/// mapped at page `va` of its process, readable and writable, never
/// executable, whose address TPIDRRO_EL0 of the thread holds from now on.
/// The frame is the thread's and goes when the thread ends; the quota of
/// the process pays for it and for the tables (phys::alloc_zeroed).
/// INVALID_ARGS for a page that is mapped already, NO_MEMORY when the
/// quota runs out; the thread has no buffer then.
pub fn give_buffer(t: NonNull<Thread>, va: usize) -> Result<(), Error> {
    // SAFETY: the caller holds a reference to the thread, which holds its
    // process.
    let p = unsafe { t.as_ref() }.process;
    // SAFETY: the thread's reference keeps the process, which lives: its
    // stage Quota is far.
    let frame = phys::alloc_zeroed(0, unsafe { process::account(p) })?;
    if let Err(e) = process::map_page(p, va, frame.pa(), Attrs::USER_DATA) {
        // SAFETY: as above; no table maps the frame, since the map failed.
        unsafe { phys::free(frame, process::account(p)) };
        return Err(e);
    }
    // SAFETY: as above; only the fields are written.
    unsafe {
        (*t.as_ptr()).buffer = Some(Buffer { va, frame });
        (*t.as_ptr()).regs.tpidrro = va as u64;
    }
    Ok(())
}

/// Gives the message buffer's frame back, if the thread has one, and
/// refunds it to the process (phys::free): its page is unmapped first, with
/// its TLB entry, while the process's space lives; otherwise the page went
/// with the space. The handles of a request the thread made go with it,
/// and what a long call it was making held, each released at `cause`
/// (`drop_transit`, `drop_long`, spec 6.1, 7.7).
///
/// # Safety
/// `t` is alive, waits in no queue, and does not run at EL0 again with its
/// buffer.
pub unsafe fn drop_buffer(t: NonNull<Thread>, cause: u8) {
    // SAFETY: the caller's promise; only the fields are touched, since the
    // thread may be released from its process's table meanwhile.
    let (buffer, p) = unsafe {
        drop_transit(t, cause);
        drop_long(t, cause);
        ((*t.as_ptr()).buffer.take(), (*t.as_ptr()).process)
    };
    let Some(Buffer { va, frame }) = buffer else {
        return;
    };
    // A copy of a message that another CPU is making outside OBJ reads or
    // writes the frame: it ends in the time of 960 bytes, and needs no lock.
    // SAFETY: the caller's promise; the counter is atomic.
    while unsafe { (*t.as_ptr()).numbers.copying.load(Ordering::Acquire) } != 0 {
        core::hint::spin_loop();
    }
    let unmapped = process::unmap_page(p, va);
    assert!(
        unmapped.is_none_or(|pa| pa == frame.pa()),
        "a message buffer's page mapped another frame"
    );
    // SAFETY: the thread holds its process, whose buffers go no later than
    // its stage Buffers, before its stage Quota; the page and its TLB
    // entry went just now, or with the space and its ASID.
    unsafe { phys::free(frame, process::account(p)) };
}

/// The page of the message buffer of `t`, which the caller holds, while
/// the thread has one (spec 6.2).
pub fn buffer_page(t: NonNull<Thread>) -> Option<usize> {
    // SAFETY: the caller holds the thread; only the field is read.
    unsafe { (*t.as_ptr()).buffer.as_ref() }.map(|b| b.va)
}

/// The message buffer of `t`, which the caller holds, in the linear map.
pub fn buffer_bytes(t: NonNull<Thread>) -> Option<*mut u8> {
    // SAFETY: the caller holds the thread; only the field is read.
    let buffer = unsafe { (*t.as_ptr()).buffer.as_ref() }?;
    Some(phys::linear(buffer.frame.pa()))
}

/// Reads `words` from byte `offset` of the message buffer of `t`, which
/// has one, as `write_words` writes them.
pub fn read_words(t: NonNull<Thread>, offset: usize, words: &mut [u64]) {
    // SAFETY: the caller holds the thread; only the field is borrowed.
    let Some(buffer) = (unsafe { &(*t.as_ptr()).buffer }) else {
        unreachable!("a thread that makes calls has its buffer");
    };
    for (i, word) in words.iter_mut().enumerate() {
        *word = buffer.frame.word(offset + 8 * i);
    }
}

/// Restore only the current EL0 context from a retained, fixed buffer area.
/// All context validation precedes changes; split fields avoid aliasing the buffer.
pub fn restore_upcall(mut thread: NonNull<Thread>) -> Result<(), Error> {
    // SAFETY: the current thread is held by the scheduler. The fields
    // `can_return` reads (depth, deferred, masked, entering) are written
    // only by the thread itself, so the read needs no lock; `returned`
    // writes under it.
    let t = unsafe { thread.as_mut() };
    if !t.upcall.can_return() {
        return Err(Error::BadState);
    }
    let buffer = t.buffer.as_ref().ok_or(Error::BadState)?;
    let word = |index| buffer.frame.word(abi::UPCALL_CONTEXT_OFFSET + index * 8);
    let sp = word(31);
    let pc = word(32);
    let flags = word(33);
    kcore::upcall::validate_context(pc, sp, flags, user::user_pstate(), word(35), t.regs.tpidrro)?;
    for index in 0..31 {
        t.regs.x[index] = word(index);
    }
    t.regs.sp = sp;
    t.regs.elr = pc;
    t.regs.spsr = flags;
    t.regs.tpidr = word(34);
    for index in 0..32 {
        t.fp.v[index] = u128::from(word(36 + index * 2)) | (u128::from(word(37 + index * 2)) << 64);
    }
    t.fp.fpcr = word(100);
    t.fp.fpsr = word(101);
    user::load_fp(&t.fp);
    t.upcall.returned().expect("validated upcall return");
    Ok(())
}

/// Copies bytes `range` of the message buffer of `from` to the same
/// offsets of that of `to` (spec 6.2): bytes 64 up to the length of a
/// message, at most 960, frame to frame through the linear map; the kernel
/// reads no table of a program. A thread that sends, receives or answers
/// has its buffer until it ends.
///
/// # Safety
/// `to` and `from` are alive and differ, and nothing else borrows their
/// buffers.
pub unsafe fn copy_message(to: NonNull<Thread>, from: NonNull<Thread>, range: Range<usize>) {
    // The bytes of a message go between two buffers that no link reaches
    // and that no thread touches meanwhile, so the copy runs outside OBJ
    // (`copy_later`).
    crate::obj::assert_not_held();
    // SAFETY: the caller's promise; the two buffers are two objects.
    let (to, from) = unsafe { (&mut (*to.as_ptr()).buffer, &(*from.as_ptr()).buffer) };
    let (Some(to), Some(from)) = (to.as_mut(), from.as_ref()) else {
        unreachable!("a thread that takes part in a message has its buffer");
    };
    to.frame.copy_from(&from.frame, range);
}

/// The copy of the bytes of a message that `deliver` began inside a section,
/// to be made outside it (`flush_copy`): up to 960 bytes. Zeros are none.
pub struct PendingCopy {
    to: Option<NonNull<Thread>>,
    from: Option<NonNull<Thread>>,
    start: usize,
    end: usize,
}

impl PendingCopy {
    pub const fn new() -> Self {
        Self {
            to: None,
            from: None,
            start: 0,
            end: 0,
        }
    }
}

/// Asks for the copy of bytes `range` of `from`'s message buffer into `to`'s,
/// to be made when the call leaves its section under OBJ (`flush_copy`): the
/// threads are not woken to run before the call ends, and nothing runs
/// between. Outside a section the copy is made at once (the kernel tests call
/// the channel functions that way).
///
/// # Safety
/// As for `copy_message`; the threads stay alive and in place until
/// `flush_copy`, which the call that delivers makes before it ends.
pub unsafe fn copy_later(to: NonNull<Thread>, from: NonNull<Thread>, range: Range<usize>) {
    if !crate::obj::held() {
        // SAFETY: the caller's promise.
        return unsafe { copy_message(to, from, range) };
    }
    // SAFETY: the caller's promise; the counters are atomic. A teardown that
    // frees a buffer waits for them (`drop_buffer`).
    unsafe {
        (*to.as_ptr())
            .numbers
            .copying
            .fetch_add(1, Ordering::Relaxed);
        (*from.as_ptr())
            .numbers
            .copying
            .fetch_add(1, Ordering::Relaxed);
    }
    crate::local::local()
        .deferred
        .fetch_or(crate::local::COPY, Ordering::Relaxed);
    let mut pending = crate::local::local().copy.lock();
    assert!(pending.to.is_none(), "a message copy waits for another");
    *pending = PendingCopy {
        to: Some(to),
        from: Some(from),
        start: range.start,
        end: range.end,
    };
}

/// Waits until the copies of messages to or from the buffer of `t` are made
/// (`copy_later`): the CPU that makes them holds no lock and needs nothing
/// of this one.
pub fn wait_copies(t: NonNull<Thread>) {
    // SAFETY: the caller holds the thread; the counter is atomic.
    while unsafe { (*t.as_ptr()).numbers.copying.load(Ordering::Acquire) } != 0 {
        core::hint::spin_loop();
    }
}

/// Whether a copy of a message to or from the buffer of `t` is not yet made.
pub fn copy_pending(t: NonNull<Thread>) -> bool {
    // SAFETY: the caller holds the thread; the counter is atomic.
    unsafe { (*t.as_ptr()).numbers.copying.load(Ordering::Acquire) != 0 }
}

/// Marks a copy of the buffer of `t` as not yet made, or as made (the kernel
/// tests of a drain that meets a woken thread ahead of its copy).
#[cfg(feature = "ktest")]
pub fn pretend_copy(t: NonNull<Thread>, pending: bool) {
    // SAFETY: the caller holds the thread; the counter is atomic.
    unsafe {
        (*t.as_ptr())
            .numbers
            .copying
            .store(u8::from(pending), Ordering::Release)
    }
}

/// Makes the copy that `copy_later` left, outside OBJ: each call that
/// delivers a message ends with it, and so does the way into a thread that
/// the delivery made ready.
#[inline(always)]
pub fn flush_copy() {
    if crate::local::local().deferred.load(Ordering::Relaxed) != 0 {
        flush_deferred();
    }
}

/// Whether a copy waits on this CPU (the kernel tests tell a copy made by
/// the call itself from one made at the end of `dispatch`).
#[cfg(feature = "ktest")]
pub fn copy_waits() -> bool {
    crate::local::local().deferred.load(Ordering::Relaxed) & crate::local::COPY != 0
}

/// The copy that waits, then the commands that the call posted: a thread
/// of another CPU reads the message once it is woken, so the commands go
/// out after the copy (cmd.rs).
#[inline(never)]
fn flush_deferred() {
    flush_copy_now();
    crate::cmd::flush();
}

fn flush_copy_now() {
    crate::local::local()
        .deferred
        .fetch_and(!crate::local::COPY, Ordering::Relaxed);
    let PendingCopy {
        to: Some(to),
        from: Some(from),
        start,
        end,
    } = core::mem::replace(&mut *crate::local::local().copy.lock(), PendingCopy::new())
    else {
        return;
    };
    // SAFETY: `copy_later`'s promise.
    unsafe {
        copy_message(to, from, start..end);
        #[cfg(feature = "stamps-detail")]
        {
            const _: () = ::core::assert!(THREADS <= 1024 && abi::MESSAGE_MAX - 64 <= 1023);
            // The number in the live table can change after release of OBJ.
            #[cfg(not(feature = "break-detail-copy-live-index"))]
            let read = |t: NonNull<Thread>| {
                kcore::upcall::State::stamp_index(&raw const (*t.as_ptr()).upcall)
            };
            #[cfg(feature = "break-detail-copy-live-index")]
            let read = |t: NonNull<Thread>| (*t.as_ptr()).numbers.index;
            let (receiver, sender) = (read(to), read(from));
            if receiver != NONE && sender != NONE {
                let key = u32::from(receiver)
                    | (u32::from(sender) << 10)
                    | (((end - start) as u32) << 20);
                crate::stamps::detail(crate::arch::timer::now_unordered(), abi::STAMP_COPY, key);
            }
        }
        (*to.as_ptr())
            .numbers
            .copying
            .fetch_sub(1, Ordering::Release);
        (*from.as_ptr())
            .numbers
            .copying
            .fetch_sub(1, Ordering::Release);
    }
}

/// The word at byte `offset` of the message buffer of `t` (the kernel tests
/// look at what a copy left there).
#[cfg(feature = "ktest")]
pub fn buffer_word(t: NonNull<Thread>, offset: usize) -> u64 {
    // SAFETY: the caller holds the thread, which does not run; only the
    // field is borrowed.
    let Some(buffer) = (unsafe { &(*t.as_ptr()).buffer }) else {
        unreachable!("a thread that takes part in a message has its buffer");
    };
    buffer.frame.word(offset)
}

/// Writes `words` into the message buffer of `t` from byte `offset` on
/// (spec 6.2, 11): the records object_info LOG takes, through the linear
/// map; the kernel reads no table of a program. A thread that makes calls
/// has its buffer until it ends. Panics past the end of the buffer.
pub fn write_words(t: NonNull<Thread>, offset: usize, words: &[u64]) {
    // SAFETY: the caller holds the thread, which makes the call; only the
    // field is borrowed.
    let Some(buffer) = (unsafe { &mut (*t.as_ptr()).buffer }) else {
        unreachable!("a thread that makes calls has its buffer");
    };
    buffer.frame.write_words(offset, words);
}

/// Puts `moving`, the handles of a message of `t` that just left its
/// process's table (process::take_handles), on their way in `t`
/// (Thread::transit, spec 6.1). The field is empty: the handles of the
/// thread's last message went into a table (`take_transit`) or were
/// released (`drop_transit`). A field that is not empty stops the kernel,
/// since handles written over would keep their references for ever.
///
/// # Safety
/// `t` is alive, and nothing else borrows the field.
pub unsafe fn set_transit(t: NonNull<Thread>, moving: Moving) {
    // SAFETY: the caller's promise; only the field is touched.
    let transit = unsafe { &mut (*t.as_ptr()).transit };
    assert!(
        transit.iter().all(Option::is_none),
        "handles on their way are written over"
    );
    *transit = moving;
}

/// The handles on their way in `t` (Thread::transit), which leave it empty
/// for the table of the thread their message comes to (channel::deliver).
///
/// # Safety
/// `t` is alive, and nothing else borrows the field.
pub unsafe fn take_transit(t: NonNull<Thread>) -> Moving {
    // SAFETY: the caller's promise; only the field is touched.
    let transit = unsafe { &mut (*t.as_ptr()).transit };
    core::mem::replace(transit, [None; MESSAGE_HANDLES])
}

/// Whether a request of `t` has handles on their way; the first place
/// is taken whenever any is.
///
/// # Safety
/// `t` is alive.
pub unsafe fn in_transit(t: NonNull<Thread>) -> bool {
    // SAFETY: the caller's promise; only the field is read.
    unsafe { (*t.as_ptr()).transit[0].is_some() }
}

/// The handles on their way in `t` (Thread::transit), which no table took,
/// go, each released at `cause` as a closed handle is (spec 6.1): returns
/// how many. O(1): at most abi::MESSAGE_HANDLES.
///
/// # Safety
/// `t` is alive, waits in no queue, and does not run meanwhile.
pub unsafe fn drop_transit(t: NonNull<Thread>, cause: u8) -> usize {
    // SAFETY: the caller's promise; only the field is touched.
    let transit = unsafe { &mut (*t.as_ptr()).transit };
    if transit[0].is_none() {
        return 0;
    }
    let moving = core::mem::replace(transit, [None; MESSAGE_HANDLES]);
    let n = moving.iter().flatten().count();
    // SAFETY: the references were the handles', which left the table.
    unsafe { object::release_moving(moving, cause) };
    n
}

/// The handles on their way with a request of `t` and the long call it
/// is making, one each: the units of work they add to a portion of the
/// stage Buffers (spec 7.7).
pub fn held(t: NonNull<Thread>) -> usize {
    // SAFETY: the caller holds the thread; only the fields are read.
    let (transit, long) = unsafe { (&(*t.as_ptr()).transit, (*t.as_ptr()).long) };
    transit.iter().flatten().count() + usize::from(long.is_some())
}

/// The long call `t` is making, if any (spec 7.7).
pub fn long(t: NonNull<Thread>) -> Option<Long> {
    // SAFETY: the caller holds the thread; only the field is read.
    unsafe { (*t.as_ptr()).long }
}

/// `t`, the running thread, which makes no long call, begins `long`: the
/// next entries of its `svc` go on with it (syscall::dispatch) until
/// `end_long` (spec 7.7).
pub fn begin_long(t: NonNull<Thread>, long: Long) {
    // SAFETY: the running thread is alive; only the field is touched.
    let field = unsafe { &mut (*t.as_ptr()).long };
    assert!(field.is_none(), "a thread begins a second long call");
    *field = Some(long);
}

/// The long call of `t`, the running thread, came one portion further:
/// `long` takes the place of what the thread held (`begin_long`).
pub fn update_long(t: NonNull<Thread>, long: Long) {
    // SAFETY: the running thread is alive; only the field is touched.
    let field = unsafe { &mut (*t.as_ptr()).long };
    assert!(field.is_some(), "a thread goes on with no long call");
    *field = Some(long);
}

/// The long call of `t`, the running thread, ended in its last portion:
/// what it held is the caller's (spec 7.7).
pub fn end_long(t: NonNull<Thread>) -> Option<Long> {
    // SAFETY: the running thread is alive; only the field is touched.
    unsafe { (*t.as_ptr()).long.take() }
}

/// The long call of `t` stops for good (spec 7.7): what it held goes at
/// `cause`, the object of a mem_create, or what a change of a mapping did
/// so far stays in its entry and the rest of its prepaid tables goes back
/// (process::abandon_change), and then its reference to the target process,
/// or the child of a process_create that did not hand it out. O(1).
///
/// # Safety
/// `t` is alive, and nothing uses what its call held afterwards.
pub unsafe fn drop_long(t: NonNull<Thread>, cause: u8) {
    // SAFETY: the caller's promise; only the field is touched.
    match unsafe { (*t.as_ptr()).long.take() } {
        Some(Long::Create(m)) => {
            // SAFETY: the call held the object's reference, which goes.
            unsafe { memory::release(m, cause) };
        }
        Some(Long::Change(on)) => {
            // SAFETY: nothing uses the call afterwards, and its reference to
            // the process goes last.
            unsafe {
                process::abandon_change(on, cause);
                process::release(on.target, cause);
            }
        }
        Some(Long::Spawn(child)) => {
            // SAFETY: the call held the reference to the child, which was
            // made for it and not handed out: it hears of nothing and goes,
            // at the thread's level.
            unsafe {
                process::unset_exit(child, cause);
                process::release(child, cause);
            }
        }
        Some(Long::Quiet { .. }) => crate::qsbr::end_wait(),
        // The reply was made, and the receive goes with the thread's end.
        Some(Long::Receive(_) | Long::Pass { .. } | Long::DebugWrite { .. }) => {}
        // SAFETY: the call held the object's reference, which goes.
        Some(Long::DebugPatch { copy, .. }) => unsafe { memory::release(copy, cause) },
        Some(Long::DebugStop { session, .. }) => {
            crate::qsbr::end_wait_in();
            // SAFETY: the call held a reference to the session, which goes.
            unsafe { crate::debug::unref(session, cause) };
        }
        Some(Long::Commit {
            object,
            next,
            end,
            skipped,
            ..
        }) => {
            // SAFETY: the call held the object's reference, which goes with
            // the charge of the pages it did not reach and of those that
            // had their frames.
            unsafe {
                process::refund(
                    memory::payer(object),
                    u64::from(end - next + skipped) * kcore::PAGE_SIZE,
                );
                memory::release(object, cause);
            }
        }
        None => {}
    }
}

/// The values of the `n` handles a message of `t` carries, which its
/// program put in its message buffer (abi::msgbuf::HANDLES, spec 6.2): read
/// once, before any check. A thread that sends or answers with handles has
/// its buffer until it ends.
pub fn handle_values(t: NonNull<Thread>, n: usize) -> [u64; MESSAGE_HANDLES] {
    // SAFETY: the caller holds the thread; only the field is borrowed.
    let Some(buffer) = (unsafe { &(*t.as_ptr()).buffer }) else {
        unreachable!("a thread that takes part in a message has its buffer");
    };
    let mut values = [0; MESSAGE_HANDLES];
    for (i, v) in values.iter_mut().enumerate().take(n) {
        *v = buffer.frame.word(msgbuf::HANDLES + 8 * i);
    }
    values
}

/// Writes the handles a message brought to `t`, their values and info
/// words (process::put_handles), into its message buffer at
/// abi::msgbuf::HANDLES and INFO (spec 6.2); the rest of both stays.
///
/// # Safety
/// `t` is alive, and nothing else borrows its buffer.
pub unsafe fn write_handles(t: NonNull<Thread>, handles: &[(u64, u64)]) {
    // SAFETY: the caller's promise.
    let Some(buffer) = (unsafe { &mut (*t.as_ptr()).buffer }) else {
        unreachable!("a thread that takes part in a message has its buffer");
    };
    for (i, &(value, info)) in handles.iter().enumerate() {
        buffer.frame.set_word(msgbuf::HANDLES + 8 * i, value);
        buffer.frame.set_word(msgbuf::INFO + 8 * i, info);
    }
}

/// A stopped thread becomes ready (thread_start, and the kernel for
/// init's first thread): the tail of its level with a new quantum, and a
/// started thread of its process from now on. BAD_STATE when its process
/// has ended or the thread started before.
pub fn start(t: NonNull<Thread>) -> Result<(), Error> {
    // SAFETY: the caller holds a reference to the thread.
    let p = unsafe { t.as_ref() }.process;
    process::check_alive(p)?;
    sched::start(t)?;
    process::thread_started(p).expect("a live process takes a thread");
    Ok(())
}

/// `start` at a time given, for the kernel tests that keep their own clock.
#[cfg(feature = "ktest")]
pub fn start_at(t: NonNull<Thread>, now: u64) -> Result<(), Error> {
    // SAFETY: the caller holds a reference to the thread.
    let p = unsafe { t.as_ref() }.process;
    process::check_alive(p)?;
    sched::start_at(t, now)?;
    process::thread_started(p).expect("a live process takes a thread");
    Ok(())
}

/// thread_exit: the running thread `t` ends. Its buffer goes, it leaves
/// the scheduler, with the kernel's reference, and its process's list of
/// threads that have not ended; as the last started thread of its process
/// it ends the process. What that releases is queued for cleanup at the
/// thread's priority. A thread with an exit channel whose exit did not end
/// its process posts bit 0 there at its priority, once it left the
/// scheduler: from then on its stack is free (spec 6.5). O(1). The caller
/// leaves through sched::resume: `t` may be queued for cleanup.
///
/// # Safety
/// `t` is the running thread, and the caller does not use it afterwards.
pub unsafe fn exit(t: NonNull<Thread>) {
    // SAFETY: the running thread is alive and holds its process until its
    // portion of cleanup, which comes after this call.
    let (p, cause) = unsafe { (t.as_ref().process, t.as_ref().cleanup_level()) };
    // SAFETY: the thread never runs at EL0 again, and the caller hands it
    // over; its reference keeps the process.
    unsafe {
        // A thread with an exit source keeps a reference of its own over
        // the post: the kernel's goes with sched::exit, and when no handle
        // is left the post would hold a thread nothing refers to.
        let heard = (*t.as_ptr()).exit.is_some();
        if heard {
            retain(t);
        }
        // A debugger hears of the end of the thread that ran alone, when the
        // process lives on; its number goes with `sched::exit`.
        let number = u64::from(number(t));
        drop_buffer(t, cause);
        sched::exit(t, cause);
        process::remove_thread(p, t);
        let ended = process::thread_exited(p, cause);
        if !ended {
            crate::debug::thread_ended(p, number, cause);
        }
        // PEER_CLOSED: nothing is posted (spec 6.5). A queued slot holds the
        // thread from now on.
        if !ended && let Some(source) = (*t.as_ptr()).exit.as_mut() {
            let _ = Source::post(NonNull::from(source), EXIT_BITS, cause);
        }
        if heard {
            // The last reference queues the thread, which ended, for cleanup.
            release(t, cause);
        }
    }
}

/// Whether `t` waits in send, in receive or for a reply (spec 6.1), read
/// under OBJ: the stage Threads counts its work by it.
pub fn waits(t: NonNull<Thread>) -> bool {
    // SAFETY: the caller holds the thread, or its process's list does;
    // only the field is read.
    sched::locked(|_| unsafe { (*t.as_ptr()).waits.is_some() })
}

/// The count of references to `thread`, through the raw pointer.
///
/// # Safety
/// `thread` is alive, and nothing else borrows the count.
#[must_use]
unsafe fn refs<'a>(thread: NonNull<Thread>) -> &'a mut Refs {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { &mut (*thread.as_ptr()).refs }
}

/// Adds a reference to a live thread (Refs::retain).
pub fn retain(thread: NonNull<Thread>) {
    // SAFETY: the caller holds a reference, so the thread is alive.
    unsafe { refs(thread) }.retain();
}

/// Drops a reference; the last one queues the thread for cleanup at
/// `cause`, the level of the cleanup this release starts (spec 7.7).
///
/// # Safety
/// The reference is the caller's, and the caller does not use it afterwards.
pub unsafe fn release(thread: NonNull<Thread>, cause: u8) {
    // SAFETY: the caller's reference keeps the thread alive until here.
    if !unsafe { refs(thread) }.release() {
        return;
    }
    // SAFETY: as above; only the scheduler's part is read.
    let state = unsafe { thread.as_ref() }.sched.state();
    assert!(
        matches!(state, State::Stopped | State::Dead),
        "a thread the scheduler holds lost its last reference"
    );
    // SAFETY: that was the last reference: nothing reaches the thread
    // until its portion, and the pool keeps it in place.
    unsafe {
        let item = NonNull::new_unchecked(&raw mut (*thread.as_ptr()).cleanup);
        cleanup::enqueue(item, Object::Thread(thread), cause);
    }
}

/// Bit 63 of `Thread::user_ticks`: the thread is at EL0, and the low bits
/// hold the ticks it ran there less the counter when the stretch began, so
/// that a reader on another CPU adds its own counter (`user_ticks`).
const AT_EL0: u64 = 1 << 63;

/// The thread leaves the kernel for EL0 at `now`: its stretch there
/// starts (`user_ran` ends it). One store, so that another CPU never reads
/// half of the change.
#[inline(always)]
fn user_resumes(thread: &Thread, now: u64) {
    #[cfg(feature = "smp-measure")]
    crate::smpm::resumed(now);
    let ticks = &thread.user_ticks;
    ticks.store(
        ticks.load(Ordering::Relaxed).wrapping_sub(now) | AT_EL0,
        Ordering::Relaxed,
    );
}

/// An entry from EL0 at `now` ends the stretch the thread ran there. Runs
/// on the CPU the thread ran on, with interrupts masked.
#[inline(always)]
pub fn user_ran(thread: NonNull<Thread>, now: u64) {
    #[cfg(feature = "smp-measure")]
    crate::smpm::entered(now);
    // SAFETY: the running thread is alive; only this CPU writes the field.
    let ticks = &unsafe { &*thread.as_ptr() }.user_ticks;
    // The word holds the ticks of the earlier stretches less the counter at
    // this stretch's start. Those ticks are fewer than the counter then
    // was, so the word is negative with bit 63 set, and adding `now` gives
    // the ticks with bit 63 clear again: no mask is needed.
    ticks.store(
        ticks.load(Ordering::Relaxed).wrapping_add(now),
        Ordering::Relaxed,
    );
}

/// The break `break-yield-split`: `ticks` that `thread` spent in the kernel
/// count as its own. The caller is the CPU the thread entered on.
#[cfg(feature = "break-yield-split")]
pub fn count_as_user(thread: NonNull<Thread>, ticks: u64) {
    // SAFETY: the thread is alive; it has not returned to EL0 since its entry.
    let word = &unsafe { &*thread.as_ptr() }.user_ticks;
    word.store(
        word.load(Ordering::Relaxed).wrapping_add(ticks),
        Ordering::Relaxed,
    );
}

/// The ticks `thread` has spent at EL0 at `now`, the stretch it is in
/// included: any CPU may ask.
pub fn user_ticks(thread: &Thread, now: u64) -> u64 {
    let w = thread.user_ticks.load(Ordering::Relaxed);
    if w & AT_EL0 != 0 {
        w.wrapping_add(now) & !AT_EL0
    } else {
        w
    }
}

/// object_info THREAD_STATE of `thread`, which the caller holds (spec 11):
/// its state, with what it waits for, its base and effective priorities
/// and its policy, read under OBJ, since the scheduler and
/// the channels change them there. O(1).
/// The ticks the thread has run, the stint it is in now included, come
/// with it (x5), those of them it spent in the kernel (x6), and the times a
/// higher level took it off the CPU while it was ready (x7).
pub fn info(thread: NonNull<Thread>) -> (ThreadInfo, u64, u64, u64) {
    let now = crate::arch::timer::now();
    sched::locked(|_| {
        // SAFETY: the caller holds a reference to the thread; only its
        // fields are read.
        let t = unsafe { thread.as_ref() };
        let state = match t.sched.state() {
            State::Stopped => ThreadState::Stopped,
            State::Ready => ThreadState::Ready,
            State::Running => ThreadState::Running,
            // A section on another CPU took the thread out of its queue
            // (`waits` is empty) and posted the wake command; the state
            // changes to Ready when the CPU of the thread serves it.
            State::Waiting => match t.waits {
                None => ThreadState::Ready,
                Some(Wait::Receive(_)) => ThreadState::Receiving,
                Some(Wait::Send(_)) => ThreadState::Sending,
                Some(Wait::Reply(_)) => ThreadState::AwaitingReply,
            },
            State::Dead => ThreadState::Ended,
            State::Parked => ThreadState::Parked,
        };
        let info = ThreadInfo {
            state,
            base: t.sched.base(),
            priority: t.sched.priority(),
            policy: Some(t.sched.policy()),
        };
        let ran = t.sched.ran_at(now);
        (
            info,
            ran,
            ran.saturating_sub(user_ticks(t, now)),
            u64::from(t.sched.preempts()),
        )
    })
}

/// object_info THREAD_PLACE of `thread`, which the caller holds (spec 11): where it stands and
/// what its CPU does. The state and the command flags are one read under `OBJ`
/// (they change only there);
/// the words of the CPU and the count of the queues (x8) are read after the section, with no lock
/// (`OBJ` does not guard the rings), and agree with the state only roughly: a count of 0 proves
/// the thread is not queued, a larger one does not prove it is. O(MAX_CPUS), for the count.
pub fn place(thread: NonNull<Thread>) -> abi::ThreadPlace {
    let (state, cmds, cpu) = sched::locked(|_| {
        // SAFETY: the caller holds a reference to the thread; only its fields are read.
        let t = unsafe { thread.as_ref() };
        let cmds = crate::cmd::flags_of(thread);
        let state = match t.sched.state() {
            State::Stopped => abi::PlaceState::Stopped,
            State::Ready => abi::PlaceState::Ready,
            State::Running => abi::PlaceState::Running,
            // The wait ended on another CPU and the command to this one is on its way (4), or
            // its CPU took the flags and has not finished serving them (5): see `info`.
            State::Waiting if t.waits.is_some() => abi::PlaceState::Waiting,
            State::Waiting if cmds != 0 => abi::PlaceState::WakeStanding,
            State::Waiting => abi::PlaceState::WakeTaken,
            State::Dead => abi::PlaceState::Ended,
            State::Parked => abi::PlaceState::Parked,
        };
        (state, cmds, cpu_of(thread))
    });
    let (level, drained, stint, bits) = sched::cpu_place(cpu);
    abi::ThreadPlace {
        cpu: cpu as u64,
        state: Some(state),
        cmds: u64::from(cmds),
        level: u64::from(level),
        cpu_flags: bits,
        drained_ticks: drained,
        stint_ticks: stint,
        queued: crate::cmd::queued_to(cpu),
    }
}

/// The portion of a thread nobody refers to (cleanup): its buffer goes with
/// the handles of a request it made, released at `level`, the budget it took
/// before it started goes, its number goes
/// back to the system table with its count if it never started (spec 6.1),
/// it leaves its process's list if it is still there, its slot
/// goes back to its process's pool, and then its reference to its process,
/// queued at `level` if it was the last. When the thread ran last, no
/// thread ran after it.
///
/// # Safety
/// No reference to `thread` is left, and it is in no queue.
pub unsafe fn clean(thread: NonNull<Thread>, level: u8) {
    // SAFETY: the caller's promise.
    let process = unsafe { thread.as_ref() }.process;
    if current() == Some(thread) {
        user::clear_current();
    }
    // SAFETY: nothing uses the thread afterwards, and it leaves its
    // process's list before its slot goes.
    unsafe {
        drop_buffer(thread, level);
        // A thread that never started and had a budget bound keeps it until
        // now: the scheduler never let it go (`sched::exit` drops the budget
        // of the others).
        if let Some(server) = (*thread.as_ptr()).sched.server() {
            crate::budget::unbound(server, level);
        }
        sched::locked(|k| give_number(thread, k.tokens));
        process::remove_thread(process, thread);
        // Its slot is in no queue: a queued slot holds the thread.
        if let Some(source) = (*thread.as_ptr()).exit.as_mut() {
            source.detach(level);
        }
        process::paid_free(process, thread);
        LIVE.gone(thread);
    }
    // SAFETY: the thread's reference to its process goes with it.
    unsafe { process::release(process, level) };
}

// The poison of a thread that went (Live::gone) reaches its count.
const _: () = ::core::assert!(core::mem::offset_of!(Thread, refs) >= 8);

/// The thread whose registers, FP registers and address space are live:
/// the running one, or while the kernel idles the one that ran last.
pub fn current() -> Option<NonNull<Thread>> {
    NonNull::new(user::current().cast())
}

/// Whether the long field of a thread holds a call. A PASS is none: the
/// handler may enter before the fault comes back. Out of line, so that the
/// path of every thread with an empty field is one test.
#[cold]
#[inline(never)]
fn is_call(long: &Option<Long>) -> bool {
    !matches!(long, Some(Long::Pass { .. }))
}

/// The entry of the thread's handler, if one comes now: the entry address
/// and the stack pointer it starts with. The state of the entry is the
/// thread's own, changed by the CPU that runs it with no lock (syscall::upcall).
#[inline(always)]
fn prepare_entry(thread: &mut Thread) -> Option<(u64, u64)> {
    let long = &thread.long;
    let long = || long.is_some() && is_call(long);
    thread
        .upcall
        .prepare(thread.regs.elr, thread.regs.spsr, thread.regs.sp, long)
        .map(|entry| (entry, thread.upcall.entry_sp(thread.regs.sp)))
}

/// How long the code an entry interrupted runs, in its own time at EL0,
/// before the request that waits at the return of that entry enters again.
const ENTRY_DELAY_NS: u64 = if cfg!(feature = "break-entry-no-window") {
    0
} else {
    5_000
};

/// Whether this way to EL0 lets the interrupted code run first
/// (`upcall::State::skip_entry`), and if so the ticks to interrupt it after.
/// The thread is in the kernel, so `user_ticks` needs no counter. A counter
/// above 3.2 GHz would pass the bound of `skip_entry`: its time is shorter.
#[inline(always)]
fn skips_entry(thread: &mut Thread) -> Option<u16> {
    let ran = user_ticks(thread, 0);
    let span = || {
        let ticks = crate::arch::timer::clock().ns_to_ticks(ENTRY_DELAY_NS);
        ticks.min(u64::from(i16::MAX as u16)) as u16
    };
    let long = &thread.long;
    let long = || long.is_some() && is_call(long);
    thread.upcall.skip_entry(ran, span, long)
}

/// `run` for a call that holds a section: the section ends, the bytes of the
/// message the call delivered go between the buffers, and `next` runs.
pub fn run_from(section: crate::obj::Section, next: NonNull<Thread>) -> ! {
    drop(section);
    flush_copy();
    run(next)
}

/// Runs `next` at EL0. A switch from another thread saves that one's FP
/// and SIMD registers and loads next's; TTBR0 goes to next's address space
/// unless it holds it already; then the kernel returns to EL0 with next's
/// registers. Never returns: the kernel stack starts over at the next
/// entry, and no value on the caller's stack is ever dropped, so the caller
/// holds none with a `Drop`: no lock guard, `AddressSpace` or the like.
pub fn run(next: NonNull<Thread>) -> ! {
    // A section on the stack would stay open for good.
    crate::obj::assert_not_held();
    // SAFETY: `next` is alive and holds its process; only the field is read.
    let mut process = unsafe { next.as_ref().process };
    if process::park_if_suspended(next, process) {
        sched::resume();
    }
    let prev = current();
    #[cfg(feature = "trace")]
    if prev != Some(next) {
        crate::log::switch(index(next));
    }
    crate::stamps::run(next);
    // SAFETY: the running thread and `next` are alive, and so are their
    // processes; the kernel touches them one at a time.
    unsafe {
        if prev != Some(next) {
            if let Some(mut prev) = prev {
                user::save_fp(&mut prev.as_mut().fp);
            }
            user::load_fp(&next.as_ref().fp);
        }
        process.as_mut().activate();
        {
            let thread = &mut *next.as_ptr();
            // Neither the look nor the entry takes `OBJ`: the thread runs on
            // this CPU alone, so the state of its entry is this CPU's own
            // (syscall::upcall).
            if thread.upcall.is_pending() {
                if let Some(ticks) = skips_entry(thread) {
                    if !cfg!(feature = "break-entry-no-deadline") {
                        sched::interrupt_within(u64::from(ticks));
                    }
                } else if let Some((entry, sp)) = prepare_entry(thread) {
                    thread.regs.elr = entry;
                    thread.regs.sp = sp;
                    // The dispatcher starts a new control flow and leaves the
                    // interrupted indirect branch unfinished. Return restores the old BTYPE.
                    thread.regs.spsr &= !kcore::upcall::BRANCH_TYPE;
                }
            }
        }
        // The stretch of the thread at EL0 starts here, and the next entry
        // from EL0 ends it (`user_ran`): the way out of the kernel up to
        // this point is the kernel's.
        let now = crate::arch::timer::now_unordered();
        #[cfg(all(feature = "stamps-detail", not(feature = "break-detail-sys-out")))]
        {
            let pending = (*next.as_ptr()).stamp_call;
            if pending != 0 && (*next.as_ptr()).long.is_none() {
                (*next.as_ptr()).stamp_call = 0;
                let tick = if cfg!(feature = "break-detail-tick") {
                    0
                } else {
                    now
                };
                crate::stamps::detail(
                    tick,
                    abi::STAMP_SYS_OUT,
                    u32::from(index(next)) | ((pending - 1) << 16),
                );
            }
        }
        #[cfg(feature = "measure")]
        crate::obj::stretch_ends(now);
        // A stint that waited for this begins here (spec 8). No reference
        // to the thread is alive across the call: the scheduler takes its
        // node through the pointer.
        if next.as_ref().sched.stint_pending() {
            sched::stint_starts(next, now);
        }
        let thread = &mut *next.as_ptr();
        // For object_info THREAD_PLACE: the level at EL0 on every pass, the stint's start at a
        // change of thread or after the idle loop.
        crate::local::local()
            .place
            .runs(thread.priority(), now, prev != Some(next));
        user_resumes(thread, now);
        user::enter(next.as_ptr().cast())
    }
}

/// Threads whose slots have not gone back.
#[cfg(feature = "ktest")]
pub fn in_use() -> usize {
    LIVE.count()
}
