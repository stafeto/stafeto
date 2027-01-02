// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Scheduling of processes and threads (XSH 2.8.4, 2.9.4; spec 2, 3.5),
//! the priorities of mutexes, and the lending of a level to the holder of a
//! mutex.
//!
//! SCHED_OTHER and SCHED_RR are the kernel's round-robin policy and
//! SCHED_FIFO its FIFO policy. A priority of the last two runs from 1 to 32;
//! SCHED_OTHER has only 0 and stands at `levels::ORDINARY`, below every
//! priority of the other two, so that a thread of a real-time policy runs
//! before the threads that have none. The top level of the application threads
//! of a process is the level its record or its parent gave it (the layer keeps
//! the level above it); priority 32 stands there and the others are spread
//! over the levels below it, above SCHED_OTHER (`posix_thread::levels`). The main
//! thread moves to the level of its scheduling when the process starts.
//!
//! A thread's POSIX policy and priority are in its block (`sched`); its
//! base level follows from them (`base_level`). The level it runs at is the
//! highest of its base level, the level its waiters lend it and the ceiling
//! of the PTHREAD_PRIO_PROTECT mutexes it holds (`effective_level`); a
//! thread in a section of the layer stays at the ceiling of the process
//! meanwhile, and its section's end sets the level again.
//!
//! Lending (PTHREAD_PRIO_INHERIT): a thread that waits for a mutex enters
//! its level in its own block (`pi_level`), with the number of the holder
//! (`pi_owner`); the holder's `inherited` level is the highest of those of
//! the threads that wait for it. A holder that waits for another mutex lends
//! on, to a depth of 8; a cycle of holders is EDEADLK. One lock serializes
//! the changes. A holder that unlocks takes its waiters' levels off itself
//! before it wakes them, so that the highest of them runs at once. Every
//! change of a level is one `thread_set_priority`.

use crate::constants::*;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use posix_sync::{LayerLock, Woken};
use posix_thread::{Block, effective_level};
use rt::abi::Policy;
use rt::handle::{Handle, Thread};
use rt::sys;

pub const SCHED_OTHER: i32 = 0;
pub const SCHED_FIFO: i32 = 1;
pub const SCHED_RR: i32 = 2;
/// The sporadic server (XSH 2.8.4): defined for compilation; no thread takes it
/// in 0.5.0 (`refused`).
pub const SCHED_SPORADIC: i32 = posix_types::sporadic::SCHED_SPORADIC;
/// The least and the greatest priority of SCHED_FIFO and SCHED_RR.
pub const MIN_PRIORITY: i32 = 1;
pub const MAX_PRIORITY: i32 = 32;
/// How far the lending goes along a chain of holders that wait.
const CHAIN_DEPTH: usize = 8;

/// The level of the main thread when it started: the top of the levels of
/// the application threads of the process.
static TOP: AtomicU32 = AtomicU32::new(0);
/// The top came from the parent's start word (the process started below it).
static TOP_INHERITED: AtomicBool = AtomicBool::new(false);

/// The top is above what the ceiling of the process allows, as a top taken from
/// a parent is: it cuts the levels at one below the ceiling.
pub(crate) fn cut_top() {
    TOP_INHERITED.store(true, Ordering::Relaxed);
}

/// The main thread's level, once it is attached (`attach_resources`).
pub(crate) fn set_top(level: u8) {
    TOP.store(u32::from(level), Ordering::Relaxed);
}

fn top() -> Result<u8, i32> {
    match TOP.load(Ordering::Relaxed) {
        0 => Err(EIO),
        level => Ok(level as u8),
    }
}

/// The word of `sched` for `policy` and `priority`.
pub(crate) fn pack(policy: i32, priority: i32) -> u64 {
    policy as u64 & 0xFF | (priority as u64 & 0xFF) << 8
}

/// The policy and priority in a word of `sched`.
pub(crate) fn unpack(word: u64) -> (i32, i32) {
    ((word & 0xFF) as i32, (word >> 8 & 0xFF) as i32)
}

/// sched_get_priority_min and sched_get_priority_max: EINVAL for another
/// policy.
pub fn priority_range(policy: i32, max: bool) -> Result<i32, i32> {
    match policy {
        SCHED_OTHER => Ok(0),
        // The range of a defined policy, which no thread takes in 0.5.0.
        SCHED_FIFO | SCHED_RR | SCHED_SPORADIC => Ok(if max { MAX_PRIORITY } else { MIN_PRIORITY }),
        _ => Err(EINVAL),
    }
}

/// The error of a call that would give a thread SCHED_SPORADIC: the policy
/// is not supported at this run (posix_types::sporadic::refusal), for root and
/// for a user alike, before any check of privilege.
fn refused(call: posix_types::sporadic::Call, policy: i32) -> Result<(), i32> {
    match posix_types::sporadic::refusal(call, policy) {
        Some(errno) => Err(errno),
        None => Ok(()),
    }
}

/// The kernel policy of a POSIX policy.
fn kernel_policy(policy: i32) -> Policy {
    if policy == SCHED_FIFO {
        Policy::Fifo
    } else {
        Policy::RoundRobin
    }
}

/// The base level and the kernel policy of `policy` and `priority`: EINVAL
/// for a policy or priority out of range, EPERM for a level the process's
/// ceiling does not allow (`posix_thread::levels`).
pub(crate) fn level_of(policy: i32, priority: i32) -> Result<(u8, Policy), i32> {
    let ceiling = crate::ceiling().map_err(|_| EIO)?;
    let level = posix_thread::levels::level_for(
        policy,
        priority,
        top()?,
        ceiling,
        TOP_INHERITED.load(Ordering::Relaxed),
    )?;
    let kernel = if matches!(policy, SCHED_FIFO | SCHED_RR) {
        kernel_policy(policy)
    } else {
        Policy::RoundRobin
    };
    Ok((level, kernel))
}

/// The scheduling the next thread of the calling thread starts with (an
/// attribute object with PTHREAD_EXPLICIT_SCHED): checked here, so that
/// pthread_create can say EINVAL; a negative policy forgets it.
pub fn next_sched(policy: i32, priority: i32) -> Result<(), i32> {
    let block = crate::threads::own_block();
    if policy < 0 {
        block.next_sched.store(0, Ordering::Relaxed);
        return Ok(());
    }
    refused(posix_types::sporadic::Call::ThreadCreate, policy)?;
    level_of(policy, priority)?;
    if !permitted(
        unpack(block.sched.load(Ordering::Relaxed)),
        (policy, priority),
    ) {
        return Err(EPERM);
    }
    block
        .next_sched
        .store(1 << 63 | pack(policy, priority), Ordering::Relaxed);
    Ok(())
}

/// Whether the scheduling `word` names a policy of real time.
pub(crate) fn real_time(word: u64) -> bool {
    matches!(unpack(word).0, SCHED_FIFO | SCHED_RR | SCHED_SPORADIC)
}

/// Whether the next thread of the calling thread starts in a policy of real
/// time (an attribute object with PTHREAD_EXPLICIT_SCHED and SCHED_FIFO or
/// SCHED_RR, or the creator's own SCHED_FIFO or SCHED_RR when it takes the
/// creator's): its stack takes all its frames at once (kernel decision lazy,
/// 2026-12-21).
pub(crate) fn next_is_realtime() -> bool {
    let me = crate::threads::own_block();
    let next = me.next_sched.load(Ordering::Relaxed);
    // With no policy asked for in the attributes the thread takes its
    // creator's (PTHREAD_INHERIT_SCHED, `for_new_thread`).
    let word = if next >> 63 != 0 {
        next
    } else {
        me.sched.load(Ordering::Relaxed)
    };
    matches!(unpack(word).0, SCHED_FIFO | SCHED_RR)
}

/// The scheduling the thread being made takes: the creator's `sched`, or
/// what `next_sched` set once. Returns the word, the base level and the
/// kernel policy.
pub(crate) fn for_new_thread(creator: &Block) -> Result<(u64, u8, Policy), i32> {
    let next = creator.next_sched.swap(0, Ordering::Relaxed);
    if next >> 63 != 0 {
        let (policy, priority) = unpack(next);
        let (level, kernel) = level_of(policy, priority)?;
        return Ok((pack(policy, priority), level, kernel));
    }
    let base = creator.base_level.load(Ordering::Relaxed) as u8;
    let kernel =
        Policy::from_raw(creator.policy.load(Ordering::Relaxed)).unwrap_or(Policy::RoundRobin);
    Ok((creator.sched.load(Ordering::Relaxed), base, kernel))
}

/// Sets the level of the thread of `block` to the level it ought to run at
/// (its effective level), unless it is in a section of the layer, whose end
/// sets it. `tail` puts the thread at the tail of the new level. Only the first
/// call carries it: when a second look, or the set back to the ceiling,
/// replaces an ask of another CPU not yet served, the thread loses its place
/// at the tail; its level is right.
fn apply(block: &Block, native: &Handle<Thread>, tail: bool) {
    let mut tail = tail;
    posix_sync::settle_level(block, |level| {
        let policy =
            Policy::from_raw(block.policy.load(Ordering::Relaxed)).unwrap_or(Policy::RoundRobin);
        let _ = if core::mem::take(&mut tail) {
            sys::thread_set_priority_tail(native, level, policy)
        } else {
            sys::thread_set_priority(native, level, policy)
        };
    });
}

/// pthread_setschedparam and sched_setscheduler (`tail`), pthread_setschedprio
/// and sched_setparam: the policy (negative: the thread's) and priority of
/// the thread `id`. The thread goes to the tail of its level (`tail`) or by
/// the rules of pthread_setschedprio. Returns the old policy.
pub fn thread_set(id: u64, policy: i32, priority: i32, tail: bool) -> Result<i32, i32> {
    let own = crate::threads::thread_number() == id;
    crate::relibc::with_target(id, |block, native| {
        let (old_policy, _) = unpack(block.sched.load(Ordering::Relaxed));
        let policy = if policy < 0 { old_policy } else { policy };
        refused(posix_types::sporadic::Call::ThreadSetParam, policy)?;
        let (level, kernel) = level_of(policy, priority)?;
        if !permitted(
            unpack(block.sched.load(Ordering::Relaxed)),
            (policy, priority),
        ) {
            return Err(EPERM);
        }
        // A thread that goes to a policy of real time has no fault on its
        // path to the deadline: its stack takes the frames it has none for
        // first, and EAGAIN leaves its policy as it was.
        if matches!(policy, SCHED_FIFO | SCHED_RR) {
            crate::relibc::commit_stack(id)?;
        }
        block.sched.store(pack(policy, priority), Ordering::Relaxed);
        block.policy.store(kernel as u64, Ordering::Relaxed);
        if own {
            crate::threads::move_to(level, kernel, tail)?;
        } else {
            // At the ceiling from the write to the last look of `apply`: the
            // other thread may meanwhile hold a lock of the layer below the
            // ceiling, and waiters for it that spin at the ceiling would
            // keep both of them off their CPUs.
            let _raised = posix_sync::raise_section();
            block.base_level.store(u32::from(level), Ordering::Relaxed);
            apply(block, native, tail);
        }
        Ok(old_policy)
    })?
    .inspect(|_| {
        // The first thread of real time of a process of more than one thread
        // brings the routing thread with it.
        crate::relibc::ensure_router();
    })
}

/// The level a new process image starts at and the scheduling word its
/// main thread applies to itself, for `spec` (policy and priority) or the
/// caller's own scheduling for None (`posix_thread::levels::child_start`).
/// A SCHED_FIFO or SCHED_RR `spec` whose level is below the caller's top
/// starts the image, its loader among it, at that level and says so (the
/// process service then gives it the ceiling of that level plus one); the
/// word keeps the priority asked for and carries the caller's top (bits 16
/// to 23), which is the child's reference for the levels of its priorities.
/// A caller that itself started below its parent passes its top on, and a
/// plain spawn or exec of it starts at its own level. Any other plain spawn or
/// exec starts at the level its program gets, with the caller's top as its own. EINVAL for a policy or
/// priority out of range, EPERM for a rise the caller may not make.
pub(crate) fn for_child(spec: Option<(i32, i32)>) -> Result<(u8, u64), i32> {
    let block = crate::threads::own_block();
    let own = unpack(block.sched.load(Ordering::Relaxed));
    let (policy, priority) = spec.unwrap_or(own);
    refused(posix_types::sporadic::Call::Spawn, policy)?;
    if spec.is_some() && !permitted(own, (policy, priority)) {
        return Err(EPERM);
    }
    let ceiling = crate::ceiling().map_err(|_| EIO)?;
    let child = posix_thread::levels::child_start(
        spec,
        own,
        block.base_level.load(Ordering::Relaxed) as u8,
        top()?,
        TOP_INHERITED.load(Ordering::Relaxed),
        ceiling,
    )?;
    let mut word = START | pack(policy, priority);
    if let Some(top) = child.top {
        word |= u64::from(top) << TOP_SHIFT;
        if !child.inherits {
            word |= OWN_TOP;
        }
    }
    if child.lowered {
        word |= proto_process::START_LOWERED;
    }
    Ok((child.level, word))
}

/// The POSIX policy of the calling thread.
pub fn own_policy() -> i32 {
    unpack(crate::threads::own_block().sched.load(Ordering::Relaxed)).0
}

/// Where a start word carries the top of the parent's levels (0 for none).
const TOP_SHIFT: u32 = 16;

/// Bit 24 of a start word: the top it carries is the child's own (`posix_thread::levels::Child`).
const OWN_TOP: u64 = 1 << 24;

/// Bit 63 of a start word: the word names a scheduling.
pub(crate) const START: u64 = 1 << 63;

/// The main thread of a new image applies the scheduling its parent chose
/// (`Page::start_sched`): the checks were the parent's.
pub(crate) fn start_apply(word: u64) -> Result<(), i32> {
    // A process that nobody gave a scheduling starts as SCHED_OTHER, below
    // the real-time priorities.
    let word = if word & START == 0 {
        START | pack(SCHED_OTHER, 0)
    } else {
        word
    };
    let (policy, priority) = unpack(word);
    // A child placed below its parent's top maps its priorities to levels
    // from the parent's top (`for_child`).
    let parent_top = (word >> TOP_SHIFT & 0xFF) as u8;
    if parent_top != 0 {
        set_top(parent_top);
        TOP_INHERITED.store(word & OWN_TOP == 0, Ordering::Relaxed);
        if !cfg!(feature = "break-no-raise-ceiling") {
            crate::raise_ceiling(parent_top);
        }
    }
    let Ok((level, kernel)) = level_of(policy, priority) else {
        return Ok(());
    };
    let block = crate::threads::own_block();
    block.sched.store(pack(policy, priority), Ordering::Relaxed);
    block.policy.store(kernel as u64, Ordering::Relaxed);
    // A policy of real time the parent chose: the main stack takes its frames
    // before `main`, as it does when the thread goes to the policy later. A
    // quota that falls short fails the start (EAGAIN): a program that is to
    // meet deadlines does not run with a stack that can fault.
    if matches!(policy, SCHED_FIFO | SCHED_RR) {
        let committed = if cfg!(feature = "probe-start-commit-fails") {
            Err(crate::constants::EAGAIN)
        } else {
            crate::mmap::commit_main_stack()
        };
        if !cfg!(feature = "break-start-ignores-commit") {
            committed?;
        }
    }
    if level != block.base_level.load(Ordering::Relaxed) as u8 || kernel != Policy::RoundRobin {
        let _ = crate::threads::move_to(level, kernel, false);
    }
    Ok(())
}

/// pthread_getschedparam: the policy and priority of the thread `id`.
pub fn thread_get(id: u64) -> Result<(i32, i32), i32> {
    crate::relibc::with_target(id, |block, _| unpack(block.sched.load(Ordering::Relaxed)))
}

/// Which thread a process ID names for the scheduling calls of POSIX: the
/// caller's own thread for 0 (as Linux has it) and the main thread for the
/// caller's PID. The process of another PID is checked to exist; its
/// scheduling is not the caller's to read or set (EPERM).
fn thread_of(pid: i32) -> Result<u64, i32> {
    if pid < 0 {
        return Err(ESRCH);
    }
    if pid == 0 {
        return Ok(crate::threads::thread_number());
    }
    if pid == crate::process::getpid() {
        return Ok(1);
    }
    // A process that does not exist is ESRCH whoever asks; one that does
    // is not the caller's to read or set (EPERM). The system process
    // (PID 1, the process service) exists and is the system's.
    if pid == proto_process::INIT_PID as i32 {
        return Err(EPERM);
    }
    match crate::process::kill(pid, 0) {
        Ok(()) | Err(EPERM) => Err(EPERM),
        Err(e) => Err(e),
    }
}

/// Whether a caller may change a thread from `old` to `new` (policy,
/// priority): a user other than root moves neither into a real-time policy
/// from SCHED_OTHER nor to a higher priority of one (EPERM, as the limit of
/// real-time priority of Linux does at its default). Who the user is costs a
/// request to the process service, which only a rise asks.
fn permitted(old: (i32, i32), new: (i32, i32)) -> bool {
    let rises = new.0 != SCHED_OTHER && (old.0 == SCHED_OTHER || new.1 > old.1);
    !rises || crate::process::geteuid() == 0
}

/// sched_getscheduler.
pub fn getscheduler(pid: i32) -> Result<i32, i32> {
    thread_get(thread_of(pid)?).map(|(policy, _)| policy)
}

/// sched_getparam.
pub fn getparam(pid: i32) -> Result<i32, i32> {
    thread_get(thread_of(pid)?).map(|(_, priority)| priority)
}

/// sched_setscheduler (a policy) and sched_setparam (a negative policy):
/// the old policy.
pub fn set(pid: i32, policy: i32, priority: i32) -> Result<i32, i32> {
    // EINVAL for the policy (XSH sched_setscheduler, sched_setparam); the
    // thread call below says ENOTSUP, which is pthread_setschedparam's.
    refused(posix_types::sporadic::Call::SetScheduler, policy)?;
    thread_set(thread_of(pid)?, policy, priority, true)
}

// ---- PTHREAD_PRIO_PROTECT ----

/// The level of a mutex of ceiling `priority`, held down to what a thread of
/// the process may have (`posix_thread::levels::protect_level`).
fn protect_level(priority: i32) -> Result<u8, i32> {
    let ceiling = crate::ceiling().map_err(|_| EIO)?;
    posix_thread::levels::protect_level(
        priority,
        top()?,
        ceiling,
        TOP_INHERITED.load(Ordering::Relaxed),
    )
}

/// Whether the process runs as root, as the process service last said. The
/// low two bits: 0 not known, 1 root, 2 another user. The bits above count the
/// changes of the identifiers, so an answer asked before a change finds
/// another word and stays out.
static ROOT: AtomicU32 = AtomicU32::new(0);

/// A call changed an identifier of the process: ask again at the next need.
pub(crate) fn forget_user() {
    let next = |word: u32| Some((word & !3).wrapping_add(4));
    // The closure always gives a word, so the update cannot fail.
    let _ = ROOT.fetch_update(Ordering::SeqCst, Ordering::SeqCst, next);
}

fn is_root() -> bool {
    let word = ROOT.load(Ordering::SeqCst);
    match word & 3 {
        1 => true,
        2 => false,
        _ => {
            let root = crate::process::geteuid() == 0;
            let answer = word | if root { 1 } else { 2 };
            let _ = ROOT.compare_exchange(word, answer, Ordering::SeqCst, Ordering::SeqCst);
            root
        }
    }
}

/// The caller takes a mutex of ceiling `priority` (POSIX, 1 to 32): it runs
/// at least at that priority's level until `protect_leave`. A SCHED_OTHER
/// thread of a user other than root keeps its own level (`permitted`: it may
/// not rise to a real-time level, and the mutex does not give it one); a
/// thread of SCHED_FIFO or SCHED_RR is not asked who it is. EINVAL for a
/// priority out of range or a caller with a higher priority than the
/// ceiling; EAGAIN when it holds eight such mutexes.
pub fn protect_enter(priority: i32) -> Result<(), i32> {
    let block = crate::threads::own_block();
    let (policy, own) = unpack(block.sched.load(Ordering::Relaxed));
    if policy != SCHED_OTHER && own > priority {
        return Err(EINVAL);
    }
    let level = protect_level(priority)?;
    if policy == SCHED_OTHER && !cfg!(feature = "break-protect-unprivileged") && !is_root() {
        return Ok(());
    }
    hold(block, level)
}

/// The calling thread stands at the level of priority 32, the level of its
/// process's record when init gave the process that record, until it ends. No
/// user is asked: the level is init's. For a service that is a POSIX program
/// (`cwrelay`); no C function calls it.
pub fn hold_record_level() -> Result<(), i32> {
    let level = protect_level(posix_thread::levels::MAX_PRIORITY)?;
    hold(
        crate::threads::own_block(),
        posix_thread::levels::KEPT | level,
    )
}

fn hold(block: &Block, level: u8) -> Result<(), i32> {
    let levels =
        posix_thread::levels::hold(block.protect.load(Ordering::Relaxed), level).ok_or(EAGAIN)?;
    block.protect.store(levels, Ordering::SeqCst);
    crate::relibc::with_target(crate::threads::thread_number(), |block, native| {
        apply(block, native, false)
    })
}

/// The caller let go of a mutex of ceiling `priority`.
pub fn protect_leave(priority: i32) {
    let block = crate::threads::own_block();
    let Ok(level) = protect_level(priority) else {
        return;
    };
    let held = block.protect.load(Ordering::Relaxed);
    let levels = posix_thread::levels::release(held, level);
    if levels == held {
        return;
    }
    block.protect.store(levels, Ordering::SeqCst);
    let _ = crate::relibc::with_target(crate::threads::thread_number(), |block, native| {
        apply(block, native, false)
    });
}

// ---- PTHREAD_PRIO_INHERIT ----

static PI_LOCK: LayerLock = LayerLock::raising();

/// Works out again what the waiters lend the holder `start`, and on along
/// the chain of holders that wait: EDEADLK when the chain comes back to a
/// thread on it (`own` first).
fn propagate(own: u64, start: u64) -> Result<(), i32> {
    let mut seen = [0u64; CHAIN_DEPTH + 1];
    seen[0] = own;
    let mut id = start;
    for depth in 1..=CHAIN_DEPTH {
        if seen[..depth].contains(&id) {
            return Err(EDEADLK);
        }
        seen[depth] = id;
        let next = crate::relibc::with_target(id, |block, native| {
            let mut level = 0;
            crate::relibc::each_live(|index, _, waiter| {
                if u64::from(waiter.pi_owner.load(Ordering::SeqCst)) == id && index as u64 + 1 != id
                {
                    level = level.max(waiter.pi_level.load(Ordering::SeqCst));
                }
            });
            if block.inherited.swap(level, Ordering::SeqCst) != level {
                apply(block, native, false);
            }
            // This thread waits for a mutex too: the level it lends on is
            // its own, which the lending raised.
            let owner = block.pi_owner.load(Ordering::SeqCst);
            if owner != 0 {
                block
                    .pi_level
                    .store(u32::from(effective_level(block)), Ordering::SeqCst);
            }
            u64::from(owner)
        });
        match next {
            Ok(0) | Err(_) => return Ok(()),
            Ok(owner) => id = owner,
        }
    }
    Ok(())
}

/// futex_wait for a mutex of PTHREAD_PRIO_INHERIT that the thread `owner`
/// holds: as `posix_sync::futex_wait`, with the waiter's level lent to the
/// owner while it waits. EDEADLK for a cycle.
pub fn futex_wait_pi(
    word: &AtomicU32,
    value: u32,
    clock: u32,
    deadline: Option<u64>,
    owner: u32,
) -> Result<Woken, i32> {
    let me = crate::threads::own_block();
    let own = crate::threads::thread_number();
    {
        let _lock = PI_LOCK.lock();
        me.pi_addr
            .store(core::ptr::from_ref(word) as usize, Ordering::SeqCst);
        me.pi_level
            .store(u32::from(effective_level(me)), Ordering::SeqCst);
        me.pi_owner.store(owner, Ordering::SeqCst);
        if let Err(e) = propagate(own, u64::from(owner)) {
            me.pi_owner.store(0, Ordering::SeqCst);
            me.pi_addr.store(0, Ordering::SeqCst);
            return Err(e);
        }
    }
    let waited = posix_sync::futex_wait(word, value, clock, deadline);
    {
        let _lock = PI_LOCK.lock();
        // The holder took it off itself when it unlocked, or it is ours to do.
        let lent = me.pi_owner.swap(0, Ordering::SeqCst);
        me.pi_addr.store(0, Ordering::SeqCst);
        if lent != 0 {
            let _ = propagate(own, u64::from(lent));
        }
    }
    waited
}

/// The holder of a mutex of PTHREAD_PRIO_INHERIT unlocked `word`: wakes one
/// waiter, the first of the queue (the highest level, the oldest among equals),
/// whatever `count` says. The levels its waiters lent the holder go off it at
/// once, and the waiters that stay wait for the one that woke and lend it
/// their levels, so that it runs at the highest of them when it takes the
/// mutex. Returns how many woke.
pub fn futex_wake_pi(word: *const AtomicU32, count: u32) -> u32 {
    let _ = count;
    let own = crate::threads::thread_number();
    // The lock keeps the caller at the ceiling of the process until its end,
    // so the wake comes first and the caller's level falls after it: the
    // waiter it wakes runs at once, before anything of a level between.
    let _lock = PI_LOCK.lock();
    let first = posix_sync::futex_wake_first(word);
    let mut any = false;
    crate::relibc::each_live(|index, _, waiter| {
        if u64::from(waiter.pi_owner.load(Ordering::SeqCst)) == own
            && waiter.pi_addr.load(Ordering::SeqCst) == word as usize
        {
            // The woken one waits for no holder; the others for the woken.
            let id = index as u64 + 1;
            let lent_to = match first {
                Some(first) if id != first => first as u32,
                _ => 0,
            };
            waiter.pi_owner.store(lent_to, Ordering::SeqCst);
            any = true;
        }
    });
    if any {
        let _ = propagate(0, own);
        if let Some(first) = first {
            let _ = propagate(0, first);
        }
    }
    u32::from(first.is_some())
}
