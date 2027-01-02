// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Reclamation after a quiescent period (SMP stage 3, decision 1): an object
//! that other CPUs read without a lock, the binding of an interrupt line
//! today (irq.rs), is unlinked under `OBJ`, and its memory goes back only
//! after every CPU has passed a quiescent point since (kcore::qsbr). The
//! quiescent points of a CPU are the top of the loop of the way out of the
//! kernel (`sched::exit_loop`), where its kernel stack is empty and no
//! pointer into a shared object is held, and its idle wait (`idle`,
//! `awake`). On one CPU the period ends at the next of its own points. A
//! point takes TTBR0 off the last thread's tables (`aspace::leave`), so that
//! a retired address space is held by no CPU once its period passed. A CPU
//! keeps the objects it retired in a list of its own (`Local::retired`),
//! oldest first, and frees them itself (`quiesce`).

use crate::arch::cpu::{self, MAX_CPUS};
use crate::local::local;
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use kcore::cpus::bits;
use kcore::must::Must;
use kcore::qsbr::Grace;

static GRACE: Grace<MAX_CPUS> = Grace::unstarted();

/// Starts the epoch counter, on CPU 0 before any other call of this module:
/// the counter lives in .bss, which keeps .data, and with it a page of the
/// image, out of the kernel (spec 3.4).
pub fn init() {
    GRACE.begin();
}

/// What the way out of the kernel looks at first, so that the check costs it
/// one load: in the low half the objects retired and not freed yet and the
/// waits for every CPU, in the high half the waits for a set of CPUs
/// (`begin_wait_in`).
static PENDING: Alone = Alone(AtomicU32::new(0));

/// PENDING on a cache line of its own: every CPU writes near it.
#[repr(align(64))]
struct Alone(AtomicU32);

impl core::ops::Deref for Alone {
    type Target = AtomicU32;

    fn deref(&self) -> &AtomicU32 {
        &self.0
    }
}

/// One wait for a set of CPUs in PENDING.
const MASKED: u32 = 1 << 16;

/// For each CPU the latest epoch a wait for a set of CPUs that names it
/// began at: the CPU marks one point for it, however long the waiting thread
/// takes to look.
static NEEDED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// What a retired object keeps for the list: its link, its epoch and what
/// frees it. An object that is retired has one.
pub struct Deferred {
    next: Option<NonNull<Deferred>>,
    epoch: u64,
    reclaim: Option<unsafe fn(NonNull<Deferred>)>,
    /// A retired address space: its release walks the CPUs, so a section
    /// frees one at most.
    space: bool,
}

impl Deferred {
    pub const fn new() -> Self {
        Self {
            next: None,
            epoch: 0,
            reclaim: None,
            space: false,
        }
    }
}

/// The retired objects of one CPU, oldest first.
pub struct Retired {
    head: Option<NonNull<Deferred>>,
    tail: Option<NonNull<Deferred>>,
}

impl Retired {
    pub const fn new() -> Self {
        Self {
            head: None,
            tail: None,
        }
    }
}

/// Retires `d`, the node of an object that no link reaches any more: its
/// memory goes back through `reclaim`, once every CPU passed a quiescent
/// point after this call. `reclaim` runs in a section under `OBJ`.
///
/// # Safety
/// The object stays in place and alive until `reclaim` runs, and `d` is in
/// no list.
pub unsafe fn retire(d: NonNull<Deferred>, reclaim: unsafe fn(NonNull<Deferred>)) {
    // SAFETY: the caller's promise.
    unsafe { retire_as(d, reclaim, false) }
}

/// `retire` for an address space, whose `reclaim` gives its ASID back: no
/// section of `reclaim` frees two of them.
///
/// # Safety
/// As for `retire`.
pub unsafe fn retire_space(d: NonNull<Deferred>, reclaim: unsafe fn(NonNull<Deferred>)) {
    // SAFETY: the caller's promise.
    unsafe { retire_as(d, reclaim, true) }
}

/// # Safety
/// As for `retire`.
unsafe fn retire_as(d: NonNull<Deferred>, reclaim: unsafe fn(NonNull<Deferred>), space: bool) {
    let epoch = GRACE.retire();
    // SAFETY: the caller's promise; only the node is written.
    unsafe {
        (*d.as_ptr()).epoch = epoch;
        (*d.as_ptr()).reclaim = Some(reclaim);
        (*d.as_ptr()).next = None;
        (*d.as_ptr()).space = space;
    }
    let mut list = local().retired.lock();
    match list.tail {
        // SAFETY: the node at the tail is in this list, alive.
        Some(tail) => unsafe { (*tail.as_ptr()).next = Some(d) },
        None => list.head = Some(d),
    }
    list.tail = Some(d);
    PENDING.fetch_add(1, Relaxed);
    // A CPU long at EL0 enters the kernel for it: the period of the object
    // ends in the time the CPUs take to answer, whatever they run.
    kick(epoch);
}

/// Whether some object waits for its period.
#[inline(always)]
pub fn pending() -> bool {
    PENDING.load(Relaxed) != 0
}

/// The retired objects one section frees at most (`reclaim`): the way out of
/// the kernel takes OBJ once between two polls for an interrupt.
pub const RECLAIM_BATCH: usize = 8;

/// The quiescent point of this CPU, once `pending` said that something
/// waits: the mark, when it is wanted of this CPU, and what its period freed.
/// True when some object was reclaimed. Out of line, so that the way to EL0
/// keeps one test of one flag.
#[inline(never)]
pub fn pass() -> bool {
    if !wanted() {
        return false;
    }
    mark();
    reclaim()
}

/// Whether this CPU marks its quiescent point, once `pending` said that
/// something waits: a wait for a set of CPUs asks only those it names.
#[inline(never)]
pub fn wanted() -> bool {
    let pending = PENDING.load(Relaxed);
    if pending & (MASKED - 1) != 0 {
        return true;
    }
    let me = cpu::this().index();
    let named = !GRACE.cpu_passed(me, NEEDED[me].load(Acquire));
    #[cfg(feature = "ktest")]
    if named {
        counts::MARKS[me].fetch_add(1, Relaxed);
    }
    named
}

/// This CPU is at a quiescent point: the mark, which takes no lock.
pub fn mark() {
    #[cfg(feature = "window-probe")]
    crate::window::lag();
    // A retired address space waits for every CPU to leave its tables: the
    // TTBR0 this CPU kept from its last thread goes before the mark
    // (aspace::leave). The next thread activates its space again.
    crate::mm::aspace::leave();
    GRACE.quiesce(cpu::this().index());
}

/// The mark, and the freeing of everything of this CPU whose period passed,
/// a section for each `RECLAIM_BATCH` objects: the tests and the boot call it
/// where no interrupt is polled between the sections.
pub fn quiesce() {
    mark();
    while reclaim() {}
}

/// This CPU goes idle: it holds nothing until `awake`.
pub fn idle() {
    GRACE.idle(cpu::this().index());
}

/// This CPU wakes from idle. The fence orders the store of its epoch
/// before every later load of a link: the store and the loads of a reader
/// make a pair with the retirer's, which no Acquire load alone keeps in
/// order (an `ldapr` of FEAT_LRCPC may pass the store); xtask's `smp_order`
/// checks the `dmb ish` in the built kernel.
#[inline(never)]
pub fn awake() {
    GRACE.quiesce(cpu::this().index());
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Frees up to `RECLAIM_BATCH` of the retired objects of this CPU whose
/// period passed, one address space among them at most, in one section under
/// OBJ; true when it took the section,
/// so that some may be left. The way out of the kernel calls it once a turn
/// of its loop, with the poll for an interrupt between two turns. The list
/// is this CPU's own: the nodes come off it outside the section.
pub fn reclaim() -> bool {
    if !pending() {
        return false;
    }
    // One look at the CPUs for the whole batch: with a look for each object
    // the way out would read every CPU up to RECLAIM_BATCH times.
    let oldest = GRACE.oldest(crate::smp::cpus());
    let mut batch = [None; RECLAIM_BATCH];
    let mut n = 0;
    let mut spaces = 0;
    {
        let mut list = local().retired.lock();
        while n < RECLAIM_BATCH {
            let Some(d) = list.head else {
                break;
            };
            // SAFETY: a node in the list is alive.
            let (epoch, next, space) = unsafe {
                let node = d.as_ptr();
                ((*node).epoch, (*node).next, (*node).space)
            };
            // The next space, and what was retired behind it, waits for the
            // next section.
            if space && spaces != 0 && !cfg!(feature = "break-reclaim-spaces") {
                break;
            }
            if oldest < epoch {
                break;
            }
            list.head = next;
            if next.is_none() {
                list.tail = None;
            }
            batch[n] = Some(d);
            n += 1;
            spaces += usize::from(space);
        }
    }
    if n == 0 {
        return false;
    }
    PENDING.fetch_sub(n as u32, Relaxed);
    crate::obj::serving(crate::obj::ENTRY_RECLAIM);
    let _section = crate::obj::lock();
    for freed in batch.into_iter().flatten() {
        // SAFETY: the period passed, so no CPU reads the object any more;
        // `retire` set `reclaim`.
        unsafe {
            let reclaim = (*freed.as_ptr()).reclaim.take().must("a retired node");
            reclaim(freed);
        }
    }
    true
}

/// How long a CPU may take to reach a quiescent point once it was asked to,
/// in seconds of the counter: far longer than the longest stretch of the
/// kernel, short enough to stop a machine that lost a CPU.
const WAIT_SECONDS: u64 = 2;

/// Starts a wait for every CPU to pass a quiescent point: the epoch to wait
/// for, taken now, after the change the wait is for (a gate of a process, a
/// flag). The CPUs quiesce at the top of the way out of the kernel while a
/// wait is open (`pending`), and the CPUs in EL0 are asked to enter the
/// kernel (`kick`). Ends with `end_wait`.
pub fn begin_wait() -> u64 {
    PENDING.fetch_add(1, Relaxed);
    let epoch = GRACE.retire();
    kick(epoch);
    epoch
}

/// The wait for `epoch` is over.
pub fn end_wait() {
    PENDING.fetch_sub(1, Relaxed);
}

/// Whether every CPU passed a quiescent point since `epoch`.
pub fn passed(epoch: u64) -> bool {
    GRACE.passed(epoch, crate::smp::cpus())
}

/// The rings that the running section owes, which `ring_owed` sends once
/// `OBJ` is free: a ring is a write to the interrupt controller for each CPU,
/// which other CPUs would wait through. Each CPU writes its own alone.
pub struct Owed {
    /// Nonzero when something is owed: the CPUs of the masked form, one bit
    /// each, and `OWED_ALL`.
    what: AtomicU64,
    /// The highest epoch owed to every CPU, and to the CPUs of the set.
    epoch_all: AtomicU64,
    epoch_in: AtomicU64,
}

/// The bit of `Owed::what` for the form that names every CPU.
const OWED_ALL: u64 = 1 << 32;

impl Owed {
    pub const fn new() -> Owed {
        Owed {
            what: AtomicU64::new(0),
            epoch_all: AtomicU64::new(0),
            epoch_in: AtomicU64::new(0),
        }
    }

    /// Whether a ring is owed.
    #[inline(always)]
    pub fn any(&self) -> bool {
        self.what.load(Relaxed) != 0
    }

    fn add(&self, bits: u64, epoch: &AtomicU64, of: u64) {
        epoch.store(epoch.load(Relaxed).max(of), Relaxed);
        self.what.store(self.what.load(Relaxed) | bits, Relaxed);
    }
}

/// The deliberate breaks of the owed rings act while the test of one runs: a
/// ring dropped anywhere else would stop an earlier test first.
#[cfg(feature = "ktest")]
pub static BREAKING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn breaking() -> bool {
    #[cfg(feature = "ktest")]
    return BREAKING.load(Relaxed);
    #[cfg(not(feature = "ktest"))]
    false
}

/// Sends the rings that this CPU's section owes: the end of a section calls
/// it, with `OBJ` free. The record is empty before the first ring. A CPU of an
/// earlier wait of the same section may get one ring more than it needs, since
/// the set goes with its highest epoch.
#[cold]
#[inline(never)]
pub fn ring_owed() {
    let owed = &crate::local::local().owed;
    let what = owed.what.load(Relaxed);
    let all = owed.epoch_all.load(Relaxed);
    let of_set = owed.epoch_in.load(Relaxed);
    owed.what.store(0, Relaxed);
    owed.epoch_all.store(0, Relaxed);
    owed.epoch_in.store(0, Relaxed);
    if what & OWED_ALL != 0 && !(cfg!(feature = "break-ring-owed-all") && breaking()) {
        ring_all(all);
    }
    if what as u32 != 0 && !(cfg!(feature = "break-ring-owed-set") && breaking()) {
        ring_in(what as u32, of_set);
    }
}

/// The first CPU that has not passed a point since `epoch`, or the count of
/// CPUs when all have: for the line of a wait that ran out.
pub fn laggard(epoch: u64) -> usize {
    let cpus = crate::smp::cpus();
    (0..cpus)
        .find(|&cpu| !GRACE.cpu_passed(cpu, epoch))
        .unwrap_or(cpus)
}

/// Asks every CPU that has not passed a point since `epoch` to enter the
/// kernel: its next way out is one. In a section the rings wait for its end.
pub fn kick(epoch: u64) {
    if crate::obj::held() {
        let owed = &crate::local::local().owed;
        owed.add(OWED_ALL, &owed.epoch_all, epoch);
    } else {
        ring_all(epoch);
    }
}

fn ring_all(epoch: u64) {
    let me = cpu::this().index();
    for other in (0..crate::smp::cpus()).filter(|&c| c != me && !GRACE.cpu_passed(c, epoch)) {
        crate::idle::ring(other);
    }
}

/// The CPUs of `cpus`, or with the deliberate break every CPU that is up.
fn named(cpus: u32) -> u32 {
    if cfg!(feature = "break-debug-wait-all") {
        abi::first_cpus(crate::smp::cpus()) as u32
    } else {
        cpus
    }
}

/// `begin_wait` for the CPUs of `cpus` alone, one bit for a CPU: the others
/// get no interrupt and mark nothing for it. Ends with `end_wait_in`.
pub fn begin_wait_in(cpus: u32) -> u64 {
    PENDING.fetch_add(MASKED, Relaxed);
    let epoch = GRACE.retire();
    #[cfg(feature = "ktest")]
    for cpu in bits(named(cpus)) {
        counts::RAISED[cpu].fetch_add(1, Relaxed);
    }
    kick_in(epoch, named(cpus));
    epoch
}

/// A wait that `begin_wait_in` began is over.
pub fn end_wait_in() {
    PENDING.fetch_sub(MASKED, Relaxed);
}

/// Whether every CPU of `cpus` passed a quiescent point since `epoch`.
pub fn passed_in(epoch: u64, cpus: u32) -> bool {
    GRACE.passed_in(epoch, cpus)
}

/// `kick` for the CPUs of `cpus` that have not passed a point since `epoch`,
/// which they mark once: a waiting STOP may look at the epoch of a later one,
/// whose caller's CPU it names and that STOP did not.
pub fn kick_in(epoch: u64, cpus: u32) {
    let all = cfg!(feature = "break-debug-kick-all");
    let cpus = if all {
        abi::first_cpus(crate::smp::cpus()) as u32
    } else {
        cpus
    };
    for other in bits(cpus) {
        if !GRACE.cpu_passed(other, epoch) {
            NEEDED[other].fetch_max(epoch, Release);
        }
    }
    if crate::obj::held() {
        let owed = &crate::local::local().owed;
        owed.add(u64::from(cpus), &owed.epoch_in, epoch);
    } else {
        ring_in(cpus, epoch);
    }
}

/// Rings the CPUs of `cpus` that still owe a point since `epoch`.
fn ring_in(cpus: u32, epoch: u64) {
    let all = cfg!(feature = "break-debug-kick-all");
    let me = cpu::this().index();
    for other in bits(cpus) {
        // The feature `break-wait-top-bit` is the negative build: the last
        // CPU the kernel takes is never rung for a wait.
        if cfg!(feature = "break-wait-top-bit") && other == crate::arch::cpu::MAX_CPUS - 1 {
            continue;
        }
        if other != me && (all || !GRACE.cpu_passed(other, epoch)) {
            #[cfg(feature = "ktest")]
            counts::RINGS[other].fetch_add(1, Relaxed);
            crate::idle::ring(other);
        }
    }
}

/// The CPUs `1..cpus`, which do not run (`smp::mark_running`), hold nothing.
#[cfg(feature = "ktest")]
pub fn idle_marked(cpus: usize) {
    for cpu in 1..cpus {
        GRACE.idle(cpu);
    }
}

/// What the kernel tests read of the waits for a set of CPUs, for each CPU:
/// how often it was asked to enter the kernel, how often a wait was raised on
/// it, and how often it marked a point for one.
#[cfg(feature = "ktest")]
pub mod counts {
    use super::*;

    pub static RINGS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
    pub static RAISED: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
    pub static MARKS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
}

/// The counter value at which a wait that begins now has run out: a CPU
/// that did not reach a quiescent point by then is lost.
pub fn wait_limit() -> u64 {
    crate::arch::timer::now() + WAIT_SECONDS * crate::arch::timer::frequency()
}
