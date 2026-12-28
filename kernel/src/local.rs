// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What each CPU owns (SMP stage 3, decision 1): its scheduler with the
//! ready queue and the quantum, the timers of programs, the queue of
//! cleanup, the log ring and the timing of its entries. Only the owner
//! reads or writes them, with interrupts masked, so no lock of `OBJ`'s
//! kind guards them: the `Lock` that wraps each only turns a second borrow
//! on the same CPU into a panic. `local` is the data of the CPU that calls
//! it; no function hands out the data of another CPU, and stage 4 reaches
//! another CPU's by a command it executes itself (obj.rs, rule 2).

use crate::arch::cpu;
use crate::cleanup::Item;
use crate::log::{LOG_RECORDS, Ring};
use crate::sched::Sched;
use crate::timer::{LEVELS, Timers};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};

/// A message copy waits (`Local::deferred`).
pub const COPY: u32 = 1;
/// The outbox holds commands (`Local::deferred`).
pub const OUTBOX: u32 = 2;

/// The data of one CPU, in its block (cpu::CpuBlock).
#[repr(C, align(64))]
pub struct Local {
    pub sched: Own<Sched>,
    pub timers: Own<Timers>,
    pub queue: Own<crate::cleanup::Queue>,
    /// Held while anything touches `queue` that may run on another CPU
    /// too: the owner's portion and push, and the `raise` and `remove` of
    /// an item queued here by a section on another CPU (cleanup.rs). The
    /// second lock CPUs share, after OBJ: a ticket lock, so that a CPU waits
    /// for at most the short holds of the CPUs ahead of it; a section under
    /// OBJ may take it, and no one takes OBJ while holding it.
    pub queue_spin: kcore::sync::Ticket,
    pub ring: Own<Ring<LOG_RECORDS>>,
    /// The objects this CPU retired and has not freed (qsbr).
    pub retired: Own<crate::qsbr::Retired>,
    /// The rings that a section of this CPU owes to the others (qsbr).
    pub owed: crate::qsbr::Owed,
    /// The copy of message bytes that waits for the end of a section
    /// (thread::copy_later).
    pub copy: Own<crate::thread::PendingCopy>,
    /// The commands for other CPUs that sections posted (cmd.rs).
    pub outbox: Own<crate::cmd::Outbox>,
    /// What the end of a call has still to do (`thread::flush_copy`): the
    /// bits `COPY`, `OUTBOX` and `LOG_WAKE`, one load for all.
    pub deferred: core::sync::atomic::AtomicU32,
    /// A record claimed the arming of the console driver's wake on this CPU, and the post
    /// into its binding is not made: the SGI the claimant sent itself (`SGI_LOG`) makes
    /// it in a turn of its own (`log::take_wake`, spec 9).
    pub log_wake: core::sync::atomic::AtomicBool,
    /// Ordinary commands of other CPUs or dying timers may wait for this CPU
    /// (cmd::ordinary_turn); set and cleared by the owner.
    pub ordinary: core::sync::atomic::AtomicBool,
    /// The start of the open entry interval and the longest one (sched).
    pub entry: UnsafeCell<(u64, u64)>,
    /// The time this CPU has slept and spent in the kernel, which other CPUs
    /// read (object_info CPU).
    pub time: CpuTime,
    /// What this CPU keeps for object_info THREAD_PLACE, on a line of its own.
    pub place: Place,
    /// The items of the cleanup queue for the firings of the levels of
    /// timers, level 1 first (timer). Zeros until `init`: an `Item` is not
    /// all zeros, and a `Local` of zeros lives in .bss, outside the image file.
    pub firings: [UnsafeCell<MaybeUninit<Item>>; LEVELS],
    /// How many times this CPU took `OBJ`, modulo 2^16, in every test build
    /// (`obj::takes`): the tests count the sections of a portion with it.
    #[cfg(feature = "ktest")]
    pub takes: core::sync::atomic::AtomicU16,
    /// The ring of time stamps (stamps.rs); the last field, so that a kernel
    /// without the feature has the layout it had.
    #[cfg(feature = "stamps")]
    pub stamps: crate::stamps::Stamps,
    /// What the next section of this CPU serves (`obj::serving`), the kind
    /// of its last named section for the stretch (`obj::stretch_ends`) and
    /// the counter when its call began (syscall::dispatch): the images that
    /// measure keep them, after the other fields, so that the kernel as it
    /// ships has the layout it had.
    #[cfg(feature = "measure")]
    pub measure: Measure,
}

/// The notes of the images that measure, written by the CPU that owns them.
#[cfg(feature = "measure")]
pub struct Measure {
    pub named: core::sync::atomic::AtomicU64,
    pub last_kind: core::sync::atomic::AtomicU32,
    pub call_began: core::sync::atomic::AtomicU64,
}

// SAFETY: a CPU reaches only its own `Local` (`local`), with interrupts
// masked; the other CPUs never name it.
unsafe impl Sync for Local {}

impl Local {
    pub const fn new() -> Local {
        Local {
            sched: Own::new(Sched::new()),
            timers: Own::new(Timers::new()),
            queue: Own::new(crate::cleanup::Queue::new()),
            queue_spin: kcore::sync::Ticket::new(),
            ring: Own::new(Ring::new()),
            retired: Own::new(crate::qsbr::Retired::new()),
            owed: crate::qsbr::Owed::new(),
            copy: Own::new(crate::thread::PendingCopy::new()),
            outbox: Own::new(crate::cmd::Outbox::new()),
            deferred: core::sync::atomic::AtomicU32::new(0),
            log_wake: core::sync::atomic::AtomicBool::new(false),
            ordinary: core::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            takes: core::sync::atomic::AtomicU16::new(0),
            entry: UnsafeCell::new((0, 0)),
            time: CpuTime::new(),
            place: Place::new(),
            firings: [const { UnsafeCell::new(MaybeUninit::zeroed()) }; LEVELS],
            #[cfg(feature = "stamps")]
            stamps: crate::stamps::Stamps::new(),
            #[cfg(feature = "measure")]
            measure: Measure {
                named: core::sync::atomic::AtomicU64::new(0),
                last_kind: core::sync::atomic::AtomicU32::new(0),
                call_began: core::sync::atomic::AtomicU64::new(0),
            },
        }
    }
}

/// Bit 63 of `CpuTime::idle`: the CPU sleeps, and the low bits hold the
/// ticks it slept before less the counter when it went to sleep, so that a
/// reader on another CPU adds its own counter (as `Thread::user_ticks` does).
const ASLEEP: u64 = 1 << 63;

/// What one CPU counts about its time, in counter ticks. Only the owner
/// writes the words, each with one store (no lock, no read-modify-write
/// instruction), and any CPU reads them (object_info CPU).
pub struct CpuTime {
    /// The counter when the CPU started, 0 for the boot CPU.
    since: core::sync::atomic::AtomicU64,
    /// The sleep in `wfi`, with `ASLEEP` while it lasts.
    idle: core::sync::atomic::AtomicU64,
    /// The entries from EL0, from the entry to its first poll for an
    /// interrupt (the system time of the threads it served).
    system: core::sync::atomic::AtomicU64,
}

impl CpuTime {
    const fn new() -> CpuTime {
        CpuTime {
            since: core::sync::atomic::AtomicU64::new(0),
            idle: core::sync::atomic::AtomicU64::new(0),
            system: core::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The CPU starts at `now`.
    pub fn started(&self, now: u64) {
        self.since.store(now, core::sync::atomic::Ordering::Relaxed);
    }

    /// The CPU goes to sleep at `now`.
    pub fn sleeps(&self, now: u64) {
        use core::sync::atomic::Ordering::Relaxed;
        self.idle.store(
            self.idle.load(Relaxed).wrapping_sub(now) | ASLEEP,
            core::sync::atomic::Ordering::Release,
        );
    }

    /// Whether the CPU is in its idle loop (the bit ASLEEP is set before the window of the poll).
    pub fn asleep(&self) -> bool {
        self.idle.load(core::sync::atomic::Ordering::Acquire) & ASLEEP != 0
    }

    /// The CPU woke at `now`.
    pub fn woke(&self, now: u64) {
        use core::sync::atomic::Ordering::Relaxed;
        self.idle.store(
            self.idle.load(Relaxed).wrapping_add(now) & !ASLEEP,
            core::sync::atomic::Ordering::Release,
        );
    }

    /// An entry from EL0 lasted `ticks` up to its poll.
    #[inline(always)]
    pub fn entered(&self, ticks: u64) {
        use core::sync::atomic::Ordering::Relaxed;
        self.system
            .store(self.system.load(Relaxed).wrapping_add(ticks), Relaxed);
    }

    /// The ticks since the start, the ticks asleep and the ticks of entries
    /// at the counter `now` gives: the sleep that lasts counts up to it.
    /// `now` is called after the word of the sleep is loaded (Acquire, the
    /// owner stores it Release), so that a CPU that went to sleep between
    /// the two never has a counter later than the reader's: a reader whose
    /// counter was older would take `idle` below zero (near 2^63).
    pub fn read(&self, now: impl FnOnce() -> u64) -> [u64; 3] {
        use core::sync::atomic::Ordering::Relaxed;
        let idle = self.idle.load(core::sync::atomic::Ordering::Acquire);
        let now = now();
        let idle = if idle & ASLEEP != 0 {
            idle.wrapping_add(now) & !ASLEEP
        } else {
            idle
        };
        [
            now.saturating_sub(self.since.load(Relaxed)),
            idle,
            self.system.load(Relaxed),
        ]
    }
}

/// What a CPU writes for object_info THREAD_PLACE and other CPUs read with no lock: the level of
/// the last thread it let go to EL0, the counter when that stint (or the idle loop) began, and the
/// counter at the last `cmd::drain`. The owner writes each word with one `Relaxed` store; a reader
/// gets them roughly in step with the thread's own state, which it reads under `OBJ`. On a line
/// of its own (64 bytes, the alignment of `Local`), so that a reader on another CPU takes no line
/// with the owner's hot fields.
#[repr(align(64))]
pub struct Place {
    running_level: core::sync::atomic::AtomicU8,
    stint_at: core::sync::atomic::AtomicU64,
    drained_at: core::sync::atomic::AtomicU64,
}

impl Place {
    const fn new() -> Place {
        Place {
            running_level: core::sync::atomic::AtomicU8::new(0),
            stint_at: core::sync::atomic::AtomicU64::new(0),
            drained_at: core::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Every pass of `thread::run`: `level` is the effective level of the thread that goes to
    /// EL0 at the counter `now`; `switched` when it is not the thread that ran last (the stint
    /// of a thread that goes on after the idle loop began at the wake, `woke`).
    #[inline(always)]
    pub fn runs(&self, level: u8, now: u64, switched: bool) {
        use core::sync::atomic::Ordering::Relaxed;
        self.running_level.store(level, Relaxed);
        if switched {
            self.stint_at.store(now, Relaxed);
        }
    }

    /// The CPU begins its idle loop at the counter `now`: no level, and the stint of the idle
    /// loop begins.
    pub fn idles(&self, now: u64) {
        use core::sync::atomic::Ordering::Relaxed;
        self.running_level.store(0, Relaxed);
        self.stint_at.store(now, Relaxed);
    }

    /// The CPU leaves the idle loop at the counter `now`: the stint of the thread that goes on
    /// begins here.
    pub fn woke(&self, now: u64) {
        self.stint_at
            .store(now, core::sync::atomic::Ordering::Relaxed);
    }

    /// `cmd::drain` begins at the counter `now`.
    #[inline(always)]
    pub fn drains(&self, now: u64) {
        self.drained_at
            .store(now, core::sync::atomic::Ordering::Relaxed);
    }

    /// The level, the ticks since the last drain and the ticks since the stint began, at the
    /// counter `now` gives (read after the words, so that none is later than it).
    pub fn read(&self, now: impl FnOnce() -> u64) -> (u8, u64, u64) {
        use core::sync::atomic::Ordering::Relaxed;
        let level = self.running_level.load(Relaxed);
        let drained = self.drained_at.load(Relaxed);
        let stint = self.stint_at.load(Relaxed);
        let now = now();
        (
            level,
            now.saturating_sub(drained),
            now.saturating_sub(stint),
        )
    }
}

/// Makes the items of a CPU's data, which has not started: runs from
/// `cpu::prepare`.
pub fn init(local: &Local) {
    for item in &local.firings {
        // SAFETY: the CPU has not started: nothing else reaches the item.
        unsafe { (*item.get()).write(Item::new()) };
    }
}

/// The data of the CPU that runs this.
#[inline(always)]
pub fn local() -> &'static Local {
    &cpu::this().local
}

/// A datum of one CPU: its owner borrows it with `lock`, which takes no
/// lock, since nothing else reaches it. Test builds count the borrow and
/// stop the kernel on a second one while the first lives, as the flag of the
/// lock of one CPU did; the build that ships has neither the count nor its
/// instructions.
pub struct Own<T> {
    value: UnsafeCell<T>,
    #[cfg(obj_checks)]
    busy: core::sync::atomic::AtomicBool,
}

// SAFETY: only the CPU that owns the datum reaches it (`local`), with
// interrupts masked.
unsafe impl<T: Send> Sync for Own<T> {}

impl<T> Own<T> {
    pub const fn new(value: T) -> Self {
        Self {
            value: UnsafeCell::new(value),
            #[cfg(obj_checks)]
            busy: core::sync::atomic::AtomicBool::new(false),
        }
    }

    #[inline(always)]
    pub fn lock(&self) -> OwnGuard<'_, T> {
        #[cfg(obj_checks)]
        assert!(
            !self.busy.swap(true, core::sync::atomic::Ordering::Relaxed),
            "a datum of a CPU borrowed twice"
        );
        OwnGuard(self)
    }

    /// The value's address, for the panic, which reads what a holder it
    /// interrupted may have left half written, and for the hints the
    /// decision reads without a borrow.
    pub fn as_ptr(&self) -> *const T {
        self.value.get()
    }
}

/// The borrow of an `Own` datum.
pub struct OwnGuard<'a, T>(&'a Own<T>);

impl<T> Deref for OwnGuard<'_, T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &T {
        // SAFETY: the guard is the only borrow, on the owner CPU.
        unsafe { &*self.0.value.get() }
    }
}

impl<T> DerefMut for OwnGuard<'_, T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above.
        unsafe { &mut *self.0.value.get() }
    }
}

impl<T> Drop for OwnGuard<'_, T> {
    #[inline(always)]
    fn drop(&mut self) {
        #[cfg(obj_checks)]
        self.0
            .busy
            .store(false, core::sync::atomic::Ordering::Relaxed);
    }
}
