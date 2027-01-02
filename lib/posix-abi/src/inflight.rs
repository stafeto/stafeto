// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The reads under way that use memory `fork` leaves out of a child: the arena of the file cache,
//! the generation pages and the buffer of the large reads (the cells of the data window have
//! records of their own in `datawin`).
//!
//! A handler may fork in the middle of such a read, and the child returns into it. The fork looks
//! at the records of its thread and gives the child private copies of the memory they name
//! (`keeps`), so the interrupted code reads what the parent's read at the fork. Only the forking
//! thread's records count: the child has no other thread.

use crate::change::frame;
use crate::filecache;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use entries::{Frame, nested};
use posix_map::{Kind, PAGE};

/// A record of a read through the file cache.
pub(crate) const CACHE: u32 = 1;
/// A record of a read through the buffer of the large reads.
pub(crate) const BUFFER: u32 = 2;
/// The thread takes or holds the lock of the file cache: it may go on to any of the pieces.
const LOCKED: u32 = 4;
/// The entry the record pins is this call's to fill.
const FILLING: u32 = 8;

const NO_ENTRY: u32 = u32::MAX;

struct Slot {
    /// The thread of the read, 0 for a free slot.
    owner: AtomicU64,
    /// The frame of the read (its stack pointer and stack).
    sp: AtomicU64,
    alternate: AtomicU32,
    what: AtomicU32,
    /// The entry of the cache the read pins, `NO_ENTRY` for none.
    entry: AtomicU32,
    /// An address in the piece of the arena the read uses, 0 for none.
    at: AtomicUsize,
}

impl Slot {
    const fn new() -> Slot {
        Slot {
            owner: AtomicU64::new(0),
            sp: AtomicU64::new(0),
            alternate: AtomicU32::new(0),
            what: AtomicU32::new(0),
            entry: AtomicU32::new(NO_ENTRY),
            at: AtomicUsize::new(0),
        }
    }
}

/// A read that finds no free slot goes by the service.
const SLOTS: usize = 16;
static READS: [Slot; SLOTS] = [const { Slot::new() }; SLOTS];
/// The forks that made this process, counted from the first program.
static FORKS: AtomicU32 = AtomicU32::new(0);

fn me() -> u64 {
    let block = posix_thread::block() as usize as u64;
    if block == 0 { 1 } else { block }
}

/// The forks that made this process.
pub(crate) fn forks() -> u32 {
    FORKS.load(Ordering::Relaxed)
}

/// A read's record, freed when the value drops. A jump out of a handler and the end of the
/// thread free it from their hooks, with the entry it pins.
pub(crate) struct Record {
    index: usize,
    forks: u32,
}

impl Record {
    pub(crate) fn enter(what: u32) -> Option<Record> {
        let (me, frame): (u64, Frame) = (me(), frame());
        let forks = FORKS.load(Ordering::Relaxed);
        for (index, slot) in READS.iter().enumerate() {
            if slot
                .owner
                .compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                // A handler that forks between the claim and these stores finds a record with
                // what the last one left: a copy too many.
                slot.sp.store(frame.sp, Ordering::Relaxed);
                slot.alternate.store(u32::from(frame.z), Ordering::Relaxed);
                slot.entry.store(NO_ENTRY, Ordering::Relaxed);
                slot.at.store(0, Ordering::Relaxed);
                slot.what.store(what, Ordering::Release);
                return Some(Record { index, forks });
            }
        }
        None
    }

    fn slot(&self) -> &'static Slot {
        &READS[self.index]
    }

    /// Whether a fork happened since the read began: this is the child, and the handles and
    /// the shared memory the read started with are the parent's.
    pub(crate) fn forked(&self) -> bool {
        self.forks != FORKS.load(Ordering::Relaxed)
    }

    pub(crate) fn locking(&self) {
        self.slot().what.fetch_or(LOCKED, Ordering::AcqRel);
    }

    pub(crate) fn unlocked(&self) {
        self.slot().what.fetch_and(!LOCKED, Ordering::AcqRel);
    }

    /// The read uses the arena at `at`.
    pub(crate) fn reads(&self, at: usize) {
        self.slot().at.store(at, Ordering::Release);
    }

    /// The read holds a pin of `entry`; `filling` for the pin of a fill.
    pub(crate) fn pins(&self, entry: u16, filling: bool) {
        let slot = self.slot();
        if filling {
            slot.what.fetch_or(FILLING, Ordering::AcqRel);
        } else {
            slot.what.fetch_and(!FILLING, Ordering::AcqRel);
        }
        slot.entry.store(u32::from(entry), Ordering::Release);
    }

    /// The pin is about to be given back or handed on. Said first: a jump in between leaves the
    /// pin where it is and gives it back once at most.
    pub(crate) fn unpins(&self) {
        self.slot().entry.store(NO_ENTRY, Ordering::Release);
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        self.slot().owner.store(0, Ordering::Release);
    }
}

/// `send`, which names the parent's handles by number, unless the process is a child that
/// `forked` out of the middle of the call: there a number may name another object, and a service
/// would write into it. The entries are masked from the look to the reply, so no handler forks in
/// between. Handlers and cancellation wait for the one request: the queue of the service and one
/// step of a read at most (these requests are answered from memory). A request the service had
/// taken could not be interrupted before either, and SIGKILL ends the process all the same.
pub(crate) fn unforked<T>(forked: impl FnOnce() -> bool, send: impl FnOnce() -> T) -> Option<T> {
    let _masked = crate::open_driver::Masked::enter();
    (!forked()).then(send)
}

fn end(slot: &Slot) {
    let entry = slot.entry.swap(NO_ENTRY, Ordering::AcqRel);
    if entry != NO_ENTRY {
        filecache::abandoned(
            entry as u16,
            slot.what.load(Ordering::Acquire) & FILLING != 0,
        );
    }
    slot.owner.store(0, Ordering::Release);
}

/// A jump of the calling thread to the frame `target`: its reads with frames below are over.
pub(crate) fn abandon(target: Frame) {
    // The deliberate break `break-posix-fork-record-kept`: a jump leaves the records.
    if cfg!(feature = "break-posix-fork-record-kept") {
        return;
    }
    let me = me();
    for slot in &READS {
        if slot.owner.load(Ordering::Acquire) == me
            && nested(
                Frame {
                    z: slot.alternate.load(Ordering::Relaxed) as u8,
                    sp: slot.sp.load(Ordering::Relaxed),
                },
                target,
            )
        {
            end(slot);
        }
    }
}

/// The calling thread ends: all its reads are over.
pub(crate) fn abandon_thread() {
    let me = me();
    for slot in &READS {
        if slot.owner.load(Ordering::Acquire) == me {
            end(slot);
        }
    }
}

fn mine() -> impl Iterator<Item = &'static Slot> {
    let me = me();
    READS
        .iter()
        .filter(move |slot| slot.owner.load(Ordering::Acquire) == me)
}

/// Whether the calling thread is inside a read through the file cache.
pub(crate) fn reads_cache() -> bool {
    mine().any(|slot| slot.what.load(Ordering::Acquire) & CACHE != 0)
}

/// Whether a child of a fork by this thread gets a copy of the piece of `kind` at `address`.
/// The child asks the same of its copy of the records before it changes them.
pub(crate) fn keeps(kind: Kind, address: usize, pages: usize) -> bool {
    // The deliberate break `break-posix-fork-pieces`: the child gets none of them.
    if cfg!(feature = "break-posix-fork-pieces") {
        return false;
    }
    match kind {
        Kind::FileCache => mine().any(|slot| {
            let what = slot.what.load(Ordering::Acquire);
            let at = slot.at.load(Ordering::Acquire);
            what & CACHE != 0 && (what & LOCKED != 0 || at.wrapping_sub(address) < pages * PAGE)
        }),
        Kind::DataGenerations => reads_cache(),
        Kind::FileBuffer => mine().any(|slot| slot.what.load(Ordering::Acquire) & BUFFER != 0),
        #[cfg(feature = "data")]
        Kind::DataWindow => crate::datawin::probe_live_calls() != 0,
        _ => false,
    }
}

/// A forked child has one thread: the records of the others are free.
pub(crate) fn after_fork() {
    FORKS.fetch_add(1, Ordering::Relaxed);
    let me = me();
    for slot in &READS {
        if slot.owner.load(Ordering::Relaxed) != me {
            slot.owner.store(0, Ordering::Relaxed);
        }
    }
}

// ---------------------------------------------------------------- the probe of the reads

/// The places of a read where the probe's hook is called: the lock of the cache just taken, before
/// the copy of a hit of a data file, of an immutable file, of a fill, between the portions of a
/// fill, before the copy into or out of a cell of the data window, out of the read buffer.
pub(crate) const AT_LOCK: i32 = 1;
#[cfg(feature = "data")]
pub(crate) const AT_HIT: i32 = 2;
pub(crate) const AT_IMMUTABLE: i32 = 3;
#[cfg(feature = "data")]
pub(crate) const AT_FILL: i32 = 4;
pub(crate) const AT_PORTION: i32 = 5;
#[cfg(feature = "data")]
pub(crate) const AT_CELL: i32 = 6;
pub(crate) const AT_BUFFER: i32 = 7;

static HOOK: AtomicUsize = AtomicUsize::new(0);

/// Sets the function the reads call at their places, None for none (the guest probe: its
/// handler forks there).
pub fn probe_set_hook(hook: Option<extern "C" fn(i32)>) {
    HOOK.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

pub(crate) fn point(place: i32) {
    let hook = HOOK.load(Ordering::Relaxed);
    if hook != 0 {
        // SAFETY: only `probe_set_hook` stores here, an `extern "C" fn(i32)`.
        let hook: extern "C" fn(i32) = unsafe { core::mem::transmute(hook) };
        hook(place);
    }
}

/// The records of the calling thread now.
pub fn probe_records() -> u32 {
    mine().count() as u32
}
