// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! signalfd (signalfd(2)), in the layer and with no service. A signalfd is a descriptor of
//! `Target::Signalfd(id)` and a place of a small table of the process: the set of signals it
//! reads (SIGKILL and SIGSTOP are dropped from it) and its flag NONBLOCK. The signals themselves
//! stay where they are, in the blocks of the threads and on the page of the process.
//!
//! A read gives the signals of the READING thread and of its process, whoever made the signalfd:
//! the thread's own pending signals first, then those on the page, the lowest number of each, one
//! record of 128 bytes per occurrence (`signals::take_blocked`, the choice of a sigwait). It takes
//! only signals the reading thread blocks: a signal it lets through is for its handler, and a
//! signal taken here is consumed and never reaches one (the take is the atomic claim of a sigwait,
//! on the ticket of the page or the bit of the thread). Nothing blocks a signal here: the program
//! blocks it in every thread before it reads, as on Linux.
//!
//! The waits (`wait::Watching`) take a signalfd as a local entry: the thread publishes the signals
//! it blocks of the set in `Block::wait_set`, then the flag `SIGNAL_POLL`, then looks (`look`);
//! `signals::route` and `signals::send` tell the channel of a thread with the flag and the signal
//! in its set, so a signal that comes after the look wakes the wait.
//!
//! One lock, `LOCK`, guards the table. It is never held with the lock of the files, and no call of
//! the kernel runs under it.

use crate::constants::*;
use crate::{shared, signals};
use core::cell::UnsafeCell;
use core::ffi::c_int;
use posix_fs::Target;
use posix_sync::LayerLock;
use posix_types::SigInfo;

/// The signalfds of a process.
pub const SIGNALFDS: usize = 16;

/// The bytes of a record of a read: `struct signalfd_siginfo`.
pub const RECORD: usize = 128;

#[derive(Clone, Copy)]
struct Slot {
    used: bool,
    nonblock: bool,
    /// Grows each time the slot is given, so that a stale number is none.
    generation: u32,
    mask: u64,
}
impl Slot {
    const EMPTY: Slot = Slot {
        used: false,
        nonblock: false,
        generation: 0,
        mask: 0,
    };
}

struct Table(UnsafeCell<[Slot; SIGNALFDS]>);
// SAFETY: every access is under `LOCK`.
unsafe impl Sync for Table {}
static TABLE: Table = Table(UnsafeCell::new([Slot::EMPTY; SIGNALFDS]));
static LOCK: LayerLock = LayerLock::raising();

fn locked<R>(f: impl FnOnce(&mut [Slot; SIGNALFDS]) -> R) -> R {
    let _guard = LOCK.lock();
    // SAFETY: the lock gives this borrow alone.
    f(unsafe { &mut *TABLE.0.get() })
}

/// The place of the signalfd `id`, when it is live.
fn slot(table: &mut [Slot; SIGNALFDS], id: u32) -> Result<&mut Slot, i32> {
    let slot = table.get_mut((id & 0xff) as usize).ok_or(EBADF)?;
    if slot.used && slot.generation == id >> 8 {
        Ok(slot)
    } else {
        Err(EBADF)
    }
}

fn give(table: &mut [Slot; SIGNALFDS], nonblock: bool, mask: u64) -> Option<u32> {
    let (k, slot) = table.iter_mut().enumerate().find(|(_, s)| !s.used)?;
    let generation = match (slot.generation + 1) & 0xff_ffff {
        0 => 1,
        g => g,
    };
    *slot = Slot {
        used: true,
        nonblock,
        generation,
        mask,
    };
    Some(k as u32 | generation << 8)
}

fn insert(id: u32, close_on_exec: bool) -> Result<c_int, i32> {
    let flags = posix_fs::DescriptorFlags {
        close_on_exec,
        close_on_fork: false,
    };
    let inserted = shared::growing(|files| {
        files
            .insert(Target::Signalfd(id), flags)
            .map(|fd| fd as c_int)
            .map_err(shared::page_error)
    });
    if inserted.is_err() {
        release(id);
    }
    inserted
}

/// The signalfd a descriptor names: EBADF for none, EINVAL for a descriptor of another kind.
fn signalfd_of(fd: c_int) -> Result<u32, i32> {
    if fd < 0 {
        return Err(EBADF);
    }
    let target = shared::with_descriptors(&[fd as u32], |files| {
        files.target(fd as u32).map_err(crate::error)
    })?;
    match target {
        Target::Signalfd(id) => Ok(id),
        _ => Err(EINVAL),
    }
}

/// signalfd: with `fd` -1 makes a signalfd that reads the signals of `set`, with a signalfd
/// replaces its set (the flags are checked and no more); the descriptor. SIGKILL and SIGSTOP in
/// `set` are dropped. `flags` are O_CLOEXEC and O_NONBLOCK of the layer; EINVAL for another, and
/// for a descriptor that is no signalfd; EMFILE when the table of the process is full.
pub fn signalfd(fd: c_int, set: u64, flags: c_int) -> Result<c_int, i32> {
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return Err(EINVAL);
    }
    let mask = posix_signals::mask(set).map_err(|_| EINVAL)?;
    if fd != -1 {
        let id = signalfd_of(fd)?;
        locked(|table| slot(table, id).map(|s| s.mask = mask))?;
        // A thread that waits on it must look again with the new set.
        signals::wake_pollers();
        return Ok(fd);
    }
    let id = locked(|table| give(table, flags & O_NONBLOCK != 0, mask)).ok_or(EMFILE)?;
    insert(id, flags & O_CLOEXEC != 0)
}

/// The record of a read for the signal `info`: `struct signalfd_siginfo` of Linux.
fn record(info: &SigInfo, out: &mut [u8]) {
    let (mut code, mut pid, mut uid) = (info.si_code, info.si_pid, info.si_uid);
    if code == posix_types::constants::SI_THREAD {
        // A signal one thread sent to another or to itself (`raise`, `pthread_kill`) says SI_TKILL
        // from this process, as `tgkill` does on Linux.
        code = proto_process::SI_TKILL;
        pid = crate::process::getpid();
        uid = crate::process::getuid();
    }
    out[..RECORD].fill(0);
    out[0..4].copy_from_slice(&(info.si_signo as u32).to_ne_bytes());
    out[4..8].copy_from_slice(&info.si_errno.to_ne_bytes());
    out[8..12].copy_from_slice(&code.to_ne_bytes());
    out[12..16].copy_from_slice(&(pid as u32).to_ne_bytes());
    out[16..20].copy_from_slice(&uid.to_ne_bytes());
    if code == proto_process::SI_QUEUE || code == proto_process::SI_TIMER {
        // The value of sigqueue (and a timer's): ssi_int is its low word, ssi_ptr all of it.
        out[44..48].copy_from_slice(&(info.si_value as u32).to_ne_bytes());
        out[48..56].copy_from_slice(&info.si_value.to_ne_bytes());
    } else {
        out[40..44].copy_from_slice(&info.si_status.to_ne_bytes());
    }
}

/// read: as many records as the signals waiting for the calling thread and the room of `out`
/// allow, at least one; the bytes. EINVAL for room under one record. With none waiting: EAGAIN
/// with O_NONBLOCK, otherwise the read waits for the first as a sigwait does (a point of
/// cancellation).
pub fn read(id: u32, out: &mut [u8]) -> Result<usize, i32> {
    if out.len() < RECORD {
        return Err(EINVAL);
    }
    let (mask, nonblock) = locked(|table| slot(table, id).map(|s| (s.mask, s.nonblock)))?;
    let first = match signals::take_blocked(mask) {
        Some(taken) => taken,
        None if nonblock => return Err(EAGAIN),
        None => signals::wait_blocked(mask)?,
    };
    record(&first.1, out);
    let mut length = RECORD;
    while out.len() - length >= RECORD {
        let Some((_, info)) = signals::take_blocked(mask) else {
            break;
        };
        record(&info, &mut out[length..]);
        length += RECORD;
    }
    Ok(length)
}

/// The signals the signalfd `id` reads (0 for a stale number).
pub(crate) fn mask(id: u32) -> u64 {
    locked(|table| slot(table, id).map_or(0, |s| s.mask))
}

/// What a wait needs to know of a signalfd in its set: a read would find a signal now.
pub(crate) fn look(id: u32) -> bool {
    signals::readable(mask(id))
}

/// F_GETFL (`set` None) or F_SETFL of a signalfd: O_RDWR with its O_NONBLOCK, or 0 once set.
pub(crate) fn status_flags(id: u32, set: Option<c_int>) -> Result<c_int, i32> {
    locked(|table| {
        let slot = slot(table, id)?;
        Ok(match set {
            None => O_RDWR | if slot.nonblock { O_NONBLOCK } else { 0 },
            Some(flags) => {
                slot.nonblock = flags & O_NONBLOCK != 0;
                0
            }
        })
    })
}

/// The last descriptor of the signalfd closed: its place is free.
pub fn release(id: u32) {
    locked(|table| {
        if let Ok(slot) = slot(table, id) {
            let generation = slot.generation;
            *slot = Slot::EMPTY;
            slot.generation = generation;
        }
    });
}

/// What an exec carries of the signalfd `id` (`proto_loader::Names::Signalfd`): the word and the
/// set.
pub(crate) fn carried(id: u32) -> Option<(u32, u64)> {
    locked(|table| {
        let slot = slot(table, id).ok()?;
        let word = if slot.nonblock {
            proto_loader::SIGNALFD_NONBLOCK
        } else {
            0
        };
        Some((word, slot.mask))
    })
}

/// The signalfd of a new image made from what the old one carried: its number, or None when the
/// table is full.
pub fn inherit(word: u32, mask: u64) -> Option<u32> {
    locked(|table| give(table, word & proto_loader::SIGNALFD_NONBLOCK != 0, mask))
}
