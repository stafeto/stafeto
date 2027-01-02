// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The CLOSE that a number or a hold owes its service (#1953). Between the moment the number goes
//! and the answer of the service, the description is named by the record alone (posix_fs::release).
//! The thread that sends it is inside a section: a stop, for an exec or a fork, waits for it, and
//! the record goes before the section ends. A signal that takes the request back ends the section
//! first, so a handler runs or the thread parks, and the request goes again while the record is
//! still the thread's.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use posix_fd::OwnerToken;
use posix_fs::release::ReleaseToken;
use posix_fs::{FsError, PosixFs, Target, Transport};

/// The records with no owner, so a file call looks for them only when there is one.
static ORPHANS: AtomicUsize = AtomicUsize::new(0);
/// The record each thread is sending, by its number less one; 0 for none.
static SENDING: [AtomicU64; crate::relibc::PLACES] =
    [const { AtomicU64::new(0) }; crate::relibc::PLACES];

/// The records of each thread whose send has not returned, by its place: a thread that ended
/// inside one, or jumped out of it, leaves the count above zero.
static IN_FLIGHT: [AtomicUsize; crate::relibc::PLACES] =
    [const { AtomicUsize::new(0) }; crate::relibc::PLACES];

fn place() -> Option<usize> {
    // SAFETY: a block lives while its thread runs (posix-thread).
    let block = unsafe { posix_thread::block().as_ref() }?;
    let place = usize::try_from(block.thread_id).ok()?.checked_sub(1)?;
    (place < crate::relibc::PLACES).then_some(place)
}

/// A record that was begun, and the owner that sends it.
pub(crate) type Begun = Option<(ReleaseToken, OwnerToken)>;

pub(crate) fn owner() -> Option<OwnerToken> {
    crate::relibc::open_owner()
        .ok()
        .and_then(|owner| OwnerToken::new(owner).ok())
}

fn sending() -> Option<&'static AtomicU64> {
    place().map(|place| &SENDING[place])
}

/// Whether `release` is a request to a service whose answer the process waits for. A socket's
/// CLOSE is a long operation of its own, which a signal ends.
fn asks_a_service(release: Target) -> bool {
    matches!(
        release,
        Target::Ram(_)
            | Target::Random(_)
            | Target::Pipe(_)
            | Target::Fifo(_)
            | Target::Tty(_)
            | Target::Data(_)
            | Target::Layer(_)
    )
}

/// Records `release` under the lock that took it; the caller asked `Releases::free` under the
/// same lock. A thread with no owner records nothing.
pub(crate) fn record(files: &mut PosixFs, release: Option<Target>) -> Begun {
    let target = release.filter(|&target| asks_a_service(target))?;
    let owner = owner()?;
    let token = files
        .releases()
        .begin(target, owner, crate::change::frame())?;
    if let Some(place) = place() {
        IN_FLIGHT[place].fetch_add(1, Ordering::Relaxed);
    }
    Some((token, owner))
}

/// Sends `release` of the record `begun`, with no lock held. Ok when someone else sent it: an
/// exec that stopped this thread and then failed, or the parent of a forked child.
pub(crate) fn send(
    transport: Transport,
    release: Option<Target>,
    begun: Begun,
) -> Result<(), FsError> {
    let Some((token, owner)) = begun else {
        // With no record nobody else would send it.
        return release_to_the_end(transport, release);
    };
    // The deliberate break `break-posix-record-first`: the record goes before the request,
    // and an exec that stops the thread between them sends nothing.
    if cfg!(feature = "break-posix-record-first") {
        finish(token, owner);
    }
    #[cfg(feature = "probe-place-hook")]
    crate::data::probe_closing();
    let marker = sending();
    // The section first: no handler runs while the mark says a record is being sent, outside
    // `again`, which takes the mark off before it lets one in.
    let (previous, token_raw) = (marker, token.raw());
    let previous = if cfg!(feature = "break-posix-mark-first") {
        // The deliberate break: the mark first, and a handler may jump out before the section.
        let previous = swap(previous, token_raw);
        marking();
        enter();
        previous
    } else {
        enter();
        marking();
        swap(previous, token_raw)
    };
    let result = if cfg!(feature = "break-posix-record-first") || live(token, owner) {
        loop {
            match transport.release(release) {
                Err(FsError::Interrupted) if again() => continue,
                result => break result,
            }
        }
    } else {
        Ok(())
    };
    let mine = cfg!(feature = "break-posix-record-first") || finish(token, owner);
    if let Some(place) = place() {
        // `record` counted this send, or `pay_one` when it claimed an orphan.
        let _ = IN_FLIGHT[place].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            count.checked_sub(1)
        });
    }
    if let Some(marker) = marker {
        marker.store(previous, Ordering::SeqCst);
    }
    if !cfg!(feature = "break-posix-record-first") {
        posix_sync::leave();
    }
    if mine { result } else { Ok(()) }
}

fn enter() {
    if !cfg!(feature = "break-posix-record-first") {
        posix_sync::enter();
    }
}

fn swap(marker: Option<&'static AtomicU64>, raw: u64) -> u64 {
    marker.map_or(0, |marker| marker.swap(raw, Ordering::SeqCst))
}

/// The step of the probe between the section and the mark.
fn marking() {
    #[cfg(feature = "probe-place-hook")]
    crate::data::probe_marking();
}

fn live(token: ReleaseToken, owner: OwnerToken) -> bool {
    crate::shared::with_files(|files| Ok(files.releases().live(token, owner))).unwrap_or(false)
}

fn finish(token: ReleaseToken, owner: OwnerToken) -> bool {
    crate::shared::with_files(|files| Ok(files.releases().finish(token, owner))).unwrap_or(false)
}

/// The service took back the request of the calling thread, or answered that it did nothing:
/// where the thread sends a record, its section ends, so that a handler runs or the thread parks
/// for a stop. Whether to send again: false once the record is no longer the thread's.
pub(crate) fn again() -> bool {
    let Some(marker) = sending() else {
        return true;
    };
    let raw = marker.swap(0, Ordering::SeqCst);
    let (Some(token), Some(owner)) = (ReleaseToken::from_raw(raw), owner()) else {
        return true;
    };
    posix_sync::leave();
    posix_sync::enter();
    marker.store(raw, Ordering::SeqCst);
    live(token, owner)
}

/// Whether the calling thread was sending a record that someone else has sent since: the error
/// of its request says nothing about the description.
#[cfg(any(feature = "data", feature = "layer"))]
pub(crate) fn sent_elsewhere() -> bool {
    let raw = sending().map_or(0, |marker| marker.load(Ordering::SeqCst));
    match (ReleaseToken::from_raw(raw), owner()) {
        (Some(token), Some(owner)) => !live(token, owner),
        _ => false,
    }
}

/// Takes what `take` gives back and sends its release: the place of the record is found before
/// anything is taken, so nothing goes that could not be recorded.
pub(crate) fn released(
    mut take: impl FnMut(&mut PosixFs) -> Option<Target>,
) -> Result<Result<(), FsError>, i32> {
    loop {
        let step = crate::shared::with_files(|files| {
            // A thread with no owner records nothing and needs no place.
            if !files.releases().free() && owner().is_some() {
                return Ok(None);
            }
            let release = take(files);
            let begun = record(files, release);
            Ok(Some((files.transport(), release, begun)))
        })?;
        match step {
            Some((transport, release, begun)) => return Ok(send(transport, release, begun)),
            None => wait_for_place(),
        }
    }
}

/// Every place is taken: send one that no thread is sending (one with no owner, or one of the
/// calling thread's own, whose call a handler interrupted), or sleep a moment, so that the
/// threads that hold the places run, whatever their priority.
pub(crate) fn wait_for_place() {
    if !pay_one(true) {
        // A signal that cuts the sleep short is delivered, and the wait goes on.
        let _ = crate::threads::sleep::pause(1_000_000);
    }
}

/// A record with no owner was taken.
fn counted_off() {
    let counted = ORPHANS
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
            count.checked_sub(1)
        })
        .is_ok();
    debug_assert!(counted, "a record with no owner that nothing counted");
}

/// Sends one record with no owner, or with `own` also one of the caller's. Whether it did.
fn pay_one(own: bool) -> bool {
    let Some(owner) = owner() else {
        return false;
    };
    let found = crate::shared::with_files(|files| {
        // With the others stopped no owner of a record can send it, and each may hold a
        // place: the stopper takes any, as an exec does.
        if crate::signals::stopping_others() {
            let taken = files.releases().take_any();
            if let Some((_, true)) = taken {
                counted_off();
            }
            return Ok(taken.map(|(target, _)| (files.transport(), None, target)));
        }
        let frame = crate::change::frame();
        let mut found = files.releases().claim(owner, frame);
        if found.is_some() {
            counted_off();
        } else if own {
            found = files.releases().own(owner, frame);
        }
        // The record is now one of this thread's sends, and `send` takes it off the count:
        // without this a send inside another, its own or not, takes the outer one off.
        if found.is_some()
            && let Some(place) = place()
        {
            IN_FLIGHT[place].fetch_add(1, Ordering::Relaxed);
        }
        Ok(found.map(|(token, target)| (files.transport(), Some(token), target)))
    });
    let Ok(Some((transport, token, target))) = found else {
        return false;
    };
    let _ = send(transport, Some(target), token.map(|token| (token, owner)));
    true
}

/// The probe of `cargo xtask layer-posix write`: the records with no owner in the high half and
/// the taken places in the low half.
#[cfg(feature = "probe-place-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_close_records() -> u64 {
    let orphans = ORPHANS.load(Ordering::SeqCst) as u64;
    let taken = crate::shared::with_files(|files| Ok(files.releases().taken()));
    orphans << 32 | taken.unwrap_or(u32::MAX as usize) as u64
}

/// A file call begins: the records that a jump or an ended thread left go first, so that what
/// the call sees (the end of a pipe, a free description) has them closed.
pub(crate) fn pay_orphans() {
    if ORPHANS.load(Ordering::SeqCst) != 0 {
        while pay_one(false) {}
    }
}

/// `owner` jumps to `target`: the records of the calls it leaves wait for any thread.
pub(crate) fn jump(files: &mut PosixFs, owner: OwnerToken, target: entries::Frame) {
    let left = files.releases().jump(owner, target);
    ORPHANS.fetch_add(left, Ordering::SeqCst);
}

/// The thread `owner` ends or is gone: its records wait for any thread. False when the lock of
/// the files was not free.
pub(crate) fn detach(owner: u64) -> bool {
    let Ok(owner) = OwnerToken::new(owner) else {
        return false;
    };
    crate::shared::try_with_files(|files| {
        let left = files.releases().orphan(owner);
        ORPHANS.fetch_add(left, Ordering::SeqCst);
        Ok(())
    })
    .is_ok()
}

/// The ending thread sends its own records. One with none in flight asks for no lock.
pub(crate) fn pay_own() {
    let Some(place) = place() else {
        return;
    };
    if IN_FLIGHT[place].load(Ordering::Relaxed) != 0 {
        while pay_one(true) {}
        IN_FLIGHT[place].store(0, Ordering::Relaxed);
    }
}

/// Sends `release` until the service has taken it: Interrupted says it has not, and no record
/// is left, so nobody else would send it.
pub(crate) fn release_to_the_end(
    transport: Transport,
    release: Option<Target>,
) -> Result<(), FsError> {
    loop {
        match transport.release(release) {
            Err(FsError::Interrupted) => {}
            result => return result,
        }
    }
}

/// The child of a fork starts with no record (posix_fs drops them) and no thread sending one.
pub(crate) fn after_fork() {
    ORPHANS.store(0, Ordering::SeqCst);
    for (sending, count) in SENDING.iter().zip(&IN_FLIGHT) {
        sending.store(0, Ordering::SeqCst);
        count.store(0, Ordering::Relaxed);
    }
}

/// An exec, with the other threads stopped: every record goes before the sessions move. No
/// other thread is inside a send, and none sends its record after this.
pub(crate) fn send_all() -> bool {
    loop {
        let next = crate::shared::with_files(|files| {
            Ok(files
                .releases()
                .take_any()
                .map(|(target, _)| (files.transport(), target)))
        });
        match next {
            Ok(Some((transport, target))) => {
                let _ = release_to_the_end(transport, Some(target));
            }
            Ok(None) => {
                ORPHANS.store(0, Ordering::SeqCst);
                return true;
            }
            Err(_) => return false,
        }
    }
}
