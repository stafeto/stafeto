// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The orders of the loop for the data thread (#663, slice 3). A step of the loop that needs the
//! data file service does not wait for it: it writes an order in its place of this table, the data
//! thread (`datathread.rs`) sends it on its own session and writes the answer, and the loop takes
//! the answer in a later step, which stays in its stage until then (`posted`).
//!
//! There are `PLACES` places: one for each job of the table of jobs (`JOBS`), one for the build of
//! the index (`BUILD`) and the rest in reserve. A place is free, posted (the loop wrote the order),
//! taken (the thread has it) or ended (the thread wrote the answer, which the loop takes, or drops
//! when it is no answer to the order the step asks now). An order with no reply (a CLOSE) frees its
//! place when the thread is done with it. The state is an atomic with a release store at each
//! change by the writer and an acquire load by the reader, as the table of the copies is: the loop
//! owns a place when it is free or ended, the thread owns it when it is taken.

use core::cell::UnsafeCell;
use core::sync::atomic::{
    AtomicU8, AtomicU32, AtomicU64, Ordering::AcqRel, Ordering::Acquire, Ordering::Release,
};

/// The places for the jobs of the table of jobs.
pub const JOBS: usize = 8;
/// The place of the build of the index.
pub const BUILD: usize = JOBS;
/// The place of the reaper in the table of the change thread (the reads' table uses it for the
/// closes of owners that went).
pub const REAPER: usize = 9;
/// The places in all.
pub const PLACES: usize = 12;
/// The places that belong to no job and no build: the closes of descriptions whose owner went
/// while its order was at the thread (`Core::drain_closes`).
pub const SPARE: [usize; 3] = [9, 10, 11];
/// The most bytes of an order or of an answer: a message.
pub const BYTES: usize = abi::MESSAGE_MAX;

pub const FREE: u8 = 0;
pub const POSTED: u8 = 1;
pub const TAKEN: u8 = 2;
pub const ENDED: u8 = 3;

struct Place {
    state: AtomicU8,
    /// The order of the posting, so the thread takes the earliest first.
    seq: AtomicU64,
    /// The level of the request the order is for (0 for the service's own work).
    level: AtomicU8,
    /// The generation of the owner of the place (a job number or the build is reused): raised
    /// whenever a job or the build takes the place. The order records it, and an answer is the
    /// owner's only when the two are the same.
    owner: AtomicU32,
    order_owner: AtomicU32,
    /// The thread frees the place itself when it has sent the order (a CLOSE).
    no_reply: AtomicU8,
    request: UnsafeCell<[u8; BYTES]>,
    request_len: UnsafeCell<usize>,
    answer: UnsafeCell<[u8; BYTES]>,
    answer_len: UnsafeCell<usize>,
    /// The handle the answer carried (an EXPORT), as the thread took it; 0 for none.
    handle: UnsafeCell<u64>,
}

impl Place {
    const fn new() -> Place {
        Place {
            state: AtomicU8::new(FREE),
            seq: AtomicU64::new(0),
            level: AtomicU8::new(0),
            owner: AtomicU32::new(1),
            order_owner: AtomicU32::new(0),
            no_reply: AtomicU8::new(0),
            request: UnsafeCell::new([0; BYTES]),
            request_len: UnsafeCell::new(0),
            answer: UnsafeCell::new([0; BYTES]),
            answer_len: UnsafeCell::new(0),
            handle: UnsafeCell::new(0),
        }
    }
}

/// The first `len` bytes of a buffer of a place.
///
/// # Safety
/// The caller owns the place (see `Orders`), so no one writes the buffer meanwhile.
unsafe fn bytes(cell: &UnsafeCell<[u8; BYTES]>, len: usize) -> &[u8] {
    // SAFETY: the buffer is BYTES long, `len` is not more, and the caller owns it.
    unsafe { core::slice::from_raw_parts(cell.get().cast::<u8>(), len.min(BYTES)) }
}

/// The first `len` bytes of a buffer of a place, to write.
///
/// # Safety
/// As `bytes`, and no one reads the buffer meanwhile.
#[allow(clippy::mut_from_ref)]
unsafe fn bytes_mut(cell: &UnsafeCell<[u8; BYTES]>, len: usize) -> &mut [u8] {
    // SAFETY: as `bytes`.
    unsafe { core::slice::from_raw_parts_mut(cell.get().cast::<u8>(), len.min(BYTES)) }
}

/// The table of the orders.
pub struct Orders {
    places: [Place; PLACES],
    next: AtomicU64,
    /// The places that are not free: the loop asks it in every step (`highest_level`), and the
    /// look at the places is made only when it is not 0.
    used: AtomicU32,
}

// SAFETY: a place's cells are written by the side that owns its state (the loop when it is free or
// ended, the thread when it is taken) and read by the other after the release store of the state
// that follows the write.
unsafe impl Sync for Orders {}

impl Default for Orders {
    fn default() -> Self {
        Orders::new()
    }
}

/// What `Orders::post` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Post {
    Posted,
    /// The place is not free: an order of it is at the thread, or its answer is not taken.
    Busy,
}

impl Orders {
    pub const fn new() -> Orders {
        Orders {
            places: [const { Place::new() }; PLACES],
            next: AtomicU64::new(1),
            used: AtomicU32::new(0),
        }
    }

    /// The state of `place`.
    pub fn state(&self, place: usize) -> u8 {
        self.places[place].state.load(Acquire)
    }

    /// The loop writes the order `request` in `place` (free), at `level`, with no reply when
    /// `no_reply`.
    pub fn post(&self, place: usize, level: u8, no_reply: bool, request: &[u8]) -> Post {
        let p = &self.places[place];
        if p.state.load(Acquire) != FREE || request.len() > BYTES {
            return Post::Busy;
        }
        // SAFETY: the place is FREE: the thread does not look at it before the store below.
        unsafe {
            bytes_mut(&p.request, request.len()).copy_from_slice(request);
            *p.request_len.get() = request.len();
            *p.handle.get() = 0;
        }
        p.level.store(level, Release);
        p.order_owner.store(p.owner.load(Acquire), Release);
        p.no_reply.store(u8::from(no_reply), Release);
        p.seq.store(
            self.next
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed),
            Release,
        );
        self.used.fetch_add(1, AcqRel);
        p.state.store(POSTED, Release);
        Post::Posted
    }

    /// A job or the build takes `place`: what an earlier owner left there (an order at the thread,
    /// an answer not taken) is no longer the new owner's.
    pub fn new_owner(&self, place: usize) {
        self.places[place].owner.fetch_add(1, AcqRel);
    }

    /// Whether the order of `place` (ended) is the order of an owner that is gone.
    pub fn orphaned(&self, place: usize) -> bool {
        let p = &self.places[place];
        p.state.load(Acquire) == ENDED && p.order_owner.load(Acquire) != p.owner.load(Acquire)
    }

    /// The bytes of the order in `place` (ended, with a reply): to see what method it was.
    pub fn request_of(&self, place: usize) -> Option<&[u8]> {
        let p = &self.places[place];
        if p.state.load(Acquire) != ENDED {
            return None;
        }
        // SAFETY: ENDED is the thread's last word on the place; the loop owns it now.
        unsafe { Some(bytes(&p.request, *p.request_len.get())) }
    }

    /// Whether the order in `place` (ended) is the order `request` of the present owner: the same
    /// owner generation, the same method and the same bytes of the body, all of them.
    pub fn matches(&self, place: usize, request: &[u8]) -> bool {
        let p = &self.places[place];
        if p.state.load(Acquire) != ENDED || self.orphaned(place) {
            return false;
        }
        // SAFETY: ENDED is the thread's last word on the place; the loop owns it now.
        unsafe { bytes(&p.request, *p.request_len.get()) == request }
    }

    /// The answer of `place` (ended) and the handle it carried (0 for none).
    pub fn answer(&self, place: usize) -> Option<(&[u8], u64)> {
        let p = &self.places[place];
        if p.state.load(Acquire) != ENDED {
            return None;
        }
        // SAFETY: as `matches`.
        unsafe { Some((bytes(&p.answer, *p.answer_len.get()), *p.handle.get())) }
    }

    /// The loop is done with the answer of `place`: it goes back to free.
    pub fn free(&self, place: usize) {
        let p = &self.places[place];
        if p.state.load(Acquire) == ENDED {
            p.level.store(0, Release);
            p.state.store(FREE, Release);
            self.used.fetch_sub(1, AcqRel);
        }
    }

    /// The highest level of the orders at the thread or waiting for the loop's take: what the
    /// orders lend the data thread (`lent`). 0 when none has a level.
    pub fn highest_level(&self) -> u8 {
        if self.used.load(Acquire) == 0 {
            return 0;
        }
        self.places
            .iter()
            .filter(|p| p.state.load(Acquire) != FREE)
            .map(|p| p.level.load(Acquire))
            .max()
            .unwrap_or(0)
    }

    /// The highest level of the orders posted behind the one the thread has in hand, 0 for none:
    /// the thread takes the earliest first, so the one in hand, or about to be, is the earliest of
    /// those not ended, and every other posted one waits for it.
    pub fn level_behind(&self) -> u8 {
        // The break `break-layerd-queued-unlent`: the orders behind lend nothing.
        if self.used.load(Acquire) == 0 || cfg!(feature = "break-layerd-queued-unlent") {
            return 0;
        }
        let open = || {
            self.places
                .iter()
                .filter(|p| matches!(p.state.load(Acquire), POSTED | TAKEN))
        };
        let Some(first) = open().map(|p| p.seq.load(Acquire)).min() else {
            return 0;
        };
        open()
            .filter(|p| p.seq.load(Acquire) != first)
            .map(|p| p.level.load(Acquire))
            .max()
            .unwrap_or(0)
    }

    /// The orders that are not free (posted, taken or ended).
    pub fn busy(&self) -> usize {
        self.places
            .iter()
            .filter(|p| p.state.load(Acquire) != FREE)
            .count()
    }

    /// The thread takes the earliest posted order: its place, the bytes of the order copied to
    /// `out`, the count of bytes and whether it has no reply.
    pub fn take(&self, out: &mut [u8; BYTES]) -> Option<(usize, usize, bool)> {
        let mut best: Option<(usize, u64)> = None;
        for (i, p) in self.places.iter().enumerate() {
            if p.state.load(Acquire) == POSTED {
                let seq = p.seq.load(Acquire);
                if best.is_none_or(|(_, s)| seq < s) {
                    best = Some((i, seq));
                }
            }
        }
        let (i, _) = best?;
        let p = &self.places[i];
        // SAFETY: POSTED is the loop's last word on the place; the thread owns it from here.
        let len = unsafe {
            let len = *p.request_len.get();
            out[..len].copy_from_slice(bytes(&p.request, len));
            len
        };
        p.state.store(TAKEN, Release);
        Some((i, len, p.no_reply.load(Acquire) != 0))
    }

    /// The thread has the answer of the order of `place`: written and ended. `handle` is the handle
    /// the answer carried. An order with no reply frees the place.
    pub fn finish(&self, place: usize, answer: &[u8], handle: u64) {
        let p = &self.places[place];
        if p.no_reply.load(Acquire) != 0 {
            p.level.store(0, Release);
            p.state.store(FREE, Release);
            self.used.fetch_sub(1, AcqRel);
            return;
        }
        // SAFETY: the place is TAKEN: the loop does not look at it before the store below.
        unsafe {
            let n = answer.len().min(BYTES);
            bytes_mut(&p.answer, n).copy_from_slice(&answer[..n]);
            *p.answer_len.get() = n;
            *p.handle.get() = handle;
        }
        p.state.store(ENDED, Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_goes_from_free_to_posted_taken_ended_and_free() {
        let t = Orders::new();
        assert_eq!(t.state(3), FREE);
        assert_eq!(t.post(3, 30, false, b"order"), Post::Posted);
        assert_eq!(t.state(3), POSTED);
        // A second order in a place that is not free waits.
        assert_eq!(t.post(3, 30, false, b"another"), Post::Busy);
        let mut out = [0; BYTES];
        assert_eq!(t.take(&mut out), Some((3, 5, false)));
        assert_eq!(&out[..5], b"order");
        assert_eq!(t.state(3), TAKEN);
        assert!(t.take(&mut out).is_none());
        assert!(t.answer(3).is_none());
        t.finish(3, b"answer", 77);
        assert_eq!(t.state(3), ENDED);
        assert!(t.matches(3, b"order"));
        assert!(!t.matches(3, b"orders"));
        assert!(!t.matches(3, b"ordeR"));
        assert_eq!(t.answer(3), Some((&b"answer"[..], 77)));
        t.free(3);
        assert_eq!(t.state(3), FREE);
        assert_eq!(t.post(3, 0, false, b"next"), Post::Posted);
    }

    #[test]
    fn an_order_with_no_reply_frees_its_place_when_the_thread_is_done() {
        let t = Orders::new();
        assert_eq!(t.post(BUILD, 0, true, b"close"), Post::Posted);
        let mut out = [0; BYTES];
        assert_eq!(t.take(&mut out), Some((BUILD, 5, true)));
        assert_eq!(t.state(BUILD), TAKEN);
        t.finish(BUILD, b"", 0);
        assert_eq!(t.state(BUILD), FREE);
    }

    #[test]
    fn the_thread_takes_the_earliest_order_first() {
        let t = Orders::new();
        for place in [5, 1, 9, 0] {
            assert_eq!(t.post(place, 0, false, &[place as u8]), Post::Posted);
        }
        let mut out = [0; BYTES];
        let order: Vec<usize> = (0..4).map(|_| t.take(&mut out).unwrap().0).collect();
        assert_eq!(order, [5, 1, 9, 0]);
    }

    #[test]
    fn the_orders_behind_the_one_in_hand_tell_their_level() {
        let orders = Orders::new();
        assert_eq!(orders.level_behind(), 0);
        let mut out = [0; BYTES];
        assert_eq!(orders.post(0, 30, false, b"a"), Post::Posted);
        assert_eq!(orders.level_behind(), 0, "nothing behind it");
        assert_eq!(orders.post(1, 20, false, b"b"), Post::Posted);
        assert_eq!(orders.level_behind(), 20, "not taken yet");
        let (first, ..) = orders.take(&mut out).unwrap();
        assert_eq!((first, orders.level_behind()), (0, 20));
        orders.finish(first, b"", 0);
        assert_eq!(orders.level_behind(), 0, "the one behind is next");
    }

    #[test]
    fn the_levels_of_the_orders_that_are_not_free_are_the_levels_lent() {
        let t = Orders::new();
        assert_eq!(t.highest_level(), 0);
        t.post(0, 20, false, b"a");
        t.post(1, 31, false, b"b");
        assert_eq!(t.highest_level(), 31);
        assert_eq!(t.busy(), 2);
        let mut out = [0; BYTES];
        let (first, ..) = t.take(&mut out).unwrap();
        t.finish(first, b"", 0);
        t.free(first);
        let (second, ..) = t.take(&mut out).unwrap();
        // The order taken still lends its level until the answer is taken.
        assert_eq!(t.highest_level(), 31);
        t.finish(second, b"", 0);
        t.free(second);
        assert_eq!(t.highest_level(), 0);
        assert_eq!(t.busy(), 0);
    }

    #[test]
    fn the_table_holds_twelve_places_eight_of_them_for_the_jobs() {
        assert_eq!(PLACES, 12);
        assert_eq!(JOBS, 8);
        assert_eq!(BUILD, 8);
        const { assert!(BUILD < PLACES) };
        assert_eq!(crate::jobs::JOBS, JOBS);
    }
}
