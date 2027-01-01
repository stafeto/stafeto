// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The identity a CLONE is counted for (#1837) and a right to a port is
//! checked by (#1848): what the process service vouched for, and who may wait
//! in the queue of the thread that asks it.
//! The queue is in `roots.rs`; the rule of its places and the states of one
//! are here.

use core::sync::atomic::{AtomicU32, Ordering};

/// The age at which an answer that no CLONE came for gives its place to the
/// next request (`Place`): the client repeats within 16 ms.
pub const STALE_NS: u64 = 50_000_000;

/// The phases of a place of the queue: free, being filled by an instance,
/// filled, being asked about by the thread, answered.
pub const FREE: u32 = 0;
pub const FILLING: u32 = 1;
pub const QUEUED: u32 = 2;
pub const ASKING: u32 = 3;
pub const DONE: u32 = 4;
const PHASE: u32 = 7;
/// The session went while its request waited or was being asked about.
const GONE: u32 = 8;
/// One claim of a place in its word: a word read before a claim matches no
/// word after it.
const CLAIM: u32 = 16;

/// The state of one place of the queue, in one word: the phase, `GONE` and
/// the count of claims. Every transition that two threads may make at once is
/// one exchange of the word, so none of them acts on a place that changed
/// since it was read.
pub struct Place(AtomicU32);

impl Default for Place {
    fn default() -> Place {
        Place::new()
    }
}

impl Place {
    pub const fn new() -> Place {
        Place(AtomicU32::new(FREE))
    }

    /// The word now.
    pub fn word(&self) -> u32 {
        self.0.load(Ordering::SeqCst)
    }

    /// The phase of `word`.
    pub fn phase(word: u32) -> u32 {
        word & PHASE
    }

    fn exchange(&self, from: u32, to: u32) -> bool {
        self.0
            .compare_exchange(from, to, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// An instance takes the place when it is free.
    pub fn claim(&self) -> bool {
        let word = self.word();
        Self::phase(word) == FREE && self.exchange(word, word.wrapping_add(CLAIM) | FILLING)
    }

    /// The instance that filled the place hands it to the thread (`QUEUED`)
    /// or gives it up (`FREE`).
    pub fn filled(&self, phase: u32) {
        let word = self.word();
        self.0.store(word & !PHASE | phase, Ordering::SeqCst);
    }

    /// The thread takes a filled request: None when there is none, else
    /// whether its session is still there.
    pub fn start_asking(&self) -> Option<bool> {
        loop {
            let word = self.word();
            if Self::phase(word) != QUEUED {
                return None;
            }
            if self.exchange(word, word & !PHASE | ASKING) {
                return Some(word & GONE == 0);
            }
        }
    }

    /// The thread ends its request: the answer stays for the session to take,
    /// unless there is none or the session went.
    pub fn finish(&self, answered: bool) {
        loop {
            let word = self.word();
            let phase = if answered && word & GONE == 0 {
                DONE
            } else {
                FREE
            };
            if self.exchange(word, word & !(PHASE | GONE) | phase) {
                return;
            }
        }
    }

    /// The session of the request that `word` was read with went: an answer
    /// goes, a request that waits is marked. False when the word changed
    /// since, and the place is read again.
    pub fn leave(&self, word: u32) -> bool {
        match Self::phase(word) {
            DONE => self.free_done(word),
            QUEUED | ASKING => self.exchange(word, word | GONE),
            _ => true,
        }
    }

    /// The answer that `word` was read with leaves the queue, taken or given
    /// up. False when the word changed since.
    pub fn free_done(&self, word: u32) -> bool {
        Self::phase(word) == DONE && self.exchange(word, word & !PHASE | FREE)
    }
}

/// The requests for an identity that wait or are being asked about, over all
/// instances.
pub const ASKS: usize = 16;
/// The places of the queue that only a session charged to the superuser, or
/// to no user, takes.
pub const ASKS_FOR_ROOT: usize = 4;
/// The places of the queue that the sessions charged to one user take.
pub const ASKS_OF_A_USER: usize = 4;

/// What the process service vouched for a session: the real user ID and the
/// generation of the record it was read in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Who {
    pub uid: u32,
    /// The effective user ID, which the right to a port goes by.
    pub euid: u32,
    pub index: u32,
    pub generation: u64,
    /// The identity is a loader's: it serves one request.
    pub loader: bool,
}

/// A request that holds a place of the queue: the instance and the label of
/// its session, and the user the session is charged to (0 for none).
#[derive(Clone, Copy, Debug)]
pub struct Waiting {
    pub instance: u8,
    pub label: u64,
    pub charged: u32,
    /// A CLONE: its client repeats it, so a session holds one place for it. A
    /// request that waits for its reply (a bind) holds one for each thread
    /// that is in it.
    pub once: bool,
}

/// Whether the session `asking` may take a place of the queue beside
/// `waiting`: one CLONE of a session at a time, `ASKS_OF_A_USER` of the
/// sessions charged to one user, and the last `ASKS_FOR_ROOT` places for the
/// sessions charged to user 0 or to none.
pub fn may_wait(waiting: impl Iterator<Item = Waiting>, asking: Waiting) -> bool {
    let (mut all, mut users, mut same) = (0, 0, 0);
    for other in waiting {
        if other.once
            && asking.once
            && other.instance == asking.instance
            && other.label == asking.label
        {
            return false;
        }
        all += 1;
        users += usize::from(other.charged != 0);
        same += usize::from(other.charged == asking.charged);
    }
    if all >= ASKS {
        return false;
    }
    asking.charged == 0 || (same < ASKS_OF_A_USER && users < ASKS - ASKS_FOR_ROOT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(label: u64, charged: u32) -> Waiting {
        Waiting {
            instance: 0,
            label,
            charged,
            once: true,
        }
    }

    #[test]
    fn a_session_may_wait_in_two_binds_within_the_share_of_its_user() {
        let bind = |label, charged| Waiting {
            once: false,
            ..session(label, charged)
        };
        assert!(may_wait([bind(1, 1000)].into_iter(), bind(1, 1000)));
        assert!(may_wait([session(1, 1000)].into_iter(), bind(1, 1000)));
        assert!(may_wait([bind(1, 1000)].into_iter(), session(1, 1000)));
        let four = [1, 1, 1, 1].map(|l| bind(l, 1000));
        assert!(!may_wait(four.into_iter(), bind(1, 1000)));
    }

    #[test]
    fn a_session_waits_once_and_a_user_four_times() {
        let waiting = [session(1, 1000), session(2, 1000), session(3, 1000)];
        let ask = |a| may_wait(waiting.into_iter(), a);
        assert!(!ask(session(1, 1000)));
        assert!(ask(session(4, 1000)));
        let four = [1, 2, 3, 4].map(|l| session(l, 1000));
        assert!(!may_wait(four.into_iter(), session(5, 1000)));
        assert!(may_wait(four.into_iter(), session(5, 1001)));
        assert!(may_wait(four.into_iter(), session(5, 0)));
    }

    /// A place whose request the thread asks about.
    fn asking() -> Place {
        let place = Place::new();
        assert!(place.claim());
        assert!(!place.claim());
        place.filled(QUEUED);
        assert_eq!(place.start_asking(), Some(true));
        place
    }

    #[test]
    fn a_session_that_goes_while_it_is_asked_about_leaves_the_place_free() {
        let place = asking();
        assert!(place.leave(place.word()));
        place.finish(true);
        assert_eq!(Place::phase(place.word()), FREE);
        assert!(place.claim());
    }

    #[test]
    fn a_session_that_goes_as_the_answer_comes_leaves_the_place_free() {
        let place = asking();
        // The session's instance read the word before the thread answered.
        let seen = place.word();
        place.finish(true);
        assert!(!place.leave(seen));
        assert!(place.leave(place.word()));
        assert_eq!(Place::phase(place.word()), FREE);
    }

    #[test]
    fn a_session_that_went_marks_no_later_request() {
        let place = asking();
        let seen = place.word();
        place.finish(false);
        assert!(place.claim());
        place.filled(QUEUED);
        assert!(!place.leave(seen));
        assert_eq!(place.start_asking(), Some(true));
        place.finish(true);
        assert_eq!(Place::phase(place.word()), DONE);
        // An answer is taken or given up once.
        let done = place.word();
        assert!(place.free_done(done));
        assert!(!place.free_done(done));
    }

    #[test]
    fn a_session_that_goes_before_the_thread_is_not_asked_about() {
        let place = Place::new();
        assert!(place.claim());
        place.filled(QUEUED);
        assert!(place.leave(place.word()));
        assert_eq!(place.start_asking(), Some(false));
        place.finish(false);
        assert_eq!(Place::phase(place.word()), FREE);
    }

    #[test]
    fn the_last_places_are_for_the_sessions_of_no_user() {
        let users: [Waiting; 12] =
            core::array::from_fn(|i| session(i as u64 + 1, 1000 + i as u32 / 4));
        assert!(!may_wait(users.into_iter(), session(20, 2000)));
        assert!(may_wait(users.into_iter(), session(20, 0)));
        let full: [Waiting; ASKS] = core::array::from_fn(|i| session(i as u64 + 1, 0));
        assert!(!may_wait(full.into_iter(), session(20, 0)));
        // The same label of another instance is another session.
        let other = Waiting {
            instance: 1,
            ..session(1, 0)
        };
        assert!(may_wait([session(1, 0)].into_iter(), other));
    }
}
