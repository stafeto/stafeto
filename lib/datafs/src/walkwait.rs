// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wait for the end of a walk (#902).
//!
//! A change that is answered WALKING no longer comes back every 20 ms. The client sends WAIT with
//! `proto_data::WALK_TICKET` and a copy of its own channel (labelled to notify), and the service
//! holds the copy until the walk is over and then notifies it. The request thread answers WAIT and
//! keeps the table; the worker owns the walk and tells the request thread when it ends. The two meet
//! in one flag, `pending` (a walk is on, or a client was told WALKING and none has begun):
//!
//! - the worker sets it before the reply of the job that said WALKING is sent, so a WAIT that follows
//!   the reply sees it set; it clears it first when the walk is over (or cannot begin) and only then
//!   wakes the request thread, which tells every waiter held;
//! - the request thread looks at the flag, stores the waiter, and looks again: a worker that cleared
//!   the flag and woke the request thread between the two looks leaves the waiter to be told by the
//!   wake (it is in the table by then) or, when the second look sees the flag clear, the waiter is
//!   taken back out at once and the answer is 0. No waiter stays held for a walk that is over.

use core::sync::atomic::{AtomicBool, Ordering};

/// The places of the table: the waiters of the walk, over all sessions.
pub const WAITERS: usize = 32;
/// The most places one session holds.
pub const PER_SESSION: usize = 4;

/// What a WAIT gets.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan<P> {
    /// No walk is on: the answer is 0 and the client sends its request again; the waiter, if the
    /// request brought one, comes back to be dropped.
    Over(Option<P>),
    /// The client is held (its waiter, if it brought one, is in the table): the answer is WALKING.
    Held,
    /// The table has no place for it: the waiter comes back and the answer is WALKING with nothing
    /// held, so the client paces its requests as before (20 ms).
    Full(P),
}

/// The notifications held for the end of a walk.
pub struct Waiters<P, const N: usize> {
    slots: [Option<(u64, P)>; N],
}

impl<P, const N: usize> Default for Waiters<P, N> {
    fn default() -> Self {
        Waiters::new()
    }
}

impl<P, const N: usize> Waiters<P, N> {
    pub const fn new() -> Self {
        Waiters {
            slots: [const { None }; N],
        }
    }

    /// The waiters held.
    pub fn len(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Holds `waiter` of the session `owner`: back when the table is full or the session holds
    /// `PER_SESSION` already.
    pub fn add(&mut self, owner: u64, waiter: P) -> Result<(), P> {
        let mine = self
            .slots
            .iter()
            .flatten()
            .filter(|(o, _)| *o == owner)
            .count();
        if mine >= PER_SESSION {
            return Err(waiter);
        }
        match self.slots.iter_mut().find(|s| s.is_none()) {
            Some(slot) => {
                *slot = Some((owner, waiter));
                Ok(())
            }
            None => Err(waiter),
        }
    }

    /// The highest of `level` over the waiters held, 0 with none.
    pub fn highest(&self, level: impl Fn(&P) -> u8) -> u8 {
        self.slots
            .iter()
            .flatten()
            .map(|(_, waiter)| level(waiter))
            .max()
            .unwrap_or(0)
    }

    /// The waiter of `owner` held last, taken out.
    pub fn take_last_of(&mut self, owner: u64) -> Option<P> {
        let at = self
            .slots
            .iter()
            .rposition(|s| matches!(s, Some((o, _)) if *o == owner))?;
        self.slots[at].take().map(|(_, p)| p)
    }

    /// The next waiter to tell, None when none is held.
    pub fn take(&mut self) -> Option<P> {
        self.slots
            .iter_mut()
            .find_map(|s| s.take())
            .map(|(_, waiter)| waiter)
    }

    /// The waiters of the session `owner` go (the session ended).
    pub fn forget_owner(&mut self, owner: u64) {
        for slot in &mut self.slots {
            if matches!(slot, Some((o, _)) if *o == owner) {
                *slot = None;
            }
        }
    }
}

/// A WAIT of the session `owner` that brought `waiter` (or none: it only asks). `pending` is the flag
/// of the worker. The first look, the store and the second look are separate steps so that a test can
/// put the worker's steps between them (`wait_steps`); this is the three together.
pub fn wait<P, const N: usize>(
    waiters: &mut Waiters<P, N>,
    pending: &AtomicBool,
    owner: u64,
    waiter: Option<P>,
) -> Plan<P> {
    // `break-datafs-walk-wait-never-holds`: the answer is always 0, so a client asks again at once.
    if cfg!(feature = "break-datafs-walk-wait-never-holds") || !pending.load(Ordering::SeqCst) {
        return Plan::Over(waiter);
    }
    let Some(waiter) = waiter else {
        return Plan::Held;
    };
    if let Err(back) = waiters.add(owner, waiter) {
        return Plan::Full(back);
    }
    match second_look(waiters, pending, owner) {
        Some(back) => Plan::Over(back),
        None => Plan::Held,
    }
}

/// The second look at the flag, after the waiter was stored: the worker may have cleared it (and woken
/// the request thread) since the first. Then the waiter is taken out again (None inside when a
/// drain told it already) and the answer is 0; with the flag still up the waiter stays held. The
/// break `break-datafs-walk-no-second-look` never looks.
pub fn second_look<P, const N: usize>(
    waiters: &mut Waiters<P, N>,
    pending: &AtomicBool,
    owner: u64,
) -> Option<Option<P>> {
    if cfg!(feature = "break-datafs-walk-no-second-look") || pending.load(Ordering::SeqCst) {
        None
    } else {
        Some(waiters.take_last_of(owner))
    }
}

/// The worker's end of a walk: the flag goes down first. The caller wakes the request thread after
/// it. Whether the flag was up.
pub fn walk_over(pending: &AtomicBool) -> bool {
    pending.swap(false, Ordering::SeqCst)
}

/// The worker's word that a client was told WALKING or a walk began.
pub fn walk_owed(pending: &AtomicBool) {
    pending.store(true, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    type W = Waiters<u32, WAITERS>;

    #[test]
    fn the_highest_level_among_the_waiters_is_told_until_it_goes() {
        let mut w: Waiters<u8, WAITERS> = Waiters::new();
        let flag = AtomicBool::new(true);
        assert_eq!(w.highest(|l| *l), 0);
        assert_eq!(wait(&mut w, &flag, 1, Some(2)), Plan::Held);
        assert_eq!(wait(&mut w, &flag, 2, Some(30)), Plan::Held);
        assert_eq!(w.highest(|l| *l), 30);
        w.forget_owner(2);
        assert_eq!(w.highest(|l| *l), 2);
        w.forget_owner(1);
        assert_eq!(w.highest(|l| *l), 0);
    }

    #[test]
    fn a_wait_with_no_walk_is_answered_at_once_and_a_wait_during_one_is_held() {
        let mut w = W::new();
        let flag = AtomicBool::new(false);
        assert_eq!(wait(&mut w, &flag, 1, Some(7)), Plan::Over(Some(7)));
        assert!(w.is_empty());
        flag.store(true, Ordering::SeqCst);
        assert_eq!(wait(&mut w, &flag, 1, Some(7)), Plan::Held);
        assert_eq!(wait(&mut w, &flag, 1, None), Plan::Held);
        assert_eq!(w.len(), 1);
        assert_eq!(w.take(), Some(7));
        assert_eq!(w.take(), None);
    }

    #[test]
    fn a_session_holds_four_waiters_and_the_table_thirty_two() {
        let mut w = W::new();
        let flag = AtomicBool::new(true);
        for k in 0..4 {
            assert_eq!(wait(&mut w, &flag, 1, Some(k)), Plan::Held);
        }
        assert_eq!(wait(&mut w, &flag, 1, Some(9)), Plan::Full(9));
        for owner in 2..9 {
            for k in 0..4 {
                assert_eq!(wait(&mut w, &flag, owner, Some(k)), Plan::Held);
            }
        }
        assert_eq!(w.len(), WAITERS);
        assert_eq!(wait(&mut w, &flag, 20, Some(5)), Plan::Full(5));
        w.forget_owner(2);
        assert_eq!(w.len(), WAITERS - 4);
        assert_eq!(wait(&mut w, &flag, 20, Some(5)), Plan::Held);
    }

    /// One step of the request thread's WAIT or of the worker's end of the walk, or the handling of
    /// the wake the worker sent.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        FirstLook,
        Store,
        SecondLook,
        Clear,
        Wake,
        /// The request thread tells the waiters, when it has the wake.
        Drain,
    }

    /// The state of the two threads while the steps run one at a time.
    struct Run {
        pending: AtomicBool,
        table: W,
        woken: bool,
        /// The request thread's WAIT: what it saw at the first look, whether it stored the waiter,
        /// and how it ended (None while it runs).
        saw: bool,
        stored: bool,
        answer: Option<bool>,
        told: Vec<u32>,
    }

    impl Run {
        fn new() -> Run {
            Run {
                pending: AtomicBool::new(true),
                table: W::new(),
                woken: false,
                saw: false,
                stored: false,
                answer: None,
                told: Vec::new(),
            }
        }

        /// Runs a step; the request thread's steps are those of `wait`, taken apart.
        fn step(&mut self, s: Step) {
            match s {
                Step::FirstLook => {
                    self.saw = self.pending.load(Ordering::SeqCst);
                    if !self.saw {
                        self.answer = Some(false);
                    }
                }
                Step::Store => {
                    if self.answer.is_none() {
                        assert!(self.table.add(1, 42).is_ok());
                        self.stored = true;
                    }
                }
                Step::SecondLook => {
                    if self.answer.is_none() {
                        match second_look(&mut self.table, &self.pending, 1) {
                            Some(back) => {
                                // Already told by a drain that came between the store and this look.
                                assert!(back == Some(42) || self.told == [42]);
                                self.stored = false;
                                self.answer = Some(false);
                            }
                            None => self.answer = Some(true),
                        }
                    }
                }
                Step::Clear => {
                    walk_over(&self.pending);
                }
                Step::Wake => self.woken = true,
                Step::Drain => {
                    if self.woken {
                        self.woken = false;
                        while let Some(w) = self.table.take() {
                            self.told.push(w);
                        }
                    }
                }
            }
        }

        /// The waiter is neither held for good nor lost: it was answered 0 (not stored or taken
        /// back), or it is told, or it is held while the flag is still up.
        fn stranded(&self) -> bool {
            !self.pending.load(Ordering::SeqCst) && !self.table.is_empty()
        }
    }

    /// Every interleaving of the request thread's three steps with the worker's two, the wake of the
    /// request thread handled (`Drain`) between any two steps and at the end, or only between the
    /// requests (after the last step of the WAIT).
    fn interleavings(drain_anywhere: bool) -> usize {
        let wait_steps = [Step::FirstLook, Step::Store, Step::SecondLook];
        let worker = [Step::Clear, Step::Wake];
        let mut count = 0;
        // Which of the five slots the worker takes: a choice of two positions of five.
        for a in 0..5 {
            for b in a + 1..5 {
                let (mut i, mut j) = (0, 0);
                let mut run = Run::new();
                for slot in 0..5 {
                    let s = if slot == a || slot == b {
                        j += 1;
                        worker[j - 1]
                    } else {
                        i += 1;
                        wait_steps[i - 1]
                    };
                    run.step(s);
                    if drain_anywhere {
                        run.step(Step::Drain);
                    }
                }
                // The request thread handles the wake between requests, after its WAIT.
                run.step(Step::Drain);
                assert!(
                    !run.stranded(),
                    "stranded with the worker at {a},{b}: held {}, told {:?}, answer {:?}",
                    run.table.len(),
                    run.told,
                    run.answer
                );
                // A held answer means the waiter was told or is still held with the flag up.
                if run.answer == Some(true) {
                    assert!(run.stored);
                    assert!(
                        run.told == [42]
                            || (run.pending.load(Ordering::SeqCst) && !run.table.is_empty())
                    );
                } else {
                    assert!(run.table.is_empty() && run.told.is_empty() || run.told == [42]);
                }
                count += 1;
            }
        }
        count
    }

    #[test]
    fn no_waiter_stays_held_after_the_walk_ends_at_any_interleaving() {
        // The wake is handled between two requests of the thread.
        assert_eq!(interleavings(false), 10);
        // And in the stricter model, where it may be handled between any two steps of the WAIT.
        assert_eq!(interleavings(true), 10);
    }
}
