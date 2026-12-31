// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the jobs of the loop: a request whose walk or whose calls to the data file service
//! go on in the steps of the loop (`main.rs`). A place is taken when the request is deferred; a
//! request that finds no place is answered busy (`STARTING`, which the clients ask again), so no
//! request ever does the work of a job inside its own step, however many clients ask at once.

/// The jobs the service holds at once.
pub const JOBS: usize = 8;
/// The jobs one session holds at once.
pub const PER_SESSION: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Every place is taken.
    Full,
    /// The session holds `PER_SESSION` places.
    PerSession,
}

/// The place for a job of the session `label`, given the labels of the places in use.
pub fn place(held: &[Option<u64>; JOBS], label: u64) -> Result<usize, Refused> {
    if held.iter().flatten().filter(|&&l| l == label).count() >= PER_SESSION {
        return Err(Refused::PerSession);
    }
    held.iter().position(Option::is_none).ok_or(Refused::Full)
}

/// A session refused by a full table for this long is aged: the last free place is kept for the
/// oldest aged one.
pub const AGED_MS: u64 = 500;
/// A waiter that sent no request for this long left (its program gave up, or does other work).
pub const SILENT_MS: u64 = 500;
/// The sessions remembered as waiting at once. A session over this number waits unremembered until
/// an entry goes.
pub const WAITERS: usize = 64;

#[derive(Clone, Copy)]
struct Waiter {
    label: u64,
    /// The time of the first refusal and of the last one, in ms.
    first: u64,
    last: u64,
    /// The level of its last request.
    level: u8,
    /// An aged session that got a place: it keeps no place until it is refused again.
    served: bool,
}

/// The sessions a full table refused (stafeto#1253). A place that frees goes to whoever asks next,
/// and a program that sleeps between tries could lose it without limit until its window of 6.2 s
/// ended in EIO. With the list, one aged session is sure of a place.
///
/// An aged session that gets a place stays in the list, aged and behind those that wait now: it may
/// have more threads that wait, which the service cannot tell apart, and their program lets the
/// oldest go first (`posix_fs::turns`, stafeto#1815). Were its age lost, each of them would wait
/// `AGED_MS` anew after the one before it.
pub struct Waiting {
    list: [Option<Waiter>; WAITERS],
}

impl Default for Waiting {
    fn default() -> Self {
        Waiting::new()
    }
}

impl Waiting {
    pub const fn new() -> Waiting {
        Waiting {
            list: [None; WAITERS],
        }
    }

    /// The session `label` closed.
    pub fn forget(&mut self, label: u64) {
        for entry in &mut self.list {
            if entry.is_some_and(|w| w.label == label) {
                *entry = None;
            }
        }
    }

    fn expire(&mut self, now: u64) {
        for entry in &mut self.list {
            if entry.is_some_and(|w| now.saturating_sub(w.last) >= SILENT_MS) {
                *entry = None;
            }
        }
    }

    /// A session already remembered asked again: true, and its entry is as new as the request.
    fn asked_again(&mut self, label: u64, level: u8, now: u64) -> bool {
        let Some(w) = self.list.iter_mut().flatten().find(|w| w.label == label) else {
            return false;
        };
        w.last = now;
        w.level = level;
        w.served = false;
        true
    }

    fn refused(&mut self, label: u64, level: u8, now: u64) {
        if !self.asked_again(label, level, now)
            && let Some(entry) = self.list.iter_mut().find(|e| e.is_none())
        {
            *entry = Some(Waiter {
                label,
                first: now,
                last: now,
                level,
                served: false,
            });
        }
    }

    /// The session `label` got a place. One that had aged stays, behind the sessions aged now.
    fn admitted(&mut self, label: u64, now: u64) {
        for entry in &mut self.list {
            if let Some(w) = entry
                && w.label == label
            {
                // The deliberate break: the age goes with each admission.
                if now.saturating_sub(w.first) < AGED_MS
                    || cfg!(feature = "break-layerd-jobs-age-lost")
                {
                    *entry = None;
                } else {
                    w.first = now - AGED_MS;
                    w.last = now;
                    w.served = true;
                }
            }
        }
    }

    /// The session `label` holds its share of places: it does not wait for one. The age of one that
    /// got a place already is kept.
    fn at_share(&mut self, label: u64) {
        for entry in &mut self.list {
            if entry.is_some_and(|w| w.label == label && !w.served) {
                *entry = None;
            }
        }
    }

    fn oldest_aged(&self, now: u64) -> Option<Waiter> {
        self.list
            .iter()
            .flatten()
            .filter(|w| !w.served && now.saturating_sub(w.first) >= AGED_MS)
            .min_by_key(|w| w.first)
            .copied()
    }
}

/// The admission of a job of the session `label`, asked at `level` at the time `now` in ms: the
/// place it takes, or the cause of the answer STARTING. While the service holds new jobs for a
/// ROLLBACK or a REMOVE that waits for the jobs in flight (`queue::quiescing`) no job is admitted
/// whatever the table holds; else the table decides (`place`), and its last free place is kept for
/// the oldest aged session of `waiting` against every other one of its level or lower. A higher
/// level takes the place. The two places that take a job (`place_for` and `defer_walk` of the
/// loop) ask this.
pub fn admit(
    held: &[Option<u64>; JOBS],
    label: u64,
    level: u8,
    quiescing: bool,
    waiting: &mut Waiting,
    now: u64,
) -> Result<usize, crate::starting::Cause> {
    if quiescing {
        // A waiter that goes on asking while an order drains the jobs keeps its place in the list.
        waiting.asked_again(label, level, now);
        return Err(crate::starting::Cause::Order);
    }
    waiting.expire(now);
    let at = match place(held, label) {
        Ok(at) => at,
        Err(Refused::PerSession) => {
            waiting.at_share(label);
            return Err(crate::starting::Cause::Jobs);
        }
        Err(Refused::Full) => {
            waiting.refused(label, level, now);
            return Err(crate::starting::Cause::Jobs);
        }
    };
    let last = held.iter().filter(|h| h.is_none()).count() == 1;
    // The deliberate break: no place is kept.
    let kept = last
        && !cfg!(feature = "break-layerd-jobs-unreserved")
        && waiting
            .oldest_aged(now)
            .is_some_and(|w| w.label != label && level <= w.level);
    if kept {
        waiting.refused(label, level, now);
        return Err(crate::starting::Cause::Jobs);
    }
    waiting.admitted(label, now);
    Ok(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::starting::Cause;

    /// `admit` at level 30, with no order that holds jobs.
    fn ask(
        held: &[Option<u64>; JOBS],
        waiting: &mut Waiting,
        label: u64,
        now: u64,
    ) -> Result<usize, Cause> {
        admit(held, label, 30, false, waiting, now)
    }

    fn full() -> [Option<u64>; JOBS] {
        core::array::from_fn(|i| Some(100 + i as u64 / PER_SESSION as u64))
    }

    /// A full table refuses each of `labels` from 0 ms to `until`, every 100 ms in this order.
    fn refuse(waiting: &mut Waiting, labels: &[u64], until: u64) {
        for now in (0..=until).step_by(100) {
            for &label in labels {
                assert_eq!(ask(&full(), waiting, label, now), Err(Cause::Jobs));
            }
        }
    }

    /// The table with one place free.
    fn one_free() -> [Option<u64>; JOBS] {
        let mut held = full();
        held[3] = None;
        held
    }

    #[test]
    fn an_aged_session_gets_the_next_free_place_before_newcomers() {
        let mut w = Waiting::new();
        refuse(&mut w, &[1], 500);
        assert_eq!(
            ask(&one_free(), &mut w, 2, 600),
            Err(Cause::Jobs),
            "a newcomer"
        );
        assert_eq!(ask(&one_free(), &mut w, 1, 610), Ok(3), "the aged one");
        // It waits no more: its entry keeps no place.
        assert_eq!(ask(&one_free(), &mut w, 2, 620), Ok(3));
    }

    #[test]
    fn an_aged_session_that_got_a_place_is_aged_at_its_next_refusal() {
        let mut w = Waiting::new();
        refuse(&mut w, &[1], 500);
        assert_eq!(ask(&one_free(), &mut w, 1, 610), Ok(3));
        // Another thread of its program is refused, and then a newcomer asks.
        assert_eq!(ask(&full(), &mut w, 1, 620), Err(Cause::Jobs));
        assert_eq!(ask(&one_free(), &mut w, 2, 630), Err(Cause::Jobs));
        assert_eq!(ask(&one_free(), &mut w, 1, 640), Ok(3));
        // Its own share is no end of its age.
        let mut share = one_free();
        share[0] = Some(1);
        share[1] = Some(1);
        assert_eq!(ask(&share, &mut w, 1, 650), Err(Cause::Jobs));
        assert_eq!(ask(&full(), &mut w, 1, 660), Err(Cause::Jobs));
        assert_eq!(ask(&one_free(), &mut w, 2, 670), Err(Cause::Jobs));
        // Silent for long: the entry goes.
        assert_eq!(ask(&one_free(), &mut w, 2, 660 + SILENT_MS), Ok(3));
    }

    #[test]
    fn a_session_younger_than_the_age_keeps_no_place_and_two_free_places_admit_all() {
        let mut w = Waiting::new();
        refuse(&mut w, &[1], 400);
        assert_eq!(ask(&one_free(), &mut w, 2, 450), Ok(3));
        refuse(&mut w, &[1], 500);
        let mut two = one_free();
        two[5] = None;
        assert_eq!(ask(&two, &mut w, 2, 600), Ok(3));
    }

    #[test]
    fn two_aged_sessions_go_oldest_first() {
        let mut w = Waiting::new();
        assert_eq!(ask(&full(), &mut w, 1, 0), Err(Cause::Jobs));
        for now in (100..=800).step_by(100) {
            assert_eq!(ask(&full(), &mut w, 2, now), Err(Cause::Jobs));
            assert_eq!(ask(&full(), &mut w, 1, now), Err(Cause::Jobs));
        }
        assert_eq!(ask(&one_free(), &mut w, 2, 850), Err(Cause::Jobs));
        assert_eq!(ask(&one_free(), &mut w, 1, 860), Ok(3));
        assert_eq!(ask(&one_free(), &mut w, 2, 870), Ok(3));
    }

    #[test]
    fn a_higher_level_takes_the_kept_place() {
        let mut w = Waiting::new();
        refuse(&mut w, &[1], 600);
        let held = one_free();
        assert_eq!(admit(&held, 2, 29, false, &mut w, 610), Err(Cause::Jobs));
        assert_eq!(admit(&held, 3, 31, false, &mut w, 620), Ok(3));
        assert_eq!(ask(&held, &mut w, 1, 630), Ok(3));
    }

    #[test]
    fn a_silent_waiter_expires_and_a_closed_one_goes() {
        let mut w = Waiting::new();
        refuse(&mut w, &[1], 600);
        assert_eq!(ask(&one_free(), &mut w, 2, 1_099), Err(Cause::Jobs));
        assert_eq!(ask(&one_free(), &mut w, 2, 1_100), Ok(3));
        refuse(&mut w, &[1], 600);
        w.forget(1);
        assert_eq!(ask(&one_free(), &mut w, 2, 610), Ok(3));
    }

    #[test]
    fn a_session_at_its_share_makes_no_entry() {
        let mut w = Waiting::new();
        let mut held = full();
        for slot in held.iter_mut().take(PER_SESSION) {
            *slot = Some(1);
        }
        held[7] = None;
        for now in (0..=600).step_by(100) {
            assert_eq!(ask(&held, &mut w, 1, now), Err(Cause::Jobs));
        }
        assert_eq!(ask(&held, &mut w, 2, 610), Ok(7));
    }

    #[test]
    fn a_waiter_keeps_its_age_through_a_drain_of_an_order() {
        let mut w = Waiting::new();
        refuse(&mut w, &[1], 600);
        for now in (700..=1_700).step_by(100) {
            assert_eq!(admit(&full(), 1, 30, true, &mut w, now), Err(Cause::Order));
        }
        assert_eq!(
            ask(&one_free(), &mut w, 2, 1_750),
            Err(Cause::Jobs),
            "a newcomer after the drain"
        );
        assert_eq!(ask(&one_free(), &mut w, 1, 1_760), Ok(3));
    }

    #[test]
    fn no_job_is_admitted_while_an_order_holds_them() {
        let mut w = Waiting::new();
        let mut held = [None; JOBS];
        assert_eq!(ask(&held, &mut w, 1, 0), Ok(0));
        assert_eq!(admit(&held, 1, 30, true, &mut w, 0), Err(Cause::Order));
        // The hold is the cause whatever the table holds; a full table is the cause of its own.
        for label in 1..=4u64 {
            for _ in 0..PER_SESSION {
                let at = place(&held, label).unwrap();
                held[at] = Some(label);
            }
        }
        assert_eq!(admit(&held, 5, 30, true, &mut w, 0), Err(Cause::Order));
        assert_eq!(ask(&held, &mut w, 5, 0), Err(Cause::Jobs));
        // The jobs in flight go on: the table is not touched by the refusal.
        assert_eq!(held.iter().flatten().count(), 8);
    }

    #[test]
    fn a_full_table_and_a_session_at_its_share_are_refused() {
        let mut held = [None; JOBS];
        // Four sessions take two places each: the table is full, and the next session is refused.
        for label in 1..=4u64 {
            for _ in 0..PER_SESSION {
                let at = place(&held, label).unwrap();
                held[at] = Some(label);
            }
        }
        assert_eq!(place(&held, 5), Err(Refused::Full));
        // A session that holds its share is refused before the table is.
        let mut held = [None; JOBS];
        for _ in 0..PER_SESSION {
            let at = place(&held, 1).unwrap();
            held[at] = Some(1);
        }
        assert_eq!(place(&held, 1), Err(Refused::PerSession));
        assert!(place(&held, 2).is_ok());
        // A place that frees is taken again.
        held[0] = None;
        assert_eq!(place(&held, 1), Ok(0));
    }

    #[test]
    fn nine_clients_with_deep_paths_get_eight_places_and_one_busy() {
        let mut held = [None; JOBS];
        let mut busy = 0;
        for label in 1..=9u64 {
            match place(&held, label) {
                Ok(at) => held[at] = Some(label),
                Err(_) => busy += 1,
            }
        }
        assert_eq!(busy, 1);
    }
}
