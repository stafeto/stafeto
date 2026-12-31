// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The levels the service clients lend with LEND (stafeto#1784, stafeto#1764). A service that sends
//! the requests of many programs through one thread (the layer service) learns of a higher program
//! while its order is here already, so it says the level with a message of its own.
//!
//! The service keeps one level for each session: the lower of what the client asked and the level of
//! the message. The level counts for the worker while a job of the session is in hand, and through a
//! walk of the volume, whose waiters have no job here. The record goes with the last job of the
//! session, or with the session. While a walk goes on it stays until the walk is over.

/// The level a LEND leaves for the session `label`: the lower of the level asked and the level of
/// the message (the kernel's word for who sent it). None for a session that may not lend.
pub fn accepted(label: u64, asked: u8, message: u8) -> Option<u8> {
    proto_data::is_service(label).then_some(asked.min(message))
}

#[derive(Clone, Copy)]
struct Record {
    owner: u64,
    level: u8,
    /// A walk was on while the record stood: it goes when the walk is over and the session has no
    /// job.
    walk: bool,
}

/// The records, at most one for each of `N` sessions.
pub struct Lends<const N: usize> {
    records: [Option<Record>; N],
}

impl<const N: usize> Default for Lends<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Lends<N> {
    pub const fn new() -> Self {
        Lends { records: [None; N] }
    }

    fn place(&self, owner: u64) -> Option<usize> {
        self.records
            .iter()
            .position(|r| r.is_some_and(|r| r.owner == owner))
    }

    /// The level of the session from now on; 0 takes the record away. A table with no place keeps
    /// what it has, and the session that found it full lends nothing. The service makes one place
    /// for each service session it can have (`admit::SERVICE_SESSIONS`), so that is a table smaller
    /// than the sessions.
    pub fn set(&mut self, owner: u64, level: u8, walking: bool) {
        let place = self
            .place(owner)
            .or_else(|| self.records.iter().position(Option::is_none));
        let Some(place) = place else {
            return;
        };
        self.records[place] = (level != 0).then_some(Record {
            owner,
            level,
            walk: walking,
        });
    }

    /// The session went.
    pub fn forget(&mut self, owner: u64) {
        if let Some(place) = self.place(owner) {
            self.records[place] = None;
        }
    }

    /// A job of the session ended. With no other job of it in hand (`more`) the record goes, unless
    /// a walk is on: then it stays for the walk (`walk_over`).
    pub fn job_ended(&mut self, owner: u64, more: bool, walking: bool) {
        let Some(place) = self.place(owner) else {
            return;
        };
        if more {
            return;
        }
        if walking {
            if let Some(record) = self.records[place].as_mut() {
                record.walk = true;
            }
        } else {
            self.records[place] = None;
        }
    }

    /// The walk is over: the records that stood through it go, unless the session has a job in hand.
    /// A record that came with no walk on stays for the job that follows it.
    pub fn walk_over(&mut self, has_job: impl Fn(u64) -> bool) {
        for slot in &mut self.records {
            if let Some(record) = slot
                && record.walk
            {
                if has_job(record.owner) {
                    record.walk = false;
                } else {
                    *slot = None;
                }
            }
        }
    }

    /// The level the records lend the worker now, 0 for none: of the sessions with a job in hand
    /// (`has_job`), and of every record while a walk is on.
    pub fn level(&self, has_job: impl Fn(u64) -> bool, walking: bool) -> u8 {
        // The break `break-datafs-lend-ignored` keeps the records and lends none.
        if cfg!(feature = "break-datafs-lend-ignored") {
            return 0;
        }
        // The break `break-datafs-walk-lend-dropped` counts a record only with a job of its
        // session: through a walk, with no job here, it lends nothing.
        let walking = walking && !cfg!(feature = "break-datafs-walk-lend-dropped");
        self.records
            .iter()
            .flatten()
            .filter(|r| walking || has_job(r.owner))
            .map(|r| r.level)
            .max()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAYERD: u64 = proto_data::SERVICE | 7;

    #[test]
    fn a_lend_is_the_lower_of_the_level_asked_and_the_level_of_the_message() {
        assert_eq!(accepted(LAYERD, 20, 33), Some(20));
        assert_eq!(accepted(LAYERD, 40, 33), Some(33));
        assert_eq!(accepted(7, 20, 33), None, "a program may not lend");
        assert_eq!(accepted(proto_data::OWN | LAYERD, 20, 33), None);
    }

    #[test]
    fn a_record_lends_while_its_session_has_a_job_and_goes_with_the_last_one() {
        let mut lends = Lends::<4>::new();
        // The LEND comes before the order it is for.
        lends.set(LAYERD, 20, false);
        assert_eq!(lends.level(|_| false, false), 0);
        assert_eq!(lends.level(|o| o == LAYERD, false), 20);
        lends.walk_over(|_| false);
        assert_eq!(lends.level(|_| true, false), 20, "no walk took it away");
        lends.job_ended(LAYERD, true, false);
        assert_eq!(lends.level(|_| true, false), 20);
        lends.job_ended(LAYERD, false, false);
        assert_eq!(lends.level(|_| true, false), 0, "gone with the last job");
    }

    #[test]
    fn a_record_lives_through_a_walk_with_no_job_and_ends_with_it() {
        let mut lends = Lends::<4>::new();
        lends.set(LAYERD, 20, false);
        lends.job_ended(LAYERD, false, true);
        assert_eq!(lends.level(|_| false, true), 20, "the walk has no job");
        lends.walk_over(|_| false);
        assert_eq!(lends.level(|_| true, false), 0);
        lends.set(LAYERD, 20, true);
        assert_eq!(lends.level(|_| false, true), 20);
        lends.walk_over(|_| true);
        assert_eq!(lends.level(|_| true, false), 20, "its job is in hand");
    }

    #[test]
    fn a_full_table_keeps_what_it_has() {
        let mut lends = Lends::<1>::new();
        lends.set(LAYERD, 5, false);
        let other = proto_data::SERVICE | 8;
        lends.set(other, 20, false);
        assert_eq!(lends.level(|o| o == other, false), 0, "it lends nothing");
        assert_eq!(lends.level(|_| true, false), 5);
        lends.set(LAYERD, 9, false);
        assert_eq!(lends.level(|_| true, false), 9, "its own place is its own");
    }

    #[test]
    fn a_record_goes_with_its_session_and_at_the_level_0() {
        let mut lends = Lends::<2>::new();
        lends.set(LAYERD, 20, false);
        lends.set(LAYERD, 5, false);
        assert_eq!(lends.level(|_| true, false), 5, "the last word counts");
        lends.set(LAYERD, 0, false);
        assert_eq!(lends.level(|_| true, true), 0);
        lends.set(LAYERD, 9, false);
        lends.forget(LAYERD);
        assert_eq!(lends.level(|_| true, true), 0);
    }
}
