// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The order between the threads of one program for a place among the jobs of the layer service
//! (stafeto#1815). The service answers STARTING to a request that finds no place and keeps the last
//! free place for the session that has waited longest. The threads of a program share a session, and
//! each admission of the session ends its wait, so a thread could be refused without limit while the
//! other threads of its program got their places. A thread that has been refused for `AGED_MS`
//! stands in this table, and before a request the other threads of the program let it go first:
//! those of a lower level, and those of its level whose own wait is younger. A thread of a higher
//! level lets nothing of a lower one go first.
//!
//! The order narrows the wait and promises no bound: the service admits sessions, and a program
//! with many threads beside many busy programs waits as long as its places come. The hold has a
//! bound of its own (`HOLD_MS`), after which the thread sends whatever the table says, so that no
//! call waits for ever because of the table. A call can still end in EIO: a review measured it
//! under a load such as 12 sessions of 8 threads with jobs of 250 ms (stafeto#1815).

/// A call refused for this long stands in the table.
pub const AGED_MS: u64 = 500;
/// An entry whose thread has not looked at the table for this long leaves it: the thread sleeps in
/// a signal handler or in a long request, was stopped, or is gone. A thread looks every 32 ms at
/// most while it waits, and its next refusal puts it in again.
pub const SILENT_MS: u64 = 500;
/// The time one request is held back in all. Past it the request goes at once. The hold does not
/// know which requests the service would give a job: a short lookup of a name of the lower layer
/// takes none and can still be held, up to this long for each request, and a libc call of several
/// requests can pay it for each.
pub const HOLD_MS: u64 = 5_000;
/// The threads that stand in the table at once. A thread over this number waits with no order until
/// an entry goes.
pub const TURNS: usize = 16;

#[derive(Clone, Copy)]
struct Entry {
    /// The thread.
    key: u64,
    /// Its level.
    level: u8,
    /// The first refusal of the call it makes, and its last look at the table, in ms.
    since: u64,
    last: u64,
    /// Its request is with the service, which decides: nothing is held back for it meanwhile.
    asking: bool,
}

impl Entry {
    /// Whether this entry goes before a thread `key` of `level` that stands in the table since
    /// `since` (None: it does not stand there).
    fn precedes(&self, key: u64, level: u8, since: Option<u64>) -> bool {
        self.level > level
            || (self.level == level && since.is_none_or(|s| (self.since, self.key) < (s, key)))
    }
}

/// The table of one program.
pub struct Turns {
    list: [Option<Entry>; TURNS],
}

impl Default for Turns {
    fn default() -> Turns {
        Turns::new()
    }
}

impl Turns {
    pub const fn new() -> Turns {
        Turns {
            list: [None; TURNS],
        }
    }

    /// The threads that stand in the table.
    pub fn len(&self) -> usize {
        self.list.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn own(&mut self, key: u64) -> Option<&mut Entry> {
        self.list.iter_mut().flatten().find(|e| e.key == key)
    }

    /// The entries of the other threads that stopped looking leave the table.
    fn sweep(&mut self, key: u64, now: u64) {
        for entry in &mut self.list {
            if entry.is_some_and(|e| e.key != key && now.saturating_sub(e.last) >= SILENT_MS) {
                *entry = None;
            }
        }
    }

    /// Whether the thread `key` of `level` (its level at this look) sends its request now; false:
    /// an older or higher one goes first, and the thread pauses and asks again. `held` is the time
    /// the call has been held in all, in ms, and `first` the first refusal of the call: the age of
    /// a thread whose entry left the table while it did not look.
    pub fn may_send(
        &mut self,
        key: u64,
        level: u8,
        now: u64,
        held: u64,
        first: Option<u64>,
    ) -> bool {
        self.sweep(key, now);
        // The level may have changed since the entry was made: an entry with an old one would put
        // two threads before each other.
        let since = self.own(key).map(|e| {
            e.last = now;
            e.level = level;
            e.since
        });
        let since = since.or(first.filter(|&first| now.saturating_sub(first) >= AGED_MS));
        // The deliberate break: no thread lets another go first.
        let wait = !cfg!(feature = "break-posix-starting-turns")
            && held < HOLD_MS
            && self
                .list
                .iter()
                .flatten()
                .any(|e| e.key != key && !e.asking && e.precedes(key, level, since));
        if !wait && let Some(own) = self.own(key) {
            own.asking = true;
        }
        !wait
    }

    /// The service refused the request of the thread `key` for lack of a place; `since` is the first
    /// refusal of its call.
    pub fn refused(&mut self, key: u64, level: u8, since: u64, now: u64) {
        self.sweep(key, now);
        if now.saturating_sub(since) < AGED_MS {
            return;
        }
        let new = Entry {
            key,
            level,
            since,
            last: now,
            asking: false,
        };
        if let Some(own) = self.own(key) {
            *own = new;
            return;
        }
        if let Some(free) = self.list.iter_mut().find(|e| e.is_none()) {
            *free = Some(new);
            return;
        }
        // A full table: the entry that goes last gives its place to one that goes before it.
        if let Some(last) = self
            .list
            .iter_mut()
            .max_by_key(|e| e.map(|e| (core::cmp::Reverse(e.level), e.since, e.key)))
            && last.is_some_and(|e| !e.precedes(key, level, Some(since)))
        {
            *last = Some(new);
        }
    }

    /// The call of the thread `key` waits for a place no more: it was answered, or it gave up.
    pub fn leave(&mut self, key: u64) {
        for entry in &mut self.list {
            if entry.is_some_and(|e| e.key == key) {
                *entry = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn a_young_refusal_holds_nobody_and_an_aged_one_holds_its_level_and_below() {
        let mut t = Turns::new();
        t.refused(1, 30, 0, AGED_MS - 1);
        assert!(t.is_empty());
        t.refused(1, 30, 0, AGED_MS);
        assert_eq!(t.len(), 1);
        let held = cfg!(feature = "break-posix-starting-turns");
        assert_eq!(t.may_send(2, 30, AGED_MS + 1, 0, None), held);
        assert_eq!(t.may_send(3, 29, AGED_MS + 1, 0, None), held);
        assert!(
            t.may_send(4, 31, AGED_MS + 1, 0, None),
            "a higher level goes"
        );
        assert!(
            t.may_send(1, 30, AGED_MS + 2, 0, None),
            "the waiter itself goes"
        );
        // Its request is with the service.
        assert!(t.may_send(2, 30, AGED_MS + 3, 0, None));
    }

    #[test]
    fn two_aged_threads_go_oldest_first_and_a_higher_level_before_an_older_one() {
        let mut t = Turns::new();
        t.refused(2, 30, 100, 700);
        t.refused(1, 30, 0, 700);
        assert!(t.may_send(1, 30, 701, 0, None));
        t.refused(1, 30, 0, 702);
        assert_eq!(
            t.may_send(2, 30, 703, 0, None),
            cfg!(feature = "break-posix-starting-turns")
        );
        t.refused(3, 31, 650, 1_200);
        assert!(
            t.may_send(3, 31, 1_201, 0, None),
            "the higher one goes first"
        );
    }

    #[test]
    fn a_silent_entry_and_one_that_left_hold_nobody() {
        let mut t = Turns::new();
        t.refused(1, 30, 0, 600);
        assert!(t.may_send(2, 30, 600 + SILENT_MS, 0, None));
        t.refused(1, 30, 0, 2_000);
        t.leave(1);
        assert!(t.may_send(2, 30, 2_001, 0, None));
    }

    #[test]
    fn a_level_that_fell_is_seen_by_the_others() {
        let mut t = Turns::new();
        t.refused(1, 30, 0, 600);
        t.refused(2, 25, 0, 601);
        assert_eq!(
            t.may_send(2, 25, 602, 0, None),
            cfg!(feature = "break-posix-starting-turns")
        );
        // The first thread's level falls (pthread_setschedparam, or a mutex it gave back).
        let mut sent = [false; 3];
        for now in 603..640 {
            for (key, level) in [(1, 20), (2, 25), (3, 25)] {
                sent[key as usize - 1] |= t.may_send(key, level, now, 0, None);
            }
        }
        assert_eq!(sent, [true; 3]);
    }

    #[test]
    fn the_oldest_keeps_its_place_when_its_entry_left() {
        let mut t = Turns::new();
        t.refused(1, 30, 0, 600);
        t.refused(2, 30, 3_000, 3_600);
        // The older one did not look for longer than `SILENT_MS`: the other's look drops it.
        assert!(t.may_send(2, 30, 4_200, 0, Some(3_000)));
        t.refused(2, 30, 3_000, 4_201);
        assert!(t.may_send(1, 30, 4_202, 0, Some(0)));
        // A refusal younger than `AGED_MS` gives no age.
        assert_eq!(
            t.may_send(3, 30, 4_203, 0, Some(4_000)),
            cfg!(feature = "break-posix-starting-turns")
        );
    }

    #[test]
    fn a_thread_held_for_the_bound_sends() {
        let mut t = Turns::new();
        t.refused(1, 31, 0, 600);
        assert_eq!(
            t.may_send(2, 30, 601, HOLD_MS - 1, None),
            cfg!(feature = "break-posix-starting-turns")
        );
        assert!(t.may_send(2, 30, 602, HOLD_MS, None));
    }

    #[test]
    fn the_entries_of_threads_that_are_gone_free_the_table() {
        let mut t = Turns::new();
        for key in 0..TURNS as u64 {
            t.refused(key, 31, 0, 600);
            // Each was with the service when it ended.
            t.list[key as usize].as_mut().unwrap().asking = true;
        }
        t.refused(100, 30, 100, 600 + SILENT_MS);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn a_full_table_keeps_those_that_go_first() {
        let mut t = Turns::new();
        for key in 0..TURNS as u64 {
            t.refused(key, 30, 100 + key, 700);
        }
        t.refused(100, 30, 200, 700);
        assert!(t.list.iter().flatten().all(|e| e.key != 100), "younger");
        t.refused(101, 30, 0, 700);
        assert!(t.list.iter().flatten().any(|e| e.key == 101), "older");
        t.refused(102, 31, 200, 700);
        assert!(t.list.iter().flatten().any(|e| e.key == 102), "higher");
        assert_eq!(t.len(), TURNS);
    }

    /// The service's admission (`layerd::jobs::admit`) with programs of several threads, a
    /// millisecond a turn: the longest time a request of any thread waited for its place.
    fn longest_wait(threads: &[(u64, usize)], job_ms: u64, run_ms: u64) -> u64 {
        use layerd::jobs::{JOBS, Waiting, admit};
        #[derive(Clone, Copy)]
        struct Thread {
            session: u64,
            /// The job in work, and the time it ends.
            job: Option<(usize, u64)>,
            wake: u64,
            delay: u64,
            /// The first try of the request and its first refusal.
            asked: Option<u64>,
            refused: Option<u64>,
            /// The time the request was held back, in ms.
            held: u64,
        }
        let mut list: Vec<Thread> = threads
            .iter()
            .flat_map(|&(session, count)| {
                std::iter::repeat_n(
                    Thread {
                        session,
                        job: None,
                        wake: 0,
                        delay: 1,
                        asked: None,
                        refused: None,
                        held: 0,
                    },
                    count,
                )
            })
            .collect();
        let mut held: [Option<u64>; JOBS] = [None; JOBS];
        let mut waiting = Waiting::new();
        let mut turns: std::collections::BTreeMap<u64, Turns> = Default::default();
        let mut longest = 0;
        for now in 0..run_ms {
            for (key, t) in list.iter_mut().enumerate() {
                let key = key as u64;
                if let Some((place, end)) = t.job {
                    if now < end {
                        continue;
                    }
                    held[place] = None;
                    t.job = None;
                }
                if now < t.wake {
                    continue;
                }
                let table = turns.entry(t.session).or_default();
                let asked = *t.asked.get_or_insert(now);
                longest = longest.max(now - asked);
                if !table.may_send(key, 30, now, t.held, t.refused) {
                    t.held += 1;
                    t.wake = now + 1;
                    continue;
                }
                match admit(&held, t.session, 30, false, &mut waiting, now) {
                    Ok(place) => {
                        table.leave(key);
                        held[place] = Some(t.session);
                        t.job = Some((place, now + job_ms));
                        t.asked = None;
                        t.refused = None;
                        t.held = 0;
                        t.delay = 1;
                    }
                    Err(_) => {
                        let since = *t.refused.get_or_insert(now);
                        table.refused(key, 30, since, now);
                        t.wake = now + t.delay;
                        t.delay = (t.delay * 2).min(32);
                    }
                }
            }
        }
        longest
    }

    /// The load of this test, all at one level: six sessions keep the eight places full, one of
    /// them with 3, 8 or 16 threads and the others with 2, with jobs of at most 100 ms. No request
    /// waits as long as half of the window of 6.2 s. A heavier load (more sessions, more threads,
    /// longer jobs) waits longer: the table promises no bound.
    #[test]
    fn a_thread_gets_its_place_beside_the_other_threads_of_its_program() {
        for threads in [3, 8, 16] {
            let mut programs: Vec<(u64, usize)> = (2..=6).map(|s| (s, 2)).collect();
            programs.push((1, threads));
            for job_ms in [7, 20, 45, 100] {
                let longest = longest_wait(&programs, job_ms, 60_000);
                assert!(
                    longest < 3_100,
                    "{threads} threads, jobs of {job_ms} ms: {longest} ms"
                );
            }
        }
    }
}
