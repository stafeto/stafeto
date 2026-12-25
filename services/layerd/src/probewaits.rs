// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Where the time between two opens of a session goes (the probe build, `probe-waits`; #1355).
//! The service notes each request of a session and each answer. The time from an answer to the next
//! request belongs to what the answer said: a refusal STARTING by its cause, COPYING (the program
//! waits for the copy up), or any other answer (the program works elsewhere, the data file service
//! serves its write, or it waits for a CPU). The time from a request to its answer is the service's.
//! A program sleeps at most 32 ms after a refusal, so the part of such a gap above `PAUSE_MS` is
//! the wait of the program for a CPU (`late`). A session that took more than `REPORT_MS` between
//! two opens gives a line.

use crate::starting::Cause;

/// The longest pause of a program after a refusal, with room for its timer.
const PAUSE_MS: u64 = 40;
pub const REPORT_MS: u64 = 1_000;
const SESSIONS: usize = 64;

/// The parts of the time of a report, in the order of `NAMES`.
pub const PARTS: usize = 9;
pub const NAMES: [&str; PARTS] = [
    "order", "lock", "table", "places", "other", "copy", "service", "late", "outside",
];
const ORDER: usize = 0;
const LOCK: usize = 1;
const TABLE: usize = 2;
const PLACES: usize = 3;
const OTHER: usize = 4;
const COPY: usize = 5;
const SERVICE: usize = 6;
const LATE: usize = 7;
const OUTSIDE: usize = 8;

/// What the last answer to a session said.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Said {
    Refused(Cause),
    Copying,
    Other,
}

#[derive(Clone, Copy)]
struct Session {
    label: u64,
    /// The time of the last request or answer.
    since: u64,
    /// The last answer; None while a request is in the service.
    said: Option<Said>,
    opened: u64,
    parts: [u64; PARTS],
    /// The part that runs without a break, its time so far and the longest of each.
    run: (usize, u64),
    longest: [u64; PARTS],
}

const EMPTY: Session = Session {
    label: 0,
    since: 0,
    said: None,
    opened: 0,
    parts: [0; PARTS],
    run: (OUTSIDE, 0),
    longest: [0; PARTS],
};

/// The time between two opens of a session.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub total: u64,
    pub parts: [u64; PARTS],
    pub longest: [u64; PARTS],
}

pub struct Waits {
    sessions: [Session; SESSIONS],
}

impl Default for Waits {
    fn default() -> Self {
        Waits::new()
    }
}

fn part(cause: Cause) -> usize {
    match cause {
        Cause::Order => ORDER,
        Cause::Lock => LOCK,
        Cause::Jobs => TABLE,
        Cause::Copies => PLACES,
        _ => OTHER,
    }
}

impl Waits {
    pub const fn new() -> Waits {
        Waits {
            sessions: [EMPTY; SESSIONS],
        }
    }

    fn at(&mut self, label: u64, now: u64) -> &mut Session {
        let s = &mut self.sessions[label as usize % SESSIONS];
        if s.label != label {
            *s = Session {
                label,
                since: now,
                opened: now,
                said: Some(Said::Other),
                ..EMPTY
            };
        }
        s
    }

    /// A request of the session.
    pub fn asked(&mut self, label: u64, now: u64) {
        let s = self.at(label, now);
        let gone = now.saturating_sub(s.since);
        match s.said {
            Some(Said::Refused(cause)) => {
                let paused = gone.min(PAUSE_MS);
                s.add(part(cause), paused);
                s.parts[LATE] += gone - paused;
                s.run.1 += gone - paused;
                s.note_longest();
            }
            Some(Said::Copying) => s.add(COPY, gone),
            Some(Said::Other) => s.add(OUTSIDE, gone),
            None => s.add(SERVICE, gone),
        }
        s.since = now;
        s.said = None;
    }

    /// The answer to the request of the session, now or after a job.
    pub fn answered(&mut self, label: u64, now: u64, said: Said) {
        let s = self.at(label, now);
        let gone = now.saturating_sub(s.since);
        s.parts[SERVICE] += gone;
        s.since = now;
        s.said = Some(said);
    }

    /// An open of the session succeeded.
    pub fn opened(&mut self, label: u64, now: u64) -> Option<Report> {
        let s = self.at(label, now);
        let total = now.saturating_sub(s.opened);
        let report = (total > REPORT_MS).then_some(Report {
            total,
            parts: s.parts,
            longest: s.longest,
        });
        s.opened = now;
        s.parts = [0; PARTS];
        s.longest = [0; PARTS];
        s.run = (OUTSIDE, 0);
        report
    }
}

impl Session {
    fn add(&mut self, at: usize, ms: u64) {
        self.parts[at] += ms;
        if self.run.0 != at {
            self.run = (at, 0);
        }
        self.run.1 += ms;
        self.note_longest();
    }

    fn note_longest(&mut self) {
        let (at, ms) = self.run;
        self.longest[at] = self.longest[at].max(ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_gap_goes_to_what_the_answer_before_it_said() {
        let mut w = Waits::new();
        w.asked(7, 100);
        w.answered(7, 110, Said::Refused(Cause::Lock));
        w.asked(7, 140);
        w.answered(7, 140, Said::Refused(Cause::Lock));
        w.asked(7, 1_140);
        w.answered(7, 1_140, Said::Copying);
        w.asked(7, 1_640);
        w.answered(7, 1_700, Said::Other);
        let r = w.opened(7, 1_700).unwrap();
        assert_eq!(r.total, 1_600);
        assert_eq!(r.parts[LOCK], 70);
        assert_eq!(r.parts[LATE], 960);
        assert_eq!(r.parts[COPY], 500);
        assert_eq!(r.parts[SERVICE], 70);
        assert_eq!(r.longest[LOCK], 1_030);
        assert_eq!(r.longest[COPY], 500);
        assert_eq!(w.opened(7, 1_800), None);
    }
}
