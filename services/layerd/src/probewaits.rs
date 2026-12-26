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
//!
//! A program's window of 6.2 s runs over refusals that follow one another, whatever their cause:
//! STARTING and the busy answer. The probe counts that run over all the requests of a session: the
//! pauses (up to `PAUSE_MS` each) and the time of the service inside it. Any other answer ends it,
//! COPYING and BUILDING among them, which have no window. The wait for a CPU after a pause (`late`)
//! follows the load of the host, so it is counted apart. The window of the program itself is the
//! wall time from the first request of the run to the last refusal (`Run::window`), the waits for
//! a CPU included; the request that is accepted in the end is told apart (`Run::accepted`).

use crate::starting::Cause;

/// The longest pause of a program after a refusal, with room for its timer.
const PAUSE_MS: u64 = 40;
pub const REPORT_MS: u64 = 1_000;
/// A run of this length gives a line, and so does each new longest run.
pub const RUN_MS: u64 = 1_000;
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

/// A run of refusals: the time it counts, the part above the pauses, and the refusals by cause.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Run {
    pub ms: u64,
    pub late: u64,
    /// The time of the first request of the run.
    pub start: u64,
    /// From `start` to the last refusal, and the time of the request that ended the run.
    pub window: u64,
    pub accepted: u64,
    pub order: u32,
    pub lock: u32,
    pub other: u32,
}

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
    /// The run of refusals that goes on.
    refused: Option<Run>,
}

const EMPTY: Session = Session {
    label: 0,
    since: 0,
    said: None,
    opened: 0,
    parts: [0; PARTS],
    run: (OUTSIDE, 0),
    longest: [0; PARTS],
    refused: None,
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
    /// The longest run so far.
    worst: u64,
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
            worst: 0,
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
                if let Some(run) = s.refused.as_mut() {
                    run.ms += paused;
                    run.late += gone - paused;
                }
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

    /// The answer to the request of the session, now or after a job. The run of refusals that
    /// this answer ends is given back when it is long or the longest so far.
    pub fn answered(&mut self, label: u64, now: u64, said: Said) -> Option<Run> {
        let s = self.at(label, now);
        let asked = s.since;
        let gone = now.saturating_sub(asked);
        s.parts[SERVICE] += gone;
        s.since = now;
        s.said = Some(said);
        if let Some(run) = s.refused.as_mut() {
            run.ms += gone;
        }
        if let Said::Refused(cause) = said {
            let run = s.refused.get_or_insert(Run {
                ms: 0,
                late: 0,
                start: asked,
                window: 0,
                accepted: 0,
                order: 0,
                lock: 0,
                other: 0,
            });
            run.window = now.saturating_sub(run.start);
            match cause {
                Cause::Order => run.order += 1,
                Cause::Lock => run.lock += 1,
                _ => run.other += 1,
            }
            return None;
        }
        let mut run = s.refused.take()?;
        run.accepted = gone;
        let longest = run.window > self.worst;
        self.worst = self.worst.max(run.window);
        (longest || run.window >= RUN_MS || run.ms >= RUN_MS).then_some(run)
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

    #[test]
    fn a_run_of_refusals_goes_over_causes_and_ends_at_another_answer() {
        let mut w = Waits::new();
        w.asked(7, 0);
        assert_eq!(w.answered(7, 0, Said::Refused(Cause::Order)), None);
        w.asked(7, 30);
        // The service takes 100 ms before it refuses: the program waits for it as well.
        assert_eq!(w.answered(7, 130, Said::Refused(Cause::Lock)), None);
        // 500 ms to the next request: a pause and a wait for a CPU.
        w.asked(7, 630);
        assert_eq!(w.answered(7, 640, Said::Refused(Cause::Jobs)), None);
        w.asked(7, 650);
        let run = w.answered(7, 700, Said::Copying).unwrap();
        let want = Run {
            ms: 30 + 100 + 40 + 10 + 10 + 50,
            late: 460,
            start: 0,
            window: 640,
            accepted: 50,
            order: 1,
            lock: 1,
            other: 1,
        };
        assert_eq!(run, want);
        // A shorter run is no news, and COPYING ended the one before.
        w.asked(7, 800);
        assert_eq!(w.answered(7, 800, Said::Refused(Cause::Lock)), None);
        w.asked(7, 820);
        assert_eq!(w.answered(7, 830, Said::Other), None);
    }
}
