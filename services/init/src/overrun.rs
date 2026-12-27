// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The overruns of the time budgets in init's journal (spec 8, stage 5).
//!
//! Init makes each budget of its table with a place for the notifications of
//! its overruns (`budget_create` x5): a copy of init's channel with NOTIFY
//! whose label names the record and the budget (`label`). The kernel posts
//! one notification for each firing of the budget's event that finds overruns
//! it has not told, and merges the posts that come between two receives (at
//! most `abi::SS_REPL_MAX` of them a period); the count of a notification is
//! the number of posts merged. A thread that blocks can regain capacity
//! before the firing and overrun twice in the one post, so the sum of the
//! counts is a lower bound of the kernel's own counter of overruns, and the
//! journal says "at least". `Overruns` adds the counts up for each budget and
//! says when a line is due (`Rule::Spells`). The console hears of a long spell
//! of overruns alone, when it begins and when it ends; a single overrun has no
//! line. Time is cut into windows of `WINDOW_NS` on init's clock. A window is
//! hot when it holds at least half as many overruns as the budget has periods
//! in it, and quiet when it holds less than a quarter. A spell begins after
//! `SPELL_WINDOWS` hot windows in a row and ends after as many quiet ones; a
//! window between a quarter and a half breaks both counts. A budget gets one
//! pair of lines in `PAIR_NS` at most: a spell that begins sooner has no
//! line, and the next line tells how many went untold. The totals and the
//! state of a spell run across the instances of a record: a restart makes new
//! budgets under the same labels. Every count is on the status page as it
//! grows.
//!
//! The images of the probes that read the journal over time have the feature
//! `probe-overrun-lines` (`Rule::Windows`): the first line at once, then at
//! most one line per budget in each `WINDOW_NS`, with the notifications since
//! the last line and the total; `flush` gives the line of a budget that
//! overran and then stopped, once its window has passed. The lines go through
//! the console driver, so each one costs the driver's own budget a few
//! overruns, and a line about that budget would cause the next one, window
//! after window, in an idle system. In these images a window of the console
//! record's budgets (`set_console`) is therefore written only when its
//! overruns exceed `CONSOLE_SHARE_PERCENT` of the periods the window holds.
//!
//! The kernel counts an overrun for each exhausted piece of the budget. The
//! queue of a budget holds up to `abi::SS_REPL_MAX` pieces, and each block of
//! its thread splits the capacity, so a service that blocks often can exhaust
//! up to four pieces in one period: a count above the number of periods is
//! normal, and it does not measure the size of the excess. The share of the
//! periods in which the budget ran out is the figure that compares services.
//!
//! The work for a flood of overruns is bounded: a notification costs one
//! lookup in a table of `SLOTS` places and two additions, whatever its count
//! is (init never loops over the overruns), the kernel posts at most
//! `abi::SS_REPL_MAX` notifications for each budget in each of its periods,
//! and a budget writes two lines in a call at most. Once in each window a
//! heartbeat looks at every budget of the table once (`turned`), so that a
//! budget that fell silent still ends its spell.

use crate::table::{MAX_RECORDS, START_DATA_MAX};

/// The least time between two lines of one budget, in nanoseconds.
pub const WINDOW_NS: u64 = 10_000_000_000;

/// The mark of the labels of the budgets' places. The labels init gives
/// otherwise count up from 1 (`labels::Labels`), so no other label has this bit
/// before 2^63 labels were given.
const MARK: u64 = 1 << 63;

/// The places of the counts: each budget of each record of the table.
pub const SLOTS: usize = MAX_RECORDS * START_DATA_MAX;

/// The label of the place of the budget `index` of the record at `place` of
/// the table.
pub const fn label(place: usize, index: usize) -> u64 {
    MARK | ((place as u64) << 8) | index as u64
}

/// The record's place and the budget's index of a label that `label` made;
/// None for any other.
pub fn decode(label: u64) -> Option<(usize, usize)> {
    if label & MARK == 0 || label & !(MARK | 0xFFFF) != 0 {
        return None;
    }
    let (place, index) = (((label >> 8) & 0xFF) as usize, (label & 0xFF) as usize);
    (place < MAX_RECORDS && index < START_DATA_MAX).then_some((place, index))
}

/// Whether the budgets of the record `name` report their overruns. The
/// network service's do not: a budget that runs out under the load of the
/// wire is the normal case there, and the budget keeps the work in order. The
/// image of the frame-time measures reports them as well: the probe reads from
/// the journal how loaded the service was.
pub fn reports(name: &str) -> bool {
    cfg!(feature = "table-frame") || name != crate::table::NET_SERVICE
}

/// The share of the periods of a window, in percent, that the overruns of a
/// console budget have to exceed for the window to be written
/// (`Rule::Windows`). With a period of 10 ms and a window of 10 s this is 50
/// overruns. Not measured on real hardware.
#[cfg(any(test, feature = "probe-overrun-lines"))]
pub const CONSOLE_SHARE_PERCENT: u64 = 5;

/// The windows in a row that begin a spell, and that end one.
pub const SPELL_WINDOWS: u64 = 6;

/// The least time between the lines that begin two spells of one budget.
pub const PAIR_NS: u64 = 3_600_000_000_000;

/// When a line of the journal is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The beginning and the end of a long spell of overruns.
    Spells,
    /// The first overrun, then one line in each window of `WINDOW_NS`.
    Windows,
}

/// The rule of this build of init.
pub const RULE: Rule = if cfg!(feature = "probe-overrun-lines") {
    Rule::Windows
} else {
    Rule::Spells
};

/// A line of the journal that is due, about the budget `index` of the record
/// at `place`: what happened and the total of its overruns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub place: usize,
    pub index: usize,
    pub total: u64,
    pub what: What,
}

/// What a line tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// The overruns since the last line (`Rule::Windows`).
    Window { since: u64 },
    /// A spell began: the overruns of its `SPELL_WINDOWS` hot windows, and
    /// the spells before it that no line told.
    Began { overruns: u64, untold: u64 },
    /// A spell ended, `seconds` from the start of its first hot window to the
    /// start of the first quiet one.
    Ended { seconds: u64 },
}

/// The lines of one call: a spell can begin and end in one when nobody looked
/// at the budget for a long time.
pub type Lines = [Option<Line>; 2];

const NONE: Lines = [None, None];

fn push(lines: &mut Lines, line: Line) {
    let at = usize::from(lines[0].is_some());
    lines[at] = Some(line);
}

/// What init holds for one budget, in every image, `SLOTS` times: the fields
/// are as narrow as their values allow. A window's number fits `u32` for more
/// than a thousand years.
#[derive(Clone, Copy)]
struct Slot {
    total: u64,
    /// The overruns that no written line has told (`Rule::Windows`).
    #[cfg(any(test, feature = "probe-overrun-lines"))]
    unwritten: u64,
    /// The overruns of the window that is open.
    window: u64,
    /// When the last line was due, in nanoseconds on init's clock
    /// (`Rule::Windows`), or when the last line of a beginning was written.
    last: Option<u64>,
    /// The overruns of the hot windows in a row.
    hot_overruns: u64,
    /// The periods of the budget in a window.
    periods: u32,
    /// The number of the open window on init's clock (`Rule::Spells`).
    at: u32,
    /// The first hot window of the spell, or of the run that may become one.
    from: u32,
    /// The first quiet window of the run of them during a spell.
    quiet_from: u32,
    /// The spells that began without a line since the last one with a line.
    untold: u32,
    /// The hot windows in a row, while no spell is on.
    hot: u8,
    /// The quiet windows in a row during a spell.
    quiet: u8,
    /// A spell is on.
    on: bool,
    /// The line of this spell's beginning was written.
    told: bool,
}

const _: () = assert!(size_of::<Slot>() <= 72);

const EMPTY: Slot = Slot {
    total: 0,
    #[cfg(any(test, feature = "probe-overrun-lines"))]
    unwritten: 0,
    window: 0,
    last: None,
    hot_overruns: 0,
    periods: 0,
    at: 0,
    from: 0,
    quiet_from: 0,
    untold: 0,
    hot: 0,
    quiet: 0,
    on: false,
    told: false,
};

impl Slot {
    /// Closes the windows before the window `to`, at time `now`, and puts the
    /// lines that are due into `lines`.
    fn advance(&mut self, place: usize, index: usize, to: u32, now: u64, lines: &mut Lines) {
        if to <= self.at {
            return;
        }
        let count = core::mem::take(&mut self.window);
        self.close(place, index, count, now, lines);
        // The windows between have no notification: all are quiet.
        let empty = to - self.at - 1;
        if empty > 0 {
            self.hot = 0;
            if self.on {
                if self.quiet == 0 {
                    self.quiet_from = self.at + 1;
                }
                let empty = u8::try_from(empty).unwrap_or(u8::MAX);
                self.quiet = self.quiet.saturating_add(empty);
                self.end(place, index, lines);
            }
        }
        self.at = to;
    }

    /// Judges the window `self.at`, which held `count` overruns.
    fn close(&mut self, place: usize, index: usize, count: u64, now: u64, lines: &mut Lines) {
        // The break: a line for every window that closes.
        if cfg!(feature = "break-overrun-each-window") {
            push(
                lines,
                Line {
                    place,
                    index,
                    total: self.total,
                    what: What::Began {
                        overruns: count,
                        untold: 0,
                    },
                },
            );
            return;
        }
        let hot = count > 0 && count.saturating_mul(2) >= u64::from(self.periods);
        let quiet = count == 0 || count.saturating_mul(4) < u64::from(self.periods);
        if self.on {
            if quiet {
                if self.quiet == 0 {
                    self.quiet_from = self.at;
                }
                self.quiet = self.quiet.saturating_add(1);
                self.end(place, index, lines);
            } else {
                self.quiet = 0;
            }
        } else if hot {
            if self.hot == 0 {
                self.from = self.at;
                self.hot_overruns = 0;
            }
            self.hot += 1;
            self.hot_overruns = self.hot_overruns.saturating_add(count);
            // The break: a spell never begins.
            if u64::from(self.hot) >= SPELL_WINDOWS
                && cfg!(not(feature = "break-overrun-never-begins"))
            {
                self.begin(place, index, now, lines);
            }
        } else {
            self.hot = 0;
        }
    }

    fn begin(&mut self, place: usize, index: usize, now: u64, lines: &mut Lines) {
        self.on = true;
        self.hot = 0;
        self.quiet = 0;
        self.told = self
            .last
            .is_none_or(|last| now.saturating_sub(last) >= PAIR_NS);
        if !self.told {
            self.untold = self.untold.saturating_add(1);
            return;
        }
        self.last = Some(now);
        let untold = core::mem::take(&mut self.untold);
        push(
            lines,
            Line {
                place,
                index,
                total: self.total,
                what: What::Began {
                    overruns: self.hot_overruns,
                    untold: u64::from(untold),
                },
            },
        );
    }

    /// Ends the spell when the quiet run is long enough.
    fn end(&mut self, place: usize, index: usize, lines: &mut Lines) {
        // The break: a spell never ends.
        if u64::from(self.quiet) < SPELL_WINDOWS || cfg!(feature = "break-overrun-never-ends") {
            return;
        }
        self.on = false;
        self.quiet = 0;
        if core::mem::take(&mut self.told) {
            push(
                lines,
                Line {
                    place,
                    index,
                    total: self.total,
                    what: What::Ended {
                        seconds: u64::from(self.quiet_from - self.from)
                            * (WINDOW_NS / 1_000_000_000),
                    },
                },
            );
        }
    }
}

/// The number of the window of init's clock that holds the time `now`.
fn window_of(now: u64) -> u32 {
    u32::try_from(now / WINDOW_NS).unwrap_or(u32::MAX)
}

/// The counts of the overruns of every budget of the table.
pub struct Overruns {
    rule: Rule,
    slots: [Slot; SLOTS],
    /// The window in which `turned` answered last.
    turn: u64,
    /// The place of the console record and the overruns a window of each of
    /// its budgets has to exceed to be written.
    #[cfg(any(test, feature = "probe-overrun-lines"))]
    console: Option<(usize, [u64; START_DATA_MAX])>,
}

impl Overruns {
    pub const fn new() -> Overruns {
        Overruns::with(RULE)
    }

    pub const fn with(rule: Rule) -> Overruns {
        Overruns {
            rule,
            slots: [EMPTY; SLOTS],
            turn: 0,
            #[cfg(any(test, feature = "probe-overrun-lines"))]
            console: None,
        }
    }

    /// Gives the budgets of the record at `place` their periods, in the order
    /// of the record.
    pub fn set_periods(&mut self, place: usize, periods_ns: impl IntoIterator<Item = u64>) {
        for (index, t) in periods_ns.into_iter().take(START_DATA_MAX).enumerate() {
            if let Some(slot) = self.slots.get_mut(place * START_DATA_MAX + index) {
                slot.periods = u32::try_from(WINDOW_NS / t.max(1)).unwrap_or(u32::MAX);
            }
        }
    }

    /// Names the record at `place` as the console driver, whose budgets have
    /// the periods `periods_ns`: the windows of them get the threshold of
    /// `CONSOLE_SHARE_PERCENT` of their periods.
    #[cfg(any(test, feature = "probe-overrun-lines"))]
    pub fn set_console(&mut self, place: usize, periods_ns: &[u64]) {
        let mut floor = [0; START_DATA_MAX];
        for (f, &t) in floor.iter_mut().zip(periods_ns) {
            *f = (WINDOW_NS / t.max(1)) * CONSOLE_SHARE_PERCENT / 100;
        }
        self.console = Some((place, floor));
    }

    /// A notification of the place `label` of count `count` at time `now`:
    /// adds it, and gives the lines that are due. A label that is not a
    /// budget's, or names a place the table has no room for, counts nothing.
    pub fn note(&mut self, label: u64, count: u32, now: u64) -> Lines {
        let mut lines = NONE;
        // The break: init takes no notice of the overruns.
        if cfg!(feature = "break-overrun-ignore") {
            return lines;
        }
        let Some((place, index)) = decode(label) else {
            return lines;
        };
        let rule = self.rule;
        let slot = &mut self.slots[place * START_DATA_MAX + index];
        if rule == Rule::Spells {
            slot.advance(place, index, window_of(now), now, &mut lines);
        }
        // A notification stands for one overrun at least.
        let count = u64::from(count).max(1);
        slot.total = slot.total.saturating_add(count);
        #[cfg(any(test, feature = "probe-overrun-lines"))]
        {
            slot.unwritten = slot.unwritten.saturating_add(count);
        }
        slot.window = slot.window.saturating_add(count);
        if rule == Rule::Windows {
            let due = slot
                .last
                .is_none_or(|last| now.saturating_sub(last) >= WINDOW_NS);
            // The break: a line for every notification.
            if (due || cfg!(feature = "break-overrun-log-each"))
                && let Some(line) = self.write(place, index, now)
            {
                push(&mut lines, line);
            }
        }
        lines
    }

    /// The window of the budget `index` of the record at `place` is over: its
    /// line (`Rule::Windows`), or None for a window of a console budget below
    /// the threshold.
    fn write(&mut self, place: usize, index: usize, now: u64) -> Option<Line> {
        #[cfg(any(test, feature = "probe-overrun-lines"))]
        let floor = match self.console {
            Some((p, floor)) if p == place => floor[index],
            _ => 0,
        };
        #[cfg(not(any(test, feature = "probe-overrun-lines")))]
        let floor = 0;
        let slot = &mut self.slots[place * START_DATA_MAX + index];
        let window = core::mem::take(&mut slot.window);
        slot.last = Some(now);
        // The break (a line for every notification) writes whatever the size.
        if window <= floor && cfg!(not(feature = "break-overrun-log-each")) {
            return None;
        }
        #[cfg(any(test, feature = "probe-overrun-lines"))]
        let since = core::mem::take(&mut slot.unwritten);
        // An image without the rule of windows writes no line of it.
        #[cfg(not(any(test, feature = "probe-overrun-lines")))]
        let since = window;
        Some(Line {
            place,
            index,
            total: slot.total,
            what: What::Window { since },
        })
    }

    /// The lines of the budget `index` of the record at `place` that are due
    /// with no notification: under `Rule::Windows` the tail of a budget that
    /// stopped overrunning, once the window of its last line has passed; under
    /// `Rule::Spells` what the windows closed since bring.
    pub fn flush(&mut self, place: usize, index: usize, now: u64) -> Lines {
        let mut lines = NONE;
        let rule = self.rule;
        let Some(slot) = self.slots.get_mut(place * START_DATA_MAX + index) else {
            return lines;
        };
        if rule == Rule::Spells {
            slot.advance(place, index, window_of(now), now, &mut lines);
            return lines;
        }
        let open = slot
            .last
            .is_some_and(|last| now.saturating_sub(last) < WINDOW_NS);
        if slot.window != 0
            && !open
            && let Some(line) = self.write(place, index, now)
        {
            push(&mut lines, line);
        }
        lines
    }

    /// True once in each window: the time to `flush` every budget.
    pub fn turned(&mut self, now: u64) -> bool {
        let turn = now / WINDOW_NS;
        let turned = turn != self.turn;
        self.turn = turn;
        turned
    }

    /// The overruns counted for the budget `index` of the record at `place`.
    pub fn total(&self, place: usize, index: usize) -> u64 {
        self.slots
            .get(place * START_DATA_MAX + index)
            .map_or(0, |s| s.total)
    }

    /// Whether a long spell of the budget is on.
    pub fn spell_on(&self, place: usize, index: usize) -> bool {
        self.slots
            .get(place * START_DATA_MAX + index)
            .is_some_and(|s| s.on)
    }
}

impl Default for Overruns {
    fn default() -> Overruns {
        Overruns::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    /// A line of `Rule::Windows`.
    #[derive(Debug, PartialEq, Eq)]
    struct W {
        since: u64,
        total: u64,
    }

    fn one(lines: Lines) -> Option<W> {
        assert_eq!(lines[1], None);
        lines[0].map(|l| match l.what {
            What::Window { since } => W {
                since,
                total: l.total,
            },
            other => panic!("{other:?}"),
        })
    }

    fn note(o: &mut Overruns, id: u64, count: u32, now: u64) -> Option<W> {
        one(o.note(id, count, now))
    }

    fn flush(o: &mut Overruns, place: usize, index: usize, now: u64) -> Option<W> {
        one(o.flush(place, index, now))
    }

    #[test]
    fn labels_name_the_record_and_the_budget_and_nothing_else_decodes() {
        for (place, index) in [(0, 0), (3, 2), (MAX_RECORDS - 1, START_DATA_MAX - 1)] {
            assert_eq!(decode(label(place, index)), Some((place, index)));
        }
        assert_eq!(decode(1), None, "a label of init's count");
        assert_eq!(decode(0), None);
        assert_eq!(decode(label(MAX_RECORDS, 0)), None);
        assert_eq!(decode(label(0, START_DATA_MAX)), None);
        assert_eq!(decode(label(1, 1) | 1 << 20), None);
        let a = label(2, 5);
        let b = label(5, 2);
        assert_ne!(a, b);
    }

    #[test]
    fn the_first_overrun_writes_a_line_at_once() {
        let mut o = Overruns::with(Rule::Windows);
        let line = note(&mut o, label(1, 0), 1, 5 * S);
        assert_eq!(line, Some(W { since: 1, total: 1 }));
    }

    #[test]
    fn a_flood_writes_one_line_in_each_window_with_the_counts_that_came() {
        let mut o = Overruns::with(Rule::Windows);
        let id = label(0, 1);
        let mut lines = Vec::new();
        // 100 notifications a second of count 2 (merged) for 25 s.
        for k in 0..2500u64 {
            if let Some(l) = note(&mut o, id, 2, k * S / 100) {
                lines.push((k * S / 100, l));
            }
        }
        let times: Vec<u64> = lines.iter().map(|(t, _)| *t).collect();
        assert_eq!(times, [0, 10 * S, 20 * S], "one line in each 10 s");
        assert_eq!(lines[0].1.since, 2);
        assert_eq!(lines[1].1.since, 2000, "1000 notifications of 2 in 10 s");
        assert_eq!(lines[2].1.since, 2000);
        assert_eq!(lines[2].1.total, 4002);
        assert_eq!(o.total(0, 1), 5000);
    }

    #[test]
    fn the_window_is_exact_and_each_budget_has_its_own() {
        let mut o = Overruns::with(Rule::Windows);
        let (a, b) = (label(0, 0), label(0, 1));
        assert!(note(&mut o, a, 1, 0).is_some());
        assert!(
            note(&mut o, b, 1, 3 * S).is_some(),
            "the other budget writes its own first line"
        );
        assert!(note(&mut o, a, 1, 10 * S - 1).is_none());
        let l = note(&mut o, a, 1, 10 * S).unwrap();
        assert_eq!((l.since, l.total), (2, 3));
        assert!(note(&mut o, b, 1, 10 * S).is_none(), "b wrote at 3 s");
        let l = note(&mut o, b, 3, 13 * S).unwrap();
        assert_eq!((l.since, l.total), (4, 5));
    }

    #[test]
    fn a_count_is_added_in_one_step_whatever_its_size() {
        let mut o = Overruns::with(Rule::Windows);
        let id = label(4, 3);
        note(&mut o, id, 1, 0);
        assert!(note(&mut o, id, u32::MAX, S).is_none());
        assert_eq!(o.total(4, 3), 1 + u64::from(u32::MAX));
        let l = note(&mut o, id, 0, 11 * S).unwrap();
        assert_eq!(
            l.since,
            u64::from(u32::MAX) + 1,
            "a count of 0 stands for one"
        );
    }

    #[test]
    fn the_tail_of_a_budget_that_stopped_is_flushed_once_its_window_has_passed() {
        let mut o = Overruns::with(Rule::Windows);
        let id = label(2, 0);
        assert!(note(&mut o, id, 1, 0).is_some());
        assert!(note(&mut o, id, 3, 4 * S).is_none());
        assert_eq!(flush(&mut o, 2, 0, 9 * S), None, "the window is open");
        let l = flush(&mut o, 2, 0, 10 * S).unwrap();
        assert_eq!((l.since, l.total), (3, 4));
        assert_eq!(flush(&mut o, 2, 0, 30 * S), None, "told once");
        assert_eq!(
            flush(&mut o, 2, 1, 30 * S),
            None,
            "a budget with no overruns"
        );
        assert_eq!(flush(&mut o, MAX_RECORDS, 0, 30 * S), None);
    }

    #[test]
    fn totals_run_across_the_instances_of_a_record() {
        // A restart makes new budgets under the same labels.
        let mut o = Overruns::with(Rule::Windows);
        let id = label(1, 1);
        assert_eq!(note(&mut o, id, 5, 0).unwrap().total, 5);
        let l = note(&mut o, id, 2, 10 * S).unwrap();
        assert_eq!((l.since, l.total), (2, 7));
        let l = flush(&mut o, 1, 1, 30 * S);
        assert_eq!(l, None);
        note(&mut o, id, 1, 31 * S);
        assert_eq!(
            flush(&mut o, 1, 1, 45 * S).map(|l| l.total),
            None,
            "written at 31 s"
        );
    }

    #[test]
    fn a_label_that_is_not_a_budgets_counts_nothing() {
        let mut o = Overruns::with(Rule::Windows);
        assert_eq!(note(&mut o, 7, 1, 0), None);
        assert_eq!(note(&mut o, label(MAX_RECORDS, 0), 1, 0), None);
        assert_eq!(o.total(0, 0), 0);
    }

    #[test]
    fn the_network_service_does_not_report() {
        assert_eq!(
            reports(crate::table::NET_SERVICE),
            cfg!(feature = "table-frame")
        );
        assert!(reports("ramfs"));
    }

    const T10MS: u64 = 10_000_000;

    /// The console record at place 0 with one budget of period 10 ms: a window
    /// of 10 s holds 1000 periods, and 5 % of them are 50.
    fn console() -> (Overruns, u64) {
        let mut o = Overruns::with(Rule::Windows);
        o.set_console(0, &[T10MS]);
        (o, label(0, 0))
    }

    #[test]
    fn a_console_window_at_the_threshold_is_silent_and_one_over_it_is_written() {
        let (mut o, id) = console();
        assert_eq!(note(&mut o, id, 50, 0), None, "50 of 1000 periods");
        let l = note(&mut o, id, 51, 10 * S).expect("51 of 1000 periods");
        assert_eq!((l.since, l.total), (101, 101));
        // The threshold is the share of the budget's own period.
        let mut o = Overruns::with(Rule::Windows);
        o.set_console(0, &[T10MS * 5]);
        assert_eq!(note(&mut o, id, 10, 0), None, "10 of 200 periods");
        assert!(note(&mut o, id, 11, 10 * S).is_some());
    }

    #[test]
    fn the_silent_windows_are_in_the_sum_of_the_next_line() {
        let (mut o, id) = console();
        for w in 0..5 {
            assert_eq!(note(&mut o, id, 40, w * 10 * S), None);
        }
        let l = note(&mut o, id, 60, 50 * S).unwrap();
        assert_eq!((l.since, l.total), (260, 260));
        // After a written line the count starts again, the total goes on.
        assert_eq!(note(&mut o, id, 1, 60 * S), None);
        let l = note(&mut o, id, 70, 70 * S).unwrap();
        assert_eq!((l.since, l.total), (71, 331));
        assert_eq!(o.total(0, 0), 331);
    }

    #[test]
    fn the_tail_of_a_console_budget_below_the_threshold_is_not_flushed() {
        let (mut o, id) = console();
        assert!(note(&mut o, id, 100, 0).is_some());
        assert_eq!(note(&mut o, id, 3, 4 * S), None);
        assert_eq!(flush(&mut o, 0, 0, 20 * S), None, "3 of 1000 periods");
        let l = note(&mut o, id, 100, 30 * S).unwrap();
        assert_eq!((l.since, l.total), (103, 203));
    }

    #[test]
    fn the_other_budgets_keep_the_rule_whatever_the_console_does() {
        let (mut o, _) = console();
        let other = label(1, 0);
        assert!(
            note(&mut o, other, 1, 0).is_some(),
            "one overrun, written at once"
        );
        assert!(note(&mut o, other, 1, 10 * S).is_some());
        // A second budget of the console record, with no period given, has
        // no threshold either way: a window of 1 is silent only when it is
        // at or under 0 periods' share, so it is written.
        assert!(note(&mut o, label(0, 1), 1, 0).is_some());
    }

    // The rule of long spells.

    /// One budget of period `t_ms` at place 1 under `Rule::Spells`.
    struct Spell {
        o: Box<Overruns>,
        said: Vec<(u64, What, u64)>,
    }

    impl Spell {
        fn new(t_ms: u64) -> Spell {
            let mut o = Box::new(Overruns::with(Rule::Spells));
            o.set_periods(1, [t_ms * 1_000_000]);
            Spell {
                o,
                said: Vec::new(),
            }
        }

        fn take(&mut self, at: u64, lines: Lines) {
            for l in lines.into_iter().flatten() {
                self.said.push((at, l.what, l.total));
            }
        }

        /// `count` overruns in the window `w`.
        fn window(&mut self, w: u64, count: u32) {
            if count > 0 {
                let lines = self.o.note(label(1, 0), count, w * WINDOW_NS + S);
                self.take(w, lines);
            }
        }

        /// Looks at the budget at the start of the window `w`.
        fn look(&mut self, w: u64) {
            let lines = self.o.flush(1, 0, w * WINDOW_NS);
            self.take(w, lines);
        }

        /// The windows `from..to` with `count` overruns each, then a look.
        fn run(&mut self, from: u64, to: u64, count: u32) {
            for w in from..to {
                self.window(w, count);
            }
            self.look(to);
        }
    }

    fn began(overruns: u64, untold: u64) -> What {
        What::Began { overruns, untold }
    }

    #[test]
    fn five_hot_windows_are_silent_and_the_sixth_begins_a_spell() {
        let mut s = Spell::new(10);
        s.run(1, 6, 500);
        s.run(6, 8, 0);
        assert_eq!(s.said, [], "five windows at the threshold");
        s.run(10, 16, 500);
        assert_eq!(s.said, [(16, began(3000, 0), 5500)], "six");
        assert!(s.o.spell_on(1, 0));
    }

    #[test]
    fn a_window_under_the_threshold_breaks_the_count() {
        let mut s = Spell::new(10);
        s.run(1, 6, 1000);
        s.run(6, 7, 499);
        s.run(7, 12, 1000);
        assert_eq!(s.said, []);
        s.run(12, 13, 1000);
        assert_eq!(s.said.len(), 1);
    }

    #[test]
    fn the_threshold_is_half_of_the_periods_of_each_length_of_period() {
        for t_ms in [5, 10, 25, 50] {
            let half = (WINDOW_NS / (t_ms * 1_000_000) / 2) as u32;
            let mut s = Spell::new(t_ms);
            s.run(1, 20, half - 1);
            assert_eq!(s.said, [], "period {t_ms} ms");
            s.run(20, 26, half);
            assert_eq!(s.said.len(), 1, "period {t_ms} ms");
        }
    }

    #[test]
    fn a_spell_ends_after_six_quiet_windows_and_the_middle_band_breaks_that_count() {
        let mut s = Spell::new(10);
        s.run(1, 7, 600);
        // Under a quarter, five times; then between a quarter and a half.
        s.run(7, 12, 249);
        s.run(12, 13, 250);
        s.run(13, 18, 249);
        assert_eq!(s.said.len(), 1, "the beginning alone");
        s.run(18, 19, 249);
        // From window 1 to window 13: 120 s.
        assert_eq!(s.said[1].1, What::Ended { seconds: 120 });
        assert!(!s.o.spell_on(1, 0));
    }

    #[test]
    fn windows_with_no_notification_are_quiet_and_each_of_them_counts() {
        let mut s = Spell::new(10);
        s.run(1, 7, 1000);
        s.look(40);
        assert_eq!(s.said.len(), 2, "the end line");
        assert_eq!(s.said[1], (40, What::Ended { seconds: 60 }, 6000));
        // A spell that begins and ends before anybody looks gives both lines.
        let mut s = Spell::new(10);
        for w in 1..7 {
            s.window(w, 1000);
        }
        s.look(100);
        assert_eq!(
            s.said,
            [
                (100, began(6000, 0), 6000),
                (100, What::Ended { seconds: 60 }, 6000)
            ]
        );
        // Windows missed before the sixth hot one break the run.
        let mut s = Spell::new(10);
        s.run(1, 6, 1000);
        s.run(7, 12, 1000);
        assert_eq!(s.said, []);
    }

    #[test]
    fn a_budget_has_one_pair_of_lines_an_hour_and_the_next_line_counts_the_rest() {
        let hour = PAIR_NS / WINDOW_NS;
        let mut s = Spell::new(10);
        s.run(1, 7, 1000);
        s.look(20);
        // Two more spells inside the hour of the first line: no line at all.
        for from in [30, 60] {
            s.run(from, from + 6, 1000);
            assert!(s.o.spell_on(1, 0));
            s.look(from + 20);
        }
        assert_eq!(s.said.len(), 2);
        // The first line came at window 7: a spell that begins an hour later has one.
        s.run(hour + 1, hour + 7, 1000);
        assert_eq!(s.said[2].1, began(6000, 2));
        s.look(hour + 30);
        assert!(matches!(s.said[3].1, What::Ended { .. }));
    }

    #[test]
    fn a_restart_keeps_the_total_and_the_spell() {
        // A new instance has new budgets under the same labels, and init keeps one place for them.
        let mut s = Spell::new(10);
        s.run(1, 4, 1000);
        s.o.set_periods(1, [10_000_000]);
        s.run(4, 7, 1000);
        assert_eq!(s.said, [(7, began(6000, 0), 6000)]);
    }

    #[test]
    fn a_slow_stream_of_a_million_overruns_is_silent() {
        let mut s = Spell::new(10);
        for w in 1..=2100 {
            s.window(w, 499);
        }
        s.look(2101);
        assert_eq!(s.o.total(1, 0), 2100 * 499);
        assert!(s.o.total(1, 0) > 1_000_000);
        assert_eq!(s.said, []);
    }

    #[test]
    fn a_window_partly_over_counts_against_the_whole_threshold() {
        // A budget that starts to overrun near the end of window 1: that window holds too little
        // and the spell begins one window later.
        let mut s = Spell::new(10);
        s.window(1, 100);
        s.run(2, 7, 1000);
        assert_eq!(s.said, []);
        s.run(7, 8, 1000);
        assert_eq!(s.said[0].0, 8);
    }

    #[test]
    fn the_turn_of_a_window_is_told_once() {
        let mut o = Box::new(Overruns::with(Rule::Spells));
        assert!(!o.turned(S));
        assert!(o.turned(11 * S));
        assert!(!o.turned(19 * S));
        assert!(o.turned(20 * S));
    }
}
