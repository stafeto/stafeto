// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The watchdog of a service (spec 13.4). Init keeps a deadline for each
//! instance on a timer of its own; a HEARTBEAT of the service moves it to
//! "now plus the watchdog's deadline". The first expiry without a
//! heartbeat only marks the service suspect: init sends the nudge and arms the confirmation
//! window from the end of that work (`confirm_from`), so that a service that more important
//! ones kept off the processor gets the window to send its late heartbeat. A second expiry in a
//! row is silence when it comes on time and the service had the time to answer.
//!
//! The window is a period, or four times the watched services times what this handling cost,
//! where that is more, and `WINDOW_MAX_NS` at most: on a machine where the calls of one expiry
//! take milliseconds, the watch takes about a quarter of init's CPU and leaves the rest to the
//! services, whose timers would otherwise fire ahead of them for ever (stafeto#1632). On a
//! machine at its normal speed the window is the period. Three things give a window again:
//!
//! * init handles an expiry at the record's ceiling, so when that handling is late by more than
//!   a quarter of the window, whatever held the processor at or above the ceiling held the
//!   service for at least as long; up to `LATE_MAX` times in a row;
//! * the service had little time to answer: less than a quarter of the window was spare, the
//!   sleep of the CPU where its beating thread stands plus the time that thread ran (`Reading`);
//!   as many times in a row as the deadline holds periods. A service that spins uses the time
//!   itself and is judged (of a service in the band of the real-time programs, whose threads all stand
//!   on that CPU, the time of all of them counts); one kept off its CPU by others is found silent at the latest one
//!   deadline later than on a machine with time to spare. A slow host (TCG on a shared runner)
//!   is such a machine for whole seconds;
//! * init itself ran on that CPU for three quarters of the window or more: the service is not
//!   judged and no count moves. Such windows add up to `HELD_MAX_NS` since the last heartbeat
//!   at most; past that the two rules above judge alone, so that a steady load of init cannot
//!   keep a silent service from being told of.
//!
//! At normal speed a hung service is found silent 1.25 s after its last heartbeat (a period of
//! 250 ms, a deadline of 1000 ms) when its CPU is otherwise free, and in up to 2.25 s when other
//! work holds that CPU. The longest is the deadline, then 1 + `LATE_MAX` + deadline/period
//! windows, the lateness of init's slot at the ceiling, and `HELD_MAX_NS` with one window more
//! for the windows init held. With every window at `WINDOW_MAX_NS` the record of 250 ms and
//! 1000 ms takes 1 s and 8 windows, 81 s, besides the windows init held; a record of 1 s and
//! 30 s has 30 busy windows. The silence before the reset of the AWS image is looked at once a
//! window, so the reset can come up to a window later than its 30 s; for a service that went
//! silent before the held windows added up to `HELD_MAX_NS`, up to the rest of that and one
//! window later.
//! Before its REGISTER an instance counts from its start.
//!
//! The timers belong to the CPU that armed them, so init's expiry can come on time on one CPU
//! while the service, or the firing of its own heartbeat's timer, waits on a CPU that other work
//! holds: the lateness of init's expiry then tells nothing, and the spare time of the service's
//! own CPU does.
//! An expiry before the deadline is a stale one, of a deadline that moved
//! since, and changes nothing.
//!
//! While init itself holds back a CONNECT of the service (the target has not registered, and
//! init answers when it does), the service cannot send a heartbeat: its watchdog is paused,
//! an expiry in that state is stale, and the answer to the CONNECT gives the service a full
//! deadline from that instant (`pause`, `resume`).
//!
//! A service whose record is never restarted is not killed for its silence on the images
//! that ship: init tells what it knows once, marks the service silent, and goes on waiting for
//! its heartbeat (`Watched::silence`); the AWS image resets the machine after a long silence.

use core::mem;

/// The heartbeat of a service and its watchdog, in nanoseconds: the
/// period of its heartbeats and how long init waits for one. The checks of
/// the table (table::check) keep the period above 0 and the deadline at
/// least three periods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    pub period_ns: u64,
    pub deadline_ns: u64,
}

/// The lateness of a second expiry, as a part of the period, up to which the
/// expiry still confirms silence (`Watched::expired`).
const LATE_DIVISOR: u64 = 4;

/// How many late second expiries in a row re-arm the deadline; the next one
/// confirms the silence.
const LATE_MAX: u8 = 3;

/// The kind of image init was built for: what its watchdog does to a silent service whose
/// record is never restarted (`Watched::silence`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Image {
    /// A test image: the silent service is killed, and the tests that wait for the kill rely on it.
    Probe,
    /// The image that ships: the silent service is kept and told of.
    Release,
    /// The image on AWS: as `Release`, and the machine is reset after `RESET_AFTER_NS` of silence.
    Aws,
}

/// How long a service of the AWS image is silent in a row before the machine is reset. The probe
/// of the policy (feature `never-policy-probe`) shortens it to 3 s.
#[cfg(not(feature = "never-policy-probe"))]
pub const RESET_AFTER_NS: u64 = 30_000_000_000;
#[cfg(feature = "never-policy-probe")]
pub const RESET_AFTER_NS: u64 = 3_000_000_000;

/// The spare time of a beating thread, in ns: the time its CPU slept in all plus the time the
/// thread ran. None when either could not be read. Time of other work counts as taken, work
/// below the thread's level too, bounded by `busy_max`.
pub fn spare_ns(slept: Option<u64>, ran: Option<u64>) -> Option<u64> {
    slept.zip(ran).map(|(slept, ran)| slept.saturating_add(ran))
}

/// What init reads of the machine when it judges a service and when it opens a window: the
/// counts grow for good, and a window is told by the difference of two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    /// `spare_ns` of the thread that beats.
    pub spare: u64,
    /// The time init's main thread ran, when init stands on the CPU of that thread; else 0.
    pub init: u64,
}

impl Reading {
    /// The reading for a thread on the CPU `cpu` of a record with the CPU mask `mask`: `slept`
    /// gives the time a CPU slept in all (None when it cannot be read), `ran` the time the thread
    /// ran, `init` the time of init's thread where init stands on `cpu`.
    pub fn of(
        cpu: usize,
        mask: u64,
        slept: impl Fn(usize) -> Option<u64>,
        ran: Option<u64>,
        init: u64,
    ) -> Option<Reading> {
        // The planted fault: the sleep of every CPU of the mask counts, so CPUs that sleep
        // excuse nothing for a thread that waits on a taken one.
        let idle = if cfg!(feature = "break-watch-mask-spare") {
            (0..64)
                .filter(|n| mask & (1 << n) != 0)
                .filter_map(&slept)
                .reduce(u64::saturating_add)
        } else {
            slept(cpu)
        };
        spare_ns(idle, ran).map(|spare| Reading { spare, init })
    }
}

/// The most that windows held by init add up to since the last heartbeat: past it a service is
/// judged whatever init did.
pub const HELD_MAX_NS: u64 = 30_000_000_000;

/// No spare time was read when the window began. The counts grow from 0 and do not reach it.
const NOT_READ: u64 = u64::MAX;

/// The longest confirmation window: one very long handling cannot put the watch off for more.
/// The loop of stafeto#1632 would return only with a cost of a handling above
/// `WINDOW_MAX_NS / (4 * watched)`: 500 ms with 5 services, 147 ms with 17.
pub const WINDOW_MAX_NS: u64 = 10_000_000_000;

/// The part of a window, as a divisor, that init's own handling of expiries may take, times the
/// services watched.
const WATCH_SHARE: u64 = 4;

/// The share of the confirmation period, as a divisor, that has to be spare (the CPUs of the
/// record slept, or the service ran) for a missed heartbeat to count as silence.
const BUSY_DIVISOR: u64 = 4;

/// A pause of the watchdog for a held CONNECT lasts this many deadlines of the record at most
/// (from the first CONNECT held): a target that never registers does not blind the watchdog for
/// good. The feature `break-no-pause-bound` removes the bound, for the probe `late-connect`.
const PAUSE_DEADLINES: u64 = 4;

const MS: u64 = 1_000_000;

/// A span or a count of time in µs, in 32 bits: it wraps after 71 minutes, which no window and
/// no sum of held windows reaches.
fn micros(ns: u64) -> u32 {
    (ns / 1000) as u32
}

/// An instant as milliseconds of the clock, at least 1 (0 is "never"): a word of 32 bits per
/// mark keeps the table of init small (it wraps after 49 days, which a mark of a lifetime of the
/// instance does not reach).
fn stamp(ns: u64) -> u32 {
    u32::try_from(ns / MS).unwrap_or(u32::MAX).max(1)
}

fn ns_of(stamp: u32) -> u64 {
    u64::from(stamp) * MS
}

/// What init does with a service its watchdog found silent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    /// Kill it, and restart it by the record's policy.
    Kill,
    /// Keep it: `first` when this is the first expiry of the silence (init tells what it knows
    /// then), and the timer goes to `deadline`, one period on.
    Hold { first: bool, deadline: u64 },
    /// The silence lasted `silent_ns`: reset the machine.
    Reset { silent_ns: u64 },
}

impl Watch {
    /// The watchdog of an instance armed at `now`: its start, or its
    /// REGISTER; the deadline is now plus `deadline_ns`.
    pub const fn arm(self, now: u64) -> Watched {
        Watched {
            watch: self,
            deadline: now.saturating_add(self.deadline_ns),
            suspect: false,
            late: 0,
            refused: 0,
            last_beat: 0,
            held: 0,
            epoch: 0,
            hold_since: 0,
            registered: 0,
            connect_answered: 0,
            silent_since: 0,
            busy: 0,
            spare_at: NOT_READ,
            window_from: 0,
            init_at: 0,
            held_us: 0,
        }
    }
}

/// The watchdog of one instance: its deadline, and whether an expiry
/// without a heartbeat marked it suspect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watched {
    watch: Watch,
    deadline: u64,
    suspect: bool,
    /// Late second expiries in a row that re-armed the deadline.
    late: u8,
    /// The HEARTBEATs answered BAD_STATE since the watchdog was armed, and the instant of the last
    /// one answered 0 (the lines of a silent service tell them).
    refused: u32,
    last_beat: u32,
    /// The CONNECT requests of the service that init holds back; the watchdog is paused while
    /// there is one.
    held: u8,
    /// The instance the watchdog belongs to: a held CONNECT that comes from an earlier instance
    /// of the record changes nothing here (`pause`, `resume`).
    epoch: u16,
    /// The instants of the first CONNECT held, of the service's REGISTER, of the last answer to
    /// a CONNECT init held back, and of the first expiry of a silence that init keeps, as
    /// `stamp`s (0 when it never happened).
    hold_since: u32,
    registered: u32,
    connect_answered: u32,
    silent_since: u32,
    /// Second expiries in a row on a machine whose CPUs were taken (`expired_on`) that re-armed
    /// the deadline.
    busy: u8,
    /// The spare time (`expired_on`), in ns, and the instant when the confirmation period began:
    /// the first miss, or the last re-arm. `NOT_READ` where the spare time could not be read;
    /// an `Option` would take a word more in each record of the table.
    spare_at: u64,
    window_from: u64,
    /// The time of init's thread when the window began (`Reading::init`), in µs, wrapping: it
    /// means something where `spare_at` is there, which the same reading gave.
    init_at: u32,
    /// The windows init held since the last heartbeat, added up, in µs.
    held_us: u32,
}

/// What an expiry of the timer means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Before the deadline: an expiry of a deadline that moved since.
    Stale,
    /// The first expiry without a heartbeat: the service is suspect, and
    /// the timer goes to this deadline, one period on.
    Suspect { deadline: u64 },
    /// The second expiry in a row: the service went silent.
    Silent,
    /// A CONNECT of the service that init holds back keeps the watchdog from judging: look
    /// again at `recheck`, one period on.
    Paused { recheck: u64 },
}

impl Watched {
    /// A heartbeat at `now`: the deadline moves to now plus the watchdog's
    /// deadline, and a mark of suspicion goes. Gives the new deadline, for
    /// the timer.
    pub fn beat(&mut self, now: u64) -> u64 {
        self.last_beat = stamp(now);
        self.beat_deadline(now)
    }

    /// An expiry of the timer seen at `now` (Action). Init handles the
    /// expiry at the record's ceiling. A second expiry that came more than a
    /// quarter of a period after its deadline shows that init was late: what
    /// held the processor at or above the ceiling held the service for at
    /// least as long. Such an expiry judges nothing, and the service gets its
    /// confirmation period again from `now`, up to `LATE_MAX` times in a
    /// row; after that a late expiry confirms the silence, so the detection
    /// time stays bounded.
    pub fn expired(&mut self, now: u64) -> Action {
        self.expired_while(now, true)
    }

    /// `expired`, where `blocked` says whether the thread that sends the heartbeats waits for
    /// init's reply. A CONNECT init holds back pauses the watchdog only then: another thread of
    /// the service that waits in a CONNECT does not keep the loop from beating.
    pub fn expired_while(&mut self, now: u64, blocked: bool) -> Action {
        self.expired_on(now, blocked, None)
    }

    /// `expired_while`, with `spare`: the time the CPUs the record may run on have slept in all
    /// plus the time the service's thread has run, in ns (None when init could not read it). A
    /// second expiry after a confirmation period whose spare time was less than a quarter of it
    /// re-arms the deadline, up to `busy_max` times in a row: others kept the service off its CPUs.
    pub fn expired_on(&mut self, now: u64, blocked: bool, spare: Option<u64>) -> Action {
        self.judge(now, blocked, spare, None)
    }

    /// `expired_first_on` with the whole reading: the spare time of the beating thread and the
    /// time of init on its CPU.
    pub fn expired_first_read(
        &mut self,
        now: u64,
        blocked: bool,
        reading: Option<Reading>,
    ) -> (Action, bool) {
        let was = self.suspect;
        let action = self.judge(
            now,
            blocked,
            reading.map(|r| r.spare),
            reading.map(|r| r.init),
        );
        (action, !was && matches!(action, Action::Suspect { .. }))
    }

    /// Arms the window after a handling of an expiry that ended at `end` and cost `spent`, with
    /// `watched` services under the watchdog: the deadline is `end` plus the window
    /// (`window_for`), and `reading`, taken after that work, opens it. Gives the deadline.
    pub fn confirm_from(
        &mut self,
        end: u64,
        spent: u64,
        watched: usize,
        reading: Option<Reading>,
    ) -> u64 {
        self.keep(reading.map(|r| r.spare), reading.map(|r| r.init));
        // The planted fault: the deadline stays a period after the start of the handling.
        if cfg!(feature = "break-watch-old-arming") {
            return self.deadline;
        }
        self.window_from = end;
        self.deadline = end.saturating_add(self.window_for(spent, watched));
        self.deadline
    }

    /// Keeps what a window begins with.
    fn keep(&mut self, spare: Option<u64>, init: Option<u64>) {
        self.spare_at = spare.unwrap_or(NOT_READ);
        self.init_at = init.map_or(0, micros);
    }

    /// The window after a handling that cost `spent` with `watched` services watched.
    pub fn window_for(&self, spent: u64, watched: usize) -> u64 {
        let share = WATCH_SHARE
            .saturating_mul(watched as u64)
            .saturating_mul(spent);
        share.min(WINDOW_MAX_NS).max(self.watch.period_ns)
    }

    /// Whether init ran for three quarters or more of the window that ends at `now`.
    fn held_by_init(&self, now: u64, init: Option<u64>) -> bool {
        if cfg!(feature = "break-watch-never-silent") {
            return true;
        }
        let (true, Some(init)) = (self.spare_at != NOT_READ, init) else {
            return false;
        };
        let window = now.saturating_sub(self.window_from);
        let ran = u64::from(micros(init).wrapping_sub(self.init_at)) * 1000;
        window != 0 && ran >= window - window / WATCH_SHARE
    }

    fn judge(&mut self, now: u64, blocked: bool, spare: Option<u64>, init: Option<u64>) -> Action {
        if now < self.deadline {
            return Action::Stale;
        }
        if blocked && self.held > 0 && !self.pause_over(now) {
            self.deadline = now.saturating_add(self.watch.period_ns);
            return Action::Paused {
                recheck: self.deadline,
            };
        }
        // The window that ends here was armed from `window_from` to the deadline.
        let armed = self.deadline.saturating_sub(self.window_from);
        // The planted fault `break-watch-never-silent` has no end to the held windows either.
        let held = self.suspect
            && (self.held_by_init_ns() < HELD_MAX_NS || cfg!(feature = "break-watch-never-silent"))
            && self.held_by_init(now, init);
        if held {
            let window = now.saturating_sub(self.window_from);
            self.held_us = self.held_us.saturating_add(micros(window));
        } else if self.suspect {
            let on_time = now - self.deadline <= armed / LATE_DIVISOR;
            if !on_time && self.late < LATE_MAX {
                self.late += 1;
            } else if self.busy < self.busy_max() && self.taken(now, spare) {
                self.busy += 1;
            } else {
                return Action::Silent;
            }
        }
        self.suspect = true;
        self.keep(spare, init);
        self.window_from = now;
        self.deadline = now.saturating_add(self.watch.period_ns);
        Action::Suspect {
            deadline: self.deadline,
        }
    }

    /// `expired`, and whether this expiry is the first miss: a service that was not suspect before
    /// it and is now, the one whose service init nudges (`proto_init::PROBE_BIT`). A late second
    /// expiry that re-arms the deadline is no first miss.
    pub fn expired_first(&mut self, now: u64) -> (Action, bool) {
        self.expired_first_while(now, true)
    }

    /// `expired_first` with `blocked` of `expired_while`.
    pub fn expired_first_while(&mut self, now: u64, blocked: bool) -> (Action, bool) {
        self.expired_first_on(now, blocked, None)
    }

    /// `expired_first_while` with `spare` of `expired_on`.
    pub fn expired_first_on(
        &mut self,
        now: u64,
        blocked: bool,
        spare: Option<u64>,
    ) -> (Action, bool) {
        let was = self.suspect;
        let action = self.expired_on(now, blocked, spare);
        (action, !was && matches!(action, Action::Suspect { .. }))
    }

    /// The service's REGISTER at `now`: the watchdog counts the heartbeats from here, with a full
    /// deadline and no mark of suspicion. A CONNECT held back before it stays held. Gives the
    /// new deadline.
    pub fn register(&mut self, now: u64) -> u64 {
        self.registered = stamp(now);
        self.refused = 0;
        self.last_beat = 0;
        self.beat_deadline(now)
    }

    /// The re-arms in a row a machine whose CPUs were taken may give: as many periods as the
    /// deadline holds (at least three, table::check).
    fn busy_max(&self) -> u8 {
        u8::try_from(self.watch.deadline_ns / self.watch.period_ns.max(1)).unwrap_or(u8::MAX)
    }

    /// Whether the spare time of the confirmation period that ends at `now` was less than a
    /// quarter of it, by the reading at its start and `spare`. No reading at either end says no.
    fn taken(&self, now: u64, spare: Option<u64>) -> bool {
        if cfg!(feature = "break-watch-busy-silent") {
            return false;
        }
        let then = (self.spare_at != NOT_READ).then_some(self.spare_at);
        let (Some(then), Some(spare)) = (then, spare) else {
            return false;
        };
        let window = now.saturating_sub(self.window_from);
        spare.saturating_sub(then).saturating_mul(BUSY_DIVISOR) < window
    }

    fn beat_deadline(&mut self, now: u64) -> u64 {
        self.deadline = now.saturating_add(self.watch.deadline_ns);
        self.suspect = false;
        self.late = 0;
        self.busy = 0;
        self.held_us = 0;
        // A beat, a REGISTER and an answered CONNECT are words of the service: its silence is over.
        self.silent_since = 0;
        self.deadline
    }

    /// The pause of the watchdog has lasted its bound.
    fn pause_over(&self, now: u64) -> bool {
        !cfg!(feature = "break-no-pause-bound")
            && now.saturating_sub(ns_of(self.hold_since))
                >= PAUSE_DEADLINES.saturating_mul(self.watch.deadline_ns)
    }

    /// The watchdog belongs to the instance `epoch` of its record (a count of the record's
    /// restarts): CONNECT requests of other instances are ignored.
    pub const fn in_epoch(mut self, epoch: u16) -> Watched {
        self.epoch = epoch;
        self
    }

    /// Init holds back a CONNECT of the service (a request of the instance `epoch`) at `now`: the
    /// service cannot send a heartbeat until init answers, so the watchdog stands (an expiry
    /// looks again one period on, `Action::Paused`) until the last held one is answered, or for
    /// `PAUSE_DEADLINES` deadlines from the first.
    pub fn pause(&mut self, now: u64, epoch: u16) {
        // The planted fault of the probe `late-connect`: the watchdog counts the wait for a
        // held CONNECT as silence.
        if cfg!(feature = "break-watch-through-connect") || epoch != self.epoch {
            return;
        }
        if self.held == 0 {
            self.hold_since = stamp(now);
        }
        self.held = self.held.saturating_add(1);
    }

    /// Init answered a CONNECT it held back, or dropped it, at `now` (a request of the instance
    /// `epoch`). When it was the last one, the watchdog gives the service a full deadline from
    /// `now`; gives that deadline, for the timer. A request of another instance changes nothing.
    pub fn resume(&mut self, now: u64, epoch: u16) -> Option<u64> {
        if self.held == 0 || epoch != self.epoch {
            return None;
        }
        self.held -= 1;
        self.connect_answered = stamp(now);
        if self.held > 0 {
            return None;
        }
        self.hold_since = 0;
        Some(self.beat_deadline(now))
    }

    /// How long the first CONNECT held has been held at `now`, in ns, while one is.
    pub fn held_for(&self, now: u64) -> Option<u64> {
        (self.held > 0).then(|| now.saturating_sub(ns_of(self.hold_since)))
    }

    /// Whether a CONNECT of the service is held back.
    pub fn paused(&self) -> bool {
        self.held > 0
    }

    /// The instants of the service's REGISTER and of the last answer to a held CONNECT.
    pub fn marks(&self) -> (Option<u64>, Option<u64>) {
        let seen = |at: u32| (at != 0).then(|| ns_of(at));
        (seen(self.registered), seen(self.connect_answered))
    }

    /// The silence of the service was found at `now` (`Action::Silent`): what init does with it
    /// on `image`. A record that is restarted (`never` false) is killed on every image, as is any
    /// service on a probe image. Else the service is kept: the timer goes one period on. Past a
    /// silence of `RESET_AFTER_NS` in a row an `essential` service resets the AWS machine and stays
    /// kept on a release image; any other is killed. The silence of such a record counts from the
    /// last word of the service, and an essential one from the instant it was found.
    pub fn silence(&mut self, image: Image, never: bool, essential: bool, now: u64) -> Response {
        if !never || image == Image::Probe || cfg!(feature = "break-never-policy") {
            return Response::Kill;
        }
        let first = self.silent_since == 0;
        if first {
            let since = if essential { now } else { self.heard(now) };
            self.silent_since = stamp(since);
        }
        let silent_ns = now.saturating_sub(ns_of(self.silent_since));
        if silent_ns >= RESET_AFTER_NS {
            if !essential {
                return Response::Kill;
            }
            if image == Image::Aws {
                return Response::Reset { silent_ns };
            }
        }
        self.deadline = now.saturating_add(self.watch.period_ns);
        Response::Hold {
            first,
            deadline: self.deadline,
        }
    }

    /// The instant of the last word of the service: its last heartbeat, REGISTER or answered
    /// CONNECT. With none of them it was silent for a deadline at least.
    fn heard(&self, now: u64) -> u64 {
        match self
            .last_beat
            .max(self.registered)
            .max(self.connect_answered)
        {
            0 => now.saturating_sub(self.watch.deadline_ns),
            at => ns_of(at),
        }
    }

    /// A service kept in its silence that sends a heartbeat at `now`: how long it was silent, in
    /// ns, and the mark goes. Call it before `beat`.
    pub fn recovered(&mut self, now: u64) -> Option<u64> {
        let since = mem::take(&mut self.silent_since);
        (since != 0).then(|| now.saturating_sub(ns_of(since)))
    }

    /// A HEARTBEAT refused (BAD_STATE).
    pub fn refuse(&mut self) {
        self.refused = self.refused.saturating_add(1);
    }

    /// The HEARTBEATs refused so far, and the instant of the last one answered 0.
    pub fn beats_refused(&self) -> (u32, Option<u64>) {
        (
            self.refused,
            (self.last_beat != 0).then(|| ns_of(self.last_beat)),
        )
    }

    /// The deadline the timer is set to.
    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    /// The windows init held since the last heartbeat, added up.
    pub fn held_by_init_ns(&self) -> u64 {
        u64::from(self.held_us) * 1000
    }

    /// Whether the service is kept in its silence (`Response::Hold`).
    pub fn kept_silent(&self) -> bool {
        self.silent_since != 0
    }

    pub fn suspect(&self) -> bool {
        self.suspect
    }

    /// The late second expiries in a row that re-armed the deadline so far.
    pub fn late(&self) -> u32 {
        u32::from(self.late)
    }

    /// The second expiries in a row on a machine whose CPUs were taken that re-armed the deadline
    /// so far.
    pub fn busy(&self) -> u32 {
        u32::from(self.busy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A millisecond: the marks keep that resolution, so a mark of a tiny instant of the tests
    /// below reads as one.
    const T: u64 = 1_000_000;

    /// A period of 20 and a deadline of 100, in any unit.
    const WATCH: Watch = Watch {
        period_ns: 20,
        deadline_ns: 100,
    };

    #[test]
    fn a_beat_moves_the_deadline() {
        let mut w = WATCH.arm(1000);
        assert_eq!(w.deadline(), 1100);
        assert_eq!(w.beat(1030), 1130);
        assert_eq!(w.deadline(), 1130);
        assert_eq!(w.expired(1100), Action::Stale);
        assert_eq!(w.expired(1130), Action::Suspect { deadline: 1150 });
    }

    #[test]
    fn silence_is_confirmed_one_period_later() {
        let mut w = WATCH.arm(0);
        assert_eq!(w.expired(100), Action::Suspect { deadline: 120 });
        assert!(w.suspect());
        assert_eq!(w.expired(119), Action::Stale);
        assert_eq!(w.expired(120), Action::Silent);
        // A late first expiry counts from when it came.
        let mut w = WATCH.arm(0);
        assert_eq!(w.expired(150), Action::Suspect { deadline: 170 });
        assert_eq!(w.expired(170), Action::Silent);
        // A second expiry up to a quarter of the period late still confirms.
        let mut w = WATCH.arm(0);
        assert_eq!(w.expired(100), Action::Suspect { deadline: 120 });
        assert_eq!(w.expired(125), Action::Silent);
    }

    /// The run of stafeto/stafeto 50633040001: the CPUs slept 3 ms of the 286 ms since the first
    /// miss of `net`, init's expiry came on time, and the service was killed.
    #[test]
    fn a_machine_with_no_time_to_spare_gives_the_period_again() {
        // A period of 20 and a deadline of 100: five periods.
        let mut w = WATCH.arm(0);
        assert_eq!(
            w.expired_on(100, true, Some(1000)),
            Action::Suspect { deadline: 120 }
        );
        // The CPUs slept and the service ran 4 of the 20 since the first miss: less than a quarter.
        assert_eq!(
            w.expired_on(120, true, Some(1004)),
            Action::Suspect { deadline: 140 }
        );
        assert_eq!(w.busy(), 1);
        assert!(w.suspect());
        // A beat clears the count.
        assert_eq!(w.beat(130), 230);
        assert_eq!(w.busy(), 0);
        assert_eq!(w.late(), 0);
    }

    /// A service whose first thread idles for ever (netd's) and whose loop thread spins without
    /// a heartbeat: the run time of the process counts, so the silence is judged on time. The
    /// time of the first thread alone (the old reading) excused it.
    #[test]
    fn a_spinning_beating_thread_is_silent_while_the_first_thread_idles() {
        // (first thread, beating thread) run time in ns at the first miss and 20 later.
        let (first, beating) = ((0u64, 0u64), (0u64, 20u64));
        let slept = Some(1000);
        let process = |first: u64, beating: u64| Some(first + beating);
        let mut w = WATCH.arm(0);
        w.expired_on(100, true, spare_ns(slept, process(first.0, beating.0)));
        assert_eq!(
            w.expired_on(120, true, spare_ns(slept, process(first.1, beating.1))),
            Action::Silent
        );
        // The first thread's time alone shows no spare time.
        let mut w = WATCH.arm(0);
        w.expired_on(100, true, spare_ns(slept, Some(first.0)));
        assert_eq!(
            w.expired_on(120, true, spare_ns(slept, Some(first.1))),
            Action::Suspect { deadline: 140 }
        );
    }

    #[test]
    fn a_machine_that_slept_judges_the_silence() {
        let mut w = WATCH.arm(0);
        w.expired_on(100, true, Some(1000));
        // 5 of 20: a quarter, the CPUs had time for the service, or it spent the time itself.
        assert_eq!(w.expired_on(120, true, Some(1005)), Action::Silent);
        // No reading at either end judges as before.
        let mut w = WATCH.arm(0);
        w.expired_on(100, true, None);
        assert_eq!(w.expired_on(120, true, Some(1000)), Action::Silent);
        let mut w = WATCH.arm(0);
        w.expired_on(100, true, Some(1000));
        assert_eq!(w.expired_on(120, true, None), Action::Silent);
    }

    /// The probe `late-connect`: `early-work` works on its one CPU without a heartbeat. The CPU
    /// never sleeps, and the time is the service's own: the silence is judged on time.
    #[test]
    fn a_service_that_spins_is_judged_on_time() {
        let mut w = WATCH.arm(0);
        // Spare time: sleep 0 plus the service's run, which grows with the clock.
        w.expired_on(100, true, Some(100));
        assert_eq!(w.expired_on(120, true, Some(120)), Action::Silent);
    }

    #[test]
    fn the_periods_given_to_a_busy_machine_end_after_one_deadline() {
        // Five periods in the deadline of 100: five re-arms, the sixth expiry confirms.
        let mut w = WATCH.arm(0);
        w.expired_on(100, true, Some(0));
        let mut now = 100;
        for n in 1..=5 {
            now += 20;
            assert_eq!(
                w.expired_on(now, true, Some(0)),
                Action::Suspect { deadline: now + 20 },
                "re-arm {n}"
            );
        }
        assert_eq!(w.busy(), 5);
        assert_eq!(w.expired_on(now + 20, true, Some(0)), Action::Silent);
        // The silence is found one deadline after it is found on a machine that slept.
        assert_eq!(now + 20, 100 + 20 + WATCH.deadline_ns);
    }

    #[test]
    fn late_expiries_and_a_busy_machine_add_up_to_a_bound() {
        // Late expiries go first, up to LATE_MAX; the periods of a busy machine follow.
        let mut w = WATCH.arm(0);
        w.expired_on(100, true, Some(0));
        let mut now = 100;
        for _ in 0..LATE_MAX {
            now += 30;
            assert!(matches!(
                w.expired_on(now, true, Some(0)),
                Action::Suspect { .. }
            ));
        }
        assert_eq!((w.late(), w.busy()), (u32::from(LATE_MAX), 0));
        for _ in 0..5 {
            now += 30;
            assert!(matches!(
                w.expired_on(now, true, Some(0)),
                Action::Suspect { .. }
            ));
        }
        assert_eq!(w.busy(), 5);
        assert_eq!(w.expired_on(now + 30, true, Some(0)), Action::Silent);
    }

    #[test]
    fn a_late_second_expiry_gives_the_confirmation_period_again() {
        // The machine lost time: init saw the second expiry 30 late, and the
        // service had no more time than init.
        let mut w = WATCH.arm(0);
        assert_eq!(w.expired(100), Action::Suspect { deadline: 120 });
        assert_eq!(w.expired(150), Action::Suspect { deadline: 170 });
        assert!(w.suspect());
        // A beat in the new period clears the mark.
        assert_eq!(w.beat(160), 260);
        assert!(!w.suspect());
        // With no beat, an expiry on time confirms the silence.
        let mut w = WATCH.arm(0);
        w.expired(100);
        w.expired(150);
        assert_eq!(w.expired(170), Action::Silent);
    }

    #[test]
    fn late_second_expiries_re_arm_in_a_row() {
        let mut w = WATCH.arm(0);
        assert_eq!(w.expired(100), Action::Suspect { deadline: 120 });
        assert_eq!(w.expired(150), Action::Suspect { deadline: 170 });
        assert_eq!(w.expired(200), Action::Suspect { deadline: 220 });
        assert!(w.suspect());
    }

    #[test]
    fn late_re_arms_are_capped() {
        let mut w = WATCH.arm(0);
        let mut now = 100;
        assert_eq!(w.expired(now), Action::Suspect { deadline: 120 });
        for _ in 0..LATE_MAX {
            now += 50;
            assert_eq!(w.expired(now), Action::Suspect { deadline: now + 20 });
        }
        now += 50;
        assert_eq!(w.expired(now), Action::Silent);
    }

    #[test]
    fn a_beat_resets_the_late_count() {
        let mut w = WATCH.arm(0);
        let mut now = 100;
        w.expired(now);
        for _ in 0..LATE_MAX {
            now += 50;
            w.expired(now);
        }
        now += 10;
        w.beat(now);
        now += 100;
        assert!(matches!(w.expired(now), Action::Suspect { .. }));
        for _ in 0..LATE_MAX {
            now += 50;
            assert!(matches!(w.expired(now), Action::Suspect { .. }));
        }
        now += 50;
        assert_eq!(w.expired(now), Action::Silent);
    }

    #[test]
    fn a_beat_during_the_confirmation_clears_it() {
        let mut w = WATCH.arm(0);
        assert_eq!(w.expired(100), Action::Suspect { deadline: 120 });
        assert_eq!(w.beat(110), 210);
        assert!(!w.suspect());
        // The expiry of the suspect deadline is stale now, and the next
        // expiry without a heartbeat marks it again, no more.
        assert_eq!(w.expired(120), Action::Stale);
        assert_eq!(w.expired(210), Action::Suspect { deadline: 230 });
    }

    #[test]
    fn a_stale_expiry_changes_nothing() {
        let mut w = WATCH.arm(0);
        let before = w;
        assert_eq!(w.expired(0), Action::Stale);
        assert_eq!(w.expired(99), Action::Stale);
        assert_eq!(w, before);
        let mut suspect = WATCH.arm(0);
        suspect.expired(100);
        let before = suspect;
        assert_eq!(suspect.expired(119), Action::Stale);
        assert_eq!(suspect, before);
    }

    /// The planted fault of path 3: a service whose HEARTBEATs init refuses. The count and the
    /// instant of the last good one reach the line of the silent service, and the first miss
    /// (the nudge) comes once.
    #[test]
    fn refused_beats_are_counted_and_the_first_miss_comes_once() {
        let mut w = WATCH.arm(0);
        assert_eq!(w.beats_refused(), (0, None));
        assert_eq!(w.beat(40), 140);
        w.refuse();
        w.refuse();
        assert_eq!(w.beats_refused(), (2, Some(T)));
        assert_eq!(
            w.expired_first(140),
            (Action::Suspect { deadline: 160 }, true)
        );
        // A late second expiry re-arms and is no first miss; the on-time one is silence.
        assert_eq!(
            w.expired_first(200),
            (Action::Suspect { deadline: 220 }, false)
        );
        assert_eq!(w.expired_first(220), (Action::Silent, false));
        assert_eq!(w.beats_refused(), (2, Some(T)));
    }

    #[test]
    fn a_beat_between_two_misses_makes_the_next_miss_a_first_one_again() {
        let mut w = WATCH.arm(0);
        assert!(w.expired_first(100).1);
        w.beat(110);
        assert_eq!(w.expired_first(50), (Action::Stale, false));
        assert!(w.expired_first(210).1, "a new first miss is nudged again");
    }

    /// A service that registered at its start and began its loop late: the watchdog armed at its
    /// start finds it suspect at start + deadline, before its first beat is due. That is a first
    /// miss (the service is nudged and says nothing yet), and a beat at start + deadline + a
    /// period still saves it.
    #[test]
    fn a_first_beat_that_comes_in_the_window_after_the_first_miss_saves_the_service() {
        let mut w = WATCH.arm(45);
        assert_eq!(w.expired_first(40), (Action::Stale, false));
        assert_eq!(
            w.expired_first(145),
            (Action::Suspect { deadline: 165 }, true)
        );
        assert!(w.suspect());
        assert_eq!(w.beat(150), 250);
        assert!(!w.suspect());
        assert_eq!(w.beats_refused(), (0, Some(T)));
        assert_eq!(
            w.expired_first(250),
            (Action::Suspect { deadline: 270 }, true)
        );
    }

    /// The tests of the pause and of the marks count in milliseconds, the unit of the marks.
    const MS_WATCH: Watch = Watch {
        period_ns: 20 * T,
        deadline_ns: 100 * T,
    };

    /// The service holds a CONNECT of init: an expiry while paused looks again one period on and
    /// changes no mark, a beat is accepted.
    #[test]
    fn an_expiry_while_a_connect_is_held_looks_again_one_period_on() {
        let mut w = MS_WATCH.arm(0);
        w.pause(0, 0);
        assert!(w.paused());
        assert_eq!(w.expired(100 * T), Action::Paused { recheck: 120 * T });
        assert_eq!(w.deadline(), 120 * T);
        assert!(!w.suspect());
        assert_eq!(w.expired(110 * T), Action::Stale);
        assert_eq!(w.expired(120 * T), Action::Paused { recheck: 140 * T });
        assert_eq!(
            w.expired_first(140 * T),
            (Action::Paused { recheck: 160 * T }, false)
        );
    }

    /// The pause has a bound: four deadlines from the first CONNECT held. After it the expiries
    /// count as usual, and the time held is told.
    #[test]
    fn the_pause_ends_after_four_deadlines() {
        let mut w = MS_WATCH.arm(0);
        w.pause(T, 0);
        let mut now = 100 * T;
        // The timer looks again every period until the bound (400 ms from the first hold).
        for _ in 0..16 {
            let Action::Paused { recheck } = w.expired(now) else {
                panic!("not paused at {now}");
            };
            assert_eq!(recheck, now + 20 * T);
            now = recheck;
        }
        assert_eq!(now, 420 * T);
        assert_eq!(w.held_for(now), Some(419 * T));
        assert_eq!(w.expired(now), Action::Suspect { deadline: 440 * T });
        assert_eq!(w.expired(440 * T), Action::Silent);
        assert_eq!(w.held_for(440 * T), Some(439 * T));
    }

    #[test]
    fn the_bound_counts_from_the_first_held_connect_and_a_new_hold_starts_over() {
        let mut w = MS_WATCH.arm(0);
        w.pause(50 * T, 0);
        w.pause(300 * T, 0);
        assert!(matches!(w.expired(100 * T), Action::Paused { .. }));
        assert_eq!(w.resume(310 * T, 0), None);
        assert_eq!(w.resume(320 * T, 0), Some(420 * T));
        assert_eq!(w.held_for(320 * T), None);
        w.pause(330 * T, 0);
        assert!(matches!(w.expired(420 * T), Action::Paused { .. }));
    }

    #[test]
    fn the_answer_to_a_held_connect_gives_a_full_deadline() {
        let mut w = MS_WATCH.arm(0);
        w.pause(0, 0);
        assert_eq!(w.resume(1200 * T, 0), Some(1300 * T));
        assert!(!w.paused());
        assert_eq!(w.deadline(), 1300 * T);
        assert_eq!(w.expired(1299 * T), Action::Stale);
        assert_eq!(w.expired(1300 * T), Action::Suspect { deadline: 1320 * T });
        assert_eq!(w.marks(), (None, Some(1200 * T)));
    }

    #[test]
    fn a_suspect_service_is_clean_after_the_answer() {
        let mut w = MS_WATCH.arm(0);
        assert_eq!(w.expired(100 * T), Action::Suspect { deadline: 120 * T });
        w.pause(110 * T, 0);
        assert!(matches!(w.expired(120 * T), Action::Paused { .. }));
        assert_eq!(w.resume(130 * T, 0), Some(230 * T));
        assert!(!w.suspect());
        assert_eq!(w.late(), 0);
    }

    #[test]
    fn the_watchdog_stands_until_the_last_held_connect_is_answered() {
        let mut w = MS_WATCH.arm(0);
        w.pause(0, 0);
        w.pause(0, 0);
        assert_eq!(w.resume(50 * T, 0), None);
        assert!(w.paused());
        assert!(matches!(w.expired(100 * T), Action::Paused { .. }));
        assert_eq!(w.resume(60 * T, 0), Some(160 * T));
        assert_eq!(w.expired(160 * T), Action::Suspect { deadline: 180 * T });
        // An answer with nothing held changes nothing.
        let before = w;
        assert_eq!(w.resume(170 * T, 0), None);
        assert_eq!(w, before);
    }

    /// A request held by an instance that has ended and answered or dropped after the record
    /// started again changes nothing in the watchdog of the new instance.
    #[test]
    fn a_held_request_of_an_earlier_instance_changes_nothing() {
        let mut new = MS_WATCH.arm(0).in_epoch(3);
        new.pause(10 * T, 3);
        // The old instance (epoch 2): its pause is not counted, its resume is not either.
        new.pause(20 * T, 2);
        assert_eq!(new.resume(30 * T, 2), None);
        assert!(
            new.paused(),
            "the held request of the new instance stays held"
        );
        assert_eq!(new.marks(), (None, None));
        assert_eq!(new.resume(40 * T, 3), Some(140 * T));
        // With nothing held, a resume of the old instance cannot make the count wrap.
        assert_eq!(new.resume(50 * T, 2), None);
        assert!(!new.paused());
    }

    #[test]
    fn a_beat_while_a_connect_is_held_is_accepted() {
        let mut w = MS_WATCH.arm(0);
        w.pause(0, 0);
        assert_eq!(w.beat(50 * T), 150 * T);
        assert_eq!(w.beats_refused(), (0, Some(50 * T)));
        assert!(w.paused());
        assert!(matches!(w.expired(150 * T), Action::Paused { .. }));
    }

    /// A helper thread of the service waits in a CONNECT, and the thread that beats does not: the
    /// service is judged as before.
    #[test]
    fn a_held_connect_of_another_thread_does_not_pause_the_watchdog() {
        let mut w = MS_WATCH.arm(0);
        w.pause(0, 0);
        assert_eq!(
            w.expired_first_while(100 * T, false),
            (Action::Suspect { deadline: 120 * T }, true)
        );
        assert_eq!(w.expired_while(120 * T, false), Action::Silent);
    }

    /// The service of the incident: its REGISTER at 10 ms, a CONNECT held for 1200 ms, its loop
    /// starting at 1210 ms with its first beat at once. The watchdog never finds it silent.
    #[test]
    fn a_service_whose_loop_starts_late_after_a_held_connect_is_not_silent() {
        let mut w = MS_WATCH.arm(0);
        assert_eq!(w.register(10 * T), 110 * T);
        w.pause(10 * T, 0);
        assert!(matches!(w.expired(110 * T), Action::Paused { .. }));
        assert!(matches!(w.expired(130 * T), Action::Paused { .. }));
        assert_eq!(w.resume(1200 * T, 0), Some(1300 * T));
        assert_eq!(w.beat(1201 * T), 1301 * T);
        assert_eq!(w.expired(1301 * T), Action::Suspect { deadline: 1321 * T });
        assert_eq!(w.beat(1310 * T), 1410 * T);
        assert_eq!(w.marks(), (Some(10 * T), Some(1200 * T)));
    }

    #[test]
    fn a_register_keeps_a_held_connect_and_resets_the_counts() {
        let mut w = MS_WATCH.arm(0);
        w.refuse();
        w.pause(0, 0);
        assert_eq!(w.register(30 * T), 130 * T);
        assert!(w.paused());
        assert_eq!(w.beats_refused(), (0, None));
        assert_eq!(w.marks(), (Some(30 * T), None));
    }

    #[test]
    fn a_service_that_is_restarted_or_on_a_probe_image_is_killed() {
        for image in [Image::Probe, Image::Release, Image::Aws] {
            let mut w = MS_WATCH.arm(0);
            assert_eq!(
                w.silence(image, false, true, 1000 * T),
                Response::Kill,
                "{image:?}"
            );
        }
        let mut w = MS_WATCH.arm(0);
        assert_eq!(
            w.silence(Image::Probe, true, true, 1000 * T),
            Response::Kill
        );
    }

    #[test]
    fn a_service_that_is_never_restarted_is_kept_on_a_release_image() {
        let mut w = MS_WATCH.arm(0);
        w.expired(100 * T);
        assert_eq!(
            w.silence(Image::Release, true, true, 120 * T),
            Response::Hold {
                first: true,
                deadline: 140 * T
            }
        );
        assert_eq!(w.deadline(), 140 * T);
        // The next expiry of the silence is no first, however long it lasts.
        assert_eq!(w.expired(140 * T), Action::Silent);
        assert_eq!(
            w.silence(Image::Release, true, true, 10_000_000 * T),
            Response::Hold {
                first: false,
                deadline: 10_000_020 * T
            }
        );
    }

    /// A record that is not essential has the grace of `RESET_AFTER_NS` of silence, counted from
    /// its last word, on the AWS and on release images alike, and is killed past it.
    #[test]
    fn a_service_that_is_not_essential_is_killed_after_the_grace() {
        for image in [Image::Aws, Image::Release] {
            let mut w = MS_WATCH.arm(0);
            w.register(1000 * T);
            let found = 1100 * T;
            assert!(matches!(
                w.silence(image, true, false, found),
                Response::Hold { first: true, .. }
            ));
            assert!(matches!(
                w.silence(image, true, false, 1000 * T + RESET_AFTER_NS - T),
                Response::Hold { first: false, .. }
            ));
            assert_eq!(
                w.silence(image, true, false, 1000 * T + RESET_AFTER_NS),
                Response::Kill
            );
        }
        // A deadline as long as the grace leaves none: the first silence is the kill.
        let mut w = MS_WATCH.arm(0);
        w.register(1000 * T);
        assert_eq!(
            w.silence(Image::Aws, true, false, 1000 * T + RESET_AFTER_NS),
            Response::Kill
        );
    }

    /// A REGISTER and an answered CONNECT end a silence: the next one counts from them.
    #[test]
    fn a_register_or_an_answered_connect_ends_the_silence() {
        for word in [0, 1] {
            let mut w = MS_WATCH.arm(0);
            w.register(1000 * T);
            w.silence(Image::Aws, true, false, 1100 * T);
            let at = 20_000 * T;
            match word {
                0 => {
                    w.register(at);
                }
                _ => {
                    w.pause(at - T, 0);
                    w.resume(at, 0);
                }
            }
            assert!(matches!(
                w.silence(Image::Aws, true, false, at + 100 * T),
                Response::Hold { first: true, .. }
            ));
        }
    }

    #[test]
    fn a_beat_ends_the_silence_and_says_how_long_it_was() {
        let mut w = MS_WATCH.arm(0);
        w.expired(100 * T);
        w.silence(Image::Release, true, true, 120 * T);
        w.expired(140 * T);
        w.silence(Image::Release, true, true, 140 * T);
        assert_eq!(w.recovered(300 * T), Some(180 * T));
        assert_eq!(w.beat(300 * T), 400 * T);
        assert!(!w.suspect());
        assert_eq!(w.recovered(310 * T), None);
        // A second silence is a first again.
        w.expired(400 * T);
        assert!(matches!(
            w.silence(Image::Release, true, true, 420 * T),
            Response::Hold { first: true, .. }
        ));
    }

    #[test]
    fn the_aws_image_resets_after_a_long_silence() {
        let mut w = MS_WATCH.arm(0);
        let t0 = 1_000_000_000;
        assert!(matches!(
            w.silence(Image::Aws, true, true, t0),
            Response::Hold { first: true, .. }
        ));
        assert!(matches!(
            w.silence(Image::Aws, true, true, t0 + RESET_AFTER_NS - T),
            Response::Hold { first: false, .. }
        ));
        assert_eq!(
            w.silence(Image::Aws, true, true, t0 + RESET_AFTER_NS),
            Response::Reset {
                silent_ns: RESET_AFTER_NS
            }
        );
        // A beat in the window ends the count.
        let mut w = MS_WATCH.arm(0);
        w.silence(Image::Aws, true, true, t0);
        w.recovered(t0 + 1000 * T);
        assert!(matches!(
            w.silence(Image::Aws, true, true, t0 + RESET_AFTER_NS),
            Response::Hold { first: true, .. }
        ));
    }

    const MS: u64 = 1_000_000;
    const REAL: Watch = Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    };

    /// What a run of `slow_machine` found.
    struct Run {
        /// When each service was found silent.
        silent: [Option<u64>; 8],
        /// The part of the time init was on the CPU after its first round of expiries.
        share: f64,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Healthy,
        Hung,
        Spinning,
    }

    /// One CPU where init, above its services, takes `cost` for each expiry, after one stall of
    /// 1300 ms. A healthy service beats every period when init leaves the CPU, a hung one never,
    /// a spinning one never and keeps the CPU whenever init leaves it.
    fn slow_machine(services: &[Kind], cost: u64, until: u64) -> Run {
        let n = services.len();
        let mut watched = [REAL.arm(0); 8];
        let mut ran = [0u64; 8];
        let mut due = [REAL.period_ns; 8];
        let mut silent = [None; 8];
        let (mut now, mut init, mut idle) = (1300 * MS, 1300 * MS, 0u64);
        let mut first_round = None;
        let mut rounds = 0;
        while now < until {
            let next = (0..n)
                .filter(|&i| silent[i].is_none())
                .min_by_key(|&i| watched[i].deadline());
            if let Some(i) = next.filter(|&i| watched[i].deadline() <= now) {
                let start = now;
                let read = |spare| Some(Reading { spare, init });
                let w = &mut watched[i];
                let (action, _) = w.expired_first_read(now, true, read(idle + ran[i]));
                now += cost;
                init += cost;
                match action {
                    Action::Silent => silent[i] = Some(now),
                    Action::Suspect { .. } => {
                        let reading = Some(Reading {
                            spare: idle + ran[i],
                            init,
                        });
                        w.confirm_from(now, now - start, n, reading);
                    }
                    _ => {}
                }
                rounds += 1;
                if rounds == n {
                    first_round = Some((now, init));
                }
                continue;
            }
            let mut beat = false;
            for i in 0..n {
                if services[i] == Kind::Healthy && silent[i].is_none() && due[i] <= now {
                    now += MS / 5;
                    ran[i] += MS / 5;
                    watched[i].beat(now);
                    due[i] = now + REAL.period_ns;
                    beat = true;
                }
            }
            if beat {
                continue;
            }
            let deadlines = (0..n)
                .filter(|&i| silent[i].is_none())
                .map(|i| watched[i].deadline());
            let beats = (0..n)
                .filter(|&i| services[i] == Kind::Healthy && silent[i].is_none())
                .map(|i| due[i]);
            let next = deadlines
                .chain(beats)
                .min()
                .unwrap_or(until)
                .min(until)
                .max(now + 1);
            match (0..n).find(|&i| services[i] == Kind::Spinning && silent[i].is_none()) {
                Some(i) => ran[i] += next - now,
                None => idle += next - now,
            }
            now = next;
        }
        let (at, was) = first_round.unwrap_or((0, 0));
        Run {
            silent,
            share: (init - was) as f64 / (now - at) as f64,
        }
    }

    #[test]
    fn on_a_very_slow_machine_no_healthy_service_is_silent_and_init_leaves_the_cpu() {
        use Kind::{Healthy, Hung, Spinning};
        for cost in [MS / 20, 5 * MS, 80 * MS, 500 * MS] {
            let healthy = [Healthy; 5];
            let run = slow_machine(&healthy, cost, 200_000 * MS);
            assert_eq!(run.silent, [None; 8], "cost {cost}");
            assert!(run.share <= 0.25, "cost {cost}: share {}", run.share);
            for (kind, windows) in [(Hung, 2), (Spinning, 8)] {
                let services = [Healthy, Healthy, Healthy, Healthy, kind];
                let run = slow_machine(&services, cost, 200_000 * MS);
                assert_eq!(run.silent[..4], [None; 4], "cost {cost}");
                let window = REAL.arm(0).window_for(cost, services.len());
                // The stall, the deadline, the windows, and a handling of each service before
                // each of them.
                let bound =
                    1300 * MS + REAL.deadline_ns + windows * window + (windows + 1) * 5 * cost;
                let at = run.silent[4].expect("a service that does not beat is found silent");
                assert!(at <= bound, "cost {cost}: silent at {at}, bound {bound}");
            }
        }
    }

    /// The log row of stafeto#1632: the service's own CPU slept 0 ms of a window of 202 ms and
    /// its thread did not run, while the two other CPUs slept 182 and 170 ms.
    #[test]
    fn the_sleep_of_other_cpus_excuses_nothing_and_takes_nothing_away() {
        let read = |own: u64, others: (u64, u64)| {
            let slept = [own, others.0, others.1];
            Reading::of(0, 0b111, |n| Some(slept[n]), Some(0), 0)
        };
        let mut w = REAL.arm(0);
        let at = REAL.deadline_ns;
        w.expired_first_read(at, true, None);
        w.confirm_from(at, 0, 5, read(0, (0, 0)));
        let then = w.deadline();
        assert_eq!(
            w.expired_on(then, true, None),
            Action::Silent,
            "a window that reads nothing is judged"
        );
        let mut w = REAL.arm(0);
        w.expired_first_read(at, true, None);
        w.confirm_from(at, 0, 5, read(0, (0, 0)));
        let (action, _) = w.expired_first_read(then, true, read(0, (182 * MS, 170 * MS)));
        assert!(matches!(action, Action::Suspect { .. }), "{action:?}");
        assert_eq!(w.busy(), 1);
    }

    #[test]
    fn the_window_grows_with_the_handling_up_to_its_bound() {
        let w = REAL.arm(0);
        assert_eq!(w.window_for(0, 5), REAL.period_ns);
        assert_eq!(w.window_for(MS, 5), REAL.period_ns);
        assert_eq!(w.window_for(80 * MS, 5), 1600 * MS);
        assert_eq!(w.window_for(80 * MS, 17), 5440 * MS);
        // One very long handling cannot put the watch off for minutes.
        assert_eq!(w.window_for(500 * MS, 5), WINDOW_MAX_NS);
        assert_eq!(w.window_for(600_000 * MS, 17), WINDOW_MAX_NS);
        assert_eq!(w.window_for(u64::MAX, 64), WINDOW_MAX_NS);
    }

    /// Windows of which init held three quarters, for ever: a window is given again and counts
    /// nothing until such windows add up to `HELD_MAX_NS`, then the service is judged; one kept
    /// in its silence on the AWS image resets the system.
    #[test]
    fn a_window_that_init_held_is_given_again_until_the_held_windows_reach_their_bound() {
        let window = REAL.period_ns;
        let read = |turn: u64| {
            Some(Reading {
                spare: 0,
                init: turn * window * 3 / 4,
            })
        };
        let mut w = REAL.arm(0);
        let at = REAL.deadline_ns;
        w.expired_first_read(at, true, None);
        w.confirm_from(at, 0, 5, read(0));
        let (mut turn, mut silent) = (0, None);
        loop {
            turn += 1;
            let now = w.deadline();
            let (action, _) = w.expired_first_read(now, true, read(turn));
            if action == Action::Silent {
                silent.get_or_insert(now);
                if turn <= 20 {
                    panic!("silent at turn {turn}");
                }
                if let Response::Reset { .. } = w.silence(Image::Aws, true, true, now) {
                    let first = silent.unwrap_or(0);
                    assert!(first - at <= HELD_MAX_NS + 6 * window, "{first}");
                    assert!(now - first <= RESET_AFTER_NS + window, "{now}");
                    break;
                }
            } else if turn == 20 {
                assert_eq!((w.late(), w.busy()), (0, 0));
                assert_eq!(w.held_by_init_ns(), 20 * window);
            }
            w.confirm_from(now, 0, 5, read(turn));
            assert!(turn < 1000, "never silent");
        }
        w.beat(w.deadline());
        assert_eq!(w.held_by_init_ns(), 0);
    }
}
