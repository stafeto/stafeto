// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The watchdog of a service (spec 13.4). Init keeps a deadline for each
//! instance on a timer of its own; a HEARTBEAT of the service moves it to
//! "now plus the watchdog's deadline". The first expiry without a
//! heartbeat only marks the service suspect and moves the deadline one
//! period on: a service that more important ones kept off the processor
//! gets that period to send its late heartbeat. A second expiry in a row
//! is silence when it comes on time. Init handles an expiry at the
//! record's ceiling, so when that handling is late, whatever held the
//! processor at or above the ceiling held the service for at least as
//! long: the service gets the period again. The late re-arms are capped at
//! `LATE_MAX` and the busy re-arms below at one deadline of periods, so the silence of a service
//! is found at the latest at
//! deadline + (1 + `LATE_MAX`) periods + the lateness of init's slot at the ceiling + one
//! deadline.
//! Before its REGISTER an instance counts from its start.
//!
//! The timers belong to the CPU that armed them, so init's expiry can come on time on one CPU
//! while the service, or the firing of its own heartbeat's timer, waits on a CPU that other work
//! holds: the lateness of init's expiry then tells nothing. A second expiry after a confirmation
//! period whose spare time was less than a quarter of it (`expired_on`: the sleep of the CPUs the
//! record may run on, as the kernel counts it, plus the time the threads of the service ran)
//! gives the service the period again, as many times in a row as the deadline holds periods. A service that
//! spins uses the time itself and is judged as before; one kept off its CPUs by others is found
//! silent at the latest one deadline later than on a machine with time to spare. A slow host (TCG
//! on a shared runner) is such a machine for whole seconds.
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

/// The spare time of a record's CPUs, in ns: the time they slept in all plus the time the
/// service's threads ran (the whole process, as the kernel sums it: one thread may idle while
/// another beats). None when either could not be read. Time of work below the record's level
/// counts as taken: it triggers the excuse too, bounded by `busy_max`.
pub fn spare_ns(slept: Option<u64>, ran: Option<u64>) -> Option<u64> {
    slept.zip(ran).map(|(slept, ran)| slept.saturating_add(ran))
}

/// The share of the confirmation period, as a divisor, that has to be spare (the CPUs of the
/// record slept, or the service ran) for a missed heartbeat to count as silence.
const BUSY_DIVISOR: u64 = 4;

/// A pause of the watchdog for a held CONNECT lasts this many deadlines of the record at most
/// (from the first CONNECT held): a target that never registers does not blind the watchdog for
/// good. The feature `break-no-pause-bound` removes the bound, for the probe `late-connect`.
const PAUSE_DEADLINES: u64 = 4;

const MS: u64 = 1_000_000;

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
            spare_at: None,
            window_from: 0,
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
    /// the first miss, or the last re-arm.
    spare_at: Option<u64>,
    window_from: u64,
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
        if now < self.deadline {
            return Action::Stale;
        }
        if blocked && self.held > 0 && !self.pause_over(now) {
            self.deadline = now.saturating_add(self.watch.period_ns);
            return Action::Paused {
                recheck: self.deadline,
            };
        }
        if self.suspect {
            let on_time = now - self.deadline <= self.watch.period_ns / LATE_DIVISOR;
            if !on_time && self.late < LATE_MAX {
                self.late += 1;
            } else if self.busy < self.busy_max() && self.taken(now, spare) {
                self.busy += 1;
            } else {
                return Action::Silent;
            }
        }
        self.suspect = true;
        self.spare_at = spare;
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
        let (Some(then), Some(spare)) = (self.spare_at, spare) else {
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
    /// on `image`. A record that is restarted is killed on every image, as is any service on a
    /// probe image. Else the service is kept: the timer goes one period on, and on the AWS image
    /// a silence of `RESET_AFTER_NS` in a row resets the machine.
    pub fn silence(&mut self, image: Image, never: bool, now: u64) -> Response {
        if !never || image == Image::Probe || cfg!(feature = "break-never-policy") {
            return Response::Kill;
        }
        let first = self.silent_since == 0;
        if first {
            self.silent_since = stamp(now);
        }
        let silent_ns = now.saturating_sub(ns_of(self.silent_since));
        if image == Image::Aws && silent_ns >= RESET_AFTER_NS {
            return Response::Reset { silent_ns };
        }
        self.deadline = now.saturating_add(self.watch.period_ns);
        Response::Hold {
            first,
            deadline: self.deadline,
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
                w.silence(image, false, 1000 * T),
                Response::Kill,
                "{image:?}"
            );
        }
        let mut w = MS_WATCH.arm(0);
        assert_eq!(w.silence(Image::Probe, true, 1000 * T), Response::Kill);
    }

    #[test]
    fn a_service_that_is_never_restarted_is_kept_on_a_release_image() {
        let mut w = MS_WATCH.arm(0);
        w.expired(100 * T);
        assert_eq!(
            w.silence(Image::Release, true, 120 * T),
            Response::Hold {
                first: true,
                deadline: 140 * T
            }
        );
        assert_eq!(w.deadline(), 140 * T);
        // The next expiry of the silence is no first, however long it lasts.
        assert_eq!(w.expired(140 * T), Action::Silent);
        assert_eq!(
            w.silence(Image::Release, true, 10_000_000 * T),
            Response::Hold {
                first: false,
                deadline: 10_000_020 * T
            }
        );
    }

    #[test]
    fn a_beat_ends_the_silence_and_says_how_long_it_was() {
        let mut w = MS_WATCH.arm(0);
        w.expired(100 * T);
        w.silence(Image::Release, true, 120 * T);
        w.expired(140 * T);
        w.silence(Image::Release, true, 140 * T);
        assert_eq!(w.recovered(300 * T), Some(180 * T));
        assert_eq!(w.beat(300 * T), 400 * T);
        assert!(!w.suspect());
        assert_eq!(w.recovered(310 * T), None);
        // A second silence is a first again.
        w.expired(400 * T);
        assert!(matches!(
            w.silence(Image::Release, true, 420 * T),
            Response::Hold { first: true, .. }
        ));
    }

    #[test]
    fn the_aws_image_resets_after_a_long_silence() {
        let mut w = MS_WATCH.arm(0);
        let t0 = 1_000_000_000;
        assert!(matches!(
            w.silence(Image::Aws, true, t0),
            Response::Hold { first: true, .. }
        ));
        assert!(matches!(
            w.silence(Image::Aws, true, t0 + RESET_AFTER_NS - T),
            Response::Hold { first: false, .. }
        ));
        assert_eq!(
            w.silence(Image::Aws, true, t0 + RESET_AFTER_NS),
            Response::Reset {
                silent_ns: RESET_AFTER_NS
            }
        );
        // A beat in the window ends the count.
        let mut w = MS_WATCH.arm(0);
        w.silence(Image::Aws, true, t0);
        w.recovered(t0 + 1000 * T);
        assert!(matches!(
            w.silence(Image::Aws, true, t0 + RESET_AFTER_NS),
            Response::Hold { first: true, .. }
        ));
    }
}
