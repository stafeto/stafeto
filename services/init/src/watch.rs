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
//! `LATE_MAX`, so the silence of a service is found at the latest at its
//! deadline plus (`LATE_MAX` + 1) periods plus the lateness of init's slot
//! at the ceiling. Before its REGISTER an instance counts from its start.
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

/// How long a service of the AWS image is silent in a row before the machine is reset.
pub const RESET_AFTER_NS: u64 = 30_000_000_000;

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
            registered: 0,
            connect_answered: 0,
            silent_since: 0,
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
    last_beat: u64,
    /// The CONNECT requests of the service that init holds back; the watchdog is paused while
    /// there is one.
    held: u8,
    /// The instant of the service's REGISTER, and of the last answer to a CONNECT init held back
    /// (the lines of a silent service tell them).
    /// Each is 0 when it never happened (the clock is never 0 when init reads it): a word each, so
    /// that the table of init stays small.
    registered: u64,
    connect_answered: u64,
    /// The instant the silence was first found, for a service that is kept (`silence`).
    silent_since: u64,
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
}

impl Watched {
    /// A heartbeat at `now`: the deadline moves to now plus the watchdog's
    /// deadline, and a mark of suspicion goes. Gives the new deadline, for
    /// the timer.
    pub fn beat(&mut self, now: u64) -> u64 {
        self.last_beat = now.max(1);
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
        if (blocked && self.held > 0) || now < self.deadline {
            return Action::Stale;
        }
        if self.suspect {
            let on_time = now - self.deadline <= self.watch.period_ns / LATE_DIVISOR;
            if on_time || self.late >= LATE_MAX {
                return Action::Silent;
            }
            self.late += 1;
        }
        self.suspect = true;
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
        let was = self.suspect;
        let action = self.expired_while(now, blocked);
        (action, !was && matches!(action, Action::Suspect { .. }))
    }

    /// The service's REGISTER at `now`: the watchdog counts the heartbeats from here, with a full
    /// deadline and no mark of suspicion. A CONNECT held back before it stays held. Gives the
    /// new deadline.
    pub fn register(&mut self, now: u64) -> u64 {
        self.registered = now;
        self.refused = 0;
        self.last_beat = 0;
        self.beat_deadline(now)
    }

    fn beat_deadline(&mut self, now: u64) -> u64 {
        self.deadline = now.saturating_add(self.watch.deadline_ns);
        self.suspect = false;
        self.late = 0;
        self.deadline
    }

    /// Init holds back a CONNECT of the service: the service cannot send a heartbeat until init
    /// answers, so the watchdog stands (an expiry is stale) until the last held one is answered.
    pub fn pause(&mut self) {
        // The planted fault of the probe `late-connect`: the watchdog counts the wait for a
        // held CONNECT as silence.
        if !cfg!(feature = "break-watch-through-connect") {
            self.held = self.held.saturating_add(1);
        }
    }

    /// Init answered a CONNECT it held back, or dropped it, at `now`. When it was the last one,
    /// the watchdog gives the service a full deadline from `now`; gives that deadline, for the timer.
    pub fn resume(&mut self, now: u64) -> Option<u64> {
        if self.held == 0 {
            return None;
        }
        self.held -= 1;
        self.connect_answered = now;
        (self.held == 0).then(|| self.beat_deadline(now))
    }

    /// Whether a CONNECT of the service is held back.
    pub fn paused(&self) -> bool {
        self.held > 0
    }

    /// The instants of the service's REGISTER and of the last answer to a held CONNECT.
    pub fn marks(&self) -> (Option<u64>, Option<u64>) {
        let seen = |at: u64| (at != 0).then_some(at);
        (seen(self.registered), seen(self.connect_answered))
    }

    /// The silence of the service was found at `now` (`Action::Silent`): what init does with it
    /// on `image`. A record that is restarted is killed on every image, as is any service on a
    /// probe image. Else the service is kept: the timer goes one period on, and on the AWS image
    /// a silence of `RESET_AFTER_NS` in a row resets the machine.
    pub fn silence(&mut self, image: Image, never: bool, now: u64) -> Response {
        if !never || image == Image::Probe {
            return Response::Kill;
        }
        let first = self.silent_since == 0;
        if first {
            self.silent_since = now.max(1);
        }
        let since = self.silent_since;
        let silent_ns = now.saturating_sub(since);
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
        (since != 0).then(|| now.saturating_sub(since))
    }

    /// A HEARTBEAT refused (BAD_STATE).
    pub fn refuse(&mut self) {
        self.refused = self.refused.saturating_add(1);
    }

    /// The HEARTBEATs refused so far, and the instant of the last one answered 0.
    pub fn beats_refused(&self) -> (u32, Option<u64>) {
        (
            self.refused,
            (self.last_beat != 0).then_some(self.last_beat),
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(w.beats_refused(), (2, Some(40)));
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
        assert_eq!(w.beats_refused(), (2, Some(40)));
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
        assert_eq!(w.beats_refused(), (0, Some(150)));
        assert_eq!(
            w.expired_first(250),
            (Action::Suspect { deadline: 270 }, true)
        );
    }

    /// The service holds a CONNECT of init: an expiry while paused changes nothing, a beat is
    /// accepted, and the answer gives a full deadline from its instant.
    #[test]
    fn an_expiry_while_a_connect_is_held_is_stale() {
        let mut w = WATCH.arm(0);
        w.pause();
        assert!(w.paused());
        let before = w;
        assert_eq!(w.expired(100), Action::Stale);
        assert_eq!(w.expired(5000), Action::Stale);
        assert_eq!(w, before);
        assert_eq!(w.expired_first(5000), (Action::Stale, false));
    }

    /// A helper thread of the service waits in a CONNECT, and the thread that beats does not:
    /// the service is judged as before.
    #[test]
    fn a_held_connect_of_another_thread_does_not_pause_the_watchdog() {
        let mut w = WATCH.arm(0);
        w.pause();
        assert_eq!(
            w.expired_first_while(100, false),
            (Action::Suspect { deadline: 120 }, true)
        );
        assert_eq!(w.expired_while(120, false), Action::Silent);
        // The same service with its loop thread blocked: stale.
        let mut w = WATCH.arm(0);
        w.pause();
        assert_eq!(w.expired_while(100, true), Action::Stale);
    }

    #[test]
    fn the_answer_to_a_held_connect_gives_a_full_deadline() {
        let mut w = WATCH.arm(0);
        w.pause();
        assert_eq!(w.resume(1200), Some(1300));
        assert!(!w.paused());
        assert_eq!(w.deadline(), 1300);
        assert_eq!(w.expired(1299), Action::Stale);
        assert_eq!(w.expired(1300), Action::Suspect { deadline: 1320 });
        assert_eq!(w.marks(), (None, Some(1200)));
    }

    #[test]
    fn a_suspect_service_is_clean_after_the_answer() {
        let mut w = WATCH.arm(0);
        assert_eq!(w.expired(100), Action::Suspect { deadline: 120 });
        w.pause();
        assert_eq!(w.expired(120), Action::Stale);
        assert_eq!(w.resume(130), Some(230));
        assert!(!w.suspect());
        assert_eq!(w.late(), 0);
    }

    #[test]
    fn the_watchdog_stands_until_the_last_held_connect_is_answered() {
        let mut w = WATCH.arm(0);
        w.pause();
        w.pause();
        assert_eq!(w.resume(500), None);
        assert!(w.paused());
        assert_eq!(w.expired(900), Action::Stale);
        assert_eq!(w.resume(600), Some(700));
        assert_eq!(w.expired(700), Action::Suspect { deadline: 720 });
        // An answer with nothing held changes nothing.
        let before = w;
        assert_eq!(w.resume(800), None);
        assert_eq!(w, before);
    }

    #[test]
    fn a_beat_while_a_connect_is_held_is_accepted() {
        let mut w = WATCH.arm(0);
        w.pause();
        assert_eq!(w.beat(50), 150);
        assert_eq!(w.beats_refused(), (0, Some(50)));
        assert!(w.paused());
        assert_eq!(w.expired(150), Action::Stale);
    }

    /// The service of the incident: its REGISTER at 0, a CONNECT held for 1200, its loop
    /// starting at 1200 with its first beat at once. The watchdog never finds it silent.
    #[test]
    fn a_service_whose_loop_starts_late_after_a_held_connect_is_not_silent() {
        let mut w = WATCH.arm(0);
        assert_eq!(w.register(10), 110);
        w.pause();
        assert_eq!(w.expired(110), Action::Stale);
        assert_eq!(w.expired(135), Action::Stale);
        assert_eq!(w.resume(1200), Some(1300));
        // The first beat of the loop, at the start of the loop.
        assert_eq!(w.beat(1201), 1301);
        assert_eq!(w.expired(1301), Action::Suspect { deadline: 1321 });
        assert_eq!(w.beat(1310), 1410);
        assert_eq!(w.marks(), (Some(10), Some(1200)));
    }

    #[test]
    fn a_register_keeps_a_held_connect_and_resets_the_counts() {
        let mut w = WATCH.arm(0);
        w.refuse();
        w.pause();
        assert_eq!(w.register(30), 130);
        assert!(w.paused());
        assert_eq!(w.beats_refused(), (0, None));
        assert_eq!(w.marks(), (Some(30), None));
    }

    #[test]
    fn a_service_that_is_restarted_or_on_a_probe_image_is_killed() {
        for image in [Image::Probe, Image::Release, Image::Aws] {
            let mut w = WATCH.arm(0);
            assert_eq!(w.silence(image, false, 1000), Response::Kill, "{image:?}");
        }
        let mut w = WATCH.arm(0);
        assert_eq!(w.silence(Image::Probe, true, 1000), Response::Kill);
    }

    #[test]
    fn a_service_that_is_never_restarted_is_kept_on_a_release_image() {
        let mut w = WATCH.arm(0);
        w.expired(100);
        assert_eq!(
            w.silence(Image::Release, true, 120),
            Response::Hold {
                first: true,
                deadline: 140
            }
        );
        assert_eq!(w.deadline(), 140);
        // The next expiry of the silence is no first, however long it lasts.
        assert_eq!(w.expired(140), Action::Silent);
        assert_eq!(
            w.silence(Image::Release, true, 10_000_000_000_000),
            Response::Hold {
                first: false,
                deadline: 10_000_000_000_020
            }
        );
    }

    #[test]
    fn a_beat_ends_the_silence_and_says_how_long_it_was() {
        let mut w = WATCH.arm(0);
        w.expired(100);
        w.silence(Image::Release, true, 120);
        w.expired(140);
        w.silence(Image::Release, true, 140);
        assert_eq!(w.recovered(300), Some(180));
        assert_eq!(w.beat(300), 400);
        assert!(!w.suspect());
        assert_eq!(w.recovered(310), None);
        // A second silence is a first again.
        w.expired(400);
        assert!(matches!(
            w.silence(Image::Release, true, 420),
            Response::Hold { first: true, .. }
        ));
    }

    #[test]
    fn the_aws_image_resets_after_a_long_silence() {
        let mut w = WATCH.arm(0);
        let t0 = 1_000_000_000;
        assert!(matches!(
            w.silence(Image::Aws, true, t0),
            Response::Hold { first: true, .. }
        ));
        assert!(matches!(
            w.silence(Image::Aws, true, t0 + RESET_AFTER_NS - 1),
            Response::Hold { first: false, .. }
        ));
        assert_eq!(
            w.silence(Image::Aws, true, t0 + RESET_AFTER_NS),
            Response::Reset {
                silent_ns: RESET_AFTER_NS
            }
        );
        // A beat in the window ends the count.
        let mut w = WATCH.arm(0);
        w.silence(Image::Aws, true, t0);
        w.recovered(t0 + 1000);
        assert!(matches!(
            w.silence(Image::Aws, true, t0 + RESET_AFTER_NS),
            Response::Hold { first: true, .. }
        ));
    }
}
