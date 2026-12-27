// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The decisions of the watches of the Ethernet controller of the RP1 (stafeto#1230), without
//! the controller: frames that brought no interrupt, a transmitter that stopped, the causes
//! that are faults, when a fault restarts the path and whether the switch thread's timer runs
//! at all.

use crate::ring::RX_AHEAD;
use gem::regs::{IXR_HRESP, IXR_TXERR};

/// The first thread asks the stack to send one ARP request to the gateway (`Rx::Ask`); the
/// stack's next step of sending takes it.
pub static ASK_PEER: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The looks with frames waiting and no interrupt since the look before after which the switch
/// thread polls.
pub const MISSED_MAX: u32 = 3;

/// What a look of the watch timer at the interrupts found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Quiet,
    /// Frames wait and no interrupt came since the look before.
    Miss,
    /// `MISSED_MAX` misses with no interrupt between them: the thread polls until one comes.
    Fallback,
}

/// The count of looks that found frames with no interrupt.
#[derive(Default)]
pub struct Missed {
    seen: u64,
    misses: u32,
    polled: bool,
}

impl Missed {
    /// One look: `irqs` interrupts came since the start, `waiting` says a frame waits on the
    /// ring. An interrupt starts the count again; a look with nothing waiting says nothing
    /// about the path.
    pub fn look(&mut self, irqs: u64, waiting: bool) -> Look {
        if self.polled {
            self.seen = irqs;
            return Look::Quiet;
        }
        let came = irqs != self.seen;
        self.seen = irqs;
        if came || cfg!(feature = "break-gem-missed-reset") && !waiting {
            self.misses = 0;
        }
        if came || !waiting {
            return Look::Quiet;
        }
        self.misses += 1;
        if self.misses >= MISSED_MAX {
            self.polled = true;
            Look::Fallback
        } else {
            Look::Miss
        }
    }

    /// Whether the thread polls since a fallback.
    pub fn polled(&self) -> bool {
        self.polled
    }

    /// An interrupt came: the path works. True when the thread polled until now.
    pub fn came(&mut self) -> bool {
        if cfg!(feature = "break-gem-polled-for-good") {
            return false;
        }
        self.misses = 0;
        core::mem::take(&mut self.polled)
    }
}

/// Whether a frame on the receive ring counts against the interrupts: with `RX_AHEAD` frames
/// waiting for a stack that has not run, the switch takes none off the ring, interrupt or not.
pub fn frames_miss(on_ring: bool, ready: usize) -> bool {
    on_ring && (ready < RX_AHEAD || cfg!(feature = "break-gem-full-missed"))
}

/// The age of a transmitter without progress after which it is told again to start, and after
/// which the path is restarted.
pub const KICK_NS: u64 = 100_000_000;
pub const STALL_NS: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tx {
    Fine,
    /// Frames wait and the transmitter is idle: a STARTTX written as it stopped was lost.
    Kick,
    /// No frame left the ring for `STALL_NS`.
    Stalled,
}

/// The watch of the sending ring.
#[derive(Default)]
pub struct TxStall {
    done: u64,
    since: Option<u64>,
}

impl TxStall {
    /// One look at `now` (ns): `pending` frames on the ring, `done` frames the controller has
    /// finished since the start, `txgo` the transmitter at work, `link_up` the link as the
    /// first thread last read it. A link that is down ages nothing.
    pub fn look(&mut self, now: u64, pending: usize, done: u64, txgo: bool, link_up: bool) -> Tx {
        if pending == 0 || !link_up || done != self.done {
            self.done = done;
            self.since = (pending != 0 && link_up).then_some(now);
            return Tx::Fine;
        }
        let Some(since) = self.since else {
            self.since = Some(now);
            return Tx::Fine;
        };
        let age = now.saturating_sub(since);
        if age >= STALL_NS && !cfg!(feature = "break-gem-no-watchdog") {
            self.since = None;
            Tx::Stalled
        } else if age >= KICK_NS && !txgo && !cfg!(feature = "break-gem-no-kick") {
            Tx::Kick
        } else {
            Tx::Fine
        }
    }
}

/// A fault of the data path that restarts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A DMA access of the controller failed on the bus.
    Bus,
    /// A frame of sending failed (retry limit, late collision, corrupt frame): the controller
    /// stops sending on it.
    Send,
    /// The transmitter made no progress.
    Stalled,
    /// Frames arrive and none leaves the receive ring.
    RxStuck,
}

impl Fault {
    pub const COUNT: usize = 4;
    pub fn name(self) -> &'static str {
        match self {
            Fault::Bus => "bus error (HRESP)",
            Fault::Send => "failed frame of sending",
            Fault::Stalled => "stopped transmitter",
            Fault::RxStuck => "frames arrive and none leaves the ring",
        }
    }
}

/// The fault the causes of an interrupt name.
pub fn fault_of(causes: u32) -> Option<Fault> {
    if causes & IXR_HRESP != 0 && !cfg!(feature = "break-gem-hresp-ignored") {
        Some(Fault::Bus)
    } else if causes & IXR_TXERR != 0 {
        Some(Fault::Send)
    } else {
        None
    }
}

/// The restarts of the path taken within `WINDOW_NS` as the faults come. After that a failed
/// send restarts it no more often than every `GAP_NS`, and one more of the other faults ends
/// the service, which starts the controller from the beginning.
pub const RESTARTS: usize = 8;
pub const WINDOW_NS: u64 = 60_000_000_000;

#[derive(Default)]
pub struct Restarts {
    at: [Option<u64>; RESTARTS],
    next: usize,
}

impl Restarts {
    /// Takes a restart at `now`; false when `RESTARTS` were taken within the window before it.
    pub fn take(&mut self, now: u64) -> bool {
        if self.at[self.next].is_some_and(|then| now.saturating_sub(then) < WINDOW_NS) {
            return false;
        }
        self.at[self.next] = Some(now);
        self.next = (self.next + 1) % RESTARTS;
        true
    }
}

/// The least time between two restarts for failed sends past the limit, and before a restart
/// that found the transmitter busy is tried again.
pub const GAP_NS: u64 = 100_000_000;

/// What the switch thread does about a fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Restart,
    /// A restart is owed: the timer makes it (`Recovery::due`).
    Wait,
    End,
}

/// When the faults restart the path. Late collisions and the retry limit are ordinary on a half
/// duplex line, so failed sends never end the service: their rate is limited.
#[derive(Default)]
pub struct Recovery {
    /// The budget of bus errors and stalls, and that of failed sends.
    other: Restarts,
    send: Restarts,
    /// The time of the last restart, made or tried.
    last: u64,
    owed: Option<Fault>,
    /// The restarts in a row that found the transmitter busy.
    busy: u32,
}

/// The doublings of `GAP_NS` between the retries of a busy transmitter: each try waits 10 ms
/// for it, so one that stays busy is asked every 6.4 s.
const BUSY_DOUBLINGS: u32 = 6;

impl Recovery {
    /// A fault seen at `now`.
    pub fn fault(&mut self, fault: Fault, now: u64) -> Action {
        let send = fault == Fault::Send && !cfg!(feature = "break-gem-send-ends");
        let allowed = if send {
            self.send.take(now)
                || now.saturating_sub(self.last) >= GAP_NS
                || cfg!(feature = "break-gem-send-unlimited")
        } else {
            self.other.take(now)
        };
        if allowed {
            self.last = now;
            self.owed = None;
            Action::Restart
        } else if send {
            self.owed = Some(fault);
            Action::Wait
        } else {
            Action::End
        }
    }

    /// The restart for `fault` found the transmitter busy: it is tried again. Ending the service
    /// would not help, because init's stop waits for the same bit and then keeps the service
    /// down for good.
    pub fn busy(&mut self, fault: Fault, now: u64) -> Action {
        self.last = now;
        self.owed = Some(fault);
        self.busy = (self.busy + 1).min(BUSY_DOUBLINGS + 1);
        if cfg!(feature = "break-gem-busy-ends") {
            Action::End
        } else {
            Action::Wait
        }
    }

    /// The path restarted: the transmitter was idle.
    pub fn restarted(&mut self) {
        self.busy = 0;
    }

    pub fn owed(&self) -> bool {
        self.owed.is_some()
    }

    /// The owed restart, once `GAP_NS` have passed since the last one; twice as long after each
    /// further try that found the transmitter busy.
    pub fn due(&mut self, now: u64) -> Option<Fault> {
        if now.saturating_sub(self.last) < GAP_NS << self.busy.saturating_sub(1) {
            return None;
        }
        let fault = self.owed.take()?;
        self.last = now;
        Some(fault)
    }
}

/// The silence after which the peer is asked for, the looks that ask, and the time the last of
/// them has for its answer: a restart follows 13 s after the last frame of a peer that answered
/// before.
pub const ASK_AFTER_NS: u64 = 10_000_000_000;
pub const ASKS: u32 = 3;
const ASK_STEP_NS: u64 = 1_000_000_000;
/// The silence before the first restart when no question was ever answered on this link: with no
/// gateway, no address, or a peer that answers nothing there is no evidence of a fault.
pub const UNPROVEN_NS: u64 = 60_000_000_000;
/// The least time between two restarts for silence, doubled after each up to `SILENCE_MAX_NS`;
/// an answered question, or `STEADY_LOOKS` looks in a row with frames taken, brings the least
/// back. A single frame leaves the grown time as it is.
pub const SILENCE_GAP_NS: u64 = 60_000_000_000;
pub const SILENCE_MAX_NS: u64 = 3_600_000_000_000;
/// The looks in a row with frames taken that show a receiver at work: a busy server asks
/// nothing, and its next silence starts from the least time again.
const STEADY_LOOKS: u32 = 10;
/// A question and its answer: a frame that arrives within this time of a question answers it.
const ANSWER_NS: u64 = 1_500_000_000;

/// What one look at the receiving side saw since the look before.
#[derive(Clone, Copy, Debug)]
pub struct RxSeen {
    pub link_up: bool,
    /// Frames the controller counted: received, refused for want of a buffer, or overrun.
    pub arrived: u64,
    /// Frames the switch took off the ring.
    pub taken: u64,
    /// Whether the stack has room for a frame: with `RX_AHEAD` frames waiting the switch takes
    /// none off the ring.
    pub room: bool,
    /// Whether a question can be asked: there is an address and a gateway.
    pub can_ask: bool,
}

/// What the watch asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rx {
    Fine,
    /// Send one ARP request to the gateway.
    Ask,
    /// Frames arrive and none leaves the ring: a fault.
    Stuck,
    /// No frame for this many seconds: restart the receiver. It may be a quiet network, so this
    /// is no fault and ends nothing.
    Silent(u64),
}

/// The watch of the receiving side. A receiver that stopped with no error leaves a server with
/// nothing to answer, so the watch asks the gateway when the line falls silent.
#[derive(Default)]
pub struct RxWatch {
    /// The link was up at the look before.
    up: bool,
    /// The last look at which a frame arrived or was taken, or at which the watch began anew.
    heard: u64,
    /// A look found frames that arrived and none taken, and none was taken since.
    pending: bool,
    /// The looks in a row with frames taken.
    steady: u32,
    /// The questions of the burst going on or done, and the time of the last one.
    asked: u32,
    asked_at: u64,
    /// A question was answered since the link came up. Any frame within `ANSWER_NS` of a
    /// question answers it, one that comes by chance too.
    answered: bool,
    /// The restarts for silence in the row that sets the time to the next, and the time of the
    /// last one.
    restarts: u32,
    restarted_at: Option<u64>,
    /// Questions and answers since the start.
    pub asks: u64,
    pub answers: u64,
}

impl RxWatch {
    /// The path was restarted, by this watch or for a fault: the looks begin anew.
    pub fn restarted(&mut self, now: u64) {
        self.heard = now;
        self.pending = false;
        self.steady = 0;
        self.asked = 0;
    }

    /// One look at `now` (ns), about once a second.
    pub fn look(&mut self, now: u64, seen: RxSeen) -> Rx {
        if !seen.link_up || !self.up {
            self.up = seen.link_up;
            self.answered = false;
            self.restarts = 0;
            self.restarted(now);
            return Rx::Fine;
        }
        if seen.arrived != 0 || seen.taken != 0 {
            if self.asked != 0 && now.saturating_sub(self.asked_at) <= ANSWER_NS {
                self.answered = true;
                self.answers += 1;
                self.restarts = 0;
            }
            self.heard = now;
            self.asked = 0;
        }
        self.steady = if seen.taken != 0 { self.steady + 1 } else { 0 };
        if self.steady >= STEADY_LOOKS {
            self.restarts = 0;
        }
        // Stuck: frames arrive and none is taken at two looks with no frame taken between
        // them. The question after a silence brings the second to a ring that stays stuck.
        let room = seen.room || cfg!(feature = "break-gem-rx-room");
        if seen.taken != 0 || !room {
            self.pending = false;
        } else if seen.arrived != 0 {
            if self.pending {
                self.pending = false;
                return Rx::Stuck;
            }
            self.pending = true;
        }
        if seen.arrived != 0 || seen.taken != 0 {
            return Rx::Fine;
        }
        self.silence(now, seen.can_ask)
    }

    fn silence(&mut self, now: u64, can_ask: bool) -> Rx {
        let quiet = now.saturating_sub(self.heard);
        let need = if cfg!(feature = "break-gem-rx-fault") {
            ASK_AFTER_NS
        } else if self.answered {
            ASK_AFTER_NS + u64::from(ASKS) * ASK_STEP_NS
        } else {
            UNPROVEN_NS
        };
        let gap = (SILENCE_GAP_NS << self.restarts.saturating_sub(1).min(6)).min(SILENCE_MAX_NS);
        let due = match self.restarted_at {
            Some(at) if !cfg!(feature = "break-gem-rx-unlimited") => {
                (self.heard + need).max(at + gap)
            }
            _ => self.heard + need,
        };
        if now >= due {
            self.restarts = self.restarts.saturating_add(1);
            self.restarted_at = Some(now);
            return Rx::Silent(quiet / 1_000_000_000);
        }
        if !can_ask || cfg!(feature = "break-gem-rx-no-ask") {
            return Rx::Fine;
        }
        // A burst of questions after `ASK_AFTER_NS` of silence, and one more before a restart
        // that comes long after it.
        let burst = u64::from(ASKS) * ASK_STEP_NS;
        let early = quiet >= ASK_AFTER_NS && self.asked < ASKS;
        let before_restart =
            due.saturating_sub(now) <= burst && now.saturating_sub(self.asked_at) > burst;
        if before_restart && self.asked == ASKS {
            self.asked = 0;
        }
        if early || (before_restart && self.asked < ASKS) {
            self.asked += 1;
            self.asked_at = now;
            self.asks += 1;
            return Rx::Ask;
        }
        Rx::Fine
    }
}

/// Whether the switch thread arms its timer: with the link down and nothing on the sending ring
/// the controller has no work, and the thread waits for the next wake.
pub fn timer_runs(link_up: bool, pending: usize) -> bool {
    link_up || pending != 0 || cfg!(feature = "break-gem-down-armed")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    #[test]
    fn light_traffic_without_interrupts_reaches_the_fallback() {
        // One frame a second: nine looks in ten find nothing waiting.
        let mut missed = Missed::default();
        let looks: Vec<Look> = (0..30).map(|i| missed.look(0, i % 10 == 0)).collect();
        assert_eq!(looks[0], Look::Miss);
        assert_eq!(looks[10], Look::Miss);
        assert_eq!(looks[20], Look::Fallback);
        assert!(looks[1..10].iter().all(|&l| l == Look::Quiet));
    }

    #[test]
    fn an_interrupt_starts_the_count_of_misses_again() {
        let mut missed = Missed::default();
        assert_eq!(missed.look(0, true), Look::Miss);
        assert_eq!(missed.look(0, true), Look::Miss);
        assert_eq!(missed.look(1, true), Look::Quiet);
        assert_eq!(missed.look(1, true), Look::Miss);
        assert_eq!(missed.look(1, true), Look::Miss);
        assert_eq!(missed.look(1, true), Look::Fallback);
    }

    #[test]
    fn an_interrupt_ends_the_polling_of_a_fallback() {
        // Catches break-gem-polled-for-good.
        let mut missed = Missed::default();
        for _ in 0..MISSED_MAX {
            missed.look(0, true);
        }
        assert!(missed.polled());
        assert_eq!(missed.look(0, true), Look::Quiet);
        assert!(missed.came());
        assert!(!missed.polled());
        assert!(!missed.came());
        assert_eq!(missed.look(1, true), Look::Quiet);
        assert_eq!(missed.look(1, true), Look::Miss);
    }

    #[test]
    fn frames_a_full_stack_leaves_on_the_ring_are_no_miss() {
        // Catches break-gem-full-missed.
        assert!(frames_miss(true, RX_AHEAD - 1));
        assert!(!frames_miss(true, RX_AHEAD));
        assert!(!frames_miss(false, 0));
    }

    #[test]
    fn failed_sends_never_end_the_service_and_the_other_faults_keep_their_limit() {
        let mut recovery = Recovery::default();
        // A hundred failed sends a minute: eight at once, then one in 100 ms.
        let mut restarts = 0;
        for i in 0..100 {
            let now = i * MS;
            match recovery.fault(Fault::Send, now) {
                Action::Restart => restarts += 1,
                Action::Wait => assert!(recovery.owed()),
                Action::End => panic!("a failed send ended the service at {i}"),
            }
        }
        assert_eq!(restarts, RESTARTS);
        assert_eq!(recovery.due(100 * MS), None);
        assert_eq!(recovery.due(7 * MS + GAP_NS), Some(Fault::Send));
        assert!(!recovery.owed());
        // The budget of the other faults is their own, and the ninth ends the service.
        for i in 0..RESTARTS as u64 {
            assert_eq!(recovery.fault(Fault::Bus, 200 * MS + i), Action::Restart);
        }
        assert_eq!(recovery.fault(Fault::Stalled, 300 * MS), Action::End);
    }

    #[test]
    fn the_retries_of_a_transmitter_that_stays_busy_grow_apart() {
        let mut recovery = Recovery::default();
        assert_eq!(recovery.fault(Fault::Stalled, 0), Action::Restart);
        let mut now = 0;
        for gap in [1, 2, 4, 8, 16, 32, 64, 64].map(|n| n * GAP_NS) {
            assert_eq!(recovery.busy(Fault::Stalled, now), Action::Wait);
            assert_eq!(recovery.due(now + gap - 1), None);
            now += gap;
            assert_eq!(recovery.due(now), Some(Fault::Stalled));
        }
        // A restart that passes brings the first gap back.
        recovery.restarted();
        assert_eq!(recovery.busy(Fault::Stalled, now), Action::Wait);
        assert_eq!(recovery.due(now + GAP_NS), Some(Fault::Stalled));
    }

    #[test]
    fn a_busy_transmitter_is_tried_again_and_does_not_end_the_service() {
        // Catches break-gem-busy-ends.
        let mut recovery = Recovery::default();
        assert_eq!(recovery.fault(Fault::Stalled, 0), Action::Restart);
        assert_eq!(recovery.busy(Fault::Stalled, MS), Action::Wait);
        assert_eq!(recovery.due(MS + GAP_NS - 1), None);
        assert_eq!(recovery.due(MS + GAP_NS), Some(Fault::Stalled));
        assert_eq!(recovery.due(MS + 2 * GAP_NS), None);
    }

    #[test]
    fn an_idle_transmitter_with_frames_is_told_again_and_then_restarted() {
        let mut tx = TxStall::default();
        assert_eq!(tx.look(0, 3, 0, false, true), Tx::Fine);
        assert_eq!(tx.look(50 * MS, 3, 0, false, true), Tx::Fine);
        assert_eq!(tx.look(100 * MS, 3, 0, false, true), Tx::Kick);
        assert_eq!(tx.look(900 * MS, 3, 0, false, true), Tx::Kick);
        assert_eq!(tx.look(1000 * MS, 3, 0, false, true), Tx::Stalled);
        // The next look starts anew.
        assert_eq!(tx.look(1100 * MS, 3, 0, false, true), Tx::Fine);
    }

    #[test]
    fn a_busy_transmitter_is_not_kicked_and_is_restarted_without_progress() {
        let mut tx = TxStall::default();
        tx.look(0, 3, 0, true, true);
        assert_eq!(tx.look(500 * MS, 3, 0, true, true), Tx::Fine);
        assert_eq!(tx.look(1000 * MS, 3, 0, true, true), Tx::Stalled);
    }

    #[test]
    fn progress_an_empty_ring_and_a_down_link_age_nothing() {
        let mut tx = TxStall::default();
        tx.look(0, 3, 0, false, true);
        assert_eq!(tx.look(2000 * MS, 3, 1, false, true), Tx::Fine);
        assert_eq!(tx.look(2050 * MS, 3, 1, false, true), Tx::Fine);
        assert_eq!(tx.look(5000 * MS, 0, 1, false, true), Tx::Fine);
        tx.look(6000 * MS, 3, 1, false, false);
        assert_eq!(tx.look(9000 * MS, 3, 1, false, false), Tx::Fine);
        // The link is back: the age starts there.
        assert_eq!(tx.look(9100 * MS, 3, 1, false, true), Tx::Fine);
        assert_eq!(tx.look(9200 * MS, 3, 1, false, true), Tx::Kick);
    }

    #[test]
    fn the_causes_of_a_bus_error_and_of_a_failed_send_are_faults() {
        use gem::regs::{IXR_RXDONE, IXR_TXDONE};
        assert_eq!(fault_of(IXR_HRESP | IXR_RXDONE), Some(Fault::Bus));
        assert_eq!(fault_of(IXR_TXERR), Some(Fault::Send));
        assert_eq!(fault_of(IXR_RXDONE | IXR_TXDONE), None);
    }

    #[test]
    fn the_ninth_restart_in_a_minute_is_refused() {
        let mut restarts = Restarts::default();
        for i in 0..RESTARTS as u64 {
            assert!(restarts.take(i * MS));
        }
        assert!(!restarts.take(WINDOW_NS - 1));
        assert!(restarts.take(WINDOW_NS));
        assert!(!restarts.take(WINDOW_NS));
    }

    const S: u64 = 1_000_000_000;

    /// A receiving side looked at once a second. `frames` gives what arrives and is taken at a
    /// second, from the questions asked so far; gives the seconds of the verdicts.
    struct Line {
        watch: RxWatch,
        now: u64,
        asks: Vec<u64>,
        silent: Vec<u64>,
        stuck: Vec<u64>,
    }

    impl Line {
        fn new() -> Line {
            Line {
                watch: RxWatch::default(),
                now: 0,
                asks: Vec::new(),
                silent: Vec::new(),
                stuck: Vec::new(),
            }
        }

        fn second(&mut self, arrived: u64, taken: u64, room: bool, can_ask: bool) -> Rx {
            self.now += S;
            let verdict = self.watch.look(
                self.now,
                RxSeen {
                    link_up: true,
                    arrived,
                    taken,
                    room,
                    can_ask,
                },
            );
            match verdict {
                Rx::Ask => self.asks.push(self.now / S),
                Rx::Silent(_) => self.silent.push(self.now / S),
                Rx::Stuck => self.stuck.push(self.now / S),
                Rx::Fine => {}
            }
            verdict
        }

        /// `seconds` with nothing but what `answer` gives back for the question of the second
        /// before.
        fn quiet(&mut self, seconds: u64, answer: bool, can_ask: bool) {
            let mut owed = false;
            for _ in 0..seconds {
                let n = u64::from(owed && answer);
                owed = self.second(n, n, true, can_ask) == Rx::Ask;
            }
        }
    }

    #[test]
    fn frames_that_stay_on_the_ring_restart_the_path_after_two_looks() {
        let mut line = Line::new();
        line.second(1, 1, true, true);
        line.second(5, 0, true, true);
        line.second(0, 0, true, true);
        assert_eq!(line.stuck, []);
        assert_eq!(line.second(1, 0, true, true), Rx::Stuck);
    }

    #[test]
    fn a_frame_counted_a_look_early_is_no_stuck_ring() {
        // A frame that comes between the two reads of a look, on a nearly quiet network.
        let mut line = Line::new();
        for (arrived, taken) in [(1, 1), (0, 1), (1, 0), (0, 0), (0, 0)] {
            line.second(arrived, taken, true, true);
        }
        assert_eq!(line.stuck, []);
    }

    #[test]
    fn a_lone_frame_leaves_the_grown_gap_and_steady_traffic_takes_it_back() {
        let mut line = Line::new();
        line.second(1, 1, true, true);
        for second in 1..2000 {
            let frame = u64::from(second % 70 == 0);
            line.second(frame, frame, true, false);
        }
        let gaps: Vec<u64> = line.silent.windows(2).map(|p| p[1] - p[0]).collect();
        assert!(gaps.windows(2).all(|g| g[0] <= g[1]), "{gaps:?}");
        assert!(gaps.last() >= Some(&480), "{gaps:?}");
        for _ in 0..STEADY_LOOKS {
            line.second(1, 1, true, false);
        }
        let before = line.silent.len();
        line.quiet(130, false, false);
        let after = &line.silent[before..];
        assert_eq!(after.len(), 2, "{after:?}");
        assert_eq!(after[1] - after[0], 60);
    }

    #[test]
    fn a_stack_with_no_room_is_no_stuck_ring() {
        // Catches break-gem-rx-room.
        let mut line = Line::new();
        line.second(1, 1, true, true);
        for _ in 0..30 {
            line.second(5, 0, false, true);
        }
        assert_eq!((line.stuck.len(), line.silent.len()), (0, 0));
    }

    #[test]
    fn a_frame_taken_at_the_next_look_is_no_stuck_ring() {
        let mut line = Line::new();
        line.second(1, 1, true, true);
        line.second(1, 0, true, true);
        line.second(0, 1, true, true);
        line.second(0, 0, true, true);
        assert_eq!(line.stuck, []);
    }

    #[test]
    fn a_quiet_network_with_an_answering_gateway_is_never_restarted() {
        // Catches break-gem-rx-no-ask and break-gem-rx-fault.
        let mut line = Line::new();
        line.second(1, 1, true, true);
        line.quiet(3600, true, true);
        assert_eq!(line.silent, []);
        assert!(
            line.asks.len() >= 300 && line.asks.len() <= 360,
            "{}",
            line.asks.len()
        );
    }

    #[test]
    fn a_quiet_network_with_no_answer_is_restarted_ever_more_rarely() {
        // Catches break-gem-rx-unlimited.
        let mut line = Line::new();
        line.second(1, 1, true, true);
        line.quiet(1000, false, true);
        assert_eq!(line.silent, [61, 121, 241, 481, 961]);
        assert_eq!(line.asks[..3], [11, 12, 13]);
    }

    #[test]
    fn a_receiver_that_dies_after_an_answer_is_restarted_in_thirteen_seconds() {
        let mut line = Line::new();
        line.second(1, 1, true, true);
        line.quiet(30, true, true);
        let last = line.watch.heard / S;
        line.quiet(500, false, true);
        assert_eq!(line.silent[0], last + 13);
        assert!(
            line.silent.windows(2).all(|w| w[1] - w[0] >= 60),
            "{:?}",
            line.silent
        );
        assert!(line.silent.iter().filter(|&&s| s < last + 600).count() <= 4);
    }

    #[test]
    fn a_receiver_dead_from_the_start_is_restarted_after_a_minute() {
        // A server that sends nothing is caught as well: the watch asks, and no frame it sends
        // counts.
        let mut line = Line::new();
        line.quiet(62, false, false);
        assert_eq!(line.silent, [61]);
        assert_eq!(line.asks, []);
    }

    #[test]
    fn a_link_that_went_down_starts_anew() {
        let mut line = Line::new();
        line.second(1, 1, true, true);
        line.quiet(30, true, true);
        line.watch.look(
            line.now + S,
            RxSeen {
                link_up: false,
                arrived: 0,
                taken: 0,
                room: true,
                can_ask: true,
            },
        );
        line.now += S;
        line.quiet(40, false, true);
        assert_eq!(line.silent, []);
    }

    #[test]
    fn a_down_link_with_an_empty_ring_stops_the_timer() {
        assert!(!timer_runs(false, 0));
        assert!(timer_runs(false, 1));
        assert!(timer_runs(true, 0));
    }
}
