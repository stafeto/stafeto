// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The watchdog for missing transmit completions: a table of the time each
//! frame in the device's queue was handed over, and a periodic check that
//! walks a bounded part of the table.
//!
//! The device sends hints (`ena_admin_ena_hw_hints`): `missing_tx_completion_timeout`
//! in ms and `missed_tx_completion_count_threshold_to_reset`. The Linux and DPDK
//! drivers do the same with them: an entry older than the timeout counts as missing
//! (once), and when more entries than the threshold are missing the driver resets the
//! device with `RESET_MISS_TX_CMPL`. Conventions of those drivers, taken here:
//!
//! * a device that gives no hints at all, or a hint of 0 (not given), gets the defaults
//!   (`DEFAULT_TIMEOUT_MS`, `DEFAULT_THRESHOLD`);
//! * a timeout hint of `NO_TIMEOUT` (all ones) turns the check off;
//! * a stuck queue with little traffic: the threshold may never be passed, so a reset also
//!   follows when frames are outstanding, one has been counted missing and no completion at
//!   all has been reaped for a further timeout (ours; a lone lost completion while others
//!   flow causes no reset);
//! * a completion that comes after its entry was counted missing is counted late and the
//!   entry stops counting: one late completion is no fault.
//!
//! The table has one slot per buffer of sending. A slot is stamped when the device
//! gets the frame (a frame the queue refused never gets a stamp, so a full queue is no
//! missing completion). While the link is down the check ages nothing: it stamps the
//! slots of its window again (our own choice; the reference drivers have no such rule). The
//! clock is the caller's nanosecond count, one read for a burst of frames; an age is
//! a saturating difference, so a clock that steps back gives age 0 and no count wraps.
//!
//! One check visits `ENTRIES_PER_CHECK` slots at most from a cursor, so the whole table
//! is covered in `N / ENTRIES_PER_CHECK` checks and the cost of a check is constant.

/// The timeout when the device gives none, in ms (Linux `ENA_TX_TIMEOUT`, DPDK
/// `miss_txc_to`).
pub const DEFAULT_TIMEOUT_MS: u32 = 5_000;
/// The number of missing completions above which the device is reset when the device gives no
/// threshold (Linux `MAX_NUM_OF_TIMEOUTED_PACKETS`).
pub const DEFAULT_THRESHOLD: u32 = 128;
/// A timeout hint of all ones: the device wants no check (`ENA_HW_HINTS_NO_TIMEOUT`).
pub const NO_TIMEOUT: u16 = 0xFFFF;
/// The slots one check visits at most.
pub const ENTRIES_PER_CHECK: usize = 64;
/// The checks after which a request for a reset that no new pair answered is made again.
pub const REARM_CHECKS: u32 = 10;
/// The time between two checks, in ns: the safety period of the switch thread's timer.
pub const CHECK_NS: u64 = 100_000_000;

const FREE: u64 = u64::MAX;
const NS_PER_MS: u64 = 1_000_000;

/// What the device said of the two hints, as the registers hold them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hints {
    /// The hints feature answered.
    pub given: bool,
    /// `missing_tx_completion_timeout` in ms: 0 not given, `NO_TIMEOUT` no check.
    pub timeout: u16,
    /// `missed_tx_completion_count_threshold_to_reset`: 0 not given.
    pub threshold: u16,
}

/// What a check uses: the age from which an entry counts as missing (0 turns the
/// check off) and the count above which the device is reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub timeout_ns: u64,
    pub threshold: u32,
}

impl Policy {
    /// The policy of `hints` for a table of `slots`: the threshold is kept below the slots
    /// (a larger one could never be passed).
    pub fn resolve(hints: Hints, slots: usize) -> Policy {
        let ms = if !hints.given || hints.timeout == 0 {
            u64::from(DEFAULT_TIMEOUT_MS)
        } else if hints.timeout == NO_TIMEOUT {
            0
        } else {
            u64::from(hints.timeout)
        };
        let threshold = if hints.given && hints.threshold != 0 {
            u32::from(hints.threshold)
        } else {
            DEFAULT_THRESHOLD
        };
        Policy {
            timeout_ns: ms * NS_PER_MS,
            threshold: threshold.min(slots.saturating_sub(1) as u32),
        }
    }
}

/// What one check did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Check {
    /// The slots it looked at, at most `ENTRIES_PER_CHECK`.
    pub visited: usize,
    /// The device must be reset: more entries are missing than the threshold allows. Given
    /// once, until `clear`.
    pub reset: bool,
}

/// The table of `N` slots.
pub struct TxWatch<const N: usize> {
    stamp: [u64; N],
    missing: [bool; N],
    cursor: usize,
    /// The slots counted missing that have not completed.
    outstanding: u32,
    last_ns: u64,
    tripped: bool,
    /// The checks since the request for a reset.
    since_trip: u32,
    /// Completions reaped since the start, and the stall window: when the first entry of it
    /// was counted missing and the count of completions then.
    completions: u64,
    stalled_since: Option<u64>,
    completions_then: u64,
    /// Entries counted missing, and completions that came after the count, since the start.
    seen: u64,
    late: u64,
}

impl<const N: usize> Default for TxWatch<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> TxWatch<N> {
    pub const fn new() -> TxWatch<N> {
        TxWatch {
            stamp: [FREE; N],
            missing: [false; N],
            cursor: 0,
            outstanding: 0,
            last_ns: 0,
            tripped: false,
            since_trip: 0,
            completions: 0,
            stalled_since: None,
            completions_then: 0,
            seen: 0,
            late: 0,
        }
    }

    /// The frame of `slot` went to the device at `now`.
    pub fn sent(&mut self, slot: usize, now: u64) {
        if let Some(s) = self.stamp.get_mut(slot) {
            *s = now;
        }
    }

    /// The completion of `slot`. True when the entry had been counted missing (a late
    /// completion, counted and no error).
    pub fn done(&mut self, slot: usize) -> bool {
        let Some(s) = self.stamp.get_mut(slot) else {
            return false;
        };
        *s = FREE;
        self.completions += 1;
        if core::mem::replace(&mut self.missing[slot], false) {
            self.outstanding -= 1;
            self.late += 1;
            return true;
        }
        false
    }

    /// A fresh pair: no frame is in the device's queue. The counters stay.
    pub fn clear(&mut self) {
        self.stamp = [FREE; N];
        self.missing = [false; N];
        self.outstanding = 0;
        self.cursor = 0;
        self.tripped = false;
        self.since_trip = 0;
        self.stalled_since = None;
    }

    /// The caller's own thread was away for longer than a timeout: what waits in the queue may
    /// have completed long ago, so every frame in flight gets `now` as its time and nothing
    /// counts as missing for a further timeout. (The Linux driver asks twice the timeout there
    /// and resets for suspected poll starvation, reason 15.) True when a frame's time moved.
    pub fn restamp(&mut self, now: u64) -> bool {
        let mut renewed = false;
        for (s, m) in self.stamp.iter_mut().zip(self.missing.iter_mut()) {
            if *s != FREE {
                renewed |= *s != now;
                *s = now;
            }
            *m = false;
        }
        self.outstanding = 0;
        self.stalled_since = None;
        renewed
    }

    /// Entries counted missing since the start.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Late completions since the start.
    pub fn late(&self) -> u64 {
        self.late
    }

    /// The entries counted missing that have not completed.
    pub fn outstanding(&self) -> u32 {
        self.outstanding
    }

    /// Whether `CHECK_NS` has passed since the last check.
    pub fn due(&self, now: u64) -> bool {
        now.saturating_sub(self.last_ns) >= CHECK_NS
    }

    /// One check at `now` when one is due: looks at `ENTRIES_PER_CHECK` slots from the cursor.
    /// With the link down it stamps them again and counts nothing.
    pub fn check(&mut self, now: u64, link_up: bool, policy: Policy) -> Check {
        let mut out = Check::default();
        if !self.due(now) || N == 0 {
            return out;
        }
        self.last_ns = now;
        if self.tripped {
            self.since_trip += 1;
            if self.since_trip >= REARM_CHECKS {
                self.tripped = false;
                self.since_trip = 0;
            }
        }
        let count = ENTRIES_PER_CHECK.min(N);
        for j in 0..count {
            let slot = (self.cursor + j) % N;
            if self.stamp[slot] == FREE {
                continue;
            }
            if !link_up {
                self.stamp[slot] = now;
                if core::mem::replace(&mut self.missing[slot], false) {
                    self.outstanding -= 1;
                }
            } else if policy.timeout_ns != 0
                && !self.missing[slot]
                && now.saturating_sub(self.stamp[slot]) >= policy.timeout_ns
            {
                self.missing[slot] = true;
                self.outstanding += 1;
                self.seen += 1;
                if self.stalled_since.is_none() {
                    self.stalled_since = Some(now);
                    self.completions_then = self.completions;
                }
            }
        }
        out.visited = count;
        self.cursor = (self.cursor + count) % N;
        if self.outstanding == 0 || !link_up {
            self.stalled_since = None;
        }
        // The stall: missing frames and not one completion for a further timeout.
        let stalled = match self.stalled_since {
            Some(_) if self.completions != self.completions_then => {
                self.stalled_since = Some(now);
                self.completions_then = self.completions;
                false
            }
            Some(since) => now.saturating_sub(since) >= policy.timeout_ns,
            None => false,
        };
        if link_up
            && policy.timeout_ns != 0
            && (self.outstanding > policy.threshold || stalled)
            && !self.tripped
        {
            self.tripped = true;
            self.since_trip = 0;
            out.reset = true;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    fn policy(threshold: u32) -> Policy {
        Policy {
            timeout_ns: 5 * S,
            threshold,
        }
    }

    /// Checks every `CHECK_NS` from `from` to `to` (both in ns): the first that asks for a reset.
    fn run(w: &mut TxWatch<256>, from: u64, to: u64, p: Policy) -> Option<u64> {
        let mut t = from;
        while t <= to {
            if w.check(t, true, p).reset {
                return Some(t);
            }
            t += CHECK_NS;
        }
        None
    }

    #[test]
    fn nothing_is_missing_while_the_completions_come() {
        let mut w = TxWatch::<256>::new();
        for i in 0..200 {
            w.sent(i, 0);
        }
        for i in 0..200 {
            assert!(!w.done(i));
        }
        assert_eq!(run(&mut w, 0, 60 * S, policy(0)), None);
        assert_eq!((w.seen(), w.late(), w.outstanding()), (0, 0, 0));
    }

    #[test]
    fn one_late_entry_is_counted_and_no_reset_follows() {
        let mut w = TxWatch::<256>::new();
        w.sent(7, 0);
        assert_eq!(run(&mut w, 0, 8 * S, policy(4)), None);
        assert_eq!((w.seen(), w.outstanding()), (1, 1));
        assert!(w.done(7), "a late completion");
        assert_eq!((w.late(), w.outstanding()), (1, 0));
        assert_eq!(run(&mut w, 8 * S, 30 * S, policy(0)), None);
        assert_eq!(w.seen(), 1, "counted once");
    }

    #[test]
    fn more_missing_than_the_threshold_asks_for_one_reset() {
        let mut w = TxWatch::<256>::new();
        for i in 0..5 {
            w.sent(i, S);
        }
        // Not older than 5 s yet.
        assert_eq!(run(&mut w, S, 5 * S, policy(4)), None);
        let at = run(&mut w, 5 * S, 20 * S, policy(4)).expect("a reset");
        // Stamped at 1 s: due from 6 s, and the whole table is covered within 4 checks.
        assert!((6 * S..=6 * S + 4 * CHECK_NS).contains(&at), "{at}");
        assert_eq!(w.outstanding(), 5);
        // Once, until the table is cleared (or `REARM_CHECKS` pass).
        let quiet = at + (REARM_CHECKS as u64 - 1) * CHECK_NS;
        assert_eq!(run(&mut w, at + CHECK_NS, quiet, policy(4)), None);
        w.clear();
        assert_eq!(w.outstanding(), 0);
        w.sent(0, at + 21 * S);
        assert!(run(&mut w, at + 21 * S, at + 40 * S, policy(0)).is_some());
    }

    #[test]
    fn exactly_the_threshold_is_no_reset() {
        let mut w = TxWatch::<256>::new();
        for i in 0..4 {
            w.sent(i, 0);
        }
        // Before the stall rule (a further timeout without a completion) applies.
        assert_eq!(run(&mut w, 0, 9 * S, policy(4)), None);
        assert_eq!(w.seen(), 4);
    }

    #[test]
    fn a_timeout_of_zero_turns_the_check_off() {
        let mut w = TxWatch::<256>::new();
        for i in 0..50 {
            w.sent(i, 0);
        }
        let off = Policy {
            timeout_ns: 0,
            threshold: 0,
        };
        assert_eq!(run(&mut w, 0, 60 * S, off), None);
        assert_eq!(w.seen(), 0);
    }

    #[test]
    fn the_hints_resolve_by_the_convention_of_the_reference_drivers() {
        let none = Policy::resolve(Hints::default(), 256);
        assert_eq!(none.timeout_ns, 5_000 * NS_PER_MS);
        assert_eq!(none.threshold, 128);
        let zero = Policy::resolve(
            Hints {
                given: true,
                timeout: 0,
                threshold: 0,
            },
            256,
        );
        assert_eq!(zero, none, "0 is not given");
        let off = Policy::resolve(
            Hints {
                given: true,
                timeout: NO_TIMEOUT,
                threshold: 3,
            },
            256,
        );
        assert_eq!(off.timeout_ns, 0, "all ones turns it off");
        let set = Policy::resolve(
            Hints {
                given: true,
                timeout: 1_500,
                threshold: 9,
            },
            256,
        );
        assert_eq!((set.timeout_ns, set.threshold), (1_500 * NS_PER_MS, 9));
        let big = Policy::resolve(
            Hints {
                given: true,
                timeout: 100,
                threshold: 5_000,
            },
            256,
        );
        assert_eq!(big.threshold, 255, "kept below the slots");
    }

    #[test]
    fn the_cursor_covers_the_whole_table_in_n_over_k_checks_and_each_check_is_bounded() {
        let mut w = TxWatch::<256>::new();
        // Every slot stamped old; the threshold is above the count so nothing resets.
        for i in 0..256 {
            w.sent(i, 0);
        }
        let p = policy(255);
        let mut t = 10 * S;
        let mut total = 0;
        for k in 1..=(256 / ENTRIES_PER_CHECK) {
            let c = w.check(t, true, p);
            assert_eq!(c.visited, ENTRIES_PER_CHECK, "check {k}");
            total += c.visited;
            assert_eq!(w.seen() as usize, total, "check {k} counts its own window");
            t += CHECK_NS;
        }
        assert_eq!(w.seen(), 256);
        // Between two checks nothing is visited.
        assert_eq!(w.check(t - CHECK_NS + 1, true, p).visited, 0);
    }

    #[test]
    fn a_clock_that_steps_back_gives_age_zero() {
        let mut w = TxWatch::<256>::new();
        w.sent(1, 100 * S);
        assert_eq!(run(&mut w, 0, 50 * S, policy(0)), None);
        assert_eq!(w.seen(), 0);
        // The largest clock value does not collide with a free slot nor wrap an age.
        w.clear();
        w.sent(2, u64::MAX - 1);
        assert!(!w.check(u64::MAX, true, policy(0)).reset);
        assert_eq!(w.seen(), 0);
    }

    #[test]
    fn with_the_link_down_nothing_ages_and_the_stamps_are_renewed() {
        let mut w = TxWatch::<256>::new();
        for i in 0..10 {
            w.sent(i, 0);
        }
        // Ten seconds of link down: the table is covered by the checks, nothing is counted.
        let mut t = 0;
        while t <= 10 * S {
            assert!(!w.check(t, false, policy(0)).reset);
            t += CHECK_NS;
        }
        assert_eq!(w.seen(), 0);
        // The link is back: the entries are young.
        assert_eq!(run(&mut w, t, t + 4 * S, policy(0)), None);
        // And old again after the timeout with the link up.
        assert!(run(&mut w, t + 4 * S, t + 20 * S, policy(0)).is_some());
    }

    #[test]
    fn a_slot_that_was_never_stamped_does_not_count() {
        // A frame the queue refused gets no stamp: a full queue is no missing completion.
        let mut w = TxWatch::<256>::new();
        assert_eq!(run(&mut w, 0, 60 * S, policy(0)), None);
        assert!(!w.done(3));
        assert!(!w.done(9_999), "a slot out of the table");
        assert_eq!(w.seen(), 0);
    }

    #[test]
    fn one_stuck_frame_and_no_completion_at_all_resets_after_two_timeouts() {
        let mut w = TxWatch::<256>::new();
        w.sent(5, 0);
        let at = run(&mut w, 0, 30 * S, policy(128)).expect("a reset by the stall");
        // Counted missing at about 5 s (within the cover of the table), reset a timeout later.
        assert!((10 * S..=10 * S + 5 * CHECK_NS).contains(&at), "{at}");
        assert_eq!(w.seen(), 1);
    }

    #[test]
    fn one_stuck_frame_while_other_completions_arrive_causes_no_reset() {
        let mut w = TxWatch::<256>::new();
        w.sent(5, 0);
        let mut t = 0;
        let mut next = 10;
        while t <= 40 * S {
            // Another frame goes and completes every 100 ms.
            w.sent(next, t);
            w.done(next);
            next = 10 + (next + 1) % 200;
            assert!(!w.check(t, true, policy(128)).reset, "at {t}");
            t += CHECK_NS;
        }
        assert_eq!(w.seen(), 1);
        assert_eq!(w.outstanding(), 1);
    }

    #[test]
    fn a_request_that_nothing_answered_is_made_again_after_ten_checks() {
        let mut w = TxWatch::<256>::new();
        for i in 0..5 {
            w.sent(i, 0);
        }
        let at = run(&mut w, 5 * S, 20 * S, policy(4)).expect("a reset");
        let again = run(&mut w, at + CHECK_NS, at + 20 * S, policy(4)).expect("asked again");
        assert_eq!(again - at, REARM_CHECKS as u64 * CHECK_NS);
    }

    #[test]
    fn a_restamp_makes_the_frames_young_and_counts_nothing() {
        let mut w = TxWatch::<256>::new();
        for i in 0..10 {
            w.sent(i, 0);
        }
        w.restamp(100 * S);
        assert_eq!(run(&mut w, 100 * S, 104 * S, policy(0)), None);
        assert_eq!(w.seen(), 0);
        assert!(run(&mut w, 104 * S, 130 * S, policy(0)).is_some());
    }
}
