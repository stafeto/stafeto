// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The window of a renewal of the neighbour entries, for the measurement of the response (the
//! feature `switch-response`, issue 1310). A renewal wakes the switch for the request and for the
//! reply beside the consumers' steps, and the thread's budget may run out inside it. A budget
//! already split into two pieces runs out once for each, so one shortage can count twice. The
//! stack opens a window with the kernel's count of overruns before it sends the requests, the
//! switch adds the own time of each step while it is open and closes it with the count of its
//! first step `SETTLE_NS` later; the report of a phase closes a window still open. The rest phases
//! then tell the overruns of a renewal from any other and bound the work of its window.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// From a request for a report to the renewal it places.
pub const AFTER_REPORT_NS: u64 = 5_000_000_000;
/// From the requests of a renewal to the step that closes its window.
pub const SETTLE_NS: u64 = 5_000_000;

/// What the windows of the renewals held since the last `take`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    pub renewals: u32,
    /// The overruns of the thread's budget.
    pub spent: u64,
    /// The length of the windows.
    pub length_ns: u64,
    /// The own time of the switch's steps in them, ticks of the counter.
    pub own_ticks: u64,
}

/// The renewals since the last report and what their windows hold.
pub struct Window {
    /// The earliest time a step closes the window; 0 while it is closed.
    due: AtomicU64,
    before: AtomicU64,
    renewals: AtomicU32,
    spent: AtomicU64,
    opened: AtomicU64,
    length: AtomicU64,
    own: AtomicU64,
}

impl Window {
    pub const fn new() -> Window {
        Window {
            due: AtomicU64::new(0),
            before: AtomicU64::new(0),
            renewals: AtomicU32::new(0),
            spent: AtomicU64::new(0),
            opened: AtomicU64::new(0),
            length: AtomicU64::new(0),
            own: AtomicU64::new(0),
        }
    }

    /// The requests of a renewal go out at `now`, after `overruns` overruns. A window still open
    /// stays as it is.
    pub fn open(&self, now: u64, overruns: u64) {
        if self.due.load(Ordering::Acquire) != 0 {
            return;
        }
        self.before.store(overruns, Ordering::Relaxed);
        self.opened.store(now, Ordering::Relaxed);
        self.renewals.fetch_add(1, Ordering::Relaxed);
        self.due
            .store(now.saturating_add(SETTLE_NS), Ordering::Release);
    }

    /// Whether a step that ends at `now` closes the window.
    pub fn due(&self, now: u64) -> bool {
        let due = self.due.load(Ordering::Acquire);
        due != 0 && now >= due
    }

    /// The time the window still open began at.
    pub fn opened(&self) -> Option<u64> {
        (self.due.load(Ordering::Acquire) != 0).then(|| self.opened.load(Ordering::Relaxed))
    }

    /// A step of the switch ran `ticks` of its own time: counted while a window is open.
    pub fn ran(&self, ticks: u64) {
        if self.opened().is_some() {
            self.own.fetch_add(ticks, Ordering::Relaxed);
        }
    }

    /// Closes an open window at `now` with `overruns` overruns so far.
    pub fn close(&self, now: u64, overruns: u64) {
        if self.due.swap(0, Ordering::AcqRel) != 0 {
            let held = overruns.wrapping_sub(self.before.load(Ordering::Relaxed));
            self.spent.fetch_add(held, Ordering::Relaxed);
            let length = now.saturating_sub(self.opened.load(Ordering::Relaxed));
            self.length.fetch_add(length, Ordering::Relaxed);
        }
    }

    /// What the windows held since the last call, which clears it.
    pub fn take(&self) -> Held {
        Held {
            renewals: self.renewals.swap(0, Ordering::Relaxed),
            spent: self.spent.swap(0, Ordering::Relaxed),
            length_ns: self.length.swap(0, Ordering::Relaxed),
            own_ticks: self.own.swap(0, Ordering::Relaxed),
        }
    }
}

impl Default for Window {
    fn default() -> Window {
        Window::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_holds_the_overruns_and_the_work_from_the_requests_to_the_closing_step() {
        let w = Window::new();
        assert!(!w.due(u64::MAX));
        w.ran(9);
        w.open(1_000, 7);
        assert!(!w.due(1_000 + SETTLE_NS - 1));
        assert!(w.due(1_000 + SETTLE_NS));
        // A second call for the same round changes nothing.
        w.open(2_000, 8);
        assert_eq!(w.opened(), Some(1_000));
        w.ran(300);
        w.ran(400);
        w.close(6_000, 9);
        assert!(!w.due(u64::MAX));
        // Work and an overrun after the window is closed count outside it.
        w.ran(50);
        w.close(9_000, 20);
        let held = Held {
            renewals: 1,
            spent: 2,
            length_ns: 5_000,
            own_ticks: 700,
        };
        assert_eq!(w.take(), held);
        assert_eq!(w.take(), Held::default());
    }
}
