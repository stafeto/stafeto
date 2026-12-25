// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The window of a renewal of the neighbour entries, for the measurement of the response (the
//! feature `switch-response`, issue 1310). A renewal wakes the switch for the request and for the
//! reply, and the steps of those wakes beside the consumers' may run the thread's budget out once.
//! The stack opens a window with the kernel's count of overruns before it sends the requests, and
//! the switch closes it with the count of its first step `SETTLE_NS` later; the report of a phase
//! closes a window still open. The rest phases then tell an overrun of a renewal from any other.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// From a request for a report to the renewal it places.
pub const AFTER_REPORT_NS: u64 = 5_000_000_000;
/// From the requests of a renewal to the step that closes its window.
pub const SETTLE_NS: u64 = 5_000_000;

/// The renewals since the last report and the overruns their windows hold.
pub struct Window {
    /// The earliest time a step closes the window; 0 while it is closed.
    due: AtomicU64,
    before: AtomicU64,
    renewals: AtomicU32,
    spent: AtomicU64,
}

impl Window {
    pub const fn new() -> Window {
        Window {
            due: AtomicU64::new(0),
            before: AtomicU64::new(0),
            renewals: AtomicU32::new(0),
            spent: AtomicU64::new(0),
        }
    }

    /// The requests of a renewal go out at `now`, after `overruns` overruns. A window still open
    /// stays as it is.
    pub fn open(&self, now: u64, overruns: u64) {
        if self.due.load(Ordering::Acquire) != 0 {
            return;
        }
        self.before.store(overruns, Ordering::Relaxed);
        self.renewals.fetch_add(1, Ordering::Relaxed);
        self.due
            .store(now.saturating_add(SETTLE_NS), Ordering::Release);
    }

    /// Whether a step that ends at `now` closes the window.
    pub fn due(&self, now: u64) -> bool {
        let due = self.due.load(Ordering::Acquire);
        due != 0 && now >= due
    }

    /// Closes an open window with `overruns` overruns so far.
    pub fn close(&self, overruns: u64) {
        if self.due.swap(0, Ordering::AcqRel) != 0 {
            let held = overruns.wrapping_sub(self.before.load(Ordering::Relaxed));
            self.spent.fetch_add(held, Ordering::Relaxed);
        }
    }

    /// The renewals and the overruns of their windows since the last call, which clears both.
    pub fn take(&self) -> (u32, u64) {
        (
            self.renewals.swap(0, Ordering::Relaxed),
            self.spent.swap(0, Ordering::Relaxed),
        )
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
    fn a_window_holds_the_overruns_from_the_requests_to_the_closing_step() {
        let w = Window::new();
        assert!(!w.due(u64::MAX));
        w.open(1_000, 7);
        assert!(!w.due(1_000 + SETTLE_NS - 1));
        assert!(w.due(1_000 + SETTLE_NS));
        // A second call for the same round changes nothing.
        w.open(2_000, 8);
        w.close(8);
        assert!(!w.due(u64::MAX));
        // An overrun after the window is closed counts outside it.
        w.close(20);
        assert_eq!(w.take(), (1, 1));
        assert_eq!(w.take(), (0, 0));
    }
}
