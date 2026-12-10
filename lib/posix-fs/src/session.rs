// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The decisions of the client side of a restart of a service that need no kernel: when a call
//! looks at its session before a pass, how long the wait for a new root lasts and when it began.
//! The clients in `posix-abi` (`data.rs`, `layer.rs`) take them from here, so that host tests
//! drive them through passes that the guest cannot time exactly.

/// The look at the session before each pass of a call (`stale_for_change`). A request that
/// changes is not sent on a session that is dead already, so the look is made on every pass: a
/// pass that came after a pause (BUSY, COPYING, NOT_BOUND) may have found the session dead since
/// the last one. A request that carries a description of the session is no such request: the new
/// instance answers it STALE (EIO), and a wait for its root would only delay that answer.
#[derive(Debug)]
pub struct Sweep {
    take: bool,
    carries_description: bool,
    passes: u32,
}

impl Sweep {
    /// `take` is true for a call that takes a session; `carries_description` is true for a request
    /// that names a description of the session (`proto_data::carries_description`).
    pub const fn new(take: bool, carries_description: bool) -> Sweep {
        Sweep {
            take,
            carries_description,
            passes: 0,
        }
    }

    /// Whether the pass that begins now looks at the session.
    pub fn due(&mut self) -> bool {
        self.passes += 1;
        if cfg!(feature = "break-session-swept-once") && self.passes > 1 {
            return false;
        }
        self.take && (!self.carries_description || cfg!(feature = "break-session-description-look"))
    }
}

/// The nanoseconds that are left of a window of `window` that began at `start`: 0 once it is over.
pub const fn window_left(start: u64, now: u64, window: u64) -> u64 {
    start.saturating_add(window).saturating_sub(now)
}

/// The start of the window for a new root, given the mark of an earlier call (`seen`, 0 for
/// none): the first call that finds the root dead gives `now` (never 0), and every later call
/// the same start, so that a service init marked broken (the process service gives its last,
/// dead root) costs the first call the whole window and the later ones nothing.
pub const fn gone_start(seen: u64, now: u64) -> u64 {
    if seen == 0 || cfg!(feature = "break-gone-since") {
        if now == 0 { 1 } else { now }
    } else {
        seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: u64 = 6_200_000_000;

    /// A model of the passes of a changing call on one session: a pass answers BUSY twice, and the
    /// session dies during the pause before the third. The call must have asked about the session
    /// before each pass that sends, and the pass after the death must see it.
    #[test]
    fn a_changing_call_looks_at_the_session_on_every_pass() {
        let mut sweep = Sweep::new(true, false);
        let mut dead = false;
        let mut sent_on_dead = false;
        let mut looked = 0;
        for pass in 0..3 {
            if pass == 2 {
                dead = true;
            }
            if sweep.due() {
                looked += 1;
                if dead {
                    // The call takes a session of the new instance and goes on.
                    dead = false;
                }
            }
            if dead {
                sent_on_dead = true;
            }
        }
        assert!(!sent_on_dead);
        assert_eq!(looked, 3);
    }

    #[test]
    fn a_request_with_a_description_or_no_session_is_not_looked_at() {
        let mut with = Sweep::new(true, true);
        let mut without = Sweep::new(false, false);
        for _ in 0..3 {
            assert!(!with.due());
            assert!(!without.due());
        }
    }

    #[test]
    fn the_window_of_a_dead_root_runs_from_the_first_call_for_every_call() {
        let mut seen = 0;
        // The first call finds the root dead at 10 s and gets the whole window.
        let first = gone_start(seen, 10_000_000_000);
        seen = first;
        assert_eq!(first, 10_000_000_000);
        assert_eq!(
            window_left(first, 10_000_000_000, WINDOW),
            WINDOW,
            "the first call waits the window"
        );
        // A call at 17 s finds the same dead root: the window is over, no wait.
        let later = gone_start(seen, 17_000_000_000);
        assert_eq!(later, 10_000_000_000);
        assert_eq!(window_left(later, 17_000_000_000, WINDOW), 0);
        // A call inside the window waits only for what is left.
        assert_eq!(
            window_left(later, 12_000_000_000, WINDOW),
            WINDOW - 2_000_000_000
        );
    }

    #[test]
    fn the_mark_is_never_zero() {
        assert_eq!(gone_start(0, 0), 1);
        assert_eq!(window_left(u64::MAX, 5, WINDOW), u64::MAX - 5);
    }
}
