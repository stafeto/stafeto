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

/// How long a read request is sent again to the next instance after its session closed: from the
/// first close of the call, the window of the busy service (6.2 s). The pauses of init between
/// instances grow 100, 200, 400, 800 ms, and the wait for the root of the next instance is the
/// call's own (`NO_ROOT_TRIES`).
pub const RESEND_WINDOW_NS: u64 = 6_200_000_000;

/// The session of a read request closed at `now` (the service went): `first_closed_at` is the time
/// of the first close of this call (None for the first). The answer is the time the window counts
/// from, when the request is sent again to the next instance, and None when the window is spent: the
/// call ends with EIO. A request that changes is never sent again (the caller decides that).
pub const fn resend_after_closed(first_closed_at: Option<u64>, now: u64) -> Option<u64> {
    match first_closed_at {
        None => Some(now),
        // The break: the one resend of the first version, whatever time is left.
        Some(_) if cfg!(feature = "break-posix-one-resend") => None,
        Some(first) => {
            if window_left(first, now, RESEND_WINDOW_NS) == 0 {
                None
            } else {
                Some(first)
            }
        }
    }
}

/// What ends the pause before a request is sent again: a handler without SA_RESTART ran (the pause
/// ended with EINTR) and the call ends with it, unless the operation has no EINTR in POSIX (`firm`,
/// the pause goes to its end).
pub const fn resend_pause_ends_call(pause: Result<(), i32>) -> Option<i32> {
    match pause {
        Ok(()) => None,
        Err(errno) => Some(errno),
    }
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

    /// A read request whose session closed again and again (instances that end at their first
    /// request) is sent on to each new instance while the window of its first close lasts, and
    /// ends with EIO once it is spent.
    #[test]
    #[cfg(not(feature = "break-posix-one-resend"))]
    fn a_read_request_is_sent_again_until_the_window_of_its_first_close_is_spent() {
        // The first close starts the window.
        assert_eq!(resend_after_closed(None, 1_000), Some(1_000));
        // The closes after it, 100, 300, 700 and 1,500 ms later (init's pauses): sent again.
        let first = 1_000;
        for later in [100u64, 300, 700, 1_500, 6_199] {
            assert_eq!(
                resend_after_closed(Some(first), first + later * 1_000_000),
                Some(first),
                "{later} ms"
            );
        }
        // Spent at the end of the window and after it.
        assert_eq!(
            resend_after_closed(Some(first), first + RESEND_WINDOW_NS),
            None
        );
        assert_eq!(
            resend_after_closed(Some(first), first + RESEND_WINDOW_NS + 5_000_000_000),
            None
        );
        // A clock that stands still, or went back, does not spend it.
        assert_eq!(resend_after_closed(Some(first), 0), Some(first));
    }

    /// The signal case: the pause before a resend that a handler without SA_RESTART ended carries
    /// its errno to the call (EINTR); a pause that ran to its end sends the request again.
    #[test]
    fn a_signal_in_the_pause_before_a_resend_ends_the_call_with_its_errno() {
        assert_eq!(resend_pause_ends_call(Ok(())), None);
        assert_eq!(resend_pause_ends_call(Err(4)), Some(4));
    }

    /// The first version sent a read request again once: the second close of a call is its end
    /// (the break `break-posix-one-resend` of the row `diechain`).
    #[test]
    #[cfg(feature = "break-posix-one-resend")]
    fn the_one_shot_resend_ends_the_call_at_its_second_close() {
        assert_eq!(resend_after_closed(None, 5), Some(5));
        assert_eq!(resend_after_closed(Some(5), 6), None);
    }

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
