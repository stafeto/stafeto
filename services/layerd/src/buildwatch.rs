// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The watch of the build of the index (#675). The service says READY to init before the build, so
//! the start deadline of init no longer covers it, and the heartbeat is answered by the loop whatever
//! the build does. A build that never ends (a step that is lost, an order that never comes back from
//! the data thread) would leave every program that waits for READY waiting for ever, with no window
//! of its own. The watch notices it: while the index is built, a step that made progress is
//! recorded, and when none has for `STALL_NS` the service ends (init starts a new instance).

/// The longest the build may go on with no step that made progress: 60 s. The steps of a build are
/// microseconds to milliseconds long, and the longest gap between two measured on the slowest path
/// (no CPU 1, 8,192 names in 53 s in all) is a few seconds (3.6 s at most in the probes, the first step waiting for the data file service).
pub const STALL_NS: u64 = 60_000_000_000;

/// The exit code of the instance that ends itself on a stalled build: init's table marks the service
/// broken after three of them in a row (`broken_after` of its record).
pub const STALL_EXIT_CODE: u64 = 8;

/// The time the last step made progress, while the index is built.
#[derive(Clone, Copy, Debug, Default)]
pub struct BuildWatch {
    /// The instant of the last step that made progress, or the instant the build began (0: none yet).
    last_ns: u64,
    /// The longest gap between two steps that made progress, for the measure.
    longest_gap_ns: u64,
}

impl BuildWatch {
    pub const fn new() -> BuildWatch {
        BuildWatch {
            last_ns: 0,
            longest_gap_ns: 0,
        }
    }

    /// One look at the service at `now_ns`: `building` says the index is being built, `progressed`
    /// that a step of the build was made since the last look. True when the build has made no
    /// progress for `STALL_NS` and the service must end.
    pub fn look(&mut self, building: bool, progressed: bool, now_ns: u64) -> bool {
        if !building {
            self.last_ns = 0;
            return false;
        }
        if self.last_ns == 0 || progressed {
            if self.last_ns != 0 {
                self.longest_gap_ns = self.longest_gap_ns.max(now_ns.saturating_sub(self.last_ns));
            }
            self.last_ns = now_ns;
            return false;
        }
        !cfg!(feature = "break-layerd-build-stall-unwatched")
            && now_ns.saturating_sub(self.last_ns) >= STALL_NS
    }

    /// The longest gap between two steps that made progress, in ns.
    pub fn longest_gap_ns(&self) -> u64 {
        self.longest_gap_ns
    }
}
