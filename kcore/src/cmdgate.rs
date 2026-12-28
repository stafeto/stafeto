// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! When a CPU serves the commands of other CPUs for processes below the
//! services' levels (spec 8, stafeto#936). While no thread or cleanup at
//! those levels or above runs or is ready, a section of them goes before
//! each choice of a thread. While one does, they wait, and one section goes
//! once in a window of time.

/// The ceiling of a process from which the commands of its threads are served
/// at once: the low level of the services (levels::SERVICE_LOW).
pub const URGENT_CEILING: u8 = 32;

/// The window in which one section of the deferred commands goes.
pub const WINDOW_NS: u64 = 10_000_000;

/// The state of one CPU: the counter at which the next section is due
/// while the commands wait, 0 while none is deferred.
pub struct Gate {
    due: u64,
}

impl Gate {
    pub const fn new() -> Gate {
        Gate { due: 0 }
    }

    /// Whether one section runs now. `waits`: commands wait; `busy`: a thread
    /// or cleanup of the services' levels or above runs or is ready.
    pub fn turn(&mut self, waits: bool, busy: bool, now: u64, window: u64) -> bool {
        if !waits {
            self.due = 0;
            return false;
        }
        if !busy {
            self.due = 0;
            return true;
        }
        if self.due == 0 {
            self.due = now.saturating_add(window);
            return false;
        }
        if now < self.due {
            return false;
        }
        self.due = now.saturating_add(window);
        true
    }

    /// The deadline the timer needs while commands are deferred.
    pub fn due(&self) -> Option<u64> {
        (self.due != 0).then_some(self.due)
    }
}

impl Default for Gate {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: u64 = 100;

    #[test]
    fn idle_levels_serve_at_once() {
        let mut g = Gate::new();
        assert!(g.turn(true, false, 5, W));
        assert!(g.turn(true, false, 6, W));
        assert_eq!(g.due(), None);
    }

    #[test]
    fn busy_levels_get_one_section_a_window() {
        let mut g = Gate::new();
        let served: std::vec::Vec<u64> = (1..=1000)
            .filter(|&now| g.turn(true, true, now, W))
            .collect();
        assert_eq!(served, [101, 201, 301, 401, 501, 601, 701, 801, 901]);
        assert_eq!(g.due(), Some(1001));
    }

    #[test]
    fn an_empty_queue_drops_the_deadline() {
        let mut g = Gate::new();
        assert!(!g.turn(true, true, 5, W));
        assert_eq!(g.due(), Some(105));
        assert!(!g.turn(false, true, 6, W));
        assert_eq!(g.due(), None);
        // The next command waits a whole window.
        assert!(!g.turn(true, true, 50, W));
        assert_eq!(g.due(), Some(150));
    }

    #[test]
    fn a_turn_of_idle_levels_drops_the_deadline() {
        let mut g = Gate::new();
        assert!(!g.turn(true, true, 5, W));
        assert!(g.turn(true, false, 10, W));
        assert_eq!(g.due(), None);
        // Busy again: a whole window.
        assert!(!g.turn(true, true, 400, W));
        assert_eq!(g.due(), Some(500));
    }
}
