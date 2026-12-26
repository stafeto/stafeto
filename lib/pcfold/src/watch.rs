// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! When the program of the `OBJ` counters (`tests/obj-watch`) starts and ends a window of the
//! count: it looks at the busy percent of its CPU once a step, and a window holds steps of load
//! alone, so that its numbers belong to one kind of load.

/// The busy percent of the CPU above which a step counts as load: the machine at rest is under
/// 1 %, and CPU 0 under half of the load of a server whose switch costs little is near 10 %.
pub const BUSY_PERCENT: u64 = 4;
/// The steps of load that start the first window: a load that has settled.
pub const WARM_STEPS: u32 = 2;
/// The steps of a window.
pub const WINDOW_STEPS: u32 = 10;

/// What a step asks of the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Nothing.
    None,
    /// Start the count of a window.
    Begin,
    /// The load ended inside a window: its count is of no use.
    Drop,
    /// The window is full: print it and start the next.
    Report,
}

/// The state between steps.
#[derive(Debug, Default)]
pub struct Watch {
    loaded: u32,
    in_window: bool,
}

impl Watch {
    pub const fn new() -> Self {
        Self {
            loaded: 0,
            in_window: false,
        }
    }

    /// One step in which the CPU was busy `busy` percent of the time.
    pub fn step(&mut self, busy: u64) -> Step {
        if busy <= BUSY_PERCENT {
            let was = self.in_window;
            *self = Self::new();
            return if was { Step::Drop } else { Step::None };
        }
        self.loaded += 1;
        if !self.in_window {
            if self.loaded < WARM_STEPS {
                return Step::None;
            }
            self.in_window = true;
            self.loaded = 0;
            return Step::Begin;
        }
        if self.loaded < WINDOW_STEPS {
            return Step::None;
        }
        self.loaded = 0;
        Step::Report
    }
}

/// The busy percent of a step of `elapsed` ticks in which the CPU slept `idle` ticks.
pub fn busy_percent(idle: u64, elapsed: u64) -> u64 {
    if elapsed == 0 {
        return 0;
    }
    100 - (idle.min(elapsed) * 100 / elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn run(busy: &[u64]) -> Vec<(usize, Step)> {
        let mut watch = Watch::new();
        busy.iter()
            .enumerate()
            .filter_map(|(i, &b)| {
                let s = watch.step(b);
                (s != Step::None).then_some((i, s))
            })
            .collect()
    }

    #[test]
    fn a_window_holds_steps_of_load_alone() {
        assert_eq!(run(&[0, 1, 4, 0, 3]), []);
        // 8 % of a CPU is a load.
        assert_eq!(run(&[8, 8]), [(1, Step::Begin)]);
        // One busy step starts nothing.
        assert_eq!(run(&[90, 0, 90, 0]), []);
        // Two begin; ten more fill the window, and the next one follows at once.
        let mut steps = std::vec![90; 2 + 2 * WINDOW_STEPS as usize];
        assert_eq!(
            run(&steps),
            [(1, Step::Begin), (11, Step::Report), (21, Step::Report)]
        );
        // A load that ends inside a window drops it, and the warm-up starts over.
        steps.truncate(5);
        steps.extend([3, 90, 90]);
        assert_eq!(
            run(&steps),
            [(1, Step::Begin), (5, Step::Drop), (7, Step::Begin)]
        );
    }

    #[test]
    fn the_busy_percent_is_what_the_cpu_did_not_sleep() {
        assert_eq!(busy_percent(0, 100), 100);
        assert_eq!(busy_percent(100, 100), 0);
        assert_eq!(busy_percent(250, 100), 0);
        assert_eq!(busy_percent(75, 100), 25);
        assert_eq!(busy_percent(1, 0), 0);
    }
}
