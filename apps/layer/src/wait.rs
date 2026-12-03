// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pauses of the command: the window it waits for a layer service that builds its index
//! (the answer STARTING), the pause between the TAKEs of a long request, and the tries of a
//! request that is answered BUSY.

use crate::{BUSY_PAUSE_MS, BUSY_TRIES};

/// The longest pause between two asks of a service that is starting, in milliseconds.
pub const PAUSE_MAX_MS: u64 = 100;

/// A window of `total_ms` milliseconds spent in pauses that grow from 5 ms to `PAUSE_MAX_MS`, so
/// that a command does not ask a service that is building its index every few milliseconds.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    left_ms: u64,
    next_ms: u64,
}

impl Window {
    pub const fn new(total_ms: u64) -> Window {
        Window {
            left_ms: total_ms,
            next_ms: 5,
        }
    }

    /// The pause before the next ask, or None when the window is spent.
    pub fn pause(&mut self) -> Option<u64> {
        if self.left_ms == 0 {
            return None;
        }
        let ms = self.next_ms.min(self.left_ms);
        self.left_ms -= ms;
        self.next_ms = (self.next_ms * 2).min(PAUSE_MAX_MS);
        Some(ms)
    }
}

/// The pause before the next TAKE of a long request that answered ARMED, after `n` of them: 2 ms
/// growing to 64 ms, so a seal of 40 s is not asked 500 times a second and a Ctrl+C is heard in
/// a fraction of a second.
pub fn poll_ms(n: u32) -> u64 {
    (2u64 << n.min(5)).min(64)
}

/// The tries of a request that is answered BUSY: `BUSY_TRIES` sends, `BUSY_PAUSE_MS` apart.
#[derive(Clone, Copy, Debug)]
pub struct Tries {
    left: u32,
}

impl Tries {
    pub const fn new() -> Tries {
        Tries { left: BUSY_TRIES }
    }

    /// The pause before the next send, or None when `BUSY_TRIES` sends were made.
    pub fn again(&mut self) -> Option<u64> {
        self.left = self.left.saturating_sub(1);
        (self.left > 0).then_some(BUSY_PAUSE_MS)
    }
}

impl Default for Tries {
    fn default() -> Self {
        Tries::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::STARTING_WINDOW_MS;

    #[test]
    fn the_window_is_spent_in_growing_pauses() {
        let mut w = Window::new(STARTING_WINDOW_MS);
        let mut total = 0;
        let mut first = alloc::vec::Vec::new();
        while let Some(ms) = w.pause() {
            if first.len() < 8 {
                first.push(ms);
            }
            total += ms;
        }
        assert_eq!(first, [5, 10, 20, 40, 80, 100, 100, 100]);
        assert_eq!(total, STARTING_WINDOW_MS);
        assert_eq!(w.pause(), None);
        assert_eq!(Window::new(0).pause(), None);
        // The last pause is cut to what is left.
        let mut w = Window::new(12);
        assert_eq!((w.pause(), w.pause(), w.pause()), (Some(5), Some(7), None));
    }

    #[test]
    fn the_polls_grow_to_64_ms() {
        let all: alloc::vec::Vec<u64> = (0..8).map(poll_ms).collect();
        assert_eq!(all, [2, 4, 8, 16, 32, 64, 64, 64]);
    }

    #[test]
    fn busy_is_tried_ten_times_a_second_apart() {
        let mut t = Tries::new();
        let mut pauses = 0;
        while t.again().is_some() {
            pauses += 1;
        }
        // Ten sends, nine pauses between them.
        assert_eq!(pauses, 9);
        assert_eq!(BUSY_TRIES, 10);
        assert_eq!(BUSY_PAUSE_MS, 1_000);
        assert_eq!(t.again(), None);
    }
}
