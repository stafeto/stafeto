// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The events of the focus (spec 3, 3.6): a ring of RING events. When it
//! is full the oldest goes and the ring remembers that something was lost,
//! which the next read reports once. Movements (`EV_REL`) that follow one
//! another add up on their axes, and a movement never takes the place of
//! another event, so a pointer in motion keeps the keys. Apart from the
//! device and the calls, tested on the host.

use proto_input::{EV_REL, Event, RING};

/// The ring: the events from `head`, `len` of them, and whether any went.
#[derive(Debug)]
pub struct Ring {
    events: [Event; RING],
    head: usize,
    len: usize,
    lost: bool,
}

impl Default for Ring {
    fn default() -> Ring {
        Ring::new()
    }
}

impl Ring {
    pub const fn new() -> Ring {
        Ring {
            events: [Event {
                kind: 0,
                code: 0,
                value: 0,
            }; RING],
            head: 0,
            len: 0,
            lost: false,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the next read carries LOST.
    pub const fn lost(&self) -> bool {
        self.lost
    }

    /// The places still free.
    pub const fn room(&self) -> usize {
        RING - self.len
    }

    /// Says that something was lost before it reached the ring.
    pub fn mark_lost(&mut self) {
        self.lost = true;
    }

    /// Adds a movement to the one of its axis among the movements at the end.
    fn merge(&mut self, event: Event) -> bool {
        if cfg!(feature = "break-rel-unmerged") {
            return false;
        }
        for back in 1..=self.len {
            let held = &mut self.events[(self.head + self.len - back) % RING];
            if held.kind != EV_REL {
                break;
            }
            if held.code == event.code {
                held.value = held.value.saturating_add(event.value);
                return true;
            }
        }
        false
    }

    /// Appends `event`; a full ring drops its oldest first and sets LOST. A
    /// movement adds to the movements at the end, and a full ring drops it
    /// and keeps the older events.
    pub fn push(&mut self, event: Event) {
        if event.kind == EV_REL {
            if self.merge(event) {
                return;
            }
            if self.len == RING && !cfg!(feature = "break-rel-evicts") {
                self.lost = true;
                return;
            }
        }
        if self.len == RING {
            self.head = (self.head + 1) % RING;
            self.len -= 1;
            self.lost = true;
        }
        self.events[(self.head + self.len) % RING] = event;
        self.len += 1;
    }

    /// Takes up to `out.len()` of the oldest events into `out`; the count
    /// and whether LOST was set, which the call clears.
    pub fn take(&mut self, out: &mut [Event]) -> (usize, bool) {
        let n = out.len().min(self.len);
        for slot in out.iter_mut().take(n) {
            *slot = self.events[self.head];
            self.head = (self.head + 1) % RING;
        }
        self.len -= n;
        (n, core::mem::take(&mut self.lost))
    }

    /// Forgets everything: a new focus starts with no events and no LOST.
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.lost = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(code: u16) -> Event {
        Event::key(code, true)
    }

    #[test]
    fn events_come_out_in_order() {
        let mut ring = Ring::new();
        for c in 1..=5 {
            ring.push(press(c));
        }
        let mut out = [Event::default(); 3];
        assert_eq!(ring.take(&mut out), (3, false));
        assert_eq!(out.map(|e| e.code), [1, 2, 3]);
        assert_eq!(ring.len(), 2);
        let mut out = [Event::default(); 8];
        assert_eq!(ring.take(&mut out), (2, false));
        assert_eq!(out[..2].iter().map(|e| e.code).collect::<Vec<_>>(), [4, 5]);
        assert!(ring.is_empty());
        assert_eq!(ring.take(&mut out), (0, false));
    }

    #[test]
    fn a_full_ring_holds_64_and_loses_nothing_until_the_65th() {
        let mut ring = Ring::new();
        for c in 0..RING as u16 {
            ring.push(press(c));
        }
        assert_eq!(ring.len(), RING);
        assert!(!ring.lost());
        ring.push(press(1000));
        assert_eq!(ring.len(), RING);
        assert!(ring.lost());
    }

    #[test]
    fn the_oldest_goes_and_lost_comes_once() {
        let mut ring = Ring::new();
        for c in 0..80u16 {
            ring.push(press(c));
        }
        let mut out = [Event::default(); RING];
        assert_eq!(ring.take(&mut out), (RING, true));
        // 80 pressed, the first 16 dropped.
        assert_eq!(out[0].code, 16);
        assert_eq!(out[RING - 1].code, 79);
        ring.push(press(7));
        let mut out = [Event::default(); 1];
        assert_eq!(ring.take(&mut out), (1, false));
    }

    #[test]
    fn lost_waits_for_a_read_even_when_the_read_is_short() {
        let mut ring = Ring::new();
        for c in 0..70u16 {
            ring.push(press(c));
        }
        let mut one = [Event::default(); 1];
        assert_eq!(ring.take(&mut one), (1, true));
        assert_eq!(ring.take(&mut one), (1, false));
    }

    #[test]
    fn the_ring_wraps_around() {
        let mut ring = Ring::new();
        let mut out = [Event::default(); 1];
        // Three in flight, 200 rounds: the head passes the end of the
        // array more than once, in order and with nothing lost.
        for c in 0..3u16 {
            ring.push(press(c));
        }
        for round in 0..200u16 {
            ring.push(press(round + 3));
            assert_eq!(ring.take(&mut out), (1, false));
            assert_eq!(out[0].code, round);
        }
        assert_eq!(ring.len(), 3);
    }

    #[test]
    fn clear_forgets_the_events_and_the_loss() {
        let mut ring = Ring::new();
        for c in 0..100u16 {
            ring.push(press(c));
        }
        ring.clear();
        assert!(ring.is_empty() && !ring.lost());
        let mut out = [Event::default(); 4];
        assert_eq!(ring.take(&mut out), (0, false));
        ring.push(press(9));
        assert_eq!(ring.take(&mut out), (1, false));
        assert_eq!(out[0].code, 9);
    }

    fn moved(code: u16, value: i32) -> Event {
        Event {
            kind: EV_REL,
            code,
            value,
        }
    }

    #[test]
    fn movements_that_follow_one_another_add_up() {
        let mut ring = Ring::new();
        ring.push(press(30));
        for _ in 0..200 {
            ring.push(moved(0, 3));
            ring.push(moved(1, -2));
        }
        let mut out = [Event::default(); 8];
        assert_eq!(
            ring.take(&mut out),
            (3, false),
            "movements take one place an axis"
        );
        assert_eq!(out[..3], [press(30), moved(0, 600), moved(1, -400)]);
        // A key between two movements keeps them apart.
        ring.push(moved(0, 1));
        ring.push(press(31));
        ring.push(moved(0, i32::MAX));
        ring.push(moved(0, i32::MAX));
        assert_eq!(ring.take(&mut out), (3, false));
        assert_eq!(out[2], moved(0, i32::MAX));
    }

    #[test]
    fn a_movement_never_takes_the_place_of_a_key() {
        let mut ring = Ring::new();
        for c in 0..RING as u16 {
            ring.push(press(c));
        }
        ring.push(moved(0, 5));
        let mut out = [Event::default(); RING];
        assert_eq!(ring.take(&mut out), (RING, true));
        assert_eq!(out[0], press(0), "a movement pushed a key out");
    }

    #[test]
    fn a_take_of_no_room_still_reports_the_loss() {
        let mut ring = Ring::new();
        for c in 0..70u16 {
            ring.push(press(c));
        }
        assert_eq!(ring.take(&mut []), (0, true));
    }
}
