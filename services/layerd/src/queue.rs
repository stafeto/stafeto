// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The orders that wait for their turn (stafeto#838). FREEZE, ROLLBACK, REMOVE and SQUASH each hold
//! the lock of the changes, and only one runs at a time. An order that finds the service busy with
//! another order, a seal, a check or a write of COMPOSITION does not get BUSY: the service takes it,
//! answers WAIT with the key of a long operation like any other order, and starts it when its turn
//! comes. Each session has one place in the queue at most and the queue holds `QUEUE_MAX` orders
//! (a second order of a session, or an order that finds the queue full, is BUSY as before). The
//! order that waited longest starts first. A CANCEL takes an order out of the queue (CANCELLED,
//! nothing is done) and a session that goes takes its order with it. The queue lives in memory: a
//! restart of the service drops it, and the client meets the end of its session.

use proto_layer as l;

/// The orders that wait at most.
pub const QUEUE_MAX: usize = 4;

/// An order that waits, with what is needed to start it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Freeze { note: [u8; l::NOTE_MAX], len: u8 },
    Rollback(l::Selector),
    Remove(l::Selector),
    Squash(l::Selector, l::Selector),
}

impl Order {
    /// A FREEZE with the note (at most `NOTE_MAX` bytes; longer is cut, the service refuses it
    /// when the order starts).
    pub fn freeze(note: &[u8]) -> Order {
        let mut text = [0; l::NOTE_MAX];
        let len = note.len().min(l::NOTE_MAX);
        text[..len].copy_from_slice(&note[..len]);
        Order::Freeze {
            note: text,
            len: len as u8,
        }
    }
}

/// An order with the session and the key of its long operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    pub label: u64,
    pub key: u64,
    pub order: Order,
}

/// Why an order was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The queue holds `QUEUE_MAX` orders.
    Full,
    /// The session has an order in the queue already.
    Session,
}

pub struct Queue {
    items: [Option<Waiting>; QUEUE_MAX],
}

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

impl Queue {
    pub const fn new() -> Queue {
        Queue {
            items: [None; QUEUE_MAX],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.items[0].is_none()
    }

    pub fn len(&self) -> usize {
        self.items.iter().flatten().count()
    }

    /// Puts an order at the end.
    pub fn push(&mut self, label: u64, key: u64, order: Order) -> Result<(), Refused> {
        if self.items.iter().flatten().any(|w| w.label == label) {
            return Err(Refused::Session);
        }
        let place = self.len();
        if place == QUEUE_MAX {
            return Err(Refused::Full);
        }
        self.items[place] = Some(Waiting { label, key, order });
        Ok(())
    }

    /// The order that waited longest.
    pub fn front(&self) -> Option<Waiting> {
        self.items[0]
    }

    /// Takes the first order out.
    pub fn pop(&mut self) -> Option<Waiting> {
        let first = self.items[0].take();
        self.items.rotate_left(1);
        first
    }

    /// Takes the order `key` of the session `label` out; false when it is not in the queue.
    pub fn cancel(&mut self, label: u64, key: u64) -> bool {
        self.remove_where(|w| w.label == label && w.key == key)
    }

    /// Takes the order of a session that went out.
    pub fn drop_label(&mut self, label: u64) -> bool {
        self.remove_where(|w| w.label == label)
    }

    fn remove_where(&mut self, hit: impl Fn(&Waiting) -> bool) -> bool {
        let Some(at) = self.items.iter().position(|w| w.as_ref().is_some_and(&hit)) else {
            return false;
        };
        self.items[at] = None;
        self.items[at..].rotate_left(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rollback(n: u32) -> Order {
        Order::Rollback(l::Selector::Number(n))
    }

    #[test]
    fn orders_start_in_the_order_they_came() {
        let mut q = Queue::new();
        assert!(q.is_empty());
        for label in 1..=4 {
            assert_eq!(q.push(label, label * 10, rollback(label as u32)), Ok(()));
        }
        assert_eq!(q.len(), QUEUE_MAX);
        for label in 1..=4 {
            let w = q.pop().expect("an order");
            assert_eq!((w.label, w.key), (label, label * 10));
        }
        assert!(q.is_empty());
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn a_second_order_of_a_session_and_a_full_queue_are_refused() {
        let mut q = Queue::new();
        assert_eq!(q.push(1, 1, rollback(1)), Ok(()));
        assert_eq!(q.push(1, 2, Order::freeze(b"x")), Err(Refused::Session));
        for label in 2..=4 {
            assert_eq!(q.push(label, 1, rollback(1)), Ok(()));
        }
        assert_eq!(q.push(5, 1, rollback(1)), Err(Refused::Full));
        // The refusals changed nothing.
        assert_eq!(q.len(), QUEUE_MAX);
        assert_eq!(q.front().map(|w| w.label), Some(1));
    }

    #[test]
    fn a_cancel_takes_one_order_out_and_the_rest_keep_their_turns() {
        let mut q = Queue::new();
        for label in 1..=3 {
            q.push(label, label, rollback(1)).unwrap();
        }
        assert!(!q.cancel(2, 99), "another key");
        assert!(!q.cancel(9, 9), "another session");
        assert!(q.cancel(2, 2));
        assert!(!q.cancel(2, 2), "gone already");
        assert_eq!(q.pop().map(|w| w.label), Some(1));
        assert_eq!(q.pop().map(|w| w.label), Some(3));
        assert!(q.is_empty());
    }

    #[test]
    fn a_session_that_goes_takes_its_order_with_it() {
        let mut q = Queue::new();
        q.push(1, 1, rollback(1)).unwrap();
        q.push(2, 2, rollback(2)).unwrap();
        assert!(q.drop_label(1));
        assert!(!q.drop_label(1));
        assert_eq!(q.front().map(|w| w.label), Some(2));
        // The place is free for the session again.
        assert_eq!(q.push(1, 3, rollback(3)), Ok(()));
    }

    #[test]
    fn a_note_longer_than_the_limit_is_cut_and_a_short_one_kept() {
        let long = [b'a'; l::NOTE_MAX + 10];
        let Order::Freeze { note, len } = Order::freeze(&long) else {
            panic!("a freeze");
        };
        assert_eq!(usize::from(len), l::NOTE_MAX);
        assert!(note.iter().all(|&b| b == b'a'));
        let Order::Freeze { note, len } = Order::freeze(b"hello") else {
            panic!("a freeze");
        };
        assert_eq!(&note[..usize::from(len)], b"hello");
    }
}
