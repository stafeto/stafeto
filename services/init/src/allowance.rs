// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The allowance of requests to init (stafeto#1633): each record of the table has `BURST`
//! requests that init takes at once and then `RATE` a second. A request past that waits in the
//! queue of its record, and init answers it in a later period: `PORTION` of them at most for a
//! record every `PERIOD_NS`, as far as its allowance reaches. A record's requests never take
//! another's allowance, and the count of a record stays across its instances. The accounting is
//! pure, over the item that waits (init's is the right to reply and the status of the reply), so
//! that the host tests it.

use core::mem::MaybeUninit;

/// The requests a record sends at once.
pub const BURST: u64 = if cfg!(feature = "break-init-allowance-four") {
    4
} else {
    32
};
/// The requests a record sends a second after its burst.
pub const RATE: u64 = 320;
/// The time one request of the allowance takes to come back.
const EACH_NS: u64 = 1_000_000_000 / RATE;
/// The replies of a record that go in one period at most.
pub const PORTION: usize = 8;
/// From one release of the waiting replies to the next: `PORTION` requests of the rate.
pub const PERIOD_NS: u64 = PORTION as u64 * EACH_NS;

/// No place. A link is a place plus one, so that all of an empty pool is zero bytes and the
/// whole of it lies in `.bss` of init's image.
const END: u16 = 0;

#[derive(Clone, Copy)]
struct Queue {
    /// The time at which the allowance of the record is whole again.
    full_at: u64,
    head: u16,
    tail: u16,
}

/// The allowances of `R` records and the `P` places the waiting items share.
pub struct Allowances<T, const R: usize, const P: usize> {
    queues: [Queue; R],
    /// The items of the places: a place in a queue holds one, and no other place does.
    items: [MaybeUninit<T>; P],
    /// The place after each, in its queue or among the free ones.
    next: [u16; P],
    /// The first free place, a list through `next`.
    free: u16,
    /// The places never used yet begin here.
    unused: u16,
    waiting: usize,
}

impl<T, const R: usize, const P: usize> Allowances<T, R, P> {
    pub const fn new() -> Self {
        assert!(P < u16::MAX as usize);
        Self {
            queues: [Queue {
                full_at: 0,
                head: END,
                tail: END,
            }; R],
            items: [const { MaybeUninit::uninit() }; P],
            next: [END; P],
            free: END,
            unused: 0,
            waiting: 0,
        }
    }

    /// Whether any item waits.
    pub fn waiting(&self) -> bool {
        self.waiting != 0
    }

    /// Whether the record still has a request of its allowance at `now`.
    fn has(&self, record: usize, now: u64) -> bool {
        let ahead = self.queues[record].full_at.saturating_sub(now);
        ahead <= (BURST - 1) * EACH_NS
    }

    fn spend(&mut self, record: usize, now: u64) {
        let queue = &mut self.queues[record];
        queue.full_at = queue.full_at.max(now) + EACH_NS;
    }

    /// Takes one request of the allowance of `record` for a request that is answered at once;
    /// false when the record has none left or has requests that wait, which go first.
    pub fn admit(&mut self, record: usize, now: u64) -> bool {
        if self.queues[record].head != END || !self.has(record, now) {
            return false;
        }
        self.spend(record, now);
        true
    }

    /// Puts `item` at the end of the queue of `record`. With every place taken, the oldest of
    /// the record's own items leaves to make room and comes back, to be refused at once; a
    /// record with none gets `item` itself back.
    #[must_use]
    pub fn hold(&mut self, record: usize, item: T) -> Option<T> {
        let (at, out) = match self.take_place() {
            Some(at) => (at, None),
            None => match self.pop(record) {
                Some(old) => match self.take_place() {
                    Some(at) => (at, Some(old)),
                    None => return Some(old),
                },
                None => return Some(item),
            },
        };
        self.items[place(at)].write(item);
        self.next[place(at)] = END;
        match self.queues[record].tail {
            END => self.queues[record].head = at,
            tail => self.next[place(tail)] = at,
        }
        self.queues[record].tail = at;
        self.waiting += 1;
        out
    }

    /// The link of a place for a new item.
    fn take_place(&mut self) -> Option<u16> {
        match self.free {
            END if usize::from(self.unused) < P => {
                self.unused += 1;
                Some(self.unused)
            }
            END => None,
            at => {
                self.free = self.next[place(at)];
                Some(at)
            }
        }
    }

    /// Takes the item at `at` out of the queue of `record`, `before` the link ahead of it, and
    /// frees its place.
    fn unlink(&mut self, record: usize, before: u16, at: u16) -> T {
        let next = self.next[place(at)];
        match before {
            END => self.queues[record].head = next,
            before => self.next[place(before)] = next,
        }
        if next == END {
            self.queues[record].tail = before;
        }
        self.next[place(at)] = self.free;
        self.free = at;
        self.waiting -= 1;
        // SAFETY: `at` was in a queue, so `hold` wrote its item and nothing read it since: the
        // place leaves the queue here, once.
        unsafe { self.items[place(at)].assume_init_read() }
    }

    /// The oldest item of `record`, which leaves its queue.
    fn pop(&mut self, record: usize) -> Option<T> {
        match self.queues[record].head {
            END => None,
            at => Some(self.unlink(record, END, at)),
        }
    }

    /// A period came at `now`: gives `answer` the oldest items of each record, `PORTION` of a
    /// record at most and no more than its allowance has.
    pub fn release(&mut self, now: u64, mut answer: impl FnMut(T)) {
        for record in 0..R {
            let most = if cfg!(feature = "break-init-release-all") {
                usize::MAX
            } else {
                PORTION
            };
            for _ in 0..most {
                if !cfg!(feature = "break-init-release-all") && !self.has(record, now) {
                    break;
                }
                let Some(item) = self.pop(record) else {
                    break;
                };
                self.spend(record, now);
                answer(item);
            }
        }
    }

    /// Takes out every waiting item that `gone` names, in order, and gives each to `drop_it`:
    /// those of a client that went.
    pub fn remove(&mut self, gone: impl Fn(&T) -> bool, mut drop_it: impl FnMut(T)) {
        if self.waiting == 0 {
            return;
        }
        for record in 0..R {
            let mut at = self.queues[record].head;
            let mut before = END;
            while at != END {
                let next = self.next[place(at)];
                // SAFETY: a place in a queue holds its item.
                if gone(unsafe { self.items[place(at)].assume_init_ref() }) {
                    drop_it(self.unlink(record, before, at));
                } else {
                    before = at;
                }
                at = next;
            }
        }
    }
}

/// The place a link names.
fn place(link: u16) -> usize {
    usize::from(link - 1)
}

impl<T, const R: usize, const P: usize> Default for Allowances<T, R, P> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Small = Allowances<u32, 3, 40>;

    fn released(a: &mut Small, now: u64) -> Vec<u32> {
        let mut out = Vec::new();
        a.release(now, |i| out.push(i));
        out
    }

    #[test]
    fn a_record_has_its_burst_and_then_the_rate() {
        let mut a = Small::new();
        let now = 1_000_000_000;
        assert_eq!((0..100).filter(|_| a.admit(0, now)).count(), 32);
        // Each record its own.
        assert_eq!((0..100).filter(|_| a.admit(1, now)).count(), 32);
        // One request comes back every 3.125 ms.
        assert!(!a.admit(0, now + EACH_NS - 1));
        assert!(a.admit(0, now + EACH_NS));
        assert!(!a.admit(0, now + EACH_NS));
        // A second later the burst is whole, and no more than the burst.
        let later = now + 1_000_000_000;
        assert_eq!((0..100).filter(|_| a.admit(0, later)).count(), 32);
    }

    #[test]
    fn a_steady_client_within_the_rate_is_never_held() {
        let mut a = Small::new();
        assert!((0..10_000).all(|i| a.admit(0, i * EACH_NS)));
    }

    #[test]
    fn the_waiting_go_in_order_a_portion_a_period() {
        let mut a = Small::new();
        let now = 1_000_000_000;
        while a.admit(0, now) {}
        for i in 0..20 {
            assert_eq!(a.hold(0, i), None);
        }
        assert!(a.waiting());
        assert_eq!(
            released(&mut a, now + PERIOD_NS),
            (0..8).collect::<Vec<_>>()
        );
        // A request that comes while others wait goes behind them.
        assert!(!a.admit(0, now + 10 * PERIOD_NS));
        assert_eq!(a.hold(0, 20), None);
        assert_eq!(
            released(&mut a, now + 2 * PERIOD_NS),
            (8..16).collect::<Vec<_>>()
        );
        assert_eq!(
            released(&mut a, now + 3 * PERIOD_NS),
            (16..21).collect::<Vec<_>>()
        );
        assert!(!a.waiting());
    }

    #[test]
    fn a_period_releases_no_more_than_the_allowance_has() {
        let mut a = Small::new();
        let now = 1_000_000_000;
        while a.admit(0, now) {}
        for i in 0..20 {
            assert_eq!(a.hold(0, i), None);
        }
        // Two requests came back.
        assert_eq!(released(&mut a, now + 2 * EACH_NS), [0, 1]);
        // In 500 ms of periods: the rate and nothing above it.
        let mut n = 0;
        let mut next = 20;
        for tick in 1..=20 {
            let got = released(&mut a, now + tick * PERIOD_NS);
            n += got.len();
            for _ in got {
                assert_eq!(a.hold(0, next), None);
                next += 1;
            }
        }
        assert_eq!(n as u64, 20 * PORTION as u64 - 2);
    }

    #[test]
    fn a_full_pool_refuses_the_oldest_of_the_same_record() {
        let mut a = Small::new();
        for i in 0..40 {
            assert_eq!(a.hold(0, i), None);
        }
        assert_eq!(a.hold(0, 40), Some(0));
        // A record with nothing waiting gets its own request back.
        assert_eq!(a.hold(1, 41), Some(41));
        let mut out = Vec::new();
        a.release(1 << 40, |i| out.push(i));
        assert_eq!(out, (1..9).collect::<Vec<_>>());
        // The places come back.
        for i in 0..8 {
            assert_eq!(a.hold(1, 100 + i), None);
        }
        assert_eq!(a.hold(1, 200), Some(100));
    }

    #[test]
    fn a_client_that_went_leaves_nothing() {
        let mut a = Small::new();
        for i in 0..12 {
            assert_eq!(a.hold(0, i), None);
            assert_eq!(a.hold(2, 100 + i), None);
        }
        let mut dropped = Vec::new();
        // The head, the tail and some between of one queue.
        a.remove(|&i| [0, 5, 6, 11].contains(&i), |i| dropped.push(i));
        assert_eq!(dropped, [0, 5, 6, 11]);
        assert_eq!(a.hold(0, 12), None);
        let mut first = Vec::new();
        a.release(1 << 40, |i| first.push(i));
        assert_eq!(first[..8], [1, 2, 3, 4, 7, 8, 9, 10]);
        a.remove(|_| true, |_| {});
        assert!(!a.waiting());
        for i in 0..40 {
            assert_eq!(a.hold(1, i), None);
        }
    }
}
