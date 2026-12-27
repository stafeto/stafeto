// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the SD card service decides apart from the controller and the calls: tested on the host.
//! The driver of the card runs one request at a time, while the protocol of the disk takes one
//! in each cell and a flush, so the requests wait in a queue in the order they came.

#![cfg_attr(not(test), no_std)]

/// Where the physical addresses of the DMA objects end in the own arguments (two words); the
/// record's own bytes, the type GUID of the partition, follow.
pub const ADDRESS_BYTES: usize = 16;

/// The type of the partition the record names, or the one of this system when it names none.
pub fn wanted(own: &[u8]) -> gpt::Guid {
    own.get(ADDRESS_BYTES..ADDRESS_BYTES + 16)
        .and_then(|b| b.try_into().ok())
        .unwrap_or(sd_window::TYPE_STAFETO)
}

/// The IO a restarted instance owes to the first FLUSH. A write the card failed is told at the
/// next FLUSH, and that debt ends with the process: an instance that is not the record's first
/// cannot know whether it was owed, so it answers as if it was (stafeto#1683).
pub struct FlushDebt(bool);

impl FlushDebt {
    /// `instance` is the count of starts of the record before this one.
    pub const fn new(instance: u32) -> FlushDebt {
        FlushDebt(instance > 0 && !cfg!(feature = "break-sd-blk-flush-forgets"))
    }

    /// Whether this FLUSH answers IO; true once at most.
    pub fn take(&mut self) -> bool {
        core::mem::replace(&mut self.0, false)
    }
}

/// The requests of the protocol that wait for the driver: at most one in each cell and a flush.
pub const PLACES: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Read,
    Write,
    Flush,
}

/// A request that waits: the place of the protocol that answers it and what it asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    pub place: usize,
    pub kind: Kind,
    pub sector: u64,
    pub count: u32,
}

/// The requests that wait, first in first out.
#[derive(Default)]
pub struct Queue {
    items: [Option<Pending>; PLACES],
    head: usize,
    len: usize,
}

impl Queue {
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// False when every place is taken, which the protocol's own places make impossible.
    #[must_use]
    pub fn push(&mut self, request: Pending) -> bool {
        if self.len == PLACES {
            return false;
        }
        self.items[(self.head + self.len) % PLACES] = Some(request);
        self.len += 1;
        true
    }

    pub fn front(&self) -> Option<Pending> {
        self.items[self.head]
    }

    pub fn pop(&mut self) -> Option<Pending> {
        let item = self.items[self.head].take()?;
        self.head = (self.head + 1) % PLACES;
        self.len -= 1;
        Some(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(place: usize) -> Pending {
        Pending {
            place,
            kind: Kind::Read,
            sector: 0,
            count: 1,
        }
    }

    #[test]
    fn a_restarted_instance_owes_one_flush_an_error() {
        assert!(!FlushDebt::new(0).take());
        let mut debt = FlushDebt::new(1);
        assert!(debt.take());
        assert!(!debt.take());
    }

    #[test]
    fn requests_leave_in_the_order_they_came() {
        let mut q = Queue::default();
        assert!(q.is_empty() && q.front().is_none() && q.pop().is_none());
        for round in 0..3 {
            for i in 0..PLACES {
                assert!(q.push(read(round + i)));
            }
            assert!(!q.push(read(9)));
            for i in 0..PLACES {
                assert_eq!(q.front().map(|p| p.place), Some(round + i));
                assert_eq!(q.pop().map(|p| p.place), Some(round + i));
            }
            assert!(q.is_empty());
        }
    }

    #[test]
    fn the_record_names_the_type_of_the_partition() {
        let mut own = [0u8; 32];
        own[16..].fill(7);
        assert_eq!(wanted(&own), [7; 16]);
        assert_eq!(wanted(&own[..16]), sd_window::TYPE_STAFETO);
    }
}
