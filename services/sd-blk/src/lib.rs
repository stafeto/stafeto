// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the SD card service decides apart from the calls of the system: tested on the host, over
//! the model of the controller and the card.
//! The driver of the card runs one request at a time, while the protocol of the disk takes one
//! in each cell and a flush, so the requests wait in a queue in the order they came.

#![cfg_attr(not(test), no_std)]

// The series of writes under cuts of power needs the writing build.
#[cfg(all(test, not(feature = "read-only")))]
mod cut;

use sd_window::Extent;
use sdhci::{Platform, Sd};

/// Where the physical addresses of the DMA objects end in the own arguments (two words); the
/// record's own bytes, the type GUID of the partition, follow.
pub const ADDRESS_BYTES: usize = 16;

/// The type of the partition the record names, or the one of this system when it names none.
pub fn wanted(own: &[u8]) -> gpt::Guid {
    own.get(ADDRESS_BYTES..ADDRESS_BYTES + 16)
        .and_then(|b| b.try_into().ok())
        .unwrap_or(sd_window::TYPE_STAFETO)
}

/// Whether the service turns the slot's bus power on when it finds it off: the byte of the
/// record's own bytes after the type of the partition. A machine whose firmware powers the slot
/// says no, and so does a record that says nothing.
pub fn power_when_off(own: &[u8]) -> bool {
    own.get(ADDRESS_BYTES + 16) == Some(&1)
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
        if cfg!(feature = "break-sd-blk-flush-first") && request.kind == Kind::Flush {
            self.head = (self.head + PLACES - 1) % PLACES;
            self.items[self.head] = Some(request);
        } else {
            self.items[(self.head + self.len) % PLACES] = Some(request);
        }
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

/// What became of a request handed to the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// With the driver: its completion comes from `Sd::poll`.
    Taken,
    /// Answered at once, well or with IO.
    Answered(bool),
}

/// Hands `request` to a driver that is free. The cell of the request is its place. Its sectors
/// go through the window of the partition, the only source of block addresses.
pub fn send<P: Platform>(sd: &mut Sd<P>, window: &Extent, request: Pending) -> Sent {
    let cell = request.place as u8;
    let taken = match request.kind {
        Kind::Read => window
            .place_read(
                request.sector + u64::from(cfg!(feature = "break-sd-blk-read-shift")),
                request.count,
            )
            .is_some_and(|b| sd.read(cell, b).is_ok()),
        // The reading build has no call that writes.
        #[cfg(feature = "read-only")]
        Kind::Write => false,
        #[cfg(not(feature = "read-only"))]
        Kind::Write => {
            let shift = u64::from(cfg!(feature = "break-sd-blk-write-offset"));
            window
                .place_write(request.sector.saturating_sub(shift), request.count)
                .is_some_and(|b| sd.write(cell, b).is_ok())
        }
        Kind::Flush if cfg!(feature = "break-sd-blk-flush-unasked") => {
            return Sent::Answered(true);
        }
        Kind::Flush => sd.flush().is_ok(),
    };
    if taken {
        Sent::Taken
    } else {
        Sent::Answered(false)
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
        assert!(!power_when_off(&own));
        let mut own = [0u8; 33];
        assert!(!power_when_off(&own));
        own[32] = 1;
        assert!(power_when_off(&own));
    }
}
