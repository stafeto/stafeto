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

/// The window the service serves: the partition `found` on the card. The build with the feature
/// `whole-card` serves the whole card of `sectors` sectors for reading.
pub fn served(found: Option<Extent>, sectors: u64) -> Option<Extent> {
    #[cfg(feature = "whole-card")]
    {
        let _ = found;
        Some(Extent::whole_for_reading(sectors))
    }
    #[cfg(not(feature = "whole-card"))]
    {
        let _ = sectors;
        found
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

    /// Without the feature `whole-card` the service reads its partition and nothing else.
    #[cfg(not(feature = "whole-card"))]
    #[test]
    fn a_read_outside_the_partition_is_refused() {
        use sdhci::model::{Model, Setup};

        const SECTOR: usize = 512;
        const FIRST: u64 = 8192;
        const SECTORS: u64 = 4096;

        struct Raw<'a>(&'a Model);
        impl gpt::Device for Raw<'_> {
            fn sectors(&self) -> u64 {
                FIRST + SECTORS + 64
            }
            fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), gpt::DeviceError> {
                for (i, block) in out.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
                    *block = self.0.block(sector as u32 + i as u32);
                }
                Ok(())
            }
            fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), gpt::DeviceError> {
                for (i, block) in data.as_chunks::<SECTOR>().0.iter().enumerate() {
                    self.0.put_block(sector as u32 + i as u32, *block);
                }
                Ok(())
            }
            fn flush(&mut self) -> Result<(), gpt::DeviceError> {
                Ok(())
            }
        }

        let model = Model::new(Setup::default());
        let part = [gpt::New {
            kind: sd_window::TYPE_STAFETO,
            first: FIRST,
            last: FIRST + SECTORS - 1,
            name: "stafeto",
        }];
        gpt::create(&mut Raw(&model), &part, 9).expect("a table");
        let config = sdhci::Config {
            irq: true,
            power_when_off: true,
        };
        let mut sd = Sd::new(&model, config, model.table(), model.cells());
        loop {
            match sd.poll() {
                sdhci::Event::Up => break,
                sdhci::Event::Idle => model.pass(sd.wake()),
                sdhci::Event::Working => {}
                other => panic!("the start: {other:?}"),
            }
        }
        let sectors = sd.info().expect("up").sectors;
        let found = sd_window::find(&mut sd, sectors, &sd_window::TYPE_STAFETO).expect("found");
        let window = served(Some(found), sectors).expect("a window");
        assert_eq!(window.sectors(), SECTORS);
        let sent = model.commands().len();
        for sector in [SECTORS, sectors - FIRST - 1, u64::MAX] {
            let outside = Pending { sector, ..read(0) };
            assert_eq!(send(&mut sd, &window, outside), Sent::Answered(false));
        }
        assert_eq!(model.commands().len(), sent, "a command reached the card");
        let last = Pending {
            sector: SECTORS - 1,
            ..read(0)
        };
        assert_eq!(send(&mut sd, &window, last), Sent::Taken);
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
