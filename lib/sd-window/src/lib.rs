// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The window of an SD card: the one partition of the card's GPT that the system may write.
//!
//! The card holds what the firmware and other systems boot from, so nothing outside the partition of
//! the type `TYPE_STAFETO` may be written. `find` reads the table (the crate `gpt`) through a
//! `CardRead`, which can only read, and gives an `Extent` when the table holds exactly one such
//! partition, apart from every other partition, on a block of the data volume and within the reach
//! of a command. `gpt` holds every entry inside the usable sectors of the table.
//!
//! The primary copy of the table counts. A table read from the backup, the primary one being
//! damaged, gives a window for reads only: a card image written onto a larger card that had a table
//! before can leave that old backup at the end. This service never writes the card's table.
//!
//! An `Extent` comes from `find` alone, and the blocks of a command from an `Extent` alone:
//! `ReadBlocks` from `place_read`, `WriteBlocks` from `place_write`, which a window for reads
//! refuses. A driver whose write command takes a `WriteBlocks` and no number can write inside the
//! partition only.

#![cfg_attr(not(test), no_std)]

#[cfg(test)]
mod tests;

use gpt::{Device, DeviceError, Guid, Partition, SECTOR};

/// The type of the partition of this system on a card, chosen for it (a GUID as it lies on the
/// disk).
pub const TYPE_STAFETO: Guid = [
    160, 113, 138, 71, 159, 182, 148, 64, 178, 185, 104, 249, 27, 15, 157, 151,
];
/// A partition begins on a multiple of these sectors: a block of the data volume inside it.
pub const ALIGN: u64 = 8;

/// Reading a card, one block of 512 bytes at a time: the whole of what `find` needs of a driver.
pub trait CardRead {
    /// Reads the block `block` of the card (CMD17).
    fn read(&mut self, block: u64, out: &mut [u8; SECTOR]) -> Result<(), DeviceError>;
}

/// Why a card has no window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// A read of the card failed.
    Read,
    /// Neither copy of the table is valid, or its entries changed between two reads. A copy with
    /// an entry outside its usable sectors is not valid.
    NoTable,
    /// No partition of the type.
    NoPartition,
    /// Two or more partitions of the type.
    Twice,
    /// The partition shares sectors with another one.
    Overlap,
    /// The partition begins between two blocks of the data volume.
    Unaligned,
    /// The partition goes past the 2^32 blocks a command can name.
    Reach,
}

/// The sectors of the partition on the card, and whether they may be written.
#[derive(Debug, Eq, PartialEq)]
pub struct Extent {
    first: u64,
    sectors: u64,
    writable: bool,
    backup_differs: bool,
}

/// The blocks of one read, inside the partition. A write command does not take them.
#[derive(Debug, Eq, PartialEq)]
pub struct ReadBlocks {
    block: u32,
    count: u16,
}

/// The blocks of one write, inside a partition that may be written.
///
/// ```compile_fail
/// let blocks = sd_window::WriteBlocks { block: 0, count: 1 };
/// ```
#[derive(Debug, Eq, PartialEq)]
pub struct WriteBlocks {
    block: u32,
    count: u16,
}

impl ReadBlocks {
    /// The argument of the command: the first block on the card.
    pub fn block(&self) -> u32 {
        self.block
    }

    /// The blocks of the transfer, at least one.
    pub fn count(&self) -> u16 {
        self.count
    }
}

impl WriteBlocks {
    /// The argument of the command: the first block on the card.
    pub fn block(&self) -> u32 {
        self.block
    }

    /// The blocks of the transfer, at least one.
    pub fn count(&self) -> u16 {
        self.count
    }
}

impl Extent {
    /// The first sector of the partition on the card, for the console line of the driver.
    pub fn first(&self) -> u64 {
        self.first
    }

    /// The sectors of the partition: what a client of the disk sees, numbered from 0.
    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// False when the primary table is damaged: the driver says so (`FLAG_READ_ONLY`, the answer
    /// `READ_ONLY` to a write, one line on the console).
    pub fn writable(&self) -> bool {
        self.writable
    }

    /// The backup the primary table names is valid and holds other entries: the driver prints one
    /// line and goes on with the primary.
    pub fn backup_differs(&self) -> bool {
        self.backup_differs
    }

    /// The first block and the count of the card for `count` sectors from the client's sector
    /// `sector`; None when the count is 0 or more than a command takes, or when any of the sectors
    /// lies past the partition.
    /// The whole card of `sectors` sectors, for reading only: it makes no `WriteBlocks`. For a
    /// build that only reads (the feature `read-only` of the SD card service), which lets its
    /// client compare the card with what another system reads there.
    #[cfg(any(test, feature = "read-only"))]
    pub fn whole_for_reading(sectors: u64) -> Extent {
        Extent {
            first: 0,
            sectors: sectors.min(1 << 32),
            writable: false,
            backup_differs: false,
        }
    }

    fn place(&self, sector: u64, count: u32) -> Option<(u32, u16)> {
        let count = u16::try_from(count).ok().filter(|&n| n != 0)?;
        let inside = sector
            .checked_add(u64::from(count))
            .is_some_and(|end| end <= self.sectors);
        if !inside && !cfg!(feature = "break-sd-window") {
            return None;
        }
        // `find` keeps the last sector of the partition within 32 bits.
        Some((self.first.wrapping_add(sector) as u32, count))
    }

    /// The blocks of a read of `count` sectors from `sector`, if all lie in the partition.
    pub fn place_read(&self, sector: u64, count: u32) -> Option<ReadBlocks> {
        let (block, count) = self.place(sector, count)?;
        Some(ReadBlocks { block, count })
    }

    /// The blocks of a write of `count` sectors from `sector`, if all lie in the partition and it
    /// may be written.
    pub fn place_write(&self, sector: u64, count: u32) -> Option<WriteBlocks> {
        if !self.writable {
            return None;
        }
        let (block, count) = self.place(sector, count)?;
        Some(WriteBlocks { block, count })
    }
}

/// The card as `gpt` reads a volume. It takes no write.
struct Reader<'a, C: CardRead> {
    card: &'a mut C,
    sectors: u64,
    failed: bool,
}

impl<C: CardRead> Device for Reader<'_, C> {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), DeviceError> {
        let (blocks, _) = out.as_chunks_mut::<SECTOR>();
        for (i, block) in blocks.iter_mut().enumerate() {
            let read = self.card.read(sector + i as u64, block);
            self.failed |= read.is_err();
            read?;
        }
        Ok(())
    }

    fn write(&mut self, _sector: u64, _data: &[u8]) -> Result<(), DeviceError> {
        Err(DeviceError)
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        Err(DeviceError)
    }
}

/// Finds the window on a card of `sectors` blocks (from its CSD): the one partition of `kind`.
pub fn find<C: CardRead>(card: &mut C, sectors: u64, kind: &Guid) -> Result<Extent, Refusal> {
    let mut reader = Reader {
        card,
        sectors,
        failed: false,
    };
    let refused = |failed: bool| {
        if failed {
            Refusal::Read
        } else {
            Refusal::NoTable
        }
    };
    let table = gpt::read(&mut reader).map_err(|_| refused(reader.failed))?;

    // The one partition of the type.
    let mut ours: Option<Partition> = None;
    let mut twice = false;
    table
        .entries(&mut reader, |p| {
            if p.kind == *kind {
                if ours.is_none() {
                    ours = Some(p);
                } else {
                    twice = true;
                }
            }
        })
        .map_err(|_| refused(reader.failed))?;
    let ours = ours.ok_or(Refusal::NoPartition)?;
    if twice && !cfg!(feature = "break-sd-window-twice") {
        return Err(Refusal::Twice);
    }
    // Apart from every other one. The entries are read again and checked against the same sum.
    let mut overlap = false;
    table
        .entries(&mut reader, |p| {
            overlap |= p.index != ours.index && p.first <= ours.last && p.last >= ours.first;
        })
        .map_err(|_| refused(reader.failed))?;
    if overlap && !cfg!(feature = "break-sd-window-overlap") {
        return Err(Refusal::Overlap);
    }
    if ours.first % ALIGN != 0 && !cfg!(feature = "break-sd-window-align") {
        return Err(Refusal::Unaligned);
    }
    if ours.last > u64::from(u32::MAX) && !cfg!(feature = "break-sd-window-reach") {
        return Err(Refusal::Reach);
    }
    // A backup that cannot be read changes nothing: the line it might have earned is all it is for.
    let backup_differs = table.backup_differs(&mut reader).unwrap_or(false);
    Ok(Extent {
        first: ours.first,
        sectors: ours.sectors(),
        writable: !table.from_backup || cfg!(feature = "break-sd-window-backup-writes"),
        backup_differs,
    })
}
