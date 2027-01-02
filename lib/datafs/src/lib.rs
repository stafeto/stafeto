// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The data volume of the file service `datafs`: littlefs (third-party/littlefs, BSD-3-Clause) over a
//! `Device` of 512-byte sectors, and the GPT that names the partitions of a volume (`gpt`).
//!
//! littlefs keeps its metadata in pairs of blocks that it commits one after the other, each commit
//! closed by a checksum and a flush of the device, so a cut of the power leaves the last complete
//! commit and everything before it. A file that was never synced shows the contents of its last
//! sync, or does not exist if it was never synced. The wrapper adds nothing to that: `sync` is
//! `lfs_file_sync`, which writes the file's blocks, then the metadata that names them, then asks the
//! device to flush.
//!
//! The memory is the caller's: `Storage` is the one block of memory a volume uses (the caches, the
//! look-ahead of the allocator and one cache for each open file), and littlefs never allocates.

#![cfg_attr(not(test), no_std)]

pub mod admit;
pub mod attr;
pub mod binding;
pub mod chain;
#[cfg(feature = "read-cost")]
pub mod cost;
pub use blk_follow as follow;
pub mod fs;
pub mod idle;
pub mod lends;
#[cfg(any(test, feature = "model"))]
pub mod mem;
pub mod reads;
pub mod roots;
pub mod server;
pub mod start;
pub mod stop;
pub mod tally;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_copy;
#[cfg(test)]
mod tests_cost;
#[cfg(test)]
mod tests_ctz;
#[cfg(test)]
mod tests_cut;
#[cfg(test)]
mod tests_data_cache;
#[cfg(test)]
mod tests_deep;
#[cfg(test)]
mod tests_entry_attr;
#[cfg(test)]
mod tests_flush;
#[cfg(test)]
mod tests_follow;
#[cfg(test)]
mod tests_grow;
#[cfg(test)]
mod tests_lease;
#[cfg(test)]
mod tests_live;
#[cfg(test)]
mod tests_open;
#[cfg(test)]
mod tests_owed;
#[cfg(test)]
mod tests_perm;
#[cfg(test)]
mod tests_place;
#[cfg(test)]
mod tests_pred;
#[cfg(test)]
mod tests_reads;
#[cfg(test)]
mod tests_scale;
#[cfg(test)]
mod tests_statfs;
#[cfg(test)]
mod tests_storage;
#[cfg(test)]
mod tests_tail;
#[cfg(test)]
mod tests_unsynced;
#[cfg(test)]
mod tests_walk;
#[cfg(test)]
mod tests_window;
#[cfg(test)]
mod tests_writers;
pub mod volume;
pub mod vouching;
pub mod walkwait;
pub mod watch;

pub use fs::{Dir, Entry, Error, File, Fs, Info, Kind, Open, PathEntry, Storage, Whence};
/// The table of partitions and the device it is read from, a crate of their own.
pub use gpt;
pub use gpt::{Device, DeviceError, SECTOR};

/// The bytes of a block of the volume (8 sectors).
pub const BLOCK: usize = 4096;
/// The sectors of a block.
pub const BLOCK_SECTORS: u64 = (BLOCK / SECTOR) as u64;
/// The files and directories open at once.
pub const FILES: usize = if cfg!(feature = "break-datafs-files-24") {
    24
} else {
    128
};
pub const DIRS: usize = 32;
/// The longest name of one component, in bytes.
pub const NAME_MAX: usize = 255;
/// The smallest volume that holds the file system: the superblock pair and room to write.
pub const BLOCKS_MIN: u64 = 16;

/// A device that is a window of another: the partition of a GPT.
pub struct Window<D: Device> {
    pub device: D,
    pub first: u64,
    pub sectors: u64,
}

impl<D: Device> Device for Window<D> {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), DeviceError> {
        let count = (out.len() / SECTOR) as u64;
        if sector
            .checked_add(count)
            .is_none_or(|end| end > self.sectors)
        {
            return Err(DeviceError);
        }
        self.device.read(self.first + sector, out)
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DeviceError> {
        let count = (data.len() / SECTOR) as u64;
        if sector
            .checked_add(count)
            .is_none_or(|end| end > self.sectors)
        {
            return Err(DeviceError);
        }
        self.device.write(self.first + sector, data)
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        self.device.flush()
    }

    fn walk_marks(&mut self, on: bool) {
        self.device.walk_marks(on)
    }

    fn checkpoint(&mut self) -> Result<(), DeviceError> {
        self.device.checkpoint()
    }
}
