// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The figures of the volume that STATS answers (#1274). Each word has one writer, the thread
//! that works with the disk, so a count is a load and a store with no locked operation; the
//! thread that answers reads word by word, with no snapshot of them together.

use crate::BLOCK;
use crate::attr::RESERVE_BLOCKS;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use proto_data::Stats;

/// The bits of `Tally::state`.
const DISK: u32 = 1;
const MOUNTED: u32 = 2;
const STARTING: u32 = 4;

/// The word of free blocks while they are not known.
const UNKNOWN: u64 = u64::MAX;

pub struct Tally {
    state: AtomicU32,
    blocks: AtomicU64,
    /// The free blocks, or `UNKNOWN`: one word, so that `used`, `free` and `reserved` of a
    /// reply add up to the volume.
    free_blocks: AtomicU64,
    read_bytes: AtomicU64,
    write_bytes: AtomicU64,
    read_operations: AtomicU64,
    write_operations: AtomicU64,
}

/// `more` added to a word with one writer.
fn add(word: &AtomicU64, more: u64) {
    word.store(word.load(Relaxed).wrapping_add(more), Relaxed);
}

impl Default for Tally {
    fn default() -> Tally {
        Tally::new()
    }
}

impl Tally {
    pub const fn new() -> Tally {
        Tally {
            state: AtomicU32::new(STARTING),
            blocks: AtomicU64::new(0),
            free_blocks: AtomicU64::new(UNKNOWN),
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            read_operations: AtomicU64::new(0),
            write_operations: AtomicU64::new(0),
        }
    }

    /// The end of the start: whether there is a disk, and the blocks of the volume when one is
    /// mounted.
    pub fn started(&self, disk: bool, volume: Option<u64>) {
        self.blocks.store(volume.unwrap_or(0), Relaxed);
        let mut state = if disk { DISK } else { 0 } | if volume.is_some() { MOUNTED } else { 0 };
        if cfg!(feature = "probe-search-never-ends") {
            state |= STARTING;
        }
        self.state.store(state, Relaxed);
    }

    /// A request to the disk service that read `bytes` and succeeded.
    pub fn read(&self, bytes: u64) {
        add(&self.read_bytes, bytes);
        add(&self.read_operations, 1);
    }

    /// The same for a write.
    pub fn wrote(&self, bytes: u64) {
        if !cfg!(feature = "break-datafs-stats-writes") {
            add(&self.write_bytes, bytes);
        }
        add(&self.write_operations, 1);
    }

    /// The free blocks of the volume, `None` when they are not known.
    pub fn space(&self, free: Option<u64>) {
        self.free_blocks.store(free.unwrap_or(UNKNOWN), Relaxed);
    }

    /// The reply of STATS of the instance that started at `start_ns`. The blocks of the reserve
    /// are the last free ones.
    pub fn stats(&self, start_ns: u64) -> Stats {
        let state = self.state.load(Relaxed);
        let blocks = self.blocks.load(Relaxed);
        let free = self.free_blocks.load(Relaxed);
        let space = state & MOUNTED != 0 && free != UNKNOWN;
        let free = if space { free.min(blocks) } else { 0 };
        let reserved = free.min(RESERVE_BLOCKS);
        let block = BLOCK as u64;
        Stats {
            disk: state & DISK != 0,
            mounted: state & MOUNTED != 0,
            space,
            starting: state & STARTING != 0,
            start_ns,
            read_bytes: self.read_bytes.load(Relaxed),
            write_bytes: self.write_bytes.load(Relaxed),
            read_operations: self.read_operations.load(Relaxed),
            write_operations: self.write_operations.load(Relaxed),
            used: if space { (blocks - free) * block } else { 0 },
            free: (free - reserved) * block,
            reserved: reserved * block,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tally_counts_the_disk_and_splits_the_space() {
        let tally = Tally::new();
        assert_eq!(
            tally.stats(5),
            Stats {
                starting: true,
                start_ns: 5,
                ..Stats::default()
            }
        );
        // A disk with no volume on it.
        tally.started(true, None);
        assert!(!tally.stats(5).starting);
        assert!(tally.stats(5).disk && !tally.stats(5).mounted);
        tally.started(true, Some(1000));
        tally.read(4096);
        tally.read(512);
        tally.wrote(8192);
        let block = BLOCK as u64;
        let counts = Stats {
            disk: true,
            mounted: true,
            start_ns: 5,
            read_bytes: 4608,
            write_bytes: 8192,
            read_operations: 2,
            write_operations: 1,
            ..Stats::default()
        };
        assert_eq!(tally.stats(5), counts);
        tally.space(Some(100));
        assert_eq!(
            tally.stats(5),
            Stats {
                space: true,
                used: 900 * block,
                free: 36 * block,
                reserved: 64 * block,
                ..counts
            }
        );
        // Fewer free blocks than the reserve: all of them are reserved.
        tally.space(Some(10));
        let s = tally.stats(5);
        assert_eq!((s.free, s.reserved), (0, 10 * block));
        assert_eq!(s.used + s.free + s.reserved, 1000 * block);
        tally.space(None);
        assert_eq!(tally.stats(5), counts);
    }
}
