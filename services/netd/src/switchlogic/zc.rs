// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The addresses of the cells of a consumer's TX ring for the device (kernel decision llq,
//! 2026-12-18, section 4.3): the stack thread pins the ring object to the MSI device at ATTACH
//! (`dma_pin`), reads the addresses of the pages of the array of cells (`DMA_PAGES`) into the
//! table of the consumer, and the switch thread reads them to give the device the body of a frame
//! where it lies, with no copy. The device reads cells of an untrusted process: the switch copies
//! the headers it checks, the device reads the rest of the frame from the cells.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The pages of the array of cells of one ring at most: 512 cells of 2 KiB.
pub const PAGES: usize = 256;

/// The device's addresses of the pages of the array of cells of one consumer, and how many of
/// them the stack thread has written.
pub struct Table {
    addr: [AtomicU64; PAGES],
    filled: AtomicU32,
}

impl Table {
    pub const fn new() -> Table {
        Table {
            addr: [const { AtomicU64::new(0) }; PAGES],
            filled: AtomicU32::new(0),
        }
    }

    /// Empties the table: the ring is new, or the pin is gone.
    pub fn clear(&self) {
        self.filled.store(0, Ordering::Release);
    }

    /// Adds the addresses of the next pages, in order. False for more than the table holds.
    pub fn push(&self, pages: &[u64]) -> bool {
        let at = self.filled.load(Ordering::Relaxed) as usize;
        if at + pages.len() > PAGES {
            return false;
        }
        for (i, &a) in pages.iter().enumerate() {
            self.addr[at + i].store(a, Ordering::Relaxed);
        }
        self.filled
            .store((at + pages.len()) as u32, Ordering::Release);
        true
    }

    /// The pages written so far.
    pub fn filled(&self) -> usize {
        self.filled.load(Ordering::Acquire) as usize
    }

    /// The address of page `i` of the array, which `filled` covers.
    pub fn addr(&self, i: usize) -> u64 {
        self.addr[i].load(Ordering::Relaxed)
    }
}

impl Default for Table {
    fn default() -> Table {
        Table::new()
    }
}

/// The tables of the consumers of the service.
pub static TABLES: [Table; super::tables::MAX_CONSUMERS] =
    [const { Table::new() }; super::tables::MAX_CONSUMERS];
