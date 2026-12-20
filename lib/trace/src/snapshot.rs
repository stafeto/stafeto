// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One writer per cell. A stalled publisher can only hide its own sample.
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

pub const INIT: usize = 0x15_0000_0000;
pub const NET: usize = INIT + 4096;
pub const CELLS: usize = 16;
pub const VALUES: usize = 16;
const VERSION: u64 = 1;

#[repr(C)]
#[derive(Default)]
pub struct Page {
    version: AtomicU64,
    count: AtomicU64,
    cells: [Cell; CELLS],
}

#[repr(C)]
#[derive(Default)]
struct Cell {
    sequence: AtomicU64,
    serial: AtomicU64,
    generation: AtomicU64,
    start: AtomicU64,
    values: [AtomicU64; VALUES],
}
const _: () = assert!(size_of::<Page>() <= 4096);

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub serial: u32,
    pub generation: u64,
    pub start: u64,
    pub values: [u64; VALUES],
}

impl Page {
    pub fn cells(&self) -> usize {
        (self.count.load(SeqCst) as usize).min(CELLS)
    }
    pub fn init(&self, count: usize) {
        assert!(count <= CELLS);
        self.count.store(count as u64, SeqCst);
        self.version.store(VERSION, SeqCst);
    }

    fn cell(&self, i: usize) -> Option<&Cell> {
        let n = self.count.load(SeqCst);
        if self.version.load(SeqCst) != VERSION || n > CELLS as u64 || i as u64 >= n {
            return None;
        }
        self.cells.get(i)
    }

    /// A restart replaces every counter before publishing the new generation.
    pub fn publish(&self, i: usize, s: &Sample) {
        let Some(cell) = self.cell(i) else { return };
        let odd = cell.sequence.load(SeqCst) | 1;
        cell.sequence.store(odd, SeqCst);
        cell.serial.store(s.serial.into(), SeqCst);
        cell.generation.store(s.generation, SeqCst);
        cell.start.store(s.start, SeqCst);
        for (v, n) in cell.values.iter().zip(s.values) {
            v.store(n, SeqCst);
        }
        cell.sequence.store(odd.wrapping_add(1), SeqCst);
    }

    pub fn read(&self, i: usize) -> Option<Sample> {
        let cell = self.cell(i)?;
        for _ in 0..3 {
            let sequence = cell.sequence.load(SeqCst);
            if sequence == 0 || sequence & 1 != 0 {
                continue;
            }
            let s = Sample {
                serial: cell.serial.load(SeqCst).try_into().ok()?,
                generation: cell.generation.load(SeqCst),
                start: cell.start.load(SeqCst),
                values: core::array::from_fn(|j| cell.values[j].load(SeqCst)),
            };
            if cell.sequence.load(SeqCst) == sequence && s.generation != 0 && s.start != 0 {
                return Some(s);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reader_skips_bad_headers_and_interrupted_publication() {
        let p = Page::default();
        p.init(1);
        let mut s = Sample {
            serial: 5,
            generation: 1,
            start: 10,
            ..Sample::default()
        };
        s.values[0] = 77;
        p.publish(0, &s);
        assert_eq!(p.read(0), Some(s));
        assert_eq!(p.read(1), None);
        p.cells[0].sequence.store(3, SeqCst);
        assert_eq!(p.read(0), None);
        let restart = Sample {
            serial: 9,
            generation: 2,
            start: 90,
            ..Sample::default()
        };
        p.publish(0, &restart);
        assert_eq!(p.read(0), Some(restart));
        p.count.store(u64::MAX, SeqCst);
        assert_eq!(p.read(0), None);
    }
}
