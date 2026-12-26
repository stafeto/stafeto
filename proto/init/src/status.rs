// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The status page of init (#1274): a page init writes and `cwrelay` maps read-only, with the
//! restarts and the budget overruns of the records of init's table. A cell for each record holds
//! its name from the fixed table and figures; no process, pid or address.
//!
//! Init's main thread is the only writer of every word. Each figure is a word of its own that
//! only grows, so a reader needs no agreement between words. The names and the flags are written
//! before the version and never change; the version is stored last, and 0 means "not ready".

use core::sync::atomic::{AtomicU64, Ordering};
use proto_wire::NAME_LEN;

/// Where the reader maps the page: in the block of the console mirror
/// (`trace::mirror::AT`, 128 KiB), past its end.
pub const AT: usize = 0x18_0004_0000;
pub const SIZE: u64 = 4096;
/// The cells of a page. Init's table holds at most 32 records.
pub const CELLS: usize = 32;
const VERSION: u64 = 1;
/// Flag of a cell: the overruns of the record's budgets are counted. Without it the figure says
/// nothing (a record with no budget, or one whose overruns init does not collect).
const OVERRUNS: u64 = 1;
/// Flag of a cell: init restarts the record when it ends.
const RESTARTS: u64 = 2;

const _: () = assert!(NAME_LEN == 16);

#[repr(C)]
pub struct Page {
    version: AtomicU64,
    count: AtomicU64,
    cells: [Cell; CELLS],
}

#[repr(C)]
struct Cell {
    name: [AtomicU64; 2],
    restarts: AtomicU64,
    overruns: AtomicU64,
    flags: AtomicU64,
}

const _: () = assert!(size_of::<Page>() as u64 <= SIZE);

/// One record as a reader sees it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Service {
    /// The record's name, zeros after it.
    pub name: [u8; NAME_LEN],
    /// None for a record init never restarts.
    pub restarts: Option<u64>,
    /// None for a record whose overruns are not counted.
    pub overruns: Option<u64>,
}

impl Service {
    pub fn name(&self) -> &str {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(NAME_LEN);
        core::str::from_utf8(&self.name[..end]).unwrap_or("")
    }
}

impl Page {
    pub const fn new() -> Page {
        Page {
            version: AtomicU64::new(0),
            count: AtomicU64::new(0),
            cells: [const {
                Cell {
                    name: [const { AtomicU64::new(0) }; 2],
                    restarts: AtomicU64::new(0),
                    overruns: AtomicU64::new(0),
                    flags: AtomicU64::new(0),
                }
            }; CELLS],
        }
    }

    /// The writer's: the name and the flags of cell `i`, before `publish`. A name longer than a
    /// cell holds is cut.
    pub fn describe(&self, i: usize, name: &str, restarts: bool, overruns: bool) {
        let Some(cell) = self.cells.get(i) else {
            return;
        };
        let mut bytes = [0; NAME_LEN];
        let n = name.len().min(NAME_LEN);
        bytes[..n].copy_from_slice(&name.as_bytes()[..n]);
        for (word, part) in cell.name.iter().zip(bytes.as_chunks::<8>().0) {
            word.store(u64::from_le_bytes(*part), Ordering::Relaxed);
        }
        let flags = u64::from(restarts) * RESTARTS + u64::from(overruns) * OVERRUNS;
        cell.flags.store(flags, Ordering::Relaxed);
    }

    /// The writer's: the page holds `count` cells and may be read.
    pub fn publish(&self, count: usize) {
        self.count.store(count.min(CELLS) as u64, Ordering::Relaxed);
        self.version.store(VERSION, Ordering::Release);
    }

    pub fn set_restarts(&self, i: usize, restarts: u64) {
        if let Some(cell) = self.cells.get(i) {
            cell.restarts.store(restarts, Ordering::Release);
        }
    }

    pub fn set_overruns(&self, i: usize, overruns: u64) {
        if let Some(cell) = self.cells.get(i) {
            cell.overruns.store(overruns, Ordering::Release);
        }
    }

    /// The reader's: the cells into `out`, and their number. None for a page that is not ready
    /// or has another layout.
    pub fn read(&self, out: &mut [Service; CELLS]) -> Option<usize> {
        if self.version.load(Ordering::Acquire) != VERSION {
            return None;
        }
        let count = usize::try_from(self.count.load(Ordering::Relaxed)).ok()?;
        for (cell, out) in self.cells.get(..count)?.iter().zip(out.iter_mut()) {
            let flags = cell.flags.load(Ordering::Relaxed);
            for (word, part) in cell.name.iter().zip(out.name.as_chunks_mut::<8>().0) {
                part.copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
            }
            out.restarts = (flags & RESTARTS != 0).then(|| cell.restarts.load(Ordering::Acquire));
            out.overruns = (flags & OVERRUNS != 0).then(|| cell.overruns.load(Ordering::Acquire));
        }
        Some(count)
    }
}

impl Default for Page {
    fn default() -> Page {
        Page::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reader_sees_what_the_writer_wrote_and_nothing_before_the_version() {
        let page = Page::new();
        let mut out = [Service::default(); CELLS];
        page.describe(0, "uart", true, true);
        page.describe(1, "a-name-longer-than-a-cell", false, false);
        assert_eq!(page.read(&mut out), None, "not published yet");
        page.publish(2);
        page.set_restarts(0, 3);
        page.set_overruns(0, 7);
        page.set_restarts(1, 9);
        page.set_overruns(1, 9);
        assert_eq!(page.read(&mut out), Some(2));
        assert_eq!(out[0].name(), "uart");
        assert_eq!((out[0].restarts, out[0].overruns), (Some(3), Some(7)));
        assert_eq!(out[1].name(), "a-name-longer-th");
        assert_eq!((out[1].restarts, out[1].overruns), (None, None));
    }

    #[test]
    fn a_page_of_another_layout_is_not_read() {
        let page = Page::new();
        page.publish(1);
        page.version.store(VERSION + 1, Ordering::Release);
        assert_eq!(page.read(&mut [Service::default(); CELLS]), None);
        page.version.store(VERSION, Ordering::Release);
        page.count.store(CELLS as u64 + 1, Ordering::Relaxed);
        assert_eq!(page.read(&mut [Service::default(); CELLS]), None);
    }
}
