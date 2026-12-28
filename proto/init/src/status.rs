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

/// The page of the time budgets (#1723): init writes it, the process service maps it read-only
/// and answers `/proc/budgets` from it. A cell for each budget init makes, in the order of the
/// table, holds the names of the record and of the budget, the figures the budget was made with,
/// the overruns counted and whether a long spell is going on.
///
/// The rules are those of the status page: init's main thread is the only writer, everything of a
/// cell but the total and the spell is written before the version, and the version is stored last.
/// The total and the spell are words of their own.
pub mod budgets {
    use core::sync::atomic::{AtomicU64, Ordering};
    use proto_wire::NAME_LEN;

    /// Where the process service sees the page.
    pub const AT: usize = 0x45_0000_0000;
    pub const SIZE: u64 = 4096;
    /// The cells of a page. A test of init holds that every table fits.
    pub const CELLS: usize = 63;
    const VERSION: u64 = 1;
    /// The bit of the word `meta` that says the overruns are counted.
    const COUNTED: u64 = 1 << 16;

    #[repr(C)]
    pub struct Page {
        version: AtomicU64,
        count: AtomicU64,
        reserved: [AtomicU64; 6],
        cells: [Cell; CELLS],
    }

    #[repr(C)]
    struct Cell {
        record: [AtomicU64; 2],
        budget: [AtomicU64; 2],
        /// C in the low half, T in the high one, in microseconds.
        times: AtomicU64,
        /// The low level, the CPU from bit 8, `COUNTED`.
        meta: AtomicU64,
        total: AtomicU64,
        spell: AtomicU64,
    }

    const _: () = assert!(size_of::<Page>() as u64 == SIZE);

    /// One budget as a reader sees it.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Budget {
        /// The names of the record and of the budget, zeros after them.
        pub record: [u8; NAME_LEN],
        pub budget: [u8; NAME_LEN],
        pub cpu: u8,
        pub c_us: u32,
        pub t_us: u32,
        pub low: u8,
        /// The overruns counted since the start of the system and whether a long spell is going
        /// on; None for a budget init does not count.
        pub counted: Option<(u64, bool)>,
    }

    fn put(words: &[AtomicU64; 2], name: &[u8]) {
        let mut bytes = [0; NAME_LEN];
        let n = name.len().min(NAME_LEN);
        bytes[..n].copy_from_slice(&name[..n]);
        for (word, part) in words.iter().zip(bytes.as_chunks::<8>().0) {
            word.store(u64::from_le_bytes(*part), Ordering::Relaxed);
        }
    }

    fn get(words: &[AtomicU64; 2]) -> [u8; NAME_LEN] {
        let mut bytes = [0; NAME_LEN];
        for (word, part) in words.iter().zip(bytes.as_chunks_mut::<8>().0) {
            part.copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
        }
        bytes
    }

    impl Page {
        pub const fn new() -> Page {
            Page {
                version: AtomicU64::new(0),
                count: AtomicU64::new(0),
                reserved: [const { AtomicU64::new(0) }; 6],
                cells: [const {
                    Cell {
                        record: [const { AtomicU64::new(0) }; 2],
                        budget: [const { AtomicU64::new(0) }; 2],
                        times: AtomicU64::new(0),
                        meta: AtomicU64::new(0),
                        total: AtomicU64::new(0),
                        spell: AtomicU64::new(0),
                    }
                }; CELLS],
            }
        }

        /// The writer's: what cell `i` says for good, before `publish`. `budget.counted` gives
        /// only whether init counts; its figures come with `set`.
        pub fn describe(&self, i: usize, budget: &Budget) {
            let Some(cell) = self.cells.get(i) else {
                return;
            };
            put(&cell.record, &budget.record);
            put(&cell.budget, &budget.budget);
            let times = u64::from(budget.c_us) | (u64::from(budget.t_us) << 32);
            cell.times.store(times, Ordering::Relaxed);
            let meta = u64::from(budget.low)
                | (u64::from(budget.cpu) << 8)
                | (u64::from(budget.counted.is_some()) * COUNTED);
            cell.meta.store(meta, Ordering::Relaxed);
        }

        /// The writer's: the page holds `count` cells and may be read.
        pub fn publish(&self, count: usize) {
            self.count.store(count.min(CELLS) as u64, Ordering::Relaxed);
            self.version.store(VERSION, Ordering::Release);
        }

        /// The writer's: the figures of cell `i`.
        pub fn set(&self, i: usize, total: u64, spell: bool) {
            if let Some(cell) = self.cells.get(i) {
                cell.total.store(total, Ordering::Release);
                cell.spell.store(u64::from(spell), Ordering::Release);
            }
        }

        /// The reader's: the number of cells. None for a page that is not ready or has another
        /// layout.
        pub fn count(&self) -> Option<usize> {
            if self.version.load(Ordering::Acquire) != VERSION {
                return None;
            }
            let count = usize::try_from(self.count.load(Ordering::Relaxed)).ok()?;
            (count <= CELLS).then_some(count)
        }

        /// The reader's: cell `i` of a ready page.
        pub fn read(&self, i: usize) -> Option<Budget> {
            if i >= self.count()? {
                return None;
            }
            let cell = &self.cells[i];
            let times = cell.times.load(Ordering::Relaxed);
            let meta = cell.meta.load(Ordering::Relaxed);
            Some(Budget {
                record: get(&cell.record),
                budget: get(&cell.budget),
                cpu: (meta >> 8) as u8,
                c_us: times as u32,
                t_us: (times >> 32) as u32,
                low: meta as u8,
                counted: (meta & COUNTED != 0).then(|| {
                    (
                        cell.total.load(Ordering::Acquire),
                        cell.spell.load(Ordering::Acquire) != 0,
                    )
                }),
            })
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
            let mut hog = Budget {
                cpu: 1,
                c_us: 1_000,
                t_us: 10_000,
                low: 3,
                counted: Some((0, false)),
                ..Budget::default()
            };
            hog.record[..6].copy_from_slice(b"burner");
            hog.budget[..3].copy_from_slice(b"hog");
            let net = Budget {
                counted: None,
                ..hog
            };
            page.describe(0, &hog);
            page.describe(1, &net);
            assert_eq!(
                (page.count(), page.read(0)),
                (None, None),
                "not published yet"
            );
            page.publish(2);
            page.set(0, 7, true);
            page.set(1, 9, true);
            assert_eq!(page.count(), Some(2));
            hog.counted = Some((7, true));
            assert_eq!(page.read(0), Some(hog));
            assert_eq!(page.read(1), Some(net));
            assert_eq!(page.read(2), None);
        }

        #[test]
        fn a_page_of_another_layout_is_not_read() {
            let page = Page::new();
            page.publish(1);
            page.version.store(VERSION + 1, Ordering::Release);
            assert_eq!(page.count(), None);
            page.version.store(VERSION, Ordering::Release);
            page.count.store(CELLS as u64 + 1, Ordering::Relaxed);
            assert_eq!(page.count(), None);
        }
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
