// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Reads the rings of the kernel's time stamps (`object_info(STAMPS)`, one CPU, without changing
//! the ring) from where the last pass stopped, with a bound on the work of a pass. What the
//! kernel wrote over before the reader came, and the leading records it marks torn, are lost and
//! counted. The first read of a ring starts at its head: the history before the program started
//! is no business of a live export.

use crate::calls::Stamp;
use crate::merge::Merger;
use alloc::vec::Vec;

pub const BATCH: usize = abi::STAMPS_BATCH;

/// The reply of one read, as `rt::sys::StampsBatch` has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch {
    pub count: u64,
    pub next: u64,
    pub head: u64,
    pub torn: u64,
}

pub trait Rings {
    fn cpus(&self) -> usize;
    /// None when the CPU has no ring or the kernel has no stamps.
    fn read(&mut self, cpu: usize, first: u64, out: &mut [[u64; 2]; BATCH]) -> Option<Batch>;
}

pub struct Reader {
    cursor: Vec<Option<u64>>,
    /// The head of each ring at the first read and at the last: what the kernel wrote since.
    first_head: Vec<u64>,
    last_head: Vec<u64>,
    pub read: u64,
    pub lost: u64,
    /// Records the kernel's cursors say were read intact in a batch and that no one passed on to
    /// the merge: the invariant of the books between what the ring reported and what the reader
    /// kept. Always 0 in the program.
    pub skipped: u64,
    #[cfg(feature = "break-drop-every-second")]
    flip: bool,
}

impl Reader {
    pub fn new(cpus: usize) -> Reader {
        Reader {
            cursor: alloc::vec![None; cpus],
            first_head: alloc::vec![0; cpus],
            last_head: alloc::vec![0; cpus],
            read: 0,
            lost: 0,
            skipped: 0,
            #[cfg(feature = "break-drop-every-second")]
            flip: false,
        }
    }

    /// The records the kernel wrote to the rings since the first read of each. At any moment
    /// `read + lost` is this number less the records still unread in the rings.
    pub fn produced(&self) -> u64 {
        self.last_head
            .iter()
            .zip(&self.first_head)
            .map(|(last, first)| last.saturating_sub(*first))
            .sum()
    }

    /// One pass: at most `batches` reads of each ring.
    pub fn pass(
        &mut self,
        rings: &mut impl Rings,
        merger: &mut Merger,
        batches: usize,
        serial_of: &mut dyn FnMut(u16) -> u32,
    ) {
        let mut words = [[0u64; 2]; BATCH];
        for cpu in 0..rings.cpus().min(self.cursor.len()) {
            for _ in 0..batches {
                let first = self.cursor[cpu].unwrap_or(0);
                let Some(b) = rings.read(cpu, first, &mut words) else {
                    break;
                };
                let count = b.count.min(BATCH as u64);
                if self.cursor[cpu].is_none() {
                    // The head is where the history ends.
                    self.cursor[cpu] = Some(b.head);
                    self.first_head[cpu] = b.head;
                    self.last_head[cpu] = b.head;
                    break;
                }
                self.last_head[cpu] = b.head;
                let torn = b.torn.min(count);
                let lost = b.next.saturating_sub(count).saturating_sub(first) + torn;
                self.lost += lost;
                if lost != 0 {
                    merger.gap(cpu);
                }
                let before = self.read;
                for w in &words[torn as usize..count as usize] {
                    #[cfg(feature = "break-drop-every-second")]
                    {
                        self.flip = !self.flip;
                        if self.flip {
                            continue;
                        }
                    }
                    self.read += 1;
                    let mut stamp = Stamp::from_words(*w);
                    // The process of a thread is asked for as the record is read, and kept in
                    // it: the number may belong to another process by the time of the export.
                    if matches!(
                        stamp.point,
                        abi::STAMP_RUN | abi::STAMP_READY | abi::STAMP_SYS_IN | abi::STAMP_SYS_OUT
                    ) {
                        stamp.serial = serial_of((stamp.key & 0xffff) as u16);
                    }
                    merger.push(stamp);
                }
                self.skipped += (count - torn).saturating_sub(self.read - before);
                self.cursor[cpu] = Some(b.next);
                if count == 0 || b.next >= b.head {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
pub mod fake {
    use super::*;

    /// Rings in memory: the records of each CPU and where its oldest one stands.
    pub struct Fake {
        pub rings: Vec<(u64, Vec<[u64; 2]>)>,
    }

    impl Fake {
        pub fn head(&self, cpu: usize) -> u64 {
            self.rings[cpu].0 + self.rings[cpu].1.len() as u64
        }
    }

    impl Rings for Fake {
        fn cpus(&self) -> usize {
            self.rings.len()
        }

        fn read(&mut self, cpu: usize, first: u64, out: &mut [[u64; 2]; BATCH]) -> Option<Batch> {
            let (oldest, records) = self.rings.get(cpu)?;
            let start = first.max(*oldest);
            let head = oldest + records.len() as u64;
            let count = (head.saturating_sub(start)).min(BATCH as u64);
            for i in 0..count as usize {
                out[i] = records[(start - oldest) as usize + i];
            }
            Some(Batch {
                count,
                next: start + count,
                head,
                torn: 0,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::Fake;
    use super::*;

    fn word(t: u64, cpu: u8, point: u8, key: u32) -> [u64; 2] {
        [
            t,
            u64::from(cpu) << 40 | u64::from(point) << 32 | u64::from(key),
        ]
    }

    #[test]
    fn the_first_read_skips_history_and_later_reads_continue() {
        let mut f = Fake {
            rings: vec![(0, (0..10).map(|i| word(i, 0, 3, 1)).collect())],
        };
        let (mut r, mut m) = (Reader::new(1), Merger::new(1));
        r.pass(&mut f, &mut m, 2, &mut |_| 0);
        assert_eq!((r.read, m.held()), (0, 0));
        f.rings[0].1.extend((10..130).map(|i| word(i, 0, 3, 1)));
        r.pass(&mut f, &mut m, 1, &mut |_| 0);
        assert_eq!(r.read, 60);
        r.pass(&mut f, &mut m, 4, &mut |_| 0);
        assert_eq!((r.read, r.lost), (120, 0));
    }

    #[test]
    fn a_ring_written_over_counts_what_was_lost() {
        let mut f = Fake {
            rings: vec![(0, (0..5).map(|i| word(i, 0, 3, 1)).collect())],
        };
        let (mut r, mut m) = (Reader::new(1), Merger::new(1));
        r.pass(&mut f, &mut m, 1, &mut |_| 0);
        // The ring now holds records 105..205 only: 100 were written over unread.
        f.rings[0] = (105, (105..205).map(|i| word(i, 0, 3, 1)).collect());
        r.pass(&mut f, &mut m, 4, &mut |_| 0);
        assert_eq!(r.lost, 100);
        assert_eq!(r.read, 100);
    }

    #[test]
    fn every_record_written_is_read_or_counted_lost() {
        let mut f = Fake {
            rings: vec![(0, vec![word(1, 0, 3, 1)]), (0, vec![word(1, 1, 3, 1)])],
        };
        let (mut r, mut m) = (Reader::new(2), Merger::new(2));
        r.pass(&mut f, &mut m, 1, &mut |_| 0);
        for round in 0..5u64 {
            for cpu in 0..2u8 {
                f.rings[usize::from(cpu)]
                    .1
                    .extend((0..(30 + round * 40)).map(|i| word(i, cpu, 3, 1)));
            }
            r.pass(&mut f, &mut m, 1, &mut |_| 0);
        }
        r.pass(&mut f, &mut m, 8, &mut |_| 0);
        assert_eq!(r.read + r.lost, r.produced());
        assert_eq!(r.skipped, 0);
        assert!(r.produced() > 500);
    }

    #[test]
    fn a_cpu_without_a_ring_is_skipped() {
        struct NoRings;
        impl Rings for NoRings {
            fn cpus(&self) -> usize {
                2
            }
            fn read(&mut self, _: usize, _: u64, _: &mut [[u64; 2]; BATCH]) -> Option<Batch> {
                None
            }
        }
        let (mut r, mut m) = (Reader::new(2), Merger::new(2));
        r.pass(&mut NoRings, &mut m, 4, &mut |_| 0);
        assert_eq!(r.read, 0);
    }
}
