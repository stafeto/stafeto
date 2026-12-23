// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lines the kernel wrote on its own port before the driver began (spec 3.2,
//! 16.3). The kernel keeps them in its boot log, a log of its own that the
//! rings do not touch (object_info LOG with abi::LOG_BOOT), and the driver reads it
//! once, at its first start, for the mirror of the console only: the port has the
//! lines already. The reading goes in steps of one call each, up to LOG_BATCH
//! records, at most `STEPS_MAX` of them, and the driver does it before it says a
//! line of its own, so the mirror holds the lines in the order of their times.

use crate::log::Records;
use abi::{LOG_BATCH, LogBatch};

/// The steps at most: the boot log of the kernel holds 128 records
/// (kernel::log::BOOT_RECORDS), which is 11 batches. The size is no part of the ABI;
/// a log longer than this reading is left unread and counts as lost.
pub const STEPS_MAX: usize = 11;

/// The reading of the boot log.
pub struct Boot {
    /// The cursor of the next call, as object_info LOG takes it: the number of
    /// the next record plus 1.
    cursor: u64,
    steps: usize,
    done: bool,
    /// The records given to the mirror.
    pub records: u64,
    /// The records the kernel's log did not hold (it was full) and the records
    /// this reading left unread.
    pub lost: u64,
}

impl Boot {
    pub const fn new() -> Boot {
        Boot {
            cursor: 1,
            steps: 0,
            done: false,
            records: 0,
            lost: 0,
        }
    }

    /// A reading that does nothing: the driver restarted, or has no mirror.
    pub fn skip(&mut self) {
        self.done = true;
    }

    pub fn done(&self) -> bool {
        self.done
    }

    /// One step: `peek(cursor, records)` is the call (rt::sys::log_peek_boot) and
    /// `put(text, ticks)` takes the text of each record with the counter at which the
    /// kernel wrote it. Gives false once the reading is over: the log is read to its end, the
    /// call failed (a kernel with no boot log), or `STEPS_MAX` steps were made.
    pub fn step(
        &mut self,
        peek: &mut impl FnMut(u64, &mut Records) -> Option<(LogBatch, u64)>,
        records: &mut Records,
        mut put: impl FnMut(&[u8], u64),
    ) -> bool {
        if self.done {
            return false;
        }
        self.steps += 1;
        let Some((batch, next)) = peek(self.cursor, records) else {
            self.done = true;
            return false;
        };
        let count = (batch.count as usize).min(LOG_BATCH);
        for bytes in &records[..count] {
            if let Ok(r) = crate::log::record(bytes) {
                put(r.text, r.time);
                self.records += 1;
            }
        }
        self.cursor = next;
        // The log's count of what did not fit is the same in each answer.
        self.lost = batch.lost;
        if count == 0 || batch.left == 0 {
            self.done = true;
        } else if self.steps >= STEPS_MAX {
            self.lost += batch.left;
            self.done = true;
        }
        !self.done
    }
}

impl Default for Boot {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::{LOG_KERNEL_KIND, LOG_KIND_AT, LOG_LEN_AT, LOG_RECORD, LOG_TEXT_AT};
    use std::vec::Vec;

    fn raw(time: u64, text: &[u8]) -> [u8; LOG_RECORD] {
        let mut r = [0; LOG_RECORD];
        r[..8].copy_from_slice(&time.to_le_bytes());
        r[LOG_KIND_AT] = LOG_KERNEL_KIND;
        r[LOG_LEN_AT] = text.len() as u8;
        r[LOG_TEXT_AT..LOG_TEXT_AT + text.len()].copy_from_slice(text);
        r
    }

    /// The kernel's call over `log` (records) with `missed` records that did not fit.
    fn call(
        log: &[[u8; LOG_RECORD]],
        missed: u64,
    ) -> impl FnMut(u64, &mut Records) -> Option<(LogBatch, u64)> + '_ {
        move |cursor, into| {
            assert!(cursor >= 1);
            let from = ((cursor - 1) as usize).min(log.len());
            let part = &log[from..];
            let count = part.len().min(LOG_BATCH);
            into[..count].copy_from_slice(&part[..count]);
            Some((
                LogBatch {
                    count: count as u64,
                    lost: missed,
                    left: (part.len() - count) as u64,
                },
                (from + count) as u64 + 1,
            ))
        }
    }

    fn run(log: &[[u8; LOG_RECORD]], missed: u64) -> (Vec<(Vec<u8>, u64)>, Boot, usize) {
        let mut boot = Boot::new();
        let mut got = Vec::new();
        let mut records: Records = [[0; LOG_RECORD]; LOG_BATCH];
        let mut peek = call(log, missed);
        let mut steps = 0;
        while boot.step(&mut peek, &mut records, |t, ticks| {
            got.push((t.to_vec(), ticks))
        }) {
            steps += 1;
        }
        (got, boot, steps + 1)
    }

    #[test]
    fn the_boot_log_is_read_whole_in_order_in_batches() {
        let log: Vec<_> = (0..30u64)
            .map(|n| raw(100 + n, format!("line {n}\n").as_bytes()))
            .collect();
        let (got, boot, steps) = run(&log, 0);
        assert_eq!(got.len(), 30);
        for (n, (text, ticks)) in got.iter().enumerate() {
            assert_eq!(text, format!("line {n}\n").as_bytes());
            assert_eq!(*ticks, 100 + n as u64);
        }
        assert_eq!((boot.records, boot.lost, steps), (30, 0, 3));
    }

    #[test]
    fn an_empty_log_and_a_kernel_without_one_end_the_reading() {
        let (got, boot, steps) = run(&[], 0);
        assert!(got.is_empty());
        assert_eq!((boot.records, boot.lost, steps), (0, 0, 1));
        let mut boot = Boot::new();
        let mut records: Records = [[0; LOG_RECORD]; LOG_BATCH];
        assert!(!boot.step(&mut |_, _| None, &mut records, |_, _| panic!("a record")));
        assert!(boot.done());
    }

    #[test]
    fn what_the_kernel_could_not_hold_is_the_loss() {
        let log: Vec<_> = (0..128u64).map(|n| raw(n, b"x\n")).collect();
        let (got, boot, steps) = run(&log, 9);
        assert_eq!(
            (got.len(), boot.records, boot.lost, steps),
            (128, 128, 9, 11)
        );
    }

    #[test]
    fn a_log_longer_than_the_steps_leaves_the_rest_as_lost() {
        let log: Vec<_> = (0..200u64).map(|n| raw(n, b"x\n")).collect();
        let (got, boot, steps) = run(&log, 0);
        assert_eq!((got.len(), steps), (STEPS_MAX * LOG_BATCH, STEPS_MAX));
        assert_eq!(boot.lost, 200 - (STEPS_MAX * LOG_BATCH) as u64);
    }

    #[test]
    fn a_skipped_reading_does_nothing() {
        let mut boot = Boot::new();
        boot.skip();
        let mut records: Records = [[0; LOG_RECORD]; LOG_BATCH];
        assert!(
            !boot.step(&mut |_, _| panic!("a call"), &mut records, |_, _| panic!(
                "a record"
            ))
        );
    }
}
