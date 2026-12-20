// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rings of the CPUs read one after the other are merged into the order of the counter. A
//! record is released when its time is not later than the watermark of the pass: the counter
//! value taken before the first ring was read, less a slack. Every record stamped before that
//! value was in its ring when the pass read it. A record later than the watermark waits for the
//! next pass. Each CPU holds a bounded queue; a record that does not fit is lost and counted.

use crate::calls::{CPUS, Stamp};
use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Records held for each CPU.
pub const PENDING: usize = 4096;

pub struct Merger {
    pending_gap: Vec<bool>,
    queues: Vec<VecDeque<Stamp>>,
    pub lost: u64,
}

impl Merger {
    pub fn new(cpus: usize) -> Merger {
        Merger {
            pending_gap: alloc::vec![false;cpus.min(CPUS)],
            queues: (0..cpus.min(CPUS))
                .map(|_| VecDeque::with_capacity(PENDING))
                .collect(),
            lost: 0,
        }
    }

    pub fn gap(&mut self, cpu: usize) {
        if let Some(pending) = self.pending_gap.get_mut(cpu) {
            *pending = true;
        }
    }

    /// A record of one ring, in the order the ring has them.
    pub fn push(&mut self, s: Stamp) {
        let Some(q) = self.queues.get_mut(usize::from(s.cpu)) else {
            self.lost += 1;
            return;
        };
        let gap = &mut self.pending_gap[usize::from(s.cpu)];
        if q.len() + usize::from(*gap) >= PENDING {
            self.lost += 1;
            *gap = true;
            return;
        }
        if core::mem::take(gap) {
            q.push_back(Stamp {
                point: super::calls::GAP,
                ..s
            });
        }
        q.push_back(s);
    }

    pub fn held(&self) -> usize {
        self.queues.iter().map(VecDeque::len).sum()
    }

    /// Gives the records with time up to `watermark` in the order of time to `f`.
    pub fn release(&mut self, watermark: u64, mut f: impl FnMut(&Stamp)) {
        loop {
            let next = self
                .queues
                .iter()
                .enumerate()
                .filter_map(|(i, q)| q.front().filter(|s| s.t <= watermark).map(|s| (s.t, i)))
                .min();
            let Some((_, i)) = next else { return };
            if let Some(s) = self.queues[i].pop_front() {
                f(&s);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(t: u64, cpu: u8) -> Stamp {
        Stamp {
            t,
            cpu,
            point: 3,
            key: 0,
            serial: 0,
        }
    }

    #[test]
    fn rings_merge_in_time_and_hold_the_later_records() {
        let mut m = Merger::new(2);
        for t in [1, 4, 9] {
            m.push(at(t, 0));
        }
        for t in [2, 3, 12] {
            m.push(at(t, 1));
        }
        let mut seen = Vec::new();
        m.release(10, |s| seen.push(s.t));
        assert_eq!(seen, [1, 2, 3, 4, 9]);
        assert_eq!(m.held(), 1);
        m.release(20, |s| seen.push(s.t));
        assert_eq!(seen.last(), Some(&12));
    }

    #[test]
    fn a_full_queue_and_an_unknown_cpu_lose_records_and_count_them() {
        let mut m = Merger::new(1);
        for t in 0..PENDING as u64 + 5 {
            m.push(at(t, 0));
        }
        m.push(at(0, 3));
        assert_eq!(m.lost, 6);
        assert_eq!(m.held(), PENDING);
    }
}
