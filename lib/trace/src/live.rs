// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

pub const AT: usize = 0x14_0000_0000;
pub const SIZE: u64 = 4096;
const N: usize = 64;

#[repr(C)]
pub struct Page(pub [Lane; 2]);
const _: () = assert!(size_of::<Page>() <= SIZE as usize);

#[repr(C)]
pub struct Lane {
    head: AtomicU64,
    slots: [[AtomicU64; 3]; N],
}

impl Lane {
    /// Only the stack owning this lane publishes.
    pub fn publish(&self, begin: u64, end: u64) -> u64 {
        let head = self.head.load(SeqCst);
        let Some(next) = head.checked_add(1) else {
            return 0;
        };
        let slot = &self.slots[head as usize % N];
        slot[0].store(0, SeqCst);
        slot[1].store(begin, SeqCst);
        slot[2].store(end, SeqCst);
        slot[0].store(next, SeqCst);
        self.head.store(next, SeqCst);
        next
    }

    pub fn read(&self, cursor: &mut u64, mut emit: impl FnMut(u64, u64, u64)) -> u64 {
        let head = self.head.load(SeqCst);
        let first = head.saturating_sub(N as u64).max(*cursor);
        let mut lost = first - *cursor;
        for n in first..head {
            let slot = &self.slots[n as usize % N];
            let seq = slot[0].load(SeqCst);
            let begin = slot[1].load(SeqCst);
            let end = slot[2].load(SeqCst);
            if (cfg!(feature = "break-live-torn") || (seq == n + 1 && slot[0].load(SeqCst) == seq))
                && begin <= end
            {
                emit(begin, end, seq);
            } else {
                lost += 1;
            }
        }
        *cursor = head;
        lost
    }
}

#[test]
fn concurrent_wrap_keeps_sequence_and_fields_together() {
    extern crate std;
    let lane = Lane {
        head: AtomicU64::new(0),
        slots: [const { [const { AtomicU64::new(0) }; 3] }; N],
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for n in 1..=100_000 {
                lane.publish(n, n * 3);
            }
        });
        let (mut cursor, mut last, mut seen, mut lost) = (0, 0, 0, 0);
        while cursor < 100_000 {
            lost += lane.read(&mut cursor, |a, b, mark| {
                assert_eq!(a, mark);
                assert!(a > last);
                assert_eq!(b, 3 * a);
                last = a;
                seen += 1;
            });
        }
        assert_eq!(seen + lost, 100_000);
        assert_eq!(last, 100_000);
    });
}

#[test]
fn wrap_and_unpublished_overwrite() {
    let lane = Lane {
        head: AtomicU64::new(0),
        slots: [const { [const { AtomicU64::new(0) }; 3] }; N],
    };
    for n in 0..80 {
        lane.publish(n, n + 1);
    }
    lane.slots[16][0].store(0, SeqCst);
    let mut cursor = 0;
    let mut next = 17;
    assert_eq!(
        lane.read(&mut cursor, |a, b, _| {
            assert_eq!((a, b), (next, next + 1));
            next += 1;
        }),
        17
    );
    assert_eq!(next, 80);
    assert_eq!(lane.read(&mut cursor, |_, _, _| panic!()), 0);
}
