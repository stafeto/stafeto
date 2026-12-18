// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The ring of time stamps of one CPU (the kernel feature `stamps`, a
//! debug build). A record is two words: the counter ticks, then the key,
//! the point and the CPU (abi::INFO_STAMPS). Only the owner writes, with
//! interrupts masked, with plain stores and no lock: the words and the
//! count are atomics that the owner loads and stores relaxed (one
//! instruction each), and the count goes last with release, so that a
//! reader on another CPU that sees it sees the records below it. A full
//! ring writes over its oldest record. The memory comes from frames at
//! boot (`install`); a ring without memory takes no record.

use abi::STAMPS_BATCH;
use core::sync::atomic::{
    AtomicPtr, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
    fence,
};

/// What a read of the ring gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Batch {
    /// The records given, at most abi::STAMPS_BATCH.
    pub count: u64,
    /// The number of the record after the last one given.
    pub next: u64,
    /// The records the ring has made in all.
    pub head: u64,
    /// The leading records among `count` that the owner wrote over while
    /// they were read: the reader drops them.
    pub torn: u64,
}

/// The words of a record: the ticks, and the key, point and CPU.
pub fn pack(time: u64, point: u8, cpu: u8, key: u32) -> [u64; 2] {
    [
        time,
        u64::from(key) | u64::from(point) << 32 | u64::from(cpu) << 40,
    ]
}

/// The ring: a power of two of records in memory the owner got.
pub struct Ring {
    words: AtomicPtr<AtomicU64>,
    /// The records in the ring minus one (a power of two minus one), 0 while
    /// there is no memory: what a read uses.
    mask: AtomicU64,
    /// What the owner's `push` uses: `mask`, or 0 once the ring is frozen.
    write_mask: AtomicU64,
    /// The number of the next record.
    head: AtomicU64,
}

impl Ring {
    /// A ring without memory.
    pub const fn new() -> Ring {
        Ring {
            words: AtomicPtr::new(core::ptr::null_mut()),
            mask: AtomicU64::new(0),
            write_mask: AtomicU64::new(0),
            head: AtomicU64::new(0),
        }
    }

    /// Gives the ring `records` records at `words`, which must hold zero
    /// or more records already written by nobody.
    ///
    /// # Safety
    /// `words` points at `2 * records` words that live for good and that
    /// nothing else uses, and `records` is a power of two above 1.
    pub unsafe fn install(&self, words: *mut u64, records: usize) {
        assert!(records.is_power_of_two() && records > 1, "a ring of stamps");
        self.head.store(0, Relaxed);
        self.words.store(words.cast(), Relaxed);
        self.mask.store(records as u64 - 1, Release);
        self.write_mask.store(records as u64 - 1, Release);
    }

    /// Stops the ring taking records, for good: the records it holds stay,
    /// so that a dump that takes long reads what the load made, not what
    /// the idle CPU wrote meanwhile. Any CPU; the owner may finish the
    /// record it is writing.
    pub fn freeze(&self) {
        self.write_mask.store(0, Relaxed);
    }

    /// Whether the ring has memory.
    pub fn is_installed(&self) -> bool {
        self.mask.load(Relaxed) != 0
    }

    /// Whether the ring takes records: it has memory and no freeze came.
    pub fn is_live(&self) -> bool {
        self.write_mask.load(Relaxed) != 0
    }

    /// Writes a record, over the oldest when the ring is full. The owner
    /// only, with interrupts masked. O(1): about a dozen instructions.
    #[inline(always)]
    pub fn push(&self, time: u64, point: u8, cpu: u8, key: u32) {
        self.push_words(pack(time, point, cpu, key));
    }

    /// Writes a record of two words that the caller packed (`push`, and the
    /// samples of the program counter, abi::pack_pc).
    #[inline(always)]
    pub fn push_words(&self, [w0, w1]: [u64; 2]) {
        let mask = self.write_mask.load(Relaxed);
        if mask == 0 {
            return;
        }
        let n = self.head.load(Relaxed);
        // SAFETY: `install` gave `mask + 1` records of two words, and the
        // place is below that.
        unsafe {
            let at = self.words.load(Relaxed).add(((n & mask) * 2) as usize);
            (*at).store(w0, Relaxed);
            (*at.add(1)).store(w1, Relaxed);
        }
        self.head.store(n + 1, Release);
    }

    /// Up to abi::STAMPS_BATCH records from number `first` on, in order, to
    /// `put(i, words)`; a `first` past the head gives none, one older than
    /// the ring holds starts at the oldest record. Reads from any CPU and
    /// changes nothing: the owner may write meanwhile, and the records it
    /// wrote over during the read are counted in `torn`.
    pub fn read(&self, first: u64, mut put: impl FnMut(usize, [u64; 2])) -> Batch {
        let mask = self.mask.load(Acquire);
        if mask == 0 {
            return Batch::default();
        }
        let len = mask + 1;
        let head = self.head.load(Acquire);
        let start = if cfg!(feature = "break-stamps-wrap") {
            first.min(head)
        } else {
            first.max(head.saturating_sub(len)).min(head)
        };
        let count = (head - start).min(STAMPS_BATCH as u64);
        let words = self.words.load(Acquire);
        for i in 0..count {
            // SAFETY: as in `push`.
            let (w0, w1) = unsafe {
                let at = words.add((((start + i) & mask) * 2) as usize);
                ((*at).load(Relaxed), (*at.add(1)).load(Relaxed))
            };
            put(i as usize, [w0, w1]);
        }
        // The owner wrote over the records from `start` up to this number
        // while they were read. The fence orders the loads of the words above
        // before the load of the head. When the head is `now`, the owner may
        // be writing record `now`, which takes the place of record
        // `now - len`: that record counts as torn too.
        fence(Acquire);
        let now = self.head.load(Relaxed);
        let torn = (now + 1)
            .saturating_sub(len)
            .saturating_sub(start)
            .min(count);
        let next = if cfg!(feature = "break-stamps-portion") {
            start + count + u64::from(count == STAMPS_BATCH as u64)
        } else {
            start + count
        };
        Batch {
            count,
            next,
            head,
            torn,
        }
    }
}

/// The sampler of the program counter of one CPU (the kernel feature
/// `stamps-pc`): its own deadline, which the timer takes besides the others,
/// and the counters of what came of the deadlines. The owner CPU only writes
/// (the fields are atomics so that a reader on another CPU may load them).
///
/// A period is spread uniformly over half to one and a half of the mean, by
/// a shift register of the CPU (xorshift32), so that the samples do not fall
/// in step with periods of the system (a budget of 1 ms, a watchdog of
/// 250 us). The next deadline counts from the instant of the sample, never
/// from the last deadline: a deadline that came due while the kernel ran
/// or the CPU slept is skipped with no catch-up burst.
pub struct Sampler {
    /// The ticks when a sample is due; 0 while none is set.
    due: AtomicU64,
    /// The shift register; never 0.
    shift: AtomicU64,
    taken: AtomicU64,
    kernel: AtomicU64,
    idle: AtomicU64,
}

impl Sampler {
    pub const fn new() -> Sampler {
        Sampler {
            due: AtomicU64::new(0),
            shift: AtomicU64::new(1),
            taken: AtomicU64::new(0),
            kernel: AtomicU64::new(0),
            idle: AtomicU64::new(0),
        }
    }

    /// Seeds the register (the CPU's number and the ticks), never to 0.
    pub fn seed(&self, seed: u64) {
        self.shift.store((seed as u32 | 1) as u64, Relaxed);
    }

    /// The interval to the next deadline for the mean `period` ticks: from
    /// half of it up to one and a half, uniformly.
    pub fn interval(&self, period: u64) -> u64 {
        let mut x = self.shift.load(Relaxed) as u32;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.shift.store(u64::from(x), Relaxed);
        if cfg!(feature = "break-pc-no-jitter") {
            return period;
        }
        period / 2 + ((u64::from(x) * period) >> 32)
    }

    /// The deadline the timer takes at `now`: the one set, or a new one when
    /// none is set or the one set is older than the longest period (the CPU
    /// slept or ran the kernel, and the first sample of a stint at EL0 would
    /// be its first instant).
    pub fn deadline(&self, now: u64, period: u64) -> u64 {
        let due = self.due.load(Relaxed);
        if due == 0 || due.saturating_add(period * 3 / 2) < now {
            let due = now + self.interval(period);
            self.due.store(due, Relaxed);
            return due;
        }
        due
    }

    /// An interrupt came from EL0 at `now`: whether a sample is due (the
    /// caller records the saved address). The next deadline begins at `now`.
    pub fn take(&self, now: u64, period: u64) -> bool {
        let due = self.due.load(Relaxed);
        if due == 0 || now < due {
            return false;
        }
        let next = if cfg!(feature = "break-pc-catch-up") {
            due + self.interval(period)
        } else {
            now + self.interval(period)
        };
        self.due.store(next, Relaxed);
        self.taken.store(self.taken.load(Relaxed) + 1, Relaxed);
        true
    }

    /// The deadline came due at `now` with no entry from EL0 behind it
    /// (the kernel ran, or the CPU was idle): counted, skipped.
    pub fn miss(&self, now: u64, period: u64, idle: bool) {
        let due = self.due.load(Relaxed);
        if due == 0 || now < due {
            return;
        }
        self.due.store(now + self.interval(period), Relaxed);
        let c = if idle { &self.idle } else { &self.kernel };
        c.store(c.load(Relaxed) + 1, Relaxed);
    }

    /// The samples taken, the deadlines missed with the kernel running and
    /// with the CPU idle.
    pub fn counts(&self) -> [u64; 3] {
        [
            self.taken.load(Relaxed),
            self.kernel.load(Relaxed),
            self.idle.load(Relaxed),
        ]
    }
}

impl Default for Sampler {
    fn default() -> Sampler {
        Sampler::new()
    }
}

/// The records of a ring of samples of the program counter: 16 384 of 16
/// bytes, 256 KiB.
pub const PC_RECORDS: usize = 16384;
const _: () = ::core::assert!(crate::layout::USER_END <= 1 << abi::PC_ADDRESS_BITS);
const _: () = ::core::assert!(PC_RECORDS.is_power_of_two());

impl Default for Ring {
    fn default() -> Ring {
        Ring::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn ring(records: usize) -> (Ring, &'static mut [u64]) {
        let words: &'static mut [u64] = vec![0u64; records * 2].leak();
        let ring = Ring::new();
        // SAFETY: the memory is leaked, so it lives for good, and only this
        // ring uses it.
        unsafe { ring.install(words.as_mut_ptr(), records) };
        (ring, words)
    }

    /// Every record from number `first` on, portion after portion, with
    /// the numbers of the portions' first records.
    fn dump(ring: &Ring, mut first: u64) -> (Vec<[u64; 2]>, Vec<Batch>) {
        let (mut all, mut batches) = (Vec::new(), Vec::new());
        loop {
            let mut got = Vec::new();
            let b = ring.read(first, |_, w| got.push(w));
            batches.push(b);
            if b.count == 0 {
                return (all, batches);
            }
            all.extend(got.into_iter().skip(b.torn as usize));
            first = b.next;
        }
    }

    fn rec(n: u64) -> [u64; 2] {
        pack(1000 + n, (n % 6 + 1) as u8, (n % 4) as u8, n as u32)
    }

    fn fill(ring: &Ring, from: u64, to: u64) {
        for n in from..to {
            let [t, _] = rec(n);
            ring.push(t, (n % 6 + 1) as u8, (n % 4) as u8, n as u32);
        }
    }

    #[test]
    fn a_ring_without_memory_takes_and_gives_nothing() {
        let ring = Ring::new();
        ring.push(1, 2, 3, 4);
        assert!(!ring.is_installed());
        assert_eq!(ring.read(0, |_, _| panic!("a record")), Batch::default());
    }

    #[test]
    fn a_frozen_ring_takes_no_more_records_and_keeps_what_it_holds() {
        let (ring, _) = ring(16);
        fill(&ring, 0, 20);
        ring.freeze();
        fill(&ring, 20, 40);
        let (all, batches) = dump(&ring, 0);
        // The oldest record of a full ring may be the one being written
        // over, so a read leaves it out.
        assert_eq!(all, (5..20).map(rec).collect::<Vec<_>>());
        assert_eq!(batches[0].head, 20);
    }

    #[test]
    fn a_record_has_the_ticks_then_key_point_and_cpu() {
        assert_eq!(pack(7, 2, 3, 0x1234), [7, 0x1234 | 2 << 32 | 3 << 40]);
    }

    #[test]
    fn records_come_back_in_order_before_the_ring_wraps() {
        let (ring, _) = ring(16);
        fill(&ring, 0, 10);
        let (all, _) = dump(&ring, 0);
        assert_eq!(all, (0..10).map(rec).collect::<Vec<_>>());
    }

    #[test]
    fn a_wrapped_ring_gives_the_newest_records_and_none_that_were_written_over() {
        let (ring, _) = ring(16);
        fill(&ring, 0, 40);
        let (all, batches) = dump(&ring, 0);
        assert_eq!(all, (25..40).map(rec).collect::<Vec<_>>());
        assert_eq!(batches[0].head, 40);
        // The next record after the last is the head.
        assert_eq!(batches.iter().map(|b| b.count).sum::<u64>(), 16);
        // One of them, the oldest, is torn.
        assert_eq!(batches[0].torn, 1);
        // A cursor inside the ring goes on from there.
        let (tail, _) = dump(&ring, 30);
        assert_eq!(tail, (30..40).map(rec).collect::<Vec<_>>());
    }

    #[test]
    fn a_dump_in_portions_loses_no_record_at_a_portion_edge() {
        let records = 4 * STAMPS_BATCH.next_power_of_two();
        let (ring, _) = ring(records);
        let made = 3 * STAMPS_BATCH as u64 + 7;
        fill(&ring, 0, made);
        let (all, batches) = dump(&ring, 0);
        assert_eq!(all, (0..made).map(rec).collect::<Vec<_>>());
        assert_eq!(
            batches.iter().map(|b| b.count).collect::<Vec<_>>(),
            [60, 60, 60, 7, 0]
        );
        assert_eq!(batches[0].next, 60);
        assert_eq!(batches[3].next, made);
    }

    #[test]
    fn a_cursor_past_the_head_gives_nothing() {
        let (ring, _) = ring(16);
        fill(&ring, 0, 5);
        let b = ring.read(99, |_, _| panic!("a record"));
        assert_eq!((b.count, b.next, b.head), (0, 5, 5));
    }

    #[test]
    fn records_the_owner_wrote_over_during_a_read_are_counted_torn() {
        let (ring, _) = ring(128);
        fill(&ring, 0, 128);
        // The owner writes 10 records while the reader takes the first.
        let mut got = Vec::new();
        let b = ring.read(0, |i, w| {
            got.push(w);
            if i == 0 {
                fill(&ring, 128, 138);
            }
        });
        assert_eq!((b.count, b.torn, b.next), (60, 11, 60));
        // The records after the torn ones are the true ones.
        assert_eq!(&got[11..], &(11..60).map(rec).collect::<Vec<_>>()[..]);
    }

    #[test]
    fn the_record_the_owner_is_writing_during_a_read_is_counted_torn() {
        let (ring, words) = ring(16);
        // Records 0..=16 are published: the head is 17, the ring holds 1..=16.
        fill(&ring, 0, 17);
        // The owner starts record 17, which takes the place of record 1: it
        // has written the first word only.
        words[2] = 1017;
        let mut got = Vec::new();
        let b = ring.read(0, |_, w| got.push(w));
        assert_eq!((b.count, b.head), (16, 17));
        // Record 1 came back with the new ticks and the old key.
        assert_eq!(got[0], [1017, rec(1)[1]]);
        assert_eq!(b.torn, 1);
    }

    #[test]
    fn the_record_is_whole_before_the_count_shows_it() {
        let (ring, words) = ring(16);
        ring.push(11, 5, 1, 99);
        assert_eq!(ring.head.load(Relaxed), 1);
        assert_eq!(words[0], 11);
        assert_eq!(words[1], pack(11, 5, 1, 99)[1]);
    }

    const P: u64 = 1000;

    #[test]
    fn a_pc_ring_of_the_full_size_keeps_the_newest_records_and_bounds_its_reads() {
        let (ring, _) = ring(PC_RECORDS);
        let made = PC_RECORDS as u64 + 100;
        for n in 0..made {
            ring.push_words(abi::pack_pc(n, 0x1000 + n, (n % 7) as u16, 1));
        }
        let (all, batches) = dump(&ring, 0);
        // The oldest record of a full ring may be the one being written over.
        assert_eq!(all.len(), PC_RECORDS - 1);
        assert_eq!(abi::unpack_pc(all[0]).0, 101);
        assert_eq!(abi::unpack_pc(*all.last().unwrap()).0, made - 1);
        assert!(batches.iter().all(|b| b.count <= STAMPS_BATCH as u64));
        assert_eq!(batches[0].head, made);
    }

    #[test]
    fn a_pc_record_keeps_ticks_address_thread_and_process() {
        let [w0, w1] = abi::pack_pc(5, 0x40_0abc, 12, 3);
        let (ring, _) = ring(16);
        ring.push_words([w0, w1]);
        let mut got = [0; 2];
        ring.read(0, |_, w| got = w);
        assert_eq!(abi::unpack_pc(got), (5, 0x40_0abc, 12, 3));
    }

    #[test]
    fn the_intervals_spread_over_half_to_one_and_a_half_periods() {
        let s = Sampler::new();
        s.seed(0x1234_5678);
        let (mut lo, mut hi, mut sum) = (u64::MAX, 0, 0);
        for _ in 0..20_000 {
            let i = s.interval(P);
            assert!((P / 2..=P + P / 2).contains(&i), "{i}");
            (lo, hi, sum) = (lo.min(i), hi.max(i), sum + i);
        }
        // Uniform: the extremes near the bounds and the mean near the period.
        assert!(lo < P / 2 + 20 && hi > P + P / 2 - 20, "{lo} {hi}");
        let mean = sum / 20_000;
        assert!(mean.abs_diff(P) < 10, "{mean}");
        // No two intervals in a row alike, as a fixed period would give.
        let a = s.interval(P);
        assert!((0..50).any(|_| s.interval(P) != a));
    }

    #[test]
    fn a_deadline_that_came_due_is_taken_once_with_no_catch_up() {
        let s = Sampler::new();
        s.seed(7);
        let first = s.deadline(10_000, P);
        assert!(first >= 10_000 + P / 2);
        // Not due yet: no sample, the deadline stands.
        assert!(!s.take(first - 1, P));
        assert_eq!(s.deadline(first - 1, P), first);
        // Due 5 periods late: one sample, and the next deadline is a period
        // from the sample, not a burst of past ones.
        let late = first + 5 * P;
        assert!(s.take(late, P));
        assert!(!s.take(late + 1, P), "a second sample at once");
        let next = s.deadline(late + 1, P);
        assert!(next >= late + P / 2, "{next}");
        assert_eq!(s.counts(), [1, 0, 0]);
    }

    #[test]
    fn a_missed_deadline_is_counted_by_where_it_came_due() {
        let s = Sampler::new();
        s.seed(9);
        let due = s.deadline(0, P);
        s.miss(due - 1, P, false);
        assert_eq!(s.counts(), [0, 0, 0]);
        s.miss(due, P, false);
        let due = s.deadline(due, P);
        s.miss(due, P, true);
        assert_eq!(s.counts(), [0, 1, 1]);
        // A missed deadline gives no sample.
        assert!(!s.take(due, P));
        assert_eq!(s.counts()[0], 0);
    }

    #[test]
    fn a_stale_deadline_is_made_anew() {
        let s = Sampler::new();
        s.seed(3);
        let old = s.deadline(100, P);
        // The CPU slept for a second: the first sample after it is not at the
        // first instant.
        let now = 1_000_000;
        let new = s.deadline(now, P);
        assert!(new > old && new >= now + P / 2);
    }
}
