// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The counters of the profile of the service (the feature `profile`, which
//! only the images of the measurement turn on): what a request costs the
//! service by parts. Each counter is a relaxed atomic that only grows; once a
//! `posix-net stat` the service prints the totals as records `net: prof <id>
//! <name> <value> ...` (the counters, and `c<method> <count>` for the methods
//! that came), of at most 63 bytes each so that a record is one write of the
//! console and comes whole whatever else is printing; a reader takes the
//! records of one `<id>` and subtracts the totals of the snapshot before a run
//! from those after it. The maxima are the largest value since the snapshot
//! before. Without the feature every function here is empty and costs no
//! instruction at its call sites.
//!
//! The counters: the steps by kind (`step_*`), the line's interrupts (`irq`),
//! the service's notifications to itself (`told`, and `refused` for those the
//! kernel refused), the doorbells rung per queue and the ones the device
//! suppressed (`bell_*`, `skipped`), the frames of the wire (`frames_*`), the
//! checksum work (`sum_n` frames and `sum_bytes` bytes, made on sending and
//! verified on receiving), the copies between a cell of a shared buffer and
//! the socket's queue (`copy_n`, `copy_bytes`), the requests by method (`calls`,
//! and the line `net: profile calls`) with the ticks of the counter they took
//! (`call_ticks`), and the probe of the cost of the device's exits: the ticks
//! around one doorbell (`ring_*`), around the read of the interrupt status
//! (`isr_*`) and around the reopening of the line (`reopen_*`). The time the
//! service itself ran (`ran_ticks`, its thread's own time, which the kernel
//! counts apart from the time of others), the ticks of the steps by kind
//! (`step_rx_ticks`, `step_tx_ticks`, `step_other_ticks`), of the steps of the switch
//! (`switch_ticks`) and of the
//! checksums (`sum_ticks`) give the parts of the time of a request. The
//! connections each member of an SO_REUSEPORT group took, by position in the
//! group (`member0` to `member7`, the groups summed), and the frames the
//! switch passed to each consumer from the wire (`cons0` to `cons7`) say how
//! the workers of a server share the load; both are set when a snapshot is
//! taken. The member counts cost one increment per SYN in every image; `cons` copies
//! the switch's `rx_by` (32 bits, wraps after about 3 h at 190 000 requests a second, harmless
//! for a round of 30 s).

use core::fmt::{self, Write};

macro_rules! counters {
    ($($name:ident = $text:literal),* $(,)?) => {
        /// A counter of the profile.
        #[derive(Clone, Copy)]
        #[repr(usize)]
        #[allow(clippy::enum_variant_names)]
        pub enum Counter { $($name),* }
        /// The names of the counters, in the order of the lines.
        pub const NAMES: &[&str] = &[$($text),*];
    };
}

counters! {
    StepRx = "step_rx",
    StepTx = "step_tx",
    StepWake = "step_wake",
    StepCleanup = "step_cleanup",
    StepSweep = "step_sweep",
    StepResolv = "step_resolv",
    StepRx1 = "step_rx1",
    StepReturn = "step_return",
    StepTimer = "step_timer",
    StepSwitch = "step_switch",
    WakeSwitch = "wake_switch",
    WakeStack = "wake_stack",
    Irq = "irq",
    Told = "told",
    Refused = "refused",
    YieldDeferred = "yield_deferred",
    YieldIdle = "yield_idle",
    YieldServed = "yield_served",
    BellRx = "bell_rx",
    BellTx = "bell_tx",
    Skipped = "skipped",
    FramesRx = "frames_rx",
    FramesTx = "frames_tx",
    SumN = "sum_n",
    SumBytes = "sum_bytes",
    SumTicks = "sum_ticks",
    StepRxTicks = "step_rx_ticks",
    StepTxTicks = "step_tx_ticks",
    StepOtherTicks = "step_other_ticks",
    // The ticks of the switch's steps (the clock's, from the start of a step to its end): the part
    // of the time of CPU 0 that the stack's counters above do not hold once the stack is a
    // consumer of the switch.
    SwitchTicks = "switch_ticks",
    Ran = "ran_ticks",
    // The time of the two threads of the service in ticks of the counter, each as the kernel keeps
    // it (`thread_times`): what the thread ran and the part of it in the kernel. The stack's
    // thread is the service's main thread; the switch thread is the one of the wire. The stack
    // thread's own counters above (`ran_ticks` is the sum over the instances).
    SwitchRan = "switch_ran",
    SwitchSys = "switch_sys",
    StackRan = "stack_ran",
    StackSys = "stack_sys",
    // Frames the ENA switch put on the wire (sent) and took from it (received), the counts of the
    // wire's own books; the counters `frames_rx` and `frames_tx` are the Virtio kinds'.
    EnaRx = "ena_rx",
    EnaTx = "ena_tx",
    EnaRxDropped = "ena_rx_dropped",
    EnaTxDropped = "ena_tx_dropped",
    EnaRxBig = "ena_rx_big",
    EnaTxBig = "ena_tx_big",
    // The entries of the consumers' rings the switch refused (a rule of the entry, the headers or
    // the sums: counted by reason in the tables, and the entries the ring itself refused).
    EnaRefused = "ena_refused",
    CopyN = "copy_n",
    CopyBytes = "copy_bytes",
    Calls = "calls",
    CallTicks = "call_ticks",
    RingN = "ring_n",
    RingTicks = "ring_ticks",
    IsrN = "isr_n",
    IsrTicks = "isr_ticks",
    ReopenN = "reopen_n",
    ReopenTicks = "reopen_ticks",
    // The checksum offload of the switch: frames of the wire taken and those whose sum the device
    // vouched for, frames sent and those the device completes the sum of, and sums the switch
    // completed in software.
    WireRx = "wire_rx",
    // Frames of the wire whose header has any flag (the device said something of the sum).
    RxFlagged = "rx_flagged",
    SumRx = "sum_rx",
    WireTx = "wire_tx",
    SumTx = "sum_tx",
    SumSoft = "sum_soft",
    // The SYNs each member of a group took, by position (reuse.rs), and the frames of the wire
    // the switch passed to each consumer (switch.rs), set at the snapshot.
    Member0 = "member0",
    Member1 = "member1",
    Member2 = "member2",
    Member3 = "member3",
    Member4 = "member4",
    Member5 = "member5",
    Member6 = "member6",
    Member7 = "member7",
    Cons0 = "cons0",
    Cons1 = "cons1",
    Cons2 = "cons2",
    Cons3 = "cons3",
    Cons4 = "cons4",
    Cons5 = "cons5",
    Cons6 = "cons6",
    Cons7 = "cons7",
    // The acknowledgements of the pair's interrupt (`irq_ack`) and their ticks, the ticks of the
    // end of a run that opens the interrupt again (`settle`: the acknowledgement, the unmask and
    // the look at the queue), the runs of the switch thread that began with a wake by timer and by
    // an interrupt, and the times the switch began to poll (the interrupt left closed while a
    // consumer runs).
    Acks = "acks",
    AckTicks = "ack_ticks",
    SettleTicks = "settle_ticks",
    WakeTimer = "wake_timer",
    WakeIrq = "wake_irq",
    PollBegun = "poll_begun",
    // The passes of the ENA switch that said another follows at once, by the terms of the reason
    // (`routed::More`; a pass may count in several): frames of the wire wait, frames of consumers
    // are left, a ring of the stack or a command is not empty, a consumer's last look found a
    // frame, and the doorbells showed work with no other term.
    MoreRx = "more_rx",
    MoreConsumers = "more_consumers",
    MoreRings = "more_rings",
    MoreIdle = "more_idle",
    MoreBells = "more_bells",
    EmptyPass = "empty_pass",
    EmptyIdle = "empty_idle",
    QueuedPad = "queued_pad",
    EndRxBell = "end_rx_bell",
    EndTxBell = "end_tx_bell",
    ConsumerWake = "consumer_wake",
    BothBells = "both_bells",
    // The maxima: the counters from here on are not differences.
    RingMax = "ring_max",
    IsrMax = "isr_max",
    ReopenMax = "reopen_max",
    CallMax = "call_max",
    // The longest pass of the ENA switch, in ticks of the clock.
    SwitchMax = "switch_max",
}

/// The counters that are sums; the rest are maxima.
pub const SUMS: usize = Counter::RingMax as usize;
const COUNTERS: usize = NAMES.len();
/// The methods of proto_net are below this number.
pub const METHODS: usize = 64;

/// The values of every counter at one moment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Snapshot {
    pub counters: [u64; COUNTERS],
    pub calls: [u64; METHODS],
}

impl Snapshot {
    pub const ZERO: Snapshot = Snapshot {
        counters: [0; COUNTERS],
        calls: [0; METHODS],
    };
}

/// The line `net: cost r` of the console: the entries of the consumers' rings the switch refused.
/// A refused entry is a frame that never reaches the wire, and nothing else says so.
pub struct RefusedLine(pub u64);

impl core::fmt::Display for RefusedLine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "net: cost r {}", self.0)
    }
}

/// The most a record is: the console takes 64 bytes in one write, the line
/// feed among them.
pub const RECORD_MAX: usize = 63;

/// A text of fixed size that refuses what does not fit whole.
struct Fixed<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Fixed<N> {
    const fn new() -> Self {
        Fixed {
            bytes: [0; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        // Only `write_str` fills it, with whole strings.
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for Fixed<N> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len + text.len();
        if end > N {
            return Err(fmt::Error);
        }
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The records of snapshot `id`: `net: prof <id> <name> <value> ...`, each
/// handed to `emit` without its line feed, as many pairs as fit in
/// `RECORD_MAX` bytes. Every counter is in, and the methods that came as
/// `c<method>`.
pub fn records(id: u64, now: &Snapshot, mut emit: impl FnMut(&str)) {
    let mut record = Fixed::<RECORD_MAX>::new();
    let mut pairs = 0;
    let mut put = |name: &dyn fmt::Display, value: u64, record: &mut Fixed<RECORD_MAX>| {
        let mut pair = Fixed::<48>::new();
        let _ = write!(pair, " {name} {value}");
        if record.len + pair.len > RECORD_MAX && pairs != 0 {
            emit(record.as_str());
            *record = Fixed::new();
            pairs = 0;
        }
        if pairs == 0 {
            let _ = write!(record, "net: prof {id}");
        }
        let _ = record.write_str(pair.as_str());
        pairs += 1;
    };
    for (i, name) in NAMES.iter().enumerate() {
        put(name, now.counters[i], &mut record);
    }
    for (method, count) in now.calls.iter().enumerate() {
        if *count != 0 {
            put(&format_args!("c{method}"), *count, &mut record);
        }
    }
    if pairs != 0 {
        emit(record.as_str());
    }
}

#[cfg(feature = "profile")]
mod on {
    use super::{COUNTERS, Counter, METHODS, Snapshot};
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    static COUNTS: [AtomicU64; COUNTERS] = [const { AtomicU64::new(0) }; COUNTERS];
    static CALLS: [AtomicU64; METHODS] = [const { AtomicU64::new(0) }; METHODS];

    /// The counter of the clock, for the probes of cost (zero on the host).
    #[inline(always)]
    pub fn now() -> u64 {
        #[cfg(target_os = "none")]
        {
            rt::time::now()
        }
        #[cfg(not(target_os = "none"))]
        {
            0
        }
    }

    #[inline(always)]
    pub fn add(counter: Counter, n: u64) {
        COUNTS[counter as usize].fetch_add(n, Relaxed);
    }

    #[inline(always)]
    pub fn count(counter: Counter) {
        add(counter, 1);
    }

    #[inline(always)]
    pub fn max(counter: Counter, value: u64) {
        COUNTS[counter as usize].fetch_max(value, Relaxed);
    }

    /// One use of a device's exit that began at `began` (from `now`): its
    /// count, its ticks and its largest.
    #[inline(always)]
    pub fn timed(n: Counter, ticks: Counter, largest: Counter, began: u64) {
        let spent = now().saturating_sub(began);
        count(n);
        add(ticks, spent);
        max(largest, spent);
    }

    /// A request of `method` that took `began` to now.
    #[inline(always)]
    pub fn call(method: u16, began: u64) {
        let spent = now().saturating_sub(began);
        count(Counter::Calls);
        add(Counter::CallTicks, spent);
        max(Counter::CallMax, spent);
        CALLS[usize::from(method) % METHODS].fetch_add(1, Relaxed);
    }

    /// Sets a counter to a value read elsewhere (the service's own time).
    pub fn store(counter: Counter, value: u64) {
        COUNTS[counter as usize].store(value, Relaxed);
    }

    /// Sets the counter `first` plus `at` (the counters of a run of positions
    /// that follow each other) to a value read elsewhere.
    pub fn store_at(first: Counter, at: usize, value: u64) {
        COUNTS[first as usize + at].store(value, Relaxed);
    }

    /// The number of the next snapshot.
    pub fn next_id() -> u64 {
        static ID: AtomicU64 = AtomicU64::new(0);
        ID.fetch_add(1, Relaxed) + 1
    }

    /// Starts the maxima anew, so that those of the next snapshot are the
    /// largest since this one.
    pub fn take_maxima() {
        for counter in &COUNTS[super::SUMS..] {
            counter.store(0, Relaxed);
        }
    }

    pub fn snapshot() -> Snapshot {
        let mut out = Snapshot::ZERO;
        for (to, from) in out.counters.iter_mut().zip(&COUNTS) {
            *to = from.load(Relaxed);
        }
        for (to, from) in out.calls.iter_mut().zip(&CALLS) {
            *to = from.load(Relaxed);
        }
        out
    }
}

#[cfg(not(feature = "profile"))]
mod off {
    use super::{Counter, Snapshot};

    #[inline(always)]
    pub fn now() -> u64 {
        0
    }
    #[inline(always)]
    pub fn add(_: Counter, _: u64) {}
    #[inline(always)]
    pub fn count(_: Counter) {}
    #[inline(always)]
    pub fn max(_: Counter, _: u64) {}
    #[inline(always)]
    pub fn timed(_: Counter, _: Counter, _: Counter, _: u64) {}
    #[inline(always)]
    pub fn call(_: u16, _: u64) {}
    #[inline(always)]
    pub fn store(_: Counter, _: u64) {}
    #[inline(always)]
    pub fn store_at(_: Counter, _: usize, _: u64) {}
    #[inline(always)]
    pub fn next_id() -> u64 {
        0
    }
    #[inline(always)]
    pub fn take_maxima() {}
    #[inline(always)]
    pub fn snapshot() -> Snapshot {
        Snapshot::ZERO
    }
}

#[cfg(not(feature = "profile"))]
pub use off::*;
#[cfg(feature = "profile")]
pub use on::*;

/// The packed record of the split of one pass of the switch (the sampled pairs of wall and
/// charged time, issue 969): wall ticks in bits 63:36, charged CPU ticks in bits 35:8, flags in
/// bits 7:0. The wall time is the most significant field, so the largest packed value belongs to
/// the longest pass and a single `fetch_max` keeps the pair together. Flags: bits 7:3 the times a
/// higher level took the thread off the CPU (capped at 31), bit 2 the budget ran out during the
/// pass, bit 1 the thread worked at the low level on entry, bit 0 on exit.
#[cfg(any(test, feature = "profile"))]
pub mod split_pack {
    /// The widest value of a time field; longer times saturate.
    pub const FIELD: u64 = (1 << 28) - 1;

    /// The times a higher level took the thread off the CPU between two reads of a counter that
    /// wraps at 2^16, capped at 31 (five bits).
    pub fn preempts(before: u64, after: u64) -> u64 {
        (after.wrapping_sub(before) & 0xffff).min(31)
    }

    /// The flags byte.
    pub fn flags(preempts: u64, overrun: bool, low_entry: bool, low_exit: bool) -> u64 {
        (preempts.min(31) << 3)
            | (u64::from(overrun) << 2)
            | (u64::from(low_entry) << 1)
            | u64::from(low_exit)
    }

    /// The packed record.
    pub fn pack(wall: u64, cpu: u64, flags: u64) -> u64 {
        (wall.min(FIELD) << 36) | (cpu.min(FIELD) << 8) | (flags & 0xff)
    }

    /// The wall time, the CPU time and the flags of a packed record.
    pub fn unpack(v: u64) -> (u64, u64, u64) {
        (v >> 36, (v >> 8) & FIELD, v & 0xff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(snapshot: &Snapshot) -> Vec<String> {
        let mut out = Vec::new();
        records(7, snapshot, |r| out.push(r.to_owned()));
        out
    }

    #[test]
    fn the_line_of_the_refused_entries_is_one_short_record() {
        assert_eq!(std::format!("{}", RefusedLine(5)), "net: cost r 5");
        let longest = std::format!("{}", RefusedLine(999_999_999_999));
        assert!(longest.len() < RECORD_MAX, "one write: {longest}");
    }

    #[test]
    fn every_counter_has_a_name_and_the_maxima_come_last() {
        assert_eq!(NAMES.len(), COUNTERS);
        assert_eq!(NAMES[SUMS], "ring_max");
        assert_eq!(NAMES[Counter::CallMax as usize], "call_max");
        assert_eq!(NAMES[Counter::SwitchMax as usize], "switch_max");
        assert_eq!(COUNTERS, Counter::SwitchMax as usize + 1);
    }

    #[test]
    fn the_members_and_the_consumers_are_runs_of_eight_in_order() {
        assert_eq!(Counter::Member7 as usize - Counter::Member0 as usize, 7);
        assert_eq!(Counter::Cons7 as usize - Counter::Cons0 as usize, 7);
        assert_eq!(Counter::Cons0 as usize, Counter::Member7 as usize + 1);
        for i in 0..8 {
            assert_eq!(NAMES[Counter::Member0 as usize + i], format!("member{i}"));
            assert_eq!(NAMES[Counter::Cons0 as usize + i], format!("cons{i}"));
        }
        // Both runs are sums: the maxima come after them.
        assert!((Counter::Cons7 as usize) < SUMS);
        assert_eq!(crate::reuse::SERVED_POSITIONS, 8);
    }

    #[cfg(feature = "profile")]
    #[test]
    fn a_run_of_positions_is_stored_one_counter_each() {
        store_at(Counter::Member0, 2, 41);
        store_at(Counter::Cons0, 7, 9);
        let now = snapshot();
        assert_eq!(now.counters[Counter::Member2 as usize], 41);
        assert_eq!(now.counters[Counter::Cons7 as usize], 9);
    }

    #[test]
    fn a_record_is_whole_and_fits_one_write_of_the_console() {
        // The largest values and every method: the records still fit.
        let full = Snapshot {
            counters: [u64::MAX; COUNTERS],
            calls: [u64::MAX; METHODS],
        };
        let records = all(&full);
        let mut seen = 0;
        for r in &records {
            assert!(r.len() <= RECORD_MAX, "{r}");
            let words: Vec<&str> = r.split(' ').collect();
            assert_eq!(&words[..3], ["net:", "prof", "7"], "{r}");
            // Pairs of a name and a number, nothing cut.
            assert_eq!(words.len() % 2, 1, "{r}");
            for pair in words[3..].chunks(2) {
                assert_eq!(pair[1], u64::MAX.to_string(), "{r}");
                seen += 1;
            }
        }
        assert_eq!(seen, COUNTERS + METHODS);
        // The records of the counters carry every name once, in order.
        let names: Vec<&str> = records
            .iter()
            .flat_map(|r| r.split(' ').skip(3).step_by(2))
            .take(COUNTERS)
            .collect();
        assert_eq!(names, NAMES);
    }

    #[test]
    fn only_the_methods_that_came_are_named() {
        let mut now = Snapshot::ZERO;
        now.counters[Counter::StepRx as usize] = 15;
        now.calls[5] = 3;
        now.calls[21] = 1;
        let text = all(&now).join("\n");
        assert!(text.contains(" step_rx 15 "));
        assert!(text.contains(" c5 3"));
        assert!(text.contains(" c21 1"));
        assert!(!text.contains(" c6 "));
    }

    #[cfg(feature = "profile")]
    #[test]
    fn the_counters_add_and_keep_the_largest() {
        let before = snapshot();
        add(Counter::SumBytes, 1500);
        count(Counter::SumN);
        max(Counter::RingMax, 5);
        max(Counter::RingMax, 3);
        call(5, 0);
        let now = snapshot();
        assert!(
            now.counters[Counter::SumBytes as usize]
                >= before.counters[Counter::SumBytes as usize] + 1500
        );
        assert!(now.counters[Counter::RingMax as usize] >= 5);
        assert!(now.calls[5] > before.calls[5]);
    }

    #[cfg(not(feature = "profile"))]
    #[test]
    fn without_the_feature_nothing_is_counted() {
        add(Counter::SumBytes, 1500);
        call(5, 0);
        assert_eq!(snapshot(), Snapshot::ZERO);
    }

    #[test]
    fn split_record_keeps_the_pair_and_the_flags() {
        use split_pack::*;
        let f = flags(1, true, false, false);
        assert_eq!(f, 12);
        assert_eq!(unpack(pack(53573, 1000, f)), (53573, 1000, 12));
        assert_eq!(
            unpack(pack(53573, 1000, flags(1, false, false, false))).2,
            8
        );
        assert_eq!(unpack(pack(53573, 53000, 0)), (53573, 53000, 0));
        assert_eq!(flags(0, false, true, true), 3);
        // The longest wall time wins whatever the rest holds.
        assert!(pack(200, 0, 0) > pack(199, FIELD, 255));
        // Longer times saturate and do not spill into the next field.
        assert_eq!(unpack(pack(u64::MAX, u64::MAX, 0)), (FIELD, FIELD, 0));
        assert_eq!(unpack(pack(0, u64::MAX, 0xff)), (0, FIELD, 0xff));
    }

    #[test]
    fn split_preempt_count_wraps_at_16_bits_and_caps_at_31() {
        use split_pack::*;
        assert_eq!(preempts(5, 5), 0);
        assert_eq!(preempts(5, 7), 2);
        assert_eq!(preempts(0xffff, 0), 1);
        assert_eq!(preempts(0xfffe, 1), 3);
        assert_eq!(preempts(0, 1000), 31);
        assert_eq!(flags(99, false, false, false), 31 << 3);
    }
}
