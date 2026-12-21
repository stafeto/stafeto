// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The whole path of one pass: rings, merge, calls, spans, queue, wire. The program owns the
//! calls of the system (`Rings`, `Wire`, the clocks); everything it decides is here, where the
//! host tests run it against rings and a collector in memory.

use crate::calls::{Builder, Call};
use crate::clock::{Anchored, Clock};
use crate::config::Config;
use crate::export::{Exporter, Named};
use crate::link::{Link, Wire};
use crate::merge::Merger;
use crate::names::{Directory, Names};
use crate::reader::{Reader, Rings};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use otlp::sender::Sender;

/// The slack of the watermark in milliseconds of the counter.
const SLACK_MS: u64 = 1;
/// The requests the sender may hold, the one in flight included.
const QUEUE: usize = 8;

pub struct Live {
    observations: Vec<(u64, u64, u8, u64)>,
    released: u64,
    late: u64,
    single_cpu: bool,
    program_lost: u64,
    reader: Reader,
    merger: Merger,
    builder: Builder,
    pub clock: Clock,
    exporter: Exporter,
    sender: Sender,
    link: Link,
    scratch: Vec<Call>,
    named: Vec<Named>,
    pub names: Names,
    pub passes: u64,
    pub clock_unsynced: u64,
    metrics_start: u64,
    metrics_dropped: u64,
    #[cfg(feature = "snapshots")]
    counters: crate::counters::Reader,
    #[cfg(feature = "snapshots")]
    workers: alloc::vec::Vec<crate::counters::Last>,
}

impl Live {
    /// None when the file names no collector: nothing is read and nothing is sent.
    pub fn new(config: &Config, hz: u64, cpus: usize, seed: u64) -> Option<Live> {
        let collector = config.collector?;
        Some(Live {
            observations: Vec::new(),
            released: 0,
            late: 0,
            single_cpu: cpus == 1,
            program_lost: 0,
            reader: Reader::new(cpus),
            merger: Merger::new(cpus),
            builder: Builder::new(seed, config.sample),
            clock: Clock::new(hz),
            exporter: Exporter::new(&config.service, collector.host()),
            sender: Sender::new(QUEUE),
            link: Link::new(seed as u32 ^ (seed >> 32) as u32),
            scratch: Vec::new(),
            named: Vec::new(),
            names: Names::new(),
            passes: 0,
            clock_unsynced: 0,
            metrics_start: 0,
            metrics_dropped: 0,
            #[cfg(feature = "snapshots")]
            counters: Default::default(),
            #[cfg(feature = "snapshots")]
            workers: (0..trace::snapshot::CELLS * 3)
                .map(|_| Default::default())
                .collect(),
        })
    }

    #[cfg(feature = "live-ring")]
    pub fn observe(&mut self, page: &trace::live::Page, cursors: &mut [u64; 2]) {
        for (index, (lane, cursor)) in page.0.iter().zip(cursors).enumerate() {
            self.program_lost =
                self.program_lost
                    .saturating_add(lane.read(cursor, |a, b, mark| {
                        if a <= self.released {
                            self.late += 1;
                        } else {
                            self.observations.push((a, b, index as u8, mark));
                        }
                    }));
        }
        self.observations.sort_unstable();
        let excess = self.observations.len().saturating_sub(128);
        self.program_lost = self.program_lost.saturating_add(excess as u64);
        self.observations.drain(..excess);
    }

    /// The realtime clock read between the counter reads `before` and `after`.
    pub fn anchor(&mut self, before: u64, unix_ns: u64, after: u64) -> Anchored {
        let a = self.clock.anchor(before, unix_ns, after);
        if a == Anchored::Unsynced {
            self.clock_unsynced += 1;
        }
        a
    }

    /// One pass at `now` ticks and `now_ms` milliseconds: at most `batches` reads of each ring,
    /// then the wire.
    pub fn pass(
        &mut self,
        now: u64,
        now_ms: u64,
        batches: usize,
        rings: &mut impl Rings,
        directory: &mut impl Directory,
        wire: &mut impl Wire,
    ) {
        self.passes += 1;
        let hz = self.clock.hz();
        let watermark = now.saturating_sub(hz * SLACK_MS / 1000);
        // The serial of the process of each thread is asked as its record is read.
        self.names.begin_pass();
        let names = &mut self.names;
        self.reader
            .pass(rings, &mut self.merger, batches, &mut |thread| {
                names.serial(thread, directory)
            });
        self.scratch.clear();
        let (builder, scratch) = (&mut self.builder, &mut self.scratch);
        let mut observations = self.observations.iter().copied().peekable();
        self.merger.release(watermark, |s| {
            self.released = self.released.max(s.t);
            while observations.peek().is_some_and(|o| o.0 <= s.t) {
                let (begin, end, lane, mark) = observations.next().unwrap();
                if self.single_cpu && begin < s.t {
                    builder.observe(begin, end, lane, mark, hz / 10_000);
                }
            }
            builder.feed(s, scratch);
        });
        let consumed = self.observations.len() - observations.count();
        self.observations.drain(..consumed);
        self.builder.expire(watermark, hz);
        self.named.clear();
        for call in &self.scratch {
            let (mut caller_serial, mut callee_serial) = (call.caller_serial, call.callee_serial);
            // The deliberate break: the thread is asked again at the export, after the merge.
            if cfg!(feature = "break-resolve-late") {
                self.names.begin_pass();
                caller_serial = self.names.serial(call.caller, directory);
                callee_serial = self.names.serial(call.callee, directory);
            }
            let caller = self.names.name(caller_serial, now_ms, directory);
            let callee = self.names.name(callee_serial, now_ms, directory);
            let request = if callee.as_deref() == Some("net") {
                call.observation
            } else {
                None
            };
            self.named.push(Named {
                request,
                call: *call,
                caller,
                callee,
            });
        }
        self.exporter.submit(&self.named, &self.clock, now_ms);
        self.exporter.flush(&mut self.sender, now_ms);
        let unix_ms = self.clock.unix(now).map(|ns| ns / 1_000_000);
        self.link.step(now_ms, unix_ms, wire, &mut self.sender);
    }

    /// Snapshot only counters accessible to this process. Share the trace
    /// sender and its bounded queue, including during a collector outage.
    pub fn metrics(&mut self, tick: u64, now_ms: u64, overruns: u64) {
        use otlp::metrics::Measure::{Gauge, Sum};
        let Some(now) = self.clock.unix(tick) else {
            return;
        };
        if self.metrics_start == 0 || now < self.metrics_start {
            self.metrics_start = now;
        }
        let points = [
            ("stafeto.budget.overruns", Sum(overruns)),
            ("stafeto.stamps.read", Sum(self.reader.read)),
            ("stafeto.stamps.lost", Sum(self.reader.lost)),
            ("stafeto.stamps.skipped", Sum(self.reader.skipped)),
            (
                "stafeto.stamps.unread",
                Gauge(
                    self.reader
                        .produced()
                        .saturating_sub(self.reader.read)
                        .saturating_sub(self.reader.lost),
                ),
            ),
            ("stafeto.merge.lost", Sum(self.merger.lost)),
            ("stafeto.merge.pending", Gauge(self.merger.held() as u64)),
            (
                "stafeto.export.pending",
                Gauge(self.exporter.waiting() as u64),
            ),
            ("stafeto.live.lost", Sum(self.program_lost)),
            ("stafeto.live.late", Sum(self.late)),
            ("stafeto.metrics.dropped", Sum(self.metrics_dropped)),
        ];
        if !self.exporter.metrics(
            &mut self.sender,
            "traced",
            now_ms,
            self.metrics_start,
            now,
            &points,
        ) {
            self.metrics_dropped = self.metrics_dropped.saturating_add(1);
        }
    }

    #[cfg(feature = "snapshots")]
    pub fn snapshots(
        &mut self,
        page: &trace::snapshot::Page,
        tick: u64,
        now_ms: u64,
        directory: &mut impl Directory,
    ) {
        let Some(now) = self.clock.unix(tick) else {
            return;
        };
        self.counters.visit(
            page,
            |sample, start, resets| {
                use otlp::metrics::Measure::{Gauge, Sum};
                let Some(start) = self.clock.unix(start) else {
                    return;
                };
                let Some(name) = self.names.lookup(sample.serial, now_ms, directory) else {
                    return;
                };
                let points = [
                    ("stafeto.init.watchdog", Sum(sample.values[0])),
                    ("stafeto.init.busy", Sum(sample.values[1])),
                    ("stafeto.init.restarts", Gauge(sample.values[2])),
                    (
                        "stafeto.init.overruns",
                        Sum(sample.values[3..]
                            .iter()
                            .copied()
                            .fold(0u64, u64::saturating_add)),
                    ),
                    ("stafeto.init.resets", Gauge(resets)),
                ];
                if !self
                    .exporter
                    .metrics(&mut self.sender, &name, now_ms, start, now, &points)
                {
                    self.metrics_dropped = self.metrics_dropped.saturating_add(1);
                }
            },
            tick,
        );
    }

    #[cfg(feature = "snapshots")]
    pub fn worker(
        &mut self,
        slot: usize,
        group: usize,
        s: trace::snapshot::Sample,
        tick: u64,
        now_ms: u64,
        directory: &mut impl Directory,
    ) {
        if slot >= trace::snapshot::CELLS
            || group >= 3
            || s.start > tick
            || s.serial == 0
            || s.values.iter().any(|&n| n > i64::MAX as u64)
        {
            return;
        }
        let Some(name) = self.names.lookup(s.serial, now_ms, directory) else {
            return;
        };
        let start = self.workers[slot * 3 + group].update(s, tick);
        let (Some(start), Some(now)) = (self.clock.unix(start), self.clock.unix(tick)) else {
            return;
        };
        let keys: Vec<_> = crate::counters::FAST[group]
            .iter()
            .map(|key| alloc::format!("stafeto.fast.slot{slot}.{key}"))
            .collect();
        let points: Vec<_> = keys
            .iter()
            .zip(s.values)
            .map(|(k, v)| (k.as_str(), otlp::metrics::Measure::Sum(v)))
            .collect();
        if !self
            .exporter
            .metrics(&mut self.sender, &name, now_ms, start, now, &points)
        {
            self.metrics_dropped = self.metrics_dropped.saturating_add(1);
        }
    }

    /// One line of the counters for the console.
    pub fn line(&self) -> String {
        let e = self.exporter.counts;
        let l = self.link.counts;
        let b = self.builder.counts;
        format!(
            "traced: produced {} read {} lost {} skipped {} merge_lost {} unsampled {} open_lost {} spans {} requests {} \
             unmapped {} dropped_waiting {} dropped_queue {} accepted {} permanent {} retries {} \
             exhausted {} failures {} timeouts {} circuits {} unsynced {} steps {} call_ends {} unnamed_free {} unnamed_unknown {} refreshes {} program_lost {} program_late {} sys_pairs {} detail_lost {}",
            self.reader.produced(),
            self.reader.read,
            self.reader.lost,
            self.reader.skipped,
            self.merger.lost,
            b.unsampled,
            b.lost_open,
            e.spans,
            e.requests,
            e.unmapped,
            e.dropped_waiting,
            e.dropped_queue,
            l.accepted,
            l.permanent,
            l.retries,
            l.exhausted,
            l.failures,
            l.timeouts,
            l.circuit_opens,
            self.clock_unsynced,
            self.clock.steps,
            self.names.call_ends,
            self.names.unnamed_free,
            self.names.unnamed_unknown,
            self.names.refreshes,
            self.program_lost,
            self.late,
            b.sys_pairs,
            b.detail_lost,
        )
    }

    pub fn accepted(&self) -> u64 {
        self.link.counts.accepted
    }

    pub fn spans(&self) -> u64 {
        self.exporter.counts.spans
    }

    pub fn dropped(&self) -> u64 {
        self.exporter.counts.dropped_queue + self.exporter.counts.dropped_waiting
    }

    pub fn read(&self) -> u64 {
        self.reader.read
    }

    pub fn link_counts(&self) -> crate::link::Counts {
        self.link.counts
    }
}
