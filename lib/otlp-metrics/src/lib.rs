// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One OTLP metrics request (`ExportMetricsServiceRequest`) of the CloudWatch reporter (#1274):
//! the figures of the system as monotonic cumulative sums and gauges, and the reporter's own
//! counters.
//! Everything lies in the caller's memory; there is no heap. A figure whose source did not answer
//! is absent from the snapshot and from the request.
//!
//! `State` keeps what must hold from one report to the next: the calendar start of each cumulative
//! series, converted once for an instance of its source, and the value last sent, below which a
//! counter never goes.

#![no_std]

pub mod names;
mod reason;

pub use reason::{Said, reason};

/// The CPUs a snapshot holds.
pub const CPUS: usize = 32;

/// The time of one CPU since it started, nanoseconds, and how long ago it started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cpu {
    pub since_ns: u64,
    pub user_ns: u64,
    pub system_ns: u64,
    pub idle_ns: u64,
}

/// The pool the programs get their memory from, bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Memory {
    pub used: u64,
    pub available: u64,
}

/// The POSIX processes by state, and their threads. No name and no number of a process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Processes {
    pub running: u64,
    pub sleeping: u64,
    pub stopped: u64,
    pub defunct: u64,
    pub threads: u64,
}

/// What crossed the wire since the instance of the network service started, at `start_ns` of
/// the monotonic clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Net {
    pub start_ns: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

/// The TCP connections of the network service now, by state, and the flows of its switch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Connections {
    /// In the order of `names::CONNECTION_STATES`.
    pub states: [u64; names::CONNECTION_STATES.len()],
    pub flows: u64,
}

/// The data volume since the instance of the data file service started, at `start_ns` of the
/// monotonic clock; `space` in the order of `names::FILESYSTEM_STATES`, None while the service
/// does not know it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Volume {
    pub start_ns: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_operations: u64,
    pub write_operations: u64,
    pub space: Option<[u64; 3]>,
}

/// The most services of one report.
pub const SERVICES: usize = 32;
/// The bytes of a service's name, zeros after it.
pub const SERVICE_NAME: usize = 16;

/// A service of init's fixed table and its figures since boot, None for a figure that means
/// nothing for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Service {
    pub name: [u8; SERVICE_NAME],
    pub restarts: Option<u64>,
    pub overruns: Option<u64>,
}

impl Service {
    fn name(&self) -> &str {
        let end = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(SERVICE_NAME);
        core::str::from_utf8(&self.name[..end]).unwrap_or("")
    }
}

/// The figures of one report; `None` and `cpu_count` 0 for a source that did not answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub cpus: [Cpu; CPUS],
    pub cpu_count: usize,
    pub memory: Option<Memory>,
    pub processes: Option<Processes>,
    pub net: Option<Net>,
    pub connections: Option<Connections>,
    pub services: [Service; SERVICES],
    pub service_count: usize,
    pub volume: Option<Volume>,
}

impl Snapshot {
    /// No figure at all.
    pub const NEW: Snapshot = Snapshot {
        cpus: [Cpu {
            since_ns: 0,
            user_ns: 0,
            system_ns: 0,
            idle_ns: 0,
        }; CPUS],
        cpu_count: 0,
        memory: None,
        processes: None,
        net: None,
        connections: None,
        services: [Service {
            name: [0; SERVICE_NAME],
            restarts: None,
            overruns: None,
        }; SERVICES],
        service_count: 0,
        volume: None,
    };
}

/// The two clocks at one moment: the calendar time and the time since the machine started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Now {
    pub unix_ns: u64,
    pub mono_ns: u64,
}

/// Who reports.
#[derive(Clone, Copy, Debug)]
pub struct Resource<'a> {
    pub instance: &'a str,
    pub region: &'a str,
}

/// The calendar start of a series and the start of the source's instance it was made from.
#[derive(Clone, Copy, Debug, Default)]
struct Start {
    instance: u64,
    unix_ns: u64,
}

impl Start {
    /// The calendar start of the instance that started at `mono` of the monotonic clock,
    /// converted once: again for a new instance, or when the start lies after `now`.
    fn of(&mut self, mono: u64, now: Now) -> (u64, bool) {
        let new = self.unix_ns == 0 || self.instance != mono || self.unix_ns > now.unix_ns;
        if new {
            self.instance = mono;
            self.unix_ns = now
                .unix_ns
                .saturating_sub(now.mono_ns.saturating_sub(mono))
                .max(1);
        }
        (self.unix_ns, new)
    }
}

/// What is kept between reports.
#[derive(Clone, Copy, Debug, Default)]
pub struct State {
    cpu_start: [Start; CPUS],
    cpu_last: [[u64; 3]; CPUS],
    net_start: Start,
    net_last: [u64; 6],
    services_start: Start,
    volume_start: Start,
    volume_last: [u64; 4],
    /// When the reporter started, on the monotonic clock: the start of its own counters.
    own_since: u64,
    own_start: Start,
}

impl State {
    /// Nothing sent yet.
    pub const NEW: State = State {
        cpu_start: [Start {
            instance: 0,
            unix_ns: 0,
        }; CPUS],
        cpu_last: [[0; 3]; CPUS],
        net_start: Start {
            instance: 0,
            unix_ns: 0,
        },
        net_last: [0; 6],
        services_start: Start {
            instance: 0,
            unix_ns: 0,
        },
        volume_start: Start {
            instance: 0,
            unix_ns: 0,
        },
        volume_last: [0; 4],
        own_since: 0,
        own_start: Start {
            instance: 0,
            unix_ns: 0,
        },
    };

    /// The reporter started at `mono_ns`; said once, before the first report.
    pub fn started(&mut self, mono_ns: u64) {
        self.own_since = mono_ns;
    }
}

/// The value of a cumulative series: never below the one sent before.
fn cumulative(last: &mut u64, value: u64) -> u64 {
    if cfg!(feature = "break-metrics-delta") {
        let gained = value.saturating_sub(*last);
        *last = value;
        return gained;
    }
    *last = value.max(*last);
    *last
}

/// A protobuf writer over the caller's buffer; a write past the end sets `full`.
struct Buffer<'a> {
    data: &'a mut [u8],
    pos: usize,
    full: bool,
}

// The protobuf writers are here: `pbw` links `alloc`, and the reporter has no allocator.
impl Buffer<'_> {
    fn append(&mut self, part: &[u8]) {
        match self.data.get_mut(self.pos..self.pos + part.len()) {
            Some(to) if !self.full => {
                to.copy_from_slice(part);
                self.pos += part.len();
            }
            _ => self.full = true,
        }
    }

    fn varint(&mut self, mut n: u64) {
        while n >= 128 {
            self.append(&[n as u8 | 128]);
            n >>= 7;
        }
        self.append(&[n as u8]);
    }

    fn number(&mut self, field: u64, n: u64) {
        self.varint(field << 3);
        self.varint(n);
    }

    fn bytes(&mut self, field: u64, data: &[u8]) {
        self.varint(field << 3 | 2);
        self.varint(data.len() as u64);
        self.append(data);
    }

    fn fixed64(&mut self, field: u64, n: u64) {
        self.varint(field << 3 | 1);
        self.append(&n.to_le_bytes());
    }

    /// Field `field` holding what `write` writes: the length is written after it, and the bytes
    /// move when it takes more than one.
    fn message(&mut self, field: u64, write: impl FnOnce(&mut Self)) {
        self.varint(field << 3 | 2);
        let at = self.pos;
        self.append(&[0]);
        write(self);
        if self.full {
            return;
        }
        let size = self.pos - at - 1;
        let extra = usize::from(size >= 128) + usize::from(size >= 16384);
        if self.pos + extra > self.data.len() {
            self.full = true;
            return;
        }
        self.data.copy_within(at + 1..self.pos, at + 1 + extra);
        self.pos = at;
        self.varint(size as u64);
        self.pos += size;
    }

    /// KeyValue: key = 1, value = 2 { string_value = 1 | int_value = 3 }.
    fn attribute(&mut self, field: u64, key: &str, value: Label<'_>) {
        self.message(field, |kv| {
            kv.bytes(1, key.as_bytes());
            kv.message(2, |v| match value {
                Label::Text(s) => v.bytes(1, s.as_bytes()),
                Label::Int(n) => v.number(3, n),
            });
        });
    }
}

#[derive(Clone, Copy)]
enum Label<'a> {
    Text(&'a str),
    Int(u64),
}

#[derive(Clone, Copy)]
enum Value {
    /// `as_int` (6).
    Int(u64),
    /// Seconds from nanoseconds, `as_double` (4).
    Seconds(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Sum, cumulative, monotonic.
    Counter,
    /// Sum, cumulative, non-monotonic (an UpDownCounter).
    Sum,
    Gauge,
}

/// The data points of one metric.
struct Points<'a, 'b> {
    out: &'a mut Buffer<'b>,
    now: u64,
}

impl Points<'_, '_> {
    /// NumberDataPoint: start = 2, time = 3, as_double = 4, as_int = 6, attributes = 7.
    fn point(&mut self, start: u64, value: Value, labels: &[(&str, Label<'_>)]) {
        let now = self.now;
        self.out.message(1, |p| {
            if start != 0 {
                p.fixed64(2, start);
            }
            p.fixed64(3, now);
            match value {
                Value::Int(n) => p.fixed64(6, n.min(i64::MAX as u64)),
                Value::Seconds(ns) => p.fixed64(4, (ns as f64 / 1e9).to_bits()),
            }
            for &(key, value) in labels {
                p.attribute(7, key, value);
            }
        });
    }
}

/// Metric: name = 1, unit = 3, gauge = 5 | sum = 7 { data_points = 1,
/// aggregation_temporality = 2 (cumulative is 2), is_monotonic = 3 }.
fn metric(
    scope: &mut Buffer<'_>,
    (name, unit): names::Name,
    kind: Kind,
    now: u64,
    points: impl FnOnce(&mut Points<'_, '_>),
) {
    scope.message(2, |m| {
        m.bytes(1, name.as_bytes());
        if !unit.is_empty() {
            m.bytes(3, unit.as_bytes());
        }
        let field = if kind == Kind::Gauge { 5 } else { 7 };
        m.message(field, |data| {
            points(&mut Points { out: data, now });
            if kind != Kind::Gauge {
                data.number(2, 2);
                data.number(3, u64::from(kind == Kind::Counter));
            }
        });
    });
}

fn system(scope: &mut Buffer<'_>, state: &mut State, now: Now, s: &Snapshot) {
    let at = now.unix_ns;
    let cpus = &s.cpus[..s.cpu_count.min(CPUS)];
    if !cpus.is_empty() {
        metric(scope, names::CPU_TIME, Kind::Counter, at, |p| {
            for (i, cpu) in cpus.iter().enumerate() {
                // The CPUs start once: the start is computed at the first report and kept, so a
                // collection that was held off moves nothing. The start of the monotonic clock
                // names the instance.
                let kept = &mut state.cpu_start[i];
                let started = if kept.unix_ns != 0 {
                    kept.instance
                } else {
                    now.mono_ns.saturating_sub(cpu.since_ns)
                };
                let (start, new) = kept.of(started, now);
                if new {
                    state.cpu_last[i] = [0; 3];
                }
                let modes = [
                    ("user", cpu.user_ns),
                    ("system", cpu.system_ns),
                    ("idle", cpu.idle_ns),
                ];
                for ((mode, ns), last) in modes.into_iter().zip(&mut state.cpu_last[i]) {
                    p.point(
                        start,
                        Value::Seconds(cumulative(last, ns)),
                        &[
                            ("cpu.mode", Label::Text(mode)),
                            ("cpu.logical_number", Label::Int(i as u64)),
                        ],
                    );
                }
            }
        });
    }
    // The conventions have memory usage, the process count and the thread count as
    // UpDownCounter, a cumulative sum that is not monotonic. They go as gauges: on an instance,
    // the CloudWatch endpoint answered partial success to reports that had them as such sums and
    // no series of the three appeared (seen with 051663d3a; the reason it gave was not read).
    if let Some(m) = s.memory {
        let kind = if cfg!(feature = "break-metrics-sum") {
            Kind::Sum
        } else {
            Kind::Gauge
        };
        metric(scope, names::MEMORY_USAGE, kind, at, |p| {
            for (state, bytes) in [("used", m.used), ("available", m.available)] {
                p.point(
                    0,
                    Value::Int(bytes),
                    &[("system.memory.state", Label::Text(state))],
                );
            }
        });
    }
    if let Some(n) = s.processes {
        metric(scope, names::PROCESS_COUNT, Kind::Gauge, at, |p| {
            for (state, count) in [
                ("running", n.running),
                ("sleeping", n.sleeping),
                ("stopped", n.stopped),
                ("defunct", n.defunct),
            ] {
                p.point(
                    0,
                    Value::Int(count),
                    &[("process.state", Label::Text(state))],
                );
            }
        });
        metric(scope, names::THREAD_COUNT, Kind::Gauge, at, |p| {
            p.point(0, Value::Int(n.threads), &[]);
        });
    }
    metric(scope, names::UPTIME, Kind::Gauge, at, |p| {
        p.point(0, Value::Seconds(now.mono_ns), &[]);
    });
    // UpDownCounter in the conventions, a gauge for the same reason as the memory.
    if let Some(c) = s.connections {
        metric(scope, names::CONNECTION_COUNT, Kind::Gauge, at, |p| {
            for (state, count) in names::CONNECTION_STATES.into_iter().zip(c.states) {
                p.point(
                    0,
                    Value::Int(count),
                    &[
                        ("network.transport", Label::Text("tcp")),
                        ("network.connection.state", Label::Text(state)),
                    ],
                );
            }
        });
        metric(scope, names::FLOW_COUNT, Kind::Gauge, at, |p| {
            p.point(0, Value::Int(c.flows), &[]);
        });
    }
    services(scope, state, now, s);
    volume(scope, state, now, s);
    let Some(net) = s.net else {
        return;
    };
    let (start, new) = state.net_start.of(net.start_ns, now);
    if new {
        state.net_last = [0; 6];
    }
    let mut sent = [0; 6];
    let counts = [
        net.rx_bytes,
        net.tx_bytes,
        net.rx_packets,
        net.tx_packets,
        net.rx_dropped,
        net.tx_dropped,
    ];
    for ((out, last), value) in sent.iter_mut().zip(&mut state.net_last).zip(counts) {
        *out = cumulative(last, value);
    }
    for (name, device, values) in [
        (names::NETWORK_IO, "network.interface.name", &sent[..2]),
        (names::NETWORK_PACKETS, "system.device.name", &sent[2..4]),
        (names::NETWORK_DROPPED, "network.interface.name", &sent[4..]),
    ] {
        metric(scope, name, Kind::Counter, at, |p| {
            for (direction, &value) in ["receive", "transmit"].iter().zip(values) {
                p.point(
                    start,
                    Value::Int(value),
                    &[
                        (device, Label::Text(names::INTERFACE)),
                        ("network.io.direction", Label::Text(direction)),
                    ],
                );
            }
        });
    }
}

/// The data volume: its traffic from the start of the data file service, and its space.
fn volume(scope: &mut Buffer<'_>, state: &mut State, now: Now, s: &Snapshot) {
    let Some(v) = s.volume else {
        return;
    };
    let at = now.unix_ns;
    let (start, new) = state.volume_start.of(v.start_ns, now);
    if new {
        state.volume_last = [0; 4];
    }
    let mut sent = [0; 4];
    let counts = [
        v.read_bytes,
        v.write_bytes,
        v.read_operations,
        v.write_operations,
    ];
    for ((out, last), value) in sent.iter_mut().zip(&mut state.volume_last).zip(counts) {
        *out = cumulative(last, value);
    }
    for (name, values) in [
        (names::DISK_IO, &sent[..2]),
        (names::DISK_OPERATIONS, &sent[2..]),
    ] {
        metric(scope, name, Kind::Counter, at, |p| {
            for (direction, &value) in ["read", "write"].iter().zip(values) {
                p.point(
                    start,
                    Value::Int(value),
                    &[
                        ("system.device.name", Label::Text(names::DATA_DISK)),
                        ("disk.io.direction", Label::Text(direction)),
                    ],
                );
            }
        });
    }
    // UpDownCounter in the conventions, a gauge for the same reason as the memory.
    if let Some(space) = v.space {
        let kind = if cfg!(feature = "break-metrics-sum") {
            Kind::Sum
        } else {
            Kind::Gauge
        };
        metric(scope, names::FILESYSTEM_USAGE, kind, at, |p| {
            for (state, bytes) in names::FILESYSTEM_STATES.into_iter().zip(space) {
                p.point(
                    0,
                    Value::Int(bytes),
                    &[
                        ("system.device.name", Label::Text(names::DATA_DISK)),
                        ("system.filesystem.mountpoint", Label::Text("/data")),
                        ("system.filesystem.state", Label::Text(state)),
                    ],
                );
            }
        });
    }
}

/// Init's figures of its services, from boot on.
fn services(scope: &mut Buffer<'_>, state: &mut State, now: Now, s: &Snapshot) {
    let list = &s.services[..s.service_count.min(SERVICES)];
    let at = now.unix_ns;
    for (name, figure) in [
        (
            names::SERVICE_RESTARTS,
            (|x| x.restarts) as fn(&Service) -> Option<u64>,
        ),
        (names::SERVICE_OVERRUNS, |x| x.overruns),
    ] {
        if list.iter().all(|x| figure(x).is_none()) {
            continue;
        }
        let (start, _) = state.services_start.of(0, now);
        metric(scope, name, Kind::Counter, at, |p| {
            for service in list {
                if let Some(value) = figure(service) {
                    p.point(
                        start,
                        Value::Int(value),
                        &[("stafeto.service.name", Label::Text(service.name()))],
                    );
                }
            }
        });
    }
}

/// The request into `out`: its length, or None when it does not fit. `own` holds the reporter's
/// counters in the order of `names::OWN`.
pub fn encode(
    out: &mut [u8],
    resource: Resource<'_>,
    state: &mut State,
    now: Now,
    snapshot: &Snapshot,
    own: &[u64; names::OWN.len()],
) -> Option<usize> {
    let mut request = Buffer {
        data: out,
        pos: 0,
        full: false,
    };
    // What is kept changes only with a request that fits.
    let mut next = *state;
    let own_start = next.own_start.of(next.own_since, now).0;
    // ResourceMetrics: resource = 1 { attributes = 1 }, scope_metrics = 2 { scope = 1 { name =
    // 1 }, metrics = 2 }.
    request.message(1, |rm| {
        rm.message(1, |r| {
            for (key, value) in [
                ("service.name", "stafeto-cwrelay"),
                // The instance id keeps the series of two instances apart.
                ("service.instance.id", resource.instance),
                ("host.id", resource.instance),
                ("cloud.provider", "aws"),
                ("cloud.region", resource.region),
            ] {
                r.attribute(1, key, Label::Text(value));
            }
        });
        rm.message(2, |scope| {
            scope.message(1, |s| s.bytes(1, b"cwrelay"));
            for (&(name, unit, counter), &value) in names::OWN.iter().zip(own) {
                let (kind, start) = if counter {
                    (Kind::Counter, own_start)
                } else {
                    (Kind::Gauge, 0)
                };
                metric(scope, (name, unit), kind, now.unix_ns, |p| {
                    p.point(start, Value::Int(value), &[]);
                });
            }
            system(scope, &mut next, now, snapshot);
        });
    });
    if request.full {
        return None;
    }
    *state = next;
    Some(request.pos)
}

#[cfg(test)]
mod tests;
