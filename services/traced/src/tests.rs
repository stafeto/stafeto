// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The path from rings to a collector in memory: what the collector decodes is what the rings
//! held, within the bounds, and a collector that is down or slow costs the program records and
//! no more.

use crate::clock::Anchored;
use crate::config;
use crate::link::{Wire, WireError};
use crate::live::Live;
use crate::names::Directory;
use crate::reader::fake::Fake;
use std::collections::VecDeque;

const HZ: u64 = 1_000_000;
const UNIX: u64 = 1_800_000_000_000_000_000;

fn word(t: u64, cpu: u8, point: u8, key: u32) -> [u64; 2] {
    [
        t,
        u64::from(cpu) << 40 | u64::from(point) << 32 | u64::from(key),
    ]
}

/// `n` calls from thread 5 on CPU 0 to thread 9, answered on CPU 1, 100 ticks apart.
fn rings(n: u64, from: u64) -> Vec<[[u64; 2]; 4]> {
    (0..n)
        .map(|i| {
            let t = from + i * 100;
            [
                word(t, 0, abi::STAMP_RUN, 5),
                word(
                    t + 10,
                    0,
                    abi::STAMP_READY,
                    9 | u32::from(abi::WAKE_REQUEST) << 16,
                ),
                word(t + 20, 1, abi::STAMP_RUN, 9),
                word(
                    t + 60,
                    1,
                    abi::STAMP_READY,
                    5 | u32::from(abi::WAKE_REPLY) << 16,
                ),
            ]
        })
        .collect()
}

fn add(fake: &mut Fake, calls: &[[[u64; 2]; 4]]) {
    for c in calls {
        for w in c {
            fake.rings[(w[1] >> 40) as usize].1.push(*w);
        }
    }
}

enum Answer {
    Status(u16),
    Down,
}

/// A collector in memory: the requests it got and what it says to each.
struct Collector {
    script: VecDeque<Answer>,
    fallback: u16,
    bodies: Vec<Vec<u8>>,
    buffer: Vec<u8>,
    reply: Vec<u8>,
    opened: u32,
    down: bool,
    stall: bool,
    /// Takes one byte of each write.
    trickle: bool,
}

impl Collector {
    fn new(fallback: u16) -> Collector {
        Collector {
            script: VecDeque::new(),
            fallback,
            bodies: Vec::new(),
            buffer: Vec::new(),
            reply: Vec::new(),
            opened: 0,
            down: false,
            stall: false,
            trickle: false,
        }
    }
}

impl Wire for Collector {
    fn open(&mut self) -> Result<(), WireError> {
        self.opened += 1;
        self.buffer.clear();
        self.reply.clear();
        match self.script.pop_front() {
            Some(Answer::Down) => {
                self.down = true;
                return Err(WireError::Failed);
            }
            Some(Answer::Status(code)) => self.fallback_once(code),
            None => {
                self.down = false;
                let code = self.fallback;
                self.fallback_once(code);
            }
        }
        if self.down {
            Err(WireError::Failed)
        } else {
            Ok(())
        }
    }

    fn connected(&mut self) -> Result<bool, WireError> {
        Ok(!self.stall)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<usize, WireError> {
        let n = if self.trickle { 1 } else { bytes.len() };
        self.buffer.extend_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, WireError> {
        if self.stall || self.reply.is_empty() {
            return Err(WireError::WouldBlock);
        }
        let n = out.len().min(self.reply.len());
        out[..n].copy_from_slice(&self.reply[..n]);
        self.reply.drain(..n);
        if self.reply.is_empty() {
            let at = self
                .buffer
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap()
                + 4;
            self.bodies.push(self.buffer[at..].to_vec());
        }
        Ok(n)
    }

    fn close(&mut self) {}
}

impl Collector {
    fn fallback_once(&mut self, code: u16) {
        self.reply = format!("HTTP/1.1 {code} X\r\nContent-Length: 0\r\n\r\n").into_bytes();
    }
}

fn live(sample: u32) -> Live {
    let text = format!("collector 10.0.2.2:4318\nservice qemu-test\nsample {sample}\n");
    let config = config::parse(&text).unwrap();
    let mut live = Live::new(&config, HZ, 2, 42).unwrap();
    assert_eq!(live.anchor(0, UNIX, 0), Anchored::Mapped);
    live
}

/// The kernel's table of thread numbers and the tables of the two services, in memory.
struct Dir {
    threads: Vec<(u16, u32)>,
    init: Vec<(u32, &'static str)>,
    process: Vec<(u32, &'static str)>,
}

impl Dir {
    /// Thread 5 is in process 1, a program the process service made, thread 9 in process 2, init's
    /// netd.
    fn standard() -> Dir {
        Dir {
            threads: vec![(5, 1), (9, 2)],
            init: vec![(2, "netd")],
            process: vec![(1, "httpd")],
        }
    }
}

impl Directory for Dir {
    fn serial_of(&mut self, thread: u16) -> Option<u32> {
        Some(
            self.threads
                .iter()
                .find(|t| t.0 == thread)
                .map_or(0, |t| t.1),
        )
    }

    fn refresh(&mut self, add: &mut dyn FnMut(u32, &[u8])) {
        for (serial, name) in self.init.iter().chain(&self.process) {
            add(*serial, name.as_bytes());
        }
    }
}

fn run(live: &mut Live, fake: &mut Fake, wire: &mut Collector, ms: u64) {
    run_with(live, fake, wire, &mut Dir::standard(), ms);
}

fn run_with(live: &mut Live, fake: &mut Fake, wire: &mut Collector, dir: &mut Dir, ms: u64) {
    for step in 0..ms / 10 {
        let now_ms = step * 10;
        live.pass(now_ms * 1000 + 5_000_000, now_ms, 4, fake, dir, wire);
    }
}

fn start(calls: u64) -> (Live, Fake, Collector) {
    let mut live = live(1);
    let mut fake = Fake {
        rings: vec![(0, vec![word(1, 0, abi::STAMP_WFI, 0)]), (0, vec![])],
    };
    let mut wire = Collector::new(200);
    // The first pass reads the heads: the history before it is dropped.
    live.pass(10, 0, 4, &mut fake, &mut Dir::standard(), &mut wire);
    add(&mut fake, &rings(calls, 1_000));
    (live, fake, wire)
}

fn decoded(wire: &Collector) -> Vec<otlp::decode::Request> {
    wire.bodies
        .iter()
        .map(|b| otlp::decode::request(b).unwrap())
        .collect()
}

#[test]
fn calls_in_the_rings_arrive_as_spans_with_parents() {
    let (mut live, mut fake, mut wire) = start(10);
    run(&mut live, &mut fake, &mut wire, 600);
    let requests = decoded(&wire);
    assert_eq!(requests.len(), 1, "{}", live.line());
    let r = &requests[0];
    assert_eq!(
        (r.service.as_str(), r.scope.as_str()),
        ("qemu-test", "stafeto.kernel.stamps")
    );
    assert_eq!(r.spans.len(), 20);
    for pair in r.spans.chunks(2) {
        let (call, serve) = (&pair[0], &pair[1]);
        assert_eq!(
            (call.name.as_str(), serve.name.as_str()),
            ("ipc.call", "ipc.serve")
        );
        assert_eq!(call.parent, None);
        assert_eq!(serve.parent, Some(call.span_id));
        assert_eq!(call.trace_id, serve.trace_id);
        assert_ne!(call.trace_id, [0; 16]);
        assert_eq!(call.end_unix_ns - call.start_unix_ns, 50_000);
        assert_eq!(serve.start_unix_ns - call.start_unix_ns, 10_000);
        assert_eq!(serve.end_unix_ns, call.end_unix_ns);
    }
    // A span is a call of thread 5 on thread 9: the numbers of the threads and the names of
    // their programs, no more.
    let allowed = [
        "stafeto.caller.thread",
        "stafeto.callee.thread",
        "stafeto.thread",
        "process.executable.name",
        "callee.process.executable.name",
        "stafeto.process.serial",
        "stafeto.caller.process.serial",
        "stafeto.callee.process.serial",
    ];
    for s in &r.spans {
        assert!(
            s.attributes
                .iter()
                .all(|(k, _)| allowed.contains(&k.as_str()))
        );
    }
    assert!(r.resource_attributes.is_empty());
    let ids: std::collections::BTreeSet<_> = r.spans.iter().map(|s| s.span_id).collect();
    assert_eq!(ids.len(), 20);
    assert_eq!(live.accepted(), 1);
    assert!(wire.bodies.iter().all(|b| b.len() <= otlp::MAX_BATCH));
}

#[test]
fn the_same_rings_give_the_same_spans() {
    let (mut a, mut fa, mut wa) = start(5);
    let (mut b, mut fb, mut wb) = start(5);
    run(&mut a, &mut fa, &mut wa, 600);
    run(&mut b, &mut fb, &mut wb, 600);
    assert_eq!(wa.bodies, wb.bodies);
}

#[test]
fn no_collector_in_the_file_means_no_program() {
    let config = config::parse("service x\n").unwrap();
    assert!(Live::new(&config, HZ, 2, 1).is_none());
}

#[test]
fn a_busy_collector_is_retried_with_the_same_bytes() {
    let (mut live, mut fake, mut wire) = start(3);
    wire.script
        .extend([Answer::Status(503), Answer::Status(429)]);
    run(&mut live, &mut fake, &mut wire, 12_000);
    assert_eq!(live.accepted(), 1, "{}", live.line());
    assert_eq!(wire.bodies.len(), 3);
    assert_eq!(wire.bodies[0], wire.bodies[2]);
    assert!(live.link_counts().retries >= 2);
}

#[test]
fn a_collector_that_is_down_costs_records_and_nothing_else() {
    let (mut live, mut fake, mut wire) = start(0);
    wire.down = true;
    wire.script.extend((0..100).map(|_| Answer::Down));
    // 2 000 calls over 40 s: more than the waiting list and the queue can hold.
    for round in 0..40u64 {
        add(&mut fake, &rings(50, 1_000_000 * (round + 1)));
        for step in 0..100u64 {
            let ms = round * 1000 + step * 10;
            live.pass(
                ms * 1000 + 50_000_000_000,
                ms,
                4,
                &mut fake,
                &mut Dir::standard(),
                &mut wire,
            );
        }
    }
    assert_eq!(live.accepted(), 0);
    let l = live.link_counts();
    assert!(l.failures > 0 && l.circuit_opens > 0, "{}", live.line());
    // The circuit keeps the attempts few: far fewer than a try at every pass.
    assert!(wire.opened < 60, "{}", wire.opened);
    assert!(live.dropped() > 0 || live.spans() > 0);
    assert!(live.read() > 1000);
}

#[test]
fn a_stalled_collector_times_out_and_does_not_hold_the_reader() {
    let (mut live, mut fake, mut wire) = start(20);
    wire.stall = true;
    run(&mut live, &mut fake, &mut wire, 3000);
    assert!(live.link_counts().timeouts >= 1, "{}", live.line());
    // The passes went on reading while the collector stalled.
    assert!(live.read() >= 80);
}

#[test]
fn a_collector_that_takes_a_trickle_of_bytes_times_out_once() {
    let (mut live, mut fake, mut wire) = start(40);
    wire.trickle = true;
    // The pass writes 8 bytes each 10 ms; the request is several KiB, so the write would last
    // far past the second of the deadline, which holds for the whole write.
    run(&mut live, &mut fake, &mut wire, 1500);
    assert!(live.link_counts().timeouts >= 1, "{}", live.line());
    assert_eq!(live.accepted(), 0);
}

#[test]
fn no_budget_means_no_run() {
    use crate::budget::{Run, decide};
    assert_eq!(decide(true), Run::Go);
    assert_eq!(decide(false), Run::Idle);
}

#[test]
fn sampling_keeps_a_share_of_the_calls() {
    let text = "collector 10.0.2.2:4318\nsample 4\n";
    let mut live = Live::new(&config::parse(text).unwrap(), HZ, 2, 9).unwrap();
    live.anchor(0, UNIX, 0);
    let mut fake = Fake {
        rings: vec![(0, vec![word(1, 0, abi::STAMP_WFI, 0)]), (0, vec![])],
    };
    let mut wire = Collector::new(200);
    live.pass(10, 0, 4, &mut fake, &mut Dir::standard(), &mut wire);
    add(&mut fake, &rings(200, 1_000));
    run(&mut live, &mut fake, &mut wire, 2000);
    let spans: usize = decoded(&wire).iter().map(|r| r.spans.len()).sum();
    assert!((60..150).contains(&spans), "{spans}");
}

fn text<'a>(span: &'a otlp::decode::Span, key: &str) -> Option<&'a str> {
    span.attributes
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| match v {
            otlp::decode::Any::Text(t) => Some(t.as_str()),
            _ => None,
        })
}

#[test]
fn each_span_carries_the_name_of_the_program_of_its_thread() {
    let (mut live, mut fake, mut wire) = start(10);
    run(&mut live, &mut fake, &mut wire, 600);
    let requests = decoded(&wire);
    for pair in requests[0].spans.chunks(2) {
        let (call, serve) = (&pair[0], &pair[1]);
        // The caller is thread 5 (httpd, from the process service), the callee thread 9 (netd).
        assert_eq!(text(call, "process.executable.name"), Some("httpd"));
        assert_eq!(text(call, "callee.process.executable.name"), Some("netd"));
        assert_eq!(text(serve, "process.executable.name"), Some("netd"));
        // The serials of the processes (1 for the caller, 2 for the callee) go with the names.
        let int = |span: &otlp::decode::Span, key: &str| {
            span.attributes.iter().find_map(|(k, v)| match v {
                otlp::decode::Any::Int(i) if k == key => Some(*i),
                _ => None,
            })
        };
        assert_eq!(int(call, "stafeto.caller.process.serial"), Some(1));
        assert_eq!(int(call, "stafeto.callee.process.serial"), Some(2));
        assert_eq!(int(serve, "stafeto.process.serial"), Some(2));
    }
    assert_eq!(live.names.unnamed(), 0, "{}", live.line());
}

#[test]
fn a_thread_nobody_names_leaves_the_attribute_off_and_is_counted() {
    let (mut live, mut fake, mut wire) = start(10);
    // Thread 5 is free and thread 9 is in a process neither service knows.
    let mut dir = Dir {
        threads: vec![(9, 77)],
        init: vec![],
        process: vec![],
    };
    run_with(&mut live, &mut fake, &mut wire, &mut dir, 600);
    let requests = decoded(&wire);
    assert_eq!(requests[0].spans.len(), 20);
    for s in &requests[0].spans {
        assert!(text(s, "process.executable.name").is_none());
    }
    // The caller's thread is free (10 ends), the callee's process is unknown (10 ends); the line
    // counts the two apart.
    assert_eq!(
        (live.names.unnamed_free, live.names.unnamed_unknown),
        (10, 10)
    );
    assert!(
        live.line().contains("unnamed_free 10 unnamed_unknown 10"),
        "{}",
        live.line()
    );
}

#[test]
fn a_number_that_passed_to_another_process_gets_the_name_of_its_new_process() {
    let (mut live, mut fake, mut wire) = start(4);
    let mut dir = Dir::standard();
    run_with(&mut live, &mut fake, &mut wire, &mut dir, 600);
    // Thread 9 now runs the program of process 3.
    dir.threads[1].1 = 3;
    dir.process.push((3, "nginx"));
    add(&mut fake, &rings(4, 2_000_000));
    for step in 60..120u64 {
        live.pass(
            step * 10_000 + 5_000_000,
            step * 10,
            4,
            &mut fake,
            &mut dir,
            &mut wire,
        );
    }
    let names: Vec<_> = decoded(&wire)
        .iter()
        .flat_map(|r| r.spans.iter().filter(|s| s.name == "ipc.serve"))
        .filter_map(|s| text(s, "process.executable.name").map(str::to_owned))
        .collect();
    assert_eq!(
        names.iter().filter(|n| *n == "netd").count(),
        4,
        "{names:?}"
    );
    assert_eq!(
        names.iter().filter(|n| *n == "nginx").count(),
        4,
        "{names:?}"
    );
}

#[test]
fn a_lagging_reader_keeps_the_process_a_thread_held_when_its_record_was_read() {
    let (mut live, mut fake, mut wire) = start(4);
    let mut dir = Dir::standard();
    // The records are read now but are too new to leave the merge (the slack is 1 ms).
    live.pass(1_500, 5, 4, &mut fake, &mut dir, &mut wire);
    // Before the export thread 9 passes to the process of nginx, and thread 5 is free.
    dir.threads = vec![(9, 3)];
    dir.process.push((3, "nginx"));
    for step in 1..60u64 {
        live.pass(
            step * 10_000 + 5_000_000,
            step * 10,
            4,
            &mut fake,
            &mut dir,
            &mut wire,
        );
    }
    let names: Vec<_> = decoded(&wire)
        .iter()
        .flat_map(|r| r.spans.iter())
        .filter_map(|s| text(s, "process.executable.name").map(str::to_owned))
        .collect();
    assert_eq!(names.len(), 8, "{names:?}");
    assert!(
        names.iter().all(|n| n == "httpd" || n == "netd"),
        "{names:?}"
    );
    assert_eq!(live.names.unnamed(), 0, "{}", live.line());
}
