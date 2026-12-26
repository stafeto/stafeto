// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

extern crate std;

use super::*;
use std::collections::BTreeMap;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

#[derive(Clone, Debug)]
enum Field {
    Varint(u64),
    Fixed(u64),
    Bytes(Vec<u8>),
}

fn read_varint(data: &[u8], at: &mut usize) -> u64 {
    let (mut value, mut shift) = (0, 0);
    loop {
        let byte = data[*at];
        *at += 1;
        value |= u64::from(byte & 127) << shift;
        shift += 7;
        if byte < 128 {
            return value;
        }
    }
}

fn fields(data: &[u8]) -> Vec<(u64, Field)> {
    let (mut at, mut out) = (0, Vec::new());
    while at < data.len() {
        let tag = read_varint(data, &mut at);
        let field = match tag & 7 {
            0 => Field::Varint(read_varint(data, &mut at)),
            1 => {
                at += 8;
                Field::Fixed(u64::from_le_bytes(data[at - 8..at].try_into().unwrap()))
            }
            2 => {
                let len = read_varint(data, &mut at) as usize;
                at += len;
                Field::Bytes(data[at - len..at].to_vec())
            }
            wire => panic!("wire type {wire}"),
        };
        out.push((tag >> 3, field));
    }
    out
}

fn inner(data: &[u8], number: u64) -> Vec<Vec<u8>> {
    fields(data)
        .into_iter()
        .filter_map(|(n, f)| match f {
            Field::Bytes(b) if n == number => Some(b),
            _ => None,
        })
        .collect()
}

fn word(data: &[u8], number: u64) -> Option<u64> {
    fields(data).into_iter().find_map(|(n, f)| match f {
        Field::Varint(v) | Field::Fixed(v) if n == number => Some(v),
        _ => None,
    })
}

fn text(data: &[u8], number: u64) -> String {
    inner(data, number)
        .first()
        .map_or(String::new(), |b| String::from_utf8(b.clone()).unwrap())
}

fn label(pair: &[u8]) -> String {
    let value = inner(pair, 2).remove(0);
    let value = match word(&value, 3) {
        Some(n) => n.to_string(),
        None => text(&value, 1),
    };
    format!("{}={value}", text(pair, 1))
}

/// "name{labels}" to (unit, kind, start, value).
fn series(body: &[u8]) -> BTreeMap<String, (String, &'static str, u64, f64)> {
    let rm = inner(body, 1).remove(0);
    let scope = inner(&rm, 2).remove(0);
    let mut out = BTreeMap::new();
    for metric in inner(&scope, 2) {
        let (name, unit) = (text(&metric, 1), text(&metric, 3));
        let (kind, data) = match (inner(&metric, 5).pop(), inner(&metric, 7).pop()) {
            (Some(gauge), None) => ("gauge", gauge),
            (None, Some(sum)) => {
                assert_eq!(word(&sum, 2), Some(2), "{name} is cumulative");
                let monotonic = word(&sum, 3) == Some(1);
                (if monotonic { "counter" } else { "sum" }, sum)
            }
            other => panic!("{name}: {other:?}"),
        };
        for point in inner(&data, 1) {
            let labels: Vec<String> = inner(&point, 7).iter().map(|p| label(p)).collect();
            let value = match fields(&point).iter().find(|(n, _)| *n == 4) {
                Some((_, Field::Fixed(bits))) => f64::from_bits(*bits),
                _ => word(&point, 6).unwrap() as f64,
            };
            let key = format!("{name}{{{}}}", labels.join(","));
            let start = word(&point, 2).unwrap_or(0);
            assert!(
                out.insert(key, (unit.clone(), kind, start, value))
                    .is_none()
            );
        }
    }
    out
}

const RESOURCE: Resource<'static> = Resource {
    instance: "i-0123456789abcdef0",
    region: "eu-central-1",
};

const SECOND: u64 = 1_000_000_000;

fn snapshot(cpus: usize) -> Snapshot {
    let mut s = Snapshot {
        cpu_count: cpus,
        memory: Some(Memory {
            used: 10,
            available: 20,
        }),
        processes: Some(Processes {
            running: 1,
            sleeping: 2,
            stopped: 3,
            defunct: 4,
            threads: 5,
        }),
        net: Some(Net {
            start_ns: 2 * SECOND,
            rx_bytes: 1000,
            tx_bytes: 2000,
            rx_packets: 3,
            tx_packets: 4,
            rx_dropped: 5,
            tx_dropped: 6,
        }),
        connections: Some(Connections {
            states: [2, 3, 0, 1, 4],
            flows: 9,
        }),
        services: {
            let mut services = [Service::default(); SERVICES];
            for (out, (name, restarts, overruns)) in services.iter_mut().zip([
                ("uart", Some(1), Some(12)),
                ("net", Some(0), None),
                ("cwrelay", None, Some(0)),
            ]) {
                let mut bytes = [0; SERVICE_NAME];
                bytes[..name.len()].copy_from_slice(name.as_bytes());
                *out = Service {
                    name: bytes,
                    restarts,
                    overruns,
                };
            }
            services
        },
        service_count: 3,
        volume: Some(Volume {
            start_ns: 3 * SECOND,
            read_bytes: 4096,
            write_bytes: 8192,
            read_operations: 1,
            write_operations: 2,
            space: Some([10, 20, 30]),
        }),
        ..Snapshot::default()
    };
    for cpu in &mut s.cpus[..cpus] {
        *cpu = Cpu {
            since_ns: 99 * SECOND,
            user_ns: 9 * SECOND,
            system_ns: SECOND / 2,
            idle_ns: 89 * SECOND,
        };
    }
    s
}

fn now(mono: u64) -> Now {
    Now {
        unix_ns: 1_700_000_000 * SECOND + mono,
        mono_ns: mono,
    }
}

fn run(state: &mut State, at: u64, s: &Snapshot) -> Vec<u8> {
    let mut out = [0; 32 * 1024];
    let own = core::array::from_fn(|i| i as u64);
    let n = encode(&mut out, RESOURCE, state, now(at), s, &own).unwrap();
    out[..n].to_vec()
}

#[test]
fn names_units_kinds_labels_and_starts() {
    let mut state = State::default();
    state.started(30 * SECOND);
    let body = run(&mut state, 100 * SECOND, &snapshot(2));
    let got = series(&body);
    let boot = 1_700_000_000 * SECOND;
    let check = |key: &str, unit: &str, kind: &str, start: u64, value: f64| {
        assert_eq!(
            got.get(key),
            Some(&(unit.to_string(), kind_of(kind), start, value)),
            "{key}: {:?}",
            got.keys()
        );
    };
    check(
        "system.cpu.time{cpu.mode=user,cpu.logical_number=1}",
        "s",
        "counter",
        boot + SECOND,
        9.0,
    );
    check(
        "system.cpu.time{cpu.mode=system,cpu.logical_number=0}",
        "s",
        "counter",
        boot + SECOND,
        0.5,
    );
    check(
        "system.memory.usage{system.memory.state=available}",
        "By",
        "gauge",
        0,
        20.0,
    );
    check(
        "system.process.count{process.state=defunct}",
        "{process}",
        "gauge",
        0,
        4.0,
    );
    check("stafeto.thread.count{}", "{thread}", "gauge", 0, 5.0);
    check("system.uptime{}", "s", "gauge", 0, 100.0);
    for (state, count) in [
        ("listen", 2.0),
        ("established", 3.0),
        ("syn_received", 0.0),
        ("close_wait", 1.0),
        ("time_wait", 4.0),
    ] {
        check(
            &format!(
                "system.network.connection.count{{network.transport=tcp,network.connection.state={state}}}"
            ),
            "{connection}",
            "gauge",
            0,
            count,
        );
    }
    check("stafeto.network.flow.count{}", "{flow}", "gauge", 0, 9.0);
    let service = |metric: &str, name: &str| format!("{metric}{{stafeto.service.name={name}}}");
    for (name, value) in [("uart", 1.0), ("net", 0.0)] {
        check(
            &service("stafeto.service.restarts", name),
            "{restart}",
            "counter",
            boot,
            value,
        );
    }
    for (name, value) in [("uart", 12.0), ("cwrelay", 0.0)] {
        check(
            &service("stafeto.service.budget.overruns", name),
            "{overrun}",
            "counter",
            boot,
            value,
        );
    }
    for (name, unit, device, rx, tx) in [
        (
            "system.network.io",
            "By",
            "network.interface.name",
            1000.0,
            2000.0,
        ),
        (
            "system.network.packet.count",
            "{packet}",
            "system.device.name",
            3.0,
            4.0,
        ),
        (
            "system.network.packet.dropped",
            "{packet}",
            "network.interface.name",
            5.0,
            6.0,
        ),
    ] {
        for (direction, value) in [("receive", rx), ("transmit", tx)] {
            check(
                &format!("{name}{{{device}=eth0,network.io.direction={direction}}}"),
                unit,
                "counter",
                boot + 2 * SECOND,
                value,
            );
        }
    }
    for (name, unit, direction, value) in [
        ("system.disk.io", "By", "read", 4096.0),
        ("system.disk.io", "By", "write", 8192.0),
        ("system.disk.operations", "{operation}", "read", 1.0),
        ("system.disk.operations", "{operation}", "write", 2.0),
    ] {
        check(
            &format!("{name}{{system.device.name=datadisk,disk.io.direction={direction}}}"),
            unit,
            "counter",
            boot + 3 * SECOND,
            value,
        );
    }
    for (state, bytes) in [("used", 10.0), ("free", 20.0), ("reserved", 30.0)] {
        check(
            &format!(
                "system.filesystem.usage{{system.device.name=datadisk,system.filesystem.mountpoint=/data,system.filesystem.state={state}}}"
            ),
            "By",
            "gauge",
            0,
            bytes,
        );
    }
    // The reporter's own: a gauge has no start, a counter has that of the reporter.
    for (i, &(name, unit, counter)) in names::OWN.iter().enumerate() {
        let (kind, start) = if counter {
            ("counter", boot + 30 * SECOND)
        } else {
            ("gauge", 0)
        };
        check(&format!("{name}{{}}"), unit, kind, start, i as f64);
    }
    // 15 of its own, 6 of the CPUs, 2, 4, 1, 1, 6 of the wire, 5 of the connections, 1 of the flows, 4 of the services and 7 of the data volume.
    assert_eq!(got.len(), 52);
    let rm = inner(&body, 1).remove(0);
    let resource = inner(&rm, 1).remove(0);
    let labels: Vec<String> = inner(&resource, 1).iter().map(|p| label(p)).collect();
    assert_eq!(
        labels,
        [
            "service.name=stafeto-cwrelay",
            "service.instance.id=i-0123456789abcdef0",
            "host.id=i-0123456789abcdef0",
            "cloud.provider=aws",
            "cloud.region=eu-central-1",
        ]
    );
}

fn kind_of(kind: &str) -> &'static str {
    ["gauge", "counter", "sum"]
        .into_iter()
        .find(|k| *k == kind)
        .unwrap()
}

#[test]
fn a_source_that_did_not_answer_has_no_points() {
    let s = Snapshot::default();
    let got = series(&run(&mut State::default(), SECOND, &s));
    assert_eq!(got.len(), names::OWN.len() + 1);
    assert!(got.contains_key("system.uptime{}"));
}

#[test]
fn starts_hold_and_counters_never_go_back() {
    let key = "system.network.io{network.interface.name=eth0,network.io.direction=receive}";
    let cpu = "system.cpu.time{cpu.mode=user,cpu.logical_number=0}";
    let mut state = State::default();
    let mut s = snapshot(1);
    let first = series(&run(&mut state, 100 * SECOND, &s));
    // The calendar clock is set back 10 ms and forward again: the starts stay.
    s.cpus[0].since_ns += 10 * SECOND + 10_000_000;
    s.cpus[0].user_ns -= 1000;
    let net = s.net.as_mut().unwrap();
    net.rx_bytes += 500;
    let second = series(&run(&mut state, 110 * SECOND, &s));
    assert_eq!(first[key].2, second[key].2);
    assert_eq!(first[cpu].2, second[cpu].2);
    assert_eq!(second[key].3, 1500.0);
    assert_eq!(second[cpu].3, 9.0, "a counter does not go back");
    // A new instance of the network service: a new start, and its own count.
    let net = s.net.as_mut().unwrap();
    net.start_ns = 115 * SECOND;
    net.rx_bytes = 7;
    let third = series(&run(&mut state, 120 * SECOND, &s));
    assert!(third[key].2 > second[key].2);
    assert_eq!(third[key].3, 7.0);
}

#[test]
fn a_volume_that_does_not_know_its_space_sends_its_traffic_alone() {
    let mut state = State::default();
    let mut s = snapshot(1);
    let written = "system.disk.io{system.device.name=datadisk,disk.io.direction=write}";
    let first = series(&run(&mut state, 100 * SECOND, &s));
    let volume = s.volume.as_mut().unwrap();
    volume.space = None;
    // A new instance of the service: a new start, and its own count.
    volume.start_ns = 115 * SECOND;
    volume.write_bytes = 512;
    let second = series(&run(&mut state, 120 * SECOND, &s));
    assert!(second[written].2 > first[written].2);
    assert_eq!(second[written].3, 512.0);
    assert!(!second.keys().any(|k| k.starts_with("system.filesystem.")));
}

#[test]
fn the_largest_request_fits_and_a_small_buffer_changes_nothing() {
    let mut full = snapshot(CPUS);
    full.services = [Service {
        name: [b'n'; SERVICE_NAME],
        restarts: Some(u64::MAX),
        overruns: Some(u64::MAX),
    }; SERVICES];
    full.service_count = SERVICES;
    let body = run(&mut State::default(), 100 * SECOND, &full);
    assert!(body.len() <= 32 * 1024, "{}", body.len());
    std::println!(
        "bodies: {} bytes with 2 CPUs, {} with {CPUS}",
        run(&mut State::default(), 100 * SECOND, &snapshot(2)).len(),
        body.len()
    );
    let mut state = State::default();
    let mut out = [0; 32 * 1024];
    let own = [0; names::OWN.len()];
    let s = snapshot(CPUS);
    assert_eq!(
        encode(
            &mut out[..body.len() / 2],
            RESOURCE,
            &mut state,
            now(SECOND * 100),
            &s,
            &own
        ),
        None
    );
    assert_eq!(state.net_start.unix_ns, 0);
}

#[test]
fn a_slow_collection_keeps_the_start_of_the_cpu_counters() {
    let cpu = "system.cpu.time{cpu.mode=user,cpu.logical_number=0}";
    let mut state = State::default();
    let mut s = snapshot(1);
    let first = series(&run(&mut state, 100 * SECOND, &s));
    // The next report: the CPU was read at 160 s, the reporter was kept off the CPU for 2 s, and
    // the clock was read at 162 s.
    s.cpus[0].since_ns += 60 * SECOND;
    s.cpus[0].user_ns += SECOND;
    let slow = series(&run(&mut state, 162 * SECOND, &s));
    s.cpus[0].since_ns += 60 * SECOND;
    s.cpus[0].user_ns += SECOND;
    let next = series(&run(&mut state, 220 * SECOND, &s));
    assert_eq!(first[cpu].2, slow[cpu].2);
    assert_eq!(first[cpu].2, next[cpu].2);
}

/// `partial_success` with `rejected` and `message`, both short enough for one byte of length.
fn answer(rejected: u8, message: &str) -> std::vec::Vec<u8> {
    let mut inside = std::vec![8, rejected, 18, message.len() as u8];
    inside.extend_from_slice(message.as_bytes());
    let mut body = std::vec![10, inside.len() as u8];
    body.extend(inside);
    body
}

fn line(said: &mut Said, body: &[u8]) -> std::string::String {
    let mut out = [0; 400];
    let length = reason(said, body, &mut out);
    std::string::String::from_utf8(out[..length].to_vec()).unwrap()
}

#[test]
fn a_reason_is_said_once_for_each_message() {
    let mut said = Said::NEW;
    let first = answer(2, "no sums here");
    assert_eq!(
        line(&mut said, &first),
        "cwrelay: partial success: 2 rejected: no sums here"
    );
    assert_eq!(line(&mut said, &first), "");
    // Another count of the same message is the same reason.
    assert_eq!(line(&mut said, &answer(3, "no sums here")), "");
    assert_eq!(
        line(&mut said, &answer(1, "too old")),
        "cwrelay: partial success: 1 rejected: too old"
    );
    for n in 0..8 {
        let more = line(&mut said, &answer(1, &std::format!("reason {n}")));
        assert_eq!(more.is_empty(), n >= 6, "{n}: {more}");
    }
}

#[test]
fn a_reason_holds_no_id_and_no_credential() {
    let mut said = Said::NEW;
    // An instance, an account, a request, and two long runs shaped like a key and a token.
    let message = "no\n i-0123456789abcdef0 123456789012 0000-1111-2222 EXAMPLE0KEY1 \
                   not/a+real=token/not/a+real=token \u{1b}[2J system.memory.usage";
    assert_eq!(
        line(&mut said, &answer(1, message)),
        "cwrelay: partial success: 1 rejected: no  * * * * *  [2J system.memory.usage"
    );
}

#[test]
fn a_reason_is_bounded_and_a_cut_shows_no_part_of_a_run() {
    let mut said = Said::NEW;
    let mut message = "word ".repeat(50);
    message.push_str("cut0me1234567890abcdefgh");
    let got = line(&mut said, &answer(1, &message));
    assert!(got.len() <= 40 + 256 && !got.contains("cut0"), "{got}");
}

#[test]
fn an_answer_with_no_reason_says_so() {
    let mut said = Said::NEW;
    // A field that runs past the end.
    assert_eq!(
        line(&mut said, &[10, 9, 8]),
        "cwrelay: partial success: no reason readable in the answer"
    );
    assert_eq!(line(&mut said, &[10, 9, 8]), "");
}
