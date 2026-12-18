// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Host conversion of the console rings to Perfetto TrackEvents (#953).

use super::*;
use std::collections::BTreeMap;
use std::io::Write;

fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn number(out: &mut Vec<u8>, field: u64, n: u64) {
    varint(out, field << 3);
    varint(out, n);
}

fn bytes(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    varint(out, field << 3 | 2);
    varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

// protos/perfetto/trace/trace.proto: Trace.packet = 1.
// trace_packet.proto: trusted_packet_sequence_id = 10, track_descriptor = 60.
// track_event/track_descriptor.proto: uuid = 1, name = 2, counter = 8.
fn descriptor(out: &mut Vec<u8>, id: u64, name: &str, counter: bool) {
    let mut track = Vec::new();
    number(&mut track, 1, id);
    bytes(&mut track, 2, name.as_bytes());
    if counter {
        bytes(&mut track, 8, &[]);
    }
    let mut packet = Vec::new();
    number(&mut packet, 10, 1);
    bytes(&mut packet, 60, &track);
    bytes(out, 1, &packet);
}

#[derive(Debug, PartialEq)]
enum Kind {
    Begin,
    End,
    Instant,
    Counter(u64),
}

struct Event {
    ns: u64,
    track: u64,
    kind: Kind,
    name: String,
}

// track_event/track_event.proto: type = 9 (SLICE_BEGIN, SLICE_END, INSTANT,
// COUNTER), track_uuid = 11, name = 23, counter_value = 30.
// trace_packet.proto: timestamp = 8, timestamp_clock_id = 58, track_event = 11.
fn event(out: &mut Vec<u8>, e: &Event) {
    let mut body = Vec::new();
    let tag = match e.kind {
        Kind::Begin => 1,
        Kind::End => 2,
        Kind::Instant => 3,
        Kind::Counter(_) => 4,
    };
    number(&mut body, 9, tag);
    number(&mut body, 11, e.track);
    match e.kind {
        Kind::Counter(n) => number(&mut body, 30, n),
        Kind::End => (),
        _ => bytes(&mut body, 23, e.name.as_bytes()),
    }
    let mut packet = Vec::new();
    number(&mut packet, 8, e.ns);
    number(&mut packet, 58, 6); // BUILTIN_CLOCK_BOOTTIME, relative to the capture.
    number(&mut packet, 10, 1);
    bytes(&mut packet, 11, &body);
    bytes(out, 1, &packet);
}

#[derive(Default)]
struct Trace {
    tracks: BTreeMap<(String, bool), u64>,
    events: Vec<Event>,
    open: HashMap<u64, usize>,
}

impl Trace {
    fn track(&mut self, name: String, counter: bool) -> u64 {
        let next = self.tracks.len() as u64 + 1;
        *self.tracks.entry((name, counter)).or_insert(next)
    }

    fn push(&mut self, ns: u64, track: u64, kind: Kind, name: String) {
        self.events.push(Event {
            ns,
            track,
            kind,
            name,
        });
    }

    fn count(&mut self, ns: u64, name: String, value: u64) -> Result<(), String> {
        if value > i64::MAX as u64 {
            return Err(format!("{name}: counter exceeds int64"));
        }
        let track = self.track(name, true);
        self.push(ns, track, Kind::Counter(value), String::new());
        Ok(())
    }

    // A tail can start or end inside an operation. Only promote a start
    // to a slice once its matching end has actually been seen.
    fn begin(&mut self, ns: u64, track: u64, name: String) {
        self.open.insert(track, self.events.len());
        self.push(ns, track, Kind::Instant, name);
    }

    fn end(&mut self, ns: u64, track: u64) -> bool {
        let Some(start) = self.open.remove(&track) else {
            return false;
        };
        self.events[start].kind = Kind::Begin;
        self.push(ns, track, Kind::End, String::new());
        true
    }

    fn kernel(&mut self, prefix: &str, ns: u64, k: &Kev) -> Result<(), String> {
        let cpu = self.track(format!("{prefix}CPU {}", k.cpu), false);
        let thread = |id| format!("{prefix}Thread {id}");
        match k.point {
            K_RUN => {
                self.end(ns, cpu);
                self.begin(ns, cpu, format!("Thread {}", k.key));
                let t = self.track(thread(k.key), false);
                self.push(ns, t, Kind::Instant, kernel_name(k));
            }
            K_READY => {
                let t = self.track(thread(k.key & 0xffff), false);
                self.push(ns, t, Kind::Instant, kernel_name(k));
            }
            K_WFI if k.key == 0 => {
                self.end(ns, cpu);
                self.begin(ns, cpu, "WFI".into());
            }
            K_WFI if k.key == 1 => {
                if self
                    .open
                    .get(&cpu)
                    .is_some_and(|&i| self.events[i].name == "WFI")
                {
                    self.end(ns, cpu);
                } else {
                    self.open.remove(&cpu);
                    self.push(ns, cpu, Kind::Instant, kernel_name(k));
                }
            }
            K_IRQ | K_SGI_GOT | K_SGI_SENT => {
                if k.point != K_SGI_SENT {
                    self.end(ns, cpu);
                }
                self.push(ns, cpu, Kind::Instant, kernel_name(k));
            }
            abi::STAMP_HOLDER => {
                let name = thread(k.key & 0xffff);
                self.count(
                    ns,
                    format!("{name} holder level"),
                    u64::from(k.key >> 18 & 63),
                )?;
                self.count(ns, format!("{name} queue top"), u64::from(k.key >> 24 & 63))?;
            }
            _ => {
                return Err(format!(
                    "unknown kernel point {:x} or invalid key {:x}",
                    k.point, k.key
                ));
            }
        }
        Ok(())
    }

    fn user(&mut self, prefix: &str, ns: u64, e: &Ev) -> Result<(), String> {
        let label = format!("{prefix}{}", e.label);
        let pair = match e.id {
            N_STK_BEGIN | N_STK_END => Some(("stack", N_STK_BEGIN)),
            N_REQ_BEGIN | N_REQ_END => Some(("request", N_REQ_BEGIN)),
            C_SEND | C_RET => Some(("socket", C_SEND)),
            C_EPOLL | C_EPOLL_RET => Some(("epoll", C_EPOLL)),
            0xff => return self.count(ns, format!("{label} silence ticks"), e.key.into()),
            0xfe | N_WAKE..=N_IRQ1 | W_WAKE..=W_FOUND => None,
            _ => return Err(format!("unknown program point {:x} on {}", e.id, e.label)),
        };
        let name = if e.id == 0xfe {
            format!("silence ended: {}", point_name((e.key >> 16) as u8))
        } else {
            format!("{} 0x{:x}", point_name(e.id), e.key)
        };
        if let Some((lane, start)) = pair {
            let track = self.track(format!("{label} {lane}"), false);
            if e.id == start {
                self.begin(ns, track, name);
            } else if !self.end(ns, track) {
                self.push(ns, track, Kind::Instant, name);
            }
        } else {
            let track = self.track(label, false);
            self.push(ns, track, Kind::Instant, name);
        }
        Ok(())
    }

    fn log(&mut self, prefix: &str, text: &str) -> Result<(), String> {
        let hz = frequency(text)?;
        let (mut user, _) = parse(text);
        let kernel = parse_kernel(text);
        let base = self.events.last().map_or(0, |e| e.ns + 1);
        self.open.clear();
        for (cpu, made, given) in kernel_given(text) {
            self.count(base, format!("{prefix}CPU {cpu} made"), made)?;
            self.count(base, format!("{prefix}CPU {cpu} given"), given)?;
        }
        for e in user.iter().filter(|e| e.id == 0) {
            self.count(base, format!("{prefix}{} made", e.label), e.key.into())?;
        }
        user.retain(|e| e.id != 0);
        let items = merge(&user, &kernel, 0, u64::MAX);
        let Some(first) = items.first().map(Item::time) else {
            return Ok(());
        };
        for item in items {
            let delta = item
                .time()
                .checked_sub(first)
                .ok_or("trace time regressed")?;
            let ns = u128::from(base) + u128::from(delta) * 1_000_000_000 / u128::from(hz);
            if ns > i64::MAX as u128 {
                return Err("trace exceeds the Perfetto time range".into());
            }
            match item {
                Item::User(e) => self.user(prefix, ns as u64, e)?,
                Item::Kernel(k) => self.kernel(prefix, ns as u64, k)?,
            }
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for ((name, counter), &id) in &self.tracks {
            descriptor(&mut out, id, name, *counter);
        }
        for e in &self.events {
            event(&mut out, e);
        }
        out
    }
}

fn frequency(text: &str) -> Result<u64, String> {
    let mut hz = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("tr") {
            continue;
        }
        let bad = || format!("invalid trace record: {line}");
        let label = words.next().ok_or_else(bad)?;
        let raw = words.next().ok_or_else(bad)?;
        if raw == "done" || (label == "k" && raw == "none") {
            continue;
        }
        let point = u8::from_str_radix(raw, 16).map_err(|_| bad())?;
        let kernel = kernel_cpu(label).is_some();
        u64::from_str_radix(words.next().ok_or_else(bad)?, 16).map_err(|_| bad())?;
        let key = words.next().ok_or_else(bad)?;
        if kernel && point == 0 {
            u64::from_str_radix(key, 16).map_err(|_| bad())?;
        } else {
            u32::from_str_radix(key, 16).map_err(|_| bad())?;
        }
        if point == 0
            && !kernel
            && let Some(raw) = words.next()
        {
            let n = u64::from_str_radix(raw, 16).map_err(|_| bad())?;
            if n == 0 || hz.is_some_and(|old| old != n) {
                return Err(format!("invalid or conflicting frequency: {line}"));
            }
            hz = Some(n);
        }
    }
    Ok(hz.unwrap_or(24_000_000))
}

pub(super) fn command(args: &[String]) -> Result<(), String> {
    let [inputs @ .., flag, output] = args else {
        return Err(USAGE.into());
    };
    if inputs.is_empty() || flag != "-o" || inputs.iter().any(|s| s == "-o") {
        return Err(USAGE.into());
    }
    let files: Vec<_> = inputs.iter().flat_map(|s| logs_of(Path::new(s))).collect();
    let mut trace = Trace::default();
    for (i, path) in files.iter().enumerate() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let prefix = if files.len() == 1 {
            String::new()
        } else {
            format!("{}: ", i + 1)
        };
        trace
            .log(&prefix, &text)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if trace.events.is_empty() {
        return Err("no trace records".into());
    }
    let mut file = std::fs::File::create_new(output).map_err(|e| format!("{output}: {e}"))?;
    file.write_all(&trace.encode())
        .map_err(|e| format!("{output}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_match_the_wire_format() {
        let mut buf = Vec::new();
        descriptor(&mut buf, 1, "x", false);
        assert_eq!(buf, [10, 10, 80, 1, 226, 3, 5, 8, 1, 18, 1, b'x']);
        buf.clear();
        descriptor(&mut buf, 1, "x", true);
        assert_eq!(buf, [10, 12, 80, 1, 226, 3, 7, 8, 1, 18, 1, b'x', 66, 0]);
        for (kind, expected) in [
            (
                Kind::Begin,
                vec![
                    10, 17, 64, 7, 208, 3, 6, 80, 1, 90, 8, 72, 1, 88, 1, 186, 1, 1, b'x',
                ],
            ),
            (
                Kind::End,
                vec![10, 13, 64, 7, 208, 3, 6, 80, 1, 90, 4, 72, 2, 88, 1],
            ),
            (
                Kind::Instant,
                vec![
                    10, 17, 64, 7, 208, 3, 6, 80, 1, 90, 8, 72, 3, 88, 1, 186, 1, 1, b'x',
                ],
            ),
            (
                Kind::Counter(5),
                vec![
                    10, 16, 64, 7, 208, 3, 6, 80, 1, 90, 7, 72, 4, 88, 1, 240, 1, 5,
                ],
            ),
        ] {
            buf.clear();
            event(
                &mut buf,
                &Event {
                    ns: 7,
                    track: 1,
                    kind,
                    name: "x".into(),
                },
            );
            assert_eq!(buf, expected);
        }
    }

    fn read(input: &mut &[u8]) -> u64 {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = input[0];
            *input = &input[1..];
            value |= u64::from(byte & 127) << shift;
            if byte < 128 {
                return value;
            }
        }
        panic!("bad varint")
    }

    fn fields(mut data: &[u8]) -> Vec<(u64, u64, &[u8])> {
        let mut out = vec![];
        while !data.is_empty() {
            let key = read(&mut data);
            let n = read(&mut data);
            let payload = match key & 7 {
                0 => &data[..0],
                2 => data.split_off(..n as usize).unwrap(),
                _ => panic!("unexpected wire type"),
            };
            out.push((key >> 3, n, payload));
        }
        out
    }

    #[test]
    fn merged_rings_round_trip_in_counter_order() {
        let mut trace = Trace::default();
        let log = super::super::tests::s4_log() + "\ntr n done\ntr k done";
        trace.log("", &log).unwrap();
        let encoded = trace.encode();
        let mut tracks = HashMap::new();
        let mut starts = HashMap::new();
        let mut slices = vec![];
        let mut last = 0;
        for (field, _, packet) in fields(&encoded) {
            assert_eq!(field, 1);
            let p = fields(packet);
            let &(kind, _, data) = p.last().unwrap();
            let body = fields(data);
            if kind == 60 {
                tracks.insert(body[0].1, std::str::from_utf8(body[1].2).unwrap());
                continue;
            }
            assert_eq!(kind, 11);
            let time = p[0].1;
            assert!(time >= last);
            last = time;
            let name = tracks[&body[1].1];
            match body[0].1 {
                1 => {
                    assert!(starts.insert(name, time).is_none());
                }
                2 => slices.push((name, starts.remove(name).unwrap(), time)),
                3 => (),
                4 => assert_eq!((name, body[2].1), ("n made", 1)),
                _ => panic!("unexpected event"),
            }
        }
        assert_eq!(tracks.len(), 7);
        assert!(starts.is_empty());
        assert_eq!(
            slices,
            [("CPU 0", 90_000, 860_000), ("CPU 0", 900_000, 1_110_000)]
        );
    }

    #[test]
    fn calls_use_the_recorded_clock_and_stay_with_their_log() {
        let mut trace = Trace::default();
        trace
            .log("a ", "tr p 0 0 2 2faf080\ntr p 30 1000 1\ntr p 31 1032 0")
            .unwrap();
        assert_eq!(trace.events.last().unwrap().ns, 1000);
        assert_eq!(trace.events.last().unwrap().kind, Kind::End);
        trace.log("b ", "tr p 31 100 0").unwrap();
        assert_eq!(trace.events.last().unwrap().kind, Kind::Instant);
        assert_eq!(trace.events.last().unwrap().ns, 1001);
    }

    #[test]
    fn unknown_points_and_inconsistent_clocks_fail() {
        for (text, reason) in [
            ("tr n f0 1 0", "unknown program"),
            ("tr k0 99 1 0", "unknown kernel"),
            ("tr n 0 0 1 10\ntr w 0 0 1 11", "frequency"),
            ("tr n 100 1 0", "invalid trace"),
        ] {
            assert!(Trace::default().log("", text).unwrap_err().contains(reason));
        }
    }
}
