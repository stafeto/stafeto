// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Host conversion of the console rings to Perfetto TrackEvents (#953).

use super::*;
use pbw::{bytes, number};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use trace::timeline::{BEGIN, BUDGET, END, EVENT, LIMIT, STREAMS, THREAD_ROW, THREAD_ROWS};
use trace::timeline::{DELTA_ESCAPE, SLOTS, TAIL_KERNEL, TAIL_LIMIT, TAIL_POINTS};

pub(crate) mod tail;

// protos/perfetto/trace/trace.proto: Trace.packet = 1.
// trace_packet.proto: trusted_packet_sequence_id = 10, track_descriptor = 60.
// track_event/track_descriptor.proto: uuid = 1, name = 2, counter = 8.
fn descriptor(out: &mut Vec<u8>, id: u64, name: &str, counter: bool) {
    named_descriptor(out, id, name, counter, None);
}

fn named_descriptor(
    out: &mut Vec<u8>,
    id: u64,
    name: &str,
    counter: bool,
    owner: Option<(u64, Option<u64>)>,
) {
    let mut track = Vec::new();
    number(&mut track, 1, id);
    bytes(&mut track, 2, name.as_bytes());
    if let Some((pid, thread)) = owner {
        let mut info = Vec::new();
        number(&mut info, 1, pid);
        if let Some(tid) = thread {
            number(&mut info, 2, tid);
            bytes(&mut info, 5, name.as_bytes());
            bytes(&mut track, 4, &info);
        } else {
            bytes(&mut info, 6, name.as_bytes());
            bytes(&mut track, 3, &info);
        }
    }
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
    owners: BTreeMap<u64, (u64, Option<u64>)>,
    labels: BTreeMap<u32, String>,
    tracks: BTreeMap<(String, bool), u64>,
    events: Vec<Event>,
    open: HashMap<u64, usize>,
    calls: HashMap<u16, u16>,
    last_release: Option<u64>,
    hz: u64,
    complete: bool,
}

impl Trace {
    fn read_timeline(
        &mut self,
        prefix: &str,
        data: &[u8],
        ceiling: Option<f64>,
    ) -> Result<String, String> {
        let (text, rows) = timeline_log(data, ceiling)?;
        self.labels.clear();
        for (id, (serial, name, role)) in rows {
            if serial == 0 {
                continue;
            }
            let process = format!("{prefix}{name} [{serial}]");
            let pid = self.track(process, false);
            self.owners.insert(pid, (pid, None));
            let label = match role {
                Some(role) => format!("{prefix}net: {role} ({name} thread {id})"),
                None => format!("{prefix}{name} thread {id}"),
            };
            let tid = self.track(label.clone(), false);
            self.owners.insert(tid, (pid, Some(tid)));
            self.labels.insert(id, label);
        }
        Ok(text)
    }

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
        let id = k.key & 0xffff;
        let thread = self
            .labels
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("{prefix}Thread {id}"));
        match k.point {
            K_RUN => {
                self.end(ns, cpu);
                self.begin(ns, cpu, thread.clone());
                let t = self.track(thread, false);
                self.push(ns, t, Kind::Instant, kernel_name(k));
            }
            K_READY => {
                let t = self.track(thread, false);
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
                let name = thread;
                self.count(
                    ns,
                    format!("{name} holder level"),
                    u64::from(k.key >> 18 & 63),
                )?;
                self.count(ns, format!("{name} queue top"), u64::from(k.key >> 24 & 63))?;
            }
            abi::STAMP_SYS_IN..=abi::STAMP_OBJ => {
                let detail = abi::Detail::decode(k.point, k.key).ok_or("invalid detail key")?;
                match detail {
                    abi::Detail::Sys {
                        thread: id,
                        number,
                        entering,
                    } if self.complete => {
                        let track = self.track(format!("{thread} syscalls"), false);
                        if entering {
                            self.calls.insert(id, number);
                            self.begin(ns, track, format!("svc {number}"));
                        } else if self.calls.remove(&id) != Some(number) || !self.end(ns, track) {
                            self.open.remove(&track);
                            self.push(ns, track, Kind::Instant, kernel_name(k));
                        }
                    }
                    abi::Detail::Obj { kind, ticks } => {
                        let track = self.track(format!("{prefix}CPU {} OBJ", k.cpu), false);
                        let label = crate::obj_kind_name(kind as usize);
                        let duration = (u64::from(ticks) * 1_000_000_000) / self.hz.max(1);
                        if ticks == abi::OBJ_TICKS_MAX || duration > ns || !self.complete {
                            let sign = if ticks == abi::OBJ_TICKS_MAX {
                                ">="
                            } else {
                                "="
                            };
                            self.push(
                                ns,
                                track,
                                Kind::Instant,
                                format!("{label} elapsed {sign}{ticks} ticks"),
                            );
                        } else {
                            let start = (ns - duration).max(self.last_release.unwrap_or(0));
                            self.begin(start, track, label);
                            self.end(ns, track);
                        }
                        self.last_release = Some(ns);
                    }
                    _ => self.push(ns, cpu, Kind::Instant, kernel_name(k)),
                }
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
            BEGIN | END => Some(("pass", BEGIN)),
            N_STK_BEGIN | N_STK_END => Some(("stack", N_STK_BEGIN)),
            N_REQ_BEGIN | N_REQ_END => Some(("request", N_REQ_BEGIN)),
            C_SEND | C_RET => Some(("socket", C_SEND)),
            C_EPOLL | C_EPOLL_RET => Some(("epoll", C_EPOLL)),
            0xff => return self.count(ns, format!("{label} silence ticks"), e.key.into()),
            0xfe | BUDGET | N_WAKE..=N_IRQ1 | W_WAKE..=W_FOUND => None,
            _ => return Err(format!("unknown program point {:x} on {}", e.id, e.label)),
        };
        let name = if e.id == BEGIN {
            format!("switch interrupt={}", e.key)
        } else if e.id == END {
            let counts = format!(
                "rx={} tx={} more={}",
                e.key & 32767,
                e.key >> 15 & 32767,
                e.key >> 30
            );
            let track = self.track(label.clone(), false);
            self.push(ns, track, Kind::Instant, counts.clone());
            counts
        } else if e.id == BUDGET {
            format!("sampled switch budget flags {}", e.key)
        } else if e.id == 0xfe {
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
        self.hz = hz;
        self.calls.clear();
        self.complete = true;
        let (mut user, _) = parse(text);
        let kernel = parse_kernel(text);
        let base = self.events.last().map_or(0, |e| e.ns + 1);
        self.last_release = Some(base);
        self.open.clear();
        for (cpu, made, given) in kernel_given(text) {
            self.complete &= kernel.iter().filter(|k| k.cpu == cpu).count() as u64 == given;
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
            if let Some(&owner) = self.owners.get(&id) {
                named_descriptor(&mut out, id, name, false, Some(owner));
            } else {
                descriptor(&mut out, id, name, *counter);
            }
        }
        let mut ordered: Vec<_> = self.events.iter().collect();
        ordered.sort_by_key(|e| e.ns);
        for e in ordered {
            event(&mut out, e);
        }
        out
    }
}

pub(super) fn frequency(text: &str) -> Result<u64, String> {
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

type ThreadRows = BTreeMap<u32, (u32, String, Option<&'static str>)>;

fn timeline_log(data: &[u8], ceiling: Option<f64>) -> Result<(String, ThreadRows), String> {
    let compact = data.starts_with(b"STAFETL3");
    let flight = data.starts_with(b"STAFETL4");
    let named = compact || flight || data.starts_with(b"STAFETL2");
    let limit = if compact { TAIL_LIMIT } else { LIMIT };
    if data.len() < 80 || data.len() > limit || !(named || data.starts_with(b"STAFETL1")) {
        return Err("invalid timeline header".into());
    }
    let (body, hash) = data.split_at(data.len() - 32);
    if Sha256::digest(body).as_slice() != hash {
        return Err("timeline digest mismatch".into());
    }
    fn take(data: &mut &[u8], len: usize) -> Result<u64, String> {
        let mut bytes = [0; 8];
        bytes[..len].copy_from_slice(data.split_off(..len).ok_or("short timeline")?);
        Ok(u64::from_le_bytes(bytes))
    }
    let mut rest = &body[8..];
    let mut next = || take(&mut rest, 8);
    let (hz, arm, cut, cpus, epoch) = (next()?, next()?, next()?, next()? as usize, next()?);
    if !(1..=8).contains(&cpus)
        || (compact && cpus != 1)
        || hz == 0
        || arm >= cut
        || (!flight && epoch == 0)
    {
        return Err("invalid timeline bounds".into());
    }
    let mut text = format!("tr timeline 0 0 0 {hz:x}\n");
    let mut counts = [0; 2];
    let mut first = None;
    let mut rx = 0u64;
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..cpus + STREAMS {
        let (made, boundary, n) = (
            take(&mut rest, 8)?,
            take(&mut rest, 8)?,
            take(&mut rest, 8)?,
        );
        let kernel = i < cpus;
        let max = if !compact {
            (LIMIT - 80 - 24 * (cpus + STREAMS)) / (EVENT * (cpus + STREAMS))
        } else if kernel {
            TAIL_KERNEL
        } else if i == cpus {
            SLOTS - 1
        } else {
            0
        };
        if boundary != if kernel { 0 } else { made.min(1) } || n > made - boundary || n > max as u64
        {
            return Err("invalid timeline counts".into());
        }
        let label = if kernel {
            format!("k{i}")
        } else {
            ["netd-switch", "netd-stack0", "netd-stack1"][i - cpus].to_owned()
        };
        if kernel {
            writeln!(text, "tr {label} 0 {made:x} {n:x}").unwrap();
        } else {
            writeln!(text, "tr {label} 0 0 {:x}", made.min(u32::MAX as u64)).unwrap();
        }
        writeln!(
            text,
            "tr {label}-excluded 0 0 {:x}",
            (made - n - boundary).min(u32::MAX as u64)
        )
        .unwrap();
        writeln!(text, "tr {label}-boundary 0 0 {boundary:x}").unwrap();
        let mut previous = arm;
        for _ in 0..n {
            let (tick, packed) = if compact && !kernel {
                let bits = take(&mut rest, 3)?;
                let id = TAIL_POINTS
                    .get((bits >> 21) as usize)
                    .ok_or("invalid compact point")?;
                let delta = match bits & DELTA_ESCAPE {
                    DELTA_ESCAPE => take(&mut rest, 8)?,
                    d => d,
                };
                (
                    previous
                        .checked_add(delta)
                        .ok_or("timeline tick overflow")?,
                    u64::from(*id) << 32 | take(&mut rest, 4)?,
                )
            } else {
                (
                    arm.checked_add(take(&mut rest, 6)?)
                        .ok_or("timeline tick overflow")?,
                    take(&mut rest, 6)?,
                )
            };
            let id = (packed >> 32) as u8;
            let valid = if kernel {
                packed >> 40 == i as u64
                    && ((1..=7).contains(&id) || abi::Detail::decode(id, packed as u32).is_some())
            } else {
                packed >> 40 == 0
                    && if i == cpus {
                        matches!(id, BEGIN | END)
                            || (ceiling.is_none() && matches!(id, N_RX | N_TX_SUBMIT | BUDGET))
                    } else {
                        matches!(id, N_STK_BEGIN | N_STK_END)
                    }
            };
            if tick < previous || tick >= cut || !valid {
                return Err(format!("invalid timeline event on {label}"));
            }
            previous = tick;
            if kernel && matches!(id, K_RUN | K_READY | abi::STAMP_HOLDER) {
                seen.insert(packed as u32 & 0xffff);
            }
            if i == cpus {
                first.get_or_insert(tick);
                if id == END {
                    rx += packed & 32767;
                }
            }
            counts[usize::from(kernel)] += 1;
            writeln!(text, "tr {label} {id:x} {tick:x} {:x}", packed as u32).unwrap();
        }
    }
    let mut rows = ThreadRows::new();
    if named {
        if flight {
            while seen.len() > THREAD_ROWS {
                seen.pop_last();
            }
        }
        if seen.len() > THREAD_ROWS || rest.len() != seen.len() * THREAD_ROW {
            return Err("incomplete timeline thread directory".into());
        }
        let mut processes = BTreeMap::new();
        for id in seen {
            if id >= 1024 || take(&mut rest, 2)? != u64::from(id) {
                return Err("invalid timeline thread number".into());
            }
            let role = match take(&mut rest, 2)? {
                0 => None,
                n => Some(
                    *trace::timeline::ROLES
                        .get(n as usize - 1)
                        .ok_or("invalid timeline role")?,
                ),
            };
            let serial = take(&mut rest, 4)? as u32;
            let raw = rest.split_off(..16).ok_or("short name")?;
            let end = raw
                .iter()
                .position(|&b| b == 0)
                .ok_or("unterminated name")?;
            if raw[end..].iter().any(|&b| b != 0)
                || !raw[..end].iter().all(u8::is_ascii_graphic)
                || (serial == 0 && end != 0)
                || processes.insert(serial, raw).is_some_and(|old| old != raw)
            {
                return Err("invalid timeline process name".into());
            }
            let name = if end == 0 {
                "unknown"
            } else {
                std::str::from_utf8(&raw[..end]).map_err(|_| "bad name")?
            };
            if role.is_some() && (cpus != 1 || !matches!(name, "net" | "tl-load")) {
                return Err("unexpected network role".into());
            }
            rows.insert(id, (serial, name.to_owned(), role));
        }
    }
    if !rest.is_empty() || counts[1] == 0 || (!flight && counts[0] == 0) {
        return Err("incomplete timeline".into());
    }
    if let Some(rate) = ceiling {
        // Include silence through the cut, even if the last RX is old.
        let duration = cut - first.ok_or("missing switch tail")?;
        let observed = rx as f64 * hz as f64 / duration as f64;
        if !rate.is_finite() || rate <= 0.0 || observed < rate / 4.0 {
            return Err(format!(
                "timeline: switch RX {observed:.1} frames/s; need at least 1/4 of the calibration ceiling ({rate:.1} requests/s); check the load window"
            ));
        }
    }
    Ok((text, rows))
}

pub(crate) fn timeline(data: &[u8], ceiling: f64) -> Result<Vec<u8>, String> {
    let mut trace = Trace::default();
    let text = trace.read_timeline("", data, Some(ceiling))?;
    trace.log("", &text)?;
    Ok(trace.encode())
}

pub(crate) fn flight_request(data: &[u8]) -> Result<(), String> {
    let mut trace = Trace::default();
    let text = trace.read_timeline("", data, None)?;
    trace.log("", &text)?;
    if !data.starts_with(b"STAFETL4")
        || !trace
            .labels
            .values()
            .any(|s| s.starts_with("net: switch (tl-load thread "))
    {
        return Err("missing requested switch attribution".into());
    }
    Ok(())
}

pub(crate) fn flight_check(data: &[u8]) -> Result<Vec<u8>, String> {
    if !data.starts_with(b"STAFETL4") {
        return Err("missing flight record".into());
    }
    let mut trace = Trace::default();
    let text = trace.read_timeline("", data, None)?;
    trace.log("", &text)?;
    let cpu = trace
        .tracks
        .get(&("CPU 0".to_owned(), false))
        .ok_or("missing CPU")?;
    let mut held = 0;
    let mut start = None;
    for e in trace.events.iter().filter(|e| e.track == *cpu) {
        if let Some(ns) = start.take() {
            held += e.ns.saturating_sub(ns);
        }
        if e.name.starts_with("spinner thread ") && e.kind == Kind::Begin {
            start = Some(e.ns);
        }
    }
    if held < 100_000_000 {
        return Err(format!("spinner held only {held} ns"));
    }
    println!("flight: spinner held CPU 0 for {held} ns in retained slices");
    Ok(trace.encode())
}

pub(crate) fn timeline_check(data: &[u8], broken: bool) -> Result<Vec<u8>, String> {
    let mut trace = Trace::default();
    let text = trace.read_timeline("", data, None)?;
    trace.log("", &text)?;
    for name in ["CPU 0", "netd-switch pass"] {
        let track = trace
            .tracks
            .get(&(name.to_owned(), false))
            .ok_or_else(|| format!("no track {name}"))?;
        if !trace
            .events
            .iter()
            .any(|e| e.track == *track && matches!(e.kind, Kind::Begin))
        {
            return Err(format!("no slice on {name}"));
        }
    }
    let file = trace.encode();
    if data.starts_with(b"STAFETL2")
        && !trace
            .labels
            .values()
            .any(|s| s.starts_with("net: switch (tl-load thread "))
    {
        return Err("missing net: switch role".into());
    }
    let marker = b"rx=4660 tx=0 more=0";
    if file.windows(marker.len()).any(|w| w == marker) == broken {
        return Err(format!("wrong final switch pass (broken={broken})"));
    }
    Ok(file)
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
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let prefix = if files.len() == 1 {
            String::new()
        } else {
            format!("{}: ", i + 1)
        };
        let text = if data.starts_with(b"STAFETL") {
            trace.read_timeline(&prefix, &data, None)?
        } else {
            trace.labels.clear();
            String::from_utf8(data).map_err(|e| e.to_string())?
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
    fn timeline_rejects_bad_hash_cut_source_and_length() {
        let make = |cut, point: u64, count: u64| {
            let mut record = b"STAFETL1".to_vec();
            for word in [24_000_000u64, 10, cut, 1, 1, 2, 0, 2] {
                record.extend(word.to_le_bytes());
            }
            record.extend(trace::timeline::pack([11, 3 << 32], 10).unwrap());
            record.extend(trace::timeline::pack([13, 1 << 32], 10).unwrap());
            for word in [3, 1, count] {
                record.extend(word.to_le_bytes());
            }
            record.extend(trace::timeline::pack([11, point << 32], 10).unwrap());
            record.extend(trace::timeline::pack([12, (20 << 32) | 0x1234], 10).unwrap());
            record.extend([0; 48]);
            record.extend(Sha256::digest(&record));
            record
        };
        let mut valid = make(14, 19, 2);
        let mut named = valid[..valid.len() - 32].to_vec();
        named[7] = b'2';
        let seal = |mut data: Vec<u8>| {
            data.extend(Sha256::digest(&data));
            data
        };
        assert!(
            timeline(&seal(named.clone()), 1.0)
                .unwrap_err()
                .contains("directory")
        );
        named.extend(0u32.to_le_bytes());
        named.extend(91u32.to_le_bytes());
        named.extend(*b"nginx-fast\0\0\0\0\0\0");
        let file = timeline(&seal(named.clone()), 1.0).unwrap();
        let mut owners = BTreeMap::new();
        for (_, _, packet) in fields(&file) {
            for (_, _, track) in fields(packet).into_iter().filter(|f| f.0 == 60) {
                for (field, _, info) in fields(track) {
                    if matches!(field, 3 | 4) {
                        owners.insert(field, fields(info));
                    }
                }
            }
        }
        assert_eq!(owners[&3][0].1, owners[&4][0].1);
        assert_eq!(owners[&3][1].0, 6);
        assert_eq!(owners[&3][1].2, b"nginx-fast [91]");
        assert_eq!(owners[&4][2].0, 5);
        assert_eq!(owners[&4][2].2, b"nginx-fast thread 0");
        let row = named.len() - THREAD_ROW;
        let mut producer = named.clone();
        producer[row + 8..].copy_from_slice(b"tl-load\0\0\0\0\0\0\0\0\0");
        assert_eq!(
            timeline_check(&seal(producer.clone()), false).unwrap_err(),
            "missing net: switch role"
        );
        producer[row + 2] = 1;
        let labelled = timeline_check(&seal(producer.clone()), false).unwrap();
        assert!(labelled.windows(11).any(|w| w == b"net: switch"));
        producer[row + 2] = 255;
        assert!(
            timeline_check(&seal(producer), false)
                .unwrap_err()
                .contains("invalid timeline role")
        );
        named[row] = 7;
        assert!(
            timeline(&seal(named), 1.0)
                .unwrap_err()
                .contains("thread number")
        );
        assert!(timeline_check(&valid, false).is_ok());
        assert!(timeline_check(&valid, true).is_err());
        assert!(timeline(&make(24_000_011, 19, 2), 16000.0).is_ok());
        assert!(
            timeline(&make(48_000_011, 19, 2), 16000.0)
                .unwrap_err()
                .contains("switch RX")
        );
        assert!(timeline(&valid, f64::NAN).is_err());
        valid[10] ^= 1;
        assert!(timeline(&valid, 16000.0).unwrap_err().contains("digest"));
        for bad in [make(13, 19, 2), make(14, 3, 2), make(14, 19, 3)] {
            assert!(timeline(&bad, 16000.0).is_err());
        }
    }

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
    fn detail_pairs_migrate_and_ticket_wait_is_excluded() {
        let mut trace = Trace::default();
        trace.log("","tr n 0 0 0 3b9aca00\ntr k0 8 10 50001\ntr k0 d 20 8\ntr k1 d 24 10\ntr k1 9 25 50001\ntr k1 d 26 ffffff").unwrap();
        let starts: Vec<_> = trace
            .events
            .iter()
            .filter(|e| matches!(e.kind, Kind::Begin))
            .map(|e| e.ns)
            .collect();
        assert_eq!(starts, [0, 8, 16]);
        assert!(trace.events.iter().any(|e| e.name.contains(">=16777215")));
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
