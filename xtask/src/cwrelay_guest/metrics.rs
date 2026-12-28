// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The figures of the system in `net-cwrelay` (#1274), read from the report the fake writes
//! of each metrics request (`DIR/series`): the names, units, kinds and labels; the calendar
//! start of each counter, which stays; counters that never go back; the three modes of a CPU,
//! which add to the time between two reports; CPU time under a busy loop; and the bytes of the
//! wire against a download and an upload of a known size.

use std::collections::BTreeMap;

use super::*;

/// The size of the file of the check, as `tools/cwrelay_fake.py` has it (`BLOB`).
const BLOB: u64 = 2 * 1024 * 1024;
/// What the headers, the acknowledgements and the reporter's own requests may add to a transfer.
const EXTRA: u64 = BLOB * 15 / 100 + 384 * 1024;
const SECOND: f64 = 1e9;
const WITHIN: Duration = Duration::from_secs(180);

#[derive(Clone, Debug, PartialEq)]
struct Point {
    unit: String,
    kind: String,
    start: u64,
    value: f64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Report {
    pub(super) time: u64,
    bytes: u64,
    resource: Vec<String>,
    series: BTreeMap<String, Point>,
}

impl Report {
    pub(super) fn value(&self, key: &str) -> Result<f64, String> {
        self.series
            .get(key)
            .map(|p| p.value)
            .ok_or_else(|| format!("no series {key} in {:?}", self.series.keys()))
    }
}

fn parse(text: &str) -> Vec<Report> {
    let mut reports: Vec<Report> = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split('\t').collect();
        match words[..] {
            ["report", time, bytes] => reports.push(Report {
                time: time.parse().unwrap_or(0),
                bytes: bytes.parse().unwrap_or(0),
                ..Report::default()
            }),
            ["resource", ..] => {
                if let Some(r) = reports.last_mut() {
                    r.resource = words[1..].iter().map(|w| (*w).to_owned()).collect();
                }
            }
            [key, unit, kind, start, value] => {
                if let Some(r) = reports.last_mut() {
                    r.series.insert(
                        key.to_owned(),
                        Point {
                            unit: unit.to_owned(),
                            kind: kind.to_owned(),
                            start: start.parse().unwrap_or(0),
                            value: value.parse().unwrap_or(f64::NAN),
                        },
                    );
                }
            }
            _ => {}
        }
    }
    reports
}

pub(super) fn reports(fake: &Fake) -> Vec<Report> {
    parse(&std::fs::read_to_string(fake.dir.join("series")).unwrap_or_default())
}

/// The first report whose number is at least `count` (the reports so far), pumping the console.
fn report_after(fake: &Fake, run: &mut qemu::Run, count: usize) -> Result<Report, String> {
    let until = Instant::now() + WITHIN;
    loop {
        if let Some(r) = reports(fake).into_iter().nth(count) {
            return Ok(r);
        }
        if Instant::now() > until {
            return Err(format!("no metrics report number {}", count + 1));
        }
        let _ = run.expect_line("a new line", |_| false, Duration::from_millis(500));
    }
}

/// The series of the connections in `state`.
fn connections(state: &str) -> String {
    format!(
        "system.network.connection.count{{network.transport=tcp,network.connection.state={state}}}"
    )
}

/// What the check of the connections holds open, and what the reporter's own connections may add
/// or take between two reports.
const PAIRS: u32 = 2;
const LISTENERS: u32 = 2;
const NOISE: f64 = 2.0;

/// The reports the service has to show what it holds: a walk of its places is behind the report
/// it is asked by.
const REPORTS: usize = 4;

/// The listen and established counts of a report.
type Pair = dyn Fn(&Report) -> Result<(f64, f64), String>;

/// The first of the next `REPORTS` reports whose listen and established counts satisfy `is`,
/// or the last of them.
fn first_report(
    fake: &Fake,
    run: &mut qemu::Run,
    pair: &Pair,
    is: impl Fn(f64, f64) -> bool,
) -> Result<(Report, f64, f64), String> {
    let mut left = REPORTS;
    loop {
        let report = report_after(fake, run, reports(fake).len())?;
        let (l, e) = pair(&report)?;
        left -= 1;
        if is(l, e) || left == 0 {
            return Ok((report, l, e));
        }
    }
}

/// The counts of connections against connections of known number over the loopback: `PAIRS`
/// connections, and `LISTENERS` listeners that no client reaches.
fn connection_counts(run: &mut qemu::Run, fake: &Fake, at: &dyn Fn(&str)) -> Result<(), String> {
    let pair = |r: &Report| -> Result<(f64, f64), String> {
        Ok((
            r.value(&connections("listen"))?,
            r.value(&connections("established"))?,
        ))
    };
    let (listen, established) = pair(&settled(fake, run)?)?;
    // A `nc -l` closes its listener once a client is in. The input of every end stays open, or
    // an end would shut its side down: all of them read the pipe of one `sleep`, since the guest
    // has memory for a few processes only. The guest's shell has no `seq`.
    let ports = |n: u32| {
        (0..n)
            .map(|i| (7700 + i).to_string())
            .collect::<Vec<_>>()
            .join(" ")
    };
    capture(
        run,
        &format!(
            "sleep 300 | {{ exec 3<&0; H=; \\
             for p in {}; do nc -l -p $p <&3 >/dev/null & H=\"$H $!\"; done; \\
             sleep 1; \\
             for p in {}; do nc 127.0.0.1 $p <&3 >/dev/null & H=\"$H $!\"; done; \\
             echo $H >/tmp/held; wait; }} & sleep 3; echo held-$S",
            ports(PAIRS + LISTENERS),
            ports(PAIRS),
        ),
        "c0",
        WITHIN,
    )?;
    // Both ends of each connection are sockets of the service.
    let want = (f64::from(LISTENERS), f64::from(2 * PAIRS));
    let (held, l, e) = first_report(fake, run, &pair, |l, e| {
        l - listen == want.0 && (e - established - want.1).abs() <= NOISE
    })?;
    if l - listen != want.0 || (e - established - want.1).abs() > NOISE {
        return Err(format!(
            "connections: listen {listen} then {l}, established {established} then {e}, {} and {} more expected",
            want.0, want.1
        ));
    }
    capture(
        run,
        "kill $(cat /tmp/held); sleep 2; rm /tmp/held; echo gone-$S",
        "c1",
        WITHIN,
    )?;
    let (_, l2, e2) = first_report(fake, run, &pair, |l, e| {
        l == listen && (e - established).abs() <= NOISE
    })?;
    if l2 != listen || (e2 - established).abs() > NOISE {
        return Err(format!(
            "connections after the close: listen {l2} ({listen} before), established {e2} ({established} before)"
        ));
    }
    at(&format!(
        "connections: {} listeners and {} established sockets more while held, then back (listen {listen} {l} {l2}, established {established} {e} {e2}; flows {})",
        want.0,
        want.1,
        held.value("stafeto.network.flow.count{}")?
    ));
    Ok(())
}

const DISK_IO: &str = "system.disk.io";
const DISK_OPERATIONS: &str = "system.disk.operations";

fn disk(metric: &str, direction: &str) -> String {
    format!("{metric}{{system.device.name=datadisk,disk.io.direction={direction}}}")
}

fn space(state: &str) -> String {
    format!(
        "system.filesystem.usage{{system.device.name=datadisk,system.filesystem.mountpoint=/data,system.filesystem.state={state}}}"
    )
}

/// What the check of the data volume writes into `/data`.
const WRITTEN: u64 = 512 * 1024;

/// The first report from now on that knows the space of the volume.
fn with_space(fake: &Fake, run: &mut qemu::Run) -> Result<Report, String> {
    let mut left = REPORTS * 2;
    loop {
        let report = settled(fake, run)?;
        left -= 1;
        // The first report of a start has no connection series: nothing is counted yet.
        let counted = report.series.contains_key(&connections("listen"));
        if (report.series.contains_key(&space("used")) && counted) || left == 0 {
            return Ok(report);
        }
    }
}

/// The traffic and the space of the data volume against a file of known size, and the size of the
/// volume against the size the service says.
fn volume_figures(run: &mut qemu::Run, fake: &Fake, at: &dyn Fn(&str)) -> Result<(), String> {
    let before = with_space(fake, run)?;
    let size = |r: &Report| -> Result<f64, String> {
        Ok(r.value(&space("used"))? + r.value(&space("free"))? + r.value(&space("reserved"))?)
    };
    // The size of the volume, as the service says it at its mount (the guest has no tool that
    // asks statvfs without a table of mounts).
    let bytes = run
        .lines()
        .iter()
        .find_map(|l| {
            let words = l.split("datafs: ").nth(1)?;
            let blocks = words
                .split(" blocks, partition")
                .next()?
                .rsplit(' ')
                .next()?;
            Some(blocks.parse::<f64>().ok()? * 4096.0)
        })
        .ok_or("datafs said no size of its volume")?;
    if size(&before)? != bytes {
        return Err(format!(
            "the states add to {} bytes, the volume has {bytes}",
            size(&before)?
        ));
    }
    capture(
        run,
        &format!(
            "dd if=/dev/urandom of=/data/metrics bs=1024 count={} 2>/dev/null && cat /data/metrics >/dev/null && echo wrote-$S",
            WRITTEN / 1024
        ),
        "v1",
        WITHIN,
    )?;
    // The space is counted at most once a second: two reports later it is the file's.
    let after = with_space(fake, run)?;
    let gained = |key: &str| -> Result<f64, String> { Ok(after.value(key)? - before.value(key)?) };
    let written = gained(&disk(DISK_IO, "write"))?;
    let used = gained(&space("used"))?;
    if written < WRITTEN as f64
        || used < WRITTEN as f64
        || gained(&disk(DISK_OPERATIONS, "write"))? <= 0.0
        || after.value(&disk(DISK_IO, "read"))? <= 0.0
        || after.value(&disk(DISK_OPERATIONS, "read"))? <= 0.0
        || size(&after)? != bytes
    {
        return Err(format!(
            "the data volume after {WRITTEN} bytes: {written} bytes written, {used} more used: {:?} then {:?}",
            before.series, after.series
        ));
    }
    capture(run, "rm /data/metrics", "v2", WITHIN)?;
    at(&format!(
        "the data volume: {written} bytes written and {used} more used for a file of {WRITTEN}; the states add to the {bytes} bytes of the volume"
    ));
    Ok(())
}

/// The name, unit and kind of each series of the system, and how many points it has on `cpus`.
fn shape(r: &Report, volume: bool) -> Result<usize, String> {
    let cpus = r
        .series
        .keys()
        .filter(|k| k.starts_with("system.cpu.time{cpu.mode=idle,"))
        .count();
    let mut want = vec![
        ("system.uptime{}".to_owned(), "s", "gauge"),
        ("stafeto.thread.count{}".to_owned(), "{thread}", "gauge"),
        ("stafeto.network.flow.count{}".to_owned(), "{flow}", "gauge"),
    ];
    for state in [
        "listen",
        "established",
        "syn_received",
        "close_wait",
        "time_wait",
    ] {
        want.push((connections(state), "{connection}", "gauge"));
    }
    for cpu in 0..cpus {
        for mode in ["user", "system", "idle"] {
            want.push((
                format!("system.cpu.time{{cpu.mode={mode},cpu.logical_number={cpu}}}"),
                "s",
                "counter",
            ));
        }
    }
    for state in ["used", "available"] {
        want.push((
            format!("system.memory.usage{{system.memory.state={state}}}"),
            "By",
            "gauge",
        ));
    }
    for state in ["running", "sleeping", "stopped", "defunct"] {
        want.push((
            format!("system.process.count{{process.state={state}}}"),
            "{process}",
            "gauge",
        ));
    }
    for direction in ["receive", "transmit"] {
        for (name, unit, device) in [
            ("system.network.io", "By", "network.interface.name"),
            (
                "system.network.packet.count",
                "{packet}",
                "system.device.name",
            ),
            (
                "system.network.packet.dropped",
                "{packet}",
                "network.interface.name",
            ),
        ] {
            want.push((
                format!("{name}{{{device}=eth0,network.io.direction={direction}}}"),
                unit,
                "counter",
            ));
        }
    }
    if volume {
        for direction in ["read", "write"] {
            want.push((disk(DISK_IO, direction), "By", "counter"));
            want.push((disk(DISK_OPERATIONS, direction), "{operation}", "counter"));
        }
        for state in ["used", "free", "reserved"] {
            want.push((space(state), "By", "gauge"));
        }
    }
    // The reporter's figures about itself are not of the system: their number is not counted
    // below.
    let own = [
        ("sent", "{request}", "counter"),
        ("refused", "{request}", "counter"),
        ("partial", "{request}", "counter"),
        ("retries", "{retry}", "counter"),
        ("dropped", "{line}", "counter"),
        ("refreshes", "{refresh}", "counter"),
        ("circuits", "{opening}", "counter"),
        ("console_lost", "{line}", "counter"),
        ("console_malformed", "{line}", "counter"),
        ("console_refused", "{line}", "counter"),
        ("console_terminal_bytes", "By", "counter"),
        ("source_errors", "{error}", "counter"),
        ("cpu_ms", "ms", "counter"),
        ("rss_kb", "KiBy", "gauge"),
        ("log_lines_queued", "{line}", "gauge"),
    ];
    for (name, unit, kind) in own {
        want.push((format!("cwrelay.{name}{{}}"), unit, kind));
    }
    for (key, unit, kind) in &want {
        match r.series.get(key) {
            Some(p)
                if p.unit == *unit && p.kind == *kind && (p.start != 0) == (*kind == "counter") =>
            {
                if p.start > r.time {
                    return Err(format!("{key} starts after its report: {p:?}"));
                }
            }
            other => return Err(format!("{key} ({unit}, {kind}): {other:?}")),
        }
    }
    let system = r
        .series
        .keys()
        .filter(|k| !k.starts_with("cwrelay.") && !k.starts_with("stafeto.service."))
        .count();
    let expected = want.len() - own.len();
    if cpus == 0 || system != expected {
        return Err(format!(
            "{system} series of the system, {expected} expected: {:?}",
            r.series.keys()
        ));
    }
    services(r, 0.0)?;
    for label in [
        "service.name=stafeto-cwrelay",
        "host.id=i-0123456789abcdef0",
        "service.instance.id=i-0123456789abcdef0",
        "cloud.provider=aws",
    ] {
        if !r.resource.iter().any(|l| l == label) {
            return Err(format!("no label {label}: {:?}", r.resource));
        }
    }
    if !r.resource.iter().any(|l| l.starts_with("cloud.region=")) {
        return Err(format!("no region: {:?}", r.resource));
    }
    if r.value("system.memory.usage{system.memory.state=used}")? <= 0.0
        // The reporter waits for the process service while that one counts, so it may
        // count as sleeping.
        || r.value("system.process.count{process.state=running}")?
            + r.value("system.process.count{process.state=sleeping}")?
            < 1.0
        || r.value("stafeto.thread.count{}")? < 1.0
        || r.value("system.uptime{}")? <= 0.0
        || r.value("cwrelay.source_errors{}")? != 0.0
    {
        return Err(format!("a figure is not believable: {:?}", r.series));
    }
    Ok(cpus)
}

/// The series of `metric` for the service `name` of init's table.
fn service(metric: &str, name: &str) -> String {
    format!("{metric}{{stafeto.service.name={name}}}")
}

const RESTARTS: &str = "stafeto.service.restarts";
const OVERRUNS: &str = "stafeto.service.budget.overruns";

/// Init's figures of its services: which series there are and that the driver has restarted
/// `uart` times and no other service has.
fn services(r: &Report, uart: f64) -> Result<(), String> {
    for (key, unit) in [(RESTARTS, "{restart}"), (OVERRUNS, "{overrun}")] {
        let found: Vec<_> = r
            .series
            .iter()
            .filter(|(k, _)| k.starts_with(key))
            .collect();
        if found.is_empty()
            || found
                .iter()
                .any(|(_, p)| p.unit != unit || p.kind != "counter" || p.start == 0)
        {
            return Err(format!("{key}: {found:?}"));
        }
    }
    for (name, restarts) in [("uart", uart), ("net", 0.0), ("entropy", 0.0), ("rng", 0.0)] {
        let got = r.value(&service(RESTARTS, name))?;
        if got != restarts {
            return Err(format!("{name} restarted {got} times, {restarts} expected"));
        }
    }
    if let Some((key, p)) = r
        .series
        .iter()
        .find(|(k, p)| k.starts_with(RESTARTS) && !k.ends_with("=uart}") && p.value != 0.0)
    {
        return Err(format!("{key} counts restarts: {p:?}"));
    }
    // `cwrelay` and `pipe` are never restarted, and `netd's overruns are not collected.
    for key in [
        service(RESTARTS, "cwrelay"),
        service(RESTARTS, "pipe"),
        service(OVERRUNS, "net"),
    ] {
        if r.series.contains_key(&key) {
            return Err(format!("a series that means nothing: {key}"));
        }
    }
    r.value(&service(OVERRUNS, "pipe"))?;
    Ok(())
}

/// Init's figures after the driver has been restarted once.
pub(super) fn restarted(fake: &Fake, run: &mut qemu::Run) -> Result<(), String> {
    services(&settled(fake, run)?, 1.0)
}

/// The counters of every report against the one before: the same start, no value lower.
fn monotonic(all: &[Report]) -> Result<(), String> {
    for pair in all.windows(2) {
        for (key, now) in pair[1].series.iter().filter(|(_, p)| p.kind == "counter") {
            let Some(before) = pair[0].series.get(key) else {
                continue;
            };
            if now.start != before.start || now.value < before.value {
                return Err(format!("{key} went back or moved: {before:?} then {now:?}"));
            }
        }
    }
    Ok(())
}

/// The busy seconds of all CPUs from `a` to `b` over the seconds between them, and the check that
/// the three modes of each CPU add to that time.
fn busy(a: &Report, b: &Report, cpus: usize) -> Result<f64, String> {
    let between = b.time.saturating_sub(a.time) as f64 / SECOND;
    let mut total = 0.0;
    for cpu in 0..cpus {
        let mut sum = 0.0;
        for mode in ["user", "system", "idle"] {
            let key = format!("system.cpu.time{{cpu.mode={mode},cpu.logical_number={cpu}}}");
            let gained = b.value(&key)? - a.value(&key)?;
            sum += gained;
            if mode != "idle" {
                total += gained;
            }
        }
        if (sum - between).abs() > 0.1 + between * 0.03 {
            return Err(format!(
                "the modes of CPU {cpu} add to {sum:.3} s over {between:.3} s"
            ));
        }
    }
    Ok(total / between)
}

/// Waits for two reports from now on: the second is made wholly after this moment.
fn settled(fake: &Fake, run: &mut qemu::Run) -> Result<Report, String> {
    let count = reports(fake).len();
    report_after(fake, run, count + 1)
}

/// The line `cwrelay` prints for a request taken in part.
const PARTIAL: &str = "cwrelay: partial success";

/// A report made from now on says that no request was taken in part.
pub(super) fn no_partial(fake: &Fake, run: &mut qemu::Run) -> Result<(), String> {
    let report = settled(fake, run)?;
    let partial = report.value("cwrelay.partial{}")?;
    if partial != 0.0 {
        let lines: Vec<&String> = run.lines().iter().filter(|l| l.contains(PARTIAL)).collect();
        return Err(format!(
            "{partial} requests were taken in part, figures are missing: {lines:?}"
        ));
    }
    Ok(())
}

/// The checks, on a running shell. `at` says what passed.
pub(super) fn check(run: &mut qemu::Run, fake: &Fake, at: &dyn Fn(&str)) -> Result<(), String> {
    let first = with_space(fake, run)?;
    let second = report_after(fake, run, reports(fake).len())?;
    let cpus = shape(&first, true)?;
    shape(&second, true)?;
    monotonic(&reports(fake))?;
    busy(&first, &second, cpus)?;
    at(&format!(
        "metrics: the figures of the system arrive with their names, units, kinds, labels and starts ({cpus} CPUs, {} bytes a report)",
        second.bytes
    ));

    let idle_a = settled(fake, run)?;
    let idle_b = report_after(fake, run, reports(fake).len())?;
    let idle = busy(&idle_a, &idle_b, cpus)?;
    // A short load that ends by itself; the reports under a load that lasts are checked in
    // `load.rs`.
    let load_a = settled(fake, run)?;
    capture(
        run,
        "(while :; do :; done) & L=$!; sleep 25; kill $L; echo load-$S",
        "m0",
        WITHIN,
    )?;
    let load_b = report_after(fake, run, reports(fake).len())?;
    let loaded = busy(&load_a, &load_b, cpus)?;
    if loaded < 0.5 || loaded < idle + 0.3 {
        return Err(format!(
            "CPU time does not grow under load: {idle:.2} busy CPUs before, {loaded:.2} with a busy loop"
        ));
    }
    at(&format!(
        "CPU time grows under load ({idle:.2} busy CPUs, then {loaded:.2}); the modes of each CPU add to the time between reports"
    ));

    capture(
        run,
        &format!(
            "dd if=/dev/zero of=/tmp/up bs=1024 count={} 2>/dev/null",
            BLOB / 1024
        ),
        "m1",
        WITHIN,
    )?;
    let before = settled(fake, run)?;
    let got = capture(
        run,
        "wget -q -O /dev/null http://169.254.169.254/latest/blob && echo down-$S",
        "m2",
        WITHIN,
    )?;
    let sent = capture(
        run,
        // BusyBox `wget` has no upload of a file in this build, so `nc` speaks HTTP.
        &format!(
            "(printf 'POST /latest/sink HTTP/1.0\\r\\nContent-Length: {BLOB}\\r\\n\\r\\n'; cat /tmp/up; sleep 3) | nc 169.254.169.254 80 | grep -q ' 200 ' && echo up-$S"
        ),
        "m3",
        WITHIN,
    )?;
    if !got.iter().any(|l| l.trim() == "down-ok") || !sent.iter().any(|l| l.trim() == "up-ok") {
        return Err(format!("the transfers failed: {got:?} {sent:?}"));
    }
    let after = settled(fake, run)?;
    capture(run, "rm /tmp/up", "m4", WITHIN)?;
    let mut grown = [0; 2];
    for (grown, direction) in grown.iter_mut().zip(["receive", "transmit"]) {
        let key = format!(
            "system.network.io{{network.interface.name=eth0,network.io.direction={direction}}}"
        );
        *grown = (after.value(&key)? - before.value(&key)?) as u64;
        // The other traffic of the interval: the reporter's logs and reports.
        if !(BLOB..=BLOB + EXTRA).contains(grown) {
            return Err(format!(
                "{direction}: {grown} bytes for a transfer of {BLOB}, at most {} expected",
                BLOB + EXTRA
            ));
        }
        let key = format!(
            "system.network.packet.count{{system.device.name=eth0,network.io.direction={direction}}}"
        );
        if after.value(&key)? <= before.value(&key)? {
            return Err(format!("{key} did not grow"));
        }
    }
    connection_counts(run, fake, at)?;
    volume_figures(run, fake, at)?;
    monotonic(&reports(fake))?;
    at(&format!(
        "the bytes of the wire match a transfer of {BLOB} bytes each way within the headers (received {}, sent {})",
        grown[0], grown[1]
    ));
    Ok(())
}

/// The break `break-metrics-delta`: two reports, and the check of the counters must fail.
pub(super) fn delta_break(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("delta", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        report_after(&fake, &mut run, 3)?;
        let all = reports(&fake);
        // At boot the gains of a counter may grow each time, so the modes of the CPU are held
        // against the time between two reports as well.
        let held = monotonic(&all)
            .and_then(|()| busy(&all[2], &all[3], shape(&all[3], false)?).map(|_| ()));
        match held {
            Err(why) => {
                println!("net-cwrelay: the break break-metrics-delta is caught: {why}");
                Ok(())
            }
            Ok(()) => Err("the counters stayed monotonic in the break break-metrics-delta".into()),
        }
    })();
    finish(run, elf, &fake, result, "delta")
}

/// The break `break-metrics-sum`: the check of the requests taken in part must fail, and the
/// reason must be on the console once, with no id.
pub(super) fn sum_break(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("sum", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        report_after(&fake, &mut run, 2)?;
        let caught = no_partial(&fake, &mut run);
        let lines: Vec<&String> = run.lines().iter().filter(|l| l.contains(PARTIAL)).collect();
        let said = match lines[..] {
            [line] => line,
            _ => return Err(format!("the reason is not said once: {lines:?}")),
        };
        if !said.contains("2 rejected: data points of a non-monotonic cumulative sum")
            || said.contains("0123456789")
        {
            return Err(format!("the line of the reason: {said:?}"));
        }
        match caught {
            Err(why) => {
                println!("net-cwrelay: the break break-metrics-sum is caught: {why}");
                Ok(())
            }
            Ok(()) => Err("no request was taken in part in the break break-metrics-sum".into()),
        }
    })();
    finish(run, elf, &fake, result, "sum")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_is_read_and_a_counter_that_goes_back_is_caught() {
        let text = "report\t5\t900\nresource\thost.id=i\na{}\tBy\tcounter\t1\t10\n\
                    report\t6\t900\nresource\thost.id=i\na{}\tBy\tcounter\t1\t9.5\n";
        let all = parse(text);
        assert_eq!((all.len(), all[0].time, all[0].bytes), (2, 5, 900));
        assert_eq!(all[1].resource, ["host.id=i"]);
        assert!(monotonic(&all).is_err());
        assert!(monotonic(&all[..1]).is_ok());
    }
}
