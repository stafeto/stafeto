// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The boot timeline (`cargo xtask boot-timeline`, docs/boot-timeline.md, #1002): the stamps of
//! the EFI loader, of init and of the boot script, read from the console, as a table and a
//! Perfetto file. Every stamp is a value of the virtual counter (CNTVCT_EL0), so they lie on one
//! scale that starts at counter zero. An interval that no stamp covers is shown as a gap.
//!
//! This part reads lines and makes rows; `boot_timeline_run.rs` runs the guest.

use pbw::{bytes, number};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The record that runs /etc/rc: the launcher of the shell, named so in init's table of EC2.
const LAUNCHER: &str = "busybox-probe";
/// The records whose load the timeline must show: the services of the image whose absence would
/// change what a start takes. Each must have a stamp of its queue and of its first thread.
pub(crate) const RECORDS: [&str; 8] = [
    "uart", "ramfs", "entropy", "net", "datadisk", "datafs", "layerd", LAUNCHER,
];
/// The steps of /etc/rc that must have a stamp, in the order the script runs them.
pub(crate) const RC: [&str; 7] = [
    "begin", "accounts", "ec2-key", "dropbear", "landing", "web", "fast",
];
/// Console lines that have no stamp of their own and are worth a mark: they are placed by the
/// host's clock (`Seen`).
const MARKS: [(&str, &str); 4] = [
    ("net: lease ", "the network has its lease"),
    ("entropy: seeded", "entropy seeded"),
    ("ssh: host key SHA256:", "the SSH host key is ready"),
    ("web: nginx on", "nginx listens"),
];

/// What the host saw and when, in seconds from the start of the run.
pub(crate) struct Seen {
    /// When each line of the console arrived, in the order of the lines.
    pub lines: Vec<f64>,
    /// When the first bytes `SSH-` came.
    pub banner: f64,
    /// When the first command over SSH had ended.
    pub command: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Row {
    pub track: String,
    pub name: String,
    /// Nanoseconds from counter zero.
    pub start: u64,
    pub end: u64,
    pub waited: String,
    /// Whether no stamp covers the inside of the interval.
    pub gap: bool,
    /// Whether an end of it was placed by the host's clock.
    pub host: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Timeline {
    pub rows: Vec<Row>,
    /// Instants of the console, placed by the host's clock: nanoseconds and what happened.
    pub marks: Vec<(u64, String)>,
}

#[derive(Default)]
struct Read {
    hz: u64,
    loader: BTreeMap<String, u64>,
    /// (kind, record) to ticks and, for `held`, the services waited for.
    init: BTreeMap<(String, String), (u64, String)>,
    /// The steps of rc: name, ticks, the text after the value.
    rc: Vec<(String, u64, String)>,
    /// (line number, ticks) of every stamp, for the host's clock.
    at: Vec<(usize, u64)>,
}

/// `seconds.hundredths` of /proc/uptime as ticks of a counter of `hz`.
fn uptime_ticks(text: &str, hz: u64) -> Option<u64> {
    let (s, c) = text.split_once('.')?;
    if c.len() != 2 {
        return None;
    }
    let hundredths = s
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(c.parse().ok()?)?;
    Some((u128::from(hundredths) * u128::from(hz) / 100) as u64)
}

fn read(lines: &[String]) -> Result<Read, String> {
    let mut r = Read::default();
    for (n, line) in lines.iter().enumerate() {
        if let Some((_, rest)) = line.split_once("efi-loader: stamp ") {
            let mut w = rest.split_whitespace();
            let (Some(name), Some(ticks)) = (w.next(), w.next()) else {
                continue;
            };
            let Ok(ticks) = ticks.parse() else {
                continue;
            };
            if let (Some("hz"), Some(hz)) = (w.next(), w.next()) {
                r.hz = hz.parse().unwrap_or(0);
            }
            r.loader.entry(name.into()).or_insert(ticks);
            r.at.push((n, ticks));
        } else if let Some((_, rest)) = line.split_once("init: stamp ") {
            let mut w = rest.split_whitespace();
            let (Some(kind), Some(record), Some(ticks)) = (w.next(), w.next(), w.next()) else {
                continue;
            };
            let Ok(ticks) = ticks.parse() else {
                continue;
            };
            let after = w
                .next()
                .and_then(|a| a.strip_prefix("after="))
                .unwrap_or("")
                .to_string();
            r.init
                .entry((kind.into(), record.into()))
                .or_insert((ticks, after));
            r.at.push((n, ticks));
        }
    }
    if r.hz == 0 {
        return Err("no stamp `efi-loader: stamp entry T hz F` in the console".into());
    }
    // The stamps of rc are in seconds, so they need the loader's frequency first.
    for (n, line) in lines.iter().enumerate() {
        let Some((_, rest)) = line.split_once("rc: stamp ") else {
            continue;
        };
        let mut w = rest.split_whitespace();
        let (Some(name), Some(value)) = (w.next(), w.next()) else {
            continue;
        };
        let Some(ticks) = uptime_ticks(value, r.hz) else {
            continue;
        };
        if r.rc.iter().all(|(have, ..)| have != name) {
            r.rc.push((name.into(), ticks, w.next().unwrap_or("").into()));
            r.at.push((n, ticks));
        }
    }
    Ok(r)
}

/// `ticks` of a counter of `hz` in nanoseconds.
fn nanos(hz: u64, ticks: u64) -> u64 {
    (u128::from(ticks) * 1_000_000_000 / u128::from(hz)) as u64
}

struct Builder {
    rows: Vec<Row>,
}

impl Builder {
    fn row(
        &mut self,
        track: &str,
        name: &str,
        start: u64,
        end: u64,
        waited: &str,
    ) -> Result<(), String> {
        // The stamps of rc are cut to 10 ms: one may read as earlier than the stamp of the
        // counter before it.
        if end.saturating_add(10_000_000) < start {
            return Err(format!("phase {name:?} of {track} ends before it starts"));
        }
        self.rows.push(Row {
            track: track.into(),
            name: name.into(),
            start,
            end: end.max(start),
            waited: waited.into(),
            gap: false,
            host: false,
        });
        Ok(())
    }

    fn gap(&mut self, track: &str, name: &str, start: u64, end: u64) -> Result<(), String> {
        self.row(track, name, start, end, "no stamp inside")?;
        self.rows.last_mut().expect("just pushed").gap = true;
        Ok(())
    }
}

/// The timeline of the console `lines`. A phase that must be there and is not is an error that
/// names it. Without `seen` (a console taken from elsewhere, such as the one of an EC2
/// instance) there are no rows of SSH and no marks.
pub(crate) fn build(lines: &[String], seen: Option<&Seen>) -> Result<Timeline, String> {
    let r = read(lines)?;
    let mut b = Builder { rows: Vec::new() };
    let mut missing = Vec::new();
    let mut loader = |name: &str| {
        let v = r.loader.get(name).copied();
        if v.is_none() {
            missing.push(format!("the loader's stamp {name:?}"));
        }
        v.map_or(0, |t| nanos(r.hz, t))
    };
    let (entry, files, exit, jump) = (
        loader("entry"),
        loader("files"),
        loader("exit"),
        loader("jump"),
    );
    let init = |kind: &str, record: &str, missing: &mut Vec<String>| {
        let v = r.init.get(&(kind.to_string(), record.to_string()));
        if v.is_none() {
            missing.push(format!("init's stamp {kind:?} of {record:?}"));
        }
        v.map_or(0, |(t, _)| nanos(r.hz, *t))
    };
    let init_entry = init("entry", "-", &mut missing);
    init("started", "-", &mut missing);
    for record in RECORDS {
        init("queued", record, &mut missing);
        init("run", record, &mut missing);
    }
    for name in RC {
        if !r.rc.iter().any(|(have, ..)| have == name) {
            missing.push(format!("the boot script's stamp {name:?}"));
        }
    }
    if r.rc.iter().all(|(n, ..)| n != "dropbear-start") {
        missing.push("the boot script's stamp \"dropbear-start\"".into());
    }
    if !missing.is_empty() {
        return Err(format!("phases are missing: {}", missing.join(", ")));
    }

    b.gap("boot", "gap: counter zero to the loader", 0, entry)?;
    b.row(
        "boot",
        "loader: read kernel and boot image",
        entry,
        files,
        "disk",
    )?;
    b.row(
        "boot",
        "loader: seed, tree, leave the firmware",
        files,
        exit,
        "firmware",
    )?;
    b.row("boot", "loader: clean caches and jump", exit, jump, "-")?;
    b.gap(
        "boot",
        "gap: loader's jump to init (the kernel)",
        jump,
        init_entry,
    )?;

    // init's records, one track each.
    let first_queued = r
        .init
        .iter()
        .filter(|((kind, _), _)| kind == "queued" || kind == "held")
        .map(|(_, (t, _))| nanos(r.hz, *t))
        .min()
        .unwrap_or(init_entry);
    b.row("boot", "init: prepare", init_entry, first_queued, "-")?;
    let mut records: Vec<(u64, &str)> = r
        .init
        .iter()
        .filter(|((kind, _), _)| kind == "queued")
        .map(|((_, record), (t, _))| (*t, record.as_str()))
        .collect();
    records.sort();
    for (queued, record) in records {
        let queued = nanos(r.hz, queued);
        let at = |kind: &str| {
            r.init
                .get(&(kind.to_string(), record.to_string()))
                .map(|(t, after)| (nanos(r.hz, *t), after.clone()))
        };
        if let Some((held, after)) = at("held") {
            b.row(
                record,
                &format!("{record}: held"),
                held,
                queued,
                &format!("READY of {after}"),
            )?;
        }
        let (run, ready) = (at("run"), at("ready"));
        if let Some((run, _)) = run {
            b.row(
                record,
                &format!("{record}: load"),
                queued,
                run,
                "init's loading worker, one record at a time",
            )?;
            if let Some((ready, _)) = ready {
                b.row(record, &format!("{record}: until READY"), run, ready, "-")?;
            }
        }
    }

    // The boot script.
    let step = |name: &str| {
        r.rc.iter()
            .find(|(have, ..)| have == name)
            .map(|(_, t, extra)| (nanos(r.hz, *t), extra.clone()))
    };
    let begin = step("begin").expect("checked above").0;
    if let Some((run, _)) = r
        .init
        .get(&("run".into(), LAUNCHER.into()))
        .map(|(t, a)| (nanos(r.hz, *t), a))
    {
        b.gap(
            "rc",
            "gap: the launcher runs to the script's first line",
            run,
            begin,
        )?;
    }
    let mut last = begin;
    let mut previous = "-".to_string();
    for (name, ticks, _) in &r.rc {
        // `dropbear-start` comes from the loop the script leaves running: a track of its own.
        if name == "begin" || name == "dropbear-start" {
            continue;
        }
        let at = nanos(r.hz, *ticks);
        b.row("rc", &format!("rc: {name}"), last, at, &previous)?;
        last = at;
        previous = format!("rc: {name}");
    }
    let (script_end, _) = step("dropbear").expect("checked above");
    let (listen, tries) = step("dropbear-start").expect("checked above");
    b.row(
        "ssh",
        "dropbear: waits for the network's address",
        script_end.min(listen),
        listen,
        &format!("/etc/resolv.conf, looked at once a second ({tries})"),
    )?;

    let mut marks = Vec::new();
    if let Some(seen) = seen {
        // The host's clock over the guest's: the earliest a stamped line came after its stamp.
        // The line comes later than its stamp, never before it.
        let offset =
            r.at.iter()
                .filter_map(|(n, t)| seen.lines.get(*n).map(|s| s - nanos(r.hz, *t) as f64 / 1e9))
                .fold(f64::INFINITY, f64::min);
        if !offset.is_finite() {
            return Err("no stamped line has an arrival time".into());
        }
        let guest = |host: f64| ((host - offset).max(0.0) * 1e9) as u64;
        let banner = guest(seen.banner);
        b.row(
            "ssh",
            "first SSH banner",
            listen,
            banner.max(listen),
            "dropbear to listen and answer",
        )?;
        b.rows.last_mut().expect("pushed").host = true;
        b.row(
            "ssh",
            "first SSH command",
            banner.max(listen),
            guest(seen.command).max(banner.max(listen)),
            "key exchange, login and the command",
        )?;
        b.rows.last_mut().expect("pushed").host = true;
        for (text, what) in MARKS {
            if let Some(n) = lines.iter().position(|l| l.contains(text))
                && let Some(at) = seen.lines.get(n)
            {
                marks.push((guest(*at), what.to_string()));
            }
        }
    }
    Ok(Timeline {
        rows: b.rows,
        marks,
    })
}

impl Timeline {
    /// The table: each phase, when it starts, how long it takes and what it waited for, in the
    /// order of the starts.
    pub(crate) fn table(&self) -> String {
        let mut rows: Vec<&Row> = self.rows.iter().collect();
        rows.sort_by_key(|r| (r.start, r.end));
        let mut out = String::from("   start ms  length ms  phase / waited for\n");
        for r in rows {
            let _ = writeln!(
                out,
                "{:>11.1}{:>11.1}  {}{} / {}",
                r.start as f64 / 1e6,
                (r.end - r.start) as f64 / 1e6,
                r.name,
                if r.host { " (host clock)" } else { "" },
                r.waited
            );
        }
        for (at, what) in &self.marks {
            let _ = writeln!(
                out,
                "{:>11.1}{:>11}  mark (host clock): {what}",
                *at as f64 / 1e6,
                "-"
            );
        }
        out
    }

    /// A Perfetto trace: a track for each `Row::track`, a slice for each row, an instant for
    /// each mark. Timestamps are nanoseconds from counter zero.
    pub(crate) fn perfetto(&self) -> Vec<u8> {
        let mut tracks: Vec<&str> = Vec::new();
        for r in &self.rows {
            if !tracks.contains(&r.track.as_str()) {
                tracks.push(&r.track);
            }
        }
        if !self.marks.is_empty() {
            tracks.push("console (host clock)");
        }
        let id = |name: &str| tracks.iter().position(|t| *t == name).expect("listed") as u64 + 1;
        let mut out = Vec::new();
        for name in &tracks {
            let mut track = Vec::new();
            number(&mut track, 1, id(name));
            bytes(&mut track, 2, name.as_bytes());
            let mut packet = Vec::new();
            number(&mut packet, 10, 1);
            bytes(&mut packet, 60, &track);
            bytes(&mut out, 1, &packet);
        }
        // (time, order at one time, type, track, name): an end goes before a begin.
        let mut events: Vec<(u64, u8, u64, u64, &str)> = Vec::new();
        for r in &self.rows {
            let track = id(&r.track);
            // A slice of no length would open and close in the wrong order.
            events.push((r.start, 1, 1, track, &r.name));
            events.push((r.end.max(r.start + 1), 0, 2, track, ""));
        }
        for (at, what) in &self.marks {
            events.push((*at, 2, 3, id("console (host clock)"), what));
        }
        events.sort_by_key(|e| (e.0, e.1));
        for (at, _, kind, track, name) in events {
            let mut body = Vec::new();
            number(&mut body, 9, kind);
            number(&mut body, 11, track);
            if !name.is_empty() {
                bytes(&mut body, 23, name.as_bytes());
            }
            let mut packet = Vec::new();
            number(&mut packet, 8, at);
            // BUILTIN_CLOCK_BOOTTIME.
            number(&mut packet, 58, 6);
            number(&mut packet, 10, 1);
            bytes(&mut packet, 11, &body);
            bytes(&mut out, 1, &packet);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The console of one run of `cargo xtask boot-timeline` with the arrival time of each line,
    /// the banner and the command: `seconds<TAB>line`, then `banner` and `command`.
    const RECORDED: &str = include_str!("boot_timeline_console.txt");

    fn recorded() -> (Vec<String>, Seen) {
        let (mut lines, mut at, mut banner, mut command) = (Vec::new(), Vec::new(), 0.0, 0.0);
        for row in RECORDED.lines() {
            let (time, text) = row.split_once('\t').expect("seconds and a line");
            match time {
                "banner" => banner = text.parse().expect("seconds"),
                "command" => command = text.parse().expect("seconds"),
                _ => {
                    at.push(time.parse().expect("seconds"));
                    lines.push(text.to_string());
                }
            }
        }
        (
            lines,
            Seen {
                lines: at,
                banner,
                command,
            },
        )
    }

    #[test]
    fn a_recorded_boot_gives_its_phases_and_gaps() {
        let (lines, seen) = recorded();
        let t = build(&lines, Some(&seen)).expect("the recorded stamps");
        let named = |name: &str| {
            t.rows
                .iter()
                .find(|r| r.name == name)
                .unwrap_or_else(|| panic!("no row {name:?}"))
        };
        for name in [
            "gap: counter zero to the loader",
            "gap: loader's jump to init (the kernel)",
        ] {
            assert!(named(name).gap, "{name}");
        }
        assert_eq!(
            named("loader: read kernel and boot image").end,
            named("loader: seed, tree, leave the firmware").start
        );
        assert_eq!(
            named("loader: clean caches and jump").end,
            named("gap: loader's jump to init (the kernel)").start
        );
        assert!(named("first SSH banner").host);
        assert!(!named("net: load").host);
        assert!(named("rc: web").end > named("rc: web").start);
        let text = t.table();
        assert!(text.contains("first SSH command (host clock)"), "{text}");
        assert!(!t.marks.is_empty());
        assert!(!t.perfetto().is_empty());
    }

    #[test]
    fn a_missing_stamp_names_its_phase() {
        let (lines, _) = recorded();
        for (cut, said) in [
            ("efi-loader: stamp files ", "the loader's stamp \"files\""),
            ("init: stamp run net ", "init's stamp \"run\" of \"net\""),
            ("rc: stamp web ", "the boot script's stamp \"web\""),
        ] {
            let kept: Vec<String> = lines.iter().filter(|l| !l.contains(cut)).cloned().collect();
            assert_eq!(kept.len() + 1, lines.len(), "one line holds {cut:?}");
            let err = build(&kept, None).expect_err(cut);
            assert!(err.contains(said), "{err}");
        }
    }

    #[test]
    fn a_banner_before_the_server_started_is_cut_to_the_start() {
        let (lines, mut seen) = recorded();
        seen.banner = 0.0;
        let t = build(&lines, Some(&seen)).expect("the recorded stamps");
        let banner = t.rows.iter().find(|r| r.name == "first SSH banner");
        assert_eq!(banner.map(|r| r.end - r.start), Some(0));
    }

    #[test]
    fn uptime_is_read_in_hundredths() {
        assert_eq!(uptime_ticks("2.05", 1000), Some(2050));
        assert_eq!(uptime_ticks("2.5", 1000), None);
        assert_eq!(uptime_ticks("x.00", 1000), None);
    }
}
