// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wake-up latency records of `cargo xtask aws bench --latency` (stafeto#997) and the check
//! of the stafeto program on QEMU (`cargo xtask wake-latency [--break]`).
//!
//! A record is the text of `tests/wake-latency` (and, in the same form, what the scripts of the
//! Linux machines make out of the histogram of cyclictest): lines `key=value`, then a line
//! `hist=...`, then lines `<us> <count>`, the lower edge of a bucket in microseconds and its
//! count. The percentile is the nearest rank over the buckets, in the lower edge of the bucket
//! it falls in; above 10 ms the count is `over_10ms` and the value is the maximum.
//!
//! The check on QEMU makes no claim about time: the program runs its two short phases, and the
//! records must read back with the counts adding up, the load running in the hostile phase only,
//! and no failed churn round. With `--break` the measuring thread runs below the load, so no
//! phase ends, and the check must fail.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, UART_STACK_SIZE, build_boot_image,
    probe_kernel, qemu, target_dir,
};

/// One record: the keys, the buckets in the order they came, and the worst values of the stafeto
/// program.
#[derive(Debug, Clone, PartialEq)]
pub struct Rec {
    pub kv: BTreeMap<String, String>,
    pub hist: Vec<(u64, u64)>,
}

impl Rec {
    pub fn parse(text: &str) -> Result<Rec, String> {
        let mut kv = BTreeMap::new();
        let mut hist = Vec::new();
        let mut in_hist = false;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if in_hist {
                let mut w = line.split_whitespace();
                let (Some(us), Some(c), None) = (w.next(), w.next(), w.next()) else {
                    return Err(format!("bad bucket line {line:?}"));
                };
                hist.push((
                    us.parse().map_err(|_| format!("bad bucket {line:?}"))?,
                    c.parse().map_err(|_| format!("bad count {line:?}"))?,
                ));
            } else if let Some((k, v)) = line.split_once('=') {
                if k == "hist" {
                    in_hist = true;
                }
                kv.insert(k.to_owned(), v.to_owned());
            } else {
                return Err(format!("bad line {line:?}"));
            }
        }
        if !in_hist {
            return Err("no hist line".into());
        }
        Ok(Rec { kv, hist })
    }

    pub fn num(&self, key: &str) -> Option<u64> {
        self.kv.get(key)?.parse().ok()
    }

    /// The samples: the buckets and the count above 10 ms.
    pub fn total(&self) -> u64 {
        self.hist.iter().map(|b| b.1).sum::<u64>() + self.num("over_10ms").unwrap_or(0)
    }

    /// Microseconds at nearest rank `p` percent (0 < p <= 100).
    pub fn percentile_us(&self, p: f64) -> Option<f64> {
        let n = self.total();
        if n == 0 {
            return None;
        }
        let rank = ((n as f64 * p / 100.0).ceil() as u64).clamp(1, n);
        let mut seen = 0;
        for (us, c) in &self.hist {
            seen += c;
            if seen >= rank {
                return Some(*us as f64);
            }
        }
        self.max_us()
    }

    pub fn max_us(&self) -> Option<f64> {
        self.num("max_ns").map(|n| n as f64 / 1000.0)
    }

    pub fn mean_us(&self) -> Option<f64> {
        let n = self.total();
        (n > 0).then(|| self.num("sum_ns").unwrap_or(0) as f64 / n as f64 / 1000.0)
    }
}

fn cell(v: Option<f64>) -> String {
    v.map_or("-".into(), |v| {
        if v >= 100.0 {
            format!("{v:.0}")
        } else {
            format!("{v:.1}")
        }
    })
}

/// The phase of a record, with a mark when the thread of the band spent its budget in it: the wake-ups
/// after that came from the level of the programs.
fn phase(r: &Rec) -> String {
    let name = r.kv.get("phase").map_or("-", String::as_str);
    match r.num("spent") {
        Some(n) if n > 0 && r.num("level").is_some_and(|l| l >= levels::BAND_LOW.into()) => {
            format!("{name} (budget spent {n} times)")
        }
        _ => name.to_owned(),
    }
}

/// The table of the records, one row for each (system, phase): the samples, the deadlines
/// missed by whole periods, and the latency in microseconds.
pub fn table(rows: &[(String, Rec)]) -> String {
    let mut out = String::from(
        "| system | phase | CPUs | samples | missed | mean us | p50 us | p99 us | p99.9 us | p99.99 us | max us |\n|---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for (name, r) in rows {
        out.push_str(&format!(
            "| {name} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            phase(r),
            r.num("cpus").map_or("-".into(), |c| c.to_string()),
            r.total(),
            r.num("missed").map_or("-".into(), |c| c.to_string()),
            cell(r.mean_us()),
            cell(r.percentile_us(50.0)),
            cell(r.percentile_us(99.0)),
            cell(r.percentile_us(99.9)),
            cell(r.percentile_us(99.99)),
            cell(r.max_us()),
        ));
    }
    out
}

/// The verdict of the check on one record of the stafeto program.
pub fn check_record(r: &Rec, hostile: bool) -> Result<String, String> {
    let n = r.num("n").ok_or("no n")?;
    if n < 100 {
        return Err(format!("{n} samples, fewer than 100"));
    }
    if r.total() != n {
        return Err(format!(
            "the buckets and the overflow hold {} samples, the record says {n}",
            r.total()
        ));
    }
    let (min, max) = (
        r.num("min_ns").ok_or("no min_ns")?,
        r.num("max_ns").ok_or("no max_ns")?,
    );
    let p50 = r.percentile_us(50.0).ok_or("no p50")?;
    if min > max || p50 * 1000.0 + 1000.0 < min as f64 || p50 > max as f64 / 1000.0 + 1.0 {
        return Err(format!(
            "min {min} ns, p50 {p50} us and max {max} ns do not fit"
        ));
    }
    let (hog, churn) = (
        r.num("hog_rounds").ok_or("no hog_rounds")?,
        r.num("churn_rounds").ok_or("no churn_rounds")?,
    );
    if r.num("churn_failed") != Some(0) {
        return Err("a churn round failed".into());
    }
    match (hostile, hog > 0, churn > 0) {
        (true, true, true) | (false, false, false) => {}
        (true, h, c) => return Err(format!("the load did not run (hog {h}, churn {c})")),
        (false, _, _) => {
            return Err(format!(
                "the load ran in the idle phase (hog {hog}, churn {churn})"
            ));
        }
    }
    if r.num("cpus").is_none_or(|c| c == 0) {
        return Err("no CPUs".into());
    }
    Ok(format!(
        "n {n}, p50 {p50} us, max {max} ns, hog {hog}, churn {churn}"
    ))
}

/// The phases of the stafeto program (`tests/wake-latency`, `PHASES`), with whether each runs
/// the load: at level 30 the boot, the idle machine, the talker on the console and the load; at
/// level 61 the last three again.
pub const STAFETO_PHASES: [(&str, bool); 7] = [
    ("boot", false),
    ("idle", false),
    ("console", false),
    ("hostile", true),
    ("high-idle", false),
    ("high-console", false),
    ("high-hostile", true),
];

/// The wake-ups later than `late_over_us` of a record, as (seconds in the phase, microseconds):
/// the lines `late_at=<ms>.<us> <us>` of the stafeto program.
pub fn late_at(text: &str) -> Vec<(f64, u64)> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("late_at="))
        .filter_map(|v| {
            let (at, us) = v.split_once(' ')?;
            Some((at.parse::<f64>().ok()? / 1000.0, us.trim().parse().ok()?))
        })
        .collect()
}

const PROGRAMS: [ImageProgram; 3] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-pc-probe", "wake-latency"],
    ),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("pc-probe", "wake-latency", SVC_STACK_SIZE, &["check"]),
];
const BROKEN: [ImageProgram; 3] = [
    PROGRAMS[0],
    PROGRAMS[1],
    (
        "pc-probe",
        "wake-latency",
        SVC_STACK_SIZE,
        &["break-low-measure"],
    ),
];

/// The verdict on the lines of the build with `break-low-measure`, whose program did not end: the
/// three phases with no load came, at the level below the load, and the first phase with the load
/// did not. A run that never booted, a panic and an ended program show another cause.
fn starved(lines: &[String]) -> Result<(), String> {
    let has = |part: &str| lines.iter().any(|l| l.contains(part));
    for wanted in [" levels 3 3 ", "wake phase console level 3 "] {
        if !has(wanted) {
            return Err(format!(
                "the break was not caught: no line with {wanted:?}, the run failed before the load"
            ));
        }
    }
    for other in ["wake phase hostile", "KERNEL PANIC", "init: pc-probe ended"] {
        if has(other) {
            return Err(format!("the break was not caught: a line with {other:?}"));
        }
    }
    Ok(())
}

/// `cargo xtask wake-latency [--break]`.
pub fn check(args: &[String]) -> Result<(), String> {
    let broken = args.iter().any(|a| a == "--break");
    let programs = if broken { &BROKEN } else { &PROGRAMS };
    let image = build_boot_image("boot-wake-latency.img", programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let waited = run.expect_seen(
        "wake done",
        Duration::from_secs(if broken { 40 } else { 240 }),
    );
    let output = run.stop();
    let text = output.lines.join("\n");
    let _ = std::fs::write(target_dir().join("wake-latency.log"), &text);
    if broken {
        if waited.is_ok() {
            return Err("the break was not caught: the program ended".into());
        }
        starved(&output.lines)?;
        println!(
            "wake-latency: the break was caught (the measuring thread below the load: the load phase never ends)"
        );
        return Ok(());
    }
    waited?;
    let mut records = crate::aws::records(&text);
    let mut verdicts = Vec::new();
    for (phase, hostile) in STAFETO_PHASES {
        let name = format!("wake-{phase}.txt");
        let name = name.as_str();
        let bytes = records.remove(name).ok_or_else(|| {
            format!("no record {name} came on the console (or its gzip check failed)")
        })?;
        let rec = Rec::parse(&String::from_utf8_lossy(&bytes))?;
        if phase.ends_with("console") && rec.num("talk_lines").unwrap_or(0) == 0 {
            return Err(format!("{name}: the talker wrote no line"));
        }
        verdicts.push(format!(
            "{name}: {}",
            check_record(&rec, hostile).map_err(|e| format!("{name}: {e}"))?
        ));
    }
    println!("wake-latency: {}", verdicts.join("; "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_break_is_the_starved_load_phase_and_nothing_else() {
        let lines = |extra: &[&str]| -> Vec<String> {
            [
                "wake start hz 1 cpus 1 levels 3 3 load 5",
                "wake phase console level 3 n 1",
            ]
            .iter()
            .chain(extra)
            .map(|l| (*l).to_owned())
            .collect()
        };
        assert!(starved(&lines(&[])).is_ok());
        assert!(starved(&[]).is_err(), "a boot that never came up");
        assert!(starved(&lines(&["wake phase hostile level 3 n 1"])).is_err());
        assert!(starved(&lines(&["KERNEL PANIC: x"])).is_err());
    }

    #[test]
    fn a_phase_whose_budget_was_spent_is_marked_in_the_table() {
        let row = |text: &str| phase(&Rec::parse(&format!("{text}hist=\n")).unwrap());
        assert_eq!(row("phase=high-idle\nlevel=61\nspent=0\n"), "high-idle");
        assert_eq!(
            row("phase=high-idle\nlevel=61\nspent=3\n"),
            "high-idle (budget spent 3 times)"
        );
        assert_eq!(row("phase=idle\nlevel=30\nspent=3\n"), "idle");
    }

    const FIXTURE: &str = "system=stafeto\nphase=hostile\ncpus=2\nn=1000\nmissed=0\nmin_ns=3000\nmax_ns=42500\nsum_ns=9100000\nover_10ms=0\nhog_rounds=5\nchurn_rounds=3\nchurn_failed=0\nworst_ns=42500\nhist=1us<1ms,10us<10ms\n3 100\n7 800\n10 90\n42 10\n";

    #[test]
    fn percentiles_are_nearest_rank_over_the_buckets() {
        let r = Rec::parse(FIXTURE).unwrap();
        assert_eq!(r.total(), 1000);
        assert_eq!(r.percentile_us(50.0), Some(7.0));
        assert_eq!(r.percentile_us(90.0), Some(7.0));
        assert_eq!(r.percentile_us(99.0), Some(10.0));
        assert_eq!(r.percentile_us(99.9), Some(42.0));
        assert_eq!(r.max_us(), Some(42.5));
        assert_eq!(r.mean_us(), Some(9.1));
        assert!(check_record(&r, true).is_ok());
        assert!(check_record(&r, false).is_err());
    }

    #[test]
    fn a_record_whose_counts_do_not_add_up_fails_the_check() {
        let bad = FIXTURE.replace("n=1000", "n=1001");
        assert!(check_record(&Rec::parse(&bad).unwrap(), true).is_err());
        let failed = FIXTURE.replace("churn_failed=0", "churn_failed=1");
        assert!(check_record(&Rec::parse(&failed).unwrap(), true).is_err());
        let idle = FIXTURE.replace("hog_rounds=5", "hog_rounds=0");
        assert!(check_record(&Rec::parse(&idle).unwrap(), true).is_err());
    }

    #[test]
    fn the_late_lines_parse_into_seconds_and_microseconds() {
        let text = FIXTURE.replace(
            "worst_ns=42500\n",
            "worst_ns=42500\nlate_over_us=50\nlate_n=2\nlate_at=1500.250 61\nlate_at=20001.000 380\n",
        );
        let r = Rec::parse(&text).unwrap();
        assert_eq!(r.num("late_n"), Some(2));
        assert!(check_record(&r, true).is_ok());
        assert_eq!(late_at(&text), vec![(1.50025, 61), (20.001, 380)]);
        assert!(late_at(FIXTURE).is_empty());
    }

    #[test]
    fn overflow_counts_and_the_table() {
        let text = FIXTURE
            .replace("over_10ms=0", "over_10ms=10")
            .replace("max_ns=42500", "max_ns=12000000")
            .replace("n=1000", "n=1010");
        let r = Rec::parse(&text).unwrap();
        assert_eq!(r.total(), 1010);
        assert_eq!(r.percentile_us(98.0), Some(10.0));
        assert_eq!(r.percentile_us(99.9), Some(12000.0));
        assert_eq!(r.percentile_us(100.0), Some(12000.0));
        let t = table(&[("stafeto".into(), r)]);
        assert!(t.contains("| stafeto | hostile | 2 | 1010 |"), "{t}");
        assert!(Rec::parse("n=1\n").is_err());
        assert!(Rec::parse("hist=x\n3 q\n").is_err());
    }
}
