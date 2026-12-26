// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Durable measurements from successful QEMU runs (spec 15.3).

use crate::qemu::Machine;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock, PoisonError};

#[derive(Default)]
struct Report {
    accel: String,
    runs: usize,
    frequency: Option<String>,
    /// Each line with the place of the job that printed it (out::order),
    /// so that the file reads in the same order whatever the pace.
    lines: Vec<(usize, String)>,
}

static REPORTS: OnceLock<Mutex<BTreeMap<String, Report>>> = OnceLock::new();

fn reports() -> &'static Mutex<BTreeMap<String, Report>> {
    REPORTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn measured_line(line: &str) -> bool {
    [
        "counter ticks of 10000 turns:",
        "normal build ticks:",
        "log ticks:",
        "ipc round trip ticks:",
        "ipc round trip longest ticks:",
        "memory portions ticks:",
        "teardown portions ticks:",
        "threads ready ticks:",
        "thread exit after close ticks:",
        "thread exit notice ticks:",
        "process kill ticks:",
        "abandon change ticks:",
        "timer portions ticks:",
        "budget notice firing ticks:",
        "budget chain firing ticks:",
        "budget review chain firing ticks:",
        "budget reply chain firing ticks:",
        "lift walk ticks:",
        // Also the LPI's line (`interrupt path ticks: lpi=`).
        "interrupt path ticks:",
        "its command ticks:",
        "lpi path ticks:",
        "device window ticks:",
        "dma portions ticks:",
        "KERNEL_STATS:",
        "call maximum ticks:",
        "fp switch ticks:",
        "preempt charge ticks:",
        "overrun charge ticks:",
        "upcall ticks:",
        "obj hold ticks:",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix))
}

/// The label of the lines of a run under -icount, where a tick is an
/// instruction: a machine's file keeps them apart from those of its runs
/// with no -icount, whose ticks are the host's time.
pub const ICOUNT: &str = "icount ";

/// Keeps the lines of a run only after its existing verdict has passed.
pub fn record(machine: &Machine, lines: &[String]) {
    record_as(machine, lines, "");
}

/// As `record`, each line kept with `label` in front: the kind of run,
/// such as ICOUNT, when one machine's file gathers several kinds.
pub fn record_as(machine: &Machine, lines: &[String], label: &str) {
    let mut all = reports().lock().unwrap_or_else(PoisonError::into_inner);
    let report = all.entry(machine.name.to_owned()).or_default();
    report.accel = machine.accel.to_owned();
    report.runs += 1;
    for line in lines {
        if let Some(hz) = line.strip_prefix("timer      ") {
            report.frequency = Some(hz.to_owned());
        }
        if measured_line(line) {
            report
                .lines
                .push((crate::out::order(), format!("{label}{line}")));
        }
    }
}

fn command_line(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        return Err(format!("{program} exited with {}", output.status));
    }
    let stdout = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
    Ok(stdout.lines().next().unwrap_or_default().to_owned())
}

fn file_name(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .to_lowercase()
}

fn series(lines: &[String], prefix: &str, row: &str) -> Option<(usize, u64, u64, u64)> {
    let mut values: Vec<u64> = lines
        .iter()
        .filter_map(|line| line.strip_prefix(prefix))
        .filter_map(|rows| {
            rows.split_whitespace().find_map(|item| {
                item.strip_prefix(row)
                    .and_then(|s| s.strip_prefix('='))
                    .and_then(|s| s.parse().ok())
            })
        })
        .collect();
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    Some((
        values.len(),
        values[0],
        values[values.len() / 2],
        values[values.len() - 1],
    ))
}

/// The two images of a ktest run each print the whole table of
/// `call maximum ticks`: one row per call keeps the larger value, and a
/// number measured in one image only keeps that value.
fn merge_call_maxima(lines: Vec<String>) -> Vec<String> {
    const KEY: &str = "call maximum ticks: ";
    let value = |r: &str| r.split_once('=').and_then(|(_, v)| v.parse::<u64>().ok());
    let mut out: Vec<String> = Vec::new();
    for line in lines {
        let Some((head, row)) = line.split_once(KEY) else {
            out.push(line);
            continue;
        };
        let number = row.split('=').next().unwrap_or_default();
        let same = out.iter().position(|l| {
            l.split_once(KEY)
                .is_some_and(|(h, r)| h == head && r.split('=').next() == Some(number))
        });
        match same {
            None => out.push(line),
            Some(i) => {
                let old = out[i].split_once(KEY).and_then(|(_, r)| value(r));
                if value(row) > old {
                    out[i] = line;
                }
            }
        }
    }
    out
}

fn content(
    name: &str,
    report: &Report,
    commit: &str,
    qemu: &str,
    kernel: u64,
    boot: u64,
) -> String {
    let mut text = format!(
        "machine: {name}\ncommit: {commit}\naccelerator: {}\nqemu: {qemu}\ncounter frequency: {}\nruns: {}\nkernel image bytes: {kernel}\nboot image bytes: {boot}\n",
        report.accel,
        report.frequency.as_deref().unwrap_or("not reported"),
        report.runs,
    );
    let mut kept = report.lines.clone();
    kept.sort_by_key(|(order, _)| *order);
    let lines = merge_call_maxima(kept.into_iter().map(|(_, line)| line).collect());
    if report.accel.starts_with("hvf") {
        for (label, prefix) in [
            ("", "ipc round trip ticks: "),
            ("baseline ", "baseline ipc round trip ticks: "),
            ("trace ", "trace ipc round trip ticks: "),
        ] {
            for row in ["fast", "slow"] {
                if let Some((count, min, median, max)) = series(&lines, prefix, row) {
                    text.push_str(&format!(
                        "{label}{row} ticks: samples={count} min={min} median={median} max={max}\n"
                    ));
                }
            }
        }
    }
    for line in &lines {
        text.push_str(line);
        text.push('\n');
    }
    text
}

/// Writes all complete machine reports by renaming files in their target
/// directory. A failed run never reaches this function.
pub fn write_all(target: &Path, kernel: u64, boot: u64) -> Result<(), String> {
    let commit = command_line("git", &["rev-parse", "HEAD"])?;
    let qemu = command_line("qemu-system-aarch64", &["--version"])?;
    let dir = target.join("measure");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let all = reports().lock().unwrap_or_else(PoisonError::into_inner);
    for (name, report) in all.iter() {
        let final_path = dir.join(format!("{}.txt", file_name(name)));
        let pending = dir.join(format!(".{}.pending", file_name(name)));
        std::fs::write(
            &pending,
            content(name, report, &commit, &qemu, kernel, boot),
        )
        .map_err(|e| format!("{}: {e}", pending.display()))?;
        std::fs::rename(&pending, &final_path)
            .map_err(|e| format!("{} -> {}: {e}", pending.display(), final_path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_maxima_of_two_images_join_by_maximum() {
        let line = |s: &str| s.to_owned();
        let merged = merge_call_maxima(vec![
            line("call maximum ticks: 1=5"),
            line("call maximum ticks: 2=not measured"),
            line("call maximum ticks: 3=9"),
            line("icount call maximum ticks: 1=7"),
            line("call maximum ticks: 1=8"),
            line("call maximum ticks: 2=4"),
            line("call maximum ticks: 3=not measured"),
        ]);
        assert_eq!(
            merged,
            [
                "call maximum ticks: 1=8",
                "call maximum ticks: 2=4",
                "call maximum ticks: 3=9",
                "icount call maximum ticks: 1=7",
            ]
        );
    }

    #[test]
    fn icount_lines_carry_their_label() {
        const M: Machine = Machine {
            name: "label test",
            machine: "virt",
            cpu: "cortex-a53",
            memory: "512M",
            accel: "tcg",
        };
        let icount = ["KERNEL_STATS: idle=1", "TEST a_test ok"].map(str::to_owned);
        record_as(&M, &icount, ICOUNT);
        record(&M, &["KERNEL_STATS: idle=2".to_owned()]);
        let all = reports().lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            all["label test"].lines,
            [
                (0, "icount KERNEL_STATS: idle=1".to_owned()),
                (0, "KERNEL_STATS: idle=2".to_owned())
            ]
        );
    }

    #[test]
    fn report_keeps_only_measurement_rows_and_sanitizes_machine_name() {
        let report = Report {
            accel: "tcg".into(),
            runs: 2,
            frequency: Some("62500000 Hz".into()),
            lines: [
                "normal build ticks: null=271",
                "ipc round trip ticks: fast=1",
            ]
            .map(|line| (0, line.to_owned()))
            .to_vec(),
        };
        assert_eq!(file_name("EL2 GICv3"), "el2-gicv3");
        let text = content("EL2 GICv3", &report, "abc", "QEMU 11", 10, 20);
        assert!(text.contains("commit: abc\naccelerator: tcg\nqemu: QEMU 11\n"));
        assert!(text.contains("counter frequency: 62500000 Hz\nruns: 2\n"));
        assert!(text.contains("kernel image bytes: 10\nboot image bytes: 20\n"));
        assert!(text.ends_with("normal build ticks: null=271\nipc round trip ticks: fast=1\n"));
        assert!(measured_line("memory portions ticks: create=1"));
        assert!(measured_line("upcall ticks: interrupt=1"));
        assert!(measured_line("dma portions ticks: create=1 release=2"));
        assert!(!measured_line("TEST sample ok"));
        let lines = [
            "ipc round trip ticks: null=1 fast=30 slow=60",
            "ipc round trip ticks: null=1 fast=10 slow=40",
            "ipc round trip ticks: null=1 fast=20 slow=50",
        ]
        .map(str::to_owned);
        assert_eq!(
            series(&lines, "ipc round trip ticks: ", "fast"),
            Some((3, 10, 20, 30))
        );
        assert_eq!(
            series(&lines, "ipc round trip ticks: ", "slow"),
            Some((3, 40, 50, 60))
        );
    }
}
