// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask smp-measure [tcg|hvf|hvf2|hvf-nopoll|hvf2-nopoll] [RUNS]`: the numbers of SMP
//! stage 6 on 2 and on 4 CPUs. The test init of the kernel built with
//! `smp-measure` runs its rows (tests/init/src/smp.rs, `stage_6_measures`):
//! a request to a thread on another CPU (S5x) with the target waiting in
//! WFI and with a lower thread on its CPU, a call to a service on this CPU
//! and on another, and under a storm of calls from the other CPUs the
//! request to a thread of this one (S5) and a local call. The kernel
//! counts, for each storm, the time of the entries into it, the longest
//! entry (B_N seen), the waits for OBJ and the longest hold of OBJ
//! (kernel/src/smpm.rs). The table goes to the output and to
//! `target/measure/smp-<mode>.txt`; `rule` says whether the decision's rule
//! asks for the finer locks.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::{
    OBJ_HOLD_MAX, S5_ICOUNT_MAX, TEST_PROFILE, TEST_PROGRAMS, TEST_TIMEOUT, Variant, build,
    build_boot_image, hvf_host, qemu, run_until, target_dir,
};

/// The CPU counts of the table.
const CPUS: [usize; 2] = [2, 4];

/// One row of a run: what the test init printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub median: u64,
    pub p99: u64,
    pub longest: u64,
}

/// What the kernel counted in one storm.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counted {
    /// Kernel time, longest entry, OBJ taken, wait, longest wait: for each CPU.
    pub cpus: Vec<[u64; 5]>,
    pub longest_hold: u64,
    /// The most takes of OBJ in a stretch between two polls, by the tickets
    /// of every CPU (kernel/src/obj.rs): an upper bound of one CPU's k.
    pub most_takes: u64,
    /// The ticks from the reset to the report.
    pub window: u64,
    /// The sections of each kind: kind, takes, ticks held, ticks waited for.
    pub kinds: Vec<[u64; 4]>,
}

/// The counters of one CPU in a line of the kernel built with `smp-measure`: the CPU, then
/// its kernel time, longest entry, takes of `OBJ`, wait and longest wait.
pub(crate) fn parse_cpu_line(line: &str) -> Option<(usize, [u64; 5])> {
    // `2: entries 5, kernel 100 ticks, longest entry 9, OBJ taken 4 times,
    // wait 3 ticks, longest wait 2`
    let rest = line.trim().strip_prefix("smp-measure cpu ")?;
    let n: Vec<u64> = rest
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|w| w.parse().ok())
        .collect();
    (n.len() == 7).then(|| (n[0] as usize, [n[2], n[3], n[4], n[5], n[6]]))
}

/// The sections of one kind in a line of the kernel built with `smp-measure`: kind, takes,
/// ticks held and ticks waited for.
pub(crate) fn parse_kind_line(line: &str) -> Option<[u64; 4]> {
    // `smp-measure kind 4: taken 5 times, hold 100 ticks, wait 7 ticks`
    let rest = line.trim().strip_prefix("smp-measure kind ")?;
    let n: Vec<u64> = rest
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|w| w.parse().ok())
        .collect();
    n.try_into().ok()
}

/// The length of the window of a report, from the line of the kernel.
pub(crate) fn parse_window_line(line: &str) -> Option<u64> {
    let rest = line.trim().strip_prefix("smp-measure window ")?;
    rest.strip_suffix(" ticks")?.parse().ok()
}

/// The takes of `OBJ` by kind of section, summed over `reports` and ordered by their share of
/// the holds. Empty when no report has a line of a kind.
pub(crate) fn kind_table(reports: &[&Counted]) -> String {
    let mut by_kind: BTreeMap<u64, [u64; 3]> = BTreeMap::new();
    for k in reports.iter().flat_map(|r| &r.kinds) {
        let sum = by_kind.entry(k[0]).or_default();
        for (to, from) in sum.iter_mut().zip(&k[1..]) {
            *to += from;
        }
    }
    if by_kind.is_empty() {
        return String::new();
    }
    let total = |i: usize| by_kind.values().map(|v| v[i]).sum::<u64>();
    let (takes, hold, wait) = (total(0), total(1), total(2));
    let window: u64 = reports.iter().map(|r| r.window).sum();
    let percent = |part: u64, of: u64| {
        let tenths = (part * 1000).checked_div(of).unwrap_or(0);
        format!("{}.{} %", tenths / 10, tenths % 10)
    };
    let mean = |sum: u64, takes: u64| {
        let tenths = (sum * 10).checked_div(takes).unwrap_or(0);
        format!("{}.{}", tenths / 10, tenths % 10)
    };
    let mut rows: Vec<_> = by_kind.into_iter().collect();
    rows.sort_by_key(|&(kind, v)| (std::cmp::Reverse(v[1]), kind));
    let mut t = format!(
        "OBJ by kind of section, {} report(s): {takes} takes, held {hold} ticks ({} of the {window} ticks of the windows), waited for {wait} ticks\n",
        reports.len(),
        percent(hold, window)
    );
    let _ = writeln!(
        t,
        "  {:<18} {:>10} {:>9} {:>11} {:>9} {:>11}",
        "kind", "takes", "of holds", "mean hold", "of waits", "mean wait"
    );
    for (kind, v) in rows {
        let name = match kind {
            0 => "unnamed".to_owned(),
            k => crate::obj_kind_name(k as usize),
        };
        let _ = writeln!(
            t,
            "  {name:<18} {:>10} {:>9} {:>11} {:>9} {:>11}",
            v[0],
            percent(v[1], hold),
            mean(v[1], v[0]),
            percent(v[2], wait),
            mean(v[2], v[0])
        );
    }
    t
}

/// The rows of a run, each storm row with what the kernel counted for it.
pub fn parse(lines: &[String]) -> (Vec<Row>, Vec<Counted>) {
    let mut rows = Vec::new();
    let mut storms = Vec::new();
    let mut pending = Counted::default();
    for line in lines {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("smp measure: ") {
            let Some((name, numbers)) = rest.split_once(": median ") else {
                continue;
            };
            let number = |after: &str| -> u64 {
                numbers
                    .split(after)
                    .nth(1)
                    .and_then(|t| t.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(0)
            };
            rows.push(Row {
                name: name.to_owned(),
                median: numbers
                    .split(' ')
                    .next()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(0),
                p99: number("p99 "),
                longest: number("longest "),
            });
            if name.contains("under a storm") {
                storms.push(std::mem::take(&mut pending));
            }
        } else if let Some((at, row)) = parse_cpu_line(line) {
            if pending.cpus.len() <= at {
                pending.cpus.resize(at + 1, [0; 5]);
            }
            pending.cpus[at] = row;
        } else if let Some(kind) = parse_kind_line(line) {
            pending.kinds.push(kind);
        } else if let Some(window) = parse_window_line(line) {
            pending.window = window;
        } else if let Some(rest) = line.strip_prefix("smp-measure OBJ takes in a stretch ") {
            // `0=12 1=300 3=900`: the longest stretch by count of takes.
            pending.most_takes = rest
                .split(' ')
                .filter_map(|w| w.split_once('=')?.0.parse().ok())
                .max()
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("smp-measure OBJ longest hold ") {
            pending.longest_hold = rest
                .split(' ')
                .next()
                .and_then(|t| t.parse().ok())
                .unwrap_or(0);
        }
    }
    (rows, storms)
}

fn median(mut v: Vec<u64>) -> u64 {
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or(0)
}

/// The share of the kernel time that went into waits for OBJ, in percent
/// with one decimal (tenths), over all the CPUs of the storms.
pub fn wait_share_tenths(storms: &[&Counted]) -> u64 {
    let (mut wait, mut kernel) = (0u64, 0u64);
    for s in storms {
        for c in &s.cpus {
            kernel += c[0];
            wait += c[3];
        }
    }
    (wait * 1000).checked_div(kernel).unwrap_or(0)
}

/// The decision's rule for the finer locks: the wait for OBJ is above 10 %
/// of the kernel time, or its longest is above (N-1) times the longest hold
/// seen in the same runs. The decision counts the hold in instructions
/// (OBJ_HOLD_MAX); the counters of a run count ticks of the counter, in which
/// a hold is what it took on that host, a host's preemption of the holder
/// included, so that the bound is made of the holds of the runs themselves.
pub fn needs_finer_locks(share_tenths: u64, longest_wait: u64, hold: u64, cpus: usize) -> bool {
    share_tenths > 100 || longest_wait > (cpus as u64 - 1) * hold
}

/// The rows, the storms and the frequency of the counter of one run.
fn one_run(mode: &str, cpus: usize) -> Result<(Vec<Row>, Vec<Counted>, u64), String> {
    // `-nopoll`: the same kernel with the poll of the idle loop off, for the
    // pair of images of one session.
    let variant = if mode.ends_with("-nopoll") {
        Variant::SmpMeasureNoPoll
    } else {
        Variant::SmpMeasure
    };
    let a = build(variant)?;
    let image = build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
    let machine = match mode {
        "hvf" | "hvf-nopoll" => &qemu::HVF_V3,
        "hvf2" | "hvf2-nopoll" => &qemu::HVF_V2,
        _ => &qemu::VIRT,
    };
    let mut cmd = qemu::command(machine, &a.image, Some(&image));
    cmd.args(["-smp", &cpus.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    let (rows, storms) = parse(&o.lines);
    for l in o
        .lines
        .iter()
        .filter(|l| l.starts_with("smp-measure poll cpu"))
    {
        println!("{mode} {cpus} CPUs: {l}");
    }
    if rows.len() != 7 || storms.len() != 2 {
        return Err(format!(
            "the test init printed {} rows and {} storms of 7 and 2 (the lines: {:?})",
            rows.len(),
            storms.len(),
            o.lines
                .iter()
                .filter(|l| l.starts_with("smp measure") || l.starts_with("smp-measure"))
                .collect::<Vec<_>>()
        ));
    }
    let hz = o
        .lines
        .iter()
        .find_map(|l| {
            l.strip_prefix("smp-measure counter ")?
                .strip_suffix(" Hz")?
                .parse()
                .ok()
        })
        .ok_or("the kernel printed no line of its counter")?;
    Ok((rows, storms, hz))
}

pub fn run(args: &[String]) -> Result<(), String> {
    let mode = args.first().map_or("tcg", String::as_str);
    if !["tcg", "hvf", "hvf2", "hvf-nopoll", "hvf2-nopoll"].contains(&mode) {
        return Err("usage: smp-measure [tcg|hvf|hvf2|hvf-nopoll|hvf2-nopoll] [RUNS]".into());
    }
    let runs: usize = args
        .get(1)
        .map_or(Ok(3), |r| r.parse())
        .map_err(|_| "RUNS is a number")?;
    if mode.starts_with("hvf")
        && let Err(why) = hvf_host()
    {
        println!("smp-measure: HVF skipped: {why}");
        return Ok(());
    }
    let mut report = String::new();
    let _ = writeln!(report, "smp-measure {mode}, {runs} runs of each");
    for cpus in CPUS {
        let mut by_row: BTreeMap<String, Vec<Row>> = BTreeMap::new();
        let mut storms = Vec::new();
        let mut hz = 0;
        for _ in 0..runs {
            let (rows, s, counter) = one_run(mode, cpus)?;
            hz = counter;
            for r in rows {
                by_row.entry(r.name.clone()).or_default().push(r);
            }
            storms.extend(s);
        }
        let _ = writeln!(report, "{cpus} CPUs (ticks of the counter, {hz} Hz):");
        for (name, rows) in &by_row {
            let _ = writeln!(
                report,
                "  {name}: median {}, p99 {}, longest {}",
                median(rows.iter().map(|r| r.median).collect()),
                median(rows.iter().map(|r| r.p99).collect()),
                rows.iter().map(|r| r.longest).max().unwrap_or(0)
            );
        }
        let refs: Vec<&Counted> = storms.iter().collect();
        let share = wait_share_tenths(&refs);
        let longest_entry = storms
            .iter()
            .flat_map(|s| s.cpus.iter().map(|c| c[1]))
            .max()
            .unwrap_or(0);
        let entry_cpu0 = storms
            .iter()
            .filter_map(|s| s.cpus.first().map(|c| c[1]))
            .max()
            .unwrap_or(0);
        let longest_wait = storms
            .iter()
            .flat_map(|s| s.cpus.iter().map(|c| c[4]))
            .max()
            .unwrap_or(0);
        let hold = storms.iter().map(|s| s.longest_hold).max().unwrap_or(0);
        let takes = storms.iter().map(|s| s.most_takes).max().unwrap_or(0);
        let bound = (cpus as u64 - 1) * hold;
        let instructions = (cpus as u64 - 1) * OBJ_HOLD_MAX;
        let _ = writeln!(
            report,
            "  under the storms: longest entry {longest_entry} (CPU 0: {entry_cpu0}), longest OBJ hold {hold}, most takes of OBJ in a stretch {takes} (tickets of every CPU), longest OBJ wait {longest_wait} (bound {bound} = (N-1) * the longest hold), wait share of the kernel time {}.{} %",
            share / 10,
            share % 10
        );
        let _ = writeln!(
            report,
            "  in instructions (icount): S5_N bound {} = S5_ICOUNT_MAX {S5_ICOUNT_MAX} + (N-1) * OBJ_HOLD_MAX {OBJ_HOLD_MAX}",
            S5_ICOUNT_MAX + instructions
        );
        report.push_str(&kind_table(&refs));
        let _ = writeln!(
            report,
            "  rule: {}",
            if needs_finer_locks(share, longest_wait, hold, cpus) {
                "the wait for OBJ asks for the finer locks"
            } else {
                "the wait for OBJ stays under the rule: one lock stays"
            }
        );
    }
    print!("{report}");
    let dir = target_dir().join("measure");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(format!("smp-{mode}.txt")), &report).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|l| (*l).to_owned()).collect()
    }

    #[test]
    fn rows_and_storms_are_read_from_the_output() {
        let out = lines(&[
            "smp measure: S5x target waiting, its CPU idle: median 246 ticks, p99 368, longest 380 of 200 (counter 62500000 Hz)",
            "smp-measure counter 62500000 Hz",
            "smp-measure cpu 0: entries 10, kernel 1000 ticks, longest entry 300, OBJ taken 40 times, wait 100 ticks, longest wait 50",
            "smp-measure cpu 2: entries 5, kernel 3000 ticks, longest entry 900, OBJ taken 50 times, wait 400 ticks, longest wait 70",
            "smp-measure OBJ longest hold 60 ticks (kind 33)",
            "smp measure: S5 on this CPU under a storm of the others: median 21, p99 51, longest 271 of 200 (counter 62500000 Hz)",
        ]);
        let (rows, storms) = parse(&out);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].median, 246);
        assert_eq!(rows[0].p99, 368);
        assert_eq!(rows[0].longest, 380);
        assert_eq!(storms.len(), 1);
        assert_eq!(storms[0].cpus[2], [3000, 900, 50, 400, 70]);
        assert_eq!(storms[0].longest_hold, 60);
        // 500 ticks of 4000 in the kernel waited: 12.5 %.
        assert_eq!(wait_share_tenths(&[&storms[0]]), 125);
    }

    #[test]
    fn the_rule_of_the_finer_locks() {
        // Over 10 % of the kernel time.
        assert!(needs_finer_locks(101, 10, 100, 4));
        assert!(!needs_finer_locks(100, 10, 100, 4));
        // The longest wait over (N-1) holds.
        assert!(needs_finer_locks(10, 301, 100, 4));
        assert!(!needs_finer_locks(10, 300, 100, 4));
        assert!(needs_finer_locks(10, 101, 100, 2));
    }
}
