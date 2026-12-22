// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Compare the same EL0 RTOS workloads on TCG, HVF and Apple VZ.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, RTBENCH_PROGRAMS, RTBENCH_VZ_PROGRAMS, Variant, build, build_boot_image,
    hvf_host, qemu, vz,
};

const TIMEOUT: Duration = Duration::from_secs(90);
const NAMES: [&str; 6] = [
    "baseline",
    "cooperative",
    "preemptive",
    "messages",
    "synchronization",
    "allocation",
];

#[derive(Clone, Copy, Default)]
struct Wake {
    p99_us: u64,
    max_ns: u64,
    missed: u64,
}

/// The cost of one `thread_set_priority` as the benchmark timed it: the median, the 99th
/// percentile and the longest call, in nanoseconds.
#[derive(Clone, Copy, Default)]
struct Priority {
    p50_ns: u64,
    p99_ns: u64,
    max_ns: u64,
}

#[derive(Clone, Copy, Default)]
struct ResultRow {
    rates: [u64; 6],
    wakes: [Wake; 2],
    /// The change of level of the benchmark's own thread, and of a thread on another CPU (None on
    /// a machine with one CPU).
    priority: [Option<Priority>; 2],
}

fn number(line: &str, key: &str) -> Result<u64, String> {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(key))
        .ok_or_else(|| format!("missing {key} in {line:?}"))?
        .parse()
        .map_err(|e| format!("bad {key} in {line:?}: {e}"))
}

fn parse(lines: &[String]) -> Result<ResultRow, String> {
    if !lines.iter().any(|line| line.starts_with("RTBENCH START "))
        || !lines.iter().any(|line| line == "RTBENCH DONE")
    {
        return Err(format!("incomplete RTOS benchmark: {:?}", lines.last()));
    }
    let mut result = ResultRow::default();
    for (index, name) in NAMES.iter().enumerate() {
        let prefix = format!("RTBENCH {name} ");
        let line = lines
            .iter()
            .find(|line| line.starts_with(&prefix))
            .ok_or_else(|| format!("missing {prefix:?}"))?;
        let ops = number(line, "ops=")?;
        let ns = number(line, "ns=")?;
        if ns == 0 || ops == 0 {
            return Err(format!("empty workload {name}: {line}"));
        }
        if *name == "preemptive" && number(line, "handled=")? != ops {
            return Err(format!("notifications were lost: {line}"));
        }
        result.rates[index] = ((ops as u128 * 1_000_000_000) / ns as u128) as u64;
    }
    for (index, name) in ["timer_idle", "timer_load"].iter().enumerate() {
        let prefix = format!("RTBENCH {name} ");
        let line = lines
            .iter()
            .find(|line| line.starts_with(&prefix))
            .ok_or_else(|| format!("missing {prefix:?}"))?;
        if number(line, "n=")? != 1000 {
            return Err(format!("short timer run: {line}"));
        }
        result.wakes[index] = Wake {
            p99_us: number(line, "p99us=")?,
            max_ns: number(line, "maxns=")?,
            missed: number(line, "missed=")?,
        };
    }
    for (index, name) in ["priority_self", "priority_other"].iter().enumerate() {
        let prefix = format!("RTBENCH {name} ");
        // The rows of the cost of a change of level are optional: a machine with one CPU has no
        // second one.
        let Some(line) = lines.iter().find(|line| line.starts_with(&prefix)) else {
            continue;
        };
        if line.ends_with(" unavailable") {
            continue;
        }
        if number(line, "n=")? != 1000 {
            return Err(format!("short priority run: {line}"));
        }
        result.priority[index] = Some(Priority {
            p50_ns: number(line, "p50ns=")?,
            p99_ns: number(line, "p99ns=")?,
            max_ns: number(line, "maxns=")?,
        });
    }
    Ok(result)
}

fn measure(cmd: std::process::Command, machine: &str) -> Result<ResultRow, String> {
    println!("rtbench: {machine}");
    let outcome = qemu::run_until(cmd, TIMEOUT, Some("RTBENCH DONE"))?;
    if outcome.timed_out || !outcome.stopped_on_marker {
        return Err(format!(
            "{machine} did not finish: {:?}",
            outcome.lines.last()
        ));
    }
    parse(&outcome.lines)
}

fn median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    values[values.len() / 2]
}

fn report(machine: &str, rows: &[ResultRow]) {
    println!("{machine}: median operations/s over {} runs", rows.len());
    for (index, name) in NAMES.iter().enumerate() {
        let mut values: Vec<_> = rows.iter().map(|row| row.rates[index]).collect();
        println!("  {name:12} {}", median(&mut values));
    }
    for (index, name) in ["timer idle", "timer load"].iter().enumerate() {
        let mut p99: Vec<_> = rows.iter().map(|row| row.wakes[index].p99_us).collect();
        let maximum = rows
            .iter()
            .map(|row| row.wakes[index].max_ns)
            .max()
            .unwrap();
        let missed: u64 = rows.iter().map(|row| row.wakes[index].missed).sum();
        println!(
            "  {name:12} p99={} us, worst={} ns, missed={missed}",
            median(&mut p99),
            maximum
        );
    }
    for (index, name) in ["priority own", "priority other"].iter().enumerate() {
        let mut p50: Vec<_> = rows
            .iter()
            .filter_map(|row| row.priority[index].map(|p| p.p50_ns))
            .collect();
        let mut p99: Vec<_> = rows
            .iter()
            .filter_map(|row| row.priority[index].map(|p| p.p99_ns))
            .collect();
        if p50.is_empty() {
            continue;
        }
        println!(
            "  {name:12} p50={} ns, p99={} ns (one thread_set_priority)",
            median(&mut p50),
            median(&mut p99)
        );
    }
}

/// The lines of the cost of a change of level of a run.
fn priority_lines(machine: &str, row: &ResultRow) {
    for (index, name) in ["own thread", "thread on another CPU"].iter().enumerate() {
        match row.priority[index] {
            Some(p) => println!(
                "  {machine}: thread_set_priority of the {name}: p50 {} ns, p99 {} ns, longest {} ns",
                p.p50_ns, p.p99_ns, p.max_ns
            ),
            None => println!("  {machine}: thread_set_priority of the {name}: no such CPU"),
        }
    }
}

/// `cargo xtask rtbench priority`: the cost of one change of level (the call `rt::lend` makes), on
/// the machines: TCG with instruction counting on one CPU (the number of instructions of the call,
/// 16 ns each), and TCG with a thread for each of two CPUs and HVF on two CPUs. The benchmark runs
/// as init, which starts no other CPU, so the row of a thread on another CPU says there is none;
/// the call across CPUs is timed by the layer service itself (`probe-lend`, the line of
/// `cargo xtask layer-load`), whose worker and hasher stand on CPU 1.
fn priority() -> Result<(), String> {
    let image = build_boot_image("rtbench.img", &RTBENCH_PROGRAMS, BOOT_PROFILE)?;
    // The plain kernel, whatever the list: the times are those of the kernel that ships.
    let normal = build(Variant::Normal)?;
    let mttcg = qemu::Machine {
        name: "TCG two CPUs",
        accel: "tcg,thread=multi",
        ..qemu::VIRT_V3
    };
    let mut runs: Vec<(&str, &qemu::Machine, &[&str])> = vec![
        ("TCG -icount, one CPU", &qemu::VIRT_V3, qemu::ICOUNT),
        ("TCG MTTCG, two CPUs", &mttcg, &["-smp", "2"]),
    ];
    if hvf_host().is_ok() {
        runs.push(("HVF, two CPUs", &qemu::HVF_V3, &["-smp", "2"]));
    }
    for (name, machine, extra) in runs {
        let mut cmd = qemu::command(machine, &normal.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        cmd.args(extra);
        let row = measure(cmd, name)?;
        priority_lines(name, &row);
    }
    Ok(())
}

/// `cargo xtask rtbench lazy`: the cost of the first touch of a lazy page on QEMU HVF (one CPU),
/// from the line `RTBENCH lazy_touch` of the benchmark.
fn lazy() -> Result<(), String> {
    hvf_host()?;
    let image = build_boot_image("rtbench.img", &RTBENCH_PROGRAMS, BOOT_PROFILE)?;
    let normal = build(Variant::Normal)?;
    let mut cmd = qemu::command(&qemu::HVF_V3, &normal.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    println!("rtbench: QEMU HVF");
    let outcome = qemu::run_until(cmd, TIMEOUT, Some("RTBENCH DONE"))?;
    if outcome.timed_out || !outcome.stopped_on_marker {
        return Err(format!("HVF did not finish: {:?}", outcome.lines.last()));
    }
    let line = outcome
        .lines
        .iter()
        .find(|line| line.starts_with("RTBENCH lazy_touch "))
        .ok_or("no RTBENCH lazy_touch line")?;
    println!("  {line}");
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args == ["priority"] {
        return priority();
    }
    if args == ["lazy"] {
        return lazy();
    }
    let repeats = match args {
        [] => 3,
        [flag, count] if flag == "--repeats" => count
            .parse::<usize>()
            .ok()
            .filter(|&count| (1..=20).contains(&count))
            .ok_or("rtbench --repeats expects 1..=20")?,
        _ => return Err("usage: cargo xtask rtbench [--repeats N | priority | lazy]".into()),
    };
    let image = build_boot_image("rtbench.img", &RTBENCH_PROGRAMS, BOOT_PROFILE)?;
    // The plain kernel for the image `RTBENCH_PROGRAMS` on QEMU TCG and HVF alike: a timing run
    // measures the kernel that ships.
    let normal = build(Variant::Normal)?;
    let mut machines = vec![("QEMU TCG", &qemu::VIRT_V3)];
    let native = hvf_host().is_ok();
    if native {
        machines.push(("QEMU HVF", &qemu::HVF_V3));
    }
    for (name, machine) in machines {
        let mut rows = Vec::new();
        for _ in 0..repeats {
            let mut cmd = qemu::command(machine, &normal.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            rows.push(measure(cmd, name)?);
        }
        report(name, &rows);
    }
    if native {
        // On VZ the kernel has no port: the benchmark runs as a client of
        // init and the Virtio console's driver shows its lines, at 60 with
        // a timer of 50 ms above every thread of the benchmark.
        let runner = vz::runner()?;
        let image = build_boot_image("rtbench-vz.img", &RTBENCH_VZ_PROGRAMS, BOOT_PROFILE)?;
        let name = "Apple VZ (with the console's driver)";
        let mut rows = Vec::new();
        for _ in 0..repeats {
            let mut cmd = std::process::Command::new(&runner);
            cmd.arg(&normal.image).arg(&image);
            rows.push(measure(cmd, name)?);
        }
        report(name, &rows);
    } else {
        println!("rtbench: HVF and Apple VZ require an Apple Silicon Mac");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_run_has_every_workload_and_timer_result() {
        let lines = [
            "RTBENCH START hz=24000000",
            "RTBENCH baseline ops=100 ns=1000000000",
            "RTBENCH cooperative ops=100 ns=1000000000 min=20 max=20",
            "RTBENCH preemptive ops=100 ns=1000000000 handled=100",
            "RTBENCH messages ops=100 ns=1000000000",
            "RTBENCH synchronization ops=100 ns=1000000000",
            "RTBENCH allocation ops=100 ns=1000000000",
            "RTBENCH timer_idle n=1000 p50us=1 p99us=10 maxns=20000 missed=0",
            "RTBENCH timer_load n=1000 p50us=2 p99us=20 maxns=30000 missed=1",
            "RTBENCH DONE",
        ]
        .map(str::to_owned);
        let result = parse(&lines).unwrap();
        assert_eq!(result.rates, [100; 6]);
        assert_eq!(result.wakes[1].missed, 1);
        assert_eq!(result.wakes[0].p99_us, 10);
    }

    #[test]
    fn incomplete_or_inconsistent_run_is_rejected() {
        let mut lines = [
            "RTBENCH START hz=24000000",
            "RTBENCH baseline ops=100 ns=1000000000",
            "RTBENCH cooperative ops=100 ns=1000000000",
            "RTBENCH preemptive ops=100 ns=1000000000 handled=99",
            "RTBENCH messages ops=100 ns=1000000000",
            "RTBENCH synchronization ops=100 ns=1000000000",
            "RTBENCH allocation ops=100 ns=1000000000",
            "RTBENCH timer_idle n=1000 p99us=10 maxns=20000 missed=0",
            "RTBENCH timer_load n=1000 p99us=20 maxns=30000 missed=0",
            "RTBENCH DONE",
        ]
        .map(str::to_owned);
        assert!(parse(&lines).is_err());
        lines[3] = "RTBENCH preemptive ops=100 ns=1000000000 handled=100".into();
        lines[9] = "KERNEL PANIC".into();
        assert!(parse(&lines).is_err());
    }
}
