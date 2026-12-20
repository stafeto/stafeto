// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Conditional response times for preemptible foreground servers.

use crate::packages::{Value, parse_table};
use init::table::{self, Record};
use levels::{Budget, How, Row};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

const TICK_NS: u64 = 16;
const BLOCK_NS: u64 = (crate::TERM_B + crate::OBJ_HOLD_MAX) * TICK_NS;

#[derive(Clone, Copy, Debug)]
struct Task {
    name: &'static str,
    cpu: u8,
    level: u8,
    cost: u64,
    period: u64,
    deadline: Option<u64>,
    release: u64,
    jitter: u64,
}

fn contract(row: &Row, fields: &[String]) -> Result<Task, String> {
    let name = row.name;
    let b = row.budget.ok_or_else(|| format!("{name}: no server"))?;
    let [cost, deadline, jitter, source] = fields else {
        return Err(format!(
            "{name}: expected cost, deadline, jitter and source"
        ));
    };
    let number = |s: &str| {
        s.parse::<u64>()
            .map_err(|_| format!("{name}: invalid ns {s}"))
    };
    let cost = if cost == "budget" {
        b.c_ns
    } else {
        number(cost)?
    };
    let deadline = if deadline == "none" {
        None
    } else {
        Some(number(deadline)?)
    };
    let jitter = number(jitter)?;
    if b.c_ns > b.t_ns
        || cost == 0
        || cost > b.c_ns
        || deadline == Some(0)
        || jitter >= b.t_ns
        || source.trim().is_empty()
    {
        return Err(format!(
            "{name}: require 0 < cost <= budget <= period, positive deadline or none, jitter < period and a source"
        ));
    }
    let level = if row.how == How::WithBudget {
        row.other
    } else {
        row.level
    };
    Ok(Task {
        name,
        cpu: b.cpu,
        level,
        cost,
        period: b.t_ns,
        deadline,
        release: jitter,
        jitter,
    })
}

fn contracts(text: &str) -> Result<BTreeMap<&'static str, Task>, String> {
    let mut tasks = BTreeMap::new();
    for (key, value) in parse_table(text)? {
        let row =
            levels::find(&key.replace('_', "-")).ok_or_else(|| format!("unknown role {key}"))?;
        let Value::List(fields) = value else {
            return Err(format!("{key}: expected a list"));
        };
        tasks.insert(row.name, contract(row, &fields)?);
    }
    for row in levels::TABLE {
        if row.budget.is_some() && !tasks.contains_key(row.name) {
            return Err(format!("missing contract for {}", row.name));
        }
    }
    Ok(tasks)
}

// Tindell, Burns and Wellings: finish successive jobs until the next
// release falls outside the busy period. Charge blocking once per busy period.
fn response(i: Task, tasks: &[Task], blocking: u64) -> Result<u64, String> {
    let overflow = || format!("{}: response arithmetic overflow", i.name);
    let mut base = blocking.checked_add(i.cost).ok_or_else(overflow)?;
    let mut offset = 0u64;
    let mut worst = 0;
    let mut w = base;
    // A shared iteration limit bounds both the number of jobs and their solves.
    for _ in 0..10_000 {
        let mut next = base;
        for j in tasks {
            if j.cpu != i.cpu || j.level < i.level || j.name == i.name {
                continue;
            }
            let jobs = w
                .checked_add(j.jitter)
                .ok_or_else(overflow)?
                .div_ceil(j.period);
            let work = jobs.checked_mul(j.cost).ok_or_else(overflow)?;
            next = next.checked_add(work).ok_or_else(overflow)?;
        }
        if next != w {
            w = next;
            continue;
        }
        let completion = w.checked_add(i.release).ok_or_else(overflow)?;
        let delay = completion.checked_sub(offset).ok_or_else(overflow)?;
        worst = worst.max(delay);
        if delay <= i.period {
            return Ok(worst);
        }
        offset = offset.checked_add(i.period).ok_or_else(overflow)?;
        base = base.checked_add(i.cost).ok_or_else(overflow)?;
        w = base;
    }
    Err(format!("{}: no fixed point in 10000 iterations", i.name))
}

// R includes the external release delay. Only interference uses R - C;
// feeding that delay into the same job again would count its own wait twice.
fn solve(tasks: &mut [Task], blocking: u64) -> Result<Vec<u64>, String> {
    for _ in 0..10_000 {
        let times = tasks
            .iter()
            .map(|&i| response(i, tasks, blocking))
            .collect::<Result<Vec<_>, _>>()?;
        let mut stable = true;
        for (i, &r) in tasks.iter_mut().zip(&times) {
            let jitter = r - i.cost;
            stable &= jitter == i.jitter;
            i.jitter = jitter;
        }
        if stable {
            return Ok(times);
        }
    }
    Err("server jitter did not converge".into())
}

fn verdict(deadline: Option<u64>, r: u64) -> (String, String, &'static str) {
    match deadline {
        Some(d) => (
            d.to_string(),
            (i128::from(d) - i128::from(r)).to_string(),
            if r > d { "miss" } else { "meets" },
        ),
        None => ("-".into(), "-".into(), "no deadline"),
    }
}

// Service records name budgets locally. In particular, layerd's "work"
// belongs to its hasher, and the NVMe service also runs under the name blk.
fn service_set(records: &[Record]) -> Result<Vec<&'static str>, String> {
    let mut names = BTreeSet::new();
    for r in records {
        for b in r.budgets {
            let budget = Budget {
                cpu: b.cpu,
                c_ns: b.c_ns,
                t_ns: b.t_ns,
                low: b.low,
            };
            let role = match (r.name, b.name) {
                // Diagnostic spinners run in separate control phases.
                ("ramfs-probe", "ctl-ramfs" | "ctl-pipe") => continue,
                ("blk" | "datadisk", "serve") => "nvme",
                (name, "serve") => name,
                ("layerd", "work") => "layerd-hasher",
                ("layerd", "copy") => "layerd-worker",
                ("layerd", "data") => "layerd-data",
                ("layerd", "changes") => "layerd-changes",
                ("datafs", "work") => "datafs-worker",
                ("wgd", "data") => "wgd-data",
                ("wgd", "shake") => "wgd-shake",
                (_, "switch" | "stack0" | "stack1") => {
                    let normal = format!("netd-{}", b.name);
                    let frame = format!("{normal}-frame");
                    levels::TABLE
                        .iter()
                        .find(|row| {
                            (row.name == normal || row.name == frame) && row.budget == Some(budget)
                        })
                        .ok_or_else(|| format!("unknown network budget {b:?}"))?
                        .name
                }
                _ => return Err(format!("unknown budget {}/{}", r.name, b.name)),
            };
            if levels::find(role).and_then(|row| row.budget) != Some(budget) || !names.insert(role)
            {
                return Err(format!("{}: duplicate or inconsistent budget {b:?}", role));
            }
        }
    }
    Ok(names.into_iter().collect())
}

fn report(text: &str) -> Result<String, String> {
    let contracts = contracts(text)?;
    let mut sets = BTreeMap::<_, Vec<String>>::new();
    for (index, records) in table::ALL_TABLES.iter().enumerate() {
        sets.entry(service_set(records)?)
            .or_default()
            .push(index.to_string());
    }
    for (label, records) in [
        ("frame", table::frame::TABLE),
        ("layered", table::aws::TABLE_LAYERED),
        ("qemu-layered", table::aws::QEMU_TABLE_LAYERED),
    ] {
        sets.entry(service_set(records)?)
            .or_default()
            .push(label.into());
    }
    let mut out = format!(
        "Conditional server responses, ns. Two CPUs, B = {BLOCK_NS} ns. No loans, IRQ or cache costs.\n"
    );
    let mut worst = BTreeMap::<_, u64>::new();
    for (names, images) in sets {
        writeln!(out, "\nImages: {}", images.join(", ")).unwrap();
        if names.is_empty() {
            out.push_str("No contracted servers.\n");
            continue;
        }
        let mut tasks: Vec<_> = names.iter().map(|n| contracts[n]).collect();
        tasks.sort_by_key(|t| (t.cpu, std::cmp::Reverse(t.level)));
        let times = solve(&mut tasks, BLOCK_NS)?;
        if let Some(stack) = tasks.iter().find(|t| t.name == levels::NETD_STACK0.name) {
            let utilization: f64 = tasks
                .iter()
                .filter(|t| t.cpu == stack.cpu && t.level >= stack.level)
                .map(|t| t.cost as f64 / t.period as f64)
                .sum();
            writeln!(
                out,
                "CPU {} level {} and above: utilization {utilization:.3}",
                stack.cpu, stack.level
            )
            .unwrap();
        }
        out.push_str("CPU level role C T J R D slack verdict (ns)\n");
        for (i, r) in tasks.iter().zip(times) {
            let maximum = worst.entry(i.name).or_default();
            *maximum = (*maximum).max(r);
            let (d, slack, result) = verdict(i.deadline, r);
            let status = if i.deadline.is_none() {
                format!("no deadline: worst response {r}")
            } else {
                result.to_owned()
            };
            writeln!(
                out,
                "{} {} {} {} {} {} {r} {d} {slack} {status}",
                i.cpu, i.level, i.name, i.cost, i.period, i.jitter
            )
            .unwrap();
        }
    }
    out.push_str("\nUnbounded here (no server contract):\n");
    for row in levels::TABLE
        .iter()
        .filter(|r| r.budget.is_none() && r.level != 0)
    {
        let owner = row.name.split('-').next().unwrap();
        let mask = table::ALL_TABLES
            .iter()
            .flat_map(|records| records.iter())
            .filter(|r| r.name == owner || r.program == owner)
            .fold(0, |mask, r| mask | table::on_cpus(r.cpus, 0b11).0);
        let cpu = match (row.name, mask) {
            ("init" | "init-worker", _) => "0 (boot assumption)",
            ("posix-program", _) => "0 or 1 (placement)",
            (_, 1) => "0",
            (_, 2) => "1",
            (_, 3) => "0 or 1 (record masks)",
            _ => "0 or 1 (unpartitioned)",
        };
        writeln!(out, "{} level {} CPU {cpu}", row.name, row.level).unwrap();
    }
    out.push_str("\n<!-- rta:start -->\n");
    writeln!(
        out,
        "Maximum conditional response across image sets, B = {BLOCK_NS} ns.\n"
    )
    .unwrap();
    out.push_str(
        "| Role | CPU | R (ns) | D (ns) | Slack (ns) | Result |\n|---|---:|---:|---:|---:|---|\n",
    );
    for (&name, task) in &contracts {
        let r = worst
            .get(name)
            .ok_or_else(|| format!("no image for {name}"))?;
        let (d, slack, result) = verdict(task.deadline, *r);
        writeln!(
            out,
            "| `{name}` | {} | {r} | {d} | {slack} | {result} |",
            task.cpu
        )
        .unwrap();
    }
    out.push_str("<!-- rta:end -->\n");
    Ok(out)
}

pub fn run() -> Result<(), String> {
    let text = std::fs::read_to_string(crate::root().join("docs/contracts.toml"))
        .map_err(|e| e.to_string())?;
    print!("{}", report(&text)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(name: &'static str, level: u8, cost: u64, period: u64) -> Task {
        Task {
            name,
            level,
            cost,
            period,
            cpu: 0,
            deadline: None,
            release: 0,
            jitter: 0,
        }
    }

    #[test]
    fn textbook_responses() {
        // Burns and Wellings, Real-Time Systems and Programming Languages,
        // Task Set D; Design and Analysis of Time-Critical Systems, example schedule.
        for (set, expected) in [
            (
                [task("a", 3, 3, 7), task("b", 2, 3, 12), task("c", 1, 5, 20)],
                [3, 6, 20],
            ),
            (
                [task("a", 3, 1, 6), task("b", 2, 2, 8), task("c", 1, 4, 12)],
                [1, 3, 8],
            ),
        ] {
            assert_eq!(set.map(|i| response(i, &set, 0).unwrap()), expected);
        }
    }

    #[test]
    fn jitter_crosses_a_release_boundary_and_other_cpus_stay_out() {
        let mut hp = task("first", 2, 1, 5);
        let mut target = task("second", 2, 3, 10);
        target.release = 2;
        let other = Task {
            cpu: 1,
            ..task("remote", 3, 9, 10)
        };
        assert_eq!(response(target, &[hp, target, other], 1), Ok(7));
        hp.jitter = 1;
        assert_eq!(response(target, &[hp, target, other], 1), Ok(8));
        assert!(response(target, &[], u64::MAX).is_err());
    }

    #[test]
    fn server_wait_becomes_jitter_for_the_next_priority() {
        // B=1. The first server finishes at 2, so J=1. The second
        // starts at w=4 and visits 5, 6, 6: ceil((5+1)/5) is two.
        let mut tasks = [task("high", 2, 1, 5), task("low", 1, 3, 10)];
        assert_eq!(solve(&mut tasks, 1).unwrap(), [2, 6]);
        assert_eq!(tasks.map(|i| i.jitter), [1, 3]);
    }

    #[test]
    fn later_job_sets_the_worst_response_for_a_long_deadline() {
        // Completion times 6, 12, 15 at offsets 0, 5, 10. Job two
        // crosses the higher-priority release at 8.
        let mut jobs = [task("high", 2, 3, 8), task("low", 1, 3, 5)];
        jobs[1].deadline = Some(7);
        let times = solve(&mut jobs, 0).unwrap();
        assert_eq!(times, [3, 7]);
        assert_eq!(verdict(jobs[1].deadline, times[1]).2, "meets");
        assert_eq!(verdict(Some(6), times[1]).2, "miss");
        assert_eq!(verdict(None, times[1]).2, "no deadline");
        let long = ["budget", "2000000", "0", "test"].map(String::from);
        assert_eq!(
            contract(&levels::NETD_STACK0, &long).unwrap().deadline,
            Some(2_000_000)
        );
    }

    #[test]
    fn invalid_server_or_contract_is_rejected() {
        let mut row = levels::NETD_SWITCH;
        let b = row.budget.as_mut().unwrap();
        b.c_ns = b.t_ns + 1;
        let fields = ["budget", "none", "0", "test"].map(String::from);
        assert!(contract(&row, &fields).is_err());
        let text = include_str!("../../docs/contracts.toml");
        assert!(contracts(&text.replace("\"400000\"", "\"1000001\"")).is_err());
    }

    #[test]
    fn every_image_converges_and_the_page_tracks_the_maxima() {
        let out = report(include_str!("../../docs/contracts.toml")).unwrap();
        assert!(out.contains("CPU 0 level 48 and above: utilization 0.695"));
        assert!(
            out.lines()
                .filter(|l| l.starts_with("0 48 netd-stack0 "))
                .all(|l| l.contains("no deadline: worst response"))
        );
        let page = include_str!("../../docs/levels.md");
        fn section(s: &str) -> &str {
            s.split_once("<!-- rta:start -->")
                .unwrap()
                .1
                .split_once("<!-- rta:end -->")
                .unwrap()
                .0
        }
        assert_eq!(section(page), section(&out));
        let paths = include_str!("../../docs/non-preemptible-paths.md");
        let ticks = paths
            .split_once("`TERM_B` (")
            .unwrap()
            .1
            .split_once(')')
            .unwrap()
            .0
            .replace(',', "");
        assert_eq!(ticks.parse::<u64>().unwrap(), crate::TERM_B);
    }
}
