// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Conditional response times for the foreground work of sporadic servers.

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
    deadline: u64,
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
    let deadline = if deadline == "period" {
        b.t_ns
    } else {
        number(deadline)?
    };
    let jitter = number(jitter)?;
    if b.c_ns > b.t_ns
        || cost == 0
        || cost > b.c_ns
        || deadline == 0
        || deadline > b.t_ns
        || jitter >= b.t_ns
        || source.trim().is_empty()
    {
        return Err(format!(
            "{name}: require 0 < cost <= budget <= period, 0 < deadline <= period, jitter < period and a source"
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

// Include ties as if every peer could run ahead of the target. Return the
// fixed point even for a missed deadline so the report can show its deficit.
fn response(i: Task, tasks: &[Task], blocking: u64) -> Result<u64, String> {
    let overflow = || format!("{}: response arithmetic overflow", i.name);
    let base = i.cost.checked_add(blocking).ok_or_else(overflow)?;
    let mut w = base;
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
        if next == w {
            return w.checked_add(i.jitter).ok_or_else(overflow);
        }
        w = next;
    }
    Err(format!("{}: no fixed point in 10000 iterations", i.name))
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
        out.push_str("CPU level role C T J R D slack verdict\n");
        for &i in &tasks {
            let r = response(i, &tasks, BLOCK_NS)?;
            let maximum = worst.entry(i.name).or_default();
            *maximum = (*maximum).max(r);
            let slack = i128::from(i.deadline) - i128::from(r);
            let verdict = if slack < 0 { "miss" } else { "meets" };
            writeln!(
                out,
                "{} {} {} {} {} {} {r} {} {slack} {verdict}",
                i.cpu, i.level, i.name, i.cost, i.period, i.jitter, i.deadline
            )
            .unwrap();
        }
    }
    out.push_str("\nUnbounded here (no server contract):\n");
    for row in levels::TABLE
        .iter()
        .filter(|r| r.budget.is_none() && r.level != 0)
    {
        writeln!(out, "{} level {}", row.name, row.level).unwrap();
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
        let slack = i128::from(task.deadline) - i128::from(*r);
        let verdict = if slack < 0 { "miss" } else { "meets" };
        writeln!(
            out,
            "| `{name}` | {} | {r} | {} | {slack} | {verdict} |",
            task.cpu, task.deadline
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
            deadline: period,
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
        target.jitter = 2;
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
    fn invalid_server_or_contract_is_rejected() {
        let mut row = levels::NETD_SWITCH;
        let b = row.budget.as_mut().unwrap();
        b.c_ns = b.t_ns + 1;
        let fields = ["budget", "period", "0", "test"].map(String::from);
        assert!(contract(&row, &fields).is_err());
        let text = include_str!("../../docs/contracts.toml");
        assert!(contracts(&text.replace("\"400000\"", "\"1000001\"")).is_err());
    }

    #[test]
    fn every_image_converges_and_the_page_tracks_the_maxima() {
        let out = report(include_str!("../../docs/contracts.toml")).unwrap();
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
