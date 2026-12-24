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

/// The window of the kernel's limit on LPIs (kcore::gic::LpiGate).
const LPI_WINDOW_NS: u64 = kcore::gic::LPI_WINDOW_US * 1_000;
/// The cost of one LPI, from the entry of the kernel to EL0 with no switch of
/// threads. An estimate, to be measured on a Neoverse N1 (c6g.medium, image
/// with stamps, the 99.9th percentile of 100 000 LPIs and half of it on top,
/// which `netd-switch` allows up to 2.5 us, docs/levels.md).
const C_LPI_NS: u64 = 2_000;
/// The cost of closing and opening the gate once. An estimate, measured as
/// C_LPI_NS is to be.
const C_GATE_NS: u64 = 1_000;

/// The time the LPIs of one CPU take in a window of `w` ns at the limit of the
/// kernel: (ceil(w / W) + 1) * (N * C_lpi + C_gate).
fn lpi_interference(w: u64) -> Option<u64> {
    let batch = u64::from(kcore::gic::LPI_BATCH)
        .checked_mul(C_LPI_NS)?
        .checked_add(C_GATE_NS)?;
    w.div_ceil(LPI_WINDOW_NS).checked_add(1)?.checked_mul(batch)
}

#[derive(Clone, Copy, Debug)]
struct Task {
    name: &'static str,
    cpu: u8,
    level: u8,
    cost: u64,
    budget: u64,
    period: u64,
    deadline: Option<u64>,
    release: u64,
    jitter: u64,
    burst: u64,
}

fn contract(row: &Row, fields: &[String]) -> Result<Task, String> {
    let name = row.name;
    let b = row.budget.ok_or_else(|| format!("{name}: no server"))?;
    let [cost, deadline, jitter, burst, source] = fields else {
        return Err(format!(
            "{name}: expected cost, deadline, jitter, burst and source"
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
    let burst = number(burst)?;
    if b.c_ns > b.t_ns
        || cost == 0
        || cost > b.c_ns
        || deadline == Some(0)
        || jitter >= b.t_ns
        || burst > 16 * b.t_ns
        || source.trim().is_empty()
    {
        return Err(format!(
            "{name}: require 0 < cost <= budget <= period, positive deadline or none, jitter < period, burst <= 16 periods and a source"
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
        budget: b.c_ns,
        period: b.t_ns,
        deadline,
        release: jitter,
        jitter,
        burst,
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

/// What a server with a full replenishment queue holds back for the next period.
///
/// A demand of `burst` ns that comes in any window of length T (sliding, not aligned to the
/// periods of the server) as `MAX_REPLENISHMENTS` or more separate activations overfills the
/// queue of `kcore::budget::Server`: the last entry is the replenishment of the third chunk,
/// so from the fourth activation on `split` merges what was used into it at the later time
/// (`max(last.time, activation + T)`). Everything used after the first
/// `MAX_REPLENISHMENTS - 2` chunks comes back together at the last activation plus T,
/// which falls in the next window. The next period starts with `C - held` ns of foreground
/// capacity, `held` at most `burst` (the first two chunks come back on time, so the bound is exact
/// only as the chunks grow small). A burst of 0 is one activation per period, no merging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Supply {
    held: u64,
    foreground: u64,
    exhausts: bool,
}

fn supply(c: u64, burst: u64) -> Supply {
    // The break: the analysis ignores the merging, as if the queue never filled.
    let held = if cfg!(feature = "break-rta-no-merge") {
        0
    } else {
        burst
    };
    let foreground = c.saturating_sub(held);
    Supply {
        held,
        foreground,
        exhausts: burst > foreground,
    }
}

/// Work of server `j` in a window of `w` ns for a task below it. Merging only moves a
/// replenishment later and the amounts always add up to C, so a full queue gives the bound
/// of the periodic server: at most C for each T that begins in the window, J ns early.
fn interference(j: &Task, w: u64) -> Option<u64> {
    w.checked_add(j.jitter)?
        .div_ceil(j.period)
        .checked_mul(j.cost)
}

// Tindell, Burns and Wellings: finish successive jobs until the next
// release falls outside the busy period. Charge blocking once per busy period.
fn response(i: Task, tasks: &[Task], blocking: u64, lpi: bool) -> Result<u64, String> {
    let overflow = || format!("{}: response arithmetic overflow", i.name);
    let mut base = blocking.checked_add(i.cost).ok_or_else(overflow)?;
    let mut offset = 0u64;
    let mut worst = 0;
    let mut w = base;
    // A shared iteration limit bounds both the number of jobs and their solves.
    for _ in 0..10_000 {
        let mut next = base;
        if lpi {
            let taken = lpi_interference(w).ok_or_else(overflow)?;
            next = next.checked_add(taken).ok_or_else(overflow)?;
        }
        for j in tasks {
            if j.cpu != i.cpu || j.level < i.level || j.name == i.name {
                continue;
            }
            let work = interference(j, w).ok_or_else(overflow)?;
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
            .map(|&i| response(i, tasks, blocking, false))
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

/// The responses with the LPIs of each CPU at the limit of the kernel, None
/// where there is no fixed point: a server without one leaves every server it
/// delays without one too.
fn solve_lpi(mut tasks: Vec<Task>, blocking: u64, rounds: u32) -> Vec<Option<u64>> {
    let mut unbounded = vec![false; tasks.len()];
    let mut settled = false;
    for _ in 0..rounds {
        let times: Vec<_> = tasks
            .iter()
            .map(|&i| response(i, &tasks, blocking, true).ok())
            .collect();
        let mut stable = true;
        for (n, &r) in times.iter().enumerate() {
            match r {
                Some(r) => {
                    let jitter = r - tasks[n].cost;
                    stable &= jitter == tasks[n].jitter;
                    tasks[n].jitter = jitter;
                }
                None => {
                    stable &= unbounded[n];
                    unbounded[n] = true;
                }
            }
        }
        if stable {
            settled = true;
            break;
        }
    }
    // Jitters that still grow prove no response.
    if !settled {
        return vec![None; tasks.len()];
    }
    tasks
        .iter()
        .map(|&i| {
            let delayed = tasks
                .iter()
                .enumerate()
                .any(|(n, j)| unbounded[n] && j.cpu == i.cpu && j.level >= i.level);
            if delayed {
                None
            } else {
                response(i, &tasks, blocking, true).ok()
            }
        })
        .collect()
}

/// The cell of a response at the limit of LPIs, with the verdict against `d`.
fn lpi_cell(deadline: Option<u64>, r: Option<u64>) -> String {
    match (r, deadline) {
        (None, _) => "unbounded".into(),
        (Some(r), Some(d)) if r > d => format!("{r} miss"),
        (Some(r), _) => r.to_string(),
    }
}

/// The burst column of the report: the burst, the foreground left and the result.
fn burst_result(i: &Task) -> (String, &'static str) {
    if i.burst == 0 {
        return ("-".into(), "-");
    }
    let s = supply(i.budget, i.burst);
    (
        s.foreground.to_string(),
        match (s.exhausts, i.deadline) {
            (false, _) => "within budget",
            (true, None) => "exhausts",
            (true, Some(_)) => "exhausts, R and D hold only within C",
        },
    )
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
        "Conditional server responses, ns. Two CPUs, B = {BLOCK_NS} ns. No loans or cache costs. R leaves every interrupt out; the last column adds the LPIs of each CPU at the kernel's limit (C_lpi = {C_LPI_NS} ns and C_gate = {C_GATE_NS} ns, estimates). It bounds no time on two CPUs: it leaves out the waits of LPIs for OBJ, the switches of drivers they cause and the delay of an LPI the gate holds.\n"
    );
    let mut worst = BTreeMap::<_, u64>::new();
    // None: no fixed point in some image set.
    let mut worst_lpi = BTreeMap::<&str, Option<u64>>::new();
    for (names, images) in sets {
        writeln!(out, "\nImages: {}", images.join(", ")).unwrap();
        if names.is_empty() {
            out.push_str("No contracted servers.\n");
            continue;
        }
        let mut tasks: Vec<_> = names.iter().map(|n| contracts[n]).collect();
        tasks.sort_by_key(|t| (t.cpu, std::cmp::Reverse(t.level)));
        let flooded = solve_lpi(tasks.clone(), BLOCK_NS, 10_000);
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
        out.push_str("CPU level role C T J R D slack verdict, then B foreground-with-full-queue burst-result, then R with LPIs at the limit (ns)\n");
        for ((i, r), lpi) in tasks.iter().zip(times).zip(flooded) {
            worst_lpi
                .entry(i.name)
                .and_modify(|w| *w = w.zip(lpi).map(|(a, b)| a.max(b)))
                .or_insert(lpi);
            let maximum = worst.entry(i.name).or_default();
            *maximum = (*maximum).max(r);
            let (d, slack, result) = verdict(i.deadline, r);
            let status = if i.deadline.is_none() {
                format!("no deadline: worst response {r}")
            } else {
                result.to_owned()
            };
            let (foreground, burst) = burst_result(i);
            writeln!(
                out,
                "{} {} {} {} {} {} {r} {d} {slack} {status} | {} {foreground} {burst} | {}",
                i.cpu,
                i.level,
                i.name,
                i.cost,
                i.period,
                i.jitter,
                i.burst,
                lpi_cell(i.deadline, lpi)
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
        "| Role | CPU | R (ns) | D (ns) | Slack (ns) | Result | Burst (ns) | Foreground (ns) | Burst result | R, LPI at the limit (ns) |\n|---|---:|---:|---:|---:|---|---:|---:|---|---:|\n",
    );
    for (&name, task) in &contracts {
        let r = worst
            .get(name)
            .ok_or_else(|| format!("no image for {name}"))?;
        let (d, slack, result) = verdict(task.deadline, *r);
        let (foreground, burst) = burst_result(task);
        writeln!(
            out,
            "| `{name}` | {} | {r} | {d} | {slack} | {result} | {} | {foreground} | {burst} | {} |",
            task.cpu,
            task.burst,
            lpi_cell(task.deadline, worst_lpi[name])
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
            budget: cost,
            period,
            cpu: 0,
            deadline: None,
            release: 0,
            jitter: 0,
            burst: 0,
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
            assert_eq!(set.map(|i| response(i, &set, 0, false).unwrap()), expected);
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
        assert_eq!(response(target, &[hp, target, other], 1, false), Ok(7));
        hp.jitter = 1;
        assert_eq!(response(target, &[hp, target, other], 1, false), Ok(8));
        assert!(response(target, &[], u64::MAX, false).is_err());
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
        let long = ["budget", "2000000", "0", "0", "test"].map(String::from);
        assert_eq!(
            contract(&levels::NETD_STACK0, &long).unwrap().deadline,
            Some(2_000_000)
        );
    }

    #[test]
    fn lpis_at_the_limit_add_their_batches() {
        let batch = 16 * C_LPI_NS + C_GATE_NS;
        assert_eq!(lpi_interference(1), Some(2 * batch));
        assert_eq!(lpi_interference(LPI_WINDOW_NS), Some(2 * batch));
        assert_eq!(lpi_interference(LPI_WINDOW_NS + 1), Some(3 * batch));
        // 33 us of LPIs in 250 us leave a server of 10 us in 100 ms a bound,
        // and one of 300 ms of work in 320 ms none.
        let light = task("light", 1, 10_000, 100_000_000);
        let heavy = task("heavy", 1, 300_000_000, 320_000_000);
        assert!(solve_lpi(vec![light], 0, 100)[0].is_some_and(|r| r > 10_000));
        assert_eq!(solve_lpi(vec![heavy], 0, 100), [None]);
    }

    #[test]
    fn jitter_that_has_not_settled_bounds_no_response() {
        // The first round moves the jitter from 0, so one round settles nothing.
        let one = task("one", 1, 10_000, 100_000_000);
        assert_eq!(solve_lpi(vec![one], 0, 1), [None]);
        assert!(solve_lpi(vec![one], 0, 2)[0].is_some());
    }

    #[test]
    fn invalid_server_or_contract_is_rejected() {
        let mut row = levels::NETD_SWITCH;
        let b = row.budget.as_mut().unwrap();
        b.c_ns = b.t_ns + 1;
        let fields = ["budget", "none", "0", "0", "test"].map(String::from);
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

    /// The kernel's own server (`kcore::budget::Server`) as the highest level on its CPU, with
    /// demand that arrives as `(activation, chunk)` pairs in time order. A chunk that finds
    /// the budget gone waits for the head replenishment. Returns the server, the foreground
    /// runs `(start, end)` and the longest wait of a chunk from activation to completion.
    fn run_server(
        c: u64,
        t: u64,
        demand: &[(u64, u64)],
    ) -> (kcore::budget::Server, Vec<(u64, u64)>, u64) {
        let mut s = kcore::budget::Server::new(c, t, 1, 0);
        let (mut now, mut runs, mut worst) = (0, vec![], 0);
        for &(at, chunk) in demand {
            now = now.max(at);
            let mut need = chunk;
            while need > 0 {
                s.unblock(now);
                if s.capacity(now) == 0 {
                    now = now.max(s.queue()[0].time);
                    s.replenish(now);
                    if s.capacity(now) == 0 {
                        now += 1;
                        continue;
                    }
                }
                s.run(now);
                let take = s.capacity(now).min(need);
                runs.push((now, now + take));
                now += take;
                need -= take;
                s.stop(now, true, false);
            }
            worst = worst.max(now - at);
        }
        (s, runs, worst)
    }

    /// `periods` periods, each with `burst` ns as `n` equal chunks from its start to its end.
    fn spread(t: u64, burst: u64, n: u64, periods: u64) -> Vec<(u64, u64)> {
        let chunk = burst / n;
        (0..periods)
            .flat_map(|k| (0..n).map(move |i| (k * t + i * (t - chunk - 1) / (n - 1), chunk)))
            .collect()
    }

    const T: u64 = 1_000_000;
    const C: u64 = 400_000;

    /// The most demand in any window of `t` ns that starts at an activation.
    fn sliding_max(demand: &[(u64, u64)], t: u64) -> u64 {
        let (mut lo, mut sum, mut best) = (0, 0, 0);
        for (hi, &(at, chunk)) in demand.iter().enumerate() {
            sum += chunk;
            while demand[lo].0 + t <= at {
                sum -= demand[lo].1;
                lo += 1;
            }
            let _ = hi;
            best = best.max(sum);
        }
        best
    }

    /// B is the most in any window of T. Bursts of C/2 late in one period and early in the
    /// next hold C in a window of T although each aligned period holds only C/2.
    #[test]
    fn bursts_straddling_a_period_boundary_exhaust() {
        let mut demand = vec![];
        for k in 0..300u64 {
            // Even periods: the last 200 us. Odd periods: the first 200 us.
            let start = if k % 2 == 0 {
                k * T + T - 200_000
            } else {
                k * T
            };
            demand.extend((0..32).map(|i| (start + i * 6_250, 6_250)));
        }
        let aligned = (0..300u64)
            .map(|k| {
                demand
                    .iter()
                    .filter(|d| d.0 / T == k)
                    .map(|d| d.1)
                    .sum::<u64>()
            })
            .max()
            .unwrap();
        assert_eq!(aligned, C / 2);
        assert!(
            !supply(C, aligned).exhausts,
            "the aligned B alone predicts nothing"
        );
        let sliding = sliding_max(&demand, T);
        assert!(sliding > C / 2);
        assert!(supply(C, sliding).exhausts);
        let (s, _, _) = run_server(C, T, &demand);
        assert!(s.overruns() > 50, "{}", s.overruns());
    }

    #[test]
    fn supply_formula() {
        let s = supply(C, 273_000);
        assert_eq!((s.held, s.foreground, s.exhausts), (273_000, 127_000, true));
        assert!(!supply(C, 200_000).exhausts);
        assert!(supply(C, 200_001).exhausts);
        assert!(supply(C, 500_000).exhausts);
        assert!(!supply(C, 0).exhausts);
        assert_eq!(supply(C, 500_000).foreground, 0);
    }

    #[test]
    fn the_kernel_never_exhausts_when_twice_the_burst_fits() {
        // The analysis says no exhaustion for 2B <= C, however finely the burst is cut.
        for pct in [10, 25, 40, 50] {
            let burst = C * pct / 100;
            assert!(!supply(C, burst).exhausts);
            for n in [5, 6, 8, 16, 32, 64, 128] {
                let (s, _, _) = run_server(C, T, &spread(T, burst, n, 300));
                assert_eq!(s.overruns(), 0, "burst {pct}% in {n} chunks");
            }
        }
    }

    #[test]
    fn the_kernel_exhausts_above_half_in_fine_chunks() {
        // 60% of C, 32 chunks: the merged entry holds the burst into the next period.
        let burst = C * 60 / 100;
        assert!(supply(C, burst).exhausts);
        let (s, _, worst) = run_server(C, T, &spread(T, burst, 32, 300));
        assert!(s.overruns() > 100);
        assert!(worst < T, "waits stay under one period here: {worst}");
        // Too few chunks to fill the queue: the same burst never exhausts. The analysis
        // stays safe, it only says "exhausts", an upper bound.
        let (s, _, _) = run_server(C, T, &spread(T, burst, 5, 300));
        assert_eq!(s.overruns(), 0);
    }

    /// The switch of #969: mean demand 220 us in each ms (22 %, below C/T = 40 %) in groups
    /// of eight passes of 6.4 us at pseudo-random times. The budget is gone in many periods.
    #[test]
    fn switch_969_mean_below_budget_still_exhausts() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        let mut demand = vec![];
        let periods = 2_000;
        for k in 0..periods {
            // Four to five groups of eight passes in this period.
            for _ in 0..(4 + next(2)) {
                let start = k * T + next(T - 60_000);
                for i in 0..8 {
                    demand.push((start + i * 6_400, 6_400));
                }
            }
        }
        demand.sort_unstable();
        let total: u64 = demand.iter().map(|d| d.1).sum();
        let mean = total / periods;
        assert!(mean < C && (200_000..260_000).contains(&mean), "{mean}");
        let (s, _, _) = run_server(C, T, &demand);
        assert!(s.overruns() as u64 > periods / 10, "{}", s.overruns());
        // The shipped contract predicts it from the burst it declares.
        let text = include_str!("../../docs/contracts.toml");
        let task = contracts(text).unwrap()[levels::NETD_SWITCH.name];
        let sup = supply(task.budget, task.burst);
        assert!(task.burst * 2 > C);
        assert!(
            sup.exhausts,
            "mean {mean} < C but the burst exhausts the budget"
        );
        assert_eq!(
            burst_result(&task).1,
            "exhausts, R and D hold only within C"
        );
        // The step 6 demand (66 us per ms) fits twice in the budget.
        assert!(!supply(C, 66_000).exhausts);
    }

    #[test]
    fn full_queue_interference_stays_periodic() {
        // Foreground work of a server in any window of w ns: at most ceil(w / T) * C (J = 0
        // at the top level), also when the queue is full and entries merge.
        for (burst, n) in [(150_000, 8), (240_000, 32), (300_000, 8), (400_000, 64)] {
            let (_, runs, _) = run_server(C, T, &spread(T, burst, n, 200));
            let server = Task {
                jitter: 0,
                cost: C,
                budget: C,
                period: T,
                ..task("s", 1, C, T)
            };
            for w in [T / 10, T / 2, T, 3 * T / 2, 2 * T, 5 * T] {
                let bound = interference(&server, w).unwrap();
                let mut prefix = vec![0u64];
                for &(a, b) in &runs {
                    prefix.push(prefix.last().unwrap() + (b - a));
                }
                let mut worst = 0;
                for (lo, &(s0, _)) in runs.iter().enumerate() {
                    let end = s0 + w;
                    let hi = runs.partition_point(|&(a, _)| a < end);
                    let over = runs[hi - 1].1.saturating_sub(end);
                    worst = worst.max(prefix[hi] - prefix[lo] - over);
                }
                assert!(
                    worst <= bound,
                    "burst {burst} n {n} w {w}: {worst} > {bound}"
                );
            }
        }
    }

    #[test]
    fn burst_field_is_validated() {
        let text = include_str!("../../docs/contracts.toml");
        assert!(contracts(&text.replace("\"273000\"", "\"16000001\"")).is_err());
        assert!(contracts(&text.replace("\"273000\", ", "")).is_err());
    }
}
