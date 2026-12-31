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
/// The one entry a timer that fired and was then disarmed can cost: the line
/// reaches the CPU after the disarm, and the kernel gives it its EOI and nothing
/// else (docs/wcet.md). The model charges no timer interrupt, so this entry has
/// a term of its own, the figure of an interrupt with nothing to serve. An
/// estimate, and an allowance for one entry that bounds nothing: each deadline
/// that passes on the CPU in the busy period can leave one behind, and the
/// ordinary entry of each deadline is left out as well. The term for them is
/// missing (#1820). The threshold for C_LPI_NS (docs/levels.md) rests on this
/// one entry.
const C_SPURIOUS_NS: u64 = CMD_SGI_NS;
/// What a response pays once in a busy period: the blocking, and the spurious
/// entry that the kernel's section can leave behind it.
const BLOCKING_NS: u64 = BLOCK_NS + C_SPURIOUS_NS;
/// The longest portion of the firing of a level of timers, with interrupts masked: the limit of
/// the row `fire` of the timer portions (`wake_rows`).
const FIRE_NS: u64 = crate::wake_rows::TIMER_FIRE_MAX * TICK_NS;
/// The queue of a budget that `init` makes: `budget_create` with no limit gets the most.
const QUEUE_LIMIT: u8 = kcore::budget::MAX_REPLENISHMENTS as u8;

/// The window of the kernel's limit on LPIs (kcore::gic::LpiGate).
const LPI_WINDOW_NS: u64 = kcore::gic::LPI_WINDOW_US * 1_000;
/// The cost of one LPI, from the entry of the kernel to EL0 with no switch of
/// threads. An estimate, to be measured on a Neoverse N1 (c6g.medium, image
/// with stamps, the 99.9th percentile of 100 000 LPIs and half of it on top).
/// Up to 2.4 us `netd-switch` still gets its budget within its period with the
/// LPIs at the limit (docs/levels.md).
const C_LPI_NS: u64 = 2_000;
/// The cost of closing and opening the gate once. An estimate, measured as
/// C_LPI_NS is to be.
const C_GATE_NS: u64 = 1_000;

/// The CPUs of the model. An image of one CPU gets no command from another, so
/// for it the term of the commands only adds to the bound.
const CPUS: u64 = 2;
/// The longest hold of `OBJ`.
const HOLD_NS: u64 = crate::OBJ_HOLD_MAX * TICK_NS;
/// The interrupt of a command, from the entry of the kernel to the way out with
/// nothing to serve. An estimate.
const CMD_SGI_NS: u64 = 8_000;
/// The wait of a section for the copies of the messages of the threads it
/// wakes, up to 8 of 960 bytes. An estimate.
const CMD_COPY_NS: u64 = 8_000;
/// One wake from another CPU: its interrupt and its command. An estimate; a
/// wake that arms the event of a budget is not measured.
const C_WAKE_NS: u64 = 16_000;
/// One section of the ordinary commands, which a server at the services' levels
/// takes once in a window (`kcore::cmdgate`): its entry, the copies and its
/// hold of `OBJ`. The waits of the commands for `OBJ` behind the other CPU are
/// left out, as those of the LPIs are, so with commands the figures bound no
/// time on two CPUs.
const C_SECTION_NS: u64 = CMD_SGI_NS + CMD_COPY_NS + HOLD_NS;

/// What the wake of a job of `i` from another CPU costs it.
fn own_wake(i: &Task) -> u64 {
    if !i.remote || cfg!(feature = "break-rta-no-commands") {
        return 0;
    }
    C_WAKE_NS
}

/// The time the commands of the other CPUs take from `i` in a window of `w` ns,
/// its own wakes aside. The wakes of every urgent server of the CPU are served
/// on arrival, at any level, late by B at most. At the services' levels the
/// ordinary commands take a section in each window of the kernel, and each
/// other CPU one interrupt each time the mark of this CPU comes down.
fn command_interference(i: &Task, tasks: &[Task], w: u64) -> Option<u64> {
    if !i.remote || cfg!(feature = "break-rta-no-commands") {
        return Some(0);
    }
    let mut total = 0u64;
    for k in tasks {
        if k.cpu != i.cpu || k.name == i.name || !k.urgent {
            continue;
        }
        // The break: the servers below are taken to wake without cost.
        if cfg!(feature = "break-rta-commands-above") && k.level < i.level {
            continue;
        }
        let wakes = w
            .checked_add(k.release)?
            .checked_add(BLOCK_NS)?
            .div_ceil(k.period);
        total = total.checked_add(wakes.checked_mul(C_WAKE_NS)?)?;
    }
    if i.level >= kcore::cmdgate::URGENT_CEILING {
        let windows = w / kcore::cmdgate::WINDOW_NS;
        let sections = windows.checked_add(1)?.checked_mul(C_SECTION_NS)?;
        let interrupts = windows
            .checked_add(2)?
            .checked_mul((CPUS - 1) * CMD_SGI_NS)?;
        total = total.checked_add(sections)?.checked_add(interrupts)?;
    }
    Some(total)
}

/// The time the LPIs of one CPU take in a window of `w` ns at the limit of the
/// kernel: (ceil(w / W) + 1) * (N * C_lpi + C_gate).
fn lpi_interference(w: u64) -> Option<u64> {
    lpi_interference_at(w, C_LPI_NS)
}

/// The same with `c_lpi` ns for each LPI.
fn lpi_interference_at(w: u64, c_lpi: u64) -> Option<u64> {
    let batch = u64::from(kcore::gic::LPI_BATCH)
        .checked_mul(c_lpi)?
        .checked_add(C_GATE_NS)?;
    w.div_ceil(LPI_WINDOW_NS).checked_add(1)?.checked_mul(batch)
}

#[derive(Clone, Copy, Debug)]
struct Task {
    name: &'static str,
    cpu: u8,
    level: u8,
    /// The highest level the thread interferes with.
    reach: u8,
    cost: u64,
    budget: u64,
    period: u64,
    deadline: Option<u64>,
    release: u64,
    jitter: u64,
    burst: u64,
    evidence: Evidence,
    /// The most replenishments the server's queue holds.
    limit: u8,
    /// The timers without a budget that stand at the level of the server.
    timers: u64,
    /// The commands of other CPUs count against the server.
    remote: bool,
    /// The ceiling of its process is at the services' levels or above, so its
    /// commands are served on arrival (`init`'s record, as `cmd::flush`).
    urgent: bool,
}

/// What stands behind the burst of a contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evidence {
    /// A demand the scenario declares.
    Declared,
    /// A measured mean: the real maximum of a window is at least this.
    Mean,
    /// The demand comes as more than one activation and no figure is measured.
    Unmeasured,
    /// Nothing caps the demand: no figure of a window bounds it.
    Uncapped,
}

impl Evidence {
    /// Whether the analysis has a burst to compute a response with.
    fn has_burst(self) -> bool {
        !matches!(self, Evidence::Unmeasured | Evidence::Uncapped)
    }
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
    let (burst, evidence) = if burst == "unmeasured" {
        (0, Evidence::Unmeasured)
    } else if burst == "uncapped" {
        (0, Evidence::Uncapped)
    } else if let Some(mean) = burst.strip_suffix(" mean") {
        (number(mean)?, Evidence::Mean)
    } else {
        (number(burst)?, Evidence::Declared)
    };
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
    // `cwrelay` is a POSIX program with the layer's locks: while it holds one it stands at its
    // ceiling, so it interferes with the levels up to there.
    let reach = if row.name == levels::CWRELAY.name {
        row.ceiling
    } else {
        level
    };
    let timers = plain_timers(name);
    if burst > 0 && timers.is_none() {
        return Err(format!("{name}: the timers of its level are not counted"));
    }
    Ok(Task {
        timers: timers.unwrap_or(0),
        name,
        cpu: b.cpu,
        level,
        reach,
        cost,
        budget: b.c_ns,
        period: b.t_ns,
        deadline,
        release: jitter,
        jitter,
        burst,
        evidence,
        limit: QUEUE_LIMIT,
        remote: true,
        urgent: false,
    })
}

/// The most timers without a budget at the level of a server, counted in its code, for the rows
/// that declare a burst: the switch of `netd` has the alarm of its thread
/// (`services/netd/src/ena_switch.rs`, `gem_switch.rs`) and the sweep of its tables
/// (`make_switch_tables`).
fn plain_timers(name: &str) -> Option<u64> {
    matches!(
        name,
        "netd-switch" | "netd-switch-frame" | "netd-switch-vpn"
    )
    .then_some(2)
}

/// The most portions of firing until the replenishment of a server is served, with `timers`
/// plain timers due at its level before it and no other budget at the level. A portion holds
/// `FIRE_PORTION` units, a plain timer takes one of them and a replenishment `LIFT_WEIGHT`,
/// which is not split.
fn portions(timers: u64) -> u64 {
    (timers + kcore::timer::LIFT_WEIGHT as u64 - 1) / kcore::timer::FIRE_PORTION as u64 + 1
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
///
/// With a queue limit of 3 or 4 a chunk returns within 2T of its activation, so `2 * burst <= c`
/// leaves the server capacity whenever it has work. With a limit of 1 or 2 that does not hold, and
/// any burst counts as one that `exhausts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Supply {
    held: u64,
    foreground: u64,
    exhausts: bool,
}

fn supply(c: u64, burst: u64, limit: u8) -> Supply {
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
        exhausts: burst > foreground || (limit < 3 && burst > 0),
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

/// The least `w` with `w = base + interference of the servers at the level of `i` and above`,
/// from `start`, which is not above the answer. `lpi` adds the LPIs of the CPU at the limit.
fn settle(i: Task, tasks: &[Task], base: u64, start: u64, lpi: bool) -> Result<u64, String> {
    let overflow = || format!("{}: response arithmetic overflow", i.name);
    let mut w = start;
    for _ in 0..10_000 {
        let commands = command_interference(&i, tasks, w).ok_or_else(overflow)?;
        let mut next = base.checked_add(commands).ok_or_else(overflow)?;
        if lpi {
            let taken = lpi_interference(w).ok_or_else(overflow)?;
            next = next.checked_add(taken).ok_or_else(overflow)?;
        }
        for j in tasks {
            if j.cpu != i.cpu || j.reach < i.level || j.name == i.name {
                continue;
            }
            let work = interference(j, w).ok_or_else(overflow)?;
            next = next.checked_add(work).ok_or_else(overflow)?;
        }
        if next == w {
            return Ok(w);
        }
        w = next;
    }
    Err(format!("{}: no fixed point in 10000 iterations", i.name))
}

/// How late the replenishment event of `i` can be served: the portions of firing at its level up
/// to its own, each at most `FIRE_NS`. The portions are counted for one budget at the level.
fn event_lag(i: Task, tasks: &[Task]) -> Result<u64, String> {
    if tasks
        .iter()
        .any(|j| j.cpu == i.cpu && j.level == i.level && j.name != i.name)
    {
        return Err(format!("{}: another budget stands at its level", i.name));
    }
    // The break: the event is served the moment it is due.
    if cfg!(feature = "break-rta-late-event") {
        return Ok(0);
    }
    Ok(portions(i.timers) * FIRE_NS)
}

/// The response of a unit of work of a server whose burst can exhaust its budget, from the
/// moment the work is ready: E + T + n * P + L(B), where n * P is `event_lag` and L(v) is the time the levels at and above the
/// server need to let it run v ns, blocking included.
///
/// `kcore::budget::Server` never holds a replenishment later than T from now. A thread that does
/// not block while it has ready work splits no chunk, so from the start x of a busy interval
/// every ns of budget that it has not used since is due at x + T. A burst of B <= C is then done
/// by x + T + L(B), whether the thread waits at its low level or runs there, and later arrivals
/// of the busy interval wait no longer when L(C) <= T. There is no bound (None) for B > C,
/// since the thread is promised C in each T only, nor for a server that L(C) > T keeps from its
/// budget. The derivation is the section on bursts in docs/levels.md.
fn burst_bound(i: Task, tasks: &[Task], blocking: u64, lpi: bool) -> Result<Option<u64>, String> {
    lagged_bound(i, tasks, blocking, event_lag(i, tasks)?, lpi)
}

/// `burst_bound` with a replenishment event served up to `lag` late.
fn lagged_bound(
    i: Task,
    tasks: &[Task],
    blocking: u64,
    lag: u64,
    lpi: bool,
) -> Result<Option<u64>, String> {
    let overflow = || format!("{}: response arithmetic overflow", i.name);
    if i.burst > i.budget {
        return Ok(None);
    }
    let run = |v: u64| {
        let base = blocking.checked_add(v).ok_or_else(overflow)?;
        // A busy period that never closes is a server with no bound.
        settle(i, tasks, base, base, lpi)
    };
    if run(i.budget)? > i.period {
        return Ok(None);
    }
    // The break: the wait of a periodic server, whose budget was used just before, T - C. A
    // replenishment can be due a whole period away after the merge of a full queue.
    let wait = if cfg!(feature = "break-rta-exhaust-bound") {
        i.period - i.budget
    } else {
        i.period
    };
    let response = i
        .release
        .checked_add(wait)
        .and_then(|r| r.checked_add(lag))
        .and_then(|r| r.checked_add(run(i.burst).ok()?))
        .ok_or_else(overflow)?;
    Ok(Some(response))
}

/// The response the report gives a server: the periodic one while its demand fits its budget,
/// else the bound of its burst, or none.
fn reported(
    i: Task,
    tasks: &[Task],
    periodic: u64,
    blocking: u64,
    lpi: bool,
) -> Result<Option<u64>, String> {
    // A burst is several activations, and no contract counts their wakes from
    // another CPU.
    if !i.evidence.has_burst() || (i.remote && i.burst > 0) {
        Ok(None)
    } else if i.burst > 0 && supply(i.budget, i.burst, i.limit).exhausts {
        burst_bound(i, tasks, blocking, lpi)
    } else {
        Ok(Some(periodic))
    }
}

// Tindell, Burns and Wellings: finish successive jobs until the next
// release falls outside the busy period. Charge blocking once per busy period.
fn response(i: Task, tasks: &[Task], blocking: u64, lpi: bool) -> Result<u64, String> {
    let overflow = || format!("{}: response arithmetic overflow", i.name);
    let job = i.cost.checked_add(own_wake(&i)).ok_or_else(overflow)?;
    let mut base = blocking.checked_add(job).ok_or_else(overflow)?;
    let mut offset = 0u64;
    let mut worst = 0;
    let mut w = base;
    // Each job of the busy period has its own solve.
    for _ in 0..10_000 {
        w = settle(i, tasks, base, w, lpi)?;
        let completion = w.checked_add(i.release).ok_or_else(overflow)?;
        let delay = completion.checked_sub(offset).ok_or_else(overflow)?;
        worst = worst.max(delay);
        if delay <= i.period {
            return Ok(worst);
        }
        offset = offset.checked_add(i.period).ok_or_else(overflow)?;
        base = base.checked_add(job).ok_or_else(overflow)?;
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
        if let Some((i, _)) = tasks
            .iter()
            .zip(&times)
            .find(|&(_, &r)| r > RESPONSE_LIMIT_NS)
        {
            return Err(format!("{}: no response within 10 s", i.name));
        }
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

/// A response past this is taken as no bound: jitters that feed each other can
/// grow for thousands of rounds before they are seen to have no fixed point.
const RESPONSE_LIMIT_NS: u64 = 10_000_000_000;

/// The responses with the LPIs of each CPU at the limit of the kernel, None
/// where there is no fixed point: a server without one leaves every server it
/// delays without one too.
fn solve_lpi(mut tasks: Vec<Task>, blocking: u64, rounds: u32) -> Vec<Option<u64>> {
    let mut unbounded = vec![false; tasks.len()];
    let mut settled = false;
    for _ in 0..rounds {
        let times: Vec<_> = tasks
            .iter()
            .map(|&i| {
                let r = response(i, &tasks, blocking, true).ok();
                r.filter(|&r| r <= RESPONSE_LIMIT_NS)
            })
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
                return None;
            }
            let periodic = response(i, &tasks, blocking, true).ok()?;
            reported(i, &tasks, periodic, blocking, true).ok()?
        })
        .collect()
}

/// The cell of a response at the limit of LPIs, with the verdict against `d`.
fn lpi_cell(i: &Task, r: Option<u64>) -> String {
    if !i.evidence.has_burst() {
        return "-".into();
    }
    match (r, i.deadline) {
        (None, _) => "unbounded".into(),
        (Some(r), Some(d)) if r > d => format!("{r} miss"),
        (Some(r), _) => r.to_string(),
    }
}

/// The burst cell, the foreground cell and the result.
fn burst_result(i: &Task, r: Option<u64>) -> (String, String, &'static str) {
    if i.evidence == Evidence::Unmeasured {
        return ("unmeasured".into(), "-".into(), "burst not measured");
    }
    if i.evidence == Evidence::Uncapped {
        return (
            "uncapped".into(),
            "-".into(),
            "nothing caps the demand of the wire",
        );
    }
    if i.burst == 0 {
        return ("0".into(), "-".into(), "-");
    }
    let s = supply(i.budget, i.burst, i.limit);
    let mean = i.evidence == Evidence::Mean;
    let cell = if mean {
        format!("{} (mean)", i.burst)
    } else {
        i.burst.to_string()
    };
    let result = match (s.exhausts, r) {
        (false, _) if mean => "within budget, conditional on B, a measured mean",
        (false, _) => "within budget",
        (true, Some(_)) if mean => "exhausts, R is conditional on B, a measured mean",
        (true, Some(_)) => "exhausts, R is the burst bound",
        (true, None) => "exhausts, no bound",
    };
    (cell, s.foreground.to_string(), result)
}

/// The R, D, slack and verdict cells.
fn verdict(deadline: Option<u64>, r: Option<u64>) -> (String, String, String, &'static str) {
    let d = deadline.map_or("-".into(), |d| d.to_string());
    let Some(r) = r else {
        return ("-".into(), d, "-".into(), "no bound");
    };
    let (slack, result) = match deadline {
        Some(limit) => (
            (i128::from(limit) - i128::from(r)).to_string(),
            if r > limit { "miss" } else { "meets" },
        ),
        None => ("-".into(), "no deadline"),
    };
    (r.to_string(), d, slack, result)
}

// Service records name budgets locally. In particular, layerd's "work"
// belongs to its hasher, and the NVMe service also runs under the name blk.
fn service_set(records: &[Record]) -> Result<Vec<(&'static str, bool)>, String> {
    let mut names = BTreeMap::new();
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
                // The USB service takes the name `input`; the row of that name
                // is the Virtio driver's.
                ("input", "serve") => "usb-input",
                (name, "serve") => name,
                (_, "wake") => levels::WAKE_LATENCY.name,
                ("gpio", "band") => levels::GPIO_BAND.name,
                ("ctl-loop", "band") => levels::CTL_LOOP.name,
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
                    let vpn = format!("{normal}-vpn");
                    levels::TABLE
                        .iter()
                        .find(|row| {
                            [&normal, &frame, &vpn].iter().any(|n| row.name == **n)
                                && row.budget == Some(budget)
                        })
                        .ok_or_else(|| format!("unknown network budget {b:?}"))?
                        .name
                }
                _ => return Err(format!("unknown budget {}/{}", r.name, b.name)),
            };
            let urgent = r.ceiling >= kcore::cmdgate::URGENT_CEILING;
            if u64::from(b.cpu) >= CPUS {
                return Err(format!(
                    "{role}: a server on CPU {} and a model of {CPUS} CPUs",
                    b.cpu
                ));
            }
            if levels::find(role).and_then(|row| row.budget) != Some(budget)
                || names.insert(role, urgent).is_some()
            {
                return Err(format!("{}: duplicate or inconsistent budget {b:?}", role));
            }
        }
    }
    Ok(names.into_iter().collect())
}

/// The servers of the image of the wake-up latency measurement, with the budget of the thread in
/// the band above the switch. The image is no part of the maxima: the measurement runs alone.
fn band(contracts: &BTreeMap<&'static str, Task>) -> Result<String, String> {
    let mut tasks: Vec<_> = service_set(table::aws::TABLE_WAKE)?
        .into_iter()
        .map(|(n, urgent)| Task {
            urgent,
            ..contracts[n]
        })
        .collect();
    tasks.sort_by_key(|t| (t.cpu, std::cmp::Reverse(t.level)));
    let mut out = "\nImage of the wake-up latency (a thread in the band), left out of the maxima: CPU level role C T R (ns)\n".to_owned();
    match solve(&mut tasks, BLOCKING_NS) {
        Ok(times) => {
            for (i, r) in tasks.iter().zip(times) {
                let said = match (i.evidence.has_burst(), i.deadline) {
                    (true, _) => r.to_string(),
                    (false, Some(d)) => {
                        format!("no bound; {r} if it wakes once a period, with D = {d}")
                    }
                    (false, None) => format!("no bound; {r} if it wakes once a period"),
                };
                writeln!(
                    out,
                    "wake image: {} {} {} {} {} {said}",
                    i.cpu, i.level, i.name, i.cost, i.period
                )
                .unwrap();
            }
        }
        Err(why) => writeln!(out, "no bound: {why}").unwrap(),
    }
    Ok(out)
}

pub(crate) fn report(text: &str) -> Result<String, String> {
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
        ("aws-vpn", table::aws::VPN_TABLE),
        ("qemu-layered", table::aws::QEMU_TABLE_LAYERED),
    ] {
        sets.entry(service_set(records)?)
            .or_default()
            .push(label.into());
    }
    let mut out = format!(
        "Conditional server responses, ns. Two CPUs, B = {BLOCK_NS} ns. No loans or cache costs. R adds the wakes and the commands of the other CPU (C_wake = {C_WAKE_NS} ns a wake, C_section = {C_SECTION_NS} ns a window, estimates) without their waits for OBJ, and adds once C_spurious = {C_SPURIOUS_NS} ns (an estimate), an allowance for one entry that a disarmed timer can cost, and leaves every other interrupt out, those of the deadlines that pass among them (#1820); the last column adds the LPIs of each CPU at the kernel's limit (C_lpi = {C_LPI_NS} ns and C_gate = {C_GATE_NS} ns, estimates). It bounds no time on two CPUs: it leaves out the waits of LPIs for OBJ, the switches of drivers they cause and the delay of an LPI the gate holds.\n"
    );
    // The largest over the image sets; None once one set has no bound.
    let mut worst = BTreeMap::<_, Option<u64>>::new();
    // None: no bound in some image set.
    let mut worst_lpi = BTreeMap::<&str, Option<u64>>::new();
    // For each server, those whose one wake in a period its figure assumes.
    let mut assumed = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (names, images) in sets {
        writeln!(out, "\nImages: {}", images.join(", ")).unwrap();
        if names.is_empty() {
            out.push_str("No contracted servers.\n");
            continue;
        }
        let mut tasks: Vec<_> = names
            .iter()
            .map(|&(n, urgent)| Task {
                urgent,
                ..contracts[n]
            })
            .collect();
        tasks.sort_by_key(|t| (t.cpu, std::cmp::Reverse(t.level)));
        let flooded = solve_lpi(tasks.clone(), BLOCKING_NS, 10_000);
        let times = solve(&mut tasks, BLOCKING_NS)?;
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
        // The servers whose demand, and so whose wakes, no contract counts.
        for i in &tasks {
            let others = tasks.iter().filter(|k| {
                k.cpu == i.cpu && k.name != i.name && (!k.evidence.has_burst() || k.burst > 0)
            });
            assumed
                .entry(i.name)
                .or_default()
                .extend(others.map(|k| k.name));
        }
        for ((i, r), lpi) in tasks.iter().zip(times).zip(flooded) {
            let r = reported(*i, &tasks, r, BLOCKING_NS, false)?;
            worst_lpi
                .entry(i.name)
                .and_modify(|w| *w = w.zip(lpi).map(|(a, b)| a.max(b)))
                .or_insert(lpi);
            worst
                .entry(i.name)
                .and_modify(|m| *m = m.zip(r).map(|(a, b)| a.max(b)))
                .or_insert(r);
            let (cell, d, slack, result) = verdict(i.deadline, r);
            let status = match (i.deadline, r) {
                (None, Some(r)) => format!("no deadline: worst response {r}"),
                _ => result.to_owned(),
            };
            let (bursts, foreground, burst) = burst_result(i, r);
            writeln!(
                out,
                "{} {} {} {} {} {} {cell} {d} {slack} {status} | {bursts} {foreground} {burst} | {}",
                i.cpu,
                i.level,
                i.name,
                i.cost,
                i.period,
                i.jitter,
                lpi_cell(i, lpi)
            )
            .unwrap();
        }
    }
    out.push_str(&band(&contracts)?);
    for task in contracts.values().filter(|t| u64::from(t.cpu) >= CPUS) {
        writeln!(
            out,
            "\nOutside the model of {CPUS} CPUs: {} level {} CPU {}, {} of {} ns: no bound",
            task.name, task.level, task.cpu, task.budget, task.period
        )
        .unwrap();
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
            ("gpio", _) => "3 (the Raspberry Pi 5)",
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
        "Maximum conditional response across image sets, B = {BLOCK_NS} ns, C_spurious = {C_SPURIOUS_NS} ns, an estimate.\n"
    )
    .unwrap();
    out.push_str(
        "| Role | CPU | R (ns) | D (ns) | Slack (ns) | Result | Burst (ns) | Foreground (ns) | Burst result | R, LPI at the limit (ns) |\n|---|---:|---:|---:|---:|---|---:|---:|---|---:|\n",
    );
    for (&name, task) in &contracts {
        // The image of the first is a measurement and stands in no maximum (`band`); the others
        // are the board's, and the page reads the images of QEMU and EC2.
        if task.name == levels::WAKE_LATENCY.name || u64::from(task.cpu) >= CPUS {
            continue;
        }
        let r = worst
            .get(name)
            .ok_or_else(|| format!("no image for {name}"))?;
        let (r_cell, d, slack, result) = verdict(task.deadline, *r);
        let mut result = result.to_owned();
        if r.is_some() {
            if let Some(others) = assumed.get(name).filter(|o| !o.is_empty()) {
                let names: Vec<_> = others.iter().map(|n| format!("`{n}`")).collect();
                let verb = if names.len() == 1 { "wakes" } else { "wake" };
                write!(result, "; if {} {verb} once a period", names.join(", ")).unwrap();
            }
            if task.level < kcore::cmdgate::URGENT_CEILING {
                result.push_str("; if programs are quiet");
            }
        }
        let (bursts, foreground, burst) = burst_result(task, *r);
        writeln!(
            out,
            "| `{name}` | {} | {r_cell} | {d} | {slack} | {result} | {bursts} | {foreground} | {burst} | {} |",
            task.cpu,
            lpi_cell(task, worst_lpi[name])
        )
        .unwrap();
    }
    let switch = levels::NETD_SWITCH.name;
    if let (Some(task), Some(Some(_))) = (contracts.get(switch), worst.get(switch))
        && supply(task.budget, task.burst, task.limit).exhausts
    {
        writeln!(
            out,
            "\nThe R of `{switch}` is a burst bound and rests on five assumptions. First, B bounds the work that becomes ready in any window of T (observed maxima from an emulated machine are in [The observed demand of the switch](#the-observed-demand-of-the-switch), and no figure from the hardware exists, #1259). Second, the thread does not block while it has ready work. Third, the timer that ends the budget is on time. Fourth, the thread owes no time of a loan. Fifth, its level holds no other budget and no more timers than the analysis counts, so the event of its replenishment waits for the counted portions of firing alone. R starts when the work is released, which with E = 0 is when it becomes ready. A frame also meets three waits of the switch before its work is ready: the polling period, the consumers' share and the retry of an acknowledgement. No bound for a frame is claimed."
        )
        .unwrap();
    }
    if contracts
        .get(switch)
        .is_some_and(|t| t.evidence == Evidence::Uncapped)
    {
        writeln!(
            out,
            "\n`{switch}` has no bound: nothing caps the demand of the wire (observed maxima from an emulated machine are in [The observed demand of the switch](#the-observed-demand-of-the-switch), and no figure from the hardware exists, #1259). Its deadline of 1 ms is not shown to be met. The levels below stay protected: the kernel lets the switch take at most its budget in each period at its level, and past it the thread works at the low level."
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
            reach: level,
            cost,
            budget: cost,
            period,
            cpu: 0,
            deadline: None,
            release: 0,
            jitter: 0,
            burst: 0,
            evidence: Evidence::Declared,
            limit: QUEUE_LIMIT,
            timers: 0,
            remote: false,
            urgent: false,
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
        assert_eq!(verdict(jobs[1].deadline, Some(times[1])).3, "meets");
        assert_eq!(verdict(Some(6), Some(times[1])).3, "miss");
        assert_eq!(verdict(None, Some(times[1])).3, "no deadline");
        assert_eq!(verdict(Some(6), None).3, "no bound");
        let long = ["budget", "2000000", "0", "0", "test"].map(String::from);
        assert_eq!(
            contract(&levels::NETD_STACK0, &long).unwrap().deadline,
            Some(2_000_000)
        );
    }

    /// The page's contracts with the switch held to the mean of #969: the
    /// example of a burst beside its `uncapped` contract.
    fn with_the_mean_of_969() -> String {
        include_str!("../../docs/contracts.toml").replace("\"uncapped\"", "\"273000 mean\"")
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

    /// The threshold for C_lpi (docs/levels.md): the switch gets its budget within
    /// its period with the LPIs at the limit, without which its burst has no bound.
    #[test]
    fn the_switch_gets_its_budget_with_lpis_at_the_limit() {
        let text = &with_the_mean_of_969();
        let out = report(text).unwrap();
        let row = out
            .lines()
            .find(|l| l.starts_with("| `netd-switch` |"))
            .unwrap();
        // A burst has no bound beside commands: no contract counts its wakes.
        assert!(row.ends_with("| unbounded |"), "{row}");

        let switch = contracts(text).unwrap()[levels::NETD_SWITCH.name];
        // L(C) with nothing above the switch on its CPU, up to just past T.
        let needs = |c_lpi| {
            let base = BLOCKING_NS + switch.budget;
            let mut w = base;
            while w <= switch.period {
                let next = base + lpi_interference_at(w, c_lpi).unwrap();
                if next == w {
                    break;
                }
                w = next;
            }
            w
        };
        assert_eq!(needs(C_LPI_NS), 963_560);
        assert_eq!(needs(2_400), 995_560);
        assert_eq!(needs(2_455), 999_960);
        assert!(needs(2_456) > switch.period);
    }

    /// Each response of the report pays the spurious entry of a disarmed timer
    /// once, with the blocking: a server that nothing on its CPU delays has R =
    /// B + C_spurious + C + C_wake and the commands of one window.
    #[test]
    fn a_response_pays_the_spurious_timer_entry_once() {
        let text = &with_the_mean_of_969();
        let out = report(text).unwrap();
        let usb = contracts(text).unwrap()[levels::USB_INPUT.name];
        let commands = C_SECTION_NS + 2 * CMD_SGI_NS;
        let want = BLOCK_NS + C_SPURIOUS_NS + usb.cost + C_WAKE_NS + commands;
        let row = out
            .lines()
            .find(|l| l.starts_with("| `usb-input` |"))
            .unwrap();
        assert!(row.contains(&format!("| {want} |")), "{row}, {want}");
    }

    /// A server of a CPU that gets commands from the other one.
    fn remote(name: &'static str, level: u8, period: u64, urgent: bool) -> Task {
        Task {
            remote: true,
            urgent,
            ..task(name, level, 10_000, period)
        }
    }

    #[test]
    fn commands_of_other_cpus_by_hand() {
        const MS: u64 = 1_000_000;
        assert_eq!(
            (C_WAKE_NS, C_SECTION_NS, CMD_SGI_NS),
            (16_000, 80_000, 8_000)
        );
        let i = remote("i", 48, 100 * MS, true);
        // Alone: one section and two interrupts in the first window, and the
        // wake of its own job.
        assert_eq!(command_interference(&i, &[i], 1), Some(80_000 + 2 * 8_000));
        assert_eq!(response(i, &[i], 0, false), Ok(10_000 + 16_000 + 96_000));
        // A server below the services' levels takes no section.
        let low = remote("i", 31, 100 * MS, false);
        assert_eq!(command_interference(&low, &[low], 1), Some(0));
    }

    #[test]
    fn each_window_adds_a_section_and_an_interrupt() {
        let w = kcore::cmdgate::WINDOW_NS;
        let i = remote("i", 48, 100_000_000, true);
        let at = |t| command_interference(&i, &[i], t).unwrap();
        assert_eq!(at(w - 1), 80_000 + 2 * 8_000);
        assert_eq!(at(w), 2 * 80_000 + 3 * 8_000);
        assert_eq!(at(2 * w), 3 * 80_000 + 4 * 8_000);
    }

    /// The urgent queue is served on arrival: the wakes of a server below take
    /// time from the ones above, those of a server of a program's ceiling not.
    #[test]
    fn a_server_below_takes_time_with_its_wakes() {
        const MS: u64 = 1_000_000;
        let i = remote("i", 48, 100 * MS, true);
        let below = remote("k", 33, MS, true);
        let quiet = remote("k", 2, MS, false);
        let alone = response(i, &[i], 0, false).unwrap();
        // ceil((w + B) / 1 ms) wakes of 16 us.
        assert_eq!(response(i, &[i, below], 0, false), Ok(alone + 16_000));
        assert_eq!(response(i, &[i, quiet], 0, false), Ok(alone));
    }

    #[test]
    fn a_low_server_with_no_bound_leaves_the_ones_above_bounded() {
        const MS: u64 = 1_000_000;
        let high = remote("high", 48, 100 * MS, true);
        let low = Task {
            cost: 300 * MS,
            budget: 300 * MS,
            ..remote("low", 33, 320 * MS, true)
        };
        let filler = Task {
            cost: 30 * MS,
            budget: 30 * MS,
            ..remote("filler", 40, 100 * MS, true)
        };
        let times = solve_lpi(vec![high, filler, low], 0, 100);
        assert!(times[0].is_some() && times[2].is_none(), "{times:?}");
    }

    /// A row says whose one wake a period its figure assumes.
    #[test]
    fn a_row_beside_an_uncounted_demand_says_what_it_assumes() {
        let out = report(include_str!("../../docs/contracts.toml")).unwrap();
        let row = |name: &str| {
            let start = format!("| `{name}` |");
            out.lines().find(|l| l.starts_with(&start)).unwrap()
        };
        assert!(
            row("uart").contains("; if `netd-switch`, "),
            "{}",
            row("uart")
        );
        assert!(
            !row("netd-stack1").contains("; if "),
            "{}",
            row("netd-stack1")
        );
        assert!(row("traced").contains("; if programs are quiet"));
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
        // The band beside the switch: the reason why the tables keep them on two CPUs.
        assert!(out.contains("wake image: 0 61 wake-latency 100000 1000000 "));
        let switch = "wake image: 0 58 netd-switch 400000 1000000 no bound; ";
        let line = out.lines().find_map(|l| l.strip_prefix(switch)).unwrap();
        let r: u64 = line.split(' ').next().unwrap().parse().unwrap();
        assert!(r > 1_000_000 && line.ends_with("D = 1000000"), "{line}");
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
            !supply(C, aligned, 4).exhausts,
            "the aligned B alone predicts nothing"
        );
        let sliding = sliding_max(&demand, T);
        assert!(sliding > C / 2);
        assert!(supply(C, sliding, 4).exhausts);
        let (s, _, _) = run_server(C, T, &demand);
        assert!(s.overruns() > 50, "{}", s.overruns());
    }

    #[test]
    fn supply_formula() {
        let s = supply(C, 273_000, 4);
        assert_eq!((s.held, s.foreground, s.exhausts), (273_000, 127_000, true));
        assert!(!supply(C, 200_000, 4).exhausts);
        assert!(supply(C, 200_001, 4).exhausts);
        assert!(supply(C, 500_000, 4).exhausts);
        assert!(!supply(C, 0, 4).exhausts);
        assert_eq!(supply(C, 500_000, 4).foreground, 0);
        // Below a queue limit of 3 no burst is shown to fit.
        for (limit, exhausts) in [(1, true), (2, true), (3, false), (4, false)] {
            assert_eq!(supply(C, 100_000, limit).exhausts, exhausts, "{limit}");
        }
        assert!(!supply(C, 0, 1).exhausts);
    }

    #[test]
    fn the_kernel_never_exhausts_when_twice_the_burst_fits() {
        // The analysis says no exhaustion for 2B <= C, however finely the burst is cut.
        for pct in [10, 25, 40, 50] {
            let burst = C * pct / 100;
            assert!(!supply(C, burst, 4).exhausts);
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
        assert!(supply(C, burst, 4).exhausts);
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
        // A contract with the mean as its burst predicts it.
        let text = &with_the_mean_of_969();
        let task = contracts(text).unwrap()[levels::NETD_SWITCH.name];
        let sup = supply(task.budget, task.burst, task.limit);
        assert!(task.burst * 2 > C);
        assert!(
            sup.exhausts,
            "mean {mean} < C but the burst exhausts the budget"
        );
        assert_eq!(
            burst_result(&task, Some(1)).2,
            "exhausts, R is conditional on B, a measured mean"
        );
        // The step 6 demand (66 us per ms) fits twice in the budget.
        assert!(!supply(C, 66_000, 4).exhausts);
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
        assert!(contracts(&text.replace("\"uncapped\"", "\"16000001\"")).is_err());
        assert!(contracts(&text.replace("\"uncapped\", ", "")).is_err());
    }

    fn bursty(c: u64, t: u64, burst: u64) -> Task {
        Task {
            burst,
            ..task("s", 1, c, t)
        }
    }

    fn bound(c: u64, t: u64, burst: u64, above: &[Task], blocking: u64) -> Option<u64> {
        // The event is on time: the servers of these tests count ticks of their own.
        lagged_bound(bursty(c, t, burst), above, blocking, 0, false).unwrap()
    }

    #[test]
    fn burst_bounds_by_hand() {
        // Alone, no blocking: the budget is back T = 10 after the busy interval began, and
        // the burst of 3 runs then: 13.
        assert_eq!(bound(4, 10, 3, &[], 0), Some(13));
        // Above it one server of 1 each 5: L(3) = 3 + 1 = 4, so 14; L(4) = 5 <= 10.
        let above = [task("h", 2, 1, 5)];
        assert_eq!(bound(4, 10, 3, &above, 0), Some(14));
        // Blocking 2: L(3) = 2 + 3 + ceil(7/5) = 7, so 17.
        assert_eq!(bound(4, 10, 3, &above, 2), Some(17));
        // The release delay E adds to it.
        let late = Task {
            release: 7,
            ..bursty(4, 10, 3)
        };
        assert_eq!(lagged_bound(late, &above, 0, 0, false), Ok(Some(21)));
        // The switch of #969: T + B_kernel + C_spurious + 273 us, past its deadline of 1 ms.
        assert_eq!(
            bound(400_000, 1_000_000, 273_000, &[], BLOCKING_NS),
            Some(1_000_000 + BLOCK_NS + 8_000 + 273_000)
        );
        assert_eq!(BLOCK_NS, 390_560);
        // The event of its replenishment waits for the portions of firing of its level.
        let switch = Task {
            timers: 2,
            ..bursty(400_000, 1_000_000, 273_000)
        };
        let lag = portions(2) * FIRE_NS;
        assert_eq!(FIRE_NS, 80_000);
        assert_eq!(
            burst_bound(switch, &[], BLOCKING_NS, false),
            Ok(Some(1_000_000 + lag + BLOCKING_NS + 273_000))
        );
        // The two examples of docs/levels.md: the switch of #969, and that of the frame probe
        // with its whole budget of 150 us as the burst.
        let frame = Task {
            timers: 2,
            ..bursty(150_000, 1_000_000, 150_000)
        };
        let page = include_str!("../../docs/levels.md");
        for (task, ns) in [(switch, 1_831_560), (frame, 1_708_560)] {
            assert_eq!(burst_bound(task, &[], BLOCKING_NS, false), Ok(Some(ns)));
            let said = format!("{}.{:02} us", ns / 1_000, ns % 1_000 / 10);
            assert!(
                page.contains(&said),
                "docs/levels.md says another figure than {said}"
            );
        }
    }

    /// The portions the rule of `kcore::timer::Firing` makes of entries of these weights.
    fn packed(weights: &[usize]) -> u64 {
        let (mut portions, mut left) = (1, kcore::timer::FIRE_PORTION);
        for &w in weights {
            if w > left {
                portions += 1;
                left = kcore::timer::FIRE_PORTION;
            }
            left -= w;
        }
        portions
    }

    #[test]
    fn portions_count_what_the_kernel_packs_before_the_replenishment() {
        for timers in 0..40usize {
            let mut order = vec![1; timers];
            order.push(kcore::timer::LIFT_WEIGHT);
            assert_eq!(packed(&order), portions(timers as u64), "{timers}");
        }
    }

    /// A replenishment event served late makes a unit of work wait longer than the bound of
    /// an event on time, and no longer than the bound with the lag.
    #[test]
    fn a_late_replenishment_event_stays_within_the_lagged_bound() {
        const LAG: u64 = 3;
        let mut past = 0u64;
        for (c, t, burst, len) in [(2, 4, 2, 18), (3, 5, 2, 18), (3, 5, 3, 16), (4, 6, 3, 17)] {
            let on_time = bound(c, t, burst, &[], 0).unwrap();
            let lagged = lagged_bound(bursty(c, t, burst), &[], 0, LAG, false)
                .unwrap()
                .unwrap();
            for max in [1, 2, 4] {
                patterns(t as usize, burst, len, &mut |a| {
                    let (worst, _, _) =
                        observe_late((c, t, max), a, &[], (u64::MAX, 0), false, LAG);
                    assert!(
                        worst <= lagged,
                        "C {c} T {t} B {burst} max {max} arrivals {a:?}: {worst} > {lagged}"
                    );
                    past += u64::from(worst > on_time);
                });
            }
        }
        assert!(past > 0);
    }

    #[test]
    fn a_contract_with_uncapped_demand_never_prints_a_bound() {
        let text = include_str!("../../docs/contracts.toml");
        // The switch as the page has it, and every other contract with the word too.
        let every = text
            .lines()
            .map(|line| match line.split_once(" = [") {
                Some((name, _)) if !line.starts_with('#') => {
                    format!("{name} = [\"budget\", \"1000000\", \"0\", \"uncapped\", \"test\"]")
                }
                _ => line.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        for (text, only) in [(text.to_owned(), Some("netd-switch")), (every, None)] {
            let out = report(&text).unwrap();
            let block = out.split_once("<!-- rta:start -->").unwrap().1;
            let mut rows = 0;
            for row in block.lines().filter(|l| l.starts_with("| `")) {
                let cell: Vec<_> = row.split('|').map(str::trim).collect();
                if only.is_some_and(|name| cell[1] != format!("`{name}`")) {
                    continue;
                }
                rows += 1;
                // R, slack, result, burst, its result and R with the LPIs.
                assert_eq!(
                    [cell[3], cell[5], cell[6], cell[7], cell[9], cell[10]],
                    [
                        "-",
                        "-",
                        "no bound",
                        "uncapped",
                        "nothing caps the demand of the wire",
                        "-"
                    ],
                    "{row}"
                );
            }
            assert!(rows == 1 || only.is_none() && rows > 10, "{rows} rows");
        }
    }

    #[test]
    fn no_bound_where_the_model_has_none() {
        // More in a window than the budget: the backlog grows.
        assert_eq!(bound(4, 10, 5, &[], 0), None);
        assert!(bound(4, 10, 4, &[], 0).is_some());
        // The levels above keep the server from its budget: L(4) = 4 + ceil(20/5)*4 = 20 > 10.
        assert_eq!(bound(4, 10, 3, &[task("h", 2, 4, 5)], 0), None);
        let text = include_str!("../../docs/contracts.toml");
        let out = report(&text.replace("\"uncapped\"", "\"400001\"")).unwrap();
        assert!(out.contains(
            "| `netd-switch` | 0 | - | 1000000 | - | no bound | 400001 | 0 | exhausts, no bound |"
        ));
        assert!(out.contains(
            "| `netd-switch-frame` | 0 | - | 1000000 | - | no bound | unmeasured | - | burst not measured |"
        ));
    }

    /// The server of `kcore::budget::Server` on a CPU in steps of one tick, with work that
    /// arrives in units of one tick and is done in the order of arrival. Above it stand the
    /// periodic tasks `above` (cost, period, first release) and one stall of the kernel of
    /// `stall.1` ticks from the tick `stall.0`. At its low level the thread gets nothing, or
    /// with `idle` every tick the CPU has to spare. Returns the longest time from the arrival
    /// of a unit to its end, the server, and the ticks in which the thread had work and the
    /// CPU was free for it but its budget gave no capacity.
    fn observe(
        (c, t, max): (u64, u64, u8),
        arrivals: &[u64],
        above: &[(u64, u64, u64)],
        stall: (u64, u64),
        idle: bool,
    ) -> (u64, kcore::budget::Server, u64) {
        observe_late((c, t, max), arrivals, above, stall, idle, 0)
    }

    /// `observe` with each event of the budget served `lag` ticks after its time.
    fn observe_late(
        (c, t, max): (u64, u64, u8),
        arrivals: &[u64],
        above: &[(u64, u64, u64)],
        stall: (u64, u64),
        idle: bool,
        lag: u64,
    ) -> (u64, kcore::budget::Server, u64) {
        let mut s = kcore::budget::Server::new(c, t, 1, 0);
        s.set_max(max);
        let mut waiting = std::collections::VecDeque::new();
        let mut left = vec![0u64; above.len()];
        let (mut stalled, mut ready, mut running) = (0, false, false);
        let (mut heap, mut worst, mut starved) = (None::<u64>, 0, 0);
        let change = |s: &mut kcore::budget::Server, heap: &mut Option<u64>| {
            if let Some(event) = s.event_change() {
                *heap = event;
            }
        };
        let mut now = 0u64;
        while now < arrivals.len() as u64 || !waiting.is_empty() {
            assert!(
                now < arrivals.len() as u64 + 100_000,
                "the backlog does not drain"
            );
            change(&mut s, &mut heap);
            if heap.is_some_and(|at| at + lag <= now) {
                heap = None;
                s.replenish(now);
                change(&mut s, &mut heap);
                if running && !s.background() {
                    s.run(now);
                }
            }
            for _ in 0..arrivals.get(now as usize).copied().unwrap_or(0) {
                waiting.push_back(now);
            }
            if !ready && !waiting.is_empty() {
                ready = true;
                s.unblock(now);
                change(&mut s, &mut heap);
            }
            for (i, &(cost, period, phase)) in above.iter().enumerate() {
                if now >= phase && (now - phase).is_multiple_of(period) {
                    left[i] += cost;
                }
            }
            if now == stall.0 {
                stalled = stall.1;
            }
            let taken = if stalled > 0 {
                stalled -= 1;
                true
            } else if let Some(l) = left.iter_mut().find(|l| **l > 0) {
                *l -= 1;
                true
            } else {
                false
            };
            if running && taken {
                running = false;
                s.stop(now, false, false);
                change(&mut s, &mut heap);
            }
            if ready && !running && !taken && !s.background() {
                running = true;
                s.run(now);
            }
            if running && now >= s.exhaust_at() {
                s.stop(now, false, false);
                change(&mut s, &mut heap);
                if s.background() {
                    running = false;
                } else {
                    s.run(now);
                }
            }
            starved += u64::from(ready && !taken && !running);
            if running || (idle && ready && !taken && s.background()) {
                let at = waiting.pop_front().expect("a ready thread has work");
                worst = worst.max(now + 1 - at);
                if waiting.is_empty() {
                    s.stop(now + 1, true, false);
                    change(&mut s, &mut heap);
                    ready = false;
                    running = false;
                }
            }
            // No replenishment stands more than T ahead: the lemma under the bound.
            assert!(
                s.queue().iter().all(|r| r.time <= now + 1 + t),
                "C {c} T {t} max {max} at {now}: {:?}",
                s.queue()
            );
            now += 1;
        }
        (worst, s, starved)
    }

    /// The bound of the analysis for a server below `above`, when it has one.
    fn model(c: u64, t: u64, burst: u64, above: &[(u64, u64, u64)], blocking: u64) -> Option<u64> {
        let above: Vec<_> = above
            .iter()
            .map(|&(cost, period, _)| task("h", 2, cost, period))
            .collect();
        bound(c, t, burst, &above, blocking)
    }

    /// What a comparison saw: the cases, those whose server ran out of budget, and the case
    /// that came closest to its bound as (observed, bound, its description).
    #[derive(Default)]
    struct Seen {
        cases: u64,
        exhausted: u64,
        tight: (u64, u64, String),
    }

    impl Seen {
        fn note(&mut self, observed: u64, limit: u64, exhausted: bool, of: impl Fn() -> String) {
            self.cases += 1;
            self.exhausted += u64::from(exhausted);
            assert!(observed <= limit, "{observed} > {limit}: {}", of());
            if self.tight.1 == 0 || observed * self.tight.1 > self.tight.0 * limit {
                self.tight = (observed, limit, of());
            }
        }

        fn print(&self, name: &str) {
            println!(
                "{name}: {} cases, {} with an exhausted budget, tightest {}/{} = {:.3}: {}",
                self.cases,
                self.exhausted,
                self.tight.0,
                self.tight.1,
                self.tight.0 as f64 / self.tight.1 as f64,
                self.tight.2
            );
        }
    }

    /// Every arrival pattern with at most `burst` units in any `t` ticks, over `len` ticks.
    fn patterns(t: usize, burst: u64, len: usize, visit: &mut impl FnMut(&[u64])) {
        fn step(
            a: &mut Vec<u64>,
            t: usize,
            burst: u64,
            len: usize,
            visit: &mut impl FnMut(&[u64]),
        ) {
            if a.len() == len {
                return visit(a);
            }
            let held: u64 = a.iter().rev().take(t - 1).sum();
            for n in 0..=burst - held {
                a.push(n);
                step(a, t, burst, len, visit);
                a.pop();
            }
        }
        step(&mut Vec::new(), t, burst, len, visit);
    }

    #[test]
    fn every_small_arrival_pattern_stays_within_the_burst_bound() {
        let mut seen = Seen::default();
        for (c, t, burst, len) in [
            (2, 4, 2, 18),
            (3, 5, 2, 18),
            (3, 5, 3, 16),
            (3, 7, 3, 18),
            (4, 6, 3, 17),
            (4, 8, 3, 19),
        ] {
            let limit = model(c, t, burst, &[], 0).unwrap();
            for max in [1, 2, 4] {
                patterns(t as usize, burst, len, &mut |a| {
                    let (worst, s, _) = observe((c, t, max), a, &[], (u64::MAX, 0), false);
                    seen.note(worst, limit, s.overruns() > 0, || {
                        format!("C {c} T {t} B {burst} max {max} arrivals {a:?}")
                    });
                });
            }
        }
        seen.print("exhaustive");
        assert!(seen.exhausted > 10_000, "{}", seen.exhausted);
    }

    #[test]
    fn random_arrivals_and_levels_above_stay_within_the_burst_bound() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut below = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut seen = Seen::default();
        while seen.cases < 20_000 {
            let t = 5 + below(60);
            let c = 1 + below(t);
            let burst = 1 + below(c);
            let max = 1 + below(4) as u8;
            let above: Vec<_> = (0..below(3))
                .map(|_| {
                    let period = 3 + below(2 * t);
                    (1 + below(period / 3), period, below(period))
                })
                .collect();
            let blocking = below(2) * below(t / 4 + 1);
            let Some(limit) = model(c, t, burst, &above, blocking) else {
                continue;
            };
            // Clumps: at most `most` units at once, `gap` chances of none for one of some.
            let (gap, most) = (1 + below(8), 1 + below(burst));
            let mut a = Vec::<u64>::new();
            for _ in 0..(3 + below(8)) * t {
                let held: u64 = a.iter().rev().take(t as usize - 1).sum();
                let n = if below(gap) == 0 { 1 + below(most) } else { 0 };
                a.push(n.min(burst - held));
            }
            let stall = (below(a.len() as u64), blocking);
            let idle = below(4) == 0;
            let (worst, s, _) = observe((c, t, max), &a, &above, stall, idle);
            seen.note(worst, limit, s.overruns() > 0, || {
                format!(
                    "C {c} T {t} B {burst} max {max} above {above:?} stall {stall:?} idle {idle}"
                )
            });
        }
        seen.print("random");
        assert!(seen.exhausted > 4_000, "{}", seen.exhausted);
    }

    /// The demand of #969 by the recipe of its model: passes of 6.4 us in groups of eight,
    /// here `groups` in each ms on average, in units of 100 ns. Returns arrivals by tick.
    fn groups_969(groups_x10: u64, periods: u64) -> Vec<u64> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        let mut a = vec![0u64; (periods * 10_000) as usize];
        for k in 0..periods {
            for _ in 0..(groups_x10 + next(10)) / 10 {
                let start = k * 10_000 + next(9_400);
                for i in 0..8 {
                    a[(start + i * 64) as usize] += 64;
                }
            }
        }
        a
    }

    /// The same arrivals with what passes `burst` in a window of `t` ticks held back.
    fn shaped(a: &[u64], t: usize, burst: u64) -> Vec<u64> {
        let (mut out, mut owed, mut held) = (Vec::new(), 0, 0);
        for now in 0.. {
            owed += a.get(now).copied().unwrap_or(0);
            if now >= t {
                held -= out[now - t];
            }
            let n = owed.min(burst - held);
            out.push(n);
            held += n;
            owed -= n;
            if now >= a.len() && owed == 0 {
                break;
            }
        }
        out
    }

    /// An illustration: demand by the recipe of the model of #969 passes C in some window, so
    /// it has no bound. Held to the declared 273 us in each window, on the kernel's server in
    /// units of 100 ns, it exhausts the budget and waits less than T + B.
    #[test]
    fn demand_like_969_held_to_the_declared_burst_illustrates_the_bound() {
        let raw = groups_969(40, 400);
        let (mut window, mut most) = (0, 0);
        for (now, &n) in raw.iter().enumerate() {
            window += n;
            if now >= 10_000 {
                window -= raw[now - 10_000];
            }
            most = most.max(window);
        }
        assert!(most > 4_000, "{most}");
        let held = shaped(&raw, 10_000, 2_730);
        let limit = model(4_000, 10_000, 2_730, &[], 0).unwrap();
        assert_eq!(limit, 12_730);
        let (worst, s, _) = observe((4_000, 10_000, 4), &held, &[], (u64::MAX, 0), false);
        assert!(s.overruns() > 10, "{}", s.overruns());
        assert!(worst <= limit, "{worst}");
    }

    /// The case that comes closer to the bound of the switch than the wait of a periodic server,
    /// with the queue of 4 the switch has: C = 400, T = 1000, B = 273, in microseconds.
    #[test]
    fn a_full_queue_of_four_makes_a_burst_wait_past_a_periodic_server() {
        let mut a = vec![0u64; 1_007];
        (a[0], a[3], a[6], a[871], a[1_006]) = (1, 1, 270, 1, 272);
        let (worst, _, starved) = observe((400, 1_000, 4), &a, &[], (u64::MAX, 0), false);
        assert!(starved > 0);
        assert_eq!(worst, 1_008);
        // T - C + B, the figure of the deliberate break, is 873.
        assert!(worst > 1_000 - 400 + 273);
        let limit = model(400, 1_000, 273, &[], 0).unwrap();
        assert!(worst <= limit, "{worst} > {limit}");
    }

    /// With a queue limit of 1 or 2 a burst of half the budget can find no capacity.
    #[test]
    fn half_the_budget_is_not_enough_below_a_queue_limit_of_three() {
        let one = |at: &[usize]| {
            let mut a = vec![0u64; at[at.len() - 1] + 1];
            for &i in at {
                a[i] = 1;
            }
            a
        };
        // Limit 1: C = 4, T = 5, B = 2. The unit at 10 waits 5 ticks, above L(C) = 4.
        let a = one(&[3, 9, 10]);
        let (worst, _, starved) = observe((4, 5, 1), &a, &[], (u64::MAX, 0), false);
        assert_eq!(worst, 5);
        assert!(starved > 0);
        let (worst, _, starved) = observe((4, 5, 4), &a, &[], (u64::MAX, 0), false);
        assert_eq!((worst, starved), (1, 0));
        // Limit 2: C = 6, T = 8, B = 3: a unit finds no capacity.
        let a = one(&[1, 2, 5, 9, 10, 15, 17, 21]);
        let (worst, _, starved) = observe((6, 8, 2), &a, &[], (u64::MAX, 0), false);
        assert_eq!(worst, 2);
        assert!(starved > 0);
        let (worst, _, starved) = observe((6, 8, 4), &a, &[], (u64::MAX, 0), false);
        assert_eq!((worst, starved), (1, 0));
    }

    /// With a queue limit of 3 or 4 and `2B <= C` the kernel's server has capacity whenever it
    /// has work and the CPU is free for it: every pattern of small servers, then random runs
    /// with levels above, blocking and background time.
    #[test]
    fn half_the_budget_is_enough_from_a_queue_limit_of_three() {
        for limit in [3, 4] {
            for (c, t, burst, len) in [
                (4, 5, 2, 18),
                (4, 6, 2, 18),
                (4, 8, 2, 20),
                (6, 6, 3, 16),
                (6, 7, 3, 17),
            ] {
                patterns(t as usize, burst, len, &mut |a| {
                    let (_, s, starved) = observe((c, t, limit), a, &[], (u64::MAX, 0), false);
                    assert_eq!(
                        (starved, s.overruns()),
                        (0, 0),
                        "C {c} T {t} B {burst} limit {limit} {a:?}"
                    );
                });
            }
        }
        let mut x = 0x1234_5678_9ABC_DEF1u64;
        let mut below = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut cases = 0;
        while cases < 20_000 {
            let t = 4 + below(30);
            let c = 2 + below(t - 1);
            let burst = 1 + below(c / 2);
            let limit = 3 + below(2) as u8;
            let above: Vec<_> = (0..below(3))
                .map(|_| {
                    let period = 3 + below(2 * t);
                    (1 + below(period / 3), period, below(period))
                })
                .collect();
            let blocking = below(2) * below(t / 4 + 1);
            if model(c, t, burst, &above, blocking).is_none() {
                continue;
            }
            let (gap, most) = (1 + below(6), 1 + below(burst));
            let mut a = Vec::<u64>::new();
            for _ in 0..(3 + below(10)) * t {
                let held: u64 = a.iter().rev().take(t as usize - 1).sum();
                let n = if below(gap) == 0 { 1 + below(most) } else { 0 };
                a.push(n.min(burst - held));
            }
            let stall = (below(a.len() as u64), blocking);
            let idle = below(4) == 0;
            let (_, s, starved) = observe((c, t, limit), &a, &above, stall, idle);
            assert_eq!(
                (starved, s.overruns()),
                (0, 0),
                "C {c} T {t} B {burst} limit {limit} above {above:?} stall {stall:?} {a:?}"
            );
            cases += 1;
        }
    }
}
