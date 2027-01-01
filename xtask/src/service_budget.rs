// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the time budgets of the RAM file, pipe and terminal services
//! (`tests/service-budget`, `cargo xtask service-budget`, spec 8), under QEMU's -icount. The
//! services run as init starts them, with the budgets of its table on CPU 0. The gated probe
//! runs on one CPU: 24 clients at 20 ask one service without a pause while a victim at 34
//! spins 0.8 ms and sleeps 0.2 ms (the starvation phase), and a thread at 40 asks every 1037 us
//! while 8 clients at 20 queue the dear request (the level-40 phase). The two-CPU probe
//! (`two-cpu`) prints its numbers for information: its emulator advances the clock of CPU 0
//! while CPU 1 runs. The guarantee the probe checks: a service whose budget is spent works at
//! level 32 and takes at most C of each T from the levels 33 and above, which is why the victim
//! sits at 34 (below the network service at 35); for the levels at or below 32 the three
//! services are services without a budget and the probe promises nothing.
//!
//! The starvation gate has two parts and every term of both comes from the constants of the code
//! (C, T, the step limit of 18 369 ticks, the kernel's longest stretch) or from the control
//! phase of the same run (the cost e of one timer event of a budget), never from the measured
//! run of the service itself. The victim keeps its bound of its own active time in its worst 10
//! cycles, and the ticks the service's `serve` budget charged over the phase (`BudgetInfo::ran`,
//! read through a copy init gives the probe) are at most `ceil(P / T) * C` plus one overrun and
//! at least one C. The first part is a regression check on the cost of a budget and cannot see a
//! missing budget, because the work 24 clients refill in a cycle is small; the second sees it:
//! the budget of a service that binds none charges nothing. `breaks` runs each
//! `break-budget-unbound` image and requires the gate to fail on it, besides the missing line
//! `<service>: serve runs under its budget`.
//!
//! The level-40 gate takes `s_max` from requests asked with the budget fresh (see `level40` in
//! the probe), so that no replenishment wait lies inside it. `breaks` runs the same probe on
//! images in which one service binds no budget (`break-budget-unbound` of its crate), each of
//! which must fail the check of the lines, and on init with no `free` level
//! (`break-record-free`).
//!
//! A second image (init's `table-service-budget-core`) holds the budgets of the process, clock
//! and entropy services: 8 clients at 20 ask one service without a pause for 200 ms, and its
//! `serve` budget charged between one C and `ceil(P / T) * C` with one overrun. `breaks core`
//! boots it with the three binding no budget, and the gate fails on each.

use std::time::Duration;

use crate::{BOOT_PROFILE, Variant, build, build_boot_image, probe_kernel, qemu};

/// The arithmetic of the starvation gate, the file the probe prints its terms with: its host
/// tests run here, and the gate reads the loss and its bound through it.
#[path = "../../tests/service-budget/src/terms.rs"]
mod terms;

const TIMEOUT: Duration = Duration::from_secs(300);

/// The services of the phases, in the order of the probe.
const SERVICES: [&str; 3] = ["ramfs", "pipe", "tty"];

/// What the probe measured for one service: the least share of the victim (per mille) in
/// windows of 1, 5 and 10 ms with the greedy client at work, the requests that client made in
/// that phase and in the phase of the client at 40, and the round trips of that client.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Numbers {
    /// (window in ms, least share, median share), per mille.
    pub windows: Vec<(u64, u64, u64)>,
    pub share_greedy: u64,
    pub share_failed: u64,
    pub pings: u64,
    pub ping_failed: u64,
    pub ping_max_us: u64,
    pub ping_over: u64,
    pub ping_requests: u64,
    pub ping_worst_request_us: u64,
    pub ping_mean_us: u64,
    pub ping_greedy: u64,
}

fn number(line: &str, key: &str) -> Result<u64, String> {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(key))
        .ok_or_else(|| format!("missing {key} in {line:?}"))?
        .parse()
        .map_err(|e| format!("bad {key} in {line:?}: {e}"))
}

/// The victim's shares in the phase `phase` (`idle`: no client at all; `control`: the greedy
/// client against a server of the probe that has no budget): per mille for the windows of 1, 5
/// and 10 ms.
pub fn parse_phase(lines: &[String], phase: &str) -> Result<Vec<(u64, u64, u64)>, String> {
    let mut windows = Vec::new();
    let prefix = format!("svcbudget {phase} ");
    for line in lines.iter().filter_map(|l| l.strip_prefix(&prefix)) {
        if let Some(w) = line.strip_prefix("window=") {
            let l: u64 = w
                .split_whitespace()
                .next()
                .and_then(|w| w.parse().ok())
                .ok_or_else(|| format!("bad window in {line:?}"))?;
            windows.push((
                l,
                number(line, "min_share=")?,
                number(line, "median_share=")?,
            ));
        }
    }
    if windows.len() != 3 {
        return Err(format!("the {phase} phase is missing"));
    }
    Ok(windows)
}

/// The numbers of each service from the lines of the probe, in the order of SERVICES.
pub fn parse(lines: &[String]) -> Result<Vec<Numbers>, String> {
    if !lines.iter().any(|l| l.starts_with("svcbudget START "))
        || !lines.iter().any(|l| l == "svcbudget DONE")
    {
        return Err(format!("the probe did not finish: {:?}", lines.last()));
    }
    let mut all = Vec::new();
    for name in SERVICES {
        let prefix = format!("svcbudget {name} ");
        let mut n = Numbers::default();
        let (mut shared, mut pinged) = (false, false);
        for line in lines.iter().filter_map(|l| l.strip_prefix(&prefix)) {
            if line.starts_with("FAILED") {
                return Err(format!("{name}: {line}"));
            }
            if let Some(w) = line.strip_prefix("window=") {
                let l: u64 = w
                    .split_whitespace()
                    .next()
                    .and_then(|w| w.parse().ok())
                    .ok_or_else(|| format!("bad window in {line:?}"))?;
                n.windows.push((
                    l,
                    number(line, "min_share=")?,
                    number(line, "median_share=")?,
                ));
            } else if line.starts_with("share ") {
                shared = true;
                n.share_greedy = number(line, "greedy=")?;
                n.share_failed = number(line, "greedy_failed=")?;
            } else if line.starts_with("ping ") {
                pinged = true;
                n.pings = number(line, "n=")?;
                n.ping_failed = number(line, "failed=")?;
                n.ping_max_us = number(line, "max_us=")?;
                n.ping_over = number(line, "over_750us=")?;
                n.ping_requests = number(line, "requests=")?;
                n.ping_worst_request_us = number(line, "worst_request_us=")?;
                n.ping_mean_us = number(line, "mean_us=")?;
                n.ping_greedy = number(line, "greedy=")?;
            }
        }
        if n.windows.len() != 3 || !shared || !pinged {
            return Err(format!("{name}: the lines of the phases are missing"));
        }
        all.push(n);
    }
    Ok(all)
}

/// What a service's budget may take of the victim in a typical window, per mille: its share of
/// the CPU (C/T: 50 for the RAM service, 15 for the others) and a margin of 50 per mille (the
/// median of the RAM service does not move with the number of clients, 940 with 8 and with 24;
/// pipe and tty keep 967 and 954 with 8 clients, while 24 queued clients cost them 105 and 74
/// per mille and, on the merged kernel, starve the victim of the bound pipe altogether: a finding
/// for the kernel part), which
/// is the two timer events of each period of the budget (its exhaustion and its replenishment),
/// the overruns, the entries of the kernel and what the greedy client's two CPUs add under
/// -icount. The worst window is printed in the lines and held to no bound: the two CPUs of
/// QEMU stall one of them for some milliseconds now and then, which shows as a window with no
/// victim in it.
fn allowed_loss(service: &str) -> u64 {
    let share: u64 = if service == "ramfs" { 50 } else { 15 };
    share + 50
}

/// The windows the verdict holds the victim to: the median share in a window of 5 and of 10 ms.
const CHECKED_WINDOWS: [u64; 2] = [5, 10];

/// The bound of one request of a client above the budgets, in microseconds: one step of the
/// service and the kernel's longest stretch (`budget-hog`).
const REQUEST_BOUND_US: u64 = 750;

/// The two bounds of the client at 40, printed for each service for information: a request has
/// `REQUEST_BOUND_US`, and a ping of several requests (the RAM service's lookup is five) has
/// that for each of them. The tail the pings show (up to 52 ms) is the lost lift of the holder
/// (stafeto-design#745); both checks are expected to fail until it is fixed, so they are
/// numbers for information.
pub fn ping_bounds(all: &[Numbers]) -> Vec<String> {
    SERVICES
        .iter()
        .zip(all)
        .map(|(name, n)| {
            let per_ping = n.ping_requests / n.pings.max(1);
            let request = if n.ping_worst_request_us <= REQUEST_BOUND_US { "held" } else { "not held" };
            let ping = if n.ping_max_us <= per_ping.max(1) * REQUEST_BOUND_US { "held" } else { "not held" };
            format!(
                "service-budget: {name}: {per_ping} requests per ping, worst request {} us (bound {REQUEST_BOUND_US}: {request}), worst ping {} us, mean {} us (bound {} us: {ping}); expected not held until #745",
                n.ping_worst_request_us,
                n.ping_max_us,
                n.ping_mean_us,
                per_ping.max(1) * REQUEST_BOUND_US
            )
        })
        .collect()
}

/// The numbers of the lines judged: `parse` and the control phase.
pub fn judge(lines: &[String]) -> Result<(), String> {
    // The loop's reply of the most bytes with a handle, and the refusal of one byte more.
    if !lines
        .iter()
        .any(|l| l == "svcbudget replies whole_with_handle=1 server_saw=3 took_handles=1")
    {
        return Err(format!(
            "the replies phase: {:?}",
            lines.iter().find(|l| l.starts_with("svcbudget replies"))
        ));
    }
    verdict(&parse(lines)?, &parse_phase(lines, "control")?)
}

pub fn verdict(all: &[Numbers], control: &[(u64, u64, u64)]) -> Result<(), String> {
    for (name, n) in SERVICES.iter().zip(all) {
        if n.share_greedy == 0 || n.ping_greedy == 0 || n.pings == 0 || n.ping_failed != 0 {
            return Err(format!(
                "{name}: the clients got no answers (greedy {} and {}, pings {}, failed {})",
                n.share_greedy, n.ping_greedy, n.pings, n.ping_failed
            ));
        }
        for &(l, _, median) in &n.windows {
            let Some(&(_, _, base)) = control.iter().find(|c| c.0 == l) else {
                return Err(format!("no control for the window of {l} ms"));
            };
            let bound = base.saturating_sub(allowed_loss(name));
            if CHECKED_WINDOWS.contains(&l) && median < bound {
                return Err(format!(
                    "{name}: the victim kept {median} per mille in a window of {l} ms (the control {base}), under {bound}: the service took the CPU above it"
                ));
            }
        }
        // The client at 40 gets its answer (at least one ping answered). The waits are printed for
        // information: with the dear requests queued, the pings of the pipe and terminal
        // services wait up to 180 ms behind a request in hand and the RAM service's lookups
        // (jobs of several steps) take 2 ms on the average with the lift of the holder of a
        // notification, over the 750 us of one step: open findings for the kernel part.
    }
    Ok(())
}

/// The lines each service prints when it runs its request thread under its budget, and the
/// console driver's (`uart`, or `virtio-console` on the images of Apple's framework).
pub fn require_service_budget_lines(lines: &[String]) -> Result<(), String> {
    for service in SERVICES {
        let wanted = format!("{service}: serve runs under its budget");
        if !lines.iter().any(|l| l.contains(&wanted)) {
            return Err(format!("no line {wanted:?}: the service runs unbudgeted"));
        }
    }
    let driver = ["uart", "virtio-console"].iter().any(|d| {
        lines
            .iter()
            .any(|l| l.contains(&format!("{d}: serve runs under its budget")))
    });
    if !driver {
        return Err(
            "no line \"uart: serve runs under its budget\": the console driver runs unbudgeted"
                .to_owned(),
        );
    }
    Ok(())
}

/// One run of the probe on the image `image` (built from `programs`): the lines of the console.
fn run_image(
    name: &'static str,
    programs: &'static [crate::ImageProgram],
) -> Result<Vec<String>, String> {
    run_image_on(name, programs, 2)
}

/// `run_image` on `cpus` CPUs.
fn run_image_on(
    name: &'static str,
    programs: &'static [crate::ImageProgram],
    cpus: usize,
) -> Result<Vec<String>, String> {
    let kernel = probe_kernel(programs)?;
    run_image_on_kernel(name, programs, cpus, &kernel)
}

/// `run_image_on` on the kernel `kernel` (a kernel with a deliberate break of its own).
fn run_image_on_kernel(
    name: &'static str,
    programs: &'static [crate::ImageProgram],
    cpus: usize,
    kernel: &crate::Artifacts,
) -> Result<Vec<String>, String> {
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let outcome = qemu::on_cpus(cpus, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        cmd.args(qemu::ICOUNT);
        qemu::run_until(cmd, TIMEOUT, Some("svcbudget DONE"))
    })?;
    if outcome.timed_out || !outcome.stopped_on_marker {
        let why = outcome
            .lines
            .iter()
            .position(|l| l.contains("panicked"))
            .map(|i| {
                outcome.lines[i..]
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ")
            });
        let tail = outcome.lines.iter().rfind(|l| l.starts_with("svcbudget"));
        return Err(format!(
            "the probe did not finish: {:?}{} (last line of the probe: {tail:?})",
            outcome.lines.last(),
            why.map_or(String::new(), |w| format!(" ({w})"))
        ));
    }
    for line in outcome
        .lines
        .iter()
        .filter(|l| l.starts_with("svcbudget") || l.contains(": serve "))
    {
        println!("  {line}");
    }
    Ok(outcome.lines)
}

/// What the one-CPU probe measured for one service.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct One {
    pub cycles: u64,
    pub worst10: u64,
    pub median10: u64,
    pub c_us: u64,
    pub e_us: u64,
    /// The budget of the console driver's stub (`CONSOLE_BUDGETS`): whether the probe had a copy,
    /// and the time it ran and the times it ran out over the phase. The driver's part of the
    /// loss is bounded by that budget (`terms::service_us`), so its overruns are no special case.
    pub driver_budget: bool,
    pub driver_ran_us: u64,
    pub driver_overruns: u64,
    /// The worst window of ten cycles, when the victim made one.
    pub worst: Option<Worst>,
    /// The ticks of the `serve` budget charged in the phase, its bound and its floor, in
    /// microseconds.
    pub ran_us: u64,
    pub ran_bound_us: u64,
    pub ran_floor_us: u64,
    pub requests_per_ping: u64,
    pub worst_request_us: u64,
    pub worst_wait_us: u64,
    pub s_max_us: u64,
    pub s0_us: u64,
    pub bound_us: u64,
}

/// The worst window of ten cycles of one phase, as the probe prints it (`svcbudget1 <name>
/// worst`), in microseconds, with the counters the gate judges it by (`terms::Account`).
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Worst {
    pub r_us: u64,
    pub w_us: u64,
    pub n: u64,
    pub account: terms::Account,
    /// The cost of one timer event of each budget of `terms::BUDGETS`, from the control phase.
    pub e: [u64; 4],
    pub pending_max: u64,
    /// The windows of the phase and those an invalid cycle left out.
    pub windows: u64,
    pub invalid: u64,
    pub share: u64,
}

fn four(line: &str, key: &str) -> Result<[u64; 4], String> {
    let text = line
        .split_whitespace()
        .find_map(|part| part.strip_prefix(key))
        .ok_or_else(|| format!("missing {key} in {line:?}"))?;
    let numbers: Vec<u64> = text
        .split(',')
        .map(|n| n.parse().map_err(|e| format!("bad {key} in {line:?}: {e}")))
        .collect::<Result<_, String>>()?;
    numbers
        .try_into()
        .map_err(|_| format!("{key} is not four numbers in {line:?}"))
}

impl Worst {
    fn read(line: &str) -> Result<Worst, String> {
        let (e250, e75) = (number(line, "e250=")?, number(line, "e75=")?);
        let w = Worst {
            r_us: number(line, "R_us=")?,
            w_us: number(line, "W_us=")?,
            n: number(line, "n=")?,
            account: terms::Account {
                loss: number(line, "loss_us=")?,
                l: number(line, "l_us=")?,
                ran_w: four(line, "ran_w=")?,
                k_w: four(line, "k_w=")?,
                ran_l: four(line, "ran_l=")?,
                k_l: four(line, "k_l=")?,
                init_w: number(line, "init_us=")?,
            },
            // The RAM service's budget is the one of 250 us.
            e: [e250, e75, e75, e75],
            pending_max: number(line, "pending_max=")?,
            windows: number(line, "windows=")?,
            invalid: number(line, "invalid=")?,
            share: number(line, "share=")?,
        };
        if w.account.loss != terms::loss_us(w.r_us, w.w_us) {
            return Err(format!(
                "the loss of the worst window is not W - R: {line:?}"
            ));
        }
        Ok(w)
    }
}

/// The lines of the one-CPU probe for each service.
pub fn parse_one(lines: &[String]) -> Result<Vec<One>, String> {
    check_finished(lines)?;
    SERVICES
        .iter()
        .map(|name| parse_service(lines, name, true))
        .collect()
}

/// The lines of the probe of an image that runs the starvation phase of one service alone.
pub fn parse_starve_only(lines: &[String], name: &str) -> Result<One, String> {
    check_finished(lines)?;
    parse_service(lines, name, false)
}

fn check_finished(lines: &[String]) -> Result<(), String> {
    if !lines.iter().any(|l| l == "svcbudget DONE") {
        return Err(format!("the probe did not finish: {:?}", lines.last()));
    }
    if !lines
        .iter()
        .any(|l| l == "svcbudget replies whole_with_handle=1 server_saw=3 took_handles=1")
    {
        return Err("the replies phase failed".into());
    }
    Ok(())
}

/// The lines of one service: a `FAILED` line (for example `no ran-<service>`, init gave the probe
/// no copy of the budget) rejects the run.
fn parse_service(lines: &[String], name: &str, level40: bool) -> Result<One, String> {
    let prefix = format!("svcbudget1 {name} ");
    let mut one = One::default();
    let (mut starved, mut leveled) = (false, !level40);
    for line in lines.iter().filter_map(|l| l.strip_prefix(&prefix)) {
        if line.starts_with("FAILED") {
            return Err(format!("{name}: {line}"));
        }
        if line.starts_with("starve ") {
            starved = true;
            one.cycles = number(line, "cycles=")?;
            one.e_us = number(line, "e_us=")?;
            one.worst10 = number(line, "worst10=")?;
            one.median10 = number(line, "median10=")?;
            one.c_us = number(line, "c_us=")?;
            one.ran_us = number(line, "ran_us=")?;
            one.ran_bound_us = number(line, "ran_bound_us=")?;
            one.ran_floor_us = number(line, "ran_floor_us=")?;
            one.driver_budget = number(line, "driver_budget=")? != 0;
            one.driver_ran_us = number(line, "driver_ran_us=")?;
            one.driver_overruns = number(line, "driver_overruns=")?;
        } else if line.starts_with("worst R_us=") {
            one.worst = Some(Worst::read(line)?);
        } else if line.starts_with("level40 ") {
            leveled = true;
            one.requests_per_ping = number(line, "requests_per_ping=")?;
            one.worst_request_us = number(line, "worst_request_us=")?;
            one.worst_wait_us = number(line, "worst_wait_us=")?;
            one.s_max_us = number(line, "s_max_us=")?;
            one.s0_us = number(line, "s0_us=")?;
            one.bound_us = number(line, "bound_us=")?;
        }
    }
    if !starved || !leveled {
        return Err(format!("{name}: the lines of the phases are missing"));
    }
    Ok(one)
}

/// The account of one service's budget in the starvation phase: it charged at most
/// `ceil(P / T) * C` and one overrun, and at least one C.
pub fn verdict_ran_of(name: &str, o: &One) -> Result<(), String> {
    if o.ran_us > o.ran_bound_us {
        return Err(format!(
            "{name}: the budget charged {} us in the phase, over {} us (ceil(P / T) * C and one overrun)",
            o.ran_us, o.ran_bound_us
        ));
    }
    if o.ran_us < o.ran_floor_us {
        return Err(format!(
            "{name}: the budget charged {} us in the phase, under {} us: the service is not under its budget or was not asked",
            o.ran_us, o.ran_floor_us
        ));
    }
    Ok(())
}

pub fn verdict_ran(all: &[One]) -> Result<(), String> {
    for (name, o) in SERVICES.iter().zip(all) {
        verdict_ran_of(name, o)?;
    }
    Ok(())
}

/// The starvation gate of the one-CPU probe: each budget's account over the phase holds
/// (`verdict_ran`), the victim made its cycles, and half of its windows or more have clean
/// samples. A worst window that breaks one of the three checks of its account
/// (`terms::Account::breaches`, stafeto/stafeto#493) fails the row, with every breach named.
pub fn verdict_starve(all: &[One]) -> Result<(), String> {
    verdict_ran(all)?;
    let mut breaches = Vec::new();
    for (name, o) in SERVICES.iter().zip(all) {
        if o.cycles < 100 {
            return Err(format!(
                "{name}: the victim made {} cycles, under 100",
                o.cycles
            ));
        }
        let Some(w) = &o.worst else {
            return Err(format!("{name}: no window of ten cycles to judge"));
        };
        if 2 * (w.windows - w.invalid) < w.windows {
            return Err(format!(
                "{name}: {} of {} windows hold a cycle with no clean sample",
                w.invalid, w.windows
            ));
        }
        let a = &w.account;
        println!(
            "service-budget: {name}: worst window R {} us, W {} us, l {} us, n {}, loss {} us = ran {:?} + init {} + events {} + 20 + left {} (left from {} to {}; over the whole window ran {:?}, overruns {:?}; loose bound {} us; pending at most {}; {} of {} windows invalid)",
            w.r_us,
            w.w_us,
            a.l,
            w.n,
            a.loss,
            a.ran_w,
            a.init_w,
            a.events_w(w.e),
            a.left(w.e),
            a.floor(w.e),
            terms::B_K_US,
            a.ran_l,
            a.k_l,
            a.loose_bound(w.e),
            w.pending_max,
            w.invalid,
            w.windows,
        );
        for broken in a.breaches(w.e) {
            println!("service-budget: {name}: BREACH: {broken}");
            breaches.push(format!("{name}: {broken}"));
        }
    }
    if !breaches.is_empty() {
        return Err(format!(
            "the victim's worst window breaks its account: {}",
            breaches.join("; ")
        ));
    }
    Ok(())
}

/// The level-40 gate of the one-CPU probe: a request of the thread at 40 waits for the request
/// in hand (1.1 times the longest request of the dear kind alone, measured with the budget
/// fresh), its own work, one stretch of the kernel, one round trip, the budgets of the three
/// services above 40 and the work of init at most (the formula above `level40` in the probe).
pub fn verdict_level40(all: &[One]) -> Result<(), String> {
    for (name, o) in SERVICES.iter().zip(all) {
        if o.worst_request_us > o.bound_us {
            return Err(format!(
                "{name}: a request of the thread at 40 waited {} us, over {} us ({} requests a ping)",
                o.worst_request_us, o.bound_us, o.requests_per_ping
            ));
        }
    }
    Ok(())
}

fn one_table(all: &[One]) {
    for (name, o) in SERVICES.iter().zip(all) {
        println!(
            "service-budget: {name}: worst 10 cycles {} per mille of the victim's active time (median {}, bound {}; C {} us, e {} us, left {} us of the loss); budget charged {} us of at most {} (at least {}); level 40: {} requests a ping, worst request {} us, worst wait {} us, bound {} us, headroom {} us (s_max {} us from the probe's own unloaded measurement, s0 {} us)",
            o.worst10,
            o.median10,
            o.worst.as_ref().map_or_else(
                || "n/a".to_owned(),
                |w| terms::share_bound_permille(w.r_us, w.account.loose_bound(w.e)).to_string()
            ),
            o.c_us,
            o.e_us,
            o.worst
                .as_ref()
                .map_or_else(|| "n/a".to_owned(), |w| w.account.left(w.e).to_string()),
            o.ran_us,
            o.ran_bound_us,
            o.ran_floor_us,
            o.requests_per_ping,
            o.worst_request_us,
            o.worst_wait_us,
            o.bound_us,
            o.bound_us as i64 - o.worst_request_us as i64,
            o.s_max_us,
            o.s0_us
        );
    }
}

/// `cargo xtask service-budget`: the one-CPU probe, gated. `two-cpu` runs the two-CPU probe, whose
/// numbers are printed for information (QEMU under -icount runs the vCPUs in turn with one instruction
/// counter, so a busy CPU 1 advances the clock of CPU 0 while it executes nothing).
pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [] => {}
        [word] if word == "two-cpu" => return run_two_cpu(),
        [word] if word == "breaks" => return breaks(None),
        [word, only] if word == "breaks" => return breaks(Some(only)),
        _ => {
            return Err(
                "usage: cargo xtask service-budget [two-cpu | breaks [ramfs|pipe|tty|init|uncounted|free|relift|core]]"
                    .into(),
            );
        }
    }
    let lines = run_image_on(
        "boot-service-budget-1.img",
        &crate::SERVICE_BUDGET_PROGRAMS,
        1,
    )?;
    require_service_budget_lines(&lines)?;
    let all = parse_one(&lines)?;
    one_table(&all);
    verdict_starve(&all)?;
    verdict_level40(&all)?;
    for service in SERVICES {
        let wanted = format!("init: {service} budget serve: at least");
        if let Some(line) = lines.iter().find(|l| l.contains(&wanted)) {
            println!("service-budget: journal: {line}");
        }
    }
    println!("service-budget: the three services keep their budgets (one CPU)");
    core_run()
}

/// The services of the image of the process, clock and entropy services, in its order.
const CORE_SERVICES: [&str; 3] = ["posix", "clock", "entropy"];

/// The services of CORE_SERVICES whose `serve` budget did not charge between one C and
/// `ceil(P / T) * C` with one overrun, each with its figures; an error when the lines do not give
/// them, or the clients of a service got no answer.
fn core_breaches(lines: &[String]) -> Result<Vec<(&'static str, String)>, String> {
    if !lines.iter().any(|l| l == "svcbudget DONE") {
        return Err(format!("the probe did not finish: {:?}", lines.last()));
    }
    let mut breaches = Vec::new();
    for name in CORE_SERVICES {
        let prefix = format!("svcbudget2 {name} ");
        let line = lines
            .iter()
            .find(|l| l.starts_with(&prefix))
            .ok_or_else(|| format!("{name}: no line of its phase"))?;
        let ran = number(line, "ran_us=")?;
        let (bound, floor) = (
            number(line, "ran_bound_us=")?,
            number(line, "ran_floor_us=")?,
        );
        if number(line, "requests=")? == 0 {
            return Err(format!("{name}: the clients got no answers: {line}"));
        }
        if ran > bound || ran < floor {
            breaches.push((
                name,
                format!("{name}: the budget charged {ran} us, outside {floor} to {bound}"),
            ));
        }
    }
    Ok(breaches)
}

fn core_run() -> Result<(), String> {
    let lines = run_image_on(
        "boot-service-budget-core.img",
        &crate::SERVICE_BUDGET_CORE_PROGRAMS,
        1,
    )?;
    for service in CORE_SERVICES {
        let wanted = format!("{service}: serve runs under its budget");
        if !lines.iter().any(|l| l.contains(&wanted)) {
            return Err(format!("no line {wanted:?}: the service runs unbudgeted"));
        }
    }
    let breaches = core_breaches(&lines)?;
    if !breaches.is_empty() {
        let said: Vec<String> = breaches.into_iter().map(|(_, said)| said).collect();
        return Err(said.join("; "));
    }
    println!("service-budget: the process, clock and entropy services keep their budgets");
    Ok(())
}

/// The image in which the process, clock and entropy services bind no budget: the gate fails on
/// each of the three.
fn core_break() -> Result<(), String> {
    let lines = run_image_on(
        "boot-service-budget-core-unbound.img",
        &crate::SERVICE_BUDGET_CORE_UNBOUND,
        1,
    )?;
    let breaches = core_breaches(&lines)?;
    for name in CORE_SERVICES {
        let Some((_, said)) = breaches.iter().find(|(n, _)| *n == name) else {
            return Err(format!(
                "the gate passed on the unbound {name}: its budget is not judged"
            ));
        };
        println!("budget-breaks: the gate fails on the unbound {name} ({said})");
    }
    Ok(())
}

fn run_two_cpu() -> Result<(), String> {
    let lines = run_image("boot-service-budget.img", &crate::SERVICE_BUDGET_PROGRAMS)?;
    require_service_budget_lines(&lines)?;
    // Printed for information (the two-CPU probe is no oracle).
    if let Err(e) = judge(&lines) {
        println!(
            "service-budget: two-CPU numbers off the old bounds (printed for information): {e}"
        );
    }
    for line in ping_bounds(&parse(&lines)?) {
        println!("{line}");
    }
    // The stress phase, printed for information: 24 queued clients of the pipe service (issue #750).
    if let Ok(w) = parse_phase(&lines, "pipe24") {
        let median = w.iter().find(|w| w.0 == 10).map_or(0, |w| w.2);
        println!(
            "service-budget: pipe with 24 queued clients: the victim keeps a median of {median} per mille in 10 ms (printed for information)"
        );
    }
    // Init's journal of the overruns (the budgets of these services have a NOTIFY place since the
    // journal): a service that ran out of its budget under the load has a line.
    for service in SERVICES {
        let wanted = format!("init: {service} budget serve: at least");
        match lines.iter().find(|l| l.contains(&wanted)) {
            Some(line) => println!("service-budget: journal: {line}"),
            None => {
                return Err(format!(
                    "no line {wanted:?} in init's journal of the overruns"
                ));
            }
        }
    }
    println!("service-budget: the three services keep their budgets");
    Ok(())
}

/// `cargo xtask budget-breaks`, the part of the services, on one CPU: the image in which one
/// service binds no budget is caught by the missing line `<service>: serve runs under its budget`
/// (the victim's numbers there are printed for information: see the comment in the function); the
/// level-40 numbers of the kernel with the holder not lifted again (`break-relift-notice`,
/// `break-relift-reply`) are printed for information and the kernel tests of `budget-hog`'s breaks
/// judge both; and the host tests of init fail on init that passes no `free`.
pub fn breaks(only: Option<&str>) -> Result<(), String> {
    if only.is_none_or(|only| only == "core") {
        core_break()?;
    }
    for (service, name, programs) in [
        (
            "ramfs",
            "boot-service-budget-ramfs-unbound.img",
            &crate::SERVICE_BUDGET_RAMFS_UNBOUND,
        ),
        (
            "pipe",
            "boot-service-budget-pipe-unbound.img",
            &crate::SERVICE_BUDGET_PIPE_UNBOUND,
        ),
        (
            "tty",
            "boot-service-budget-tty-unbound.img",
            &crate::SERVICE_BUDGET_TTY_UNBOUND,
        ),
    ] {
        if only.is_some_and(|only| only != service) {
            continue;
        }
        let lines = run_image_on(name, programs, 1)
            .map_err(|e| format!("the one-CPU probe on the unbound {service}: {e}"))?;
        let e = crate::caught::probe(
            require_service_budget_lines(&lines),
            &format!("{service} that binds no budget"),
            &format!("no line \"{service}: serve runs under its budget\""),
        )?;
        println!("budget-breaks: {service} that binds no budget is caught ({e})");
        // The victim's share cannot catch an unbound service: the work the clients refill in a
        // cycle of 1 ms (24 clients, the dearest request each service offers) is 14, 61 and 39 us
        // of service CPU for ramfs, pipe and tty, so an unbound service takes 2 to 8 per cent of
        // the victim's 0.8 ms, never most of it. The account of the budget catches it: the
        // budget of a service that binds none charges nothing, which is under its floor of one
        // C, so the gate must fail on this image.
        // A run that could not read the account (`FAILED no ran-<service>`, the phase lines
        // missing) is an error of the probe and no catch.
        let one = parse_starve_only(&lines, service)
            .map_err(|e| format!("the one-CPU probe on the unbound {service}: {e}"))?;
        match verdict_ran_of(service, &one) {
            Err(e) => println!("budget-breaks: the gate fails on the unbound {service} ({e})"),
            Ok(()) => {
                return Err(format!(
                    "the gate passed on the unbound {service}: its budget charged {} us",
                    one.ran_us
                ));
            }
        }
    }
    for (what, key, name, programs, word) in [
        (
            "init spinning 500 us in each reply to a HEARTBEAT",
            "init",
            "boot-service-budget-beat-spin.img",
            &crate::SERVICE_BUDGET_BEAT_SPIN,
            "init ran",
        ),
        (
            "a thread above the victim that no counter covers",
            "uncounted",
            "boot-service-budget-uncounted.img",
            &crate::SERVICE_BUDGET_UNCOUNTED,
            "explained by no counter",
        ),
    ] {
        if only.is_some_and(|only| only != key) {
            continue;
        }
        let lines = run_image_on(name, programs, 1)
            .map_err(|e| format!("the one-CPU probe with {what}: {e}"))?;
        let all = parse_one(&lines).map_err(|e| format!("the one-CPU probe with {what}: {e}"))?;
        // The row itself fails, on a breach that names what the break does.
        match verdict_starve(&all) {
            Err(why) if why.contains("breaks its account") && why.contains(word) => {
                println!("budget-breaks: the gate fails with {what} ({why})")
            }
            other => return Err(format!("the gate passes {what}: {other:?}")),
        }
    }
    for (what, variant, key) in [
        (
            "a holder not lifted again after a notification",
            Variant::LiftAgainNotice,
            "relift",
        ),
        (
            "a holder not lifted again after the reply of reply_receive",
            Variant::LiftAgainReply,
            "relift",
        ),
    ] {
        if only.is_some_and(|only| only != key) {
            continue;
        }
        let kernel = build(variant)?;
        let lines = run_image_on_kernel(
            "boot-service-budget-1.img",
            &crate::SERVICE_BUDGET_PROGRAMS,
            1,
            &kernel,
        )
        .map_err(|e| format!("the one-CPU probe on the kernel with {what}: {e}"))?;
        // Printed for information: the worst request of the level-40 phase of the pipe moves by more
        // than 130 us with the image alone (359 to 535 us on the unbroken kernel, 462 us on the
        // kernel with `break-relift-reply`), so this gate cannot tell the broken build from the
        // unbroken one. The kernel tests `a_receive_that_takes_a_notification_above_a_request_keeps_the_lift`
        // and `a_reply_between_the_halves_keeps_the_lift_a_queued_request_gave` are the judges
        // (`budget-breaks` runs both on their breaks).
        let all = parse_one(&lines)
            .map_err(|e| format!("the one-CPU probe on the kernel with {what}: {e}"))?;
        one_table(&all);
        let worst = SERVICES
            .iter()
            .zip(&all)
            .map(|(name, o)| format!("{name} {} us (bound {} us)", o.worst_request_us, o.bound_us))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "budget-breaks: with {what} the level-40 phase measured {worst}; printed for information, the kernel tests judge it"
        );
    }
    if only.is_some_and(|only| only != "free") {
        return Ok(());
    }
    crate::caught::host_break(
        &["-p", "init", "--lib", "--features", "break-record-free"],
        "table::tests::init_passes_the_free_level_of_the_record_to_process_create",
        "assertion `left == right` failed",
    )?;
    println!("budget-breaks: break-record-free fails the host tests of init");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(shares: [u64; 3]) -> Vec<String> {
        let mut out = vec![
            "svcbudget START hz=62500000".to_owned(),
            "svcbudget replies whole_with_handle=1 server_saw=3 took_handles=1".to_owned(),
        ];
        for l in [1, 5, 10] {
            out.push(format!(
                "svcbudget control window={l} min_share=800 median_share=900"
            ));
        }
        for (name, share) in SERVICES.iter().zip(shares) {
            for l in [1, 5, 10] {
                out.push(format!(
                    "svcbudget {name} window={l} min_share={share} median_share={share}"
                ));
            }
            out.push(format!(
                "svcbudget {name} share greedy=400 greedy_failed=0 gap_us=40 status=0"
            ));
            out.push(format!(
                "svcbudget {name} ping n=90 failed=0 max_us=100 over_750us=0 requests=90 worst_request_us=60 mean_us=50 worst_at_ms=3 greedy=500 greedy_failed=0 status=0"
            ));
        }
        out.push("svcbudget DONE".to_owned());
        out
    }

    #[test]
    fn the_numbers_of_the_phases_are_read_and_judged() {
        let all = parse(&lines([990, 990, 990])).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(
            all[0].windows,
            [(1, 990, 990), (5, 990, 990), (10, 990, 990)]
        );
        assert_eq!(
            (all[1].pings, all[1].ping_max_us, all[1].ping_greedy),
            (90, 100, 500)
        );
        assert!(judge(&lines([990, 990, 990])).is_ok());
        // A service that starves the victim fails, whichever it is.
        for (i, name) in SERVICES.iter().enumerate() {
            let mut shares = [990; 3];
            shares[i] = 300;
            let e = judge(&lines(shares)).unwrap_err();
            assert!(e.starts_with(name), "{e}");
        }
        assert!(parse(&lines([990; 3])[..5]).is_err());
    }

    #[test]
    fn the_loss_a_budget_may_cause_is_its_share_with_the_margin() {
        // The RAM service in a window of 10 ms: 3 periods of 260 us, and 30 per mille of margin.
        assert_eq!(allowed_loss("ramfs"), 50 + 50);
        assert_eq!(allowed_loss("pipe"), 15 + 50);
        assert_eq!(allowed_loss("tty"), 15 + 50);
    }

    #[test]
    fn the_lines_of_the_budgets_are_required_of_each_service() {
        let mut all: Vec<String> = SERVICES
            .iter()
            .map(|s| format!("{s}: serve runs under its budget"))
            .collect();
        // The console driver's line is required too.
        assert!(
            require_service_budget_lines(&all)
                .unwrap_err()
                .contains("console driver")
        );
        all.push("uart: serve runs under its budget".to_owned());
        assert!(require_service_budget_lines(&all).is_ok());
        let mut vz = all.clone();
        vz.pop();
        vz.push("virtio-console: serve runs under its budget".to_owned());
        assert!(require_service_budget_lines(&vz).is_ok());
        all.remove(1);
        assert!(
            require_service_budget_lines(&all)
                .unwrap_err()
                .contains("pipe")
        );
    }

    #[test]
    fn a_probe_with_no_copy_of_a_budget_is_rejected_and_not_read_as_zero() {
        let lines: Vec<String> = [
            "svcbudget replies whole_with_handle=1 server_saw=3 took_handles=1",
            "svcbudget1 ramfs FAILED no ran-ramfs",
            "svcbudget DONE",
        ]
        .map(str::to_owned)
        .to_vec();
        assert!(
            parse_starve_only(&lines, "ramfs")
                .unwrap_err()
                .contains("no ran-ramfs")
        );
    }

    fn run_lines(ran: u64) -> Vec<String> {
        [
            "svcbudget replies whole_with_handle=1 server_saw=3 took_handles=1".to_owned(),
            format!("svcbudget1 tty starve clients=24 cycles=150 worst10=923 median10=957 c_us=75 e_us=30 ran_us={ran} ran_bound_us=2919 ran_floor_us=75 phase_us=155000 driver_budget=1 driver_ran_us=900 driver_overruns=0"),
            "svcbudget1 tty worst R_us=8000 W_us=8667 l_us=10470 n=2 loss_us=667 ran_w=0,0,225,150 k_w=0,0,2,0 ran_l=0,0,260,400 k_l=0,0,2,0 init_us=40 pending_max=3 windows=150 invalid=2 e250=40 e75=30 share=923".to_owned(),
            "svcbudget DONE".to_owned(),
        ]
        .to_vec()
    }

    #[test]
    fn the_worst_window_is_read_with_its_counters() {
        let one = parse_starve_only(&run_lines(2175), "tty").unwrap();
        let w = one.worst.clone().unwrap();
        assert_eq!(
            (w.r_us, w.account.l, w.n, w.account.loss),
            (8000, 10470, 2, 667)
        );
        assert_eq!(
            (w.account.ran_w, w.account.k_w, w.account.init_w),
            ([0, 0, 225, 150], [0, 0, 2, 0], 40)
        );
        assert_eq!((w.windows, w.invalid, w.e), (150, 2, [40, 30, 30, 30]));
        assert!(one.driver_budget && one.driver_ran_us == 900);
        // Events of the two active budgets: tty 2 * 30 * 3, the driver 2 * 30 * 1; left
        // 667 - 375 - 40 - 240 - 20.
        assert_eq!(w.account.left(w.e), -8);
        assert!(w.account.breaches(w.e).is_empty());
        assert!(verdict_starve(&[one.clone(), one.clone(), one]).is_ok());
    }

    /// A breach of the worst window fails the row, and each service's is named.
    #[test]
    fn a_breach_of_the_worst_window_fails_the_row() {
        let mut one = parse_starve_only(&run_lines(2175), "tty").unwrap();
        one.worst.as_mut().unwrap().account.loss += 10_000;
        let why = verdict_starve(&[one.clone(), one.clone(), one]).unwrap_err();
        assert!(why.contains("breaks its account"), "{why}");
        assert!(why.contains("ramfs: ") && why.contains("tty: "), "{why}");
    }

    /// The bound counts the budgets of the probe's table by `terms::BUDGETS`, and the cap on
    /// init's time counts them too: every record but the probe has its one budget there, with
    /// the same C and T.
    #[test]
    fn the_budgets_of_the_bound_are_those_of_the_table() {
        let of_table: Vec<(&str, u64, u64)> = init::table::ramfs::SERVICE_BUDGET_TABLE
            .iter()
            .filter(|r| r.name != "ramfs-probe")
            .map(|r| {
                assert_eq!(r.budgets.len(), 1, "{}: one budget", r.name);
                let b = &r.budgets[0];
                (r.name, b.c_ns / 1_000, b.t_ns / 1_000)
            })
            .collect();
        let mut counted = terms::BUDGETS.to_vec();
        let mut given = of_table.clone();
        counted.sort_unstable();
        given.sort_unstable();
        assert_eq!(given, counted);
    }

    #[test]
    fn a_worst_window_whose_loss_is_not_w_minus_r_is_a_fault_of_the_probe() {
        let mut lines = run_lines(2175);
        lines[2] = lines[2].replace("loss_us=667", "loss_us=668");
        assert!(
            parse_starve_only(&lines, "tty")
                .unwrap_err()
                .contains("not W - R")
        );
    }

    #[test]
    fn a_phase_with_no_window_or_mostly_invalid_windows_fails() {
        let mut lines = run_lines(2175);
        lines[2] = lines[2].replace("invalid=2", "invalid=76");
        let one = parse_starve_only(&lines, "tty").unwrap();
        assert!(
            verdict_starve(&[one.clone(), one.clone(), one])
                .unwrap_err()
                .contains("no clean sample")
        );
        let mut none = parse_starve_only(&run_lines(2175), "tty").unwrap();
        none.worst = None;
        assert!(verdict_starve(&[none.clone(), none.clone(), none]).is_err());
    }

    #[test]
    fn the_unbound_images_still_fail_the_hard_part_with_the_new_lines() {
        // An unbound service charges nothing: the account fails whatever the victim lost.
        let one = parse_starve_only(&run_lines(0), "tty").unwrap();
        assert!(
            verdict_ran_of("tty", &one)
                .unwrap_err()
                .contains("not under its budget")
        );
        assert!(verdict_starve(&[one.clone(), one.clone(), one]).is_err());
    }

    #[test]
    fn the_account_of_a_budget_is_held_between_one_c_and_its_periods_and_one_overrun() {
        let one = |ran: u64| One {
            ran_us: ran,
            ran_bound_us: 31 * 250 + 444,
            ran_floor_us: 250,
            ..One::default()
        };
        assert!(verdict_ran_of("ramfs", &one(31 * 250)).is_ok());
        // A budget that charged nothing is not bound: the unbound image fails here.
        assert!(
            verdict_ran_of("ramfs", &one(0))
                .unwrap_err()
                .contains("not under its budget")
        );
        // A budget that charged more than its periods and one overrun is not enforced.
        assert!(
            verdict_ran_of("ramfs", &one(31 * 250 + 445))
                .unwrap_err()
                .contains("over")
        );
    }
}
