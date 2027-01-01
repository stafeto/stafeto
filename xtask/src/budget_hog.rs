// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the time budgets of threads (`tests/budget-hog`, spec 8)
//! under QEMU's -icount, on one CPU and on four: a hog at a high level with
//! a budget of C for each period T must not take more than C of a window of
//! T from a task of a lower level on the same CPU, with no level running
//! above the hog (with one above it, the hog may take 2C of a window of T:
//! phase `carry` measures that, within the bound of the lag), and without
//! the budget the hog starves it. The lines the probe prints are checked against
//! their bounds here; `breaks` runs the same probe on the kernels with a
//! deliberate break, each of which must fail it.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, BUDGET_HOG_PROGRAMS, Variant, build, build_boot_image, probe_kernel, qemu,
};

const TIMEOUT: Duration = Duration::from_secs(180);

/// The numbers of the probe's lines: `budget window=10 min_share=873 ...`.
fn number(line: &str, key: &str) -> Result<u64, String> {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(key))
        .ok_or_else(|| format!("missing {key} in {line:?}"))?
        .parse()
        .map_err(|e| format!("bad {key} in {line:?}: {e}"))
}

/// What the probe measured: the least share (per mille) of the victim and the
/// most time of the hog in microseconds for each window, the round trip of
/// the service's request and the victim's numbers with the notification's
/// boost.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Numbers {
    /// (window in ms, least victim share in per mille, most hog time in us,
    /// least hog time in us, times the budget ran out)
    pub windows: Vec<(u64, u64, u64, u64, u64)>,
    pub boost_n: u64,
    pub boost_max_us: u64,
    pub slot_share: u64,
    pub slot_gap_us: u64,
    pub victim_gap_us: u64,
    /// The same windows on CPU 1, when the machine has one.
    pub cpu1: Vec<(u64, u64, u64, u64, u64)>,
    pub cpu1_gap_us: u64,
    /// The requests a client with a budget made of a service whose budget
    /// was gone, and the times its budget ran out, with the service on its
    /// own CPU and on another ((0, 0) when the phase did not run).
    pub loan_same: (u64, u64),
    pub loan_other: (u64, u64),
    /// The debt phase: the client's level share in per mille with no request
    /// and, for requests of 300 us, 1.5 ms and 5 ms, (requests, share).
    pub debt_alone: u64,
    pub debt: Vec<(u64, u64)>,
    /// The requests a client at 40 made of a service that held a request
    /// of a client at 5 and had no budget, and the longest wait of one of
    /// them for the service, its own work not counted, in microseconds,
    /// with the service on its own CPU and on another ((0, 0) when the
    /// phase did not run).
    pub queue_same: (u64, u64),
    pub queue_other: (u64, u64),
    /// The overrun phase: the notifications that came, those not of count 1,
    /// the overruns the hog's budget counted, at the unbind half way and at
    /// the end; the unbind's results; the overruns of the polite thread and
    /// what its place held.
    pub overrun: Overrun,
    /// The carry phase: (window in ms, most hog time in us, least victim
    /// time in us).
    pub carry: Vec<(u64, u64, u64)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Overrun {
    pub seen: bool,
    pub notes_at_unbind: u64,
    pub overruns_at_unbind: u64,
    pub bad: u64,
    pub unbound: bool,
    pub second_refused: bool,
    pub free: bool,
    pub notes_end: u64,
    pub overruns_end: u64,
    pub polite_overruns: u64,
    pub quiet: u64,
}

/// The budget of the hog, 300 us for each 1 ms, and the longest stretch the
/// kernel runs with interrupts masked (B), in microseconds under -icount: the
/// 8 865 instructions measured (kernel-test icount) of 16 ns each, with a
/// little room.
/// The most requests of the loan phase its budget pays for: 600 us for each
/// 2 ms of the 100 ms, at 500 us a request, make 60 at most (52 measured; a
/// client that is not charged makes 181 on its CPU).
const LOAN_MOST: u64 = 64;
/// How far the debt phase's share may stand above the one of the client that
/// spins alone, in per mille.
const DEBT_MARGIN: u64 = 40;
/// The fewest requests the loan phase's client makes with the service on its
/// own CPU: the service goes from its reply to its next receive in one entry
/// (`reply_receive`), so it never waits at its low level behind the spinner
/// between two requests, and the client gets one request for each 2 ms
/// period (52 measured). The split of `reply_receive` into two entries has
/// its own kernel test (`reply_receive_takes_the_queued_request_at_its_level`)
/// and this phase does not judge it: on one CPU under -icount the count of
/// the broken kernel follows the alignment of the service's loop against the
/// budget's timer (0 to 4 NOPs before the call: 50, 50, 52, 18, 18 requests;
/// 9 with the library of main), and with the work of each request swept by
/// a prime step the broken kernel made 25 to 50 and the unbroken one 37 to
/// 50, so no bound separates them. The bound below judges the loan alone.
const LOAN_LEAST_SAME: u64 = 26;
/// The longest wait of the client at 40 of the queue phase, its own 500 us of
/// work not counted: the rest of the request in hand (500 us at most), B for
/// the kernel's longest stretch, and 100 us for the entries and the lift.
const QUEUE_WAIT_US: u64 = 500 + 150 + 100;
/// The fewest requests the queue phase's client at 40 makes: one every 4 ms.
const QUEUE_LEAST: u64 = 5;
/// The fewest overruns of the hog of the overrun phase in its 100 ms before the
/// unbind: one for each period of 1 ms, less the start.
const OVERRUNS_LEAST: u64 = 80;
const HOG_US: u64 = 300;
const B_US: u64 = 150;
/// The carry phase: the interferer's work in each 2 ms (also the lag J of the
/// hog), its budget's period, and the hog's period, in microseconds.
const CARRY_J_US: u64 = 700;
const CARRY_SPIN_PERIOD_US: u64 = 2000;
const HOG_PERIOD_US: u64 = 1000;

/// The most a server of the budget `c` and the period `t` runs in a window of
/// `l` (all in the same unit) when a chunk lags `j` behind its activation:
/// `n * c + min(c, l + j - n * t)`, `n = (l + j) / t`.
fn window_bound(l: u64, c: u64, t: u64, j: u64) -> u64 {
    let n = (l + j) / t;
    n * c + c.min(l + j - n * t)
}

pub fn parse(lines: &[String]) -> Result<Numbers, String> {
    if !lines.iter().any(|l| l.starts_with("budget START "))
        || !lines.iter().any(|l| l == "budget DONE")
    {
        return Err(format!("the probe did not finish: {:?}", lines.last()));
    }
    let mut n = Numbers::default();
    for line in lines {
        let (rest, on_cpu1) = match line.strip_prefix("budget cpu1 ") {
            Some(rest) => (rest, true),
            None => (line.strip_prefix("budget ").unwrap_or(""), false),
        };
        if let Some(rest) = rest.strip_prefix("window=") {
            let w: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|w| w.parse().ok())
                .ok_or_else(|| format!("bad window in {line:?}"))?;
            let row = (
                w,
                number(line, "min_share=")?,
                number(line, "max_hog=")?,
                number(line, "hog_min=")?,
                number(line, "overruns=")?,
            );
            if on_cpu1 {
                n.cpu1.push(row);
            } else {
                n.windows.push(row);
            }
        } else if rest.starts_with("gaps ") {
            let gap = number(line, "victim_us=")?;
            if on_cpu1 {
                n.cpu1_gap_us = gap;
            } else {
                n.victim_gap_us = gap;
            }
        } else if line.starts_with("budget debt ") {
            let share = number(line, "client_level_permille=")?;
            if line.contains("sends=false") {
                n.debt_alone = share;
            } else {
                n.debt.push((number(line, "requests=")?, share));
            }
        } else if line.starts_with("budget boost ") {
            n.boost_n = number(line, "n=")?;
            n.boost_max_us = number(line, "max_round_trip_us=")?;
        } else if line.starts_with("budget loan same ") {
            n.loan_same = (number(line, "requests=")?, number(line, "overruns=")?);
        } else if line.starts_with("budget loan other ") {
            n.loan_other = (number(line, "requests=")?, number(line, "overruns=")?);
        } else if line.starts_with("budget queue same ") {
            n.queue_same = (number(line, "requests=")?, number(line, "wait_us=")?);
        } else if line.starts_with("budget queue other ") {
            n.queue_other = (number(line, "requests=")?, number(line, "wait_us=")?);
        } else if line.starts_with("budget overrun unbind ") {
            n.overrun.seen = true;
            n.overrun.notes_at_unbind = number(line, "notes=")?;
            n.overrun.bad = number(line, "bad=")?;
            n.overrun.overruns_at_unbind = number(line, "overruns=")?;
            n.overrun.unbound = number(line, "first=")? == 1;
            n.overrun.second_refused = number(line, "second_is_bad_state=")? == 1;
            n.overrun.free = number(line, "free=")? == 1;
        } else if line.starts_with("budget overrun end ") {
            n.overrun.notes_end = number(line, "notes=")?;
            n.overrun.bad = n.overrun.bad.max(number(line, "bad=")?);
            n.overrun.overruns_end = number(line, "overruns=")?;
            n.overrun.polite_overruns = number(line, "polite_overruns=")?;
            n.overrun.quiet = number(line, "quiet=")?;
        } else if line.starts_with("budget carry window=") {
            n.carry.push((
                number(line, "window=")?,
                number(line, "hog_max_us=")?,
                number(line, "victim_min_us=")?,
            ));
        } else if line.starts_with("budget slot ") {
            n.slot_share = number(line, "min_share=")?;
            n.slot_gap_us = number(line, "max_gap_us=")?;
        }
    }
    if n.windows.len() != 3
        || n.boost_n == 0
        || n.loan_same.0 == 0
        || n.debt_alone == 0
        || n.debt.len() != 3
        || n.queue_same.0 == 0
        || !n.overrun.seen
        || n.carry.len() != 4
        || n.slot_share == 0 && n.slot_gap_us == 0
    {
        return Err(format!("the probe's lines are incomplete: {n:?}"));
    }
    Ok(n)
}

/// The bounds of the probe against what it measured.
pub fn verdict(n: &Numbers, cpus: usize) -> Result<(), String> {
    if cpus >= 2 && n.cpu1.len() != 3 {
        return Err("the probe did not run its hog on CPU 1".into());
    }
    for &(window, share, hog_most, hog_least, overruns) in n.windows.iter().chain(&n.cpu1) {
        // The hog takes the budget for each period the window touches, and
        // one longest call of the kernel (B) more.
        let most = window * HOG_US + B_US;
        if hog_most > most {
            return Err(format!(
                "the hog took {hog_most} us in a window of {window} ms: over {most}"
            ));
        }
        // The victim keeps what the hog and the trusted work leave: 70 % less
        // a tenth for the work of the kernel and the probe's own threads.
        if share < 600 {
            return Err(format!(
                "the victim got {share} per mille in a window of {window} ms: under 600"
            ));
        }
        // The budget comes back: the hog runs its budget in every window of
        // 5 ms and more.
        if window >= 5 && hog_least < window * HOG_US * 3 / 4 {
            return Err(format!(
                "the hog took {hog_least} us in a window of {window} ms: its budget did not come back"
            ));
        }
        if overruns == 0 {
            return Err("the budget of the hog never ran out".into());
        }
    }
    // The victim waits for the hog's budget and the worker's, and the
    // work of the kernel between them; a gap longer than a period is the
    // hog without a budget.
    if n.victim_gap_us.max(n.cpu1_gap_us) > 1000 - HOG_US + B_US {
        return Err(format!(
            "the victim waited {} us: over {}",
            n.victim_gap_us,
            1000 - HOG_US + B_US
        ));
    }
    // The carry: the interferer at 55 holds the CPU over the hog's
    // activation, so the hog takes more than C of a window of 1 ms, up to 2C
    // (the carry-in that "no more than C in a window of T" denies when a level
    // stands above it: no more than C and the kernel's longest stretch means
    // the phase does not test what it says).
    // It never takes more than the bound with the lag J of the interferer,
    // and the victim keeps what the busy period leaves: the window less the
    // interferer's 700 us of each 2 ms and the hog's 300 us of each 1 ms, the
    // kernel's longest stretch and a twentieth for the probe's own threads.
    for &(window, hog_most, victim_least) in &n.carry {
        let l = window * 1000;
        let most = window_bound(l, HOG_US, HOG_PERIOD_US, CARRY_J_US) + B_US;
        if hog_most > most {
            return Err(format!(
                "the hog took {hog_most} us in a window of {window} ms with a level above it: over {most}"
            ));
        }
        if window == 1 && hog_most <= HOG_US + B_US {
            return Err(format!(
                "the hog took {hog_most} us in a window of 1 ms: not over {}, the carry-in did not show",
                HOG_US + B_US
            ));
        }
        let owed =
            l.div_ceil(CARRY_SPIN_PERIOD_US) * CARRY_J_US + l.div_ceil(HOG_PERIOD_US) * HOG_US;
        let least = l.saturating_sub(owed + B_US + l / 20);
        if victim_least < least {
            return Err(format!(
                "the victim got {victim_least} us in a window of {window} ms with a hog and a level above it: under {least}"
            ));
        }
    }
    // The service's request takes its 500 us of work and no more: the boost
    // of its client stays when the budget of 200 us is gone.
    if n.boost_max_us > 700 {
        return Err(format!(
            "a request took {} us: the boost of its client did not stay with the budget gone",
            n.boost_max_us
        ));
    }
    // The loan: the 500 us of each request of a service whose budget is
    // gone are time of the client, whose budget of 600 us for each 2 ms then
    // runs out, and it makes at most 32 requests in the 50 ms of the phase
    // (a client that is not charged makes about 90 with the service on
    // another CPU).
    let mut loans = vec![("on its CPU", n.loan_same)];
    if cpus >= 2 {
        loans.push(("on another", n.loan_other));
    }
    let mut lost = Vec::new();
    for (what, (requests, overruns)) in loans {
        let least = if what == "on its CPU" {
            LOAN_LEAST_SAME
        } else {
            1
        };
        if overruns == 0 || !(least..=LOAN_MOST).contains(&requests) {
            lost.push(format!(
                "a client made {requests} requests of a service {what} whose budget was gone and its budget ran out {overruns} times"
            ));
        }
    }
    if !lost.is_empty() {
        return Err(format!(
            "{}: its work was not lent to the client ({LOAN_LEAST_SAME} to {LOAN_MOST} requests, at least one overrun)",
            lost.join("; ")
        ));
    }
    // The debt: a client with 200 us of each 2 ms that sends requests of 300
    // us, 1.5 ms and 5 ms to a service whose budget is gone keeps the level
    // above the meter no longer than it does spinning alone, and a little
    // more for the one request on top.
    for &(requests, share) in &n.debt {
        if requests == 0 || share > n.debt_alone + DEBT_MARGIN {
            return Err(format!(
                "a long request costs its client too little: {requests} requests took {share} per mille at its level, {} alone",
                n.debt_alone
            ));
        }
    }
    // The queue: a request at 40 that queues behind the request a service
    // without a budget holds lifts the service, which ends that request and
    // takes the next one in the same entry; the client waits for the rest of
    // one request and for the kernel's longest stretch; the spinner takes none of it.
    let mut queues = vec![("on its CPU", n.queue_same)];
    if cpus >= 2 {
        queues.push(("on another", n.queue_other));
    }
    for (what, (requests, wait)) in queues {
        if requests < QUEUE_LEAST || wait > QUEUE_WAIT_US {
            return Err(format!(
                "a client at 40 made {requests} requests of a service {what} that held a request of a client at 5 and waited up to {wait} us: the request that queued did not lift it (at least {QUEUE_LEAST} requests, at most {QUEUE_WAIT_US} us)"
            ));
        }
    }
    // The overruns: one notification for each overrun the budget counts,
    // each of count 1; the polite thread, which stays within its budget,
    // posts none; the unbind frees the budget and the place posts nothing
    // after it.
    let o = &n.overrun;
    if o.overruns_at_unbind < OVERRUNS_LEAST
        || o.notes_at_unbind != o.overruns_at_unbind
        || o.bad != 0
    {
        return Err(format!(
            "the place of the hog's budget got {} notifications for {} overruns ({} not of count 1; at least {OVERRUNS_LEAST} overruns, one notification for each)",
            o.notes_at_unbind, o.overruns_at_unbind, o.bad
        ));
    }
    if o.polite_overruns != 0 || o.quiet != 0 {
        return Err(format!(
            "a thread within its budget overran {} times and its place got {}",
            o.polite_overruns, o.quiet
        ));
    }
    if !o.unbound || !o.second_refused || !o.free {
        return Err(format!(
            "the unbind of the hog's budget: done {}, second refused {}, budget free {}",
            o.unbound, o.second_refused, o.free
        ));
    }
    if o.notes_end != o.notes_at_unbind || o.overruns_end != o.overruns_at_unbind {
        return Err(format!(
            "the budget went on after its unbind: {} notifications and {} overruns, {} and {} at the unbind",
            o.notes_end, o.overruns_end, o.notes_at_unbind, o.overruns_at_unbind
        ));
    }
    // The worker at 55 for each notification gets its 200 us of each
    // period and the boost of the slot goes with the budget: the victim
    // keeps 750 per mille at least, and no gap of its own passes 400 us.
    if n.slot_share < 750 || n.slot_gap_us > 400 {
        return Err(format!(
            "the boost of a notification outlived the budget: the victim got {} per mille with a gap of {} us",
            n.slot_share, n.slot_gap_us
        ));
    }
    Ok(())
}

/// One run of the probe on `cpus` CPUs with the kernel of `variant`.
pub fn probe(variant: Variant, cpus: usize) -> Result<Numbers, String> {
    let image = build_boot_image("budget-hog.img", &BUDGET_HOG_PROGRAMS, BOOT_PROFILE)?;
    // The plain kernel goes through the rule of the probe images. The kernels with a break of
    // their own keep it: init alone prints the lines of this probe, one thread at a time.
    let kernel = if variant == Variant::Normal {
        probe_kernel(&BUDGET_HOG_PROGRAMS)?
    } else {
        build(variant)?
    };
    let outcome = qemu::on_cpus(cpus, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        cmd.args(qemu::ICOUNT);
        qemu::run_until(cmd, TIMEOUT, Some("budget DONE"))
    })?;
    if outcome.timed_out || !outcome.stopped_on_marker {
        return Err(format!(
            "the probe on {cpus} CPUs did not finish: {:?}",
            outcome.lines.last()
        ));
    }
    for line in outcome.lines.iter().filter(|l| l.starts_with("budget ")) {
        println!("  [{cpus} CPUs] {line}");
    }
    parse(&outcome.lines)
}

pub fn run(args: &[String]) -> Result<(), String> {
    let cpus: Vec<usize> = match args {
        [] => vec![1, 4],
        [flag, n] if flag == "--cpus" => vec![
            n.parse()
                .ok()
                .filter(|n| (1..=8).contains(n))
                .ok_or("budget-hog --cpus expects 1..=8")?,
        ],
        _ => return Err("usage: cargo xtask budget-hog [--cpus N]".into()),
    };
    for n in cpus {
        let numbers = probe(Variant::Normal, n)?;
        verdict(&numbers, n).map_err(|e| format!("budget-hog on {n} CPUs: {e}"))?;
        println!("budget-hog: {n} CPUs pass");
    }
    Ok(())
}

/// `cargo xtask budget-break-unbound`: the share probe of the network service fails on the
/// image whose switch and stack bind no budget. The loop below the switch must lose the CPU in
/// the flood: its seconds up to the quiet ones came, and then none (a bounded wait counts that
/// silence as the catch), or it kept too little of its share. A probe that broke elsewhere
/// (the boot, the quiet seconds) fails the command.
pub fn unbound_break() -> Result<(), String> {
    match crate::fast_switch::probe(crate::fast_switch::Scenario::ShareUnbound) {
        Err(e) if crate::fast_switch::unbound_caught(&e) => {
            println!("budget-breaks: a network service that binds no budget is caught ({e})")
        }
        Err(e) => {
            return Err(format!(
                "the break (budget-unbound): the share probe broke: {e}"
            ));
        }
        Ok(()) => return Err("the break (budget-unbound) passed the share probe".into()),
    }
    Ok(())
}

/// What a part of `budget-breaks` runs.
pub type Part = fn() -> Result<(), String>;

/// The parts of `budget-breaks`, each a job of its own in a run of `ci` (they share no state, so a
/// run puts them in its pool and the longest ones start first): the name of the job and what it
/// runs. `breaks` runs them all, in this order.
pub const PARTS: [(&str, Part); 12] = [
    ("budget-breaks probes", probe_breaks),
    ("budget-breaks kernels", kernel_breaks_first),
    ("budget-breaks kernels 2", kernel_breaks_second),
    ("budget-breaks kernels 3", kernel_breaks_third),
    (HOST_PARTS[0], host_breaks_kcore),
    (HOST_PARTS[1], host_breaks_rest),
    ("budget-breaks stint", stint_breaks),
    ("budget-breaks log-wake", crate::log_quiet::breaks),
    ("budget-breaks lent", lent_breaks),
    ("budget-breaks journal", crate::budget_journal::breaks),
    ("budget-breaks services", service_breaks),
    ("budget-breaks unbound", unbound_break),
];

/// The part of `budget-breaks` that is a probe of the host's time (a share probe of four CPUs with
/// no `-icount`, which waits for a silence): a run of `ci` gives it the quiet lane.
pub const UNBOUND_PART: &str = "budget-breaks unbound";

/// The parts of `budget-breaks` that only run the host tests of crates with a break: a run of
/// `ci` gives them to the stream of the host, beside the guests. Two parts of about the same
/// time, so that two shares of a run on GitHub take them.
pub const HOST_PARTS: [&str; 2] = ["budget-breaks host tests", "budget-breaks host tests 2"];

/// `cargo xtask budget-breaks`: the probe fails on each kernel with a
/// break, the kernel tests fail the test of the level of a process on the
/// kernel that ignores it, and the host tests of kcore fail on each break
/// of the rules, the share probe of the network service fails on a service with no budget
/// bound (`break-budget-unbound`), and those of init fail the check of the shares of a CPU that lets a table
/// pass whatever its budgets take (`break-budget-share`). Every part of `PARTS` runs, one after the
/// other.
pub fn breaks() -> Result<(), String> {
    for (_, part) in PARTS {
        part()?;
    }
    Ok(())
}

/// The budget probe on each kernel with a break in the budgets.
fn probe_breaks() -> Result<(), String> {
    for (variant, what, words) in [
        (
            Variant::BudgetOff,
            "a bind that binds nothing",
            "us in a window of 1 ms: over ",
        ),
        (
            Variant::BudgetSlotKeeps,
            "a boost of a notification that outlives the budget",
            "the boost of a notification outlived the budget",
        ),
        (
            Variant::BudgetRefill,
            "a replenishment that never applies",
            "its budget did not come back",
        ),
        (
            Variant::BudgetKeepLevel,
            "a thread that keeps its level when its budget is gone",
            "us in a window of 1 ms: over ",
        ),
        (
            Variant::BudgetForgiveLoan,
            "a server whose work for a client is not lent to it",
            "its work was not lent to the client",
        ),
        (
            Variant::BudgetForgiveDebt,
            "a debt that is forgiven above two budgets",
            "a long request costs its client too little",
        ),
        (
            Variant::BudgetNoQueueLift,
            "a request that queues behind a server without a budget and does not lift it",
            "the request that queued did not lift it",
        ),
        (
            Variant::BudgetOverrunSilent,
            "an overrun that posts nothing to the budget's place",
            "the place of the hog's budget got",
        ),
    ] {
        // On four CPUs, so that the loan phase with the service on another
        // CPU runs on the break too.
        let cpus = if matches!(
            variant,
            Variant::BudgetForgiveLoan | Variant::BudgetNoQueueLift | Variant::BudgetOverrunSilent
        ) {
            4
        } else {
            1
        };
        let result = probe(variant, cpus).and_then(|n| verdict(&n, cpus));
        let e = crate::caught::probe(result, what, words)?;
        println!("budget-breaks: {what} is caught ({e})");
    }
    Ok(())
}

/// The kernel tests of the level of a process on each kernel with a break.
/// The rows of `kernel_breaks` that its first part takes, and its second: the third takes the
/// rest. Three parts of about the same number of kernel builds, `weight_breaks` among the third.
const KERNEL_BREAKS_FIRST: usize = 14;
const KERNEL_BREAKS_SECOND: usize = 13;

fn kernel_breaks_first() -> Result<(), String> {
    kernel_breaks(0, KERNEL_BREAKS_FIRST)
}

fn kernel_breaks_second() -> Result<(), String> {
    kernel_breaks(KERNEL_BREAKS_FIRST, KERNEL_BREAKS_SECOND)
}

fn kernel_breaks_third() -> Result<(), String> {
    kernel_breaks(KERNEL_BREAKS_FIRST + KERNEL_BREAKS_SECOND, usize::MAX)?;
    weight_breaks()
}

/// The kernel builds with a break that a kernel test catches: `take` rows after the first `skip`.
fn kernel_breaks(skip: usize, take: usize) -> Result<(), String> {
    for (variant, test, what) in [
        (
            Variant::BudgetNoFree,
            "a_thread_with_no_budget_works_at_the_free_level",
            "a thread with no budget above the level of its process",
        ),
        (
            Variant::BudgetChildFree,
            "a_thread_with_no_budget_works_at_the_free_level",
            "a child with more free level than its creator",
        ),
        (
            Variant::BudgetNoQueueLiftTest,
            "a_request_that_queues_lifts_a_demoted_server_of_its_cpu",
            "a request that queues and does not lift the server",
        ),
        (
            Variant::BudgetBlockedNoEventTest,
            "a_budget_that_runs_out_in_a_send_is_replenished_while_the_client_waits",
            "a budget that runs out in a send and sets no replenishment event",
        ),
        (
            Variant::RequeueNoHolderLiftTest,
            "a_replenished_client_in_the_queue_lifts_the_holder",
            "a sender that rises in the queue and lifts no holder",
        ),
        (
            Variant::QueueExpectDemotedOnlyTest,
            "a_holder_that_runs_out_behind_a_queued_sender_takes_its_level",
            "a queued sender that leaves no level with a holder that has its budget",
        ),
        (
            Variant::OweNoPayerTest,
            "a_holder_with_a_senders_level_pays_the_debt_of_its_own_request",
            "a debt passed on by a thread with no payer",
        ),
        (
            Variant::ReliftReceiverTest,
            "a_reply_between_the_halves_takes_no_level_from_a_waiting_receiver",
            "a reply between the halves that takes the level of a waiting receiver",
        ),
        (
            Variant::UnboostKeepsClientTest,
            "a_receive_ends_the_level_of_a_sender_that_is_gone",
            "a receive that leaves the level of a sender that is gone",
        ),
        (
            Variant::ReplenishKeepsLevelTest,
            "a_replenishment_drops_the_level_of_a_sender_that_is_gone",
            "a replenishment that leaves a level nobody pays for",
        ),
        (
            Variant::ReviewKeepsLoanTest,
            "a_dropped_level_takes_the_time_lent_for_it",
            "a dropped level whose lent time stays owed",
        ),
        (
            Variant::PayerNotPassedTest,
            "the_next_queued_sender_takes_the_payment_over",
            "a payer that leaves the queue and passes the payment to nobody",
        ),
        (
            Variant::RequestHolderNoPayerTest,
            "a_queued_sender_pays_for_a_request_whose_client_ended",
            "a holder of a request that names no queued sender",
        ),
        (
            Variant::PayerOverServingTest,
            "a_queued_sender_leaves_the_server_of_the_holder_named",
            "a queued sender named over the server of the holder",
        ),
        (
            Variant::ReliftUnderNoticeTest,
            "a_request_under_a_notification_leaves_its_level_to_the_holder",
            "a holder that takes a notification above a notification leaves the queued request without its level",
        ),
        (
            Variant::AskerNoPayerTest,
            "a_request_under_a_notification_leaves_its_level_to_the_holder",
            "a level from under a notification that nobody pays for",
        ),
        (
            Variant::AskerNotNextTest,
            "a_request_left_behind_a_served_one_gives_its_level",
            "a request that a take brings to the head and no channel records",
        ),
        (
            Variant::PassPayerNoAskerTest,
            "a_payer_that_leaves_under_a_notification_passes_to_the_recorded_sender",
            "a payer that leaves under a notification and passes the payment to nobody",
        ),
        (
            Variant::LiftNoRiseTest,
            "a_lift_over_a_cycle_between_two_cpus_ends",
            "a lift that goes round a cycle of two CPUs",
        ),
        (
            Variant::FireLiftWeightTest,
            "a_thread_at_63_runs_between_the_firings_of_budgets",
            "a portion of firings that takes more than one budget",
        ),
        (
            Variant::ParkedTopTest,
            "a_continuation_runs_at_the_top_parked_level",
            "a continuation queued without the top level of its parked threads",
        ),
        (
            Variant::RingEveryRequestTest,
            "upcall_requests_ring_the_cpu_of_their_target_once",
            "a thousand requests did not ring the CPU of their target once",
        ),
        (
            Variant::RingEqualLevelTest,
            "a_repeated_end_of_a_child_rings_no_cpu",
            "a repeated end of a child rang the CPU of its teardown",
        ),
        (
            Variant::RaiseBaresLevelTest,
            "a_repeated_end_of_a_child_rings_no_cpu",
            "a repeated end of a child left the level of its teardown empty for a moment",
        ),
        (
            Variant::LevelAskStandsTest,
            "a_local_level_cancels_an_older_ask",
            "a level asked by another CPU left to land over a newer one",
        ),
        (
            Variant::BoostRepeatTest,
            "a_boost_of_another_cpu_is_asked_once_for_each_rise",
            "a boost posted again for a level already asked",
        ),
        (
            Variant::CmdNoDeferTest,
            "ordinary_commands_wait_for_the_services_levels",
            "an ordinary command served under a thread at the services levels",
        ),
        (
            Variant::CmdStaysParkedTest,
            "ordinary_commands_wait_for_the_services_levels",
            "a CPU that stays marked as deferring its commands",
        ),
        (
            Variant::CmdNoDueTest,
            "ordinary_commands_wait_for_the_services_levels",
            "deferred commands with no deadline",
        ),
        (
            Variant::CmdUnstampedTest,
            "ordinary_commands_wait_for_the_services_levels",
            "a turn of commands that leaves the time of the last drain",
        ),
        (
            Variant::CmdTimersLastTest,
            "ordinary_commands_wait_for_the_services_levels",
            "a dying timer behind the commands of threads",
        ),
        (
            Variant::CmdUnmarkedTest,
            "ordinary_commands_wait_for_the_services_levels",
            "a turn of commands that passes no quiescent point",
        ),
        (
            Variant::BoostKeepReviewTest,
            "a_boost_of_another_cpu_is_asked_once_for_each_rise",
            "a level a replenishment took and no boost asked again",
        ),
        (
            Variant::BudgetOverrunSilentTest,
            "an_overrun_posts_one_notification_for_each_period",
            "an overrun that posts nothing to the budget's place",
        ),
        (
            Variant::BudgetUnbindKeepsTest,
            "unbinding_gives_a_thread_min_of_its_base_and_free",
            "an unbind that leaves the thread at the level its budget gave it",
        ),
        (
            Variant::NoticeHolderKeepsTest,
            "a_notification_holder_is_not_lifted_after_its_next_receive_or_send",
            "a thread that goes on holding a notification after its receive",
        ),
        (
            Variant::ReplyReceiveSplitTest,
            "reply_receive_takes_the_queued_request_at_its_level",
            "a reply_receive that returns to EL0 between its reply and its receive",
        ),
        (
            Variant::ReplyReceiveSplitTest,
            "reply_receive_with_a_handle_takes_the_queued_request_in_one_entry",
            "a reply_receive with a handle in its reply that returns to EL0 between its reply and its receive",
        ),
        (
            Variant::ReplyReceiveCopyTest,
            "reply_receive_copies_a_long_reply_before_it_takes_a_long_request",
            "a reply_receive that leaves the copy of its reply waiting while it takes a request",
        ),
        (
            Variant::NoticePayerNoneTest,
            "a_lift_is_not_charged_to_a_sender_that_waits_on_another_channel",
            "a lift of a notification's holder that names no payer",
        ),
        (
            Variant::LiftAgainNoticeTest,
            "a_receive_that_takes_a_notification_above_a_request_keeps_the_lift",
            "a holder that a receive of a notification leaves below a queued request",
        ),
        (
            Variant::LiftAgainReplyTest,
            "a_reply_between_the_halves_keeps_the_lift_a_queued_request_gave",
            "a holder that the reply between the halves leaves below a queued request",
        ),
        (
            Variant::BudgetUnbindNoChargeTest,
            "unbinding_gives_a_thread_min_of_its_base_and_free",
            "an unbind that does not charge the stint that runs",
        ),
        (
            Variant::BudgetUnbindKeepsEventTest,
            "the_timer_of_an_unbound_budget_leaves_the_former_thread_alone",
            "an unbind that leaves the event of the budget in the heap",
        ),
        (
            Variant::BudgetExitNoChargeTest,
            "the_stint_of_a_thread_that_ends_is_charged_to_its_budget",
            "an end of a thread that does not charge the stint that runs",
        ),
        (
            Variant::BudgetExitForgetsTest,
            "a_thread_that_ends_with_an_overrun_untold_leaves_it_to_the_next_thread",
            "an end of a thread that counts its untold overrun as told",
        ),
        (
            Variant::BudgetEventKeepsLevelTest,
            "the_event_of_a_budget_follows_the_base_of_its_thread",
            "an event of a budget that stays at the level its thread's base had",
        ),
        (
            Variant::BudgetEventKeepsLevelEl0,
            "a_raised_base_takes_the_replenishment_of_a_spent_budget_with_it",
            "a replenishment that stays at the old base of a thread that raised it",
        ),
        (
            Variant::CleanupBudgetLevelTest,
            "cleanup_of_a_budgeted_thread_waits_for_the_threads_above_32",
            "a budgeted thread whose cleanup runs at its priority",
        ),
        (
            Variant::CleanupBudgetLevelTest,
            "a_waiting_client_runs_before_the_cleanup_of_its_budgeted_server",
            "a budgeted server whose cleanup runs before its client",
        ),
        (
            Variant::CleanupBudgetLevelTest,
            "a_close_by_a_budgeted_thread_wakes_the_waiter_at_its_level",
            "a budgeted close that frees the rights of its senders first",
        ),
        (
            Variant::CleanupBudgetLevelTest,
            "a_budgeted_close_of_a_process_takes_it_apart_below_40",
            "a budgeted close that takes a process apart first",
        ),
        (
            Variant::CleanupBudgetLevelTest,
            "cleanup_keeps_its_level_when_the_budgeted_closer_ends",
            "a closer that ends and leaves cleanup at its priority",
        ),
        (
            Variant::CleanupBudgetLevelTest,
            "the_exit_of_a_budgeted_thread_takes_its_process_apart_at_32",
            "an exit that takes its process apart at its priority",
        ),
        (
            Variant::CleanupBudgetLevelTest,
            "the_fault_of_a_budgeted_thread_takes_its_process_apart_at_32",
            "a fault that takes its process apart at its priority",
        ),
        (
            Variant::CleanupTransitLevelTest,
            "a_right_a_full_table_drops_is_released_at_the_cleanup_level",
            "a right a full table drops released at the priority of the receiver",
        ),
        (
            Variant::CleanupTransitLevelTest,
            "the_rights_of_a_reply_to_a_dead_client_go_at_the_cleanup_level",
            "the rights of a reply to a dead client released at the priority of the server",
        ),
        (
            Variant::CleanupNoFloorTest,
            "cleanup_of_a_thread_whose_budget_is_gone_stays_above_its_low",
            "cleanup at the low of a thread whose budget is gone",
        ),
        (
            Variant::CloseNoTopTest,
            "a_close_by_a_budgeted_thread_wakes_the_waiter_at_its_level",
            "a close that keeps a waiter for its cause",
        ),
        (
            Variant::CeilingCleanupLevelTest,
            "a_budgeted_thread_names_levels_up_to_its_priority",
            "a level refused below the priority of its caller",
        ),
    ]
    .into_iter()
    .skip(skip)
    .take(take)
    {
        let a = build(variant)?;
        // The cycle of the lift and the interrupts of another CPU need a second CPU.
        let cpus = if matches!(
            variant,
            Variant::LiftNoRiseTest
                | Variant::RingEveryRequestTest
                | Variant::BoostRepeatTest
                | Variant::BoostKeepReviewTest
        ) {
            2
        } else {
            qemu::cpus()
        };
        let mut cmd = qemu::on_cpus(cpus, || {
            qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image))
        });
        cmd.args(qemu::HEADLESS);
        let o = qemu::run_until(cmd, Duration::from_secs(300), None)?;
        let report = qemu::parse_report(&o.lines);
        // Only the break that leaves the event of an unbound budget in the heap
        // stops the run with a panic, in the free of the budget's place after
        // an unbind: in the test before the named one or in the named one. The test before both
        // passed, and the named one did not report. Every other break must
        // fail its test cleanly.
        let panicked = variant == Variant::BudgetUnbindKeepsEventTest
            && o.lines
                .iter()
                .any(|l| l == "KERNEL PANIC: a timer where the count puts one")
            && o.lines.iter().any(|l| {
                l == "TEST unbinding_a_server_on_loan_charges_the_open_stint_to_the_client ok"
            })
            && !o
                .lines
                .iter()
                .any(|l| l.starts_with(&format!("TEST {test} ")));
        // The break that leaves the copy of the reply waiting stops the run in
        // the named test with the panic of `copy_later`.
        // The test before it passed, and the named one did not report.
        let panicked = panicked
            || (variant == Variant::ReplyReceiveCopyTest
                && o.lines
                    .iter()
                    .any(|l| l.starts_with("KERNEL PANIC: a message copy waits for another"))
                && o.lines
                    .iter()
                    .any(|l| l == "TEST reply_receive_takes_the_queued_request_at_its_level ok")
                && !o
                    .lines
                    .iter()
                    .any(|l| l.starts_with(&format!("TEST {test} "))));
        if !panicked && !report.failed.iter().any(|(name, _)| name == test) {
            return Err(format!("the kernel with {what} passed its test"));
        }
        println!("budget-breaks: {what} is caught");
    }
    Ok(())
}

/// The test of the portions of the stage Close fails on a kernel that leaves a
/// sender's handles out of the weight of its head (`break-close-transit-weight`).
fn close_transit_break() -> Result<(), String> {
    let test = "teardown_portions_are_measured";
    let what = "a sender's handles left out of the weight of its head";
    let a = build(Variant::CloseTransitWeightTest)?;
    let report = qemu::parse_report(&crate::icount_lines(&a)?);
    if !report
        .failed
        .iter()
        .any(|(name, why)| name == test && why.contains("let the handles of two senders go"))
    {
        return Err(format!("the kernel with {what} passed {test}"));
    }
    println!("lent-breaks: a kernel with {what} fails {test}");
    Ok(())
}

/// The rows of the stage Threads of a teardown (xtask `THREADS_ROWS`) catch each break of the
/// weight of a thread.
fn weight_breaks() -> Result<(), String> {
    for (variant, row, what) in [
        (
            Variant::ThreadsBudgetWeightTest,
            "threads_budget=",
            "a thread with a budget weighed as one with none",
        ),
        (
            Variant::ThreadsEventWeightTest,
            "threads_event=",
            "a budget with an event in a heap weighed as one with none",
        ),
    ] {
        let a = build(variant)?;
        match crate::threads_rows_of(&a) {
            Err(e) if e.contains(row) => println!("budget-breaks: {what} is caught ({e})"),
            Err(e) => {
                return Err(format!(
                    "the kernel with {what} failed for another reason: {e}"
                ));
            }
            Ok(()) => return Err(format!("the kernel with {what} passed its rows")),
        }
    }
    for (variant, rows, what) in [
        (
            Variant::WakeWeightTest,
            ["debt=", "single="],
            "a wake that puts an event in weighed as a plain one",
        ),
        (
            Variant::WakeRemovesTest,
            ["armed=", "armed="],
            "a wake that takes a due entry out of the heap",
        ),
    ] {
        let a = build(variant)?;
        match crate::wake_rows::rows_of(&a) {
            Err(e) if rows.iter().all(|row| e.contains(row)) => {
                println!("budget-breaks: {what} is caught ({e})");
            }
            Err(e) => {
                return Err(format!(
                    "the kernel with {what} failed for another reason: {e}"
                ));
            }
            Ok(()) => return Err(format!("the kernel with {what} passed its rows")),
        }
    }
    for (variant, words, what) in [
        (
            Variant::DrainLiftWeightTest,
            "a section took more than one lift",
            "a lift of a drain weighed as a plain command",
        ),
        (
            Variant::DrainRingTest,
            "a section that left threads rang nobody",
            "a drain that rings itself for timers alone",
        ),
    ] {
        let a = build(variant)?;
        let line = format!("TEST drain_sections_weigh_their_threads FAIL {words}");
        if !crate::icount_lines(&a)?.contains(&line) {
            return Err(format!("the kernel with {what} did not fail with: {line}"));
        }
        println!("budget-breaks: {what} is caught");
    }
    Ok(())
}

/// The host tests of kcore fail on each of these breaks.
fn kcore_breaks(rows: &[(&str, &str, &str)]) -> Result<(), String> {
    for &(feature, test, words) in rows {
        crate::caught::host_break(&["-p", "kcore", "--features", feature], test, words)?;
        println!("budget-breaks: {feature} fails {test}");
    }
    Ok(())
}

/// The first part of the host tests: breaks of kcore.
fn host_breaks_kcore() -> Result<(), String> {
    kcore_breaks(&[
        (
            "break-budget-refill",
            "budget::tests::a_budget_that_never_comes_back_is_caught",
            "the thread ran 30 ticks: its budget never came back",
        ),
        (
            "break-budget-short-period",
            "budget::tests::the_levels_below_all_the_budgets_get_the_share_the_busy_period_leaves",
            "seed 1 servers",
        ),
        (
            "break-budget-merge-always",
            "budget::tests::a_server_kept_off_the_cpu_by_a_higher_level_keeps_its_queue_in_order",
            " ticks in ",
        ),
        (
            "break-budget-no-overrun",
            "budget::tests::overruns_do_not_amplify_the_budget",
            "total ",
        ),
        (
            "break-budget-keep-level",
            "sched::tests::a_client_gets_at_most_its_budget_and_one_server_step_in_a_period",
            "ticks in a period",
        ),
        (
            "break-budget-keep-slot",
            "sched::tests::the_boost_of_a_notification_is_taken_away_with_the_budget_and_a_clients_stays",
            "assertion `left == right` failed",
        ),
        (
            "break-budget-no-free",
            "sched::tests::a_thread_with_no_budget_works_at_the_level_of_its_process_at_most",
            "assertion `left == right` failed",
        ),
        (
            "break-budget-child-free",
            "args::tests::a_child_has_no_more_free_level_than_its_creator",
            "assertion `left == right` failed",
        ),
        (
            "break-budget-forgive-overrun",
            "budget::tests::a_usage_beyond_two_budgets_is_charged_whole",
            "assertion failed: s.background()",
        ),
        (
            "break-budget-skip-boosted",
            "sched::tests::a_client_gets_at_most_its_budget_and_one_server_step_in_a_period",
            "ticks in a period",
        ),
        (
            "break-budget-handoff",
            "sched::tests::a_hand_off_yields_to_cleanup_at_the_level_the_budget_leaves",
            "assertion failed: !unsafe { w.s.hand_off(r, 2 * MS, Some(1)) }",
        ),
        (
            "break-reply-tail",
            "sched::tests::a_reply_puts_the_caller_at_the_head_with_its_quantum",
            "assertion `left == right` failed",
        ),
        (
            "break-reply-renew",
            "sched::tests::a_chain_of_calls_waits_no_longer_than_a_quantum_and_one_call",
            "the loop waited",
        ),
        (
            "break-reply-own-time",
            "sched::tests::a_chain_of_calls_waits_no_longer_than_a_quantum_and_one_call",
            "the loop waited",
        ),
        (
            "break-reply-rest-at-wake",
            "sched::tests::a_chain_of_calls_waits_no_longer_than_a_quantum_and_one_call",
            "the loop waited",
        ),
        (
            "break-reply-stale-level",
            "sched::tests::a_change_of_level_or_policy_during_the_call_drops_the_quantum",
            "change 0",
        ),
        (
            "break-reply-any-wake",
            "sched::tests::only_a_reply_keeps_the_quantum",
            "assertion `left == right` failed",
        ),
        (
            "break-reply-over-fifo",
            "sched::tests::a_reply_puts_no_caller_before_a_preempted_fifo_thread",
            "the caller overtook the FIFO thread",
        ),
    ])
}

/// The other breaks of kcore and those of the RAM file service, init and netd.
fn host_breaks_rest() -> Result<(), String> {
    kcore_breaks(&[
        (
            "break-budget-forgive-loan",
            "sched::tests::a_client_gets_at_most_its_budget_and_one_server_step_in_a_period",
            "ticks in a period",
        ),
        (
            "break-budget-overrun-silent",
            "budget::tests::a_watched_overrun_asks_for_one_notice_at_once",
            "assertion failed: s.take_notice()",
        ),
        (
            "break-budget-unbind-keeps",
            "sched::tests::a_budget_that_leaves_its_thread_gives_it_min_of_its_base_and_the_cap",
            "assertion `left == right` failed",
        ),
        (
            "break-budget-unbind-no-charge",
            "sched::tests::a_running_stint_is_charged_before_the_budget_goes_and_a_loan_is_handed_back",
            "assertion `left == right` failed",
        ),
        (
            "break-budget-unbind-no-return",
            "sched::tests::short_stints_between_rebinds_and_long_pauses_give_no_overrun",
            "the used time came back before pass",
        ),
        (
            "break-budget-unbind-keeps-event",
            "sched::tests::a_budget_that_leaves_its_thread_gives_it_min_of_its_base_and_the_cap",
            "assertion `left == right` failed",
        ),
        (
            "break-budget-exit-no-charge",
            "sched::tests::a_thread_that_ends_while_it_runs_is_charged_for_its_stint_and_leaves_no_event",
            "the last stint is the budget's",
        ),
        (
            "break-budget-early-replenish",
            "budget::tests::a_watched_overrun_asks_for_one_notice_at_once",
            "assertion `left == right` failed",
        ),
        (
            "break-budget-full-queue-delay",
            "budget::tests::short_stints_keep_the_level_until_the_budget_is_used",
            "demoted at stint ",
        ),
        (
            "break-budget-blocked-no-event",
            "budget::tests::an_event_for_a_waiting_thread_gives_it_no_time",
            "waits with the level back: 0",
        ),
        (
            "break-budget-lose-debt",
            "budget::tests::every_debt_of_a_wait_is_settled_at_the_wake",
            "assertion `left == right` failed",
        ),
        (
            "break-budget-forgive-debt",
            "budget::tests::a_long_loan_is_paid_at_the_rate_of_the_budget",
            "requests of ",
        ),
        (
            "break-budget-wake-removes",
            "budget::tests::a_wake_leaves_the_due_entry_and_an_end_takes_it",
            "the wake took the entry out",
        ),
        (
            "break-fire-lift-weight",
            "timer::tests::a_firing_portion_holds_one_lift_and_one_plain_entry",
            "assertion `left == right` failed",
        ),
        (
            "break-levels-stale-top",
            "timer::tests::the_kept_tops_match_the_heaps",
            "the kept top",
        ),
        (
            "break-maps-page-turn",
            "maps::tests::holds_page_matches_the_mappings",
            "page 0x",
        ),
    ])?;
    stint_visit_host_break()?;
    // The copy of the RAM file service: the host test against a plain copy fails when the tail
    // advances the destination by nine bytes after eight.
    crate::caught::host_break(
        &["-p", "ramfs", "--lib", "--features", "break-fastmem-step"],
        "fastmem::tests::copies_like_a_plain_copy_and_touches_nothing_around",
        "assertion `left == right` failed",
    )?;
    println!("budget-breaks: break-fastmem-step fails the host test of the copy of ramfs");
    // The layer service (stafeto#1404): the FREEZE holds new jobs, the one that waits for copies is
    // given up in time, and FREEZE asks the data service again while a short write closes.
    for (feature, test, words) in [
        (
            "break-layerd-freeze-admits",
            "queue::tests::a_freeze_held_up_by_writers_quiesces",
            "assertion failed: quiescing(Some(&freeze), &jobs_only())",
        ),
        (
            "break-layerd-freeze-patient",
            "queue::tests::a_freeze_that_waits_ten_seconds_for_copies_is_given_up",
            "assertion failed: p.spent(&freeze, &copying",
        ),
        (
            "break-layerd-writers-at-once",
            "commit::tests::a_freeze_waits_for_a_short_write_to_close",
            "1320",
        ),
    ] {
        crate::caught::host_break(
            &["-p", "layerd", "--lib", "--features", feature],
            test,
            words,
        )?;
        println!("budget-breaks: {feature} fails the host test {test}");
    }
    // init's table check: budgets that take all of a CPU must be refused, and a service below the
    // `calls_at` of its client must be refused (rule 6.6 holds a service to `calls_at` and the
    // ceiling of the client's record is no measure).
    for (feature, what, test, words) in [
        (
            "break-budget-share",
            "budgets that take all of a CPU pass",
            "table::tests::a_budget_that_never_demotes_is_refused_above_level_1_and_takes_no_share_at_level_1",
            "assertion failed: matches!(check_one(two)",
        ),
        (
            "break-low-budget-share",
            "budgets of the low levels that take the CPU of the programs pass",
            "table::tests::the_low_levels_have_a_cap_of_their_own",
            "right: Err(LowBudgetShare { cpu: 0",
        ),
        (
            "break-calls-at-ignored",
            "the rule 6.6 compares with the ceiling and ignores calls_at",
            "table::tests::a_service_is_held_to_the_calls_at_of_its_client",
            "ramfs at priority 48 is below the ceiling 58 of its client net",
        ),
    ] {
        let args = ["-p", "init", "--lib", "--features", feature];
        crate::caught::host_break(&args, test, words).map_err(|e| format!("{what}: {e}"))?;
        println!("budget-breaks: {feature} fails the host tests of init");
    }
    // The consumers' share of the switch (#877): with `break-consumer-share-over-budget` it is
    // 800 us at any budget, more than the 400 us the kernel gives the thread, and the host test
    // that ties it to the budget names the break.
    crate::caught::host_break(
        &[
            "-p",
            "netd",
            "--lib",
            "--features",
            "break-consumer-share-over-budget",
        ],
        "ring::tests::the_share_follows_the_switch_budget",
        "assertion `left == right` failed",
    )?;
    println!("budget-breaks: break-consumer-share-over-budget fails the host test of the share");
    // The timer of the ENA switch (parity step 2): with `break-switch-timer-cancel` the end of a
    // polling cancels the timer and sets nothing again, so a request for a later deadline is
    // lost, and the host test of the alarm names the break.
    crate::caught::host_break(
        &[
            "-p",
            "netd",
            "--lib",
            "--features",
            "break-switch-timer-cancel",
        ],
        "routed::tests::a_timer_request_survives_the_end_of_the_polling_that_held_the_timer",
        "the request of the period is not lost with the polling's timer",
    )?;
    println!("budget-breaks: break-switch-timer-cancel fails the host test of the timer");
    Ok(())
}

/// The three services with their request threads unbound and init with no `free` level.
fn service_breaks() -> Result<(), String> {
    crate::service_budget::breaks(None)
}

/// `cargo xtask lent-breaks` (part of `budget-breaks`): the kernel tests of the level that
/// `receive` tells (spec 6.6) fail on a kernel whose request tells the receiver's own base
/// (`break-lent-level`), and on one whose wait channel lends a level (`break-lent-notice`);
/// the test of a budget that ends in a send fails on one that tells the level the budget left
/// (`break-lent-low`);
/// the test of the CLIENT_GONE that waits for a portion fails on a kernel that wakes a
/// receiver with a budget at once (`break-gone-at-once`), and the test of the portions of the
/// stage Close on one that leaves a sender's handles out of the weight of its head
/// (`break-close-transit-weight`).
pub fn lent_breaks() -> Result<(), String> {
    for (variant, test, what) in [
        (
            Variant::LentLevelTest,
            "a_request_tells_its_level",
            "a request that tells the receiver's base",
        ),
        (
            Variant::LentNoticeTest,
            "a_notification_tells_its_level",
            "a wait channel that lends a level",
        ),
        (
            Variant::LentLowTest,
            "a_request_whose_send_ends_the_budget_tells_the_level_it_was_sent_at",
            "a request that tells the level a spent budget left its client",
        ),
        (
            Variant::GoneAtOnceTest,
            "client_gone_for_a_budgeted_receiver_waits_for_a_portion",
            "a receiver with a budget woken in the release",
        ),
    ] {
        let a = build(variant)?;
        let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
        cmd.args(qemu::HEADLESS);
        let o = qemu::run_until(cmd, Duration::from_secs(300), None)?;
        let report = qemu::parse_report(&o.lines);
        if !report.failed.iter().any(|(name, _)| name == test) {
            return Err(format!("the kernel with {what} passed {test}"));
        }
        println!("lent-breaks: a kernel with {what} fails {test}");
    }
    close_transit_break()
}

/// The host tests of kcore with `break-stint-visit` fail, and the two tests of
/// the stint's begin and end name it: the stint that runs from the return to
/// EL0 and stops at the entries (K1), and the budget that ends in a visit
/// (K2).
pub fn stint_visit_host_break() -> Result<(), String> {
    for name in STINT_VISIT_HOST_TESTS {
        let test = format!("sched::tests::{name}");
        let args = ["-p", "kcore", "--features", "break-stint-visit"];
        crate::caught::host_break(&args, &test, "assertion")?;
        println!("budget-breaks: break-stint-visit fails {test}");
    }
    Ok(())
}

/// The host tests that `break-stint-visit` must fail by name.
const STINT_VISIT_HOST_TESTS: [&str; 2] = [
    "a_stint_runs_from_the_return_to_el0_and_skips_the_visits",
    "a_budget_that_ends_in_a_visit_counts_a_preemption_and_no_time",
];

/// The two breaks of the accounting of the CPU time under the test init.
fn stint_breaks() -> Result<(), String> {
    stint_visit_break()?;
    yield_split_break()
}

/// The kernel that counts the time of a yield as the program's own
/// (`break-yield-split`) fails the test of the split of the CPU time.
pub fn yield_split_break() -> Result<(), String> {
    match crate::init_tests_in(Variant::YieldSplitBreak, &qemu::VIRT, true, 1) {
        Ok(_) => Err("the test init passed with break-yield-split".into()),
        Err(e)
            if e.contains("cpu_time_splits_user_and_kernel")
                && e.contains("a loop of yields grew little of the kernel time") =>
        {
            println!("budget-breaks: break-yield-split fails the split of the CPU time");
            Ok(())
        }
        Err(e) => Err(format!(
            "the test init with break-yield-split failed in another way: {e}"
        )),
    }
}

/// The kernel whose stints run through the entries for interrupts
/// (`break-stint-visit`) fails the overrun test of the test init under
/// -icount on one CPU: the time of the entries lands in the thread's.
pub fn stint_visit_break() -> Result<(), String> {
    match crate::init_tests_in(Variant::StintVisitBreak, &qemu::VIRT, true, 1) {
        Ok(_) => Err("the test init passed with break-stint-visit".into()),
        Err(e)
            if e.contains("a_budget_overrun_adds_no_entry_time_to_the_thread")
                && e.contains("the entries of the overrun were charged to the thread") =>
        {
            println!("budget-breaks: break-stint-visit fails the overrun test of the test init");
            Ok(())
        }
        Err(e) => Err(format!(
            "the test init with break-stint-visit failed in another way: {e}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(share: u64, hog: u64, boost: u64, slot: (u64, u64)) -> Vec<String> {
        vec![
            "budget START hz=62500000".into(),
            format!("budget window=1 min_share={share} max_hog={hog} hog_min=0 overruns=3"),
            format!(
                "budget window=5 min_share={share} max_hog={} hog_min=1400 overruns=3",
                hog * 5
            ),
            format!(
                "budget window=10 min_share={share} max_hog={} hog_min=2900 overruns=3",
                hog * 10
            ),
            "budget gaps victim_us=500 hog_us=100".into(),
            format!("budget boost n=40 max_round_trip_us={boost}"),
            "budget loan same requests=52 overruns=50".into(),
            "budget loan other requests=9 overruns=8".into(),
            "budget debt sends=false client_level_permille=116".into(),
            "budget debt sends=true requests=136 client_level_permille=116".into(),
            "budget debt sends=true requests=36 client_level_permille=106".into(),
            "budget debt sends=true requests=11 client_level_permille=105".into(),
            "budget queue same requests=20 wait_us=400".into(),
            "budget queue other requests=20 wait_us=400".into(),
            format!("budget slot min_share={} max_gap_us={}", slot.0, slot.1),
            "budget overrun unbind notes=100 bad=0 overruns=100 first=1 second_is_bad_state=1 free=1".into(),
            "budget overrun end notes=100 bad=0 overruns=100 polite_overruns=0 quiet=0".into(),
            "budget carry window=1 hog_max_us=600 victim_min_us=0".into(),
            "budget carry window=2 hog_max_us=600 victim_min_us=700".into(),
            "budget carry window=5 hog_max_us=1500 victim_min_us=1700".into(),
            "budget carry window=10 hog_max_us=3000 victim_min_us=3500".into(),
            "budget DONE".into(),
        ]
    }

    #[test]
    fn a_probe_run_within_its_bounds_passes() {
        let n = parse(&lines(700, 300, 600, (800, 250))).unwrap();
        assert_eq!(n.windows.len(), 3);
        verdict(&n, 1).unwrap();
    }

    #[test]
    fn each_bound_fails_its_own_number() {
        for (case, text) in [
            (lines(50, 300, 600, (800, 250)), "victim got"),
            (lines(700, 600, 600, (800, 250)), "the hog took"),
            (lines(700, 300, 1500, (800, 250)), "request took"),
            (lines(700, 300, 600, (400, 900)), "outlived"),
        ] {
            let e = verdict(&parse(&case).unwrap(), 1).unwrap_err();
            assert!(e.contains(text), "{e}");
        }
    }

    #[test]
    fn the_carry_phase_checks_the_carry_in_the_hog_bound_and_the_victim() {
        let base = lines(700, 300, 600, (800, 250));
        for (from, to, text) in [
            // No carry-in: the phase would test nothing.
            (
                "window=1 hog_max_us=600",
                "window=1 hog_max_us=400",
                "carry-in did not show",
            ),
            // More than the bound with the lag.
            (
                "window=2 hog_max_us=600",
                "window=2 hog_max_us=1200",
                "with a level above it",
            ),
            // The victim starved.
            (
                "window=10 hog_max_us=3000 victim_min_us=3500",
                "window=10 hog_max_us=3000 victim_min_us=1000",
                "the victim got",
            ),
        ] {
            let case: Vec<String> = base.iter().map(|l| l.replace(from, to)).collect();
            let e = verdict(&parse(&case).unwrap(), 1).unwrap_err();
            assert!(e.contains(text), "{e}");
        }
        let short: Vec<String> = base
            .iter()
            .filter(|l| !l.starts_with("budget carry "))
            .cloned()
            .collect();
        assert!(parse(&short).is_err());
    }

    #[test]
    fn a_queue_wait_over_its_bound_fails() {
        let mut l = lines(700, 300, 600, (800, 250));
        for line in &mut l {
            if line.starts_with("budget queue same ") {
                *line = "budget queue same requests=20 wait_us=22000".into();
            }
        }
        let e = verdict(&parse(&l).unwrap(), 1).unwrap_err();
        assert!(e.contains("did not lift it"), "{e}");
        let mut l = lines(700, 300, 600, (800, 250));
        for line in &mut l {
            if line.starts_with("budget loan same ") {
                *line = "budget loan same requests=2 overruns=1".into();
            }
        }
        let e = verdict(&parse(&l).unwrap(), 1).unwrap_err();
        assert!(e.contains("not lent"), "{e}");
        let l: Vec<String> = lines(700, 300, 600, (800, 250))
            .iter()
            .map(|l| {
                l.replace(
                    "requests=11 client_level_permille=105",
                    "requests=58 client_level_permille=588",
                )
            })
            .collect();
        let e = verdict(&parse(&l).unwrap(), 1).unwrap_err();
        assert!(e.contains("costs its client too little"), "{e}");
    }

    #[test]
    fn a_silent_place_or_a_budget_that_goes_on_after_its_unbind_fails() {
        for (from, to, text) in [
            (
                "unbind notes=100 bad=0",
                "unbind notes=0 bad=0",
                "notifications for",
            ),
            (
                "unbind notes=100 bad=0",
                "unbind notes=100 bad=3",
                "not of count 1",
            ),
            (
                "polite_overruns=0 quiet=0",
                "polite_overruns=0 quiet=1",
                "within its budget",
            ),
            (
                "second_is_bad_state=1",
                "second_is_bad_state=0",
                "unbind of the hog",
            ),
            (
                "end notes=100 bad=0 overruns=100",
                "end notes=140 bad=0 overruns=140",
                "went on after",
            ),
        ] {
            let mut l = lines(700, 300, 600, (800, 250));
            for line in &mut l {
                if line.contains(from) {
                    *line = line.replace(from, to);
                }
            }
            let e =
                verdict(&parse(&l).unwrap(), 1).expect_err(&format!("{from} passed the verdict"));
            assert!(e.contains(text), "{e}");
        }
    }

    #[test]
    fn a_run_that_did_not_finish_is_refused() {
        let mut l = lines(700, 300, 600, (800, 250));
        l.pop();
        assert!(parse(&l).is_err());
    }
}
