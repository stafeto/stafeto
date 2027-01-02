// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the flood of a user (`cargo xtask user-flood`, stafeto#1825): what an ordinary
//! user's threads on CPUs 1 to 3 take from CPU 0 when they send requests to the process service,
//! the clock service and the entropy service without a pause. The image is the shell of the
//! Raspberry Pi 5 on four CPUs of QEMU (and on HVF where the machine has it), with a program
//! that gives up root and floods (tests/user-flood) and a thread at 40 on CPU 0 that counts its
//! share of each 100 ms (tests/svc, role `V`). The power service stands with a counter in the
//! place of the watchdog, and the longest time between two of its feeds is read in each phase.
//!
//! The verdict: each group of floods stands between two controls, a second of spinning threads
//! in the place of the senders. Each phase with a flood keeps a share of CPU 0 and a gap between
//! feeds that are close to those of the weaker neighbour (on HVF, half of CPU 0 and 500 ms as
//! well). A run with a control under half of CPU 0, or with two controls of a group more than 15
//! per cent apart, is invalid for the host's reasons and runs again. One bound of init holds too:
//! the programs of the image are honest, so none passes its allowance of requests to init
//! (stafeto#1633).
//!
//! `cargo xtask user-flood` boots the flood. `cargo xtask user-flood timer` boots the rest: the
//! lateness of a timer with no thread at 40; the process and clock services hung from a timer of
//! their own; an allowance of 4 (`break-init-allowance-four`), which must be passed; the end of an
//! aborted exec under a flood (`abort`, stafeto#1855). `stop` (stafeto#1860) has no flood: at a stop
//! of the system a program with work to do at SIGTERM finishes it, and the count of the stop line
//! takes an end the service has not heard of from the kernel.

use std::time::Duration;

use crate::ci::{HOST_MARK, TIMING_MARK};
use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, POSIX_STACK_SIZE, RAMFS_STACK_SIZE,
    SVC_STACK_SIZE, UART_STACK_SIZE, Variant, build, build_boot_image, hvf_host, probe_kernel,
    qemu,
};

/// The boot image of the probe; its files are those of the board's shell image (rootfs.rs).
const IMAGE: &str = "boot-user-flood.img";
const BREAK_IMAGE: &str = "boot-user-flood-allowance.img";
const TIMER_IMAGE: &str = "boot-user-flood-timer.img";
const UNBOUND_IMAGE: &str = "boot-user-flood-unbound.img";
const CLEANUP_IMAGE: &str = "boot-user-flood-cleanup-level.img";
const HUNG_IMAGE: &str = "boot-user-flood-hung.img";
const HUNG_BREAK_IMAGE: &str = "boot-user-flood-hung-unbound.img";
const ABORT_IMAGE: &str = "boot-user-flood-abort.img";
const ABORT_KEPT_IMAGE: &str = "boot-user-flood-abort-no-kill.img";
const ABORT_LEVEL_IMAGE: &str = "boot-user-flood-abort-at-level.img";
const STOP_IMAGE: &str = "boot-stop-count.img";
const STOP_UNHEARD_IMAGE: &str = "boot-stop-count-unheard.img";
const STOP_NO_WAIT_IMAGE: &str = "boot-stop-count-no-wait.img";
const STOP_RECORDS_IMAGE: &str = "boot-stop-count-records.img";
/// The boot images of the probe, which get the files of the board's shell image.
pub const IMAGES: [&str; 10] = [
    IMAGE,
    BREAK_IMAGE,
    TIMER_IMAGE,
    UNBOUND_IMAGE,
    CLEANUP_IMAGE,
    HUNG_IMAGE,
    HUNG_BREAK_IMAGE,
    ABORT_IMAGE,
    ABORT_KEPT_IMAGE,
    ABORT_LEVEL_IMAGE,
];
const TIMEOUT: Duration = Duration::from_secs(400);
const OVER: &str = "user-flood: victim done";
const CPUS: usize = 4;
/// The share of the victim in a control phase at least, per mille: below it the host gave the
/// emulator too little, and the run says nothing.
const CONTROL_MIN: u64 = 500;
/// The share of a phase with a flood at least, in per cent of the share of its control; the gap
/// between feeds may grow by the inverse factor.
const OF_CONTROL: u64 = 60;
/// How far apart the two controls of a group may lie, in per cent of the greater.
const CONTROLS_APART: u64 = 15;
/// On HVF, whose CPUs run for real, the share of each phase at least, per mille, and the longest
/// time between two feeds, in ms.
const HVF_SHARE_MIN: u64 = 500;
const HVF_FEED_GAP_MAX: u64 = 500;
/// The share of a phase that a deliberate break must bring the victim down to, per mille.
const BROKEN_MAX: u64 = 100;
/// The services whose budgets the probe holds: each says it took its own.
const BUDGETED: [&str; 3] = ["posix", "clock", "entropy"];
/// The phases of the short run of the breaks (tests/user-flood, `short`).
const SHORT_PHASES: [&str; 8] = [
    "quiet",
    "posix-4",
    "clock-4",
    "entropy-4",
    "spin-e",
    "close-ramfs-4",
    "spin-f",
    "notify-4",
];
/// The phases in the order of their times (tests/user-flood): a control is named `spin-`.
const PHASES: [&str; 34] = [
    "spin-fail-a",
    "load-fail-4",
    "spin-fail-b",
    "quiet",
    "spin-a",
    "posix-1",
    "clock-1",
    "entropy-1",
    "spin-b",
    "posix-4",
    "clock-4",
    "entropy-4",
    "spin-c",
    "ramfs-4",
    "pipe-4",
    "tty-4",
    "spin-d",
    "make-4",
    "close-clock-1",
    "close-clock-4",
    "spin-e",
    "close-posix-4",
    "close-entropy-4",
    "close-ramfs-4",
    "spin-f",
    "close-pipe-4",
    "close-tty-4",
    "notify-4",
    "spin-g",
    "all-4",
    "interrupt-4",
    "spin-h",
    "posix-20s",
    "spin-i",
];

fn programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = crate::pi5::programs().to_vec();
        programs[0].3 = &["table-pi5", "pi5-qemu", "pi5-user-flood"];
        for p in &mut programs {
            if p.1 == "wdog" {
                p.3 = &["feed-counter"];
            }
        }
        programs.push(("svc", "test-svc", SVC_STACK_SIZE, &[]));
        programs.push(("user-flood", "user-flood", POSIX_STACK_SIZE, &[]));
        programs
    })
}

/// The figures of one phase.
#[derive(Debug, PartialEq, Eq)]
struct Phase {
    name: String,
    /// The share of CPU 0 the victim got, per mille of the time it asked for.
    share: u64,
    answered: u64,
    failed: u64,
    /// The requests of the honest clients of CPU 0 and CPU 1, their median and longest round
    /// trip in us.
    honest: [[u64; 3]; 2],
    /// The latest expiry of the root timers of CPU 0 and CPU 1 said in the phase, in us.
    late: [u64; 2],
    /// The longest time between two feeds that overlaps the phase, in ms.
    feed_gap: u64,
}

fn number(word: &str) -> Option<u64> {
    word.parse().ok()
}

fn is_control(phase: &str) -> bool {
    phase == "quiet" || phase.starts_with("spin")
}

/// The controls before and after the phase `at` of `phases`.
fn controls(phases: &[Phase], at: usize) -> Result<[&Phase; 2], String> {
    let spin = |p: &&Phase| p.name.starts_with("spin");
    let before = phases[..at].iter().rev().find(spin);
    let after = phases[at..].iter().find(spin);
    match (before, after) {
        (Some(a), Some(b)) => Ok([a, b]),
        _ => Err(format!("{}: no control on both sides", phases[at].name)),
    }
}

/// The phases that pass a bound of the flood, each with its figures; `hvf` adds the absolute
/// bounds. A phase that holds them against the stronger control passes, however far the two
/// are apart. For any other phase an error says that its controls disagree.
fn past(phases: &[Phase], hvf: bool) -> Result<Vec<(&str, String)>, String> {
    let mut named = Vec::new();
    for (at, p) in phases.iter().enumerate() {
        if is_control(&p.name) {
            continue;
        }
        let [a, b] = controls(phases, at)?;
        let (low_share, high_share) = (a.share.min(b.share), a.share.max(b.share));
        let under =
            |control| p.share * 100 < control * OF_CONTROL || (hvf && p.share < HVF_SHARE_MIN);
        let hungry =
            |gap| p.feed_gap * OF_CONTROL > gap * 100 || (hvf && p.feed_gap > HVF_FEED_GAP_MAX);
        if !under(high_share) && !hungry(a.feed_gap.min(b.feed_gap)) {
            continue;
        }
        if (high_share - low_share) * 100 > high_share * CONTROLS_APART {
            return Err(format!(
                "{TIMING_MARK}{HOST_MARK}invalid run: {} and {}, the controls around {}, got {} \
                 and {} per mille of CPU 0",
                a.name, b.name, p.name, a.share, b.share
            ));
        }
        let gap = a.feed_gap.max(b.feed_gap);
        if under(low_share) || hungry(gap) {
            let said = format!(
                "{}: the thread at 40 got {} per mille of CPU 0 ({low_share} in the weaker \
                 control), feeds {} ms apart ({gap} ms)",
                p.name, p.share, p.feed_gap
            );
            named.push((p.name.as_str(), said));
        }
    }
    Ok(named)
}

fn figures(lines: &[String], names: &[&str]) -> Result<Vec<Phase>, String> {
    let mut slots = Vec::new();
    let mut feeds = Vec::new();
    for line in lines {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words[..] {
            ["user-flood:", "slots", at, ref shares @ ..] => {
                if let Some(at) = number(at) {
                    let shares = shares.iter().filter_map(|s| number(s));
                    slots.extend(shares.enumerate().map(|(i, s)| (at + 100 * i as u64, s)));
                }
            }
            ["power:", "fed", _, "at", at, "ms"] => feeds.extend(number(at)),
            _ => {}
        }
    }
    let mut phases = Vec::new();
    for &name in names {
        let start = format!("user-flood: phase {name} from ");
        let rest = lines
            .iter()
            .find_map(|l| l.split_once(&start).map(|(_, r)| r))
            .ok_or_else(|| format!("no line of the phase {name}"))?;
        let words: Vec<&str> = rest.split_whitespace().collect();
        let [
            from,
            "to",
            to,
            "answered",
            answered,
            "failed",
            failed,
            "honest0",
            trips0,
            median0,
            max0,
            "honest1",
            trips1,
            median1,
            max1,
        ] = words[..]
        else {
            return Err(format!("a line of a phase of another form: {rest:?}"));
        };
        let numbers = [
            from, to, answered, failed, trips0, median0, max0, trips1, median1, max1,
        ]
        .map(number);
        let [
            Some(from),
            Some(to),
            Some(answered),
            Some(failed),
            Some(trips0),
            Some(median0),
            Some(max0),
            Some(trips1),
            Some(median1),
            Some(max1),
        ] = numbers
        else {
            return Err(format!("a line of a phase with no numbers: {rest:?}"));
        };
        let inside: Vec<u64> = slots
            .iter()
            .filter(|(at, _)| *at >= from && at + 100 <= to)
            .map(|&(_, share)| share)
            .collect();
        // All but two of the slots of the phase lie whole in it.
        if (inside.len() as u64) < (to - from) / 100 - 2 {
            return Err(format!("{name}: {} slots of the victim", inside.len()));
        }
        let feed_gap = feeds
            .windows(2)
            .filter(|w| w[0] < to && w[1] > from)
            .map(|w| w[1] - w[0])
            .max()
            .ok_or_else(|| format!("{name}: no feed of the power service around it"))?;
        phases.push(Phase {
            name: name.to_owned(),
            share: inside.iter().sum::<u64>() / inside.len() as u64,
            answered,
            failed,
            honest: [[trips0, median0, max0], [trips1, median1, max1]],
            late: [0, 1].map(|cpu| latest(lines, "timer", cpu, from, to)),
            feed_gap,
        });
    }
    for p in &phases {
        let floods = !p.name.starts_with("spin") && p.name != "quiet";
        if floods && p.answered == 0 {
            return Err(format!("{}: no request was answered", p.name));
        }
    }
    for p in phases.iter().filter(|p| is_control(&p.name)) {
        if p.share < CONTROL_MIN {
            return Err(format!(
                "{TIMING_MARK}{HOST_MARK}invalid run: the victim got {} per mille of CPU 0 in \
                 the control {} (at least {CONTROL_MIN})",
                p.share, p.name
            ));
        }
    }
    Ok(phases)
}

pub fn run(_: &[String]) -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::bash_build()?;
    let image = build_boot_image(IMAGE, programs(), BOOT_PROFILE)?;
    let kernel = probe_kernel(programs())?;
    let mut machines = vec![&qemu::VIRT_V3];
    match hvf_host() {
        Ok(()) => machines.push(&qemu::HVF_V3),
        Err(why) => println!("user-flood: HVF skipped: {why}"),
    }
    // The bounds are judged once both machines have printed their tables.
    let mut failures = Vec::new();
    for m in machines {
        let outcome = qemu::on_cpus(CPUS, || {
            let mut cmd = qemu::command(m, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            qemu::run_until(cmd, TIMEOUT, Some(OVER))
        })?;
        for l in outcome.lines.iter().filter(|l| {
            (l.contains("user-flood:") || l.starts_with("init: "))
                && !l.contains("user-flood: slots")
                && !((l.starts_with("user-flood: timer ") || l.starts_with("user-flood: slow "))
                    && l.contains(" late "))
        }) {
            println!("  {l}");
        }
        crate::ping_flood::within_allowance(&outcome.lines)
            .map_err(|e| format!("user-flood on {}: {e}", m.name))?;
        for service in BUDGETED {
            let said = format!("{service}: serve runs under its budget");
            if !outcome.lines.iter().any(|l| l.contains(&said)) {
                return Err(format!("user-flood on {}: no line {said:?}", m.name));
            }
        }
        let phases = figures(&outcome.lines, &PHASES)
            .map_err(|e| format!("user-flood on {}: {e}", m.name))?;
        for p in &phases {
            println!(
                "user-flood on {}: {:<15} at 40 {:>4} of 1000, feeds {:>5} ms, done {:>7} \
                 failed {:>6}, honest CPU0 {:>4} median {:>6} us max {:>8} us, CPU1 {:>4} median \
                 {:>6} us max {:>8} us, timer late CPU0 {:>8} us CPU1 {:>8} us",
                m.name,
                p.name,
                p.share,
                p.feed_gap,
                p.answered,
                p.failed,
                p.honest[0][0],
                p.honest[0][1],
                p.honest[0][2],
                p.honest[1][0],
                p.honest[1][1],
                p.honest[1][2],
                p.late[0],
                p.late[1]
            );
        }
        let past: Vec<String> = past(&phases, m.name == qemu::HVF_V3.name)
            .map_err(|e| format!("user-flood on {}: {e}", m.name))?
            .into_iter()
            .map(|(_, said)| said)
            .collect();
        if !past.is_empty() {
            failures.push(format!("user-flood on {}: {}", m.name, past.join("; ")));
        }
    }
    if !failures.is_empty() {
        return Err(format!("{TIMING_MARK}{}", failures.join("; ")));
    }
    Ok(())
}

/// `cargo xtask user-flood timer`: the boots beside the flood.
pub fn timer() -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::bash_build()?;
    timer_boots()?;
    hung_boot()?;
    allowance_break()
}

/// `cargo xtask user-flood ends`: the end of an aborted exec beside the flood, and the stop.
pub fn ends() -> Result<(), String> {
    abort_row()?;
    stop_row()
}

/// `cargo xtask user-flood ends breaks`: the deliberate breaks of both.
pub fn ends_breaks() -> Result<(), String> {
    abort_breaks()?;
    stop_breaks()
}

/// The end of an aborted exec under the flood, in us after ExecAbort: at most this many times
/// what it takes on the quiet machine, and at least this long. The teardown shares level 32 with
/// the cleanup of the flood, so it is slow there (0.65 s against 7 ms when the row was made); a
/// teardown below that level waits for the end of the flood, 7 s.
const ABORT_QUIET_TIMES: u64 = 200;
const ABORT_FLOOR_US: u64 = 2_000_000;

/// The boot of the role `abort` of tests/user-flood on a process service with `posix`: its
/// lines, with the steps of the service, which say how each wait for pages ended.
fn abort_lines(name: &'static str, posix: &[&'static str]) -> Result<Vec<String>, String> {
    let mut programs = programs().to_vec();
    programs[0].3 = &["table-pi5", "pi5-qemu", "pi5-user-abort"];
    for p in &mut programs {
        if p.1 == "posix-process-service" {
            let mut own = p.3.to_vec();
            own.push("steps");
            own.extend_from_slice(posix);
            p.3 = own.leak();
        }
    }
    let programs: &'static [ImageProgram] = programs.leak();
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(CPUS, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        qemu::run_until(cmd, TIMEOUT, Some("user-flood: abort over"))
    })?;
    Ok(outcome.lines)
}

/// The verdict of the role `abort`: the channel of the new process's loader says PEER_CLOSED
/// within the limit taken from the quiet run, while the flood goes on, and no wait for the pages
/// of an ended process gave up.
fn aborted(lines: &[String]) -> Result<String, String> {
    if let Some(late) = lines.iter().find(|l| l.contains("ended by deadline")) {
        return Err(format!("a wait for pages gave up: {late}"));
    }
    let said = lines
        .iter()
        .find(|l| l.contains("user-flood: aborted exec: "))
        .ok_or("no line of the aborted exec")?;
    let words: Vec<&str> = said.split_whitespace().collect();
    let [
        _,
        _,
        _,
        _,
        _,
        quiet,
        "us",
        "quiet,",
        flood,
        "us",
        "under",
        "the",
        "flood,",
        left,
        "ms",
        "of",
        "the",
        "flood",
        "left",
    ] = words[..]
    else {
        return Err(format!("a line of another form: {said:?}"));
    };
    let number = |w| number(w).ok_or_else(|| format!("no number in {said:?}"));
    let (quiet, flood, left) = (number(quiet)?, number(flood)?, number(left)?);
    let limit = quiet.saturating_mul(ABORT_QUIET_TIMES).max(ABORT_FLOOR_US);
    if quiet == u64::MAX {
        return Err("the aborted exec did not end on the quiet machine".to_owned());
    }
    if flood > limit || left == 0 {
        return Err(format!(
            "the aborted exec did not end under the flood within {limit} us: {said}"
        ));
    }
    Ok(format!(
        "the aborted exec ended in {flood} us under the flood ({quiet} us quiet, at most {limit} us)"
    ))
}

/// The line of the process service at a stop in which the saver ended by itself and the program
/// that ignores SIGTERM was killed.
const STOPPED: &str = "posix: stopped, 1 signalled, 1 ended after SIGTERM, 1 killed";

/// One stop of the system of `table-stop-count` with a process service of `posix` features: the
/// lines up to that of the service's end.
fn stop_lines(name: &'static str, posix: &[&'static str]) -> Result<Vec<String>, String> {
    let list: Vec<ImageProgram> = vec![
        ("init", "init", INIT_STACK_SIZE, &["table-stop-count"]),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
        (
            "posix-process-service",
            "posix-process-service",
            64 * 1024,
            posix.to_vec().leak(),
        ),
        ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
        ("relibc-stop", "relibc-stop", POSIX_STACK_SIZE, &[]),
        ("svc", "test-svc", SVC_STACK_SIZE, &[]),
        (
            "entropy",
            "entropy",
            crate::entropy::ENTROPY_STACK_SIZE,
            &[],
        ),
    ];
    let programs: &'static [ImageProgram] = list.leak();
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(CPUS, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        qemu::run_until(cmd, TIMEOUT, Some("posix: stopped, "))
    })?;
    Ok(outcome.lines)
}

/// The verdict of a stop: both programs were up before it began, the saver's file is whole after
/// its requests, and the stop line says one ended and one was killed.
fn stopped(lines: &[String]) -> Result<String, String> {
    let began = lines
        .iter()
        .position(|l| l.contains("init: stopping the system"))
        .ok_or("no line of the stop")?;
    for ready in ["relibc-stop: saver ready", "relibc-stop: ignorer ready"] {
        if !lines[..began].iter().any(|l| l.contains(ready)) {
            return Err(format!("no line {ready:?} before the stop"));
        }
    }
    let line = lines
        .iter()
        .find(|l| l.contains("posix: stopped, "))
        .ok_or("no line of the end of the process service")?;
    let saved = lines
        .iter()
        .find(|l| l.contains("relibc-stop: saver: file intact"))
        .ok_or_else(|| format!("the saver did not finish its file: {line}"))?;
    if !line.contains(STOPPED) {
        return Err(format!(
            "the count of the stop: {line:?}, wanted {STOPPED:?}"
        ));
    }
    Ok(format!("{saved}; {line}"))
}

/// `cargo xtask user-flood stop`, part of `ends`: a plain stop, and one in which the service has
/// not heard of the saver's end when its wait is over.
pub fn stop_row() -> Result<(), String> {
    crate::relibc()?;
    for (image, features) in [
        (STOP_IMAGE, &[][..]),
        (STOP_UNHEARD_IMAGE, &["probe-stop-unheard"][..]),
    ] {
        let lines = stop_lines(image, features)?;
        let said = stopped(&lines).map_err(|e| format!("{TIMING_MARK}user-flood {image}: {e}"))?;
        println!("user-flood: {image}: {said}");
    }
    Ok(())
}

/// The deliberate breaks of the stop, part of `ends breaks`: no wait before SIGKILL, and a count taken
/// from the records while an end is unheard.
pub fn stop_breaks() -> Result<(), String> {
    crate::relibc()?;
    let cases: [(&str, &[&str], &str); 2] = [
        (
            STOP_NO_WAIT_IMAGE,
            &["break-stop-no-wait"],
            "the saver did not finish",
        ),
        (
            STOP_RECORDS_IMAGE,
            &["probe-stop-unheard", "break-stop-count-records"],
            "the count of the stop",
        ),
    ];
    for (image, features, words) in cases {
        let lines = stop_lines(image, features)?;
        match stopped(&lines) {
            Err(e) if e.contains(words) => {
                println!("user-flood: {image} failed as it must: {e}");
            }
            other => {
                return Err(format!(
                    "{TIMING_MARK}user-flood: {features:?} was not caught: {other:?}"
                ));
            }
        }
    }
    Ok(())
}

/// `cargo xtask user-flood abort`, part of `ends`.
pub fn abort_row() -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::bash_build()?;
    let lines = abort_lines(ABORT_IMAGE, &[])?;
    let said =
        aborted(&lines).map_err(|e| format!("{TIMING_MARK}user-flood {ABORT_IMAGE}: {e}"))?;
    println!("user-flood: {said}");
    Ok(())
}

/// The deliberate breaks of the end of an aborted exec, part of `ends breaks`: the new process is not
/// killed (the channel never closes, on the quiet machine too), or killed at the level of the
/// process (it closes on the quiet machine alone).
pub fn abort_breaks() -> Result<(), String> {
    crate::relibc()?;
    for (image, feature) in [
        (ABORT_KEPT_IMAGE, "break-abort-no-kill"),
        (ABORT_LEVEL_IMAGE, "break-abort-kill-at-level"),
    ] {
        let lines = abort_lines(image, &[feature])?;
        match aborted(&lines) {
            Err(e) if e.contains("did not end") => {
                println!("user-flood: {image} failed as it must: {e}");
            }
            other => {
                return Err(format!(
                    "{TIMING_MARK}user-flood: {feature} was not caught: {other:?}"
                ));
            }
        }
    }
    Ok(())
}

/// A boot of the breaks: its image, the features its programs add, the kernel when it is not
/// the probe's own, and the phases that judge it.
struct Boot<'a> {
    image: &'static str,
    features: &'a [(&'a str, &'a [&'static str])],
    variant: Option<Variant>,
    judged: &'a [&'a str],
    /// Whether the judged phases are held to the rule of the run without the break, beside
    /// their controls (`broke`).
    beside: bool,
}

/// Whether the phase `phase` of a break boot fails as it must: alone it leaves the victim
/// BROKEN_MAX per mille of CPU 0 at most; `beside` the controls, the rule of the run without the
/// break (`past`) names it between the phases before and after it.
fn broke(phases: &[Phase], phase: &str, beside: bool) -> Result<(), String> {
    let at = phases
        .iter()
        .position(|p| p.name == phase)
        .ok_or_else(|| format!("no phase {phase}"))?;
    let share = phases[at].share;
    if !beside {
        return if share <= BROKEN_MAX {
            Ok(())
        } else {
            Err(format!(
                "{TIMING_MARK}the thread at 40 kept {share} per mille of CPU 0 in {phase} under \
                 the break (at most {BROKEN_MAX})"
            ))
        };
    }
    let group = phases
        .get(at.saturating_sub(1)..at + 2)
        .ok_or_else(|| format!("{phase}: no control on both sides"))?;
    if past(group, false)?.iter().any(|(name, _)| *name == phase) {
        Ok(())
    } else {
        Err(format!(
            "{TIMING_MARK}{phase} holds the bounds of the run without the break: the thread at \
             40 got {share} per mille of CPU 0"
        ))
    }
}

/// The programs of the short run of a break: the probe's own with its few phases, each of
/// `breaks` adding its features to a program.
fn broken(breaks: &[(&str, &[&'static str])]) -> &'static [ImageProgram] {
    let mut programs = programs().to_vec();
    for p in &mut programs {
        let mut own = p.3.to_vec();
        match p.1 {
            "user-flood" => own.push("short"),
            "test-svc" => own.push("short-victim"),
            _ => {}
        }
        for (program, features) in breaks {
            if p.1 == *program {
                own.extend_from_slice(features);
            }
        }
        p.3 = own.leak();
    }
    programs.leak()
}

/// `cargo xtask user-flood breaks`: under the deliberate breaks the phases that judge them must
/// take CPU 0 from the victim. With the services unbound it keeps a tenth of the CPU at most.
/// With the cleanup of a budgeted thread at its own level the close of ramfs files must break the
/// rule of the run without the break, between its own two controls: what that cleanup takes
/// follows the speed of the emulator (14 to 84 per mille left on a Mac, 260 and 287 on GitHub's
/// runners). QEMU's TCG alone, in two boots. A record's `free` level holds a service with no
/// budget at 32 by itself, so the boot that unbinds the three services passes no `free` either.
pub fn breaks() -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::bash_build()?;
    let unbound: &[&str] = &["break-budget-unbound"];
    let services = [
        ("posix-process-service", unbound),
        ("posix-clock-service", unbound),
        ("entropy", unbound),
        ("init", &["break-record-free"][..]),
    ];
    let boots = [
        Boot {
            image: UNBOUND_IMAGE,
            features: &services,
            variant: None,
            judged: &["posix-4", "clock-4", "entropy-4"],
            beside: false,
        },
        Boot {
            image: CLEANUP_IMAGE,
            features: &[],
            variant: Some(Variant::CleanupBudgetLevel),
            judged: &["close-ramfs-4"],
            beside: true,
        },
    ];
    for Boot {
        image: name,
        features,
        variant,
        judged,
        beside,
    } in boots
    {
        let programs = broken(features);
        let image = build_boot_image(name, programs, BOOT_PROFILE)?;
        let kernel = match variant {
            None => probe_kernel(programs)?,
            Some(other) => build(other)?,
        };
        let outcome = qemu::on_cpus(CPUS, || {
            let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            qemu::run_until(cmd, TIMEOUT, Some(OVER))
        })?;
        let phases = figures(&outcome.lines, &SHORT_PHASES)
            .map_err(|e| format!("user-flood {name}: {e}"))?;
        for p in &phases {
            println!(
                "user-flood: {name}: {:<15} at 40 {:>4} of 1000",
                p.name, p.share
            );
        }
        for &phase in judged {
            broke(&phases, phase, beside).map_err(|e| format!("user-flood {name}: {e}"))?;
            let got = phases
                .iter()
                .find(|p| p.name == phase)
                .map_or(0, |p| p.share);
            println!(
                "user-flood: {name} failed as it must: {phase}: the thread at 40 got {got} per \
                 mille of CPU 0"
            );
        }
    }
    hung_break()
}

/// The time between two feeds at most after a service hangs, in ms, and the time the feed must
/// reach, in ms of the machine.
const HUNG_FEED_GAP_MAX: u64 = 600;
const HUNG_FEEDS_TO: u64 = 30_000;

/// The lines of a boot of the hung services: `probe-hang` hangs the process and clock services
/// past 20 s of the machine, and `more` adds the breaks of the budgets.
fn hung_lines(
    name: &'static str,
    posix: &[&'static str],
    clock: &[&'static str],
    init: &[&'static str],
) -> Result<Vec<String>, String> {
    let programs = broken(&[
        ("posix-process-service", posix),
        ("posix-clock-service", clock),
        ("init", init),
    ]);
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(CPUS, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        qemu::run_until(cmd, TIMEOUT, Some(OVER))
    })?;
    Ok(outcome.lines)
}

/// The hung services have their budgets: each runs at 32 once its budget is spent, so the power
/// service goes on feeding, and init's heartbeat finds both silent.
fn hung_boot() -> Result<(), String> {
    let hang: &[&str] = &["probe-hang"];
    let lines = hung_lines(HUNG_IMAGE, hang, hang, &[])?;
    hung(&lines).map_err(|e| format!("user-flood {HUNG_IMAGE}: {e}"))?;
    println!("user-flood: the hung process and clock services are silent and the feed goes on");
    Ok(())
}

/// The same with no budget and no `free` for the two: the feed must stop for longer than the
/// bound until init kills them.
fn hung_break() -> Result<(), String> {
    let hang: &[&str] = &["probe-hang", "break-budget-unbound"];
    let lines = hung_lines(HUNG_BREAK_IMAGE, hang, hang, &["break-record-free"])?;
    match hung(&lines) {
        Err(e) if e.contains("ms apart") => {
            println!("user-flood: {HUNG_BREAK_IMAGE} failed as it must: {e}");
            Ok(())
        }
        other => Err(format!(
            "{TIMING_MARK}user-flood: {HUNG_BREAK_IMAGE} did not stop the feed: {other:?}"
        )),
    }
}

fn hung(lines: &[String]) -> Result<(), String> {
    for service in ["posix", "clock"] {
        let start = format!("init: {service} ");
        if !lines
            .iter()
            .any(|l| l.starts_with(&start) && l.contains("silent"))
        {
            return Err(format!("init did not find {service} silent"));
        }
    }
    let feeds: Vec<u64> = lines
        .iter()
        .filter_map(
            |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                ["power:", "fed", _, "at", at, "ms"] => number(at),
                _ => None,
            },
        )
        .collect();
    if feeds.last().is_none_or(|&last| last < HUNG_FEEDS_TO) {
        return Err(format!(
            "{TIMING_MARK}the last feed came at {:?} ms (past {HUNG_FEEDS_TO})",
            feeds.last()
        ));
    }
    let gap = feeds.windows(2).map(|w| w[1] - w[0]).max().unwrap_or(0);
    if gap > HUNG_FEED_GAP_MAX {
        return Err(format!(
            "{TIMING_MARK}feeds {gap} ms apart (at most {HUNG_FEED_GAP_MAX})"
        ));
    }
    Ok(())
}

/// The lateness of the root program's timer of 10 ms in each phase, from a boot with no thread
/// at 40 and with the program on CPU 1, main thread and all, beside two witnesses that sleep
/// 1 ms with no service: a program's thread on CPU 1 and a service at 53 on CPU 0.
fn timer_boots() -> Result<(), String> {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let programs = LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0].3 = &["table-pi5", "pi5-qemu", "pi5-user-timer"];
        programs
    });
    let image = build_boot_image(TIMER_IMAGE, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut machines = vec![&qemu::VIRT_V3];
    if hvf_host().is_ok() {
        machines.push(&qemu::HVF_V3);
    }
    for m in machines {
        let outcome = qemu::on_cpus(CPUS, || {
            let mut cmd = qemu::command(m, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            qemu::run_until(cmd, TIMEOUT, Some("user-flood: over"))
        })?;
        for name in PHASES {
            let start = format!("user-flood: phase {name} from ");
            let Some(rest) = outcome
                .lines
                .iter()
                .find_map(|l| l.split_once(&start).map(|(_, r)| r))
            else {
                return Err(format!("user-flood timer: no line of the phase {name}"));
            };
            let words: Vec<&str> = rest.split_whitespace().collect();
            let (Some(from), Some(to)) = (
                words.first().and_then(|w| number(w)),
                words.get(2).and_then(|w| number(w)),
            ) else {
                return Err(format!(
                    "user-flood timer: a line of another form: {rest:?}"
                ));
            };
            let worst = |who, cpu| latest(&outcome.lines, who, cpu, from, to);
            println!(
                "user-flood timer on {}: {name:<15} late {:>8} us, witness CPU1 {:>8} us CPU0 \
                 {:>8} us: {rest}",
                m.name,
                worst("timer", 1),
                worst("witness", 1),
                worst("witness", 0)
            );
            // Each late wake of the phase by itself, to set the three beside one another.
            for line in &outcome.lines {
                if let Some(said) = line.split_once("user-flood: slow ").map(|(_, r)| r)
                    && said
                        .split_whitespace()
                        .nth(2)
                        .and_then(number)
                        .is_some_and(|at| at > from && at <= to)
                {
                    println!("user-flood timer on {}: {name} slow {said}", m.name);
                }
            }
        }
    }
    Ok(())
}

/// The latest wake `who` of CPU `cpu` said in a phase from `from` to `to`, in us.
fn latest(lines: &[String], who: &str, cpu: u64, from: u64, to: u64) -> u64 {
    lines
        .iter()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                ["user-flood:", w, of, "at", at, "late", us]
                    if w == who && number(of) == Some(cpu) =>
                {
                    number(at).zip(number(us))
                }
                _ => None,
            }
        })
        .filter(|&(at, _)| at > from && at <= to + 200)
        .map(|(_, us)| us)
        .max()
        .unwrap_or(0)
}

/// The image of the probe with an allowance of 4 requests, which its POSIX programs pass.
fn allowance_break() -> Result<(), String> {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let programs = LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0].3 = &[
            "table-pi5",
            "pi5-qemu",
            "pi5-user-flood",
            "break-init-allowance-four",
        ];
        programs
    });
    let image = build_boot_image(BREAK_IMAGE, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(CPUS, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        // The programs pass the allowance at their start.
        qemu::run_until(cmd, TIMEOUT, Some("requests past its allowance wait"))
    })?;
    match crate::ping_flood::within_allowance(&outcome.lines) {
        Err(e) => {
            println!("user-flood: {BREAK_IMAGE} failed as it must: {e}");
            Ok(())
        }
        Ok(()) => Err(format!(
            "user-flood: {BREAK_IMAGE}: no record passed an allowance of 4 requests"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(quiet: u64, answered: u64) -> Vec<String> {
        let mut lines = Vec::new();
        for (i, name) in PHASES.iter().enumerate() {
            let from = 1000 + 3000 * i as u64;
            lines.push(format!(
                "user-flood: phase {name} from {from} to {} answered {answered} failed 0 honest0 2 3 4 honest1 5 6 7",
                from + 2000
            ));
            for slot in 0..20 {
                lines.push(format!("user-flood: slots {} {quiet}", from + 100 * slot));
            }
        }
        lines.push("user-flood: timer 0 at 4100 late 9".to_owned());
        lines.push("user-flood: timer 1 at 4200 late 8".to_owned());
        for feed in 0..420 {
            lines.push(format!("power: fed {feed} at {} ms", 250 * feed));
        }
        lines
    }

    #[test]
    fn the_figures_are_read() {
        let phases = figures(&lines(990, 7), &PHASES).unwrap();
        assert_eq!(phases.len(), PHASES.len());
        assert_eq!(
            phases[1],
            Phase {
                name: "load-fail-4".to_owned(),
                share: 990,
                answered: 7,
                failed: 0,
                honest: [[2, 3, 4], [5, 6, 7]],
                late: [9, 8],
                feed_gap: 250
            }
        );
    }

    #[test]
    fn a_run_that_shows_nothing_fails() {
        assert!(figures(&lines(990, 0), &PHASES).is_err());
        let busy = figures(&lines(CONTROL_MIN - 1, 7), &PHASES).unwrap_err();
        assert!(
            busy.contains(TIMING_MARK) && busy.contains(HOST_MARK),
            "{busy}"
        );
        let mut short = lines(990, 7);
        short.retain(|l| !l.starts_with("user-flood: slot"));
        // Lines of the log that the kernel dropped leave a phase with too few slots.
        assert!(figures(&short, &PHASES).is_err());
        let mut hungry = lines(990, 7);
        hungry.retain(|l| !l.starts_with("power: fed"));
        assert!(figures(&hungry, &PHASES).is_err());
    }

    #[test]
    fn a_hung_service_must_be_silent_and_the_feed_go_on() {
        let mut lines = vec![
            "init: posix is silent and not restarted: kept, its heartbeat is awaited".to_owned(),
            "init: clock is silent and not restarted: kept, its heartbeat is awaited".to_owned(),
        ];
        for feed in 0..200 {
            lines.push(format!("power: fed {feed} at {} ms", 250 * feed));
        }
        assert!(hung(&lines).is_ok());
        let without = |drop: &str| {
            let kept: Vec<String> = lines
                .iter()
                .filter(|l| !l.contains(drop))
                .cloned()
                .collect();
            hung(&kept)
        };
        assert!(without("init: clock").is_err());
        assert!(without("power: fed 8").is_err());
    }

    fn names(phases: &[Phase], hvf: bool) -> Vec<&str> {
        past(phases, hvf)
            .unwrap()
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    }

    fn at(name: &str) -> usize {
        PHASES.iter().position(|p| *p == name).unwrap()
    }

    #[test]
    fn a_phase_past_a_bound_is_named() {
        let phases = figures(&lines(990, 7), &PHASES).unwrap();
        assert!(names(&phases, false).is_empty() && names(&phases, true).is_empty());
        let mut low = figures(&lines(990, 7), &PHASES).unwrap();
        // 60 % of the 990 of the controls is 594, and 250 ms of their feeds allow 416 ms.
        low[at("posix-4")].share = 593;
        low[at("clock-4")].feed_gap = 417;
        low[at("entropy-4")].share = 594;
        low[at("entropy-4")].feed_gap = 416;
        assert_eq!(names(&low, false), ["posix-4", "clock-4"]);
        // The weaker of the two neighbours judges: 60 % of 900 is 540.
        low[at("spin-b")].share = 900;
        low[at("posix-4")].share = 540;
        assert_eq!(names(&low, false), ["clock-4"]);
        low[at("posix-4")].share = 539;
        assert_eq!(names(&low, false), ["posix-4", "clock-4"]);
    }

    #[test]
    fn controls_apart_leave_a_phase_below_the_stronger_one_unjudged() {
        let mut phases = figures(&lines(990, 7), &PHASES).unwrap();
        phases[at("spin-c")].share = 990 * (100 - CONTROLS_APART) / 100;
        // Every phase holds its share against the control of 990.
        for p in phases.iter_mut().filter(|p| !p.name.starts_with("spin")) {
            p.share = 600;
        }
        assert!(names(&phases, false).is_empty());
        let after = at("spin-c") + 1;
        phases[after].share = 590;
        let e = past(&phases, false).unwrap_err();
        assert!(e.contains(TIMING_MARK) && e.contains(HOST_MARK), "{e}");
        assert!(e.contains("spin-c"), "{e}");
    }

    #[test]
    fn hvf_adds_the_absolute_bounds() {
        let mut low = figures(&lines(990, 7), &PHASES).unwrap();
        for p in low.iter_mut().filter(|p| p.name.starts_with("spin")) {
            p.share = 600;
            p.feed_gap = 400;
        }
        for p in low.iter_mut().filter(|p| !p.name.starts_with("spin")) {
            p.share = 990;
        }
        low[at("posix-4")].share = HVF_SHARE_MIN - 1;
        low[at("clock-4")].feed_gap = HVF_FEED_GAP_MAX + 1;
        low[at("entropy-4")].share = 600;
        assert!(names(&low, false).is_empty());
        assert_eq!(names(&low, true), ["posix-4", "clock-4"]);
    }

    #[test]
    fn a_break_is_judged_alone_or_by_the_rule_between_its_controls() {
        let mut phases = figures(&lines(990, 7), &SHORT_PHASES).unwrap();
        let close = phases
            .iter()
            .position(|p| p.name == "close-ramfs-4")
            .unwrap();
        // GitHub's runners left 287; the controls of 950 ask for 570.
        phases[close - 1].share = 950;
        phases[close + 1].share = 950;
        phases[close].share = 287;
        assert!(broke(&phases, "close-ramfs-4", true).is_ok());
        assert!(broke(&phases, "close-ramfs-4", false).is_err());
        phases[close].share = 570;
        assert!(broke(&phases, "close-ramfs-4", true).is_err());
        phases[close].share = BROKEN_MAX;
        assert!(broke(&phases, "close-ramfs-4", false).is_ok());
        phases[close + 1].share = 600;
        let apart = broke(&phases, "close-ramfs-4", true).unwrap_err();
        assert!(apart.contains(HOST_MARK), "{apart}");
    }
}
