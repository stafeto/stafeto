// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask timer-storm`: 160 timers of six ordinary programs, the places
//! that are theirs, due at once and then with periods of 1 ms (stafeto#1944),
//! on one CPU with counted instructions. A program of root at SCHED_FIFO 30
//! maps a file of the RAM file service, which calls the process service, takes
//! a timer of its own in a thread at 31 and counts what an ordinary thread of
//! its runs while it sleeps; the process service prints the processor time of
//! its loop. The phase `shared`, printed and not judged, is the quiet one with
//! the caller at 31, where the ticker waits for the caller.
//! `timer-storm breaks` runs the row without the pace, and the host test of the
//! places of the repeating work with them at the service's own level.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, POSIX_STACK_SIZE, RAMFS_STACK_SIZE,
    UART_STACK_SIZE, build_boot_image, probe_kernel, qemu,
};

const TIMEOUT: Duration = Duration::from_secs(60);
/// The most a mapping may take beside the timers past the quiet phase, in microseconds: one step
/// of the process service beyond the steps of the call itself.
/// A mapping takes half again its quiet time and this at most, in microseconds.
const MAPPING_SLACK_US: u64 = 1_000;
/// The most the processor time of the service's loop grows in the periodic phase over the quiet
/// one, in hundredths of the window.
const LOOP_PERCENT: u64 = 25;
/// The window of a phase from its instant, and the instants of the quiet and the periodic phase,
/// as storm.c has them, in microseconds.
const WINDOW_US: u64 = 500_000;
const QUIET_AT_US: u64 = 5_000_000;
const PERIODIC_AT_US: u64 = 11_000_000;
/// The share of its quiet progress an ordinary program keeps beside the timers, at least.
const KEPT_PERCENT: u64 = 50;
/// The most root's timer may come late past the quiet phase: one step of the expired timers.
const STEP_US: u64 = 500;
/// The places of the timers of users other than root: SLOTS - ROOT_SLOTS of the process service.
const ORDINARY_PLACES: u64 = 160;

/// The deliberate breakages: the row fails without the pace, and a host test of
/// the process service with the places of its repeating work at its own level,
/// which the pace keeps from showing in the row (with both breaks it fails as
/// it does without the pace), and one with no cap on the places a step reads.
pub fn breaks() -> Result<(), String> {
    const UNPACED: &str = "break-timer-pacing-off";
    match probe_with(Some(UNPACED)) {
        Ok(()) => return Err(format!("timer-storm passes with {UNPACED}")),
        Err(e) if e.contains("the loop of the process service ran") => {
            println!("timer-storm: {UNPACED} fails as it must: {e}")
        }
        Err(e) => return Err(format!("timer-storm with {UNPACED}: {e}")),
    }
    crate::caught::host_break(
        &[
            "-p",
            "posix-process-service",
            "--lib",
            "--features",
            "break-own-steps-above-services",
        ],
        "timers::tests::the_own_places_stand_below_the_services_that_call",
        "and the own places at 52",
    )?;
    println!("timer-storm: break-own-steps-above-services fails the host test of the places");
    crate::caught::host_break(
        &[
            "-p",
            "posix-process-service",
            "--lib",
            "--features",
            "break-timer-step-cap-off",
        ],
        "timers::tests::full_records_are_read_one_a_step_and_a_round_stays_bounded",
        "places read",
    )?;
    println!("timer-storm: break-timer-step-cap-off fails the host test of the turns");
    Ok(())
}

pub fn probe() -> Result<(), String> {
    probe_with(None)
}

fn probe_with(broken: Option<&'static str>) -> Result<(), String> {
    crate::relibc()?;
    let features: &'static [&'static str] = match broken {
        None => &["cpu-report"],
        Some(feature) => vec!["cpu-report", feature].leak(),
    };
    let programs: &'static [ImageProgram] = vec![
        (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-timer-storm"] as &[_],
        ),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
        (
            "posix-process-service",
            "posix-process-service",
            64 * 1024,
            features,
        ),
        ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
        ("relibc-stop", "relibc-stop", POSIX_STACK_SIZE, &[]),
        (
            "entropy",
            "entropy",
            crate::entropy::ENTROPY_STACK_SIZE,
            &[],
        ),
    ]
    .leak();
    let image = build_boot_image("boot-timer-storm.img", programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(["-smp", "1"]);
    cmd.args(qemu::ICOUNT);
    let outcome = qemu::run_until(cmd, TIMEOUT, Some("storm: over"))?;
    let dir = crate::target_dir().join("measure");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let log = dir.join("timer-storm.log");
    std::fs::write(&log, outcome.lines.join("\n") + "\n")
        .map_err(|e| format!("{}: {e}", log.display()))?;
    let said: Vec<&String> = outcome
        .lines
        .iter()
        .filter(|l| l.contains("storm: ") || l.contains("posix: tick due "))
        .collect();
    for line in &said {
        println!("{line}");
    }
    // The processor time the service's loop ran in the window that begins at `at`.
    let loop_ran = |at: u64| -> Result<u64, String> {
        let points: Vec<(u64, u64)> = outcome
            .lines
            .iter()
            .filter_map(|l| {
                let rest = l.split_once("posix: loop ran ")?.1;
                let (ran, rest) = rest.split_once(" us by ")?;
                let by = rest.split_whitespace().next()?;
                Some((by.parse().ok()?, ran.parse().ok()?))
            })
            .filter(|&(by, _)| (at..at + WINDOW_US).contains(&by))
            .collect();
        match (points.first(), points.last()) {
            (Some(&(from, before)), Some(&(to, after))) if to - from >= WINDOW_US / 2 => {
                Ok((after - before) * 100 / (to - from))
            }
            _ => Err(format!(
                "timer-storm: the service printed its time {} times in the window at {at} us",
                points.len()
            )),
        }
    };
    let quiet_share = loop_ran(QUIET_AT_US)?;
    let periodic_share = loop_ran(PERIODIC_AT_US)?;
    println!(
        "timer-storm: the loop of the process service ran {quiet_share}% of the quiet window, {periodic_share}% of the periodic one"
    );
    let mut quiet = [0; 4];
    let mut failed = Vec::new();
    if periodic_share > quiet_share + LOOP_PERCENT {
        failed.push(format!(
            "the loop of the process service ran {periodic_share}% of the periodic window, {quiet_share}% with no ordinary timers due"
        ));
    }
    for name in ["quiet", "once", "periodic"] {
        // A phase that never ended says so beside what the others failed.
        let Some(line) = said
            .iter()
            .find(|l| l.contains(&format!("storm: {name}: ")))
        else {
            failed.push(format!("no line of the phase {name}"));
            continue;
        };
        let number = |after: &str| {
            line.split_once(after)
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or_else(|| format!("timer-storm: no number after {after:?} in {line:?}"))
        };
        let [worst, turns] = [number("worst ")?, number("ordinary ")?];
        let late = [number("ticker ")?, number("mapping, ")?];
        if name == "quiet" {
            quiet = [worst, turns, late[0], late[1]];
            continue;
        }
        let [quiet_worst, quiet_turns, quiet_late @ ..] = quiet;
        if worst > quiet_worst * 3 / 2 + MAPPING_SLACK_US {
            failed.push(format!(
                "{name}: a mapping took {worst} us, {quiet_worst} us with no timers"
            ));
        }
        if turns * 100 < quiet_turns * KEPT_PERCENT {
            failed.push(format!(
                "{name}: ordinary programs ran {turns} turns per ms, {quiet_turns} with no timers"
            ));
        }
        for (part, (late, quiet_late)) in ["mapping", "sleeping"]
            .iter()
            .zip(late.into_iter().zip(quiet_late))
        {
            if late > quiet_late + STEP_US {
                failed.push(format!(
                    "{name}: root's timer came {late} us late with the caller {part}, {quiet_late} us with no timers"
                ));
            }
        }
    }
    let taken: u64 = said
        .iter()
        .filter_map(|l| l.split_once("storm: child took "))
        .filter_map(|(_, rest)| rest.split_whitespace().next()?.parse::<u64>().ok())
        .sum();
    if taken != ORDINARY_PLACES {
        failed.push(format!(
            "once: {taken} of {ORDINARY_PLACES} signals had come 60 ms after the instant"
        ));
    }
    let held: u64 = said
        .iter()
        .filter_map(|l| l.split_once("storm: child holds "))
        .filter_map(|(_, rest)| rest.split_whitespace().next()?.parse::<u64>().ok())
        .sum();
    if held != ORDINARY_PLACES {
        failed.push(format!(
            "the ordinary programs hold {held} timers, {ORDINARY_PLACES} places are theirs"
        ));
    }
    let deleted = said
        .iter()
        .filter(|l| l.contains("storm: child deleted its timers"))
        .count();
    if deleted != 6 {
        failed.push(format!("{deleted} of 6 programs deleted their timers"));
    }
    if !failed.is_empty() {
        return Err(format!("timer-storm: {}", failed.join("; ")));
    }
    println!("timer-storm: ok");
    Ok(())
}
