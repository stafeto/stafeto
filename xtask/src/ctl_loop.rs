// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask ctl-loop [break | kept | smp | hang | hang-break]`: the control loop of 1 ms (tests/ctl-loop, stafeto#1778) on the
//! model of the pins in QEMU.
//!
//! With no word: one CPU that counts its instructions (`-icount`), so the host has no part in the times,
//! and a rival above the services that runs 3 ms of each 10 ms. No step may end later than `DONE_MOST_NS`
//! after it was due, and neither budget may run out. `kept`: the service never says that the pins of the
//! band are back, and the loop has to end without them. `break`
//! leaves the loop at the level of an ordinary client, and the rival has to make it late. `smp`: four CPUs,
//! the place of the board's image; the steps and their reads are judged, their times only printed.
//! `hang`: the same machine, and the thread of the service stops inside a call: init has to end the service
//! by its missing heartbeats, and the loop has to end by the lost call and work with the next instance. No
//! period more may be given for the CPU the service holds itself; `hang-break` counts the main thread's time
//! alone, and one is.

use crate::gpio_probe::GPIO_STACK_SIZE;
use crate::*;
use std::time::Duration;

const ONE: &str = "boot-ctl-loop.img";
const LOW: &str = "boot-ctl-loop-break.img";
const KEPT: &str = "boot-ctl-loop-kept.img";
const SMP: &str = "boot-ctl-loop-smp.img";
const HANG: &str = "boot-ctl-loop-hang.img";
const HANG_BREAK: &str = "boot-ctl-loop-hang-break.img";
/// The images that need `/etc/gpio.conf`.
pub const IMAGES: [&str; 6] = [ONE, LOW, KEPT, SMP, HANG, HANG_BREAK];

const PHASES: usize = 2;
/// The end of a step after it was due, on the machine that counts instructions: 191 us at most were seen.
const DONE_MOST_NS: u64 = 400_000;
/// The late steps the rival has to make of a loop below it: 500 of 4000 were seen.
const LATE_LEAST: u64 = 100;

fn programs(
    init: &'static [&'static str],
    service: &'static [&'static str],
    own: &'static [&'static str],
) -> Vec<ImageProgram> {
    let mut programs = pi5::programs().to_vec();
    programs[0] = ("init", "init", INIT_STACK_SIZE, init);
    programs.push(("gpio", "gpio", GPIO_STACK_SIZE, service));
    programs.push(("ctl-loop", "ctl-loop", SVC_STACK_SIZE, own));
    programs
}

fn list(mode: &str) -> &'static [ImageProgram] {
    static LISTS: std::sync::OnceLock<[Vec<ImageProgram>; 6]> = std::sync::OnceLock::new();
    const BOARD: &[&str] = &["table-pi5", "pi5-ctl", "pi5-qemu"];
    const ONE_CPU: &[&str] = &["table-pi5", "pi5-ctl-one"];
    let lists = LISTS.get_or_init(|| {
        [
            programs(ONE_CPU, &["model", "count"], &["check"]),
            programs(ONE_CPU, &["model"], &["check", "break-loop-low"]),
            programs(BOARD, &["model"], &["check"]),
            programs(BOARD, &["model", "hang"], &["check"]),
            programs(
                &[
                    "table-pi5",
                    "pi5-ctl",
                    "pi5-qemu",
                    "break-watch-band-thread",
                ],
                &["model", "hang"],
                &["check"],
            ),
            programs(ONE_CPU, &["model", "break-gpio-band-kept"], &["check"]),
        ]
    });
    match mode {
        "break" => &lists[1],
        "smp" => &lists[2],
        "hang" => &lists[3],
        "hang-break" => &lists[4],
        "kept" => &lists[5],
        _ => &lists[0],
    }
}

/// What the phases add up to.
#[derive(Debug, PartialEq, Eq)]
struct Sums {
    late: u64,
    wrong: u64,
    /// How often the loop's budget and that of the service's thread ran out.
    spent: u64,
    /// The latest end of a step.
    done_most: u64,
}

fn verdict(lines: &[String]) -> Result<Sums, String> {
    let phases: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("ctl-loop: phase "))
        .collect();
    if phases.len() != PHASES {
        return Err(format!("{} phases of {PHASES}", phases.len()));
    }
    let mut sums = Sums {
        late: 0,
        wrong: 0,
        spent: 0,
        done_most: 0,
    };
    for line in phases {
        let number = |before: &str, after: &str| {
            line.split(", ")
                .find_map(|part| {
                    let part = part.strip_prefix(before)?.strip_suffix(after)?;
                    part.parse::<u64>().ok()
                })
                .ok_or_else(|| format!("no `{before}N{after}` in {line:?}"))
        };
        sums.late += number("", " late")?;
        sums.wrong += number("", " wrong reads")?;
        sums.spent += number("budget spent ", " times")?;
    }
    let last = |line: &String| line.split(' ').next_back()?.parse::<u64>().ok();
    let done: Vec<u64> = lines
        .iter()
        .filter(|l| l.starts_with("ctl-loop: done ns: "))
        .filter_map(last)
        .collect();
    let band: Vec<u64> = lines
        .iter()
        .filter_map(|l| {
            let rest =
                l.strip_prefix("gpio: the pins of the band are back; its budget ran out ")?;
            rest.strip_suffix(" times")?.parse().ok()
        })
        .collect();
    // The pins come back twice after each phase.
    if done.len() != PHASES || band.len() < 2 * PHASES {
        return Err(format!(
            "{} lines of the ends and {} of pins that came back",
            done.len(),
            band.len()
        ));
    }
    sums.done_most = done.into_iter().max().unwrap_or(0);
    sums.spent += band.iter().sum::<u64>();
    Ok(sums)
}

pub fn command(args: &[String]) -> Result<(), String> {
    let mode = match args {
        [] => "",
        [mode] if ["break", "kept", "smp", "hang", "hang-break"].contains(&mode.as_str()) => mode,
        _ => {
            return Err(
                "ctl-loop: usage: cargo xtask ctl-loop [break | kept | smp | hang | hang-break]"
                    .into(),
            );
        }
    };
    pi5::probe_limit("ctl-loop")?;
    relibc()?;
    libc_so()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let programs = list(mode);
    let kernel = probe_kernel(programs)?;
    let name = match mode {
        "break" => LOW,
        "kept" => KEPT,
        "smp" => SMP,
        "hang" => HANG,
        "hang-break" => HANG_BREAK,
        _ => ONE,
    };
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let hangs = mode.starts_with("hang");
    let one_cpu = !matches!(mode, "smp" | "hang" | "hang-break");
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if !one_cpu {
        cmd.args(["-smp", "4"]);
    } else {
        cmd.args(qemu::ICOUNT);
    }
    if hangs {
        return hang(cmd, mode == "hang-break");
    }
    let outcome = run_until(
        cmd,
        Duration::from_secs(240),
        Some("init: ctl-loop ended:"),
        &kernel.elf,
    )?;
    for line in outcome.lines.iter().filter(|l| l.starts_with("ctl-loop: ")) {
        println!("{line}");
    }
    if mode == "kept" {
        qemu::expect_marker(&outcome, "ctl-loop: phase 1: ")?;
        qemu::expect_marker(&outcome, "ctl-loop: no pins: ")?;
        let back = "ctl-loop: the pins went back and came again";
        if outcome.lines.iter().any(|l| l.contains(back)) {
            return Err("ctl-loop kept: the pins came back".into());
        }
        println!("ctl-loop kept: break-gpio-band-kept is caught: the pins did not come back");
        return Ok(());
    }
    if one_cpu {
        qemu::expect_marker(&outcome, "ctl-loop: the rival runs")?;
    }
    let Sums {
        late,
        wrong,
        spent,
        done_most,
    } = verdict(&outcome.lines).map_err(|e| format!("ctl-loop {mode}: {e}"))?;
    if wrong != 0 {
        return Err(format!(
            "ctl-loop {mode}: {wrong} reads differ from what was written"
        ));
    }
    match mode {
        "break" if late < LATE_LEAST => Err(format!(
            "ctl-loop break: {late} steps of the loop under the rival were late"
        )),
        "break" => {
            println!("ctl-loop break: break-loop-low is caught: {late} steps late");
            Ok(())
        }
        "smp" => Ok(()),
        _ if done_most > DONE_MOST_NS || spent != 0 => Err(format!(
            "ctl-loop: a step ended {done_most} ns after it was due, and a budget ran out {spent} times"
        )),
        _ => {
            println!("ctl-loop: no step late beside a rival above the services");
            Ok(())
        }
    }
}

/// The thread of the service stops in a call; the loop works again with the next instance.
fn hang(cmd: std::process::Command, planted: bool) -> Result<(), String> {
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let step = Duration::from_secs(90);
    let seen = [
        "gpio: probe: hanging in a call",
        "ctl-loop: the pin service is gone",
        "ctl-loop: GPIO17 drives, GPIO27 follows it",
    ]
    .iter()
    .try_for_each(|line| run.expect(line, step));
    let outcome = run.stop();
    seen?;
    let more = "init: gpio missed its heartbeat while others held its CPUs";
    match (planted, outcome.lines.iter().any(|l| l.contains(more))) {
        (false, false) => {
            println!("ctl-loop hang: the service was ended, and the loop works with the next one");
            Ok(())
        }
        (false, true) => Err("ctl-loop hang: the service's own thread was an excuse".into()),
        (true, true) => {
            println!("ctl-loop hang-break: break-watch-band-thread is caught");
            Ok(())
        }
        (true, false) => Err("ctl-loop hang-break: the check passed".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_verdict_adds_the_phases_and_wants_them_all() {
        let line = |n: u64, late: u64, wrong: u64| {
            format!(
                "ctl-loop: phase {n}: 2000 steps, {late} late, 0 periods missed, {wrong} wrong reads, budget spent 0 times, 9 ns of it a step"
            )
        };
        let done = |most: u64| format!("ctl-loop: done ns: p50 1 p99 2 p99.9 3 most {most}");
        let back =
            |n: u64| format!("gpio: the pins of the band are back; its budget ran out {n} times");
        let mut lines = vec![line(1, 0, 0), done(7), line(2, 3, 1), done(5)];
        lines.extend([0, 2, 0, 0].map(back));
        let sums = Sums {
            late: 3,
            wrong: 1,
            spent: 2,
            done_most: 7,
        };
        assert_eq!(verdict(&lines), Ok(sums));
        for missing in 0..lines.len() {
            let mut cut = lines.clone();
            cut.remove(missing);
            assert!(verdict(&cut).is_err(), "without {:?}", lines[missing]);
        }
    }
}
