// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask ctl-loop [break | smp | hang | hang-break]`: the control loop of 1 ms (tests/ctl-loop, stafeto#1778) on the
//! model of the pins in QEMU.
//!
//! With no word: one CPU that counts its instructions (`-icount`), so the host has no part in the times,
//! and a rival above the services that runs 3 ms of each 10 ms. No step may end a period late. `break`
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
const SMP: &str = "boot-ctl-loop-smp.img";
const HANG: &str = "boot-ctl-loop-hang.img";
const HANG_BREAK: &str = "boot-ctl-loop-hang-break.img";
/// The images that need `/etc/gpio.conf`.
pub const IMAGES: [&str; 5] = [ONE, LOW, SMP, HANG, HANG_BREAK];

const PHASES: usize = 2;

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
    static LISTS: std::sync::OnceLock<[Vec<ImageProgram>; 5]> = std::sync::OnceLock::new();
    const BOARD: &[&str] = &["table-pi5", "pi5-ctl", "pi5-qemu"];
    const ONE_CPU: &[&str] = &["table-pi5", "pi5-ctl-one"];
    let lists = LISTS.get_or_init(|| {
        [
            programs(ONE_CPU, &["model"], &["check"]),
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
        ]
    });
    match mode {
        "break" => &lists[1],
        "smp" => &lists[2],
        "hang" => &lists[3],
        "hang-break" => &lists[4],
        _ => &lists[0],
    }
}

/// What the phases add up to.
#[derive(Debug, PartialEq, Eq)]
struct Sums {
    late: u64,
    wrong: u64,
    /// How often the loop's budget ran out.
    spent: u64,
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
    Ok(sums)
}

pub fn command(args: &[String]) -> Result<(), String> {
    let mode = match args {
        [] => "",
        [mode] if ["break", "smp", "hang", "hang-break"].contains(&mode.as_str()) => mode,
        _ => {
            return Err(
                "ctl-loop: usage: cargo xtask ctl-loop [break | smp | hang | hang-break]".into(),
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
    let outcome = run_until(
        cmd,
        Duration::from_secs(240),
        Some(if hangs {
            "ctl-loop: the pin service is gone"
        } else {
            "init: ctl-loop ended:"
        }),
        &kernel.elf,
    )?;
    for line in outcome.lines.iter().filter(|l| l.starts_with("ctl-loop: ")) {
        println!("{line}");
    }
    if hangs {
        qemu::expect_marker(&outcome, "gpio: probe: hanging in a call")?;
        let more = "init: gpio missed its heartbeat while others held its CPUs";
        let excused = outcome.lines.iter().any(|l| l.contains(more));
        return match (mode, excused) {
            ("hang", false) => {
                println!("ctl-loop hang: the service was ended and the loop let go");
                Ok(())
            }
            ("hang", true) => Err("ctl-loop hang: the service's own thread was an excuse".into()),
            (_, true) => {
                println!("ctl-loop hang-break: break-watch-band-thread is caught");
                Ok(())
            }
            _ => Err("ctl-loop hang-break: the check passed".into()),
        };
    }
    qemu::expect_marker(&outcome, "ctl-loop: GPIO17 drives, GPIO27 follows it")?;
    if one_cpu {
        qemu::expect_marker(&outcome, "ctl-loop: the rival runs")?;
    }
    let Sums { late, wrong, spent } =
        verdict(&outcome.lines).map_err(|e| format!("ctl-loop {mode}: {e}"))?;
    if wrong != 0 {
        return Err(format!(
            "ctl-loop {mode}: {wrong} reads differ from what was written"
        ));
    }
    match mode {
        "break" if late == 0 => {
            Err("ctl-loop break: the loop under the rival was never late".into())
        }
        "break" => {
            println!("ctl-loop break: break-loop-low is caught: {late} steps late");
            Ok(())
        }
        "smp" => Ok(()),
        _ if late != 0 || spent != 0 => Err(format!(
            "ctl-loop: {late} steps ended a period late, and the budget ran out {spent} times"
        )),
        _ => {
            println!("ctl-loop: no step late beside a rival above the services");
            Ok(())
        }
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
        assert_eq!(
            verdict(&[line(1, 0, 0), line(2, 3, 1)]),
            Ok(Sums {
                late: 3,
                wrong: 1,
                spent: 0
            })
        );
        assert!(verdict(&[line(1, 0, 0)]).is_err(), "a phase is missing");
        let cut = "ctl-loop: phase 2: 2000 steps".to_owned();
        assert!(verdict(&[line(1, 0, 0), cut]).is_err());
    }
}
