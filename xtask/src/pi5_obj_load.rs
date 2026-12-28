// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask pi5-obj-load`: the run on a Raspberry Pi 5 that asks whether the long holds of
//! `OBJ` seen on a virtual machine come on a machine with no hypervisor (stafeto#1761). The
//! image is the board's with tests/obj-load and the kernel with `smp-measure`.
//!
//! With no argument the load runs on QEMU, two windows of a second, and its console must give
//! whole windows with every call of the load in them. `--files [--out DIR]` writes the files that
//! boot the board. `--read LOG` judges the console of one boot of the board by the figures
//! written down before the run.

use crate::aws::bench::obj_watch::{Window, Windows};
use crate::{BOOT_PROFILE, Variant, build, build_boot_image, pi5, qemu, target_dir};
use std::path::PathBuf;
use std::time::Duration;

/// The kinds of sections the run asks about, with the longest hold of each on the virtual machine,
/// in microseconds: the numbers of the calls, and 40 and 11 for the firing of timers.
const ASKED: [(&str, u64, Option<f64>, u64); 4] = [
    ("ObjectInfo", 27, Some(34.3), 170_000_000),
    ("Send", 4, Some(27.4), 5_000_000),
    ("TimerSet", 25, Some(25.3), 15_000_000),
    ("fire timers", 51, Some(22.2), 0),
];
/// A wait may stand behind the holds of the other CPUs of four, and this many microseconds more.
const HOLDERS: u64 = 3;
const WAIT_SLACK_US: f64 = 1.0;

fn us(ticks: u64, hz: u64) -> f64 {
    ticks as f64 / hz.max(1) as f64 * 1e6
}

fn longest_hold(w: &Window) -> u64 {
    w.holds.values().map(|h| h.longest).max().unwrap_or(0)
}

/// The holds of `kind` from `floor` us on, by the buckets whose lower edge is there.
fn over(w: &Window, kind: u64, floor: f64) -> u64 {
    w.holds.get(&kind).map_or(0, |h| {
        h.buckets
            .iter()
            .filter(|&(&n, _)| us(1 << n, w.hz) >= floor)
            .map(|(_, count)| count)
            .sum()
    })
}

/// The answer for a kind whose longest hold on the virtual machine was `there`: `most` is the
/// longest of the run, `half` the windows with a hold of half of `there` or more, `short` that
/// the warm windows did not reach the count of takes. A count that fell short takes back only
/// the answer that nothing came.
fn answer(there: f64, most: f64, half: usize, short: bool) -> &'static str {
    if half >= 3 {
        "a stall with no hypervisor, recurring"
    } else if half > 0 {
        "seen, open"
    } else if most >= there / 3.0 {
        "between: no answer"
    } else if short {
        "no answer: the count is short"
    } else {
        "not reproduced"
    }
}

/// What the console of a run says, as text for a report.
fn judge(console: &str) -> Result<String, String> {
    let mut windows = Windows::default();
    windows.read_console(console);
    let mut out = String::new();
    let done = console.lines().any(|l| l.contains("obj-load: done"));
    if !done {
        let last = console.lines().rev().find(|l| !l.trim().is_empty());
        out += &format!(
            "The run did not finish (a reset or a stop is a result of its own). Last line: {}\n",
            last.unwrap_or("none")
        );
    }
    let probes: Vec<u64> = console
        .lines()
        .filter_map(|l| {
            let (_, rest) = l.split_once("clock probe ")?;
            rest.split_whitespace().next()?.parse().ok()
        })
        .collect();
    out += &format!(
        "Clock probe: {:?} to {:?} ns over {} windows (a throttled run does not count).\n",
        probes.iter().min(),
        probes.iter().max(),
        probes.len()
    );
    out += &format!(
        "Windows counted {}, refused {:?}.\n",
        windows.counted.len(),
        windows.refused
    );
    if windows.counted.is_empty() {
        return Err(format!("{out}no window is whole"));
    }
    for (name, kind, seen_there, wanted) in ASKED {
        out += &match seen_there {
            Some(there) => format!("\n{name} (on the virtual machine {there} us):\n"),
            None => format!("\n{name}:\n"),
        };
        let mut short = false;
        for heat in ["warm", "cold"] {
            let of_heat: Vec<_> = windows
                .counted
                .values()
                .filter(|w| w.phase.starts_with(heat))
                .collect();
            let takes: u64 = of_heat
                .iter()
                .filter_map(|w| w.kinds.get(&kind))
                .map(|k| k[0])
                .sum();
            let longest = of_heat
                .iter()
                .filter_map(|w| w.holds.get(&kind).map(|h| us(h.longest, w.hz)))
                .fold(0.0, f64::max);
            let counts = [2.0, 4.0, 8.0].map(|floor| {
                let count: u64 = of_heat.iter().map(|w| over(w, kind, floor)).sum();
                // The buckets are powers of two of ticks: the edge that was taken.
                let edge = of_heat.first().map_or(floor, |w| {
                    let ticks = (floor * w.hz as f64 / 1e6).ceil() as u64;
                    us(ticks.next_power_of_two(), w.hz)
                });
                format!("from {edge:.2} us {count}")
            });
            out += &format!(
                "  {heat}: {} windows, takes {takes}, longest {longest:.2} us, holds {}\n",
                of_heat.len(),
                counts.join(", ")
            );
            if heat == "warm" && takes < wanted {
                short = true;
                out += &format!("  the count is short of {wanted}\n");
            }
        }
        let Some(there) = seen_there else { continue };
        let each: Vec<f64> = windows
            .counted
            .values()
            .filter_map(|w| w.holds.get(&kind).map(|h| us(h.longest, w.hz)))
            .collect();
        let most = each.iter().copied().fold(0.0, f64::max);
        let half = each.iter().filter(|&&l| l >= there / 2.0).count();
        let answer = answer(there, most, half, short);
        out += &format!(
            "  longest {most:.2} us, windows with a hold of half or more {half}: {answer}\n"
        );
    }
    out += "\nWaits against holds (longest wait at most 3 times the longest hold and 1 us):\n";
    let mut broken = 0;
    for (number, w) in &windows.counted {
        let (wait, hold) = (us(w.longest_wait, w.hz), us(longest_hold(w), w.hz));
        if wait > HOLDERS as f64 * hold + WAIT_SLACK_US {
            broken += 1;
            out += &format!(
                "  window {number} ({}): wait {wait:.2} us, hold {hold:.2} us: recorder or firmware, to be examined\n",
                w.phase
            );
        }
    }
    out += &format!("  windows over the limit: {broken}\n");
    Ok(out)
}

/// The load on QEMU: two windows, warm on two CPUs and cold on four.
fn check() -> Result<(), String> {
    pi5::user_space()?;
    let kernel = build(Variant::SmpMeasure)?;
    let image = build_boot_image(pi5::IMAGE, pi5::obj_load_programs(true), BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(["-smp", "4"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    run.expect_line(
        "the end of the load",
        |l| l.contains("obj-load: done"),
        Duration::from_secs(300),
    )?;
    let console = run.lines().join("\n");
    let report = judge(&console)?;
    println!("{report}");
    let mut windows = Windows::default();
    windows.read_console(&console);
    let phases: Vec<&str> = windows.counted.values().map(|w| w.phase.as_str()).collect();
    if phases != ["warm2", "cold4"] || !windows.refused.is_empty() {
        return Err(format!(
            "pi5-obj-load: windows {phases:?}, refused {:?}",
            windows.refused
        ));
    }
    for (number, w) in &windows.counted {
        for (name, kind, ..) in ASKED {
            if w.kinds.get(&kind).is_none_or(|k| k[0] == 0) || !w.holds.contains_key(&kind) {
                return Err(format!("pi5-obj-load: window {number} has no {name}"));
            }
        }
    }
    if console
        .lines()
        .any(|l| l.contains("obj-load:") && l.contains("failed ") && !l.ends_with("failed 0"))
    {
        return Err("pi5-obj-load: a call of the load failed".into());
    }
    println!("pi5-obj-load: passed");
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => check(),
        ["--files"] => pi5::obj_load_files(&target_dir().join("pi5-obj-load")),
        ["--files", "--out", dir] => pi5::obj_load_files(&PathBuf::from(dir)),
        ["--read", log] => {
            let text = std::fs::read(log).map_err(|e| format!("{log}: {e}"))?;
            println!("{}", judge(&String::from_utf8_lossy(&text))?);
            Ok(())
        }
        _ => Err(
            "pi5-obj-load: usage: cargo xtask pi5-obj-load [--files [--out DIR] | --read LOG]"
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::answer;

    #[test]
    fn the_answer_follows_the_rules_written_before_the_run() {
        assert_eq!(answer(30.0, 9.0, 0, false), "not reproduced");
        assert_eq!(answer(30.0, 9.0, 0, true), "no answer: the count is short");
        assert_eq!(answer(30.0, 10.0, 0, false), "between: no answer");
        assert_eq!(answer(30.0, 16.0, 2, false), "seen, open");
        assert_eq!(
            answer(30.0, 16.0, 3, true),
            "a stall with no hypervisor, recurring"
        );
    }
}
