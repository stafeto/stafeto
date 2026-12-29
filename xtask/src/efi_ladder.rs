// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask efi-ladder`: the ladder of the starts in a row (`boot_ladder`, stafeto#1536)
//! through the EFI loader under edk2. init of the image asks for a reset at once, so the machine
//! starts over and over; the loader is built with the short window and pauses. The variables of
//! the firmware are kept between two runs of QEMU, as a machine keeps them.

use crate::efi::{EFI, build_loader, command, firmware, make_disk};
use crate::{Artifacts, END_RESET_PROGRAMS, probe_kernel, qemu};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The window of the loader built with `short-ladder` (`boot_ladder::WINDOW_S` with the feature
/// `short`; a test holds the two together).
const WINDOW: Duration = Duration::from_secs(45);

/// The lines of the loader about the ladder, in the order they came.
fn ladder_lines(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| {
            let text = &l[l.find("efi-loader: start ")?..];
            Some(text["efi-loader: ".len()..].trim_end().to_string())
        })
        .collect()
}

fn run_to(
    name: &str,
    disk: &Path,
    vars: Option<&Path>,
    marker: &str,
    limit: u64,
) -> Result<Vec<String>, String> {
    let fw = firmware()?;
    let cmd = command(&EFI, &fw, disk, true, name)?;
    if let Some(kept) = vars {
        std::fs::copy(kept, vars_path()).map_err(|e| format!("{}: {e}", kept.display()))?;
    }
    let outcome = qemu::run_until(cmd, Duration::from_secs(limit), Some(marker))?;
    Ok(ladder_lines(&outcome.lines))
}

/// The disk and the variables of the probe (`efi::command`).
const NAME: &str = "ladder";

/// The variables of the run `NAME`.
fn vars_path() -> PathBuf {
    crate::target_dir().join("efi-vars-ladder.fd")
}

/// The disk with the loader of `features` and an init that resets the machine, a file of its own for
/// each `name`: the probe and its break run side by side.
fn disk(name: &str, features: &[&str]) -> Result<PathBuf, String> {
    let kernel = probe_kernel(&END_RESET_PROGRAMS)?;
    let boot_image = crate::build_boot_image(
        "boot-efi-ladder.img",
        &END_RESET_PROGRAMS,
        crate::TEST_PROFILE,
    )?;
    let a = Artifacts {
        boot_image,
        ..kernel
    };
    let loader = build_loader(features)?;
    let disk = crate::target_dir().join(format!("efi-disk-{name}.raw"));
    make_disk(&loader, &a, &disk)?;
    Ok(disk)
}

pub fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => climb(),
        Some("break") => broken(),
        Some(other) => Err(format!("efi-ladder: no argument {other}")),
    }
}

/// What the ten first starts in a row say.
fn expected() -> Vec<String> {
    let waits = |n: u32, s: u32| {
        format!(
            "start {n} in a row, the starts before it less than 45 s apart: waiting {s} s; the \
             count starts again after 45 s of running"
        )
    };
    let mode = |n: u32, mode: &str| format!("start {n} in a row, mode {mode}");
    let mut lines = vec![mode(1, "normal"), mode(2, "normal"), mode(3, "normal")];
    lines.extend([
        waits(4, 2),
        mode(4, "normal"),
        waits(5, 3),
        mode(5, "normal"),
    ]);
    lines.extend((6..=8).map(|n| mode(n, "safe")));
    for (n, what) in [(9, "console"), (10, "safe")] {
        lines.extend([waits(n, 4), mode(n, what)]);
    }
    lines
}

fn climb() -> Result<(), String> {
    let disk = disk(NAME, &["short-ladder"])?;
    let got = run_to(NAME, &disk, None, "start 10 in a row, mode", 600)?;
    let want = expected();
    if got != want {
        return Err(format!(
            "efi-ladder: the starts said {got:#?}, expected {want:#?}"
        ));
    }
    println!(
        "efi-ladder: ten resets in a row climb the ladder: pauses, safe mode, console in turn"
    );
    // Another process of QEMU with the variables of the first: the count goes on.
    let kept = crate::target_dir().join("efi-vars-ladder-kept.fd");
    std::fs::copy(vars_path(), &kept).map_err(|e| format!("{}: {e}", kept.display()))?;
    let got = run_to(NAME, &disk, Some(&kept), "in a row, mode", 120)?;
    let at_once = got.iter().find(|l| l.contains("mode")).cloned();
    let goes_on = got
        .iter()
        .any(|l| l == "start 11 in a row, mode console" || l == "start 12 in a row, mode safe");
    if !goes_on {
        return Err(format!(
            "efi-ladder: the count did not go on in a new QEMU: {at_once:?}"
        ));
    }
    println!("efi-ladder: the count is kept between two runs of QEMU");
    std::thread::sleep(WINDOW + Duration::from_secs(5));
    let got = run_to(NAME, &disk, Some(&kept), "in a row, mode", 120)?;
    if got.first().map(String::as_str) != Some("start 1 in a row, mode normal") {
        return Err(format!(
            "efi-ladder: after a break longer than the window the starts said {got:?}"
        ));
    }
    println!("efi-ladder: after a break longer than the window the count is 1");
    full_store()
}

/// A store of variables that takes no more: the write of the count is refused, and the system
/// starts all the same, twice over.
fn full_store() -> Result<(), String> {
    let disk = disk(NAME, &["short-ladder", "probe-fill-store"])?;
    let fw = firmware()?;
    let cmd = command(&EFI, &fw, &disk, true, NAME)?;
    let outcome = qemu::run_until(cmd, Duration::from_secs(120), Some("start 2 in a row"))?;
    let said = |text: &str| outcome.lines.iter().filter(|l| l.contains(text)).count();
    if said("the count of starts is not written") < 2
        || said("start 1 in a row, mode normal") < 2
        || said("start 2 ") > 0
    {
        return Err(format!(
            "efi-ladder: with a full store: {:#?}",
            outcome.lines.iter().rev().take(60).collect::<Vec<_>>()
        ));
    }
    println!(
        "efi-ladder: with a full store the write is refused and the system starts all the same"
    );
    Ok(())
}

/// The breaks of the ladder's order and clock, each caught by a host test of `boot_ladder`.
const HOST_BREAKS: [(&str, &str, &str); 4] = [
    (
        "break-no-turns",
        "tests::a_system_that_never_lasts_climbs_the_ladder",
        "assertion",
    ),
    (
        "break-standing-clock",
        "tests::a_clock_that_does_not_move_never_reaches_the_safe_mode",
        "count: 4",
    ),
    (
        "break-time-first",
        "tests::the_time_is_the_one_after_the_pause",
        "assertion",
    ),
    (
        "break-backwards",
        "tests::a_clock_that_went_back_or_is_silent_counts_from_one",
        "assertion",
    ),
];

/// The host breaks, then the loader that writes no count: every start is the first one.
fn broken() -> Result<(), String> {
    for (feature, test, words) in HOST_BREAKS {
        let args = ["-p", "boot-ladder", "--features", feature];
        crate::caught::host_break(&args, test, words)?;
        println!("efi-ladder break: {feature} is caught by the host test {test}");
    }
    let disk = disk("ladder-break", &["short-ladder", "break-count-not-written"])?;
    let got = run_to("ladder-break", &disk, None, "start 2 in a row", 90)?;
    let firsts = got.iter().filter(|l| l.starts_with("start 1 ")).count();
    if got.iter().any(|l| l.starts_with("start 2 ")) || firsts < 2 {
        return Err(format!(
            "efi-ladder: the loader that writes no count was not caught: {got:?}"
        ));
    }
    println!(
        "efi-ladder break: break-count-not-written is caught ({firsts} starts, each the first)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_window_of_the_probe_is_the_one_of_the_short_ladder() {
        let source = include_str!("../../lib/boot-ladder/src/lib.rs");
        let line = format!("{{ {} }} else {{ 600 }}", super::WINDOW.as_secs());
        assert!(source.contains(&line), "{line}");
    }
}
