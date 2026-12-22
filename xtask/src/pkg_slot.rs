// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask pkg-slot`: the place `Packages` of the start area (tests/pkg-slot; sub-project 5,
//! part 3b; pk3-design R13, R17) on QEMU's `virt` with the disk and package services: the session
//! the start gives, the CLONE of it for a forked child, a spawned program and the program a child
//! execs, a set-ID program that has the service's own session (a forged channel in the place is replaced and gets no request), the right of the superuser alone to begin an
//! installation (NOT_ALLOWED through the session of the place), and the price of the session in a
//! fork, which the probe prints from the call of fork with and without it.

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, Variant, build, build_boot_image, qemu, run_until,
};

/// The probe's image: the services of the store probe (the disk and package services too), and the
/// probe, which starts its own file once.
pub const PROGRAMS: [ImageProgram; 12] = [
    ("init", "init", INIT_STACK_SIZE, &["table-pkg-slot"]),
    ("uart", "uart", crate::UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", crate::RAMFS_STACK_SIZE, &[]),
    ("pipe", "pipe", crate::PIPE_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "virtio-blk",
        "virtio-blk",
        crate::blk_probe::BLK_STACK_SIZE,
        &[],
    ),
    (
        "pkgd",
        "pkgd",
        crate::store_probe::PKGD_STACK_SIZE,
        &["probe-many-trees"],
    ),
    ("pkg-slot", "pkg-slot-probe", crate::POSIX_STACK_SIZE, &[]),
    ("loader", "loader", 0, &[]),
    (
        "virtio-rng",
        "virtio-rng",
        crate::entropy::RNG_STACK_SIZE,
        &[],
    ),
    (
        "entropy",
        "entropy",
        crate::entropy::ENTROPY_STACK_SIZE,
        &[],
    ),
];

/// The lines of the C probe, each a check that passed.
const LINES: [&str; 9] = [
    "pkg-slot: the start gave a session that answers a LIST and a CLONE",
    "pkg-slot: a forked child has a session of its own that answers, the parent's answers after the child ended",
    "pkg-slot: a spawned program has a session of its own",
    "pkg-slot: a set-ID program has a session of the service of its own, a clone of the parent's",
    "pkg-slot: a set-ID program given a forged channel gets a new session of the service and the forgery gets no request",
    "pkg-slot: exec keeps the session, and the parent's answers after the program ended",
    "pkg-slot: INSTALL_BEGIN is NOT_ALLOWED for a process that is not the superuser, and taken from the superuser",
    "pkg-slot: BUFFER of a process that is user 1000 is BUSY when the places for any session are in use, the superuser still has one",
    "pkg-slot: a set-ID program still has its session of the service when user 1000 has filled the table of sessions",
];

const PRICE: &str = "pkg-slot: fork with the session ";
const SPAWN_PRICE: &str = "pkg-slot: spawn with the session ";

/// The mean times in ns of a spawn with the session and without it, from the probe's line.
pub fn spawn_price(lines: &[String]) -> Result<(u64, u64), String> {
    let line = lines
        .iter()
        .find_map(|l| l.strip_prefix(SPAWN_PRICE))
        .ok_or("no line of the price of the session in a spawn")?;
    let (with, without) = line
        .split_once(" ns, without it ")
        .ok_or_else(|| format!("the spawn price line {line:?}"))?;
    let number = |s: &str| {
        s.trim_end_matches(" ns")
            .parse::<u64>()
            .map_err(|e| format!("{s:?}: {e}"))
    };
    Ok((number(with)?, number(without)?))
}

/// The mean times in ns of the call of fork with the session, without it and of a CLONE alone,
/// from the probe's line.
pub fn price(lines: &[String]) -> Result<(u64, u64, u64), String> {
    let line = lines
        .iter()
        .find_map(|l| l.strip_prefix(PRICE))
        .ok_or("no line of the price of the session in a fork")?;
    let (with, rest) = line
        .split_once(" ns, without it ")
        .ok_or_else(|| format!("the price line {line:?}"))?;
    let (without, clone) = rest
        .split_once(" ns, a CLONE alone ")
        .ok_or_else(|| format!("the price line {line:?}"))?;
    let clone = clone.trim_end_matches(" ns");
    let number = |s: &str| s.parse::<u64>().map_err(|e| format!("{s:?}: {e}"));
    Ok((number(with)?, number(without)?, number(clone)?))
}

/// The same image with the package service built with `break-no-reserve`.
pub const BREAK_PROGRAMS: [ImageProgram; 12] = {
    let mut programs = PROGRAMS;
    programs[PKGD].3 = &["probe-many-trees", "break-no-reserve"];
    programs
};

/// The place of the package service in `PROGRAMS` (a test checks it).
const PKGD: usize = 7;

/// The check of the probe that the deliberate break `break-no-reserve` of the package service
/// (no place of its tables kept for the root) fails: the set-ID program started while a user has
/// filled the table finds no session of the service.
const BREAK_CHECK: &str = "ps_session() == 1";

/// `cargo xtask pkg-slot [breaks]`.
pub fn command(args: &[String], machine: &qemu::Machine) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => probe(machine),
        Some("breaks") if args.len() == 1 => breaks(machine),
        Some(other) => Err(format!("pkg-slot [breaks]: unknown argument {other}")),
    }
}

/// The probe against the package service built with `break-no-reserve`: a full table of sessions
/// stops the verification of a set-ID start, so the probe must fail at the set-ID program's check
/// of its session, and never print its last line.
pub fn breaks(machine: &qemu::Machine) -> Result<(), String> {
    let output = run(machine, &BREAK_PROGRAMS, "boot-pkg-slot-break.img")?;
    let Some(last) = LINES.last() else {
        return Err("no lines".into());
    };
    if output.lines.iter().any(|l| qemu::marker_in(l, last)) {
        return Err(format!(
            "pkg-slot breaks: break-no-reserve did not fail the probe at {last:?}"
        ));
    }
    if !output
        .lines
        .iter()
        .any(|l| l.starts_with("pkg-slot: check failed") && l.contains(BREAK_CHECK))
    {
        return Err(format!(
            "pkg-slot breaks: break-no-reserve did not fail {BREAK_CHECK:?}; the failures: {:?}",
            output
                .lines
                .iter()
                .filter(|l| l.starts_with("pkg-slot: check failed"))
                .collect::<Vec<_>>()
        ));
    }
    println!(
        "pkg-slot breaks on {}: break-no-reserve is caught by {BREAK_CHECK:?} of the set-ID program",
        machine.name
    );
    Ok(())
}

/// One boot of the probe's image `programs` on `machine`; the console of the run.
fn run(
    machine: &qemu::Machine,
    programs: &'static [ImageProgram],
    image: &'static str,
) -> Result<qemu::Outcome, String> {
    crate::relibc()?;
    let kernel = build(Variant::Normal)?;
    let image = build_boot_image(image, programs, BOOT_PROFILE)?;
    let disk = crate::store_probe::Disk::new("pkg-slot-break");
    crate::store_probe::write_disk(&disk, None)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::store(&disk.0, None));
    run_until(
        cmd,
        crate::BOOT_TIMEOUT * 4,
        Some("init: pkg-slot ended: "),
        &kernel.elf,
    )
}

/// `cargo xtask pkg-slot` and its boot in `test`.
pub fn probe(machine: &qemu::Machine) -> Result<(), String> {
    crate::relibc()?;
    let kernel = build(Variant::Normal)?;
    let image = build_boot_image("boot-pkg-slot.img", &PROGRAMS, BOOT_PROFILE)?;
    let disk = crate::store_probe::Disk::new("pkg-slot");
    crate::store_probe::write_disk(&disk, None)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::store(&disk.0, None));
    const ENDS: &str = "init: pkg-slot ended: ";
    let output = run_until(cmd, crate::BOOT_TIMEOUT * 4, Some(ENDS), &kernel.elf)?;
    if let Some(failed) = output
        .lines
        .iter()
        .find(|l| l.starts_with("pkg-slot: check failed"))
    {
        return Err(failed.clone());
    }
    for line in LINES {
        qemu::expect_marker(&output, line)?;
    }
    qemu::expect_marker(&output, "pkg-slot: ok")?;
    qemu::expect_stopped_on(&output, "init: pkg-slot ended: exit code 0, not restarted")?;
    let (with, without, clone) = price(&output.lines)?;
    let (spawn_with, spawn_without) = spawn_price(&output.lines)?;
    println!(
        "pkg-slot on {}: the session in fork, spawn and exec, the service's own session for a set-ID program, NOT_ALLOWED for a process that is not the superuser: ok; the call of fork {with} ns with the session, {without} ns without it, a CLONE alone {clone} ns; a spawn {spawn_with} ns with the session, {spawn_without} ns without it",
        machine.name
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_break_is_for_the_package_service() {
        assert_eq!(PROGRAMS[PKGD].1, "pkgd");
        assert_eq!(
            BREAK_PROGRAMS[PKGD].3,
            ["probe-many-trees", "break-no-reserve"]
        );
        assert_eq!(PROGRAMS[PKGD].3, ["probe-many-trees"]);
    }

    #[test]
    fn the_spawn_price_is_read_from_its_line() {
        let lines = vec![format!("{SPAWN_PRICE}5000 ns, without it 4000 ns")];
        assert_eq!(spawn_price(&lines), Ok((5000, 4000)));
        assert!(spawn_price(&[]).is_err());
    }

    #[test]
    fn the_price_is_read_from_its_line() {
        let lines = vec![
            "other".to_owned(),
            format!("{PRICE}1234 ns, without it 1100 ns, a CLONE alone 90 ns"),
        ];
        assert_eq!(price(&lines), Ok((1234, 1100, 90)));
        assert!(price(&lines[..1]).is_err());
        let bad = vec![format!("{PRICE}12 ns, without it 5 ns")];
        assert!(price(&bad).is_err());
    }
}
