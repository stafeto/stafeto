// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask wl-pair [breaks]`: the pair probe of libwayland (tests/wl-pair) in QEMU. The server
//! is a libwayland server on relibc that makes its runtime directory, listens, starts the client
//! with `posix_spawn`, checks the pixels the client wrote in shared pools (memfd, in the second
//! run files of the runtime directory), grows a pool with `mremap`, takes SIGCHLD and the SIGTERM
//! it sends itself through the signalfd of its loop, and reads the credentials of the client with
//! SO_PEERCRED. The run needs the lines
//!
//! ```text
//! wl-pair-server: ticks 50 checked N matched N      (N at least 5, equal)
//! wl-pair-server: peer pid matches child: yes
//! wl-pair-server: child exit 0
//! wl-pair-client: results 5 matches 5
//! ```
//!
//! and the exit code 0 of the server, in both modes. `breaks` runs the probe on the layer with each
//! of three deliberate breaks, and the run must fail in the way each is made to.

use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, INIT_STACK_SIZE, ImageProgram, PIPE_STACK_SIZE, POSIX_STACK_SIZE,
    TTY_STACK_SIZE, UART_STACK_SIZE, Variant, build, build_boot_image, build_script, qemu, relibc,
    root, run_cmd, run_until_all,
};

/// The programs of the image, the server and the client among them: the server is the record
/// init starts (`table_feature` names its table); the client is a file of the image, `/bin/wl-pair-client`.
const fn programs(
    table_feature: &'static [&'static str],
    server: &'static [&'static str],
    client: &'static [&'static str],
) -> [ImageProgram; 12] {
    [
        ("init", "init", INIT_STACK_SIZE, table_feature),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tty", "tty", TTY_STACK_SIZE, &[]),
        crate::POSIX_PROCS_PROGRAMS[1],
        ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
        crate::POSIX_PROCS_PROGRAMS[3],
        crate::POSIX_PROCS_PROGRAMS[4],
        ("wl-pair-server", "wl-pair-server", POSIX_STACK_SIZE, server),
        ("wl-pair-client", "wl-pair-client", POSIX_STACK_SIZE, client),
        crate::POSIX_PROCS_PROGRAMS[6],
        crate::POSIX_PROCS_PROGRAMS[8],
        crate::POSIX_PROCS_PROGRAMS[9],
    ]
}

pub static PROGRAMS: [ImageProgram; 12] = programs(&["table-wl-pair"], &[], &[]);
pub static PROGRAMS_FILE: [ImageProgram; 12] = programs(&["table-wl-pair-file"], &[], &[]);

/// A deliberate break: its name, the programs with it, whether the files mode runs, and the
/// check of the lines that tells the break was seen.
type Break = (
    &'static str,
    [ImageProgram; 12],
    fn(&[String]) -> Result<(), String>,
);

fn expect_line(lines: &[String], want: &str) -> Result<(), String> {
    if lines.iter().any(|l| l.contains(want)) {
        Ok(())
    } else {
        Err(format!("the line {want:?} is missing"))
    }
}

/// With no SO_PEERCRED the client is refused and the server never says the peer matches.
fn peercred_seen(lines: &[String]) -> Result<(), String> {
    if lines
        .iter()
        .any(|l| l.contains("peer pid matches child: yes"))
    {
        return Err("the server read the credentials of its client".to_owned());
    }
    Ok(())
}

/// With mremap refusing, the growth of the pool fails: fewer buffers are checked than the five.
fn mremap_seen(lines: &[String]) -> Result<(), String> {
    match checked(lines) {
        Some((checked, _)) if checked >= 5 => Err(format!("{checked} buffers were checked")),
        _ => Ok(()),
    }
}

/// With F_GET_SEALS of a file not failing, the client of the files mode stops.
fn seals_seen(lines: &[String]) -> Result<(), String> {
    expect_line(lines, "F_GET_SEALS of a file did not fail")
}

pub static BREAKS: [Break; 3] = [
    (
        "break-wl-no-peercred",
        programs(&["table-wl-pair"], &["break-wl-no-peercred"], &[]),
        peercred_seen,
    ),
    (
        "break-wl-mremap-enosys",
        programs(&["table-wl-pair"], &["break-wl-mremap-enosys"], &[]),
        mremap_seen,
    ),
    (
        "break-wl-seals-file",
        programs(&["table-wl-pair-file"], &[], &["break-wl-seals-file"]),
        seals_seen,
    ),
];

/// The numbers of the server's closing line: buffers checked and matched.
fn checked(lines: &[String]) -> Option<(u32, u32)> {
    lines.iter().find_map(|line| {
        let words: Vec<&str> = line
            .split("wl-pair-server: ")
            .nth(1)?
            .split_whitespace()
            .collect();
        match words.as_slice() {
            ["ticks", ticks, "checked", checked, "matched", matched] if *ticks == "50" => {
                Some((checked.parse().ok()?, matched.parse().ok()?))
            }
            _ => None,
        }
    })
}

/// The judgement of one run: the lines the plan names.
pub fn judge(lines: &[String]) -> Result<(), String> {
    let Some((checked, matched)) = checked(lines) else {
        return Err("the server never printed `ticks 50 checked N matched N`".to_owned());
    };
    if checked < 5 || matched != checked {
        return Err(format!(
            "checked {checked} matched {matched}, wanted 5 or more and equal"
        ));
    }
    expect_line(lines, "wl-pair-server: peer pid matches child: yes")?;
    expect_line(lines, "wl-pair-server: child exit 0")?;
    expect_line(lines, "wl-pair-client: results 5 matches 5")
}

/// The libraries and the objects of the two programs: relibc, libffi, libwayland and the objects
/// that join them with tests/wl-pair.
fn libraries() -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    run_cmd(&mut build_script(root().join("tools/build-libffi.py")))?;
    run_cmd(&mut build_script(root().join("tools/build-wayland.py")))
}

fn run_image(name: &'static str, programs: &'static [ImageProgram]) -> Result<Vec<String>, String> {
    libraries()?;
    let kernel = build(Variant::Normal)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let output = run_until_all(
        cmd,
        BOOT_TIMEOUT,
        &["init: wl-pair-server ended: "],
        &kernel.elf,
    )?;
    Ok(output.lines)
}

/// One mode that must pass: the lines, and the server's exit code 0.
fn pass(name: &'static str, programs: &'static [ImageProgram], mode: &str) -> Result<(), String> {
    let lines = run_image(name, programs)?;
    judge(&lines).map_err(|e| format!("wl-pair {mode}: {e}"))?;
    if !lines
        .iter()
        .any(|l| l.contains("init: wl-pair-server ended: exit code 0, not restarted"))
    {
        return Err(format!("wl-pair {mode}: the server did not exit with 0"));
    }
    if let Some((checked, _)) = checked(&lines) {
        println!(
            "wl-pair {mode}: ticks 50 checked {checked} matched {checked}, peer pid matches child, child exit 0"
        );
    }
    Ok(())
}

/// The breaks: each must be seen in its way, and the run must not judge as a pass.
pub fn breaks() -> Result<(), String> {
    for (name, programs, seen) in &BREAKS {
        let image: &'static str = "boot-wl-pair-break.img";
        let lines = run_image(image, programs)?;
        if judge(&lines).is_ok() {
            return Err(format!("{name}: the run passed with the break in"));
        }
        seen(&lines).map_err(|e| format!("{name}: {e}"))?;
        println!("wl-pair break {name}: seen ({} lines)", lines.len());
    }
    Ok(())
}

/// `cargo xtask wl-pair [breaks]`.
pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [] => {
            pass("boot-wl-pair.img", &PROGRAMS, "memfd")?;
            pass("boot-wl-pair-file.img", &PROGRAMS_FILE, "files")?;
            println!("wl-pair: both modes passed");
            Ok(())
        }
        [word] if word == "breaks" => breaks(),
        _ => Err("usage: cargo xtask wl-pair [breaks]".to_owned()),
    }
}
