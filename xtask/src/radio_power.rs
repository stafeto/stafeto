// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask radio-power [break]`: the power service of the radio chip of the Raspberry Pi 5
//! (services/radio-power, stafeto#1928) on QEMU. QEMU has no such chip, so the service holds the
//! model of the words (`radio_lines::model`); what the registers do is shown on the board. Init's
//! table of the probe gives it three clients (tests/radio-power-probe): `bthci`, `wlan` and one
//! of neither name. With `break` the end of a session leaves its line up, which the rows must see.
//!
//! `cargo xtask radio-power board [break]` runs the probe of the board (`cargo xtask pi5
//! --radio-board`) in the same way: the shell image with the service, its two clients and the
//! model, which a restarted instance finds as a dead one left it.

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, build_boot_image, pi5,
    probe_kernel, qemu,
};
use std::time::Duration;

pub const IMAGE: &str = "boot-pi5-radio-power.img";
pub const BREAK_IMAGE: &str = "boot-pi5-radio-power-break.img";

const STEP: Duration = Duration::from_secs(90);

fn programs(service: &'static [&'static str]) -> Vec<ImageProgram> {
    // The probe's table holds the console, the service and its clients alone.
    let mut programs: Vec<ImageProgram> = pi5::programs()
        .iter()
        .filter(|p| p.0 == "uart")
        .copied()
        .collect();
    programs.insert(
        0,
        (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-radio-probe", "pi5-qemu"],
        ),
    );
    programs.push(("radio-power", "radio-power", SVC_STACK_SIZE, service));
    programs.push((
        "radio-power-probe",
        "radio-power-probe",
        SVC_STACK_SIZE,
        &[],
    ));
    programs
}

pub fn probe_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| programs(&["model", "crash"]))
}

pub fn break_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| programs(&["model", "crash", "break-power-kept"]))
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args {
        [] => probe(),
        [mode] if mode == "break" => broken(),
        [mode] if mode == "board" => board(false),
        [mode, b] if mode == "board" && b == "break" => board(true),
        _ => Err("radio-power: usage: cargo xtask radio-power [break | board [break]]".into()),
    }
}

/// Boots the image and reads the console until `want` stands in a line, or the time is up.
fn run(
    name: &'static str,
    programs: &'static [ImageProgram],
    want: &str,
) -> Result<Vec<String>, String> {
    pi5::probe_limit("radio-power")?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    // The service stands on CPU 2.
    cmd.args(["-smp", "4"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let done = run.expect(want, STEP);
    let outcome = run.stop();
    done?;
    Ok(outcome.lines)
}

/// The rows of the run, from the lines of the clients and of the service.
fn judge(lines: &[String]) -> Result<(), String> {
    let at = |what: &str| {
        lines
            .iter()
            .position(|l| l.trim_end().ends_with(what))
            .ok_or_else(|| format!("radio-power: no line {what:?}"))
    };
    for row in [
        "raise ok",
        "again ok",
        "one holder ok",
        "session end ok",
        "restart ok",
        "no mark ok",
        "drop ok",
        "done, 0 failures",
    ] {
        at(&format!("radio-power-probe: {row}"))?;
    }
    // `wlan` ended while its line rose: it went up, its session ended and it was never ready.
    let rose = at("radio-power: WL_ON up")?;
    let ended = at("radio-power: WL_ON: its session ended")?;
    if ended < rose || lines.iter().any(|l| l.contains("WL_ON ready")) {
        return Err("radio-power: WL_ON was not lowered while it rose".into());
    }
    if let Some(line) = lines
        .iter()
        .find(|l| l.contains("is still up") || l.contains("nothing more is written"))
    {
        return Err(format!("radio-power: {line:?}"));
    }
    // The first instance and the one after its end.
    let starts = lines
        .iter()
        .filter(|l| l.contains("radio-power: both lines down"))
        .count();
    if starts != 2 {
        return Err(format!("radio-power: {starts} starts of the service"));
    }
    Ok(())
}

fn probe() -> Result<(), String> {
    let lines = run(
        IMAGE,
        probe_programs(),
        "radio-power-probe: done, 0 failures",
    )?;
    judge(&lines)?;
    println!("radio-power: the rows of the lines and the sessions pass on the model");
    Ok(())
}

fn broken() -> Result<(), String> {
    let lines = run(
        BREAK_IMAGE,
        break_programs(),
        "radio-power-probe: one holder ok",
    )?;
    // The line of the ended sessions stays up, so the next session is never its holder.
    match judge(&lines) {
        Err(why) => {
            println!("radio-power break: break-power-kept is caught: {why}");
            Ok(())
        }
        Ok(()) => Err("radio-power break: break-power-kept was not caught".into()),
    }
}

pub const BOARD_QEMU_IMAGE: &str = "boot-pi5-radio-board-qemu.img";
pub const BOARD_BREAK_IMAGE: &str = "boot-pi5-radio-board-break.img";
pub const BOARD_FAIL_IMAGE: &str = "boot-pi5-radio-board-fail.img";
pub const BOARD_AGENT_IMAGE: &str = "boot-pi5-radio-board-agent.img";

/// The programs of the board's probe: the shell image's with init's table of the probe, the
/// service with `service` and the probe's program with `probe`. `qemu` gives the table for QEMU.
fn board_list(
    qemu: bool,
    service: &'static [&'static str],
    probe: &'static [&'static str],
) -> Vec<ImageProgram> {
    let mut list = if qemu {
        pi5::qemu_programs()
    } else {
        pi5::programs()
    }
    .to_vec();
    let init: &'static [&'static str] = if qemu {
        &["table-pi5", "pi5-qemu", "pi5-radio-board", "watchdog"]
    } else {
        &["table-pi5", "pi5-radio-board", "watchdog"]
    };
    list[0] = ("init", "init", INIT_STACK_SIZE, init);
    list.push(("radio-power", "radio-power", SVC_STACK_SIZE, service));
    list.push((
        "radio-power-probe",
        "radio-power-probe",
        SVC_STACK_SIZE,
        probe,
    ));
    list
}

/// The programs of the board's image (`pi5 --radio-board`).
pub fn board_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| board_list(false, &["probe"], &[]))
}

/// The runs of the board's probe on QEMU.
#[derive(Clone, Copy)]
enum Board {
    /// Every step passes.
    Steps,
    /// The end of a session leaves its line up.
    Kept,
    /// The driver fails once `wlan` holds its line.
    Fail,
    /// The same, and the agent keeps its line.
    FailKept,
}

fn board_qemu_programs(which: Board) -> &'static [ImageProgram] {
    static LISTS: [std::sync::OnceLock<Vec<ImageProgram>>; 4] =
        [const { std::sync::OnceLock::new() }; 4];
    LISTS[which as usize].get_or_init(|| {
        let service: &[&str] = match which {
            Board::Kept => &["model", "probe", "break-power-kept"],
            _ => &["model", "probe"],
        };
        let probe: &[&str] = match which {
            Board::Fail => &["fail-wlan-up"],
            Board::FailKept => &["fail-wlan-up", "break-agent-kept"],
            _ => &[],
        };
        board_list(true, service, probe)
    })
}

/// Runs one image of the board's probe and prints its lines.
fn board_run(image: &'static str, which: Board, want: &str) -> Result<Vec<String>, String> {
    let lines = run(image, board_qemu_programs(which), want)?;
    for line in lines.iter().filter(|l| l.starts_with("radio")) {
        println!("  {line}");
    }
    Ok(lines)
}

/// Whether the run with a failure left both lines low.
fn left_low(image: &'static str, which: Board) -> Result<bool, String> {
    let lines = board_run(image, which, "radio-board: ended after the failure")?;
    Ok(lines
        .iter()
        .any(|l| l.contains("after the failure: both lines low")))
}

fn board(broken: bool) -> Result<(), String> {
    pi5::shell_parts()?;
    if broken {
        board_run(BOARD_BREAK_IMAGE, Board::Kept, "radio-board: FAILED")?;
        println!("radio-power board break: break-power-kept is caught");
        if left_low(BOARD_AGENT_IMAGE, Board::FailKept)? {
            return Err("radio-power board break: break-agent-kept was not caught".into());
        }
        println!("radio-power board break: break-agent-kept is caught");
    } else {
        board_run(
            BOARD_QEMU_IMAGE,
            Board::Steps,
            "radio-board: done, 0 differences",
        )?;
        if !left_low(BOARD_FAIL_IMAGE, Board::Fail)? {
            return Err("radio-power board: a failure left a line up".into());
        }
        println!("radio-power board: every step of the board's probe passes on the model");
    }
    Ok(())
}
