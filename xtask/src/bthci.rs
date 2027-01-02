// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask bthci [break]`: the Bluetooth driver of the Raspberry Pi 5's radio chip
//! (services/bthci, stafeto#1928) on QEMU, in the shell image of `pi5 --radio` with the models
//! in the place of the registers: a chip that answers, one that is silent and one that answers
//! bytes that are no packet. Each run ends with `BT_ON` given back by the end of the driver. With
//! `break` a failed start keeps its session of the power until init's watchdog kills the driver,
//! which the row must see.

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, build_boot_image, pi5,
    probe_kernel, qemu,
};
use std::time::Duration;

pub const ANSWERS_IMAGE: &str = "boot-pi5-bthci-qemu.img";
pub const SILENT_IMAGE: &str = "boot-pi5-bthci-silent.img";
pub const RUBBISH_IMAGE: &str = "boot-pi5-bthci-rubbish.img";
pub const BREAK_IMAGE: &str = "boot-pi5-bthci-break.img";

const STEP: Duration = Duration::from_secs(60);
const LOW: &str = "radio-power: BT_ON down";
/// Init's line for a service its watchdog kills.
const KILLED: &str = "init: bthci went silent";

#[derive(Clone, Copy)]
enum Chip {
    Answers,
    Silent,
    Rubbish,
    SilentKept,
}

fn programs(chip: Chip) -> &'static [ImageProgram] {
    static LISTS: [std::sync::OnceLock<Vec<ImageProgram>>; 4] =
        [const { std::sync::OnceLock::new() }; 4];
    LISTS[chip as usize].get_or_init(|| {
        let driver: &[&str] = match chip {
            Chip::Answers => &["model"],
            Chip::Silent => &["model-silent"],
            Chip::Rubbish => &["model-rubbish"],
            Chip::SilentKept => &["model-silent", "break-bt-kept"],
        };
        let mut list = pi5::qemu_programs().to_vec();
        list[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-qemu", "pi5-radio", "watchdog"],
        );
        list.push(("radio-power", "radio-power", SVC_STACK_SIZE, &["model"]));
        list.push(("bthci", "bthci-service", SVC_STACK_SIZE, driver));
        list
    })
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args {
        [] => probe(),
        [mode] if mode == "break" => broken(),
        _ => Err("bthci: usage: cargo xtask bthci [break]".into()),
    }
}

/// Boots the image of `chip` and reads the console until `want` stands in a line or the time is
/// up; the lines and whether it came.
fn run(
    image: &'static str,
    chip: Chip,
    want: &str,
) -> Result<(Vec<String>, Result<(), String>), String> {
    pi5::probe_limit("bthci")?;
    pi5::shell_parts()?;
    let programs = programs(chip);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(image, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    // `radio-power` stands on CPU 2.
    cmd.args(["-smp", "4"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let done = run.expect(want, STEP).map(drop);
    let outcome = run.stop();
    for line in outcome
        .lines
        .iter()
        .filter(|l| l.starts_with("bthci") || l.starts_with("radio") || l.contains("bthci"))
    {
        println!("  {line}");
    }
    Ok((outcome.lines, done))
}

fn probe() -> Result<(), String> {
    let rows: [(&str, Chip, &[&str]); 3] = [
        (
            ANSWERS_IMAGE,
            Chip::Answers,
            &["manufacturer 15,", "subversion 0x6119", LOW],
        ),
        (
            SILENT_IMAGE,
            Chip::Silent,
            &["bthci: FAILED: no answer from the chip", LOW],
        ),
        (
            RUBBISH_IMAGE,
            Chip::Rubbish,
            &["bthci: FAILED: the bytes of the chip", LOW],
        ),
    ];
    for (image, chip, wanted) in rows {
        let (lines, done) = run(image, chip, LOW)?;
        done?;
        judge(image, &lines, wanted)?;
    }
    println!("bthci: a chip that answers, a silent one and rubbish end with BT_ON given back");
    Ok(())
}

/// The lines a row wants, from a driver that ended by itself.
fn judge(image: &str, lines: &[String], wanted: &[&str]) -> Result<(), String> {
    for what in wanted {
        if !lines.iter().any(|l| l.contains(what)) {
            return Err(format!("bthci: {image}: no line {what:?}"));
        }
    }
    if lines.iter().any(|l| l.contains(KILLED)) {
        return Err(format!(
            "bthci: {image}: BT_ON stayed up until the watchdog"
        ));
    }
    Ok(())
}

fn broken() -> Result<(), String> {
    let (lines, done) = run(BREAK_IMAGE, Chip::SilentKept, LOW)?;
    if !lines.iter().any(|l| l.contains("bthci: FAILED: no answer")) {
        return Err("bthci break: the start did not fail as the row makes it".into());
    }
    done?;
    // Init's watchdog kills the driver that holds its session, and `BT_ON` falls only then.
    let killed = lines.iter().position(|l| l.contains(KILLED));
    match killed {
        Some(at) if lines[at..].iter().any(|l| l.contains(LOW)) => {
            println!("bthci break: break-bt-kept is caught: BT_ON stayed up until the watchdog");
            Ok(())
        }
        _ => Err("bthci break: break-bt-kept was not caught".into()),
    }
}
