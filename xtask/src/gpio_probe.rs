// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask gpio-probe [break]`: the pins of the Raspberry Pi 5's header (services/gpio,
//! stafeto#1774) in the shell image of the board on QEMU. QEMU has no RP1, so the service holds the
//! model of the bank (`gpio_bank::model`) with GPIO17 wired to GPIO27; what the registers do is shown
//! on the board (docs/pi5-gpio.md). The shell drives the command `gpio`, and the C program
//! `gpio-probe` checks `<stafeto/gpio.h>`: the refusals, the edges, a wait that a signal ends, the pins
//! of a process through `fork`, `exec`, its end and `kill -9`, the group `gpio`, and a new instance of
//! the service. With `break` the end of a holder leaves its outputs on, which the shell must see.

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, bash_build, build_boot_image, busybox_build,
    libc_so, nano_build, pi5, probe_kernel, qemu, relibc,
};
use std::time::Duration;

pub const IMAGE: &str = "boot-pi5-gpio-probe.img";
pub const BREAK_IMAGE: &str = "boot-pi5-gpio-break.img";
pub const MEASURE_IMAGE: &str = "boot-pi5-gpio-measure-probe.img";
/// The images with the pins, the board's among them.
const IMAGES: [&str; 5] = [
    pi5::GPIO_IMAGE,
    pi5::GPIO_MEASURE_IMAGE,
    IMAGE,
    BREAK_IMAGE,
    MEASURE_IMAGE,
];

/// Whether `image` has the pin service, and so its file.
pub fn has_pins(image: &str) -> bool {
    IMAGES.contains(&image) || crate::ctl_loop::IMAGES.contains(&image) || image == pi5::CTL_IMAGE
}

/// `/etc/gpio.conf` of those images: the wires of the bench (docs/pi5-gpio.md).
pub const CONF: &[u8] = b"# GPIO, what a program may make of it, the resistor at rest\n17 out down\n27 in down\n18 both up\n";

pub const GPIO_STACK_SIZE: u32 = 32 * 1024;

const BOOT: Duration = Duration::from_secs(90);
const STEP: Duration = Duration::from_secs(20);

fn programs(service: &'static [&'static str]) -> Vec<ImageProgram> {
    let mut programs = pi5::programs().to_vec();
    programs[0] = (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-pi5", "pi5-gpio", "pi5-qemu"],
    );
    programs.push(("gpio", "gpio", GPIO_STACK_SIZE, service));
    programs
}

pub fn probe_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| programs(&["model", "crash"]))
}

pub fn break_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| programs(&["model", "break-gpio-output-kept"]))
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args {
        [] => probe(),
        [mode] if mode == "break" => broken(),
        [mode] if mode == "measure" => measure(),
        _ => Err("gpio-probe: usage: cargo xtask gpio-probe [break | measure]".into()),
    }
}

fn boot(name: &'static str, programs: &'static [ImageProgram]) -> Result<qemu::Run, String> {
    pi5::probe_limit("gpio-probe")?;
    relibc()?;
    libc_so()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    // The service stands on CPU 3.
    cmd.args(["-smp", "4"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let up = run
        .expect("gpio: root registered with the process service", BOOT)
        .and_then(|()| run.expect("# ", BOOT));
    match up {
        Ok(()) => Ok(run),
        Err(why) => {
            run.stop();
            Err(why)
        }
    }
}

/// Sends `line` and waits for the line `want`.
fn says(run: &mut qemu::Run, line: &str, want: &str) -> Result<(), String> {
    run.send(line)?;
    run.expect_line(want, |l| l.trim_end() == want, STEP)?;
    run.expect("# ", STEP)
}

/// The pin GPIO17 drives while a command runs, and what the wire carries to GPIO27 then and after.
fn holder(run: &mut qemu::Run) -> Result<(), String> {
    says(run, "gpio get 27", "27 0")?;
    says(run, "gpio set 17 1 -- gpio get 27", "27 1")?;
    says(run, "gpio get 17 27", "27 0")
}

fn probe() -> Result<(), String> {
    let mut run = boot(IMAGE, probe_programs())?;
    let driven = (|| {
        holder(&mut run)?;
        says(
            &mut run,
            "gpio get 4",
            "gpio: the level of GPIO4: not given by /etc/gpio.conf",
        )?;
        run.send("gpio set 17 1 & sleep 1; gpio get 27; gpio get 17; kill $!; wait; gpio get 27")?;
        run.expect_line("the level on the wire", |l| l.trim_end() == "27 1", STEP)?;
        run.expect("gpio: the level of GPIO17: Device or resource busy", STEP)?;
        run.expect_line("the pin at rest", |l| l.trim_end() == "27 0", STEP)?;
        run.expect("# ", STEP)?;
        run.send("gpio watch 27 2 & sleep 1; gpio set 17 1 -- sleep 1; wait")?;
        run.expect_line("a rise", |l| l.trim_end().ends_with(" rise 1"), STEP)?;
        run.expect_line("a fall", |l| l.trim_end().ends_with(" fall 0"), STEP)?;
        run.expect("# ", STEP)?;
        says(&mut run, "gpio-probe", "gpio-probe: done, 0 failures")?;
        says(&mut run, "gpio-probe crash", "gpio-probe: done, 0 failures")?;
        // The file is read by each instance: a pin it no longer names goes.
        holder(&mut run)
    })();
    let outcome = run.stop();
    driven?;
    for line in [
        "gpio: 3 pins given, inputs 0x08040000, outputs 0x00060000",
        "gpio-probe: a wait ends with the service ok",
        "gpio-probe: refusals ok",
        "gpio-probe: edges ok",
        "gpio-probe: a signal ends a wait ok",
        "gpio-probe: processes ok",
        "gpio-probe: a new instance ok",
    ] {
        if !outcome.lines.iter().any(|l| l.trim_end() == line) {
            return Err(format!("gpio-probe: no line {line:?}"));
        }
    }
    if !outcome
        .lines
        .iter()
        .any(|l| l.contains("the interrupt of the pins came in"))
    {
        return Err("gpio-probe: the test of the interrupt did not end".into());
    }
    for bad in [
        "does not come",
        "without its interrupt",
        "did not come to rest",
    ] {
        if let Some(line) = outcome.lines.iter().find(|l| l.contains(bad)) {
            return Err(format!("gpio-probe: {line:?}"));
        }
    }
    println!("gpio-probe: levels, edges, holders and a new instance on the model of the bank");
    Ok(())
}

pub fn measure_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| programs(&["model", "measure"]))
}

/// The measuring build runs to its end on the model; its times say nothing of the board.
fn measure() -> Result<(), String> {
    let mut run = boot(MEASURE_IMAGE, measure_programs())?;
    let driven = says(
        &mut run,
        "gpio-measure 18 200",
        "gpio-measure: done, 0 failures",
    );
    let outcome = run.stop();
    driven?;
    let lines = |word: &str| outcome.lines.iter().filter(|l| l.contains(word)).count();
    if lines("gpio: measure: ") != 5 || lines(" samples") != 8 {
        return Err("gpio-probe measure: a row of times is missing".into());
    }
    println!("gpio-probe measure: every row of times is there");
    Ok(())
}

fn broken() -> Result<(), String> {
    let mut run = boot(BREAK_IMAGE, break_programs())?;
    let driven = says(&mut run, "gpio set 17 1 -- gpio get 27", "27 1")
        .and_then(|()| says(&mut run, "gpio get 27", "27 1"));
    run.stop();
    driven.map_err(|why| {
        format!("gpio-probe break: break-gpio-output-kept: the pin came to rest: {why}")
    })?;
    println!("gpio-probe break: break-gpio-output-kept is caught: the pin stays up with no holder");
    Ok(())
}
