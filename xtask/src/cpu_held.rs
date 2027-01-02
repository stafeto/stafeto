// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask cpu-held [2|4]...`: what happens when one CPU is held for ever with interrupts
//! masked (stafeto#1905), on the image of the board on QEMU. The kernel of the probe holds the
//! CPU at a call of the planted fault; the feeds of the power service stand for the hardware
//! watchdog of the Raspberry Pi 5 (`feed-counter`), and init arms the kernel's watchdog with its
//! short period (10 s). Three cases: the driver `rp1` on CPU 1,
//! init's worker, and the driver on the CPU of init. The command
//! prints what the guest said and judges nothing.

use super::*;

/// The images of the three cases; they have the files of the board's image (`rootfs::twin`).
pub const IMAGES: [&str; 3] = [
    "boot-cpu-held-driver.img",
    "boot-cpu-held-worker.img",
    "boot-cpu-held-shared.img",
];

/// How long a run is watched, in wall time: past the 30 s after which init finds a service
/// silent and the reset of the kernel's watchdog that may follow.
const WATCHED: Duration = Duration::from_secs(110);

/// The driver on CPU 1, init and the power service on CPU 0.
const RP1_HELD: (&str, &[&str], &[&str]) = (
    "driver",
    &[
        "table-pi5",
        "pi5-qemu",
        "pi5-rp1-phy",
        "wdog-short",
        "probe-rp1-cpu1",
    ],
    &["probe-stay", "probe-hold-cpu"],
);
/// The driver on the CPU of init and the power service, where the table leaves it.
const SHARED_HELD: (&str, &[&str], &[&str]) = (
    "shared",
    &["table-pi5", "pi5-qemu", "pi5-rp1-phy", "wdog-short"],
    &["probe-stay", "probe-hold-cpu"],
);
const WORKER_HELD: (&str, &[&str], &[&str]) = (
    "worker",
    &["table-pi5", "pi5-qemu", "pi5-rp1-phy", "probe-hold-worker"],
    &["probe-stay"],
);

fn programs(init: &'static [&'static str], rp1: &'static [&'static str]) -> Vec<ImageProgram> {
    let mut programs = pi5::rp1_service_programs(init, rp1);
    for p in &mut programs {
        if p.1 == "wdog" {
            p.3 = &["feed-counter"];
        }
    }
    programs
}

/// Runs one case on `cpus` CPUs and prints its lines; the feeds of the power service are
/// counted and their first and last printed.
fn run(
    case: (&str, &'static [&'static str], &'static [&'static str]),
    cpus: usize,
    build_only: bool,
) -> Result<(), String> {
    let (name, init, rp1) = case;
    let programs: &'static [ImageProgram] = Box::leak(programs(init, rp1).into_boxed_slice());
    let image: &'static str = if name == "driver" {
        IMAGES[0]
    } else if name == "worker" {
        IMAGES[1]
    } else {
        IMAGES[2]
    };
    let image = build_boot_image(image, programs, BOOT_PROFILE)?;
    let kernel = build(Variant::HoldCpuProbe)?;
    if build_only {
        return Ok(());
    }
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(["-smp", &cpus.to_string()]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    // The wait is for a second banner: a reset by either watchdog that QEMU has.
    let first = run.expect_line("the first banner", qemu::is_banner, Duration::from_secs(60));
    let reset = run.expect_line("a second banner", qemu::is_banner, WATCHED);
    let outcome = run.stop();
    first?;
    println!("== cpu-held {name}, {cpus} CPUs: reset: {}", reset.is_ok());
    let feed = |l: &String| l.starts_with("power: fed ");
    for (i, line) in outcome.lines.iter().enumerate() {
        let told = [
            "held", "holding", "probe", "watchdog", "silent", "worker", "banner", "rp1", "init:",
        ]
        .iter()
        .any(|w| line.contains(w));
        if told && !feed(line) {
            println!("[{i}] {line}");
        }
    }
    let feeds: Vec<&String> = outcome.lines.iter().filter(|l| feed(l)).collect();
    println!(
        "feeds of the power service: {}, last: {:?}",
        feeds.len(),
        feeds.last()
    );
    Ok(())
}

/// `cpu-held build` builds the images and the kernel and starts no guest.
pub fn command(args: &[String]) -> Result<(), String> {
    let build_only = args.first().is_some_and(|a| a == "build");
    let args = &args[usize::from(build_only)..];
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let driver_only = args.first().is_some_and(|a| a == "driver");
    let args = &args[usize::from(driver_only)..];
    let cpus: Vec<usize> = if args.is_empty() {
        vec![2, 4]
    } else {
        args.iter()
            .map(|a| a.parse().map_err(|_| format!("cpu-held: not a count: {a}")))
            .collect::<Result<_, _>>()?
    };
    for cpus in cpus {
        run(RP1_HELD, cpus, build_only)?;
        if !driver_only {
            run(WORKER_HELD, cpus, build_only)?;
            run(SHARED_HELD, cpus, build_only)?;
        }
    }
    Ok(())
}
