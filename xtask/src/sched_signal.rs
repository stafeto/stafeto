// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask sched-recipe signal`: who gets a signal of the process among real-time threads
//! (tests/sched-recipe/signal.c), on one CPU under `-icount`, where the times of the run are the
//! system's own. `breaks` runs the rows on an image with each deliberate break and asks for the
//! rows it must fail.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, ImageProgram, POSIX_STACK_SIZE, SCHED_RECIPE_PROGRAMS, build_boot_image,
    probe_kernel, qemu, relibc, run_until,
};

const fn with(features: &'static [&'static str]) -> [ImageProgram; 10] {
    let mut programs = SCHED_RECIPE_PROGRAMS;
    programs[5] = ("posix-procs", "sched-recipe", POSIX_STACK_SIZE, features);
    programs
}

pub(crate) const PROGRAMS: [ImageProgram; 10] = with(&["signal-rows"]);
pub(crate) const NEXT_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-next-while-waiting"]);
pub(crate) const SECOND_LOOK_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-no-second-look"]);
pub(crate) const EVERY_DELIVERY_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-route-every-delivery"]);
pub(crate) const CANCEL_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-cancel-leaves-signal"]);
pub(crate) const SET_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-sigwait-set-lost"]);

pub(crate) const JUMP_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-jump-leaves-every-handler"]);

/// A break with its image and the rows that must fail with it.
struct Break {
    name: &'static str,
    image: &'static str,
    programs: &'static [ImageProgram],
    caught: &'static [&'static str],
}

const BREAKS: [Break; 6] = [
    Break {
        name: "break-next-while-waiting",
        image: "boot-sched-signal-next.img",
        programs: &NEXT_PROGRAMS,
        caught: &["queued"],
    },
    Break {
        name: "break-no-second-look",
        image: "boot-sched-signal-look.img",
        programs: &SECOND_LOOK_PROGRAMS,
        caught: &["two-signals", "longjmp"],
    },
    Break {
        name: "break-route-every-delivery",
        image: "boot-sched-signal-every.img",
        programs: &EVERY_DELIVERY_PROGRAMS,
        caught: &["worker-term", "worker-chld"],
    },
    Break {
        name: "break-cancel-leaves-signal",
        image: "boot-sched-signal-cancel.img",
        programs: &CANCEL_PROGRAMS,
        caught: &["cancel"],
    },
    Break {
        name: "break-sigwait-set-lost",
        image: "boot-sched-signal-set.img",
        programs: &SET_PROGRAMS,
        caught: &["polled"],
    },
    Break {
        name: "break-jump-leaves-every-handler",
        image: "boot-sched-signal-jump.img",
        programs: &JUMP_PROGRAMS,
        caught: &["handler-jump"],
    },
];

/// The lines of a run of the rows.
fn run(image: &'static str, programs: &'static [ImageProgram]) -> Result<Vec<String>, String> {
    relibc()?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(image, programs, BOOT_PROFILE)?;
    let output = qemu::on_cpus(1, || {
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        cmd.args(qemu::ICOUNT);
        run_until(
            cmd,
            Duration::from_secs(120),
            Some("init: posix-procs ended"),
            &kernel.elf,
        )
    })?;
    for line in output.lines.iter().filter(|l| l.starts_with("signal: ")) {
        println!("{line}");
    }
    Ok(output.lines)
}

pub(crate) fn probe() -> Result<(), String> {
    let lines = run("boot-sched-signal.img", &PROGRAMS)?;
    if !lines.iter().any(|l| l == "signal: ok") {
        return Err("sched-recipe signal: a row failed".into());
    }
    println!("sched-recipe signal: ok");
    Ok(())
}

pub(crate) fn breaks() -> Result<(), String> {
    for planted in &BREAKS {
        let lines = run(planted.image, planted.programs)?;
        for row in planted.caught {
            let failed = format!("signal: row {row}: FAILED");
            if !lines.contains(&failed) {
                return Err(format!(
                    "sched-recipe signal: {} went unseen by the row {row}",
                    planted.name
                ));
            }
        }
        println!("sched-recipe signal: {} is caught", planted.name);
    }
    Ok(())
}
