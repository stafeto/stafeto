// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask sched-recipe signal`: who gets a signal of the process among real-time threads
//! (tests/sched-recipe/signal.c), on one CPU under `-icount`, where the times of the run are the
//! system's own, and on two CPUs, whose rows have coarse bounds. `breaks` runs the rows on an image with each deliberate break and asks for the
//! rows it must fail.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, ImageProgram, POSIX_STACK_SIZE, SCHED_RECIPE_PROGRAMS, build_boot_image,
    probe_kernel, qemu, relibc, run_until,
};

const fn with(features: &'static [&'static str]) -> [ImageProgram; 10] {
    let mut programs = SCHED_RECIPE_PROGRAMS;
    programs[3].3 = &["return-probe"];
    programs[5] = ("posix-procs", "sched-recipe", POSIX_STACK_SIZE, features);
    programs
}

/// The signal rows with a break in the process service.
const fn service(features: &'static [&'static str]) -> [ImageProgram; 10] {
    let mut programs = PROGRAMS;
    programs[3].3 = features;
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
pub(crate) const MAIN_ONLY_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-router-main-only"]);
pub(crate) const FIRST_PROGRAMS: [ImageProgram; 10] = with(&["signal-rows", "break-sigwait-first"]);
pub(crate) const DEFAULT_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-router-default"]);
pub(crate) const ROUTER_CPU_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-router-cpu"]);
pub(crate) const UNLIMITED_PROGRAMS: [ImageProgram; 10] =
    service(&["return-probe", "break-returns-unlimited"]);
pub(crate) const RETURN_PROGRAMS: [ImageProgram; 10] =
    service(&["return-probe", "break-return-standard-only"]);
pub(crate) const ZOMBIE_PROGRAMS: [ImageProgram; 10] =
    service(&["return-probe", "break-zombie-requests"]);
pub(crate) const HEIR_PROGRAMS: [ImageProgram; 10] =
    service(&["return-probe", "break-record-keeps-queue"]);
pub(crate) const NO_EXIT_HOOK_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-attach-no-exit-hook"]);
pub(crate) const HOOK_SWAP_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-exit-hook-swap"]);
pub(crate) const LAST_OWNER_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-last-detaches-owner"]);
pub(crate) const END_LEAVES_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-end-leaves-opens"]);
// The end pays nothing here, so that the places are still taken when the open asks.
pub(crate) const FULL_UNPAID_PROGRAMS: [ImageProgram; 10] = with(&[
    "signal-rows",
    "break-end-leaves-opens",
    "break-full-place-unpaid",
]);
pub(crate) const OWN_WAITED_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-own-open-waited"]);
pub(crate) const JUMP_KEEPS_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-jump-keeps-opens"]);
pub(crate) const END_SKIPS_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-end-skips-jumped"]);

pub(crate) const JUMP_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-jump-leaves-every-handler"]);

pub(crate) const KEPT_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-kept-return-waits"]);

pub(crate) const STALE_PROGRAMS: [ImageProgram; 10] =
    with(&["signal-rows", "break-kept-mark-stays"]);

/// Fails when an image other than those of the signal rows would hold the process service with
/// `return-probe`, which hands a process its child's session.
pub(crate) fn keep_return_probe_to_the_signal_rows(
    name: &str,
    programs: &[ImageProgram],
) -> Result<(), String> {
    let probe = programs.iter().any(|(_, package, _, features)| {
        *package == "posix-process-service" && features.contains(&"return-probe")
    });
    if probe && !name.starts_with("boot-sched-signal") {
        return Err(format!(
            "the image {name} holds the process service with return-probe, which the signal rows alone may"
        ));
    }
    Ok(())
}

/// A break with its image and the rows that must fail with it.
struct Break {
    name: &'static str,
    image: &'static str,
    programs: &'static [ImageProgram],
    cpus: usize,
    caught: &'static [&'static str],
}

const BREAKS: [Break; 24] = [
    Break {
        name: "break-next-while-waiting",
        image: "boot-sched-signal-next.img",
        programs: &NEXT_PROGRAMS,
        cpus: 1,
        caught: &["queued"],
    },
    Break {
        name: "break-no-second-look",
        image: "boot-sched-signal-look.img",
        programs: &SECOND_LOOK_PROGRAMS,
        cpus: 1,
        caught: &["two-signals", "longjmp"],
    },
    Break {
        name: "break-route-every-delivery",
        image: "boot-sched-signal-every.img",
        programs: &EVERY_DELIVERY_PROGRAMS,
        cpus: 1,
        caught: &["worker-term", "worker-chld"],
    },
    Break {
        name: "break-cancel-leaves-signal",
        image: "boot-sched-signal-cancel.img",
        programs: &CANCEL_PROGRAMS,
        cpus: 1,
        caught: &["cancel"],
    },
    Break {
        name: "break-sigwait-set-lost",
        image: "boot-sched-signal-set.img",
        programs: &SET_PROGRAMS,
        cpus: 1,
        caught: &["polled"],
    },
    Break {
        name: "break-router-main-only",
        image: "boot-sched-signal-main.img",
        programs: &MAIN_ONLY_PROGRAMS,
        cpus: 1,
        caught: &[
            "timer-sigwait",
            "timer-handler",
            "timer-signalfd",
            "itimer",
            "kill",
            "sigqueue",
        ],
    },
    Break {
        name: "break-sigwait-first",
        image: "boot-sched-signal-first.img",
        programs: &FIRST_PROGRAMS,
        cpus: 1,
        caught: &["highest"],
    },
    Break {
        name: "break-router-default",
        image: "boot-sched-signal-default.img",
        programs: &DEFAULT_PROGRAMS,
        cpus: 1,
        caught: &["term", "tstp"],
    },
    Break {
        name: "break-router-cpu",
        image: "boot-sched-signal-cpu.img",
        programs: &ROUTER_CPU_PROGRAMS,
        cpus: 2,
        caught: &["lowered"],
    },
    Break {
        name: "break-return-standard-only",
        image: "boot-sched-signal-return.img",
        programs: &RETURN_PROGRAMS,
        cpus: 1,
        caught: &[
            "held-fork",
            "held-later",
            "held-end",
            "held-past",
            "held-block",
            "held-exec",
            "held-timer",
            "held-full",
            "held-exec-self",
            "held-two",
            "held-aio",
        ],
    },
    Break {
        name: "break-returns-unlimited",
        image: "boot-sched-signal-unlimited.img",
        programs: &UNLIMITED_PROGRAMS,
        cpus: 1,
        caught: &["forged", "held-again"],
    },
    Break {
        name: "break-zombie-requests",
        image: "boot-sched-signal-zombie.img",
        programs: &ZOMBIE_PROGRAMS,
        cpus: 1,
        caught: &["held-zombie"],
    },
    Break {
        name: "break-kept-return-waits",
        image: "boot-sched-signal-kept.img",
        programs: &KEPT_PROGRAMS,
        cpus: 1,
        caught: &["held-kept"],
    },
    Break {
        name: "break-kept-mark-stays",
        image: "boot-sched-signal-stale.img",
        programs: &STALE_PROGRAMS,
        cpus: 1,
        caught: &["held-kept-anew"],
    },
    Break {
        name: "break-record-keeps-queue",
        image: "boot-sched-signal-heir.img",
        programs: &HEIR_PROGRAMS,
        cpus: 1,
        caught: &["held-zombie"],
    },
    Break {
        name: "break-attach-no-exit-hook",
        image: "boot-sched-signal-exit-hook.img",
        programs: &NO_EXIT_HOOK_PROGRAMS,
        cpus: 1,
        caught: &[
            "past-detached",
            "past-joinable",
            "past-last",
            "past-fork",
            "past-routed",
            "past-router",
            "past-leaving",
            "past-hook",
            "past-open",
        ],
    },
    Break {
        name: "break-exit-hook-swap",
        image: "boot-sched-signal-hook-swap.img",
        programs: &HOOK_SWAP_PROGRAMS,
        cpus: 1,
        caught: &["past-hook"],
    },
    Break {
        name: "break-jump-leaves-every-handler",
        image: "boot-sched-signal-jump.img",
        programs: &JUMP_PROGRAMS,
        cpus: 1,
        caught: &["handler-jump"],
    },
    Break {
        name: "break-last-detaches-owner",
        image: "boot-sched-signal-last-owner.img",
        programs: &LAST_OWNER_PROGRAMS,
        cpus: 1,
        caught: &["past-atexit-end", "past-atexit-exit"],
    },
    Break {
        name: "break-end-leaves-opens",
        image: "boot-sched-signal-end-leaves.img",
        programs: &END_LEAVES_PROGRAMS,
        cpus: 1,
        caught: &["past-dead-reader", "past-dup-exit", "past-jump-end"],
    },
    Break {
        name: "break-full-place-unpaid",
        image: "boot-sched-signal-unpaid.img",
        programs: &FULL_UNPAID_PROGRAMS,
        cpus: 1,
        caught: &["past-full", "past-full-handler"],
    },
    Break {
        name: "break-own-open-waited",
        image: "boot-sched-signal-own.img",
        programs: &OWN_WAITED_PROGRAMS,
        cpus: 1,
        caught: &["past-dup-handler"],
    },
    Break {
        name: "break-jump-keeps-opens",
        image: "boot-sched-signal-jump-keeps.img",
        programs: &JUMP_KEEPS_PROGRAMS,
        cpus: 1,
        caught: &["past-jump-open", "past-jump-number"],
    },
    Break {
        name: "break-end-skips-jumped",
        image: "boot-sched-signal-end-skips.img",
        programs: &END_SKIPS_PROGRAMS,
        cpus: 1,
        caught: &["past-jump-end"],
    },
];

/// The lines of a run of the rows on `cpus` CPUs.
fn run(
    image: &'static str,
    programs: &'static [ImageProgram],
    cpus: usize,
) -> Result<Vec<String>, String> {
    relibc()?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(image, programs, BOOT_PROFILE)?;
    let output = qemu::on_cpus(cpus, || {
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        if cpus == 1 {
            cmd.args(qemu::ICOUNT);
        }
        run_until(
            cmd,
            Duration::from_secs(400),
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
    for cpus in [1, 2] {
        let lines = run("boot-sched-signal.img", &PROGRAMS, cpus)?;
        if !lines.contains(&format!("signal: ok on {cpus} CPUs")) {
            return Err(format!("sched-recipe signal: a row failed on {cpus} CPUs"));
        }
    }
    println!("sched-recipe signal: ok");
    Ok(())
}

pub(crate) fn breaks() -> Result<(), String> {
    for planted in &BREAKS {
        let lines = run(planted.image, planted.programs, planted.cpus)?;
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

#[cfg(test)]
mod tests {
    use super::{PROGRAMS, keep_return_probe_to_the_signal_rows};

    #[test]
    fn the_return_probe_stays_in_the_signal_rows() {
        assert_eq!(
            keep_return_probe_to_the_signal_rows("boot-sched-signal.img", &PROGRAMS),
            Ok(())
        );
        let refused = keep_return_probe_to_the_signal_rows("boot-base.img", &PROGRAMS);
        assert!(refused.unwrap_err().contains("return-probe"));
    }
}
