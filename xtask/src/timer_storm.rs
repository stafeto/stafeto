// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask timer-storm`: 192 timers of six ordinary programs (init's table) due at once,
//! and then with periods of 1 ms, while a program maps a shared file, so that
//! the RAM file service calls the process service (stafeto#1944). One CPU under
//! `-icount`.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, POSIX_STACK_SIZE, RAMFS_STACK_SIZE,
    UART_STACK_SIZE, build_boot_image, probe_kernel, qemu,
};

const TIMEOUT: Duration = Duration::from_secs(150);
/// The most a mapping may take beside the timers past the quiet phase, in microseconds: one step
/// of the process service beyond the steps of the call itself.
const PAST_QUIET_US: u64 = 2_000;

pub fn probe() -> Result<(), String> {
    crate::relibc()?;
    let programs: &'static [ImageProgram] = vec![
        (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-timer-storm"] as &[_],
        ),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
        (
            "posix-process-service",
            "posix-process-service",
            64 * 1024,
            &[],
        ),
        ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
        ("relibc-stop", "relibc-stop", POSIX_STACK_SIZE, &[]),
        (
            "entropy",
            "entropy",
            crate::entropy::ENTROPY_STACK_SIZE,
            &[],
        ),
    ]
    .leak();
    let image = build_boot_image("boot-timer-storm.img", programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(["-smp", "1"]);
    cmd.args(qemu::ICOUNT);
    let outcome = qemu::run_until(cmd, TIMEOUT, Some("storm: over"))?;
    let dir = crate::target_dir().join("measure");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let log = dir.join("timer-storm.log");
    std::fs::write(&log, outcome.lines.join("\n") + "\n")
        .map_err(|e| format!("{}: {e}", log.display()))?;
    let said: Vec<&String> = outcome
        .lines
        .iter()
        .filter(|l| l.contains("storm: "))
        .collect();
    for line in &said {
        println!("{line}");
    }
    let mut quiet = 0;
    for name in ["quiet", "once", "periodic"] {
        let line = said
            .iter()
            .find(|l| l.contains(&format!("storm: {name}: ")))
            .ok_or_else(|| format!("timer-storm: no line of the phase {name}"))?;
        let worst = line
            .split_once("worst ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| format!("timer-storm: no number in {line:?}"))?;
        if name == "quiet" {
            quiet = worst;
        } else if worst > quiet + PAST_QUIET_US {
            return Err(format!(
                "timer-storm: {name}: a mapping took {worst} us, {quiet} us with no timers"
            ));
        }
    }
    println!("timer-storm: ok");
    Ok(())
}
