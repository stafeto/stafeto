// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of init on a very slow machine (`cargo xtask watch-slow`, stafeto#1632). Init's
//! table (`table-watch-slow`) has five services that beat every 250 ms with a deadline of
//! 1000 ms, `runaway`, which spins with no heartbeat, and a client that ends the run after 15 s.
//! The feature plants the slowness: init spins 80 ms in each expiry of a watchdog, and holds its
//! loop for 1.3 s once, when every service has registered. It runs on one CPU under `-icount` and
//! on two.
//!
//! The verdict: no line says that a service other than `runaway` went silent, and on one CPU,
//! where `-icount` makes the times of the run its own, `runaway` went silent within `BOUND_MS`
//! of init's clock. On two CPUs a slow host stretches the planted handling and the windows with
//! it, so `runaway` is not judged there. `breaks` runs the probe on images with the window
//! armed from the start of the handling (init's `break-watch-old-arming`) and with every window
//! taken for one init held (`break-watch-never-silent`); each must fail it, and the host tests of
//! init with them; `break-watch-mask-spare`, a fault of the arithmetic on more CPUs, fails a host
//! test alone.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, build_boot_image, probe_kernel,
    qemu,
};

const TIMEOUT: Duration = Duration::from_secs(600);
/// A broken init can keep the CPU for ever, so that the client never ends the run: the breaks
/// wait this long.
const BREAK_TIMEOUT: Duration = Duration::from_secs(60);
const OVER: &str = "watch-slow: window over";
const STALL: &str = "init: the probe holds the loop for 1300 ms";
/// The line of the silence of the spinning service, up to its time on init's clock.
const RUNAWAY: &str = "init: runaway silent service at ";
/// The latest time `runaway` may be found silent: its deadline of 1000 ms, the stall and windows
/// of 1.9 s (4 times 6 watched services times 80 ms) come to less than 4 s when measured.
const BOUND_MS: f64 = 8000.0;

const NORMAL: [ImageProgram; 2] = [
    ("init", "init", INIT_STACK_SIZE, &["table-watch-slow"]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const OLD_ARMING: [ImageProgram; 2] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-watch-slow", "break-watch-old-arming"],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const NEVER_SILENT: [ImageProgram; 2] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-watch-slow", "break-watch-never-silent"],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];

/// What the lines of a run on `cpus` CPUs say.
pub fn verdict(lines: &[String], cpus: usize) -> Result<(), String> {
    crate::ping_flood::within_allowance(lines)?;
    // First: a healthy silence tells more than an end line that never came.
    if let Some(l) = lines
        .iter()
        .find(|l| l.contains(" went silent") && !l.starts_with("init: runaway went silent"))
    {
        return Err(format!("a healthy service was found silent: {l:?}"));
    }
    let end = lines
        .iter()
        .position(|l| l == OVER)
        .ok_or_else(|| format!("no line {OVER:?}"))?;
    let lines = &lines[..end];
    if !lines.iter().any(|l| l == STALL) {
        return Err(format!("no line {STALL:?}: the slowness was never set off"));
    }
    if cpus != 1 {
        return Ok(());
    }
    if !lines
        .iter()
        .any(|l| l.starts_with("init: runaway went silent"))
    {
        return Err("runaway, which spins, was not found silent".to_owned());
    }
    let at = lines
        .iter()
        .find_map(|l| l.strip_prefix(RUNAWAY))
        .and_then(|rest| rest.split_once(" ms"))
        .and_then(|(ms, _)| ms.parse::<f64>().ok())
        .ok_or_else(|| format!("no line {RUNAWAY:?} with a time"))?;
    if at > BOUND_MS {
        return Err(format!(
            "runaway was found silent at {at} ms, past {BOUND_MS} ms"
        ));
    }
    Ok(())
}

fn probe(
    name: &'static str,
    programs: &'static [ImageProgram],
    cpus: usize,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(cpus, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        // The counts of -icount hold on one CPU alone.
        if cpus == 1 {
            cmd.args(qemu::ICOUNT);
        }
        qemu::run_until(cmd, timeout, Some(OVER))
    })?;
    // A run that did not finish has no end line, which `verdict` says.
    for l in outcome
        .lines
        .iter()
        .filter(|l| l.starts_with("init: ") || l.starts_with("watch-slow: "))
    {
        println!("  {l}");
    }
    Ok(outcome.lines)
}

pub fn run(_: &[String]) -> Result<(), String> {
    for cpus in [1, 2] {
        let lines = probe("watch-slow.img", &NORMAL, cpus, TIMEOUT)?;
        verdict(&lines, cpus).map_err(|e| format!("watch-slow on {cpus} CPUs: {e}"))?;
        let runaway = if cpus == 1 {
            ", the spinning one is"
        } else {
            ""
        };
        println!("watch-slow on {cpus} CPUs: no healthy service is found silent{runaway}: ok");
    }
    Ok(())
}

pub fn breaks() -> Result<(), String> {
    for (name, programs, feature, verdict_words, test, words) in [
        (
            "watch-slow-old-arming.img",
            Some(&OLD_ARMING[..]),
            "break-watch-old-arming",
            "a healthy service was found silent",
            "watch::tests::on_a_very_slow_machine_no_healthy_service_is_silent_and_init_leaves_the_cpu",
            "cost 80000000",
        ),
        (
            "watch-slow-never-silent.img",
            Some(&NEVER_SILENT[..]),
            "break-watch-never-silent",
            "runaway, which spins, was not found silent",
            "watch::tests::silence_is_confirmed_one_period_later",
            "assertion `left == right` failed",
        ),
        (
            "",
            None,
            "break-watch-mask-spare",
            "",
            "watch::tests::the_sleep_of_other_cpus_excuses_nothing_and_takes_nothing_away",
            "Silent",
        ),
    ] {
        if let Some(programs) = programs {
            let lines = probe(name, programs, 1, BREAK_TIMEOUT)?;
            // A run that never reached the planted stall tells nothing of the break.
            if !lines.iter().any(|l| l == STALL) {
                return Err(format!("{feature}: no line {STALL:?}"));
            }
            match verdict(&lines, 1) {
                Err(e) if e.contains(verdict_words) => {
                    println!("watch-slow-breaks: {feature} is caught by the probe ({e})");
                }
                Err(e) => {
                    return Err(format!(
                        "{feature} failed the probe for another reason than {verdict_words:?}: {e}"
                    ));
                }
                Ok(()) => return Err(format!("the break {feature} passed the watch-slow probe")),
            }
        }
        crate::caught::host_break(&["-p", "init", "--lib", "--features", feature], test, words)?;
        println!("watch-slow-breaks: {feature} fails the host tests");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Vec<String> {
        [
            "init: services started",
            STALL,
            "init: runaway silent service at 3787.498 ms, expiry 0.025 ms late",
            "init: runaway went silent, kill asked from level 36, not restarted",
            OVER,
        ]
        .map(str::to_owned)
        .to_vec()
    }

    #[test]
    fn a_good_run_passes() {
        assert_eq!(verdict(&good(), 1), Ok(()));
    }

    #[test]
    fn a_healthy_silence_a_missing_one_and_a_late_one_fail() {
        let mut lines = good();
        lines.insert(
            2,
            "init: one went silent, kill asked from level 41, not restarted".to_owned(),
        );
        assert!(verdict(&lines, 1).unwrap_err().contains("healthy"));
        let mut lines = good();
        lines.remove(3);
        assert!(verdict(&lines, 1).unwrap_err().contains("not found silent"));
        let mut lines = good();
        lines[2] = "init: runaway silent service at 8100.000 ms, x".to_owned();
        assert!(verdict(&lines, 1).unwrap_err().contains("past"));
        let mut lines = good();
        lines.remove(1);
        assert!(verdict(&lines, 1).unwrap_err().contains("never set off"));
        // On two CPUs the spinning service is not judged, the healthy ones and the end are.
        let mut lines = good();
        lines.remove(3);
        assert_eq!(verdict(&lines, 2), Ok(()));
        lines.pop();
        assert!(verdict(&lines, 2).unwrap_err().contains("no line"));
    }
}
