// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of services whose loop starts late (`cargo xtask late-connect`, stafeto#503) under
//! QEMU's -icount on one CPU. Init's table (`table-late-connect`) has three services with a
//! watchdog of 250 ms and 1000 ms and a client (tests/svc, late.rs):
//!
//! * `late` registers 1500 ms after its start, so a CONNECT to it waits in init that long;
//! * `early-connect` registers and connects to `late`: init holds the CONNECT back for more than
//!   1000 ms, and the loop of the service starts after that;
//! * `early-work` registers, works 1100 ms and starts its loop, 150 ms before the second expiry of
//!   its watchdog;
//! * `hold` registers and waits in a CONNECT to `ghost`, which never registers: the pause of its
//!   watchdog has a bound of four deadlines, so `hold` must be found silent, with the time its
//!   CONNECT was held in the line;
//! * `window` connects to `late` and prints the end line 7000 ms after `late` registered.
//!
//! The verdict: the three services started their loops (their lines), no line of the console
//! says that a service other than `hold` went silent, and `hold` was found silent with the time
//! its CONNECT was held. Two fixes keep it so: init does not count the wait for a CONNECT it
//! holds back as silence (`early-connect`), and the loop of a service sends a heartbeat when it
//! starts (`early-work`); the bound of the pause keeps `hold` from going unwatched for good.
//! `breaks` runs the probe on images with each of the three undone (init's
//! `break-watch-through-connect` and `break-no-pause-bound`, rt's `break-beat-at-start`); each
//! must fail it, and the host tests of init and rt with it.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, build_boot_image, probe_kernel,
    qemu,
};

const TIMEOUT: Duration = Duration::from_secs(600);
const OVER: &str = "late-connect: window over";
/// The lines of the three services when they register or their loops start, in any order, and
/// the end line, which comes last.
const STARTED: [&str; 3] = [
    "late: registered",
    "early-connect: loop starts",
    "early-work: loop starts",
];

const NORMAL: [ImageProgram; 2] = [
    ("init", "init", INIT_STACK_SIZE, &["table-late-connect"]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const NO_PAUSE: [ImageProgram; 2] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-late-connect", "break-watch-through-connect"],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const NO_BOUND: [ImageProgram; 2] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-late-connect", "break-no-pause-bound"],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const NO_FIRST_BEAT: [ImageProgram; 2] = [
    ("init", "init", INIT_STACK_SIZE, &["table-late-connect"]),
    ("svc", "test-svc", SVC_STACK_SIZE, &["break-beat-at-start"]),
];

/// What the lines of a run say: the first line that tells a service went silent, and the position
/// of each line of `STARTED` that came.
pub fn verdict(lines: &[String]) -> Result<(), String> {
    crate::ping_flood::within_allowance(lines)?;
    if let Some(l) = lines
        .iter()
        .find(|l| l.contains(" went silent") && !l.starts_with("init: hold went silent"))
    {
        return Err(format!("a service was found silent: {l:?}"));
    }
    if !lines
        .iter()
        .any(|l| l.starts_with("init: hold went silent"))
    {
        return Err("hold was not found silent after the bound of the pause".to_owned());
    }
    if !lines
        .iter()
        .any(|l| l.starts_with("init: hold silent service at") && l.contains("; connect held "))
    {
        return Err(
            "the line of hold's silence does not tell the time of the held CONNECT".to_owned(),
        );
    }
    if !lines
        .iter()
        .any(|l| l.starts_with("init: hold silent service at") && l.contains("; timer verdict: "))
    {
        return Err(
            "the line of hold's silence has no verdict on the timers of its CPU".to_owned(),
        );
    }
    let end = lines
        .iter()
        .position(|l| l == OVER)
        .ok_or_else(|| format!("no line {OVER:?}"))?;
    for want in STARTED {
        if !lines[..end].iter().any(|l| l == want) {
            return Err(format!("no line {want:?} before the end of the window"));
        }
    }
    Ok(())
}

fn probe(name: &'static str, programs: &'static [ImageProgram]) -> Result<Vec<String>, String> {
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(1, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        cmd.args(qemu::ICOUNT);
        qemu::run_until(cmd, TIMEOUT, Some(OVER))
    })?;
    if outcome.timed_out || !outcome.stopped_on_marker {
        return Err(format!(
            "the probe did not finish: {:?}",
            outcome.lines.last()
        ));
    }
    for l in outcome.lines.iter().filter(|l| {
        l.starts_with("init: ")
            || [
                "late",
                "early-connect",
                "early-work",
                "hold",
                "late-connect",
            ]
            .iter()
            .any(|n| l.starts_with(&format!("{n}: ")))
    }) {
        println!("  {l}");
    }
    Ok(outcome.lines)
}

pub fn run(_: &[String]) -> Result<(), String> {
    let lines = probe("late-connect.img", &NORMAL)?;
    verdict(&lines).map_err(|e| format!("late-connect: {e}"))?;
    println!(
        "late-connect: services whose loops start 1.1 s and 1.5 s after their REGISTER are not found silent: ok"
    );
    Ok(())
}

pub fn breaks() -> Result<(), String> {
    for (name, programs, feature, want, test, words) in [
        (
            "late-connect-no-pause.img",
            &NO_PAUSE[..],
            "break-watch-through-connect",
            "init: early-connect went silent",
            "watch::tests::the_pause_ends_after_four_deadlines",
            "not paused at ",
        ),
        (
            "late-connect-no-first-beat.img",
            &NO_FIRST_BEAT[..],
            "break-beat-at-start",
            "init: early-work went silent",
            "service::beat_tests::the_start_sends_one_heartbeat_and_says_nothing",
            "assertion `left == right` failed",
        ),
        (
            "late-connect-no-bound.img",
            &NO_BOUND[..],
            "break-no-pause-bound",
            "hold was not found silent",
            "watch::tests::the_pause_ends_after_four_deadlines",
            "assertion `left == right` failed",
        ),
    ] {
        match probe(name, programs).and_then(|lines| verdict(&lines)) {
            Err(e) if e.contains(want) => {
                println!("late-connect-breaks: {feature} is caught by the probe ({e})");
            }
            Err(e) => {
                return Err(format!(
                    "{feature} failed the probe for another reason than {want:?}: {e}"
                ));
            }
            Ok(()) => return Err(format!("the break {feature} passed the late-connect probe")),
        }
        let args: &[&str] = if feature == "break-beat-at-start" {
            &[
                "-p",
                "rt",
                "--lib",
                "--features",
                "host-tests,break-beat-at-start",
            ]
        } else {
            &["-p", "init", "--lib", "--features", feature]
        };
        crate::caught::host_break(args, test, words)?;
        println!("late-connect-breaks: {feature} fails the host tests");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Vec<String> {
        [
            "init: services started",
            "init: hold silent service at 5282.1 ms, expiry 0.1 ms late; connect held 5250.000 ms; heartbeats refused 0; timer verdict: in order",
            "init: hold went silent, kill asked from level 41, not restarted",
            "late: registered",
            "early-connect: loop starts",
            "early-work: loop starts",
            OVER,
        ]
        .map(str::to_owned)
        .to_vec()
    }

    #[test]
    fn a_good_run_passes() {
        assert_eq!(verdict(&good()), Ok(()));
    }

    #[test]
    fn a_silent_service_fails_whatever_else_came() {
        let mut lines = good();
        lines.insert(
            2,
            "init: early-work went silent, kill asked from level 41; not restarted".to_owned(),
        );
        assert!(
            verdict(&lines)
                .unwrap_err()
                .contains("early-work went silent")
        );
    }

    #[test]
    fn hold_must_be_found_silent_with_the_time_held() {
        let without: Vec<String> = good().into_iter().filter(|l| !l.contains("hold")).collect();
        assert!(
            verdict(&without)
                .unwrap_err()
                .contains("hold was not found silent")
        );
        let mut lines = good();
        lines[1] = "init: hold silent service at 5282.1 ms".to_owned();
        assert!(verdict(&lines).unwrap_err().contains("held CONNECT"));
        let mut lines = good();
        lines[1] = lines[1].replace("; timer verdict: in order", "");
        assert!(verdict(&lines).unwrap_err().contains("no verdict"));
    }

    #[test]
    fn a_service_whose_loop_never_starts_fails() {
        for gone in 3..7 {
            let mut lines = good();
            lines.remove(gone);
            assert!(verdict(&lines).is_err(), "without line {gone}");
        }
    }

    #[test]
    fn the_services_may_start_in_any_order_but_the_window_ends_last() {
        let mut lines = good();
        lines.swap(3, 5);
        assert_eq!(verdict(&lines), Ok(()));
        lines.swap(3, 6);
        assert!(verdict(&lines).is_err());
    }
}
