// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the policy for a silent service on the image kind of AWS (`cargo xtask
//! never-policy`, stafeto#503) under QEMU's -icount on one CPU. Init's table `table-never-policy`
//! has the image kind of the AWS image, and the build has the feature `never-policy-probe`, which
//! shortens the silence that ends in a reset from 30 s to 3 s (tests/svc, policy.rs):
//!
//! * `napper` is never restarted and starts its loop 1700 ms after its REGISTER: init finds it
//!   silent at 1250 ms, keeps it (its diagnosis, once) and prints `recovered after N ms` when it
//!   beats;
//! * `stuck` is never restarted and never beats: kept, then, after the 3 s, init prints the
//!   reason, stops the system and resets the machine (the kernel's line of the reset);
//! * `mortal` is restarted and never beats: killed, as on every image;
//! * `spare` is never restarted, is not essential and never beats: kept, then killed after the 3 s
//!   with no reset.
//!
//! The verdict is the order of those lines, and no line that says `napper` or `stuck` went silent
//! (the kill of the probe images). The image carries `never-policy-probe`, which `ci` keeps out of
//! the images that ship (the test `no_shipped_image_builds_init_with_a_probe_feature`). `breaks`
//! runs the probe with init's `break-never-policy` (a silent service that is never restarted is
//! killed on every image): it must fail the probe and the host tests of init. A second run has
//! `break-essential-ignored` (every record is essential): `spare` is kept, and the probe fails.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, build_boot_image, probe_kernel,
    qemu,
};

/// The reset comes about 6 s of the guest's clock after the boot; a run that does not reset in this
/// time is a failure that the verdict names (the line it lacks).
const TIMEOUT: Duration = Duration::from_secs(90);

const NORMAL: [ImageProgram; 2] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-never-policy", "never-policy-probe"],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const ALL_ESSENTIAL: [ImageProgram; 2] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &[
            "table-never-policy",
            "never-policy-probe",
            "break-essential-ignored",
        ],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const KILLING: [ImageProgram; 2] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &[
            "table-never-policy",
            "never-policy-probe",
            "break-never-policy",
        ],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];

/// The lines of the run, each the start of a line in this order.
const ORDER: [&str; 10] = [
    "init: napper silent service at",
    "init: napper is silent and not restarted: kept",
    "init: stuck is silent and not restarted: kept",
    "init: mortal went silent, kill asked",
    "init: spare is silent and not restarted: kept",
    "init: napper recovered after ",
    "init: spare went silent, kill asked",
    "init: stuck silent for ",
    "init: stopping the system (reset)",
    qemu::SYSTEM_RESET_LINE,
];

pub fn verdict(lines: &[String]) -> Result<(), String> {
    if let Some(l) = lines.iter().find(|l| {
        l.starts_with("init: napper went silent") || l.starts_with("init: stuck went silent")
    }) {
        return Err(format!(
            "a service that is never restarted was killed: {l:?}"
        ));
    }
    let mut after = 0;
    for want in ORDER {
        let Some(at) = lines[after..].iter().position(|l| l.starts_with(want)) else {
            return Err(format!("no line {want:?} after line {after}"));
        };
        after += at + 1;
    }
    let reason = lines
        .iter()
        .find(|l| l.starts_with("init: stuck silent for "))
        .ok_or("no reason line")?;
    if !reason.ends_with("and never restarted: resetting the system") {
        return Err(format!("the reason line: {reason:?}"));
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
        qemu::run_until(cmd, TIMEOUT, Some(qemu::SYSTEM_RESET_LINE))
    })?;
    for l in outcome.lines.iter().filter(|l| {
        l.starts_with("init: ")
            || l.starts_with("napper: ")
            || l.starts_with("stuck: ")
            || l.starts_with("mortal: ")
            || l.starts_with("stafeto: ")
    }) {
        println!("  {}", l.chars().take(260).collect::<String>());
    }
    Ok(outcome.lines)
}

pub fn run(_: &[String]) -> Result<(), String> {
    let lines = probe("never-policy.img", &NORMAL)?;
    verdict(&lines).map_err(|e| format!("never-policy: {e}"))?;
    println!(
        "never-policy: a silent service that is never restarted is kept and recovers, the one that stays silent resets the machine after the window, a restarted one is killed: ok"
    );
    Ok(())
}

pub fn breaks() -> Result<(), String> {
    let result = probe("never-policy-killing.img", &KILLING).and_then(|l| verdict(&l));
    let e = crate::caught::probe(
        result,
        "break-never-policy",
        "a service that is never restarted was killed",
    )?;
    println!("never-policy-breaks: break-never-policy is caught by the probe ({e})");
    crate::caught::host_break(
        &["-p", "init", "--lib", "--features", "break-never-policy"],
        "watch::tests::the_aws_image_resets_after_a_long_silence",
        "assertion failed: matches!(w.silence(Image::Aws, true, true, t0)",
    )?;
    println!("never-policy-breaks: break-never-policy fails the host tests of init");
    let result = probe("never-policy-essential.img", &ALL_ESSENTIAL).and_then(|l| verdict(&l));
    let e = crate::caught::probe(
        result,
        "break-essential-ignored",
        "no line \"init: spare went silent",
    )?;
    println!("never-policy-breaks: break-essential-ignored is caught by the probe ({e})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Vec<String> {
        [
            "init: napper silent service at 1287.0 ms, expiry 0.0 ms late",
            "init: napper is silent and not restarted: kept, its heartbeat is awaited",
            "init: stuck is silent and not restarted: kept, its heartbeat is awaited",
            "init: mortal went silent, kill asked from level 41; restarts in 100 ms",
            "init: spare is silent and not restarted: kept, its heartbeat is awaited",
            "init: napper recovered after 450 ms",
            "init: spare went silent, kill asked from level 41, not restarted",
            "init: stuck silent for 3000 ms and never restarted: resetting the system",
            "init: stopping the system (reset)",
            qemu::SYSTEM_RESET_LINE,
        ]
        .map(str::to_owned)
        .to_vec()
    }

    #[test]
    fn a_good_run_passes() {
        assert_eq!(verdict(&good()), Ok(()));
    }

    #[test]
    fn a_kill_of_a_service_that_is_never_restarted_fails() {
        let mut lines = good();
        lines.insert(
            2,
            "init: stuck went silent, kill asked from level 41, not restarted".to_owned(),
        );
        assert!(verdict(&lines).is_err());
    }

    #[test]
    fn each_line_is_needed_and_in_its_order() {
        for gone in 0..ORDER.len() {
            let mut lines = good();
            lines.remove(gone);
            assert!(verdict(&lines).is_err(), "without line {gone}");
        }
        let mut lines = good();
        lines.swap(2, 5);
        assert!(verdict(&lines).is_err());
    }
}
