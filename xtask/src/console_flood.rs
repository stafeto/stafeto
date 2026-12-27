// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the console driver's watchdog (`cargo xtask console-flood`, tests/console-flood,
//! stafeto#1033): the driver, a spinner at level 31 on its CPU and a writer on the other CPU that
//! floods the console for 60 s. The verdict: init never marks the driver suspect or silent (no
//! line of init about `uart` that tells a missed heartbeat, a silence, a kill or a restart), the
//! writer ends (`console-flood: done N`), and every line of the flood that came is whole and
//! numbered in increasing order.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, UART_STACK_SIZE, Variant, build,
    build_boot_image, caught, probe_command, qemu,
};

const PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-console-flood"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("console-flood", "console-flood", SVC_STACK_SIZE, &[]),
];

const TIMEOUT: Duration = Duration::from_secs(900);
const FILLER: usize = 88;

/// The words of an init line about the driver that mean it was held back or lost.
const TROUBLE: [&str; 5] = [
    "missed its heartbeat",
    "silent",
    "suspect",
    "restarts in",
    "not restarted",
];

/// Judges the lines of a run; the count of the flood's lines that came.
pub fn verdict(lines: &[String]) -> Result<usize, String> {
    let mut last: Option<u64> = None;
    let mut came = 0;
    let mut done = false;
    for l in lines {
        let l = l.trim_end_matches('\r');
        if l.starts_with("init: uart") && TROUBLE.iter().any(|w| l.contains(w)) {
            return Err(format!("init says of the driver: {l:?}"));
        }
        if l.contains("console-flood n") {
            let rest = l
                .split_once("console-flood n")
                .map(|p| p.1)
                .ok_or("no number")?;
            if !l.starts_with("console-flood n") || !l.ends_with(" end") {
                return Err(format!("a line cut or glued: {l:?}"));
            }
            let (num, tail) = rest
                .split_once(' ')
                .ok_or_else(|| format!("bad line {l:?}"))?;
            let n: u64 = num.parse().map_err(|_| format!("bad number in {l:?}"))?;
            if tail != format!("{} end", "x".repeat(FILLER)) {
                return Err(format!("a line cut or glued: {l:?}"));
            }
            if last.is_some_and(|p| n <= p) {
                return Err(format!("a line out of order or twice: {l:?}"));
            }
            last = Some(n);
            came += 1;
        }
        if l.starts_with("console-flood: done") {
            done = true;
        }
    }
    if !done {
        return Err("the writer did not end".into());
    }
    if came == 0 {
        return Err("no line of the flood came".into());
    }
    Ok(came)
}

/// `cargo xtask console-flood`.
pub fn probe() -> Result<(), String> {
    let image = build_boot_image("boot-console-flood.img", &PROGRAMS, BOOT_PROFILE)?;
    // Two CPUs: the driver and the spinner on CPU 0, the writer on CPU 1 (the machine's command
    // line takes the CPU count when it is made).
    let mut run = qemu::on_cpus(2, || {
        let (cmd, _) = probe_command(&image, false)?;
        qemu::Run::start(cmd, qemu::Input::Pipe)
    })?;
    let result = run.expect_line(
        "the end of the flood",
        |l| l.contains("console-flood: done"),
        TIMEOUT,
    );
    let output = run.stop();
    result?;
    let n = verdict(&output.lines)?;
    println!(
        "console-flood: a spinner at 31 and a flood of 60 s: {n} lines came whole and in order, the driver was never suspect or silent"
    );
    Ok(())
}

/// The same image on a kernel that posts no wake of the log (`break-log-post`): the console's
/// driver must say so, and the line must fail the run as it fails every run (qemu.rs).
pub fn post_break() -> Result<(), String> {
    const SAID: &str = "uart: log wake missed";
    let kernel = build(Variant::LogPostBreak)?;
    let image = build_boot_image("boot-console-flood.img", &PROGRAMS, BOOT_PROFILE)?;
    let mut run = qemu::on_cpus(2, || {
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        qemu::Run::start(cmd, qemu::Input::Pipe)
    })?;
    let said = run.expect_line(
        "the driver's word of a missed wake",
        |l| l.contains(SAID),
        Duration::from_secs(60),
    )?;
    // The run is dropped with no end: the end of a run refuses the line by this very judge
    // and panics, as it does for every run of every image.
    drop(run);
    let refused = match qemu::missed_log_wake(&[said]) {
        Some(missed) => Err(missed),
        None => Ok(()),
    };
    caught::probe(refused, "the kernel that posts no wake of the log", SAID)?;
    println!("log-wake-break: a kernel that posts no wake of the log fails console-flood");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(n: u64) -> String {
        format!("console-flood n{n:06} {} end", "x".repeat(FILLER))
    }

    fn run() -> Vec<String> {
        let mut v: Vec<String> = [0, 1, 5, 6].iter().map(|n| line(*n)).collect();
        v.push("console-flood: done 7".into());
        v
    }

    #[test]
    fn whole_ordered_lines_pass() {
        assert_eq!(verdict(&run()), Ok(4));
    }

    #[test]
    fn a_suspect_driver_fails() {
        let mut v = run();
        v.insert(
            2,
            "init: uart missed its heartbeat while others held its CPUs".into(),
        );
        assert!(verdict(&v).is_err());
    }

    #[test]
    fn a_cut_or_reordered_line_fails() {
        let mut v = run();
        v[1] = v[1][..40].to_owned();
        assert!(verdict(&v).is_err());
        let mut v = run();
        v.swap(1, 2);
        assert!(verdict(&v).is_err());
    }

    #[test]
    fn a_writer_that_did_not_end_fails() {
        let mut v = run();
        v.pop();
        assert!(verdict(&v).is_err());
    }
}
