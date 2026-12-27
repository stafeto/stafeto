// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of `/proc/budgets` (`cargo xtask proc-budgets`, #1723): the shell's
//! dialog image with `burner` of the overrun probe in its table. The budget `hog`
//! overruns in every period until second 80, and `burner` prints each second what
//! the kernel counts. The shell reads the file
//!
//! 1. before the long spell: `hog` has spell 0;
//! 2. at second 90: `hog` has spell 1 and a total at most the kernel's count and
//!    close to it, `quiet` has the kernel's count of its own and spell 0;
//! 3. after `burner` ended (second 170): spell 0 and the same total;
//! 4. as the user `nobody`: the same rows.
//!
//! `breaks` runs it on init that never writes a total, and on init that gives the
//! process service the right to write the page; each must fail.

use std::time::Duration;

use super::*;

/// The kernel's count may be ahead of the total by this much (a notification in flight).
const SLACK: u64 = 2;
/// The longest wait for a second of `burner`.
const BURNER: Duration = Duration::from_secs(240);
const HEADER: &str = "service budget cpu c_us t_us low overruns spell";
/// What init says when the reader of the page may write it.
const WRITABLE: &str = "init: writable page of the budgets";

/// The programs of the shell image with `burner`, init built with `features` too.
fn programs(features: &[&'static str]) -> &'static [ImageProgram] {
    let mut list = shell_programs().to_vec();
    let mut init = vec!["table-busybox-dialog", "budgets-burner"];
    init.extend_from_slice(features);
    list[0].3 = init.leak();
    list.push(("svc", "test-svc", SVC_STACK_SIZE, &["burner-spell"]));
    list.leak()
}

/// The last two columns of the row of budget `budget` of `burner`.
fn row(run: &mut qemu::Run, user: &str, budget: &str) -> Result<(u64, u64), String> {
    let head = format!("burner {budget} ");
    let grep = format!("grep '^{head}' /proc/budgets");
    if user.is_empty() {
        run.send(&grep)?;
    } else {
        run.send(&format!("su -s /bin/ash {user} -c \"{grep}\""))?;
    }
    let line = run.expect_line(&head, |l| l.starts_with(&head), DIALOG_STEP)?;
    run.expect("# ", DIALOG_STEP)?;
    let words: Vec<&str> = line.split(' ').collect();
    match words[..] {
        [_, _, _, _, "10000", _, total, spell] => total
            .parse()
            .ok()
            .zip(spell.trim_end().parse().ok())
            .ok_or_else(|| format!("the figures of {line:?}")),
        _ => Err(format!("the row {line:?}")),
    }
}

/// The line of `burner` for second `second`: what the kernel counts for `hog`.
fn kernel_count(run: &mut qemu::Run, second: u64) -> Result<(u64, u64), String> {
    let head = format!("burner: t={second} hog=");
    let line = run.expect_line(&head, |l| l.starts_with(&head), BURNER)?;
    line[head.len()..]
        .trim_end()
        .split_once(" quiet=")
        .and_then(|(hog, quiet)| hog.parse().ok().zip(quiet.parse().ok()))
        .ok_or_else(|| format!("the line {line:?}"))
}

fn talk(run: &mut qemu::Run) -> Result<(), String> {
    run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("head -n 1 /proc/budgets")?;
    run.expect_line("the header", |l| l == HEADER, DIALOG_STEP)?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("ls /proc | grep budgets; ls -l /proc/budgets")?;
    run.expect_line("the entry of /proc", |l| l == "budgets", DIALOG_STEP)?;
    run.expect_line("the mode", |l| l.starts_with("-r--r--r--"), DIALOG_STEP)?;
    run.expect("# ", DIALOG_STEP)?;
    let (_, spell) = row(run, "", "hog")?;
    if spell != 0 {
        return Err("a spell before its first minute".into());
    }
    // The hog stopped at second 80: the kernel's count stands still.
    let (kernel, quiet) = kernel_count(run, 90)?;
    let (total, spell) = row(run, "", "hog")?;
    if spell != 1 || total > kernel || total + SLACK < kernel {
        return Err(format!(
            "hog: total {total} and spell {spell} where the kernel counts {kernel} in a long spell"
        ));
    }
    // `quiet` overruns seldom if at all, and has no spell.
    let (total_quiet, spell_quiet) = row(run, "", "quiet")?;
    if spell_quiet != 0 || total_quiet > quiet || total_quiet + SLACK < quiet {
        return Err(format!(
            "quiet: total {total_quiet} and spell {spell_quiet} where the kernel counts {quiet}"
        ));
    }
    if row(run, "nobody", "hog")? != (total, 1) {
        return Err("another row for the user nobody".into());
    }
    run.expect("burner: done", BURNER)?;
    let after = row(run, "", "hog")?;
    if after != (total, 0) {
        return Err(format!("after the spell: {after:?}, expected ({total}, 0)"));
    }
    Ok(())
}

/// One run of the dialog on `programs`.
fn run(programs: &'static [ImageProgram]) -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-ash-dialog.img", programs, BOOT_PROFILE)?;
    // One CPU and the guest's time by its own instructions, so that `hog` overruns in every
    // period whatever the host does; an idle guest waits, as the dialog is typed by the host.
    let (talked, output) = qemu::on_cpus(1, || -> Result<_, String> {
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        cmd.args(["-icount", "shift=4,sleep=on"]);
        let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
        let talked = talk(&mut run);
        Ok((talked, run.stop()))
    })?;
    if output.lines.iter().any(|l| l.trim_end() == WRITABLE) {
        return Err("the process service may write the page of the budgets".into());
    }
    talked
}

/// `cargo xtask proc-budgets`.
pub fn proc_budgets() -> Result<(), String> {
    run(programs(&[]))?;
    println!("proc-budgets: /proc/budgets says what init counts: ok");
    Ok(())
}

/// `cargo xtask proc-budgets breaks`. A full ci runs the sound probe in a row of its own.
pub fn breaks() -> Result<(), String> {
    for (feature, seen) in [
        ("break-budgets-silent", "hog: total 0"),
        ("break-budgets-write", "may write"),
    ] {
        match run(programs(&[feature])) {
            Err(e) if e.contains(seen) => println!("proc-budgets: {feature} is caught: {e}"),
            Err(e) => return Err(format!("proc-budgets: {feature}: another failure: {e}")),
            Ok(()) => return Err(format!("proc-budgets: {feature} passes the probe")),
        }
    }
    Ok(())
}
