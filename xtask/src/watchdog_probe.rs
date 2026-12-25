// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask watchdog`: the probes of the kernel's watchdog over init
//! (stafeto#998) on the QEMU machine, and with `breaks` each planted break
//! against the check that has to catch it. The test init arms the watchdog
//! with a period of 1 s and then ends or hangs; a reset shows as a second
//! boot, since QEMU is not run with `-no-reboot`.

use super::*;

/// The line of a firing watchdog (kernel/src/watchdog.rs).
const FIRED: &str = "stafeto: watchdog: no feed for ";
/// How long a probe waits for a line it expects.
const WITHIN: Duration = Duration::from_secs(60);
/// How long the probe of `stafeto.watchdog=off` watches a hung init: the
/// armed one is reset 1.25 s after its call.
const WATCH: Duration = Duration::from_secs(8);

const HANG: [ImageProgram; 1] = [("init", "init", INIT_STACK_SIZE, &["wdog-arm-hang"])];
const PANIC: [ImageProgram; 1] = [("init", "init", INIT_STACK_SIZE, &["wdog-arm-panic"])];
const OFF: [ImageProgram; 1] = [("init", "init", INIT_STACK_SIZE, &["wdog-arm-off"])];
const BLOCK: [ImageProgram; 1] = [("init", "init", INIT_STACK_SIZE, &["wdog-arm-block"])];
const UNARMED: [ImageProgram; 1] = [("init", "init", INIT_STACK_SIZE, &["end-panic"])];

fn machine(
    variant: Option<Variant>,
    name: &'static str,
    programs: &'static [ImageProgram],
) -> Result<(Command, Artifacts), String> {
    let kernel = match variant {
        Some(v) => build(v)?,
        None => probe_kernel(programs)?,
    };
    let image = build_boot_image(name, programs, TEST_PROFILE)?;
    let cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    Ok((cmd, kernel))
}

/// The boot, then `marker` if there is one, then a second boot.
fn expect_reboot(mut cmd: Command, marker: Option<&str>) -> Result<Vec<String>, String> {
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        run.expect_line("the first banner", qemu::is_banner, WITHIN)?;
        if let Some(marker) = marker {
            run.expect_line(marker, |l| l.contains(marker), WITHIN)?;
        }
        run.expect_line("the second banner", qemu::is_banner, WITHIN)?;
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    driven.map(|()| outcome.lines)
}

/// A hung init is reset.
fn hang(variant: Option<Variant>) -> Result<(), String> {
    let (cmd, _) = machine(variant, "boot-wdog-hang.img", &HANG)?;
    expect_reboot(cmd, Some(FIRED))?;
    println!("watchdog: a hung init is reset");
    Ok(())
}

/// An init that waits for ever, with every CPU idle, is reset: the idle
/// CPU's timer holds the deadline.
fn blocked(variant: Option<Variant>) -> Result<(), String> {
    let (cmd, _) = machine(variant, "boot-wdog-block.img", &BLOCK)?;
    expect_reboot(cmd, Some(FIRED))?;
    println!("watchdog: an init blocked for ever is reset");
    Ok(())
}

/// A CPU that panics while another reports waits for that report, whose
/// cause `cause` names.
fn second_panic(variant: Variant, cause: &str) -> Result<(), String> {
    let (mut cmd, _) = machine(Some(variant), "boot-wdog-second.img", &PANIC)?;
    cmd.args(["-smp", "2"]);
    let lines = expect_reboot(cmd, None)?;
    let printed = |what: &str| lines.iter().any(|l| l.contains(what));
    if !printed("KERNEL PANIC: ") || !printed(cause) {
        return Err("the second panic cut off the first report".into());
    }
    if !printed("KERNEL PANIC on a second CPU") {
        return Err("the second CPU did not wait for the first report".into());
    }
    println!("watchdog: a second panic leaves the first report whole ({cause})");
    Ok(())
}

/// A panic of an armed kernel resets.
fn panic_resets(variant: Option<Variant>) -> Result<(), String> {
    let (cmd, _) = machine(variant, "boot-wdog-panic.img", &PANIC)?;
    expect_reboot(cmd, Some("init exited with code 1"))?;
    println!("watchdog: a panic after the arming resets");
    Ok(())
}

/// A panic before any arming powers off, as without a watchdog.
fn unarmed_panic_powers_off() -> Result<(), String> {
    let (mut cmd, kernel) = machine(None, "boot-wdog-unarmed.img", &UNARMED)?;
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &kernel.elf)?;
    qemu::expect_line_end(&o, "init exited with code 1")?;
    let boots = o.lines.iter().filter(|l| qemu::is_banner(l)).count();
    if o.status.is_none_or(|s| !s.success()) || boots != 1 {
        return Err(format!(
            "a panic before the arming: status {:?}, {boots} boots",
            o.status
        ));
    }
    println!("watchdog: a panic before the arming powers off");
    Ok(())
}

/// An armed init that exits with INIT_END_OFF still powers off.
fn off_powers_off(variant: Option<Variant>) -> Result<(), String> {
    let (mut cmd, kernel) = machine(variant, "boot-wdog-off.img", &OFF)?;
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &kernel.elf)?;
    qemu::expect_system_off(&o)?;
    println!("watchdog: INIT_END_OFF after the arming powers off");
    Ok(())
}

/// `stafeto.watchdog=off` leaves a hung init alone.
fn off_word(variant: Option<Variant>) -> Result<(), String> {
    let (mut cmd, _) = machine(variant, "boot-wdog-word.img", &HANG)?;
    cmd.args(qemu::HEADLESS);
    cmd.args(["-append", "stafeto.watchdog=off"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = run.expect_line("the first banner", qemu::is_banner, WITHIN);
    let fired = run.expect_line("a firing", |l| l.contains(FIRED), WATCH);
    let outcome = run.stop();
    driven?;
    if fired.is_ok() || outcome.lines.iter().any(|l| l.contains(FIRED)) {
        return Err("stafeto.watchdog=off did not keep the watchdog from firing".into());
    }
    println!("watchdog: stafeto.watchdog=off arms nothing");
    Ok(())
}

/// A panic whose report sticks on CPU 0 is ended by CPU 1.
fn stuck_report(variant: Variant) -> Result<(), String> {
    let (mut cmd, _) = machine(Some(variant), "boot-wdog-stuck.img", &PANIC)?;
    cmd.args(["-smp", "2"]);
    let lines = expect_reboot(cmd, None)?;
    if lines.iter().any(|l| l.contains("KERNEL PANIC")) {
        return Err("the planted stuck report printed".into());
    }
    println!("watchdog: a report that stuck ends in a reset by another CPU");
    Ok(())
}

/// The probes; the kernel tests of the watchdog run with all the others.
pub fn probes() -> Result<(), String> {
    hang(None)?;
    blocked(None)?;
    panic_resets(None)?;
    second_panic(Variant::WdogSecondPanic, "init exited with code 1")?;
    second_panic(Variant::WdogExceptionReport, "unexpected exception")?;
    unarmed_panic_powers_off()?;
    off_powers_off(None)?;
    off_word(None)?;
    stuck_report(Variant::WdogStuckReport)
}

/// The probes of `probes`, each broken kernel against its check: the check
/// has to fail.
pub fn breaks() -> Result<(), String> {
    let caught = |what: &str, result: Result<(), String>| match result {
        Err(why) => {
            println!("watchdog breaks: {what} is caught ({why:.200})");
            Ok(())
        }
        Ok(()) => Err(format!("watchdog breaks: {what} passed its check")),
    };
    caught(
        "break-watchdog-no-decide",
        blocked(Some(Variant::WdogNoDecideBreak)),
    )?;
    caught(
        "break-watchdog-second-resets",
        second_panic(Variant::WdogSecondResetsBreak, "init exited with code 1"),
    )?;
    caught(
        "break-watchdog-panicking-first",
        second_panic(Variant::WdogPanickingFirstBreak, "unexpected exception"),
    )?;
    // Those that no run of the machine reaches, on the host.
    for (feature, test) in [
        (
            "break-watchdog-panic-extends",
            "a_report_that_has_begun_keeps_its_deadline",
        ),
        (
            "break-watchdog-two-reports",
            "two_cpus_that_read_one_word_make_one_report",
        ),
        (
            "break-watchdog-lost-feed",
            "a_feed_that_could_not_store_says_so",
        ),
    ] {
        let out = cargo()
            .args(["test", "--package", "kcore", "--features", feature])
            .args(["--lib", "watchdog"])
            .output()
            .map_err(|e| format!("cargo test: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        if out.status.success() || !text.contains(&format!("{test} ... FAILED")) {
            return Err(format!("watchdog breaks: {feature} did not fail {test}"));
        }
        println!("watchdog breaks: {feature} is caught by {test}");
    }
    caught(
        "break-watchdog-panic-off",
        panic_resets(Some(Variant::WdogPanicOffBreak)),
    )?;
    caught(
        "break-watchdog-panic-reset",
        off_powers_off(Some(Variant::WdogPanicResetBreak)),
    )?;
    caught(
        "break-watchdog-off-ignored",
        off_word(Some(Variant::WdogOffIgnoredBreak)),
    )?;
    caught(
        "break-watchdog-no-last",
        stuck_report(Variant::WdogStuckNoLastBreak),
    )?;
    const CALL: &str = "watchdog_checks_its_call";
    const FIRES: &str = "watchdog_fires_without_a_feed_and_is_quiet_with_one";
    for (variant, cpus, test) in [
        (Variant::WdogNoCheckTest, 1, FIRES),
        (Variant::WdogFeedIgnoredTest, 1, FIRES),
        (Variant::WdogNoSuspectTest, 1, FIRES),
        (Variant::WdogNoLastTest, 1, FIRES),
        (Variant::WdogFeedRevivesTest, 1, FIRES),
        (Variant::WdogNoRightTest, 1, CALL),
        (
            Variant::WdogOneCpuTest,
            2,
            "watchdog_of_a_stuck_cpu_is_caught_by_another",
        ),
        (
            Variant::WdogDecideOnlyTest,
            1,
            "watchdog_fires_while_a_fifo_receiver_spins_after_a_hand_off",
        ),
    ] {
        match qemu::on_cpus(cpus, || kernel_tests(&qemu::VIRT, variant)) {
            Err(why) if why.contains(test) => {
                println!("watchdog breaks: the break is caught by {test}");
            }
            Err(why) => return Err(format!("the break failed another way: {why}")),
            Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The right WATCHDOG is the right to reset the machine, and init alone
    /// holds it: every copy init makes of the system resource names narrow
    /// rights of its own. A new place that copies it is added here after its
    /// rights were read.
    #[test]
    fn no_copy_of_the_system_resource_carries_the_watchdog() {
        let root = workspace_root().expect("the workspace");
        let mut found = Vec::new();
        let mut dirs = vec![root.join("services/init/src")];
        let mut files = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).expect("the sources of init") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files.sort();
        for path in files {
            let file = path.file_name().unwrap().to_string_lossy();
            let text = std::fs::read_to_string(&path).expect("a source of init");
            for line in text.lines().map(str::trim) {
                if line.contains("handle_duplicate(") && line.contains("resource") {
                    found.push(format!("{file}: {line}"));
                }
            }
        }
        assert_eq!(
            found,
            [
                "main.rs: if let Ok(console) = sys::handle_duplicate(&init.resource, Rights::DEBUG) {",
                "worker.rs: let copy = sys::handle_duplicate(resource, right | Rights::TRANSFER | copy_right)?;",
            ]
        );
        for right in [abi::Rights::DEBUG, abi::Rights::KSTATS] {
            assert!(!right.contains(abi::Rights::WATCHDOG));
        }
    }
}
