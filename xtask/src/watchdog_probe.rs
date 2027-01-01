// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask watchdog`: the probes of the kernel's watchdog over init
//! (stafeto#998) on the QEMU machine, and with `breaks` each planted break
//! against the check that has to catch it. The test init arms the watchdog
//! with a period of 1 s and then ends or hangs; a reset shows as a second
//! boot, since QEMU is not run with `-no-reboot`. The probes of init's own
//! feed (init's features `wdog-*`) run the images of services with a period
//! of 10 s.

use super::*;

/// The line of a firing watchdog (kernel/src/watchdog.rs).
const FIRED: &str = "stafeto: watchdog: no feed for ";
/// The lines of the test init with what the call answered
/// (services/init/src/main.rs).
const SAYS_ARMED: &str = "init: the watchdog call answers armed=1";
const SAYS_UNARMED: &str = "init: the watchdog call answers armed=0";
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
    let lines = expect_reboot(cmd, Some(FIRED))?;
    if !lines.iter().any(|l| l.contains(SAYS_ARMED)) {
        return Err("the call did not say that it armed".into());
    }
    println!("watchdog: a hung init is reset");
    Ok(())
}

/// The line init writes before it waits for ever.
const WAITS_FOR_EVER: &str = "init: the probe waits for ever";

/// An init that waits for ever, with every CPU idle, is reset: the idle
/// CPU's timer holds the deadline.
fn blocked(variant: Option<Variant>) -> Result<(), String> {
    let (mut cmd, _) = machine(variant, "boot-wdog-block.img", &BLOCK)?;
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        run.expect_line("the first banner", qemu::is_banner, WITHIN)?;
        run.expect_line(
            "the line of the wait",
            |l| l.contains(WAITS_FOR_EVER),
            WITHIN,
        )?;
        run.expect_line(NO_FIRING_IN_WAIT, |l| l.contains(FIRED), WITHIN)?;
        run.expect_line("the second banner", qemu::is_banner, WITHIN)?;
        Ok::<(), String>(())
    })();
    run.stop();
    driven?;
    println!("watchdog: an init blocked for ever is reset");
    Ok(())
}

/// The words of a second panic that did not wait for the first report.
const NOT_WAITED: &str = "the second CPU did not wait for the first report";

/// A CPU that panics while another reports waits for that report, whose
/// cause `cause` names.
fn second_panic(variant: Variant, cause: &str) -> Result<(), String> {
    let (mut cmd, _) = machine(Some(variant), "boot-wdog-second.img", &PANIC)?;
    cmd.args(["-smp", "2"]);
    let lines = expect_reboot(cmd, None)?;
    let printed = |what: &str| lines.iter().any(|l| l.contains(what));
    if !printed("KERNEL PANIC: ") || !printed(cause) {
        return Err(format!("{NOT_WAITED}: its reset cut off the first report"));
    }
    if !printed("KERNEL PANIC on a second CPU") {
        return Err(format!("{NOT_WAITED}: it did not say that it waits"));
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
    // A reset in place of the power off boots the same image again, for ever: the second end
    // ends the run.
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let again = run
        .expect_times(qemu::OFF_RESETS_LINE, 2, BOOT_TIMEOUT)
        .is_ok();
    let o = if again {
        run.stop()
    } else {
        run.exit_within(BOOT_TIMEOUT)
    };
    symbolize::backtrace(&o.lines, &kernel.elf);
    if again {
        return Err("INIT_END_OFF after the arming reset the machine: a second boot".into());
    }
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
    let said = run.expect_line("the answer", |l| l.contains(SAYS_UNARMED), WITHIN);
    let fired = run.expect_line("a firing", |l| l.contains(FIRED), WATCH);
    let outcome = run.stop();
    driven?;
    if fired.is_ok() || outcome.lines.iter().any(|l| l.contains(FIRED)) {
        return Err("stafeto.watchdog=off did not keep the watchdog from firing".into());
    }
    said.map_err(|_| "the call did not say that it armed nothing".to_string())?;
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

/// The line init writes before it exits into the panic of the probe.
const PANICS: &str = "init: the watchdog probe exits into a panic";

/// A report that stuck and that nothing ends: init says that it exits into the panic, and no
/// second boot comes in the time the reset takes many times over.
fn stuck_for_ever(variant: Variant) -> Result<(), String> {
    let (mut cmd, _) = machine(Some(variant), "boot-wdog-stuck.img", &PANIC)?;
    cmd.args(["-smp", "2"]);
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = run
        .expect_line("the first banner", qemu::is_banner, WITHIN)
        .and_then(|_| run.expect_line("the line before the panic", |l| l.contains(PANICS), WITHIN));
    let again = run.expect_line("the second banner", qemu::is_banner, WATCH);
    run.stop();
    driven?;
    if again.is_ok() {
        return Err("watchdog breaks: break-watchdog-no-last was reset".into());
    }
    Ok(())
}

/// The line of init's thread of load, and of its main loop that hangs.
const LOAD_ENDS: &str = "init: the load of the probe ends";
const BLOCKS: &str = "init: the probe blocks the main loop";
/// The line of init's last feed (feature `wdog-no-feed`).
const LAST_FEED: &str = "init: the probe feeds the watchdog for the last time";
/// The names of the waits for a firing, which a break that keeps the watchdog
/// quiet ends at.
const NO_FIRING_IN_WAIT: &str = "a firing after init began to wait";
const NO_FIRING_IN_LOOP: &str = "a firing after the main loop blocked";
const NO_FIRING_UNFED: &str = "a firing after the last feed";
/// The period the probes of init's own feed arm (init's feature `wdog-short`), and a little.
const PAST_PERIOD: Duration = Duration::from_secs(12);
/// How long a boot of an image with its services may take.
const BOOT: Duration = Duration::from_secs(600);

/// `programs` with `features` as init's.
fn with_init(programs: &[ImageProgram], features: &[&'static str]) -> &'static [ImageProgram] {
    let mut list = programs.to_vec();
    for program in list.iter_mut().filter(|p| p.0 == "init") {
        let mut all = program.3.to_vec();
        all.extend_from_slice(features);
        program.3 = Box::leak(all.into_boxed_slice());
    }
    Box::leak(list.into_boxed_slice())
}

const FIRED_OVER_HEALTHY: &str = "the watchdog fired over a healthy init";

fn quiet_of_the_watchdog(lines: &[String]) -> Result<(), String> {
    match lines
        .iter()
        .find(|l| l.contains(FIRED) || l.contains("KERNEL PANIC"))
    {
        Some(line) => Err(format!("{FIRED_OVER_HEALTHY}: {line}")),
        None => Ok(()),
    }
}

/// A thread of init at level 57 takes the one CPU for longer than the period: the feed, at
/// init's own level, still comes.
fn under_load(features: &[&'static str]) -> Result<(), String> {
    let programs = with_init(&BOOT_PROGRAMS, features);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wdog-load.img", programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(["-smp", "1"]);
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        run.expect_line("the end of the load", |l| l.contains(LOAD_ENDS), WITHIN)?;
        // Nothing more is due: the wait ends without a line that fired.
        let _ = run.expect_line("a firing", |l| l.contains(FIRED), PAST_PERIOD);
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    quiet_of_the_watchdog(&outcome.lines)?;
    driven?;
    println!("watchdog: the feed comes under a thread that takes the CPU for 15 s");
    Ok(())
}

/// The line of init when it withholds the feed over a stuck worker (services/init/src/serve.rs).
const NOT_FED: &str = "the watchdog is not fed";
/// The failure of a worker blocked for ever with no reset.
const NO_FIRING_OVER_WORKER: &str = "the line of the watch over the worker";
/// The end of the probe's job (services/init/src/feed_probe.rs): 30 s after its start.
const JOB_ENDS: &str = "init: the probe's job ends";

/// A worker blocked in a call for ever: init withholds the feed, and the machine starts again.
fn hung_worker(features: &[&'static str]) -> Result<(), String> {
    let programs = with_init(&BOOT_PROGRAMS, features);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wdog-worker.img", programs, BOOT_PROFILE)?;
    armed::reboots(&image);
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        run.expect_line("the first banner", qemu::is_banner, WITHIN)?;
        run.expect_line(NO_FIRING_OVER_WORKER, |l| l.contains(NOT_FED), WITHIN)?;
        run.expect_line("a firing", |l| l.contains(FIRED), WITHIN)?;
        run.expect_line("the second banner", qemu::is_banner, WITHIN)?;
        Ok::<(), String>(())
    })();
    run.stop();
    driven?;
    println!("watchdog: a worker blocked for ever ends in a reset");
    Ok(())
}

/// The controls of the watch over the worker: a long job that waits and runs, and a worker kept
/// off the CPU, on one CPU. The feed goes on and the job ends.
fn worker_goes_on(features: &[&'static str]) -> Result<(), String> {
    let programs = with_init(&BOOT_PROGRAMS, features);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wdog-worker.img", programs, BOOT_PROFILE)?;
    armed::reboots(&image);
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(["-smp", "1"]);
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        // A starved control that starved nobody would pass as well.
        if features.contains(&"wdog-starve-worker") {
            run.expect_line(
                "the load over the worker",
                |l| l.contains("init: the load over the worker begins"),
                WITHIN,
            )?;
        }
        run.expect_line("the end of the job", |l| l.contains(JOB_ENDS), WITHIN)?;
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    quiet_of_the_watchdog(&outcome.lines)?;
    driven?;
    println!("watchdog: no reset over a worker that goes on ({features:?})");
    Ok(())
}

/// The line of init when it ends a stop without its stuck worker.
const STOPS_WITHOUT: &str = "the stop ends without it";

/// The stop ends here with the console driver alive: the kernel takes the port back while the driver
/// may be in the middle of a line. `Rejoin` (qemu.rs) keeps the head of that line for its rest and
/// joins the kernel's last line to it.
fn part_the_last_line(lines: &mut Vec<String>) {
    if let Some(last) = lines.last_mut()
        && last != qemu::SYSTEM_OFF_LINE
        && let Some(cut) = last.strip_suffix(qemu::SYSTEM_OFF_LINE)
    {
        *last = cut.to_owned();
        lines.push(qemu::SYSTEM_OFF_LINE.to_owned());
    }
}

/// A stop of the system with a worker blocked for ever: init feeds while it stops, and after the
/// time of the whole stop it powers off as it was asked.
fn stop_over_hung_worker(features: &[&'static str]) -> Result<(), String> {
    let programs = with_init(&POWER_BUTTON_PROGRAMS, features);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wdog-stop-worker.img", programs, TEST_PROFILE)?;
    let scratch = gpu_probe::Scratch::new()?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().display()
    ));
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        let mut monitor = monitor::Monitor::connect(&scratch.socket(), Duration::from_secs(20))?;
        run.expect_line(NO_FIRING_OVER_WORKER, |l| l.contains(NOT_FED), WITHIN)?;
        monitor.command("system_powerdown", Duration::from_secs(10))?;
        Ok::<(), String>(())
    })();
    let mut outcome = run.exit_within(WITHIN);
    quiet_of_the_watchdog(&outcome.lines)?;
    part_the_last_line(&mut outcome.lines);
    qemu::expect_system_off(&outcome)?;
    driven?;
    if !outcome.lines.iter().any(|l| l.contains(STOPS_WITHOUT)) {
        return Err("the stop ended without the line over the stuck worker".into());
    }
    println!("watchdog: a stop with a stuck worker powers off as asked");
    Ok(())
}

/// A stop of the system of 15 s, longer than the period: init feeds while it stops.
fn long_stop(features: &[&'static str]) -> Result<(), String> {
    let programs = with_init(&POWER_BUTTON_PROGRAMS, features);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wdog-stop.img", programs, TEST_PROFILE)?;
    let scratch = gpu_probe::Scratch::new()?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().display()
    ));
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        let mut monitor = monitor::Monitor::connect(&scratch.socket(), Duration::from_secs(20))?;
        run.expect_line(
            "the line of power",
            |l| l.contains("power: watching pin 3"),
            WITHIN,
        )?;
        monitor.command("system_powerdown", Duration::from_secs(10))?;
        Ok::<(), String>(())
    })();
    let outcome = run.exit_within(WITHIN);
    quiet_of_the_watchdog(&outcome.lines)?;
    qemu::expect_system_off(&outcome)?;
    driven?;
    println!("watchdog: the feed comes while the system stops for 15 s");
    Ok(())
}

/// The main loop of init blocks: the machine starts again.
fn hung_loop(features: &[&'static str]) -> Result<(), String> {
    let programs = with_init(&BOOT_PROGRAMS, features);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wdog-loop.img", programs, BOOT_PROFILE)?;
    armed::reboots(&image);
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        run.expect_line(BLOCKS, |l| l.contains(BLOCKS), WITHIN)?;
        run.expect_line(NO_FIRING_IN_LOOP, |l| l.contains(FIRED), WITHIN)?;
        run.expect_line("the second banner", qemu::is_banner, WITHIN)?;
        Ok::<(), String>(())
    })();
    run.stop();
    driven?;
    println!("watchdog: a main loop of init that blocks ends in a second boot");
    Ok(())
}

/// Init stays alive and stops feeding: the machine starts again. With `stafeto.watchdog=off` it
/// does not, which ties the reset to the kernel's watchdog.
fn feed_stops(features: &[&'static str], off: bool) -> Result<(), String> {
    let programs = with_init(&BOOT_PROGRAMS, features);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wdog-unfed.img", programs, BOOT_PROFILE)?;
    armed::reboots(&image);
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if off {
        cmd.args(["-append", "stafeto.watchdog=off"]);
    }
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        // The last feed comes at four periods of uptime (init::feed::LAST_FEED_AT_NS).
        run.expect_line(LAST_FEED, |l| l.contains(LAST_FEED), BOOT)?;
        if off {
            // Twice the time the armed one is reset after: nothing comes.
            let _ = run.expect_line("a firing", |l| l.contains(FIRED), 2 * PAST_PERIOD);
        } else {
            run.expect_line(NO_FIRING_UNFED, |l| l.contains(FIRED), WITHIN)?;
            run.expect_line("the second banner", qemu::is_banner, WITHIN)?;
        }
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    driven?;
    if off {
        quiet_of_the_watchdog(&outcome.lines)?;
        println!("watchdog: a feed that stops resets nothing with stafeto.watchdog=off");
    } else {
        println!("watchdog: an init that stays alive and stops feeding is reset");
    }
    Ok(())
}

/// A table init refuses powers the machine off, once: init arms after it has checked the table.
fn refused_table(features: &[&'static str]) -> Result<(), String> {
    let programs = with_init(&CYCLE_PROGRAMS, features);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wdog-cycle.img", programs, TEST_PROFILE)?;
    armed::reboots(&image);
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let first = run.expect_line("the first banner", qemu::is_banner, WITHIN);
    // A refused table that armed would boot for ever: the wait ends at the
    // second banner.
    let again = run.expect_line("a second banner", qemu::is_banner, PAST_PERIOD * 4);
    let o = match again {
        Ok(_) => {
            run.stop();
            return Err("a refused table boots again".into());
        }
        Err(_) => run.exit_within(WITHIN),
    };
    first?;
    symbolize::backtrace(&o.lines, &kernel.elf);
    if o.status.is_none_or(|s| !s.success()) {
        return Err(format!("a refused table: status {:?}", o.status));
    }
    println!("watchdog: a table init refuses powers off, with one boot");
    Ok(())
}

/// The AWS image on its stand on QEMU, booted from its EFI disk with the data volume: init hangs
/// once the services are up, the machine starts again, and the second boot mounts the volume of
/// the first and serves SSH.
fn second_boot_from_disk() -> Result<(), String> {
    crate::net_ssh::run_key()?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    probe_ca::ensure(false)?;
    keys::dev_keys(&root())?;
    let programs = with_init(&aws_qemu_program_list(false, false), &["wdog-hang-loop"]);
    let kernel = probe_kernel(programs)?;
    // The files of the image go by its name (rootfs.rs): the try-out's own.
    let image = net_try::image_with_programs(programs)?;
    let dir = crate::row_lock::own("watchdog-efi")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let volume = dir.join("data.raw");
    data_image::make(&volume, data_image::DEFAULT_SIZE)?;
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = dir.join("esp.raw");
    let artifacts = Artifacts {
        boot_image: image,
        ..kernel
    };
    efi::make_disk(&loader, &artifacts, &esp)?;
    armed::reboots(&esp);
    let mut cmd = efi::command(&efi::EFI_2G, &firmware, &esp, true, "wdog-efi")?;
    net_try::data_drive(&mut cmd, net_try::DATA_SERIAL, &volume);
    cmd.args(qemu::net(&[]));
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    const SERVER: &str = "dropbear: dropbear -F";
    let driven = (|| {
        run.expect_line("SSH of the first boot", |l| l.contains(SERVER), BOOT)?;
        run.expect_line(BLOCKS, |l| l.contains(BLOCKS), BOOT)?;
        run.expect_line("a firing", |l| l.contains(FIRED), BOOT)?;
        run.expect_line(
            "the volume of the first boot",
            |l| l.contains("datafs: data volume mounted"),
            BOOT,
        )?;
        run.expect_line("SSH of the second boot", |l| l.contains(SERVER), BOOT)?;
        Ok::<(), String>(())
    })();
    run.stop();
    driven?;
    println!("watchdog: an image from a disk starts again, mounts its volume and serves SSH");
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
    stuck_report(Variant::WdogStuckReport)?;
    under_load(&["wdog-load"])?;
    long_stop(&["wdog-hold-stop", "watchdog"])?;
    hung_loop(&["wdog-hang-loop"])?;
    hung_worker(&["wdog-hang-worker"])?;
    worker_goes_on(&["wdog-slow-worker"])?;
    worker_goes_on(&["wdog-starve-worker"])?;
    stop_over_hung_worker(&["wdog-hang-worker"])?;
    feed_stops(&["wdog-no-feed", "wdog-short"], false)?;
    feed_stops(&["wdog-no-feed", "wdog-short"], true)?;
    refused_table(&["watchdog"])?;
    second_boot_from_disk()
}

/// The probes of `probes`, each broken kernel against its check: the check
/// has to fail.
pub fn breaks() -> Result<(), String> {
    init_breaks()?;
    kernel_breaks()
}

/// A break is caught by a failure that holds every one of `words`: a failure of another
/// kind, a slow machine's time limit among them, is red.
fn caught_by(what: &str, words: &[&str], result: Result<(), String>) -> Result<(), String> {
    match result {
        Err(why) if !words.iter().all(|w| why.contains(w)) => {
            Err(format!("watchdog breaks: {what} failed another way: {why}"))
        }
        Err(why) => {
            println!("watchdog breaks: {what} is caught ({why:.200})");
            Ok(())
        }
        Ok(()) => Err(format!("watchdog breaks: {what} passed its check")),
    }
}

/// The first part of `breaks`, a job of `ci`: the breaks of `init` and of the decision, and
/// those that host tests catch.
pub fn init_breaks() -> Result<(), String> {
    caught_by(
        "break-watchdog-no-decide",
        &[NO_FIRING_IN_WAIT],
        blocked(Some(Variant::WdogNoDecideBreak)),
    )?;
    caught_by(
        "break-watchdog-second-resets",
        &[NOT_WAITED],
        second_panic(Variant::WdogSecondResetsBreak, "init exited with code 1"),
    )?;
    caught_by(
        "break-watchdog-panicking-first",
        &[NOT_WAITED],
        second_panic(Variant::WdogPanickingFirstBreak, "unexpected exception"),
    )?;
    caught_by(
        "break-wdog-low-slot",
        &[FIRED_OVER_HEALTHY],
        under_load(&["break-wdog-low-slot"]),
    )?;
    caught_by(
        "break-wdog-stop-unfed",
        &[FIRED_OVER_HEALTHY],
        long_stop(&["break-wdog-stop-unfed", "watchdog"]),
    )?;
    caught_by(
        "break-wdog-feed-thread",
        &[NO_FIRING_IN_LOOP],
        hung_loop(&["wdog-hang-loop", "break-wdog-feed-thread"]),
    )?;
    caught_by(
        "break-wdog-hung-worker",
        &[NO_FIRING_OVER_WORKER],
        hung_worker(&["break-wdog-hung-worker"]),
    )?;
    caught_by(
        "break-wdog-stop-withhold",
        &[FIRED_OVER_HEALTHY],
        stop_over_hung_worker(&["break-wdog-stop-withhold"]),
    )?;
    caught_by(
        "break-wdog-arm-first",
        &["a refused table boots again"],
        refused_table(&["break-wdog-arm-first"]),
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
        (
            "break-wdog-no-retry",
            "a_call_that_stored_nothing_is_made_again",
        ),
        ("break-wdog-worker-ran", "a_worker_that_runs_is_not_stuck"),
        ("break-wdog-worker-state", "a_starved_worker_is_not_stuck"),
        ("break-wdog-worker-count", "two_jobs_are_not_taken_for_one"),
    ] {
        let (package, filter) = if feature.starts_with("break-wdog-") {
            ("init", "feed")
        } else {
            ("kcore", "watchdog")
        };
        let out = cargo()
            .args(["test", "--package", package, "--features", feature])
            .args(["--lib", filter])
            .output()
            .map_err(|e| format!("cargo test: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        if out.status.success() || !text.contains(&format!("{test} ... FAILED")) {
            return Err(format!("watchdog breaks: {feature} did not fail {test}"));
        }
        println!("watchdog breaks: {feature} is caught by {test}");
    }
    Ok(())
}

/// The second part of `breaks`, a job of `ci`: the breaks of the kernel.
pub fn kernel_breaks() -> Result<(), String> {
    caught_by(
        "break-watchdog-panic-off",
        &[
            "the output ended before the second banner",
            "init exited with code 1",
        ],
        panic_resets(Some(Variant::WdogPanicOffBreak)),
    )?;
    caught_by(
        "break-watchdog-panic-reset",
        &["INIT_END_OFF after the arming reset the machine"],
        off_powers_off(Some(Variant::WdogPanicResetBreak)),
    )?;
    caught_by(
        "break-watchdog-off-ignored",
        &["stafeto.watchdog=off did not keep the watchdog from firing"],
        off_word(Some(Variant::WdogOffIgnoredBreak)),
    )?;
    stuck_for_ever(Variant::WdogStuckNoLastBreak)?;
    println!("watchdog breaks: break-watchdog-no-last is caught (no reset after the panic)");
    const CALL: &str = "watchdog_checks_its_call";
    const FIRES: &str = "watchdog_fires_without_a_feed_and_is_quiet_with_one";
    for (variant, cpus, test) in [
        (Variant::WdogNoCheckTest, 1, FIRES),
        (Variant::WdogFeedIgnoredTest, 1, FIRES),
        (Variant::WdogNoSuspectTest, 1, FIRES),
        (Variant::WdogNoLastTest, 1, FIRES),
        (Variant::WdogFeedRevivesTest, 1, FIRES),
        (Variant::WdogNoRightTest, 1, CALL),
        (Variant::WdogSaysArmedTest, 1, CALL),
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

    #[test]
    fn a_line_the_end_cut_is_parted_from_the_last_line() {
        let off = qemu::SYSTEM_OFF_LINE;
        let parted = |last: &str| {
            let mut lines = vec!["init: stopped".to_owned(), last.to_owned()];
            part_the_last_line(&mut lines);
            lines
        };
        let cut = format!("init: uart did not stop within t{off}");
        assert_eq!(
            parted(&cut),
            ["init: stopped", "init: uart did not stop within t", off]
        );
        assert_eq!(parted(off), ["init: stopped", off]);
        assert_eq!(parted("init: more"), ["init: stopped", "init: more"]);
    }

    /// The sources of init, each with its name, in the order of their names.
    fn init_sources() -> Vec<(String, String)> {
        let root = workspace_root().expect("the workspace");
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
        files
            .into_iter()
            .map(|path| {
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read_to_string(&path).expect("a source of init"),
                )
            })
            .collect()
    }

    /// The feed of the watchdog says that init's main loop takes what comes to its channel
    /// (stafeto#998), so the loop waits in that one receive and for nobody: no send, which waits
    /// for its receiver, and no other receive. The calls of init's sources that may wait are
    /// these, each on the worker's thread or in a probe; a call of rt that sends on its own
    /// account (a session's connect, register and the like) has no place at all. A new line is
    /// added here after its thread was read.
    #[test]
    fn the_main_loop_never_waits() {
        const WAITS: [&str; 6] = [
            "sys::send(",
            "sys::send_handles(",
            "sys::try_send(",
            "sys::try_send_handles(",
            "sys::receive",
            "sys::try_receive",
        ];
        const SENDS: [&str; 5] = [
            "service::register",
            "service::ready",
            "service::connect",
            "service::clone_session",
            "service::heartbeat",
        ];
        let mut found = Vec::new();
        for (file, text) in init_sources() {
            for line in text.lines().map(str::trim) {
                if line.starts_with("//") {
                    continue;
                }
                assert!(
                    !SENDS.iter().any(|w| line.contains(w)),
                    "{file}: a call that waits for another process: {line}"
                );
                if WAITS.iter().any(|w| line.contains(w)) {
                    found.push(format!("{file}: {line}"));
                }
            }
        }
        assert_eq!(
            found,
            [
                // The probes of the worker's watch, on the worker's thread: the job's sleep and
                // its wait for ever.
                "feed_probe.rs: sys::receive(&channel).expect(\"the probe's channel\");",
                "feed_probe.rs: let _ = sys::receive(&channel);",
                // The probes of the feed: their own threads, and the hang they plant.
                "feed_probe.rs: let _ = sys::receive(&channel);",
                "feed_probe.rs: let _ = sys::receive(&channel);",
                "main.rs: let _ = sys::receive(&channel);",
                "serve.rs: let _ = sys::receive(&hole);",
                // The probe of a silent init (`break-heartbeat-hang`).
                "serve.rs: let _ = sys::receive(hole);",
                // The planted hang in a stop (`pi5-hang-stop`).
                "serve.rs: let _ = sys::receive(hole);",
                // The worker's thread.
                "worker.rs: sys::receive(&wake).expect(\"the worker's channel lives as long as init\");",
                "worker.rs: sys::send_handles(&channel, w.as_bytes(), [copy.erase()]).map_err(|r| r.error)",
                "worker.rs: sys::send(&channel, w.as_bytes())",
                "worker.rs: sys::send_handles(channel, w.as_bytes(), [copy.erase()])",
                "worker.rs: let code = sys::send_handles(&channel, w.as_bytes(), [copy.erase()])",
            ]
        );
    }

    /// The right WATCHDOG is the right to reset the machine, and init alone
    /// holds it: every copy init makes of the system resource names narrow
    /// rights of its own. A new place that copies it is added here after its
    /// rights were read.
    #[test]
    fn no_copy_of_the_system_resource_carries_the_watchdog() {
        let mut found = Vec::new();
        for (file, text) in init_sources() {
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
