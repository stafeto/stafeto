// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask cpu-held [build] [breaks]`: a CPU held for ever with interrupts masked
//! (stafeto#1905), on the image of the board on QEMU. The kernel of the probe holds the CPU at
//! a call of the planted fault; the feeds of the power service stand for the hardware watchdog
//! of the Raspberry Pi 5 (`feed-counter`), and init arms the kernel's watchdog with its short
//! period (10 s, a feed every 2 s). The console driver and init stay on CPU 0.
//!
//! The rows: the driver `rp1` held on CPU 1 on 2 and 4 CPUs (the watchdog names it and resets);
//! the worker of init, and the driver on the CPU of init (the machine resets); the CPU held with
//! the lock of the kernel's objects taken (the power service stops feeding); two CPUs held (both
//! are named); a healthy machine with idle CPUs over four periods (no reset). `breaks` runs each
//! planted break of the watchdog against the row that has to catch it.
//!
//! Two rows are init's (stafeto#1939), on the images with no watchdog of the kernel: a driver
//! that is held for ever is killed, and init says that it has not ended and leaves it so; a
//! driver that only stops beating, on CPU 1, ends after its kill and starts again. `build` builds the
//! images and the kernels and starts no guest.

use super::*;
use std::path::Path;
use std::time::Instant;

/// The line of the watchdog's report of silent CPUs (kernel/src/watchdog.rs).
const SILENT: &str = "stafeto: watchdog: silent CPUs";
/// The last line of `rp1` before the hang: the kernel's own line goes to its log, which nobody
/// reads once every CPU queues behind `OBJ`.
const HOLDING: &str = "rp1: probe: holding the CPU";
const FED: &str = "power: fed ";
/// The kernel's line at the hang.
const HELD: &str = "is held with interrupts masked";
/// The start of the error of a row whose held CPU brought no reset.
const NO_RESET: &str = "no reset after the hang";
/// How long a run waits for the reset after the hang: the hang comes 10 s after the services
/// started, and the reset a few feeds later.
const WATCHED: Duration = Duration::from_secs(60);
/// How long the healthy machine is watched: four periods of the watchdog.
const HEALTHY: Duration = Duration::from_secs(40);
/// How long the feeds of the power service are counted after `OBJ` is taken.
const AFTER_OBJ: Duration = Duration::from_secs(12);
/// Feed lines that may still come after the last line before a hang: `rp1` waits 500 ms
/// before it holds its CPU, two feeds, and the console's queues hold some.
const IN_FLIGHT: usize = 4;

/// The images of the cases; they have the files of the board's image (`rootfs::twin`).
pub const IMAGES: [&str; 15] = [
    "boot-cpu-held-driver.img",
    "boot-cpu-held-worker.img",
    "boot-cpu-held-shared.img",
    "boot-cpu-held-obj.img",
    "boot-cpu-held-two.img",
    "boot-cpu-held-healthy.img",
    "boot-cpu-held-board.img",
    "boot-cpu-held-end.img",
    "boot-cpu-held-mute.img",
    "boot-cpu-held-end-break.img",
    "boot-cpu-held-mute-break.img",
    "boot-cpu-held-mute-stop.img",
    "boot-cpu-held-end-stop.img",
    "boot-cpu-held-mute-stop-break.img",
    "boot-cpu-held-end-stop-break.img",
];

struct Case {
    image: usize,
    init: &'static [&'static str],
    rp1: &'static [&'static str],
}

const AWAY: &[&str] = &[
    "table-pi5",
    "pi5-qemu",
    "pi5-rp1-phy",
    "wdog-short",
    "probe-rp1-cpu1",
];
const DRIVER: Case = Case {
    image: 0,
    init: AWAY,
    rp1: &["probe-stay", "probe-hold-cpu"],
};
const WORKER: Case = Case {
    image: 1,
    init: &["table-pi5", "pi5-qemu", "pi5-rp1-phy", "probe-hold-worker"],
    rp1: &["probe-stay"],
};
/// The driver on the CPU of init and the power service, where the table leaves it.
const SHARED: Case = Case {
    image: 2,
    init: &["table-pi5", "pi5-qemu", "pi5-rp1-phy", "wdog-short"],
    rp1: &["probe-stay", "probe-hold-cpu"],
};
const OBJ: Case = Case {
    image: 3,
    init: AWAY,
    rp1: &["probe-stay", "probe-hold-obj"],
};
const TWO: Case = Case {
    image: 4,
    init: AWAY,
    rp1: &["probe-stay", "probe-hold-two"],
};
const END_HELD: Case = Case {
    image: 7,
    init: UNWATCHED,
    rp1: &["probe-stay", "probe-hold-cpu"],
};
const END_MUTE: Case = Case {
    image: 8,
    init: UNWATCHED,
    rp1: &["probe-stay", "probe-mute"],
};
const END_HELD_BROKEN: Case = Case {
    image: 9,
    init: UNWATCHED_BROKEN,
    rp1: &["probe-stay", "probe-hold-cpu"],
};
const END_MUTE_BROKEN: Case = Case {
    image: 10,
    init: UNWATCHED_BROKEN,
    rp1: &["probe-stay", "probe-mute"],
};
const STOP_MUTE: Case = Case {
    image: 11,
    init: UNWATCHED_STOP,
    rp1: &["probe-stay", "probe-mute"],
};
const STOP_HELD: Case = Case {
    image: 12,
    init: UNWATCHED_STOP,
    rp1: &["probe-stay", "probe-hold-cpu"],
};
const STOP_MUTE_BROKEN: Case = Case {
    image: 13,
    init: UNWATCHED_STOP_KEEPS,
    rp1: &["probe-stay", "probe-mute"],
};
const STOP_HELD_BROKEN: Case = Case {
    image: 14,
    init: UNWATCHED_STOP_AWAITS,
    rp1: &["probe-stay", "probe-hold-cpu"],
};
const NONE_HELD: Case = Case {
    image: 5,
    init: AWAY,
    rp1: &["probe-stay"],
};

/// `AWAY` with no watchdog of the kernel, which would reset the machine before init's lines.
const UNWATCHED: &[&str] = &["table-pi5", "pi5-qemu", "pi5-rp1-phy", "probe-rp1-cpu1"];
const UNWATCHED_STOP: &[&str] = &[
    "table-pi5",
    "pi5-qemu",
    "pi5-rp1-phy",
    "probe-rp1-cpu1",
    "probe-stop-at-kill",
];
const UNWATCHED_STOP_KEEPS: &[&str] = &[
    "table-pi5",
    "pi5-qemu",
    "pi5-rp1-phy",
    "probe-rp1-cpu1",
    "probe-stop-at-kill",
    "break-stop-keeps-pause",
];
const UNWATCHED_STOP_AWAITS: &[&str] = &[
    "table-pi5",
    "pi5-qemu",
    "pi5-rp1-phy",
    "probe-rp1-cpu1",
    "probe-stop-at-kill",
    "break-stop-awaits-held",
];
const UNWATCHED_BROKEN: &[&str] = &[
    "table-pi5",
    "pi5-qemu",
    "pi5-rp1-phy",
    "probe-rp1-cpu1",
    "break-end-not-awaited",
];
/// How long a run waits for init to find `rp1` silent, and then for what follows.
const FOUND_SILENT: Duration = Duration::from_secs(90);
const AFTER_KILL: Duration = Duration::from_secs(10);
const KILL_ASKED: &str = "init: rp1 went silent, kill asked";
const NOT_ENDED: &str = "init: rp1 has not ended, not restarted until it does";
const ENDED: &str = "init: rp1 ended ";
const STOPPED: &str = "init: stopped in ";
/// The stop of the whole system takes at most 30 s, and a little more on a busy host.
const STOPS: Duration = Duration::from_secs(60);
const STARTS: &str = "rp1: service starts";

/// A driver held for ever: init asks for its end, says that it has not ended, and starts
/// nothing in its place.
fn end_never_comes(case: &Case, build_only: bool) -> Result<(), String> {
    let Some(mut run) = start(case, Variant::HoldCpuProbe, 2, build_only)? else {
        return Ok(());
    };
    let asked = run.expect_line(KILL_ASKED, |l| l.contains(KILL_ASKED), FOUND_SILENT);
    let told = run.expect_line(NOT_ENDED, |l| l.contains(NOT_ENDED), AFTER_KILL);
    let again = run.expect_line(STARTS, |l| l.contains(STARTS), AFTER_KILL);
    let lines = run.stop().lines;
    asked?;
    told?;
    let at = lines
        .iter()
        .position(|l| l.contains(KILL_ASKED))
        .unwrap_or(0);
    if again.is_ok() || lines[at..].iter().any(|l| l.contains(ENDED)) {
        return Err("the held driver ended or started again".into());
    }
    println!("cpu-held: init said that the held driver had not ended, and left it so");
    Ok(())
}

/// A driver that only stops beating, on a CPU that init is not on: it ends after its kill and
/// starts again.
fn end_comes(case: &Case, build_only: bool) -> Result<(), String> {
    let Some(mut run) = start(case, Variant::HoldCpuProbe, 2, build_only)? else {
        return Ok(());
    };
    let asked = run.expect_line(KILL_ASKED, |l| l.contains(KILL_ASKED), FOUND_SILENT);
    let ended = run.expect_line(ENDED, |l| l.contains(ENDED), AFTER_KILL);
    let again = run.expect_line(STARTS, |l| l.contains(STARTS), AFTER_KILL);
    let lines = run.stop().lines;
    asked?;
    ended?;
    again?;
    let line = lines.iter().find(|l| l.contains(ENDED));
    println!(
        "cpu-held: the silent driver was started again; {}",
        line.map_or("", String::as_str)
    );
    Ok(())
}

/// A stop of the system that begins while a killed service is not yet torn down ends: with a
/// driver that ends after its kill, and with one held for ever.
fn stop_ends(case: &Case, build_only: bool) -> Result<(), String> {
    let Some(mut run) = start(case, Variant::HoldCpuProbe, 2, build_only)? else {
        return Ok(());
    };
    let asked = run.expect_line(KILL_ASKED, |l| l.contains(KILL_ASKED), FOUND_SILENT);
    let stopped = run.expect_line(STOPPED, |l| l.contains(STOPPED), STOPS);
    let lines = run.stop().lines;
    asked?;
    stopped?;
    let line = lines.iter().find(|l| l.contains(STOPPED));
    println!(
        "cpu-held: the stop over a killed driver ended; {}",
        line.map_or("", String::as_str)
    );
    Ok(())
}

fn start(
    case: &Case,
    kernel: Variant,
    cpus: usize,
    build_only: bool,
) -> Result<Option<qemu::Run>, String> {
    let mut programs = pi5::rp1_service_programs(case.init, case.rp1);
    for p in &mut programs {
        if p.1 == "wdog" {
            p.3 = &["feed-counter"];
        }
    }
    let programs: &'static [ImageProgram] = Box::leak(programs.into_boxed_slice());
    let image = build_boot_image(IMAGES[case.image], programs, BOOT_PROFILE)?;
    let kernel = build(kernel)?;
    if build_only {
        return Ok(None);
    }
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(["-smp", &cpus.to_string()]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    run.expect_line("the first banner", qemu::is_banner, Duration::from_secs(60))?;
    // The held CPU takes the wake of the console's driver with it. The healthy row keeps the
    // check.
    if case.image != NONE_HELD.image {
        run.expect_lost_wakes();
    }
    Ok(Some(run))
}

fn fed(lines: &[String]) -> usize {
    lines.iter().filter(|l| l.contains(FED)).count()
}

/// The machine resets, and with `named` the watchdog names these CPUs first.
fn resets(
    case: &Case,
    kernel: Variant,
    cpus: usize,
    named: Option<&str>,
    build_only: bool,
) -> Result<(), String> {
    let Some(mut run) = start(case, kernel, cpus, build_only)? else {
        return Ok(());
    };
    let began = Instant::now();
    let reset = run.expect_line("a second banner", qemu::is_banner, WATCHED);
    let outcome = run.stop();
    let lines = outcome.lines;
    let report = lines.iter().find(|l| l.contains(SILENT));
    let held = lines.iter().any(|l| l.contains(HELD));
    reset.map_err(|e| match held {
        true => format!("{NO_RESET} with {cpus} CPUs: {e}"),
        false => format!("the CPU was never held with {cpus} CPUs: {e}"),
    })?;
    if let Some(named) = named {
        let wanted = format!("{SILENT}{named}");
        if !report.is_some_and(|l| l.contains(&wanted)) {
            return Err(format!("the report did not say {wanted:?}: {report:?}"));
        }
    }
    println!(
        "cpu-held: {}: {cpus} CPUs reset after {:.0} s; {}",
        IMAGES[case.image],
        began.elapsed().as_secs_f64(),
        report.map_or("no report of silent CPUs", |l| l.as_str())
    );
    Ok(())
}

/// The machine goes on: no second banner, no report, and the feeds come to the end.
fn healthy(kernel: Variant, build_only: bool) -> Result<(), String> {
    let Some(mut run) = start(&NONE_HELD, kernel, 4, build_only)? else {
        return Ok(());
    };
    let reset = run.expect_line("a second banner", qemu::is_banner, HEALTHY);
    let lines = run.stop().lines;
    let report = lines.iter().find(|l| l.contains(SILENT));
    if reset.is_ok() || report.is_some() {
        return Err(format!("the healthy machine was reset: {report:?}"));
    }
    // A feed every 250 ms.
    if fed(&lines) < 100 {
        return Err(format!("the power service fed {} times only", fed(&lines)));
    }
    println!("cpu-held: the healthy machine with idle CPUs ran {HEALTHY:?} with no reset");
    Ok(())
}

/// The CPU is held with `OBJ` taken: the other CPUs queue behind it, and no reset of the
/// kernel's watchdog comes. The feeds are counted by their lines on the console, which the
/// hang silences too: this row does not prove that the power service stopped feeding. The run
/// on the board does (the firmware's watchdog ends it).
fn holds_obj(build_only: bool) -> Result<(), String> {
    let Some(mut run) = start(&OBJ, Variant::HoldCpuProbe, 2, build_only)? else {
        return Ok(());
    };
    let taken = run.expect_line(HOLDING, |l| l.contains(HOLDING), WATCHED);
    // The wait ends at a reset if the kernel's watchdog still gets a look in.
    let _ = run.expect_line("a second banner", qemu::is_banner, AFTER_OBJ);
    let lines = run.stop().lines;
    taken?;
    let at = lines
        .iter()
        .position(|l| l.contains(HOLDING))
        .ok_or("the line of the hang is gone")?;
    let end = lines[at..]
        .iter()
        .position(|l| qemu::is_banner(l))
        .map_or(lines.len(), |n| at + n);
    let after = fed(&lines[at..end]);
    if after > IN_FLIGHT {
        return Err(format!("the power service fed {after} times with OBJ held"));
    }
    println!("cpu-held: with OBJ held the power service fed {after} more times");
    Ok(())
}

/// The PSCI call never returns: the report comes and no reset follows. The feeds are counted
/// by their lines, which stop with the console after the report: this row does not prove that
/// the power service stopped feeding. The run on the board does.
fn reset_call_stuck(build_only: bool) -> Result<(), String> {
    let Some(mut run) = start(&DRIVER, Variant::HoldCpuPsciHangs, 2, build_only)? else {
        return Ok(());
    };
    let told = run.expect_line(SILENT, |l| l.contains(SILENT), WATCHED);
    let reset = run.expect_line("a second banner", qemu::is_banner, AFTER_OBJ);
    let lines = run.stop().lines;
    told?;
    if reset.is_ok() {
        return Err("the machine reset with a PSCI call that never returns".into());
    }
    let at = lines
        .iter()
        .position(|l| l.contains(SILENT))
        .ok_or("the report is gone")?;
    let after = fed(&lines[at..]);
    if after > IN_FLIGHT {
        return Err(format!(
            "the power service fed {after} times after the report"
        ));
    }
    println!("cpu-held: with a stuck PSCI call the power service fed {after} more times");
    Ok(())
}

/// With the 10 s period of these rows a feed comes every 2 s, and a virtual CPU that the
/// host holds back for about 4 s is taken as held: on a busy host look for `silent CPUs`
/// first.
pub fn probes(build_only: bool) -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let held = Variant::HoldCpuProbe;
    resets(&DRIVER, held, 2, Some(" 1 (mask 0x2)"), build_only)?;
    resets(&DRIVER, held, 4, Some(" 1 (mask 0x2)"), build_only)?;
    resets(&WORKER, held, 2, None, build_only)?;
    resets(&SHARED, held, 2, None, build_only)?;
    resets(&TWO, held, 4, Some(" 1 2 (mask 0x6)"), build_only)?;
    holds_obj(build_only)?;
    healthy(held, build_only)?;
    end_never_comes(&END_HELD, build_only)?;
    end_comes(&END_MUTE, build_only)?;
    stop_ends(&STOP_MUTE, build_only)?;
    stop_ends(&STOP_HELD, build_only)
}

/// The probes of the breaks: each row has to fail on the kernel with its break.
pub fn breaks(build_only: bool) -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let caught = |what: &str, reason: &str, result: Result<(), String>| match result {
        Err(e) if e.contains(reason) => {
            println!("cpu-held breaks: {what} is caught ({e})");
            Ok(())
        }
        Err(e) => Err(format!("cpu-held breaks: {what} failed another way: {e}")),
        Ok(()) if build_only => Ok(()),
        Ok(()) => Err(format!("cpu-held breaks: {what} is not caught")),
    };
    caught(
        "break-watchdog-no-progress",
        NO_RESET,
        resets(&DRIVER, Variant::HoldCpuNoProgress, 2, None, build_only),
    )?;
    caught(
        "break-watchdog-no-ask",
        SILENT,
        healthy(Variant::HoldCpuNoAsk, build_only),
    )?;
    caught(
        "break-end-not-awaited with a held driver",
        NOT_ENDED,
        end_never_comes(&END_HELD_BROKEN, build_only),
    )?;
    caught(
        "break-end-not-awaited with a silent driver",
        ENDED,
        end_comes(&END_MUTE_BROKEN, build_only),
    )?;
    caught(
        "break-stop-keeps-pause",
        STOPPED,
        stop_ends(&STOP_MUTE_BROKEN, build_only),
    )?;
    caught(
        "break-stop-awaits-held",
        STOPPED,
        stop_ends(&STOP_HELD_BROKEN, build_only),
    )?;
    reset_call_stuck(build_only)
}

/// The seconds after which the power service of the board's images stops feeding the
/// hardware watchdog: the end of a run whose kernel watchdog failed.
const BOARD_LIMIT: u32 = 120;

/// `cargo xtask cpu-held board DIR`: the files of the boots of the Raspberry Pi 5 in `DIR`,
/// one kernel and one boot image for three runs, told apart by the command line: the driver
/// on CPU 1 held (`stafeto-cmdline.txt`), held with `OBJ` taken (`-obj`), and held with a
/// reset call that never returns (`-psci`). The services are those of the row of the driver,
/// with the board's own table and watchdogs: no short period and no stand for the hardware.
fn board(out: &Path) -> Result<(), String> {
    pi5::set_limit(BOARD_LIMIT)?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let programs = pi5::rp1_service_programs(
        &["table-pi5", "pi5-rp1-phy", "probe-rp1-cpu1", "watchdog"],
        &["probe-stay", "probe-hold-cpu", "no-cycle"],
    );
    let programs: &'static [ImageProgram] = Box::leak(programs.into_boxed_slice());
    let initrd = build_boot_image(IMAGES[6], programs, BOOT_PROFILE)?;
    let kernel = build(Variant::Pi5HoldCpu)?;
    let words = [("obj", "stafeto.hold=obj"), ("psci", "stafeto.hold=psci")];
    pi5::write_boot_files(out, &kernel.image, &initrd, &words)?;
    println!("cpu-held: board files in {}", out.display());
    Ok(())
}

pub fn command(args: &[String]) -> Result<(), String> {
    if let [word, out] = args
        && word == "board"
    {
        return board(Path::new(out));
    }
    let build_only = args.first().is_some_and(|a| a == "build");
    match &args[usize::from(build_only)..] {
        [] => probes(build_only),
        [which] if which == "breaks" => breaks(build_only),
        _ => Err("cpu-held: [build] [breaks] | board DIR".into()),
    }
}
