// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the flood of a user (`cargo xtask user-flood`, stafeto#1825): what an ordinary
//! user's threads on CPUs 1 to 3 take from CPU 0 when they send requests to the process service,
//! the clock service and the entropy service without a pause. The image is the shell of the
//! Raspberry Pi 5 on four CPUs of QEMU (and on HVF where the machine has it), with a program
//! that gives up root and floods (tests/user-flood) and a thread at 40 on CPU 0 that counts its
//! share of each 100 ms (tests/svc, role `V`). The power service stands with a counter in the
//! place of the watchdog, and the longest time between two of its feeds is read in each phase.
//!
//! The verdict judges the harness, the figures being what the probe is for, and one bound of
//! init: the programs of the image are honest, so none passes its allowance of requests to init
//! (stafeto#1633). A last boot with an allowance of 4 (`break-init-allowance-four`) must pass it.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, ImageProgram, POSIX_STACK_SIZE, SVC_STACK_SIZE, Variant, build, build_boot_image,
    hvf_host, probe_kernel, qemu,
};

/// The boot image of the probe; its files are those of the board's shell image (rootfs.rs).
const IMAGE: &str = "boot-user-flood.img";
const BREAK_IMAGE: &str = "boot-user-flood-allowance.img";
const TIMER_IMAGE: &str = "boot-user-flood-timer.img";
const UNBOUND_IMAGES: [&str; 3] = [
    "boot-user-flood-posix-unbound.img",
    "boot-user-flood-clock-unbound.img",
    "boot-user-flood-entropy-unbound.img",
];
const FREE_IMAGE: &str = "boot-user-flood-record-free.img";
const CLEANUP_IMAGE: &str = "boot-user-flood-cleanup-level.img";
/// The boot images of the probe, which get the files of the board's shell image.
pub const IMAGES: [&str; 8] = [
    IMAGE,
    BREAK_IMAGE,
    TIMER_IMAGE,
    UNBOUND_IMAGES[0],
    UNBOUND_IMAGES[1],
    UNBOUND_IMAGES[2],
    FREE_IMAGE,
    CLEANUP_IMAGE,
];
const TIMEOUT: Duration = Duration::from_secs(400);
const OVER: &str = "user-flood: victim done";
const CPUS: usize = 4;
/// The share of the victim in the quiet phase at least, per mille.
const QUIET_MIN: u64 = 300;
/// The share of the victim in every phase at least, per mille: half of CPU 0.
const SHARE_MIN: u64 = 500;
/// The longest time between two feeds of the power service in any phase, in ms.
const FEED_GAP_MAX: u64 = 500;
/// The services whose budgets the probe holds: each says it took its own.
const BUDGETED: [&str; 3] = ["posix", "clock", "entropy"];
/// The phases of the short run of the breaks (tests/user-flood, `short`).
const SHORT_PHASES: [&str; 6] = [
    "quiet",
    "posix-4",
    "clock-4",
    "entropy-4",
    "close-ramfs-4",
    "notify-4",
];
const PHASES: [&str; 25] = [
    "quiet",
    "spin-1",
    "posix-1",
    "clock-1",
    "entropy-1",
    "spin-4",
    "posix-4",
    "clock-4",
    "entropy-4",
    "ramfs-4",
    "pipe-4",
    "tty-4",
    "make-4",
    "close-clock-1",
    "close-clock-4",
    "close-posix-4",
    "close-entropy-4",
    "close-ramfs-4",
    "close-pipe-4",
    "close-tty-4",
    "load-fail-4",
    "notify-4",
    "all-4",
    "interrupt-4",
    "posix-20s",
];

fn programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = crate::pi5::programs().to_vec();
        programs[0].3 = &["table-pi5", "pi5-qemu", "pi5-user-flood"];
        for p in &mut programs {
            if p.1 == "wdog" {
                p.3 = &["feed-counter"];
            }
        }
        programs.push(("svc", "test-svc", SVC_STACK_SIZE, &[]));
        programs.push(("user-flood", "user-flood", POSIX_STACK_SIZE, &[]));
        programs
    })
}

/// The figures of one phase.
#[derive(Debug, PartialEq, Eq)]
struct Phase {
    name: String,
    /// The share of CPU 0 the victim got, per mille of the time it asked for.
    share: u64,
    answered: u64,
    failed: u64,
    /// The honest client's requests, their median and longest round trip in us.
    honest: [u64; 3],
    /// The latest expiry of the root timer said in the phase, in us.
    late: u64,
    /// The longest time between two feeds that overlaps the phase, in ms.
    feed_gap: u64,
}

fn number(word: &str) -> Option<u64> {
    word.parse().ok()
}

/// The phases that pass a bound of the flood, each with its figures.
fn past(phases: &[Phase]) -> Vec<(&str, String)> {
    phases
        .iter()
        .filter(|p| p.share < SHARE_MIN || p.feed_gap > FEED_GAP_MAX)
        .map(|p| {
            let said = format!(
                "{}: the thread at 40 got {} per mille of CPU 0 (at least {SHARE_MIN}), \
                 feeds {} ms apart (at most {FEED_GAP_MAX})",
                p.name, p.share, p.feed_gap
            );
            (p.name.as_str(), said)
        })
        .collect()
}

fn figures(lines: &[String], names: &[&str]) -> Result<Vec<Phase>, String> {
    let mut slots = Vec::new();
    let mut feeds = Vec::new();
    for line in lines {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words[..] {
            ["user-flood:", "slots", at, ref shares @ ..] => {
                if let Some(at) = number(at) {
                    let shares = shares.iter().filter_map(|s| number(s));
                    slots.extend(shares.enumerate().map(|(i, s)| (at + 100 * i as u64, s)));
                }
            }
            ["power:", "fed", _, "at", at, "ms"] => feeds.extend(number(at)),
            _ => {}
        }
    }
    let mut phases = Vec::new();
    for &name in names {
        let start = format!("user-flood: phase {name} from ");
        let rest = lines
            .iter()
            .find_map(|l| l.split_once(&start).map(|(_, r)| r))
            .ok_or_else(|| format!("no line of the phase {name}"))?;
        let words: Vec<&str> = rest.split_whitespace().collect();
        let [
            from,
            "to",
            to,
            "answered",
            answered,
            "failed",
            failed,
            "honest",
            trips,
            "median",
            median,
            "max",
            max,
        ] = words[..]
        else {
            return Err(format!("a line of a phase of another form: {rest:?}"));
        };
        let [
            Some(from),
            Some(to),
            Some(answered),
            Some(failed),
            Some(trips),
            Some(median),
            Some(max),
        ] = [from, to, answered, failed, trips, median, max].map(number)
        else {
            return Err(format!("a line of a phase with no numbers: {rest:?}"));
        };
        let inside: Vec<u64> = slots
            .iter()
            .filter(|(at, _)| *at >= from && at + 100 <= to)
            .map(|&(_, share)| share)
            .collect();
        // All but two of the slots of the phase lie whole in it.
        if (inside.len() as u64) < (to - from) / 100 - 2 {
            return Err(format!("{name}: {} slots of the victim", inside.len()));
        }
        let feed_gap = feeds
            .windows(2)
            .filter(|w| w[0] < to && w[1] > from)
            .map(|w| w[1] - w[0])
            .max()
            .ok_or_else(|| format!("{name}: no feed of the power service around it"))?;
        phases.push(Phase {
            name: name.to_owned(),
            share: inside.iter().sum::<u64>() / inside.len() as u64,
            answered,
            failed,
            honest: [trips, median, max],
            late: latest(lines, from, to),
            feed_gap,
        });
    }
    for p in &phases {
        let floods = !p.name.starts_with("spin") && p.name != "quiet";
        if floods && p.answered == 0 {
            return Err(format!("{}: no request was answered", p.name));
        }
    }
    let quiet = phases[0].share;
    if quiet < QUIET_MIN {
        return Err(format!(
            "{}the victim got {quiet} per mille of CPU 0 with no sender",
            crate::ci::TIMING_MARK
        ));
    }
    Ok(phases)
}

pub fn run(_: &[String]) -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::bash_build()?;
    let image = build_boot_image(IMAGE, programs(), BOOT_PROFILE)?;
    let kernel = probe_kernel(programs())?;
    let mut machines = vec![&qemu::VIRT_V3];
    match hvf_host() {
        Ok(()) => machines.push(&qemu::HVF_V3),
        Err(why) => println!("user-flood: HVF skipped: {why}"),
    }
    // The bounds are judged once both machines have printed their tables.
    let mut failures = Vec::new();
    for m in machines {
        let outcome = qemu::on_cpus(CPUS, || {
            let mut cmd = qemu::command(m, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            qemu::run_until(cmd, TIMEOUT, Some(OVER))
        })?;
        for l in outcome.lines.iter().filter(|l| {
            (l.contains("user-flood:") || l.starts_with("init: "))
                && !l.contains("user-flood: slots")
                && !l.contains("user-flood: timer at")
        }) {
            println!("  {l}");
        }
        crate::ping_flood::within_allowance(&outcome.lines)
            .map_err(|e| format!("user-flood on {}: {e}", m.name))?;
        for service in BUDGETED {
            let said = format!("{service}: serve runs under its budget");
            if !outcome.lines.iter().any(|l| l.contains(&said)) {
                return Err(format!("user-flood on {}: no line {said:?}", m.name));
            }
        }
        let phases = figures(&outcome.lines, &PHASES)
            .map_err(|e| format!("user-flood on {}: {e}", m.name))?;
        for p in &phases {
            println!(
                "user-flood on {}: {:<15} at 40 {:>4} of 1000, feeds {:>5} ms, done {:>7} \
                 failed {:>6}, honest {:>4} median {:>6} us max {:>8} us, timer late {:>8} us",
                m.name,
                p.name,
                p.share,
                p.feed_gap,
                p.answered,
                p.failed,
                p.honest[0],
                p.honest[1],
                p.honest[2],
                p.late
            );
        }
        let past: Vec<String> = past(&phases).into_iter().map(|(_, said)| said).collect();
        if !past.is_empty() {
            failures.push(format!("user-flood on {}: {}", m.name, past.join("; ")));
        }
    }
    if !failures.is_empty() {
        return Err(format!("{}{}", crate::ci::TIMING_MARK, failures.join("; ")));
    }
    timer_boots()?;
    allowance_break()
}

/// The programs of the short run of a break: the probe's own with its few phases, `features`
/// added to `program`.
fn broken(program: &str, features: &[&'static str]) -> &'static [ImageProgram] {
    let mut programs = programs().to_vec();
    for p in &mut programs {
        let mut own = p.3.to_vec();
        match p.1 {
            "user-flood" => own.push("short"),
            "test-svc" => own.push("short-victim"),
            _ => {}
        }
        if p.1 == program {
            own.extend_from_slice(features);
        }
        // A record's `free` level holds a service with no budget at 32 by itself, so the
        // breaks that unbind one pass no `free` either.
        if p.1 == "init" && features == ["break-budget-unbound"] {
            own.push("break-record-free");
        }
        p.3 = own.leak();
    }
    programs.leak()
}

/// `cargo xtask user-flood breaks`: under each deliberate break the phase that judges it must
/// pass a bound. QEMU's TCG alone.
pub fn breaks() -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::bash_build()?;
    let unbound: &[&str] = &["break-budget-unbound"];
    let breaks = [
        (
            UNBOUND_IMAGES[0],
            "posix-process-service",
            unbound,
            None,
            "posix-4",
        ),
        (
            UNBOUND_IMAGES[1],
            "posix-clock-service",
            unbound,
            None,
            "clock-4",
        ),
        (UNBOUND_IMAGES[2], "entropy", unbound, None, "entropy-4"),
        (FREE_IMAGE, "init", &["break-record-free"], None, "notify-4"),
        (
            CLEANUP_IMAGE,
            "",
            &[],
            Some(Variant::CleanupBudgetLevel),
            "close-ramfs-4",
        ),
    ];
    for (name, program, features, variant, phase) in breaks {
        let programs = broken(program, features);
        let image = build_boot_image(name, programs, BOOT_PROFILE)?;
        let kernel = match variant {
            None => probe_kernel(programs)?,
            Some(other) => build(other)?,
        };
        let outcome = qemu::on_cpus(CPUS, || {
            let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            qemu::run_until(cmd, TIMEOUT, Some(OVER))
        })?;
        let phases = figures(&outcome.lines, &SHORT_PHASES)
            .map_err(|e| format!("user-flood {name}: {e}"))?;
        match past(&phases).into_iter().find(|(p, _)| *p == phase) {
            Some((_, said)) => println!("user-flood: {name} failed as it must: {said}"),
            None => {
                return Err(format!(
                    "user-flood: {name}: the phase {phase} kept its bounds under the break"
                ));
            }
        }
    }
    Ok(())
}

/// The lateness of the root program's timer of 10 ms in each phase, from a boot with no thread
/// at 40 on CPU 0: that thread keeps the signal of an expiry waiting while it spins.
fn timer_boots() -> Result<(), String> {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let programs = LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0].3 = &["table-pi5", "pi5-qemu", "pi5-user-timer"];
        programs
    });
    let image = build_boot_image(TIMER_IMAGE, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut machines = vec![&qemu::VIRT_V3];
    if hvf_host().is_ok() {
        machines.push(&qemu::HVF_V3);
    }
    for m in machines {
        let outcome = qemu::on_cpus(CPUS, || {
            let mut cmd = qemu::command(m, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            qemu::run_until(cmd, TIMEOUT, Some("user-flood: over"))
        })?;
        for name in PHASES {
            let start = format!("user-flood: phase {name} from ");
            let Some(rest) = outcome
                .lines
                .iter()
                .find_map(|l| l.split_once(&start).map(|(_, r)| r))
            else {
                return Err(format!("user-flood timer: no line of the phase {name}"));
            };
            let words: Vec<&str> = rest.split_whitespace().collect();
            let (Some(from), Some(to)) = (
                words.first().and_then(|w| number(w)),
                words.get(2).and_then(|w| number(w)),
            ) else {
                return Err(format!(
                    "user-flood timer: a line of another form: {rest:?}"
                ));
            };
            println!(
                "user-flood timer on {}: {name:<15} late {:>8} us: {rest}",
                m.name,
                latest(&outcome.lines, from, to)
            );
        }
    }
    Ok(())
}

/// The latest expiry the timer said in a phase from `from` to `to`, in us.
fn latest(lines: &[String], from: u64, to: u64) -> u64 {
    lines
        .iter()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                ["user-flood:", "timer", "at", at, "late", us] => number(at).zip(number(us)),
                _ => None,
            }
        })
        .filter(|&(at, _)| at > from && at <= to + 200)
        .map(|(_, us)| us)
        .max()
        .unwrap_or(0)
}

/// The image of the probe with an allowance of 4 requests, which its POSIX programs pass.
fn allowance_break() -> Result<(), String> {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let programs = LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0].3 = &[
            "table-pi5",
            "pi5-qemu",
            "pi5-user-flood",
            "break-init-allowance-four",
        ];
        programs
    });
    let image = build_boot_image(BREAK_IMAGE, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(CPUS, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        // The programs pass the allowance at their start.
        qemu::run_until(cmd, TIMEOUT, Some("requests past its allowance wait"))
    })?;
    match crate::ping_flood::within_allowance(&outcome.lines) {
        Err(e) => {
            println!("user-flood: {BREAK_IMAGE} failed as it must: {e}");
            Ok(())
        }
        Ok(()) => Err(format!(
            "user-flood: {BREAK_IMAGE}: no record passed an allowance of 4 requests"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(quiet: u64, answered: u64) -> Vec<String> {
        let mut lines = Vec::new();
        for (i, name) in PHASES.iter().enumerate() {
            let from = 1000 + 3000 * i as u64;
            lines.push(format!(
                "user-flood: phase {name} from {from} to {} answered {answered} failed 0 honest 2 median 3 max 4",
                from + 2000
            ));
            for slot in 0..20 {
                lines.push(format!("user-flood: slots {} {quiet}", from + 100 * slot));
            }
        }
        lines.push("user-flood: timer at 4100 late 9".to_owned());
        for feed in 0..320 {
            lines.push(format!("power: fed {feed} at {} ms", 250 * feed));
        }
        lines
    }

    #[test]
    fn the_figures_are_read() {
        let phases = figures(&lines(990, 7), &PHASES).unwrap();
        assert_eq!(phases.len(), 25);
        assert_eq!(
            phases[1],
            Phase {
                name: "spin-1".to_owned(),
                share: 990,
                answered: 7,
                failed: 0,
                honest: [2, 3, 4],
                late: 9,
                feed_gap: 250
            }
        );
    }

    #[test]
    fn a_run_that_shows_nothing_fails() {
        assert!(figures(&lines(990, 0), &PHASES).is_err());
        let busy = figures(&lines(100, 7), &PHASES).unwrap_err();
        assert!(busy.starts_with(crate::ci::TIMING_MARK), "{busy}");
        let mut short = lines(990, 7);
        short.retain(|l| !l.starts_with("user-flood: slot"));
        // Lines of the log that the kernel dropped leave a phase with too few slots.
        assert!(figures(&short, &PHASES).is_err());
        let mut hungry = lines(990, 7);
        hungry.retain(|l| !l.starts_with("power: fed"));
        assert!(figures(&hungry, &PHASES).is_err());
    }

    #[test]
    fn a_phase_past_a_bound_is_named() {
        let phases = figures(&lines(990, 7), &PHASES).unwrap();
        assert!(past(&phases).is_empty());
        let mut low = figures(&lines(990, 7), &PHASES).unwrap();
        low[6].share = SHARE_MIN - 1;
        low[7].feed_gap = FEED_GAP_MAX + 1;
        low[8].share = SHARE_MIN;
        low[8].feed_gap = FEED_GAP_MAX;
        let named: Vec<&str> = past(&low).iter().map(|&(name, _)| name).collect();
        assert_eq!(named, ["posix-4", "clock-4"]);
    }
}
