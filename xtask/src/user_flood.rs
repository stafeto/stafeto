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
//! The verdict: each phase with a flood keeps a share of CPU 0 and a gap between feeds that are
//! close to those of its control, the phase with spinning threads in the place of the senders
//! (on HVF, half of CPU 0 and 500 ms as well). A run whose control got less than half of CPU 0 is
//! invalid for the host's reasons and runs again. One bound of init holds too: the programs of
//! the image are honest, so none passes its allowance of requests to init (stafeto#1633). A last
//! boot with an allowance of 4 (`break-init-allowance-four`) must pass it.

use std::time::Duration;

use crate::ci::{HOST_MARK, TIMING_MARK};
use crate::{
    BOOT_PROFILE, ImageProgram, POSIX_STACK_SIZE, SVC_STACK_SIZE, Variant, build, build_boot_image,
    hvf_host, probe_kernel, qemu,
};

/// The boot image of the probe; its files are those of the board's shell image (rootfs.rs).
const IMAGE: &str = "boot-user-flood.img";
const BREAK_IMAGE: &str = "boot-user-flood-allowance.img";
const TIMER_IMAGE: &str = "boot-user-flood-timer.img";
const UNBOUND_IMAGE: &str = "boot-user-flood-unbound.img";
const CLEANUP_IMAGE: &str = "boot-user-flood-cleanup-level.img";
const HUNG_IMAGE: &str = "boot-user-flood-hung.img";
/// The boot images of the probe, which get the files of the board's shell image.
pub const IMAGES: [&str; 6] = [
    IMAGE,
    BREAK_IMAGE,
    TIMER_IMAGE,
    UNBOUND_IMAGE,
    CLEANUP_IMAGE,
    HUNG_IMAGE,
];
const TIMEOUT: Duration = Duration::from_secs(400);
const OVER: &str = "user-flood: victim done";
const CPUS: usize = 4;
/// The share of the victim in a control phase at least, per mille: below it the host gave the
/// emulator too little, and the run says nothing.
const CONTROL_MIN: u64 = 500;
/// The share of a phase with a flood at least, in per cent of the share of its control; the gap
/// between feeds may grow by the inverse factor.
const OF_CONTROL: u64 = 60;
/// On HVF, whose CPUs run for real, the share of each phase at least, per mille, and the longest
/// time between two feeds, in ms.
const HVF_SHARE_MIN: u64 = 500;
const HVF_FEED_GAP_MAX: u64 = 500;
/// The share of a phase that a deliberate break must bring the victim down to, per mille.
const BROKEN_MAX: u64 = 100;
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
    /// The requests of the honest clients of CPU 0 and CPU 1, their median and longest round
    /// trip in us.
    honest: [[u64; 3]; 2],
    /// The latest expiry of the root timers of CPU 0 and CPU 1 said in the phase, in us.
    late: [u64; 2],
    /// The longest time between two feeds that overlaps the phase, in ms.
    feed_gap: u64,
}

fn number(word: &str) -> Option<u64> {
    word.parse().ok()
}

/// The control of a phase: spinning threads in the number of the senders.
fn control(phase: &str) -> &'static str {
    if phase.ends_with("-1") {
        "spin-1"
    } else {
        "spin-4"
    }
}

fn is_control(phase: &str) -> bool {
    phase == "quiet" || phase.starts_with("spin")
}

/// The phases that pass a bound of the flood, each with its figures; `hvf` adds the absolute
/// bounds.
fn past(phases: &[Phase], hvf: bool) -> Result<Vec<(&str, String)>, String> {
    let mut named = Vec::new();
    for p in phases.iter().filter(|p| !is_control(&p.name)) {
        let of = control(&p.name);
        let c = phases
            .iter()
            .find(|c| c.name == of)
            .ok_or_else(|| format!("{}: no control {of}", p.name))?;
        let low = p.share * 100 < c.share * OF_CONTROL || (hvf && p.share < HVF_SHARE_MIN);
        let hungry =
            p.feed_gap * OF_CONTROL > c.feed_gap * 100 || (hvf && p.feed_gap > HVF_FEED_GAP_MAX);
        if low || hungry {
            let said = format!(
                "{}: the thread at 40 got {} per mille of CPU 0 ({} in {of}), feeds {} ms apart \
                 ({} ms in {of})",
                p.name, p.share, c.share, p.feed_gap, c.feed_gap
            );
            named.push((p.name.as_str(), said));
        }
    }
    Ok(named)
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
            "honest0",
            trips0,
            median0,
            max0,
            "honest1",
            trips1,
            median1,
            max1,
        ] = words[..]
        else {
            return Err(format!("a line of a phase of another form: {rest:?}"));
        };
        let numbers = [
            from, to, answered, failed, trips0, median0, max0, trips1, median1, max1,
        ]
        .map(number);
        let [
            Some(from),
            Some(to),
            Some(answered),
            Some(failed),
            Some(trips0),
            Some(median0),
            Some(max0),
            Some(trips1),
            Some(median1),
            Some(max1),
        ] = numbers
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
            honest: [[trips0, median0, max0], [trips1, median1, max1]],
            late: [0, 1].map(|cpu| latest(lines, cpu, from, to)),
            feed_gap,
        });
    }
    for p in &phases {
        let floods = !p.name.starts_with("spin") && p.name != "quiet";
        if floods && p.answered == 0 {
            return Err(format!("{}: no request was answered", p.name));
        }
    }
    for p in phases.iter().filter(|p| is_control(&p.name)) {
        if p.share < CONTROL_MIN {
            return Err(format!(
                "{TIMING_MARK}{HOST_MARK}invalid run: the victim got {} per mille of CPU 0 in \
                 the control {} (at least {CONTROL_MIN})",
                p.share, p.name
            ));
        }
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
                && !(l.starts_with("user-flood: timer ") && l.contains(" late "))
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
                 failed {:>6}, honest CPU0 {:>4} median {:>6} us max {:>8} us, CPU1 {:>4} median \
                 {:>6} us max {:>8} us, timer late CPU0 {:>8} us CPU1 {:>8} us",
                m.name,
                p.name,
                p.share,
                p.feed_gap,
                p.answered,
                p.failed,
                p.honest[0][0],
                p.honest[0][1],
                p.honest[0][2],
                p.honest[1][0],
                p.honest[1][1],
                p.honest[1][2],
                p.late[0],
                p.late[1]
            );
        }
        let past: Vec<String> = past(&phases, m.name == qemu::HVF_V3.name)
            .map_err(|e| format!("user-flood on {}: {e}", m.name))?
            .into_iter()
            .map(|(_, said)| said)
            .collect();
        if !past.is_empty() {
            failures.push(format!("user-flood on {}: {}", m.name, past.join("; ")));
        }
    }
    if !failures.is_empty() {
        return Err(format!("{TIMING_MARK}{}", failures.join("; ")));
    }
    timer_boots()?;
    hung_boot()?;
    allowance_break()
}

/// A boot of the breaks: its image, the features its programs add, the kernel when it is not
/// the probe's own, and the phases that judge it.
struct Boot<'a> {
    image: &'static str,
    features: &'a [(&'a str, &'a [&'static str])],
    variant: Option<Variant>,
    judged: &'a [&'a str],
}

/// The programs of the short run of a break: the probe's own with its few phases, each of
/// `breaks` adding its features to a program.
fn broken(breaks: &[(&str, &[&'static str])]) -> &'static [ImageProgram] {
    let mut programs = programs().to_vec();
    for p in &mut programs {
        let mut own = p.3.to_vec();
        match p.1 {
            "user-flood" => own.push("short"),
            "test-svc" => own.push("short-victim"),
            _ => {}
        }
        for (program, features) in breaks {
            if p.1 == *program {
                own.extend_from_slice(features);
            }
        }
        p.3 = own.leak();
    }
    programs.leak()
}

/// `cargo xtask user-flood breaks`: under the deliberate breaks the phases that judge them must
/// leave the victim a tenth of CPU 0 at most. QEMU's TCG alone, in two boots. A record's `free`
/// level holds a service with no budget at 32 by itself, so the boot that unbinds the three
/// services passes no `free` either.
pub fn breaks() -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::bash_build()?;
    let unbound: &[&str] = &["break-budget-unbound"];
    let services = [
        ("posix-process-service", unbound),
        ("posix-clock-service", unbound),
        ("entropy", unbound),
        ("init", &["break-record-free"][..]),
    ];
    let boots = [
        Boot {
            image: UNBOUND_IMAGE,
            features: &services,
            variant: None,
            judged: &["posix-4", "clock-4", "entropy-4"],
        },
        Boot {
            image: CLEANUP_IMAGE,
            features: &[],
            variant: Some(Variant::CleanupBudgetLevel),
            judged: &["close-ramfs-4"],
        },
    ];
    for Boot {
        image: name,
        features,
        variant,
        judged,
    } in boots
    {
        let programs = broken(features);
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
        for &phase in judged {
            let p = phases
                .iter()
                .find(|p| p.name == phase)
                .ok_or_else(|| format!("user-flood {name}: no phase {phase}"))?;
            if p.share > BROKEN_MAX {
                return Err(format!(
                    "{TIMING_MARK}user-flood: {name}: the thread at 40 kept {} per mille of \
                     CPU 0 in {phase} under the break (at most {BROKEN_MAX})",
                    p.share
                ));
            }
            println!(
                "user-flood: {name} failed as it must: {phase}: the thread at 40 got {} per \
                 mille of CPU 0",
                p.share
            );
        }
    }
    Ok(())
}

/// The time between two feeds at most after a service hangs, in ms, and the time the feed must
/// reach, in ms of the machine.
const HUNG_FEED_GAP_MAX: u64 = 1000;
const HUNG_FEEDS_TO: u64 = 30_000;

/// The process and clock services hang in a request past 20 s of the machine (`probe-hang`):
/// each runs at 32 once its budget is spent, so the power service goes on feeding, and init's
/// heartbeat finds both silent.
fn hung_boot() -> Result<(), String> {
    let hang: &[&str] = &["probe-hang"];
    let programs = broken(&[
        ("posix-process-service", hang),
        ("posix-clock-service", hang),
    ]);
    let image = build_boot_image(HUNG_IMAGE, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(CPUS, || {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        qemu::run_until(cmd, TIMEOUT, Some(OVER))
    })?;
    hung(&outcome.lines).map_err(|e| format!("user-flood {HUNG_IMAGE}: {e}"))?;
    println!("user-flood: the hung process and clock services are silent and the feed goes on");
    Ok(())
}

fn hung(lines: &[String]) -> Result<(), String> {
    for service in ["posix", "clock"] {
        let start = format!("init: {service} ");
        if !lines
            .iter()
            .any(|l| l.starts_with(&start) && l.contains("silent"))
        {
            return Err(format!("init did not find {service} silent"));
        }
    }
    let feeds: Vec<u64> = lines
        .iter()
        .filter_map(
            |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                ["power:", "fed", _, "at", at, "ms"] => number(at),
                _ => None,
            },
        )
        .collect();
    if feeds.last().is_none_or(|&last| last < HUNG_FEEDS_TO) {
        return Err(format!(
            "{TIMING_MARK}the last feed came at {:?} ms (past {HUNG_FEEDS_TO})",
            feeds.last()
        ));
    }
    let gap = feeds.windows(2).map(|w| w[1] - w[0]).max().unwrap_or(0);
    if gap > HUNG_FEED_GAP_MAX {
        return Err(format!(
            "{TIMING_MARK}feeds {gap} ms apart (at most {HUNG_FEED_GAP_MAX})"
        ));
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
                "user-flood timer on {}: {name:<15} late CPU0 {:>8} us CPU1 {:>8} us: {rest}",
                m.name,
                latest(&outcome.lines, 0, from, to),
                latest(&outcome.lines, 1, from, to)
            );
        }
    }
    Ok(())
}

/// The latest expiry the timer of CPU `cpu` said in a phase from `from` to `to`, in us.
fn latest(lines: &[String], cpu: u64, from: u64, to: u64) -> u64 {
    lines
        .iter()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                ["user-flood:", "timer", of, "at", at, "late", us] if number(of) == Some(cpu) => {
                    number(at).zip(number(us))
                }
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
                "user-flood: phase {name} from {from} to {} answered {answered} failed 0 honest0 2 3 4 honest1 5 6 7",
                from + 2000
            ));
            for slot in 0..20 {
                lines.push(format!("user-flood: slots {} {quiet}", from + 100 * slot));
            }
        }
        lines.push("user-flood: timer 0 at 4100 late 9".to_owned());
        lines.push("user-flood: timer 1 at 4200 late 8".to_owned());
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
                honest: [[2, 3, 4], [5, 6, 7]],
                late: [9, 8],
                feed_gap: 250
            }
        );
    }

    #[test]
    fn a_run_that_shows_nothing_fails() {
        assert!(figures(&lines(990, 0), &PHASES).is_err());
        let busy = figures(&lines(CONTROL_MIN - 1, 7), &PHASES).unwrap_err();
        assert!(
            busy.contains(TIMING_MARK) && busy.contains(HOST_MARK),
            "{busy}"
        );
        let mut short = lines(990, 7);
        short.retain(|l| !l.starts_with("user-flood: slot"));
        // Lines of the log that the kernel dropped leave a phase with too few slots.
        assert!(figures(&short, &PHASES).is_err());
        let mut hungry = lines(990, 7);
        hungry.retain(|l| !l.starts_with("power: fed"));
        assert!(figures(&hungry, &PHASES).is_err());
    }

    #[test]
    fn a_hung_service_must_be_silent_and_the_feed_go_on() {
        let mut lines = vec![
            "init: posix is silent and not restarted: kept, its heartbeat is awaited".to_owned(),
            "init: clock is silent and not restarted: kept, its heartbeat is awaited".to_owned(),
        ];
        for feed in 0..200 {
            lines.push(format!("power: fed {feed} at {} ms", 250 * feed));
        }
        assert!(hung(&lines).is_ok());
        let without = |drop: &str| {
            let kept: Vec<String> = lines
                .iter()
                .filter(|l| !l.contains(drop))
                .cloned()
                .collect();
            hung(&kept)
        };
        assert!(without("init: clock").is_err());
        assert!(without("power: fed 8").is_err());
    }

    fn names(phases: &[Phase], hvf: bool) -> Vec<&str> {
        past(phases, hvf)
            .unwrap()
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    }

    #[test]
    fn a_phase_past_a_bound_is_named() {
        let phases = figures(&lines(990, 7), &PHASES).unwrap();
        assert!(names(&phases, false).is_empty() && names(&phases, true).is_empty());
        let mut low = figures(&lines(990, 7), &PHASES).unwrap();
        // 60 % of the 990 of spin-4 is 594, and 250 ms of its feeds allow 416 ms.
        low[6].share = 593;
        low[7].feed_gap = 417;
        low[8].share = 594;
        low[8].feed_gap = 416;
        assert_eq!(names(&low, false), ["posix-4", "clock-4"]);
        // A -1 phase is judged by spin-1.
        low[1].share = 500;
        low[2].share = 299;
        assert_eq!(names(&low, false), ["posix-1", "posix-4", "clock-4"]);
    }

    #[test]
    fn hvf_adds_the_absolute_bounds() {
        let mut low = figures(&lines(990, 7), &PHASES).unwrap();
        low[5].share = 600;
        low[5].feed_gap = 400;
        low[6].share = HVF_SHARE_MIN - 1;
        low[7].feed_gap = HVF_FEED_GAP_MAX + 1;
        assert!(names(&low, false).is_empty());
        assert_eq!(names(&low, true), ["posix-4", "clock-4"]);
    }
}
