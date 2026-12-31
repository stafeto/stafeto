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
    BOOT_PROFILE, ImageProgram, POSIX_STACK_SIZE, SVC_STACK_SIZE, build_boot_image, hvf_host,
    probe_kernel, qemu,
};

/// The boot image of the probe; its files are those of the board's shell image (rootfs.rs).
const IMAGE: &str = "boot-user-flood.img";
const BREAK_IMAGE: &str = "boot-user-flood-allowance.img";
/// The boot images of the probe, which get the files of the board's shell image.
pub const IMAGES: [&str; 2] = [IMAGE, BREAK_IMAGE];
const TIMEOUT: Duration = Duration::from_secs(400);
const OVER: &str = "user-flood: victim done";
const CPUS: usize = 4;
/// The share of the victim in the quiet phase at least, per mille.
const QUIET_MIN: u64 = 300;
/// The slots of a phase of 2 s that lie whole in it, at least.
const SLOTS_MIN: usize = 18;
const PHASES: [&str; 9] = [
    "quiet",
    "spin-1",
    "posix-1",
    "clock-1",
    "entropy-1",
    "spin-4",
    "posix-4",
    "clock-4",
    "entropy-4",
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
    /// The longest time between two feeds that overlaps the phase, in ms.
    feed_gap: u64,
}

fn number(word: &str) -> Option<u64> {
    word.parse().ok()
}

fn figures(lines: &[String]) -> Result<Vec<Phase>, String> {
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
    for name in PHASES {
        let start = format!("user-flood: phase {name} from ");
        let rest = lines
            .iter()
            .find_map(|l| l.split_once(&start).map(|(_, r)| r))
            .ok_or_else(|| format!("no line of the phase {name}"))?;
        let words: Vec<&str> = rest.split_whitespace().collect();
        let [from, "to", to, "answered", answered, ..] = words[..] else {
            return Err(format!("a line of a phase of another form: {rest:?}"));
        };
        let (Some(from), Some(to), Some(answered)) = (number(from), number(to), number(answered))
        else {
            return Err(format!("a line of a phase with no numbers: {rest:?}"));
        };
        let inside: Vec<u64> = slots
            .iter()
            .filter(|(at, _)| *at >= from && at + 100 <= to)
            .map(|&(_, share)| share)
            .collect();
        if inside.len() < SLOTS_MIN {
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
    for m in machines {
        let outcome = qemu::on_cpus(CPUS, || {
            let mut cmd = qemu::command(m, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            qemu::run_until(cmd, TIMEOUT, Some(OVER))
        })?;
        for l in outcome
            .lines
            .iter()
            .filter(|l| l.contains("user-flood:") && !l.contains("user-flood: slots"))
        {
            println!("  {l}");
        }
        crate::ping_flood::within_allowance(&outcome.lines)
            .map_err(|e| format!("user-flood on {}: {e}", m.name))?;
        let phases =
            figures(&outcome.lines).map_err(|e| format!("user-flood on {}: {e}", m.name))?;
        for p in phases {
            println!(
                "user-flood on {}: {:<9} thread at 40 got {:>4} per mille of CPU 0, {:>7} \
                 requests answered in 2 s, longest time between feeds {} ms",
                m.name, p.name, p.share, p.answered, p.feed_gap
            );
        }
    }
    allowance_break()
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
        qemu::run_until(cmd, TIMEOUT, Some(OVER))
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
                "user-flood: phase {name} from {from} to {} answered {answered}",
                from + 2000
            ));
            for slot in 0..20 {
                lines.push(format!("user-flood: slots {} {quiet}", from + 100 * slot));
            }
        }
        for feed in 0..120 {
            lines.push(format!("power: fed {feed} at {} ms", 250 * feed));
        }
        lines
    }

    #[test]
    fn the_figures_are_read() {
        let phases = figures(&lines(990, 7)).unwrap();
        assert_eq!(phases.len(), 9);
        assert_eq!(
            phases[1],
            Phase {
                name: "spin-1".to_owned(),
                share: 990,
                answered: 7,
                feed_gap: 250
            }
        );
    }

    #[test]
    fn a_run_that_shows_nothing_fails() {
        assert!(figures(&lines(990, 0)).is_err());
        let busy = figures(&lines(100, 7)).unwrap_err();
        assert!(busy.starts_with(crate::ci::TIMING_MARK), "{busy}");
        let mut short = lines(990, 7);
        short.retain(|l| !l.starts_with("user-flood: slot"));
        // Lines of the log that the kernel dropped leave a phase with too few slots.
        assert!(figures(&short).is_err());
        let mut hungry = lines(990, 7);
        hungry.retain(|l| !l.starts_with("power: fed"));
        assert!(figures(&hungry).is_err());
    }
}
