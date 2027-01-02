// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of PING (`cargo xtask ping-flood`, stafeto#1633): what threads of one program on
//! other CPUs take from CPU 0 when they send requests to init without a pause. Init's table
//! (`table-ping-flood`) has one client (tests/svc, role `F`): a thread at 40 on CPU 0 counts the
//! time it ran in a quiet window and in three with eight pingers on each of the other three CPUs
//! (PING, a PING of another version, LIST), on four CPUs of QEMU, and on HVF where the machine
//! has it.
//!
//! Init takes `BURST` requests of a record at once and `RATE` a second after them
//! (services/init/src/allowance.rs), and the rest wait. So a window of 500 ms has no more
//! replies than `MOST`, whatever the speed of the machine, and every pinger ends. On HVF the
//! victim also keeps the share of the quiet window but `SHARE_LOSS`. The breaks of init's
//! allowance run on QEMU and must each fail the verdict.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, build_boot_image, hvf_host,
    probe_kernel, qemu,
};

const TIMEOUT: Duration = Duration::from_secs(300);
const OVER: &str = "ping-flood: over";
const CPUS: usize = 4;
/// Eight on each CPU past CPU 0 (tests/svc, flood.rs): enough that a period that answers all
/// of them shows in the count.
const PINGERS: u64 = 8 * (CPUS as u64 - 1);
/// The share of CPU 0 the victim has in the quiet window at least, per mille.
const QUIET_MIN: u64 = 300;
/// The replies of a window of 500 ms at most: the burst (32), the rate (320 a second) over the
/// window, one reply on the way for each pinger, and a margin of a portion.
const MOST: u64 = 32 + 160 + PINGERS + 8;
/// What the victim may lose of its quiet share under the flood, per mille, on HVF.
const SHARE_LOSS: u64 = 150;
/// What each flooded window sends.
const KINDS: [&str; 3] = ["PING", "PING of another version", "LIST"];

const fn programs(features: &'static [&'static str]) -> [ImageProgram; 2] {
    [
        ("init", "init", INIT_STACK_SIZE, features),
        ("svc", "test-svc", SVC_STACK_SIZE, &[]),
    ]
}

static PROGRAMS: [ImageProgram; 2] = programs(&["table-ping-flood"]);

/// The breaks of init's allowance, each with its image and what the verdict says of it.
static BREAKS: [(&str, [ImageProgram; 2], &str); 4] = [
    (
        "ping-flood-allow-all.img",
        programs(&["table-ping-flood", "break-init-allow-all"]),
        // Every kind of request passes its allowance; on a slow host the first kind may not.
        "in 500 ms",
    ),
    (
        "ping-flood-allow-refused.img",
        programs(&["table-ping-flood", "break-init-allow-refused"]),
        "replies to PING of another version in 500 ms",
    ),
    (
        "ping-flood-release-all.img",
        programs(&["table-ping-flood", "break-init-release-all"]),
        "in 500 ms",
    ),
    (
        "ping-flood-held-lost.img",
        programs(&["table-ping-flood", "break-init-held-lost"]),
        "pingers ended",
    ),
];

/// Init's line of the first request of a record that waits for its allowance.
pub const PAST_ALLOWANCE: &str = "requests past its allowance wait";

/// A run of honest programs: no record of its table sent init more than its allowance.
pub fn within_allowance(lines: &[String]) -> Result<(), String> {
    match lines.iter().find(|l| l.contains(PAST_ALLOWANCE)) {
        Some(line) => Err(format!("an honest record passed its allowance: {line:?}")),
        None => Ok(()),
    }
}

/// The figures of a run.
#[derive(Debug, PartialEq, Eq)]
struct Figures {
    quiet: u64,
    flood: [u64; 3],
    answered: [u64; 3],
}

/// The figures in the lines of a run on `CPUS` CPUs.
fn verdict(lines: &[String]) -> Result<Figures, String> {
    if !lines.iter().any(|l| l == OVER) {
        return Err(format!("no line {OVER:?}"));
    }
    let line = lines
        .iter()
        .find_map(|l| l.strip_prefix("ping-flood: quiet "))
        .ok_or("no line of figures")?;
    let words: Vec<&str> = line.split(' ').collect();
    let [
        quiet,
        "flood",
        f0,
        f1,
        f2,
        "answered",
        a0,
        a1,
        a2,
        "pingers",
        pingers,
        "ended",
        ended,
    ] = words[..]
    else {
        return Err(format!("a line of figures of another form: {line:?}"));
    };
    let number = |s: &str| s.parse::<u64>().map_err(|_| format!("no number: {s:?}"));
    let got = Figures {
        quiet: number(quiet)?,
        flood: [number(f0)?, number(f1)?, number(f2)?],
        answered: [number(a0)?, number(a1)?, number(a2)?],
    };
    let (pingers, ended) = (number(pingers)?, number(ended)?);
    if pingers != PINGERS {
        return Err(format!("{pingers} pingers, {PINGERS} expected"));
    }
    if ended != PINGERS {
        return Err(format!(
            "{ended} of {PINGERS} pingers ended: a request waits for ever"
        ));
    }
    for (kind, &n) in KINDS.iter().zip(&got.answered) {
        if n == 0 {
            return Err(format!("no {kind} was answered"));
        }
        if n > MOST {
            return Err(format!(
                "{n} replies to {kind} in 500 ms, {MOST} at most under the allowance"
            ));
        }
    }
    if got.quiet < QUIET_MIN {
        // The load of the host takes this share, so the run is repeated once.
        return Err(format!(
            "{}the victim got {} per mille of CPU 0 with no pinger",
            crate::ci::TIMING_MARK,
            got.quiet
        ));
    }
    Ok(got)
}

/// Whether the victim kept its share under the flood: a figure of real time, for HVF.
fn share_kept(got: &Figures) -> Result<(), String> {
    match got
        .flood
        .iter()
        .zip(KINDS)
        .find(|(share, _)| **share + SHARE_LOSS < got.quiet)
    {
        None => Ok(()),
        Some((share, kind)) => Err(format!(
            "{}the victim got {share} per mille of CPU 0 under {kind} and {} with no pinger",
            crate::ci::TIMING_MARK,
            got.quiet
        )),
    }
}

fn boot(
    machine: &qemu::Machine,
    image_name: &'static str,
    programs: &'static [ImageProgram],
) -> Result<Vec<String>, String> {
    let image = build_boot_image(image_name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let outcome = qemu::on_cpus(CPUS, || {
        let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        qemu::run_until(cmd, TIMEOUT, Some(OVER))
    })?;
    Ok(outcome.lines)
}

pub fn run(_: &[String]) -> Result<(), String> {
    let mut machines = vec![&qemu::VIRT_V3];
    match hvf_host() {
        Ok(()) => machines.push(&qemu::HVF_V3),
        Err(why) => println!("ping-flood: HVF skipped: {why}"),
    }
    for m in machines {
        let lines = boot(m, "ping-flood.img", &PROGRAMS)?;
        let fail = |e| format!("ping-flood on {}: {e}", m.name);
        let got = verdict(&lines).map_err(fail)?;
        println!(
            "ping-flood on {}: CPU 0 share of a thread at 40: {} per mille quiet; under {PINGERS} \
             threads {} (PING), {} (another version), {} (LIST); replies in 500 ms {} {} {}, \
             {MOST} at most",
            m.name,
            got.quiet,
            got.flood[0],
            got.flood[1],
            got.flood[2],
            got.answered[0],
            got.answered[1],
            got.answered[2]
        );
        if std::ptr::eq(m, &qemu::HVF_V3) {
            share_kept(&got).map_err(fail)?;
        }
    }
    for (image, programs, expected) in &BREAKS {
        let lines = boot(&qemu::VIRT_V3, image, programs)?;
        match verdict(&lines) {
            Err(e) if e.contains(expected) => {
                println!("ping-flood: {image} failed as it must: {e}")
            }
            other => {
                return Err(format!(
                    "ping-flood: {image}: {other:?}, {expected:?} expected"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(figures: &str) -> Vec<String> {
        vec![figures.to_owned(), OVER.to_owned()]
    }

    #[test]
    fn the_figures_are_read() {
        let got = verdict(&lines(
            "ping-flood: quiet 990 flood 980 970 960 answered 180 181 224 pingers 24 ended 24",
        ))
        .unwrap();
        assert_eq!(
            got,
            Figures {
                quiet: 990,
                flood: [980, 970, 960],
                answered: [180, 181, 224]
            }
        );
        assert_eq!(share_kept(&got), Ok(()));
        let low = Figures {
            flood: [980, 839, 960],
            ..got
        };
        assert!(
            share_kept(&low)
                .unwrap_err()
                .starts_with(crate::ci::TIMING_MARK)
        );
    }

    #[test]
    fn a_run_that_shows_nothing_fails() {
        for figures in [
            "ping-flood: quiet 990 flood 9 9 9 answered 0 180 180 pingers 24 ended 24",
            "ping-flood: quiet 990 flood 9 9 9 answered 180 225 180 pingers 24 ended 24",
            "ping-flood: quiet 990 flood 9 9 9 answered 180 180 180 pingers 0 ended 0",
            "ping-flood: quiet 990 flood 9 9 9 answered 180 180 180 pingers 24 ended 23",
            "ping-flood: quiet 100 flood 9 9 9 answered 180 180 180 pingers 24 ended 24",
            "ping-flood: quiet 990",
        ] {
            assert!(verdict(&lines(figures)).is_err(), "{figures}");
        }
        let good = "ping-flood: quiet 990 flood 9 9 9 answered 180 180 180 pingers 24 ended 24";
        assert!(verdict(&lines(good)).is_ok());
        // The share of the quiet window alone depends on the host.
        let busy = verdict(&lines(&good.replace("quiet 990", "quiet 100")));
        assert!(busy.unwrap_err().starts_with(crate::ci::TIMING_MARK));
        assert!(verdict(&lines(good)[..1]).is_err());
        assert!(within_allowance(&lines(good)).is_ok());
        assert!(within_allowance(&lines("init: ramfs: requests past its allowance wait")).is_err());
    }
}
