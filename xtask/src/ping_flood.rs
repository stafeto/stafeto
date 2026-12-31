// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of PING (`cargo xtask ping-flood`, stafeto#1633): what threads of one program on
//! other CPUs take from CPU 0 when they send PING to init without a pause. Init's table
//! (`table-ping-flood`) has one client (tests/svc, role `F`): a thread at 40 on CPU 0 counts the
//! time it ran in a quiet window and in one with four pingers on each of the other three CPUs, on
//! four CPUs of QEMU, and on HVF where the machine has it.
//!
//! The verdict judges the harness alone: the pingers were answered and the victim ran in the
//! quiet window. The share under the pingers is the figure of the probe, with no limit: init has
//! none for PING (docs/levels.md).

use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, build_boot_image, hvf_host,
    probe_kernel, qemu,
};

const TIMEOUT: Duration = Duration::from_secs(300);
const OVER: &str = "ping-flood: over";
const CPUS: usize = 4;
/// Four on each CPU past CPU 0 (tests/svc, flood.rs).
const PINGERS: u64 = 4 * (CPUS as u64 - 1);
/// The share of CPU 0 the victim has in the quiet window at least, per mille.
const QUIET_MIN: u64 = 300;

const PROGRAMS: [ImageProgram; 2] = [
    ("init", "init", INIT_STACK_SIZE, &["table-ping-flood"]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];

/// The figures of a run.
#[derive(Debug, PartialEq, Eq)]
struct Figures {
    quiet: u64,
    flood: u64,
    pings: u64,
    pingers: u64,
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
    let [quiet, "flood", flood, "pings", pings, "pingers", pingers] = words[..] else {
        return Err(format!("a line of figures of another form: {line:?}"));
    };
    let number = |s: &str| s.parse::<u64>().map_err(|_| format!("no number: {s:?}"));
    let got = Figures {
        quiet: number(quiet)?,
        flood: number(flood)?,
        pings: number(pings)?,
        pingers: number(pingers)?,
    };
    if got.pingers != PINGERS {
        return Err(format!("{} pingers, {PINGERS} expected", got.pingers));
    }
    if got.pings == 0 {
        return Err("no PING was answered".into());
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

pub fn run(_: &[String]) -> Result<(), String> {
    let image = build_boot_image("ping-flood.img", &PROGRAMS, BOOT_PROFILE)?;
    let kernel = probe_kernel(&PROGRAMS)?;
    let mut machines = vec![&qemu::VIRT_V3];
    match hvf_host() {
        Ok(()) => machines.push(&qemu::HVF_V3),
        Err(why) => println!("ping-flood: HVF skipped: {why}"),
    }
    for m in machines {
        let outcome = qemu::on_cpus(CPUS, || {
            let mut cmd = qemu::command(m, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            qemu::run_until(cmd, TIMEOUT, Some(OVER))
        })?;
        let got = verdict(&outcome.lines).map_err(|e| format!("ping-flood on {}: {e}", m.name))?;
        println!(
            "ping-flood on {}: CPU 0 share of a thread at 40: {} per mille quiet, {} per mille \
             under PING from {} threads ({} PINGs answered in 500 ms)",
            m.name, got.quiet, got.flood, got.pingers, got.pings
        );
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
        assert_eq!(
            verdict(&lines(
                "ping-flood: quiet 990 flood 3 pings 5000 pingers 12"
            )),
            Ok(Figures {
                quiet: 990,
                flood: 3,
                pings: 5000,
                pingers: 12
            })
        );
    }

    #[test]
    fn a_run_that_shows_nothing_fails() {
        for figures in [
            "ping-flood: quiet 990 flood 990 pings 0 pingers 12",
            "ping-flood: quiet 990 flood 990 pings 10 pingers 0",
            "ping-flood: quiet 100 flood 3 pings 10 pingers 12",
            "ping-flood: quiet 990",
        ] {
            assert!(verdict(&lines(figures)).is_err(), "{figures}");
        }
        // The share of the quiet window alone depends on the host.
        let busy = verdict(&lines("ping-flood: quiet 100 flood 3 pings 10 pingers 12"));
        assert!(busy.unwrap_err().starts_with(crate::ci::TIMING_MARK));
        let whole = lines("ping-flood: quiet 990 flood 3 pings 10 pingers 12");
        assert!(verdict(&whole[..1]).is_err());
    }
}
