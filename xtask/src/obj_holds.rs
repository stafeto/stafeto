// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask obj-holds`: proves the counters of the holds of `OBJ` of the
//! kernel `smp-measure` (stafeto#1761). The probe of the test init makes and
//! closes a handle and calls a service, 200 times, on one CPU under
//! `-icount`, so a tick is an instruction and no host delays a hold. The
//! kernel with planted holds of 100 us in handle_close and in the receive
//! half of reply_receive must show them under those names; the kernel without
//! them must show none so long. A run on two CPUs then has CPU 1 close
//! handles while CPU 0 sleeps and prints the counters of the poll, and every
//! close must be counted; times mean little there, so none is judged.

use crate::{
    CHILD_STACK_SIZE, INIT_STACK_SIZE, ImageProgram, TEST_PROFILE, TEST_TIMEOUT, Variant, build,
    build_boot_image, qemu, run_until,
};

const PROBE: [ImageProgram; 2] = [
    ("init", "test-init", INIT_STACK_SIZE, &["obj-holds-probe"]),
    ("child", "test-child", CHILD_STACK_SIZE, &[]),
];

/// The planted hold, 100 us of the counter of the machine at 62.5 MHz.
const PLANTED_TICKS: u64 = 6250;

/// What the report says about one kind, or about the unnamed after a kind.
#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    count: u64,
    longest: u64,
}

/// The number that follows `after` in `line`.
fn number(line: &str, after: &str) -> Option<u64> {
    line.split_once(after)?
        .1
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The line `what` of the report of the holds: `kind 1 HandleClose:` or
/// `unnamed after ReplyReceive:`.
fn found(lines: &[String], what: &str) -> Found {
    let what = format!("{what}: count ");
    lines
        .iter()
        .filter(|l| l.starts_with("smp-measure holds "))
        .find(|l| l.contains(&what))
        .map(|l| Found {
            count: number(l, "count ").unwrap_or(0),
            longest: number(l, "longest ").unwrap_or(0),
        })
        .unwrap_or_default()
}

/// Every part ends with the count of its lines and they all came, and the two
/// counts of the longest hold of a kind agree.
fn whole(lines: &[String]) -> Result<(), String> {
    let mut since = 0;
    let mut parts = 0;
    for line in lines {
        let Some(rest) = line.strip_prefix("smp-measure holds ") else {
            continue;
        };
        if rest.starts_with("part ") {
            if number(rest, "end: ") != Some(since) {
                return Err(format!("{since} lines came before `{line}`"));
            }
            since = 0;
            parts += 1;
            continue;
        }
        since += 1;
        if rest.starts_with("kind ") && number(rest, "longest ") != number(rest, "by kind ") {
            return Err(format!("the two longest holds differ: {line}"));
        }
    }
    if parts != 4 {
        return Err(format!("{parts} parts of the report ended, of 4"));
    }
    Ok(())
}

/// What the report of a run with or without the planted holds must show.
fn judge(lines: &[String], planted: bool) -> Result<(), String> {
    whole(lines)?;
    let close = found(lines, " HandleClose");
    let receive = found(lines, "unnamed after ReplyReceive");
    if close.count < 200 {
        return Err(format!("handle_close: {close:?}, at least 200 holds"));
    }
    let burst = lines
        .iter()
        .find(|l| l.starts_with("smp-measure holds cpu 0: "))
        .and_then(|l| number(l, "1 ms held most "))
        .ok_or("no line of the windows of CPU 0")?;
    if planted {
        for (name, f) in [("handle_close", &close), ("reply_receive", &receive)] {
            if f.longest < PLANTED_TICKS {
                return Err(format!("the planted hold of {name} does not show: {f:?}"));
            }
        }
        if burst < 4 * PLANTED_TICKS {
            return Err(format!(
                "the burst: {burst} ticks in the fullest window of 1 ms"
            ));
        }
    } else if close.longest >= PLANTED_TICKS
        || receive.longest >= PLANTED_TICKS
        || burst >= 4 * PLANTED_TICKS
    {
        return Err(format!(
            "planted holds with none planted: {close:?}, {receive:?}, {burst} ticks in 1 ms"
        ));
    }
    Ok(())
}

/// The line that begins the run on two CPUs of the probe.
const TWO_CPUS: &str = "obj holds probe: cpu 1 made ";

/// What the run on two CPUs must show: each close of CPU 1 and each copy it
/// closed counted once.
fn judge_two(lines: &[String]) -> Result<(), String> {
    let at = lines
        .iter()
        .position(|l| l.starts_with(TWO_CPUS))
        .ok_or("no run on two CPUs")?;
    let lines = &lines[at..];
    whole(lines)?;
    let made = number(&lines[0], TWO_CPUS).unwrap_or(0);
    for name in [" HandleClose", " HandleDuplicate"] {
        let counted = found(lines, name).count;
        if made == 0 || counted != made {
            return Err(format!("CPU 1 made {made} closes, {name} counts {counted}"));
        }
    }
    Ok(())
}

pub fn run() -> Result<(), String> {
    let image = build_boot_image("boot-obj-holds.img", &PROBE, TEST_PROFILE)?;
    for (variant, planted) in [(Variant::SmpMeasure, false), (Variant::ObjHoldPlant, true)] {
        let a = build(variant)?;
        let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
        cmd.args(qemu::ICOUNT);
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
        for l in &o.lines {
            println!("{l}");
        }
        judge(&o.lines, planted)?;
        println!("obj-holds: planted {planted}: as expected");
    }
    let a = build(Variant::SmpMeasure)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
    cmd.args(qemu::ICOUNT);
    cmd.args(["-smp", "2"]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    for l in &o.lines {
        println!("{l}");
    }
    judge_two(&o.lines)?;
    println!("obj-holds: two CPUs: every take counted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(close: u64, after: u64, burst: u64) -> Vec<String> {
        [
            format!("smp-measure holds cpu 0: 1 ms held most {burst} ticks, long holds most 8; 10 ms held most 9 ticks, long holds most 90"),
            format!("smp-measure holds kind 1 HandleClose: count 200, longest {close} ticks at 7 cpu 0 thread 1, by kind {close}, buckets 12:200"),
            format!("smp-measure holds unnamed after ReplyReceive: count 200, longest {after} ticks"),
            "smp-measure holds part 0 end: 3 lines".to_owned(),
            "smp-measure holds part 1 end: 0 lines".to_owned(),
            "smp-measure holds part 2 end: 0 lines".to_owned(),
            "smp-measure holds part 3 end: 0 lines".to_owned(),
        ]
        .into()
    }

    #[test]
    fn planted_holds_are_seen_and_their_lack_too() {
        assert!(judge(&report(6300, 6300, 49000), true).is_ok());
        assert!(judge(&report(90, 6300, 49000), true).is_err());
        assert!(judge(&report(6300, 90, 49000), true).is_err());
        assert!(judge(&report(6300, 6300, 900), true).is_err());
        assert!(judge(&report(90, 90, 900), false).is_ok());
        assert!(judge(&report(6300, 90, 900), false).is_err());
        assert!(judge(&report(90, 90, 49000), false).is_err());
    }

    #[test]
    fn a_take_left_out_on_two_cpus_is_seen() {
        let run = |made: u64| {
            let mut lines = vec![format!("{TWO_CPUS}{made} closes")];
            lines.extend(report(90, 90, 900));
            lines.insert(
                3,
                "smp-measure holds kind 2 HandleDuplicate: count 200, longest 9 ticks, by kind 9"
                    .to_owned(),
            );
            lines[5] = "smp-measure holds part 0 end: 4 lines".to_owned();
            lines
        };
        assert!(judge_two(&run(200)).is_ok(), "{:?}", judge_two(&run(200)));
        assert!(judge_two(&run(201)).is_err());
    }

    #[test]
    fn a_lost_line_is_seen() {
        let mut lines = report(90, 90, 900);
        lines.remove(2);
        assert!(judge(&lines, false).is_err());
    }
}
