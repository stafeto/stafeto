// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The share of the reporter while programs keep every CPU busy (#1301): one endless shell loop
//! pinned to each CPU, started once the reporter has sent two reports, so its connections are
//! open. The reports of the load must keep their period, the reporter must take no more than its
//! budget, and no CPU may be idle. The checks hold orders of events and shares, since short times
//! depend on the load of the host.
//!
//! The first connections are checked on their own: the metadata service holds its answer until
//! the loops run, so the reporter reads its role and opens its connections under the load. Every
//! request goes through at the first try. This check runs on one CPU under `-icount`, where the
//! reporter has its share and nothing beside it.

use std::path::Path;
use std::time::{Duration, Instant};

use super::metrics::{Report, reports};
use super::{BOOT_TIMEOUT, Fake, SERVICES_STARTED, USER_DATA_ON, boot, finish};
use crate::net_wget::capture;
use crate::qemu;

/// `metrics 10` of the user data, and how late a report may be.
const PERIOD: Duration = Duration::from_secs(10);
/// The stand-in of the spans gets turns beside the loops, so its batches go up too, and three requests
/// may stand before a report that just missed its time: up to 57 ms of CPU each on a runner of ci,
/// which is 3.9 s on the share below.
const LATE: Duration = Duration::from_secs(12);
/// The budget of the record: 500 us of each 25 ms.
const SHARE: f64 = 0.02;
/// The reports waited for under the load.
const LOADED: usize = 4;
const WITHIN: Duration = Duration::from_secs(120);
/// How long the first report may take from the answer of the metadata service: the reporter reads
/// the CA bundle and makes its first connection on a small share of a slow CPU.
const FIRST: Duration = Duration::from_secs(120);
/// The first connections run with a clock that counts instructions, on one CPU: the reporter gets
/// its share and no time beside it, and each instruction costs 16 ns, slower than the
/// emulated CPU of a runner of CI.
const SLOW_CPU: &[&str] = &["-icount", "shift=4"];
/// The start of the complaint of a request that failed.
const FAILED_REQUEST: &str = "a request failed";

/// Why a load check failed: the breaks are caught by their own kind.
enum Failed {
    Late(String),
    Share(String),
    Other(String),
}

impl From<String> for Failed {
    fn from(why: String) -> Self {
        Failed::Other(why)
    }
}

impl From<Failed> for String {
    fn from(why: Failed) -> String {
        match why {
            Failed::Late(w) | Failed::Share(w) | Failed::Other(w) => w,
        }
    }
}

/// Waits for the report number `count` (from 0) until `until`, pumping the console.
fn report_by(fake: &Fake, run: &mut qemu::Run, count: usize, until: Instant) -> Option<Report> {
    loop {
        if let Some(r) = reports(fake).into_iter().nth(count) {
            return Some(r);
        }
        if Instant::now() > until {
            return None;
        }
        let _ = run.expect_line("a new line", |_| false, Duration::from_millis(100));
    }
}

/// Boots, waits for two reports and starts a loop on each of `cpus` CPUs; `$P0`, `$P1` are
/// their numbers.
fn start(fake: &Fake, run: &mut qemu::Run, cpus: usize) -> Result<(), String> {
    run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
    report_by(fake, run, 1, Instant::now() + WITHIN).ok_or("no two reports before the load")?;
    run.send("S=ok")?;
    busy(run, cpus)
}

/// Starts a loop on each of `cpus` CPUs of a shell that has `S=ok`.
fn busy(run: &mut qemu::Run, cpus: usize) -> Result<(), String> {
    let loops: String = (0..cpus)
        .map(|c| format!("taskset -c {c} sh -c 'while :; do :; done' & P{c}=$!; "))
        .collect();
    capture(run, &format!("{loops}echo load-$S"), "load-ok", WITHIN)?;
    Ok(())
}

/// Ends the loops.
fn stop(run: &mut qemu::Run, cpus: usize) -> Result<(), String> {
    let pids: String = (0..cpus).map(|c| format!(" $P{c}")).collect();
    capture(run, &format!("kill{pids}; echo calm-$S"), "calm-ok", WITHIN)?;
    Ok(())
}

/// Each of the next `LOADED` reports arrives within a period and `LATE` of the one before,
/// the reporter took no more than its share between the first and the last, and no CPU was
/// idle.
fn loaded(fake: &Fake, run: &mut qemu::Run, cpus: usize) -> Result<String, Failed> {
    let count = reports(fake).len();
    let mut last = Instant::now();
    let mut seen = Vec::new();
    let mut gaps = Vec::new();
    for (n, number) in (count..count + LOADED).enumerate() {
        let report = report_by(fake, run, number, last + PERIOD + LATE).ok_or_else(|| {
            Failed::Late(format!(
                "report {} of the load did not come within {} s",
                n + 1,
                (PERIOD + LATE).as_secs()
            ))
        })?;
        gaps.push(format!("{:.1}", last.elapsed().as_secs_f64()));
        last = Instant::now();
        seen.push(report);
    }
    let (first, end) = (&seen[0], &seen[LOADED - 1]);
    let window = end.time.saturating_sub(first.time) as f64 / 1e9;
    let took = end.value("cwrelay.cpu_ms{}")? - first.value("cwrelay.cpu_ms{}")?;
    // Two portions of 500 us, and the rounding of each reading to a millisecond.
    let most = window * 1000.0 * SHARE + 3.0;
    if took > most {
        return Err(Failed::Share(format!(
            "the reporter took {took} ms of {window:.1} s of load, at most {most:.0} allowed"
        )));
    }
    let mut idle = Vec::new();
    for cpu in 0..cpus {
        let key = format!("system.cpu.time{{cpu.mode=idle,cpu.logical_number={cpu}}}");
        let gained = end.value(&key)? - first.value(&key)?;
        if gained > window * 0.05 {
            return Err(Failed::Other(format!(
                "CPU {cpu} was idle {gained:.1} s of {window:.1} s, the load is not real"
            )));
        }
        idle.push(format!("{gained:.2}"));
    }
    Ok(format!(
        "reports after {} s, {took} ms of CPU over {window:.1} s, idle {} s",
        gaps.join(", "),
        idle.join(" and ")
    ))
}

/// The processor time of the loops, in hundredths of a second.
fn ticks(run: &mut qemu::Run, cpus: usize, mark: &str) -> Result<Vec<u64>, String> {
    let files: String = (0..cpus).map(|c| format!(" /proc/$P{c}/stat")).collect();
    let out = capture(
        run,
        &format!("awk '{{print \"ticks\", $14}}'{files}; echo {mark}-$S"),
        &format!("{mark}-ok"),
        WITHIN,
    )?;
    Ok(out
        .iter()
        .filter_map(|l| l.trim().strip_prefix("ticks ")?.parse().ok())
        .collect())
}

/// The check on 1 and on 2 CPUs, and the levels of the threads of the reporter.
pub(super) fn share(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    for cpus in [1, 2] {
        qemu::on_cpus(cpus, || share_on(machine, kernel, elf, image, cpus))?;
    }
    Ok(())
}

fn share_on(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
    cpus: usize,
) -> Result<(), String> {
    let name = format!("load{cpus}");
    let fake = Fake::start(&name, Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        start(&fake, &mut run, cpus)?;
        // The threads without a budget stand at the record's `free`, 30: the main thread before
        // it binds its budget, and a thread it makes. The priority of the bound main thread
        // moves with its budget.
        for want in [
            "cwrelay: level of main before its budget: base 2 priority 2",
            "cwrelay: level of main: base 32",
            "cwrelay: level of a made thread: base 2 priority 2",
        ] {
            if !run.lines().iter().any(|l| l.contains(want)) {
                let said: Vec<&String> = run
                    .lines()
                    .iter()
                    .filter(|l| l.contains("cwrelay: level of"))
                    .collect();
                return Err(format!("no line {want:?}: {said:?}"));
            }
        }
        let before = ticks(&mut run, cpus, "t0")?;
        let said = loaded(&fake, &mut run, cpus)?;
        let after = ticks(&mut run, cpus, "t1")?;
        // Three periods of load at least: 10 s for each loop.
        if before.len() != cpus
            || after.len() != cpus
            || after.iter().zip(&before).any(|(a, b)| a - b < 1000)
        {
            return Err(format!("the loops did not run: {before:?} then {after:?}"));
        }
        stop(&mut run, cpus)?;
        println!("net-cwrelay: under load on {cpus} CPU: {said} ok");
        Ok(())
    })();
    finish(run, elf, &fake, result, &name)
}

/// Boots with the metadata service silent, starts a loop on each of two CPUs and lets the
/// service answer: no connection of the reporter is open before the load.
fn start_held(fake: &Fake, run: &mut qemu::Run, cpus: usize) -> Result<(), String> {
    run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
    // The load starts once the reporter has its budget: before that its threads stand at the level
    // of the shell's loops, and a loop on the one CPU would hold it in its start.
    run.expect("cwrelay: starting under its budget", BOOT_TIMEOUT)?;
    run.send("S=ok")?;
    busy(run, cpus)?;
    if !reports(fake).is_empty() {
        return Err("a report came before the load".into());
    }
    std::fs::remove_file(fake.dir.join("imds-hold")).map_err(|e| e.to_string())
}

/// The first report arrives under the load with no retry and no open circuit, and the reports
/// after it keep the period and the share.
pub(super) fn first_connection(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    first_run(machine, kernel, elf, image, "first")
}

/// The break `break-cwrelay-first-limit`: with a limit that no first handshake fits, a request
/// fails and the check says so.
pub(super) fn first_connection_limit_break(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    match first_run(machine, kernel, elf, image, "first-limit") {
        Err(why) if why.contains(FAILED_REQUEST) => {
            println!("net-cwrelay: the break break-first-limit is caught: {why}");
            Ok(())
        }
        Err(other) => Err(other),
        Ok(()) => Err("the break break-first-limit passed".into()),
    }
}

fn first_run(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
    tag: &str,
) -> Result<(), String> {
    qemu::on_cpus(1, || {
        let fake = Fake::start(tag, Some(USER_DATA_ON.as_bytes()))?;
        fake.set("imds-hold", "1")?;
        let mut run = super::boot_with(machine, kernel, image, &fake, SLOW_CPU)?;
        let result = (|| -> Result<(), String> {
            start_held(&fake, &mut run, 1)?;
            report_by(&fake, &mut run, 0, Instant::now() + FIRST)
                .ok_or("no report of the first connection under the load")?;
            // Judged before the period is measured: a slow host may miss that, and a request
            // that failed has to be told all the same.
            failed_request(run.lines())?;
            let said = loaded(&fake, &mut run, 1)?;
            let requests = judge_requests(run.lines())?;
            stop(&mut run, 1)?;
            println!(
                "net-cwrelay: the first connections under load on 1 CPU: {requests}; {said} ok"
            );
            Ok(())
        })();
        finish(run, elf, &fake, result, tag)
    })
}

/// The number after ` name ` in a line.
fn figure(line: &str, name: &str) -> Option<u64> {
    let rest = line.split_once(&format!(" {name} "))?.1;
    rest.split_whitespace().next()?.parse().ok()
}

/// An error for the first TLS request of `lines` that failed.
fn failed_request(lines: &[String]) -> Result<(), String> {
    match lines
        .iter()
        .find(|l| l.contains("cwrelay: request tls ") && figure(l, "error") != Some(0))
    {
        Some(line) => Err(format!("{FAILED_REQUEST} under the load: {line}")),
        None => Ok(()),
    }
}

/// The TLS requests of the reporter, from its lines `cwrelay: request tls wall W ms cpu C ms main
/// M ms error E` and its counters: every request goes through, and nothing is tried again or
/// dropped. The figures of the first request are told.
fn judge_requests(lines: &[String]) -> Result<String, String> {
    failed_request(lines)?;
    let mut first = None;
    for line in lines.iter().filter(|l| l.contains("cwrelay: request tls ")) {
        let (Some(wall), Some(cpu), Some(main)) = (
            figure(line, "wall"),
            figure(line, "cpu"),
            figure(line, "main"),
        ) else {
            return Err(format!("a line of a request that does not parse: {line}"));
        };
        first.get_or_insert_with(|| format!("{cpu} ms of CPU ({main} of its thread) in {wall} ms"));
    }
    let first = first.ok_or("no line of a request that went through")?;
    let stat = lines
        .iter()
        .rev()
        .find(|l| l.contains("cwrelay: stat "))
        .ok_or("no line of the counters of the reporter")?;
    for name in ["retries", "circuits", "dropped"] {
        if figure(stat, name) != Some(0) {
            return Err(format!("{name} under the load: {stat}"));
        }
    }
    Ok(format!("the first request took {first}"))
}

/// The break `break-cwrelay-floor` for the first connections: with no share of a busy CPU no
/// report arrives, and one arrives once the load ends.
pub(super) fn first_connection_floor_break(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    qemu::on_cpus(2, || {
        let fake = Fake::start("first-floor", Some(USER_DATA_ON.as_bytes()))?;
        fake.set("imds-hold", "1")?;
        let mut run = boot(machine, kernel, image, &fake)?;
        let result = (|| -> Result<(), String> {
            start_held(&fake, &mut run, 2)?;
            if report_by(&fake, &mut run, 0, Instant::now() + FIRST).is_some() {
                return Err("the break break-cwrelay-floor passed: a report under load".into());
            }
            stop(&mut run, 2)?;
            report_by(&fake, &mut run, 0, Instant::now() + FIRST)
                .ok_or("no report after the load ended")?;
            println!("net-cwrelay: the break break-cwrelay-floor keeps the first connection out");
            Ok(())
        })();
        finish(run, elf, &fake, result, "first-floor")
    })
}

/// The break `break-cwrelay-floor`: no report arrives under the load, and one arrives once the
/// load ends.
pub(super) fn floor_break(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("floor", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        start(&fake, &mut run, 1)?;
        let count = reports(&fake).len();
        let why = match loaded(&fake, &mut run, 1) {
            Err(Failed::Late(why)) => why,
            Err(other) => return Err(other.into()),
            Ok(said) => return Err(format!("the break break-cwrelay-floor passed: {said}")),
        };
        // A report may be on its way when the loop starts; none follows.
        let until = Instant::now() + 2 * PERIOD;
        if report_by(&fake, &mut run, count + 1, until).is_some() {
            return Err("reports went on under the load at level 1".into());
        }
        let count = reports(&fake).len();
        stop(&mut run, 1)?;
        report_by(&fake, &mut run, count, Instant::now() + PERIOD + LATE)
            .ok_or("no report after the load ended")?;
        println!("net-cwrelay: the break break-cwrelay-floor is caught: {why}");
        Ok(())
    })();
    finish(run, elf, &fake, result, "floor")
}

/// The break `break-cwrelay-hog`: the reporter with no budget takes more than its share.
pub(super) fn hog_break(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("hog", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        start(&fake, &mut run, 1)?;
        match loaded(&fake, &mut run, 1) {
            Err(Failed::Share(why)) => {
                println!("net-cwrelay: the break break-cwrelay-hog is caught: {why}");
                Ok(())
            }
            Err(other) => Err(other.into()),
            Ok(said) => Err(format!("the break break-cwrelay-hog passed: {said}")),
        }
    })();
    finish(run, elf, &fake, result, "hog")
}

/// Beside a SCHED_FIFO program of priority 32 that never waits, the reports go on over the
/// connection that the reporter opened before it started, on one CPU.
pub(super) fn beside_fifo(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    qemu::on_cpus(1, || {
        let fake = Fake::start("fifo", Some(USER_DATA_ON.as_bytes()))?;
        let mut run = boot(machine, kernel, image, &fake)?;
        let result = (|| -> Result<(), String> {
            run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
            report_by(&fake, &mut run, 1, Instant::now() + WITHIN)
                .ok_or("no two reports before the program of real time")?;
            run.expect("beat-spin: SCHED_FIFO", Duration::from_secs(120))?;
            let count = reports(&fake).len();
            report_by(
                &fake,
                &mut run,
                count + 2,
                Instant::now() + 3 * PERIOD + LATE,
            )
            .ok_or("no three reports beside the program of real time")?;
            println!("net-cwrelay: the reports go on beside a SCHED_FIFO program of priority 32");
            Ok(())
        })();
        finish(run, elf, &fake, result, "fifo")
    })
}

#[cfg(test)]
mod tests {
    use super::{FAILED_REQUEST, judge_requests};

    fn judged(error: u64, counters: &str) -> Result<String, String> {
        judge_requests(&[
            format!("cwrelay: request tls wall 2980 ms cpu 116 ms main 100 ms error {error}"),
            format!("cwrelay: stat sent 4 refused 0 {counters} rss 3608 kB cpu 610 ms"),
        ])
    }

    #[test]
    fn a_request_that_failed_or_was_made_again_is_told() {
        let clean = "retries 0 dropped 0 circuits 0";
        judged(0, clean).unwrap();
        assert!(judged(28, clean).unwrap_err().starts_with(FAILED_REQUEST));
        assert!(judged(0, "retries 1 dropped 0 circuits 0").is_err());
        assert!(judged(0, "retries 0 dropped 1 circuits 0").is_err());
        assert!(judged(0, "retries 0 dropped 0 circuits 1").is_err());
        assert!(judge_requests(&[]).is_err());
    }
}
