// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The checks of several CPUs for a real machine (stafeto#1283): the test init built with the
//! feature `smp-only` (the tests of SMP alone; the others ask for devices of QEMU) on the kernel.
//! The boot report of the kernel says which CPUs are up, that every pair answered an SGI, that
//! `OBJ` excluded and that a period of reclamation ended; the tests then run threads on every CPU,
//! unmap a page another CPU holds in its TLB, and count the calls between CPUs. With
//! `--measure` the kernel is the one with `smp-measure` (the latencies of a call on the same and
//! on another CPU and the wait for `OBJ`), and with `--soak` the test init goes on with the storm
//! of stafeto#786 for an hour (`STAFETO_SOAK_SECS`).
//!
//! The image is made for a console that comes late (the serial console of EC2 connects to a
//! running instance alone): the test init waits 30 s at its start, keeps its lines, and for 6
//! minutes past its end writes a summary every 10 s and the whole log every minute, between
//! `smp-check: log begins` and `smp-check: log complete` (a panic of init too). A console is
//! judged by its last whole copy; the rows of the counters are written once, as they are made,
//! and are read from all of the console. On QEMU the run reads the console as a late one: all up to
//! the live `TESTS DONE` is thrown away.
//!
//! `cargo xtask smp-check [CPUS] [--measure] [--soak] [--efi] [--ram GIB]` runs it on QEMU with GICv3 and
//! `-smp CPUS` (8 by default), with `--efi` from the disk of the EFI loader under ACPI, as EC2
//! boots. `cargo xtask aws image --smp-check [--measure | --obj-soak]` registers the same as an
//! image. `cargo xtask smp-check read FILE` judges a console that was saved.

use crate::smpmeasure::{self, Counted};
use crate::{
    Artifacts, CHILD_STACK_SIZE, INIT_STACK_SIZE, ImageProgram, TEST_PROFILE, Variant, build,
    build_boot_image, efi, qemu, symbolize,
};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// The test init with the tests of SMP alone.
const CHECK: [ImageProgram; 2] = [
    ("init", "test-init", INIT_STACK_SIZE, &["smp-only"]),
    ("child", "test-child", CHILD_STACK_SIZE, &[]),
];
/// The same with the soak of the lock after the tests.
const SOAK: [ImageProgram; 2] = [
    (
        "init",
        "test-init",
        INIT_STACK_SIZE,
        &["smp-only", "obj-soak"],
    ),
    ("child", "test-child", CHILD_STACK_SIZE, &[]),
];

/// The line that ends a run.
pub(crate) const DONE: &str = "TESTS DONE";
/// The lines around a copy of the whole log (tests/init/src/keep.rs). `aws boot --end` with
/// the second one waits for a copy that the console has from its first line.
pub(crate) const COPY_BEGIN: &str = "smp-check: log begins";
pub(crate) const COPY_END: &str = "smp-check: log complete";
/// The least time the machine stays up past its end line, and the least wait at its start.
const HELD: Duration = Duration::from_secs(300);
const WAITED: Duration = Duration::from_secs(25);

/// The last copy of the log that `text` has whole, with its two lines.
fn last_copy(text: &str) -> Option<&str> {
    let mut to = text.len();
    while let Some(end) = text[..to].rfind(COPY_END) {
        if let Some(begin) = text[..end].rfind(COPY_BEGIN) {
            // A copy that was cut short has no end of its own before the next begin.
            let tail = text[end..].find('\n').map_or(text.len(), |n| end + n);
            return Some(&text[begin..tail]);
        }
        to = end;
    }
    None
}

/// The kernel and the boot image of the check.
pub(crate) fn artifacts(measure: bool, soak: bool) -> Result<Artifacts, String> {
    let a = build(if measure || soak {
        Variant::SmpMeasure
    } else {
        Variant::Normal
    })?;
    let boot_image = if soak {
        build_boot_image("boot-smp-soak.img", &SOAK, TEST_PROFILE)?
    } else {
        build_boot_image("boot-smp-check.img", &CHECK, TEST_PROFILE)?
    };
    Ok(Artifacts { boot_image, ..a })
}

/// The kernel time and the waits for `OBJ` of one window of the soak, or of one storm.
fn share_tenths(cpus: &[[u64; 5]]) -> u64 {
    let counted = Counted {
        cpus: cpus.to_vec(),
        ..Default::default()
    };
    smpmeasure::wait_share_tenths(&[&counted])
}

/// The share of the wait for `OBJ` in each report of the counters of `text`, in its order.
fn shares_of(text: &str) -> Vec<u64> {
    let mut shares = Vec::new();
    let mut counters: Vec<[u64; 5]> = Vec::new();
    for line in text.lines() {
        if let Some((at, row)) = smpmeasure::parse_cpu_line(line.trim_end()) {
            if at == 0 && !counters.is_empty() {
                shares.push(share_tenths(&counters));
                counters.clear();
            }
            counters.push(row);
        }
    }
    if !counters.is_empty() {
        shares.push(share_tenths(&counters));
    }
    shares
}

/// What a console of the check says.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Verdict {
    /// The CPUs the boot report counted (`cpu N      MPIDR ...` lines; 1 when none).
    pub cpus: usize,
    /// The share of the kernel time spent waiting for `OBJ` in each report of the counters, in
    /// tenths of a percent, in the order of the reports.
    pub shares: Vec<u64>,
    /// The lines worth keeping in a report.
    pub lines: Vec<String>,
    /// Why the run does not pass; empty when it does.
    pub failures: Vec<String>,
}

/// Judges the lines of a console for a machine that was to have `want` CPUs (0 for any).
pub(crate) fn judge(all: &str, want: usize) -> Verdict {
    let text = last_copy(all).unwrap_or(all);
    let mut v = Verdict {
        shares: shares_of(all),
        ..Default::default()
    };
    let mut up = 0;
    let mut done = None;
    for line in text.lines() {
        let line = line.trim_end();
        if line.starts_with("cpu ") && line.contains(" MPIDR ") {
            up += 1;
            if !line.ends_with("timer ok") {
                v.failures.push(format!("a CPU without its timer: {line}"));
            }
        }
        if line.contains(" FAIL ") && line.contains("TEST ") {
            v.failures.push(line.to_string());
        }
        if (line.contains("PANIC") && !line.contains("init exited with code 0") && done.is_none())
            || line.starts_with("panic:")
        {
            v.failures.push(line.to_string());
        }
        if line.starts_with(COPY_END) && !line.ends_with(" 0 lines dropped") {
            v.failures.push(line.to_string());
        }
        if line.contains(DONE) {
            done = Some(line.to_string());
        }
        if [
            "cpu ",
            "sgi ",
            "obj ",
            "qsbr ",
            "smp",
            "TEST ",
            "TESTS ",
            "KERNEL_STATS",
        ]
        .iter()
        .any(|p| line.starts_with(p))
        {
            v.lines.push(line.to_string());
        }
    }
    v.cpus = up.max(1);
    match done {
        None => v.failures.push("no TESTS DONE line".into()),
        Some(d) if !d.ends_with("failed=0") => v.failures.push(d),
        Some(_) => {}
    }
    if want != 0 && v.cpus != want {
        v.failures
            .push(format!("{} CPUs are up, {want} were asked for", v.cpus));
    }
    if v.cpus > 1 {
        let n = v.cpus;
        let need = [
            format!(
                "sgi        {n} CPUs, all {} pairs: ping and pong ok",
                n * (n - 1)
            ),
            format!("obj        {n} CPUs, "),
            format!("qsbr       {n} CPUs: a period ended"),
            format!("smp: {n} CPUs, threads ran together on every CPU"),
            format!("thread that read it on CPU {}", n - 1),
            format!("with each further CPU of {n} lost no wake-up"),
            format!("stopped the threads of the child on {n} CPUs"),
        ];
        for line in need {
            if !text.contains(&line) {
                v.failures.push(format!("no line with {line:?}"));
            }
        }
    }
    v
}

/// The report of a verdict.
pub(crate) fn report(v: &Verdict) -> String {
    let mut o = String::new();
    for l in &v.lines {
        let _ = writeln!(o, "{l}");
    }
    if !v.shares.is_empty() {
        let list: Vec<String> = v
            .shares
            .iter()
            .map(|s| format!("{}.{}", s / 10, s % 10))
            .collect();
        let mut sorted = v.shares.clone();
        sorted.sort_unstable();
        let at = |i: usize| format!("{}.{} %", sorted[i] / 10, sorted[i] % 10);
        let _ = writeln!(
            o,
            "wait for OBJ, share of kernel time, {} CPUs, {} report(s): median {}, least {}, most {} (each: {})",
            v.cpus,
            v.shares.len(),
            at(sorted.len() / 2),
            at(0),
            at(sorted.len() - 1),
            list.join(" ")
        );
    }
    if v.failures.is_empty() {
        let _ = writeln!(o, "smp-check: PASS on {} CPU(s)", v.cpus);
    } else {
        for f in &v.failures {
            let _ = writeln!(o, "smp-check: FAIL: {f}");
        }
    }
    o
}

fn read(path: &str, want: usize) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    finish(&judge(&text, want))
}

fn finish(v: &Verdict) -> Result<(), String> {
    print!("{}", report(v));
    if v.failures.is_empty() {
        Ok(())
    } else {
        Err("smp-check failed".into())
    }
}

pub(crate) fn command(args: &[String]) -> Result<(), String> {
    const USAGE: &str = "usage: xtask smp-check [CPUS] [--measure] [--soak] [--efi] [--ram GIB] | smp-check read FILE [CPUS]";
    if args.first().is_some_and(|a| a == "read") {
        let path = args.get(1).ok_or(USAGE)?;
        let want = args
            .get(2)
            .map_or(Ok(0), |n| n.parse())
            .map_err(|_| USAGE)?;
        return read(path, want);
    }
    let mut ram = None;
    let mut cpus = 8;
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        if a == "--ram" {
            ram = Some(
                rest.next()
                    .ok_or(USAGE)?
                    .parse::<u32>()
                    .map_err(|_| USAGE)?,
            );
        } else if !a.starts_with("--") {
            cpus = a.parse().map_err(|_| USAGE)?;
        }
    }
    if !(1..=8).contains(&cpus) {
        return Err(USAGE.into());
    }
    let has = |f: &str| args.iter().any(|a| a == f);
    let soak = has("--soak");
    let a = artifacts(has("--measure"), soak)?;
    let m = &qemu::VIRT_V3;
    let cmd = if has("--efi") {
        let disk = crate::target_dir().join("efi-disk-smp-check.raw");
        efi::make_disk(&efi::build_loader(&[])?, &a, &disk)?;
        let mut c = efi::command(m, &efi::firmware()?, &disk, true, "smp-check")?;
        c.args(["-smp", &cpus.to_string()]);
        c
    } else {
        let mut c = qemu::command(m, &a.image, Some(&a.boot_image));
        c.args(["-smp", &cpus.to_string()]).args(qemu::HEADLESS);
        c
    };
    let mut cmd = cmd;
    if let Some(gib) = ram {
        cmd.args(["-m", &format!("{gib}G")]);
    }
    let limit = Duration::from_secs(if soak { 5400 } else { 1800 });
    late_console(cmd, limit, cpus, Path::new(&a.elf))
}

/// Runs `cmd` and judges it as a console that connects after the run is over: the start must
/// wait for it, the machine must stay up, and what comes after the live end line must have a
/// whole copy of the log that passes.
fn late_console(cmd: Command, limit: Duration, cpus: usize, elf: &Path) -> Result<(), String> {
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    run.expect("smp-check: the tests start in", limit)?;
    let waiting = Instant::now();
    run.expect_line(
        "the line of the start",
        |l| l == "smp-check: the tests start",
        limit,
    )?;
    let waited = waiting.elapsed();
    run.expect(DONE, limit)?;
    let done = Instant::now();
    let live = run.lines().len();
    run.expect(COPY_END, Duration::from_secs(120))?;
    run.expect("init exited with code", Duration::from_secs(600))?;
    let held = done.elapsed();
    let lines = run.lines();
    symbolize::backtrace(lines, elf);
    let late = lines[live.min(lines.len())..].join("\n");
    let mut v = judge(&late, cpus);
    // The rows of the counters were written before the console came.
    v.shares = shares_of(&lines.join("\n"));
    if waited < WAITED {
        v.failures.push(format!(
            "the start waited {} s for the console, not {} s or more",
            waited.as_secs(),
            WAITED.as_secs()
        ));
    }
    if held < HELD {
        v.failures.push(format!(
            "the machine stayed up {} s past the end line, under {} s",
            held.as_secs(),
            HELD.as_secs()
        ));
    }
    if last_copy(&late).is_none() {
        v.failures
            .push("no whole copy of the log after the end".into());
    } else {
        println!(
            "smp-check: a copy of the log is {} bytes",
            last_copy(&late).map_or(0, str::len)
        );
    }
    finish(&v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn console(n: usize, done: &str) -> String {
        let mut t = String::new();
        for i in 0..n {
            let _ = writeln!(t, "cpu {i}      MPIDR 0x8000000{i} EL1 timer ok");
        }
        let _ = writeln!(
            t,
            "sgi        {n} CPUs, all {} pairs: ping and pong ok",
            n * (n - 1)
        );
        let _ = writeln!(
            t,
            "obj        {n} CPUs, 16000 sections: exclusion ok, longest wait 5 ticks"
        );
        let _ = writeln!(t, "qsbr       {n} CPUs: a period ended after 3 ticks");
        let _ = writeln!(t, "smp: {n} CPUs, threads ran together on every CPU");
        let _ = writeln!(
            t,
            "smp: a page unmapped on CPU 0 faulted the thread that read it on CPU {}",
            n - 1
        );
        let _ = writeln!(
            t,
            "smp: 20000 pairs of calls with CPU 1 and 2000 with each further CPU of {n} lost no wake-up"
        );
        let _ = writeln!(
            t,
            "smp: suspend and kill stopped the threads of the child on {n} CPUs"
        );
        for (window, wait) in [(1, 100), (2, 300)] {
            for c in 0..n {
                let _ = writeln!(
                    t,
                    "smp-measure cpu {c}: entries 5, kernel 1000 ticks, longest entry 9, OBJ taken 4 times, wait {wait} ticks, longest wait 2"
                );
            }
            let _ = writeln!(t, "smp soak: window {window} ends, 100 calls of CPU 0");
        }
        let _ = writeln!(t, "{done}");
        t
    }

    #[test]
    fn a_whole_run_of_eight_cpus_passes_and_gives_the_shares_of_each_window() {
        let v = judge(&console(8, "TESTS DONE total=32 failed=0"), 8);
        assert_eq!(v.failures, Vec::<String>::new());
        assert_eq!(v.cpus, 8);
        assert_eq!(v.shares, [100, 300]);
        assert!(report(&v).contains("median 30.0 %, least 10.0 %, most 30.0 %"));
    }

    #[test]
    fn the_last_whole_copy_of_the_log_is_judged() {
        let body = console(8, "TESTS DONE total=32 failed=0");
        // A console that came in the middle of one copy has the next one whole. The rows of
        // the counters, which no copy holds, are read from all of it.
        let rows: String = body
            .lines()
            .filter(|l| l.starts_with("smp-measure cpu "))
            .map(|l| format!("{l}\n"))
            .collect();
        let kept: String = body
            .lines()
            .filter(|l| !l.starts_with("smp-measure cpu "))
            .map(|l| format!("{l}\n"))
            .collect();
        let copy = format!("{COPY_BEGIN}\n{kept}{COPY_END}: 9 bytes, 0 lines dropped\n");
        let late = format!("{rows}{}{copy}", &copy[copy.len() / 2..]);
        let v = judge(&late, 8);
        assert_eq!(v.failures, Vec::<String>::new());
        assert_eq!((v.cpus, v.shares), (8, vec![100, 300]));
        // Twice over, and the next one cut: the counts stay those of one.
        let v = judge(&format!("{rows}{copy}{copy}{}", &copy[..copy.len() / 2]), 8);
        assert_eq!((v.cpus, v.shares), (8, vec![100, 300]));
        let dropped = copy.replace(" 0 lines dropped", " 3 lines dropped");
        assert!(
            judge(&dropped, 8)
                .failures
                .iter()
                .any(|f| f.contains("3 lines"))
        );
        let panicked = copy.replace("TESTS DONE total=32 failed=0", "panic: panicked at x");
        assert!(
            judge(&panicked, 8)
                .failures
                .iter()
                .any(|f| f.starts_with("panic:"))
        );
    }

    #[test]
    fn a_missing_cpu_a_failed_test_and_a_run_that_did_not_end_fail() {
        let v = judge(&console(4, "TESTS DONE total=32 failed=0"), 8);
        assert!(v.failures.iter().any(|f| f.contains("4 CPUs are up")));
        let v = judge(&console(2, "TESTS DONE total=32 failed=1"), 2);
        assert!(v.failures.iter().any(|f| f.contains("failed=1")));
        let v = judge(&console(2, "TEST smp_x FAIL why"), 2);
        assert!(v.failures.iter().any(|f| f.contains("smp_x")));
        assert!(v.failures.iter().any(|f| f.contains("no TESTS DONE")));
        let text = console(2, "TESTS DONE total=32 failed=0").replace("lost no wake-up", "");
        assert!(!judge(&text, 2).failures.is_empty());
    }
}
