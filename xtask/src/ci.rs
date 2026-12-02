// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask ci`: the checks of a change, run to the end and reported
//! together.
//!
//! The checks are steps. Every step runs even when an earlier one failed,
//! except a step whose builds failed: that one is skipped and says which
//! step it waited for. The run ends with a summary of the steps (outcome,
//! time, first line of the reason) and fails when any step failed.
//!
//! `--group NAME` runs one part of the steps, so that the jobs of a CI
//! workflow can run the parts on machines of their own; no `--group` runs
//! them all. Every guest probe belongs to exactly one group (a test
//! checks that the groups together are the whole list). The `build` group
//! builds what the other groups need and the others rebuild nothing that
//! it left up to date.
//!
//! A guest probe has a kind. A `Correct` probe fails the run when it fails.
//! A `Timing` probe is one whose failure is told in ticks, seconds, rates or late
//! frames, which a slow runner can cause without a fault in the code: when it fails, it runs once
//! more alone on the runner (the lane `SOLO`, after the others), and the second run decides.
//! The log has the line `TIMING-RETRY: <probe>: first run failed: <message>` for each retry.
//! A probe in `QUARANTINE` runs and prints its result, and its failure does not fail the run (the
//! log has the line `QUARANTINED: ...`); an entry lives 14 days at most and a host test fails
//! on an entry that is past its date.

use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{Variant, jobs};

/// Groups of the guest probes, equal in expected time.
const GUEST_GROUPS: usize = 3;
/// Parts of the Open POSIX run, equal in expected time.
const OPEN_POSIX_PARTS: usize = 3;

/// The groups, in the order of a run without `--group`.
pub fn groups() -> Vec<String> {
    let mut all: Vec<String> = ["build", "host", "kernel", "os-test"]
        .map(str::to_owned)
        .to_vec();
    all.extend((1..=OPEN_POSIX_PARTS).map(|n| format!("open-posix-{n}")));
    all.extend((1..=GUEST_GROUPS).map(|n| format!("guests-{n}")));
    all.push("net".to_owned());
    all.push("budgets".to_owned());
    all
}

const RELIBC: &str = "relibc";
const LIBC_SO: &str = "libc.so";
const BASE: &str = "BusyBox and base packages";
const ADDONS: &str = "add-on packages";
const GAMES: &str = "game packages";
const LVGL_HOST: &str = "lvgl host reference";
const DEQP: &str = "dEQP, Mesa and libc++";
const WESTON: &str = "Wayland stack";
const NET_PACKAGES: &str = "network packages";
const KERNELS: &str = "kernel images";
const IMAGES: &str = "boot images";
const OS_TEST_OBJECTS: &str = "os-test objects";
const OPEN_POSIX_OBJECTS: &str = "Open POSIX objects";

/// What every boot needs built.
const BOOT_NEEDS: [&str; 5] = [RELIBC, BASE, ADDONS, KERNELS, IMAGES];
/// What a guest probe needs: the dynamic programs of tests/posix-so run in
/// the groups of the guests.
const GUEST_NEEDS: [&str; 6] = [RELIBC, BASE, ADDONS, KERNELS, IMAGES, LIBC_SO];

struct Step {
    name: String,
    group: String,
    needs: Vec<&'static str>,
    run: Box<dyn FnOnce() -> Result<(), String>>,
}

fn step(
    group: &str,
    name: &str,
    needs: &[&'static str],
    run: impl FnOnce() -> Result<(), String> + 'static,
) -> Step {
    Step {
        name: name.to_owned(),
        group: group.to_owned(),
        needs: needs.to_vec(),
        run: Box::new(run),
    }
}

/// The lints of `ci_lints`: each one runs, the failed ones are named at the
/// end.
#[derive(Default)]
pub struct Lints {
    total: usize,
    failed: Vec<String>,
}

impl Lints {
    pub fn lint(&mut self, cmd: &mut Command) {
        let args: Vec<String> = cmd
            .get_args()
            .take_while(|a| *a != "--")
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let mut label = args.join(" ");
        if label.len() > 90 {
            label.truncate(label.floor_char_boundary(90));
            label.push_str("...");
        }
        self.total += 1;
        if let Err(e) = super::run_cmd(cmd) {
            println!("== FAILED lint: {label}: {e}");
            self.failed.push(label);
        }
    }

    pub fn finish(self) -> Result<(), String> {
        if self.failed.is_empty() {
            return Ok(());
        }
        Err(format!(
            "{} of {} lints failed: {}",
            self.failed.len(),
            self.total,
            self.failed.join("; ")
        ))
    }
}

/// The jobs of the boots that are not os-test's, split by their group:
/// the quick checks of the kernel and the images, and the probes of the
/// services and of the POSIX layer, shared by `GUEST_GROUPS` groups.
struct Split {
    kernel: Vec<String>,
    guests: Vec<Vec<String>>,
    /// The probes of the network (`NET_PREFIX`), which have a group of
    /// their own and no weight.
    net: Vec<String>,
    /// The probes of `BUDGET_NAMED`, in their order.
    budgets: Vec<String>,
}

/// The probes with this start of their name run in the group `net`.
const NET_PREFIX: &str = "net-";
/// The probes of the group `net` that do not start with the prefix.
const NET_NAMED: [&str; 17] = [
    "posix-net",
    "fstack-probe",
    "fast-probe",
    "fast-probe-crash",
    "fstack-device",
    "fast-layer",
    "fast-nginx",
    "fast-nginx-crash",
    "fast-nginx-steps",
    "fast-scale",
    "fast-switch",
    "fast-switch-kill",
    "fast-switch-idle",
    "fast-switch-steps",
    "fast-switch-saturate",
    "fast-switch-share",
    "switch-probe",
];

/// Expected seconds of the probes, from a run on the CI machine. A probe
/// not in the table counts as `DEFAULT_WEIGHT`.
const WEIGHTS: &[(&str, u32)] = &[
    ("ext4ro", 2),
    ("ramfs", 10),
    ("posix-abi", 75),
    ("posix-orphans", 11),
    ("posix-threads", 94),
    ("posix-cancel-input", 28),
    ("posix-shared", 40),
    ("posix-input", 50),
    ("posix-interrupt", 54),
    ("posix-tty", 22),
    ("posix-tty-control-steps", 29),
    ("posix-tty-steps", 30),
    ("relibc-hello", 23),
    ("relibc-threads", 23),
    ("cxx-probe", 20),
    ("gles-probe", 130),
    ("gles-probe steps", 72),
    ("deqp-smoke", 186),
    ("posix-files", 29),
    ("posix-files steps", 31),
    ("posix-procs", 103),
    ("posix-procs EL2", 52),
    ("posix-map EL2", 14),
    ("posix-interrupt EL2", 10),
    ("posix-spawn-churn", 43),
    ("posix-map", 40),
    ("posix-map big", 40),
    ("posix-so", 20),
    ("posix-resources", 14),
    ("posix-sync", 10),
    ("posix-math", 10),
    ("posix-park", 15),
    ("posix-fifo", 26),
    ("posix-fifo steps", 33),
    ("posix-lifetimes", 41),
    ("posix-lock-ring", 26),
    ("posix-shares", 12),
    ("posix-shares smp 4", 40),
    ("posix-lock-core", 40),
    ("posix-lock-pages", 50),
    ("posix-lock-queue-core", 24),
    ("posix-jobs", 18),
    ("loader-channels", 19),
    ("image-gates", 5),
    ("ramfs-cleanup", 4),
    ("posix-poll", 26),
    ("posix-sock", 25),
    ("posix-sock-steps", 11),
    ("posix-ipc", 12),
    ("posix-ipc-steps", 12),
    ("posix-pty", 12),
    ("posix-pty-steps", 18),
    ("busybox", 17),
    ("ash", 17),
    ("ash-dialog", 80),
    ("nano-dialog", 22),
    ("htop-dialog", 45),
    ("cpus-dialog smp 1", 60),
    ("cpus-dialog smp 4", 30),
    ("ncdu-dialog", 40),
    ("doom-headless", 70),
    ("ash-shell-exit", 1),
    ("bash-shell-exit", 5),
    ("bash-dialog", 41),
    ("ls", 8),
    ("rtbench-short", 49),
    ("boot 512M GICv2", 1),
    ("boot 512M GICv3", 1),
    ("boot EL2 GICv2", 1),
    ("boot EL2 GICv3", 1),
    ("boot 2G", 1),
    ("smp 4 GICv2", 2),
    ("smp 4 GICv3", 2),
    ("smp 4 EL2 GICv2", 2),
    ("smp 4 EL2 GICv3", 2),
    ("smp 4 CPU_ON refused", 2),
    ("smp 4 window", 2),
    ("posix-threads smp 4", 40),
    ("posix-procs smp 4", 60),
    ("relibc-hello smp 4", 5),
    ("relibc-threads smp 4", 15),
    ("posix-sync smp 4", 6),
    ("posix-lock-core smp 4", 10),
    ("posix-lock-queue-core smp 4", 10),
    ("ramfs smp 4", 5),
    ("smp 4 asid", 10),
    ("smp 4 probes GICv2", 25),
    ("smp 4 probes GICv3", 25),
    ("smp 4 probes EL2 GICv2", 25),
    ("smp 4 probes EL2 GICv3", 25),
    ("smp 4 checks", 25),
    ("smp 4 cpu check", 5),
    ("console dialog 512M", 2),
    ("trace dialog 512M", 4),
    ("console dialog GICv3", 6),
    ("bad boot images", 1),
    ("init fault", 1),
    ("panic log", 1),
    ("fault report", 4),
    ("stack overflow", 9),
    ("test build symbols", 4),
    ("strict panic", 5),
    ("no u128 division", 4),
    ("shipping init", 1),
    ("init tests 512M icount", 2),
    ("init tests 2G icount", 2),
    ("service tests 512M", 3),
    ("service tests GICv3", 3),
    ("bad tables", 1),
    ("kernel tests 512M", 1),
    ("kernel tests 2G", 1),
    ("kernel tests GICv3", 1),
    ("kernel tests EL2", 1),
    ("kernel tests smp 4", 2),
    ("kernel tests 512M icount", 1),
    ("kernel tests 2G icount", 1),
    ("tty", 10),
    ("console-lines", 6),
    ("entropy", 6),
    ("pci-walk", 4),
    ("blk-probe", 15),
    ("blk-probe GICv3", 10),
    ("blk-faults", 8),
    ("store-probe", 75),
    ("store-probe steps", 25),
    ("nvme-persist", 80),
    ("nvme-persist breaks", 90),
    ("nvme-persist lba4096", 80),
    ("nvme-persist mdts1", 80),
    ("nvme-persist steps", 500),
    ("nvme-persist key", 100),
    ("users", 20),
    ("nvme-persist key nodisk", 25),
    ("nvme-persist key wrongdisk", 20),
    ("nvme-persist key wrongdisk breaks", 10),
    ("nvme-persist key wrongdisk blank", 20),
    ("nvme-persist key wrongdisk blank breaks", 30),
    ("nvme-persist key foreign", 15),
    ("nvme-persist key image", 40),
    ("nvme-persist key image grown", 35),
    ("nvme-persist upgrade", 35),
    ("nvme-persist blk-probe", 20),
    ("nvme-persist shutdown", 10),
    ("nvme-persist stop-handlers", 100),
    ("nvme-persist stop-handlers breaks", 50),
    ("store-crash", 25),
    ("data-probe", 12),
    ("data-crash", 130),
    ("init-wait", 55),
    ("pkg-slot", 12),
    ("gpu-probe", 8),
    ("input-probe", 40),
    ("posix-random", 19),
    ("posix-random-steps", 19),
    ("posix-random-net", 20),
    ("posix-random-net-steps", 25),
    ("posix-random-net-two", 20),
    ("posix-random-net-two-steps", 25),
    ("posix-display", 20),
    ("data-posix", 25),
    ("data-posix write", 40),
    ("data-fast", 75),
    ("data-atomic", 235),
    ("data-steps", 195),
    ("layer-probe steps", 63),
    ("efi breaks", 53),
    ("layer-names-probe", 12),
    ("layer-names-probe breaks", 20),
    ("layer-steps", 1000),
    // Measured (30 November): the seven breaks took 2, 284, 285, 29, 311, 421 and 408 s.
    ("layer-steps break one-step", 6),
    ("layer-steps break slots", 565),
    ("layer-steps break compact-one-step", 565),
    ("layer-steps break change-one-step", 58),
    ("layer-steps break copy-in-loop", 620),
    ("layer-steps break hash-in-loop", 835),
    ("layer-steps break commit-budgeted", 810),
    ("layer-restart", 20),
    ("layer-restart breaks", 15),
    ("layer-posix", 15),
    ("layer-posix breaks", 150),
    ("layer-posix write", 30),
    ("layer-posix write breaks", 45),
    ("layer-posix copy", 70),
    ("layer-posix copy breaks", 190),
    ("layer-posix copy race", 20),
    ("layer-posix copy full", 45),
    ("layer-posix freeze", 50),
    ("layer-posix freeze breaks", 90),
    ("layer-tamper", 30),
    ("layer-tamper breaks", 25),
    ("layer-cut seal", 45),
    ("layer-posix rollback", 46),
    ("layer-posix rollback breaks", 40),
    ("layer-cut freeze", 50),
    ("layer-cut rollback", 48),
    ("layer-cut squash", 120),
    ("layer-cut remove", 93),
    ("layer-cut copy", 170),
    ("layer-cut breaks", 65),
    ("layer-posix ash", 12),
    ("layer-posix script", 12),
    ("layer-posix script breaks", 12),
    ("layer-posix boot", 15),
    ("layer-posix boot breaks", 55),
    ("data-posix absent-break", 12),
    ("vi-dialog", 30),
    ("posix-window", 25),
    ("desk-probe --api", 30),
    ("desk-probe", 60),
    ("desk-probe many", 25),
    ("desk-probe many steps", 40),
    ("desk-probe sixteen", 20),
    ("wfd-probe", 105),
    ("wfc-probe", 202),
    ("display-probe", 25),
    ("lvgl-probe", 74),
    ("comp-late-probe", 25),
    ("comp-probe breaks", 75),
    ("frame-probe", 73),
    ("layer-probe", 55),
    ("entropy seed", 50),
    ("comp-probe", 75),
    ("posix-net wait-churn smp 2", 80),
    ("its breaks", 50),
    ("posix-random-restart", 90),
    ("focus-probe", 75),
    ("its slow", 75),
];
const DEFAULT_WEIGHT: u32 = 20;

/// The probes that take a few seconds each: boots of the kernel's own
/// tests, of the images and of their faults.
const KERNEL_PREFIXES: &[&str] = &[
    "boot ",
    "smp ",
    "console dialog",
    "trace dialog",
    "bad ",
    "init fault",
    "panic log",
    "fault report",
    "stack overflow",
    "test build symbols",
    "strict panic",
    "no u128 division",
    "shipping init",
    "init tests",
    "service tests",
    "kernel tests",
];

/// The probes of the group `budgets`: the budgets of the services and the breaks of the budgets.
/// `budget-breaks` is an 18-minute flood of builds and boots, so the group has a runner of its
/// own and runs them one after the other: no short timing test of the kernel group shares a host
/// with it.
const BUDGET_NAMED: [&str; 2] = ["service-budget", "budget-breaks"];

/// The long or load-heavy probes: floods of connections, boots of many crash points or of
/// builds, and boots on four CPUs of the host. A group runs the other probes first, two at a
/// time, and these after them, so that no wall-clock check of a probe without `-icount` (the
/// latencies of the kernel tests, the watchdog of init, the deadlines of the guests) runs
/// beside one of these on the same runner. Floods share the second lane with each other.
const HEAVY: [&str; 13] = [
    "smp 4 window",
    "smp 4 asid",
    "store-crash",
    "data-crash",
    "random restart breaks",
    "efi breaks",
    "layer-probe steps",
    "posix-procs smp 4",
    "net-probe",
    "fstack-device",
    "fast-scale",
    "fast-switch",
    "posix-threads smp 4",
];

/// The probes that run alone on their runner, after the other lanes: the steps of the NVMe
/// service are read from the start of the console, where the kernel log loses records when the
/// host is slow (stafeto/stafeto#455), so no other QEMU may run beside it.
const SOLO: [&str; 1] = ["nvme-persist steps"];

/// How the failure of a probe is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A failure is a fault of the code or of the probe: the run fails.
    Correct,
    /// The failure is told in ticks, seconds, rates or late frames: the probe runs once more
    /// alone, and the second run decides.
    Timing,
}

/// The probes of kind `Timing`; every other probe is `Correct`. Each one fails by a number that
/// depends on the pace of the host or on the order of events that the host's scheduler decides
/// (the messages of the probes name the limit: `past its limit`, `late N`, `bound ... s`).
const TIMING: &[&str] = &[
    // Late frames and the longest composition against a bound in microseconds.
    "frame-probe",
    // Ticks of a step past 0.9 of term B, and the wait for an echo past its limit.
    "net-probe",
    // The seconds of a flood against a bound; the rate of the loop below the switch in every
    // window of 10 ms.
    "fast-switch-saturate",
    "fast-switch-share",
    // The seconds of the whole probe (`PROBE_WITHIN`), and the steps of the demo.
    "lvgl-probe",
    // 60 seconds for the probe to end, and the steps of the lock pages.
    "posix-lock-pages",
    // The time of a disk operation of the write phase against the read phase (a ratio).
    "data-fast",
    // The window of a race between four CPUs that TCG makes narrow or wide (stafeto#619).
    "smp 4 window",
    // The console lines the kernel log loses on a slow host (stafeto#455); runs in `SOLO`.
    "nvme-persist steps",
    // The limits in ticks of one round of the benchmark.
    "rtbench-short",
    // The probes that judge the steps of a service under -icount against the bound B (a step
    // `past 0.9 of term B`, a call that took more ticks than `RAM_STEP_MAX`).
    "posix-tty-control-steps",
    "posix-tty-steps",
    "gles-probe steps",
    "posix-files steps",
    "posix-fifo steps",
    "layer-probe steps",
    "posix-sock-steps",
    "posix-ipc-steps",
    "posix-pty-steps",
    "store-probe steps",
    "posix-random-steps",
    "posix-random-rejoin-steps",
    "posix-random-net-steps",
    "posix-random-net-two-steps",
    "data-steps",
    "layer-steps",
    "desk-probe many steps",
    "fast-nginx-steps",
    "fast-switch-steps",
];

/// The kind of a probe.
pub fn kind(name: &str) -> Kind {
    if TIMING.contains(&name) {
        Kind::Timing
    } else {
        Kind::Correct
    }
}

/// The probes whose failure does not fail the run: the probe, the issue that tracks it and the
/// last day of the entry (`YYYY-MM-DD`). Each one needs a date of addition in `QUARANTINE_ADDED`;
/// an entry lives 14 days from it at most. The probe runs, its result is printed, and a failure
/// leaves the line `QUARANTINED: <probe> (#<issue>, until <date>): <message>`.
const QUARANTINE: &[(&str, u32, &str)] = &[];

/// The day each entry of `QUARANTINE` was added: the probe and the date (`YYYY-MM-DD`).
const QUARANTINE_ADDED: &[(&str, &str)] = &[];

/// The longest life of an entry of `QUARANTINE`, in days.
const QUARANTINE_DAYS: i64 = 14;

/// The day number of a date `YYYY-MM-DD` (days since 1970-01-01), or `None` for any other text.
fn day_number(date: &str) -> Option<i64> {
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |from: usize, to: usize| date.get(from..to)?.parse::<i64>().ok();
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from the civil date (the algorithm of H. Hinnant).
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Today as a day number: the one place the quarantine reads the clock.
fn today() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs / 86_400).unwrap_or(0)
}

/// The entry of `table` for `name`, when it is not past its day at `today`: the issue and the
/// last day.
fn quarantined_in(
    table: &'static [(&'static str, u32, &'static str)],
    name: &str,
    today: i64,
) -> Option<(u32, &'static str)> {
    table
        .iter()
        .find(|(n, _, until)| *n == name && day_number(until).is_some_and(|d| today <= d))
        .map(|&(_, issue, until)| (issue, until))
}

/// What is wrong with a quarantine table: an entry past its day, a probe that is not in `known`,
/// a date that is no date, an entry with no date of addition (or two), and a life longer than
/// `QUARANTINE_DAYS` from the addition.
fn quarantine_problems(
    table: &[(&str, u32, &str)],
    added: &[(&str, &str)],
    known: &[String],
    today: i64,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, issue, until) in table {
        let label = format!("{name} (#{issue}, until {until})");
        if !known.iter().any(|k| k == name) {
            problems.push(format!("{label}: not a known probe"));
        }
        let Some(last) = day_number(until) else {
            problems.push(format!("{label}: the date is not YYYY-MM-DD"));
            continue;
        };
        if last < today {
            problems.push(format!(
                "{label}: past its day, fix the probe or remove the entry"
            ));
        }
        let dates: Vec<&str> = added
            .iter()
            .filter(|(n, _)| n == name)
            .map(|&(_, d)| d)
            .collect();
        match dates.as_slice() {
            [date] => match day_number(date) {
                Some(first) if last - first > QUARANTINE_DAYS => problems.push(format!(
                    "{label}: {} days from {date}, the limit is {QUARANTINE_DAYS}",
                    last - first
                )),
                Some(_) => {}
                None => problems.push(format!("{label}: the date of addition is not YYYY-MM-DD")),
            },
            _ => problems.push(format!(
                "{label}: needs exactly one date of addition in QUARANTINE_ADDED"
            )),
        }
    }
    for (name, _) in added {
        if !table.iter().any(|(n, _, _)| n == name) {
            problems.push(format!(
                "{name}: a date of addition with no entry in QUARANTINE"
            ));
        }
    }
    problems
}

/// What follows a failed run of a probe: the number of runs it has had (1 or 2) decides.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Run it once more, alone.
    Retry,
    /// The failure stands.
    Fail,
}

/// A `Timing` probe that failed its first run gets a second; nothing else is run again.
fn after_failure(kind: Kind, runs: u32) -> Verdict {
    if kind == Kind::Timing && runs == 1 {
        Verdict::Retry
    } else {
        Verdict::Fail
    }
}

/// The line of a retry, for the logs to count.
fn retry_line(name: &str, first: &str) -> String {
    format!(
        "TIMING-RETRY: {name}: first run failed: {}",
        first_line(first)
    )
}

/// The line of a quarantined probe's result.
fn quarantine_line(name: &str, issue: u32, until: &str, message: &str) -> String {
    format!(
        "QUARANTINED: {name} (#{issue}, until {until}): {}",
        first_line(message)
    )
}

/// The end of a probe: a quarantined probe's failure is printed and does not fail the run.
fn settle(
    name: &str,
    quarantine: Option<(u32, &str)>,
    result: Result<(), String>,
) -> Result<(), String> {
    match (result, quarantine) {
        (Ok(()), Some((issue, until))) => {
            println!("{}", quarantine_line(name, issue, until, "passed"));
            Ok(())
        }
        (Err(e), Some((issue, until))) => {
            println!("{}", quarantine_line(name, issue, until, &e));
            Ok(())
        }
        (result, None) => result,
    }
}

/// The verdict of a probe that has had its first run, `first`: a `Timing` probe that failed runs
/// again (`again`) at once, and the second result decides. The caller has the runner to itself.
fn judge_alone(
    name: &str,
    kind: Kind,
    quarantine: Option<(u32, &str)>,
    first: Result<(), String>,
    again: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let result = match first {
        Err(e) if after_failure(kind, 1) == Verdict::Retry => {
            println!("{}", retry_line(name, &e));
            again()
        }
        other => other,
    };
    settle(name, quarantine, result)
}

/// The probes of `Timing` kind whose first run failed in a lane that runs several at a time:
/// the name and the message of the first failure.
type Deferred = Arc<Mutex<Vec<(String, String)>>>;

/// A fresh job of the probe `name` (a job runs once).
fn fresh(name: &str) -> Result<jobs::Job, String> {
    only(super::boot_jobs(Vec::new()), &[name.to_owned()])
        .pop()
        .ok_or_else(|| format!("{name}: not a probe of the list"))
}

/// `job` with the judgement of its kind. In a lane of several probes at a time (`alone` false) a
/// `Timing` probe that fails is noted in `deferred` and passes for now: its second run is in the
/// lane `SOLO`. `first_failure` is the message of a first run that failed there, and then this
/// job is the second run.
fn guarded(
    job: jobs::Job,
    alone: bool,
    first_failure: Option<String>,
    deferred: &Deferred,
) -> jobs::Job {
    let deferred = Arc::clone(deferred);
    let (name, run) = job.into_parts();
    let label = name.clone();
    jobs::job(&label, move || {
        let kind = kind(&name);
        let today = today();
        let quarantine = quarantined_in(QUARANTINE, &name, today);
        if let Some(first) = first_failure {
            println!("{}", retry_line(&name, &first));
            return settle(&name, quarantine, run());
        }
        match run() {
            Err(e) if !alone && after_failure(kind, 1) == Verdict::Retry => {
                println!(
                    "TIMING-DEFERRED: {name}: the first run failed, the second is alone at the end of the group: {}",
                    first_line(&e)
                );
                deferred
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((name, e));
                Ok(())
            }
            first => judge_alone(&name, kind, quarantine, first, || {
                fresh(&name).and_then(|job| (job.into_parts().1)())
            }),
        }
    })
}

/// Runs the probes of `names` in three lanes: the others, then the `HEAVY` ones, each `njobs` at
/// a time, then the `SOLO` ones one at a time, and with them the second run of each `Timing`
/// probe that failed in the first two lanes. Every lane runs when an earlier one failed, and the
/// errors join.
fn run_lanes(names: &[String], njobs: usize) -> Result<(), String> {
    let lane_of = |n: &String| {
        if SOLO.contains(&n.as_str()) {
            2
        } else {
            usize::from(HEAVY.contains(&n.as_str()))
        }
    };
    let deferred: Deferred = Arc::default();
    let mut errors = Vec::new();
    for (lane, limit) in [(0, njobs), (1, njobs), (2, 1)] {
        let mut wanted: Vec<&String> = names.iter().filter(|n| lane_of(n) == lane).collect();
        if lane == 1 {
            wanted.sort_by_key(|n| std::cmp::Reverse(weight(n)));
        }
        let wanted: Vec<String> = wanted.into_iter().cloned().collect();
        let mut jobs = only(super::boot_jobs(Vec::new()), &wanted);
        jobs.sort_by_key(|j| wanted.iter().position(|n| n == j.name()));
        let mut jobs: Vec<jobs::Job> = jobs
            .into_iter()
            .map(|j| guarded(j, limit == 1, None, &deferred))
            .collect();
        if lane == 2 {
            let again: Vec<(String, String)> =
                std::mem::take(&mut *deferred.lock().unwrap_or_else(PoisonError::into_inner));
            for (name, first) in again {
                match fresh(&name) {
                    Ok(job) => jobs.push(guarded(job, true, Some(first), &deferred)),
                    Err(e) => errors.push(e),
                }
            }
        }
        if let Err(e) = jobs::run_all(jobs, limit) {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn weight(name: &str) -> u32 {
    WEIGHTS
        .iter()
        .find(|(n, _)| *n == name)
        .map_or(DEFAULT_WEIGHT, |(_, w)| *w)
}

/// The names of the boots of `ci` outside os-test, in their order, split:
/// longest first into the group with the least expected time.
fn split(names: &[String]) -> Split {
    let (budgets, names): (Vec<&String>, Vec<&String>) = names
        .iter()
        .partition(|n| BUDGET_NAMED.contains(&n.as_str()));
    let (net, others): (Vec<&String>, Vec<&String>) = names
        .into_iter()
        .partition(|n| n.starts_with(NET_PREFIX) || NET_NAMED.contains(&n.as_str()));
    let (kernel, rest): (Vec<&String>, Vec<&String>) = others
        .into_iter()
        .partition(|n| KERNEL_PREFIXES.iter().any(|p| n.starts_with(p)));
    let mut by_weight = rest.clone();
    by_weight.sort_by_key(|n| (std::cmp::Reverse(weight(n)), (*n).clone()));
    let mut load = [0u32; GUEST_GROUPS];
    let mut guests: Vec<Vec<String>> = vec![Vec::new(); GUEST_GROUPS];
    for name in by_weight {
        let at = (0..GUEST_GROUPS).min_by_key(|&g| (load[g], g)).unwrap_or(0);
        load[at] += weight(name);
        guests[at].push(name.clone());
    }
    // Inside a group the probes keep the order of the list.
    for group in &mut guests {
        group.sort_by_key(|n| rest.iter().position(|r| *r == n));
    }
    Split {
        kernel: kernel.into_iter().cloned().collect(),
        guests,
        net: net.into_iter().cloned().collect(),
        budgets: budgets.into_iter().cloned().collect(),
    }
}

/// The names of the probes of the kernel group.
pub fn kernel_boot_names() -> Vec<String> {
    split(&all_boot_names()).kernel
}

fn all_boot_names() -> Vec<String> {
    super::boot_jobs(Vec::new())
        .iter()
        .map(|j| j.name().to_owned())
        .collect()
}

fn only(list: Vec<jobs::Job>, names: &[String]) -> Vec<jobs::Job> {
    list.into_iter()
        .filter(|j| names.iter().any(|n| n == j.name()))
        .collect()
}

fn all_steps(njobs: usize) -> Vec<Step> {
    let mut steps = Vec::new();
    // What the other groups need, built once.
    steps.push(step("build", RELIBC, &[], super::relibc));
    steps.push(step("build", LIBC_SO, &[RELIBC], super::libc_so));
    steps.push(step("build", BASE, &[RELIBC], super::busybox_build));
    steps.push(step("build", ADDONS, &[RELIBC, BASE], super::nano_build));
    steps.push(step(
        "build",
        GAMES,
        &[RELIBC, BASE, ADDONS],
        super::doom::build_games,
    ));
    // The reference program of the LVGL demo on the host (the host tests run
    // it): built here, after the guest build of the same package, so the run
    // cache carries target/lvgl-host to the groups and the next run restores
    // it. On a cold cache the step downloads the LVGL archive (111 MB) and
    // checks its SHA-256: when the upstream host is down it fails with the
    // script's message naming the archive and its SHA-256, and the host
    // tests that need the reference fail with it.
    steps.push(step("build", LVGL_HOST, &[RELIBC, GAMES], || {
        super::run_cmd(super::build_script(super::root().join("tools/build-lvgl.py")).arg("--host"))
    }));
    // The test framework dEQP with the Mesa and libc++ it links (a fetch of
    // VK-GL-CTS and its sources, 8 minutes on a runner): built here, the run cache
    // carries target/deqp to the group of the job deqp-smoke, which then only
    // links the programs.
    steps.push(step("build", DEQP, &[RELIBC], super::deqp));
    // The Wayland stack of plan G8v (libffi, libwayland, libxkbcommon, pixman
    // for POSIX programs, weston): built and linked on the runner, so the digest
    // of the keymap and the generator of xkeyboard-config (Python 3.11 or newer)
    // are checked there. The packages are in no image before series 0.8.
    steps.push(step("build", WESTON, &[RELIBC], super::weston));
    steps.push(step(
        "build",
        NET_PACKAGES,
        &[RELIBC, BASE, ADDONS],
        super::net_build,
    ));
    steps.push(step("build", KERNELS, &[], || {
        for variant in [
            Variant::Normal,
            Variant::Test,
            Variant::TestEl0,
            Variant::TestIcount,
            Variant::TestIcountEl0,
        ] {
            super::build(variant)?;
        }
        Ok(())
    }));
    steps.push(step("build", IMAGES, &[], || {
        super::build_boot_image("boot-test.img", &super::TEST_PROGRAMS, super::TEST_PROFILE)?;
        super::build_boot_image("boot-svc.img", &super::SVC_PROGRAMS, super::TEST_PROFILE)?;
        Ok(())
    }));
    steps.push(step("build", OS_TEST_OBJECTS, &[RELIBC, BASE], || {
        for extra in [None, Some("--full-basic")] {
            let mut cmd = super::build_script(super::root().join("tools/build-os-test.py"));
            cmd.args(extra);
            super::run_cmd(&mut cmd)?;
        }
        Ok(())
    }));
    steps.push(step("build", OPEN_POSIX_OBJECTS, &[RELIBC, BASE], || {
        super::run_cmd(&mut super::build_script(
            super::root().join("tools/build-open-posix.py"),
        ))
    }));

    // The checks that read the repository and run on the host.
    steps.push(step("host", "packages check", &[], super::packages::check));
    steps.push(step("host", "licences", &[RELIBC], || {
        super::run_cmd(Command::new("python3").arg(super::root().join("tools/check-licenses.py")))
    }));
    // The tree of third-party/littlefs is the release plus the change its STAFETO-CHANGES.md states.
    steps.push(step("host", "littlefs sources", &[], || {
        super::run_cmd(Command::new("python3").arg(super::root().join("tools/check-littlefs.py")))
    }));
    steps.push(step(
        "host",
        "no transport-probe feature",
        &[],
        super::no_transport_probe,
    ));
    // The quota of the network service's records covers what the service
    // charges to it (netd_quota.rs).
    steps.push(step("host", "netd quota", &[], super::netd_quota::check));
    // The largest restart of a record of the base table fits the pages init
    // keeps free (init_reserve.rs).
    steps.push(step(
        "host",
        "init reserve",
        &[],
        super::init_reserve::check,
    ));
    // The tables of the shell with the layer service (the feature `layered-root`, which xtask gives
    // the shell images by default) hold the checks of the tables as the plain ones do.
    steps.push(step("host", "init tests with layered-root", &[], || {
        super::run_cmd(super::cargo().args([
            "test",
            "--package",
            "init",
            "--lib",
            "--features",
            "layered-root",
        ]))
    }));
    steps.push(step("host", "counter read sites", &[], || {
        super::disasm::check_counter_read_sites(&super::root())
    }));
    steps.push(step("host", "layer C names", &[], super::layer_c_names));
    steps.push(step("host", "no Cyrillic", &[], || {
        super::cyrillic::check(&super::root())
    }));
    steps.push(step("host", "fmt", &[], || {
        super::run_cmd(super::cargo().args(["fmt", "--all", "--check"]))
    }));
    steps.push(step("host", "clippy", &[], super::ci_lints));
    steps.push(step(
        "host",
        "host tests",
        &[LIBC_SO, LVGL_HOST],
        super::host_tests,
    ));
    // The headers of os-test (include, namespace) compile and link against
    // the sysroot, and the interfaces of POSIX.1-2024 are in the archives:
    // what passed once passes (tests/os-test/headers-pass.txt,
    // tests/posix/coverage-pass.txt). Builds on the host only.
    steps.push(step("host", "os-test headers", &[RELIBC], || {
        super::os_test_headers(&[])
    }));
    steps.push(step("host", "POSIX coverage", &[RELIBC], || {
        super::coverage::run(&[])
    }));
    steps.push(step("host", "kernel stack depth", &[], || {
        super::wcet::run(&["stack".to_owned()])
    }));
    steps.push(step("host", "shipping disassembly", &[KERNELS], || {
        let a = super::build(Variant::Normal)?;
        let objdump = super::llvm_tool("llvm-objdump")?;
        super::disasm::shipping(&a.elf, &objdump)?;
        super::disasm::smp_order(&a.elf, &objdump)
    }));

    // Boots.
    let names = all_boot_names();
    let Split {
        kernel,
        guests,
        net,
        budgets,
    } = split(&names);
    steps.push(step(
        "kernel",
        "kernel and image boots",
        &BOOT_NEEDS,
        move || run_lanes(&kernel, njobs),
    ));
    // Checks that read the host's time on TCG run alone, after the rest.
    steps.push(step("kernel", "timing boots", &BOOT_NEEDS, || {
        jobs::run_all(super::timing_jobs(), 1)
    }));
    // Every take of OBJ in the kernel is a place on the list (obj_sites.rs).
    steps.push(step("kernel", "obj lock sites", &[], || {
        super::obj_sites::check(&super::root())
    }));
    steps.push(step(
        "kernel",
        "trace plugin",
        &BOOT_NEEDS,
        super::wcet::smoke,
    ));
    // Prints the computed bound against the measure of each call; it fails
    // only when the analysis itself breaks (an annotation names no function,
    // a call has no entry), and never on a number.
    steps.push(step("kernel", "wcet bound", &BOOT_NEEDS, || {
        super::wcet::run(&["bound".to_owned()])
    }));
    steps.push(step(
        "kernel",
        "measures",
        &BOOT_NEEDS,
        super::write_measures,
    ));
    for (n, names) in guests.into_iter().enumerate() {
        let group = format!("guests-{}", n + 1);
        let probes = format!("guest probes {}", n + 1);
        steps.push(step(&group, &probes, &GUEST_NEEDS, move || {
            run_lanes(&names, njobs)
        }));
        steps.push(step(&group, "measures", &BOOT_NEEDS, super::write_measures));
    }

    // The network probes run on QEMU's user-mode networking (slirp), apart
    // from the weighted split of the guest probes: every boot named `net-`.
    let net_needs = [RELIBC, BASE, ADDONS, NET_PACKAGES, KERNELS, IMAGES, LIBC_SO];
    steps.push(step("net", "network probes", &net_needs, move || {
        run_lanes(&net, njobs)
    }));
    // The budget probes, serial, on a runner of their own.
    steps.push(step("budgets", "budget probes", &BOOT_NEEDS, move || {
        run_lanes(&budgets, 1)
    }));
    // The images of nginx's measurement: the measurement itself runs by hand
    // on a Mac (HVF and VZ), so ci builds what it boots.
    steps.push(step("net", "nginx-bench images", &net_needs, || {
        super::nginx_bench::build_images()?;
        super::linux_guest::build_image()?;
        use super::linux_guest::{BenchImage, build_variant};
        build_variant(BenchImage::Profile)?;
        build_variant(BenchImage::Pinned)?;
        build_variant(BenchImage::Cpu0)?;
        super::linux_guest::build_switch_pinned_image()?;
        super::linux_guest::build_fast_image().map(|_| ())
    }));

    // os-test: a boot a suite, and the complete basic suite.
    let os_needs = [RELIBC, BASE, ADDONS, KERNELS, IMAGES, OS_TEST_OBJECTS];
    steps.push(step("os-test", "os-test suites", &os_needs, move || {
        let (list, plan) = super::ostest::plan()?;
        jobs::run_all(list, njobs)?;
        super::ostest::finish(plan)
    }));
    steps.push(step(
        "os-test",
        "os-test full basic",
        &os_needs,
        move || super::ostest::run_full_basic(njobs),
    ));
    steps.push(step(
        "os-test",
        "measures",
        &os_needs,
        super::write_measures,
    ));

    // The tests of the Open POSIX Test Suite that pass still pass
    // (tests/open-posix/pass.txt), in parts.
    let op_needs = [RELIBC, BASE, KERNELS, OPEN_POSIX_OBJECTS];
    for n in 0..OPEN_POSIX_PARTS {
        let group = format!("open-posix-{}", n + 1);
        steps.push(step(&group, "Open POSIX tests", &op_needs, move || {
            super::openposix::run_part(
                super::openposix::Select::Pinned,
                njobs,
                Some((n, OPEN_POSIX_PARTS)),
            )
        }));
    }
    steps
}

/// The steps of `group` and the steps they need, in the order of the list;
/// all the steps for no group.
fn select(steps: Vec<Step>, group: Option<&str>) -> Vec<Step> {
    let Some(group) = group else { return steps };
    let mut wanted: Vec<String> = steps
        .iter()
        .filter(|s| s.group == group)
        .map(|s| s.name.clone())
        .collect();
    loop {
        let more: Vec<String> = steps
            .iter()
            .filter(|s| wanted.contains(&s.name))
            .flat_map(|s| s.needs.iter())
            .filter(|n| !wanted.iter().any(|w| w == **n))
            .map(|n| (*n).to_owned())
            .collect();
        if more.is_empty() {
            break;
        }
        wanted.extend(more);
    }
    steps
        .into_iter()
        .filter(|s| s.group == group || (s.group == "build" && wanted.contains(&s.name)))
        .collect()
}

enum Outcome {
    Ok,
    Failed(String),
    Skipped(&'static str),
}

struct Report {
    name: String,
    outcome: Outcome,
    took: Duration,
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or_default()
}

fn execute(steps: Vec<Step>) -> Vec<Report> {
    let mut reports: Vec<Report> = Vec::new();
    for step in steps {
        let blocked = step.needs.iter().find(|need| {
            reports
                .iter()
                .any(|r| r.name == **need && !matches!(r.outcome, Outcome::Ok))
        });
        println!("== step: {}", step.name);
        if let Some(need) = blocked {
            println!("== skipped: {} (skipped because of {need})", step.name);
            reports.push(Report {
                name: step.name,
                outcome: Outcome::Skipped(need),
                took: Duration::ZERO,
            });
            continue;
        }
        let began = Instant::now();
        let result = (step.run)();
        let took = began.elapsed();
        let outcome = match result {
            Ok(()) => Outcome::Ok,
            Err(e) => Outcome::Failed(e),
        };
        match &outcome {
            Outcome::Failed(e) => println!(
                "== step FAILED: {} ({:.0} s): {e}",
                step.name,
                took.as_secs_f64()
            ),
            _ => println!("== step ok: {} ({:.0} s)", step.name, took.as_secs_f64()),
        }
        reports.push(Report {
            name: step.name,
            outcome,
            took,
        });
    }
    reports
}

fn summary(label: &str, reports: &[Report], notes: &[String]) -> String {
    let mut text = format!("ci summary ({label}):\n");
    for r in reports {
        let line = match &r.outcome {
            Outcome::Ok => format!("  ok       {:>6.0} s  {}", r.took.as_secs_f64(), r.name),
            Outcome::Failed(e) => format!(
                "  FAILED   {:>6.0} s  {}: {}",
                r.took.as_secs_f64(),
                r.name,
                first_line(e)
            ),
            Outcome::Skipped(need) => {
                format!(
                    "  skipped  {:>8}  {} (skipped because of {need})",
                    "", r.name
                )
            }
        };
        text.push_str(&line);
        text.push('\n');
    }
    for note in notes {
        text.push_str(&format!("  {note}\n"));
    }
    text
}

/// The annotations GitHub shows for the notes of the run (the retries of stafeto#503).
fn warnings(label: &str, notes: &[String]) -> Vec<String> {
    notes
        .iter()
        .map(|note| format!("::warning title=ci {label}: flicker stafeto#503::{note}"))
        .collect()
}

struct Options {
    jobs: usize,
    group: Option<String>,
    list: bool,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let usage = "usage: cargo xtask ci [--jobs N] [--group NAME | --list-groups]";
    let mut options = Options {
        jobs: jobs::default_jobs(),
        group: None,
        list: false,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--jobs" => {
                options.jobs = args
                    .next()
                    .and_then(|n| n.parse::<usize>().ok())
                    .filter(|&n| n >= 1)
                    .ok_or("ci --jobs expects a number from 1")?;
            }
            "--group" => options.group = Some(args.next().ok_or(usage)?.clone()),
            "--list-groups" => options.list = true,
            _ => return Err(usage.to_owned()),
        }
    }
    Ok(options)
}

pub fn run(args: &[String]) -> Result<(), String> {
    let options = parse(args)?;
    let known = groups();
    if options.list {
        for group in &known {
            println!("{group}");
        }
        return Ok(());
    }
    if std::env::var_os("STAFETO_TRACE").is_some() {
        return Err(
            "STAFETO_TRACE is set in the environment: the images would be built with the time stamps of the packet path (`cargo xtask net-trace`) and ci would trace them silently; unset it and run ci again"
                .to_owned(),
        );
    }
    if let Some(group) = &options.group
        && !known.contains(group)
    {
        return Err(format!(
            "unknown group {group}; the groups: {}",
            known.join(", ")
        ));
    }
    jobs::keep_going(true);
    // The host test fails on these; a run on an old branch names them in its log.
    for problem in quarantine_problems(QUARANTINE, QUARANTINE_ADDED, &all_boot_names(), today()) {
        println!("== quarantine: {problem}");
    }
    let label = options.group.clone().unwrap_or_else(|| "all".to_owned());
    let began = Instant::now();
    let steps = select(all_steps(options.jobs), options.group.as_deref());
    let reports = execute(steps);
    let notes = crate::posix_net::flicker_503_notes();
    let mut text = summary(&label, &reports, &notes);
    text.push_str(&format!("  total {:.0} s\n", began.elapsed().as_secs_f64()));
    println!("{text}");
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
        {
            let _ = writeln!(file, "### {label}\n```\n{text}```");
        }
    }
    let failed: Vec<&Report> = reports
        .iter()
        .filter(|r| matches!(r.outcome, Outcome::Failed(_)))
        .collect();
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        for line in warnings(&label, &notes) {
            println!("{line}");
        }
        for r in &failed {
            if let Outcome::Failed(e) = &r.outcome {
                println!("::error title=ci {label}: {}::{}", r.name, first_line(e));
            }
        }
    }
    let skipped = reports
        .iter()
        .filter(|r| matches!(r.outcome, Outcome::Skipped(_)))
        .count();
    if failed.is_empty() && skipped == 0 {
        println!("all checks passed");
        return Ok(());
    }
    Err(format!(
        "{} of {} steps failed, {skipped} skipped: {}",
        failed.len(),
        reports.len(),
        failed
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Every boot outside os-test is in exactly one group.
    #[test]
    fn the_groups_are_the_whole_list_of_probes() {
        let names = all_boot_names();
        let unique: std::collections::BTreeSet<&String> = names.iter().collect();
        assert_eq!(unique.len(), names.len(), "a probe is named twice");
        let Split {
            kernel,
            guests,
            net,
            budgets,
        } = split(&names);
        assert!(!kernel.is_empty());
        assert_eq!(budgets, ["service-budget", "budget-breaks"]);
        assert_eq!(
            net,
            [
                "net-probe",
                "net-curl",
                "net-ssh",
                "net-wget",
                "net-ec2-key",
                "net-try",
                "net-tls",
                "posix-net",
                "fstack-probe",
                "fast-probe",
                "fstack-device",
                "fast-probe-crash",
                "fast-layer",
                "fast-nginx",
                "fast-nginx-crash",
                "fast-nginx-steps",
                "fast-scale",
                "fast-switch",
                "fast-switch-kill",
                "fast-switch-idle",
                "fast-switch-steps",
                "fast-switch-saturate",
                "fast-switch-share",
                "switch-probe"
            ]
        );
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for name in kernel
            .iter()
            .chain(guests.iter().flatten())
            .chain(&net)
            .chain(&budgets)
        {
            *seen.entry(name.clone()).or_default() += 1;
        }
        for name in &names {
            assert_eq!(seen.get(name), Some(&1), "{name} is not in one group");
        }
        assert_eq!(seen.len(), names.len());
        for (n, group) in guests.iter().enumerate() {
            assert!(!group.is_empty(), "guests-{} is empty", n + 1);
        }
        // The jobs built from the groups are the jobs of the list.
        let built: usize = (0..guests.len())
            .map(|n| only(super::super::boot_jobs(Vec::new()), &guests[n]).len())
            .sum::<usize>()
            + only(super::super::boot_jobs(Vec::new()), &kernel).len()
            + only(super::super::boot_jobs(Vec::new()), &net).len()
            + only(super::super::boot_jobs(Vec::new()), &budgets).len();
        assert_eq!(built, names.len());
    }

    /// Every heavy probe is a probe of the list, and none is in the group `budgets`, which runs
    /// one probe at a time.
    #[test]
    fn the_heavy_probes_are_probes_of_the_list() {
        let names = all_boot_names();
        for heavy in HEAVY {
            assert!(names.iter().any(|n| n == heavy), "{heavy} is not a probe");
            assert!(!BUDGET_NAMED.contains(&heavy));
            assert!(!SOLO.contains(&heavy));
        }
        for solo in SOLO {
            assert!(names.iter().any(|n| n == solo), "{solo} is not a probe");
        }
    }

    /// The groups are close in expected time.
    #[test]
    fn the_guest_groups_are_balanced() {
        let Split { guests, .. } = split(&all_boot_names());
        let loads: Vec<u32> = guests
            .iter()
            .map(|g| g.iter().map(|n| weight(n)).sum())
            .collect();
        let (low, high) = (loads.iter().min().unwrap(), loads.iter().max().unwrap());
        assert!(*high * 10 <= *low * 11 + 100, "{loads:?}");
    }

    /// The largest-first split keeps the heaviest group within the heaviest single probe of the
    /// mean, and the probes added with the layer freeze carry the weights measured on the CI
    /// machine (run 46234328399), so none of the groups nears the 60-minute limit of a job.
    #[test]
    fn the_largest_group_is_within_one_probe_of_the_mean() {
        let Split { guests, .. } = split(&all_boot_names());
        let loads: Vec<u32> = guests
            .iter()
            .map(|g| g.iter().map(|n| weight(n)).sum())
            .collect();
        let mean = loads.iter().sum::<u32>() / GUEST_GROUPS as u32;
        let biggest = guests.iter().flatten().map(|n| weight(n)).max().unwrap();
        assert!(*loads.iter().max().unwrap() <= mean + biggest, "{loads:?}");
        assert!(weight("layer-posix freeze") >= 50);
        assert!(weight("layer-posix freeze breaks") >= 90);
        assert!(weight("layer-steps break hash-in-loop") >= 500);
        assert!(weight("layer-steps") >= 700);
    }

    /// The timing boots and the os-test boots are not among the probes
    /// the groups split.
    #[test]
    fn the_groups_have_steps_and_a_workflow_job_each() {
        let steps = all_steps(1);
        let workflow =
            std::fs::read_to_string(super::super::root().join(".github/workflows/ci.yml"))
                .expect("the workflow");
        for group in groups() {
            assert!(
                steps.iter().any(|s| s.group == group),
                "{group} has no step"
            );
            if group != "build" {
                assert!(
                    workflow.contains(&format!("- {group}\n")),
                    "{group} is not in the matrix of the workflow"
                );
            }
        }
        let names: Vec<&str> = steps.iter().map(|s| s.group.as_str()).collect();
        for name in names {
            assert!(groups().iter().any(|g| g == name), "{name} is not listed");
        }
    }

    #[test]
    fn a_step_after_a_failed_build_is_skipped() {
        let steps = vec![
            step("a", "build", &[], || Err("broken\nmore".to_owned())),
            step("a", "use", &["build"], || Ok(())),
            step("a", "other", &[], || Ok(())),
        ];
        let reports = execute(steps);
        assert!(matches!(reports[0].outcome, Outcome::Failed(_)));
        assert!(matches!(reports[1].outcome, Outcome::Skipped("build")));
        assert!(matches!(reports[2].outcome, Outcome::Ok));
        let text = summary("t", &reports, &[]);
        assert!(text.contains("skipped because of build"));
        assert!(text.contains("build: broken"));
        assert!(!text.contains("more"));
    }

    #[test]
    fn a_retry_of_the_flicker_shows_in_the_summary_and_as_a_warning() {
        let reports = execute(vec![step("a", "ok", &[], || Ok(()))]);
        let notes = ["flicker stafeto#503: a step was retried".to_owned()];
        let text = summary("t", &reports, &notes);
        assert!(text.contains("  flicker stafeto#503: a step was retried\n"));
        assert!(!summary("t", &reports, &[]).contains("flicker"));
        assert_eq!(
            warnings("t", &notes),
            ["::warning title=ci t: flicker stafeto#503::flicker stafeto#503: a step was retried"]
        );
        assert!(warnings("t", &[]).is_empty());
    }

    #[test]
    fn a_group_brings_the_steps_it_needs() {
        let steps = select(all_steps(1), Some("open-posix-1"));
        let names: Vec<&str> = steps.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            [
                RELIBC,
                BASE,
                KERNELS,
                OPEN_POSIX_OBJECTS,
                "Open POSIX tests"
            ]
        );
    }

    #[test]
    fn the_timing_probes_are_probes_of_the_list_and_the_rest_are_correct() {
        let names = all_boot_names();
        let mut seen = std::collections::BTreeSet::new();
        for timing in TIMING {
            assert!(names.iter().any(|n| n == timing), "{timing} is not a probe");
            assert!(seen.insert(*timing), "{timing} is listed twice");
            assert_eq!(kind(timing), Kind::Timing);
            assert!(!BUDGET_NAMED.contains(timing), "{timing} is a budget probe");
        }
        for correct in ["ext4ro", "boot 2G", "posix-abi", "layer-steps break slots"] {
            assert_eq!(kind(correct), Kind::Correct, "{correct}");
        }
        for timing in [
            "frame-probe",
            "net-probe",
            "fast-switch-saturate",
            "smp 4 window",
        ] {
            assert_eq!(kind(timing), Kind::Timing, "{timing}");
        }
        // A probe not in the list is Correct, so a new probe is never retried by default.
        assert_eq!(kind("a probe nobody knows"), Kind::Correct);
    }

    #[test]
    fn only_a_timing_probe_runs_again_and_only_once() {
        assert_eq!(after_failure(Kind::Timing, 1), Verdict::Retry);
        assert_eq!(after_failure(Kind::Timing, 2), Verdict::Fail);
        assert_eq!(after_failure(Kind::Correct, 1), Verdict::Fail);
        assert_eq!(after_failure(Kind::Correct, 2), Verdict::Fail);
    }

    #[test]
    fn a_timing_probe_that_fails_and_then_passes_passes_with_a_retry_line() {
        let mut runs = 0;
        let result = judge_alone("p", Kind::Timing, None, Err("late 2\nmore".into()), || {
            runs += 1;
            Ok(())
        });
        assert_eq!(result, Ok(()));
        assert_eq!(runs, 1);
        assert_eq!(
            retry_line("p", "late 2\nmore"),
            "TIMING-RETRY: p: first run failed: late 2"
        );
    }

    #[test]
    fn a_timing_probe_that_fails_twice_fails_and_is_not_run_a_third_time() {
        let mut runs = 0;
        let result = judge_alone("p", Kind::Timing, None, Err("one".into()), || {
            runs += 1;
            Err("two".into())
        });
        assert_eq!(result, Err("two".to_owned()));
        assert_eq!(runs, 1);
    }

    #[test]
    fn a_correct_probe_is_never_run_again() {
        let result = judge_alone("p", Kind::Correct, None, Err("broken".into()), || {
            panic!("a Correct probe must not run again")
        });
        assert_eq!(result, Err("broken".to_owned()));
        assert_eq!(
            judge_alone("p", Kind::Correct, None, Ok(()), || panic!("no")),
            Ok(())
        );
    }

    #[test]
    fn a_quarantined_probe_does_not_fail_the_run() {
        let q = Some((545, "2026-12-10"));
        assert_eq!(settle("p", q, Err("broken".into())), Ok(()));
        assert_eq!(settle("p", q, Ok(())), Ok(()));
        assert_eq!(
            settle("p", None, Err("broken".into())),
            Err("broken".to_owned())
        );
        assert_eq!(
            quarantine_line("p", 545, "2026-12-10", "broken\nmore"),
            "QUARANTINED: p (#545, until 2026-12-10): broken"
        );
        // A quarantined Timing probe is still run again before it is let through.
        let mut runs = 0;
        let result = judge_alone("p", Kind::Timing, q, Err("one".into()), || {
            runs += 1;
            Err("two".into())
        });
        assert_eq!((result, runs), (Ok(()), 1));
    }

    #[test]
    fn the_days_count_from_dates() {
        assert_eq!(day_number("1970-01-01"), Some(0));
        assert_eq!(day_number("2026-12-02"), Some(20_789));
        assert_eq!(
            day_number("2024-03-01").zip(day_number("2024-02-28")),
            Some((19_783, 19_781))
        );
        for bad in [
            "2026-13-01",
            "2026-12-32",
            "26-12-02",
            "2026/12/02",
            "",
            "2026-1-02x",
        ] {
            assert_eq!(day_number(bad), None, "{bad}");
        }
        assert!(today() >= day_number("2026-12-02").unwrap());
    }

    /// In a lane of several probes at a time a failed `Timing` probe passes for now and waits in
    /// the list for its second run alone; a `Correct` probe fails at once.
    #[test]
    fn a_failed_timing_probe_of_a_busy_lane_waits_for_its_second_run() {
        let deferred: Deferred = Arc::default();
        let failing = |name: &str| jobs::job(name, || Err("late 2".to_owned()));
        let (_, run) = guarded(failing("frame-probe"), false, None, &deferred).into_parts();
        assert_eq!(run(), Ok(()));
        let (_, run) = guarded(failing("ext4ro"), false, None, &deferred).into_parts();
        assert_eq!(run(), Err("late 2".to_owned()));
        let waiting = deferred.lock().unwrap().clone();
        assert_eq!(waiting, [("frame-probe".to_owned(), "late 2".to_owned())]);
        // The second run, alone, decides: it passes here and fails there.
        let passing = jobs::job("frame-probe", || Ok(()));
        let (_, run) = guarded(passing, true, Some("late 2".to_owned()), &deferred).into_parts();
        assert_eq!(run(), Ok(()));
        let (_, run) = guarded(
            failing("frame-probe"),
            true,
            Some("late 2".to_owned()),
            &deferred,
        )
        .into_parts();
        assert_eq!(run(), Err("late 2".to_owned()));
        assert_eq!(deferred.lock().unwrap().len(), 1, "no third run is noted");
    }

    const KNOWN: [&str; 2] = ["frame-probe", "fast-switch"];

    fn known() -> Vec<String> {
        KNOWN.iter().map(|s| (*s).to_owned()).collect()
    }

    fn pinned(date: &str) -> i64 {
        day_number(date).unwrap()
    }

    #[test]
    fn the_quarantine_list_of_the_repository_has_no_bad_entry() {
        let problems =
            quarantine_problems(QUARANTINE, QUARANTINE_ADDED, &all_boot_names(), today());
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn a_quarantine_entry_in_its_time_is_fine() {
        let table = [("frame-probe", 589, "2026-12-14")];
        let added = [("frame-probe", "2026-12-02")];
        assert!(quarantine_problems(&table, &added, &known(), pinned("2026-12-14")).is_empty());
        assert!(quarantine_problems(&table, &added, &known(), pinned("2026-12-02")).is_empty());
    }

    #[test]
    fn a_quarantine_entry_past_its_day_fails_the_test() {
        let table = [("frame-probe", 589, "2026-12-14")];
        let added = [("frame-probe", "2026-12-02")];
        let problems = quarantine_problems(&table, &added, &known(), pinned("2026-12-15"));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("past its day"), "{problems:?}");
    }

    #[test]
    fn a_quarantine_entry_of_more_than_14_days_fails_the_test() {
        let table = [("frame-probe", 589, "2026-12-17")];
        let added = [("frame-probe", "2026-12-02")];
        let problems = quarantine_problems(&table, &added, &known(), pinned("2026-12-03"));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("15 days"), "{problems:?}");
        // A renewal that moves the day on without a new date of addition is the same entry.
        let renewed = [("frame-probe", 589, "2026-12-30")];
        let problems = quarantine_problems(&renewed, &added, &known(), pinned("2026-12-14"));
        assert_eq!(problems.len(), 1, "{problems:?}");
    }

    #[test]
    fn a_quarantine_entry_of_an_unknown_probe_or_without_its_date_fails_the_test() {
        let table = [("no-such-probe", 1, "2026-12-10")];
        let problems = quarantine_problems(&table, &[], &known(), pinned("2026-12-03"));
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("not a known probe")));
        assert!(problems.iter().any(|p| p.contains("date of addition")));
        let table = [("fast-switch", 545, "soon")];
        let added = [("fast-switch", "2026-12-02"), ("frame-probe", "2026-12-02")];
        let problems = quarantine_problems(&table, &added, &known(), pinned("2026-12-03"));
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("YYYY-MM-DD")));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("no entry in QUARANTINE"))
        );
    }

    #[test]
    fn an_expired_entry_no_longer_quarantines_at_run_time() {
        const TABLE: &[(&str, u32, &str)] = &[("frame-probe", 589, "2026-12-14")];
        assert_eq!(
            quarantined_in(TABLE, "frame-probe", pinned("2026-12-14")),
            Some((589, "2026-12-14"))
        );
        assert_eq!(
            quarantined_in(TABLE, "frame-probe", pinned("2026-12-15")),
            None
        );
        assert_eq!(
            quarantined_in(TABLE, "net-probe", pinned("2026-12-03")),
            None
        );
    }

    #[test]
    fn the_workflow_hands_the_build_by_artifact_and_runs_in_the_merge_queue() {
        let root = super::super::root();
        let workflow =
            std::fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("the workflow");
        let fetch = std::fs::read_to_string(root.join(".github/actions/fetch-build/action.yml"))
            .expect("the action that fetches the build");
        assert!(
            workflow.contains("\n  merge_group:"),
            "no merge_group trigger"
        );
        assert!(
            !workflow.contains("fail-on-cache-miss") && !fetch.contains("fail-on-cache-miss"),
            "a rerun must not stop on a cache miss"
        );
        assert!(workflow.contains("name: ci-build-tree"));
        assert!(fetch.contains("name: ci-build-tree"));
        assert_eq!(
            workflow
                .matches("uses: ./.github/actions/fetch-build")
                .count(),
            4,
            "the group jobs, doom-probe, nginx-probe and pkg fetch the build"
        );
    }
}
