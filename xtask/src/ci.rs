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
//! `--group NAME` runs one part of the steps by its area; no `--group` runs
//! them all. Every guest probe belongs to exactly one group (a test
//! checks that the groups together are the whole list). The jobs of the CI
//! workflow run `--share NAME`, a part packed by the recorded times
//! (`ci_shares.rs`). The `build` group
//! builds what the other groups need and the others rebuild nothing that
//! it left up to date.
//!
//! A guest probe has a kind. A `Correct` probe fails the run when it fails. A `Timing` probe has
//! checks of seconds, rates, late frames or lost console lines that a slow runner can fail with
//! no fault in the code; such a check marks its error with `TIMING_MARK`. A marked error of a
//! `Timing` probe runs the probe once more alone (the lane `SOLO`, after the others) when the
//! time left to the job fits it and the group has made fewer than two retries; the second run
//! decides. Every other failure fails the run at once. The log has `TIMING-RETRY`,
//! `TIMING-RETRY-RESULT` and `TIMING-RETRY skipped` lines, GitHub gets one annotation for each
//! retry, and the step summary counts the retries and the quarantined failures. A probe in
//! `QUARANTINE` runs and prints its result, and its failure does not fail the run (the log has the
//! line `QUARANTINED: ...`); an entry lives 14 days at most and a host test fails on an entry
//! that is past its date.

use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{Variant, budget_hog, jobs};

#[path = "ci_shares.rs"]
pub mod shares;
#[path = "ci_weights.rs"]
pub mod weights;

/// Groups of the guest probes, balanced by expected time.
const GUEST_GROUPS: usize = 8;
const NET_GROUPS: usize = 2;
/// Whether a probe is one of the long boots of a cold walk, which have the group `layer-walk`.
fn is_walk(name: &str) -> bool {
    name.starts_with("layer-steps walk break ")
        || name == "layer-steps break datafs-walk-whole-tree"
}

fn guest_name(i: usize) -> String {
    if i == GUEST_GROUPS {
        "layer-walk".into()
    } else {
        format!("guests-{}", i + 1)
    }
}
/// Parts of the Open POSIX run, equal in expected time.
const OPEN_POSIX_PARTS: usize = 6;
/// Parts of the complete basic suite of os-test.
const FULL_BASIC_PARTS: usize = 2;

/// The groups, in the order of a run without `--group`.
pub fn groups() -> Vec<String> {
    let mut all: Vec<String> = ["build", "host", "kernel", "os-test"]
        .map(str::to_owned)
        .to_vec();
    all.extend((1..=OPEN_POSIX_PARTS).map(|n| format!("open-posix-{n}")));
    all.extend((0..=GUEST_GROUPS).map(guest_name));
    all.extend((1..=NET_GROUPS).map(|n| format!("net-{n}")));
    all.push("budgets".to_owned());
    // The short tier of a pull request: the guests that a quick check keeps (`SMOKE`).
    all.push("smoke".to_owned());
    all
}

/// The probes that the job `smoke` of a short request always runs, besides the probes that the
/// diff adds or edits (`CI_SMOKE_PROBES`, from `cargo xtask ci-scope`). The kernel boots and the
/// init tests are the group `kernel`, which a request always runs.
pub(crate) const SMOKE: [&str; 3] = ["posix-procs", "net-try", "data-posix"];

/// Every probe of a request with its group: the names the short tier looks the diff up in.
pub fn probe_groups() -> Vec<(String, String)> {
    let Split {
        kernel,
        guests,
        net,
        budgets,
        ..
    } = split(&all_boot_names());
    let mut all: Vec<(String, String)> = Vec::new();
    all.extend(kernel.into_iter().map(|n| (n, "kernel".to_owned())));
    for (i, group) in guests.into_iter().enumerate() {
        all.extend(group.into_iter().map(|n| (n, guest_name(i))));
    }
    for (group, probes) in networks(&net, weight) {
        all.extend(probes.into_iter().map(|n| (n, group.clone())));
    }
    all.extend(budgets.into_iter().map(|n| (n, "budgets".to_owned())));
    all
}

/// Every step of a run with its group, for the steps that are new in the full run (`ci-scope`).
pub fn step_groups() -> Vec<(String, String)> {
    all_steps(1)
        .into_iter()
        .map(|s| (s.name, s.group))
        .chain(
            super::timing_jobs()
                .iter()
                .map(|j| (j.name().to_owned(), "kernel".to_owned())),
        )
        .collect()
}

/// The probes of the job `smoke`: the fixed ones and those the diff touches that the groups of
/// the run do not hold (`extra`, the comma-separated value of `CI_SMOKE_PROBES`).
fn smoke_names(known: &[String], extra: &str) -> Vec<String> {
    let mut names: Vec<String> = SMOKE.iter().map(|s| (*s).to_owned()).collect();
    for name in extra.split(',').filter(|n| !n.is_empty()) {
        if known.iter().any(|k| k == name) && !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// The groups of the nightly run (`.github/workflows/nightly.yml`), which `cargo xtask ci --group`
/// takes like the others and a request never runs: the boots that left the lists of a request,
/// the deliberate breaks that no request runs, and the slot of the long runs of random inputs and
/// of storage under stress.
const NIGHTLY_GROUPS: [&str; 5] = [
    "nightly-boots",
    "nightly-breaks",
    "nightly-datafs-1",
    "nightly-datafs-2",
    "nightly-stress",
];

/// The parts the 22 breaks of `lib/datafs` are dealt into, one group each (`nightly-datafs-N`).
/// Every break is a full build and a run of the host tests of the crate (about 90 s on a Mac with
/// 12 cores, an estimated 4 minutes on a runner of 4), so all 22 in one job would take more than the
/// 90 minutes of its limit.
const NIGHTLY_DATAFS_PARTS: usize = 2;

/// The groups of the nightly run, in the order of the workflow.
pub fn nightly_groups() -> Vec<String> {
    NIGHTLY_GROUPS.map(str::to_owned).to_vec()
}

/// The groups that a night with no choice runs (`all` in nightly.yml): `nightly-stress` joins them
/// as soon as `stress` holds a case, so that an empty list costs no runner and no fetch of the
/// build every night. The workflow names the same list; a test holds the two together.
fn nightly_all_for(stress: &[(&str, &[&str])]) -> Vec<String> {
    nightly_groups()
        .into_iter()
        .filter(|g| g != "nightly-stress" || !stress.is_empty())
        .collect()
}

/// The boots that run in the nightly run and in no request: 9 of the 22 variants of
/// `nvme-persist`, the ones on the key and the volume of the data disk (a missing, a foreign and a
/// wrong disk, the image of the AMI) and the probe of the disk service over NVMe. A request keeps
/// the plain run, `breaks`, `steps`, `key` and `upgrade`, and six that guard paths a change of a
/// request touches: `stop-handlers`, `stop-handlers breaks`, `stop-handlers slow` and `shutdown`
/// (the stop path, issues #670, #539 and #1685), `mdts1` (split transfers) and `lba4096` (another block size), which the plain
/// run never takes.
const NIGHTLY_BOOTS: [&str; 9] = [
    "nvme-persist key nodisk",
    "nvme-persist key wrongdisk",
    "nvme-persist key wrongdisk breaks",
    "nvme-persist key wrongdisk blank",
    "nvme-persist key wrongdisk blank breaks",
    "nvme-persist key foreign",
    "nvme-persist key image",
    "nvme-persist key image grown",
    "nvme-persist blk-probe",
];

/// Boots of the nightly run that the list of probes may or may not hold: the screens of
/// 1024 by 768 (a branch that is merging brings them). The nightly run takes each one that is
/// there and nothing fails when one is not.
const NIGHTLY_BOOTS_WHEN_PRESENT: [&str; 2] = ["comp-probe 1024x768", "frame-probe 1024x768"];

/// The deliberate breaks that run on the host or on their own, which no request runs: each is a
/// command of xtask, a step of the group `nightly-breaks` and reported by its own name (the
/// breaks of `lib/datafs` have the groups `nightly-datafs-N`, see `NIGHTLY_DATAFS_PARTS`). The
/// breaks that boot a guest and are jobs of a request (`efi breaks`, `its breaks`,
/// `budget-breaks`, `layer-steps break ...`, `layer-posix ... breaks` and the others in the lists
/// of the groups) stay there.
const NIGHTLY_BREAKS: [&str; 9] = [
    "ena-breaks",
    "nvme-breaks",
    "usb-breaks",
    "xhci-breaks",
    "input-focus-breaks",
    "keymap-breaks",
    "uart-breaks",
    "layer-load breaks",
    "net-try restart breaks",
];

/// The name of each nightly stress case and the words after `cargo xtask`.
/// The group runs the cases in order and fails when any case fails.
const NIGHTLY_STRESS: &[(&str, &[&str])] = &[
    ("kani", &["kani"]),
    ("interleave", &["interleave"]),
    ("fuzz dns", &["fuzz", "dns", "--seconds", "300"]),
    ("fuzz formats", &["fuzz", "formats", "--seconds", "120"]),
    ("fuzz usb", &["fuzz", "usb", "--seconds", "300"]),
    ("fuzz breaks", &["fuzz", "breaks", "--seconds", "90"]),
];

/// The words after `cargo xtask` of each stress case.
#[cfg(test)]
pub(crate) fn nightly_stress_words() -> Vec<String> {
    NIGHTLY_STRESS.iter().map(|(_, w)| w.join(" ")).collect()
}

/// The breaks of `lib/datafs` of part `part` (from 0) of `parts`, dealt out in turn.
fn datafs_part(part: usize, parts: usize) -> Vec<String> {
    super::DATAFS_BREAKS
        .iter()
        .enumerate()
        .filter(|(at, _)| at % parts == part)
        .map(|(_, host)| host.0.to_owned())
        .collect()
}

/// The parts of the job `deep` of the workflow, one runner each: the breaks of `lib/datafs` in
/// three jobs, and the breaks of the drivers and of the other crates. All are host tests, and
/// they run wherever every group runs.
pub const DEEP_PARTS: [&str; 4] = ["datafs-1", "datafs-2", "datafs-3", "crates"];

/// The parts of the job `lint` of the workflow, one runner each, with the step of `ci` that each
/// runs. They need nothing from `build`, so they start with it, and the shares leave these steps
/// out.
pub(crate) const LINT_PARTS: [(&str, &str); 2] =
    [("programs", "clippy"), ("kernel", "clippy kernel")];

/// `cargo xtask ci-lint PART`: one part of the job `lint`.
pub fn lint_part(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("programs") => {
            // The build scripts of the C probes link relibc, libc++ and Mesa. The restored
            // cache holds all three, and each is built here when its stamp is stale.
            super::mesa()?;
            super::ci_lints()
        }
        Some("kernel") => super::ci_kernel_lints(),
        _ => Err("usage: cargo xtask ci-lint {programs|kernel}".to_owned()),
    }
}

/// `cargo xtask ci-deep PART`: one part of the job `deep`.
pub fn deep(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("datafs-1") => super::datafs_deep(0),
        Some("datafs-2") => super::datafs_deep(1),
        Some("datafs-3") => super::datafs_deep(2),
        Some("crates") => {
            super::ena_breaks()?;
            super::nvme_breaks()?;
            super::usb_breaks()?;
            super::xhci_breaks()?;
            super::input_focus_breaks()?;
            super::keymap_breaks()?;
            super::uart_breaks()?;
            super::crate_breaks::run(&[])
        }
        _ => Err(format!(
            "usage: cargo xtask ci-deep {{{}}}",
            DEEP_PARTS.join("|")
        )),
    }
}

/// The probes that are steps running xtask again, `screen-probe` with them. Each probe of the Raspberry Pi 5 that boots on
/// QEMU sets the limit of its image once in a process. The two breaks of the thread-local storage
/// of `posix-so` rebuild `libc.so`, which no probe may read meanwhile.
pub(crate) const OWN_STEPS: [&[&str]; 39] = [
    // The upstream tests of BusyBox under the guest's shell, in a process of their own: the
    // suite's image and script are settled once in a process (stafeto#1830).
    &["busybox-tests"],
    &["pi5-feed"],
    &["pi5-feed", "breaks"],
    &["pi5-rp1"],
    &["pi5-rp1", "break"],
    &["pi5-rp1", "beat"],
    &["pi5-rp1", "beat", "break"],
    &["pi5-rp1", "beat", "fifo"],
    &["pi5-rp1", "beat", "fifo", "break"],
    &["pi5-dialog"],
    &["pi5-dialog-break"],
    &["pi5-call-cost"],
    &["radio-power"],
    &["radio-power", "break"],
    &["radio-power", "board"],
    &["radio-power", "board", "break"],
    &["bthci"],
    &["bthci", "break"],
    &["wlan-probe"],
    &["wlan-breaks"],
    &["gpio-probe"],
    &["gpio-probe", "break"],
    &["gpio-probe", "measure"],
    &["ctl-loop"],
    &["ctl-loop", "break"],
    &["ctl-loop", "kept"],
    &["ctl-loop", "smp"],
    &["ctl-loop", "hang"],
    &["ctl-loop", "hang-break"],
    &["pi5-fb"],
    &["pi5-fb", "break"],
    &["v3d-probe"],
    &["v3d-probe", "breaks"],
    &["screen-probe"],
    &["screen-probe", "break"],
    &["screen-probe", "shell"],
    &["screen-probe", "shell", "break"],
    &["posix-so", "tls-break"],
    &["posix-so", "tls-mark"],
];

/// Whether `name` is a boot of the nightly run.
pub(crate) fn is_nightly(name: &str) -> bool {
    NIGHTLY_BOOTS.contains(&name) || NIGHTLY_BOOTS_WHEN_PRESENT.contains(&name)
}

/// Runs each case of `cases` with `run` (the words after `cargo xtask`); every case runs when an
/// earlier one failed, and the error names the failed ones.
fn run_stress(
    cases: &[(&str, &[&str])],
    run: &dyn Fn(&[&str]) -> Result<(), String>,
) -> Result<(), String> {
    if cases.is_empty() {
        println!("no stress case is listed yet");
        return Ok(());
    }
    let mut failed = Vec::new();
    for (name, words) in cases {
        println!("== stress: {name}");
        if let Err(e) = run(words) {
            println!("== FAILED stress: {name}: {e}");
            failed.push(format!("{name} ({})", first_line(&e)));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} of {} stress cases failed: {}",
            failed.len(),
            cases.len(),
            failed.join("; ")
        ))
    }
}

/// The command of xtask: this very program, run again with `words`.
fn xtask_again(words: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("no path of xtask: {e}"))?;
    super::run_cmd(Command::new(exe).args(words))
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

/// The name of the last step of a run: the S5x rows of HVF, judged alone.
const S5X_STEP: &str = "S5x on HVF";

/// What every boot needs built.
const BOOT_NEEDS: [&str; 5] = [RELIBC, BASE, ADDONS, KERNELS, IMAGES];
/// What a guest probe needs: the dynamic programs of tests/posix-so run in
/// the groups of the guests.
const GUEST_NEEDS: [&str; 6] = [RELIBC, BASE, ADDONS, KERNELS, IMAGES, LIBC_SO];

struct Step {
    name: String,
    group: String,
    needs: Vec<&'static str>,
    run: Box<dyn FnOnce() -> Result<(), String> + Send>,
}

fn step(
    group: &str,
    name: &str,
    needs: &[&'static str],
    run: impl FnOnce() -> Result<(), String> + Send + 'static,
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

    /// A step of the lint that is no command of its own.
    pub fn step(&mut self, label: &str, result: Result<(), String>) {
        self.total += 1;
        if let Err(e) = result {
            println!("== FAILED lint: {label}: {e}");
            self.failed.push(label.to_owned());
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
    /// The boots of the nightly run (`NIGHTLY_BOOTS`), which no request runs.
    nightly: Vec<String>,
}

/// The probes with this start of their name run in the group `net`.
const NET_PREFIX: &str = "net-";
/// The probes of the group `net` that do not start with the prefix.
///
/// `layer-cli` and `layer-cli breaks` run beside `net-try` and the others in the lanes of the group.
/// What they write under `target/` is theirs alone: the images `boot-layer-cli.img` and
/// `boot-layer-cli-break.img` with their directories under `images/`, `layer-cli-<pid>-<0|1>/` (the
/// disk of the loader with the firmware's variables, and the data volume) and the stripped `runas` of
/// `pkg-probe/` under a name of the call. What they share is made once and read alone: relibc,
/// the packages of `target/pkg`, the probe CA (made under a lock), the development keys of
/// `target/keys` (made so that a key another job has just made is reused, `keys::load_or_generate`),
/// and the script `ec2-key` of the image, where the probe takes the placeholder key and leaves the
/// key of the run of `net-try` to that job. They forward no port of the host. They still run in the
/// lane `SOLO`, after the others, as a safety net against a value of that kind shared by mistake.
const NET_NAMED: [&str; 34] = [
    "debug-probe ends",
    "debug-probe lldb",
    "debug-probe refusals",
    "debug-probe session",
    "debug-probe start",
    "debug-serial",
    "layer-cli",
    "layer-cli breaks",
    "posix-net",
    "posix-net steps",
    "fstack-probe",
    "fast-probe",
    "fast-probe break-look",
    "fast-probe-crash",
    "fstack-device",
    "fast-layer",
    "fast-nginx",
    "fast-nginx-crash",
    "fast-nginx-steps",
    "nginx-probe spread",
    "nginx-probe cache",
    "nginx-probe cache files",
    "nginx-probe cache break",
    "fast-scale",
    "fast-scale limit",
    "fast-switch",
    "fast-switch-kill",
    "fast-switch-idle",
    "fast-switch-steps",
    "fast-switch-saturate",
    "fast-switch-share",
    "switch-probe",
    "fast-switch-txfull",
    "fast-switch-txfull break",
];

/// Median seconds from successful merge-batch jobs on 22 December 2026.
/// `ci-weights` retains prior estimates with fewer than two runs.
const WEIGHTS: &[(&str, u32)] = &[
    ("ext4ro", 4),
    ("ramfs", 10),
    ("posix-abi", 60),
    ("posix-abi-strict", 44),
    ("posix-orphans", 33),
    ("posix-threads", 94),
    ("posix-threads rest", 51),
    ("posix-threads-stat-break", 39),
    ("posix-threads-spread-breaks", 62),
    ("posix-threads-handler-breaks", 283),
    ("posix-threads-break-lock-hook", 39),
    ("posix-threads-break-adopt", 32),
    ("posix-threads-break-lock-wait", 34),
    ("posix-cancel-input", 29),
    ("posix-shared", 39),
    ("posix-input", 37),
    ("posix-interrupt", 54),
    ("posix-tty", 37),
    ("posix-tty break-jump-keeps-waits", 37),
    ("posix-tty break-jump-cancels-wait", 37),
    ("posix-tty-control-steps", 28),
    ("posix-tty-steps", 28),
    ("relibc-hello", 35),
    ("relibc-hello break", 21),
    ("smp-speedup", 25),
    ("smp-speedup break", 30),
    ("core-probe", 116),
    ("core-probe breaks", 351),
    ("relibc-threads", 70),
    ("relibc-threads breaks", 564),
    ("sched-recipe", 58),
    ("sched-recipe break", 41),
    ("sched-recipe signal", 81),
    ("sched-recipe signal breaks", 649),
    ("cxx-probe", 36),
    ("gles-probe", 117),
    ("gles-probe steps", 79),
    ("gles-probe reaper-break", 57),
    ("gles-probe teardown-trace", 58),
    ("deqp-smoke", 224),
    ("posix-files", 44),
    ("posix-files steps", 74),
    ("posix-procs", 241),
    ("posix-procs levels", 60),
    ("posix-procs levels-break", 90),
    ("posix-procs EL2", 250),
    ("posix-map EL2", 24),
    ("posix-interrupt EL2", 31),
    ("posix-spawn-churn", 54),
    ("posix-spawn-churn steps", 77),
    ("posix-map", 69),
    ("posix-map big", 48),
    ("posix-so", 46),
    ("posix-resources", 59),
    ("posix-resources breaks 1", 200),
    ("posix-resources breaks 2", 143),
    ("posix-resources breaks 3", 84),
    ("posix-sync", 23),
    ("posix-math", 39),
    ("posix-park", 60),
    ("posix-fifo", 53),
    ("posix-fifo steps", 42),
    ("posix-lifetimes", 63),
    ("posix-lock-ring", 55),
    ("posix-shares", 66),
    ("posix-shares smp 4", 34),
    ("posix-lock-core", 38),
    ("posix-lock-pages", 31),
    ("posix-lock-queue-core", 60),
    ("posix-jobs", 42),
    ("posix-jobs breaks", 190),
    ("loader-channels", 66),
    ("image-gates", 77),
    ("ramfs-cleanup", 30),
    ("posix-poll", 54),
    ("posix-poll breaks", 86),
    ("posix-fdx", 50),
    ("posix-fdx-steps", 80),
    ("posix-fdx-breaks", 330),
    ("wl-pair", 59),
    ("wl-pair-breaks", 101),
    ("wl-pair-stress", 29),
    ("posix-sock", 18),
    ("posix-sock-steps", 34),
    ("posix-ipc", 35),
    ("posix-ipc-break-fork-ended", 86),
    ("posix-ipc-steps", 58),
    ("posix-pty", 24),
    ("posix-pty-steps", 35),
    ("busybox", 39),
    ("ash", 16),
    ("ash-dialog", 78),
    ("nano-dialog", 25),
    ("htop-dialog", 28),
    ("cpus-dialog smp 1", 17),
    ("cpus-dialog smp 4", 107),
    ("script-exec", 66),
    ("script-exec breaks", 65),
    ("ncdu-dialog", 4),
    ("proc-budgets", 150),
    ("proc-budgets breaks", 176),
    ("doom-headless", 115),
    ("ash-shell-exit", 42),
    ("ramfs-room", 17),
    ("ramfs-room break", 30),
    ("bash-shell-exit", 54),
    ("bash-dialog", 64),
    ("ls", 28),
    ("rtbench-short", 66),
    ("kit-probe", 62),
    ("boot 512M GICv2", 1),
    ("boot 512M GICv3", 1),
    ("boot EL2 GICv2", 1),
    ("boot EL2 GICv3", 1),
    ("boot 2G", 1),
    ("smp 4 GICv2", 1),
    ("smp 4 GICv3", 1),
    ("smp 4 EL2 GICv2", 1),
    ("smp 4 EL2 GICv3", 1),
    ("smp 4 CPU_ON refused", 7),
    ("smp 40 CPUs", 1),
    ("smp two redistributor regions", 1),
    ("smp 32 CPUs", 114),
    ("smp 4 window", 354),
    ("posix-threads smp 4", 96),
    ("posix-procs smp 4", 236),
    ("relibc-hello smp 4", 33),
    ("relibc-threads smp 4", 61),
    ("posix-sync smp 4", 35),
    ("posix-lock-core smp 4", 14),
    ("posix-lock-queue-core smp 4", 28),
    ("ramfs smp 4", 19),
    ("smp 4 asid", 130),
    ("smp 4 probes GICv2", 47),
    ("smp 4 probes GICv3", 37),
    ("smp 4 probes EL2 GICv2", 60),
    ("smp 4 probes EL2 GICv3", 34),
    ("smp 4 checks", 46),
    ("smp 4 cpu check", 18),
    ("smp 4 console lines", 44),
    ("console dialog 512M", 5),
    ("trace dialog 512M", 7),
    ("console dialog GICv3", 5),
    ("bad boot images", 1),
    ("init fault", 1),
    ("panic log", 1),
    ("fault report", 8),
    ("stack overflow", 9),
    ("test build symbols", 6),
    ("strict panic", 100),
    ("no u128 division", 123),
    ("shipping init", 6),
    ("init tests 512M icount", 2),
    ("init tests 2G icount", 26),
    ("service tests 512M", 3),
    ("svc-break-start-watch", 66),
    ("service tests GICv3", 3),
    ("bad tables", 32),
    ("kernel tests 512M", 4),
    ("kernel tests 512M trace", 48),
    ("kernel tests 2G", 4),
    ("kernel tests GICv3", 4),
    ("kernel tests EL2", 4),
    ("kernel tests smp 4", 6),
    ("kernel tests 512M icount", 5),
    ("kernel tests 512M icount-stamps", 54),
    // Four boots, both halves of stamps and detail: warm Mac median 3.48 s.
    ("kernel tests 512M icount stamps-detail", 118),
    ("kernel tests 2G icount", 5),
    ("tty", 27),
    ("console-lines", 13),
    ("console-flood", 87),
    ("pc-profile", 21),
    ("pc-breaks", 63),
    ("pc-identity break", 8),
    ("pc-identity", 88),
    ("kernel tests 512M stamps-pc", 98),
    ("entropy", 18),
    ("entropy clones-break", 11),
    ("pci-walk", 11),
    ("blk-probe", 11),
    ("blk-probe GICv3", 2),
    ("blk-faults", 25),
    ("store-probe", 122),
    ("store-probe steps", 115),
    ("nvme-persist", 154),
    ("nvme-persist breaks", 95),
    ("nvme-persist lba4096", 60),
    ("nvme-persist mdts1", 95),
    ("nvme-persist steps", 62),
    ("nvme-persist key", 64),
    ("nvme-persist key busy", 133),
    ("nvme-persist key busy break", 84),
    ("users", 37),
    ("reboot", 58),
    ("reboot break", 40),
    ("timer-storm", 40),
    ("timer-storm breaks", 100),
    ("nvme-persist key nodisk", 23),
    ("nvme-persist key wrongdisk", 14),
    ("nvme-persist key wrongdisk breaks", 25),
    ("nvme-persist key wrongdisk blank", 13),
    ("nvme-persist key wrongdisk blank breaks", 20),
    ("nvme-persist key foreign", 15),
    ("nvme-persist key image", 40),
    ("nvme-persist key image grown", 35),
    ("nvme-persist upgrade", 51),
    ("nvme-persist blk-probe", 18),
    ("nvme-persist shutdown", 55),
    ("nvme-persist stop-handlers", 43),
    ("nvme-persist stop-handlers breaks", 76),
    ("nvme-persist stop-handlers slow", 78),
    ("store-crash", 331),
    ("data-probe", 28),
    ("data-probe reconnect", 261),
    ("data-probe reconnect breaks", 197),
    ("data-crash", 118),
    ("sd-probe", 100),
    ("sd-breaks", 100),
    ("sd-read-probe", 90),
    ("sd-read-breaks", 30),
    ("init-wait", 112),
    ("late-connect", 8),
    ("late-connect breaks", 64),
    ("watch-slow", 30),
    ("watch-slow breaks", 83),
    ("ping-flood", 106),
    ("user-flood", 176),
    ("user-flood timer", 210),
    ("user-flood breaks", 199),
    ("user-flood ends", 117),
    ("user-flood ends breaks", 104),
    ("never-policy", 11),
    ("never-policy breaks", 109),
    ("pkg-slot", 46),
    ("pkg-slot breaks", 43),
    ("gpu-probe", 28),
    ("input-probe", 63),
    ("usb-input-probe", 207),
    ("usb-input-breaks", 99),
    ("posix-random", 29),
    ("posix-random-steps", 45),
    ("posix-random-net", 40),
    ("posix-random-net-steps", 41),
    ("posix-random-net-two", 41),
    ("posix-random-net-two-steps", 46),
    ("posix-display", 46),
    ("data-posix", 50),
    ("data-posix clone-share", 48),
    ("data-posix clone-share break", 50),
    ("data-posix write", 90),
    ("data-posix write break", 64),
    ("data-posix cache-breaks", 425),
    ("data-fast", 90),
    ("data-fast breaks", 109),
    ("data-atomic", 270),
    ("data-steps", 201),
    ("layer-probe steps", 108),
    ("efi breaks", 297),
    ("efi identity", 182),
    ("efi identity break-key", 70),
    ("vpn writes", 103),
    ("vpn writes break", 123),
    ("vpn image plan", 35),
    ("vpn-key break", 38),
    ("layer-names-probe", 40),
    ("layer-names-probe steps", 58),
    ("layer-names-probe breaks", 48),
    ("layer-slow-disk", 264),
    ("layer-slow-disk late", 177),
    ("layer-slow-disk never", 101),
    ("layer-slow-disk restart", 165),
    ("layer-slow-disk limit", 170),
    ("layer-slow-disk limit breaks", 170),
    ("layer-slow-disk breaks", 298),
    ("layer-slow-disk breaks restart", 145),
    ("layer-steps", 253),
    ("layer-steps walk", 78),
    ("layer-steps walk break posix-walking-no-retry", 96),
    ("layer-steps walk break layerd-worker-walk-waits", 96),
    ("layer-steps walk break posix-walking-no-wait", 81),
    ("layer-steps walk break layerd-walk-unnotified", 96),
    ("layer-steps walk break layerd-walk-blocks", 97),
    ("layer-steps walk break layerd-walk-chatter", 217),
    ("layer-steps walk break layerd-walk-spin", 132),
    ("layer-steps break one-step", 68),
    ("layer-steps break slots", 103),
    ("layer-steps break compact-one-step", 86),
    ("layer-steps break change-one-step", 102),
    ("layer-steps break copy-in-loop", 102),
    ("layer-steps break hash-in-loop", 250),
    ("layer-steps break commit-budgeted", 282),
    ("layer-steps break no-quiesce", 220),
    ("layer-steps break lines-in-one-step", 275),
    // The three faults (`cargo xtask layer-load breaks`) stay out of `ci`: 12 minutes together, in
    // the nightly run.
    ("layer-load", 295),
    ("layer-restart", 37),
    ("layer-restart breaks", 31),
    ("layer-posix", 36),
    ("layer-posix breaks", 227),
    ("layer-posix write", 121),
    ("layer-posix write breaks", 823),
    ("layer-posix restart", 38),
    ("layer-posix restart breaks", 352),
    ("layer-posix building", 86),
    ("layer-posix building breaks", 350),
    ("layer-posix building stall", 432),
    ("layer-posix building starved", 203),
    ("layer-posix building starved break", 118),
    ("layer-posix building late", 47),
    ("layer-posix building late break", 153),
    ("layer-posix lend-lock", 37),
    ("layer-posix lend-lock breaks", 116),
    ("layer-posix lend-walk", 142),
    ("layer-posix lend-walk breaks", 485),
    ("layer-posix lend-kill", 106),
    ("layer-posix lend-kill breaks", 79),
    ("store-probe busy-break", 129),
    ("layer-posix statstorm", 74),
    ("layer-posix statstorm breaks", 65),
    ("layer-posix restartloop", 71),
    ("layer-posix restartloop breaks", 165),
    ("layer-posix diechain", 28),
    ("layer-posix diechain breaks", 57),
    ("layer-posix clone-share", 52),
    ("layer-posix clone-share break", 72),
    ("layer-posix poison", 40),
    ("layer-posix poison breaks", 54),
    ("layer-posix copy", 112),
    ("layer-posix copy breaks", 203),
    ("layer-posix copy race", 76),
    ("data-posix atomic-break", 277),
    ("data-posix atomic-ended-break", 80),
    ("data-posix crash", 212),
    ("data-posix walk", 265),
    ("data-posix walk breaks", 131),
    ("data-posix walk-lend", 89),
    ("data-posix walk-lend break", 99),
    ("data-posix stuck-lend", 79),
    ("data-posix stuck-lend break", 60),
    ("data-posix grow-lend", 99),
    ("data-posix grow-lend break", 90),
    ("data-posix crash-lend", 79),
    ("data-posix crash-lend break", 68),
    ("layer-posix copyfull", 87),
    ("layer-posix copyfull breaks", 151),
    ("layer-posix copy full", 57),
    ("layer-posix copy full breaks", 68),
    ("layer-posix freeze", 127),
    ("layer-posix freeze breaks", 311),
    // The lane `SOLO` of the group `net` runs both (NET_NAMED) and prints no time for a probe of its
    // lane; the weight is half of the 351 s that lane took in the run of 3 December.
    ("layer-cli", 326),
    ("layer-cli breaks", 265),
    ("layer-tamper", 95),
    ("layer-tamper breaks", 104),
    ("layer-cut seal", 81),
    ("layer-posix rollback", 83),
    ("layer-posix rollback breaks", 104),
    ("layer-cut freeze", 130),
    ("layer-cut rollback", 101),
    ("layer-cut squash", 213),
    ("layer-cut remove", 200),
    ("layer-cut copy", 148),
    ("layer-cut sync", 82),
    ("layer-cut breaks", 160),
    ("layer-posix ash", 27),
    ("layer-posix script", 26),
    ("layer-posix script breaks", 68),
    ("layer-posix boot", 78),
    ("layer-posix boot breaks", 103),
    ("layer-posix growth", 258),
    ("layer-posix growth breaks", 259),
    ("data-posix absent-break", 50),
    ("vi-dialog", 131),
    ("posix-window", 52),
    ("window-so", 46),
    ("window-poll", 82),
    ("desk-probe --api", 56),
    ("desk-probe", 106),
    ("desk-probe many", 45),
    ("desk-probe many steps", 57),
    ("desk-probe sixteen", 49),
    ("wfd-probe", 90),
    ("wfc-probe", 175),
    ("display-probe", 39),
    ("lvgl-probe", 112),
    ("comp-late-probe", 9),
    ("comp-probe breaks", 33),
    ("frame-probe", 88),
    ("layer-probe", 79),
    ("entropy seed", 63),
    ("comp-probe", 82),
    ("posix-net wait-churn smp 2", 28),
    ("posix-net steps", 125),
    ("its breaks", 62),
    ("posix-random-restart", 78),
    ("focus-probe", 124),
    ("its slow", 134),
    // The group `budgets` runs them one at a time: its step took 1,327 s in the run of 3 December,
    // 30 s of which the first probe's lines span.
    ("service-budget", 22),
    ("budget-hog", 5),
    ("budget-journal", 32),
    ("smp 4 test breaks", 188),
    // The parts of `budget-breaks` (`budget_hog::PARTS`), in seconds on the Mac: the run of 13
    // December with its builds warm and a margin for a build.
    ("budget-breaks probes", 81),
    ("budget-breaks kernels", 372),
    ("budget-breaks kernels 2", 391),
    ("budget-breaks kernels 3", 897),
    ("budget-breaks host tests", 86),
    ("budget-breaks host tests 2", 128),
    ("budget-breaks stint", 19),
    ("budget-breaks log-wake", 94),
    ("budget-breaks lent", 157),
    ("budget-breaks journal", 108),
    ("budget-breaks services", 90),
    ("budget-breaks unbound", 230),
    // The medians of six green runs of main on 3 December, for the probes that the table did not name.
    ("fast-scale", 266),
    ("fast-scale limit", 400),
    ("net-try", 435),
    ("net-try restart", 109),
    ("net-try walk", 252),
    ("net-try beside", 193),
    ("net-try rt-lend", 201),
    ("net-try rt-lend break", 204),
    ("net-boot-timeline", 96),
    ("net-probe", 363),
    ("fstack-device", 271),
    ("random restart breaks", 207),
    ("net-ssh", 169),
    ("debug-probe refusals", 66),
    ("debug-probe session", 100),
    ("debug-probe ends", 164),
    ("debug-probe lldb", 43),
    ("debug-probe start", 62),
    ("debug-serial", 140),
    ("debug rule breaks", 60),
    ("fast-switch-kill", 95),
    ("fast-nginx", 111),
    ("posix-net", 86),
    ("posix-net boundaries", 2),
    ("net-curl", 64),
    ("net-otel-live", 105),
    ("net-otel-live breaks", 369),
    ("fast-probe", 53),
    ("fast-probe break-look", 89),
    ("fast-switch-saturate", 109),
    ("posix-map smp 4", 85),
    ("seed breaks", 71),
    ("cmd queue break", 31),
    ("reclaim spaces break", 26),
    ("fp switch break", 37),
    ("smp 4 stacks", 116),
    ("device tree", 7),
    ("pi5 ssh", 72),
    ("fast-layer", 56),
    ("its drop", 29),
    ("net-tls", 24),
    ("fast-switch", 44),
    ("efi EFI_EL2", 6),
    ("fast-nginx-steps", 63),
    ("nginx-probe spread", 30),
    ("nginx-probe cache", 55),
    ("nginx-probe cache files", 181),
    ("nginx-probe cache break", 70),
    ("fast-switch-steps", 76),
    ("fast-switch-share", 69),
    ("fstack-probe", 62),
    ("init end reset", 3),
    ("watchdog probe", 682),
    ("watchdog breaks", 414),
    ("watchdog breaks kernel", 434),
    ("cpu held", 150),
    ("cpu held breaks", 110),
    ("console strip break", 3),
    ("net-ec2-key", 51),
    ("net-cwrelay off", 185),
    ("net-cwrelay on", 279),
    ("net-cwrelay slow", 170),
    ("net-cwrelay restart", 553),
    ("net-cwrelay traced", 342),
    ("net-cwrelay first", 191),
    ("net-cwrelay metrics", 326),
    ("net-census", 46),
    ("net-census break", 72),
    ("net-census counted-early", 31),
    ("net-wgd", 72),
    ("net-wgd break", 27),
    ("net-wgd break-methods", 41),
    ("net-vpn-data a", 65),
    ("net-vpn-data b", 46),
    ("vpn-data c", 151),
    ("vpn-data break kill", 70),
    ("net-vpn-data break", 204),
    ("net-wgd ready", 50),
    ("net-wgd break-join", 47),
    ("wgd-burst", 63),
    ("wgd-burst break", 50),
    ("power button", 6),
    ("init end off", 3),
    ("power button GICv3", 11),
    // The screens of 1024 by 768 and the refused devices (the weights main gave them).
    ("gpu-probe 1024x768", 32),
    ("gpu-probe refuse", 27),
    ("display-probe 1024x768", 19),
    // Without the copy and the seal the boot is that of `layer-steps nocopy`.
    ("layer-steps break stat-in-request", 81),
    ("layer-steps break datafs-step-uncapped", 40),
    ("layer-steps break datafs-walk-whole-tree", 95),
    // Runs in the nightly run (NIGHTLY_BOOTS_WHEN_PRESENT, stafeto/stafeto#772).
    ("comp-probe 1024x768", 75),
    // The probe on the larger screen: no measured median, the weight of the small screen.
    ("frame-probe 1024x768", 73),
    ("efi EFI", 23),
    ("efi time", 67),
    // The ladder sleeps out its window of 45 s; measured on the shared Mac.
    ("efi ladder", 277),
    ("efi ladder break", 107),
    ("safe mode", 475),
    ("safe mode console", 592),
    ("safe mode break", 736),
    ("fast-nginx-crash", 63),
    ("fast-probe-crash", 64),
    ("fast-switch-idle", 70),
    ("its int", 28),
    ("its lpis", 24),
    ("its mapped", 71),
    ("layer-steps break change-in-loop", 74),
    ("layer-steps break data-in-loop", 68),
    ("layer-steps break reap-in-loop", 80),
    ("lazy kernel", 319),
    ("quota refund", 54),
    ("suspend continuation", 27),
    ("shell level", 26),
    ("llq kernel", 165),
    ("lpi gate", 170),
    ("net-ntp", 261),
    ("net-ntp far", 312),
    ("net-ntp rest", 371),
    ("net-ntp frequency", 336),
    ("net-ntp breaks", 226),
    ("net-ntp publication breaks", 89),
    ("net-ntp sleep breaks", 147),
    ("net-wget", 116),
    ("posix-net instances smp 2", 1),
    ("posix-net clone-share smp 2", 29),
    ("posix-net clone-share break", 34),
    ("posix-net stale-asks break", 69),
    ("posix-net moved-asks break", 82),
    ("posix-net flood-fork smp 4", 46),
    ("posix-net bind-flood", 157),
    ("posix-net bind-flood break", 872),
    ("posix-random-rejoin-steps", 29),
    ("power button seen break", 22),
    ("random breaks", 48),
    ("switch-probe", 65),
    ("switch-response break-renewal quiet", 57),
    ("switch-response break-renewal control", 403),
    ("fast-switch-txfull", 159),
    ("fast-switch-txfull break", 117),
    ("switch-response break-rest-load quiet", 48),
    ("switch-response break-rest-load control", 441),
    ("data-probe lease", 13),
    ("data-probe lease break", 13),
    ("data-probe lease turns break", 11),
    ("data-probe walk", 251),
    ("data-probe walk breaks", 356),
    ("debug breaks 1", 187),
    ("debug breaks 2", 144),
    ("debug breaks 3", 107),
    ("debug breaks 4", 174),
    ("debug breaks 5", 184),
    ("debug breaks 6", 136),
    ("debug breaks 7", 73),
    ("map hold", 97),
    ("net-curl break-udp-close", 82),
    ("net-curl break-udp-whole", 79),
    ("net-ssh start-limit-break", 188),
    ("posix-fifo break", 39),
    ("posix-procs clock-break", 184),
    ("posix-procs cwd-break", 57),
    ("posix-procs deferred-stop-break", 124),
    ("posix-procs fork-lock-break", 129),
    ("posix-procs fork-stop-break", 122),
    ("posix-procs free", 63),
    ("posix-procs kept-break", 61),
    ("posix-procs places-bind-break", 42),
    ("posix-procs places-break", 42),
    ("posix-procs user-loaders-break", 96),
    ("posix-procs user-loaders-each-break", 50),
    ("posix-procs user-pool-break", 17),
    ("posix-procs user-records-break", 21),
    ("posix-procs user-wait-break", 48),
    ("posix-procs users", 124),
    ("posix-tty clones-break-clock", 50),
    ("posix-tty clones-break-identity", 37),
    ("posix-tty clones-break-pipe", 12),
    ("posix-tty clones-break-terminal", 23),
    ("sctlr cpus", 40),
    ("store-probe other-disk", 43),
    ("store-probe reconnect", 78),
    ("store-probe reconnect-break", 15),
    ("wgd-idle", 45),
    ("wgd-idle break", 27),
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
/// `budget-breaks` is a flood of builds and boots, so the group has a runner of its
/// own and runs them one after the other: no short timing test of the kernel group shares a host
/// with it.
///
/// `budget-breaks` is a job for each of its parts (`budget_hog::PARTS`), and every name that starts
/// with it is a budget probe.
fn is_budget(name: &str) -> bool {
    matches!(name, "service-budget" | "budget-hog") || name.starts_with("budget-breaks")
}

/// The long or load-heavy probes: floods of connections, boots of many crash points or of
/// builds, and boots on four CPUs of the host. A group runs the other probes first, two at a
/// time, and these after them, so that no wall-clock check of a probe without `-icount` (the
/// latencies of the kernel tests, the watchdog of init, the deadlines of the guests) runs
/// beside one of these on the same runner. Floods share the second lane with each other.
const HEAVY: [&str; 15] = [
    "smp 4 window",
    "smp 4 asid",
    "store-crash",
    "data-crash",
    "random restart breaks",
    "efi breaks",
    "layer-probe steps",
    // Two threads of the emulation and three spinning programs of the guest: the ratios of the
    // loaded phase against the quiet one need the host to itself.
    "layer-load",
    "posix-procs smp 4",
    "net-probe",
    "fstack-device",
    "fast-scale",
    "fast-scale limit",
    "fast-switch",
    "posix-threads smp 4",
];

/// The probes that run alone on their runner, after the other lanes: the steps of the NVMe
/// service are read from the start of the console, where the kernel log loses records when the
/// host is slow (stafeto/stafeto#455), so no other QEMU may run beside it.
///
/// `layer-cli` and `layer-cli breaks` run in this lane as well. They boot the try-out image of
/// `net-try` under names of their own and take what they share (the packages of `target/pkg`, the
/// probe CA, the development keys, the lists of files of that image) in one process with it; a
/// value of that kind, once cached by the probe that asked first, reached `net-try` and fixed its
/// image without the key of its run (stafeto/stafeto#847). After the other lanes no job of the group
/// runs beside them, whatever else is found shared. They need no port of the host, so the lane costs
/// them only their place in the line.
///
/// `script-exec breaks` starts a second xtask that builds libc.so with a break and an image under
/// the same `target/`. The locks of the builds hold within one process, so a job beside it can
/// take the broken library, or leave its own init in the image of the probe.
///
/// `net-ntp sleep breaks` builds libc.so with a break under the same `target/` as well, and the
/// sound one after it.
///
/// `smp-speedup` compares the work of two threads with that of one, so it needs two processors of
/// the host for its guest alone: 1.06 and 1.12 in a share beside another probe, 1.88 to 1.90 alone
/// on the same commit. A probe that waits for the lock of cargo can start its build on every
/// processor at the moment this guest boots. Its break measures the same figure.
const SOLO: [&str; 12] = [
    // The shares of CPU 0 and the times of the guest: no guest beside them.
    "user-flood",
    "user-flood timer",
    "user-flood breaks",
    "user-flood ends",
    "user-flood ends breaks",
    "nvme-persist steps",
    "smp-speedup",
    "smp-speedup break",
    "layer-cli",
    "layer-cli breaks",
    "script-exec breaks",
    "net-ntp sleep breaks",
];

/// The probes besides `TIMING` that a full run leaves for the quiet lane: the share probe of the
/// network service that binds no budget runs on four CPUs with no `-icount` and waits for a silence
/// of 150 to 300 s, so it too judges the host's time. The interactive dialogs of the terminal
/// (ash, nano, vi, htop, ncdu, bash, the two of the CPUs and the two of /proc/budgets) wait for the guest's output under a
/// timeout of the host's clock, and a host loaded by the pool let `bash-dialog` miss its `^C`.
const QUIET: [&str; 12] = [
    budget_hog::UNBOUND_PART,
    "ash-dialog",
    "nano-dialog",
    "vi-dialog",
    "htop-dialog",
    "ncdu-dialog",
    "proc-budgets",
    "proc-budgets breaks",
    "bash-dialog",
    "cpus-dialog smp 1",
    "cpus-dialog smp 4",
    "script-exec",
];

/// How the failure of a probe is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A failure is a fault of the code or of the probe: the run fails.
    Correct,
    /// The probe has checks that a slow runner can fail with no fault in the code (the seconds
    /// of a run, a rate, a late frame, a lost console line). Such a check marks its error with
    /// `TIMING_MARK`; only a marked error is run again, once and alone, and every other failure
    /// of the probe fails the run at once.
    Timing,
}

/// The start of the error that a check of time, rate or lateness returns in a `Timing` probe.
/// It may stand after a prefix that names the phase (`full-loaded: TIMING: compose max ...`).
pub const TIMING_MARK: &str = "TIMING: ";

/// The start of what follows `TIMING_MARK` in the error of a run that is invalid for the host's
/// reasons (stalls of the host that the probe excused cover too much of a phase to judge it): the
/// job runs again once, and two invalid runs in a row fail the gate as host trouble.
pub const HOST_MARK: &str = "HOST: ";

/// The result of the second run of a probe whose first run was invalid for the host's reasons: when
/// the second is invalid too, the failure says host trouble, and a pass or any other failure stands.
fn two_invalid_runs(first: &str, second: Result<(), String>) -> Result<(), String> {
    match second {
        Err(e) if first.contains(HOST_MARK) && e.contains(HOST_MARK) => Err(format!(
            "host trouble: two invalid runs in a row: {}",
            first_line(&e)
        )),
        other => other,
    }
}

/// Whether the error of a probe comes from a check that the pace of the runner decides.
fn is_timing_error(error: &str) -> bool {
    error.contains(TIMING_MARK)
}

/// The probes of kind `Timing`; every other probe is `Correct`. A step past its bound under
/// `-icount` is the defect the step probes exist to catch, so they are `Correct`; a probe whose
/// step failures are chance goes into `QUARANTINE` with an issue and a day.
const TIMING: &[&str] = &[
    // The seconds of the whole probe (`PROBE_WITHIN`).
    "lvgl-probe",
    // 60 seconds of the host's time for the probe to end (the timeout only).
    "posix-lock-pages",
    // The ratios of the loaded phase against the quiet one (the restart, the wait for a call, the
    // wake of the worker); a silent service and a freeze that does not commit are not marked.
    "layer-load",
    // The longest wait of a request of the network service in a flood, in microseconds of the
    // guest's time on TCG (four CPUs, so no `-icount`: the guest's time follows the host's).
    "fast-switch-saturate",
    // The rate of the loop below the switch in the worst window of 10 ms.
    "fast-switch-share",
    // An answer after 2 s of rest against a bound of 50 ms on TCG, in the host's time; a wake the
    // worker did not get is counted by the worker and fails the run at once.
    "fast-switch-idle",
    // Late frames and the longest composition against a bound in microseconds, on both screens.
    "frame-probe",
    "frame-probe 1024x768",
    // The console lines the kernel log loses on a slow host (stafeto/stafeto#455); runs in
    // `SOLO`.
    "nvme-persist steps",
    // The 99th percentile of 200 delays against the one of the wait, on steps of 1 to 2 ms.
    "window-poll",
    // Only the outcomes "the kernel with its break was not caught" of the race window (#619);
    // the 4-CPU test init of the sound kernel is a fault when it fails.
    "smp 4 window",
    // The share of CPU 0 in the window with no pinger, which the load of the host takes.
    "ping-flood",
    // The shares of the control phases, as for ping-flood.
    "user-flood",
    "user-flood timer",
    "user-flood breaks",
    "user-flood ends",
    "user-flood ends breaks",
    // The speed-up on two CPUs: a run on a host that kept the emulator waiting is not judged.
    "smp-speedup",
    "smp-speedup break",
];

/// The kind of a probe.
pub fn kind(name: &str) -> Kind {
    if TIMING.contains(&name) {
        Kind::Timing
    } else {
        Kind::Correct
    }
}

/// The probes whose failure does not fail the run: the probe, the issue that tracks it, the day
/// it was added and the last day of the entry (`YYYY-MM-DD`). An entry lives 14 days from the
/// day it was added at most. The probe runs, its result is printed, and a failure leaves the
/// line `QUARANTINED: <probe> (#<issue>, until <date>): <message>`.
const QUARANTINE: &[(&str, u32, &str, &str)] = &[];

/// The probes that fail by chance in ci, one per line of `xtask/flaky-probes.txt`: the number of
/// the issue that tracks the flake, a space and the name of the probe. Lines that start with `//`
/// and empty lines are comments.
const FLAKY_FILE: &str = include_str!("../flaky-probes.txt");

/// The entries of a flaky list: the issue and the probe, or the text of a line that is neither
/// a comment nor an entry.
fn parse_flaky(text: &str) -> Vec<Result<(u32, &str), &str>> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .map(|line| {
            line.split_once(' ')
                .and_then(|(issue, name)| Some((issue.parse::<u32>().ok()?, name.trim())))
                .filter(|(_, name)| !name.is_empty())
                .ok_or(line)
        })
        .collect()
}

/// Whether a probe is a deliberate break of something: its name has the word `break` or `breaks`
/// (`pc-breaks`, `layer-posix copy breaks`, `data-posix fast-break`). A break that was not caught
/// is the defect it exists to show, so a second run that passes would hide it.
fn is_break(name: &str) -> bool {
    name.split([' ', '-'])
        .any(|word| word == "break" || word == "breaks")
}

/// The issue that tracks the flake of a probe, when the checked-in list has it.
fn flaky_issue(name: &str) -> Option<u32> {
    parse_flaky(FLAKY_FILE)
        .into_iter()
        .flatten()
        .find(|(_, n)| *n == name)
        .map(|(issue, _)| issue)
        .filter(|_| !is_break(name))
}

/// What is wrong with a flaky list: a line that is no entry, a probe that is not in `known`, a
/// probe that is a deliberate break and a probe twice.
fn flaky_problems(text: &str, known: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for entry in parse_flaky(text) {
        match entry {
            Err(line) => problems.push(format!("{line}: not `<issue> <probe>`")),
            Ok((issue, name)) => {
                let label = format!("{name} (#{issue})");
                if !known.iter().any(|k| k == name) {
                    problems.push(format!("{label}: not a known probe"));
                }
                if is_break(name) {
                    problems.push(format!("{label}: a deliberate break is never retried"));
                }
                if seen.contains(&name) {
                    problems.push(format!("{label}: listed twice"));
                }
                seen.push(name);
            }
        }
    }
    problems
}

/// The probes that run as a job of their own, with `cargo xtask ci --probe NAME`, and so take
/// part in the quarantine as the boots of the groups do.
const STANDALONE: &[&str] = &["nginx-probe"];

/// The names the quarantine knows: the boots of the groups and the probes of their own jobs.
fn known_probes() -> Vec<String> {
    let mut names = all_boot_names();
    names.extend(STANDALONE.iter().map(|n| (*n).to_owned()));
    names
}

/// `cargo xtask ci --probe NAME`: the probe `name` runs as its job does, and its result goes
/// through the quarantine (a failure of a quarantined probe prints the line `QUARANTINED: ...`
/// and ends the run green).
fn standalone(name: &str) -> Result<(), String> {
    let result = match name {
        "nginx-probe" => super::nginx_probe::command(&[]),
        _ => {
            return Err(format!(
                "unknown probe {name}; the probes of their own jobs: {}",
                STANDALONE.join(", ")
            ));
        }
    };
    let quarantine = quarantined_in(QUARANTINE, name, today());
    let ended = settle(
        name,
        only_after_boot(quarantine, super::nginx_probe::booted()),
        result,
    );
    for line in retry_summary(&[], &quarantined_so_far(), &flaky_so_far()) {
        println!("{line}");
    }
    ended
}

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
    table: &'static [(&'static str, u32, &'static str, &'static str)],
    name: &str,
    today: i64,
) -> Option<(u32, &'static str)> {
    table
        .iter()
        .find(|(n, _, _, until)| *n == name && day_number(until).is_some_and(|d| today <= d))
        .map(|&(_, issue, _, until)| (issue, until))
}

/// What is wrong with a quarantine table: an entry past its day, a probe that is not in `known`,
/// a date that is no date, and a life longer than `QUARANTINE_DAYS` from the day of addition.
fn quarantine_problems(
    table: &[(&str, u32, &str, &str)],
    known: &[String],
    today: i64,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, issue, added, until) in table {
        let label = format!("{name} (#{issue}, added {added}, until {until})");
        if !known.iter().any(|k| k == name) {
            problems.push(format!("{label}: not a known probe"));
        }
        let (Some(first), Some(last)) = (day_number(added), day_number(until)) else {
            problems.push(format!("{label}: a date is not YYYY-MM-DD"));
            continue;
        };
        if last < today {
            problems.push(format!(
                "{label}: past its day, fix the probe or remove the entry"
            ));
        }
        if last - first > QUARANTINE_DAYS {
            problems.push(format!(
                "{label}: {} days from the day added, the limit is {QUARANTINE_DAYS}",
                last - first
            ));
        }
        if last < first {
            problems.push(format!("{label}: ends before it was added"));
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

/// A `Timing` probe whose first run failed with a marked error runs once more; nothing else is
/// run again.
fn after_failure(kind: Kind, runs: u32, error: &str) -> Verdict {
    if kind == Kind::Timing && runs == 1 && is_timing_error(error) {
        Verdict::Retry
    } else {
        Verdict::Fail
    }
}

/// How many retries a group may make; one more marked failure fails the group.
const MAX_RETRIES: usize = 2;

/// High-water marks of the runs of December and of 2 January, rounded up. A retry uses the slow
/// observation because a median can let the second run pass the deadline.
const SLOWEST: &[(&str, u32)] = &[
    ("lvgl-probe", 152),
    ("posix-lock-pages", 66),
    ("layer-load", 307),
    ("fast-switch-saturate", 111),
    ("fast-switch-share", 105),
    ("frame-probe", 99),
    ("frame-probe 1024x768", 146),
    ("nvme-persist steps", 73),
    ("smp 4 window", 411),
    ("ping-flood", 153),
    ("fast-switch-idle", 100),
    ("user-flood", 188),
    ("user-flood timer", 221),
    ("user-flood breaks", 208),
];

/// The seconds a probe may take on its slowest run: `SLOWEST`, else its weight.
fn slowest(name: &str) -> u32 {
    SLOWEST
        .iter()
        .find(|(n, _)| *n == name)
        .map_or_else(|| weight(name), |(_, w)| *w)
}

/// The seconds a retry of a probe of weight `weight` needs: its weight with a margin, and a
/// reserve for the end of the job.
fn retry_needs(weight: u32) -> u64 {
    u64::from(weight) * 13 / 10 + 120
}

/// Whether a retry of `name` fits in the time `left` (`None`: no deadline is set); the error is
/// the line of a retry that was skipped.
fn retry_fits(name: &str, left: Option<u64>, weight: u32) -> Result<(), String> {
    let needs = retry_needs(weight);
    match left {
        Some(left) if left < needs => Err(format!(
            "TIMING-RETRY skipped: {name}: {left} s left, needs about {needs} s"
        )),
        _ => Ok(()),
    }
}

/// The seconds left to the deadline of the job: `CI_DEADLINE_S` is the epoch second at which the
/// job's step should have ended (the workflow sets it from the start of the job and its limit).
fn time_left() -> Option<u64> {
    let deadline = std::env::var("CI_DEADLINE_S").ok()?.parse::<u64>().ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(deadline.saturating_sub(now))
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

/// One retry of the run: the probe, the message of the first failure and how the second run
/// ended (`None`: it was not made).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Retry {
    name: String,
    first: String,
    second: Option<bool>,
}

/// The retries and the quarantined failures of this run, for the annotations and the summary
/// (the lines of the run that the summary and the annotations report).
static RETRIES: Mutex<Vec<Retry>> = Mutex::new(Vec::new());
static QUARANTINED_FAILURES: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn note_retry(retry: Retry) {
    RETRIES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(retry);
}

fn retries_so_far() -> Vec<Retry> {
    RETRIES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

fn quarantined_so_far() -> Vec<String> {
    QUARANTINED_FAILURES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// `name (n)` of the names, for a summary line: `retries: 2 (a, b)`.
fn count_line(label: &str, names: &[String]) -> String {
    format!("{label}: {} ({})", names.len(), names.join(", "))
}

/// The lines of the summary for the retries and the quarantined failures.
fn retry_summary(retries: &[Retry], quarantined: &[String], flakes: &[Flaky]) -> Vec<String> {
    let names: Vec<String> = retries.iter().map(|r| r.name.clone()).collect();
    let mut lines = vec![
        count_line("retries", &names),
        count_line("quarantined", quarantined),
    ];
    if !flakes.is_empty() {
        let flaky: Vec<String> = flakes
            .iter()
            .map(|f| format!("{} #{}", f.name, f.issue))
            .collect();
        lines.push(count_line(
            "FLAKY (passed on retry, see the issues)",
            &flaky,
        ));
    }
    lines
}

/// The annotation of a retry that GitHub shows on the run.
fn retry_annotations(label: &str, retries: &[Retry]) -> Vec<String> {
    retries
        .iter()
        .map(|r| {
            format!(
                "::warning title=ci {label}: TIMING-RETRY::{}: {}",
                r.name,
                first_line(&r.first)
            )
        })
        .collect()
}

/// The quarantine of a probe of its own job applies to what happens after its guest booted: an
/// error of the build (relibc, the packages, the image) fails the job whatever the entry says.
fn only_after_boot(
    quarantine: Option<(u32, &'static str)>,
    booted: bool,
) -> Option<(u32, &'static str)> {
    quarantine.filter(|_| booted)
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
            QUARANTINED_FAILURES
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(name.to_owned());
            Ok(())
        }
        (result, None) => result,
    }
}

/// A probe that failed, passed on its retry in the same job, and is on the flaky list.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Flaky {
    name: String,
    issue: u32,
    first: String,
}

static FLAKY_PASSES: Mutex<Vec<Flaky>> = Mutex::new(Vec::new());

fn flaky_so_far() -> Vec<Flaky> {
    FLAKY_PASSES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// The line of a flake that passed on its retry.
fn flaky_line(flaky: &Flaky) -> String {
    format!(
        "FLAKY: {} (#{}) failed once and passed on its retry: {}",
        flaky.name,
        flaky.issue,
        first_line(&flaky.first)
    )
}

/// The annotation that GitHub shows on the run for each flake that passed on its retry.
fn flaky_annotations(label: &str, flakes: &[Flaky]) -> Vec<String> {
    flakes
        .iter()
        .map(|f| {
            format!(
                "::warning title=ci {label}: FLAKY::{} (#{}): {}",
                f.name,
                f.issue,
                first_line(&f.first)
            )
        })
        .collect()
}

/// The second and last run of a probe of the flaky list whose first run failed, in the job that
/// ran the first. A pass is reported as `FLAKY` with the issue and the run is green; a second
/// failure stands, with both messages. `left` is the time left to the job: a retry that does not
/// fit is not made and the first failure stands.
fn flaky_retry(
    name: &str,
    issue: u32,
    quarantine: Option<(u32, &str)>,
    first: &str,
    left: Option<u64>,
    again: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let needs = retry_needs(slowest(name));
    if let Some(left) = left.filter(|&left| left < needs) {
        let skipped =
            format!("FLAKY-RETRY skipped: {name} (#{issue}): {left} s left, needs about {needs} s");
        println!("{skipped}");
        return settle(name, quarantine, Err(format!("{first}; {skipped}")));
    }
    println!(
        "FLAKY-RETRY: {name} (#{issue}): first run failed: {}",
        first_line(first)
    );
    match again() {
        Ok(()) => {
            let flaky = Flaky {
                name: name.to_owned(),
                issue,
                first: first.to_owned(),
            };
            println!("{}", flaky_line(&flaky));
            FLAKY_PASSES
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(flaky);
            settle(name, quarantine, Ok(()))
        }
        Err(second) => {
            println!(
                "FLAKY-RETRY-RESULT: {name} (#{issue}): failed again: {}",
                first_line(&second)
            );
            settle(
                name,
                quarantine,
                Err(format!(
                    "{second}; the first run failed too, and the probe is on the flaky list as #{issue}: {}",
                    first_line(first)
                )),
            )
        }
    }
}

/// The retries of one lane run: how many were taken, and the probes whose first run failed in a
/// lane of several at a time, with the message of the failure.
#[derive(Default)]
struct Shared {
    used: usize,
    deferred: Vec<(String, String)>,
}

type SharedState = Arc<Mutex<Shared>>;

/// What the lanes need from outside: the jobs of the named probes (a job runs once, so a retry
/// asks again) and the time left; a test gives both its own.
#[derive(Clone, Copy)]
struct Env {
    jobs_of: fn(&[String]) -> Vec<jobs::Job>,
    left: fn() -> Option<u64>,
    /// The issue of a probe of the flaky list.
    flaky: fn(&str) -> Option<u32>,
}

impl Env {
    fn real() -> Env {
        Env {
            jobs_of: |names| only(super::boot_jobs(Vec::new()), names),
            left: time_left,
            flaky: flaky_issue,
        }
    }

    /// A fresh job of the probe `name`.
    fn fresh(&self, name: &str) -> Result<jobs::Job, String> {
        (self.jobs_of)(&[name.to_owned()])
            .pop()
            .ok_or_else(|| format!("{name}: not a probe of the list"))
    }
}

/// Takes one of the retries of the group, or says that the group has used them.
fn take_retry(shared: &SharedState, name: &str, first: &str) -> Result<(), String> {
    let mut state = shared.lock().unwrap_or_else(PoisonError::into_inner);
    if state.used >= MAX_RETRIES {
        return Err(format!(
            "TIMING-RETRY cap: {name} failed its first run on time with {MAX_RETRIES} retries of this group already used: {}",
            first_line(first)
        ));
    }
    state.used += 1;
    Ok(())
}

/// The second run of `name`, alone: skipped with a failure when the time left does not fit it.
/// `again` is the run. The retry is printed, noted for the annotations and ended by `settle`.
fn second_run(
    name: &str,
    quarantine: Option<(u32, &str)>,
    first: &str,
    left: Option<u64>,
    again: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if let Err(skipped) = retry_fits(name, left, slowest(name)) {
        println!("{skipped}");
        note_retry(Retry {
            name: name.to_owned(),
            first: first.to_owned(),
            second: None,
        });
        return settle(name, quarantine, Err(format!("{first}; {skipped}")));
    }
    println!("{}", retry_line(name, first));
    let result = two_invalid_runs(first, again());
    println!(
        "TIMING-RETRY-RESULT: {name}: {}",
        if result.is_ok() { "passed" } else { "failed" }
    );
    note_retry(Retry {
        name: name.to_owned(),
        first: first.to_owned(),
        second: Some(result.is_ok()),
    });
    settle(name, quarantine, result)
}

/// `job` with the judgement of its kind. In a lane of several probes at a time (`alone` false) a
/// `Timing` probe that fails with a marked error is noted in `shared` and ends as `deferred`
/// (never as ok): its second run is in the lane `SOLO`. `first_failure` is the message of a first
/// run that failed there, and then this job is the second run.
fn guarded(
    job: jobs::Job,
    alone: bool,
    first_failure: Option<String>,
    shared: &SharedState,
    env: Env,
) -> jobs::Job {
    let shared = Arc::clone(shared);
    let (name, run) = job.into_parts();
    let label = name.clone();
    let seconds = weight(&label);
    jobs::job(&label, move || {
        let kind = kind(&name);
        let quarantine = quarantined_in(QUARANTINE, &name, today());
        if let Some(first) = first_failure {
            return second_run(&name, quarantine, &first, (env.left)(), run);
        }
        match run() {
            Err(e) if after_failure(kind, 1, &e) == Verdict::Retry => {
                if let Err(capped) = take_retry(&shared, &name, &e) {
                    println!("{capped}");
                    return settle(&name, quarantine, Err(format!("{e}; {capped}")));
                }
                if alone {
                    return second_run(&name, quarantine, &e, (env.left)(), || {
                        env.fresh(&name).and_then(|job| (job.into_parts().1)())
                    });
                }
                shared
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .deferred
                    .push((name.clone(), e.clone()));
                Err(format!(
                    "{}TIMING-DEFERRED: {name}: the first run failed, the second is alone at the end of the group: {}",
                    jobs::DEFERRED,
                    first_line(&e)
                ))
            }
            Err(e) => match (env.flaky)(&name) {
                Some(issue) if !is_break(&name) => {
                    flaky_retry(&name, issue, quarantine, &e, (env.left)(), || {
                        env.fresh(&name).and_then(|job| (job.into_parts().1)())
                    })
                }
                _ => settle(&name, quarantine, Err(e)),
            },
            other => settle(&name, quarantine, other),
        }
    })
    .weighted(seconds)
}

/// The lane of a probe in a run of one group: 0 for the others, 1 for the `HEAVY` ones, 2 for the
/// `SOLO` ones.
fn lane(name: &str) -> usize {
    if SOLO.contains(&name) {
        2
    } else {
        usize::from(HEAVY.contains(&name))
    }
}

/// The lane of a probe in a full run: 0 for the others (the pool), 1 for the `HEAVY` ones, 2 for
/// the `TIMING` and `QUIET` ones, which come last and at most `QUIET_WIDTH` at a time, 3 for the
/// `SOLO` ones, one at a time, with the second run of each `Timing` probe that failed on time.
fn pool_lane(name: &str) -> usize {
    if SOLO.contains(&name) {
        3
    } else if TIMING.contains(&name) || QUIET.contains(&name) {
        2
    } else {
        usize::from(HEAVY.contains(&name))
    }
}

/// The guests at a time in a full run (`--jobs` with no group), in the pool and among the `HEAVY`
/// probes. Six is the width that the experiments of 13 December measured clean (the groups `guests-1`
/// and `net`, whole, at 3, 6 and 8 guests: no failure, no retry at any of them, and eight
/// gained 2 % over six at 29 % more time for each probe).
const POOL_WIDTH: usize = 6;
/// The factor of the hang guards of the guests' waits in the pool (`qemu::set_wait_scale`): six
/// guests and the host stream share the machine there, and a boot that takes 8 s alone passes 30 s.
/// It stretches the waits that only guard a run against a hang; a `TIMING` probe, a stage limit and
/// a wait that is the verdict keep their length (the first because it runs in a quiet lane, the
/// others because `qemu::guard` leaves them out).
const POOL_WAIT_SCALE: u32 = 3;

/// The factor of the hang guards in a lane of a full run: the pool (lane 0) has it, the quiet lanes
/// have 1.
fn wait_scale_of(lane: usize) -> u32 {
    if lane == 0 { POOL_WAIT_SCALE } else { 1 }
}
/// The guests at a time among the `TIMING` probes, which judge the host's time: the three of the
/// groups.
const QUIET_WIDTH: usize = 3;

/// The probes of a run split in lanes that run one after the other: the lane of a probe, and the
/// guests at a time in each (the last lane runs one at a time, and runs the second runs).
#[derive(Clone, Copy)]
struct Lanes {
    lane_of: fn(&str) -> usize,
    widths: [usize; 4],
    count: usize,
}

impl Lanes {
    /// The lanes of a group (`lane`): the others, `HEAVY`, `SOLO`.
    fn group(njobs: usize) -> Lanes {
        Lanes {
            lane_of: lane,
            widths: [njobs, njobs, 1, 1],
            count: 3,
        }
    }

    /// The lanes of a full run (`pool_lane`) with `width` guests in the pool.
    fn full(width: usize) -> Lanes {
        Lanes {
            lane_of: pool_lane,
            widths: [width, width, width.min(QUIET_WIDTH), 1],
            count: 4,
        }
    }

    fn last(&self) -> usize {
        self.count - 1
    }
}

/// The seconds a group is expected to take for its probes `names` with `njobs` at a time: the
/// lanes run one after the other, the first two with `njobs` probes at once (never less than their
/// longest probe) and the third with one.
fn predicted_seconds(names: &[String], njobs: usize) -> [u32; 3] {
    seconds_with(names, njobs, weight)
}

fn seconds_with(names: &[String], njobs: usize, weight: impl Fn(&str) -> u32) -> [u32; 3] {
    let mut load = [0u32; 3];
    let mut longest = [0u32; 3];
    for name in names {
        let (at, w) = (lane(name), weight(name));
        load[at] += w;
        longest[at] = longest[at].max(w);
    }
    let per = u32::try_from(njobs.max(1)).unwrap_or(1);
    [
        load[0].div_ceil(per).max(longest[0]),
        load[1].div_ceil(per).max(longest[1]),
        load[2],
    ]
}

/// The jobs of lane `lane` of the probes `names`, with the judgement of their kinds: the lanes in
/// the middle go the longest first, and the last takes the second runs of the probes that failed on
/// time before it.
fn lane_jobs(
    lanes: &Lanes,
    lane: usize,
    names: &[String],
    shared: &SharedState,
    env: Env,
    errors: &mut Vec<String>,
) -> Vec<jobs::Job> {
    let limit = lanes.widths[lane];
    let mut wanted: Vec<&String> = names
        .iter()
        .filter(|n| (lanes.lane_of)(n) == lane)
        .collect();
    if lane >= 1 && lane < lanes.last() {
        wanted.sort_by_key(|n| std::cmp::Reverse(weight(n)));
    }
    let wanted: Vec<String> = wanted.into_iter().cloned().collect();
    let mut jobs = (env.jobs_of)(&wanted);
    jobs.sort_by_key(|j| wanted.iter().position(|n| n == j.name()));
    let mut jobs: Vec<jobs::Job> = jobs
        .into_iter()
        .map(|j| guarded(j, limit == 1, None, shared, env))
        .collect();
    if lane == lanes.last() {
        let again = std::mem::take(
            &mut shared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .deferred,
        );
        for (name, first) in again {
            match env.fresh(&name) {
                Ok(job) => jobs.push(guarded(job, true, Some(first), shared, env)),
                Err(e) => errors.push(e),
            }
        }
    }
    jobs
}

/// Runs the probes of `names` in lanes: the others, then the `HEAVY` ones, each `njobs` at a time,
/// then the `SOLO` ones one at a time, and with them the second run of each `Timing` probe that
/// failed on time in the first two lanes (a group with no `SOLO` probe has the lane for them all
/// the same). Every lane runs when an earlier one failed, and the errors join.
fn run_lanes(names: &[String], njobs: usize) -> Result<(), String> {
    run_lanes_in(names, Lanes::group(njobs), Env::real())
}

fn run_lanes_in(names: &[String], lanes: Lanes, env: Env) -> Result<(), String> {
    let shared: SharedState = Arc::default();
    let mut errors = Vec::new();
    for lane in 0..lanes.count {
        let jobs = lane_jobs(&lanes, lane, names, &shared, env, &mut errors);
        if let Err(e) = jobs::run_all(jobs, lanes.widths[lane]) {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

pub(crate) fn weight(name: &str) -> u32 {
    WEIGHTS
        .iter()
        .find(|(n, _)| *n == name)
        .map_or(DEFAULT_WEIGHT, |(_, w)| *w)
}

/// The names of the boots of `ci` outside os-test, in their order, split:
/// longest first into the group with the least expected time.
fn split(names: &[String]) -> Split {
    split_with(names, weight)
}

fn split_with(names: &[String], weight: impl Fn(&str) -> u32) -> Split {
    let (nightly, names): (Vec<&String>, Vec<&String>) = names.iter().partition(|n| is_nightly(n));
    let (budgets, names): (Vec<&String>, Vec<&String>) =
        names.into_iter().partition(|n| is_budget(n));
    let (net, others): (Vec<&String>, Vec<&String>) = names
        .into_iter()
        .partition(|n| n.starts_with(NET_PREFIX) || NET_NAMED.contains(&n.as_str()));
    let (kernel, rest): (Vec<&String>, Vec<&String>) = others
        .into_iter()
        .partition(|n| KERNEL_PREFIXES.iter().any(|p| n.starts_with(p)));
    let (walks, ordinary): (Vec<_>, Vec<_>) = rest.into_iter().partition(|n| is_walk(n));
    let mut guests = balanced(&ordinary, GUEST_GROUPS, weight);
    guests.push(walks.into_iter().cloned().collect());
    Split {
        kernel: kernel.into_iter().cloned().collect(),
        guests,
        net: net.into_iter().cloned().collect(),
        budgets: budgets.into_iter().cloned().collect(),
        nightly: nightly.into_iter().cloned().collect(),
    }
}

fn networks(names: &[String], weight: impl Fn(&str) -> u32) -> Vec<(String, Vec<String>)> {
    balanced(&names.iter().collect::<Vec<_>>(), NET_GROUPS, weight)
        .into_iter()
        .enumerate()
        .map(|(i, probes)| (format!("net-{}", i + 1), probes))
        .collect()
}

fn balanced(rest: &[&String], count: usize, weight: impl Fn(&str) -> u32) -> Vec<Vec<String>> {
    let mut by_weight = rest.to_vec();
    by_weight.sort_by_key(|n| (std::cmp::Reverse(weight(n)), (*n).clone()));
    let mut load = vec![0u32; count];
    let mut guests: Vec<Vec<String>> = vec![Vec::new(); count];
    for name in by_weight {
        let at = (0..count).min_by_key(|&g| (load[g], g)).unwrap_or(0);
        load[at] += weight(name);
        guests[at].push(name.clone());
    }
    // Inside a group the probes keep the order of the list.
    for group in &mut guests {
        group.sort_by_key(|n| rest.iter().position(|r| *r == n));
    }
    guests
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

/// The probes of `names` that run under the families of breaks the workflow chose
/// (`CI_BREAK_FAMILIES`, set by a request from `cargo xtask ci-scope`; unset: all of them). The
/// probes left out are named in the log.
fn wanted_breaks(names: Vec<String>) -> Vec<String> {
    let families = std::env::var("CI_BREAK_FAMILIES").ok();
    let (run, left): (Vec<String>, Vec<String>) = names
        .into_iter()
        .partition(|n| super::ci_scope::break_runs(n, families.as_deref()));
    if !left.is_empty() {
        println!(
            "BREAKS skipped ({} of the group, families run: {}): {}",
            left.len(),
            families.as_deref().unwrap_or(""),
            left.join(", ")
        );
    }
    run
}

fn only(list: Vec<jobs::Job>, names: &[String]) -> Vec<jobs::Job> {
    list.into_iter()
        .filter(|j| names.iter().any(|n| n == j.name()))
        .collect()
}

/// The step of the group `host` that runs the Python tests of `tools/`.
const TOOLS_TESTS: &str = "tools tests";

fn all_steps(njobs: usize) -> Vec<Step> {
    let mut steps = Vec::new();
    // What the other groups need, built once.
    steps.push(step("build", RELIBC, &[], super::relibc));
    steps.push(step("build", LIBC_SO, &[RELIBC], || {
        super::libc_so()?;
        super::libc_names::check()
    }));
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
    steps.push(step("build", KERNELS, &[], super::build_kernels));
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
    // The copies of relibc source in fuzz/relibc-dns are the source of the pin (the nightly fuzz
    // run checks them as well); the source is the checkout the build step left.
    steps.push(step("host", "relibc pin copies", &[RELIBC], || {
        super::run_cmd(
            Command::new("python3")
                .arg(super::root().join("fuzz/relibc-dns/check-pin.py"))
                .arg(super::root().join("target/relibc/source")),
        )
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
    // Each rule of who may debug whom has a host test that its break fails.
    steps.push(step(
        "host",
        "debug rule breaks",
        &[],
        super::host_breaks::debug_rule_breaks,
    ));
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
    // The tables of the Raspberry Pi 5 with the radio (the features `pi5-radio` and `pi5-wlan`),
    // of the board and of the probes on QEMU.
    steps.push(step("host", "init tests of the radio tables", &[], || {
        for features in [
            "table-pi5,pi5-call-cost",
            "table-pi5,pi5-radio",
            "table-pi5,pi5-radio-probe,pi5-qemu",
            "table-pi5,pi5-wlan",
            "table-pi5,pi5-wlan,pi5-qemu",
        ] {
            super::run_cmd(super::cargo().args([
                "test",
                "--package",
                "init",
                "--lib",
                "--features",
                features,
            ]))?;
        }
        Ok(())
    }));
    for (name, variants) in super::image_variants::UNITS {
        steps.push(step(
            "host",
            name,
            &[RELIBC, BASE, ADDONS, NET_PACKAGES],
            move || super::image_variants::check(variants),
        ));
    }
    steps.push(step("host", "counter read sites", &[], || {
        super::disasm::check_counter_read_sites(&super::root())
    }));
    steps.push(step("host", "device window gate", &[], || {
        super::window_gate::check(&super::root())
    }));
    steps.push(step("host", "layer C names", &[], super::layer_c_names));
    steps.push(step(
        "host",
        "rp1-window-breaks",
        &[],
        super::rp1_window_breaks,
    ));
    steps.push(step("host", "interleave", &[], || {
        xtask_again(&["interleave"])
    }));
    // Mesa's v3d driver against a stub of the graphics service, so that a patch of ports/mesa that
    // no longer applies or builds is seen.
    steps.push(step("host", "v3d driver", &[], || {
        xtask_again(&["v3d-test"])
    }));
    steps.push(step(
        "host",
        "cache generation breaks",
        &[],
        super::cache_generation_breaks,
    ));
    // The Python tests of the tools (`tools/test_*.py`): the release tools, the build scripts and
    // the checks of their inputs. Those that read the sysroot of relibc run when it is built.
    steps.push(step("host", TOOLS_TESTS, &[RELIBC], || {
        super::run_cmd(Command::new("python3").current_dir(super::root()).args([
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools",
            "-p",
            "test_*.py",
        ]))
    }));
    steps.push(step("host", "no Cyrillic", &[], || {
        super::cyrillic::check(&super::root())
    }));
    steps.push(step("host", "fmt", &[], || {
        super::run_cmd(super::cargo().args(["fmt", "--all", "--check"]))
    }));
    steps.push(step("host", "clippy", &[], super::ci_lints));
    steps.push(step("host", "clippy kernel", &[], super::ci_kernel_lints));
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
        super::disasm::smp_order(&a.elf, &objdump)?;
        super::disasm::cleaning(&a.elf, &objdump)
    }));

    // Boots.
    let names = all_boot_names();
    let Split {
        kernel,
        guests,
        net,
        budgets,
        nightly,
    } = split(&names);
    // A request leaves out the breaks of the features its change cannot reach (`ci_scope`).
    let (kernel, guests, net, budgets) = (
        wanted_breaks(kernel),
        guests.into_iter().map(wanted_breaks).collect::<Vec<_>>(),
        networks(&net, weight),
        wanted_breaks(budgets),
    );
    steps.push(step(
        "kernel",
        "kernel and image boots",
        &BOOT_NEEDS,
        move || run_lanes(&kernel, njobs),
    ));
    // Checks that read the host's time on TCG run alone, after the rest.
    for words in OWN_STEPS {
        steps.push(step("kernel", &words.join(" "), &GUEST_NEEDS, move || {
            xtask_again(words)
        }));
    }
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
        let group = guest_name(n);
        let probes = format!("guest probes {}", n + 1);
        steps.push(step(&group, &probes, &GUEST_NEEDS, move || {
            run_lanes(&names, njobs)
        }));
        steps.push(step(&group, "measures", &BOOT_NEEDS, super::write_measures));
    }

    // The network probes run on QEMU's user-mode networking (slirp), apart
    // from the weighted split of the guest probes: every boot named `net-`.
    let net_needs = [RELIBC, BASE, ADDONS, NET_PACKAGES, KERNELS, IMAGES, LIBC_SO];
    for (group, probes) in net {
        let names = wanted_breaks(probes);
        steps.push(step(
            &group,
            &format!("network probes {group}"),
            &net_needs,
            move || run_lanes(&names, njobs),
        ));
    }
    // The quick check of a short request: a few guests of the services that most changes reach.
    let extra = std::env::var("CI_SMOKE_PROBES").unwrap_or_default();
    let smoke = smoke_names(&names, &extra);
    steps.push(step("smoke", "smoke probes", &net_needs, move || {
        run_lanes(&smoke, njobs)
    }));
    // The budget probes, serial, on a runner of their own.
    steps.push(step("budgets", "budget probes", &BOOT_NEEDS, move || {
        run_lanes(&budgets, 1)
    }));
    // The nightly run (nightly.yml): what a request does not run.
    steps.push(step(
        "nightly-boots",
        "nightly boots",
        &GUEST_NEEDS,
        move || run_lanes(&nightly, njobs),
    ));
    steps.push(step("nightly-breaks", "ena-breaks", &[], super::ena_breaks));
    steps.push(step(
        "nightly-breaks",
        "nvme-breaks",
        &[],
        super::nvme_breaks,
    ));
    steps.push(step("nightly-breaks", "usb-breaks", &[], super::usb_breaks));
    steps.push(step(
        "nightly-breaks",
        "xhci-breaks",
        &[],
        super::xhci_breaks,
    ));
    steps.push(step(
        "nightly-breaks",
        "input-focus-breaks",
        &[],
        super::input_focus_breaks,
    ));
    steps.push(step(
        "nightly-breaks",
        "keymap-breaks",
        &[],
        super::keymap_breaks,
    ));
    for part in 0..NIGHTLY_DATAFS_PARTS {
        let group = format!("nightly-datafs-{}", part + 1);
        let step_name = format!("datafs-breaks part {}", part + 1);
        steps.push(step(&group, &step_name, &[], move || {
            super::datafs_breaks(&datafs_part(part, NIGHTLY_DATAFS_PARTS))
        }));
    }
    steps.push(step(
        "nightly-breaks",
        "uart-breaks",
        &[],
        super::uart_breaks,
    ));
    steps.push(step(
        "nightly-breaks",
        "layer-load breaks",
        &GUEST_NEEDS,
        || super::layer_load::breaks(None),
    ));
    steps.push(step(
        "nightly-breaks",
        "net-try restart breaks",
        &net_needs,
        || super::net_restart::command(&["breaks".to_owned()]),
    ));
    steps.push(step("nightly-stress", "stress cases", &[], || {
        run_stress(NIGHTLY_STRESS, &xtask_again)
    }));
    // The images of nginx's measurement: the measurement itself runs by hand
    // on a Mac (HVF and VZ), so ci builds what it boots.
    steps.push(step("net-2", "nginx-bench images", &net_needs, || {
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
    for n in 0..FULL_BASIC_PARTS {
        steps.push(step(
            "os-test",
            &format!("os-test full basic {}", n + 1),
            &os_needs,
            move || super::ostest::run_full_basic_part(njobs, (n, FULL_BASIC_PARTS)),
        ));
    }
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
    // The S5x rows of HVF: the last step of the run, alone, after every other guest has ended (the
    // medians are the host's while others load it). A host with no HVF has nothing to judge.
    steps.push(step("budgets", S5X_STEP, &BOOT_NEEDS, super::s5x_last_step));
    steps
}

/// The steps of `group` and the steps they need, in the order of the list;
/// all the steps for no group.
fn select(steps: Vec<Step>, group: Option<&str>) -> Vec<Step> {
    // A run with no group is a request's: the nightly groups and the smoke (probes that the groups
    // hold) run only when named.
    let Some(group) = group else {
        return steps
            .into_iter()
            .filter(|s| !s.group.starts_with("nightly-") && s.group != "smoke")
            .collect();
    };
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

/// Where a step of a full run goes (`pooled_run`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The builds that every probe needs, one after the other, first.
    Build,
    /// The stream of the host: what runs on the host itself beside the guests of the pool.
    Stream,
    /// A step with probes of its own that join the pool.
    Pool,
    /// A step that a list of probes of the pool replaces (the probes run in the lanes).
    Probes,
    /// A step that reads the host's time on its own: it runs alone, after the pool.
    Quiet,
    /// A step after the lanes.
    Tail,
    /// The step that is last and alone.
    Last,
}

/// The builds of packages that the host steps and a few probes read: a full run leaves them to the
/// stream of the host (a probe that links one builds it by `once` and waits when the stream is
/// at it), the cheap steps of the host first.
const STREAM_BUILDS: [&str; 4] = [GAMES, LVGL_HOST, DEQP, WESTON];

/// The steps of the stream of the host that stand outside the group `host`.
const STREAM_STEPS: [&str; 2] = ["obj lock sites", "nginx-bench images"];

/// What a full run needs built for the probes of its pool and lanes.
const POOL_NEEDS: [&str; 7] = [RELIBC, BASE, ADDONS, NET_PACKAGES, KERNELS, IMAGES, LIBC_SO];

/// The row of a full run that stands for the probes of the first lane.
const POOL_ROW: &str = "guest probes (pool)";

/// The stage of the step of `group` named `name` in a full run; `None` for a step a full run
/// does not know.
fn stage(group: &str, name: &str) -> Option<Stage> {
    Some(match (group, name) {
        ("build", n) if STREAM_BUILDS.contains(&n) => Stage::Stream,
        ("build", _) => Stage::Build,
        ("host", _) => Stage::Stream,
        (_, n) if STREAM_STEPS.contains(&n) => Stage::Stream,
        (_, "kernel and image boots" | "budget probes") => Stage::Probes,
        (_, n) if n.starts_with("guest probes ") || n.starts_with("network probes ") => {
            Stage::Probes
        }
        (_, "timing boots") => Stage::Quiet,
        (_, n)
            if n.starts_with("pi5-")
                || n.starts_with("screen-probe")
                || n.starts_with("v3d-probe")
                || n.starts_with("gpio-probe")
                || n.starts_with("radio-power")
                || n.starts_with("bthci")
                || n.starts_with("wlan-")
                || n.starts_with("ctl-loop")
                || n == "busybox-tests"
                || n.starts_with("posix-so tls-") =>
        {
            Stage::Tail
        }
        (_, "trace plugin" | "wcet bound" | "measures") => Stage::Tail,
        ("os-test", _) => Stage::Pool,
        (g, _) if g.starts_with("open-posix-") => Stage::Pool,
        (_, S5X_STEP) => Stage::Last,
        _ => return None,
    })
}

/// The probes a full run runs in its lanes: every boot of a request. The parts of `budget-breaks`
/// that only run host tests are steps of the stream of the host.
fn full_run_probes() -> Vec<String> {
    all_boot_names()
        .into_iter()
        .filter(|n| !is_nightly(n) && !budget_hog::HOST_PARTS.contains(&n.as_str()))
        .collect()
}

/// A step that runs `jobs` `width` at a time.
fn jobs_step(name: &str, needs: &[&'static str], jobs: Vec<jobs::Job>, width: usize) -> Step {
    step("full", name, needs, move || jobs::run_all(jobs, width))
}

/// The seconds of a phase, for the summary.
fn phase_line(label: &str, took: Duration) -> String {
    format!("phase {label}: {:.0} s", took.as_secs_f64())
}

/// Puts the current thread in the background class of the host, where macOS gives it to the cores
/// for efficiency, and so the programs it starts. Other hosts keep it as it is.
#[cfg(target_os = "macos")]
fn background_thread() {
    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
    }
    const QOS_CLASS_BACKGROUND: u32 = 0x09;
    // SAFETY: the call takes two numbers and changes the class of the calling thread only.
    let _ = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0) };
}

#[cfg(not(target_os = "macos"))]
fn background_thread() {}

/// The static programs of the deliberate breaks that build light, built one image after the other
/// ahead of the probes that boot them (`crate::prebuild_programs`): the probe's own build then
/// finds them built and only copies them, and the guest of the pool does not wait for cargo. A
/// build that fails here is built again, and reported, by the probe. Its output is kept and
/// printed whole at its end, as a step's.
fn prebuild_light() {
    let (_, text) = crate::out::capture(0, || {
        if let Err(e) = crate::relibc() {
            println!("prebuild: relibc: {e}");
            return;
        }
        let mut lists: Vec<Vec<crate::ImageProgram>> = crate::layer_posix::break_programs();
        lists.extend(crate::posix_fdx::BREAKS.iter().map(|b| b.1.to_vec()));
        lists.extend(crate::wl_pair::BREAKS.iter().map(|b| b.1.to_vec()));
        let mut done: Vec<Vec<crate::ImageProgram>> = Vec::new();
        for list in lists {
            if done.contains(&list) {
                continue;
            }
            if let Err(e) = crate::prebuild_programs(crate::Profile::Light, &list) {
                println!("prebuild: {e}");
            }
            done.push(list);
        }
        println!("prebuild: {} builds of the light profile", done.len());
    });
    print!("{text}");
}

/// A step run on a thread of its own: its output is kept and printed whole at its end, so that the
/// lines of the steps that run together do not mix.
fn captured(step: Step, earlier: &[Report]) -> Report {
    let (report, text) = crate::out::capture(0, || run_step(step, earlier));
    print!("{text}");
    report
}

/// The steps of a full run by stage, in their order.
#[derive(Default)]
struct Parts {
    build: Vec<Step>,
    stream: Vec<Step>,
    pool: Vec<Step>,
    quiet: Vec<Step>,
    tail: Vec<Step>,
    last: Vec<Step>,
}

/// The steps of a request (the nightly ones left out) sorted by stage; the steps that a list of
/// probes of the pool replaces are dropped. Only the first `measures` stays: the lines of the run
/// are written once, at its end.
fn partition(steps: Vec<Step>) -> Result<Parts, String> {
    let mut parts = Parts::default();
    let mut measures_taken = false;
    for step in steps
        .into_iter()
        .filter(|s| !s.group.starts_with("nightly-") && s.group != "smoke")
    {
        let Some(at) = stage(&step.group, &step.name) else {
            return Err(format!("{}: a step with no place in a full run", step.name));
        };
        match at {
            Stage::Build => parts.build.push(step),
            Stage::Stream => parts.stream.push(step),
            Stage::Pool => parts.pool.push(step),
            Stage::Probes => {}
            Stage::Quiet => parts.quiet.push(step),
            Stage::Tail if step.name == "measures" => {
                if !std::mem::replace(&mut measures_taken, true) {
                    parts.tail.push(step);
                }
            }
            Stage::Tail => parts.tail.push(step),
            Stage::Last => parts.last.push(step),
        }
    }
    Ok(parts)
}

/// What the host tests read first (the games and the LVGL reference), then the cheap steps, then the
/// long builds of dEQP and Wayland, which the probes that link them wait for or build.
fn sort_stream(stream: &mut [Step]) {
    stream.sort_by_key(|s| match s.name.as_str() {
        GAMES | LVGL_HOST => 0,
        DEQP | WESTON => 2,
        _ => 1,
    });
}

/// A full run: what the groups of a request run, on this machine, with its guests in one pool.
///
/// The builds that every probe needs go first. Then the pool: every probe of the first lane, the
/// boots of os-test and of Open POSIX, `width` guests at a time (the longest first), and beside
/// them the stream of the host (the host steps, the builds of packages and the host tests of
/// `budget-breaks`) in the background class. Then, with the host quiet, the lanes of the probes that
/// judge the host's time, as the groups run them: the `HEAVY` ones, the `TIMING` ones at most
/// `QUIET_WIDTH` at a time, the `SOLO` ones with the second runs. The checks that read the
/// run's measures and the S5x rows come last.
fn pooled_run(
    steps: Vec<Step>,
    width: usize,
    env: Env,
) -> Result<(Vec<Report>, Vec<String>), String> {
    let Parts {
        build,
        mut stream,
        pool,
        quiet,
        tail,
        last,
    } = partition(steps)?;
    // The host tests of `budget-breaks` are steps of the stream.
    for part in budget_hog::HOST_PARTS {
        let (host_name, host_run) = env.fresh(part)?.into_parts();
        stream.push(step("full", &host_name, &[], host_run));
    }
    sort_stream(&mut stream);
    let probes_wanted = full_run_probes();
    let lanes = Lanes::full(width);
    let shared: SharedState = Arc::default();
    let mut notes = Vec::new();
    let mut errors = Vec::new();

    let began = Instant::now();
    let mut reports = execute(build);
    let built = began.elapsed();
    notes.push(phase_line("build", built));

    // The pool.
    let pool_began = Instant::now();
    let lane0 = lane_jobs(&lanes, 0, &probes_wanted, &shared, env, &mut errors);
    let pool_step = jobs_step(POOL_ROW, &POOL_NEEDS, lane0, width);
    let earlier = reports.clone();
    let stream_took = Mutex::new(Duration::ZERO);
    crate::qemu::set_wait_scale(wait_scale_of(0));
    jobs::open_gate(width);
    let (stream_reports, pool_reports) = std::thread::scope(|scope| {
        let earlier = &earlier;
        let stream_took = &stream_took;
        let streamed = scope.spawn(move || {
            background_thread();
            jobs::outside_gate();
            let began = Instant::now();
            let mut all = earlier.clone();
            let mut done = Vec::new();
            for step in stream {
                let report = captured(step, &all);
                all.push(report.clone());
                done.push(report);
            }
            *stream_took.lock().unwrap_or_else(PoisonError::into_inner) = began.elapsed();
            done
        });
        // Not a step of the run: no check hangs on it.
        scope.spawn(|| {
            background_thread();
            jobs::outside_gate();
            prebuild_light();
        });
        let tasks: Vec<_> = pool
            .into_iter()
            .map(|step| scope.spawn(move || captured(step, earlier)))
            .collect();
        let probes = scope.spawn(move || run_step(pool_step, earlier));
        let mut done = vec![probes.join().unwrap_or_else(|_| panicked("probes"))];
        done.extend(
            tasks
                .into_iter()
                .map(|t| t.join().unwrap_or_else(|_| panicked("task"))),
        );
        (
            streamed.join().unwrap_or_else(|_| vec![panicked("stream")]),
            done,
        )
    });
    jobs::close_gate();
    crate::qemu::set_wait_scale(wait_scale_of(1));
    reports.extend(stream_reports);
    reports.extend(pool_reports);
    notes.push(phase_line(
        &format!("pool ({width} at a time, the host stream beside it)"),
        pool_began.elapsed(),
    ));
    notes.push(phase_line(
        "host stream (inside the pool)",
        *stream_took.lock().unwrap_or_else(PoisonError::into_inner),
    ));

    // The quiet lanes, one after the other, each a row.
    let quiet_began = Instant::now();
    reports.extend(execute_after(&reports.clone(), quiet));
    for (lane, label) in [
        (1, "heavy probes"),
        (2, "timing probes"),
        (3, "solo probes and second runs"),
    ] {
        let jobs = lane_jobs(&lanes, lane, &probes_wanted, &shared, env, &mut errors);
        let row = jobs_step(label, &POOL_NEEDS, jobs, lanes.widths[lane]);
        let report = run_step(row, &reports);
        reports.push(report);
    }
    notes.push(phase_line("quiet lanes", quiet_began.elapsed()));
    let tail_began = Instant::now();
    reports.extend(execute_after(&reports.clone(), tail));
    reports.extend(execute_after(&reports.clone(), last));
    notes.push(phase_line("measures and S5x", tail_began.elapsed()));
    if !errors.is_empty() {
        reports.push(Report {
            name: "second runs".to_owned(),
            outcome: Outcome::Failed(errors.join("; ")),
            took: Duration::ZERO,
        });
    }
    Ok((reports, notes))
}

/// `cargo xtask ci --list-run`: every step, probe and break that a full run executes, one a line,
/// by the place it has in the run (`tests/ci/full-run.txt` pins the list). The jobs inside os-test
/// and Open POSIX come from the files of their lists.
pub fn full_run_list() -> Vec<String> {
    let parts = partition(all_steps(POOL_WIDTH)).unwrap_or_default();
    let mut lines = Vec::new();
    for (label, steps) in [
        ("build", &parts.build),
        ("stream", &parts.stream),
        ("pool", &parts.pool),
        ("quiet", &parts.quiet),
        ("tail", &parts.tail),
        ("last", &parts.last),
    ] {
        if label == "quiet" {
            for name in super::timing_jobs().iter().map(|j| j.name().to_owned()) {
                lines.push(format!("quiet boot: {name}"));
            }
        }
        for step in steps {
            lines.push(format!("{label} step: {}", step.name));
        }
        if label == "stream" {
            for part in budget_hog::HOST_PARTS {
                lines.push(format!("stream step: {part}"));
            }
        }
    }
    for name in full_run_probes() {
        lines.push(format!("lane {}: {name}", pool_lane(&name)));
    }
    lines
}

/// The lines of `--plan` for a full run with `width` guests in the pool: each lane with its probes,
/// their weights and the seconds it is expected to take.
fn pool_plan(width: usize) -> Vec<String> {
    let lanes = Lanes::full(width);
    let names = full_run_probes();
    let mut lines = vec![format!(
        "full run: {} probes in {} lanes, the pool {width} at a time",
        names.len(),
        lanes.count
    )];
    for lane in 0..lanes.count {
        let mut of: Vec<&String> = names
            .iter()
            .filter(|n| (lanes.lane_of)(n) == lane)
            .collect();
        of.sort_by_key(|n| std::cmp::Reverse(weight(n)));
        let load: u32 = of.iter().map(|n| weight(n)).sum();
        let longest = of.first().map_or(0, |n| weight(n));
        let per = u32::try_from(lanes.widths[lane].max(1)).unwrap_or(1);
        lines.push(format!(
            "lane {lane}: {} probes, {load} s of weights, {} at a time, expected {} s",
            of.len(),
            lanes.widths[lane],
            load.div_ceil(per).max(longest)
        ));
        for name in of {
            lines.push(format!("  {:>5} s  {name}", weight(name)));
        }
    }
    lines
}

fn panicked(what: &str) -> Report {
    Report {
        name: what.to_owned(),
        outcome: Outcome::Failed("panicked".to_owned()),
        took: Duration::ZERO,
    }
}

/// The steps run after `date` has fixed the time of the images and packages of the run. The
/// packages are written once in a process, by the first image that holds them, with the time in
/// force then: a dialog that checks the age of the files of its image (ash-dialog) finds the
/// package of BusyBox dated by the commit when an earlier job has built it before the dating.
fn dated_run(
    date: impl FnOnce() -> Result<(), String>,
    steps: Vec<Step>,
) -> Result<Vec<Report>, String> {
    date()?;
    Ok(execute(steps))
}

/// The run of the group `build`. The kernel images and the boot images use nothing that the
/// package builds make, so once the first step (relibc) has ended they build beside the others;
/// their output is printed whole at their end.
fn build_run(steps: Vec<Step>) -> Vec<Report> {
    let (beside, rest): (Vec<Step>, Vec<Step>) = steps
        .into_iter()
        .partition(|s| s.name == KERNELS || s.name == IMAGES);
    let mut rest = rest.into_iter();
    let first = execute(rest.by_ref().take(1).collect());
    let rest: Vec<Step> = rest.collect();
    std::thread::scope(|scope| {
        let earlier = &first;
        let side = scope.spawn(move || {
            let (reports, text) = crate::out::capture(0, || execute_after(earlier, beside));
            print!("{text}");
            reports
        });
        let mut reports = first.clone();
        reports.extend(execute_after(&first, rest));
        reports.extend(side.join().unwrap_or_else(|_| vec![panicked("images")]));
        reports
    })
}

#[derive(Clone)]
enum Outcome {
    Ok,
    Failed(String),
    Skipped(&'static str),
}

#[derive(Clone)]
struct Report {
    name: String,
    outcome: Outcome,
    took: Duration,
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or_default()
}

/// Runs `step` unless a step it needs has not ended well in `earlier`: the report of the step.
fn run_step(step: Step, earlier: &[Report]) -> Report {
    let blocked = step.needs.iter().find(|need| {
        earlier
            .iter()
            .any(|r| r.name == **need && !matches!(r.outcome, Outcome::Ok))
    });
    println!("== step: {}", step.name);
    if let Some(need) = blocked {
        println!("== skipped: {} (skipped because of {need})", step.name);
        return Report {
            name: step.name,
            outcome: Outcome::Skipped(need),
            took: Duration::ZERO,
        };
    }
    let began = Instant::now();
    let result = crate::loader_watch::in_row(&step.name, step.run);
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
    Report {
        name: step.name,
        outcome,
        took,
    }
}

/// The steps one after the other, each after the reports of `earlier` and of the steps before it;
/// the reports of the steps.
fn execute_after(earlier: &[Report], steps: Vec<Step>) -> Vec<Report> {
    let mut all = earlier.to_vec();
    let mut reports = Vec::new();
    for step in steps {
        let report = run_step(step, &all);
        all.push(report.clone());
        reports.push(report);
    }
    reports
}

fn execute(steps: Vec<Step>) -> Vec<Report> {
    execute_after(&[], steps)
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

struct Options {
    /// The guests at a time; none: the width of the pool for a full run, half the cores for a group.
    jobs: Option<usize>,
    group: Option<String>,
    /// The share of the matrix of the workflow (`ci_shares.rs`).
    share: Option<String>,
    probe: Option<String>,
    list: bool,
    list_nightly: bool,
    list_run: bool,
    plan: bool,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let usage = "usage: cargo xtask ci [--jobs N] [--group NAME | --share NAME | --list-groups | --list-nightly-groups | --list-run | --plan | --probe NAME]";
    let mut options = Options {
        jobs: None,
        group: None,
        share: None,
        probe: None,
        list: false,
        list_nightly: false,
        list_run: false,
        plan: false,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--jobs" => {
                options.jobs = Some(
                    args.next()
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|&n| n >= 1)
                        .ok_or("ci --jobs expects a number from 1")?,
                );
            }
            "--group" => options.group = Some(args.next().ok_or(usage)?.clone()),
            "--share" => options.share = Some(args.next().ok_or(usage)?.clone()),
            "--probe" => options.probe = Some(args.next().ok_or(usage)?.clone()),
            "--list-groups" => options.list = true,
            "--list-nightly-groups" => options.list_nightly = true,
            "--list-run" => options.list_run = true,
            "--plan" => options.plan = true,
            _ => return Err(usage.to_owned()),
        }
    }
    Ok(options)
}

/// `cargo xtask ci --plan`: the guest probes of every group with their lane and weight, and the
/// seconds each group is expected to take (the lanes one after the other, `njobs` at a time in the
/// first two). Nothing runs.
fn plan(njobs: usize) -> Vec<String> {
    let Split {
        kernel,
        guests,
        net,
        budgets,
        nightly,
    } = split(&all_boot_names());
    let mut lists: Vec<(String, Vec<String>, usize)> = vec![("kernel".to_owned(), kernel, njobs)];
    for (n, names) in guests.into_iter().enumerate() {
        lists.push((guest_name(n), names, njobs));
    }
    lists.extend(
        networks(&net, weight)
            .into_iter()
            .map(|(group, probes)| (group, probes, njobs)),
    );
    lists.push(("budgets".to_owned(), budgets, 1));
    lists.push(("nightly-boots".to_owned(), nightly, njobs));
    let mut lines = Vec::new();
    for (group, names, at_once) in lists {
        let [a, b, c] = predicted_seconds(&names, at_once);
        lines.push(format!(
            "{group}: {} probes, {} s of weights, expected {} s (lanes {a} + {b} + {c} s, {at_once} at a time)",
            names.len(),
            names.iter().map(|n| weight(n)).sum::<u32>(),
            a + b + c
        ));
        let mut sorted: Vec<&String> = names.iter().collect();
        sorted.sort_by_key(|n| (lane(n), std::cmp::Reverse(weight(n))));
        for name in sorted {
            lines.push(format!(
                "  lane {} {:>5} s  {name}",
                lane(name),
                weight(name)
            ));
        }
    }
    lines.push(format!(
        "{S5X_STEP}: the last step of a run (group budgets), alone: up to {} runs, waits up to {} s for a load under {}",
        super::S5X_RUNS,
        super::S5X_WAIT_STEPS as u64 * super::S5X_WAIT_STEP.as_secs(),
        super::S5X_MAX_LOAD
    ));
    lines.push(format!("nightly-breaks: {}", NIGHTLY_BREAKS.join(", ")));
    for part in 0..NIGHTLY_DATAFS_PARTS {
        lines.push(format!(
            "nightly-datafs-{}: {} breaks of lib/datafs",
            part + 1,
            datafs_part(part, NIGHTLY_DATAFS_PARTS).len()
        ));
    }
    lines.push(format!("nightly-stress: {} cases", NIGHTLY_STRESS.len()));
    lines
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
    if options.list_nightly {
        for group in nightly_groups() {
            let all = nightly_all_for(NIGHTLY_STRESS).contains(&group);
            println!("{group}{}", if all { "" } else { " (named only)" });
        }
        return Ok(());
    }
    let group_jobs = options.jobs.unwrap_or_else(jobs::default_jobs);
    let pool_jobs = options.jobs.unwrap_or(POOL_WIDTH);
    if options.list_run {
        for line in full_run_list() {
            println!("{line}");
        }
        return Ok(());
    }
    if options.plan {
        for line in shares::plan() {
            println!("{line}");
        }
        for line in plan(group_jobs) {
            println!("{line}");
        }
        for line in pool_plan(pool_jobs) {
            println!("{line}");
        }
        return Ok(());
    }
    if std::env::var_os("STAFETO_TRACE").is_some() {
        return Err(
            "STAFETO_TRACE is set in the environment: the images would be built with the time stamps of the packet path (`cargo xtask net-trace`) and ci would trace them silently; unset it and run ci again"
                .to_owned(),
        );
    }
    if let Some(name) = &options.probe {
        if options.group.is_some() {
            return Err("ci takes one of --group and --probe".to_owned());
        }
        jobs::keep_going(true);
        for problem in quarantine_problems(QUARANTINE, &known_probes(), today()) {
            println!("== quarantine: {problem}");
        }
        for problem in flaky_problems(FLAKY_FILE, &known_probes()) {
            println!("== flaky list: {problem}");
        }
        return standalone(name);
    }
    if let Some(group) = &options.group
        && !known.contains(group)
        && !nightly_groups().contains(group)
    {
        return Err(format!(
            "unknown group {group}; the groups: {}; the groups of the nightly run: {}",
            known.join(", "),
            nightly_groups().join(", ")
        ));
    }
    jobs::keep_going(true);
    // The S5x rows of HVF are judged in the last step, alone.
    super::s5x_defer();
    // The host test fails on these; a run on an old branch names them in its log.
    for problem in quarantine_problems(QUARANTINE, &known_probes(), today()) {
        println!("== quarantine: {problem}");
    }
    for problem in flaky_problems(FLAKY_FILE, &known_probes()) {
        println!("== flaky list: {problem}");
    }
    let label = options
        .share
        .clone()
        .or_else(|| options.group.clone())
        .unwrap_or_else(|| "all".to_owned());
    let began = Instant::now();
    let (reports, mut lines) = match options.group.as_deref() {
        None if options.share.is_some() => {
            shares::seed()?;
            let inputs = shares::Inputs::from_env();
            shares::same_plan(&inputs, std::env::var("CI_PLAN").ok().as_deref())?;
            let steps = shares::steps(&label, &inputs, group_jobs)?;
            (
                dated_run(super::clock_probe::date_images_back, steps)?,
                Vec::new(),
            )
        }
        None => {
            super::clock_probe::date_images_back()?;
            pooled_run(all_steps(pool_jobs), pool_jobs, Env::real())?
        }
        Some("build") => {
            let steps = select(all_steps(group_jobs), Some("build"));
            super::clock_probe::date_images_back()?;
            (build_run(steps), Vec::new())
        }
        group => {
            let steps = select(all_steps(group_jobs), group);
            (
                dated_run(super::clock_probe::date_images_back, steps)?,
                Vec::new(),
            )
        }
    };
    let retries = retries_so_far();
    let flakes = flaky_so_far();
    if options.share.is_some()
        && let Some(path) = std::env::var_os("GITHUB_OUTPUT")
    {
        use std::io::Write;
        let retried: Vec<&str> = retries
            .iter()
            .filter(|r| r.second.is_some())
            .map(|r| r.name.as_str())
            .collect();
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .and_then(|mut file| {
                writeln!(
                    file,
                    "retries={}\nretried={}",
                    retried.len(),
                    retried.join(", ")
                )
            })
            .map_err(|e| format!("GITHUB_OUTPUT: {e}"))?;
    }
    lines.extend(retry_summary(&retries, &quarantined_so_far(), &flakes));
    lines.extend(crate::loader_watch::new_boot_summary());
    lines.extend(crate::loader_watch::repeats_summary());
    let mut text = summary(&label, &reports, &lines);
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
        for line in retry_annotations(&label, &retries)
            .into_iter()
            .chain(flaky_annotations(&label, &flakes))
        {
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

    /// The time of the images is fixed before the first step runs (a package written before it
    /// keeps the time it had).
    #[test]
    fn the_images_are_dated_before_the_first_step() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let dated = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(AtomicBool::new(false));
        let (d, s) = (dated.clone(), seen.clone());
        let steps = vec![step("g", "first", &[], move || {
            s.store(d.load(Ordering::SeqCst), Ordering::SeqCst);
            Ok(())
        })];
        let d = dated.clone();
        let reports = dated_run(
            move || {
                d.store(true, Ordering::SeqCst);
                Ok(())
            },
            steps,
        )
        .unwrap();
        assert_eq!(reports.len(), 1);
        assert!(
            seen.load(Ordering::SeqCst),
            "the step ran before the dating"
        );
    }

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
            nightly,
        } = split(&names);
        assert!(!kernel.is_empty());
        let mut parts = vec!["service-budget", "budget-hog"];
        parts.extend(budget_hog::PARTS.iter().map(|(name, _)| *name));
        assert_eq!(budgets, parts);
        assert_eq!(
            net,
            [
                "layer-cli",
                "layer-cli breaks",
                "net-probe",
                "net-curl",
                "net-curl break-udp-close",
                "net-curl break-udp-whole",
                "net-otel-live",
                "net-otel-live breaks",
                "net-ssh",
                "net-ssh start-limit-break",
                "debug-probe refusals",
                "debug-probe session",
                "debug-probe ends",
                "debug-probe lldb",
                "debug-probe start",
                "debug-serial",
                "net-wget",
                "net-ntp",
                "net-ntp far",
                "net-ntp rest",
                "net-ntp frequency",
                "net-ntp breaks",
                "net-ntp publication breaks",
                "net-ntp sleep breaks",
                "net-ec2-key",
                "net-cwrelay off",
                "net-cwrelay on",
                "net-cwrelay slow",
                "net-cwrelay restart",
                "net-cwrelay traced",
                "net-cwrelay first",
                "net-cwrelay metrics",
                "net-census",
                "net-census break",
                "net-census counted-early",
                "net-wgd",
                "net-wgd break",
                "net-wgd break-methods",
                "net-vpn-data a",
                "net-vpn-data b",
                "net-vpn-data break",
                "net-wgd ready",
                "net-wgd break-join",
                "net-try",
                "net-try restart",
                "net-try walk",
                "net-try beside",
                "net-try rt-lend",
                "net-try rt-lend break",
                "net-boot-timeline",
                "net-tls",
                "posix-net",
                "posix-net steps",
                "fstack-probe",
                "fast-probe",
                "fast-probe break-look",
                "fstack-device",
                "fast-probe-crash",
                "fast-layer",
                "fast-nginx",
                "fast-nginx-crash",
                "fast-nginx-steps",
                "nginx-probe spread",
                "nginx-probe cache",
                "nginx-probe cache files",
                "nginx-probe cache break",
                "fast-scale",
                "fast-scale limit",
                "fast-switch",
                "fast-switch-kill",
                "fast-switch-idle",
                "fast-switch-steps",
                "fast-switch-saturate",
                "fast-switch-share",
                "switch-probe",
                "fast-switch-txfull",
                "fast-switch-txfull break"
            ]
        );
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for name in kernel
            .iter()
            .chain(guests.iter().flatten())
            .chain(&net)
            .chain(&budgets)
            .chain(&nightly)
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
            + only(super::super::boot_jobs(Vec::new()), &budgets).len()
            + only(super::super::boot_jobs(Vec::new()), &nightly).len();
        assert_eq!(built, names.len());
    }

    /// Every heavy probe is a probe of the list.
    #[test]
    fn the_heavy_probes_are_probes_of_the_list() {
        let names = all_boot_names();
        for heavy in HEAVY {
            assert!(names.iter().any(|n| n == heavy), "{heavy} is not a probe");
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
        let loads: Vec<u32> = guests[..GUEST_GROUPS]
            .iter()
            .map(|g| g.iter().map(|n| weight(n)).sum())
            .collect();
        let (low, high) = (loads.iter().min().unwrap(), loads.iter().max().unwrap());
        assert!(*high * 10 <= *low * 11 + 100, "{loads:?}");
    }

    /// The largest-first split keeps the heaviest group within one probe of the mean.
    #[test]
    fn the_largest_group_is_within_one_probe_of_the_mean() {
        let Split { guests, .. } = split(&all_boot_names());
        assert!(guests[GUEST_GROUPS].iter().all(|n| is_walk(n)));
        assert_eq!(
            guests[GUEST_GROUPS].len(),
            crate::layer_posix::walking_break_features().len() + 1
        );
        let guests = &guests[..GUEST_GROUPS];
        let loads: Vec<u32> = guests
            .iter()
            .map(|g| g.iter().map(|n| weight(n)).sum())
            .collect();
        let mean = loads.iter().sum::<u32>() / GUEST_GROUPS as u32;
        let biggest = guests.iter().flatten().map(|n| weight(n)).max().unwrap();
        assert!(*loads.iter().max().unwrap() <= mean + biggest, "{loads:?}");
        // The weights are seconds: the longest probe of a group stays far below the job's limit.
        for probe in [
            "layer-steps",
            "layer-steps break hash-in-loop",
            "layer-posix freeze breaks",
        ] {
            assert!(
                WEIGHTS
                    .iter()
                    .any(|&(name, seconds)| name == probe && seconds > 0)
            );
        }
        assert!(guests.iter().flatten().all(|n| weight(n) < 3300 / 3));
    }

    /// The nightly boots are probes of the list (the optional ones when present) and no request
    /// group holds one; the five variants of `nvme-persist` that guard the main paths stay in
    /// the requests.
    #[test]
    fn the_nightly_boots_are_out_of_the_groups_of_a_request() {
        let names = all_boot_names();
        let Split {
            kernel,
            guests,
            net,
            budgets,
            nightly,
        } = split(&names);
        for boot in NIGHTLY_BOOTS {
            assert!(names.iter().any(|n| n == boot), "{boot} is not a probe");
            assert!(nightly.iter().any(|n| n == boot), "{boot} is not nightly");
        }
        for boot in NIGHTLY_BOOTS_WHEN_PRESENT {
            assert_eq!(
                nightly.iter().any(|n| n == boot),
                names.iter().any(|n| n == boot),
                "{boot}"
            );
        }
        assert_eq!(
            nightly.len(),
            NIGHTLY_BOOTS.len()
                + NIGHTLY_BOOTS_WHEN_PRESENT
                    .iter()
                    .filter(|b| names.iter().any(|n| n == *b))
                    .count()
        );
        for name in kernel
            .iter()
            .chain(guests.iter().flatten())
            .chain(&net)
            .chain(&budgets)
        {
            assert!(!is_nightly(name), "{name} is in a request and the night");
        }
        for stays in [
            "nvme-persist lba4096",
            "nvme-persist mdts1",
            "nvme-persist shutdown",
            "nvme-persist stop-handlers",
            "nvme-persist stop-handlers breaks",
            "nvme-persist stop-handlers slow",
            "nvme-persist",
            "nvme-persist breaks",
            "nvme-persist steps",
            "nvme-persist key",
            "nvme-persist upgrade",
        ] {
            assert!(!is_nightly(stays), "{stays}");
            assert!(names.iter().any(|n| n == stays), "{stays}");
        }
        // 22 variants of the family in all, 13 in a request, 9 in the night.
        let family = names
            .iter()
            .filter(|n| n.starts_with("nvme-persist"))
            .count();
        assert_eq!(family, 22);
        assert_eq!(
            nightly
                .iter()
                .filter(|n| n.starts_with("nvme-persist"))
                .count(),
            9
        );
    }

    /// A probe of the nightly run that another branch brings is taken when it is in the list, and
    /// a list without it splits as before.
    #[test]
    fn a_nightly_probe_that_arrives_goes_to_the_night() {
        let mut names = all_boot_names();
        names.retain(|n| !NIGHTLY_BOOTS_WHEN_PRESENT.contains(&n.as_str()));
        let without = split(&names).nightly.len();
        for late in NIGHTLY_BOOTS_WHEN_PRESENT {
            names.push(late.to_owned());
        }
        let with = split(&names);
        assert_eq!(
            with.nightly.len(),
            without + NIGHTLY_BOOTS_WHEN_PRESENT.len()
        );
        assert!(with.nightly.iter().any(|n| n == "comp-probe 1024x768"));
        for late in NIGHTLY_BOOTS_WHEN_PRESENT {
            assert!(!with.guests.iter().flatten().any(|n| n == late), "{late}");
        }
        // The tree has both, and a request keeps the other screen-mode probes.
        let tree = split(&all_boot_names());
        for kept in [
            "gpu-probe 1024x768",
            "gpu-probe refuse",
            "display-probe 1024x768",
        ] {
            assert!(tree.guests.iter().flatten().any(|n| n == kept), "{kept}");
        }
    }

    /// The nightly workflow runs every group of the nightly run, and every group has a step; the
    /// breaks that the night owns are steps of their group.
    #[test]
    fn the_nightly_workflow_runs_every_nightly_group_and_the_stress_list() {
        let workflow =
            std::fs::read_to_string(super::super::root().join(".github/workflows/nightly.yml"))
                .expect("the workflow");
        let steps = all_steps(1);
        for group in nightly_groups() {
            assert!(
                steps.iter().any(|s| s.group == group),
                "{group} has no step"
            );
            assert!(
                workflow.contains(&format!("- {group}\n")),
                "{group} is not in the matrix of nightly.yml"
            );
            assert!(
                workflow.contains(&format!("          - {group}\n")),
                "{group} is not a choice of the input of nightly.yml"
            );
            assert!(
                !groups().contains(&group),
                "{group} is also a group of a request"
            );
        }
        for name in NIGHTLY_BREAKS {
            assert!(
                steps
                    .iter()
                    .any(|s| s.group == "nightly-breaks" && s.name == name),
                "{name} is not a step of nightly-breaks"
            );
        }
        assert_eq!(
            steps.iter().filter(|s| s.group == "nightly-breaks").count(),
            NIGHTLY_BREAKS.len()
        );
        // The step of the stress list exists whatever the list holds, and the workflow runs it
        // as it runs the other groups.
        assert!(
            steps
                .iter()
                .any(|s| s.group == "nightly-stress" && s.name == "stress cases")
        );
        assert!(workflow.contains("cargo xtask ci --group \"$GROUP\""));
        // The night with no input runs the groups of `nightly_all_for`: the stress group joins
        // them as soon as its list holds a case, and then the workflow must name it.
        let all = nightly_all_for(NIGHTLY_STRESS)
            .iter()
            .map(|g| format!("\"{g}\""))
            .collect::<Vec<_>>()
            .join(",");
        assert!(workflow.contains(&format!("'[{all}]'")), "{all}");
    }

    #[test]
    fn interleave_runs_on_host_and_in_nightly_stress_while_kani_stays_nightly() {
        assert!(NIGHTLY_STRESS.iter().any(|(_, args)| *args == ["kani"]));
        assert!(
            NIGHTLY_STRESS
                .iter()
                .any(|(_, args)| *args == ["interleave"])
        );
        assert!(
            nightly_all_for(NIGHTLY_STRESS)
                .iter()
                .any(|g| g == "nightly-stress")
        );
        let nightly = select(all_steps(1), Some("nightly-stress"));
        assert!(nightly.iter().any(|s| s.name == "stress cases"));
        let regular = select(all_steps(1), None);
        assert!(
            regular
                .iter()
                .any(|s| s.group == "host" && s.name == "interleave")
        );
        assert!(
            regular
                .iter()
                .all(|s| !matches!(s.name.as_str(), "stress cases" | "kani"))
        );
    }

    /// The parts of the breaks of `lib/datafs` together are every break, each in one part.
    #[test]
    fn the_parts_of_the_datafs_breaks_are_every_break_once() {
        let mut all: Vec<String> = (0..NIGHTLY_DATAFS_PARTS)
            .flat_map(|p| datafs_part(p, NIGHTLY_DATAFS_PARTS))
            .collect();
        all.sort();
        let mut want: Vec<String> = super::super::DATAFS_BREAKS
            .iter()
            .map(|n| n.0.to_owned())
            .collect();
        want.sort();
        assert_eq!(all, want);
        for p in 0..NIGHTLY_DATAFS_PARTS {
            assert!(!datafs_part(p, NIGHTLY_DATAFS_PARTS).is_empty());
            assert!(nightly_groups().contains(&format!("nightly-datafs-{}", p + 1)));
        }
        assert_eq!(
            nightly_groups()
                .iter()
                .filter(|g| g.starts_with("nightly-datafs-"))
                .count(),
            NIGHTLY_DATAFS_PARTS
        );
    }

    /// An empty list of stress cases keeps its group out of the night with no choice, and the
    /// first case brings it in; a run with no group never takes a nightly group.
    #[test]
    fn the_stress_group_joins_the_night_with_its_first_case() {
        assert_eq!(
            nightly_all_for(&[]),
            [
                "nightly-boots",
                "nightly-breaks",
                "nightly-datafs-1",
                "nightly-datafs-2"
            ]
        );
        let one: &[(&str, &[&str])] = &[("fuzz pkgfmt", &["fuzz", "pkgfmt"])];
        assert_eq!(
            nightly_all_for(one),
            [
                "nightly-boots",
                "nightly-breaks",
                "nightly-datafs-1",
                "nightly-datafs-2",
                "nightly-stress"
            ]
        );
        let local = select(all_steps(1), None);
        assert!(
            local.iter().all(|s| !s.group.starts_with("nightly-")),
            "a local run takes a nightly group"
        );
        assert!(!local.is_empty());
        for group in nightly_groups() {
            assert!(
                select(all_steps(1), Some(&group))
                    .iter()
                    .any(|s| s.group == group)
            );
        }
    }

    /// The pool stretches the hang guards, the quiet lanes do not, and no `TIMING`, `QUIET`, `SOLO`
    /// or `HEAVY` probe of a full run is in the lane that has the factor.
    #[test]
    fn the_wait_scale_is_the_pool_s_and_no_timing_probe_is_in_the_pool() {
        assert_eq!(wait_scale_of(0), POOL_WAIT_SCALE);
        const { assert!(POOL_WAIT_SCALE > 1) };
        for lane in 1..4 {
            assert_eq!(wait_scale_of(lane), 1, "lane {lane}");
        }
        for name in TIMING.iter().chain(QUIET.iter()).chain(SOLO.iter()) {
            assert_ne!(pool_lane(name), 0, "{name} runs in the pool");
        }
        for name in HEAVY {
            assert_ne!(pool_lane(name), 0, "{name} runs in the pool");
        }
    }

    /// The retry of every probe that can be run again is planned with its slowest measured run.
    /// A job of a run on GitHub is a share, and in every share of a full run the expected time,
    /// the setup of the job and the two retries it may make fit before the deadline
    /// (`CI_DEADLINE_S`, 3300 s from the start of the job), with room for one more probe. A probe of
    /// the flaky list is retried past the count of two, so every one of the share is added.
    #[test]
    fn the_retries_of_the_timing_probes_fit_before_the_deadline() {
        const SETUP: u64 = 300;
        const DEADLINE: u64 = 3300;
        /// A probe that a share takes beside what it holds.
        const NEW_PROBE: u32 = 160;
        let all = shares::shares(&shares::Inputs {
            areas: shares::all_areas(),
            ..shares::Inputs::default()
        });
        let mut checked = 0;
        for share in &all {
            let probes = || share.units.iter().filter(|u| u.what == shares::What::Probe);
            let flaky: u64 = probes()
                .filter(|u| flaky_issue(&u.id).is_some())
                .map(|u| retry_needs(slowest(&u.id)))
                .sum();
            let mut needs: Vec<u64> = probes()
                .filter(|u| flaky_issue(&u.id).is_none())
                .filter(|u| kind(&u.id) == Kind::Timing || SOLO.contains(&u.id.as_str()))
                .map(|u| retry_needs(slowest(&u.id)))
                .collect();
            checked += needs.len();
            needs.push(retry_needs(NEW_PROBE));
            needs.sort_by_key(|n| std::cmp::Reverse(*n));
            let retries: u64 = needs.iter().take(MAX_RETRIES).sum();
            let total = u64::from(shares::cost(&share.units) + NEW_PROBE) + SETUP + retries + flaky;
            assert!(
                total <= DEADLINE,
                "{}: {total} s past {DEADLINE} s",
                share.name
            );
        }
        for timing in TIMING {
            assert!(slowest(timing) >= weight(timing), "{timing}");
            assert!(retry_needs(slowest(timing)) < DEADLINE, "{timing}");
        }
        assert!(checked >= TIMING.len());
        assert!(slowest("nvme-persist steps") > weight("nvme-persist steps"));
    }

    /// Every case of the list of stress cases runs, one after the other, and a failed one does
    /// not stop the rest; an empty list is green.
    #[test]
    fn the_stress_list_runs_every_case_and_names_the_failed_ones() {
        assert_eq!(run_stress(&[], &|_| Err("never run".to_owned())), Ok(()));
        let ran = std::cell::RefCell::new(Vec::new());
        let cases: &[(&str, &[&str])] = &[
            ("fuzz pkgfmt", &["fuzz", "pkgfmt"]),
            ("storage stress", &["store-stress", "--long"]),
            ("fuzz fdt", &["fuzz", "fdt"]),
        ];
        let result = run_stress(cases, &|words| {
            ran.borrow_mut().push(words.join(" "));
            if words[0] == "store-stress" {
                Err("the disk lost a write\nmore".to_owned())
            } else {
                Ok(())
            }
        });
        assert_eq!(
            *ran.borrow(),
            ["fuzz pkgfmt", "store-stress --long", "fuzz fdt"]
        );
        let error = result.unwrap_err();
        assert!(
            error.starts_with("1 of 3 stress cases failed: storage stress"),
            "{error}"
        );
        assert!(error.contains("the disk lost a write") && !error.contains("more"));
        assert_eq!(run_stress(&cases[..1], &|_| Ok(())), Ok(()));
    }

    /// The expected seconds of a group: the lanes one after the other.
    #[test]
    fn the_expected_seconds_of_a_group_follow_the_lanes() {
        let names: Vec<String> = ["posix-abi", "posix-threads smp 4", "layer-cli"]
            .map(str::to_owned)
            .to_vec();
        let [a, b, c] = predicted_seconds(&names, 2);
        // One probe in a lane takes its own time, whatever the number at a time.
        assert_eq!(a, weight("posix-abi"));
        assert_eq!(b, weight("posix-threads smp 4"));
        assert_eq!(c, weight("layer-cli"));
        assert_eq!(predicted_seconds(&[], 2), [0, 0, 0]);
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
        }
        // The matrix is the answer of `ci-scope`: the shares of the groups of `groups()`.
        assert!(workflow.contains("fromJSON(needs.build.outputs.shares)"));
        assert!(workflow.contains("cargo xtask ci-scope"));
        let names: Vec<&str> = steps.iter().map(|s| s.group.as_str()).collect();
        for name in names {
            assert!(
                groups().iter().chain(&nightly_groups()).any(|g| g == name),
                "{name} is not listed"
            );
        }
    }

    /// The job `deep` of the workflow runs every part, and `ci` waits for it.
    #[test]
    fn the_workflow_runs_every_deep_part() {
        let workflow =
            std::fs::read_to_string(super::super::root().join(".github/workflows/ci.yml"))
                .expect("the workflow");
        assert!(workflow.contains(&format!("part: [{}]", DEEP_PARTS.join(", "))));
        assert!(workflow.contains("cargo xtask ci-deep \"$PART\""));
        assert!(workflow.contains("needs: [build, share, deep, lint]"));
        assert!(workflow.contains("DEEP_RESULT: ${{ needs.deep.result }}"));
    }

    /// The job `lint` of the workflow runs every part on every run, `ci` waits for it and
    /// needs it green, and each part is a step of a full run.
    #[test]
    fn the_workflow_runs_every_lint_part() {
        let workflow =
            std::fs::read_to_string(super::super::root().join(".github/workflows/ci.yml"))
                .expect("the workflow");
        let parts = LINT_PARTS.map(|(part, _)| part);
        assert!(workflow.contains(&format!("part: [{}]", parts.join(", "))));
        assert!(workflow.contains("cargo xtask ci-lint \"$PART\""));
        assert!(workflow.contains("test \"$LINT_RESULT\" = success"));
        for (_, name) in LINT_PARTS {
            assert!(
                all_steps(1)
                    .iter()
                    .any(|s| s.group == "host" && s.name == name),
                "{name}"
            );
        }
    }

    /// The S5x rows of HVF are judged by the last step of a run, alone: no step follows it and no
    /// other step has its name or its group's last place, and the plan shows it.
    #[test]
    fn the_s5x_step_is_last_and_alone() {
        let steps = all_steps(1);
        let last = steps.last().expect("steps");
        assert_eq!(last.name, S5X_STEP);
        assert_eq!(steps.iter().filter(|s| s.name == S5X_STEP).count(), 1);
        // A run with no group runs it, and it is the last of those.
        let run = select(all_steps(1), None);
        assert_eq!(run.last().map(|s| s.name.as_str()), Some(S5X_STEP));
        assert!(plan(2).iter().any(|l| l.starts_with(S5X_STEP)));
    }

    /// Every step of a request has a place in a full run, and the steps that a list of probes of the
    /// pool replaces are the probe steps of the groups.
    #[test]
    fn every_step_of_a_request_has_a_place_in_a_full_run() {
        for step in all_steps(1) {
            if step.group.starts_with("nightly-") || step.group == "smoke" {
                continue;
            }
            let at = stage(&step.group, &step.name);
            assert!(at.is_some(), "{} ({}) has no place", step.name, step.group);
            if at == Some(Stage::Probes) {
                assert!(
                    step.name.contains("probes") || step.name == "kernel and image boots",
                    "{}",
                    step.name
                );
            }
        }
        // The nightly steps stay out.
        let parts = partition(all_steps(1)).unwrap();
        let placed = parts.build.len()
            + parts.stream.len()
            + parts.pool.len()
            + parts.quiet.len()
            + parts.tail.len()
            + parts.last.len();
        assert!(placed > 0);
        assert!(
            parts
                .stream
                .iter()
                .chain(&parts.tail)
                .all(|s| !s.group.starts_with("nightly-"))
        );
        // One `measures` for the whole run.
        assert_eq!(
            parts.tail.iter().filter(|s| s.name == "measures").count(),
            1
        );
    }

    /// The lanes of a full run hold every probe of a request once: the probes of the groups of a
    /// request, whatever group they were in, less the nightly boots and the host tests that the
    /// stream of the host runs.
    #[test]
    fn the_lanes_of_a_full_run_hold_every_probe_of_the_groups_once() {
        let names = all_boot_names();
        let Split {
            kernel,
            guests,
            net,
            budgets,
            nightly,
        } = split(&names);
        let mut of_groups: Vec<String> = kernel
            .into_iter()
            .chain(guests.into_iter().flatten())
            .chain(net)
            .chain(budgets)
            .collect();
        assert!(!nightly.is_empty());
        let mut in_lanes = full_run_probes();
        // The host tests of `budget-breaks` are the probes that are steps of the stream.
        in_lanes.extend(budget_hog::HOST_PARTS.map(str::to_owned));
        of_groups.sort();
        in_lanes.sort();
        assert_eq!(in_lanes, of_groups);
        let lanes = Lanes::full(POOL_WIDTH);
        let in_a_lane: usize = (0..lanes.count)
            .map(|lane| {
                full_run_probes()
                    .iter()
                    .filter(|n| (lanes.lane_of)(n) == lane)
                    .count()
            })
            .sum();
        assert_eq!(in_a_lane, full_run_probes().len());
    }

    #[test]
    fn the_lane_of_a_probe_in_a_full_run() {
        assert_eq!(pool_lane("ext4ro"), 0);
        assert_eq!(pool_lane("net-probe"), 1);
        // A probe of the host's time comes after the heavy ones even when it is heavy too.
        assert_eq!(pool_lane("layer-load"), 2);
        assert_eq!(pool_lane("frame-probe"), 2);
        assert_eq!(pool_lane(budget_hog::UNBOUND_PART), 2);
        assert_eq!(pool_lane("nvme-persist steps"), 3);
        assert_eq!(pool_lane("layer-cli"), 3);
        // The others of `budget-breaks` are in the pool.
        for (name, _) in budget_hog::PARTS {
            if name != budget_hog::UNBOUND_PART {
                assert_eq!(pool_lane(name), 0, "{name}");
            }
        }
        // The quiet lanes keep to the width of the groups.
        let lanes = Lanes::full(8);
        assert_eq!(lanes.widths, [8, 8, QUIET_WIDTH, 1]);
        assert_eq!(Lanes::full(2).widths, [2, 2, 2, 1]);
    }

    #[test]
    fn the_images_build_beside_the_packages_after_relibc() {
        use std::sync::mpsc::channel;
        let (images_ran, seen) = channel();
        let (relibc_ran, after_relibc) = channel();
        let steps = vec![
            step("build", RELIBC, &[], move || {
                relibc_ran.send(()).map_err(|e| e.to_string())
            }),
            // It ends only when the kernels have started: in a row it would run out of time.
            step("build", LIBC_SO, &[RELIBC], move || {
                seen.recv_timeout(Duration::from_secs(30))
                    .map_err(|e| e.to_string())
            }),
            step("build", KERNELS, &[], move || {
                after_relibc.try_recv().map_err(|e| e.to_string())?;
                images_ran.send(()).map_err(|e| e.to_string())
            }),
            step("build", IMAGES, &[], || Ok(())),
        ];
        let reports = build_run(steps);
        let names: Vec<&str> = reports.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, [RELIBC, LIBC_SO, KERNELS, IMAGES]);
        assert!(reports.iter().all(|r| matches!(r.outcome, Outcome::Ok)));
    }

    /// docs/ci.md: ci tests the code that ships, so no workflow or action sets a variable
    /// that reaches the compiler.
    #[test]
    fn the_workflows_set_nothing_for_the_compiler() {
        fn files(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("a directory of .github") {
                let path = entry.expect("an entry of .github").path();
                if path.is_dir() {
                    files(&path, found);
                } else {
                    found.push(path);
                }
            }
        }
        let mut all = Vec::new();
        files(&super::super::root().join(".github"), &mut all);
        for path in all {
            let text = std::fs::read_to_string(&path).expect("a file of .github");
            for (at, line) in text.lines().enumerate() {
                let code = line.trim_start();
                assert!(
                    code.starts_with('#')
                        || !(code.contains("CARGO_PROFILE_") || code.contains("RUSTFLAGS")),
                    "{}:{}: a variable that reaches the compiler: {code}",
                    path.display(),
                    at + 1
                );
            }
        }
    }

    /// The list of what a full run executes is `tests/ci/full-run.txt`: a probe, a break or a step
    /// that comes or goes changes the file in the same commit (`cargo xtask ci --list-run`).
    #[test]
    fn a_full_run_executes_the_pinned_list() {
        let path = super::super::root().join("tests/ci/full-run.txt");
        let now = full_run_list().join("\n") + "\n";
        if std::env::var_os("STAFETO_BLESS").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &now).unwrap();
        }
        let pinned = std::fs::read_to_string(&path).expect("tests/ci/full-run.txt");
        let (pinned_lines, now_lines): (Vec<&str>, Vec<&str>) =
            (pinned.lines().collect(), now.lines().collect());
        let gone: Vec<&&str> = pinned_lines
            .iter()
            .filter(|l| !now_lines.contains(l))
            .collect();
        let come: Vec<&&str> = now_lines
            .iter()
            .filter(|l| !pinned_lines.contains(l))
            .collect();
        assert!(
            gone.is_empty() && come.is_empty(),
            "a full run no longer executes {gone:?} and now executes {come:?}: `cargo xtask ci --list-run > tests/ci/full-run.txt` after the change is meant"
        );
        assert_eq!(pinned_lines, now_lines, "the order of the list changed");
    }

    /// The pool does not run a probe twice, and every step of a group is a step of a full run: the
    /// steps of each group of a request that are no builds are in the full run by name or are
    /// replaced by the lanes.
    #[test]
    fn a_full_run_holds_every_step_of_every_group() {
        let full: Vec<String> = full_run_list();
        for group in groups() {
            if group == "build" || group == "smoke" {
                continue;
            }
            for step in select(all_steps(1), Some(&group)) {
                if step.group != group {
                    continue;
                }
                let at = stage(&step.group, &step.name).expect("a place");
                if at == Stage::Probes || step.name == "measures" {
                    continue;
                }
                assert!(
                    full.iter()
                        .any(|l| l.ends_with(&format!(": {}", step.name))),
                    "{} of {group} is not in a full run",
                    step.name
                );
            }
        }
    }

    /// Two runs in a row that are invalid for the host's reasons fail the gate as host trouble; a
    /// second run that passes, or fails for another reason, stands as it is.
    #[test]
    fn two_invalid_runs_in_a_row_are_host_trouble() {
        let invalid =
            format!("files: {TIMING_MARK}{HOST_MARK}invalid run: the stalls cover 14 of 240");
        let again = two_invalid_runs(&invalid, Err(invalid.clone())).unwrap_err();
        assert!(
            again.starts_with("host trouble: two invalid runs in a row"),
            "{again}"
        );
        assert_eq!(two_invalid_runs(&invalid, Ok(())), Ok(()));
        let other = format!("{TIMING_MARK}late 2");
        assert_eq!(
            two_invalid_runs(&invalid, Err(other.clone())),
            Err(other.clone())
        );
        assert_eq!(two_invalid_runs(&other, Err(invalid.clone())), Err(invalid));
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
    fn the_python_tests_of_the_tools_run_in_the_host_group() {
        let steps = all_steps(1);
        let step = steps
            .iter()
            .find(|s| s.name == TOOLS_TESTS)
            .expect("a step of the Python tests of the tools");
        assert_eq!(step.group, "host");
        assert!(
            select(all_steps(1), Some("host"))
                .iter()
                .any(|s| s.name == TOOLS_TESTS)
        );
        // The discovery takes the files `test_*.py` of `tools/`: a test file under another name
        // would run nowhere.
        let mut found = 0;
        for entry in std::fs::read_dir(super::super::root().join("tools")).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            let stem = name.strip_suffix(".py").unwrap_or("");
            if name.ends_with(".py")
                && (stem.starts_with("test") || stem.ends_with("_test") || stem.ends_with("_tests"))
            {
                assert!(
                    name.starts_with("test_"),
                    "{name} is not found by the discovery"
                );
                found += 1;
            }
        }
        assert!(found > 0);
    }

    #[test]
    fn the_note_lines_come_after_the_steps_in_the_summary() {
        let reports = execute(vec![step("a", "ok", &[], || Ok(()))]);
        let lines = retry_summary(&[], &["fast-switch".to_owned()], &[]);
        let text = summary("t", &reports, &lines);
        assert!(
            text.ends_with("  retries: 0 ()\n  quarantined: 1 (fast-switch)\n"),
            "{text}"
        );
        assert!(!summary("t", &reports, &[]).contains("retries"));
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
            assert!(!is_budget(timing), "{timing} is a budget probe");
        }
        assert_eq!(
            TIMING,
            [
                "lvgl-probe",
                "posix-lock-pages",
                "layer-load",
                "fast-switch-saturate",
                "fast-switch-share",
                "fast-switch-idle",
                "frame-probe",
                "frame-probe 1024x768",
                "nvme-persist steps",
                "window-poll",
                "smp 4 window",
                "ping-flood",
                "user-flood",
                "user-flood timer",
                "user-flood breaks",
                "user-flood ends",
                "user-flood ends breaks",
                "smp-speedup",
                "smp-speedup break",
            ]
        );
        // A step past its bound is the defect the step probes exist to catch.
        for correct in [
            "ext4ro",
            "boot 2G",
            "posix-abi",
            "layer-steps break slots",
            "net-probe",
            "rtbench-short",
            "posix-files steps",
            "layer-steps",
            "fast-switch-steps",
            "store-probe steps",
        ] {
            assert_eq!(kind(correct), Kind::Correct, "{correct}");
        }
        // A step probe never becomes Timing by its name.
        for name in &names {
            if name.contains("steps") && !name.starts_with("nvme-persist") {
                assert_eq!(kind(name), Kind::Correct, "{name}");
            }
        }
        // A probe not in the list is Correct, so a new probe is never retried by default.
        assert_eq!(kind("a probe nobody knows"), Kind::Correct);
    }

    #[test]
    fn only_a_marked_error_of_a_timing_probe_runs_again_and_only_once() {
        let marked = format!("{TIMING_MARK}late 2");
        assert_eq!(after_failure(Kind::Timing, 1, &marked), Verdict::Retry);
        // The mark may stand after the name of a phase.
        assert_eq!(
            after_failure(Kind::Timing, 1, &format!("cpu: {marked}")),
            Verdict::Retry
        );
        assert_eq!(after_failure(Kind::Timing, 2, &marked), Verdict::Fail);
        assert_eq!(after_failure(Kind::Correct, 1, &marked), Verdict::Fail);
        // A wrong line, a panic and a bad checksum of a Timing probe fail at once.
        for e in ["no line \"ok\"", "panicked", "CRC-32 is 1, expected 2"] {
            assert_eq!(after_failure(Kind::Timing, 1, e), Verdict::Fail, "{e}");
        }
    }

    #[test]
    fn the_checks_of_time_in_the_probes_carry_the_mark() {
        let late = frame_probe_late_message();
        assert!(is_timing_error(&late), "{late}");
        assert!(super::super::fast_switch::unbound_caught(&format!(
            "{TIMING_MARK}the loop below the switch kept 3 % of CPU 0"
        )));
    }

    fn frame_probe_late_message() -> String {
        format!("{TIMING_MARK}late 1 skipped 0 (no excuse in a phase with no load)")
    }

    #[test]
    fn a_retry_needs_time_for_the_probe_and_a_reserve() {
        assert_eq!(retry_needs(100), 250);
        assert_eq!(retry_fits("p", None, 100), Ok(()));
        assert_eq!(retry_fits("p", Some(250), 100), Ok(()));
        assert_eq!(
            retry_fits("p", Some(249), 100),
            Err("TIMING-RETRY skipped: p: 249 s left, needs about 250 s".to_owned())
        );
    }

    #[test]
    fn the_annotations_and_the_summary_name_the_retries() {
        let retries = [
            Retry {
                name: "frame-probe".to_owned(),
                first: format!("{TIMING_MARK}late 2\nmore"),
                second: Some(true),
            },
            Retry {
                name: "window-poll".to_owned(),
                first: format!("{TIMING_MARK}over 3"),
                second: Some(false),
            },
        ];
        assert_eq!(
            retry_annotations("guests-2", &retries),
            [
                "::warning title=ci guests-2: TIMING-RETRY::frame-probe: TIMING: late 2",
                "::warning title=ci guests-2: TIMING-RETRY::window-poll: TIMING: over 3"
            ]
        );
        let quarantined = ["fast-switch".to_owned()];
        assert_eq!(
            retry_summary(&retries, &quarantined, &[]),
            [
                "retries: 2 (frame-probe, window-poll)",
                "quarantined: 1 (fast-switch)"
            ]
        );
        assert_eq!(
            retry_summary(&[], &[], &[]),
            ["retries: 0 ()", "quarantined: 0 ()"]
        );
        assert_eq!(
            retry_line("p", "TIMING: late 2\nmore"),
            "TIMING-RETRY: p: first run failed: TIMING: late 2"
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
    }

    #[test]
    fn a_build_error_is_not_quarantined_and_a_run_error_is() {
        let q = Some((545, "2026-12-17"));
        // The guest never booted: the failure stands.
        assert_eq!(
            settle("p", only_after_boot(q, false), Err("relibc failed".into())),
            Err("relibc failed".to_owned())
        );
        // The guest booted: the entry applies.
        assert_eq!(
            settle("p", only_after_boot(q, true), Err("4b failed".into())),
            Ok(())
        );
        assert_eq!(only_after_boot(None, true), None);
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

    fn known() -> Vec<String> {
        ["frame-probe", "fast-switch"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    }

    fn pinned(date: &str) -> i64 {
        day_number(date).unwrap()
    }

    #[test]
    fn the_quarantine_list_of_the_repository_has_no_bad_entry() {
        let problems = quarantine_problems(QUARANTINE, &known_probes(), today());
        assert!(problems.is_empty(), "{problems:?}");
        // The probe of the job of its own is run by `standalone`, whether it is on the list or not.
        assert!(STANDALONE.contains(&"nginx-probe"));
        assert!(standalone("no-such-probe").is_err());
    }

    #[test]
    fn a_quarantine_entry_in_its_time_is_fine() {
        let table = [("frame-probe", 589, "2026-12-02", "2026-12-16")];
        assert!(quarantine_problems(&table, &known(), pinned("2026-12-16")).is_empty());
        assert!(quarantine_problems(&table, &known(), pinned("2026-12-02")).is_empty());
    }

    #[test]
    fn a_quarantine_entry_past_its_day_fails_the_test() {
        let table = [("frame-probe", 589, "2026-12-02", "2026-12-14")];
        let problems = quarantine_problems(&table, &known(), pinned("2026-12-15"));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("past its day"), "{problems:?}");
    }

    #[test]
    fn a_quarantine_entry_of_more_than_14_days_fails_the_test() {
        let table = [("frame-probe", 589, "2026-12-02", "2026-12-17")];
        let problems = quarantine_problems(&table, &known(), pinned("2026-12-03"));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("15 days"), "{problems:?}");
        // A renewal moves the last day on and keeps the day added: the same entry, too long.
        let renewed = [("frame-probe", 589, "2026-12-02", "2026-12-30")];
        let problems = quarantine_problems(&renewed, &known(), pinned("2026-12-14"));
        assert_eq!(problems.len(), 1, "{problems:?}");
    }

    #[test]
    fn a_quarantine_entry_of_an_unknown_probe_or_a_bad_date_fails_the_test() {
        let table = [("no-such-probe", 1, "2026-12-02", "2026-12-10")];
        let problems = quarantine_problems(&table, &known(), pinned("2026-12-03"));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("not a known probe"));
        let table = [("fast-switch", 545, "2026-12-02", "soon")];
        let problems = quarantine_problems(&table, &known(), pinned("2026-12-03"));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("YYYY-MM-DD"));
    }

    #[test]
    fn an_expired_entry_no_longer_quarantines_at_run_time() {
        const TABLE: &[(&str, u32, &str, &str)] =
            &[("frame-probe", 589, "2026-12-02", "2026-12-14")];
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

    // The lanes with probes that count their runs. A fn pointer cannot capture, so the runs of a
    // probe are counted in a table that the tests share, by the name of the probe.
    static RUNS: Mutex<Vec<(String, usize)>> = Mutex::new(Vec::new());

    /// The tests of the lanes share the table of runs, so they take turns.
    static LANE_TESTS: Mutex<()> = Mutex::new(());

    /// Starts a test of the lanes: takes its turn and clears the runs.
    fn lane_test() -> std::sync::MutexGuard<'static, ()> {
        let turn = LANE_TESTS.lock().unwrap_or_else(PoisonError::into_inner);
        RUNS.lock().unwrap().clear();
        turn
    }

    fn runs_of(name: &str) -> usize {
        RUNS.lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, c)| *c)
            .sum()
    }

    /// The probes of the tests. A probe named `x-marked` fails its first run with a marked
    /// error and passes the second; `x-always` fails every run with a marked error; `x-unmarked`
    /// fails with a wrong line. The Timing names in `TIMING` give the kind.
    fn fake_jobs(names: &[String]) -> Vec<jobs::Job> {
        names
            .iter()
            .map(|name| {
                let name = name.clone();
                let label = name.clone();
                jobs::job(&label, move || {
                    let mut runs = RUNS.lock().unwrap();
                    let count = runs.iter().filter(|(n, _)| *n == name).count() + 1;
                    runs.push((name.clone(), 1));
                    drop(runs);
                    match name.as_str() {
                        "frame-probe" | "lvgl-probe" if count == 1 => {
                            Err(format!("{TIMING_MARK}late 2"))
                        }
                        "window-poll" => Err(format!("{TIMING_MARK}ratio over")),
                        "posix-lock-pages" => Err("no line \"ended\"".to_owned()),
                        "fast-switch-share" | "fast-switch-saturate" => {
                            Err(format!("{TIMING_MARK}rate {count}"))
                        }
                        "ext4ro" => Err(format!("{TIMING_MARK}late 1")),
                        "x-flaky" | "x-flaky breaks" if count == 1 => Err("lost line".to_owned()),
                        "x-flaky-twice" => Err(format!("lost line {count}")),
                        _ => Ok(()),
                    }
                })
            })
            .collect()
    }

    fn plenty() -> Option<u64> {
        Some(10_000)
    }

    fn little() -> Option<u64> {
        Some(100)
    }

    fn env(left: fn() -> Option<u64>) -> Env {
        Env {
            jobs_of: fake_jobs,
            left,
            flaky: |name| match name {
                "x-flaky" | "x-flaky-twice" | "x-flaky breaks" => Some(1),
                _ => None,
            },
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    /// A group with no `SOLO` probe still gets the lane for the second run of a probe that failed
    /// on time: it runs once more after the others, and the second run decides.
    #[test]
    fn a_failed_timing_probe_gets_its_second_run_in_a_group_with_no_solo_probe() {
        let _turn = lane_test();
        let group = names(&["frame-probe", "boot 2G"]);
        assert!(group.iter().all(|n| !SOLO.contains(&n.as_str())));
        assert_eq!(run_lanes_in(&group, Lanes::group(2), env(plenty)), Ok(()));
        assert_eq!(runs_of("frame-probe"), 2);
        assert_eq!(runs_of("boot 2G"), 1);
    }

    #[test]
    fn a_timing_probe_that_fails_twice_fails_the_group() {
        let _turn = lane_test();
        let e = run_lanes_in(
            &names(&["fast-switch-share", "boot 2G"]),
            Lanes::group(2),
            env(plenty),
        )
        .unwrap_err();
        assert!(e.contains("rate 2"), "{e}");
        assert_eq!(runs_of("fast-switch-share"), 2, "no third run");
    }

    #[test]
    fn an_unmarked_error_of_a_timing_probe_is_not_retried() {
        let _turn = lane_test();
        let e =
            run_lanes_in(&names(&["posix-lock-pages"]), Lanes::group(2), env(plenty)).unwrap_err();
        assert!(e.contains("no line"), "{e}");
        assert_eq!(runs_of("posix-lock-pages"), 1);
    }

    #[test]
    fn a_correct_probe_with_a_marked_error_is_not_retried() {
        let _turn = lane_test();
        let e = run_lanes_in(&names(&["ext4ro"]), Lanes::group(2), env(plenty)).unwrap_err();
        assert!(e.contains("late 1"), "{e}");
        assert_eq!(runs_of("ext4ro"), 1);
    }

    #[test]
    fn a_flaky_probe_that_passes_on_retry_is_green_and_reported() {
        let _turn = lane_test();
        assert_eq!(
            run_lanes_in(
                &names(&["x-flaky", "boot 2G"]),
                Lanes::group(2),
                env(plenty)
            ),
            Ok(())
        );
        assert_eq!(runs_of("x-flaky"), 2);
        let seen: Vec<Flaky> = flaky_so_far()
            .into_iter()
            .filter(|f| f.name == "x-flaky")
            .collect();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].issue, 1);
        assert_eq!(
            flaky_line(&seen[0]),
            "FLAKY: x-flaky (#1) failed once and passed on its retry: lost line"
        );
        assert_eq!(
            flaky_annotations("guests-2", &seen),
            ["::warning title=ci guests-2: FLAKY::x-flaky (#1): lost line"]
        );
        let lines = retry_summary(&[], &[], &seen);
        assert_eq!(
            lines[2],
            "FLAKY (passed on retry, see the issues): 1 (x-flaky #1)"
        );
    }

    #[test]
    fn a_flaky_probe_that_fails_twice_fails_the_job_with_both_messages() {
        let _turn = lane_test();
        let e = run_lanes_in(&names(&["x-flaky-twice"]), Lanes::group(2), env(plenty)).unwrap_err();
        assert!(
            e.contains("lost line 2") && e.contains("lost line 1") && e.contains("#1"),
            "{e}"
        );
        assert_eq!(runs_of("x-flaky-twice"), 2, "no third run");
    }

    #[test]
    fn a_probe_off_the_flaky_list_and_a_break_are_never_retried() {
        let _turn = lane_test();
        let e =
            run_lanes_in(&names(&["posix-lock-pages"]), Lanes::group(2), env(plenty)).unwrap_err();
        assert!(e.contains("no line"), "{e}");
        assert_eq!(runs_of("posix-lock-pages"), 1);
        // The table of the test lists a break by mistake: the code still refuses it.
        let e =
            run_lanes_in(&names(&["x-flaky breaks"]), Lanes::group(2), env(plenty)).unwrap_err();
        assert!(e.contains("lost line"), "{e}");
        assert_eq!(runs_of("x-flaky breaks"), 1);
    }

    #[test]
    fn a_flaky_retry_that_does_not_fit_the_time_left_is_skipped() {
        let _turn = lane_test();
        let e = run_lanes_in(&names(&["x-flaky"]), Lanes::group(2), env(little)).unwrap_err();
        assert!(
            e.contains("FLAKY-RETRY skipped: x-flaky (#1): 100 s left"),
            "{e}"
        );
        assert_eq!(runs_of("x-flaky"), 1);
    }

    fn known_names() -> Vec<String> {
        all_boot_names()
    }

    #[test]
    fn the_flaky_list_of_the_repository_has_no_bad_entry() {
        let problems = flaky_problems(FLAKY_FILE, &known_names());
        assert!(problems.is_empty(), "{problems:?}");
        assert!(
            parse_flaky(FLAKY_FILE).len() >= 4,
            "the list is the flakes of 21 December and later"
        );
    }

    #[test]
    fn the_flaky_list_catches_a_bad_line_an_unknown_probe_a_break_and_a_twin() {
        let text = "// comment\n\n1 boot 2G\nboot 2G\n2 no-such-probe\n3 pc-breaks\n4 boot 2G\n";
        let problems = flaky_problems(text, &known_names());
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("not `<issue> <probe>`")));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("no-such-probe") && p.contains("not a known"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("pc-breaks") && p.contains("never retried"))
        );
        assert!(problems.iter().any(|p| p.contains("listed twice")));
    }

    #[test]
    fn the_breaks_are_told_by_the_word_break_in_the_name() {
        for name in [
            "pc-breaks",
            "layer-posix copy breaks",
            "data-posix fast-break",
            "budget-breaks unbound",
            "nginx-probe cache break",
        ] {
            assert!(is_break(name), "{name}");
        }
        for name in ["net-curl", "fast-nginx", "data-steps", "breakpoint-probe"] {
            assert!(!is_break(name), "{name}");
        }
        assert_eq!(flaky_issue("net-curl"), Some(1044));
        assert_eq!(flaky_issue("pc-breaks"), None);
    }

    /// The seconds of break probes (by `WEIGHTS`) that a request of each kind leaves out; the
    /// numbers are printed with `--nocapture`.
    #[test]
    fn a_request_leaves_out_the_breaks_of_the_features_it_cannot_reach() {
        let names = all_boot_names();
        let breaks: Vec<&String> = names.iter().filter(|n| is_break(n)).collect();
        let total: u32 = breaks.iter().map(|n| weight(n)).sum();
        assert!(breaks.len() > 50 && total > 0);
        let left_out = |paths: &[&str]| {
            let paths: Vec<String> = paths.iter().map(|p| (*p).to_owned()).collect();
            let list = super::super::ci_scope::plan(
                &paths,
                super::super::ci_scope::Mode::GroupsFull,
                &[],
                &super::super::ci_scope::World::default(),
            )
            .families
            .map(|f| f.join(","));
            let skipped: Vec<&&String> = breaks
                .iter()
                .filter(|n| !super::super::ci_scope::break_runs(n, list.as_deref()))
                .collect();
            let seconds: u32 = skipped.iter().map(|n| weight(n)).sum();
            println!(
                "{paths:?}: {} of {} breaks left out, {seconds} of {total} s",
                skipped.len(),
                breaks.len()
            );
            (skipped.len(), seconds)
        };
        assert_eq!(left_out(&["docs/debugging.md"]).0, breaks.len());
        assert_eq!(left_out(&["kernel/src/main.rs"]).0, 0);
        let (count, seconds) = left_out(&["services/netd/src/lib.rs"]);
        assert!(
            count > 40 && seconds * 2 > total,
            "{count} {seconds} {total}"
        );
        let (count, _) = left_out(&["services/layerd/src/lib.rs"]);
        assert!(count > 10);
        left_out(&["services/clock/src/lib.rs"]);
        left_out(&["apps/wm/src/main.rs"]);
        left_out(&["lib/posix-fs/src/lib.rs"]);
    }

    #[test]
    fn the_smoke_job_runs_probes_of_the_list_and_the_diff_adds_to_it() {
        let known = all_boot_names();
        for name in SMOKE {
            assert!(known.iter().any(|k| k == name), "{name} is no probe");
        }
        assert!(
            select(all_steps(1), Some("smoke"))
                .iter()
                .any(|s| s.group == "smoke")
        );
        assert_eq!(smoke_names(&known, ""), SMOKE);
        assert_eq!(
            smoke_names(&known, "layer-names-probe,net-try,no-such-probe,"),
            ["posix-procs", "net-try", "data-posix", "layer-names-probe"]
        );
        let probes = probe_groups();
        assert!(
            probes
                .iter()
                .any(|(n, g)| n == "net-try" && g.starts_with("net-"))
        );
        let mut actual: Vec<_> = probes.iter().map(|(name, _)| name.clone()).collect();
        let mut expected: Vec<_> = known.into_iter().filter(|n| !is_nightly(n)).collect();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
        assert!(probes.len() > 100 && probes.iter().all(|(n, _)| !is_nightly(n)));
    }

    #[test]
    fn a_retry_is_skipped_when_the_time_left_does_not_fit_it() {
        let _turn = lane_test();
        let e = run_lanes_in(&names(&["lvgl-probe"]), Lanes::group(2), env(little)).unwrap_err();
        assert!(
            e.contains("TIMING-RETRY skipped: lvgl-probe: 100 s left"),
            "{e}"
        );
        assert_eq!(runs_of("lvgl-probe"), 1, "the second run was not made");
    }

    #[test]
    fn a_group_makes_two_retries_and_the_third_failure_fails_it() {
        let _turn = lane_test();
        let shared: SharedState = Arc::default();
        let mut ends = Vec::new();
        for name in [
            "frame-probe",
            "lvgl-probe",
            "fast-switch-saturate",
            "window-poll",
        ] {
            let job = fake_jobs(&names(&[name])).pop().unwrap();
            let (_, run) = guarded(job, false, None, &shared, env(plenty)).into_parts();
            ends.push(run());
        }
        let deferred =
            |e: &Result<(), String>| e.as_ref().is_err_and(|e| e.starts_with(jobs::DEFERRED));
        assert!(deferred(&ends[0]) && deferred(&ends[1]), "{ends:?}");
        for end in &ends[2..] {
            let e = end.as_ref().unwrap_err();
            assert!(
                !e.starts_with(jobs::DEFERRED) && e.contains("TIMING-RETRY cap"),
                "{e}"
            );
        }
        assert_eq!(shared.lock().unwrap().deferred.len(), 2);
    }

    /// A deferred failure is never reported as ok.
    #[test]
    fn a_deferred_failure_is_told_as_deferred() {
        let _turn = lane_test();
        let shared: SharedState = Arc::default();
        let job = fake_jobs(&names(&["frame-probe"])).pop().unwrap();
        let (_, run) = guarded(job, false, None, &shared, env(plenty)).into_parts();
        let e = run().unwrap_err();
        assert!(
            e.starts_with(jobs::DEFERRED) && e.contains("TIMING-DEFERRED: frame-probe"),
            "{e}"
        );
        assert_eq!(runs_of("frame-probe"), 1);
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
        let download =
            std::fs::read_to_string(root.join(".github/actions/fetch-build/download.sh"))
                .expect("the download of the build");
        assert!(fetch.contains("download.sh\" \"$dir\""));
        assert!(workflow.contains(".github/actions/fetch-build/download.sh \"$1\""));
        assert!(
            !workflow.contains("fail-on-cache-miss") && !fetch.contains("fail-on-cache-miss"),
            "a rerun must not stop on a cache miss"
        );
        // The cache of the build is saved by build-cache.yml alone (workflows.rs).
        assert!(!workflow.contains("actions/cache/save@"));
        assert!(
            workflow.contains("branches: [\"release-*\"]"),
            "main has no push trigger"
        );
        // An expired artifact stops the job with a clear message and builds nothing there.
        assert!(download.contains(
            "the build of this run did not download: use Re-run failed jobs, or Re-run all jobs when the artifact expired"
        ));
        // A download has a limit and is made again: one hung until the limit of the job, others
        // ended with a cut archive.
        assert!(download.contains("for try in 1 2 3"));
        assert!(download.contains("timeout -k 10 300 gh run download"));
        assert!(download.contains("zstd -tq"));
        assert!(!fetch.contains("download-artifact@"));
        assert!(workflow.contains("\n  actions: read\n"));
        assert!(
            !fetch.contains("xtask") && !download.contains("xtask"),
            "no build inside a test job"
        );
        // The build job dates its sources and every share gives its checkout the same date.
        assert!(workflow.contains(".github/actions/fetch-build/date.sh \"$at\""));
        assert!(workflow.contains("sources: ${{ needs.build.outputs.sources }}"));
        assert!(fetch.contains("date.sh\" \"${SOURCES:-978307200}\""));
        assert!(
            !fetch.contains("cache/restore"),
            "no cache fallback in a test job"
        );
        // Each job of the matrix gives xtask its deadline: its 60-minute limit less 5 minutes.
        assert!(workflow.contains("timeout-minutes: 60\n    strategy:"));
        assert!(workflow.contains("CI_DEADLINE_S=$(( $(date +%s) + 3300 ))"));
        assert!(workflow.contains("name: ci-build-tree"));
        assert!(download.contains("-n ci-build-tree"));
        assert_eq!(
            workflow
                .matches("uses: ./.github/actions/fetch-build")
                .count(),
            1,
            "the jobs of the matrix fetch the build"
        );
    }
}
