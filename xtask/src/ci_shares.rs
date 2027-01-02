// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The shares of a run of `ci` on GitHub: the jobs of the matrix, each a runner of its own.
//!
//! A unit is a probe, a step of a group or a command with a runner job of its own. Every unit of
//! the areas of a run (the groups that `cargo xtask ci-scope` names, and `doom-probe`,
//! `nginx-probe` and `pkg`) is in exactly one share. The shares are packed by the times of
//! `tests/ci/job-times.tsv`, the seconds each unit took on a runner; a unit with no row takes
//! `DEFAULT_SECONDS`. A probe with a row in `tests/ci/unit-builds.tsv` has its time there in two
//! parts, the cargo builds it needs and the rest. The job `build` computes the list and each job of the matrix computes it
//! again from the same three inputs (`CI_AREAS`, `CI_BREAK_FAMILIES`, `CI_SMOKE_PROBES`), so the
//! name of a share says what it holds.
//!
//! One cargo build runs at a time in a share (the lock of the builds of xtask), and a share
//! builds each thing once. The plan (`cost`) counts build time as serial time of the share and
//! the rest in the lanes.
//!
//! Inside a share the probes run in the lanes of a group (`lane`), two at a time, so the heavy
//! and the solo ones keep their isolation; the steps and the commands run one after the other,
//! with no guest beside them. The probes of the budgets have shares of their own and run one at a
//! time.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use super::{
    MAX_RETRIES, POOL_NEEDS, S5X_STEP, SMOKE, Step, all_steps, groups, lane, probe_groups,
    run_lanes, step, xtask_again,
};

/// The recorded times: seconds, a tab, the unit.
const TIMES: &str = include_str!("../../tests/ci/job-times.tsv");

/// The builds of the probes and what each probe takes besides them (`Builds::parse`).
const BUILDS: &str = include_str!("../../tests/ci/unit-builds.tsv");

/// The time of a unit that has no row: large, so that a new probe gets room.
const DEFAULT_SECONDS: u32 = 240;

/// The time of a whole run from the push to the verdict that the shares are packed for, the time of
/// the job `build` with the queues around it, and what a job of the matrix spends beside its units
/// (the setup of the runner, the fetch of the build), in seconds, as run 51643556689 took them.
const WALL_SECONDS: u32 = 840;
const BUILD_SECONDS: u32 = 310;
const OVERHEAD_SECONDS: u32 = 120;

/// The time the units of a share are packed to. A unit that takes longer has a share of its own.
/// Where the run needs more than `MAX_SHARES` shares of this size, the size grows.
const SHARE_SECONDS: u32 = WALL_SECONDS - BUILD_SECONDS - OVERHEAD_SECONDS;

/// The most shares of a run. With more than that the shares grow. A run holds them, `build`, `ci`
/// and the parts of `deep`, and the rest of the 60 jobs of the organisation stays free for the
/// short checks of other requests.
pub const MAX_SHARES: usize = 70;

/// The guests at a time in a share (`CI_JOBS` of the workflow).
const WIDTH: u32 = 2;

/// The areas outside the groups of `ci`, each with its commands (the words after `cargo xtask`).
const COMMANDS: [(&str, &str, &[&str]); 6] = [
    ("doom-probe", "doom-probe", &["doom-probe"]),
    (
        "nginx-probe",
        "nginx-probe",
        &["ci", "--probe", "nginx-probe"],
    ),
    // The two halves of `cargo xtask pkg-ci`, a share each.
    ("pkg", "pkg-ci", &["pkg-ci", "index"]),
    ("pkg", "dist-licenses", &["dist-licenses"]),
    ("pkg", "pkg-probe", &["pkg-probe"]),
    ("pkg", "pkg-probe memory", &["pkg-probe", "memory"]),
];

/// The words after `cargo xtask` of each command that has a share of its own.
#[cfg(test)]
pub(crate) fn command_words() -> Vec<String> {
    COMMANDS.iter().map(|c| c.2.join(" ")).collect()
}

/// The second runs of `Timing` probes a whole run may take: `MAX_RETRIES` for each group of the
/// run that boots probes, the sum those groups could take as jobs of their own.
pub fn retry_limit(areas: &[String]) -> usize {
    let mut booting: Vec<String> = probe_groups().into_iter().map(|(_, group)| group).collect();
    booting.sort();
    booting.dedup();
    booting.retain(|g| areas.contains(g));
    MAX_RETRIES * booting.len().max(1)
}

/// The files under `target/` that xtask makes on first use and that several jobs read. A share has
/// every one before its first job, so that each job passes alone in a fresh share. The files the job
/// `build` makes arrive in its archive; `every_path_under_target_has_a_maker` holds the list of the
/// rest.
pub fn seed() -> Result<(), String> {
    crate::keys::dev_keys(&crate::root())?;
    // The probe CA goes into a bundle with the roots, which the network packages of the build
    // fetch: a run without them boots no image that holds either.
    if !crate::net_tls::ca_bundle().is_empty() {
        crate::probe_ca::ensure(false)?;
    }
    Ok(())
}

/// The steps that the lists of probes of a share stand for.
/// A step that the job `lint` of the workflow runs, outside the shares.
pub(crate) fn is_lint_job(group: &str, name: &str) -> bool {
    group == "host" && super::LINT_PARTS.iter().any(|(_, step)| *step == name)
}

fn is_probe_step(name: &str) -> bool {
    matches!(
        name,
        "kernel and image boots" | "budget probes" | "smoke probes"
    ) || name.starts_with("guest probes ")
        || name.starts_with("network probes ")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Probe,
    Step,
    Command(&'static [&'static str]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    /// The name of a probe or a command; `<group>: <name>` for a step.
    pub id: String,
    pub area: String,
    pub what: What,
    /// `run` and every build of `builds`: what the unit takes alone in a share.
    pub seconds: u32,
    /// The seconds beside the builds: the guests and what surrounds them.
    pub run: u32,
    /// The cargo builds the unit needs, each with its seconds.
    pub builds: Vec<(&'static str, u32)>,
}

impl Unit {
    fn new(id: String, area: &str, what: What) -> Unit {
        // Only the probes have their builds apart: a step or a command runs with no lane
        // beside it, and its whole time is serial time.
        let split = (what == What::Probe).then(|| builds_of(&id)).flatten();
        let (run, builds) = split.unwrap_or_else(|| (seconds_of(&id), Vec::new()));
        Unit {
            id,
            area: area.to_owned(),
            what,
            seconds: run + builds.iter().map(|b| b.1).sum::<u32>(),
            run,
            builds,
        }
    }

    /// A budget probe: a runner with the budget probes alone, one at a time.
    fn is_budget(&self) -> bool {
        self.what == What::Probe && self.area == "budgets"
    }

    /// The units a unit may share a runner with: those of the same kind. The test of the race
    /// window of `smp 4 window` polls for a moment on four CPUs of the guest, and another guest
    /// beside it on the runner can make a CPU miss that moment. It has the place it has in the
    /// group `kernel`: beside `smp 4 asid` and nothing else.
    fn company(&self) -> u8 {
        if self.is_budget() {
            1
        } else if self.what == What::Probe && WINDOW.contains(&self.id.as_str()) {
            2
        } else {
            0
        }
    }
}

/// The probes that share a runner with each other only (`Unit::company`).
const WINDOW: [&str; 2] = ["smp 4 window", "smp 4 asid"];

/// The rows of a table of times.
pub(crate) fn rows(text: &str) -> impl Iterator<Item = (&str, u32)> {
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('\t'))
        .filter_map(|(seconds, id)| Some((id, seconds.parse().ok()?)))
}

fn seconds_of(id: &str) -> u32 {
    rows(TIMES)
        .find(|(n, _)| *n == id)
        .map_or(DEFAULT_SECONDS, |(_, s)| s)
}

/// The rows of a table of builds: `build`, a tab, the name of a build, a tab, its seconds; and
/// `unit`, the seconds of a probe beside its builds, the names of its builds with commas (`-` for
/// none) and the probe.
pub(crate) struct Builds<'a> {
    pub seconds: BTreeMap<&'a str, u32>,
    pub units: BTreeMap<&'a str, (u32, Vec<&'a str>)>,
}

impl<'a> Builds<'a> {
    pub(crate) fn parse(text: &'a str) -> Builds<'a> {
        let mut table = Builds {
            seconds: BTreeMap::new(),
            units: BTreeMap::new(),
        };
        for line in text.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields[..] {
                ["build", name, seconds] => {
                    if let Ok(seconds) = seconds.parse() {
                        table.seconds.insert(name, seconds);
                    }
                }
                ["unit", run, builds, unit] => {
                    if let Ok(run) = run.parse() {
                        let names = builds.split(',').filter(|b| *b != "-").collect();
                        table.units.insert(unit, (run, names));
                    }
                }
                _ => {}
            }
        }
        table
    }
}

fn builds_of(id: &str) -> Option<(u32, Vec<(&'static str, u32)>)> {
    static TABLE: LazyLock<Builds<'static>> = LazyLock::new(|| Builds::parse(BUILDS));
    let (run, names) = TABLE.units.get(id)?;
    let builds = names
        .iter()
        .filter_map(|n| Some((*n, *TABLE.seconds.get(n)?)))
        .collect();
    Some((*run, builds))
}

/// What a run is made of: the answer of `ci-scope`.
#[derive(Clone, Debug, Default)]
pub struct Inputs {
    /// The groups and jobs of the run.
    pub areas: Vec<String>,
    /// The families of breaks that run (`all` or a list); `None`: all.
    pub families: Option<String>,
    /// The probes of the diff that the job `smoke` adds.
    pub smoke: Vec<String>,
}

/// Every area of a full run.
pub fn all_areas() -> Vec<String> {
    let mut areas: Vec<String> = groups()
        .into_iter()
        .filter(|g| g != "build" && g != "smoke")
        .collect();
    for (area, _, _) in COMMANDS {
        if !areas.iter().any(|a| a == area) {
            areas.push(area.to_owned());
        }
    }
    areas
}

impl Inputs {
    pub fn from_env() -> Inputs {
        let list = |name: &str| {
            std::env::var(name).ok().map(|v| {
                v.split(',')
                    .filter(|w| !w.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
        };
        Inputs {
            areas: list("CI_AREAS").unwrap_or_else(all_areas),
            families: std::env::var("CI_BREAK_FAMILIES").ok(),
            smoke: list("CI_SMOKE_PROBES").unwrap_or_default(),
        }
    }
}

/// The units of a run, in the order of the steps and the list of probes.
pub fn units(inputs: &Inputs) -> Vec<Unit> {
    let wants = |area: &str| inputs.areas.iter().any(|a| a == area);
    let mut units: Vec<Unit> = Vec::new();
    for s in all_steps(1) {
        if wants(&s.group)
            && s.group != "build"
            && s.group != "smoke"
            && s.name != "measures"
            && !is_probe_step(&s.name)
            && !is_lint_job(&s.group, &s.name)
        {
            let id = format!("{}: {}", s.group, s.name);
            units.push(Unit::new(id, &s.group, What::Step));
        }
    }
    let known = probe_groups();
    for (name, group) in &known {
        if wants(group) && super::super::ci_scope::break_runs(name, inputs.families.as_deref()) {
            units.push(Unit::new(name.clone(), group, What::Probe));
        }
    }
    if wants("smoke") {
        for name in SMOKE
            .iter()
            .copied()
            .chain(inputs.smoke.iter().map(String::as_str))
        {
            if known.iter().any(|(n, _)| n == name) && !units.iter().any(|u| u.id == name) {
                units.push(Unit::new(name.to_owned(), "smoke", What::Probe));
            }
        }
    }
    for (area, id, words) in COMMANDS {
        if wants(area) {
            units.push(Unit::new(id.to_owned(), area, What::Command(words)));
        }
    }
    units
}

/// The seconds a share is expected to take: the steps and commands in a row, then the lanes of
/// the probes, each as its workers take them, or the budget probes in a row. A build that one
/// probe of the share made costs the others nothing.
pub fn cost(units: &[Unit]) -> u32 {
    cost_of(&units.iter().collect::<Vec<_>>())
}

fn cost_of(units: &[&Unit]) -> u32 {
    let mut serial = 0;
    let mut lanes: [Vec<&Unit>; 3] = Default::default();
    for &unit in units {
        if unit.what == What::Probe && !unit.is_budget() {
            lanes[lane(&unit.id)].push(unit);
        } else {
            serial += unit.seconds;
        }
    }
    let [others, heavy, solo] = lanes;
    let mut built = Vec::new();
    serial
        + span(others, WIDTH, &mut built)
        + span(heavy, WIDTH, &mut built)
        + span(solo, 1, &mut built)
}

/// The seconds `width` workers take for these probes, the longest first, each taken by the
/// worker that is free first. A probe builds what no probe before it built, one build at a time
/// among all workers, and then runs.
/// The caller gives them the longest first.
fn span(units: Vec<&Unit>, width: u32, built: &mut Vec<&'static str>) -> u32 {
    let mut busy = [0; WIDTH as usize];
    let busy = &mut busy[..width as usize];
    let mut builder_free = 0;
    for unit in units {
        let build: u32 = unit
            .builds
            .iter()
            .filter(|(name, _)| {
                let new = !built.contains(name);
                if new {
                    built.push(name);
                }
                new
            })
            .map(|b| b.1)
            .sum();
        if let Some(free) = busy.iter_mut().min() {
            if build > 0 {
                builder_free = builder_free.max(*free) + build;
                *free = builder_free;
            }
            *free += unit.run;
        }
    }
    busy.iter().copied().max().unwrap_or(0)
}

/// The longest first, each into the share that stays the shortest with it, a new share when none
/// stays within `limit`. Budget probes and the other units never share.
fn pack(units: &[Unit], limit: u32) -> Vec<Vec<Unit>> {
    let mut order: Vec<&Unit> = units.iter().collect();
    order.sort_by(|a, b| b.seconds.cmp(&a.seconds).then_with(|| a.id.cmp(&b.id)));
    // Each share holds its units the longest first, as `order` gives them.
    let mut shares: Vec<Vec<&Unit>> = Vec::new();
    for unit in order {
        let best = shares
            .iter()
            .enumerate()
            .filter(|(_, share)| share[0].company() == unit.company())
            .map(|(at, share)| {
                let mut with = share.clone();
                with.push(unit);
                (cost_of(&with), at)
            })
            .min();
        match best {
            Some((seconds, at)) if seconds <= limit => shares[at].push(unit),
            _ => shares.push(vec![unit]),
        }
    }
    shares
        .into_iter()
        .map(|share| share.into_iter().cloned().collect())
        .collect()
}

#[derive(Clone, Debug)]
pub struct Share {
    /// `share-NN`, the longest first.
    pub name: String,
    pub units: Vec<Unit>,
}

/// The shares of a run.
pub fn shares(inputs: &Inputs) -> Vec<Share> {
    let units = units(inputs);
    let mut limit = SHARE_SECONDS;
    let mut packed = pack(&units, limit);
    while packed.len() > MAX_SHARES {
        limit += 10;
        packed = pack(&units, limit);
    }
    packed.sort_by_key(|s| std::cmp::Reverse(cost(s)));
    packed
        .into_iter()
        .enumerate()
        .map(|(at, units)| Share {
            name: format!("share-{:02}", at + 1),
            units,
        })
        .collect()
}

impl Share {
    fn holds(&self, start: &str) -> bool {
        self.units.iter().any(|u| u.id.starts_with(start))
    }

    /// The row of the matrix of the workflow: what the job has to set up.
    fn row(&self) -> String {
        // The probes that boot a software TPM.
        let swtpm = self.holds("efi identity") || self.holds("vpn writes");
        // The probe of the debugger drives a gdb of the runner.
        let gdb = self.holds("debug-probe") || self.holds("debug-serial");
        // The source archives of the packages, and the logs of a quarantined probe.
        let pkg = self.holds("pkg-");
        let logs = self.holds("nginx-probe");
        format!(
            "{{\"share\":\"{}\",\"swtpm\":{swtpm},\"pkg\":{pkg},\"logs\":{logs},\"gdb\":{gdb}}}",
            self.name
        )
    }
}

/// The matrix of the workflow, one row a share.
pub fn matrix(shares: &[Share]) -> String {
    let rows: Vec<String> = shares.iter().map(Share::row).collect();
    format!("[{}]", rows.join(","))
}

/// The digest of a plan: the name of every share and the units in it.
pub fn digest(shares: &[Share]) -> String {
    let mut text = String::new();
    for share in shares {
        for unit in &share.units {
            text.push_str(&format!("{}\t{}\n", share.name, unit.id));
        }
    }
    let mut buf = [0; 64];
    pkgfmt::sha::hex(&pkgfmt::sha::sha256(text.as_bytes()), &mut buf).to_string()
}

/// Fails where this job computes another plan than the job `build` did (`expected`, `CI_PLAN`):
/// its share would hold other units than the matrix counts on. A run by hand has no `CI_PLAN`.
pub fn same_plan(inputs: &Inputs, expected: Option<&str>) -> Result<(), String> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let ours = digest(&shares(inputs));
    if ours == expected {
        return Ok(());
    }
    Err(format!(
        "this job computes the plan {ours} and the job build the plan {expected:?}"
    ))
}

/// The lines of `--plan` for the shares of a full run.
pub fn plan() -> Vec<String> {
    let all = shares(&Inputs {
        areas: all_areas(),
        ..Inputs::default()
    });
    let mut lines = vec![format!("shares: {}", all.len())];
    for share in &all {
        lines.push(format!("{}: expected {} s", share.name, cost(&share.units)));
        for unit in &share.units {
            lines.push(format!("  {:>5} s  {}", unit.seconds, unit.id));
        }
    }
    lines
}

/// The steps of the job of the share `name`: the builds its units need, its probes in their
/// lanes, its steps, the measures, its commands, and the S5x rows last.
pub(super) fn steps(name: &str, inputs: &Inputs, njobs: usize) -> Result<Vec<Step>, String> {
    let all = shares(inputs);
    let share = all
        .into_iter()
        .find(|s| s.name == name)
        .ok_or_else(|| format!("no share {name} in this run"))?;
    println!(
        "== {name}: {} units, expected {} s",
        share.units.len(),
        cost(&share.units)
    );
    let probes: Vec<String> = share
        .units
        .iter()
        .filter(|u| u.what == What::Probe)
        .map(|u| {
            println!("== {name} holds: {}", u.id);
            u.id.clone()
        })
        .collect();
    let width = if share.units.iter().any(Unit::is_budget) {
        1
    } else {
        njobs
    };
    let held = |s: &Step| {
        let id = format!("{}: {}", s.group, s.name);
        share
            .units
            .iter()
            .any(|u| u.what == What::Step && u.id == id)
    };
    let (mine, others): (Vec<Step>, Vec<Step>) = all_steps(njobs).into_iter().partition(held);
    // The builds the units need, and what they need in turn.
    let mut needed: Vec<&'static str> = mine.iter().flat_map(|s| s.needs.clone()).collect();
    if !probes.is_empty() {
        needed.extend(POOL_NEEDS);
    }
    let mut measures = None;
    let mut builds = Vec::new();
    for s in others.into_iter().rev() {
        if s.group == "build" && needed.iter().any(|n| *n == s.name) {
            needed.extend(s.needs.clone());
            builds.push(s);
        } else if s.name == "measures" && s.group == "kernel" {
            measures = Some(s);
        }
    }
    builds.reverse();
    let mut steps = builds;
    let (last, mine): (Vec<Step>, Vec<Step>) = mine.into_iter().partition(|s| s.name == S5X_STEP);
    if !probes.is_empty() {
        steps.push(step(name, "share probes", &POOL_NEEDS, move || {
            run_lanes(&probes, width)
        }));
    }
    let ran_guests = steps.iter().any(|s| s.name == "share probes");
    steps.extend(mine);
    if ran_guests {
        steps.extend(measures);
    }
    for unit in &share.units {
        if let What::Command(words) = unit.what {
            steps.push(step(name, &unit.id, &[], move || xtask_again(words)));
        }
    }
    steps.extend(last);
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_RUN: &str = include_str!("../../tests/ci/full-run.txt");

    fn full() -> Inputs {
        Inputs {
            areas: all_areas(),
            ..Inputs::default()
        }
    }

    fn count<'a>(names: impl Iterator<Item = &'a str>) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for name in names {
            *counts.entry(name.to_owned()).or_default() += 1;
        }
        counts
    }

    /// Every job of the complete list is in exactly one share, and the shares hold nothing else
    /// but the commands of the jobs of their own. The job `build` has the build steps, every
    /// share with guests writes its measures, and the timing boots are one step.
    /// The first component of every path under `target/` that the sources of xtask name, by who
    /// makes it. A path in no list fails the test below: a job that reads a file another job makes
    /// passes beside it and fails alone in a fresh share.
    ///
    /// The job `build` makes these, and its archive brings them to every share.
    const BY_BUILD: &str = "aarch64-unknown-none busybox-utils ca-bundle libc-so lvgl ncurses \
        openssl ready-utils relibc";
    /// `seed` makes these in every share before its first job.
    const BY_SEED: &str = "keys probe-ca";
    /// The job that reads one of these makes it: it is a work directory, an image or a report of
    /// that job (or of a command that no share runs).
    const BY_READER: &str = "aarch64-unknown-uefi abi aws bad-boot.img boot-key-host core \
        boot-key-no-home carry-test debug debug-probe debug-serial deqp deqp-reference deqp-src desk-probe-fail device-tree \
        dist dist-cache dist-licenses efi-disk-EFI_2G.raw efi-disk-dump.raw efi-disk-smp-check.raw efi-disk-smp-speedup.raw net-try-cores efi-disk-identity.raw image-variants \
        efi-disk-breaks-nbd.raw efi-disk-ladder.raw efi-disk-ladder-break.raw efi-disk-layer-time.raw efi-disk-net-try-beside-sound.raw efi-disk-net-try-beside-broken.raw efi-disk-net-try-rt-lend-sound.raw efi-disk-net-try-rt-lend-broken.raw efi-disk-net-try-cores.raw efi-disk-net-try-layered.raw efi-disk-net-try-walk.raw \
        efi-disk-net-try.raw efi-disk-nvme-persist-blk-probe.raw efi-disk-nvme-persist-nomsi.raw \
        efi-disk-nvme-shutdown.raw efi-disk-sched-load.raw efi-disk-time.raw efi-disk-tpm.raw efi-disk-vz.raw efi-identity \
        efi-identity-tpm efi-identity-tpm-break efi-ring.bin efi-tpm efi-vars-ladder-break.fd efi-vars-ladder-kept.fd efi-vars-ladder.fd \
        efi-disk-safe-mode.raw efi-vars-safe-mode.fd safe-mode event-suites f-stack \
        fast-nginx fast-switch fault-init.img kernel-variants kit-probe layer-time linux-guest \
        listing lvgl-host measure net-bench net-cwrelay-restart.console net-ec2-key-accounts netd-demand \
        net-ec2-key-host net-ec2-key-hostile net-ssh net-ssh-start-limit net-tls net-trace net-try net-try-beside-sound net-try-beside-broken net-try-rt-lend-sound net-try-rt-lend-broken net-try-layered \
        net-try-walk nginx-bench nginx-cache nginx-probe open-posix os-test os-test-full \
        os-test-headers otel-live-build.lock panic-log-init.img pc-capture.log pc-profile.log \
        pi5-debug pi5-fb screen-probe pi5-release pi5-rp1-flash.img pi5-ssh pi5-uc-probe pi5-v3d pi5-v3d-probe pkg pkg-again-1 pkg-again-2 pkg-probe posix-fdx \
        private-images release repo repo-identity repo-remote sched-load-loop sched-load-repository stafeto-release stafeto.elf \
        tail.pftrace tail.tl timeline.tl trace-tail.log trace.pftrace users vpn-image vz-run wcet-keys \
        wake-latency.log watchdog-efi wcet wcet-stack wgd-burst.console wgd-burst.verdict \
        wgd-flood.console wgd-flood.verdict xtask-build.lock";

    fn named_under_target(dir: &std::path::Path, found: &mut std::collections::BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                named_under_target(&path, found);
                continue;
            }
            let text: String = std::fs::read_to_string(&path)
                .unwrap()
                .split_whitespace()
                .collect();
            for lead in [
                "target_dir().join(\"",
                "row_lock::own(\"",
                "\"target/",
                "\"../target/",
            ] {
                for (at, _) in text.match_indices(lead) {
                    let name: String = text[at + lead.len()..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || "_.-".contains(*c))
                        .collect();
                    if !name.is_empty() {
                        found.insert(name);
                    }
                }
            }
        }
    }

    /// The folders under `target/` that are emptied under a fixed name, each with the one unit
    /// that does so. `ci` runs the units of a share side by side in one tree: a folder that two of
    /// them empty takes the files of the one from under the other. A probe of several units gives
    /// each a folder of its own below the probe's (`join(part)`), which needs no row here.
    const EMPTIED_BY_ONE: &[(&str, &str)] = &[
        ("boot-key-host", "net-ec2-key"),
        ("boot-key-no-home", "net-ec2-key"),
        ("carry-test", "carry-test"),
        ("debug-serial", "debug-serial"),
        ("layer-time", "the command layer-time"),
        ("net-ec2-key-accounts", "net-ec2-key"),
        ("net-ec2-key-host", "net-ec2-key"),
        ("net-ec2-key-hostile", "net-ec2-key"),
        ("net-ssh", "net-ssh"),
        ("net-ssh-start-limit", "net-ssh"),
        ("net-try", "net-try"),
        ("net-try-cores", "the command net-try cores"),
        ("net-try-layered", "the command net-try layered"),
        ("net-try-walk", "net-try walk"),
        ("nginx-probe", "nginx-probe"),
        ("pi5-ssh", "pi5 ssh"),
        ("users", "users"),
        ("watchdog-efi", "watchdog probe"),
        ("wcet/smoke", "the command wcet smoke"),
    ];

    /// The names of the folders under `target/` that the sources empty, each joined as one word.
    fn emptied_under_target(dir: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                emptied_under_target(&path, found);
                continue;
            }
            let text: String = std::fs::read_to_string(&path)
                .unwrap()
                .split_whitespace()
                .collect();
            // A folder of a row comes from `row_lock::own`, a folder of a probe from the join.
            let joins = text.match_indices("target_dir().join(\"");
            for (at, lead) in joins.chain(text.match_indices("row_lock::own(\"")) {
                let Some((name, after)) = text[at + lead.len()..].split_once('"') else {
                    continue;
                };
                let binding = text[..at].rsplit_once("let").map(|(_, b)| b);
                let Some((variable, _)) = binding.and_then(|b| b.split_once('=')) else {
                    continue;
                };
                let emptied = format!("remove_dir_all(&{variable})");
                if (after.starts_with(");") || after.starts_with(")?;"))
                    && after
                        .chars()
                        .take(200)
                        .collect::<String>()
                        .contains(&emptied)
                {
                    found.push(name.to_owned());
                }
            }
        }
    }

    #[test]
    fn a_folder_emptied_under_a_fixed_name_has_one_unit() {
        let mut found = Vec::new();
        emptied_under_target(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        found.sort();
        let listed: Vec<&str> = EMPTIED_BY_ONE.iter().map(|row| row.0).collect();
        assert_eq!(
            found, listed,
            "a probe empties a folder under target/: give each of its units a folder of its own, \
             or add the row of the one unit that empties it (EMPTIED_BY_ONE, ci_shares.rs)"
        );
    }

    fn probe(run: u32, builds: &[(&'static str, u32)]) -> Unit {
        Unit {
            id: "a probe".to_owned(),
            area: "kernel".to_owned(),
            what: What::Probe,
            seconds: run + builds.iter().map(|b| b.1).sum::<u32>(),
            run,
            builds: builds.to_vec(),
        }
    }

    fn lanes(units: &[Unit], width: u32) -> u32 {
        span(units.iter().collect(), width, &mut Vec::new())
    }

    #[test]
    fn a_lane_takes_its_jobs_as_its_workers_do() {
        let runs = |all: &[u32]| all.iter().map(|&r| probe(r, &[])).collect::<Vec<_>>();
        assert_eq!(lanes(&runs(&[400, 400, 400]), 2), 800);
        assert_eq!(lanes(&runs(&[100, 500, 100, 100]), 2), 500);
        assert_eq!(lanes(&runs(&[3, 3]), 1), 6);
        assert_eq!(lanes(&[], 2), 0);
    }

    /// Two builds wait for each other, the runs beside them do not, and a build is paid once.
    #[test]
    fn builds_are_serial_and_each_is_paid_once() {
        let own = [probe(10, &[("a", 100)]), probe(10, &[("b", 100)])];
        assert_eq!(lanes(&own, 2), 210);
        let same = [probe(10, &[("a", 100)]), probe(10, &[("a", 100)])];
        assert_eq!(lanes(&same, 2), 110);
        let beside = [probe(10, &[("a", 100)]), probe(300, &[])];
        assert_eq!(lanes(&beside, 2), 300);
    }

    /// Every row of the table of builds names a unit of a full run, and every build a unit needs
    /// has its seconds.
    #[test]
    fn the_table_of_builds_names_units_of_the_run() {
        let units = units(&full());
        let table = Builds::parse(BUILDS);
        for (id, (_, builds)) in &table.units {
            assert!(units.iter().any(|u| u.id == *id), "{id} is no unit");
            for build in builds {
                assert!(table.seconds.contains_key(build), "{build} has no seconds");
            }
        }
        let rows = BUILDS.lines().filter(|l| l.starts_with("unit\t")).count();
        assert_eq!(rows, table.units.len(), "a unit has two rows");
    }

    #[test]
    fn every_path_under_target_has_a_maker() {
        let mut found = std::collections::BTreeSet::new();
        named_under_target(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        let lists = [BY_BUILD, BY_SEED, BY_READER];
        let makers = |name: &str| {
            lists
                .iter()
                .filter(|l| l.split_whitespace().any(|n| n == name))
                .count()
        };
        let unnamed: Vec<&String> = found.iter().filter(|name| makers(name) != 1).collect();
        assert!(
            unnamed.is_empty(),
            "name the maker of these paths under target/ (ci_shares.rs): {unnamed:?}"
        );
    }

    #[test]
    fn every_job_of_the_complete_list_is_in_exactly_one_share() {
        let builds: Vec<&str> = FULL_RUN
            .lines()
            .filter_map(|l| l.strip_prefix("build step: "))
            .chain(super::super::STREAM_BUILDS)
            .collect();
        let wanted = count(FULL_RUN.lines().filter_map(|l| {
            if l.starts_with("quiet boot: ") {
                return None;
            }
            let (_, name) = l.split_once(": ")?;
            let lint = super::super::LINT_PARTS
                .iter()
                .any(|(_, step)| *step == name);
            (name != "measures" && !lint && !builds.contains(&name)).then_some(name)
        }));
        let all = shares(&full());
        let held = count(
            all.iter()
                .flat_map(|s| &s.units)
                .filter_map(|u| match u.what {
                    What::Command(_) => None,
                    What::Probe => Some(u.id.as_str()),
                    What::Step => u.id.split_once(": ").map(|(_, name)| name),
                }),
        );
        assert_eq!(held, wanted);
        assert!(held.contains_key("timing boots"));
        let commands = count(
            all.iter()
                .flat_map(|s| &s.units)
                .filter(|u| matches!(u.what, What::Command(_)))
                .map(|u| u.id.as_str()),
        );
        assert_eq!(commands, count(COMMANDS.iter().map(|c| c.1)));
    }

    #[test]
    fn the_race_window_has_beside_it_what_it_has_in_the_kernel_group() {
        let all = shares(&full());
        let holding: Vec<Vec<&str>> = all
            .iter()
            .filter(|s| s.units.iter().any(|u| WINDOW.contains(&u.id.as_str())))
            .map(|s| {
                let mut ids: Vec<&str> = s.units.iter().map(|u| u.id.as_str()).collect();
                ids.sort_unstable();
                ids
            })
            .collect();
        assert_eq!(holding, [["smp 4 asid", "smp 4 window"]]);
    }

    #[test]
    fn the_shares_fit_the_plan_and_the_budget_probes_are_alone() {
        let all = shares(&full());
        assert!(all.len() <= MAX_SHARES, "{}", all.len());
        for share in &all {
            let budgets = share.units.iter().filter(|u| u.is_budget()).count();
            assert!(
                budgets == 0 || budgets == share.units.len(),
                "{}",
                share.name
            );
        }
        assert_eq!(matrix(&all).matches("\"share\"").count(), all.len());
    }

    /// Every row of the table names a unit of a full run, once: a renamed probe leaves no stale
    /// row.
    #[test]
    fn the_table_of_times_names_units_of_the_run() {
        let units = units(&full());
        let mut seen: Vec<&str> = Vec::new();
        for (id, _) in rows(TIMES) {
            assert!(units.iter().any(|u| u.id == id), "{id} is no unit");
            assert!(!seen.contains(&id), "{id} twice");
            seen.push(id);
        }
    }

    /// A full run keeps the total of its groups: kernel, eight of guests, the walks, two of the
    /// network and the budgets.
    #[test]
    fn a_run_takes_the_retries_of_its_groups() {
        assert_eq!(retry_limit(&all_areas()), MAX_RETRIES * 13);
        assert_eq!(retry_limit(&["host".to_owned()]), MAX_RETRIES);
    }

    /// Every share reports its second runs in the name of an artifact, and the final job sums
    /// them against the limit of the run.
    #[test]
    fn the_workflow_sums_the_retries_of_the_shares() {
        let workflow = std::fs::read_to_string(crate::root().join(".github/workflows/ci.yml"))
            .expect("the workflow");
        assert!(workflow.contains(
            "name: timing-retries-${{ github.run_attempt }}-${{ matrix.share }}-${{ steps.run.outputs.retries }}"
        ));
        assert!(workflow.contains("LIMIT: ${{ needs.build.outputs.retry_limit }}"));
        assert!(workflow.contains("test \"$total\" -le \"$LIMIT\""));
    }

    #[test]
    fn a_share_of_another_plan_fails() {
        let plan = digest(&shares(&full()));
        assert_eq!(same_plan(&full(), Some(&plan)), Ok(()));
        assert_eq!(same_plan(&full(), None), Ok(()));
        let other = Inputs {
            areas: vec!["host".to_owned()],
            ..Inputs::default()
        };
        assert!(same_plan(&other, Some(&plan)).is_err());
        assert!(same_plan(&full(), Some("")).is_err());
        let workflow = std::fs::read_to_string(crate::root().join(".github/workflows/ci.yml"))
            .expect("the workflow");
        assert!(workflow.contains("CI_PLAN: ${{ needs.build.outputs.plan }}"));
        assert!(workflow.contains("plan: ${{ steps.scope.outputs.plan }}"));
    }

    #[test]
    fn a_unit_with_no_row_takes_the_default() {
        assert_eq!(seconds_of("a new probe"), DEFAULT_SECONDS);
    }

    /// The same inputs give the same shares, in the job `build` and in every job of the matrix.
    #[test]
    fn the_shares_are_the_same_each_time() {
        let ids = |all: Vec<Share>| -> Vec<Vec<String>> {
            all.into_iter()
                .map(|s| s.units.into_iter().map(|u| u.id).collect())
                .collect()
        };
        assert_eq!(ids(shares(&full())), ids(shares(&full())));
    }
}
