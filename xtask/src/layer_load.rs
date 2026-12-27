// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-load [breaks [FEATURE]]`: the layer service under busy programs on two
//! CPUs (stafeto#829). Two busy loops of the shell stood on both CPUs of a t4g.small, the loop of
//! the layer service waited in a call to the data file service whose worker stood at the level of
//! the programs, and init killed the service as silent.
//!
//! The probe boots the image of the try-out with the layered root (`cargo xtask layer-time` has
//! the same image) on QEMU `virt` with two CPUs under MTTCG, with no `-icount`: the tick counts of
//! several CPUs under `-icount` are invalid, and the time of an emulation on a host is its own.
//! Each run is its own control. The script `tools/rc/layer-load` runs two phases of the same steps
//! (a write and a freeze, the end of the layer service, the wait for its new instance), the first
//! on a quiet machine and the second beside three loops of the shell (two loops do not always take
//! both CPUs of the emulation, three do), and tells the phases with markers. The probe compares
//! the phases:
//!
//! - no line of init about a silent service;
//! - the freeze under load is committed before the script ends the layer service, and the layer
//!   it froze is sealed, both within 120 s of the request (the reply of a freeze waits for the seal of the layer, which the budget of the
//!   hasher paces and the load slows by design, so the probe reads the commit);
//! - the time from the end of the layer service to its new instance READY (T) under load is at
//!   most three times that of the control and two seconds;
//! - the mean wait of the build for a call to the data file service (W, from the line `layerd:
//!   build made N calls ... waited X ms`) is at most twice that of the control and a millisecond;
//! - the mean time the worker of the data file service takes to wake after a kick of its request
//!   thread (L, from the lines `datafs: worker wake ...` of the feature `wake-stats`) is at most
//!   twice that of the control and 2 ms;
//! - the wait of a program for a copy up of a file of the lower set (C, from the lines `layer-names:
//!   copy ... sent at` and `ended at`) and the wait of a FREEZE for its commit (F, the same
//!   freeze the check "freeze" reads) under load are each at most what the budget of the worker
//!   of the layer service allows: the wait of the control divided by the share of its budget (0.5
//!   ms of each 10 ms, so 20 times) and one period of the budget (10 ms). The worker stands at the
//!   floor of the services, above every program, and works at the level of the request it serves
//!   (`rt::lend`); once its budget of the period is spent it stands at the level 1, so a copy that
//!   takes the worker longer than the budget goes at the pace of the budget and no slower. A bound
//!   of twice the control and 10 ms, the first reading of the design, is held by a copy that takes
//!   the worker less than the budget of one period, which an emulated CPU does not give: the
//!   control takes 16 to 40 ms of the worker's time, and a loaded run takes 10 times that.
//!
//! The probe also tells how many times the layer service changed the level of its worker and of
//! its hasher in each phase (the lines `layerd: lend changed the level N times so far`, N counted
//! from the start of the instance): the rate is told, and no bound is set on it.
//!
//! `breaks` builds the image with each of the three faults, one boot each, and the probe must fail
//! on the check the fault is for.

use crate::net_try::IMAGE;
use crate::{
    BOOT_PROFILE, ImageProgram, busybox_build, efi, keys, nano_build, probe_ca, probe_kernel, qemu,
    relibc,
};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const DATA_SERIAL: &str = "stafeto-data";
/// The boot, up to the first marker of the script.
const BOOT_WITHIN: Duration = Duration::from_secs(1200);
/// A phase, or the rest of one, between its markers.
const STEP_WITHIN: Duration = Duration::from_secs(600);
/// The new instance of the layer service under load answers its first status.
const READY_WITHIN: Duration = Duration::from_secs(240);
/// A freeze under load: the bound of the decision.
const FREEZE_WITHIN: Duration = Duration::from_secs(120);
/// A copy up under load: the bound of the decision.
const COPY_WITHIN: Duration = Duration::from_secs(120);

/// The bound of a freeze under load, in milliseconds of uptime.
const FREEZE_MAX_MS: u64 = 120_000;
/// The bound of the reply of FREEZE at the commit under load (#839), in milliseconds.
const REPLY_MAX_MS: u64 = 5_000;
/// The seal of the frozen layer under load may take this many times the seal of the quiet phase and
/// `SEAL_MARGIN_MS` more. The quiet seal already runs under the budget of the hasher
/// (`levels::LAYERD_HASHER`, 15 % of CPU 1: the budget caps the hasher in the quiet phase as well),
/// so the quiet time contains the share and dividing it by the share again would count the share
/// twice (47 s of quiet seal would give 315 s). Measured on this Mac: 47.3 and 48.5 s quiet, 20.0 s
/// and 20.0 s under load (the quiet seal is of the layer of the first freeze, the loaded one of the
/// next and smaller). A runner that executes TCG two to three times slower moves both times
/// together, so the bound follows it.
const SEAL_FACTOR: u64 = 2;
/// The margin over the factor, for the variation of a run.
const SEAL_MARGIN_MS: u64 = 30_000;
/// The hard ceiling of the seal: a seal that never ends stops the run here, in bounded time. The job
/// of ci has 60 minutes (`timeout-minutes`); the probe weighs 300 s in `ci.rs` and a run that hits
/// the ceiling fails at 600 s of waiting after the commit.
const SEAL_CEILING: Duration = Duration::from_secs(600);

/// `layer-load sealed` waits this long for the seal once the client asked for it, and then counts
/// the layer as not sealed.
const SEALED_WITHIN: Duration = Duration::from_secs(300);

/// The longest seal of a sound run of `layer-load sealed`, in ms.
const SEAL_LIMIT_MS: u64 = 300_000;

/// The share of CPU 1 the budget of the hasher gives, in parts per million (from the table of levels).
pub fn hasher_share_ppm() -> u64 {
    let b = levels::LAYERD_HASHER.budget();
    b.c_ns * 1_000_000 / b.t_ns
}

/// The bound of the seal of the frozen layer under load, in ms: `SEAL_FACTOR` times the time of the
/// seal in the quiet phase plus the margin, and never over the hard ceiling. A quiet phase with no
/// seal gives the ceiling.
pub fn seal_bound_ms(quiet_seal_ms: Option<u64>) -> u64 {
    let ceiling = SEAL_CEILING.as_millis() as u64;
    match quiet_seal_ms {
        Some(q) => (q.saturating_mul(SEAL_FACTOR) + SEAL_MARGIN_MS).min(ceiling),
        None => ceiling,
    }
}

/// The time of the seal of the frozen layer in a phase: from the first request of its freeze to the
/// line of the seal, in ms.
pub fn seal_ms(phase: &Phase) -> Option<u64> {
    let (_, sent, _, _) = phase.freezes.first()?;
    Some(phase.sealed_ms?.saturating_sub(*sent))
}

/// The bound of the seal for a run, with the quiet time it comes from and the share.
pub fn seal_bound_of(quiet: &Phase) -> (Option<u64>, u64) {
    (seal_ms(quiet), seal_bound_ms(seal_ms(quiet)))
}
/// T: the load phase may take this many times the control and this many milliseconds more.
const T_FACTOR: u64 = 3;
const T_EXTRA_MS: u64 = 2_000;
/// C and F: the control divided by the share of the budget of the worker, and one period of it,
/// in milliseconds, more.
const WAIT_EXTRA_MS: u64 = levels::LAYERD_WORKER.budget().t_ns / 1_000_000;
/// The inverse of the share of the budget of the worker of the layer service (`copy`): 20.
const BUDGET_FACTOR: u64 =
    levels::LAYERD_WORKER.budget().t_ns / levels::LAYERD_WORKER.budget().c_ns;
/// W and L: twice the control and this many microseconds more.
const W_EXTRA_US: u64 = 1_000;
const L_EXTRA_US: u64 = 2_000;
const RATIO: u64 = 2;

/// The machine: QEMU `virt` with 2 GiB under EFI, the 2 CPUs the command has, and the emulation
/// with a thread for each CPU of the guest.
const MACHINE: qemu::Machine = qemu::Machine {
    name: "EFI_2G MTTCG",
    machine: efi::EFI_2G.machine,
    cpu: efi::EFI_2G.cpu,
    memory: efi::EFI_2G.memory,
    accel: "tcg,thread=multi",
};

/// The faults, the package and the feature of each and the checks it may fail (the starts of the
/// messages of those checks; the probe fails on one of them). The worker of the data file service
/// left at the level of the programs is caught by the check of its own wake (L), or earlier by the
/// seal of the frozen layer, which waits for that worker through the hasher and the worker of the
/// layer service; the hasher left at its base below the programs by the check of the build of the
/// new instance (T) or by the same seal; the worker of the layer service left below the programs with no
/// `rt::lend` never commits the FREEZE under load.
pub const BREAKS: [(&str, &str, &[&str]); 5] = [
    (
        "break-datafs-worker-at-programs",
        "datafsd",
        &["L: ", "seal: "],
    ),
    (
        "break-layerd-hasher-below-programs",
        "layerd",
        &["T: ", "seal: "],
    ),
    ("break-layerd-lend-off", "layerd", &["freeze: "]),
    // The reply of FREEZE waits for the seal, as before #839: it comes tens of seconds after the commit.
    ("break-layerd-freeze-waits-seal", "layerd", &["R: "]),
    // The commit holds the lock 2.5 s longer: both bounds of the part with writers fail (`BOTH`).
    (BOTH, "layerd", &["run: ", "hold: "]),
];

/// The break that must fail every check listed for it; the others fail at least one of theirs.
const BOTH: &str = "break-layerd-commit-long";

/// The longest run of refusals a program of the part with writers may meet (half of 2 s is the
/// margin: its window is 6.2 s, `lib/posix-abi/src/data.rs`), and the longest hold of the lock by one
/// commit, in milliseconds (#1355).
const RUN_MAX_MS: u64 = 2_000;
const HOLD_MAX_MS: u64 = 1_000;

/// The count of the refusals of `cause` in the last line `layerd: STARTING answered` of `lines`.
fn refusals(lines: &[String], cause: &str) -> u64 {
    let prefix = format!(" {cause} ");
    lines
        .iter()
        .rev()
        .find(|l| l.contains("layerd: STARTING answered "))
        .and_then(|l| number_after(l, &prefix))
        .unwrap_or(0)
}

/// The part with four writers beside five freezes: the run of refusals a program met and the holds
/// of the lock are within their bounds, and the part met what it is there to measure.
pub fn writers_beside(lines: &[String]) -> Vec<String> {
    let mut bad = Vec::new();
    let at = |mark: &str| lines.iter().position(|l| l.contains(mark));
    let (Some(begin), Some(end)) = (
        at("layer-load: writers begin"),
        at("layer-load: writers end"),
    ) else {
        return vec!["writers: the part with writers did not run".to_owned()];
    };
    let part = &lines[begin..end.max(begin)];
    if let Some(l) = part.iter().find(|l| {
        l.contains("layer-load: write ") && l.contains("FAILED")
            || l.contains("freeze beside the writers FAILED")
    }) {
        bad.push(format!("writers: {l}"));
    }
    for cause in ["lock", "order"] {
        if refusals(&lines[..end], cause) == refusals(&lines[..begin], cause) {
            bad.push(format!(
                "writers: no program was refused for the {cause} beside the freezes, so the part measured nothing"
            ));
        }
    }
    if !lines
        .iter()
        .any(|l| l.contains("probe-waits: a run of refusals"))
    {
        bad.push("writers: the probe of the waits printed no run".to_owned());
    }
    let run = part
        .iter()
        .filter_map(|l| number_after(l, "probe-waits: a run of refusals of "))
        .max()
        .unwrap_or(0);
    if run > RUN_MAX_MS {
        bad.push(format!(
            "run: a program was refused for {run} ms without a break, {RUN_MAX_MS} ms are the bound"
        ));
    }
    let hold = lines
        .iter()
        .filter_map(|l| number_after(l, " held the lock "))
        .max()
        .unwrap_or(0)
        / 1000;
    if hold > HOLD_MAX_MS {
        bad.push(format!(
            "hold: a commit held the lock {hold} ms, {HOLD_MAX_MS} ms are the bound"
        ));
    }
    bad
}

/// What one phase of the script did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Phase {
    /// Each freeze: its name and the instants the last request was sent, the layer service made the
    /// commit and the freeze ended (after the seal of the layer), in ms of uptime.
    pub freezes: Vec<(String, u64, u64, Option<u64>)>,
    /// The instant the first layer was sealed after the commit of the freeze, in ms of uptime.
    pub sealed_ms: Option<u64>,
    /// The instant FREEZE answered (the commit, #839), in ms of uptime.
    pub replied_ms: Option<u64>,
    /// The instant the script ended the layer service, in ms of uptime.
    pub die_ms: Option<u64>,
    /// The end of the layer service sent to the new instance READY with its layers sealed, in ms.
    pub restart_ms: Option<u64>,
    /// The calls of the build of the new instance to the data file service and the ms it waited.
    pub calls: Option<(u64, u64)>,
    /// The wake-ups of the worker the phase counted and their sum in microseconds.
    pub wakes: Option<(u64, u64)>,
    /// The copy up of a file of the lower set the script waited for: the instants the request was
    /// sent and the copy was made, in ms of uptime.
    pub copy: Option<(u64, u64)>,
    /// The changes of the level of the worker and of the hasher the layer service counted in the
    /// phase, and the span of the phase in ms (from the first request to the new instance READY).
    pub level_changes: Option<(u64, u64)>,
}

impl Phase {
    /// The mean wait for a call, in microseconds.
    pub fn wait_us(&self) -> Option<u64> {
        self.calls.map(|(n, ms)| ms * 1000 / n.max(1))
    }

    /// How long the program waited for the copy up, in ms.
    pub fn copy_ms(&self) -> Option<u64> {
        self.copy.map(|(sent, ended)| ended.saturating_sub(sent))
    }

    /// How long the FREEZE waited for its commit, in ms.
    pub fn freeze_ms(&self) -> Option<u64> {
        self.freezes
            .first()
            .map(|(_, sent, committed, _)| committed.saturating_sub(*sent))
    }

    /// The changes of level in a second of the phase, in hundredths.
    pub fn level_changes_per_second_x100(&self) -> Option<u64> {
        self.level_changes
            .map(|(n, span)| n * 100_000 / span.max(1))
    }

    /// The mean wake of the worker, in tenths of a microsecond.
    pub fn wake_tenths_us(&self) -> Option<u64> {
        self.wakes.map(|(n, us)| us * 10 / n.max(1))
    }
}

fn number_after(line: &str, prefix: &str) -> Option<u64> {
    let rest = line.split(prefix).nth(1)?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// The lines between the markers `layer-load: <phase> begin` and `end`, and the last count of the
/// wake-ups of the worker before each of them (cumulative since the start of the service).
/// A phase: its lines, and the counts of the wake-ups before its begin and before its end.
type Sliced<'a> = (&'a [String], [(u64, u64); 2]);

fn slice<'a>(lines: &'a [String], phase: &str) -> Result<Sliced<'a>, String> {
    let at = |text: String| lines.iter().position(|l| l.contains(&text));
    let begin = at(format!("layer-load: {phase} begin"))
        .ok_or_else(|| format!("no marker of the begin of the phase {phase}"))?;
    let end = at(format!("layer-load: {phase} end"))
        .ok_or_else(|| format!("no marker of the end of the phase {phase}"))?;
    if end < begin {
        return Err(format!("the phase {phase} ends before it begins"));
    }
    let count = |upto: usize| {
        lines[..upto]
            .iter()
            .rev()
            .find(|l| l.contains("datafs: worker wake mean "))
            .and_then(|l| Some((number_after(l, " over ")?, number_after(l, ", sum ")?)))
            .unwrap_or((0, 0))
    };
    Ok((&lines[begin..end], [count(begin), count(end)]))
}

/// Where the lines of the phase `name` begin.
fn own_start(lines: &[String], name: &str) -> usize {
    let marker = format!("layer-load: {name} begin");
    lines.iter().position(|l| l.contains(&marker)).unwrap_or(0)
}

/// What the phase did, from the console.
pub fn phase(lines: &[String], name: &str) -> Result<Phase, String> {
    let (own, [before, after]) = slice(lines, name)?;
    let mut out = Phase::default();
    let series = format!("layer-names: freeze {name}-1 ");
    let at = |what: &str, last: bool| {
        let mut found = own
            .iter()
            .filter(|l| l.starts_with(&format!("{series}{what} at ")))
            .filter_map(|l| number_after(l, &format!(" {what} at ")));
        if last {
            found.next_back()
        } else {
            found.next()
        }
    };
    // The first request is the one the phase waits for: the script sends it again when the
    // layer service answers BUSY or loses its session.
    let sent = at("sent", false)
        .ok_or_else(|| format!("the freeze {name}-1 has no line of its request"))?;
    // The commit of the freeze is the first line of a commit after its first request.
    let committed = own
        .iter()
        .filter(|l| l.contains("layerd: commit Freeze held the lock "))
        .filter_map(|l| number_after(l, ", at "))
        .find(|t| *t >= sent)
        .ok_or_else(|| format!("the freeze {name}-1 was never committed"))?;
    out.freezes
        .push((format!("{name}-1"), sent, committed, at("ended", true)));
    out.replied_ms = at("replied", false);
    out.sealed_ms = own
        .iter()
        .filter(|l| l.starts_with("layerd: layer ") && l.contains(" sealed at "))
        .filter_map(|l| number_after(l, " sealed at "))
        .find(|t| *t >= committed);
    let die = own
        .iter()
        .find(|l| l.starts_with("layer-names: die sent at "))
        .and_then(|l| number_after(l, " sent at "));
    let ready = own
        .iter()
        .rev()
        .find(|l| l.contains("layerd: index of ") && l.contains(", READY at "))
        .and_then(|l| number_after(l, ", READY at "));
    out.die_ms = die;
    out.restart_ms = die.zip(ready).map(|(d, r)| r.saturating_sub(d));
    out.calls = own
        .iter()
        .rev()
        .find(|l| l.contains("layerd: build made "))
        .and_then(|l| {
            Some((
                number_after(l, "layerd: build made ")?,
                number_after(l, " waited ")?,
            ))
        });
    out.wakes =
        (after.0 > before.0).then(|| (after.0 - before.0, after.1.saturating_sub(before.1)));
    let copy_series = format!("layer-names: copy /etc/lend-{name} ");
    let copy_at = |what: &str| {
        own.iter()
            .find(|l| l.starts_with(&format!("{copy_series}{what} at ")))
            .and_then(|l| number_after(l, &format!(" {what} at ")))
    };
    out.copy = copy_at("sent").zip(copy_at("ended"));
    // The changes of level the instance counted: the count is that of the instance, so it starts
    // again at the new instance (the line `die sent`).
    let mut seen = 0;
    for l in lines[..own_start(lines, name)].iter().rev() {
        if l.starts_with("layer-names: die sent at ") {
            break;
        }
        if l.starts_with("layerd: lend changed the level ")
            && let Some(n) = number_after(l, "changed the level ")
        {
            seen = n;
            break;
        }
    }
    let mut total = 0;
    for l in own.iter() {
        if l.starts_with("layer-names: die sent at ") {
            seen = 0;
        } else if l.starts_with("layerd: lend changed the level ")
            && let Some(n) = number_after(l, "changed the level ")
        {
            total += n.saturating_sub(seen);
            seen = n;
        }
    }
    let first = copy_at("sent").unwrap_or(sent).min(sent);
    out.level_changes = Some((total, ready.map_or(1, |r| r.saturating_sub(first))));
    Ok(out)
}

/// The judgement of a run: every check that failed, each message starting with the letter of its
/// check. The checks of time ratios carry `TIMING_MARK`: the pace of the host decides them.
pub fn judge(lines: &[String], quiet: &Phase, load: &Phase) -> Vec<String> {
    let mut bad = Vec::new();
    if let Some(l) = lines
        .iter()
        .find(|l| l.contains("silent service") || l.contains("went silent"))
    {
        bad.push(format!("silent: init found a service silent: {l}"));
    }
    for (name, sent, committed, _) in &load.freezes {
        if committed.saturating_sub(*sent) > FREEZE_MAX_MS {
            bad.push(format!(
                "freeze: {name} was committed {} ms after the request under load, {FREEZE_MAX_MS} ms are the bound",
                committed.saturating_sub(*sent)
            ));
        }
    }
    // FREEZE answers at the commit: the reply is not held for the seal.
    for (name, sent, _, _) in &load.freezes {
        match load.replied_ms {
            Some(replied) if replied.saturating_sub(*sent) <= REPLY_MAX_MS => {}
            Some(replied) => bad.push(format!(
                "R: the freeze {name} was answered {} ms after the request under load (at the commit), {REPLY_MAX_MS} ms are the bound",
                replied.saturating_sub(*sent)
            )),
            None => bad.push(format!("R: the freeze {name} has no line of its reply")),
        }
    }
    // The seal of the layer ends with a write of COMPOSITION of the worker thread, which stands
    // below the programs unless the service raises it for the write.
    let (quiet_seal, seal_max) = seal_bound_of(quiet);
    for (name, sent, _, _) in &load.freezes {
        match load.sealed_ms {
            Some(sealed) if sealed.saturating_sub(*sent) <= seal_max => {}
            Some(sealed) => bad.push(format!(
                "seal: the layer of {name} was sealed {} ms after the request under load, {seal_max} ms are the bound (the quiet seal took {} ms)",
                sealed.saturating_sub(*sent),
                quiet_seal.unwrap_or(0)
            )),
            None => bad.push(format!(
                "seal: the layer of {name} was not sealed in the loaded phase"
            )),
        }
    }
    // The script ends the layer service 10 s after the request (after the wait for the seal): a freeze that the worker has not
    // taken by then waits for the new instance.
    if let (Some(die), Some((name, _, committed, _))) = (load.die_ms, load.freezes.first())
        && *committed > die
    {
        bad.push(format!(
            "freeze: {name} was not committed in the 10 s before the layer service was ended (it was committed {} ms after)",
            committed - die
        ));
    }
    let timing = crate::ci::TIMING_MARK;
    // C and F: the program that waits for a copy and the FREEZE that waits for its commit wait no
    // longer than the pace of the budget of the worker gives: the wait on a quiet machine divided
    // by the share of the budget, and one period.
    for (letter, what, q, l) in [
        ("C", "copy up", quiet.copy_ms(), load.copy_ms()),
        ("F", "FREEZE commit", quiet.freeze_ms(), load.freeze_ms()),
    ] {
        match (q, l) {
            (Some(q), Some(l)) if l > BUDGET_FACTOR * q + WAIT_EXTRA_MS => bad.push(format!(
                "{letter}: {timing}the {what} took {l} ms under load, {q} ms on a quiet machine (the bound is {BUDGET_FACTOR} times and {WAIT_EXTRA_MS} ms)"
            )),
            (Some(_), Some(_)) => {}
            _ => bad.push(format!(
                "{letter}: the {what} has no line of its request and its end in a phase"
            )),
        }
    }
    match (quiet.restart_ms, load.restart_ms) {
        (Some(t0), Some(t1)) if t1 > T_FACTOR * t0 + T_EXTRA_MS => bad.push(format!(
            "T: {timing}the new instance was ready {t1} ms after the end of the old one under load, {t0} ms on a quiet machine (the bound is {T_FACTOR} times and {T_EXTRA_MS} ms)"
        )),
        (Some(_), Some(_)) => {}
        _ => bad.push("T: the end of the layer service and its new instance have no lines".to_owned()),
    }
    match (quiet.wait_us(), load.wait_us()) {
        (Some(w0), Some(w1)) if w1 > RATIO * w0 + W_EXTRA_US => bad.push(format!(
            "W: {timing}the build waited {w1} us for a call under load, {w0} us on a quiet machine (the bound is {RATIO} times and {W_EXTRA_US} us)"
        )),
        (Some(_), Some(_)) => {}
        _ => bad.push("W: the build of the new instance has no line of its calls".to_owned()),
    }
    match (quiet.wake_tenths_us(), load.wake_tenths_us()) {
        (Some(l0), Some(l1)) if l1 > RATIO * l0 + L_EXTRA_US * 10 => bad.push(format!(
            "L: {timing}the worker of the data file service woke {}.{} us after a kick under load, {}.{} us on a quiet machine (the bound is {RATIO} times and {L_EXTRA_US} us)",
            l1 / 10,
            l1 % 10,
            l0 / 10,
            l0 % 10
        )),
        (Some(_), Some(_)) => {}
        _ => bad.push("L: the data file service has no count of the wake-ups of its worker in a phase".to_owned()),
    }
    if let Some(l) = lines.iter().find(|l| {
        l.starts_with("layer-names: ")
                && (l.contains("FAILED") || l.contains("refused"))
                // The poll of the new instance meets STARTING, and a FREEZE meets BUSY while the
                // layer service commits its counter; the script asks again.
                && !l.contains("status FAILED: the reply")
                && !l.contains("status FAILED: the layers stay unsealed")
                && !l.contains("refused with 1302")
                // The freeze of the loaded phase loses its session when the script ends the
                // service.
                && !l.contains("freeze FAILED: no answer")
    }) {
        bad.push(format!("series: a series failed: {l}"));
    }
    bad
}

/// The programs of the image: the try-out on QEMU with the layered root and the layer service and
/// data file service of the probe (`wake-stats`, and the fault `fault` in the package it names).
pub fn programs(fault: Option<(&'static str, &'static str)>) -> Vec<ImageProgram> {
    let mut programs = crate::aws_qemu_program_list(true, true);
    programs.retain(|p| p.0 != "layer-time");
    for p in programs.iter_mut() {
        let mut features: Vec<&'static str> = p.3.to_vec();
        // The measurement image has `wake-stats` already.
        if p.1 == "layerd" {
            // The cost of one change of the level, which the run tells (`probe-lend`).
            features.push("probe-lend");
            // The longest run of refusals a program met (`probe-waits`, #1355).
            features.push("probe-waits");
        }
        if let Some((package, feature)) = fault
            && p.1 == package
        {
            features.push(feature);
        }
        p.3 = Box::leak(features.into_boxed_slice());
    }
    programs
}

/// The programs of the plain run, for the check of the stacks of every list of programs.
#[cfg(test)]
pub fn plain_programs() -> Vec<ImageProgram> {
    programs(None)
}

/// One boot builds its image and its disk while it holds this: every run writes the image of the
/// try-out under the one name its files are listed by.
static BUILDING: Mutex<()> = Mutex::new(());

/// The boot of the probe with `fault` (None: the sound services): the lines of the console.
/// `fault` is the package and the feature of the fault.
fn boot(fault: Option<(&'static str, &'static str)>) -> Result<(Vec<String>, u64), String> {
    boot_of(fault, false)
}

/// `boot`; with `sealed` the script of the wait for a seal on one CPU.
fn boot_of(
    fault: Option<(&'static str, &'static str)>,
    sealed: bool,
) -> Result<(Vec<String>, u64), String> {
    let tag = fault.map_or("sound", |f| f.1);
    let dir = crate::target_dir().join(format!("layer-load-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = probe_kernel(&programs(fault))?;
    probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    let roots = crate::pkg_probe::roots_path();
    let roots_text = roots.display().to_string();
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = crate::target_dir().join(format!("efi-disk-layer-load-{tag}.raw"));
    {
        let _building = BUILDING.lock().unwrap_or_else(PoisonError::into_inner);
        let image = crate::write_boot_image_files(
            IMAGE,
            &programs(fault),
            BOOT_PROFILE,
            &[("STAFETO_PKG_ROOTS", &roots_text)],
            if sealed {
                crate::rootfs::layer_sealed_files()
            } else {
                crate::rootfs::layer_load_files()
            },
        )?;
        let artifacts = crate::Artifacts {
            boot_image: image,
            ..kernel.clone()
        };
        efi::make_disk(&loader, &artifacts, &esp)?;
    }
    let volume = dir.join("data-volume.raw");
    let make = if sealed {
        crate::data_image::make_layer_sealed_volume
    } else {
        crate::data_image::make_layer_steps_volume
    };
    make(&volume, crate::data_image::DEFAULT_SIZE)?;
    let mut cmd = efi::command(
        &MACHINE,
        &firmware,
        &esp,
        true,
        &format!("layer-load-{tag}"),
    )?;
    cmd.arg("-drive").arg(format!(
        "file={},if=none,format=raw,id=data,cache=writeback,werror=report,rerror=report",
        volume.display()
    ));
    cmd.args([
        "-device",
        &format!("nvme,serial={DATA_SERIAL},bus=pcie.0,addr=0x4,drive=data"),
    ]);
    cmd.args(qemu::net(&[]));
    if sealed {
        // The last `-smp` counts: the case of #1253 is one CPU.
        cmd.args(["-smp", "1"]);
    }
    let began = Instant::now();
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let stages = (|| -> Result<(), String> {
        let wait = |run: &mut qemu::Run, text: &str, within: Duration| {
            run.expect_line(text, |l| l.contains(text), within)
                .map(drop)
        };
        if sealed {
            wait(&mut run, "layer-names: sealed 2 sent at ", BOOT_WITHIN)?;
            // A seal that does not come is a result of the measurement, told from the lines.
            return match wait(&mut run, "layer-load: sealed done", SEALED_WITHIN) {
                Err(e) if !e.starts_with("timed out") => Err(e),
                _ => Ok(()),
            };
        }
        wait(&mut run, "layer-load: quiet begin", BOOT_WITHIN)?;
        wait(&mut run, "layer-load: quiet end", STEP_WITHIN)?;
        wait(&mut run, "layer-load: load begin", STEP_WITHIN)?;
        wait(&mut run, "layer-names: freeze load-1 sent at ", STEP_WITHIN)?;
        wait(
            &mut run,
            "layerd: commit Freeze held the lock ",
            FREEZE_WITHIN,
        )
        .map_err(|e| {
            format!(
                "freeze: the freeze load-1 was not committed within {} s: {e}",
                FREEZE_WITHIN.as_secs()
            )
        })?;
        run.expect_line(
            "the seal of the frozen layer",
            |l| l.starts_with("layerd: layer ") && l.contains(" sealed at "),
            SEAL_CEILING,
        )
        .map_err(|e| {
            format!(
                "seal: the layer of load-1 was not sealed within {} s of its commit: {e}",
                SEAL_CEILING.as_secs()
            )
        })?;
        // The new instance of the layer service answers STARTING until its build ends: the script
        // asks every second, and a service that never gets there stops the run here. Then a program
        // writes a file of the lower set for the first time and waits for its copy up under load.
        wait(&mut run, "layer-names: copy /etc/lend-load sent at ", READY_WITHIN).map_err(|e| {
            format!(
                "T: {}the new instance of the layer service was not ready within {} s under load: {e}",
                crate::ci::TIMING_MARK,
                READY_WITHIN.as_secs()
            )
        })?;
        run.expect_line(
            "the copy up of the loaded phase",
            |l| l.starts_with("layer-names: copy /etc/lend-load ended at "),
            COPY_WITHIN,
        )
        .map_err(|e| {
            format!(
                "C: {}the copy up of the loaded phase was not made within {} s: {e}",
                crate::ci::TIMING_MARK,
                COPY_WITHIN.as_secs()
            )
        })?;
        wait(&mut run, "layer-load: load end", STEP_WITHIN)?;
        wait(&mut run, "layer-load: done", STEP_WITHIN)
    })();
    let output = run.stop();
    crate::symbolize::backtrace(&output.lines, &kernel.elf);
    // The whole console stays for the reading of a failed run.
    let _ = std::fs::write(dir.join("console.log"), output.lines.join("\n"));
    stages?;
    Ok((output.lines, began.elapsed().as_secs()))
}

/// The line of the numbers of a run.
fn numbers(quiet: &Phase, load: &Phase) -> String {
    let tenths = |t: Option<u64>| t.map_or("none".to_owned(), |t| format!("{}.{}", t / 10, t % 10));
    let ms = |t: Option<u64>| t.map_or("none".to_owned(), |t| t.to_string());
    let us = |t: Option<u64>| t.map_or("none".to_owned(), |t| t.to_string());
    let freezes = |p: &Phase| {
        p.freezes
            .iter()
            .map(|(_, s, c, _)| c.saturating_sub(*s).to_string())
            .collect::<Vec<_>>()
            .join("/")
    };
    let per_second =
        |t: Option<u64>| t.map_or("none".to_owned(), |t| format!("{}.{:02}", t / 100, t % 100));
    let (_, bound) = seal_bound_of(quiet);
    format!(
        "seal {} ms quiet, {} ms under load, bound {} ms ({} times the quiet seal plus {} ms, ceiling {} ms, the hasher has {} ppm of CPU 1), T {} ms to {} ms, W {} us to {} us per call, L {} us to {} us, freezes {} ms to {} ms, copies {} ms to {} ms, level changes {} to {} per second (quiet to load)",
        ms(seal_ms(quiet)),
        ms(seal_ms(load)),
        bound,
        SEAL_FACTOR,
        SEAL_MARGIN_MS,
        SEAL_CEILING.as_millis(),
        hasher_share_ppm(),
        ms(quiet.restart_ms),
        ms(load.restart_ms),
        us(quiet.wait_us()),
        us(load.wait_us()),
        tenths(quiet.wake_tenths_us()),
        tenths(load.wake_tenths_us()),
        freezes(quiet),
        freezes(load),
        ms(quiet.copy_ms()),
        ms(load.copy_ms()),
        per_second(quiet.level_changes_per_second_x100()),
        per_second(load.level_changes_per_second_x100())
    )
}

/// The cost of one change of the level of each thread, from the lines `layerd: lend cost of ...`
/// of the first instance (`probe-lend`): the median and the 99th percentile in nanoseconds.
pub fn lend_cost(lines: &[String]) -> String {
    let mut told = Vec::new();
    for what in ["the loop", "the worker", "the hasher", "the data thread"] {
        let prefix = format!("layerd: lend cost of {what}: ");
        if let Some(l) = lines.iter().find(|l| l.starts_with(&prefix))
            && let (Some(p50), Some(p99)) = (number_after(l, " p50 "), number_after(l, " p99 "))
        {
            told.push(format!(
                "{} {p50}/{p99} ns",
                what.trim_start_matches("the ")
            ));
        }
    }
    if told.is_empty() {
        "no line of the cost of a change of level".to_owned()
    } else {
        format!("one change of level (p50/p99): {}", told.join(", "))
    }
}

/// One boot and its judgement: the problems found, with the numbers.
fn run(fault: Option<(&'static str, &'static str)>) -> Result<(Vec<String>, String, u64), String> {
    let (lines, seconds) = boot(fault)?;
    let quiet = phase(&lines, "quiet")?;
    let load = phase(&lines, "load")?;
    let mut bad = judge(&lines, &quiet, &load);
    bad.extend(writers_beside(&lines));
    Ok((
        bad,
        format!("{}, {}", numbers(&quiet, &load), lend_cost(&lines)),
        seconds,
    ))
}

pub fn probe() -> Result<(), String> {
    let (bad, numbers, seconds) = run(None)?;
    if !bad.is_empty() {
        return Err(format!("layer-load: {} ({numbers})", bad.join("; ")));
    }
    println!(
        "layer-load on {}: no silent service, the freeze under load was committed, {numbers}, in {seconds} s: ok",
        MACHINE.name
    );
    Ok(())
}

/// Whether a finding or an error of the run is one of the checks the fault is for. A seal of the
/// frozen layer that does not end within its bound while the load runs (`seal: `) is the effect of
/// a hasher below the programs and of a worker of the data file service at their level; the
/// unbroken probe fails on the same line. A boot that stops, a build that fails and every wait for
/// another marker end with a message that starts with none of these words.
fn caught_by(check: &[&str], message: &str) -> bool {
    check.iter().any(|c| message.starts_with(c))
}

/// Each fault (or the one named), one boot each: the probe must fail on its check.
pub fn breaks(only: Option<&str>) -> Result<(), String> {
    for (feature, package, check) in BREAKS {
        if only.is_some_and(|o| o != feature && feature.strip_prefix("break-") != Some(o)) {
            continue;
        }
        let failed = match run(Some((package, feature))) {
            Ok((bad, numbers, seconds)) => {
                if bad.is_empty() {
                    return Err(format!(
                        "layer-load breaks: {feature} did not fail the probe ({numbers})"
                    ));
                }
                (bad, numbers, seconds)
            }
            // A freeze that hangs ends the boot at its stage: the error is the check's message.
            Err(e) if caught_by(check, &e) => (vec![e], "the boot stopped".to_owned(), 0),
            Err(e) => return Err(format!("layer-load breaks: {feature}: {e}")),
        };
        let found = |c: &&str| failed.0.iter().any(|b| b.starts_with(c));
        let caught = if feature == BOTH {
            check.iter().all(found)
        } else {
            check.iter().any(found)
        };
        if !caught {
            return Err(format!(
                "layer-load breaks: {feature} did not fail the check {check:?}: {:?} ({})",
                failed.0, failed.1
            ));
        }
        println!(
            "layer-load breaks: {feature} is caught: {} ({}, in {} s)",
            failed.0.join("; "),
            failed.1,
            failed.2
        );
    }
    Ok(())
}

/// What the console of `layer-load sealed` says.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sealed {
    /// From the reply of FREEZE to the seal, in ms; None with no seal.
    pub seal_ms: Option<u64>,
    /// The writes a program was answered EIO.
    pub io_errors: u64,
    /// The writes and calls a program was answered ENOSPC.
    pub no_space: u64,
    /// The longest window a program spent on refusals, as the service told it (`probe-waits`;
    /// runs from 1 s): from the first request of a run to its last refusal, in ms.
    pub longest_run_ms: u64,
}

pub fn read_sealed(lines: &[String]) -> Sealed {
    let at = |series: &str, what: &str| {
        lines
            .iter()
            .filter(|l| l.starts_with(&format!("layer-names: {series} {what} at ")))
            .filter_map(|l| number_after(l, &format!(" {what} at ")))
            .next_back()
    };
    let sealed = lines
        .iter()
        .any(|l| l.contains("layer-names: sealed ok number=2 "));
    let count = |what: &str| {
        lines
            .iter()
            .map(|l| l.matches(what).count() as u64)
            .sum::<u64>()
    };
    Sealed {
        seal_ms: match (
            at("freeze sealed-1", "replied"),
            at("sealed 2", "ended"),
            sealed,
        ) {
            (Some(replied), Some(ended), true) => Some(ended.saturating_sub(replied)),
            _ => None,
        },
        io_errors: count("I/O error"),
        no_space: count("No space left"),
        longest_run_ms: lines
            .iter()
            .filter_map(|l| number_after(l, "ms in all), window "))
            .max()
            .unwrap_or(0),
    }
}

/// The longest run of refusals a sound run has: half of the window of 6.2 s of a program.
const RUN_LIMIT_MS: u64 = 3_000;

impl Sealed {
    /// What a sound run may not show, each in its own words.
    pub fn failures(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.no_space != 0 {
            out.push(format!(
                "sealed: the volume ran out of room ({} times)",
                self.no_space
            ));
        }
        if self.io_errors != 0 {
            out.push(format!(
                "sealed: a program got an I/O error ({} times)",
                self.io_errors
            ));
        }
        if self.longest_run_ms > RUN_LIMIT_MS {
            out.push(format!(
                "sealed: a run of refusals of {} ms is over {RUN_LIMIT_MS} ms",
                self.longest_run_ms
            ));
        }
        match self.seal_ms {
            None => out.push(format!(
                "sealed: the layer was not sealed within {} s",
                SEALED_WITHIN.as_secs()
            )),
            Some(ms) if ms > SEAL_LIMIT_MS => out.push(format!(
                "sealed: the seal took {ms} ms, over {SEAL_LIMIT_MS} ms"
            )),
            Some(_) => {}
        }
        out
    }
}

/// `layer-load sealed [FEATURE]`: no check of ci. One CPU, twelve programs that write and a client
/// that waits for the seal of a layer: the time from the reply of FREEZE to the seal is told, and
/// the run fails on an error a program got, a run of refusals over `RUN_LIMIT_MS` or a seal over
/// `SEAL_LIMIT_MS`. FEATURE is a feature of `layerd` (`break-layerd-sealed-unlent`,
/// `break-layerd-beat-drops-lend`).
fn sealed_wait(feature: Option<&str>) -> Result<(), String> {
    let fault = feature.map(|f| ("layerd", &*Box::leak(f.to_owned().into_boxed_str())));
    let (lines, seconds) = boot_of(fault, true)?;
    let read = read_sealed(&lines);
    let tag = feature.unwrap_or("sound");
    println!(
        "layer-load sealed ({tag}) on 1 CPU: {}, longest run of refusals {} ms, {} I/O errors, {} times no space, in {seconds} s",
        read.seal_ms.map_or("not sealed".to_owned(), |ms| format!(
            "sealed {ms} ms after the reply of FREEZE"
        )),
        read.longest_run_ms,
        read.io_errors,
        read.no_space
    );
    match read.failures() {
        failures if failures.is_empty() => Ok(()),
        failures => Err(format!(
            "layer-load sealed ({tag}): {}",
            failures.join("; ")
        )),
    }
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("sealed") if args.len() <= 2 => sealed_wait(args.get(1).map(String::as_str)),
        None => probe(),
        Some("breaks") if args.len() <= 2 => breaks(args.get(1).map(String::as_str)),
        Some(other) => Err(format!(
            "layer-load [breaks [FEATURE] | sealed [FEATURE]]: unknown argument {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `layer-load sealed`: what the console says, and what fails a run.
    #[test]
    fn the_measure_of_the_sealed_wait_names_each_failure() {
        let run = |run_ms: u64, extra: &[&str]| {
            let mut lines = vec![
                "layer-names: freeze sealed-1 replied at 100 ms of uptime".to_owned(),
                format!(
                    "layerd: probe-waits: a run of refusals of 1 ms (late 0 ms, 1 ms in all), window {run_ms} ms, accepted 1 ms"
                ),
                "layer-names: sealed ok number=2 root=a chain=b".to_owned(),
                "layer-names: sealed 2 ended at 40100 ms of uptime, 0 STARTING answers".to_owned(),
            ];
            lines.extend(extra.iter().map(|l| (*l).to_owned()));
            read_sealed(&lines)
        };
        assert_eq!(run(3_000, &[]).failures(), Vec::<String>::new());
        assert_eq!(run(3_000, &[]).seal_ms, Some(40_000));
        let bad = run(
            3_001,
            &[
                "w: can't create /c5/w1: I/O errorw: can't create /c5/w2: I/O error",
                "mv: No space left on device",
            ],
        );
        assert_eq!(
            bad.failures(),
            [
                "sealed: the volume ran out of room (1 times)",
                "sealed: a program got an I/O error (2 times)",
                "sealed: a run of refusals of 3001 ms is over 3000 ms",
            ]
        );
        assert_eq!(
            read_sealed(&[]).failures(),
            ["sealed: the layer was not sealed within 300 s"]
        );
    }

    /// The part with writers: the lines of a sound run, and what each bound and each missing
    /// piece says.
    #[test]
    fn the_part_with_writers_holds_its_bounds_and_needs_its_refusals() {
        let part = |run: u64, hold_us: u64, lock: u64| {
            [
                "layerd: STARTING answered 2: build 2 (2 episodes, longest 0 ms)".to_owned(),
                "layer-load: writers begin".to_owned(),
                format!("layerd: commit Freeze held the lock {hold_us} us, waited 1 us for the thread, at 9 ms of uptime"),
                format!("layerd: probe-waits: a run of refusals of {run} ms (late 0 ms, {run} ms in all), session 8: 1 for an order, 5 for the lock, 0 others, at 9 ms"),
                format!("layerd: STARTING answered 9: build 2 (2 episodes, longest 0 ms) lock {lock} (1 episodes, longest 9 ms) order 1 (1 episodes, longest 9 ms)"),
                "layer-load: writers end".to_owned(),
            ]
            .to_vec()
        };
        assert_eq!(
            writers_beside(&part(2_000, 1_000_999, 5)),
            Vec::<String>::new()
        );
        let bad = writers_beside(&part(2_001, 1_001_000, 5));
        assert!(bad.iter().any(|b| b.starts_with("run: ")), "{bad:?}");
        assert!(bad.iter().any(|b| b.starts_with("hold: ")), "{bad:?}");
        let bad = writers_beside(&part(5, 5, 0));
        assert!(bad[0].contains("refused for the lock"), "{bad:?}");
        assert!(writers_beside(&[])[0].contains("did not run"));
    }

    #[test]
    fn a_seal_that_never_ends_catches_the_hasher_fault_and_an_unrelated_error_catches_none() {
        let hasher = BREAKS
            .iter()
            .find(|b| b.0 == "break-layerd-hasher-below-programs")
            .unwrap()
            .2;
        let seal = "seal: the layer of load-1 was not sealed within 600 s of its commit: timed out";
        assert!(caught_by(hasher, seal));
        assert!(caught_by(
            hasher,
            "T: TIMING: the new instance was ready late"
        ));
        for e in [
            "layer-load: quiet begin: timed out waiting for the line",
            "freeze: the freeze load-1 was not committed within 120 s: timed out",
            "C: TIMING: the copy up of the loaded phase was not made within 120 s",
            "the output ended before layer-load: quiet begin",
            "build failed: the seal is not here",
        ] {
            assert!(!caught_by(hasher, e), "{e}");
        }
        // The fault of the worker of the layer service is caught by its freeze alone.
        let lend = BREAKS
            .iter()
            .find(|b| b.0 == "break-layerd-lend-off")
            .unwrap()
            .2;
        assert!(!caught_by(lend, seal));
    }

    fn lines(quiet: (u64, u64, u64, u64), load: (u64, u64, u64, u64)) -> Vec<String> {
        // (restart ms, calls, waited ms, wake mean x10)
        let mut v =
            vec!["datafs: worker wake mean 40 us max 300 us over 100, sum 4000 us".to_owned()];
        let mut sum = 4000;
        let mut n = 100;
        for (name, (t, calls, waited, wake)) in [("quiet", quiet), ("load", load)] {
            v.push(format!("layer-load: {name} begin"));
            v.push(format!(
                "layer-names: copy /etc/lend-{name} sent at 900 ms of uptime"
            ));
            v.push(format!(
                "layer-names: copy /etc/lend-{name} ended at 905 ms of uptime, 0 STARTING answers"
            ));
            v.push(format!(
                "layer-names: freeze {name}-1 sent at 1000 ms of uptime"
            ));
            v.push(
                "layerd: commit Freeze held the lock 900 us, waited 12 us for the thread, at 1100 ms of uptime"
                    .to_owned(),
            );
            v.push(format!(
                "layer-names: freeze {name}-1 replied at 1100 ms of uptime"
            ));
            v.push("layerd: layer 02 sealed at 1300 ms of uptime".to_owned());
            v.push(format!(
                "layer-names: freeze {name}-1 ended at 1500 ms of uptime, 0 STARTING answers"
            ));
            v.push("layer-names: die sent at 10000 ms of uptime".to_owned());
            v.push(format!(
                "layerd: index of 8216 names and 2005 deletions built in 575 ms, 1369 steps, 22 overruns, READY at {} ms of uptime",
                10000 + t
            ));
            v.push(format!(
                "layerd: build made {calls} calls to the data file service and waited {waited} ms for them, the longest step took 5 us (Open)"
            ));
            n += 200;
            sum += 200 * wake / 10;
            v.push(format!(
                "datafs: worker wake mean {} us max 900 us over {n}, sum {sum} us",
                sum / n
            ));
            v.push(format!("layer-load: {name} end"));
        }
        v.push("layer-load: done".to_owned());
        v
    }

    fn judged(quiet: (u64, u64, u64, u64), load: (u64, u64, u64, u64)) -> Vec<String> {
        let v = lines(quiet, load);
        let q = phase(&v, "quiet").unwrap();
        let l = phase(&v, "load").unwrap();
        judge(&v, &q, &l)
    }

    #[test]
    fn the_numbers_of_a_phase_are_read_from_its_lines() {
        let v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        let q = phase(&v, "quiet").unwrap();
        assert_eq!(q.freezes.len(), 1);
        assert_eq!(q.freezes[0], ("quiet-1".to_owned(), 1000, 1100, Some(1500)));
        assert_eq!(q.restart_ms, Some(8000));
        assert_eq!(q.calls, Some((1000, 400)));
        assert_eq!(q.wait_us(), Some(400));
        assert_eq!(q.wakes.map(|w| w.0), Some(200));
        assert_eq!(q.wake_tenths_us(), Some(300));
        let l = phase(&v, "load").unwrap();
        assert_eq!(l.restart_ms, Some(12000));
        assert_eq!(l.wake_tenths_us(), Some(350));
    }

    #[test]
    fn the_wait_for_a_copy_and_for_a_freeze_are_read_and_judged() {
        let v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        let q = phase(&v, "quiet").unwrap();
        let l = phase(&v, "load").unwrap();
        assert_eq!(
            (q.copy, q.copy_ms(), q.freeze_ms()),
            (Some((900, 905)), Some(5), Some(100))
        );
        assert_eq!(l.copy_ms(), Some(5));
        // C: the copy waits for the end of the load (the worker below the programs).
        let mut slow = v.clone();
        for line in slow.iter_mut() {
            if line.starts_with("layer-names: copy /etc/lend-load ended at 905") {
                *line = "layer-names: copy /etc/lend-load ended at 5900 ms of uptime, 0 STARTING answers".to_owned();
            }
        }
        let l = phase(&slow, "load").unwrap();
        let bad = judge(&slow, &q, &l);
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert!(bad[0].starts_with("C: TIMING: "), "{bad:?}");
        // F: the freeze commits after 20 times the quiet wait and one period.
        let mut slow = v.clone();
        let mut seen = 0;
        for line in slow.iter_mut() {
            if line.starts_with("layerd: commit Freeze held the lock") {
                seen += 1;
                if seen == 2 {
                    *line = "layerd: commit Freeze held the lock 900 us, waited 12 us for the thread, at 5000 ms of uptime".to_owned();
                }
            }
            if line.starts_with("layerd: layer 02 sealed at 1300") && seen == 2 {
                *line = "layerd: layer 02 sealed at 5100 ms of uptime".to_owned();
            }
        }
        let l = phase(&slow, "load").unwrap();
        let bad = judge(&slow, &q, &l);
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert!(bad[0].starts_with("F: TIMING: "), "{bad:?}");
        // A phase with no line of its copy is a failure and not a pass.
        let mut none = v.clone();
        none.retain(|l| !l.contains("lend-load"));
        let l = phase(&none, "load").unwrap();
        assert!(
            judge(&none, &q, &l)
                .iter()
                .any(|b| b.starts_with("C: the copy up has no line"))
        );
    }

    #[test]
    fn the_changes_of_level_are_counted_from_the_start_of_each_instance() {
        let mut v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        fn at(v: &[String], text: &str) -> usize {
            v.iter().position(|l| l.starts_with(text)).unwrap()
        }
        // The quiet phase: 3 changes, then the instance ends; the load phase: the new instance
        // counts 2, then 5.
        let lend = |n: u64| {
            format!(
                "layerd: lend changed the level {n} times so far, the worker at 31, the hasher at 33, at 1200 ms of uptime"
            )
        };
        let quiet_die = at(&v, "layer-names: die sent");
        v.insert(quiet_die, lend(3));
        let load_begin = at(&v, "layer-load: load begin");
        v.insert(load_begin + 1, lend(2));
        v.insert(load_begin + 2, lend(5));
        let q = phase(&v, "quiet").unwrap();
        let l = phase(&v, "load").unwrap();
        assert_eq!(q.level_changes.map(|c| c.0), Some(3));
        assert_eq!(l.level_changes.map(|c| c.0), Some(5));
        assert!(q.level_changes_per_second_x100().is_some());
    }

    #[test]
    fn the_cost_of_a_change_of_level_is_read_from_its_lines() {
        let v = [
            "layerd: lend cost of the loop: 1000 calls of thread_set_priority, p50 2100 ns, p99 4000 ns, longest 9000 ns",
            "layerd: lend cost of the worker: 1000 calls of thread_set_priority, p50 6300 ns, p99 20100 ns, longest 99000 ns",
            "layerd: lend cost of the data thread: 1000 calls of thread_set_priority, p50 2500 ns, p99 9000 ns, longest 99000 ns",
        ]
        .map(str::to_owned);
        assert_eq!(
            lend_cost(&v),
            "one change of level (p50/p99): loop 2100/4000 ns, worker 6300/20100 ns, data thread 2500/9000 ns"
        );
        assert!(lend_cost(&[]).starts_with("no line"));
    }

    #[test]
    fn a_run_in_which_the_load_costs_little_passes() {
        assert_eq!(
            judged((8000, 1000, 400, 300), (12000, 1000, 600, 350)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn each_check_fails_on_its_own() {
        // T: the new instance waits for its layers while the programs spin.
        let bad = judged((8000, 1000, 400, 300), (40000, 1000, 600, 350));
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with("T: TIMING: "), "{bad:?}");
        // W: each call waits a quantum.
        let bad = judged((8000, 1000, 400, 300), (12000, 1000, 4000, 350));
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with("W: TIMING: "), "{bad:?}");
        // L: the worker wakes a half quantum after each kick (2000 us, in tenths).
        let bad = judged((8000, 1000, 400, 300), (12000, 1000, 600, 25000));
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with("L: TIMING: "), "{bad:?}");
    }

    #[test]
    fn a_silent_service_and_a_long_freeze_fail() {
        let mut v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        v.push("init: layerd silent service at 87087.206 ms, thread awaiting a reply".to_owned());
        let q = phase(&v, "quiet").unwrap();
        let l = phase(&v, "load").unwrap();
        assert!(judge(&v, &q, &l)[0].starts_with("silent: "));
        let mut v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        for line in v.iter_mut() {
            if line.contains("held the lock") && line.ends_with("at 1100 ms of uptime") {
                *line = "layerd: commit Freeze held the lock 900 us, waited 12 us for the thread, at 200000 ms of uptime".to_owned();
            }
        }
        let q = phase(&v, "quiet").unwrap();
        let l = phase(&v, "load").unwrap();
        let bad = judge(&v, &q, &l);
        assert!(
            bad[0].starts_with("freeze: load-1 was committed "),
            "{bad:?}"
        );
        assert!(!bad[0].contains(crate::ci::TIMING_MARK));
    }

    #[test]
    fn a_seal_that_comes_late_or_never_fails() {
        let mut v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        let q = phase(&v, "quiet").unwrap();
        for line in v.iter_mut() {
            if line.starts_with("layerd: layer 02 sealed at 1300") {
                *line = "layerd: layer 02 sealed at 400000 ms of uptime".to_owned();
            }
        }
        let l = phase(&v, "load").unwrap();
        // Both phases carry the late line: the load phase is judged.
        let bad = judge(&v, &q, &l);
        assert!(bad.iter().any(|b| b.starts_with("seal: ")), "{bad:?}");
        v.retain(|l| !l.contains("sealed at"));
        let l = phase(&v, "load").unwrap();
        let bad = judge(&v, &q, &l);
        assert!(bad.iter().any(|b| b.contains("was not sealed")), "{bad:?}");
    }

    #[test]
    fn a_missing_count_is_a_failure_and_not_a_pass() {
        let mut v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        v.retain(|l| !l.starts_with("datafs: worker wake"));
        let q = phase(&v, "quiet").unwrap();
        let l = phase(&v, "load").unwrap();
        assert!(
            judge(&v, &q, &l)
                .iter()
                .any(|b| b.starts_with("L: the data file service has no count"))
        );
        v.retain(|l| !l.contains("layer-load: load end"));
        assert!(phase(&v, "load").is_err());
    }

    #[test]
    fn the_programs_carry_the_features_of_the_probe_and_the_fault() {
        let sound = programs(None);
        let datafs = sound.iter().find(|p| p.1 == "datafsd").unwrap();
        assert_eq!(datafs.3, ["wake-stats", "probe-restart"]);
        let layerd = sound.iter().find(|p| p.1 == "layerd").unwrap();
        assert_eq!(
            layerd.3,
            ["probe-restart", "hold-lines", "probe-lend", "probe-waits"]
        );
        assert!(sound.iter().all(|p| p.0 != "layer-time"));
        assert!(sound.iter().any(|p| p.0 == "layer-names"));
        for (feature, package, _) in BREAKS {
            let broken = programs(Some((package, feature)));
            let p = broken.iter().find(|p| p.1 == package).unwrap();
            assert!(p.3.contains(&feature), "{feature}");
        }
    }

    #[test]
    fn the_script_marks_the_phases_the_probe_reads() {
        let script = include_str!("../../tools/rc/layer-load");
        for mark in [
            "layer-load: $1 begin",
            "layer-load: $1 end",
            "layer-load: done",
        ] {
            assert!(script.contains(mark), "{mark}");
        }
        assert!(script.contains("phase load background"));
        assert!(
            script.contains("layer-names freeze \"$1\"")
                && script.contains("phase quiet foreground")
        );
    }

    #[test]
    fn the_bound_of_the_seal_follows_the_quiet_seal_the_margin_and_the_ceiling() {
        assert_eq!(
            seal_bound_ms(Some(3_000)),
            3_000 * SEAL_FACTOR + SEAL_MARGIN_MS
        );
        // A slow runner moves both times: the bound grows with the quiet seal.
        assert!(seal_bound_ms(Some(9_000)) > seal_bound_ms(Some(3_000)));
        // The measured run: 47 s quiet gives 124 s, over the 20 s measured under load.
        assert_eq!(seal_bound_ms(Some(47_300)), 124_600);
        // The ceiling holds for a long quiet seal and for no quiet seal.
        let ceiling = SEAL_CEILING.as_millis() as u64;
        assert_eq!(seal_bound_ms(Some(1_000_000)), ceiling);
        assert_eq!(seal_bound_ms(None), ceiling);
        assert_eq!(seal_bound_of(&Phase::default()).1, ceiling);
        // The share of the table is printed with the numbers.
        assert_eq!(hasher_share_ppm(), 150_000);
    }

    #[test]
    fn a_seal_over_the_bound_of_its_run_fails_and_one_under_it_passes() {
        let v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        let q = phase(&v, "quiet").unwrap();
        // The quiet seal is 300 ms (sent 1000, sealed 1300): the bound is twice that plus the margin.
        assert_eq!(seal_ms(&q), Some(300));
        let bound = seal_bound_of(&q).1;
        assert_eq!(bound, 300 * SEAL_FACTOR + SEAL_MARGIN_MS);
        let mut late = v.clone();
        let mut seen = 0;
        for line in late.iter_mut() {
            if line.starts_with("layerd: layer 02 sealed at 1300") {
                seen += 1;
                if seen == 2 {
                    *line = format!(
                        "layerd: layer 02 sealed at {} ms of uptime",
                        1000 + bound + 1
                    );
                }
            }
        }
        let l = phase(&late, "load").unwrap();
        assert!(judge(&late, &q, &l).iter().any(|b| b.starts_with("seal: ")));
        let mut fine = v.clone();
        seen = 0;
        for line in fine.iter_mut() {
            if line.starts_with("layerd: layer 02 sealed at 1300") {
                seen += 1;
                if seen == 2 {
                    *line = format!("layerd: layer 02 sealed at {} ms of uptime", 1000 + bound);
                }
            }
        }
        let l = phase(&fine, "load").unwrap();
        assert!(!judge(&fine, &q, &l).iter().any(|b| b.starts_with("seal: ")));
    }

    #[test]
    fn a_reply_of_freeze_that_waited_for_the_seal_fails_the_reply_check() {
        let v = lines((8000, 1000, 400, 300), (12000, 1000, 600, 350));
        let q = phase(&v, "quiet").unwrap();
        let l = phase(&v, "load").unwrap();
        assert_eq!(l.replied_ms, Some(1100));
        assert!(!judge(&v, &q, &l).iter().any(|b| b.starts_with("R: ")));
        // The reply at the end of the seal, 20 s after the request, is the old behaviour.
        let mut late = v.clone();
        let mut seen = 0;
        for line in late.iter_mut() {
            if line.contains("freeze load-1 replied at 1100") {
                *line = "layer-names: freeze load-1 replied at 21000 ms of uptime".to_owned();
            }
            seen += 1;
        }
        assert!(seen > 0);
        let l = phase(&late, "load").unwrap();
        assert!(judge(&late, &q, &l).iter().any(|b| b.starts_with("R: ")));
        let check = BREAKS
            .iter()
            .find(|b| b.0 == "break-layerd-freeze-waits-seal")
            .unwrap()
            .2;
        assert!(caught_by(check, "R: the freeze load-1 was answered"));
    }
}
