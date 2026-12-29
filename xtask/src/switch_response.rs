// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask switch-response`: the response of the network switch's periodic thread, with and
//! without the load of programs (measurement M1 of issue 752). A measurement; it adds no gate and
//! stands in no list of the per-request ci (a nightly run would hold it, issue 772).
//!
//! The image is the try-out on QEMU (`net-try`: the services of the AWS table over virtio-net,
//! the layered root, the switch with eight consumers) with the servers of the try-out off, the
//! network service built with the feature `switch-response` (the record of every period and every
//! step of the switch thread, `netd::response`) and the programs `switch-probe` and `posix-net`.
//! The traffic that keeps the switch at work is a consumer of its rings (`switch-probe
//! saturate-paced`: a ring full of entries the switch refuses, again every millisecond) and a
//! stream of datagrams from the host to a port nobody holds. The load is programs at the level of
//! the shell's commands (31): four threads on the RAM file service, two pairs of processes on the
//! pipe service and one writer of the terminal service, each unpaced and paced at 100 us. Phases of
//! 20 s of the guest's clock: quiet (the traffic and no program), unpaced load, paced load, quiet
//! again (the control). The program `switch-probe reporter` waits for signals (the shell's `kill`
//! starts no program): one asks the service for its report (`netd: switch response seq N ...`, a
//! line for each kind of record and for each row of its histogram) and starts the records anew,
//! the other makes it sleep the 20 s of a quiet phase.
//!
//! Modes: `one`, one CPU under `-icount shift=4,sleep=off` with no stream from the host (all the
//! work of the switch comes from the guest, so what the CPU counts repeats); `one-stream`, the same
//! with the stream from the host, which arrives in the host's time (the guest's clock jumps while it
//! idles, so the stream comes in bursts: a phase with no program in it shows stalls of seconds);
//! `one-flood`, the stream unpaced (the stack is busy, which `break` needs); `two`, two CPUs under
//! MTTCG with no `-icount` (shares and waits on several CPUs under `-icount` are invalid), where the
//! numbers are those of this host with the load it had, and the control phase gives the scale.
//! `break` runs the image with the switch one level below the stack (`break-switch-below-stack`) and
//! fails unless the body of the distribution of its steps in the unpaced load is slower than the
//! normal image's: the probe sees a slower switch. `show FILE` makes the tables of the runs a console
//! log holds.
//!
//! Later the same probe can gate the map of levels: the longest response of each phase at most
//! the period (1 ms) and at most the bound the response-time analysis computes, no late period.
//! Nothing of that is checked here.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::qemu::{self, Forward, Proto};
use crate::switch_aligned::{self, AlignedRun};
use crate::{
    BOOT_PROFILE, ImageProgram, SERVICES_STARTED, Variant, build, busybox_build, keys, nano_build,
    probe_ca, relibc,
};

/// The image of the measurement and the one of its break: the try-out's image with the network
/// service built without and with the fault. Two names, so that two runs write no file together.
pub const IMAGE: &str = "boot-switch-response.img";
pub const IMAGE_BREAK: &str = "boot-switch-response-break.img";
/// The image of the measurement that names the threads of a long step: the kernel with the time
/// stamps, the network service with `switch-stamps`, init with `bench-stamps`.
pub const IMAGE_STAMPS: &str = "boot-switch-response-stamps.img";
/// The image of the break of the rest phases.
pub const IMAGE_REST: &str = "boot-switch-response-rest.img";

/// Whether `name` is the image of the measurement, of its break or of its time stamps.
pub fn is_image(name: &str) -> bool {
    name == IMAGE || name == IMAGE_BREAK || name == IMAGE_STAMPS || name == IMAGE_REST
}

/// The features of the network service in the image.
const FEATURE: &str = "switch-response";
pub const BREAK_FEATURE: &str = "break-switch-below-stack";
/// The fault of the rest phases: a step of 450 us once a second.
const REST_LOAD_FEATURE: &str = "break-switch-rest-load";
/// The break of the bound on the work of a renewal's window.
const RENEWAL_WORK_FEATURE: &str = "break-switch-renewal-work";
/// The feature that freezes the rings of the kernel's time stamps at the first long step of the
/// switch and dumps the window of that step (`netd::kdump`).
pub const STAMPS_FEATURE: &str = "switch-stamps";
/// The same with a step of 500 us freezing the rings (`stamps-short`), where the calibrated probe
/// has no step of 2 ms.
pub const STAMPS_SHORT_FEATURE: &str = "switch-stamps-short";

/// The seconds of the guest's clock of each phase, and the pause of the paced load.
const PHASE_SECS: u64 = 20;
const PACE_US: u32 = 100;
/// The least periods of the switch a phase of 20 s holds, and the least steps a phase must show for
/// its numbers to say anything. The consumer of the mode `one`, calibrated to 4 entries, wakes
/// about 17 000 times in a phase of load (the one of M1 with 32 entries woke 36 000 times).
const MIN_PERIODS: u64 = 5_000;
const MIN_STEPS: u64 = 5_000;
/// Consumers that keep the switch busy.
const CONSUMERS: usize = 1;
/// How many consumers the run starts (`STAFETO_SWR_CONSUMERS` changes it, to see what they do).
fn consumers() -> usize {
    std::env::var("STAFETO_SWR_CONSUMERS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(CONSUMERS)
}

/// The program mode of a consumer: `saturate-paced` (a full ring is left a millisecond), or with
/// `STAFETO_SWR_CONSUMER=spin` `saturate-here` (the program spins on its ring: on the CPU of the
/// switch it starves the switch at the level its budget leaves it, and the periods are seconds).
fn consumer_mode() -> &'static str {
    match std::env::var("STAFETO_SWR_CONSUMER").as_deref() {
        Ok("spin") => "saturate-here",
        _ => "saturate-paced",
    }
}

/// Whether the run is on the real processor (`STAFETO_SWR_HVF=1`).
fn hvf_wanted() -> bool {
    std::env::var("STAFETO_SWR_HVF").is_ok_and(|v| v == "1")
}

/// The entries a paced consumer writes in each wake (`STAFETO_SWR_ENTRIES` changes it).
fn entries(mode: Mode) -> u32 {
    std::env::var("STAFETO_SWR_ENTRIES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(match mode {
            Mode::One | Mode::Two => ENTRIES_ONE,
            Mode::OneStream | Mode::OneFlood => ENTRIES_ICOUNT,
        })
}

/// The seconds the consumers run: the probe ends them.
const CONSUMER_SECS: u64 = 100_000;
/// The datagrams of the stream from the host: the threads that send, the bytes of each, and the
/// guest's port they go to (held by nobody; the stack answers).
const FLOOD_THREADS: usize = 3;
/// The datagrams a second the host sends in all (`STAFETO_SWR_PPS` changes it; 0 is no pause: the
/// threads send as fast as they can, which kept the switch busy through every phase of a run
/// and left it no period).
const FLOOD_PPS: u64 = 4_000;
/// The same under `-icount`, where a datagram costs the guest eight times the time it does on
/// hardware and the host's seconds are not the guest's: 3 000 a second of the host kept the
/// switch busy through whole phases (its periods lasted 18 s).
const FLOOD_PPS_ICOUNT: u64 = 300;
/// The entries a consumer writes in each wake (a millisecond) under `-icount`, where an entry costs
/// the switch eight times its time on hardware.
const ENTRIES_ICOUNT: u32 = 32;
/// The entries of the modes `one` and `two`, calibrated (note 11.2, 12.3): the switch's work for a wake is one step
/// of about 200 us under `-icount`, half of its budget of 400 us in each millisecond, so that a
/// rest phase has no late period and the budget never runs out. With 32 entries the work of a
/// period is about 1.3 ms: 20 percent of the periods of a rest phase end late and nearly every
/// period spends the budget, and what the switch then waits for at the level `low` is its own
/// doing.
const ENTRIES_ONE: u32 = 4;
const FLOOD_BYTES: usize = 64;
const FLOOD_PORT: u16 = 9;
/// The time the probe waits for the guest to boot, and for a phase, in the host's time.
const BOOT_WITHIN: Duration = Duration::from_secs(3600);
const PHASE_WITHIN: Duration = Duration::from_secs(3600);
/// The time the phase `aligned` has, in the host's time (a repetition is a tenth of a second of the
/// guest's, and the guest runs at the pace of its instructions).
const ALIGNED_WITHIN: Duration = Duration::from_secs(600);
const ASK_WITHIN: Duration = Duration::from_secs(600);
const STEP_WITHIN: Duration = Duration::from_secs(300);

/// The programs of the image: those of the try-out on QEMU with the layered root, the network
/// service with the record of the response, the fault when `broken`, the time stamps of the kernel
/// when `stamps`.
fn programs_of(broken: bool, stamps: Stamps) -> Vec<ImageProgram> {
    let mut list = crate::aws_qemu_program_list(true, false);
    // The journal of the overruns in every window: the phase `aligned` reads its counts.
    for p in list.iter_mut().filter(|p| p.1 == "init") {
        let mut features = p.3.to_vec();
        features.push("probe-overrun-lines");
        p.3 = Box::leak(features.into_boxed_slice());
    }
    let mut names: Vec<&'static str> = vec![FEATURE];
    if broken {
        names.push(BREAK_FEATURE);
    }
    if stamps != Stamps::No {
        names.push(STAMPS_FEATURE);
        if stamps == Stamps::Short {
            names.push(STAMPS_SHORT_FEATURE);
        }
        // The network service dumps the rings with a resource that init's table gives it.
        for p in list.iter_mut().filter(|p| p.1 == "init") {
            let mut features = p.3.to_vec();
            features.push("bench-stamps");
            p.3 = Box::leak(features.into_boxed_slice());
        }
    }
    // More features of the network service for a look at what it does (`STAFETO_SWR_EXTRA=probe`
    // adds its counters to the lines of `posix-net stat`); none in the runs that give numbers.
    if let Ok(extra) = std::env::var("STAFETO_SWR_EXTRA") {
        names.extend(
            extra
                .split(',')
                .filter(|n| !n.is_empty())
                .map(|n| &*Box::leak(n.to_owned().into_boxed_str())),
        );
    }
    let features: &'static [&'static str] = Box::leak(names.into_boxed_slice());
    for p in list.iter_mut().filter(|p| p.1 == "netd") {
        p.3 = features;
    }
    list
}

/// The files the image has besides the try-out's: the program of the loads, the one that asks
/// the service for its report, and an empty `/etc/cwrelay.conf`. The rest phases have to be at
/// rest: with no file the reporter `cwrelay` asks the metadata service over the network every
/// 2 s for the first 120 s of the guest's clock, through every phase of a run, and the switch
/// spends its budget on that traffic (stafeto#1310). With a file that holds no block it ends at
/// once and sends nothing.
fn extra_files() -> Vec<crate::rootfs::RootFile> {
    vec![
        crate::rootfs::switch_probe_file(),
        crate::rootfs::posix_net_file(),
        crate::rootfs::cwrelay_off_file(),
    ]
}

/// What a request to the metadata address gets on this host, asked once after the phases: the
/// status, the exit code of `curl` and the time. The body and the headers go to `/dev/null`,
/// since an answer of a real metadata service is none of the probe's business. The answer
/// differs from host to host and no gate reads it.
const METADATA_ASK: &str = "curl -s -o /dev/null -m 5 -X PUT \
    -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' \
    -w 'switch-response: metadata address: http %{http_code} exit %{exitcode} after %{time_total} s\\n' \
    http://169.254.169.254/latest/api/token; echo swr-meta-$((1+1))";

// ---- the report of the service --------------------------------------------------------------

/// The buckets of a histogram (`netd::response::BUCKETS`) and their width in microseconds.
const BUCKETS: usize = 32;
const BUCKET_US: u64 = 25;
const KINDS: [&str; 3] = ["timer", "event", "step"];
/// The kinds that are periods (the rest are steps).
const PERIODS: usize = 2;
const STEP: usize = 2;
const ROW: usize = 4;
const PREFIX: &str = "netd: switch response seq ";

/// The step of a phase longest in wall time, and what the kernel said of the budget at its end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Worst {
    pub wall_us: u64,
    pub own_ticks: u64,
    pub first: bool,
    pub left: u64,
    pub state: u64,
    pub pending: u64,
    pub overruns: u64,
}

/// What the service said of one kind of period in one report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kind {
    pub periods: u64,
    pub max_us: u64,
    pub p99_us: u64,
    pub late: u64,
    pub skipped: u64,
    pub drops: u64,
    /// The times the budget of the switch ran out since the last report (the counter of the
    /// kernel's budget, read at the report); the periods of the first kind carry it.
    pub spent: u64,
    /// The renewals of the neighbour entries since the last report and the overruns their
    /// windows hold (the line `renewals N renewalspent M`); none in the logs made before it.
    pub renewals: Option<(u64, u64)>,
    /// The length of those windows and the own time of the switch in them, us (`renewalus L
    /// renewalown W` at the end of the same line); none in the logs made before them.
    pub renewal_times: Option<(u64, u64)>,
    /// The periods begun by the timer with the deadline on the grid of the probe `aligned`
    /// (`netd::response::GRID_NS`) and the longest response of them.
    pub grid: u64,
    pub grid_max_us: u64,
    /// The periods begun at every second point of the grid (the windows of the clients of the
    /// mode `two`), the late ones among them and the longest response.
    pub window: u64,
    pub window_late: u64,
    pub window_max_us: u64,
    /// The longest step in the thread's own time, in ticks of the counter, and the steps over the
    /// step limit (the line `step own max T over N`; the steps' kind only).
    pub own_max_ticks: u64,
    pub own_over: u64,
    /// The step longest in wall time and the thread's budget at its end (the line `step worst
    /// ...` of the feature `switch-budget-state`): wall in microseconds, own and left in ticks.
    pub worst: Option<Worst>,
    /// The same for a step that is not the first of a run (the line `step inrun ...`).
    pub inrun: Option<Worst>,
    /// The milliseconds from the end of the longest response to the report.
    pub ago_ms: u64,
    pub hist: [u64; BUCKETS],
    rows: u32,
    head: bool,
}

impl Kind {
    /// The `pct`th percentile as the upper edge of the bucket that holds it, in microseconds; in
    /// the last bucket (which has no upper edge) its lower edge, with the flag `over` set: the
    /// percentile is at least that. 0 for no sample.
    pub fn quantile_us(&self, pct: u64) -> (u64, bool) {
        let total: u64 = self.hist.iter().sum();
        if total == 0 {
            return (0, false);
        }
        let need = (total * pct).div_ceil(100);
        let mut seen = 0;
        for (i, n) in self.hist.iter().enumerate() {
            seen += n;
            if seen >= need {
                return if i == BUCKETS - 1 {
                    ((BUCKETS as u64 - 1) * BUCKET_US, true)
                } else {
                    ((i as u64 + 1) * BUCKET_US, false)
                };
            }
        }
        ((BUCKETS as u64 - 1) * BUCKET_US, true)
    }

    /// The percentile as a text: the number, or `>775` (the lower edge of the last bucket) when
    /// it lies in the last bucket.
    pub fn quantile_text(&self, pct: u64) -> String {
        match self.quantile_us(pct) {
            (us, true) => format!(">{us}"),
            (us, false) => us.to_string(),
        }
    }
}

/// One report: both kinds of period since the report before it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub seq: u32,
    pub kinds: [Kind; 3],
}

impl Report {
    /// Whether every line of both kinds came.
    fn whole(&self) -> bool {
        self.kinds
            .iter()
            .all(|k| k.head && k.rows == (1 << (BUCKETS / ROW)) - 1)
    }

    /// The periods, begun by the timer or by an event.
    pub fn periods(&self) -> u64 {
        self.kinds[..PERIODS].iter().map(|k| k.periods).sum()
    }

    /// The steps.
    pub fn steps(&self) -> u64 {
        self.kinds[STEP].periods
    }

    /// The longest response of a period of either kind, in microseconds.
    pub fn max_us(&self) -> u64 {
        self.kinds[..PERIODS]
            .iter()
            .map(|k| k.max_us)
            .max()
            .unwrap_or(0)
    }

    /// The periods that ended after the next release.
    pub fn late(&self) -> u64 {
        self.kinds[..PERIODS].iter().map(|k| k.late).sum()
    }

    /// The times the switch's budget ran out in the phase.
    pub fn spent(&self) -> u64 {
        self.kinds[..PERIODS].iter().map(|k| k.spent).sum()
    }

    /// The renewals of the phase and the overruns inside their windows.
    pub fn renewals(&self) -> Option<(u64, u64)> {
        self.kinds[0].renewals
    }

    /// The periods of both kinds as one: the counts and the histograms added, the longest of the two.
    pub fn period_kind(&self) -> Kind {
        let mut merged = Kind::default();
        for k in &self.kinds[..PERIODS] {
            merged.periods += k.periods;
            merged.late += k.late;
            merged.skipped += k.skipped;
            merged.spent += k.spent;
            merged.max_us = merged.max_us.max(k.max_us);
            for (m, n) in merged.hist.iter_mut().zip(k.hist.iter()) {
                *m += n;
            }
        }
        merged
    }
}

/// The words after `label` in `text`, up to the next space.
fn after<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    let at = text.find(label)? + label.len();
    text[at..].split_whitespace().next()
}

fn number(text: &str, label: &str) -> Option<u64> {
    after(text, label)?.parse().ok()
}

/// Reads the lines of the console into the reports they make, in the order of their numbers. A
/// line may come glued to the end of another program's text (two writers of the one UART), so the
/// prefix is looked for anywhere in it. A report with a line missing is an error.
pub fn reports(lines: &[String]) -> Result<Vec<Report>, String> {
    let mut found: Vec<Report> = Vec::new();
    for line in lines {
        let Some(at) = line.find(PREFIX) else {
            continue;
        };
        let rest = &line[at + PREFIX.len()..];
        let mut words = rest.splitn(2, ' ');
        let Some(seq) = words.next().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let text = words.next().unwrap_or("");
        let Some(kind) = KINDS.iter().position(|k| text.starts_with(k)) else {
            continue;
        };
        let at = match found.iter().position(|r| r.seq == seq) {
            Some(at) => at,
            None => {
                found.push(Report {
                    seq,
                    ..Report::default()
                });
                found.len() - 1
            }
        };
        let k = &mut found[at].kinds[kind];
        let body = &text[KINDS[kind].len()..];
        let worst_rest = body
            .trim_start()
            .strip_prefix("worst ")
            .map(|r| (true, r))
            .or_else(|| body.trim_start().strip_prefix("inrun ").map(|r| (false, r)));
        if let Some((first_of_run, rest)) = worst_rest {
            let mut w = Worst::default();
            let mut words = rest.split_whitespace();
            while let (Some(key), Some(value)) = (words.next(), words.next()) {
                let n: u64 = value
                    .parse()
                    .map_err(|_| format!("the worst step in {line:?}"))?;
                match key {
                    "wall" => w.wall_us = n,
                    "own" => w.own_ticks = n,
                    "first" => w.first = n != 0,
                    "left" => w.left = n,
                    "state" => w.state = n,
                    "pending" => w.pending = n,
                    "overruns" => w.overruns = n,
                    _ => return Err(format!("the worst step in {line:?}")),
                }
            }
            if first_of_run {
                k.worst = Some(w);
            } else {
                k.inrun = Some(w);
            }
        } else if let Some(rest) = body.trim_start().strip_prefix("own max ") {
            let mut w = rest.split_whitespace();
            let (Some(m), Some("over"), Some(o)) = (w.next(), w.next(), w.next()) else {
                return Err(format!("the own time of a step in {line:?}"));
            };
            k.own_max_ticks = m.parse().map_err(|_| format!("the own time in {line:?}"))?;
            k.own_over = o.parse().map_err(|_| format!("the own time in {line:?}"))?;
        } else if let Some(rest) = body.trim_start().strip_prefix("renewals ") {
            let mut w = rest.split_whitespace();
            let (Some(n), Some("renewalspent"), Some(m)) = (w.next(), w.next(), w.next()) else {
                return Err(format!("the renewals in {line:?}"));
            };
            let number = |v: &str| {
                v.parse::<u64>()
                    .map_err(|_| format!("the renewals in {line:?}"))
            };
            k.renewals = Some((number(n)?, number(m)?));
            k.renewal_times = match (w.next(), w.next(), w.next(), w.next()) {
                (None, ..) => None,
                (Some("renewalus"), Some(l), Some("renewalown"), Some(own)) => {
                    Some((number(l)?, number(own)?))
                }
                _ => return Err(format!("the renewals in {line:?}")),
            };
        } else if let Some(rest) = body.trim_start().strip_prefix("spent ") {
            // The times the switch's own budget ran out in the phase (a line of its own; the
            // logs made before it existed have none, and count 0).
            let mut w = rest.split_whitespace();
            k.spent = w
                .next()
                .and_then(|n| n.parse().ok())
                .ok_or_else(|| format!("the count of the budget's overruns in {line:?}"))?;
            // The grid is in the lines of the service built after the phase `aligned` was made.
            while let (Some(key), Some(value)) = (w.next(), w.next()) {
                let n: u64 = value
                    .parse()
                    .map_err(|_| format!("the grid statistics in {line:?}"))?;
                match key {
                    "grid" => k.grid = n,
                    "gridmax" => k.grid_max_us = n,
                    "window" => k.window = n,
                    "windowlate" => k.window_late = n,
                    "windowmax" => k.window_max_us = n,
                    _ => return Err(format!("the grid statistics in {line:?}")),
                }
            }
        } else if let Some(rest) = body.trim_start().strip_prefix("hist ") {
            let mut parts = rest.split_whitespace();
            let first: usize = parts
                .next()
                .and_then(|n| n.parse().ok())
                .ok_or_else(|| format!("a row of the histogram with no first bucket: {line:?}"))?;
            let values: Vec<u64> = parts
                .next()
                .unwrap_or("")
                .split(',')
                .map(|n| n.parse().map_err(|_| format!("a bucket in {line:?}")))
                .collect::<Result<_, _>>()?;
            if !first.is_multiple_of(ROW) || first + values.len() > BUCKETS || values.len() != ROW {
                return Err(format!(
                    "a row of the histogram that does not fit: {line:?}"
                ));
            }
            k.hist[first..first + ROW].copy_from_slice(&values);
            k.rows |= 1 << (first / ROW);
        } else {
            let get = |label: &str| {
                number(body, label).ok_or_else(|| format!("no `{label}` in {line:?}"))
            };
            k.periods = get("periods")?;
            k.max_us = get("max")?;
            k.p99_us = get("p99")?;
            k.late = get("late")?;
            k.skipped = get("skipped")?;
            k.drops = get("drops")?;
            k.ago_ms = get("ago")?;
            k.head = true;
        }
    }
    if let Some(r) = found.iter().find(|r| !r.whole()) {
        return Err(format!(
            "the report {} of the service is not whole: {r:?}",
            r.seq
        ));
    }
    found.sort_by_key(|r| r.seq);
    Ok(found)
}

// ---- the phases ----------------------------------------------------------------------------

/// The phases of a run, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Quiet,
    Unpaced,
    Paced,
    Control,
}

pub const PHASES: [Phase; 4] = [Phase::Quiet, Phase::Unpaced, Phase::Paced, Phase::Control];

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Quiet => "quiet",
            Phase::Unpaced => "load unpaced",
            Phase::Paced => "load paced 100 us",
            Phase::Control => "quiet (control)",
        }
    }

    /// The pause between the calls of a load, none for the phases without one.
    fn pace(self) -> Option<u32> {
        match self {
            Phase::Unpaced => Some(0),
            Phase::Paced => Some(PACE_US),
            _ => None,
        }
    }
}

/// How a run is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// One CPU under `-icount shift=4,sleep=off`: the consumer and the programs make all the work
    /// of the switch, so that what the guest does depends on its instructions alone.
    One,
    /// The same with the stream of datagrams from the host (the note's traffic), which arrives in
    /// the host's time: under `sleep=off` the guest's clock jumps while it idles, so the stream
    /// comes in bursts and a phase with no program in it shows stalls of up to seconds.
    OneStream,
    /// The same with a stream of as many datagrams as the host can send: the stack is busy, which
    /// the switch below the stack (`break`) has to wait for.
    OneFlood,
    /// Two CPUs under MTTCG.
    Two,
}

impl Mode {
    fn cpus(self) -> usize {
        match self {
            Mode::One | Mode::OneStream | Mode::OneFlood => 1,
            Mode::Two => 2,
        }
    }

    fn label(self) -> String {
        match self {
            Mode::One => format!(
                "one CPU under -icount shift=4,sleep={}, no stream from the host",
                sleep()
            ),
            Mode::OneStream => format!(
                "one CPU under -icount shift=4,sleep={}, with the stream from the host",
                sleep()
            ),
            Mode::OneFlood => format!(
                "one CPU under -icount shift=4,sleep={}, with the stream from the host unpaced",
                sleep()
            ),
            Mode::Two => "two CPUs under MTTCG, no -icount".to_owned(),
        }
    }
}

/// The result of one run: the host's load at its start and a report for each phase.
#[derive(Clone, Debug)]
pub struct RunResult {
    pub mode: Mode,
    pub broken: bool,
    pub load: String,
    pub seconds: u64,
    pub phases: Vec<(Phase, Report)>,
    /// The lines of the dump of the time stamps (`stamps::LINE`, `tr k0 ...`), empty for an image
    /// without them.
    pub dump: Vec<String>,
    /// The phase `aligned` of the mode `one`.
    pub aligned: Option<AlignedRun>,
}

impl RunResult {
    /// The longest response of a period of the phase.
    pub fn max_us(&self, phase: Phase) -> u64 {
        self.phases
            .iter()
            .find(|(p, _)| *p == phase)
            .map_or(0, |(_, r)| r.max_us())
    }

    /// The longest response of a step of the phase.
    pub fn step_max_us(&self, phase: Phase) -> u64 {
        self.phases
            .iter()
            .find(|(p, _)| *p == phase)
            .map_or(0, |(_, r)| r.kinds[STEP].max_us)
    }

    /// The `pct`th percentile of the steps of the phase.
    pub fn step_quantile_us(&self, phase: Phase, pct: u64) -> u64 {
        self.phases
            .iter()
            .find(|(p, _)| *p == phase)
            .map_or(0, |(_, r)| r.kinds[STEP].quantile_us(pct).0)
    }
}

/// The load average of the host, as `uptime` says it.
fn host_load() -> String {
    std::process::Command::new("uptime")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .and_then(|t| {
            t.split("load averages:")
                .nth(1)
                .map(|s| s.trim().to_owned())
        })
        .or_else(|| {
            std::process::Command::new("uptime")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

/// The `sleep` of `-icount`: `off`, the note's choice and the deterministic one: the guest's clock
/// counts the instructions of its CPU and jumps from deadline to deadline while the CPU idles, so
/// that what the host's scheduling does between two instructions does not enter the guest's
/// time. With `sleep=on` the idle time follows the host's clock, and a host with a load of 30 on
/// 12 CPUs puts a gap of seconds into the guest's time every now and then (a run with it
/// showed responses of 3 to 40 s). `STAFETO_SWR_SLEEP=on` asks for it.
fn sleep() -> &'static str {
    match std::env::var("STAFETO_SWR_SLEEP").as_deref() {
        Ok("on") => "on",
        _ => "off",
    }
}

/// The images of the run, built once.
struct Rig {
    kernel: crate::Artifacts,
    image: std::path::PathBuf,
    /// The image has the time stamps: the run asks for the dump after its phases.
    stamps: bool,
}

/// Whether the image has the time stamps of the kernel, and the step that freezes their rings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stamps {
    No,
    /// A step of the switch longer than 2 ms.
    Long,
    /// A step longer than 500 us.
    Short,
}

fn prepare(broken: bool) -> Result<Rig, String> {
    prepare_of(broken, Stamps::No)
}

fn prepare_of(broken: bool, stamps: Stamps) -> Result<Rig, String> {
    let name = if stamps != Stamps::No {
        IMAGE_STAMPS
    } else if broken {
        IMAGE_BREAK
    } else {
        IMAGE
    };
    prepare_image(name, programs_of(broken, stamps), stamps)
}

fn prepare_image(name: &str, programs: Vec<ImageProgram>, stamps: Stamps) -> Result<Rig, String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = if stamps != Stamps::No {
        build(Variant::Stamps)?
    } else {
        crate::probe_kernel(&programs)?
    };
    probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    let roots = crate::pkg_probe::roots_path();
    let roots_text = roots.display().to_string();
    let image = crate::write_boot_image_files(
        name,
        &programs,
        BOOT_PROFILE,
        &[("STAFETO_PKG_ROOTS", &roots_text)],
        extra_files(),
    )?;
    Ok(Rig {
        kernel,
        image,
        stamps: stamps != Stamps::No,
    })
}

/// A free UDP port of the host.
fn free_udp_port() -> Result<u16, String> {
    let socket =
        std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("a UDP port: {e}"))?;
    Ok(socket.local_addr().map_err(|e| e.to_string())?.port())
}

/// Threads that send datagrams to `port` of the host as fast as they can, until `finish`.
struct Flood {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    sent: std::sync::Arc<std::sync::atomic::AtomicU64>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Flood {
    fn start(port: u16, mode: Mode) -> Result<Flood, String> {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let sent = std::sync::Arc::new(AtomicU64::new(0));
        let mut threads = Vec::new();
        let pps = std::env::var("STAFETO_SWR_PPS")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(match mode {
                Mode::One | Mode::OneStream => FLOOD_PPS_ICOUNT,
                Mode::OneFlood => 0,
                Mode::Two => FLOOD_PPS,
            });
        // Each thread sends its share of a millisecond's datagrams in a burst and waits for the
        // next millisecond; 0 sends without a pause.
        let per_ms = (pps / FLOOD_THREADS as u64 / 1000).max(1);
        for _ in 0..FLOOD_THREADS {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0")
                .map_err(|e| format!("a UDP socket of the flood: {e}"))?;
            let (stop, sent) = (stop.clone(), sent.clone());
            threads.push(std::thread::spawn(move || {
                let datagram = [0x5a; FLOOD_BYTES];
                let to: SocketAddr = ([127, 0, 0, 1], port).into();
                let mut next = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    let burst = if pps == 0 { 64 } else { per_ms };
                    for _ in 0..burst {
                        if socket.send_to(&datagram, to).is_ok() {
                            sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if pps != 0 {
                        next += Duration::from_millis(1);
                        let now = Instant::now();
                        if next > now {
                            std::thread::sleep(next - now);
                        } else {
                            next = now;
                        }
                    }
                }
            }));
        }
        Ok(Flood {
            stop,
            sent,
            threads,
        })
    }

    /// Stops the threads; the datagrams they sent.
    fn finish(self) -> u64 {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for t in self.threads {
            let _ = t.join();
        }
        self.sent.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// The number the shell printed for the reporter. The console may break the echo of the typed line
/// with a line of its own, so the word alone is not enough.
fn reporter_pid(line: &str) -> Option<u32> {
    line.split("swr-pid-").nth(1)?.trim().parse().ok()
}

/// A request for the report and the report the service says after it: whole, the one report of this ask.
fn ask_report(run: &mut qemu::Run, reporter: u32) -> Result<Report, String> {
    let from = run.lines().len();
    // A signal to the program that waits for it (`switch-probe reporter`): `kill` is the shell's
    // own, so the request starts no program, and what the request reads through the RAM file
    // service is none of the load.
    run.send(&format!("kill -USR1 {reporter}"))?;
    // The last line of a report is the last row of the histogram of the second kind.
    let last = format!("{} hist {} ", KINDS[STEP], BUCKETS - ROW);
    run.expect_line(
        "the report of the switch's response",
        |l| l.contains(PREFIX) && l.contains(&last),
        ASK_WITHIN,
    )?;
    let lines: Vec<String> = run.lines()[from..].to_vec();
    let mut all = reports(&lines)?;
    match all.len() {
        1 => Ok(all.remove(0)),
        n => Err(format!("{n} reports after one ask: {all:?}")),
    }
}

/// The lines of the service about the long step it froze the rings at: after
/// `netd: switch stamps seq N`, `none`, `long free F end E hz H`, `more` or `done`.
const STAMPS_PREFIX: &str = "netd: switch stamps seq ";
/// The start of a record of the kernel's ring on CPU 0 in the dump: `tr k0 POINT TICKS KEY`.
const KERNEL_LINE: &str = "tr k0 ";
/// The asks for the dump at most (a part of it comes with each).
const DUMP_ASKS: usize = 60;

/// Asks the service for the dump of the window of the long step, a part with each ask, until it
/// says `done` or that no step froze the rings.
fn ask_dump(run: &mut qemu::Run, reporter: u32) -> Result<(), String> {
    for _ in 0..DUMP_ASKS {
        let from = run.lines().len();
        ask_report(run, reporter)?;
        let said = |word: &str| {
            run.lines()[from..].iter().any(|l| {
                l.find(STAMPS_PREFIX).is_some_and(|at| {
                    l[at + STAMPS_PREFIX.len()..]
                        .split_whitespace()
                        .nth(1)
                        .is_some_and(|w| w == word)
                })
            })
        };
        if said("none") {
            println!("switch-response: no step of the switch froze the rings");
            return Ok(());
        }
        if said("done") {
            return Ok(());
        }
    }
    Err(format!(
        "the dump of the time stamps did not end in {DUMP_ASKS} asks"
    ))
}

/// The phase `aligned` (`switch_aligned`): the clients, the report of the switch for it, then a
/// quiet phase so that the journal of init says the tail of the overruns it counted.
fn run_aligned(run: &mut qemu::Run, reporter: u32, mode: Mode) -> Result<AlignedRun, String> {
    let from = run.lines().len();
    let reps = switch_aligned::knob("STAFETO_SWR_ALIGNED_REPS", switch_aligned::REPS);
    let per_kind = switch_aligned::knob("STAFETO_SWR_ALIGNED_PER_KIND", switch_aligned::PER_KIND);
    // The mode `two`: the clients on CPU 1, the services and the switch on CPU 0, at every second
    // point of the grid (the windows the switch counts apart).
    let (grid_ms, cpus) = match mode {
        Mode::Two => (switch_aligned::GRID_MS * 2, switch_aligned::CLIENT_CPUS),
        _ => (switch_aligned::GRID_MS, 0),
    };
    run.send(&format!(
        "switch-probe aligned {reps} {grid_ms} {} {per_kind} {cpus} &",
        switch_aligned::LEAD_US,
    ))?;
    let ended = run.expect_line(
        "the end of the aligned phase",
        |l| {
            l.contains("switch-probe: aligned done")
                || l.contains("switch-probe: ") && l.contains(" failed")
        },
        ALIGNED_WITHIN,
    )?;
    if !ended.contains("aligned done") {
        return Err(format!(
            "the program of the aligned phase failed: {ended:?}"
        ));
    }
    let report = ask_report(run, reporter)?;
    println!(
        "switch-response: aligned: {} periods, longest {} us, {} late",
        report.periods(),
        report.max_us(),
        report.late()
    );
    // The journal of init writes a line for a budget once in 10 s: a quiet phase of 20 s.
    run.send(&format!("kill -USR2 {reporter}"))?;
    run.expect_line(
        "the end of the quiet phase after aligned",
        |l| l.contains("switch-probe: quiet done"),
        PHASE_WITHIN,
    )?;
    ask_report(run, reporter)?;
    let lines = run.lines().to_vec();
    Ok(AlignedRun {
        report,
        reps: switch_aligned::reps(&lines[from..]),
        overruns: switch_aligned::overruns(&lines, from),
        two_cpus: mode == Mode::Two,
    })
}

/// The lease of the network service and the prompt of the shell. The lease comes before the end
/// of the start of the services in this image (the one of the shell's images comes after it).
fn booted(run: &mut qemu::Run) -> Result<(), String> {
    run.expect_seen(SERVICES_STARTED, BOOT_WITHIN)?;
    let lease = |l: &String| l.contains("net: lease 10.0.2.15/24");
    if !run.lines().iter().any(lease) {
        run.expect_line(
            "the lease",
            |l| l.contains("net: lease 10.0.2.15/24"),
            BOOT_WITHIN,
        )?;
    }
    run.expect("# ", STEP_WITHIN)?;
    run.send("S=ok")?;
    run.expect("# ", STEP_WITHIN)?;
    Ok(())
}

/// The command lines of the three loads of a phase: each starts one in the background and keeps
/// its number, and the last waits for the three and says how they ended. The shell speaks once all
/// writers of the console have gone: the loads' own last lines are torn by the terminal load's
/// writes (#1319).
fn load_commands(pace_us: u32) -> [String; 4] {
    [
        format!("switch-probe load-files 4 {PHASE_SECS} {pace_us} & a=$!"),
        format!("switch-probe load-pipes 2 {PHASE_SECS} {pace_us} & b=$!"),
        format!("switch-probe load-tty {PHASE_SECS} {pace_us} & c=$!"),
        // The quotes keep the typed line apart from what the shell prints.
        "wait $a && wait $b && wait $c && echo switch-loads''-ended || echo switch-loads''-failed"
            .to_string(),
    ]
}

/// Whether the loads of a phase ended well by `line`; None for a line that does not tell.
fn loads_end(line: &str) -> Option<bool> {
    if line.contains("switch-loads-ended") {
        Some(true)
    } else if line.contains("switch-loads-failed") {
        Some(false)
    } else {
        None
    }
}

/// One run: boot, the traffic, the four phases.
fn run_once(rig: &Rig, mode: Mode, broken: bool) -> Result<RunResult, String> {
    run_phases(rig, mode, broken, &PHASES, true)
}

/// `run_once` with the phases `wanted` alone, and the phase `aligned` when `with_aligned`.
fn run_phases(
    rig: &Rig,
    mode: Mode,
    broken: bool,
    wanted: &[Phase],
    with_aligned: bool,
) -> Result<RunResult, String> {
    // `STAFETO_SWR_HVF=1` runs the mode `one` on the real processor (HVF) with no `-icount`: the
    // costs of instructions the switch has there (the measurement of the overload, #877).
    let hvf = hvf_wanted();
    let machine = if hvf {
        &qemu::HVF_V2_2G
    } else {
        &qemu::VIRT_2G
    };
    let load = host_load();
    println!(
        "switch-response: host load at the start of the run: {load} ({})",
        mode.label()
    );
    let udp_port = free_udp_port()?;
    let forwards = [Forward {
        proto: Proto::Udp,
        host: udp_port,
        guest: FLOOD_PORT,
    }];
    let mut cmd = qemu::on_cpus(mode.cpus(), || {
        qemu::command(machine, &rig.kernel.image, Some(&rig.image))
    });
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net_on(machine, &forwards));
    if mode != Mode::Two && !hvf {
        cmd.args(["-icount", &format!("shift=4,sleep={}", sleep())]);
    }
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let began = Instant::now();
    let mut flood: Option<Flood> = None;
    type Phases = (Vec<(Phase, Report)>, Option<AlignedRun>);
    let done = (|| -> Result<Phases, String> {
        booted(&mut run)?;
        // The consumers: each attaches and keeps its ring full of entries the switch refuses.
        for _ in 0..consumers() {
            run.send(&format!(
                "switch-probe {} {CONSUMER_SECS} {} &",
                consumer_mode(),
                entries(mode)
            ))?;
            run.expect_line(
                "a consumer attached",
                |l| l.contains("switch-probe: attached"),
                STEP_WITHIN,
            )?;
        }
        if mode != Mode::One {
            flood = Some(Flood::start(udp_port, mode)?);
        }
        // The program that asks for the reports and times the quiet phases, on a signal.
        run.send("switch-probe reporter & echo swr-pid-$!")?;
        let pid_line = run.expect_line(
            "the number of the reporter",
            |l| reporter_pid(l).is_some(),
            STEP_WITHIN,
        )?;
        let reporter = reporter_pid(&pid_line)
            .ok_or_else(|| format!("no number of the reporter in {pid_line:?}"))?;
        run.expect_line(
            "the reporter ready",
            |l| l.contains("switch-probe: reporter ready"),
            STEP_WITHIN,
        )?;
        // The first report only starts the phases: it holds the boot and the attaching.
        let first = ask_report(&mut run, reporter)?;
        println!(
            "switch-response: before the phases: {} periods, longest {} us",
            first.periods(),
            first.max_us()
        );
        let mut phases = Vec::new();
        for &phase in wanted {
            match phase.pace() {
                None => {
                    run.send(&format!("kill -USR2 {reporter}"))?;
                    run.expect_line(
                        "the end of a quiet phase",
                        |l| l.contains("switch-probe: quiet done"),
                        PHASE_WITHIN,
                    )?;
                }
                Some(pace) => {
                    // The shell takes the commands one after the other.
                    for command in load_commands(pace) {
                        run.send(&command)?;
                    }
                    let line = run.expect_line(
                        "the end of the loads",
                        |l| loads_end(l).is_some(),
                        PHASE_WITHIN,
                    )?;
                    if loads_end(&line) != Some(true) {
                        return Err(format!("a load of the phase failed: {line:?}"));
                    }
                }
            }
            let report = ask_report(&mut run, reporter)?;
            println!(
                "switch-response: {}: {} periods, longest {} us, {} late",
                phase.name(),
                report.periods(),
                report.max_us(),
                report.late()
            );
            phases.push((phase, report));
        }
        let aligned = if with_aligned && matches!(mode, Mode::One | Mode::Two) && !rig.stamps {
            Some(run_aligned(&mut run, reporter, mode)?)
        } else {
            None
        };
        if rig.stamps {
            ask_dump(&mut run, reporter)?;
        }
        run.send(METADATA_ASK)?;
        run.expect_line(
            "the answer of the metadata address",
            |l| l.contains("swr-meta-2"),
            STEP_WITHIN,
        )?;
        Ok((phases, aligned))
    })();
    let sent = flood.take().map_or(0, Flood::finish);
    let output = run.stop();
    crate::symbolize::backtrace(&output.lines, &rig.kernel.elf);
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
    }) {
        return Err("the image of the measurement faulted".into());
    }
    let (phases, aligned) = done?;
    println!(
        "switch-response: {sent} datagrams sent from the host in {:.0} s of the host's time",
        began.elapsed().as_secs_f64()
    );
    let dump = output
        .lines
        .iter()
        .filter(|l| l.contains(STAMPS_PREFIX) || l.contains(KERNEL_LINE))
        .cloned()
        .collect();
    Ok(RunResult {
        mode,
        broken,
        load,
        seconds: began.elapsed().as_secs(),
        phases,
        dump,
        aligned,
    })
}

// ---- the tables ----------------------------------------------------------------------------

/// The table of one run: a line for each phase and kind, then the histograms of each phase.
pub fn table(result: &RunResult, label: &str) -> String {
    let mut out = format!(
        "{label}: {}{} (host load at the start: {}; {} s of the host's time)\n",
        result.mode.label(),
        if result.broken {
            ", the switch below the stack"
        } else {
            ""
        },
        result.load,
        result.seconds
    );
    out += "  phase                kind     count  max us  p99 us  late  skipped  drops  spent  max ago ms\n";
    for (phase, report) in &result.phases {
        for (i, k) in report.kinds.iter().enumerate() {
            out += &format!(
                "  {:<20} {:<6} {:>8} {:>7} {:>7} {:>5} {:>8} {:>6} {:>6} {:>11}\n",
                phase.name(),
                KINDS[i],
                k.periods,
                k.max_us,
                k.quantile_text(99),
                k.late,
                k.skipped,
                k.drops,
                k.spent,
                k.ago_ms
            );
        }
        let periods = report.period_kind();
        out += &format!(
            "  {:<20} {:<6} {:>8} {:>7} {:>7} {:>5} {:>8} {:>6} {:>6}\n",
            phase.name(),
            "periods",
            periods.periods,
            periods.max_us,
            periods.quantile_text(99),
            periods.late,
            periods.skipped,
            "",
            periods.spent
        );
    }
    out += "  steps: percentiles in us (upper edge of the bucket; >775 is in the last bucket)\n";
    out += "  phase                    p50     p75     p90     p99\n";
    for (phase, report) in &result.phases {
        let k = &report.kinds[STEP];
        out += &format!(
            "  {:<20} {:>7} {:>7} {:>7} {:>7}\n",
            phase.name(),
            k.quantile_text(50),
            k.quantile_text(75),
            k.quantile_text(90),
            k.quantile_text(99)
        );
    }
    out += &format!(
        "  steps, the own time of the longest (ticks of the counter the thread ran; the limit is {}):\n",
        netd::response::STEP_LIMIT_TICKS
    );
    for (phase, report) in &result.phases {
        let k = &report.kinds[STEP];
        out += &format!(
            "  {:<20} {:>7} ticks, {} over the limit\n",
            phase.name(),
            k.own_max_ticks,
            k.own_over
        );
    }
    if result
        .phases
        .iter()
        .any(|(_, r)| r.kinds[STEP].worst.is_some())
    {
        out += "  longest in wall time among the first steps of runs and among the later ones: wall us, own ticks (16 ns under -icount), budget left ticks, state (1 own level, 2 low), replenishments pending, overruns so far:\n";
        for (phase, report) in &result.phases {
            let k = &report.kinds[STEP];
            for (name, w) in [("first", &k.worst), ("later", &k.inrun)] {
                if let Some(w) = w {
                    out += &format!(
                        "  {:<20} {:<5} {:>9} {:>7} {:>7} {:>2} {:>3} {:>7}\n",
                        phase.name(),
                        name,
                        w.wall_us,
                        w.own_ticks,
                        w.left,
                        w.state,
                        w.pending,
                        w.overruns
                    );
                }
            }
        }
    }
    out += &format!(
        "  histograms, buckets of {BUCKET_US} us from 0 (the last, from {} us, holds all above):\n",
        (BUCKETS as u64 - 1) * BUCKET_US
    );
    for (phase, report) in &result.phases {
        let periods: Vec<u64> = (0..BUCKETS)
            .map(|i| report.kinds[..PERIODS].iter().map(|k| k.hist[i]).sum())
            .collect();
        out += &format!("  {:<20} periods {periods:?}\n", phase.name());
        out += &format!(
            "  {:<20} steps   {:?}\n",
            phase.name(),
            report.kinds[STEP].hist
        );
    }
    out
}

/// The ratios of the longest response and of the late ones in the phases of load to the control
/// phase of the same run (the scale of the host's moment), for the periods and for the steps.
pub fn ratios(result: &RunResult) -> String {
    let Some((_, control)) = result.phases.iter().find(|(p, _)| *p == Phase::Control) else {
        return String::new();
    };
    let ratio = |a: u64, b: u64| {
        if b == 0 {
            "n/a".to_owned()
        } else {
            format!("{:.2}", a as f64 / b as f64)
        }
    };
    let mut out = String::from(
        "  against the control phase:          periods max  periods late  steps max  steps late\n",
    );
    for (phase, report) in &result.phases {
        if *phase == Phase::Control {
            continue;
        }
        let (step, control_step) = (&report.kinds[STEP], &control.kinds[STEP]);
        out += &format!(
            "  {:<20}                {:>8} {:>13} {:>10} {:>11}\n",
            phase.name(),
            ratio(report.max_us(), control.max_us()),
            ratio(report.late(), control.late()),
            ratio(step.max_us, control_step.max_us),
            ratio(step.late, control_step.late)
        );
    }
    out
}

/// The phases with fewer than `MIN_STEPS` steps (the probe's error: they say nothing).
pub fn thin_phases(result: &RunResult) -> Vec<String> {
    result
        .phases
        .iter()
        .filter(|(_, r)| r.steps() < MIN_STEPS)
        .map(|(p, r)| format!("{}: {} steps", p.name(), r.steps()))
        .collect()
}

/// The phases in which the switch blocked fewer than `MIN_PERIODS` times: it was busy through
/// them, and its periods are few and long.
pub fn busy_phases(result: &RunResult) -> Vec<String> {
    result
        .phases
        .iter()
        .filter(|(_, r)| r.periods() < MIN_PERIODS)
        .map(|(p, r)| format!("{}: {} periods", p.name(), r.periods()))
        .collect()
}

// ---- the gate ------------------------------------------------------------------------------

/// The deadline of the switch's period, in microseconds: the longest response of a period the gate
/// of the mode `one` allows (note 11.2, D = 1 ms).
pub const GATE_US: u64 = 1_000;
/// How many times the share of late periods under load may exceed the control's before the mode
/// `two` warns (note 11.2).
pub const SHARE_FACTOR: f64 = 1.2;

/// What the gate of the mode `one` finds wrong in a run: in every phase the longest period above
/// `GATE_US` or any late period, and in the rest phases (quiet and control) any time the switch's
/// own budget ran out. Empty when the run holds.
pub fn gate(result: &RunResult) -> Vec<String> {
    let mut wrong = Vec::new();
    for (phase, report) in &result.phases {
        let name = phase.name();
        if report.max_us() > GATE_US {
            wrong.push(format!(
                "{name}: the longest period is {} us, the gate is {GATE_US} us",
                report.max_us()
            ));
        }
        if report.late() > 0 {
            wrong.push(format!("{name}: {} late periods", report.late()));
        }
        // A budget spent once in a phase of load is demand at the edge of the budget and is told;
        // in a rest phase it is the switch's own doing and the gate refuses it (note 14.1),
        // outside the one window of a renewal of the neighbour entries (stafeto#1310).
        if matches!(phase, Phase::Quiet | Phase::Control) {
            wrong.extend(rest_overruns(report).map(|w| format!("{name}: {w}")));
        }
    }
    wrong
}

/// The longest window of a renewal a rest phase may hold.
const RENEWAL_WINDOW_US: u64 = 10_000;

/// The most own time of the switch in a window of `length` us: 300 us and 15 in 100 of it.
fn renewal_own_bound(length: u64) -> u64 {
    300 + length * 15 / 100
}

/// What a rest phase's report says against the gate about the switch's budget. It holds one
/// renewal of the neighbour entries, and the budget may run out inside its window alone: twice,
/// since a budget split into two pieces counts one shortage for each (#1310), with the window
/// and the switch's own time in it bounded. A line with neither figure allows once, and a log
/// with no line of renewals allows no overrun.
fn rest_overruns(report: &Report) -> Option<String> {
    let spent = report.spent();
    let Some((renewals, inside)) = report.renewals() else {
        return (spent > 0).then(|| format!("the switch's budget ran out {spent} times"));
    };
    if spent != inside {
        return Some(format!(
            "the switch's budget ran out {spent} times, {inside} of them in the window of a renewal"
        ));
    }
    if renewals != 1 {
        return Some(format!(
            "{renewals} renewals of the neighbour entries, a rest phase holds 1"
        ));
    }
    let allowed = match report.kinds[0].renewal_times {
        None => 1,
        Some((length, _)) if length > RENEWAL_WINDOW_US => {
            return Some(format!(
                "the window of a renewal lasted {length} us, over {RENEWAL_WINDOW_US} us"
            ));
        }
        Some((length, own)) if own > renewal_own_bound(length) => {
            return Some(format!(
                "the switch worked {own} us in the window of a renewal of {length} us, over {} us",
                renewal_own_bound(length)
            ));
        }
        Some(_) => 2,
    };
    (inside > allowed).then(|| {
        format!(
            "the switch's budget ran out {inside} times in the window of a renewal, over {allowed}"
        )
    })
}

/// The share of late periods of a phase, as a fraction (0 for none).
fn late_share(report: &Report) -> f64 {
    match report.periods() {
        0 => 0.0,
        n => report.late() as f64 / n as f64,
    }
}

/// The warnings of the mode `two`: a phase of load whose share of late periods is above
/// `SHARE_FACTOR` times the control's. The control with no late period at all warns for any late
/// period of the load. Never an error: the host's load enters these numbers.
pub fn share_warnings(result: &RunResult) -> Vec<String> {
    let Some((_, control)) = result.phases.iter().find(|(p, _)| *p == Phase::Control) else {
        return Vec::new();
    };
    let base = late_share(control);
    result
        .phases
        .iter()
        .filter(|(p, _)| p.pace().is_some())
        .filter_map(|(p, r)| {
            let share = late_share(r);
            (share > base * SHARE_FACTOR && r.late() > 0).then(|| {
                format!(
                    "{}: the late share is {:.3} %, the control's is {:.3} % (more than {SHARE_FACTOR} times)",
                    p.name(),
                    share * 100.0,
                    base * 100.0
                )
            })
        })
        .collect()
}

// ---- the commands --------------------------------------------------------------------------

/// `show FILE`: the tables of the runs a console log holds (the log of an earlier run of this
/// command, each run started by the line of the host's load): for the records, and for a look at
/// a log with the tables as they are made now.
fn show(file: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    const START: &str = "switch-response: host load at the start of the run: ";
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with(START))
        .map(|(i, _)| i)
        .collect();
    for (n, from) in starts.iter().enumerate() {
        let to = starts.get(n + 1).copied().unwrap_or(lines.len());
        let head = &lines[*from][START.len()..];
        let load = head.split(" (").next().unwrap_or("").to_owned();
        let label = head
            .split(" (")
            .nth(1)
            .unwrap_or("")
            .trim_end_matches(')')
            .to_owned();
        let all = reports(&lines[*from..to])?;
        // The first report only starts the phases.
        if all.len() < PHASES.len() + 1 {
            return Err(format!(
                "run {}: {} reports, wanted {}",
                n + 1,
                all.len(),
                PHASES.len() + 1
            ));
        }
        let mode = if label.contains("MTTCG") {
            Mode::Two
        } else if label.contains("unpaced") {
            Mode::OneFlood
        } else if label.contains("with the stream") {
            Mode::OneStream
        } else {
            Mode::One
        };
        let result = RunResult {
            mode,
            broken: label.contains("below the stack"),
            load,
            seconds: 0,
            dump: Vec::new(),
            aligned: None,
            phases: PHASES
                .iter()
                .copied()
                .zip(all.into_iter().skip(1))
                .collect(),
        };
        println!(
            "{}",
            table(&result, &format!("run {} of the log {file}", n + 1))
        );
        println!("{}", ratios(&result));
    }
    Ok(())
}

const USAGE: &str = "usage: cargo xtask switch-response [one [RUNS] | one-stream [RUNS] | one-flood [RUNS] | two [RUNS] | stamps [RUNS] | stamps-short [RUNS] | aligned-gate --before FILE... --after FILE... | break [one|one-stream|one-flood|two] | break-rest-load [quiet|control] | break-renewal [quiet|control] | show FILE | all]";

/// `all`: three runs on one CPU without the stream and three with it, two on two, and the break.
const ONE_RUNS: usize = 3;
const TWO_RUNS: usize = 2;
/// The mode of `break`: the switch moved below the stack shows only where the stack has work.
const BREAK_MODE: Mode = Mode::OneFlood;
/// The percentile of the steps of the unpaced load that `break` compares.
const BREAK_PCT: u64 = 75;

fn runs(rig: &Rig, mode: Mode, count: usize) -> Result<Vec<RunResult>, String> {
    let mut results = Vec::new();
    let mut thin: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let mut unproven: Vec<String> = Vec::new();
    for n in 1..=count {
        let r = run_once(rig, mode, false)?;
        println!(
            "{}",
            table(&r, &format!("switch-response run {n} of {count}"))
        );
        println!("{}", ratios(&r));
        if let Some(a) = &r.aligned {
            println!("{}", switch_aligned::text(a));
            if a.two_cpus
                && let Some((_, control)) = r.phases.iter().find(|(p, _)| *p == Phase::Control)
            {
                println!("{}", switch_aligned::verdict(a, control));
            }
            let want = switch_aligned::knob("STAFETO_SWR_ALIGNED_REPS", switch_aligned::REPS);
            // The periods the timer began at the points the clients aim at: all the grid on one
            // CPU, every second point (the windows) on two.
            let began = if a.two_cpus {
                a.report.kinds[0].window
            } else {
                a.report.kinds[0].grid
            };
            for w in switch_aligned::unbuilt(&a.overruns, began, want) {
                println!(
                    "switch-response: run {n}: the coincidence of the aligned phase was not built: {w}"
                );
                // Under MTTCG the numbers are told and no more.
                if !a.two_cpus {
                    unproven.push(format!("run {n}: {w}"));
                }
            }
            let want = switch_aligned::knob("STAFETO_SWR_ALIGNED_REPS", switch_aligned::REPS);
            if a.reps.len() != want as usize {
                unproven.push(format!(
                    "run {n}: the program said {} repetitions of {want}",
                    a.reps.len()
                ));
            }
        }
        for busy in busy_phases(&r) {
            println!(
                "switch-response: run {n}: {busy}: the switch blocked fewer than {MIN_PERIODS} times in the phase: it was busy through it, its periods are few and long"
            );
        }
        thin.extend(thin_phases(&r).into_iter().map(|t| format!("run {n}: {t}")));
        if mode == Mode::One {
            let wrong = gate(&r);
            for w in &wrong {
                println!("switch-response: run {n}: the gate fails: {w}");
            }
            if wrong.is_empty() {
                println!(
                    "switch-response: run {n}: the gate holds (every phase: the longest period at most {GATE_US} us, no late period; in the rest phases the switch's budget never ran out)"
                );
            }
            failed.extend(wrong.into_iter().map(|w| format!("run {n}: {w}")));
        }
        if mode == Mode::Two {
            for w in share_warnings(&r) {
                println!("switch-response: run {n}: WARNING: {w}");
            }
        }
        results.push(r);
    }
    if !thin.is_empty() {
        return Err(format!(
            "fewer than {MIN_STEPS} steps in a phase, which then says nothing: {thin:?}"
        ));
    }
    if !unproven.is_empty() {
        return Err(format!(
            "the aligned phase did not build the worst case, so its numbers say nothing: {unproven:?}"
        ));
    }
    if !failed.is_empty() {
        return Err(format!("the gate of the mode one fails: {failed:?}"));
    }
    Ok(results)
}

/// `break`: the image with the switch one level below the stack, and the normal image, each once
/// on one CPU under `-icount`; the longest response of the unpaced load must be longer with the
/// fault.
fn breaks(normal: &Rig, mode: Mode) -> Result<(), String> {
    let base = run_once(normal, mode, false)?;
    println!(
        "{}",
        table(&base, "switch-response break: the normal image")
    );
    let broken_rig = prepare(true)?;
    let broken = run_once(&broken_rig, mode, true)?;
    println!(
        "{}",
        table(&broken, "switch-response break: the image with the fault")
    );
    // The longest response is one sample and moves with the host's load; the body of the
    // distribution of the steps is what a switch below the stack changes (it waits for the
    // stack's time before its own), so the 75th percentile of the steps of the unpaced load
    // judges, and the longest step and period are told beside it.
    let (a, b) = (
        base.step_quantile_us(Phase::Unpaced, BREAK_PCT),
        broken.step_quantile_us(Phase::Unpaced, BREAK_PCT),
    );
    let (ma, mb) = (
        base.step_max_us(Phase::Unpaced),
        broken.step_max_us(Phase::Unpaced),
    );
    let (pa, pb) = (base.max_us(Phase::Unpaced), broken.max_us(Phase::Unpaced));
    if b <= a {
        return Err(format!(
            "{BREAK_FEATURE} did not show: the {BREAK_PCT}th percentile of the steps of the unpaced load is {b} us with the fault and {a} us without (the longest step {mb} us and {ma} us, the longest period {pb} us and {pa} us); the probe sees nothing"
        ));
    }
    println!(
        "switch-response break: {BREAK_FEATURE} is seen: the {BREAK_PCT}th percentile of the steps of the unpaced load grew from {a} us to {b} us (the longest step from {ma} us to {mb} us, the longest period from {pa} us to {pb} us)"
    );
    Ok(())
}

/// A rest phase that a break of the rest gate judges, and the phases its boot runs. The two are
/// two boots, so that two jobs of ci take them side by side.
#[derive(Clone, Copy)]
pub enum Rest {
    /// The quiet phase after the boot.
    Quiet,
    /// The loads and the quiet phase after them.
    Control,
}

impl Rest {
    fn phases(self) -> &'static [Phase] {
        match self {
            Rest::Quiet => &[Phase::Quiet],
            Rest::Control => &[Phase::Unpaced, Phase::Paced, Phase::Control],
        }
    }

    fn judged(self) -> Phase {
        match self {
            Rest::Quiet => Phase::Quiet,
            Rest::Control => Phase::Control,
        }
    }
}

/// One run of the mode `one` on the image whose switch has the fault `feature`: what the gate says
/// of it, after `shows` found the fault in the words about the rest phase of `rest`.
fn rest_break(
    name: &str,
    feature: &'static str,
    rest: Rest,
    shows: impl Fn(&str, &str) -> bool,
) -> Result<(), String> {
    let mut programs = programs_of(false, Stamps::No);
    for p in programs.iter_mut().filter(|p| p.1 == "netd") {
        let mut features = p.3.to_vec();
        features.push(feature);
        p.3 = Box::leak(features.into_boxed_slice());
    }
    let rig = prepare_image(IMAGE_REST, programs, Stamps::No)?;
    let run = run_phases(&rig, Mode::One, false, rest.phases(), false)?;
    println!(
        "{}",
        table(
            &run,
            &format!("switch-response {name}: the image with the fault")
        )
    );
    let wrong = gate(&run);
    let phase = rest.judged().name();
    if !wrong.iter().any(|w| shows(w, phase)) {
        return Err(format!(
            "{feature} did not show in the phase {phase}: the gate says {wrong:?}"
        ));
    }
    println!("switch-response {name}: {feature} is seen: {wrong:?}");
    Ok(())
}

/// `break-rest-load`: the image whose switch holds its CPU for 450 us once a second. The gate has
/// to name an overrun outside the window of a renewal in the rest phase of `rest`.
pub fn rest_load_break(rest: Rest) -> Result<(), String> {
    rest_break("break-rest-load", REST_LOAD_FEATURE, rest, |w, phase| {
        w.starts_with(&format!("{phase}: the switch's budget ran out"))
            && w.contains("in the window of a renewal")
    })
}

/// `break-renewal`: the image whose switch works past the bound of each window of a renewal before
/// it closes it. The gate has to name the own time of the window in the rest phase of `rest`.
pub fn renewal_break(rest: Rest) -> Result<(), String> {
    rest_break("break-renewal", RENEWAL_WORK_FEATURE, rest, |w, phase| {
        w.starts_with(&format!("{phase}: the switch worked"))
    })
}

/// `stamps` and `stamps-short`: runs of the mode `one` on the image with the time stamps of the
/// kernel, each ending in the list of the threads that held CPU 0 in the first step of the switch
/// longer than 2 ms (500 us), after the quiet phase.
fn stamps(count: usize, which: Stamps) -> Result<(), String> {
    let what = if which == Stamps::Short {
        "500 us"
    } else {
        "2 ms"
    };
    let rig = prepare_of(false, which)?;
    for n in 1..=count {
        let r = run_once(&rig, Mode::One, false)?;
        println!(
            "{}",
            table(&r, &format!("switch-response stamps run {n} of {count}"))
        );
        match crate::switch_stamps::report(&r.dump) {
            Some(text) => println!("switch-response stamps run {n}:\n{text}"),
            None => println!(
                "switch-response stamps run {n}: no step of the switch was longer than {what} after the quiet phase, or the dump has no records"
            ),
        }
    }
    Ok(())
}

/// The rest phases of a break of the rest gate that the words name: one of the two, or both.
fn rests(words: &[String], run: fn(Rest) -> Result<(), String>) -> Result<(), String> {
    match words {
        [] => run(Rest::Quiet).and_then(|()| run(Rest::Control)),
        [w] if w == "quiet" => run(Rest::Quiet),
        [w] if w == "control" => run(Rest::Control),
        _ => Err(USAGE.to_owned()),
    }
}

pub fn command(args: &[String]) -> Result<(), String> {
    let count = |rest: &[String], default: usize| -> Result<usize, String> {
        match rest {
            [] => Ok(default),
            [n] => n
                .parse()
                .map_err(|_| format!("{USAGE}: {n:?} is no number")),
            _ => Err(USAGE.to_owned()),
        }
    };
    let rig = || prepare(false);
    match args.first().map(String::as_str) {
        None | Some("all") if args.len() <= 1 => {
            let rig = rig()?;
            // Every part runs; the first error is the result, after the others have said theirs.
            let parts = [
                runs(&rig, Mode::One, ONE_RUNS).map(drop),
                runs(&rig, Mode::OneStream, ONE_RUNS).map(drop),
                runs(&rig, Mode::Two, TWO_RUNS).map(drop),
                breaks(&rig, BREAK_MODE),
            ];
            parts.into_iter().collect::<Result<(), String>>()
        }
        Some("one") => {
            let rig = rig()?;
            runs(&rig, Mode::One, count(&args[1..], ONE_RUNS)?).map(drop)
        }
        Some("show") if args.len() == 2 => show(&args[1]),
        Some("one-stream") => {
            let rig = rig()?;
            runs(&rig, Mode::OneStream, count(&args[1..], ONE_RUNS)?).map(drop)
        }
        Some("one-flood") => {
            let rig = rig()?;
            runs(&rig, Mode::OneFlood, count(&args[1..], 1)?).map(drop)
        }
        Some("two") => {
            let rig = rig()?;
            runs(&rig, Mode::Two, count(&args[1..], TWO_RUNS)?).map(drop)
        }
        Some("break-rest-load") => rests(&args[1..], rest_load_break),
        Some("break-renewal") => rests(&args[1..], renewal_break),
        Some("aligned-gate") => crate::switch_gate::command(&args[1..]),
        Some("stamps") => stamps(count(&args[1..], 1)?, Stamps::Long),
        Some("stamps-short") => stamps(count(&args[1..], 1)?, Stamps::Short),
        Some("break") => {
            let mode = match args.get(1).map(String::as_str) {
                None => BREAK_MODE,
                Some("one") => Mode::One,
                Some("one-stream") => Mode::OneStream,
                Some("one-flood") => Mode::OneFlood,
                Some("two") => Mode::Two,
                Some(_) => return Err(USAGE.to_owned()),
            };
            breaks(&rig()?, mode)
        }
        _ => Err(USAGE.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_echo_is_no_number_of_the_reporter() {
        assert_eq!(reporter_pid("swr-pid-17\r"), Some(17));
        for line in [
            "switch-probe reporter & echo swr-pid-$!",
            "switch-probe reporter & echo swr-pid-rc: stamp accounts 1.72",
        ] {
            assert_eq!(reporter_pid(line), None);
        }
    }

    /// The lines of one report as the service says them (the text of `netd::response`), the
    /// steps with none.
    fn report_lines(seq: u32, timer: &[u64; 32], event: &[u64; 32]) -> Vec<String> {
        let mut lines = Vec::new();
        for (kind, hist) in [("timer", timer), ("event", event), ("step", &[0; 32])] {
            let periods: u64 = hist.iter().sum();
            lines.push(format!(
                "{PREFIX}{seq} {kind} periods {periods} max 1234 p99 50 late 2 skipped 1 drops 7 ago 5"
            ));
            if kind == "timer" {
                lines.push(format!("{PREFIX}{seq} timer spent 3 grid 2 gridmax 450 window 1 windowlate 1 windowmax 1500"));
            }
            if kind == "step" {
                lines.push(format!("{PREFIX}{seq} step own max 13374 over 1"));
                lines.push(format!(
                    "{PREFIX}{seq} step worst wall 16241 own 12727 first 1 left 0 state 2 pending 3 overruns 14874"
                ));
                lines.push(format!(
                    "{PREFIX}{seq} step inrun wall 1200 own 3000 first 0 left 5 state 1 pending 2 overruns 14880"
                ));
            }
            for row in 0..BUCKETS / ROW {
                let values: Vec<String> = hist[row * ROW..(row + 1) * ROW]
                    .iter()
                    .map(u64::to_string)
                    .collect();
                lines.push(format!(
                    "{PREFIX}{seq} {kind} hist {} {}",
                    row * ROW,
                    values.join(",")
                ));
            }
        }
        lines
    }

    fn hist(at: usize, n: u64) -> [u64; 32] {
        let mut h = [0; 32];
        h[at] = n;
        h
    }

    #[test]
    fn the_lines_of_a_report_make_it() {
        let lines = report_lines(3, &hist(0, 98), &hist(31, 2));
        let all = reports(&lines).unwrap();
        assert_eq!(all.len(), 1);
        let r = &all[0];
        assert_eq!(r.seq, 3);
        assert_eq!(r.kinds[0].periods, 98);
        assert_eq!(r.kinds[0].drops, 7);
        assert_eq!(r.kinds[1].hist[31], 2);
        assert_eq!(r.periods(), 100);
        assert_eq!(r.max_us(), 1234);
        assert_eq!(
            r.late(),
            4,
            "the periods of both kinds: the steps are not in it"
        );
    }

    #[test]
    fn a_line_glued_to_another_programs_text_still_counts() {
        let mut lines = report_lines(1, &hist(1, 5), &hist(2, 5));
        lines[3] = format!("Lxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx{}", lines[3]);
        let all = reports(&lines).unwrap();
        assert_eq!(all[0].kinds[0].hist[8], 0);
        assert_eq!(all[0].periods(), 10);
    }

    #[test]
    fn a_report_with_a_line_missing_is_an_error() {
        let mut lines = report_lines(1, &hist(1, 5), &hist(2, 5));
        lines.remove(4);
        assert!(reports(&lines).unwrap_err().contains("not whole"));
        // The report is not whole either when the last kind is missing.
        let short = report_lines(1, &hist(1, 5), &hist(2, 5))[..18].to_vec();
        assert!(reports(&short).unwrap_err().contains("not whole"));
    }

    #[test]
    fn the_reports_come_in_the_order_of_their_numbers() {
        let mut lines = report_lines(2, &hist(1, 5), &hist(2, 5));
        lines.extend(report_lines(1, &hist(3, 4), &hist(4, 4)));
        let all = reports(&lines).unwrap();
        assert_eq!(all.iter().map(|r| r.seq).collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn a_bad_row_is_an_error() {
        let mut lines = report_lines(1, &hist(1, 5), &hist(2, 5));
        lines[1] = format!("{PREFIX}1 timer hist 2 1,2,3,4");
        assert!(reports(&lines).unwrap_err().contains("does not fit"));
    }

    #[test]
    fn the_p99_of_both_kinds_is_the_edge_of_the_bucket_of_the_99th_period() {
        let lines = report_lines(1, &hist(0, 60), &hist(4, 40));
        let r = &reports(&lines).unwrap()[0];
        // 60 in bucket 0 and 40 in bucket 4: the 99th of 100 is in bucket 4.
        assert_eq!(r.period_kind().quantile_us(99), (5 * BUCKET_US, false));
        let lines = report_lines(1, &hist(0, 99), &hist(31, 1));
        let r = &reports(&lines).unwrap()[0];
        assert_eq!(r.period_kind().quantile_us(99), (BUCKET_US, false));
        let lines = report_lines(1, &hist(0, 90), &hist(31, 10));
        let r = &reports(&lines).unwrap()[0];
        // The last bucket has no upper edge.
        assert_eq!(r.period_kind().quantile_text(99), ">775");
    }

    #[test]
    fn a_percentile_is_the_upper_edge_of_its_bucket() {
        let mut k = Kind::default();
        assert_eq!(k.quantile_us(75), (0, false));
        k.hist[1] = 50;
        k.hist[4] = 30;
        k.hist[8] = 20;
        k.max_us = 4_000;
        assert_eq!(k.quantile_us(50), (2 * BUCKET_US, false));
        assert_eq!(k.quantile_us(75), (5 * BUCKET_US, false));
        assert_eq!(k.quantile_us(99), (9 * BUCKET_US, false));
        k.hist[31] = 100;
        // The last bucket has no upper edge: the percentile is at least its lower edge.
        assert_eq!(k.quantile_us(99), (775, true));
        assert_eq!(k.quantile_text(99), ">775");
        assert_eq!(k.quantile_text(50), "225");
    }

    #[test]
    fn the_break_judges_the_body_of_the_steps_not_the_longest_one() {
        let mut slow = result([1, 1, 1, 1]);
        let mut fast = result([1, 1, 1, 1]);
        for (r, bucket) in [(&mut fast, 2), (&mut slow, 5)] {
            r.phases[1].1.kinds[STEP].hist = [0; 32];
            r.phases[1].1.kinds[STEP].hist[bucket] = 100;
        }
        assert!(
            slow.step_quantile_us(Phase::Unpaced, BREAK_PCT)
                > fast.step_quantile_us(Phase::Unpaced, BREAK_PCT)
        );
    }

    #[test]
    fn the_loads_are_the_ones_the_note_names() {
        let c = load_commands(0);
        assert_eq!(c[0], "switch-probe load-files 4 20 0 & a=$!");
        assert_eq!(c[1], "switch-probe load-pipes 2 20 0 & b=$!");
        assert_eq!(c[2], "switch-probe load-tty 20 0 & c=$!");
        assert!(c[3].starts_with("wait $a && wait $b && wait $c && "));
        assert_eq!(load_commands(100)[2], "switch-probe load-tty 20 100 & c=$!");
        assert_eq!(Phase::Unpaced.pace(), Some(0));
        assert_eq!(Phase::Paced.pace(), Some(100));
        assert_eq!(Phase::Quiet.pace(), None);
        assert_eq!(Phase::Control.pace(), None);
    }

    #[test]
    fn a_torn_line_of_a_load_does_not_decide_the_end_of_the_loads() {
        // The console of the run of #1319: the terminal load wrote into the line of the file load.
        let torn = ["switch-probe: loaLxxxxxxxx", "d FILES done ops 8926"];
        let whole = "switch-probe: load TTY done ops 6810";
        for line in torn.iter().chain([&whole]) {
            assert_eq!(loads_end(line), None, "{line}");
        }
        // The line as typed does not tell, what the shell prints does.
        let typed = &load_commands(0)[3];
        assert_eq!(loads_end(typed), None);
        let printed = typed.replace("''", "");
        assert!(printed.contains("switch-loads-ended"));
        assert_eq!(loads_end("switch-loads-ended"), Some(true));
        assert_eq!(loads_end("switch-loads-failed"), Some(false));
    }

    fn result(maxima: [u64; 4]) -> RunResult {
        let phases = PHASES
            .iter()
            .zip(maxima)
            .map(|(p, max)| {
                let mut r =
                    reports(&report_lines(1, &hist(0, 6000), &hist(1, 6000))).unwrap()[0].clone();
                r.kinds[0].max_us = max;
                r.kinds[1].max_us = 0;
                r.kinds[2].periods = 20_000;
                (*p, r)
            })
            .collect();
        RunResult {
            mode: Mode::Two,
            broken: false,
            load: "1 2 3".into(),
            seconds: 1,
            phases,
            dump: Vec::new(),
            aligned: None,
        }
    }

    #[test]
    fn the_ratios_are_against_the_control_phase() {
        let r = result([100, 400, 200, 100]);
        let text = ratios(&r);
        assert!(text.contains("load unpaced"), "{text}");
        assert!(text.contains("4.00"), "{text}");
        assert!(text.contains("2.00"), "{text}");
        assert_eq!(r.max_us(Phase::Unpaced), 400);
    }

    #[test]
    fn a_phase_with_too_few_periods_is_told() {
        let mut r = result([1, 1, 1, 1]);
        assert!(thin_phases(&r).is_empty());
        assert!(busy_phases(&r).is_empty());
        r.phases[2].1.kinds[2].periods = 10;
        assert_eq!(thin_phases(&r).len(), 1);
        r.phases[1].1.kinds[0].periods = 5;
        r.phases[1].1.kinds[1].periods = 5;
        assert_eq!(busy_phases(&r).len(), 1);
    }

    #[test]
    fn the_table_has_a_line_for_each_phase_and_kind() {
        let text = table(&result([1, 2, 3, 4]), "run");
        assert_eq!(text.matches("timer").count(), 4);
        assert_eq!(text.matches("event").count(), 4);
        assert_eq!(text.matches(" step ").count(), 4);
        assert!(text.contains("quiet (control)"));
    }

    #[test]
    fn the_images_are_the_try_outs_twins() {
        assert!(is_image(IMAGE) && is_image(IMAGE_BREAK));
        assert!(!is_image(crate::net_try::IMAGE));
        assert_eq!(crate::rootfs::twin(IMAGE), crate::net_try::IMAGE);
        assert_eq!(crate::rootfs::twin(IMAGE_BREAK), crate::net_try::IMAGE);
    }

    #[test]
    fn the_break_builds_the_service_with_both_features_and_the_others_with_one() {
        let netd = |broken| {
            programs_of(broken, Stamps::No)
                .iter()
                .find(|p| p.1 == "netd")
                .map(|p| p.3)
                .unwrap()
        };
        assert_eq!(netd(false), &[FEATURE]);
        assert_eq!(netd(true), &[FEATURE, BREAK_FEATURE]);
    }

    #[test]
    fn the_image_of_the_time_stamps_has_them_in_the_service_and_in_init() {
        let list = programs_of(false, Stamps::Long);
        let features = |name: &str| list.iter().find(|p| p.1 == name).map(|p| p.3).unwrap();
        assert_eq!(features("netd"), &[FEATURE, STAMPS_FEATURE]);
        assert!(features("init").contains(&"bench-stamps"));
        // The other images give init no such feature.
        let plain = programs_of(false, Stamps::No);
        let init = plain.iter().find(|p| p.1 == "init").map(|p| p.3).unwrap();
        assert!(!init.contains(&"bench-stamps"));
        // The short step adds its feature to the long one's.
        let short = programs_of(false, Stamps::Short);
        let netd = short.iter().find(|p| p.1 == "netd").map(|p| p.3).unwrap();
        assert_eq!(netd, &[FEATURE, STAMPS_FEATURE, STAMPS_SHORT_FEATURE]);
        assert!(is_image(IMAGE_STAMPS));
        assert_eq!(crate::rootfs::twin(IMAGE_STAMPS), crate::net_try::IMAGE);
    }

    #[test]
    fn the_mode_one_writes_the_calibrated_entries_and_the_others_keep_theirs() {
        // Four entries are one step of the switch under -icount, half its budget of 400 us.
        assert_eq!(ENTRIES_ONE, 4);
        assert_eq!(ENTRIES_ICOUNT, 32);
        assert_eq!(levels::NETD_SWITCH.budget().c_ns, 400_000);
    }

    #[test]
    fn the_times_the_budget_ran_out_come_with_the_timer_periods() {
        let all = reports(&report_lines(1, &hist(0, 98), &hist(31, 2))).unwrap();
        assert_eq!(all[0].kinds[0].spent, 3);
        assert_eq!(
            (all[0].kinds[0].grid, all[0].kinds[0].grid_max_us),
            (2, 450)
        );
        assert_eq!(all[0].spent(), 3);
        // A log from before the line existed has none, and says 0.
        let mut old = report_lines(1, &hist(0, 98), &hist(31, 2));
        old.retain(|l| !l.contains(" spent "));
        assert_eq!(reports(&old).unwrap()[0].spent(), 0);
        let mut bad = report_lines(1, &hist(0, 98), &hist(31, 2));
        bad.push(format!("{PREFIX}1 timer spent many grid 1 gridmax 1"));
        assert!(reports(&bad).unwrap_err().contains("overruns"));
    }

    /// A run whose phases have `late` late periods, longest period `max` and `spent` overruns of the
    /// switch's budget, each of 10 000 periods.
    fn phased(max: [u64; 4], late: [u64; 4], spent: [u64; 4]) -> RunResult {
        let mut r = result(max);
        for (i, (_, report)) in r.phases.iter_mut().enumerate() {
            report.kinds[0].periods = 10_000;
            report.kinds[0].late = late[i];
            report.kinds[0].spent = spent[i];
            report.kinds[1].late = 0;
            report.kinds[1].periods = 0;
        }
        r
    }

    #[test]
    fn the_gate_wants_every_phase_inside_the_period_with_no_late_period_and_no_overrun() {
        assert!(gate(&phased([900, 1000, 800, 700], [0; 4], [0; 4])).is_empty());
        let wrong = gate(&phased([900, 1001, 800, 700], [0; 4], [0; 4]));
        assert_eq!(wrong.len(), 1, "{wrong:?}");
        assert!(wrong[0].contains("load unpaced"), "{wrong:?}");
        // A budget spent in a phase of load is told and no more; in the rest phases it fails.
        assert!(gate(&phased([1; 4], [0; 4], [0, 4, 1, 0])).is_empty());
        let wrong = gate(&phased([1; 4], [0, 0, 0, 2], [3, 0, 0, 0]));
        assert_eq!(wrong.len(), 2, "{wrong:?}");
        assert!(
            wrong
                .iter()
                .any(|w| w.starts_with("quiet:") && w.contains("budget"))
        );
        assert!(
            wrong
                .iter()
                .any(|w| w.contains("control") && w.contains("late"))
        );
    }

    #[test]
    fn a_rest_phase_bounds_the_overruns_and_the_work_of_the_window_of_its_one_renewal() {
        // Spent, renewals, spent in the windows and their length and work, in both rest phases.
        let judged = |spent: u64, renewals: u64, inside: u64, times: Option<(u64, u64)>| {
            let mut r = phased([1; 4], [0; 4], [spent, 0, 0, spent]);
            for (_, report) in r.phases.iter_mut() {
                report.kinds[0].renewals = Some((renewals, inside));
                report.kinds[0].renewal_times = times;
            }
            gate(&r)
        };
        let good = Some((5_460, 955));
        assert!(judged(2, 1, 2, good).is_empty());
        assert!(judged(1, 1, 1, good).is_empty());
        assert!(judged(1, 1, 1, None).is_empty());
        assert!(judged(0, 1, 0, good).is_empty());
        assert!(judged(2, 1, 2, Some((10_000, 1_800))).is_empty());
        for (spent, renewals, inside, times) in [
            (3, 1, 3, good),
            (2, 1, 1, good),
            (2, 1, 2, None),
            (0, 0, 0, good),
            (0, 2, 0, good),
            (2, 1, 2, Some((6_000, 1_500))),
            (2, 1, 2, Some((10_001, 955))),
        ] {
            let wrong = judged(spent, renewals, inside, times);
            assert_eq!(
                wrong.len(),
                2,
                "{spent}/{renewals}/{inside}/{times:?}: {wrong:?}"
            );
        }
        // A log with no line of renewals allows none.
        assert_eq!(gate(&phased([1; 4], [0; 4], [1, 0, 0, 0])).len(), 1);
    }

    #[test]
    fn the_line_of_renewals_is_read() {
        let hist = [0; 32];
        let mut lines = report_lines(3, &hist, &hist);
        assert_eq!(reports(&lines).unwrap()[0].renewals(), None);
        lines.push(format!("{PREFIX}3 timer renewals 1 renewalspent 2"));
        assert_eq!(reports(&lines).unwrap()[0].renewals(), Some((1, 2)));
        assert_eq!(reports(&lines).unwrap()[0].kinds[0].renewal_times, None);
        lines.push(format!(
            "{PREFIX}3 timer renewals 1 renewalspent 2 renewalus 5460 renewalown 955"
        ));
        assert_eq!(
            reports(&lines).unwrap()[0].kinds[0].renewal_times,
            Some((5_460, 955))
        );
        lines.push(format!(
            "{PREFIX}3 timer renewals 1 renewalspent 2 renewalus 5460"
        ));
        assert!(reports(&lines).is_err());
        lines.pop();
        lines.push(format!("{PREFIX}3 timer renewals 1"));
        assert!(reports(&lines).is_err());
    }

    #[test]
    fn the_two_cpu_mode_warns_when_the_late_share_of_a_load_is_over_one_and_a_fifth_of_the_control()
    {
        // The control: 10 late in 10 000. A load at 12 is at the limit, at 13 over it.
        assert!(share_warnings(&phased([1; 4], [0, 12, 12, 10], [0; 4])).is_empty());
        let w = share_warnings(&phased([1; 4], [0, 13, 9, 10], [0; 4]));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("load unpaced"), "{w:?}");
        // A control with none warns for any late period of a load, and the quiet phase is no load.
        assert_eq!(
            share_warnings(&phased([1; 4], [5, 1, 0, 0], [0; 4])).len(),
            1
        );
    }

    #[test]
    fn the_period_is_the_one_of_the_service() {
        assert_eq!(BUCKETS, netd::response::BUCKETS);
        assert_eq!(BUCKET_US * 1_000, netd::response::BUCKET_NS);
        assert_eq!(ROW, netd::response::ROW);
        assert_eq!(KINDS, netd::response::NAMES);
    }
}
