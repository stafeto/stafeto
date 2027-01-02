// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask data-probe` and `cargo xtask data-crash [N]`: the data file service
//! (services/datafs, littlefs on the data partition of the disk service) on QEMU's `virt` with a disk
//! file (`qemu::store`) and the probe tests/data-probe.
//!
//! `data-probe`: the first run starts on a disk of zeros. The service writes a table with the
//! partitions `store` and `data` and formats `data`, the probe writes the series of 12 steps (files
//! made, written, synced, renamed, removed), and the machine ends. The second run starts on the same file:
//! the service only mounts, and the probe finds every step there, every file whole.
//!
//! `data-crash`: the service is built to stop after the sector of the volume that the point names
//! was written (`datafs/crash`), the write that holds it torn at the sector. The host reads the count
//! of sectors the series writes from a run that does not stop, spreads 12 points over it, and for
//! each one kills the machine on the service's line `datafs: crash point N` and starts it again on
//! the same file. The verifying probe finds a tree that is whole: the steps whose line `data-probe:
//! synced J` came out before the cut are all there, no file is torn, the next write goes through, and
//! the service mounted what was there and did not format it again.

use super::*;
use std::path::{Path, PathBuf};

const DATAFS_STACK_SIZE: u32 = 32 * 1024;
/// The stack of the probe. Its calls are nested: `verify` holds a reply of 1 KiB (`MESSAGE_MAX`) and
/// the checks of the version 3 series add `stat_of`, `Client::call` with its own reply and request
/// and the copies the `Result`s make, each of a kilobyte or more; 16 KiB (`CHILD_STACK_SIZE`) was
/// overrun by a write fault below the stack in the verifying boot. 32 KiB leaves the room of the
/// deepest chain (about 8 frames of 2 KiB) twice over.
const DATA_PROBE_STACK_SIZE: u32 = 32 * 1024;
const DISK_BYTES: u64 = 64 << 20;
const STEPS: u32 = 12;
/// The files of the tree after the 12 steps: f2 to f4, f6 to f8 and f10 to f12.
const FILES: u32 = 9;
/// The seconds the verifying boot of `probe` sleeps before its first request. The service walks the
/// volume once its queue has been quiet for 2 s (`datafs::idle::QUIET_NS`) from the end of its mount
/// work; 4 s leaves the mount work and the walk of this small volume (milliseconds) well inside it,
/// so the walk ends before the probe's first request and nothing waits behind it.
const VERIFY_WAIT_S: u32 = 4;
/// The longest the walk of the probe's volume may take, in milliseconds: the volume is a few MiB.
const WALK_MS_MAX: u64 = 1000;
const ENDS: &str = "init: data-probe ended: ";
const ENDED: &str = "init: data-probe ended: exit code 0, not restarted";
const POINTS: u64 = 12;
/// The tag of the service's lines of steps (rt::service::report_steps).
pub(crate) const DATAFS_TAG: &str = "17";
/// The kinds of the loop that the probe's two runs use: the methods of proto_data that the series
/// and the check send (the worker thread does the disk's work, so these steps are the queue's), the notices
/// with the heartbeat (64) and the notification the service marks as its own (65, the worker's DONE).
const STEP_KINDS: [(usize, &str); 21] = [
    (1, "Open"),
    (2, "Close"),
    (3, "Read"),
    (4, "Write"),
    (6, "Fsync"),
    (8, "Stat"),
    (10, "Mkdir"),
    (11, "Unlink"),
    (13, "Rename"),
    (14, "Readdir"),
    (19, "Clone"),
    (25, "Bind"),
    (26, "Chmod"),
    (36, "Window"),
    (37, "ReadInto"),
    (38, "PreadInto"),
    (39, "WriteFrom"),
    (41, "Release"),
    (42, "OpenNumbered"),
    (64, "the notices and the heartbeat"),
    (65, "the service's own step"),
];

/// The longest step of the loop for a method of version 4 (a part, WINDOW, OPEN_NUMBERED): the loop
/// copies the header and queues the job, as it does for READ and WRITE, so the goal is that of those,
/// 6,000 ticks, well inside 0.9 of term B (18,369). The bytes move in the worker.
const PART_STEP_MAX: u64 = 6_000;

/// The most kernel ticks a map or an unmap of a cell of 16 pages may take in a call that no step of
/// the loop started or ended in (the 12,000 ticks of the plan; term B is 20,410).
pub(crate) const CELL_QUIET_MAX: u64 = 12_000;

/// The cells the worker mapped and unmapped, in the lines of a run: the longest map and the longest
/// unmap, in ticks, of the calls with no preemption by the loop. The wall time of a call counts every
/// preemption in it and is only told (`cell_longest`, with the histograms); the kernel ticks of the
/// process in a call during which no step of the loop started or ended are judged against
/// `CELL_QUIET_MAX`. The run must show both.
pub(crate) fn cell_verdict(lines: &[String]) -> Result<(u64, u64), String> {
    let longest = |what: &str| -> Result<u64, String> {
        let key = format!("datafs: cell {what} quiet longest ");
        lines
            .iter()
            .filter_map(|l| {
                let at = l.find(&key)? + key.len();
                l[at..].split_whitespace().next()?.parse::<u64>().ok()
            })
            .max()
            .ok_or_else(|| format!("the data service: no line of the quiet longest cell {what}"))
    };
    let (map, unmap) = (longest("map")?, longest("unmap")?);
    for (what, ticks) in [("map", map), ("unmap", unmap)] {
        if ticks > CELL_QUIET_MAX {
            return Err(format!(
                "the data service: a cell {what} with no step of the loop in it took {ticks} kernel ticks, over {CELL_QUIET_MAX} (term B is {})",
                crate::TERM_B
            ));
        }
    }
    Ok((map, unmap))
}

/// The longest map and the longest unmap of a cell in the lines of a run (no judgement).
pub(crate) fn cell_longest(lines: &[String]) -> Result<(u64, u64), String> {
    let longest = |what: &str| -> Result<u64, String> {
        let key = format!("datafs: cell {what} longest ");
        lines
            .iter()
            .filter_map(|l| {
                let at = l.find(&key)? + key.len();
                l[at..].split_whitespace().next()?.parse::<u64>().ok()
            })
            .max()
            .ok_or_else(|| format!("the data service: no line of the longest cell {what}"))
    };
    Ok((longest("map")?, longest("unmap")?))
}

/// The portion of the data service in ticks: the copy of one block of 4 KiB with the logic of
/// littlefs around it, the longest the worker should compute between two waits for the disk. The
/// stretches the probe prints are wall time (preemptions and the volume's own work included), so
/// they are reported against it and judge nothing; the rule that judges is the CPU time of a job
/// by the budget of the worker, a later step.
const WORKER_STRETCH_MAX: u64 = 16_328;

/// The stretches of the worker in the lines of a run (`datafs: worker wall stretch <method>
/// <ticks> ticks`): the longest of each method, in the order they came. The run must show the parts
/// it made. The ticks are wall time of the stretch: a preemption by the loop or a client, and the
/// computing the volume needs (a creation, a first allocation), count in it, so the figure is an
/// upper bound that is reported and not yet a gate (`WORKER_STRETCH_MAX` is the goal).
pub(crate) fn worker_verdict(lines: &[String]) -> Result<Vec<(String, u64)>, String> {
    let key = "datafs: worker wall stretch ";
    let mut longest: Vec<(String, u64)> = Vec::new();
    for l in lines {
        let Some(at) = l.find(key) else { continue };
        let mut words = l[at + key.len()..].split_whitespace();
        let (Some(method), Some(ticks)) = (words.next(), words.next()) else {
            continue;
        };
        let Ok(ticks) = ticks.parse::<u64>() else {
            continue;
        };
        match longest.iter_mut().find(|(m, _)| m == method) {
            Some(known) if known.1 < ticks => known.1 = ticks,
            Some(_) => {}
            None => longest.push((method.to_owned(), ticks)),
        }
    }
    for method in ["WriteFrom", "ReadInto", "PreadInto"] {
        if !longest.iter().any(|(m, _)| m == method) {
            return Err(format!(
                "the data service: no stretch of the worker for {method}"
            ));
        }
    }
    Ok(longest)
}

/// The steps of the loop in the lines of the two runs: every kind the probe used came, and no step
/// is past 0.9 of term B (spec 3, section 6), the bound the other services' probes use.
fn steps_verdict(
    writing: &[String],
    verifying: &[String],
) -> Result<Vec<(usize, u64, u64)>, String> {
    let mut rows = longest_steps(writing, DATAFS_TAG);
    crate::step_line::within_b(writing, DATAFS_TAG, crate::step_line::Kinds::All)?;
    crate::step_line::within_b(verifying, DATAFS_TAG, crate::step_line::Kinds::All)?;
    for row in longest_steps(verifying, DATAFS_TAG) {
        match rows.iter_mut().find(|r| r.0 == row.0) {
            Some(known) if known.1 < row.1 => *known = row,
            Some(_) => {}
            None => rows.push(row),
        }
    }
    for (kind, name) in STEP_KINDS {
        if !rows.iter().any(|(k, ..)| *k == kind) {
            return Err(format!("the data service: no step {name}: {rows:?}"));
        }
    }
    if let Some(row) = rows
        .iter()
        .find(|r| (36..=42).contains(&r.0) && r.1 > PART_STEP_MAX)
    {
        return Err(format!(
            "the data service: a step of a method of version 4 past {PART_STEP_MAX} ticks: {row:?}"
        ));
    }
    if let Some(row) = rows.iter().find(|r| r.1 > blk_probe::STEP_MAX) {
        return Err(format!(
            "the data service: a step past 0.9 of term B ({}): {row:?}",
            blk_probe::STEP_MAX
        ));
    }
    Ok(rows)
}

/// The breaks of the service the boots of `fill breaks` may carry: none, or the feature of the datafsd
/// build.
const FILL_BREAKS: [&str; 3] = [
    "break-datafs-statfs-walks",
    "break-datafs-walk-wake-lost",
    "break-datafs-walk-wait-never-holds",
];

const fn programs(crash: bool, extra: Option<usize>) -> [ImageProgram; 5] {
    // The crash runs stop the machine at a sector and count nothing else; the others print the
    // longest step of each kind of the request loop (rt's step-stats).
    let datafs: &'static [&'static str] = if crash {
        &["crash"]
    } else if let Some(k) = extra {
        match k {
            0 => &["steps", "probe-restart", FILL_BREAKS[0]],
            1 => &["steps", "probe-restart", FILL_BREAKS[1]],
            _ => &["steps", "probe-restart", FILL_BREAKS[2]],
        }
    } else {
        &["steps", "probe-restart"]
    };
    [
        ("init", "init", INIT_STACK_SIZE, &["table-data-probe"]),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("virtio-blk", "virtio-blk", blk_probe::BLK_STACK_SIZE, &[]),
        ("datafsd", "datafsd", DATAFS_STACK_SIZE, datafs),
        ("data-probe", "data-probe", DATA_PROBE_STACK_SIZE, &[]),
    ]
}
const fn lease_programs(datafs: &'static [&'static str]) -> [ImageProgram; 5] {
    let mut programs = programs(false, None);
    programs[3].3 = datafs;
    programs
}
pub const PROGRAMS: [ImageProgram; 5] = programs(false, None);
const PROGRAMS_LEASE: [ImageProgram; 5] = lease_programs(&[]);
const PROGRAMS_LEASE_BROKEN: [ImageProgram; 5] = lease_programs(&[LEASE_BREAK]);
const PROGRAMS_LEASE_NO_TURNS: [ImageProgram; 5] = lease_programs(&[TURNS_BREAK]);
const PROGRAMS_CRASH: [ImageProgram; 5] = programs(true, None);
/// The service with each break of `FILL_BREAKS` (`data-probe fill breaks`).
const PROGRAMS_BROKEN: [[ImageProgram; 5]; 3] = [
    programs(false, Some(0)),
    programs(false, Some(1)),
    programs(false, Some(2)),
];
/// The break the boots carry: 0 none, k the feature `FILL_BREAKS[k - 1]`.
static FILL_BREAK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The programs of a run whose disk is a partition of the SD card (`xtask sd-probe`).
const fn card_programs(crash: bool) -> [ImageProgram; 5] {
    let mut list = programs(crash, None);
    list[0].3 = &["table-data-probe", "sd-disk"];
    list[2] = ("sd-blk", "sd-blk", blk_probe::BLK_STACK_SIZE, &[]);
    list
}
const PROGRAMS_CARD: [ImageProgram; 5] = card_programs(false);
const PROGRAMS_CARD_CRASH: [ImageProgram; 5] = card_programs(true);

thread_local! {
    /// The disk of the runs of this thread is the card (`on_card`).
    static ON_CARD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `f` with the disk of the data probe on the SD card.
pub fn on_card<T>(f: impl FnOnce() -> T) -> T {
    let before = ON_CARD.replace(true);
    let out = f();
    ON_CARD.set(before);
    out
}

fn card() -> bool {
    ON_CARD.get()
}

/// A new disk for a run: a file of zeros, or a card whose partition is zeros.
fn new_disk(disk: &Disk) -> Result<(), String> {
    if card() {
        crate::sd_probe::make_card(&disk.0, DISK_BYTES)
    } else {
        qemu::store_file(&disk.0, DISK_BYTES, true)
    }
}

/// The name of a boot image: the runs on the card keep their own.
fn image_file(name: &'static str) -> &'static str {
    if card() {
        Box::leak(format!("sd-{name}").into_boxed_str())
    } else {
        name
    }
}

/// The disk of a run: named by the process and the variant, removed at the end.
struct Disk(PathBuf);

impl Disk {
    fn new(what: &str) -> Disk {
        Disk(std::env::temp_dir().join(format!("stafeto-data-{}-{what}.img", crate::unique_id())))
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Built {
    kernel: Artifacts,
}

/// The image of a run: the probe in `mode` (`write` or `verify`, with the last step the host saw the
/// line of) and the service with or without the crash point.
fn image(
    name: &'static str,
    crash_at: Option<u64>,
    mode: &str,
    min: u32,
    wait_s: u32,
) -> Result<PathBuf, String> {
    let min = min.to_string();
    let wait = wait_s.to_string();
    let env = [
        ("STAFETO_DATA_PROBE_MODE", mode),
        ("STAFETO_DATA_PROBE_MIN", min.as_str()),
        ("STAFETO_DATA_PROBE_WAIT_S", wait.as_str()),
        // The version 3 series runs in the two boots of `probe` and not in the crash runs, whose
        // count of the sectors it would move.
        (
            "STAFETO_DATA_PROBE_V3",
            if crash_at.is_none()
                && !name.contains("crash")
                && !name.contains("fill")
                && !name.contains("settle")
                && !name.contains("first-write")
            {
                "1"
            } else {
                "0"
            },
        ),
    ];
    let programs: &'static [ImageProgram] = if card() {
        if crash_at.is_some() {
            &PROGRAMS_CARD_CRASH
        } else {
            &PROGRAMS_CARD
        }
    } else if crash_at.is_some() {
        &PROGRAMS_CRASH
    } else if let k @ 1.. = FILL_BREAK.load(std::sync::atomic::Ordering::Relaxed) {
        &PROGRAMS_BROKEN[k - 1]
    } else {
        &PROGRAMS
    };
    let image = write_boot_image_files(image_file(name), programs, BOOT_PROFILE, &env, Vec::new())?;
    if let Some(point) = crash_at {
        crate::write_mark(&image, "STAFETO-DATAFS-CRASH-AT=", &point.to_string(), 16)?;
    }
    Ok(image)
}

/// The machine of a run. With `icount` the clock follows the instructions, so the steps of the
/// request loop are the same in every run (the probe's two runs). The clock is the one of
/// `sleep=on` (the network probes' choice): while the guest waits for the disk in `wfi`, time
/// follows the host's, and does not jump to the guest's own deadline (the 10 s wait of datafs for
/// the disk service) before the completion of the host's file I/O comes (stafeto/stafeto#459).
fn machine(built: &Built, image: &Path, disk: &Path, icount: bool) -> Command {
    let mut cmd = qemu::command(&qemu::VIRT, &built.kernel.image, Some(image));
    cmd.args(qemu::HEADLESS);
    if card() {
        cmd.args(qemu::sd_card(disk));
    } else {
        cmd.args(qemu::store(disk, None));
    }
    if icount {
        cmd.args(["-icount", "shift=4,sleep=on"]);
    }
    cmd
}

/// A run until the probe ends well.
fn run_to_end(built: &Built, cmd: Command, what: &str) -> Result<Vec<String>, String> {
    run_to_end_within(built, cmd, what, BOOT_TIMEOUT * 6)
}

/// The boot ends on the line of the service that holds `marker` (the machine is stopped there), with
/// a limit of its own and the time the boot took told.
fn run_to_line(
    built: &Built,
    cmd: Command,
    what: &str,
    limit: std::time::Duration,
    marker: &str,
) -> Result<Vec<String>, String> {
    let started = std::time::Instant::now();
    let output = run_until(cmd, limit, Some(marker), &built.kernel.elf).map_err(|e| {
        format!(
            "data-probe ({what}): {e} (after {} s)",
            started.elapsed().as_secs()
        )
    })?;
    if !output.stopped_on_marker {
        return Err(format!(
            "data-probe ({what}): the line {marker:?} did not come in {} s",
            limit.as_secs()
        ));
    }
    println!(
        "data-probe fill: the {what} took {} s of {} s allowed",
        started.elapsed().as_secs(),
        limit.as_secs()
    );
    Ok(output.lines)
}

/// READY must come at once, whatever the volume holds: the mount work reads the mark and counts the
/// pairs (about two reads for each, 5,000 at the cap of 2,048), at most this long. The job comes
/// after it.
const READY_MS_MAX: u64 = 15_000;

/// The times of the converting boot: READY (`datafs: ready after N ms`, at most `READY_MS_MAX`) and
/// the job (`datafs: conversion ended after N ms, ...`).
fn conversion_times(lines: &[String]) -> Result<(u64, u64), String> {
    let number = |prefix: &str| {
        qemu::number_after(lines, prefix).ok_or_else(|| format!("no number after {prefix:?}"))
    };
    let ready = number("datafs: ready after ")?;
    let job = number("datafs: conversion ended after ")?;
    if ready > READY_MS_MAX {
        return Err(format!(
            "READY came after {ready} ms, over {READY_MS_MAX} ms: the conversion held it, or the count of pairs did"
        ));
    }
    Ok((ready, job))
}

/// The same with a limit of its own, and the time the boot took told: the boots of `fill` last
/// minutes (the conversion of a full volume holds READY for as long as it takes), and the whole
/// command has the 60 minutes of the probe workflow.
fn run_to_end_within(
    built: &Built,
    cmd: Command,
    what: &str,
    limit: std::time::Duration,
) -> Result<Vec<String>, String> {
    let started = std::time::Instant::now();
    let output = run_until(cmd, limit, Some(ENDS), &built.kernel.elf).map_err(|e| {
        format!(
            "data-probe ({what}): {e} (after {} s)",
            started.elapsed().as_secs()
        )
    })?;
    if limit > BOOT_TIMEOUT * 6 {
        println!(
            "data-probe fill: the {what} took {} s of {} s allowed",
            started.elapsed().as_secs(),
            limit.as_secs()
        );
    }
    if let Some(failed) = output
        .lines
        .iter()
        .find(|l| l.starts_with("data-probe: failed"))
    {
        return Err(format!("data-probe ({what}): {failed}"));
    }
    qemu::expect_stopped_on(&output, ENDED).map_err(|e| format!("data-probe ({what}): {e}"))?;
    Ok(output.lines)
}

fn has(lines: &[String], text: &str) -> bool {
    lines.iter().any(|l| l == text)
}

fn need(lines: &[String], wanted: &[String], what: &str) -> Result<(), String> {
    for text in wanted {
        if !has(lines, text) {
            let said: Vec<_> = lines
                .iter()
                .filter(|l| l.starts_with("datafs") || l.starts_with("data-probe"))
                .collect();
            return Err(format!(
                "data-probe ({what}): no line {text:?}; seen {said:?}"
            ));
        }
    }
    Ok(())
}

fn datafs_line(lines: &[String], prefix: &str) -> Option<String> {
    lines
        .iter()
        .find_map(|l| l.strip_prefix("datafs: ").filter(|r| r.starts_with(prefix)))
        .map(str::to_owned)
}

/// The line of the first walk of the volume, if the run has it (`datafs: first walk N blocks used,
/// M reads, T ms`, or that a request or the mount work made it). The worker walks after the queue
/// has been empty for 2 s (`datafs::idle::QUIET_NS`), and the probes end within seconds of READY, so
/// a run may end before the walk starts: no probe requires the line, and each checks what a run
/// does show. At most one line of the first walk, none that says it failed, and no more than
/// `MAX_YIELDS` lines of a walk stopped for a request. The lines of the services come glued to the
/// lines of a step under -icount, so the text is looked for inside the line. Returns the text from
/// `first walk` on when it is there.
pub(crate) fn first_walk(lines: &[String], what: &str) -> Result<Option<String>, String> {
    let said: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.find("datafs: first walk ").map(|at| &l[at..]))
        .collect();
    let stopped = lines
        .iter()
        .filter(|l| l.contains("datafs: walk stopped for a request"))
        .count();
    if stopped > 3 {
        return Err(format!(
            "data-probe ({what}): {stopped} walks stopped for a request, three tries at most"
        ));
    }
    match said.as_slice() {
        [] => Ok(None),
        [one] if one.contains("failed") => Err(format!("data-probe ({what}): {one}")),
        [one] => Ok(Some((*one).to_owned())),
        other => Err(format!(
            "data-probe ({what}): {} lines of the first walk, one at most: {other:?}",
            other.len()
        )),
    }
}

/// The numbers of a line of a walk that ran to its end: `first walk N blocks used, M reads, T ms`
/// (the line a real walk prints; the lines that say a request or the mount work made the walk, that
/// say it failed, or that say a request stopped tries of it, have other tails).
fn parse_walk(text: &str) -> Option<(u64, u64, u64)> {
    let rest = text.strip_prefix("first walk ")?;
    let (blocks, rest) = rest.split_once(" blocks used, ")?;
    let (reads, rest) = rest.split_once(" reads, ")?;
    let ms = rest.strip_suffix(" ms")?;
    Some((blocks.parse().ok()?, reads.parse().ok()?, ms.parse().ok()?))
}

/// The proof that a walk started after the quiet time (the timer of the worker works on the guest):
/// the verifying boot sleeps before its first request, so the volume, which the mount work left
/// with an empty window, is walked in the quiet; the run has exactly one line of the walk in the
/// form of a real walk, before the probe woke, with the reads and the time of it, no failed walk and
/// no walk stopped for a request. Returns the numbers.
fn real_walk(lines: &[String], what: &str) -> Result<(u64, u64, u64), String> {
    let mut found = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if let Some(at) = l.find("datafs: first walk ") {
            found.push((i, &l[at + "datafs: ".len()..]));
        }
    }
    let [(at, text)] = found.as_slice() else {
        return Err(format!(
            "data-probe ({what}): {} lines of the first walk, exactly one expected: {found:?}",
            found.len()
        ));
    };
    let Some((blocks, reads, ms)) = parse_walk(text) else {
        return Err(format!(
            "data-probe ({what}): the line of the walk is not the form of a walk that ran to its end (N blocks used, M reads, T ms): {text:?}"
        ));
    };
    let woke = lines.iter().position(|l| l.contains("data-probe: waited "));
    if woke.is_none_or(|w| *at > w) {
        return Err(format!(
            "data-probe ({what}): the walk's line is not before the probe's first request (the probe woke at line {woke:?}, the walk's line is line {at})"
        ));
    }
    if reads == 0 || blocks == 0 || ms > WALK_MS_MAX {
        return Err(format!(
            "data-probe ({what}): a walk of {blocks} blocks, {reads} reads, {ms} ms is not one of this volume (at most {WALK_MS_MAX} ms)"
        ));
    }
    if lines.iter().any(|l| {
        l.contains("datafs: walk stopped for a request") || l.contains("first walk failed")
    }) {
        return Err(format!("data-probe ({what}): a walk was stopped or failed"));
    }
    Ok((blocks, reads, ms))
}

fn synced(lines: &[String]) -> u32 {
    lines
        .iter()
        .filter_map(|l| l.strip_prefix("data-probe: synced ")?.parse().ok())
        .max()
        .unwrap_or(0)
}

/// The line of `datafs` when the FLUSH before the open failed.
const FIRST_FLUSH_FAILED: &str = "datafs: the disk failed the FLUSH before the volume is opened";

/// The writing boot on a new disk whose service answers its first FLUSH with IO, as one started
/// again may (stafeto#1712): the volume is formatted all the same. `datafs` carries `features`.
fn owed_flush_boot(features: &'static [&'static str]) -> Result<(), String> {
    let mut programs = PROGRAMS;
    programs[2].3 = &["probe-blk-owes-flush"];
    programs[3].3 = features;
    let programs: &'static [ImageProgram] = Box::leak(Box::new(programs));
    let built = Built {
        kernel: probe_kernel(programs)?,
    };
    let disk = Disk::new("owed-flush");
    qemu::store_file(&disk.0, DISK_BYTES, true)?;
    let env = [
        ("STAFETO_DATA_PROBE_MODE", "write"),
        ("STAFETO_DATA_PROBE_MIN", "0"),
        ("STAFETO_DATA_PROBE_WAIT_S", "0"),
        ("STAFETO_DATA_PROBE_V3", "1"),
    ];
    let image = write_boot_image_files(
        "boot-data-probe-owed.img",
        programs,
        BOOT_PROFILE,
        &env,
        Vec::new(),
    )?;
    let output = run_until(
        machine(&built, &image, &disk.0, false),
        BOOT_TIMEOUT * 6,
        Some(ENDS),
        &built.kernel.elf,
    )?;
    let has = |what: &str| output.lines.iter().any(|l| l.contains(what));
    if !has(FIRST_FLUSH_FAILED) || !has(ENDED) || has("the epoch could not be kept") {
        return Err(format!(
            "a data service that meets the owed FLUSH at its open: {:?}",
            output
                .lines
                .iter()
                .filter(|l| l.starts_with("datafs") || l.starts_with("data-"))
                .collect::<Vec<_>>()
        ));
    }
    Ok(())
}

/// `break-datafs-open-flush` must cost the volume (`data-posix walk breaks`).
pub fn owed_flush_break() -> Result<(), String> {
    match owed_flush_boot(&["steps", "probe-restart", "break-datafs-open-flush"]) {
        Err(said) if said.contains("meets the owed FLUSH") => {
            println!("data-posix walk breaks: break-datafs-open-flush is caught: no volume");
            Ok(())
        }
        Err(said) => Err(format!(
            "data-posix walk breaks: break-datafs-open-flush: {said}"
        )),
        Ok(()) => Err("data-posix walk breaks: break-datafs-open-flush passed".into()),
    }
}

/// The run on a disk of zeros and the run on the same file after the machine ended.
pub fn probe() -> Result<(), String> {
    let built = Built {
        kernel: probe_kernel(if card() { &PROGRAMS_CARD } else { &PROGRAMS })?,
    };
    let disk = Disk::new(if card() { "sd-probe" } else { "probe" });
    new_disk(&disk)?;
    let writer = image("boot-data-probe-write.img", None, "write", 0, 0)?;
    let lines = run_to_end(&built, machine(&built, &writer, &disk.0, true), "writing")?;
    let written = lines.clone();
    let mut wanted: Vec<String> = (1..=STEPS)
        .map(|j| format!("data-probe: synced {j}"))
        .collect();
    wanted.push("data-probe: written".into());
    // The version 3 series: the record of a native client's files, and the refusals of a session
    // with no mark and no BIND (NOT_BOUND) and of a BIND with a copy that is no identity session.
    wanted.push("data-probe: v3 stat 0644 0:0 ino ok".into());
    wanted.push("data-probe: unbound session refused ok".into());
    // The version 4 series: a window, parts of a cell written and read back, an INLINE part, a part
    // with no window refused (NO_WINDOW), and a file made with OPEN_NUMBERED.
    wanted.push("data-probe: window parts ok (4 parts of a cell, inline, numbered)".into());
    wanted.push("data-probe: finished".into());
    need(&lines, &wanted, "writing")?;
    if datafs_line(&lines, "partition table written, data volume formatted").is_none() {
        return Err("data-probe (writing): the volume was not partitioned and formatted".into());
    }
    let walk_writing = first_walk(&lines, "writing")?;
    let verifier = image(
        "boot-data-probe-verify.img",
        None,
        "verify",
        STEPS,
        VERIFY_WAIT_S,
    )?;
    let lines = run_to_end(
        &built,
        machine(&built, &verifier, &disk.0, true),
        "verifying",
    )?;
    need(
        &lines,
        &[
            format!("data-probe: verify ok progress={STEPS} files={FILES}"),
            "data-probe: chmod survives a remount ok".to_string(),
        ],
        "verifying",
    )?;
    if datafs_line(&lines, "data volume mounted").is_none() {
        return Err("data-probe (verifying): the service did not only mount the volume".into());
    }
    first_walk(&lines, "verifying")?;
    let (blocks, reads, ms) = real_walk(&lines, "verifying")?;
    let said = |w: Option<String>| w.unwrap_or_else(|| "no line of the first walk".into());
    println!(
        "data-probe: {} (writing); the verifying boot slept {VERIFY_WAIT_S} s before its first request and the service walked the volume in the quiet, {blocks} blocks used, {reads} reads, {ms} ms: ok",
        said(walk_writing)
    );
    let rows = steps_verdict(&written, &lines)?;
    println!("data-probe: steps of the request loop (kind, ticks, whole step): {rows:?}");
    // The reads of a step of the worker (issue #749): no step may read more blocks of the device
    // than its row of `datafs::reads::READS_PER_STEP`.
    let reads_rows = crate::layer_steps::reads_gate(&written)?;
    println!(
        "data-probe: device reads of the longest step of each method (gated by READS_PER_STEP, at most {}): {}",
        datafs::reads::READS_CEILING,
        reads_rows
            .iter()
            .map(|(m, r, row)| format!("{m} {r} of {row}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let stretches = worker_verdict(&written)?;
    println!(
        "data-probe: report, no gate: the worker's longest wall-clock stretch between waits for the disk, in ticks, preemptions included: {stretches:?}; the portion is {WORKER_STRETCH_MAX}, {}",
        if stretches
            .iter()
            .any(|(m, t)| m.ends_with("Into") | m.ends_with("From") && *t > WORKER_STRETCH_MAX)
        {
            "over it for some part (a report that gates nothing yet)"
        } else {
            "met"
        }
    );
    let (map, unmap) = cell_verdict(&written)?;
    println!(
        "data-probe: a cell of 16 pages maps in {map} ticks and unmaps in {unmap}, against term B {}: ok",
        crate::TERM_B
    );
    if card() {
        crate::sd_probe::outside_unchanged(&disk.0, DISK_BYTES)?;
    }
    println!(
        "data-probe: a table with store and data, littlefs formatted, 12 steps of files made, synced, renamed and removed, the same tree after a new start of QEMU: ok"
    );
    // The boot with the owed FLUSH is made of the Virtio driver on its disk; a run on the card
    // (`sd-probe`) has no such disk.
    if !card() {
        owed_flush_boot(&["steps", "probe-restart"])?;
        println!(
            "data-probe: a disk service that fails its first FLUSH does not cost the volume: ok"
        );
    }
    Ok(())
}

/// A boot of the data volume over a disk the caller made: the lines up to the probe's end,
/// whatever it says.
pub fn writing_boot(disk: &Path) -> Result<Vec<String>, String> {
    let built = Built {
        kernel: probe_kernel(if card() { &PROGRAMS_CARD } else { &PROGRAMS })?,
    };
    let image = image("boot-data-probe-write.img", None, "write", 0, 0)?;
    let output = run_until(
        machine(&built, &image, disk, false),
        BOOT_TIMEOUT * 2,
        Some(ENDS),
        &built.kernel.elf,
    )?;
    if !output.stopped_on_marker {
        return Err("data-probe: the probe did not end".into());
    }
    Ok(output.lines)
}

/// The sectors the series writes, from a run of the service built for the crash tests that does not
/// stop (its STATFS at the end prints the count).
fn series_sectors(built: &Built) -> Result<u64, String> {
    let disk = Disk::new("crash-count");
    new_disk(&disk)?;
    let image = image("boot-data-crash-count.img", Some(0), "write", 0, 0)?;
    let lines = run_to_end(built, machine(built, &image, &disk.0, false), "counting")?;
    datafs_line(&lines, "written ")
        .and_then(|l| l.strip_prefix("written ")?.trim().parse().ok())
        .ok_or_else(|| {
            "data-crash: the service did not say how many sectors the series wrote".into()
        })
}

/// One point: the machine killed after sector `point` of the series, started again.
fn crash_point(built: &Built, point: u64) -> Result<(), String> {
    let disk = Disk::new(&format!("crash-{point}"));
    new_disk(&disk)?;
    let crashed = image("boot-data-crash.img", Some(point), "write", 0, 0)?;
    let marker = format!("datafs: crash point {point}");
    let output = run_until(
        machine(built, &crashed, &disk.0, false),
        BOOT_TIMEOUT * 6,
        Some(&marker),
        &built.kernel.elf,
    )
    .map_err(|e| format!("data-crash {point}: {e}"))?;
    if !output.stopped_on_marker {
        let said: Vec<_> = output
            .lines
            .iter()
            .filter(|l| l.starts_with("datafs") || l.starts_with("data-probe"))
            .collect();
        return Err(format!(
            "data-crash {point}: the service never said {marker:?}: {said:?}"
        ));
    }
    let last = synced(&output.lines);
    let verifier = image("boot-data-crash-verify.img", None, "verify", last, 0)?;
    let lines = run_to_end(
        built,
        machine(built, &verifier, &disk.0, false),
        &format!("point {point}"),
    )?;
    let ok = lines
        .iter()
        .find_map(|l| l.strip_prefix("data-probe: verify ok progress="))
        .ok_or_else(|| format!("data-crash {point}: the probe did not verify the tree"))?;
    if datafs_line(&lines, "data volume mounted").is_none() {
        return Err(format!(
            "data-crash {point}: the service did not mount the volume it found: {:?}",
            lines
                .iter()
                .filter(|l| l.starts_with("datafs"))
                .collect::<Vec<_>>()
        ));
    }
    if card() {
        crate::sd_probe::outside_unchanged(&disk.0, DISK_BYTES)?;
    }
    println!(
        "data-crash {point}: killed after sector {point} of the series (step {last} synced), found progress={ok}: ok"
    );
    Ok(())
}

pub fn crash(args: &[String]) -> Result<(), String> {
    let built = Built {
        kernel: probe_kernel(if card() { &PROGRAMS_CARD } else { &PROGRAMS })?,
    };
    let points: Vec<u64> = match args.first() {
        Some(n) => vec![
            n.parse()
                .map_err(|_| format!("data-crash: {n} is not a number of sectors"))?,
        ],
        None => {
            let total = series_sectors(&built)?;
            println!("data-crash: the series writes {total} sectors");
            let mut points: Vec<u64> = (1..=POINTS)
                .map(|k| (total * k / (POINTS + 1)).max(1))
                .collect();
            points.dedup();
            points
        }
    };
    for point in points {
        crash_point(&built, point)?;
    }
    Ok(())
}

/// The lines of the service and of the probe that a measurement run reports, in the order they came.
fn report(lines: &[String], what: &str) {
    const WANTED: [&str; 15] = [
        "datafs: pairs ",
        "datafs: conversion ended",
        "datafs: the volume has no mark 4",
        "datafs: walk own work",
        "datafs: ready after",
        "datafs: first walk",
        "datafs: refresh walk",
        "datafs: walk cpu",
        "datafs: job ",
        "datafs: walk step ",
        "entries got attributes",
        "datafs: data volume mounted",
        "data-probe: fill",
        "datafs: the budget of the worker",
        "datafs: serve ran",
    ];
    println!("data-probe fill ({what}):");
    for l in lines {
        let start = l.find("datafs: ").or_else(|| l.find("data-probe: fill"));
        if let Some(at) = start.filter(|_| WANTED.iter().any(|w| l.contains(w))) {
            println!("  {}", &l[at..]);
        }
    }
}

/// `cargo xtask data-probe fill`: the measurements of the plan's step on a volume of 1 GiB with
/// small and large files (`data_image::make_filled`, the layout an older release leaves, no
/// attribute anywhere). The first boot converts the volume (the lines `entries got attributes` and
/// `ready after`) and walks it in the quiet; the second boot, on the converted volume, reports the
/// mount time, the first call, the listing of 1,000 entries, RMDIR, the longest WRITE, the removal of
/// large files with the refresh walk after it, the longest job of each method (the service is built
/// with `steps`) and the CPU the worker took in each walk. QEMU runs with real time (no `-icount`):
/// the figures are those of the host's disk and CPU, for the table of the limit of the volume (the
/// reads a second and the time of a walk).
pub fn fill() -> Result<(), String> {
    let built = Built {
        kernel: probe_kernel(&PROGRAMS)?,
    };
    // One CPU first: no budget `work`, no cross-CPU hand-off, the device rate to put in the table of
    // the limit of the volume; then two, where the worker has its budget on CPU 1 and the line `walk
    // cpu` tells its share, and where each read costs two crossings between the CPUs.
    let one = qemu::on_cpus(1, || fill_on(&built, 1))?;
    let two = qemu::on_cpus(2, || fill_on(&built, 2))?;
    println!(
        "data-probe fill: the first walk read {} blocks a second on one CPU and {} on two (the cost of the hand-off between the CPUs of the worker and the disk service is {}%)",
        one.rate,
        two.rate,
        (one.rate.saturating_sub(two.rate) * 100)
            .checked_div(one.rate)
            .unwrap_or(0)
    );
    Ok(())
}

/// `data-probe fill breaks`: the service with each break of `FILL_BREAKS`, one run each. With
/// `break-datafs-statfs-walks` the first STATFS at READY walks the volume inside its request, and the gate
/// of the reads of a step must fail on it. With `break-datafs-walk-wake-lost` the service does not tell
/// the waiters when the walk ends, and with `break-datafs-walk-wait-never-holds` it answers WAIT 0 at
/// once: the row of the wait for the walk must fail on both.
pub fn fill_breaks() -> Result<(), String> {
    for (k, feature) in FILL_BREAKS.iter().enumerate() {
        FILL_BREAK.store(k + 1, std::sync::atomic::Ordering::Relaxed);
        let built = Built {
            kernel: probe_kernel(&PROGRAMS)?,
        };
        let caught = qemu::on_cpus(1, || fill_on(&built, 1).map(|_| ()));
        FILL_BREAK.store(0, std::sync::atomic::Ordering::Relaxed);
        let caught_by = match (k, &caught) {
            (0, Err(why)) if why.contains("blocks of the device") && why.contains("Statfs") => {
                "the gate of the reads of a step"
            }
            (1 | 2, Err(why)) if why.contains("the wait for the walk of") => {
                "the row of the wait for the walk"
            }
            _ => {
                return Err(format!(
                    "data-probe fill breaks: {feature} passed the gate: {caught:?}"
                ));
            }
        };
        println!(
            "data-probe fill breaks: {feature} is caught by {caught_by} ({})",
            caught.err().unwrap_or_default()
        );
    }
    Ok(())
}

/// What a run on `cpus` CPUs found.
struct Filled {
    /// The reads a second of the first walk.
    rate: u64,
}

/// The two boots of `fill` on a machine of `cpus` CPUs, on a volume of their own: the lines, and the
/// check of every figure against its bound.
fn fill_on(built: &Built, cpus: usize) -> Result<Filled, String> {
    let disk = Disk::new(&format!("fill{cpus}"));
    let started = std::time::Instant::now();
    super::data_image::make_filled(
        &disk.0,
        super::data_image::FILL_DISK,
        super::data_image::FILL_1G,
    )?;
    println!(
        "data-probe fill ({cpus} CPUs): the disk of 2 GiB with a data partition of 1,023 MiB made in {} s",
        started.elapsed().as_secs()
    );
    // The first boot converts the volume. READY comes at once (the mount work reads the mark and
    // counts the pairs); the conversion is a job of the worker after READY, one entry a step, and
    // its own line says how long it took (`datafs: conversion ended after N ms`, 142 s as part of
    // READY for 3,258 entries in the first run). The probe sleeps and the host stops the machine on
    // that line. The walk the job's commits need fills the window, so the first walk of this boot
    // is `made at mount`, with no rate: the second boot finds nothing to convert and walks in the
    // quiet, after READY, and its line has the reads and the time, which give the device rate.
    let convert = image(
        "boot-data-probe-convert.img",
        None,
        "settle",
        0,
        CONVERT_LIMIT.as_secs() as u32,
    )?;
    let converted = run_to_line(
        built,
        machine(built, &convert, &disk.0, false),
        "converting boot",
        CONVERT_LIMIT,
        "datafs: conversion ended",
    )?;
    need_ready(&converted, "converting boot")?;
    let (ready_ms, job_ms) = conversion_times(&converted)?;
    println!(
        "data-probe fill ({cpus} CPUs): READY after {ready_ms} ms, the conversion job ended after {job_ms} ms (after READY, one entry a step)"
    );
    // What the job cost for each entry: a commit is some writes and a flush (a sync of the disk file
    // on the host), which is what a read of 27 blocks an entry does not show.
    let job_line: Vec<String> = converted
        .iter()
        .filter(|l| l.contains("datafs: conversion ended"))
        .cloned()
        .collect();
    let one = |prefix: &str| qemu::number_after(&job_line, prefix);
    if let (Some(entries), Some(reads), Some(writes), Some(flushes)) = (
        one("ms, "),
        one("the job read "),
        one("blocks, made "),
        one("writes and "),
    ) && entries > 0
    {
        println!(
            "data-probe fill ({cpus} CPUs): the job took {} us, read {:.1} blocks, made {:.1} writes and {:.1} flushes for each of {entries} entries",
            job_ms * 1000 / entries,
            reads as f64 / entries as f64,
            writes as f64 / entries as f64,
            flushes as f64 / entries as f64
        );
    }
    report(
        &converted,
        &format!("{cpus} CPUs, the boot that converts the volume"),
    );
    let settle = image(
        "boot-data-probe-settle.img",
        None,
        "settle",
        0,
        SETTLE_WAIT_S,
    )?;
    let settled = run_to_end_within(
        built,
        machine(built, &settle, &disk.0, false),
        "quiet boot",
        QUIET_LIMIT,
    )?;
    need_ready(&settled, "quiet boot")?;
    report(
        &settled,
        &format!("{cpus} CPUs, the boot that walks in the quiet"),
    );
    let measure = image("boot-data-probe-fill.img", None, "fill", 0, 0)?;
    let measured = run_to_end_within(
        built,
        machine(built, &measure, &disk.0, false),
        "measuring boot",
        MEASURE_LIMIT,
    )?;
    need_ready(&measured, "measuring boot")?;
    need(
        &measured,
        &["data-probe: fill done".to_string()],
        "measuring boot",
    )?;
    report(&measured, &format!("{cpus} CPUs, the boot that measures"));
    // The reads of a step (issue #749): the volume is walked in steps and no step, the first STATFS
    // at READY included, reads more blocks than its row of `READS_PER_STEP`.
    for (what, lines) in [("quiet", &settled), ("measuring", &measured)] {
        // The quiet boot makes no request: it has no step to judge.
        if crate::layer_steps::step_reads(lines).is_empty() && what == "quiet" {
            continue;
        }
        let rows = crate::layer_steps::reads_gate(lines)
            .map_err(|e| format!("data-probe fill ({cpus} CPUs, the {what} boot): {e}"))?;
        println!(
            "data-probe fill ({cpus} CPUs): device reads of the longest step of each method in the {what} boot (gated by READS_PER_STEP): {}",
            rows.iter()
                .map(|(m, r, row)| format!("{m} {r} of {row}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    // The first write after the mount (the quiet boot and the measuring boot stopped clean, so the
    // measuring boot had the saved window): after a clean stop it goes at once, after a stop that was
    // not clean it waits for the walk.
    need_restored(&measured, "measuring boot")?;
    let first = image("boot-data-probe-first-write.img", None, "first-write", 0, 0)?;
    let clean = run_to_line(
        built,
        machine(built, &first, &disk.0, false),
        "clean first-write boot (then killed)",
        MEASURE_LIMIT,
        "data-probe: first-write done",
    )?;
    need_restored(&clean, "clean first-write boot")?;
    let clean_us = qemu::number_after(&clean, "data-probe: first-write mkdir ")
        .ok_or("no first write in the clean boot")?;
    let unclean_boot = run_to_end_within(
        built,
        machine(built, &first, &disk.0, false),
        "first-write boot after a stop that was not clean",
        MEASURE_LIMIT,
    )?;
    if !unclean_boot
        .iter()
        .any(|l| l.contains("datafs: no window of a clean stop: the volume is walked"))
    {
        return Err(
            "data-probe fill: the boot after a kill did not walk the volume (the window of a clean stop was taken as it was)"
                .into(),
        );
    }
    // The boot after a kill walks the volume in steps, and its first STATFS must not walk it.
    crate::layer_steps::reads_gate(&unclean_boot).map_err(|e| {
        format!("data-probe fill ({cpus} CPUs, the boot after a stop that was not clean): {e}")
    })?;
    let unclean_us = qemu::number_after(&unclean_boot, "data-probe: first-write mkdir ")
        .ok_or("no first write in the boot after a stop that was not clean")?;
    let waited = walk_wait_row(&unclean_boot)?;
    println!("data-probe fill ({cpus} CPUs): {waited}");
    println!(
        "data-probe fill ({cpus} CPUs): the first write after the statfs of the mount: {clean_us} us after a clean stop, {unclean_us} us after a stop that was not clean (the walk first)"
    );
    if clean_us > FIRST_WRITE_CLEAN_US {
        return Err(format!(
            "data-probe fill: the first write after a clean stop took {clean_us} us, over {FIRST_WRITE_CLEAN_US} us: it waited for a walk"
        ));
    }
    let checked = fill_checks(&settled, &measured, cpus)?;
    for line in &checked.lines {
        println!("data-probe fill ({cpus} CPUs): {line}");
    }
    Ok(Filled { rate: checked.rate })
}

/// The row of the wait for the end of the walk (#902): the client of the boot after a kill sent one
/// request that was answered WALKING and then WAITs, one at first and one for each recheck of 250 ms
/// (no request every 20 ms: that would be 50 a second), and the service told it when the walk ended.
fn walk_wait_row(lines: &[String]) -> Result<String, String> {
    let line = lines
        .iter()
        .find(|l| l.contains("data-probe: first-write waited: "))
        .ok_or("data-probe fill: the boot after a kill told no line of its wait for the walk")?;
    let n = |after: &str| -> Result<u64, String> {
        qemu::number_after(std::slice::from_ref(line), after)
            .ok_or_else(|| format!("data-probe fill: no number after {after:?} in {line:?}"))
    };
    let answers = n("first-write waited: ")?;
    let waits = n(" answers WALKING, ")?;
    let told = n(" WAITs, ")?;
    let timed = n(" told by the service, ")?;
    let walk_ms = lines
        .iter()
        .filter(|l| l.contains("datafs: first walk "))
        .filter_map(|l| {
            l.rsplit(", ")
                .next()?
                .strip_suffix(" ms")?
                .parse::<u64>()
                .ok()
        })
        .next_back()
        .ok_or("data-probe fill: the boot after a kill told no walk")?;
    let bound = walk_ms / 250 + 4;
    if answers > 2 || waits > bound || told == 0 || timed != 0 {
        return Err(format!(
            "data-probe fill: the wait for the walk of {walk_ms} ms took {answers} answers WALKING and {waits} WAITs (at most 2 and {bound}), {told} told by the service, {timed} ended by the timer"
        ));
    }
    Ok(format!(
        "the wait for the walk of {walk_ms} ms: {answers} answers WALKING, {waits} WAITs (at most {bound}), {told} told by the service, {timed} ended by the timer: ok"
    ))
}

/// The first write after a clean stop must not wait for a walk: the call of a mount that restored
/// the window takes a commit, far under the walk of a full volume.
const FIRST_WRITE_CLEAN_US: u64 = 2_000_000;

/// The boot restored the window of the clean stop before it, and did not walk the volume.
fn need_restored(lines: &[String], what: &str) -> Result<(), String> {
    if !lines
        .iter()
        .any(|l| l.contains("datafs: the window of the last clean stop is the volume's"))
    {
        return Err(format!(
            "data-probe fill: the {what} did not restore the window of the clean stop before it"
        ));
    }
    if lines.iter().any(|l| l.contains("datafs: first walk ")) {
        return Err(format!(
            "data-probe fill: the {what} walked the volume after a clean stop"
        ));
    }
    Ok(())
}

/// The seconds the converting boot sleeps: the conversion of 3,260 entries, the quiet of 2 s and the
/// first walk of 1 GiB at 78 % (at most 60 s by the limit 4.3) fit with room over.
const SETTLE_WAIT_S: u32 = 120;

/// The limits of the three boots of `fill` (the whole command has 60 minutes, and the boots of one
/// machine took about 12 minutes together in the first run): the conversion holds READY for the
/// conversion of every entry and the move-out of every inline file (about 110 reads an entry), the
/// quiet boot sleeps `SETTLE_WAIT_S` s after a walk of up to 60 s, and the measuring boot walks the
/// volume itself, waits 65 s and removes files.
const CONVERT_LIMIT: std::time::Duration = std::time::Duration::from_secs(20 * 60);
const QUIET_LIMIT: std::time::Duration = std::time::Duration::from_secs(8 * 60);
const MEASURE_LIMIT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The figures of a pair of boots and the bounds they were checked against.
struct Checked {
    /// The reads a second of the first walk.
    rate: u64,
    /// One line for each figure: the figure, its bound and the source of the bound.
    lines: Vec<String>,
}

/// The reads a call needs by table 4.2 of the plan as amended by the review of step 5: RMDIR of the
/// oldest directory costs 3.2 reads for each pair of the volume (the pairs are read from the line
/// `datafs: pairs N of 2048, directories M of 1024`), a `rm -rf` of D directories 1.6 reads for each
/// pair for each directory (measured 1.53 on the host at 1,010 directories in 2,148 pairs), the
/// listing of 1,000 entries, and a write (the 393 reads of the creation and write of 1 MiB, rounded
/// up).
const READDIR_READS: u64 = 197;
/// The caps of the volume (`proto_data::PAIRS_MAX` and `DIRS_MAX`).
const PAIRS_CAP: u64 = 2048;
const DIRS_CAP: u64 = 1024;
const WRITE_READS: u64 = 400;
/// The first walk of a full volume takes at most this long (limit 4.3).
const WALK_MS_LIMIT: u64 = 60_000;
/// A measured time may be this much over the time its reads take at the measured rate (3 over 2).
const MARGIN_NUM: u64 = 3;
const MARGIN_DEN: u64 = 2;
/// The overruns of `work` a period of its budget (10 ms) may have in a walk before the share the
/// line `walk cpu` tells is too low to trust.
const OVERRUNS_PER_PERIOD: u64 = 4;
/// The blocks the probe gives back with its 24 removals of 16 MiB, and the part of them the refresh
/// walk must show in the free count.
const GIVEN_BACK_BLOCKS: u64 = 24 * (16 << 20) / 4096;

/// Checks every figure of the two boots against its bound: the first walk (a time, from the line of
/// the converting boot), the device rate it gives, and the bounds of table 4.2 and the limit 4.3 for
/// the calls of the measuring boot at that rate with a margin of 1.5. On two CPUs also the share the
/// worker took in a walk and the overruns of its budget.
fn fill_checks(settled: &[String], measured: &[String], cpus: usize) -> Result<Checked, String> {
    let walk = first_walk(settled, "converting boot")?.ok_or("no line of the first walk")?;
    let walk = walk.strip_prefix("datafs: ").unwrap_or(&walk);
    let (blocks, reads, ms) = parse_walk(walk)
        .ok_or_else(|| format!("the first walk is not one that ran to its end: {walk:?}"))?;
    let rate = (reads * 1000)
        .checked_div(ms)
        .unwrap_or(reads * 1000)
        .max(1);
    let mut lines = vec![format!(
        "first walk {blocks} blocks used, {reads} reads in {ms} ms: {rate} reads a second"
    )];
    if ms > WALK_MS_LIMIT {
        return Err(format!(
            "the first walk took {ms} ms, over the 60 s of the limit 4.3 (limit of the volume)"
        ));
    }
    lines.push(format!(
        "first walk {ms} ms <= {WALK_MS_LIMIT} ms (limit 4.3, a full volume): ok"
    ));
    // The time of `reads` reads at the measured rate with the margin, in microseconds.
    let allowed = |reads: u64| reads * 1_000_000 * MARGIN_NUM / MARGIN_DEN / rate;
    let number = |prefix: &str| {
        qemu::number_after(measured, prefix)
            .ok_or_else(|| format!("no number after {prefix:?} in the measuring boot"))
    };
    // The pairs and the directories of the volume, from the count at the mount of the measuring boot.
    let counts: Vec<(u64, u64)> = measured
        .iter()
        .filter_map(|l| {
            let one = [l.clone()];
            l.contains("datafs: pairs ")
                .then(|| {
                    Some((
                        qemu::number_after(&one, "datafs: pairs ")?,
                        qemu::number_after(&one, ", directories ")?,
                    ))
                })
                .flatten()
        })
        .collect();
    let &(pairs, dirs) = counts
        .first()
        .ok_or("no line `datafs: pairs N of 2048, directories M of 1024` in the measuring boot")?;
    if pairs == 0 || pairs > PAIRS_CAP || dirs > DIRS_CAP {
        return Err(format!(
            "the volume has {pairs} pairs and {dirs} directories, over the caps of {PAIRS_CAP} and {DIRS_CAP}"
        ));
    }
    lines.push(format!(
        "the volume has {pairs} pairs of {PAIRS_CAP} and {dirs} directories of {DIRS_CAP}: ok"
    ));
    // The first call after the mount comes before the walk in the quiet starts and walks the volume
    // itself: it takes the time of the first walk (the same reads) with a margin of 1.5 and a second.
    let first_call = number("data-probe: fill first call ")?;
    let bound = ms * 1000 * MARGIN_NUM / MARGIN_DEN + 1_000_000;
    if first_call > bound {
        return Err(format!(
            "the first call took {first_call} us, over {bound} us (the first walk took {ms} ms, margin 1.5 and 1 s)"
        ));
    }
    lines.push(format!(
        "first call {first_call} us <= {bound} us (a first walk of {ms} ms, margin 1.5): ok"
    ));
    let rmdir = number("data-probe: fill rmdir ")?;
    let rmdir_reads = pairs * 32 / 10;
    let bound = allowed(rmdir_reads);
    if rmdir > bound {
        return Err(format!(
            "RMDIR of the oldest directory took {rmdir} us, over {bound} us (3.2 x {pairs} pairs = {rmdir_reads} reads of table 4.2 at {rate} a second, margin 1.5)"
        ));
    }
    lines.push(format!(
        "RMDIR {rmdir} us <= {bound} us (3.2 reads for each of {pairs} pairs, table 4.2): ok"
    ));
    let tree = number("data-probe: fill rm -rf 199 directories ")?;
    let tree_reads = 199 * pairs * 16 / 10;
    let bound = allowed(tree_reads);
    if tree > bound {
        return Err(format!(
            "rm -rf of 199 directories took {tree} us, over {bound} us (1.6 x 199 x {pairs} = {tree_reads} reads at {rate} a second, margin 1.5)"
        ));
    }
    lines.push(format!(
        "rm -rf of 199 directories {tree} us <= {bound} us (1.6 reads for each pair for each directory): ok"
    ));
    let calls = number("data-probe: fill readdir 1002 entries in ")?;
    let total = number(&format!("{calls} calls, total "))?;
    let bound = allowed(READDIR_READS) + 2_000 * calls;
    if total > bound {
        return Err(format!(
            "the listing of 1,002 entries took {total} us in {calls} calls, over {bound} us ({READDIR_READS} reads of table 4.2 at {rate} a second, margin 1.5, 2 ms a call)"
        ));
    }
    lines.push(format!(
        "READDIR of 1,002 entries {total} us in {calls} calls <= {bound} us ({READDIR_READS} reads, table 4.2, and 2 ms a call): ok"
    ));
    let write = number("longest call ")?;
    let bound = allowed(WRITE_READS) + 50_000;
    if write > bound {
        return Err(format!(
            "the longest WRITE took {write} us, over {bound} us ({WRITE_READS} reads of table 4.2 at {rate} a second, margin 1.5, 50 ms)"
        ));
    }
    lines.push(format!(
        "longest WRITE {write} us <= {bound} us ({WRITE_READS} reads, table 4.2, and 50 ms): ok"
    ));
    // The refresh walk: the free count caught up with the removals.
    let free = measured
        .iter()
        .find_map(|l| {
            l.split_once("data-probe: fill free blocks ")
                .map(|(_, t)| t.to_owned())
        })
        .ok_or("no line of the free blocks")?;
    let words: Vec<u64> = free.split(' ').filter_map(|w| w.parse().ok()).collect();
    let &[_, low, after] = words.get(..3).unwrap_or_default() else {
        return Err(format!("the line of the free blocks is not read: {free:?}"));
    };
    if after < low + GIVEN_BACK_BLOCKS * 9 / 10 {
        return Err(format!(
            "after the removals the free count went from {low} to {after}, short of 90% of the {GIVEN_BACK_BLOCKS} blocks given back: no refresh walk (limit 4.3, the refresh rule)"
        ));
    }
    if !measured.iter().any(|l| l.contains("datafs: refresh walk ")) {
        return Err(
            "the free count caught up but the service printed no line of a refresh walk".into(),
        );
    }
    lines.push(format!(
        "free blocks {low} -> {after} after the removals (at least 90% of {GIVEN_BACK_BLOCKS} given back) with a refresh walk: ok"
    ));
    // The share of the walk that was the worker's own work, on any number of CPUs: the time of the
    // walk less the time in the disk reads. On a table of one CPU the worker has no budget; when
    // this share is over 30% there, the review's rule puts its thread at level 1 (below every
    // program). No bound: the figure is for that decision.
    let own = settled
        .iter()
        .find(|l| l.contains("datafs: walk own work "))
        .ok_or("no line `walk own work` (the service is built with `steps`)")?;
    let one = [own.to_string()];
    let (work, wall) = (
        qemu::number_after(&one, "walk own work ").unwrap_or(0),
        qemu::number_after(&one, " us of ").unwrap_or(1).max(1),
    );
    lines.push(format!(
        "the walk's own work {work} us of {wall} us ({}%){}",
        work * 100 / wall,
        if work * 100 > wall * 30 {
            ": over 30%, so on a table of one CPU the worker goes to level 1 (the rule of the review of step 5)"
        } else {
            ": at most 30%, the budget of 30% would not bind it"
        }
    ));
    // The budget of the worker: on two CPUs it is there and tells its share; on one it is not.
    let cpu_lines: Vec<&String> = measured
        .iter()
        .chain(settled)
        .filter(|l| l.contains("datafs: walk cpu "))
        .collect();
    if cpus >= 2 {
        if cpu_lines.is_empty() {
            return Err("two CPUs and no line `walk cpu`: the worker has no budget".into());
        }
        for l in cpu_lines {
            let one = [l.to_string()];
            let cpu = qemu::number_after(&one, "walk cpu ").unwrap_or(0);
            let wall = qemu::number_after(&one, " us of ").unwrap_or(1).max(1);
            let overruns = qemu::number_after(&one, ", ").unwrap_or(0);
            let periods = wall / 10_000 + 1;
            if overruns > OVERRUNS_PER_PERIOD * periods {
                return Err(format!(
                    "a walk had {overruns} overruns of `work` in {periods} periods, over {OVERRUNS_PER_PERIOD} a period: the share it tells is too low to trust: {l}"
                ));
            }
            if cpu * 100 > wall * 35 {
                return Err(format!(
                    "the worker took {cpu} us of {wall} us in a walk, over the 30% of its budget (and 5% of slack): {l}"
                ));
            }
            lines.push(format!(
                "walk cpu {cpu} us of {wall} us ({}%), {overruns} overruns in {periods} periods (at most {OVERRUNS_PER_PERIOD} a period): ok",
                cpu * 100 / wall
            ));
        }
    } else if !cpu_lines.is_empty() {
        return Err(
            "one CPU and a line `walk cpu`: a budget on CPU 1 was given to a machine without it"
                .into(),
        );
    } else {
        lines.push("one CPU: no budget `work`, no line `walk cpu`: ok (the share of the worker on one CPU is read from the time of its walk against the reads it did)".into());
    }
    Ok(Checked { rate, lines })
}

/// The service said it was ready, after how long.
fn need_ready(lines: &[String], what: &str) -> Result<(), String> {
    if lines.iter().any(|l| l.contains("datafs: ready after ")) {
        Ok(())
    } else {
        Err(format!(
            "data-probe fill ({what}): no line `datafs: ready after`"
        ))
    }
}

/// The probe's programs with a disk service that has CRASH and a data service that sends it.
const fn reconnect_programs(datafs: &'static [&'static str]) -> [ImageProgram; 5] {
    let mut programs = lease_programs(datafs);
    programs[2].3 = &["crash"];
    programs
}
const PROGRAMS_RECONNECT: [ImageProgram; 5] =
    reconnect_programs(&["steps", "probe-restart", "probe-disk-crash"]);
const PROGRAMS_RECONNECT_EVERY: [ImageProgram; 5] =
    reconnect_programs(&["steps", "probe-restart", "probe-disk-crash-every"]);
const PROGRAMS_REFUSED: [ImageProgram; 5] =
    reconnect_programs(&["steps", "probe-restart", "probe-writes-refused"]);
const PROGRAMS_FLUSH_REFUSED: [ImageProgram; 5] =
    reconnect_programs(&["steps", "probe-restart", "probe-flush-refused"]);
const PROGRAMS_REFUSED_ENDS: [ImageProgram; 5] = reconnect_programs(&[
    "steps",
    "probe-restart",
    "probe-writes-refused",
    "break-datafs-start-refused-ends",
]);
const PROGRAMS_RECONNECT_BROKEN: [ImageProgram; 5] = reconnect_programs(&[
    "steps",
    "probe-restart",
    "probe-disk-crash",
    "break-follow-none",
]);

/// The programs of the same probe over the NVMe disk of QEMU's machine with edk2.
const fn nvme_programs(
    datafs: &'static [&'static str],
    nvme: &'static [&'static str],
) -> [ImageProgram; 5] {
    let mut programs = lease_programs(datafs);
    programs[0].3 = &["table-data-probe", "nvme-store"];
    programs[2] = ("nvme-blk", "nvme-blk", blk_probe::BLK_STACK_SIZE, nvme);
    programs
}
const PROGRAMS_RECONNECT_NVME: [ImageProgram; 5] =
    nvme_programs(&["steps", "probe-restart", "probe-disk-crash"], &["crash"]);
const PROGRAMS_DOWN: [ImageProgram; 5] =
    nvme_programs(&["steps", "probe-restart"], &["probe-controller-down"]);
const PROGRAMS_DOWN_EXITS: [ImageProgram; 5] = nvme_programs(
    &["steps", "probe-restart"],
    &["probe-controller-down", "break-nvme-exit-with-cache"],
);

/// The programs of the cache rows: the disk service strikes with the features `nvme`, init
/// carries the break `init` when a row names one.
const fn cache_programs(
    nvme: &'static [&'static str],
    init: &'static [&'static str],
) -> [ImageProgram; 5] {
    let mut programs = nvme_programs(&["steps", "probe-restart"], nvme);
    programs[0].3 = init;
    programs
}
const INIT_CACHE: &[&str] = &["table-data-probe", "nvme-store"];
const PROGRAMS_CACHE_RESET: [ImageProgram; 5] = cache_programs(&["probe-cache-reset"], INIT_CACHE);
const PROGRAMS_CACHE_UNREADY: [ImageProgram; 5] =
    cache_programs(&["probe-cache-unready"], INIT_CACHE);
const PROGRAMS_CACHE_CRASH: [ImageProgram; 5] = cache_programs(&["probe-cache-crash"], INIT_CACHE);
const PROGRAMS_CACHE_RESET_CRASH: [ImageProgram; 5] =
    cache_programs(&["probe-cache-reset", "probe-cache-crash"], INIT_CACHE);
const PROGRAMS_CACHE_DOWN: [ImageProgram; 5] = cache_programs(&["probe-cache-down"], INIT_CACHE);
const PROGRAMS_CACHE_RESET_BROKEN: [ImageProgram; 5] = cache_programs(
    &["probe-cache-reset", "break-nvme-reset-forgets"],
    INIT_CACHE,
);
const PROGRAMS_CACHE_UNREADY_BROKEN: [ImageProgram; 5] = cache_programs(
    &["probe-cache-unready"],
    &["table-data-probe", "nvme-store", "break-init-skip-silent"],
);
const PROGRAMS_CACHE_RESET_CRASH_BROKEN: [ImageProgram; 5] = cache_programs(
    &["probe-cache-reset", "probe-cache-crash"],
    &["table-data-probe", "nvme-store", "break-init-debt-dropped"],
);

const PROGRAMS_NAMED_SHUTDOWN: [ImageProgram; 5] =
    cache_programs(&["probe-cache-crash", "probe-named-shutdown"], INIT_CACHE);
const PROGRAMS_NAMED_SHUTDOWN_BROKEN: [ImageProgram; 5] = cache_programs(
    &[
        "probe-cache-crash",
        "probe-named-shutdown",
        "break-nvme-shutdown-unsaid",
    ],
    INIT_CACHE,
);
const PROGRAMS_HELD: [ImageProgram; 5] =
    cache_programs(&["probe-cache-crash", "probe-slow-reconnect"], INIT_CACHE);
const PROGRAMS_HELD_BROKEN: [ImageProgram; 5] = held_broken();
const fn held_broken() -> [ImageProgram; 5] {
    let mut programs = nvme_programs(
        &[
            "steps",
            "probe-restart",
            "break-datafs-connect-counts-silent",
        ],
        &["probe-cache-crash", "probe-slow-reconnect"],
    );
    programs[0].3 = INIT_CACHE;
    programs
}
/// The line of a data service that ends for a stuck worker.
const STUCK: &str = "datafs: no disk call and no job completed in 20 s with a job waiting";

/// Whether the data service outlives a CONNECT to its disk that init holds for 25 s, with the
/// call of a second client in its queue.
/// The second of the two results: the line of a data service that ended for a stuck worker was
/// there, which is what the broken run has to show.
fn held_connect(programs: &'static [ImageProgram], tag: &str) -> Result<(bool, bool), String> {
    let lines = nvme_boot_mode(programs, tag, "held", &[], ENDS, BOOT_TIMEOUT * 6)?;
    let has = |what: &str| lines.iter().any(|l| l.contains(what));
    let holds = has("nvme: probe: ready late")
        && !has(STUCK)
        && has("datafs: connected to the disk service again")
        && has("data-probe: lost: a write after it is synced")
        && has(ENDED);
    Ok((holds, has("nvme: probe: ready late") && has(STUCK)))
}

/// The line of init for a controller that names 8 s for its shutdown.
const NAMED: &str = "init: datadisk: its shutdown may take 8000 ms, as the controller names it";

/// Whether init learned the time the disk service left it: the service crashes with the
/// controller ready, and init stops the device by the words of the instance that ended.
fn named_shutdown(programs: &'static [ImageProgram], tag: &str) -> Result<bool, String> {
    let lines = nvme_boot_mode(programs, tag, "lost", &[], ENDS, BOOT_TIMEOUT * 6)?;
    Ok(lines.iter().any(|l| l.contains(NAMED)) && lines.iter().any(|l| l.contains(ENDED)))
}

/// What the writer of a cache row says of its FSYNC.
const FSYNC_EIO: &str = "data-probe: lost: fsync answers EIO";
const FSYNC_OK: &str = "data-probe: lost: fsync answers success";
/// The line of a data service that met a failed FLUSH: it ends and mounts the volume again.
const REMOUNTS: &str =
    "datafs: the disk refused a commit, the service ends to mount the volume again";
/// The line of init for a disk whose next instance owes the error.
const CARRIED: &str =
    "init: datadisk: answered writes may be gone; a next instance would report it";

/// The rows of the volatile write cache: the name, the programs, the line of the strike, what
/// FSYNC answers and whether init carries the error to a new instance.
type CacheRow = (
    &'static str,
    &'static [ImageProgram],
    &'static str,
    &'static str,
    bool,
);
const CACHE_ROWS: [CacheRow; 5] = [
    (
        "cache-reset",
        &PROGRAMS_CACHE_RESET,
        "nvme: probe: the controller is reset in place",
        FSYNC_EIO,
        false,
    ),
    (
        "cache-unready",
        &PROGRAMS_CACHE_UNREADY,
        "nvme: probe: crashed with the controller not ready",
        FSYNC_EIO,
        true,
    ),
    (
        "cache-crash",
        &PROGRAMS_CACHE_CRASH,
        "nvme: probe: crashed with the controller ready",
        FSYNC_OK,
        false,
    ),
    (
        "cache-reset-crash",
        &PROGRAMS_CACHE_RESET_CRASH,
        "nvme: probe: crashed with the controller ready",
        FSYNC_EIO,
        true,
    ),
    (
        "cache-down",
        &PROGRAMS_CACHE_DOWN,
        "nvme: probe: crashed with the controller declared down",
        FSYNC_EIO,
        true,
    ),
];

/// The strike of a cache row is meant to meet a converted volume: "conversion ended" comes
/// before the marker is written.
fn converted_first(lines: &[String]) -> Result<(), String> {
    let at = |what: &str| lines.iter().position(|l| l.contains(what));
    match (
        at("datafs: conversion ended"),
        at("nvme: probe: the marker is written"),
    ) {
        (Some(converted), Some(marker)) if converted < marker => Ok(()),
        (_, None) => Ok(()),
        _ => Err(
            "data-probe reconnect: the strike may meet the conversion of the volume: \"conversion ended\" does not come before \"the marker is written\""
                .into(),
        ),
    }
}

/// One boot of a cache row, and whether it holds: the strike, the answer of FSYNC, the error
/// carried or not, and a write after it that is synced.
fn cache_row(row: CacheRow, programs: &'static [ImageProgram], tag: &str) -> Result<bool, String> {
    let (_, _, strike, fsync, carried) = row;
    let lines = nvme_boot_mode(programs, tag, "lost", &[], ENDS, BOOT_TIMEOUT * 6)?;
    converted_first(&lines)?;
    let has = |what: &str| lines.iter().any(|l| l.contains(what));
    let holds = has(strike)
        && has(fsync)
        && has(CARRIED) == carried
        && has(REMOUNTS) == (fsync == FSYNC_EIO)
        && has("data-probe: lost: a write after it is synced")
        && has(ENDED);
    if !holds {
        for line in lines.iter().filter(|l| {
            ["nvme:", "datafs:", "data-probe:", "init:"]
                .iter()
                .any(|p| l.starts_with(p))
        }) {
            println!("  {line}");
        }
    }
    Ok(holds)
}

/// The cache rows of `data-probe reconnect` (stafeto#1768, stafeto#1687): a program's FSYNC
/// hears of writes a reset may have dropped, and of nothing after a plain crash.
fn cache_rows() -> Result<(), String> {
    for row in CACHE_ROWS {
        if !cache_row(row, row.1, row.0)? {
            return Err(format!("data-probe reconnect: the row {} fails", row.0));
        }
        println!("data-probe reconnect: {}: ok", row.0);
    }
    if !named_shutdown(&PROGRAMS_NAMED_SHUTDOWN, "named-shutdown")? {
        return Err("data-probe reconnect: init did not learn the time of the shutdown".into());
    }
    println!("data-probe reconnect: named-shutdown: ok");
    if !held_connect(&PROGRAMS_HELD, "held-connect")?.0 {
        return Err("data-probe reconnect: the row held-connect fails".into());
    }
    println!("data-probe reconnect: held-connect: ok");
    Ok(())
}

/// Each break of the protection, seen by its row.
fn cache_breaks() -> Result<(), String> {
    // Each break boots under a tag of its own: `ci` runs the rows beside their breaks, and the
    // disk of the loader and the machine's files carry the tag.
    for (row, programs, name) in [
        (
            CACHE_ROWS[0],
            &PROGRAMS_CACHE_RESET_BROKEN,
            "break-nvme-reset-forgets",
        ),
        (
            CACHE_ROWS[1],
            &PROGRAMS_CACHE_UNREADY_BROKEN,
            "break-init-skip-silent",
        ),
        (
            CACHE_ROWS[3],
            &PROGRAMS_CACHE_RESET_CRASH_BROKEN,
            "break-init-debt-dropped",
        ),
    ] {
        if cache_row(row, programs, &format!("{}-break", row.0))? {
            return Err(format!(
                "data-probe reconnect breaks: {name} is not caught by the row {}",
                row.0
            ));
        }
        println!("data-probe reconnect breaks: {name} is caught by {}", row.0);
    }
    if named_shutdown(&PROGRAMS_NAMED_SHUTDOWN_BROKEN, "named-shutdown-unsaid")? {
        return Err("data-probe reconnect breaks: break-nvme-shutdown-unsaid is not caught".into());
    }
    println!("data-probe reconnect breaks: break-nvme-shutdown-unsaid is caught by named-shutdown");
    if !held_connect(&PROGRAMS_HELD_BROKEN, "held-connect-silent")?.1 {
        return Err(
            "data-probe reconnect breaks: break-datafs-connect-counts-silent is not caught".into(),
        );
    }
    println!(
        "data-probe reconnect breaks: break-datafs-connect-counts-silent is caught by held-connect"
    );
    Ok(())
}

const STAYS: &str = "nvme: the write cache is volatile: the service stays and answers IO";

/// The writing boot of the probe on the NVMe disk, to the end of the probe.
fn nvme_boot(programs: &'static [ImageProgram], tag: &str) -> Result<Vec<String>, String> {
    nvme_boot_with(programs, tag, &[], ENDS)
}

/// `nvme_boot` on a machine with the further arguments `more` of QEMU.
fn nvme_boot_with(
    programs: &'static [ImageProgram],
    tag: &str,
    more: &[String],
    ends: &str,
) -> Result<Vec<String>, String> {
    nvme_boot_within(programs, tag, more, ends, BOOT_TIMEOUT * 6)
}

/// `nvme_boot_with` with a limit of its own for the run.
fn nvme_boot_within(
    programs: &'static [ImageProgram],
    tag: &str,
    more: &[String],
    ends: &str,
    limit: std::time::Duration,
) -> Result<Vec<String>, String> {
    nvme_boot_mode(programs, tag, "write", more, ends, limit)
}

/// `nvme_boot_within` with the probe in `mode`.
fn nvme_boot_mode(
    programs: &'static [ImageProgram],
    tag: &str,
    mode: &str,
    more: &[String],
    ends: &str,
    limit: std::time::Duration,
) -> Result<Vec<String>, String> {
    // The probe of a loss waits for the data service to convert the fresh volume: the cache
    // probes strike at a FLUSH, and one of the conversion would end it with its disk gone.
    let wait = if mode == "lost" || mode == "held" {
        VERIFY_WAIT_S.to_string()
    } else {
        "0".to_owned()
    };
    let env = [
        ("STAFETO_DATA_PROBE_MODE", mode),
        ("STAFETO_DATA_PROBE_MIN", "0"),
        ("STAFETO_DATA_PROBE_WAIT_S", wait.as_str()),
        ("STAFETO_DATA_PROBE_V3", "1"),
    ];
    let name: &'static str = Box::leak(format!("boot-data-probe-{tag}.img").into_boxed_str());
    let image = write_boot_image_files(name, programs, BOOT_PROFILE, &env, Vec::new())?;
    let kernel = probe_kernel(programs)?;
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = crate::row_lock::own(&format!("efi-disk-data-probe-{tag}.raw"))?;
    let artifacts = Artifacts {
        boot_image: image,
        ..kernel.clone()
    };
    efi::make_disk(&loader, &artifacts, &esp)?;
    let disk = Disk::new(tag);
    qemu::store_file(&disk.0, DISK_BYTES, true)?;
    let mut cmd = efi::command(
        &efi::EFI,
        &firmware,
        &esp,
        true,
        &format!("efi-disk-data-probe-{tag}"),
    )?;
    cmd.arg("-drive").arg(format!(
        "file={},if=none,format=raw,id=data,cache=writeback,werror=report,rerror=report",
        disk.0.display()
    ));
    cmd.args([
        "-device",
        "nvme,serial=stafeto-data,bus=pcie.0,addr=0x4,drive=data",
    ]);
    cmd.args(more);
    let output = run_until(cmd, limit, Some(ends), &kernel.elf)?;
    Ok(output.lines)
}

/// Whether the failure of a controller with a volatile write cache left the services up with no volume: the disk
/// service stayed and nothing connected again. The first commit of the data service is refused, its tries find the
/// disk failed, and it goes on with no volume and does not end (stafeto#1702).
fn controller_down_holds(lines: &[String]) -> bool {
    let has = |what: &str| lines.iter().any(|l| l.contains(what));
    let stayed = !has("init: datafs ended") && has("datafs: the disk failed or is too small");
    has(STAYS) && !has(CONNECTED_AGAIN) && stayed && !has(ENDED) && has(ENDS)
}

/// The rows of `data-probe reconnect` on NVMe.
fn reconnect_nvme() -> Result<(), String> {
    let lines = nvme_boot(&PROGRAMS_RECONNECT_NVME, "reconnect-nvme")?;
    let count = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
    need(&lines, &[ENDED.into()], "reconnect over NVMe")?;
    let (crashed, again) = (count(CRASHED), count(CONNECTED_AGAIN));
    if crashed != 4 || again != 4 || count(LOST) != 0 {
        return Err(format!(
            "data-probe reconnect over NVMe: {crashed} crashes and {again} connections, 4 of each are asked for, and no disk lost"
        ));
    }
    println!("data-probe reconnect: four crashes of the NVMe disk service: ok");
    let lines = nvme_boot(&PROGRAMS_DOWN, "controller-down")?;
    if !controller_down_holds(&lines) {
        return Err(format!(
            "data-probe reconnect: a failed controller with a volatile write cache has to leave the disk service alive and the data service up with no volume: {:?}",
            lines.iter().rev().take(30).collect::<Vec<_>>()
        ));
    }
    println!(
        "data-probe reconnect: a failed NVMe controller with a volatile write cache leaves the disk service alive and the data service up with no volume: ok"
    );
    Ok(())
}

/// The programs of `data-probe walk` whose disk service does not check the name of its volume.
const PROGRAMS_WALK_BROKEN: [ImageProgram; 5] = nvme_programs(
    &["steps", "probe-restart", "probe-disk-crash"],
    &["crash", "break-nvme-identity"],
);

/// The right disk answers late: init holds the CONNECT of the data file service for 12 s.
const PROGRAMS_WALK_SLOW: [ImageProgram; 5] =
    nvme_programs(&["steps", "probe-restart"], &["probe-slow-disk"]);
const PROGRAMS_WALK_SLOW_BROKEN: [ImageProgram; 5] = nvme_programs(
    &["steps", "probe-restart", "break-datafs-connect-first"],
    &["probe-slow-disk"],
);
/// The disk service fails, or faults, on the third volume before it says the name is another.
const PROGRAMS_WALK_FAILS: [ImageProgram; 5] =
    nvme_programs(&["steps", "probe-restart"], &["probe-mismatch-fails"]);
const PROGRAMS_WALK_FAULTS: [ImageProgram; 5] =
    nvme_programs(&["steps", "probe-restart"], &["probe-mismatch-faults"]);

/// The programs of the walk whose first stop of the disk service does not confirm.
const fn stuck_programs() -> [ImageProgram; 5] {
    let mut programs = nvme_programs(&["steps", "probe-restart"], &[]);
    programs[0].3 = &["table-data-probe", "nvme-store", "probe-walk-stuck"];
    programs
}
const PROGRAMS_WALK_STUCK: [ImageProgram; 5] = stuck_programs();

/// A disk service whose controller fails after 16 s at every start: never five failures within
/// the window of the restarts.
const PROGRAMS_WALK_SLOW_FAIL: [ImageProgram; 5] =
    nvme_programs(&["steps", "probe-restart"], &["probe-slow-fail"]);
const fn unbounded_programs() -> [ImageProgram; 5] {
    let mut programs = nvme_programs(&["steps", "probe-restart"], &["probe-slow-fail"]);
    programs[0].3 = &["table-data-probe", "nvme-store", "break-search-unbounded"];
    programs
}
const PROGRAMS_WALK_UNBOUNDED: [ImageProgram; 5] = unbounded_programs();

/// The line of the data file service that goes on without a volume.
const NO_DISK: &str = "datafs: no disk: no data volume on this machine";

/// The line of init for a record it gives up.
const BROKEN: &str = "; broken";

/// The slow right disk (stafeto#431): the data file service registers and beats while init holds
/// its CONNECT, so the volume comes late and nothing is killed. `breaks`: the service that
/// connects before it registers is killed as silent, and the case must fail.
fn walk_slow(breaks: bool) -> Result<(), String> {
    let (programs, tag): (&'static [ImageProgram], _) = if breaks {
        (&PROGRAMS_WALK_SLOW_BROKEN, "walk-slow-break")
    } else {
        (&PROGRAMS_WALK_SLOW, "walk-slow")
    };
    let lines = nvme_boot(programs, tag)?;
    let count = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
    let done = || -> Result<(), String> {
        let silent = count("init: datafs went silent");
        if silent != 0 {
            return Err(format!(
                "the data file service went silent {silent} times while its disk was awaited"
            ));
        }
        need(&lines, &[ENDED.into()], tag)
    };
    if breaks {
        let why = crate::caught::probe(done(), "break-datafs-connect-first", "went silent")?;
        println!("data-probe walk breaks: break-datafs-connect-first is caught: {why}");
        return Ok(());
    }
    done().map_err(|e| format!("data-probe walk (a disk that answers late): {e}"))?;
    println!("data-probe walk: a disk that answers after 12 s is mounted and nothing is killed");
    Ok(())
}

/// The controller that fails slowly (stafeto#431): init ends the search after its bound, and the
/// data file service, held until then, runs without a volume. `breaks`: a search with no bound
/// keeps it waiting, and the case must fail.
fn walk_slow_fail(breaks: bool) -> Result<(), String> {
    let (programs, tag): (&'static [ImageProgram], _) = if breaks {
        (&PROGRAMS_WALK_UNBOUNDED, "walk-unbounded")
    } else {
        (&PROGRAMS_WALK_SLOW_FAIL, "walk-slow-fail")
    };
    // The bound of the search, the bring-up under way and the boot.
    let lines = nvme_boot_within(programs, tag, &[], NO_DISK, BOOT_TIMEOUT * 8)?;
    let count = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
    let failed = count("nvme: the controller failed to come up: slowly");
    let done = || -> Result<(), String> {
        if count(NO_DISK) == 0 {
            return Err(format!(
                "the data file service still waits after {failed} slow failures of its disk"
            ));
        }
        if count("broken: not found within 120 s") != 1 {
            return Err("no line of init that ends the search".to_string());
        }
        Ok(())
    };
    if breaks {
        let why = crate::caught::probe(done(), "break-search-unbounded", "still waits")?;
        println!("data-probe walk breaks: break-search-unbounded is caught: {why}");
        return Ok(());
    }
    done().map_err(|e| format!("data-probe walk (a controller that fails slowly): {e}"))?;
    println!(
        "data-probe walk: after {failed} slow failures the search ends and the data file service runs without a volume: ok"
    );
    Ok(())
}

/// Ends of a disk service that do not move the record: it stays on the third volume until init
/// gives it up.
fn walk_stays(third: &[String]) -> Result<(), String> {
    let cases: [(&[ImageProgram], &str, usize); 3] = [
        (&PROGRAMS_WALK_FAILS, "walk-fails", 5),
        (&PROGRAMS_WALK_FAULTS, "walk-faults", 5),
        (&PROGRAMS_WALK_STUCK, "walk-stuck", 1),
    ];
    for (programs, tag, starts) in cases {
        // `nvme_boot_with` wants programs that live for the run; the constants do.
        let programs: &'static [ImageProgram] = Box::leak(programs.to_vec().into_boxed_slice());
        let lines = nvme_boot_with(programs, tag, third, BROKEN)?;
        let count = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
        let shown = || {
            lines
                .iter()
                .filter(|l| l.contains("nvme: ") || l.contains("init: datadisk"))
                .collect::<Vec<_>>()
        };
        let on_third = count(" sn stafeto-third,");
        if on_third != starts
            || count(" sn stafeto-data,") != 0
            || count("init: datadisk takes function #") != 0
            || count(BROKEN) == 0
        {
            return Err(format!(
                "data-probe walk ({tag}): {starts} starts on the third volume and no move expected, {on_third} seen: {:?}",
                shown()
            ));
        }
    }
    println!(
        "data-probe walk: a service that fails or faults before the name is judged, and a stop that does not confirm, move nothing: ok"
    );
    Ok(())
}

/// The serial of the third volume of `data-probe walk`.
const THIRD_SERIAL: &str = "stafeto-third";

/// `data-probe walk [breaks]` (stafeto#431): the disk service of the data volume looks for the
/// function whose controller has its name, the walk index of the table as a hint. The machine
/// has a third volume, before the data disk in the walk and then after it, and runs the probe of
/// `data-probe reconnect`, which crashes the disk service four times after the match. Before: the
/// hint is the third volume, the ESP's controller comes next, the data disk last, and init prints
/// each move. After: the hint is right and nothing moves. Each start after a crash is on the data
/// disk, and the third volume's file keeps every byte. `breaks`: a disk service that does not
/// check the name serves the third volume, and the case must fail.
///
/// Beside them: a right disk that answers after 12 s (`walk_slow`), a controller that fails
/// slowly (`walk_slow_fail`), and the ends that move
/// nothing (`walk_stays`).
pub fn walk(breaks: bool) -> Result<(), String> {
    walk_slow(breaks)?;
    walk_slow_fail(breaks)?;
    let programs: &'static [ImageProgram] = if breaks {
        &PROGRAMS_WALK_BROKEN
    } else {
        &PROGRAMS_RECONNECT_NVME
    };
    let cases: &[(&str, u8, usize)] = if breaks {
        &[("walk-break", 3, 2)]
    } else {
        &[("walk-before", 3, 2), ("walk-after", 5, 0)]
    };
    for &(tag, at, moves) in cases {
        let third = Disk::new(&format!("{tag}-third"));
        qemu::store_file(&third.0, DISK_BYTES, true)?;
        let read = || std::fs::read(&third.0).map_err(|e| format!("{}: {e}", third.0.display()));
        let as_made = read()?;
        let more = [
            "-drive".to_string(),
            format!("file={},if=none,format=raw,id=third", third.0.display()),
            "-device".to_string(),
            format!("nvme,serial={THIRD_SERIAL},bus=pcie.0,addr={at:#x},drive=third"),
        ];
        let lines = nvme_boot_with(programs, tag, &more, ENDS)?;
        let count = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
        let shown = || {
            lines
                .iter()
                .filter(|l| l.contains("nvme: ") || l.contains("init: datadisk"))
                .collect::<Vec<_>>()
        };
        let done = || -> Result<(), String> {
            let served = count(" sn stafeto-data,");
            if served != 5 {
                return Err(format!(
                    "{served} starts of the disk service on the data disk, 5 expected: {:?}",
                    shown()
                ));
            }
            need(&lines, &[ENDED.into()], tag)?;
            let (crashed, again) = (count(CRASHED), count(CONNECTED_AGAIN));
            if crashed != 4 || again != 4 || count(LOST) != 0 {
                return Err(format!(
                    "{crashed} crashes and {again} connections, 4 of each are asked for, and no disk lost"
                ));
            }
            let taken = count("init: datadisk takes function #");
            if count(crate::store_probe::OTHER_NAME) != moves || taken != moves {
                return Err(format!("{moves} moves expected: {:?}", shown()));
            }
            if moves > 0 && count("init: datadisk stays at function #2, ") != 1 {
                return Err(format!("no line that says where it stays: {:?}", shown()));
            }
            // A move is no restart of the service.
            if moves > 0 && count(" ms after the first other name, 0 restarts counted") != 1 {
                return Err(format!("the moves raised the restart count: {:?}", shown()));
            }
            if read()? != as_made {
                return Err("the third volume was written".to_string());
            }
            Ok(())
        };
        if breaks && count(" sn stafeto-third,") == 0 {
            return Err(format!(
                "data-probe walk: break-nvme-identity: the third volume was not served: {:?}",
                shown()
            ));
        }
        match done() {
            Err(why) if breaks => {
                let why = crate::caught::probe(
                    Err(why),
                    "break-nvme-identity",
                    "starts of the disk service on the data disk",
                )?;
                println!("data-probe walk breaks: break-nvme-identity is caught: {why}");
                return Ok(());
            }
            Ok(()) if breaks => return Err("data-probe walk: break-nvme-identity passed".into()),
            other => other.map_err(|e| format!("data-probe walk ({tag}): {e}"))?,
        }
        for l in lines
            .iter()
            .filter(|l| l.contains(" ms after the first other name"))
        {
            println!("data-probe walk: {l}");
        }
        if moves > 0 {
            walk_stays(&more)?;
        }
    }
    println!(
        "data-probe walk: the data disk is found before and after a third volume, four crashes restart the service on the same function, and the third volume keeps every byte: ok"
    );
    Ok(())
}

const CONNECTED_AGAIN: &str = "datafs: connected to the disk service again";
const CRASHED: &str = "datafs: probe: the disk service is crashed at ";
const LOST: &str = "datafs: the disk is lost until the machine starts again: ";

/// The writing boot of the probe with `programs`, to the end of the probe.
fn reconnect_boot(
    built: &Built,
    programs: &[ImageProgram],
    disk: &Path,
    name: &str,
) -> Result<Vec<String>, String> {
    let env = [
        ("STAFETO_DATA_PROBE_MODE", "write"),
        ("STAFETO_DATA_PROBE_MIN", "0"),
        ("STAFETO_DATA_PROBE_WAIT_S", "0"),
        ("STAFETO_DATA_PROBE_V3", "1"),
    ];
    let image = write_boot_image_files(name, programs, BOOT_PROFILE, &env, Vec::new())?;
    let cmd = machine(built, &image, disk, false);
    let output = run_until(cmd, BOOT_TIMEOUT * 6, Some(ENDS), &built.kernel.elf)?;
    Ok(output.lines)
}

/// `data-probe reconnect` (stafeto#1683): the disk service is crashed four times while the probe
/// writes its series (after a read, after a write, before a flush and after one); the data service
/// follows the new instance, the probe ends well, and a new boot finds every step. With a service
/// that is crashed before every request the volume is lost after two repeats, and the data service
/// goes on answering.
pub fn reconnect() -> Result<(), String> {
    let built = Built {
        kernel: probe_kernel(&PROGRAMS)?,
    };
    let disk = Disk::new("reconnect");
    qemu::store_file(&disk.0, DISK_BYTES, true)?;
    let lines = reconnect_boot(
        &built,
        &PROGRAMS_RECONNECT,
        &disk.0,
        "boot-data-probe-reconnect.img",
    )?;
    let count = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
    let mut wanted: Vec<String> = (1..=STEPS)
        .map(|j| format!("data-probe: synced {j}"))
        .collect();
    wanted.push("data-probe: finished".into());
    wanted.push(ENDED.into());
    need(&lines, &wanted, "reconnect")?;
    let (crashed, again) = (count(CRASHED), count(CONNECTED_AGAIN));
    if crashed != 4 || again != 4 || count(LOST) != 0 {
        return Err(format!(
            "data-probe reconnect: {crashed} crashes and {again} connections, 4 of each are asked for, and no disk lost: {:?}",
            lines
                .iter()
                .filter(|l| l.starts_with("datafs:"))
                .collect::<Vec<_>>()
        ));
    }
    let verifier = image(
        "boot-data-probe-verify.img",
        None,
        "verify",
        STEPS,
        VERIFY_WAIT_S,
    )?;
    let lines = run_to_end(
        &built,
        machine(&built, &verifier, &disk.0, true),
        "verifying",
    )?;
    need(
        &lines,
        &[format!(
            "data-probe: verify ok progress={STEPS} files={FILES}"
        )],
        "verifying after the crashes of the disk service",
    )?;
    println!(
        "data-probe reconnect: four crashes of the disk service in the series of {STEPS} steps, every call answered, the tree whole after a new boot: ok"
    );
    let disk = Disk::new("reconnect-every");
    qemu::store_file(&disk.0, DISK_BYTES, true)?;
    let lines = reconnect_boot(
        &built,
        &PROGRAMS_RECONNECT_EVERY,
        &disk.0,
        "boot-data-probe-reconnect-every.img",
    )?;
    let why = format!("{LOST}its service ends at each try of one request");
    if !lines.iter().any(|l| l.contains(&why))
        || !lines.iter().any(|l| l.contains(ENDS))
        || lines.iter().any(|l| l.contains("init: datafs ended"))
    {
        return Err(format!(
            "data-probe reconnect: a service that ends at every request has to lose the volume and leave the data service answering: {:?}",
            lines.iter().rev().take(30).collect::<Vec<_>>()
        ));
    }
    println!(
        "data-probe reconnect: a disk service that ends at every request loses the volume after two repeats, and the data service goes on answering: ok"
    );
    writes_refused(&built, false, false)?;
    writes_refused(&built, false, true)?;
    reconnect_nvme()?;
    cache_rows()?;
    crate::store_probe::stop_with_the_disk_lost()?;
    Ok(())
}

/// A disk that reads and refuses every write, with the volume of an earlier boot on it: the data service tries the
/// volume a few times, stays with none, never ends, and answers every call (stafeto#1702). With `broken` it ends
/// at the first refused commit, again and again, which the row must see.
fn writes_refused(built: &Built, broken: bool, flush: bool) -> Result<(), String> {
    let what = if flush { "FLUSH" } else { "write" };
    let disk = Disk::new(match (broken, flush) {
        (true, _) => "refused-break",
        (false, false) => "refused",
        (false, true) => "flush-refused",
    });
    qemu::store_file(&disk.0, DISK_BYTES, true)?;
    let name = "boot-data-probe-reconnect.img";
    let lines = reconnect_boot(built, &PROGRAMS, &disk.0, name)?;
    need(
        &lines,
        &[ENDED.into()],
        "the boot before the refused writes",
    )?;
    let (programs, name): (&[ImageProgram], _) = if broken {
        (&PROGRAMS_REFUSED_ENDS, "boot-data-probe-refused-break.img")
    } else if flush {
        (&PROGRAMS_FLUSH_REFUSED, "boot-data-probe-flush-refused.img")
    } else {
        (&PROGRAMS_REFUSED, "boot-data-probe-refused.img")
    };
    let lines = reconnect_boot(built, programs, &disk.0, name)?;
    let has = |what: &str| lines.iter().any(|l| l.contains(what));
    let stayed = has("datafs: the disk refuses the first change of the volume, no data volume")
        && has(ENDS)
        && !has(ENDED)
        && !has("init: datafs ended");
    let holds = if broken {
        !stayed && has("init: datafs ended: exit code 7")
    } else {
        stayed
    };
    if !holds {
        return Err(format!(
            "data-probe reconnect: a disk that refuses every {what} (broken: {broken}): {:?}",
            lines.iter().rev().take(30).collect::<Vec<_>>()
        ));
    }
    println!(
        "data-probe reconnect: a disk that refuses every {what} {}: ok",
        if broken {
            "ends a service with break-datafs-start-refused-ends, and the row sees it"
        } else {
            "leaves the data service up with no volume"
        }
    );
    Ok(())
}

/// The host tests of `follow` that each break of it fails, and the words of the failure.
const BREAK_TESTS: [(&str, &str, &str); 5] = [
    (
        "break-follow-none",
        "tests_follow::a_request_whose_service_ended_is_sent_to_the_new_instance",
        "Refused",
    ),
    (
        "break-follow-no-repeat",
        "tests_follow::a_request_whose_service_ended_is_sent_to_the_new_instance",
        "Failed",
    ),
    (
        "break-follow-any-disk",
        "tests_follow::a_disk_with_another_name_table_or_size_gets_no_request",
        "another disk was written",
    ),
    (
        "break-follow-unbounded",
        "tests_follow::a_service_that_keeps_ending_ends_in_a_lost_device",
        "a request sent again without a bound",
    ),
    (
        "break-follow-starved-lost",
        "tests_follow::a_thread_kept_off_the_cpu_past_the_limit_finds_the_new_instance",
        "a starved thread lost the disk",
    ),
];

/// The breaks of `data-probe reconnect`: with no following the first crash loses the volume (the
/// guest), and the host tests catch each of the four.
pub fn reconnect_breaks() -> Result<(), String> {
    let built = Built {
        kernel: probe_kernel(&PROGRAMS)?,
    };
    let disk = Disk::new("reconnect-breaks");
    qemu::store_file(&disk.0, DISK_BYTES, true)?;
    let lines = reconnect_boot(
        &built,
        &PROGRAMS_RECONNECT_BROKEN,
        &disk.0,
        "boot-data-probe-reconnect-broken.img",
    )?;
    if !lines.iter().any(|l| l.contains(LOST)) || lines.iter().any(|l| l.contains(ENDED)) {
        return Err(format!(
            "data-probe reconnect breaks: break-follow-none is not caught: {:?}",
            lines.iter().rev().take(30).collect::<Vec<_>>()
        ));
    }
    println!("data-probe reconnect breaks: break-follow-none is caught: the volume is lost");
    writes_refused(&built, true, false)?;
    let lines = nvme_boot(&PROGRAMS_DOWN_EXITS, "controller-down-break")?;
    if controller_down_holds(&lines) || !lines.iter().any(|l| l.contains(CONNECTED_AGAIN)) {
        return Err(format!(
            "data-probe reconnect breaks: break-nvme-exit-with-cache is not caught: {:?}",
            lines.iter().rev().take(30).collect::<Vec<_>>()
        ));
    }
    println!(
        "data-probe reconnect breaks: break-nvme-exit-with-cache is caught: the volume follows a new instance over a lost cache"
    );
    cache_breaks()?;
    for (feature, test, words) in BREAK_TESTS {
        crate::caught::host_break(
            &["-p", "datafs", "--features", feature, "--lib"],
            test,
            words,
        )?;
        println!("data-probe reconnect breaks: {feature} fails the host tests of datafs");
    }
    Ok(())
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => probe(),
        Some("lease") if args.len() == 1 => lease(),
        Some("lease") if args.len() == 2 && args[1] == "break" => lease_break(),
        Some("lease") if args.len() == 3 && args[1] == "turns" && args[2] == "break" => {
            turns_break()
        }
        Some("reconnect") if args.len() == 1 => reconnect(),
        Some("reconnect") if args.len() == 2 && args[1] == "breaks" => reconnect_breaks(),
        Some("walk") if args.len() == 1 => walk(false),
        Some("walk") if args.len() == 2 && args[1] == "breaks" => walk(true),
        Some("fill") if args.len() == 1 => fill(),
        Some("fill") if args.len() == 2 && args[1] == "breaks" => fill_breaks(),
        Some(other) => Err(format!("data-probe: unknown argument {other}")),
    }
}

/// The break of the forward rule of a lease, which `data-probe lease break` must catch.
const LEASE_BREAK: &str = "break-datafs-lease-progress";

/// The line of `data-probe lease` when every lease of the hostile call ran one part.
const LEASE_OK: &str = "data-probe: lease ok: 20 writes beside a reader of one place";

/// The break of the turns of a lease's holder, which `data-probe lease turns break` must catch.
const TURNS_BREAK: &str = "break-datafs-lease-turns";

/// The line of `data-probe lease` when the writes to another file ran while the lease was held.
const TURNS_OK: &str = "data-probe: lease turns ok: 20 writes to another file beside the lease";

/// The lines of one boot of the mode `lease` on a fresh disk, and how the probe ended.
fn lease_boot(programs: &'static [ImageProgram], name: &str) -> Result<Vec<String>, String> {
    let built = Built {
        kernel: probe_kernel(programs)?,
    };
    let disk = Disk::new("lease");
    qemu::store_file(&disk.0, DISK_BYTES, true)?;
    let env = [("STAFETO_DATA_PROBE_MODE", "lease")];
    let boot = write_boot_image_files(name, programs, BOOT_PROFILE, &env, Vec::new())?;
    let cmd = machine(&built, &boot, &disk.0, false);
    let output = run_until(cmd, BOOT_TIMEOUT * 3, Some(ENDS), &built.kernel.elf)
        .map_err(|e| format!("data-probe (lease): {e}"))?;
    Ok(output.lines)
}

/// `cargo xtask data-probe lease`: the hostile call holds a file for one part at a time.
pub fn lease() -> Result<(), String> {
    let lines = lease_boot(&PROGRAMS_LEASE, "boot-data-probe-lease.img")?;
    need(
        &lines,
        &[LEASE_OK.into(), TURNS_OK.into(), ENDED.into()],
        "lease",
    )
}

/// `cargo xtask data-probe lease break`: with the forward rule off the hostile call keeps its lease.
pub fn lease_break() -> Result<(), String> {
    let lines = lease_boot(&PROGRAMS_LEASE_BROKEN, "boot-data-probe-lease-break.img")?;
    let caught = "data-probe: failed: a lease of the hostile call ran past its first part";
    need(&lines, &[caught.into()], "lease break")?;
    println!("data-probe lease break: {LEASE_BREAK} is caught");
    Ok(())
}

/// `cargo xtask data-probe lease turns break`: with no turns the writes to another file wait for
/// the lease.
pub fn turns_break() -> Result<(), String> {
    let lines = lease_boot(&PROGRAMS_LEASE_NO_TURNS, "boot-data-probe-turns-break.img")?;
    let caught = "data-probe: failed: the writes to another file waited for the lease";
    need(&lines, &[caught.into()], "lease turns break")?;
    println!("data-probe lease turns break: {TURNS_BREAK} is caught");
    Ok(())
}

/// The names the probe program builds, the file itself (plain code without an allocator).
#[cfg(test)]
#[path = "../../tests/data-probe/src/names.rs"]
mod probe_names;

#[cfg(test)]
mod tests {
    #[test]
    fn the_names_of_the_removals_are_the_names_the_fill_volume_made() {
        use super::probe_names::{big_name, decimal, rm_name};
        // The fill makes /rm/e0 to /rm/e199 and /big/b0 to /big/b31, in decimal.
        for n in 0..200u32 {
            let mut name = [0u8; 16];
            let len = rm_name(n, &mut name);
            assert_eq!(&name[..len], format!("/rm/e{n}").as_bytes(), "{n}");
        }
        for n in 0..32u32 {
            let mut name = [0u8; 16];
            let len = big_name(n, &mut name);
            assert_eq!(&name[..len], format!("/big/b{n}").as_bytes(), "{n}");
        }
        for n in [0u32, 9, 10, 99, 100, 199, 999, 1000, 9999] {
            let mut digits = [0u8; 4];
            let d = decimal(n, &mut digits);
            assert_eq!(&digits[..d], n.to_string().as_bytes(), "{n}");
        }
    }

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|l| (*l).to_owned()).collect()
    }

    /// The lines of a pair of boots that pass: a walk of 150,000 reads in 15 s (10,000 reads a second).
    fn fixture(cpus: usize) -> (Vec<String>, Vec<String>) {
        let settled = lines(&[
            "datafs: first walk 200000 blocks used, 150000 reads, 15000 ms",
            "datafs: walk own work 3000000 us of 15000000 us, 12000000 us in disk reads",
            "datafs: ready after 900 ms, 700 reads",
        ]);
        let mut measured = lines(&[
            "data-probe: fill first call 15000000 us, 261888 blocks, 60000 free",
            "data-probe: fill readdir 1002 entries in 3 calls, total 30000 us, longest 20000 us",
            "data-probe: fill rmdir 150000 us",
            "data-probe: fill rm -rf 199 directories 15000000 us",
            "datafs: pairs 400 of 2048, directories 230 of 1024",
            "data-probe: fill write 8388608 bytes in 9000 calls, total 900000 us, longest call 90000 us",
            "data-probe: fill free blocks 60000 before the removals, 60040 right after, 158000 after 4 s of quiet",
            "datafs: refresh walk 100000 blocks used, about 98304 given back, 100000 reads, 10000 ms",
        ]);
        if cpus >= 2 {
            measured.push("datafs: walk cpu 800000 us of 10000000 us, 3 overruns".into());
        }
        (settled, measured)
    }

    #[test]
    fn the_fill_figures_are_checked_against_the_bounds_of_the_plan() {
        for cpus in [1, 2] {
            let (settled, measured) = fixture(cpus);
            let checked = super::fill_checks(&settled, &measured, cpus).unwrap();
            assert_eq!(checked.rate, 10_000);
            assert!(checked.lines.len() >= 5);
        }
        let slow = |from: &str, to: &str, cpus: usize| {
            let (settled, measured) = fixture(cpus);
            let measured: Vec<String> = measured.iter().map(|l| l.replace(from, to)).collect();
            super::fill_checks(&settled, &measured, cpus)
        };
        // The first call over 1.5 times the first walk (15 s) and a second.
        assert!(slow("first call 15000000 us", "first call 23500000 us", 2).is_ok());
        assert!(slow("first call 15000000 us", "first call 23500001 us", 2).is_err());
        // RMDIR over 1.5 times 3.2 x 400 pairs = 1,280 reads at 10,000 a second (192 ms).
        assert!(slow("rmdir 150000 us", "rmdir 192001 us", 2).is_err());
        assert!(slow("rmdir 150000 us", "rmdir 192000 us", 2).is_ok());
        // rm -rf of 199 directories: 1.5 times 1.6 x 199 x 400 = 127,360 reads (19.104 s).
        assert!(slow("directories 15000000 us", "directories 19104001 us", 2).is_err());
        assert!(slow("directories 15000000 us", "directories 19104000 us", 2).is_ok());
        // Pairs over the cap, or no line of the count.
        assert!(slow("pairs 400 of", "pairs 2049 of", 2).is_err());
        // The listing over 1.5 times 197 reads and 2 ms for each of 3 calls.
        assert!(slow("total 30000 us", "total 35550 us", 2).is_ok());
        assert!(slow("total 30000 us", "total 35551 us", 2).is_err());
        // The longest write over 1.5 times 400 reads and 50 ms.
        assert!(slow("longest call 90000 us", "longest call 111000 us", 2).is_err());
        // A free count that did not catch up: no refresh.
        assert!(slow("158000 after", "60100 after", 2).is_err());
        // Overruns of `work` over 4 a period make the share untrustworthy; a share over the budget fails.
        assert!(slow("3 overruns", "4005 overruns", 2).is_err());
        assert!(slow("800000 us of", "4000000 us of", 2).is_err());
        // Two CPUs need the line of the share; one CPU must not have it.
        let (settled, mut measured) = fixture(2);
        measured.pop();
        assert!(super::fill_checks(&settled, &measured, 2).is_err());
        let (settled, measured) = fixture(2);
        assert!(super::fill_checks(&settled, &measured, 1).is_err());
        // A first walk over 60 s.
        let (mut settled, measured) = fixture(1);
        settled[0] = "datafs: first walk 200000 blocks used, 150000 reads, 60001 ms".into();
        assert!(super::fill_checks(&settled, &measured, 1).is_err());
    }

    #[test]
    fn ready_must_come_at_once_and_the_conversion_job_has_its_own_line() {
        let ok = lines(&[
            "datafs: ready after 700 ms, 900 reads",
            "datafs: conversion ended after 142361 ms, 3258 entries got attributes, 0 inline files moved out",
        ]);
        assert_eq!(super::conversion_times(&ok), Ok((700, 142_361)));
        let slow = lines(&[
            "datafs: ready after 15001 ms, 900 reads",
            "datafs: conversion ended after 5 ms, 3 entries got attributes, 0 inline files moved out",
        ]);
        assert!(super::conversion_times(&slow).is_err());
        assert!(super::conversion_times(&ok[..1]).is_err());
    }

    #[test]
    fn the_probe_has_the_stack_its_nested_calls_need() {
        // The verifying boot overran 16 KiB: the stack is not lowered again without a measurement.
        const { assert!(super::DATA_PROBE_STACK_SIZE >= 32 * 1024) };
        assert!(
            super::PROGRAMS
                .iter()
                .any(|p| p.0 == "data-probe" && p.2 == super::DATA_PROBE_STACK_SIZE)
        );
    }

    #[test]
    fn a_walk_line_is_read_only_in_the_form_of_a_walk_that_ran_to_its_end() {
        use super::parse_walk;
        assert_eq!(
            parse_walk("first walk 6 blocks used, 16 reads, 35 ms"),
            Some((6, 16, 35))
        );
        for text in [
            "first walk made at mount, 6 blocks used",
            "first walk made by a request, 6 blocks used",
            "first walk failed after 4 reads, 3 ms",
            "first walk 6 blocks used, 16 reads, 35 ms, after 3 tries a request stopped",
            "refresh walk 6 blocks used, about 3 given back, 16 reads, 35 ms",
        ] {
            assert_eq!(parse_walk(text), None, "{text}");
        }
    }

    #[test]
    fn the_proof_of_a_walk_wants_one_line_before_the_probe_woke() {
        use super::real_walk;
        let lines = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let good = lines(&[
            "datafs: data volume mounted, 800 blocks, partition at sector 2048",
            "datafs: first walk 6 blocks used, 16 reads, 35 ms",
            "data-probe: waited 4 s",
            "data-probe: verify ok progress=12 files=9",
        ]);
        assert_eq!(real_walk(&good, "t"), Ok((6, 16, 35)));
        // No line, a line of the other forms, a walk after the probe woke, a walk that was stopped.
        for bad in [
            lines(&["data-probe: waited 4 s"]),
            lines(&[
                "datafs: first walk made at mount, 6 blocks used",
                "data-probe: waited 4 s",
            ]),
            lines(&[
                "data-probe: waited 4 s",
                "datafs: first walk 6 blocks used, 16 reads, 35 ms",
            ]),
            lines(&[
                "datafs: walk stopped for a request after 1 reads, try 1",
                "datafs: first walk 6 blocks used, 16 reads, 35 ms",
                "data-probe: waited 4 s",
            ]),
            lines(&[
                "datafs: first walk 6 blocks used, 16 reads, 5000 ms",
                "data-probe: waited 4 s",
            ]),
        ] {
            assert!(real_walk(&bad, "t").is_err(), "{bad:?}");
        }
    }

    use super::*;

    #[test]
    fn the_table_stands_for_the_lines_lost_in_the_burst() {
        let lines: Vec<String> = STEP_KINDS
            .iter()
            .map(|(k, _)| format!("service step: {DATAFS_TAG} kind {k} 5000 ticks detail 0"))
            .collect();
        let lost = crate::step_line::tabled(&lines);
        assert_eq!(
            steps_verdict(&lost, &[]).map(|r| r.len()),
            Ok(STEP_KINDS.len())
        );
        // The first run lost a line, the second run's table has the kind.
        let (first, second) = lost.split_at(5);
        assert!(steps_verdict(first, second).is_ok());
        assert!(steps_verdict(first, &[]).is_err());
    }
}

#[cfg(test)]
mod cache_order_tests {
    #[test]
    fn a_strike_before_the_end_of_the_conversion_is_told() {
        let lines = |l: &[&str]| l.iter().map(|l| l.to_string()).collect::<Vec<_>>();
        let (ended, marker) = (
            "datafs: conversion ended after 5 ms",
            "nvme: probe: the marker is written",
        );
        assert!(super::converted_first(&lines(&[ended, marker])).is_ok());
        assert!(super::converted_first(&lines(&[marker, ended])).is_err());
        assert!(super::converted_first(&lines(&[marker])).is_err());
    }
}
