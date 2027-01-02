// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-steps [breaks]`: the steps of the layer service at the scale of its limits,
//! under `-icount` on one CPU. The volume (`data_image::layer_steps_entries`) holds 8,192 names in
//! the live layer: a chain of 246 directories with a file at its end, a directory of 1,024 files
//! that lists beside the lower `/etc`, and files in the directories `d00` and on. The probe
//! (tests/layer-names, built with `STAFETO_LAYER_NAMES_MODE=scale`) counts the names, opens the file
//! at the end of the chain (a path of 247 components), asks for a path of 253 components and lists
//! the merged directory; the service is built with `steps` and tells the longest step of each kind.
//! The run passes when the checks pass and no step is over 0.9 B (the 18,369 ticks that
//! `step_line::longest` judges against) and none over B.
//!
//! The copy up is measured too (step C4 part A): the probe writes a lower file of 64 MiB
//! (`/lowbig/big`, pattern bytes) before its first read and waits for the copy after its last, so
//! the worker thread of the service copies it while the loop serves the checks. The RAM file service
//! is built with `steps` as well: its steps, the reads of 12 KiB into the window among them (the
//! kind 63), must stay under B and under `RAM_STEP_MAX`, and the loop of the layer service under
//! 0.9 B. The disk is large enough for the copy.
//!
//! `breaks` builds the service with `break-layerd-one-step`, which walks the whole layer in one step
//! of the loop, and the gate must fail on it; with `break-layerd-copy-in-loop`, which moves the bytes
//! of the copy in the loop's own step, the same gate.

use crate::{
    BOOT_PROFILE, ImageProgram, layer_names, probe_kernel, qemu, run_until, write_boot_image_files,
};

const PREFIX: &str = "layer-names: ";
const ENDS: &str = "init: layer-names ended: ";
const PASSED: &str = "scale checks passed";
const IMAGE: &str = "boot-layer-steps.img";

/// The writing of the image: the programs of every break are built and copied to the same place.
static IMAGE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// The directory of the disk of a run: `/dev/shm` when it has room for twice the image (the image
/// is a sparse file, but the copy of 64 MiB and the volume fill part of it), else the temporary
/// directory. Under `-icount` with `sleep=on` the idle time of the guest runs at the real time of the
/// host, so the latency of the host's disk would leak into the ticks of the waits the probe gates.
fn disk_dir() -> std::path::PathBuf {
    let shm = std::path::Path::new("/dev/shm");
    let room = std::process::Command::new("df")
        .args(["-Pk", "/dev/shm"])
        .output()
        .ok()
        .and_then(|o| {
            let text = String::from_utf8_lossy(&o.stdout).into_owned();
            text.lines()
                .nth(1)?
                .split_whitespace()
                .nth(3)?
                .parse::<u64>()
                .ok()
        })
        .is_some_and(|kib| kib * 1024 >= 2 * DISK_BYTES);
    if room && shm.is_dir() {
        shm.to_path_buf()
    } else {
        std::env::temp_dir()
    }
}

/// The disk of the run: the volume of 8,192 names takes a few MiB of the data partition, and the
/// copy of the lower file of 64 MiB the rest of it.
pub(crate) const DISK_BYTES: u64 = 512 << 20;
/// The longest a boot may take on the host, in wall time (the guest runs under `-icount`, so this
/// bounds the host's emulation only): the run takes about 365 s on the Mac and 2.46 times that on
/// the GitHub runners (about 900 s, run 46300305876 on 29 November, with the seal of the frozen live
/// layer and the CHECK of part B), and the limit is that and half again.
const LIMIT: std::time::Duration = std::time::Duration::from_secs(1350);
/// The tag of the step lines of the layer service, and of the RAM file service.
const STEP_TAG: &str = "18";
const RAM_TAG: &str = "2";
/// The kind of the RAM file service that counts READ_AT_FD_INTO (the statistics count every method
/// from 64 on in the kind 63): the reads of the copy up of 12 KiB each.
const RAM_READ_KIND: usize = 63;
/// The kind of the RAM file service that counts RESOLVE_START.
const RAM_RESOLVE_KIND: usize = 21;
/// The longest wait of the loop in a call that is a notification step (kind 63 of the layer service)
/// without the copy, in ticks (`layer-steps nocopy`): what the same run with the copy may exceed by
/// one part of the copy and `WAIT_MARGIN`. The wait is that of the window before the copy check
/// (`waits_until` with `NOCOPY_END`), the largest of four runs: 5,300,287 and 5,350,034 on the Mac,
/// and 5,096,970 twice on a runner (probe.yml run 46356200474). Mac 2 runs, runner run 46356200474
/// twice, 30 November, window before the copy check, cache=unsafe on tmpfs where it exists.
const NOCOPY_WAIT_63: u64 = 5_350_034;
const WAIT_MARGIN: u64 = 1_000_000;
/// The longest part of the copy in the data file service (a PWRITE_FROM of 64 KiB), in
/// microseconds: about 31 ms on the Mac and on the GitHub runners (28 November), since littlefs
/// writes the part to the host's page cache with no flush, and the part is what the wait gate below
/// adds to the loop. The FSYNC at the end of the copy is told only: it is the flush of 64 MiB
/// through virtio-blk to the host disk (12 to 13 ms on the Mac, 199 to 221 ms on the runners in
/// `layer-steps` and in `data-steps`), while the worker's own stretches in it stay under 1 ms, so a
/// bound on it would judge the runner's disk; its effect on the loop is the wait of kind 63. The
/// disk of the probe is `cache=unsafe` on tmpfs (`/dev/shm`, where it exists), so a FLUSH never
/// reaches a host disk and the figures above are those of the runs before this change.
/// It is told and not gated: under `-icount` with `sleep=on` the idle time of the guest runs at the
/// host's real time, so a busy host lengthens the part and a bound in microseconds judges the
/// host. The gates in ticks (the steps, the wait of kind 63 with the part added to its bound) stay.
const COPY_PART_TOLD_US: u64 = 100_000;

/// Ticks of the counter for `us` microseconds (62.5 MHz).
fn ticks_of(us: u64) -> u64 {
    us * 125 / 2
}

/// The checks of the probe in scale mode, in the order it runs them.
pub const CHECKS: [&str; 26] = [
    "sessions",
    "status counts the names of the layer",
    "a file at the end of a chain of 247 components",
    "a file with a name of 200 bytes",
    "a path of 253 components is the lower set's after the chain",
    "a name of the last directory of the layer",
    "a merged listing of 1,024 names of the layer",
    "a lower file of 64 MiB is copied up while the checks run",
    "a file made, written and removed at the depth of 240",
    "a directory made and removed at the depth of 240",
    "a directory below a chain of 32 lower directories",
    "a directory of 1,024 names renamed and back",
    "a directory renamed into the opaque directory and back",
    "a directory of 1,000 marks removed and made again",
    "a rename onto a directory of marks alone",
    "links with long names made and removed make the arena compact",
    "a directory that mixes 200 names and 200 marks lists whole",
    "status counts the names after the changes",
    "a file of 1 MiB of a frozen layer is copied up",
    "the live layer is frozen",
    "a check of the layer sealed by the host finds nothing",
    "a rename of a directory with a frozen one below it is EXDEV",
    "a squash of two sealed layers keeps the names",
    "a rollback to the squashed layer builds the index again",
    "a removal takes the layer that is deferred",
    QUIESCE_CHECK,
];

/// The check of the rollback and the freeze that meet steady writes (stafeto#853, stafeto#1404).
const QUIESCE_CHECK: &str = "a rollback and a freeze end beside steady writes, which go on";

/// The checks of the stack of layers, which need the copy (they run with it).
const FROZEN_CHECKS: [&str; 8] = [
    "a file of 1 MiB of a frozen layer is copied up",
    "the live layer is frozen",
    "a check of the layer sealed by the host finds nothing",
    "a rename of a directory with a frozen one below it is EXDEV",
    "a squash of two sealed layers keeps the names",
    "a rollback to the squashed layer builds the index again",
    "a removal takes the layer that is deferred",
    QUIESCE_CHECK,
];

/// The checks of the freeze and the seal, which a break that aims at another path leaves out.
const SEAL_CHECKS: [&str; 6] = [
    "the live layer is frozen",
    "a check of the layer sealed by the host finds nothing",
    "a squash of two sealed layers keeps the names",
    "a rollback to the squashed layer builds the index again",
    "a removal takes the layer that is deferred",
    QUIESCE_CHECK,
];

/// The deliberate breaks, and whether the step gate must catch the break itself (the walk of the
/// whole layer in one step is also caught by the watch of init, which kills the silent service).
pub const BREAKS: [(&str, bool); 13] = [
    ("break-layerd-one-step", false),
    ("break-layerd-slots", true),
    // The compaction of the arena of names in one step.
    ("break-layerd-compact-one-step", true),
    ("break-layerd-change-one-step", true),
    // The copy of 64 MiB in the step of the loop: the step gate, or the watch of init when the
    // service is silent for the time of the copy.
    ("break-layerd-copy-in-loop", false),
    // The seal of the frozen layer (64 MiB and about 8,000 files) hashed in the step of the loop: the
    // step gate, or the watch of init when the service is silent for the time of the seal.
    ("break-layerd-hash-in-loop", true),
    // The writes of COMPOSITION under the budget of the hasher: the lock of the changes is held for
    // long (the gate of the hold, `hold_gate`).
    ("break-layerd-commit-budgeted", false),
    // No job is held for a ROLLBACK that waits for the jobs in flight: under the steady writes of
    // the last check it does not start, and the probe fails by its time limit (`QUIESCE_CHECK`).
    ("break-layerd-no-quiesce", false),
    // A STAT or an ACCESS of a short path asks the data file service in the step of its request:
    // the limit of the calls of a step (`ratchet`) catches it; the step gate stays quiet.
    ("break-layerd-stat-in-request", false),
    // The reads of the build and of the jobs that open and stat made by the loop, as before the data
    // thread: the ratchet of the calls (the build, kind 68, and the open and stat jobs, kind 75).
    ("break-layerd-data-in-loop", false),
    // The calls of the change jobs and of the commit job, and those of the reaper, made by the loop
    // as before the change thread (#910): the ratchet of the calls (kinds 74, 73 and 71).
    ("break-layerd-change-in-loop", false),
    ("break-layerd-reap-in-loop", false),
    // Sixteen lines of the hasher's jobs printed in one step: the step gate.
    ("break-layerd-lines-in-one-step", true),
];

/// The longest time the order of a write of COMPOSITION may wait for its thread to take it, in
/// ticks: 50 ms of the clock of the guest (62.5 MHz), which `-icount` ties to the instructions it
/// runs. This is the part of the hold of the lock of the changes that the scheduling of the threads
/// decides. The rest of the hold is the write itself, whose calls to the data file service run at
/// their own pace (the host's FSYNC after the copy of 64 MiB takes 200 ms, and the commits of a
/// SQUASH 1.7 s), so the gate does not bound the whole hold.
const HOLD_MAX_TICKS: u64 = 3_125_000;

/// The line of the check that ends the copy: the waits of the loop before it are the window the
/// copy gate judges.
const COPY_END: &str = "layer-names: a lower file of 64 MiB is copied up while the checks run ok";
/// The line of the check before the copy check: the end of the window of a run without the copy.
const NOCOPY_END: &str = "layer-names: a merged listing of 1,024 names of the layer ok";

/// The lines `probe-line-pile` puts behind the first one that waits.
const PILED_LINES: usize = 15;

/// The check that makes the copy.
const COPY_CHECK: &str = "a lower file of 64 MiB is copied up while the checks run";

/// The bytes of the lower file the probe writes: the byte at i is (i % 251) | 1 (`scale.rs`).
const BIG_BYTES: usize = 64 << 20;

/// What the lower set of the run holds besides the system: a chain of directories with no
/// counterpart in the layer (`/lowdeep/l1/.../l32`, below which the probe makes a directory, which
/// copies them up; the service resolves a lower path one step of the RAM file service at a time,
/// about 1,400 ticks each, so the chain of 33 components stays under the gate), and a file in
/// `/opq`, the directory of the layer that is opaque.
fn lower_files() -> Vec<crate::rootfs::RootFile> {
    let leak = |text: String| -> &'static str { Box::leak(text.into_boxed_str()) };
    let dir = |path: &'static str| crate::rootfs::RootFile {
        path,
        mode: 0o755,
        uid: 0,
        gid: 0,
        source: None,
    };
    let mut files = vec![dir("/lowdeep")];
    let mut path = String::from("/lowdeep");
    for k in 1..=32 {
        path.push_str(&format!("/l{k}"));
        files.push(dir(leak(path.clone())));
    }
    files.push(dir("/lowbig"));
    files.push(crate::rootfs::RootFile {
        path: "/lowbig/big",
        mode: 0o644,
        uid: 0,
        gid: 0,
        source: Some(crate::rootfs::Source::Bytes(
            "layer-steps-lowbig",
            Box::leak(
                (0..BIG_BYTES)
                    .map(|i| (i % 251) as u8 | 1)
                    .collect::<Vec<u8>>()
                    .into_boxed_slice(),
            ),
        )),
    });
    // A directory of 200 files, next to each of which the probe makes a link and removes the file:
    // a list of the layer that alternates names and marks.
    files.push(dir("/lowmix"));
    for k in 0..200 {
        files.push(crate::rootfs::RootFile {
            path: leak(format!("/lowmix/l{k:03}")),
            mode: 0o644,
            uid: 0,
            gid: 0,
            source: Some(crate::rootfs::Source::Bytes(
                "layer-steps-lowmix",
                b"lower\n",
            )),
        });
    }
    files.push(dir("/opq"));
    files.push(crate::rootfs::RootFile {
        path: "/opq/lowfile",
        mode: 0o644,
        uid: 0,
        gid: 0,
        source: Some(crate::rootfs::Source::Bytes(
            "layer-steps-opq-lowfile",
            b"hidden by the opaque directory\n",
        )),
    });
    files
}

fn programs(layerd: &'static [&'static str]) -> Vec<ImageProgram> {
    // The data file service tells its jobs too: the longest of each method is the most a call of
    // the loop waits behind it.
    // `STAFETO_PRED_MAP_OFF=1` leaves the map of predecessors of littlefs out, for the figures of the
    // removal and the rename of a directory before it (issue #646).
    let mut data: Vec<&'static str> = if std::env::var_os("STAFETO_PRED_MAP_OFF").is_some() {
        vec!["steps", "probe-pred-map-off"]
    } else {
        vec!["steps"]
    };
    // The features of the data file service that a break names come in the list of the layer
    // service with the prefix `datafs/`.
    let own: Vec<&'static str> = layerd
        .iter()
        .filter_map(|f| match f.strip_prefix("datafs/") {
            Some(name) => {
                data.push(name);
                None
            }
            None => Some(*f),
        })
        .collect();
    let (own, data): (&'static [&'static str], &'static [&'static str]) = (
        Box::leak(own.into_boxed_slice()),
        Box::leak(data.into_boxed_slice()),
    );
    let mut list = layer_names::programs(own, data);
    // The RAM file service tells its steps too: the reads of the copy are among them.
    let at = list
        .iter()
        .position(|p| p.0 == "ramfs")
        .expect("the image has the RAM file service");
    list[at].3 = &["steps"];
    list
}

/// The programs of the image, for the check of the stacks of every list of programs.
#[cfg(test)]
pub fn plain_programs() -> Vec<ImageProgram> {
    programs(&[])
}

fn boot(
    machine: &qemu::Machine,
    features: &'static [&'static str],
) -> Result<(qemu::Outcome, u64), String> {
    boot_with(machine, features, true, true)
}

/// `boot`, with the copy of the lower file of 64 MiB or without it.
fn boot_with(
    machine: &qemu::Machine,
    features: &'static [&'static str],
    copy: bool,
    seal: bool,
) -> Result<(qemu::Outcome, u64), String> {
    boot_watching(machine, features, copy, seal, None)
}

/// `boot_with` that may also end at the first line `found` accepts.
fn boot_watching(
    machine: &qemu::Machine,
    features: &'static [&'static str],
    copy: bool,
    seal: bool,
    found: Option<fn(&str) -> bool>,
) -> Result<(qemu::Outcome, u64), String> {
    crate::relibc()?;
    let kernel = probe_kernel(&programs(features))?;
    // The jobs of `ci` run as threads of one process, and the breaks differ in the programs of the
    // same image name: the image is written and copied under a lock, and each run boots and keeps
    // files of its own (the number of the run and the process).
    let tag = crate::unique_id();
    let own = std::env::temp_dir().join(format!("stafeto-layer-steps-{tag}-boot.img"));
    {
        let _writing = IMAGE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let image = write_boot_image_files(
            IMAGE,
            &programs(features),
            BOOT_PROFILE,
            &[
                ("STAFETO_LAYER_NAMES_MODE", "scale"),
                ("STAFETO_LAYER_NAMES_COPY", if copy { "1" } else { "0" }),
                ("STAFETO_LAYER_NAMES_SEAL", if seal { "1" } else { "0" }),
            ],
            lower_files(),
        )?;
        std::fs::copy(&image, &own).map_err(|e| format!("{}: {e}", image.display()))?;
    }
    let image = layer_names::Disk(own);
    let disk = layer_names::Disk(disk_dir().join(format!("stafeto-layer-steps-{tag}.img")));
    crate::data_image::make_layer_steps_volume(&disk.0, DISK_BYTES)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image.0));
    cmd.args(qemu::HEADLESS).args(qemu::store_unsafe(&disk.0));
    cmd.args(["-smp", "1", "-icount", "shift=4,sleep=on"]);
    let started = std::time::Instant::now();
    let output = match found {
        Some(found) => {
            let output = qemu::run_until_found(cmd, LIMIT, ENDS, found)?;
            crate::symbolize::backtrace(&output.lines, &kernel.elf);
            output
        }
        None => run_until(cmd, LIMIT, Some(ENDS), &kernel.elf)?,
    };
    Ok((output, started.elapsed().as_secs()))
}

/// Each check has one line `ok`, in the order of `CHECKS`, and the end comes once, after them all.
pub fn read_lines(lines: &[String]) -> Result<(), String> {
    read_checks(lines, true, true)
}

fn read_checks(lines: &[String], copy: bool, seal: bool) -> Result<(), String> {
    layer_names::registered(lines)?;
    let mine = layer_names::mine(lines);
    if let Some(bad) = mine
        .iter()
        .find(|l| l.contains("FAILED") || l.contains("checks failed"))
    {
        return Err(format!("layer-steps: {bad}"));
    }
    let oks: Vec<&str> = mine.iter().filter_map(|l| l.strip_suffix(" ok")).collect();
    let due: Vec<&str> = CHECKS
        .iter()
        .copied()
        .filter(|c| {
            (copy || (*c != COPY_CHECK && !FROZEN_CHECKS.contains(c)))
                && (seal || !SEAL_CHECKS.contains(c))
        })
        .collect();
    if oks != due {
        return Err(format!(
            "the checks that said ok are {oks:?}, {due:?} were due"
        ));
    }
    if !mine.contains(&PASSED) {
        return Err(format!("no line {PREFIX}{PASSED}"));
    }
    // The copy of 1 MiB keeps four orders in the queue of the service (stafeto#838): the start of
    // the first with three behind it is the step the gate measures as its own kind.
    if copy
        && seal
        && !lines
            .iter()
            .any(|l| l.contains("layerd: a squash waits for its turn, 4 in the queue"))
    {
        return Err(
            "layer-steps: the service did not hold four orders in its queue (no line `a squash waits for its turn, 4 in the queue`)"
                .into(),
        );
    }
    // The rollback of the last check meets writers that never stop: the service holds new jobs
    // until the jobs in flight have ended (stafeto#853).
    if copy
        && seal
        && !lines
            .iter()
            .any(|l| l.contains("layerd: a rollback holds new jobs, "))
    {
        return Err(
            "layer-steps: the service held no new job for the rollback (no line `a rollback holds new jobs`)"
                .into(),
        );
    }
    // The freeze beside the same writers (stafeto#1404).
    if copy
        && seal
        && !lines
            .iter()
            .any(|l| l.contains("layerd: a freeze holds new jobs, "))
    {
        return Err(
            "layer-steps: the service held no new job for the freeze (no line `a freeze holds new jobs`)"
                .into(),
        );
    }
    Ok(())
}

/// The gate: every step of the service of every kind is at most 0.9 B judged, and none over B.
///
/// The step of the queued order (kind 65) starts one order at the most. The run measures it with a
/// FREEZE at the head of the queue (8,823 ticks on 31 December 2026). A start of a ROLLBACK or a
/// REMOVE that succeeds was measured in the direct request kinds only, where REMOVE, the dearest,
/// stood about 1,900 ticks above FREEZE (#857), so kind 65 is expected near 11,000 ticks at the
/// most for them.
pub fn gate(lines: &[String]) -> Result<Vec<(usize, u64, u64)>, String> {
    let rows = crate::step_line::longest(lines, STEP_TAG);
    if rows.is_empty() {
        return Err("layer-steps: the service printed no step".into());
    }
    crate::step_line::within_b(lines, STEP_TAG, crate::step_line::Kinds::All)?;
    let bound = crate::TERM_B * 9 / 10;
    if let Some(row) = rows.iter().find(|r| r.1 > bound) {
        return Err(format!(
            "layer-steps: a step of kind {} took {} ticks, over 0.9 B ({bound}); all rows {rows:?}",
            row.0, row.1
        ));
    }
    Ok(rows)
}

/// The line the layer architect set for the growth of kind 64, the steps of the loop that serve the
/// notifications, in ticks (judged): below the 0.9 B of 18,369 with room for the work of the next
/// changes of the service (#919). The longest step of kind 64 was the load of a sealed layer, 12 lines
/// in a step at 17,627 ticks, then 8 lines in a step; the longest is now the tell of a seal (detail
/// 1150, 17,142).
pub const KIND_64_LINE: u64 = 17_900;

/// The longest step of kind 64 among `rows` (`gate`) is at most `KIND_64_LINE`.
pub fn kind_64_line(rows: &[(usize, u64, u64)]) -> Result<(), String> {
    match rows.iter().find(|r| r.0 == 64 && r.1 > KIND_64_LINE) {
        Some(row) => Err(format!(
            "layer-steps: a step of kind 64 took {} ticks (detail {}), over the line of {KIND_64_LINE} that stops the growth of the kind; all rows {rows:?}",
            row.1, row.2
        )),
        None => Ok(()),
    }
}

/// The gate of the hold: the lines `layerd: commit hold H ticks, waited W ticks for the thread` of the
/// service (the build with `steps`) name the longest time the lock of the changes was held for a
/// write of COMPOSITION and the longest time a write waited for its thread; at least one is due (a
/// FREEZE is made), and the longest wait is at most `HOLD_MAX_TICKS`. The longest hold and wait.
pub fn hold_gate(lines: &[String]) -> Result<(u64, u64), String> {
    let key = "layerd: commit hold ";
    let mut longest = (0u64, 0u64);
    let mut any = false;
    for line in lines {
        let Some(at) = line.find(key) else { continue };
        // `<H> ticks, waited <W> ticks for the thread`
        let words: Vec<&str> = line[at + key.len()..].split_whitespace().collect();
        let (Some(h), Some(w)) = (
            words.first().and_then(|t| t.parse::<u64>().ok()),
            words.get(3).and_then(|t| t.parse::<u64>().ok()),
        ) else {
            continue;
        };
        any = true;
        longest = (longest.0.max(h), longest.1.max(w));
    }
    if !any {
        return Err("layer-steps: the service told no hold of the lock of the changes for a write of COMPOSITION".into());
    }
    if longest.1 > HOLD_MAX_TICKS {
        return Err(format!(
            "layer-steps: a write of COMPOSITION waited {} ticks for its thread (the lock of the changes held {} ticks), over {HOLD_MAX_TICKS} (50 ms)",
            longest.1, longest.0
        ));
    }
    Ok(longest)
}

/// The reads of the copy in the RAM file service (kind 63, the step of READ_AT_FD_INTO of 12 KiB):
/// none over B, at most 0.9 B and seen at all, so that the copy of the lower file of 64 MiB was made
/// through them. The longest of the kind, in ticks. Every other kind of the service is judged against B
/// too (the Change family among them) but the kind 21, ResolveStart: the start of the resolve of a path
/// of 253 components is 23,139 ticks there, over B, with the copy and without it (`RAM_RESOLVE_KIND`;
/// a matter of the probes of the RAM file service, told by both runs).
pub fn ram_gate(lines: &[String]) -> Result<u64, String> {
    crate::step_line::within_b(
        lines,
        RAM_TAG,
        crate::step_line::Kinds::Except(&[RAM_RESOLVE_KIND]),
    )?;
    let rows = crate::step_line::longest(lines, RAM_TAG);
    let reads = rows
        .iter()
        .find(|r| r.0 == RAM_READ_KIND && r.1 != 0)
        .ok_or_else(|| {
            format!("layer-steps: the RAM file service printed no read of the copy: {rows:?}")
        })?;
    let bound = crate::TERM_B * 9 / 10;
    if reads.1 > bound {
        return Err(format!(
            "layer-steps: a read of the copy took {} ticks in the RAM file service, over 0.9 B ({bound}); all rows {rows:?}",
            reads.1
        ));
    }
    Ok(reads.1)
}

/// The longest wait of the loop in a call of another service, by kind of step: the lines
/// `service wait: 18 kind K W ticks of A`, W the wait, in ticks.
pub fn waits_until(lines: &[String], end: &str) -> Vec<(usize, u64)> {
    let at = lines
        .iter()
        .position(|l| l.contains(end))
        .unwrap_or(lines.len());
    waits(&lines[..at])
}

pub fn waits(lines: &[String]) -> Vec<(usize, u64)> {
    let key = format!("service wait: {STEP_TAG} kind ");
    let mut out: Vec<(usize, u64)> = Vec::new();
    for line in lines {
        let Some(at) = line.find(&key) else { continue };
        let mut words = line[at + key.len()..].split_whitespace();
        let (Some(kind), Some(wait)) = (
            words.next().and_then(|w| w.parse::<usize>().ok()),
            words.next().and_then(|w| w.parse::<u64>().ok()),
        ) else {
            continue;
        };
        match out.iter_mut().find(|(k, _)| *k == kind) {
            Some(old) => old.1 = old.1.max(wait),
            None => out.push((kind, wait)),
        }
    }
    out.sort_unstable();
    out
}

/// The most synchronous calls to the data file service one step of a kind may make, by the kinds of
/// the tally of the service (`layerd::calls`): the methods of the requests (0 to 63), the steps of
/// the jobs (64), the orders (65), the departure of a session (66), the end of the copies (67),
/// the steps of the build (68), the other steps (69), the start before the loop (70), and the parts of a step of a walk job: the reaper (71), the moves of a SQUASH (72), the commit job (73), the change jobs (74) and the jobs that open and stat (75). The probe
/// fails when a kind made more calls in a step. The ceilings only go down: each slice that takes a
/// call out of the loop lowers the ceiling of its kind, and the last of them leaves 0 for every
/// kind that serves a client (#663).
pub fn call_ceiling(kind: usize) -> u32 {
    match kind {
        0..=63 => 0,
        // The notifications that are no step of a job (the answers of the data thread, 1900).
        64 => 0,
        65..=67 => 0,
        // The build asks the data thread for its reads (slice 3 of #663).
        68 => 0,
        69 => 0,
        70 => 16,
        // The moves of a SQUASH keep their calls until #694 takes them out; the reaper, the commit
        // job, the change jobs and the jobs that open and stat make none (#910: the changes are
        // orders of the change thread).
        71 => 0,
        72 => 2,
        73..=75 => 0,
        _ => 0,
    }
}

/// The record of the ceilings: each kind has the number its ceiling has, and the host test
/// `the_ceilings_of_the_calls_only_go_down` fails when the two tables differ anywhere. A ceiling
/// that goes down is lowered here in the same edit, and one that goes up is raised in two places of
/// one file, which a review sees at once: a kind that needs more calls than it had is a step that
/// went back into the loop, and the slice that does it says why in its own note first.
#[cfg(test)]
pub fn call_record(kind: usize) -> u32 {
    match kind {
        70 => 16,
        72 => 2,
        _ => 0,
    }
}

/// The ratchet: no kind of step made more synchronous calls to the data file service than its
/// ceiling. The start before the loop must have told its line, or the counter was lost.
pub fn ratchet(lines: &[String]) -> Result<Vec<CallRow>, String> {
    let rows = calls(lines);
    if !rows.iter().any(|r| r.kind == 70) {
        return Err("layer-steps: ratchet: the service told no line of the calls of its start (the counter is missing)".into());
    }
    if let Some(r) = rows.iter().find(|r| r.calls > call_ceiling(r.kind)) {
        return Err(format!(
            "layer-steps: ratchet: a step of kind {} ({}, step {}) made {} synchronous calls to the data file service, over its ceiling of {} (the longest {} ticks, {})",
            r.kind,
            r.name,
            r.detail,
            r.calls,
            call_ceiling(r.kind),
            r.longest,
            r.method
        ));
    }
    Ok(rows)
}

/// What the loop's steps of one kind did in calls to the data file service (#663), from the lines
/// `layerd: calls kind K (name): N to the data file service in a step, waited W ticks, the longest
/// L ticks (method M, NAME), step D; S steps, T calls so far` (the build with `steps`: a line tells a step
/// that made more calls than any step of its kind before).
#[derive(Debug, PartialEq, Eq)]
pub struct CallRow {
    pub kind: usize,
    pub name: String,
    /// The most calls one step of the kind made, the ticks that step waited for them, and its
    /// longest call (method and ticks).
    pub calls: u32,
    pub waited: u64,
    pub longest: u64,
    pub method: String,
    /// What the step said it was: the method of a request, or the part of a walk step.
    pub detail: u32,
    /// The calls of the kind in all, as the last line of the kind said (a lower bound: the
    /// steps after that line are not in it).
    pub total: u64,
}

/// The rows of `CallRow`, one for each kind that made a call, by kind.
pub fn calls(lines: &[String]) -> Vec<CallRow> {
    calls_by(lines, "layerd: calls kind ")
}

/// The same for the calls of the loop to the RAM file service (`lower::Ram`), told and judged by
/// nothing: the lines `layerd: ramfs calls kind K (name): N to the RAM file service in a step, ...`.
pub fn ram_calls(lines: &[String]) -> Vec<CallRow> {
    calls_by(lines, "layerd: ramfs calls kind ")
}

fn calls_by(lines: &[String], key: &str) -> Vec<CallRow> {
    let mut out: Vec<CallRow> = Vec::new();
    for line in lines {
        let Some(at) = line.find(key) else { continue };
        let rest = &line[at + key.len()..];
        let Some((kind, rest)) = rest.split_once(" (") else {
            continue;
        };
        let Some((name, rest)) = rest.split_once("): ") else {
            continue;
        };
        let words: Vec<&str> = rest.split_whitespace().collect();
        // `N to the data file service in a step, waited W ticks, the longest L ticks (method M, NAME);
        // S steps, T calls so far`
        let num = |at: usize| words.get(at).and_then(|w| w.parse::<u64>().ok());
        let (Ok(kind), Some(calls), Some(waited), Some(longest)) =
            (kind.parse::<usize>(), num(0), num(10), num(14))
        else {
            continue;
        };
        let method = rest
            .split_once("(method ")
            .and_then(|(_, m)| m.split_once(')'))
            .map_or("", |(m, _)| m)
            .to_owned();
        let detail = rest
            .split_once(", step ")
            .and_then(|(_, d)| d.split(';').next())
            .and_then(|d| d.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let total = words
            .iter()
            .position(|w| *w == "calls")
            .and_then(|at| at.checked_sub(1))
            .and_then(num)
            .unwrap_or(0);
        let row = CallRow {
            kind,
            name: name.to_owned(),
            calls: calls as u32,
            waited,
            longest,
            method,
            detail,
            total,
        };
        match out.iter_mut().find(|r| r.kind == kind) {
            Some(old) if old.calls < row.calls => *old = row,
            Some(old) => old.total = old.total.max(row.total),
            None => out.push(row),
        }
    }
    out.sort_by_key(|r| r.kind);
    out
}

/// The rows of `calls` for the console: `kind (name): most calls in a step, ticks waited, longest
/// call; calls in all`. The rows are told only: no limit judges them yet.
pub fn calls_text(lines: &[String]) -> String {
    rows_text(
        &calls(lines),
        "no step of the loop called the data file service",
    )
}

/// `calls_text` for the RAM file service.
pub fn ram_calls_text(lines: &[String]) -> String {
    rows_text(
        &ram_calls(lines),
        "no step of the loop called the RAM file service",
    )
}

fn rows_text(rows: &[CallRow], none: &str) -> String {
    if rows.is_empty() {
        return none.to_owned();
    }
    let parts: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{} ({}): at most {} calls in a step (step {}), that step waited {} ticks, the longest call {} ticks ({}), {}+ calls in all",
                r.kind, r.name, r.calls, r.detail, r.waited, r.longest, r.method, r.total
            )
        })
        .collect();
    parts.join("; ")
}

/// The longest job of the data file service for `method` (`datafs: job <method> longest N us`), in
/// microseconds: with `PwriteFrom`, the part of 64 KiB the copy writes, the most a call of the loop
/// waits behind a job of the copy; 0 when the service told none.
pub fn longest_job_us(lines: &[String], method: &str) -> u64 {
    let key = format!("datafs: job {method} longest ");
    lines
        .iter()
        .filter_map(|l| {
            let at = l.find(&key)?;
            l[at + key.len()..].split_whitespace().next()?.parse().ok()
        })
        .max()
        .unwrap_or(0)
}

/// The longest job of each method of the data file service and the reads of the device it made, from
/// the lines `datafs: job <method> longest <us> us (<reads> disk reads)`: what one call of the loop
/// can wait behind, and costs, in the run. By microseconds, longest first.
pub fn jobs(lines: &[String]) -> Vec<(String, u64, u32)> {
    let key = "datafs: job ";
    let mut out: Vec<(String, u64, u32)> = Vec::new();
    for line in lines {
        let Some(at) = line.find(key) else { continue };
        let words: Vec<&str> = line[at + key.len()..].split_whitespace().collect();
        let (Some(method), Some(us), Some(reads)) = (
            words.first(),
            words.get(2).and_then(|w| w.parse::<u64>().ok()),
            words
                .get(4)
                .and_then(|w| w.trim_start_matches('(').parse::<u32>().ok()),
        ) else {
            continue;
        };
        if words.get(1) != Some(&"longest") {
            continue;
        }
        match out.iter_mut().find(|j| j.0 == *method) {
            Some(old) if old.1 >= us => {}
            Some(old) => *old = ((*method).to_owned(), us, reads),
            None => out.push(((*method).to_owned(), us, reads)),
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.1));
    out
}

/// The row of `READS_PER_STEP` of the method the service calls `name` in its lines (`{method:?}`),
/// or of the steps of the copy of a tail for `Tail`.
pub fn reads_row(name: &str) -> Option<u32> {
    if let Some(method) = name.strip_suffix(WALK_OF) {
        return reads_row(method).map(|_| datafs::reads::WALK_STEP_READS);
    }
    if name == "Tail" {
        return Some(datafs::reads::TAIL_STEP_READS);
    }
    if name == "Walk" {
        return Some(datafs::reads::VOLUME_WALK_STEP_READS);
    }
    datafs::reads::READS_PER_STEP
        .iter()
        .find(|(method, _)| format!("{method:?}") == name)
        .map(|(_, rows)| *rows)
}

/// What `step_reads` adds to the name of a method for the steps of its walks.
const WALK_OF: &str = " walk";

/// The most device reads a step of each method made, from the lines `datafs: job <method> longest
/// <us> us (<reads> disk reads)`, `datafs: walk step <method> longest <us> us (<reads> disk reads)`
/// (the steps of the walks before the job, told as `<method> walk`) and `datafs: tail step longest
/// <us> us (<reads> disk reads)`.
/// The service says a line when a step takes longer or reads more than the steps before it.
pub fn step_reads(lines: &[String]) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = Vec::new();
    for line in lines {
        let (name, rest) = if let Some(at) = line.find("datafs: job ") {
            let rest = &line[at + "datafs: job ".len()..];
            let Some((name, rest)) = rest.split_once(' ') else {
                continue;
            };
            if !rest.starts_with("longest ") {
                continue;
            }
            (name.to_owned(), rest)
        } else if let Some(at) = line.find("datafs: walk step ") {
            let rest = &line[at + "datafs: walk step ".len()..];
            let Some((name, rest)) = rest.split_once(' ') else {
                continue;
            };
            (format!("{name}{WALK_OF}"), rest)
        } else if let Some(at) = line.find("datafs: tail step longest ") {
            ("Tail".to_owned(), &line[at + "datafs: tail step ".len()..])
        } else {
            continue;
        };
        let Some(reads) = rest
            .split(" us (")
            .nth(1)
            .and_then(|t| t.split(' ').next())
            .and_then(|t| t.parse::<u32>().ok())
        else {
            continue;
        };
        match out.iter_mut().find(|r| r.0 == name) {
            Some(old) => old.1 = old.1.max(reads),
            None => out.push((name, reads)),
        }
    }
    out.sort_by_key(|r| std::cmp::Reverse(r.1));
    out
}

/// The gate of the reads of a step (issue #749): the worker of the data file service is one queue,
/// so a client waits behind the longest step ahead of it, and no step of a method may read more
/// blocks of the device than its row of `READS_PER_STEP` (256 at the most). The rows read, or the
/// first step over its row.
pub fn reads_gate(lines: &[String]) -> Result<Vec<(String, u32, u32)>, String> {
    let rows = step_reads(lines);
    if rows.is_empty() {
        return Err("layer-steps: the data file service told no step with its reads".into());
    }
    let mut out = Vec::new();
    for (name, reads) in rows {
        let Some(row) = reads_row(&name) else {
            return Err(format!(
                "layer-steps: the data file service told a step of {name}, which has no row of READS_PER_STEP"
            ));
        };
        if reads > row {
            return Err(format!(
                "layer-steps: a step of {name} in the data file service read {reads} blocks of the device, over its row of {row} (READS_PER_STEP, ceiling {})",
                datafs::reads::READS_CEILING
            ));
        }
        out.push((name, reads, row));
    }
    Ok(out)
}

/// The most device reads a whole job of each method made over its steps and how many steps it
/// took, from the lines `datafs: job <method> most <reads> disk reads in <steps> steps` (told
/// beside the steps, no gate).
pub fn job_totals(lines: &[String]) -> Vec<(String, u32, u32)> {
    let mut out: Vec<(String, u32, u32)> = Vec::new();
    for line in lines {
        let Some(at) = line.find("datafs: job ") else {
            continue;
        };
        let words: Vec<&str> = line[at + "datafs: job ".len()..]
            .split_whitespace()
            .collect();
        if words.get(1) != Some(&"most") {
            continue;
        }
        let (Some(reads), Some(steps)) = (
            words.get(2).and_then(|w| w.parse::<u32>().ok()),
            words.get(6).and_then(|w| w.parse::<u32>().ok()),
        ) else {
            continue;
        };
        match out.iter_mut().find(|j| j.0 == words[0]) {
            Some(old) if old.1 >= reads => {}
            Some(old) => *old = (words[0].to_owned(), reads, steps),
            None => out.push((words[0].to_owned(), reads, steps)),
        }
    }
    out.sort_by_key(|j| std::cmp::Reverse(j.1));
    out
}

/// The rows of `jobs` for the console.
pub fn jobs_text(lines: &[String]) -> String {
    jobs(lines)
        .iter()
        .map(|(m, us, reads)| format!("{m} {us} us ({reads} reads)"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The longest step of the RAM file service of `kind`, in ticks (0 when it told none).
pub fn ram_row(lines: &[String], kind: usize) -> u64 {
    crate::step_line::longest(lines, RAM_TAG)
        .iter()
        .find(|r| r.0 == kind)
        .map_or(0, |r| r.1)
}

/// Waits after the copy are not gated: under `-icount` with `sleep=on` the idle time of the guest
/// follows the host's I/O and load, so a long call of the loop to the data file service late in the
/// run, such as the removal of a directory of 1,000 marks (#646, #663), is reported only. The wait
/// of the window (the lines before the check that ends the copy) is the one judged.
///
/// The gate of the copy: the longest part of the data file service is told (a line says so when it
/// is over `COPY_PART_TOLD_US`, which the host's load does), and the longest wait of the loop in a call of kind 63 at most the wait without the copy and one
/// part more (`WAIT_MARGIN` besides). The part and the wait, in ticks.
pub fn copy_gate(lines: &[String]) -> Result<(u64, u64), String> {
    let part = longest_job_us(lines, "PwriteFrom");
    if part == 0 {
        return Err("layer-steps: the data file service told no part of the copy".into());
    }
    if part > COPY_PART_TOLD_US {
        println!(
            "layer-steps: the longest part of the copy took {part} us, over {COPY_PART_TOLD_US} (told only: the host's load)"
        );
    }
    if !lines.iter().any(|l| l.contains(COPY_END)) {
        return Err("layer-steps: the copy did not end during the checks".into());
    }
    let wait = waits_until(lines, COPY_END)
        .iter()
        .find(|w| w.0 == 63)
        .map_or(0, |w| w.1);
    let bound = NOCOPY_WAIT_63 + ticks_of(part) + WAIT_MARGIN;
    if wait > bound {
        return Err(format!(
            "layer-steps: the loop waited {wait} ticks in a call of kind 63, over {bound} (the wait without the copy {NOCOPY_WAIT_63}, one part {} ticks, a margin {WAIT_MARGIN})",
            ticks_of(part)
        ));
    }
    Ok((ticks_of(part), wait))
}

/// The line the service says when it has compacted its arena of names (the build with `steps`): the
/// dead bytes taken back and the steps it took.
fn compaction_line(lines: &[String]) -> Result<(usize, u32), String> {
    let line = lines
        .iter()
        .find_map(|l| {
            l.split_once("layerd: arena compacted: ")
                .map(|(_, rest)| rest)
        })
        .ok_or("the service did not compact its arena of names")?;
    // `<D> dead bytes in <S> steps`
    let words: Vec<&str> = line.split_whitespace().collect();
    let number = |at: usize| -> Result<usize, String> {
        words
            .get(at)
            .and_then(|w| w.parse().ok())
            .ok_or_else(|| format!("the line {line:?} has no number at {at}"))
    };
    Ok((number(0)?, number(4)? as u32))
}

/// The line the service says when its index is built: the names, the marks and the steps it took.
fn index_line(lines: &[String]) -> Result<(u32, u32, u32), String> {
    let line = lines
        .iter()
        .find_map(|l| l.split_once("layerd: index of ").map(|(_, rest)| rest))
        .ok_or("the service did not say its index is built")?;
    // `<N> names and <M> deletions built in <X> ms, <S> steps, <O> overruns`
    let words: Vec<&str> = line.split_whitespace().collect();
    let before = |word: &str| -> Result<u32, String> {
        let at = words
            .iter()
            .position(|w| w.trim_end_matches(',') == word)
            .filter(|&at| at > 0)
            .ok_or_else(|| format!("the line {line:?} has no {word}"))?;
        words[at - 1]
            .parse()
            .map_err(|_| format!("the line {line:?} has no number before {word}"))
    };
    Ok((before("names")?, before("deletions")?, before("steps")?))
}

pub fn probe(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot(machine, &["steps", "probe-line-pile"])?;
    read_lines(&output.lines)?;
    // The pile of lines the step gate below judges (stafeto#1250).
    let piled = output
        .lines
        .iter()
        .filter(|l| l.contains("layerd: a piled line "))
        .count();
    if piled != PILED_LINES {
        return Err(format!(
            "layer-steps: {piled} lines of the pile were printed, {PILED_LINES} were due"
        ));
    }
    qemu::expect_stopped_on(
        &output,
        "init: layer-names ended: exit code 0, not restarted",
    )?;
    let (names, deleted, steps) = index_line(&output.lines)?;
    let marks = (crate::data_image::STEPS_MARKS + crate::data_image::STEPS_MK2_MARKS) as u32;
    if names != crate::data_image::STEPS_NAMES as u32 || deleted != marks {
        return Err(format!(
            "the index holds {names} names and {deleted} marks, {} names and {marks} marks were due",
            crate::data_image::STEPS_NAMES
        ));
    }
    let rows = gate(&output.lines)?;
    kind_64_line(&rows)?;
    ratchet(&output.lines)?;
    let step_rows = reads_gate(&output.lines)?;
    println!(
        "layer-steps: device reads of the longest step of each method of the data file service (the gate holds each to its row of READS_PER_STEP, at most {}): {}; reads of a whole job over its steps (told only): {}",
        datafs::reads::READS_CEILING,
        step_rows
            .iter()
            .map(|(m, r, row)| format!("{m} {r} of {row}"))
            .collect::<Vec<_>>()
            .join(", "),
        job_totals(&output.lines)
            .iter()
            .map(|(m, r, s)| format!("{m} {r} in {s} steps"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let read = ram_gate(&output.lines)?;
    let (part_ticks, wait63) = copy_gate(&output.lines)?;
    let (hold, waited) = hold_gate(&output.lines)?;
    println!(
        "layer-steps: the longest hold of the lock of the changes by a write of COMPOSITION: {hold} ticks, the longest wait of a write for its thread {waited} ticks (at most {HOLD_MAX_TICKS})"
    );
    // The longest step of the loop in wall time until READY (the layer service tells it with the
    // line of the build; told, no gate: a gate of 50 ms stands on the cold walk).
    let walls: Vec<u64> = output
        .lines
        .iter()
        .filter_map(|l| {
            l.split_once("layerd: the longest step of the loop until READY took ")?
                .1
                .split(' ')
                .next()?
                .parse()
                .ok()
        })
        .collect();
    println!(
        "layer-steps: the longest step of the loop until READY took {} us of wall time ({} lines)",
        walls.iter().max().copied().unwrap_or(0),
        walls.len()
    );
    // The steps of the rename stage of a change job, the longest of each (step 0 is also the
    // step of a rename over a file; 1 and 2 are the second and third rename of a rename over a
    // directory: told only).
    let mut rename_steps: [u64; 10] = [0; 10];
    for l in &output.lines {
        if let Some(rest) = l.split_once("layerd: rename stage step ").map(|p| p.1)
            && let Some((n, rest)) = rest.split_once(" took ")
            && let (Ok(n), Some(t)) = (
                n.parse::<usize>(),
                rest.split(' ').next().and_then(|t| t.parse::<u64>().ok()),
            )
            && n < 10
        {
            rename_steps[n] = rename_steps[n].max(t);
        }
    }
    println!(
        "layer-steps: the longest steps of the rename stage of a change job by step (ticks): {rename_steps:?}"
    );
    let (us, loop_steps) = rename_over_directory(&output.lines)?;
    println!(
        "layer-steps: a rename over a directory (the probe's rename onto a directory of marks) took {us} us of wall time in {loop_steps} steps of the loop (told, #922: the stages stay split; the longest of them took {} ticks, 0.9 B is {})",
        rename_steps.iter().max().copied().unwrap_or(0),
        crate::TERM_B * 9 / 10
    );
    let (dead, compact_steps) = compaction_line(&output.lines)?;
    if compact_steps < 2 {
        return Err(format!(
            "the arena of names was compacted in {compact_steps} step: {dead} dead bytes"
        ));
    }
    println!(
        "layer-steps: the arena of names was compacted: {dead} dead bytes in {compact_steps} steps"
    );
    println!(
        "layer-steps: calls of the loop to the data file service by kind of step (the ratchet holds them to {:?}): {}",
        (0..=75)
            .map(|k| (k, call_ceiling(k)))
            .filter(|c| c.1 != 0)
            .collect::<Vec<_>>(),
        calls_text(&output.lines)
    );
    println!(
        "layer-steps: calls of the loop to the RAM file service by kind of step (counted only, no gate): {}",
        ram_calls_text(&output.lines)
    );
    println!(
        "layer-steps: longest job of the data file service by method, with the reads of the device it made (told only, no gate yet): {}",
        jobs_text(&output.lines)
    );
    println!(
        "layer-steps: longest wait of the loop in a call (kind, ticks) {:?} (not gated: host I/O and load) and in the window of the copy {:?} (kind 63 {wait63}, one part {part_ticks} ticks); longest job of the data file service: a part {} us, an FSYNC {} us, a CHOWN {} us, a Rename {} us, an Unlink {} us; ResolveStart of the RAM file service {} ticks",
        waits(&output.lines),
        waits_until(&output.lines, COPY_END),
        longest_job_us(&output.lines, "PwriteFrom"),
        longest_job_us(&output.lines, "Fsync"),
        longest_job_us(&output.lines, "Chown"),
        longest_job_us(&output.lines, "Rename"),
        longest_job_us(&output.lines, "Unlink"),
        ram_row(&output.lines, RAM_RESOLVE_KIND)
    );
    println!(
        "layer-steps: the longest steps of kind 64 (the notifications) by detail, judged ticks (detail 1000 is the step of the jobs, 2000 the rest; a detail under another's longest step is not told): {:?}",
        crate::step_line::longest_by_detail(&output.lines, STEP_TAG, 64)
    );
    println!(
        "layer-steps: the longest step of kind 64 of each detail over 15,000 ticks, raw (#919): {:?}",
        detail_rows(&output.lines)
    );
    println!(
        "layer-steps on {}: {names} names built in {steps} steps, a file at 247 components, a path of 253, a merged listing of {} names, a lower file of 64 MiB copied up meanwhile (a read of the copy in the RAM file service {read} ticks); steps of the layer service (kind, ticks, detail) {rows:?}, none over 0.9 B ({}) in {seconds} s: ok",
        machine.name,
        crate::data_image::STEPS_LISTED,
        crate::TERM_B * 9 / 10
    );
    Ok(())
}

/// The longest step of kind 64 of each detail that took over 15,000 ticks, from the lines
/// `layerd: detail D of kind 64 took N ticks` (raw ticks, told when one grows): (detail, ticks).
pub fn detail_rows(lines: &[String]) -> Vec<(u64, u64)> {
    let mut rows: Vec<(u64, u64)> = Vec::new();
    for l in lines {
        let Some(rest) = l.split_once("layerd: detail ").map(|p| p.1) else {
            continue;
        };
        let nums: Vec<u64> = rest
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|w| w.parse().ok())
            .collect();
        // The kind (64) stands between the detail and the ticks.
        if let [detail, 64, ticks] = nums[..] {
            match rows.iter_mut().find(|r| r.0 == detail) {
                Some(r) => r.1 = r.1.max(ticks),
                None => rows.push((detail, ticks)),
            }
        }
    }
    rows.sort_unstable();
    rows
}

/// The longest rename over a directory of the run, from the lines `layerd: a rename over a
/// directory took W us of wall time in S steps of the loop`: its wall time (us) and its steps.
/// The run has made at least one (the probe renames onto a directory of marks).
pub fn rename_over_directory(lines: &[String]) -> Result<(u64, u64), String> {
    let mut longest: Option<(u64, u64)> = None;
    for l in lines {
        let Some(rest) = l
            .split_once("layerd: a rename over a directory took ")
            .map(|p| p.1)
        else {
            continue;
        };
        let nums: Vec<u64> = rest
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|w| w.parse().ok())
            .collect();
        if let [us, steps] = nums[..] {
            longest = Some(longest.map_or((us, steps), |old| (old.0.max(us), old.1.max(steps))));
        }
    }
    longest.ok_or_else(|| {
        "layer-steps: the service told no rename over a directory (the line `a rename over a directory took`)".to_owned()
    })
}

/// The breaks of the data file service that the gate of the reads/// The breaks of the data file service that the gate of the reads of a step must catch: a walk of a
/// deep path with no budget (a step reads the whole path) and the removal of a directory that walks
/// the whole list of pairs (the volume has no map of predecessors).
pub const DATAFS_BREAKS: [&str; 2] = ["break-datafs-step-uncapped", "break-datafs-walk-whole-tree"];

/// Whether `line` tells a step that read more blocks of the device than its row allows.
fn over_its_reads(line: &str) -> bool {
    step_reads(std::slice::from_ref(&line.to_owned()))
        .iter()
        .any(|(name, reads)| reads_row(name).is_some_and(|row| *reads > row))
}

/// Each break of `DATAFS_BREAKS` fails `reads_gate`.
pub fn datafs_breaks(machine: &qemu::Machine, only: Option<&str>) -> Result<(), String> {
    for feature in DATAFS_BREAKS {
        if only.is_some_and(|f| f != feature) {
            continue;
        }
        let named: &'static str = Box::leak(format!("datafs/{feature}").into_boxed_str());
        let features: &'static [&'static str] = Box::leak(vec!["steps", named].into_boxed_slice());
        // The line that fails the gate ends the boot: the walk of the whole tree makes the rest of
        // the probe take minutes.
        let (output, seconds) =
            boot_watching(machine, features, false, false, Some(over_its_reads))?;
        match reads_gate(&output.lines) {
            Err(why) if why.contains("blocks of the device") => {
                println!(
                    "layer-steps breaks: {feature} is caught by the gate of the reads of a step ({why}) in {seconds} s"
                );
            }
            other => {
                return Err(format!(
                    "layer-steps breaks: {feature} passed the gate of the reads of a step: {other:?}"
                ));
            }
        }
    }
    Ok(())
}

/// The break: the service that walks the whole layer in one step must fail the gate.
pub fn breaks(machine: &qemu::Machine, only: Option<&str>) -> Result<(), String> {
    for (feature, gate_only) in BREAKS {
        if only.is_some_and(|f| f != feature) {
            continue;
        }
        let features: &'static [&'static str] =
            Box::leak(vec!["steps", feature].into_boxed_slice());
        let seal = matches!(
            feature,
            "break-layerd-hash-in-loop"
                | "break-layerd-commit-budgeted"
                | "break-layerd-no-quiesce"
                | "break-layerd-lines-in-one-step"
        );
        // The STAT in the step of its request shows without the copy and the seal.
        let ratchet_only = matches!(
            feature,
            "break-layerd-stat-in-request"
                | "break-layerd-data-in-loop"
                | "break-layerd-change-in-loop"
                | "break-layerd-reap-in-loop"
        );
        let (output, seconds) = boot_with(machine, features, !ratchet_only, seal)?;
        if ratchet_only {
            match ratchet(&output.lines) {
                Err(why)
                    if why.contains("ratchet")
                        && [
                            "kind 63", "kind 68", "kind 71", "kind 73", "kind 74", "kind 75",
                        ]
                        .iter()
                        .any(|k| why.contains(k)) =>
                {
                    println!(
                        "layer-steps breaks: {feature} is caught by the ratchet of the calls ({why}) in {seconds} s"
                    );
                    continue;
                }
                other => {
                    return Err(format!(
                        "layer-steps breaks: {feature} passed the ratchet of the calls: {other:?}"
                    ));
                }
            }
        }
        // A step the watch of init finds too long kills the service (`went silent`).
        let silent = output
            .lines
            .iter()
            .find(|l| l.contains("layerd went silent"));
        if feature == "break-layerd-no-quiesce" {
            // Without the hold the rollback either does not end in its time (the check FAILED) or
            // starts at a moment the writers leave the service idle, and the service never says it
            // held new jobs: the run is read as a normal run, which fails on either.
            match read_lines(&output.lines) {
                Err(why) if why.contains(QUIESCE_CHECK) => {
                    println!(
                        "layer-steps breaks: {feature} is caught by the time limit of the rollback in {seconds} s"
                    );
                }
                Err(why) if why.contains("held no new job") => {
                    println!(
                        "layer-steps breaks: {feature} is caught: the service held no new job for the rollback in {seconds} s"
                    );
                }
                other => {
                    return Err(format!(
                        "layer-steps breaks: {feature} passed the check {QUIESCE_CHECK:?}: {other:?}"
                    ));
                }
            }
            continue;
        }
        if feature == "break-layerd-commit-budgeted" {
            match hold_gate(&output.lines) {
                Err(why) if why.contains("for its thread") => {
                    println!(
                        "layer-steps breaks: {feature} is caught by the gate of the hold ({why}) in {seconds} s"
                    );
                    continue;
                }
                other => {
                    return Err(format!(
                        "layer-steps breaks: {feature} passed the gate of the hold: {other:?}"
                    ));
                }
            }
        }
        match gate(&output.lines) {
            Err(why) if why.contains("kind 6") || why.contains("over 0.9 B") => {
                println!(
                    "layer-steps breaks: {feature} is caught by the step gate ({why}) in {seconds} s"
                );
            }
            _ if silent.is_some() && !gate_only => {
                println!(
                    "layer-steps breaks: {feature} is caught by the watch of init ({}) in {seconds} s",
                    silent.map_or("", String::as_str)
                );
            }
            Err(why) => {
                return Err(format!(
                    "layer-steps breaks: {feature} failed for another reason: {why}"
                ));
            }
            Ok(rows) => {
                return Err(format!(
                    "layer-steps breaks: {feature} passed the gate: {rows:?}"
                ));
            }
        }
    }
    datafs_breaks(machine, only)
}

/// The probe without the copy (`layer-steps nocopy`): the waits of the loop and the jobs of the
/// data file service to compare with the run with the copy.
pub fn nocopy(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot_with(machine, &["steps"], false, true)?;
    read_checks(&output.lines, false, true)?;
    qemu::expect_stopped_on(
        &output,
        "init: layer-names ended: exit code 0, not restarted",
    )?;
    let rows = gate(&output.lines)?;
    ratchet(&output.lines)?;
    println!(
        "layer-steps nocopy: calls of the loop to the data file service by kind of step (the ratchet holds them): {}; to the RAM file service (counted only): {}",
        calls_text(&output.lines),
        ram_calls_text(&output.lines)
    );
    println!(
        "layer-steps nocopy on {}: steps of the layer service {rows:?}; longest wait of the loop in a call (kind, ticks) {:?} (not gated: host I/O and load), in the window before the copy check {:?}; longest job of the data file service: a part {} us, an FSYNC {} us, a CHOWN {} us, a Rename {} us, an Unlink {} us; ResolveStart of the RAM file service {} ticks, in {seconds} s",
        machine.name,
        waits(&output.lines),
        waits_until(&output.lines, NOCOPY_END),
        longest_job_us(&output.lines, "PwriteFrom"),
        longest_job_us(&output.lines, "Fsync"),
        longest_job_us(&output.lines, "Chown"),
        longest_job_us(&output.lines, "Rename"),
        longest_job_us(&output.lines, "Unlink"),
        ram_row(&output.lines, RAM_RESOLVE_KIND)
    );
    Ok(())
}

/// The row of the cold walk (#922): the data file service ends with its volume unclean and walks
/// it for about 24 s while the layer service, which met the end and came back, serves. Through the
/// walk no step of the loop takes over 50 ms of wall time, no beat of the
/// heartbeat is missed and the loop does not spin (`walk_window`), a STAT of a name of the lower set
/// and of the layer is answered within a second, the steps of the reaper, the commit and the changes
/// make no direct call (the ratchet), changes answer WALKING and succeed after the walk, and a
/// signal ends the wait of a thread. The probe is that of `layer-posix walking` (tests/layer-posix,
/// phase `walking`) on the volume it makes; the build of the index of 8,192 names ends with the
/// walk of the volume (the data file service serves one job of the build in each step of the walk,
/// and the build takes over 250 of them), so the row has the volume of the POSIX probe, whose
/// index is built before the walk is over.
pub fn walk(machine: &qemu::Machine) -> Result<(), String> {
    crate::layer_posix::walking_on(
        machine,
        "layer-steps walk",
        crate::layer_posix::walking_disk,
    )
}

/// The breaks of the row of the cold walk: `break-layerd-walk-blocks` (a step of 80 ms),
/// `break-layerd-walk-chatter` and `break-layerd-walk-spin` (the loop asks itself for steps through
/// the walk), `break-layerd-worker-walk-waits`, `break-layerd-walk-unnotified`, and the two of the
/// client.
pub fn walk_breaks(machine: &qemu::Machine) -> Result<(), String> {
    crate::layer_posix::walking_breaks(machine, None)
}

pub fn command(args: &[String], machine: &qemu::Machine) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => probe(machine),
        Some("nocopy") if args.len() == 1 => nocopy(machine),
        Some("walk") if args.len() == 1 => walk(machine),
        Some("walk") if args.len() == 2 && args[1] == "breaks" => walk_breaks(machine),
        Some("breaks") if args.len() <= 2 => breaks(machine, args.get(1).map(String::as_str)),
        Some(other) => Err(format!(
            "layer-steps [breaks | nocopy | walk [breaks]]: unknown argument {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(kind: usize, ticks: u64) -> String {
        format!("service step: {STEP_TAG} kind {kind} {ticks} ticks")
    }

    #[test]
    fn the_rename_over_a_directory_is_read_from_its_line() {
        let lines = vec![
            "layerd: a rename over a directory took 5200 us of wall time in 9 steps of the loop"
                .to_owned(),
            "layerd: a rename over a directory took 7100 us of wall time in 8 steps of the loop"
                .to_owned(),
        ];
        assert_eq!(rename_over_directory(&lines), Ok((7100, 9)));
        assert!(rename_over_directory(&[]).is_err());
    }

    #[test]
    fn kind_64_over_its_line_fails_and_at_the_line_passes() {
        assert!(kind_64_line(&[(64, 17_900, 1150), (63, 18_000, 7)]).is_ok());
        let why = kind_64_line(&[(63, 10, 0), (64, 17_942, 2207)]).unwrap_err();
        assert!(why.contains("17942") && why.contains("2207"), "{why}");
    }

    #[test]
    fn a_step_over_the_target_fails_the_gate_and_one_under_it_passes() {
        let ok = vec![step(63, 17_000), step(64, 8_743)];
        assert_eq!(gate(&ok).unwrap().len(), 2);
        let over = vec![step(63, 17_000), step(64, 18_400)];
        assert!(gate(&over).unwrap_err().contains("over 0.9 B"));
        let long = vec![step(64, 250_000)];
        assert!(gate(&long).is_err());
        assert!(gate(&[]).is_err());
    }

    #[test]
    fn a_step_of_the_data_file_service_over_its_row_of_reads_fails_the_gate() {
        let job = |m: &str, us: u64, reads: u32| {
            format!("datafs: job {m} longest {us} us ({reads} disk reads)")
        };
        let ok = vec![
            job("Rename", 9000, 192),
            job("Stat", 700, 131),
            "datafs: tail step longest 4000 us (71 disk reads)".to_owned(),
            "datafs: job Rename most 963 disk reads in 7 steps".to_owned(),
        ];
        let rows = reads_gate(&ok).unwrap();
        assert!(rows.contains(&("Rename".to_owned(), 192, 192)));
        assert!(rows.contains(&("Tail".to_owned(), 71, 80)));
        assert_eq!(job_totals(&ok), vec![("Rename".to_owned(), 963, 7)]);
        // A step of the walk is told apart from the step that carries the job out, and each is held
        // to its own row.
        let split = reads_gate(&[
            job("Fsync", 10, 70),
            "datafs: walk step Fsync longest 5 us (190 disk reads)".to_owned(),
        ])
        .unwrap();
        assert!(split.contains(&("Fsync".to_owned(), 70, 72)));
        assert!(split.contains(&("Fsync walk".to_owned(), 190, 192)));
        assert!(
            reads_gate(&["datafs: walk step Rename longest 1 us (193 disk reads)".to_owned()])
                .is_err()
        );
        // A step over the row of its method, a tail step over its row, a step with no row and a run
        // with no step fail.
        let over = reads_gate(&[job("Rename", 9000, 664)]).unwrap_err();
        assert!(over.contains("read 664 blocks of the device") && over.contains("row of 192"));
        assert!(reads_gate(&[job("Close", 10, 9)]).is_err());
        assert!(
            reads_gate(&["datafs: tail step longest 1 us (81 disk reads)".to_owned()]).is_err()
        );
        assert!(reads_gate(&[job("Nonesuch", 1, 1)]).is_err());
        assert!(reads_gate(&[]).is_err());
        // The most reads of a method count, whatever the order of the lines.
        let two = reads_gate(&[job("Open", 50, 190), job("Open", 400, 20)]).unwrap();
        assert_eq!(two, vec![("Open".to_owned(), 190, 192)]);
    }

    #[test]
    fn every_method_of_the_protocol_has_a_row_no_row_is_over_the_ceiling_and_the_names_are_read() {
        for method in datafs::reads::READS_PER_STEP {
            assert!(method.1 <= datafs::reads::READS_CEILING);
            assert_eq!(reads_row(&format!("{:?}", method.0)), Some(method.1));
        }
        assert_eq!(
            datafs::reads::READS_PER_STEP.len(),
            proto_data::METHOD_COUNT
        );
        assert_eq!(reads_row("Tail"), Some(datafs::reads::TAIL_STEP_READS));
        assert_eq!(reads_row("Nonesuch"), None);
    }

    #[test]
    fn the_reads_of_the_copy_are_judged_in_the_ram_file_service() {
        let step =
            |kind: usize, ticks: u64| format!("service step: {RAM_TAG} kind {kind} {ticks} ticks");
        let ok = vec![step(63, 14_002), step(64, 5_043)];
        assert_eq!(ram_gate(&ok), Ok(14_002));
        // A read over 0.9 B, a step over B, and a run with no read of the copy fail.
        assert!(ram_gate(&[step(63, 18_400)]).unwrap_err().contains("0.9 B"));
        assert!(ram_gate(&[step(63, 21_000)]).is_err());
        // A step of another kind of the service is no read of the copy.
        assert_eq!(ram_gate(&[step(63, 14_000), step(21, 23_000)]), Ok(14_000));
        // Any other kind over B is caught: the Change family among them.
        assert!(ram_gate(&[step(63, 14_000), step(44, 21_000)]).is_err());
        assert_eq!(ram_row(&[step(21, 23_000)], 21), 23_000);
        assert!(
            ram_gate(&[step(64, 5_000)])
                .unwrap_err()
                .contains("no read")
        );
        assert!(ram_gate(&[]).is_err());
    }

    #[test]
    fn the_copy_is_gated_by_its_jobs_and_by_the_wait_it_adds_to_the_loop() {
        let lines = |part: u64, fsync: u64, wait: u64| -> Vec<String> {
            vec![
                format!("datafs: job PwriteFrom longest {part} us"),
                format!("datafs: job Fsync longest {fsync} us"),
                format!("service wait: {STEP_TAG} kind 63 {wait} ticks of {wait}"),
                COPY_END.to_owned(),
                // After the copy: reported, not gated.
                format!(
                    "service wait: {STEP_TAG} kind 63 {} ticks of 1",
                    wait + 50_000_000
                ),
            ]
        };
        // One part (32 ms) over the wait without the copy, inside the margin.
        let ok = lines(32_000, 14_000, NOCOPY_WAIT_63 + 2_000_000);
        assert_eq!(
            copy_gate(&ok),
            Ok((ticks_of(32_000), NOCOPY_WAIT_63 + 2_000_000))
        );
        // A part of 120 ms is told and not judged: the wait bound grows with it.
        assert!(copy_gate(&lines(120_000, 1, 1)).is_ok());
        // The FSYNC is the host's flush and is told only: one of 220 ms passes.
        assert!(copy_gate(&lines(32_000, 220_000, NOCOPY_WAIT_63)).is_ok());
        // Three parts more than without the copy.
        let over = lines(32_000, 14_000, NOCOPY_WAIT_63 + 6_000_000);
        assert!(copy_gate(&over).unwrap_err().contains("kind 63"));
        assert!(copy_gate(&[]).is_err());
        // A run that never printed the end of the copy fails for it.
        let mut cut = lines(32_000, 14_000, 1);
        cut.retain(|l| l != COPY_END);
        assert!(copy_gate(&cut).unwrap_err().contains("did not end"));
    }

    #[test]
    fn the_ends_of_the_windows_are_the_ok_lines_of_the_checks() {
        let at = CHECKS.iter().position(|c| *c == COPY_CHECK).unwrap();
        assert_eq!(COPY_END, format!("layer-names: {COPY_CHECK} ok"));
        assert_eq!(NOCOPY_END, format!("layer-names: {} ok", CHECKS[at - 1]));
    }

    #[test]
    fn the_waits_of_the_window_are_those_before_its_end_line() {
        let lines: Vec<String> = [
            "service wait: 18 kind 63 10 ticks of 10",
            "service wait: 18 kind 64 500 ticks of 500",
            "service wait: 18 kind 63 40 ticks of 40",
            "layer-names: a lower file of 64 MiB is copied up while the checks run ok",
            "service wait: 18 kind 63 9000 ticks of 9000",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(waits_until(&lines, COPY_END), [(63, 40), (64, 500)]);
        assert_eq!(waits(&lines), [(63, 9000), (64, 500)]);
        // No end line: the whole run.
        assert_eq!(waits_until(&lines, "no such line"), waits(&lines));
    }

    #[test]
    fn the_waits_and_the_jobs_of_the_data_service_are_read() {
        let lines: Vec<String> = [
            "service wait: 18 kind 64 52667483 ticks of 52676623",
            "service wait: 18 kind 64 100 ticks of 200",
            "service wait: 18 kind 63 7 ticks of 9",
            "service wait: 2 kind 64 99999999 ticks of 99999999",
            "datafs: job PwriteFrom longest 1200 us",
            "datafs: job PwriteFrom longest 3400 us",
            "datafs: job Fsync longest 50 us",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(waits(&lines), [(63, 7), (64, 52_667_483)]);
        assert_eq!(longest_job_us(&lines, "PwriteFrom"), 3400);
        assert_eq!(longest_job_us(&lines, "Fsync"), 50);
        assert_eq!(longest_job_us(&lines, "Chown"), 0);
    }

    #[test]
    fn the_calls_of_the_loop_to_the_data_file_service_are_read_by_kind() {
        let line = |kind: usize, n: u32, w: u64, l: u64, total: u64| {
            format!(
                "layerd: calls kind {kind} (walk job): {n} to the data file service in a step, waited {w} ticks, the longest {l} ticks (method 1, OPEN), step 1600; 9 steps, {total} calls so far"
            )
        };
        let lines = vec![
            line(64, 2, 100, 60, 5),
            "layerd: calls kind 3 (method): 1 to the data file service in a step, waited 7 ticks, the longest 7 ticks (method 5, STAT), step 74; 1 steps, 1 calls so far".to_owned(),
            line(64, 4, 900, 500, 12),
            line(64, 3, 50, 20, 20),
            "unrelated".to_owned(),
        ];
        let rows = calls(&lines);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            (rows[0].kind, rows[0].calls, rows[0].method.as_str()),
            (3, 1, "5, STAT")
        );
        // The kind 64: the step with the most calls, the total of the last line (it only grows).
        assert_eq!(
            (
                rows[1].kind,
                rows[1].calls,
                rows[1].waited,
                rows[1].longest,
                rows[1].total
            ),
            (64, 4, 900, 500, 20)
        );
        assert!(calls_text(&lines).contains("at most 4 calls in a step"));
        assert!(calls_text(&[]).contains("no step"));
    }

    #[test]
    fn the_longest_job_of_each_method_is_read_with_its_reads_of_the_device() {
        let lines: Vec<String> = [
            "datafs: job Rename longest 800 us (3 disk reads)",
            "datafs: job Rename longest 867008 us (750 disk reads)",
            "datafs: job Rename longest 900 us (4 disk reads)",
            "datafs: job Write longest 656 us (0 disk reads)",
            "datafs: job PwriteFrom longest 12 us",
            "datafs: tail step longest 5 us",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            jobs(&lines),
            [
                ("Rename".to_owned(), 867_008, 750),
                ("Write".to_owned(), 656, 0)
            ]
        );
        assert!(jobs_text(&lines).starts_with("Rename 867008 us (750 reads)"));
        assert!(jobs_text(&[]).is_empty());
    }

    fn calls_line(kind: usize, n: u32) -> String {
        format!(
            "layerd: calls kind {kind} (x): {n} to the data file service in a step, waited 5 ticks, the longest 5 ticks (method 8, Stat), step 74; 3 steps, 3 calls so far"
        )
    }

    #[test]
    fn a_kind_over_its_ceiling_of_calls_fails_the_ratchet() {
        // The start told its line, the jobs and the build made two calls, the requests none.
        let ok = vec![
            calls_line(70, 16),
            calls_line(72, 2),
            calls_line(74, 0),
            calls_line(73, 0),
            calls_line(71, 0),
            calls_line(68, 0),
        ];
        assert_eq!(ratchet(&ok).unwrap().len(), 6);
        // A STAT in the step of its request (kind 63), a third call in a step of a job, a call in the
        // step of an order or of the departure of a session, and 17 calls at the start fail.
        for (kind, n) in [
            (63, 1),
            (64, 1),
            (65, 1),
            (66, 1),
            (68, 1),
            (70, 17),
            (71, 1),
            (72, 3),
            (73, 1),
            (74, 1),
            (75, 1),
            (20, 1),
        ] {
            let mut lines = ok.clone();
            lines.push(calls_line(kind, n));
            let why = ratchet(&lines).unwrap_err();
            assert!(
                why.contains("ratchet") && why.contains(&format!("kind {kind} ")),
                "{why}"
            );
        }
        // A run with no line of the start has lost its counter.
        assert!(ratchet(&[]).unwrap_err().contains("counter is missing"));
    }

    #[test]
    fn the_ceilings_of_the_calls_only_go_down() {
        // The record equals the ceiling in every kind: a ceiling raised alone fails here, and so does
        // one lowered alone, so every change of a ceiling is two edits in one place.
        for kind in 0..=80 {
            assert_eq!(
                call_ceiling(kind),
                call_record(kind),
                "the ceiling of kind {kind} and its record differ"
            );
        }
        // Slice 2 of #663 took kind 63 to 0; slice 3 took the build (68) and the jobs that open and
        // stat (75) to 0; #910 took the reaper (71), the commit job (73) and the changes (74) to 0;
        // the moves of a SQUASH (72) stay at 2 until #694.
        assert_eq!(
            [63, 64, 68, 70, 71, 72, 73, 74, 75].map(call_ceiling),
            [0, 0, 0, 16, 0, 2, 0, 0, 0]
        );
    }

    #[test]
    fn the_calls_to_the_ram_file_service_are_read_apart() {
        let lines = vec![
            "layerd: ramfs calls kind 68 (loop step): 3 to the RAM file service in a step, waited 900 ticks, the longest 400 ticks, step 2000; 5 steps, 9 calls so far".to_owned(),
            calls_line(70, 16),
        ];
        assert_eq!(ram_calls(&lines).len(), 1);
        assert_eq!(ram_calls(&lines)[0].calls, 3);
        // The two kinds of line do not mix, and the RAM file service has no ceiling.
        assert_eq!(calls(&lines).len(), 1);
        assert!(ratchet(&lines).is_ok());
        assert!(ram_calls_text(&lines).contains("at most 3 calls"));
    }

    #[test]
    fn the_hold_of_the_lock_is_gated_by_the_wait_of_a_write_for_its_thread() {
        let line = |held: u64, waited: u64| {
            format!("layerd: commit hold {held} ticks, waited {waited} ticks for the thread")
        };
        // A hold of 200 ms in the FSYNC of the host is no wait for the thread.
        let ok = vec![line(3_700_000, 1_000), line(12_450_000, 20_000)];
        assert_eq!(hold_gate(&ok), Ok((12_450_000, 20_000)));
        // A write that waited 60 ms for its thread fails.
        let slow = vec![line(5_000_000, 3_750_000)];
        assert!(hold_gate(&slow).unwrap_err().contains("for its thread"));
        assert!(hold_gate(&[]).is_err());
        assert!(hold_gate(&["layerd: commit hold x".to_owned()]).is_err());
    }

    #[test]
    fn the_compaction_line_is_read() {
        let lines = vec!["layerd: arena compacted: 77520 dead bytes in 38 steps".to_owned()];
        assert_eq!(compaction_line(&lines), Ok((77520, 38)));
        assert!(compaction_line(&[]).is_err());
    }

    #[test]
    fn the_index_line_is_read() {
        let lines = vec![
            "layerd: index of 8192 names and 0 deletions built in 90 ms, 120 steps, 0 overruns"
                .to_owned(),
        ];
        assert_eq!(index_line(&lines), Ok((8192, 0, 120)));
        assert!(index_line(&[]).is_err());
    }

    #[test]
    fn the_checks_are_the_ones_the_probe_prints() {
        let mut lines = vec!["layerd: root registered with the process service".to_owned()];
        lines.extend(CHECKS.iter().map(|c| format!("{PREFIX}{c} ok")));
        lines.push(format!("{PREFIX}{PASSED}"));
        // Without the four orders in the queue of the service the run does not pass.
        assert!(read_lines(&lines).unwrap_err().contains("four orders"));
        lines.push("layerd: a squash waits for its turn, 4 in the queue".to_owned());
        // Nor does it pass when the service held no job for the rollback of the last check.
        assert!(read_lines(&lines).unwrap_err().contains("held no new job"));
        lines.push("layerd: a rollback holds new jobs, 3 in flight".to_owned());
        // Nor when it held none for the freeze that follows.
        assert!(read_lines(&lines).unwrap_err().contains("for the freeze"));
        lines.push("layerd: a freeze holds new jobs, 2 in flight".to_owned());
        assert!(read_lines(&lines).is_ok());
        lines.remove(3);
        assert!(read_lines(&lines).is_err());
    }
}
