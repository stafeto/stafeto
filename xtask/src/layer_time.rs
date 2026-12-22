// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-time`: the measurement of the layered root on the machine of the try-out on
//! QEMU (EFI's machine with the second NVMe controller as the data volume), the local twin of
//! `cargo xtask aws image --layered` followed by `cargo xtask aws boot --end "layer-time: c5 done"`.
//! It builds the image of the try-out with the layered root and the program `layer-time`
//! (`STAFETO_LAYERED_ROOT=1`, `STAFETO_LAYER_TIME=1`), the volume of the steps probe (8,192 names
//! in the live layer) as the data volume, boots until the script says `layer-time: c5 done`, and
//! prints the lines of the measurement: the build of the index of the layer service, the
//! start of the shell, the lines of `layer-time` and the steps of C5 after them (freezes under load
//! and without it, a rollback, a check, the end of the layer service) with the lines of the commits. The numbers are the machine's own (TCG on the
//! host), so they check the program and the image and measure nothing about EC2.

use crate::net_try::IMAGE;
use crate::{
    BOOT_PROFILE, busybox_build, efi, keys, nano_build, probe_ca, probe_kernel, qemu, relibc,
};
use std::time::{Duration, Instant};

/// The line the measurement ends with (the program `layer-time` ends with `layer-time: done`, and the
/// script goes on with the steps of C5 to this line).
pub const END: &str = "layer-time: c5 done";
/// The line the measurement of the large volume ends with (`layer-time big`): the part C6 follows C5.
pub const END_BIG: &str = "layer-time: c6 done";
/// The serial number of the data volume the table of the try-out asks for.
const DATA_SERIAL: &str = "stafeto-data";
/// The time the boot and the measurement may take on the host's emulation.
const WITHIN: Duration = Duration::from_secs(1800);

/// The lines of the measurement in the console of a boot: those that belong to it, in order.
pub fn report(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|l| {
            l.contains("layer-time:")
                || l.contains("datafs: READY at ")
                || l.contains("layerd: STARTING answered")
                || l.contains("layerd: index of ")
                || l.starts_with("layer-names: ")
                || l.contains("layerd: commit ")
                || failure_of_the_service(l)
                || l.contains("layerd: layer ")
                || l.contains("layerd: rolled back")
                || l.contains("layerd: probe-restart")
                || l.contains("init: layerd ended")
                || l.contains("layerd: serve ran")
                || l.contains("init: free pages ")
                || l.contains("busybox-probe")
                || l.contains("datafs: worker wake mean ")
                || l.starts_with("datafs: job ")
                || l.starts_with("layer-names: data-die")
                || l.starts_with("datafs: the window")
                || l.starts_with("datafs: no window")
                || l.starts_with("datafs: first walk")
                || l.starts_with("datafs: the first change of this mount")
                || l.contains("layerd: work/")
                || l.contains("layerd: READY to init ")
                || l.contains("layerd: the data file service went")
                || l.contains("layerd: the data service walks")
        })
        .cloned()
        .collect()
}

/// The measurements the program must have made: each of these starts a line that is there.
const DUE: [&str; 10] = [
    "layer-time: first path of a fresh process",
    "layer-time: second path",
    "layer-time: copy up of 1 KiB",
    "layer-time: copy up of 1 MiB",
    "layer-time: copy up of 16 MiB",
    "layer-time: open of the copy of 16 MiB again",
    "layer-time: copy of an open that truncates",
    "layer-time: answers STARTING",
    "layer-time: done",
    END,
];

/// Whether a line of the layer service tells a seal, a check or a commit that failed.
fn failure_of_the_service(l: &str) -> bool {
    l.starts_with("layerd: ")
        && (l.contains(" failed with the code ")
            || l.contains("found layer")
            || l.contains("does not match its manifest")
            || l.contains("GUARD refused")
            || l.contains("READY refused")
            || l.contains("not serving"))
}

/// The lines of the steps of C5, each at least once (`tools/rc/layer-time`).
const DUE_C5: [&str; 18] = [
    "layer-names: die sent at ",
    " sealed at ",
    "layer-names: freeze c5-big sent at ",
    "layer-names: freeze c5-big ended at ",
    "layer-names: freeze c5-load-1 sent at ",
    "layer-names: freeze c5-load-3 ended at ",
    "layer-names: freeze c5-quiet sent at ",
    "layer-names: freeze c5-quiet ended at ",
    "layer-names: rollback sent at ",
    "layer-names: rollback ended at ",
    "layer-names: check sent at ",
    "layer-names: check ended at ",
    "layer-names: status wait sent at ",
    "layer-names: status wait ended at ",
    "layerd: commit Freeze held the lock ",
    "built again in ",
    "layerd: probe-restart: the service ends with the exit code 1 at ",
    "ms of uptime, ",
];

/// Whether the lines hold every measurement, each once, and no failure.
pub fn check(lines: &[String]) -> Result<(), String> {
    // The boot script moves the account files over the image's (issue 832): a full directory of
    // the volume answers NO_SPACE there, and the shell prints it.
    if let Some(l) = lines.iter().find(|l| l.contains("No space left on device")) {
        return Err(format!("the boot ran out of space: {l}"));
    }
    for due in DUE {
        let n = lines.iter().filter(|l| l.contains(due)).count();
        if n != 1 {
            return Err(format!("the line {due:?} came {n} times, once was due"));
        }
    }
    for due in DUE_C5 {
        if !lines.iter().any(|l| l.contains(due)) {
            return Err(format!("the line {due:?} did not come"));
        }
    }
    // What the measurement on AWS reads from the console: the seal time of each layer the freezes
    // sealed (02 to 05), the hold of the lock by kind, and the first build of the index of both
    // instances (the boot and the restarted one).
    for layer in ["02", "03", "04", "05", "06"] {
        let due = format!("layerd: layer {layer} sealed at ");
        if !lines.iter().any(|l| l.contains(&due)) {
            return Err(format!("the line {due:?} did not come"));
        }
    }
    for kind in ["Freeze", "Seal", "Rollback"] {
        let due = format!("layerd: commit {kind} held the lock ");
        if !lines.iter().any(|l| l.contains(&due)) {
            return Err(format!("the line {due:?} did not come"));
        }
    }
    let first_builds = lines
        .iter()
        .filter(|l| {
            l.contains("layerd: index of ") && l.contains(" built in ") && l.contains("READY at ")
        })
        .count();
    if first_builds < 2 {
        return Err(format!(
            "{first_builds} first builds of the index came with READY at, the boot and the restart were due"
        ));
    }
    // Five freezes (the big layer, three under load, one quiet), one rollback, one check, five waits
    // for the status.
    for (series, times) in [
        ("freeze", 5),
        ("rollback", 1),
        ("check", 1),
        ("status wait", 5),
    ] {
        let sent = format!("layer-names: {series}");
        let n = lines
            .iter()
            .filter(|l| l.starts_with(&sent) && l.contains(" sent at "))
            .count();
        // The part C6 of the large volume waits for the layer service three times more.
        let c6 = series == "status wait"
            && lines
                .iter()
                .any(|l| l.contains("layer-time: c6 clean stop"));
        let times = if c6 { times + 3 } else { times };
        if n != times {
            return Err(format!(
                "{n} series of {series} were sent, {times} were due"
            ));
        }
    }
    if let Some(bad) = lines
        .iter()
        .find(|l| l.starts_with("layer-names: ") && (l.contains("FAILED") || l.contains("refused")))
    {
        return Err(format!("a series failed: {bad}"));
    }
    if let Some(bad) = lines.iter().find(|l| failure_of_the_service(l)) {
        return Err(format!("the layer service reports a failure: {bad}"));
    }
    // The service ends once, on the one OPEN of `/.die`.
    let ends = lines
        .iter()
        .filter(|l| l.starts_with("layerd: probe-restart"))
        .count();
    if ends != 1 {
        return Err(format!(
            "the layer service ended {ends} times, once was due"
        ));
    }
    if let Some(bad) = lines
        .iter()
        .find(|l| l.contains("layer-time:") && (l.contains("failed") || l.contains("errno")))
    {
        return Err(format!("a measurement failed: {bad}"));
    }
    if !lines
        .iter()
        .any(|l| l.contains("layerd: index of ") && l.contains(" built in "))
    {
        return Err("the layer service said nothing of the build of its index".to_owned());
    }
    // The uptime at READY of both services, to read the time from one to the other.
    if !lines.iter().any(|l| l.contains("datafs: READY at ")) {
        return Err("the data file service said nothing of its uptime at READY".to_owned());
    }
    if !lines.iter().any(|l| {
        l.contains("layerd: index of ") && l.contains(" built in ") && l.contains("READY at ")
    }) {
        return Err("the line of the index has no uptime at READY".to_owned());
    }
    // The counts of the answers STARTING by cause: one line with the READY line, and one after
    // the measurement (the program asks once more after a pause).
    let counts = lines
        .iter()
        .filter(|l| l.contains("layerd: STARTING answered"))
        .count();
    if counts < 1 {
        return Err("the layer service printed no count of its answers STARTING".to_owned());
    }
    // The criteria of the repeat of the measurement on EC2 (#741): no service found silent, no job
    // of the data file service that ran over 5 s (the image has the feature `wake-stats`), the
    // freezes committed and sealed, the rollback taken to READY.
    if let Some(bad) = lines
        .iter()
        .find(|l| l.contains("silent service") || l.contains("went silent"))
    {
        return Err(format!("a service was found silent: {bad}"));
    }
    if let Some(bad) = lines
        .iter()
        .find(|l| l.starts_with("datafs: job ") && l.contains(" running "))
    {
        return Err(format!("a job of the data file service ran long: {bad}"));
    }
    timings(lines)?;
    Ok(())
}

/// The series of freezes of the script in their order.
const FREEZES: [&str; 5] = ["c5-big", "c5-load-1", "c5-load-2", "c5-load-3", "c5-quiet"];

fn uptime_after(line: &str, prefix: &str) -> Option<u64> {
    let rest = line.split(prefix).nth(1)?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// The commit moment and the seal moment of each freeze (ms after the request) and the time of the
/// rollback to READY, as lines for the report. A freeze is paired with its first commit line after
/// the request and with the seal line of the layer it froze (`freeze ok frozen=NN`); a freeze with
/// no commit or no seal, or no rollback READY, is an error.
pub fn timings(lines: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for name in FREEZES {
        let series = format!("layer-names: freeze {name} ");
        let at = lines
            .iter()
            .position(|l| l.starts_with(&format!("{series}sent at ")))
            .ok_or_else(|| format!("the freeze {name} has no line of its request"))?;
        let sent = uptime_after(&lines[at], " sent at ")
            .ok_or_else(|| format!("the freeze {name} has no instant"))?;
        let committed = lines[at..]
            .iter()
            .filter(|l| l.contains("layerd: commit Freeze held the lock "))
            .filter_map(|l| uptime_after(l, ", at "))
            .find(|t| *t >= sent)
            .ok_or_else(|| format!("the freeze {name} was never committed"))?;
        let layer = lines[at..]
            .iter()
            .take_while(|l| !l.starts_with(&format!("{series}ended at ")))
            .find_map(|l| l.strip_prefix("layer-names: freeze ok frozen="))
            .and_then(|r| r.split_whitespace().next())
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or_else(|| format!("the freeze {name} did not say the layer it froze"))?;
        let sealed = lines
            .iter()
            .find(|l| l.starts_with(&format!("layerd: layer {layer:02} sealed at ")))
            .and_then(|l| uptime_after(l, " sealed at "))
            .ok_or_else(|| format!("the layer {layer:02} of the freeze {name} was never sealed"))?;
        out.push(format!(
            "layer-time: freeze {name} (layer {layer:02}) committed {} ms after the request, sealed {} ms after it",
            committed - sent,
            sealed.saturating_sub(sent)
        ));
    }
    let at = lines
        .iter()
        .position(|l| l.starts_with("layer-names: rollback sent at "))
        .ok_or("the rollback has no line of its request")?;
    let sent = uptime_after(&lines[at], " sent at ").ok_or("the rollback has no instant")?;
    let ready = lines[at..]
        .iter()
        .filter(|l| l.contains("built again in ") && l.contains("READY at "))
        .find_map(|l| uptime_after(l, "READY at "))
        .ok_or("the rollback never reached READY")?;
    out.push(format!(
        "layer-time: rollback to READY {} ms after the request",
        ready.saturating_sub(sent)
    ));
    Ok(out)
}

pub fn command(args: &[String]) -> Result<(), String> {
    // `loops N`: the freezes under N busy loops of the shell (the default is none: under the
    // emulation the loops starve the services unless the levels of the services stand above them).
    let (big, args) = match args {
        [first, rest @ ..] if first == "big" => (true, rest),
        _ => (false, args),
    };
    let loops = match args {
        [] => "0".to_owned(),
        [word, n] if word == "loops" && n.parse::<u32>().is_ok() => n.clone(),
        _ => return Err("layer-time [big] [loops N]".to_owned()),
    };
    // Read where the program list and the files of the image are made.
    // SAFETY: xtask is single-threaded here, before anything is built.
    unsafe {
        std::env::set_var("STAFETO_LAYERED_ROOT", "1");
        std::env::set_var("STAFETO_LAYER_TIME", "1");
        if big {
            std::env::set_var("STAFETO_LAYER_FILL", "1");
        }
        // The number of busy loops of the freezes under load: none by default (the loops are
        // measured on EC2), `loops N` for the try of the levels of the services on the emulation.
        std::env::set_var("STAFETO_LAYER_TIME_LOOPS", &loops);
    }
    let machine = &qemu::VIRT_2G;
    if machine.ram() < 2 << 30 {
        return Err(format!(
            "layer-time needs a machine of 2 GiB, {} has {}",
            machine.name, machine.memory
        ));
    }
    let dir = crate::target_dir().join("layer-time");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = probe_kernel(crate::aws_qemu_programs())?;
    // The image of EC2 with the measurement passes the gate `aws image` runs before it registers
    // the disk (the image check, no private key, the notices).
    let aws_image = crate::aws_boot_image()?;
    crate::net_try::gate_aws_image(&aws_image)?;
    for (what, want) in [
        ("/bin/layer-time", true),
        ("/usr/share/layer-time/big", true),
    ] {
        let files = crate::rootfs::files_of(crate::net_try::AWS_IMAGE);
        if files.iter().any(|f| f.path == what) != want {
            return Err(format!("the image of EC2 lacks {what}"));
        }
    }
    probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    let roots = crate::pkg_probe::roots_path();
    let roots_text = roots.display().to_string();
    let image = crate::write_boot_image_files(
        IMAGE,
        crate::aws_qemu_programs(),
        BOOT_PROFILE,
        &[("STAFETO_PKG_ROOTS", &roots_text)],
        Vec::new(),
    )?;
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = crate::target_dir().join("efi-disk-layer-time.raw");
    let artifacts = crate::Artifacts {
        boot_image: image,
        ..kernel.clone()
    };
    efi::make_disk(&loader, &artifacts, &esp)?;
    let volume = dir.join("data-volume.raw");
    if big {
        crate::data_image::make_layer_measure_fill_volume(
            &volume,
            crate::data_image::DEFAULT_SIZE,
        )?;
    } else {
        crate::data_image::make_layer_measure_volume(&volume, crate::data_image::DEFAULT_SIZE)?;
    }
    let mut cmd = efi::command(&efi::EFI_2G, &firmware, &esp, true, "layer-time")?;
    cmd.arg("-drive").arg(format!(
        "file={},if=none,format=raw,id=data,cache=writeback,werror=report,rerror=report",
        volume.display()
    ));
    cmd.args([
        "-device",
        &format!("nvme,serial={DATA_SERIAL},bus=pcie.0,addr=0x4,drive=data"),
    ]);
    cmd.args(qemu::net(&[]));
    let began = Instant::now();
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let end = if big { END_BIG } else { END };
    let ended = run.expect_line(end, |l| l.contains(end), WITHIN);
    let output = run.stop();
    crate::symbolize::backtrace(&output.lines, &kernel.elf);
    ended?;
    let mut lines = report(&output.lines);
    check(&output.lines)?;
    if big {
        check_big(&output.lines)?;
    }
    lines.extend(timings(&output.lines)?);
    println!(
        "layer-time: the measurement ran on the image of the try-out on QEMU in {} s; the lines of it:",
        began.elapsed().as_secs()
    );
    for l in lines {
        println!("  {l}");
    }
    Ok(())
}

/// The reads of the first change after a clean stop at most (its own job; the walk would read
/// about 100,000).
const FIRST_CHANGE_READS: u64 = 100;

/// The part C6 of the large volume: each end of the data file service has its line of the first
/// change; the clean end saves the window and the next instance restores it, the other ends are
/// walked; the end during the copy leaves a name in `work/` that the next layer service clears; and
/// init does not start the layer service again and again.
pub fn check_big(lines: &[String]) -> Result<(), String> {
    let has = |text: &str| lines.iter().any(|l| l.contains(text));
    for need in [
        "layer-names: data-die clean first write at ",
        "layer-names: data-die unclean first write at ",
        "datafs: the window is saved",
        "datafs: the window of the last clean stop is the volume's",
        "datafs: no window of a clean stop: the volume is walked",
    ] {
        if !has(need) {
            return Err(format!("layer-time big: no line {need:?}"));
        }
    }
    let unclean = lines
        .iter()
        .filter(|l| l.contains("layer-names: data-die unclean first write at "))
        .count();
    if unclean != 2 {
        return Err(format!(
            "layer-time big: {unclean} first writes after a stop that was not clean, 2 expected"
        ));
    }
    let held: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("layerd: work/ held "))
        .collect();
    if held.is_empty() {
        return Err(
            "layer-time big: the layer service found work/ empty after the end during the copy (no line `layerd: work/ held`)"
                .to_owned(),
        );
    }
    // The first change of a mount that restored the window of a clean stop reads a few tens of
    // blocks (its own job): hundreds say the saved window was not used.
    let first_reads: Vec<(usize, u64)> = lines
        .iter()
        .enumerate()
        .filter_map(|(at, l)| {
            let rest = l
                .split_once("datafs: the first change of this mount read ")?
                .1;
            Some((at, rest.split(' ').next()?.parse().ok()?))
        })
        .collect();
    for (at, reads) in &first_reads {
        let restored = lines[..*at]
            .iter()
            .rposition(|l| l.contains("datafs: the window of the last clean stop"));
        let walked = lines[..*at]
            .iter()
            .rposition(|l| l.contains("datafs: no window of a clean stop"));
        if restored > walked && *reads > FIRST_CHANGE_READS {
            return Err(format!(
                "layer-time big: the first change after a clean stop read {reads} blocks, over {FIRST_CHANGE_READS}: the saved window was not used"
            ));
        }
    }
    if first_reads.is_empty() {
        return Err(
            "layer-time big: no line `datafs: the first change of this mount read`".to_owned(),
        );
    }
    // READY goes to init within 20 s of the start of every instance, through the walk of the data
    // service included (the start of the instance after the end during the copy clears `work/`
    // after READY).
    let readies: Vec<u64> = lines
        .iter()
        .filter_map(|l| {
            let rest = l.split_once("layerd: READY to init ")?.1;
            rest.split(' ').next()?.parse().ok()
        })
        .collect();
    if readies.len() < 4 {
        return Err(format!(
            "layer-time big: {} lines `layerd: READY to init`, one for each start (4 at least)",
            readies.len()
        ));
    }
    if let Some(late) = readies.iter().find(|ms| **ms > 20_000) {
        return Err(format!(
            "layer-time big: the layer service told READY {late} ms after its start, over 20 s"
        ));
    }
    // A layer service that init restarts in a loop leaves many lines of its end.
    let ended = lines
        .iter()
        .filter(|l| l.contains("init: layerd ended"))
        .count();
    if ended > 12 {
        return Err(format!(
            "layer-time big: init restarted the layer service {ended} times"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines() -> Vec<String> {
        let mut v = vec![
            "datafs: READY at 1500 ms of uptime".to_owned(),
            "layerd: index of 8192 names and 2005 deletions built in 900 ms, 1700 steps, 3 overruns, READY at 2500 ms of uptime"
                .to_owned(),
            "layerd: STARTING answered 3: build 3 notary 0 jobs 0 copies 0 compaction 0 reaper 0 listing 0 lock 0".to_owned(),
        ];
        v.extend(DUE.iter().map(|d| format!("{d}: 5 us")));
        for (i, s) in [
            "freeze c5-big",
            "freeze c5-load-1",
            "freeze c5-load-2",
            "freeze c5-load-3",
            "freeze c5-quiet",
        ]
        .into_iter()
        .enumerate()
        {
            v.push(format!("layer-names: {s} sent at 100 ms of uptime"));
            v.push("layerd: commit Freeze held the lock 900 us, waited 12 us for the thread, at 105 ms of uptime".to_owned());
            v.push(format!(
                "layer-names: freeze ok frozen={} live={} root=ab chain=cd",
                i + 2,
                i + 3
            ));
            v.push(format!(
                "layer-names: {s} ended at 120 ms of uptime, 0 STARTING answers"
            ));
        }
        for s in [
            "rollback",
            "check",
            "status wait",
            "status wait",
            "status wait",
            "status wait",
            "status wait",
        ] {
            v.push(format!("layer-names: {s} sent at 130 ms of uptime"));
            v.push(format!(
                "layer-names: {s} ended at 140 ms of uptime, 2 STARTING answers"
            ));
        }
        v.push("layer-names: die sent at 155 ms of uptime".to_owned());
        for (n, at) in [
            ("02", 110),
            ("03", 111),
            ("04", 112),
            ("05", 113),
            ("06", 114),
        ] {
            v.push(format!("layerd: layer {n} sealed at {at} ms of uptime"));
        }
        for kind in ["Seal", "Rollback"] {
            v.push(format!("layerd: commit {kind} held the lock 800 us, waited 9 us for the thread, at 106 ms of uptime"));
        }
        v.push("layerd: index of 8190 names and 0 deletions built in 200 ms, 700 steps, 1 overruns, READY at 170 ms of uptime".to_owned());
        v.push("layerd: commit Freeze held the lock 900 us, waited 12 us for the thread, at 105 ms of uptime".to_owned());
        v.push("layerd: index of 8190 names built again in 700 steps, live layer 02, in 300 ms, READY at 150 ms of uptime".to_owned());
        v.push(
            "layerd: probe-restart: the service ends with the exit code 1 at 160 ms of uptime"
                .to_owned(),
        );
        v
    }

    #[test]
    fn the_part_c6_needs_its_lines_and_two_walked_ends() {
        let mut v: Vec<String> = [
            "layer-names: data-die clean first write at 100 ms of uptime, 300 ms after the end, 0 WALKING answers",
            "layer-names: data-die unclean first write at 200 ms of uptime, 15000 ms after the end, 700 WALKING answers",
            "layer-names: data-die unclean first write at 300 ms of uptime, 15000 ms after the end, 700 WALKING answers",
            "datafs: the window is saved",
            "datafs: the window of the last clean stop is the volume's",
            "datafs: no window of a clean stop: the volume is walked",
            "layerd: work/ held 1 names an earlier instance left, removed",
            "datafs: the window of the last clean stop is the volume's again",
            "datafs: the first change of this mount read 31 blocks of the device in 900 us",
            "layerd: READY to init 150 ms after the start",
            "layerd: READY to init 160 ms after the start",
            "layerd: READY to init 170 ms after the start",
            "layerd: READY to init 180 ms after the start",
        ]
        .iter()
        .map(|l| (*l).to_owned())
        .collect();
        assert!(check_big(&v).is_ok());
        let kept = v.clone();
        let mut late = v.clone();
        late.push("layerd: READY to init 31000 ms after the start".to_owned());
        assert!(check_big(&late).unwrap_err().contains("over 20 s"));
        v.retain(|l| !l.contains("work/ held"));
        assert!(check_big(&v).unwrap_err().contains("work/ empty"));
        v = kept.clone();
        v.remove(2);
        assert!(check_big(&v).unwrap_err().contains("2 expected"));
        v = kept;
        v.retain(|l| !l.contains("the window is saved"));
        assert!(check_big(&v).unwrap_err().contains("no line"));
    }

    #[test]
    fn a_run_with_every_measurement_passes() {
        assert!(check(&lines()).is_ok());
    }

    #[test]
    fn a_boot_that_ran_out_of_space_does_not_pass() {
        let mut v = lines();
        v.insert(
            2,
            "/ # mv: can't rename '/etc/passwd.new': No space left on device".to_owned(),
        );
        assert!(check(&v).unwrap_err().contains("ran out of space"));
    }

    #[test]
    fn a_missing_measurement_or_a_failed_one_does_not() {
        let mut v = lines();
        v.remove(5);
        assert!(check(&v).is_err());
        // A series of C5 that never ended its line, or a failed one.
        let mut v = lines();
        v.retain(|l| !l.contains("rollback sent at"));
        assert!(check(&v).is_err());
        let mut v = lines();
        v.push("layer-names: freeze FAILED: no session".to_owned());
        assert!(check(&v).is_err());
        // The wait for the seals that gives up, a failed seal, a failed check and a second end of
        // the service fail the run.
        for bad in [
            "layer-names: status FAILED: the layers stay unsealed (job=0 queued=0 frozen=4 live=5)",
            "layerd: the seal of layer 02 failed with the code 1308",
            "layerd: the check of layer 01 failed with the code 1210",
            "layerd: the check found layer 01 damaged",
            "layerd: probe-restart: the service ends with the exit code 1 at 170 ms of uptime",
        ] {
            let mut v = lines();
            v.push(bad.to_owned());
            assert!(check(&v).is_err(), "{bad}");
        }
        let mut v = lines();
        v.retain(|l| !l.contains(" sealed at "));
        assert!(check(&v).is_err());
        // Each line the measurement of the session reads is demanded on its own.
        for gone in [
            "layer 02 sealed at",
            "layer 03 sealed at",
            "layer 04 sealed at",
            "layer 05 sealed at",
            "layer 06 sealed at",
            "commit Freeze held",
            "commit Seal held",
            "commit Rollback held",
        ] {
            let mut v = lines();
            v.retain(|l| !l.contains(gone));
            assert!(check(&v).is_err(), "{gone}");
        }
        // One first build of the index is the boot only: the restart has none.
        let mut v = lines();
        v.retain(|l| !(l.contains("index of 8190 names and 0 deletions")));
        assert!(check(&v).is_err());
        let mut v = lines();
        v.push("layer-time: open of /x failed, errno 2".to_owned());
        assert!(check(&v).is_err());
        let mut v = lines();
        v.remove(1);
        assert!(check(&v).is_err());
        let mut v = lines();
        v.remove(0);
        assert!(check(&v).is_err());
        let mut v = lines();
        v.remove(2);
        assert!(check(&v).is_err());
    }

    #[test]
    fn the_criteria_of_the_repeat_on_ec2_are_each_checked() {
        let mut v = lines();
        let t = timings(&v).unwrap();
        assert_eq!(t.len(), 6);
        assert!(
            t[1].contains("c5-load-1 (layer 03) committed 5 ms after the request, sealed 11 ms")
        );
        assert!(t[5].contains("rollback to READY 20 ms"));
        for (bad, what) in [
            ("init: layerd silent service at 87087.206 ms", "silent"),
            ("init: datafs went silent at 1 ms", "went silent"),
            (
                "datafs: job Open of client 0x5 running 5400 ms, 40 disk calls",
                "long job",
            ),
        ] {
            v.push(bad.to_owned());
            assert!(check(&v).is_err(), "{what}");
            v.pop();
        }
        // A freeze with no commit line, and a rollback that never reached READY.
        let mut v = lines();
        v.retain(|l| !l.contains("commit Freeze"));
        assert!(check(&v).is_err());
        let mut v = lines();
        v.retain(|l| !l.contains("built again in"));
        assert!(check(&v).is_err());
    }

    #[test]
    fn the_report_keeps_the_lines_of_the_measurement() {
        let mut v = lines();
        v.push("net: lease 10.0.0.2".to_owned());
        assert_eq!(report(&v).len(), lines().len());
        // The lines of a failed seal, check or commit stay in the report.
        v.push("layerd: the seal of layer 02 failed with the code 1308".to_owned());
        assert_eq!(report(&v).len(), lines().len() + 1);
    }
}
