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
//!   twice that of the control and 2 ms.
//!
//! `breaks` builds the image with each of the three faults, one boot each, and the probe must fail
//! on the check the fault is for.

use crate::net_try::IMAGE;
use crate::{
    BOOT_PROFILE, ImageProgram, Variant, build, busybox_build, efi, keys, nano_build, probe_ca,
    qemu, relibc,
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

/// The bound of a freeze under load, in milliseconds of uptime.
const FREEZE_MAX_MS: u64 = 120_000;
/// T: the load phase may take this many times the control and this many milliseconds more.
const T_FACTOR: u64 = 3;
const T_EXTRA_MS: u64 = 2_000;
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

/// The faults, the package and the feature of each and the check it must fail (the start of the
/// message of that check).
pub const BREAKS: [(&str, &str, &str); 4] = [
    ("break-datafs-worker-at-programs", "datafsd", "L: "),
    ("break-layerd-hasher-below-programs", "layerd", "T: "),
    ("break-layerd-freeze-unpressed", "layerd", "freeze: "),
    ("break-layerd-seal-commit-unpressed", "layerd", "seal: "),
];

/// What one phase of the script did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Phase {
    /// Each freeze: its name and the instants the last request was sent, the layer service made the
    /// commit and the freeze ended (after the seal of the layer), in ms of uptime.
    pub freezes: Vec<(String, u64, u64, Option<u64>)>,
    /// The instant the first layer was sealed after the commit of the freeze, in ms of uptime.
    pub sealed_ms: Option<u64>,
    /// The instant the script ended the layer service, in ms of uptime.
    pub die_ms: Option<u64>,
    /// The end of the layer service sent to the new instance READY with its layers sealed, in ms.
    pub restart_ms: Option<u64>,
    /// The calls of the build of the new instance to the data file service and the ms it waited.
    pub calls: Option<(u64, u64)>,
    /// The wake-ups of the worker the phase counted and their sum in microseconds.
    pub wakes: Option<(u64, u64)>,
}

impl Phase {
    /// The mean wait for a call, in microseconds.
    pub fn wait_us(&self) -> Option<u64> {
        self.calls.map(|(n, ms)| ms * 1000 / n.max(1))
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
    // The seal of the layer ends with a write of COMPOSITION of the worker thread, which stands
    // below the programs unless the service raises it for the write.
    for (name, sent, _, _) in &load.freezes {
        match load.sealed_ms {
            Some(sealed) if sealed.saturating_sub(*sent) <= FREEZE_MAX_MS => {}
            Some(sealed) => bad.push(format!(
                "seal: the layer of {name} was sealed {} ms after the request under load, {FREEZE_MAX_MS} ms are the bound",
                sealed.saturating_sub(*sent)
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
    let tag = fault.map_or("sound", |f| f.1);
    let dir = crate::target_dir().join(format!("layer-load-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = build(Variant::Normal)?;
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
            crate::rootfs::layer_load_files(),
        )?;
        let artifacts = crate::Artifacts {
            boot_image: image,
            ..kernel.clone()
        };
        efi::make_disk(&loader, &artifacts, &esp)?;
    }
    let volume = dir.join("data-volume.raw");
    crate::data_image::make_layer_steps_volume(&volume, crate::data_image::DEFAULT_SIZE)?;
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
    let began = Instant::now();
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let stages = (|| -> Result<(), String> {
        let wait = |run: &mut qemu::Run, text: &str, within: Duration| {
            run.expect_line(text, |l| l.contains(text), within)
                .map(drop)
        };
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
            FREEZE_WITHIN,
        )
        .map_err(|e| {
            format!(
                "seal: the layer of load-1 was not sealed within {} s of its commit: {e}",
                FREEZE_WITHIN.as_secs()
            )
        })?;
        // The new instance of the layer service answers STARTING until its build ends: the script
        // asks every second, and a service that never gets there stops the run here.
        wait(&mut run, "layer-load: load end", READY_WITHIN).map_err(|e| {
            format!(
                "T: {}the new instance of the layer service was not ready within {} s under load: {e}",
                crate::ci::TIMING_MARK,
                READY_WITHIN.as_secs()
            )
        })?;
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
    format!(
        "T {} ms to {} ms, W {} us to {} us per call, L {} us to {} us, freezes {} ms to {} ms (quiet to load)",
        ms(quiet.restart_ms),
        ms(load.restart_ms),
        us(quiet.wait_us()),
        us(load.wait_us()),
        tenths(quiet.wake_tenths_us()),
        tenths(load.wake_tenths_us()),
        freezes(quiet),
        freezes(load)
    )
}

/// One boot and its judgement: the problems found, with the numbers.
fn run(fault: Option<(&'static str, &'static str)>) -> Result<(Vec<String>, String, u64), String> {
    let (lines, seconds) = boot(fault)?;
    let quiet = phase(&lines, "quiet")?;
    let load = phase(&lines, "load")?;
    Ok((
        judge(&lines, &quiet, &load),
        numbers(&quiet, &load),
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
            Err(e) if e.starts_with(check) => (vec![e], "the boot stopped".to_owned(), 0),
            Err(e) => return Err(format!("layer-load breaks: {feature}: {e}")),
        };
        if !failed.0.iter().any(|b| b.starts_with(check)) {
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

pub fn command(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => probe(),
        Some("breaks") if args.len() <= 2 => breaks(args.get(1).map(String::as_str)),
        Some(other) => Err(format!(
            "layer-load [breaks [FEATURE]]: unknown argument {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(quiet: (u64, u64, u64, u64), load: (u64, u64, u64, u64)) -> Vec<String> {
        // (restart ms, calls, waited ms, wake mean x10)
        let mut v =
            vec!["datafs: worker wake mean 40 us max 300 us over 100, sum 4000 us".to_owned()];
        let mut sum = 4000;
        let mut n = 100;
        for (name, (t, calls, waited, wake)) in [("quiet", quiet), ("load", load)] {
            v.push(format!("layer-load: {name} begin"));
            v.push(format!(
                "layer-names: freeze {name}-1 sent at 1000 ms of uptime"
            ));
            v.push(
                "layerd: commit Freeze held the lock 900 us, waited 12 us for the thread, at 1100 ms of uptime"
                    .to_owned(),
            );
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
        assert_eq!(datafs.3, ["wake-stats"]);
        let layerd = sound.iter().find(|p| p.1 == "layerd").unwrap();
        assert_eq!(layerd.3, ["probe-restart", "hold-lines"]);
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
}
