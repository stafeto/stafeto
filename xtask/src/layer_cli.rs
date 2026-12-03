// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-cli`: the command `layer` (apps/layer) in the shell of the image of the try-out
//! on QEMU (the machine of `layer-time`: EFI, the data volume on a second NVMe controller), over two
//! boots of one blank layered volume with one byte of a file of a sealed layer changed between them.
//!
//! The boot script runs `/etc/rc.d/layer-cli` (tools/rc/layer-cli), which prints a line for each
//! line a command prints and one for each exit code (`layer-cli: <step>: <line>` and `layer-cli:
//! <step> exit <code>`). Boot 1 takes three snapshots of three files of `/etc`, rolls back to the
//! second, squashes the first two, removes the deferred layer, checks by number and by a prefix of
//! the chain id, runs `freeze` as user 1000 and some bad command lines. The host reads the number
//! of the layer the squash made, changes a byte of `/etc/cli-one` in it on the volume, and boot 2
//! runs `layer check all`, which must exit with 1 and name that file, and `layer list`, which must
//! show the layer `damaged`.
//!
//! `cargo xtask layer-cli breaks` builds the command with the feature `break-layer-check-exit` (a
//! difference exits with 0): the probe must fail on the exit code of the check of boot 2.

use crate::{
    BOOT_PROFILE, ImageProgram, Variant, build, busybox_build, efi, keys, nano_build, probe_ca,
    qemu, relibc,
};
use std::time::{Duration, Instant};

/// The image of the probe and the one of its break: the image of the try-out on QEMU, with the
/// command built without and with the fault. Two names, so the two jobs of `ci` write no file
/// together.
pub const IMAGE: &str = "boot-layer-cli.img";
pub const IMAGE_BREAK: &str = "boot-layer-cli-break.img";

/// The deliberate fault of the command that the break builds.
pub const BREAK_FEATURE: &str = "break-layer-check-exit";

/// The serial number of the data volume the table of the try-out asks for.
const DATA_SERIAL: &str = "stafeto-data";

/// The size of the volume: the layers of the probe are a few files.
const VOLUME_BYTES: u64 = 128 << 20;

/// The time a boot and its script may take on the host's emulation.
const WITHIN: Duration = Duration::from_secs(1800);

/// The prefix of the lines of the script.
const PREFIX: &str = "layer-cli: ";

const PHASE_ONE_DONE: &str = "layer-cli: phase 1 done";
const PHASE_TWO_DONE: &str = "layer-cli: phase 2 done";

/// Whether `name` is the image of the probe or of its break.
pub fn is_image(name: &str) -> bool {
    name == IMAGE || name == IMAGE_BREAK
}

/// The programs of the image: those of the try-out on QEMU with the layered root, and the command
/// with the fault when `broken`.
pub fn programs(broken: bool) -> Vec<ImageProgram> {
    let mut list = crate::aws_qemu_program_list(true, false);
    if broken {
        let features: &'static [&'static str] = &[BREAK_FEATURE];
        for p in list.iter_mut().filter(|p| p.1 == "layer") {
            p.3 = features;
        }
    }
    list
}

/// The files the image has besides the try-out's: the script of the probe and the program that
/// runs a command as user 1000 (`/test/runas`).
fn extra_files() -> Result<Vec<crate::rootfs::RootFile>, String> {
    let mut files: Vec<_> = crate::pkg_probe::test_files()?
        .into_iter()
        .filter(|f| f.path == "/test" || f.path == "/test/runas")
        .collect();
    files.push(crate::rootfs::RootFile {
        path: "/etc/rc.d/layer-cli",
        mode: 0o755,
        uid: 0,
        gid: 0,
        source: Some(crate::rootfs::Source::Bytes(
            "layer-cli-rc",
            include_bytes!("../../tools/rc/layer-cli"),
        )),
    });
    Ok(files)
}

/// What the console said of the script: the lines after `layer-cli: `, in order.
fn said(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter_map(|l| l.find(PREFIX).map(|at| l[at + PREFIX.len()..].trim_end()))
        .collect()
}

/// The lines of the step `name` and its exit code.
struct Step<'a> {
    name: &'a str,
    lines: Vec<&'a str>,
    exit: Option<i32>,
}

fn step<'a>(said: &[&'a str], name: &'a str) -> Step<'a> {
    let head = format!("{name}: ");
    let tail = format!("{name} exit ");
    let mut step = Step {
        name,
        lines: Vec::new(),
        exit: None,
    };
    for line in said {
        if let Some(rest) = line.strip_prefix(&head) {
            step.lines.push(rest);
        } else if let Some(code) = line.strip_prefix(&tail) {
            step.exit = code.trim().parse().ok();
        }
    }
    step
}

impl Step<'_> {
    /// The step ended with `code` and a line `wanted` takes.
    fn needs(&self, code: i32, what: &str, wanted: impl Fn(&str) -> bool) -> Result<&str, String> {
        if self.exit != Some(code) {
            return Err(format!(
                "layer-cli: {}: the command exited with {:?}, {code} was due; its lines: {:?}",
                self.name, self.exit, self.lines
            ));
        }
        self.lines
            .iter()
            .find(|l| wanted(l))
            .copied()
            .ok_or_else(|| {
                format!(
                    "layer-cli: {}: no line {what}; its lines: {:?}",
                    self.name, self.lines
                )
            })
    }
}

fn is_hex(text: &str, digits: usize) -> bool {
    text.len() == digits && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The fields of `froze layer NN, root R, chain C, live layer MM`: R, C and MM.
fn froze(line: &str, layer: &str) -> Option<(String, String, String)> {
    let rest = line.strip_prefix(&format!("froze layer {layer}, root "))?;
    let (root, rest) = rest.split_once(", chain ")?;
    let (chain, live) = rest.split_once(", live layer ")?;
    (is_hex(root, 64)
        && is_hex(chain, 64)
        && live.len() == 2
        && live.bytes().all(|c| c.is_ascii_digit()))
    .then(|| (root.to_owned(), chain.to_owned(), live.to_owned()))
}

/// A line of `layer list` of layer `number` in `state` with `seal` (`sealed` or `unsealed`).
fn list_line<'a>(lines: &[&'a str], number: &str, state: &str, seal: &str) -> Option<&'a str> {
    let head = format!("{number} {state} {seal} ");
    lines.iter().find(|l| l.starts_with(&head)).copied()
}

/// What boot 1 gave the host to go on with.
#[derive(Debug)]
pub struct Phase1 {
    /// The number of the layer the squash made.
    pub squashed: String,
}

/// The checks of boot 1.
pub fn read_phase1(lines: &[String]) -> Result<Phase1, String> {
    let said = said(lines);
    if !said.contains(&"phase 1 begin") || !said.contains(&"phase 1 done") {
        return Err(format!(
            "layer-cli: boot 1 did not run its script: {said:?}"
        ));
    }
    let status = step(&said, "status");
    status.needs(0, "`live layer: 00`", |l| l == "live layer: 00")?;
    status.needs(0, "the layers held", |l| {
        l == "layers: 1 of 16 held (0 frozen, 0 deferred, the live layer)"
    })?;
    status.needs(0, "no job", |l| l == "job: none")?;
    status.needs(0, "no flag", |l| l == "flags: none")?;

    let one = step(&said, "freeze1");
    let line = one.needs(0, "`froze layer 00`", |l| froze(l, "00").is_some())?;
    let (root, chain, live) = froze(line, "00").ok_or("freeze1")?;
    if root != chain || live != "01" {
        return Err(format!(
            "layer-cli: freeze1: the first layer's chain id is its root and the live layer is 01: {line}"
        ));
    }
    let list = step(&said, "list1");
    // The image's lower set has no root of its own to tell: `-`, or its 12 digits.
    list.needs(0, "the lower set", |l| {
        l.strip_prefix("[packages] ")
            .is_some_and(|r| r == "-" || is_hex(r, 12))
    })?;
    let first = list.needs(0, "layer 00 frozen and sealed", |l| {
        list_line(&[l], "00", "frozen", "sealed").is_some()
    })?;
    let fields: Vec<&str> = first.split(' ').collect();
    if fields.len() < 9
        || fields[3] != &root[..12]
        || fields[4] != &chain[..12]
        || fields[8..].join(" ") != "first"
    {
        return Err(format!(
            "layer-cli: list1: the line of layer 00 does not carry its root, chain id and note: {first}"
        ));
    }
    list.needs(0, "the live layer 01", |l| {
        l.starts_with("01 live unsealed - - 0 ")
    })?;
    step(&said, "check1").needs(0, "`layer 00: N files match`", |l| {
        l.starts_with("layer 00: ") && l.ends_with(" match")
    })?;

    let two = step(&said, "freeze2");
    let line = two.needs(0, "`froze layer 01`", |l| froze(l, "01").is_some())?;
    let (root2, chain2, live2) = froze(line, "01").ok_or("freeze2")?;
    if live2 != "02" || root2 == chain2 {
        return Err(format!(
            "layer-cli: freeze2: the second layer's chain id is not its root and the live layer is 02: {line}"
        ));
    }
    let three = step(&said, "freeze3");
    let line = three.needs(0, "`froze layer 02`", |l| froze(l, "02").is_some())?;
    if froze(line, "02").ok_or("freeze3")?.2 != "03" {
        return Err(format!("layer-cli: freeze3: the live layer is 03: {line}"));
    }

    let back = step(&said, "rollback");
    back.needs(0, "the layer the root went back to", |l| {
        l.starts_with("rolled back to layer 01, live layer ")
    })?;
    back.needs(0, "the warning", |l| {
        l == "programs that hold directories of the root get EIO; a reboot is the clean way"
    })?;
    if !said.contains(&"cli-two is there") || !said.contains(&"cli-three is gone") {
        return Err(format!(
            "layer-cli: after the rollback the second file is there and the third is gone: {said:?}"
        ));
    }
    let list = step(&said, "list2");
    list.needs(0, "layer 00 frozen", |l| {
        list_line(&[l], "00", "frozen", "sealed").is_some()
    })?;
    list.needs(0, "layer 01 frozen", |l| {
        list_line(&[l], "01", "frozen", "sealed").is_some()
    })?;
    list.needs(0, "layer 02 deferred", |l| {
        list_line(&[l], "02", "deferred", "sealed").is_some()
    })?;
    let lives = list
        .lines
        .iter()
        .filter(|l| l.contains(" live unsealed "))
        .count();
    if lives != 1 {
        return Err(format!(
            "layer-cli: list2: {lives} live layers, one was due"
        ));
    }

    let squash = step(&said, "squash");
    let line = squash.needs(0, "`squashed layers 00 to 01`", |l| {
        l.starts_with("squashed layers 00 to 01 into layer ")
    })?;
    let rest = line
        .strip_prefix("squashed layers 00 to 01 into layer ")
        .ok_or("squash")?;
    let (made, rest) = rest
        .split_once(", root ")
        .ok_or("the squash line has no root")?;
    let (sroot, schain) = rest
        .split_once(", chain ")
        .ok_or("the squash line has no chain")?;
    if made.len() != 2
        || !is_hex(sroot, 64)
        || !is_hex(schain, 64)
        || sroot == root
        || schain == chain2
    {
        return Err(format!(
            "layer-cli: squash: the new layer has a new root and chain id: {line}"
        ));
    }
    let list = step(&said, "list3");
    let joined = list.needs(0, "the layer of the squash", |l| {
        list_line(&[l], made, "frozen", "sealed").is_some()
    })?;
    if !joined.contains(&sroot[..12]) || !joined.contains(&schain[..12]) {
        return Err(format!(
            "layer-cli: list3: the line of layer {made} does not carry the root and chain id of the squash: {joined}"
        ));
    }
    list.needs(0, "layer 02 deferred", |l| {
        list_line(&[l], "02", "deferred", "sealed").is_some()
    })?;
    // The layers the squash joined are going (`removing`) or gone: none is a frozen layer any more.
    if list
        .lines
        .iter()
        .any(|l| (l.starts_with("00 ") || l.starts_with("01 ")) && !l[3..].starts_with("removing "))
    {
        return Err(format!(
            "layer-cli: list3: the layers 00 and 01 are still frozen layers: {:?}",
            list.lines
        ));
    }

    let remove = step(&said, "remove");
    remove.needs(0, "`removed 1 layer`", |l| l == "removed 1 layer")?;
    remove.needs(0, "the note", |l| l == "the files go in the background")?;
    let list = step(&said, "list4");
    list.needs(0, "the layer of the squash", |l| {
        list_line(&[l], made, "frozen", "sealed").is_some()
    })?;
    if list
        .lines
        .iter()
        .any(|l| l.contains(" deferred ") || l.starts_with("02 "))
    {
        return Err(format!(
            "layer-cli: list4: the removed layer is still listed: {:?}",
            list.lines
        ));
    }
    for name in ["prefix", "checkone"] {
        let want = format!("layer {made}: ");
        step(&said, name).needs(0, "`layer NN: N files match`", |l| {
            l.starts_with(&want) && l.ends_with(" files match")
        })?;
    }

    step(&said, "nonroot").needs(1, "the line of the superuser", |l| {
        l == "layer: only the superuser changes the layers"
    })?;
    step(&said, "reading").needs(0, "the status of a user", |l| {
        l == "live layer: 03" || l.starts_with("live layer: ")
    })?;
    step(&said, "usage").needs(2, "the usage", |l| l == "usage: layer list [-v]")?;
    step(&said, "missing").needs(1, "NOT_FOUND", |l| {
        l.starts_with("layer: rollback: NOT_FOUND: ")
    })?;
    step(&said, "nochain").needs(1, "NOT_FOUND with the prefix", |l| {
        l.starts_with("layer: rollback: NOT_FOUND: ") && l.contains("chain id")
    })?;

    // Ctrl+C: the check that runs is cancelled and changes nothing; the freeze whose seal runs
    // keeps its layer, which the service goes on sealing.
    step(&said, "freezebigb").needs(0, "a second layer frozen", |l| {
        l.starts_with("froze layer ")
    })?;
    // A job that ended before the signal came left the line of its end: say so plainly.
    for (name, ended) in [("intcheck", " files match"), ("intfreeze", "froze layer ")] {
        let s = step(&said, name);
        let finished = s.exit == Some(0)
            && s.lines
                .iter()
                .any(|l| l.ends_with(ended) && !l.contains("not sealed yet"));
        if finished {
            return Err(format!(
                "layer-cli: {name}: the job ended before the signal came, so Ctrl+C had nothing to stop (a host this fast needs more work for the job): {:?}",
                s.lines
            ));
        }
    }
    step(&said, "freezebig").needs(0, "a layer frozen", |l| l.starts_with("froze layer "))?;
    step(&said, "intcheck").needs(
        1,
        "the check cancelled, or stopped between two layers",
        |l| {
            l == "layer: check: cancelled, nothing was changed"
                || l == "layer: check: interrupted, nothing was sent"
        },
    )?;
    let cut = step(&said, "intfreeze");
    let line = cut.needs(0, "the layer that is not sealed yet", |l| {
        l.starts_with("froze layer ") && l.contains(", not sealed yet, live layer ")
    })?;
    cut.needs(0, "the note", |l| l == "sealing goes on in the background")?;
    let interrupted = line
        .get("froze layer ".len().."froze layer ".len() + 2)
        .ok_or("intfreeze")?;
    step(&said, "listint").needs(0, "the interrupted layer sealed in the background", |l| {
        list_line(&[l], interrupted, "frozen", "sealed").is_some()
    })?;

    // A rollback sent while the seal of the layer it names runs (stafeto#838): the service takes it
    // and answers when its turn comes, so it ends with exit 0 and the layer rolled back to, and
    // the freeze that sealed ends with exit 0 as well. The seal was seen running before the
    // rollback went.
    let seen = said
        .iter()
        .find_map(|l| l.strip_prefix("seal seen after "))
        .ok_or("layer-cli: the seal of the queued freeze was not looked for")?;
    let (polls, live) = seen
        .split_once(" polls, live layer ")
        .ok_or_else(|| format!("layer-cli: the line of the seal is odd: {seen}"))?;
    if polls.parse::<u32>().map_or(true, |n| n >= 2000) {
        return Err(format!(
            "layer-cli: the seal of the queued freeze never showed in STATUS: {seen}"
        ));
    }
    step(&said, "queuedfreeze").needs(0, "the layer the freeze sealed", |l| {
        froze(l, live).is_some()
    })?;
    // The service says it took the order and kept it for its turn.
    if !lines
        .iter()
        .any(|l| l.contains("layerd: a rollback waits for its turn, "))
    {
        return Err(format!(
            "layer-cli: rollbackq: the service did not queue the rollback that came while the seal ran ({seen})"
        ));
    }
    let want = format!("rolled back to layer {live}, live layer ");
    let queued = step(&said, "rollbackq");
    queued.needs(0, "the layer the root went back to", |l| {
        l.starts_with(&want)
    })?;
    if queued.lines.iter().any(|l| l.contains("BUSY")) {
        return Err(format!(
            "layer-cli: rollbackq: the rollback met BUSY: {:?}",
            queued.lines
        ));
    }
    // A freeze with a file of the live layer open for writing is refused with the cause, and goes
    // through once the file is closed.
    step(&said, "freezewriters").needs(1, "the refusal that names the cause", |l| {
        l.starts_with("layer: freeze: WRITERS: ") && l.contains("open for writing")
    })?;
    step(&said, "freezereleased").needs(0, "a layer frozen", |l| l.starts_with("froze layer "))?;
    Ok(Phase1 {
        squashed: made.to_owned(),
    })
}

/// The checks of boot 2: the check names the file that was changed and exits with 1, and the list
/// shows the layer `damaged`.
pub fn read_phase2(lines: &[String], layer: &str) -> Result<(), String> {
    let said = said(lines);
    if !said.contains(&"phase 2 begin") || !said.contains(&"phase 2 done") {
        return Err(format!(
            "layer-cli: boot 2 did not run its script: {said:?}"
        ));
    }
    // The FREEZE sent at the start of the boot is taken and goes through with no second try.
    step(&said, "freezestart").needs(0, "a layer frozen", |l| l.starts_with("froze layer "))?;
    let want = format!("layer {layer}: /etc/cli-one differs");
    let check = step(&said, "check");
    if check.exit != Some(1) {
        return Err(format!(
            "layer-cli: check: `layer check all` exited with {:?}, 1 was due after a changed byte: {:?}",
            check.exit, check.lines
        ));
    }
    check.needs(1, "the file that differs", |l| l == want)?;
    let list = step(&said, "list");
    list.needs(0, "the layer damaged", |l| {
        list_line(&[l], layer, "frozen", "sealed").is_some() && l.contains(" damaged")
    })?;
    Ok(())
}

/// Builds what the run needs and gives the machine's pieces.
struct Rig {
    kernel: crate::Artifacts,
    firmware: efi::Firmware,
    esp: std::path::PathBuf,
    dir: std::path::PathBuf,
}

fn prepare(broken: bool) -> Result<Rig, String> {
    let name = if broken { IMAGE_BREAK } else { IMAGE };
    let tag = format!("layer-cli-{}-{}", std::process::id(), u8::from(broken));
    let dir = crate::target_dir().join(&tag);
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
    let image = crate::write_boot_image_files(
        name,
        &programs(broken),
        BOOT_PROFILE,
        &[("STAFETO_PKG_ROOTS", &roots_text)],
        extra_files()?,
    )?;
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = dir.join("efi-disk.raw");
    let artifacts = crate::Artifacts {
        boot_image: image,
        ..kernel.clone()
    };
    efi::make_disk(&loader, &artifacts, &esp)?;
    Ok(Rig {
        kernel,
        firmware,
        esp,
        dir,
    })
}

/// One boot over the volume until the script says `done`: the lines of the console and the seconds.
fn boot(
    rig: &Rig,
    volume: &std::path::Path,
    done: &str,
    tag: &str,
) -> Result<(Vec<String>, u64), String> {
    let mut cmd = efi::command(
        &efi::EFI_2G,
        &rig.firmware,
        &rig.esp,
        true,
        &format!(
            "{}-{tag}",
            rig.dir
                .file_name()
                .map_or("layer-cli".into(), |n| n.to_string_lossy().into_owned())
        ),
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
    let ended = run.expect_line(done, |l| l.contains(done), WITHIN);
    let output = run.stop();
    crate::symbolize::backtrace(&output.lines, &rig.kernel.elf);
    ended?;
    Ok((output.lines, began.elapsed().as_secs()))
}

/// Both boots; the checks of boot 2 are the result, so a break can look at its failure.
fn run(broken: bool) -> Result<(u64, u64, String, Result<(), String>), String> {
    let rig = prepare(broken)?;
    let volume = rig.dir.join("data-volume.raw");
    crate::data_image::make_layer_blank_volume(&volume, VOLUME_BYTES)?;
    let (first, first_seconds) = boot(&rig, &volume, PHASE_ONE_DONE, "one")?;
    let phase1 = read_phase1(&first)?;
    let layer = phase1.squashed;
    crate::data_image::flip_volume_byte(
        &volume,
        format!("/.layers/{layer}/etc/cli-one").as_bytes(),
        1,
    )?;
    let (second, second_seconds) = boot(&rig, &volume, PHASE_TWO_DONE, "two")?;
    let checked = read_phase2(&second, &layer);
    let _ = std::fs::remove_dir_all(&rig.dir);
    Ok((first_seconds, second_seconds, layer, checked))
}

pub fn probe() -> Result<(), String> {
    let (first, second, layer, checked) = run(false)?;
    checked?;
    println!(
        "layer-cli on {}: the commands ran over two boots in {first} s and {second} s, a byte of /etc/cli-one of layer {layer} changed between them, and the check of boot 2 named the file and exited with 1: ok",
        efi::EFI_2G.name
    );
    Ok(())
}

/// `cargo xtask layer-cli breaks`: the command that exits with 0 after a difference must fail the
/// probe on the exit code of the check of boot 2.
pub fn breaks() -> Result<(), String> {
    let (_, second, layer, checked) = run(true)?;
    match checked {
        Ok(()) => Err(format!(
            "layer-cli breaks: {BREAK_FEATURE} did not fail the probe (layer {layer})"
        )),
        Err(e) if e.contains("`layer check all` exited with Some(0)") => {
            println!(
                "layer-cli breaks: {BREAK_FEATURE} is caught by the exit code of the check of boot 2 (in {second} s)"
            );
            Ok(())
        }
        Err(e) => Err(format!(
            "layer-cli breaks: {BREAK_FEATURE} failed the probe on another check than the exit code of the check of boot 2: {e}"
        )),
    }
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => probe(),
        Some("breaks") if args.len() == 1 => breaks(),
        Some(other) => Err(format!("layer-cli [breaks]: unknown argument {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines of the script as a run of the probe on QEMU printed them (the lines of the
    /// package list under `[packages]` are left out by the script itself).
    const BOOT_ONE: &[&str] = &[
        "layer-cli: servers up after 1 s",
        "layer-cli: phase 1 begin",
        "layer-cli: status: live layer: 00",
        "layer-cli: status: names: 27 added, - changed, 3 deleted",
        "layer-cli: status: bytes: -",
        "layer-cli: status: layers: 1 of 16 held (0 frozen, 0 deferred, the live layer)",
        "layer-cli: status: job: none",
        "layer-cli: status: jobs waiting: 0",
        "layer-cli: status: flags: none",
        "layer-cli: status exit 0",
        "layer-cli: freeze1: froze layer 00, root 4dd7182d9d98dfcafdb53b474a9e8b6667cc586c7c447d3d77e4c8d8b1a2ed36, chain 4dd7182d9d98dfcafdb53b474a9e8b6667cc586c7c447d3d77e4c8d8b1a2ed36, live layer 01",
        "layer-cli: freeze1 exit 0",
        "layer-cli: list1: [packages] -",
        "layer-cli: list1: 00 frozen sealed 4dd7182d9d98 4dd7182d9d98 5447 2026-12-03 12:54:22 first",
        "layer-cli: list1: 01 live unsealed - - 0 -",
        "layer-cli: list1 exit 0",
        "layer-cli: check1: layer 00: 16 files match",
        "layer-cli: check1 exit 0",
        "layer-cli: freeze2: froze layer 01, root f5998fcbd8c88b867511da1f7b615f0f5de90845142c1a5facb6f8731c53737e, chain d704b2bde5a192489d64aa16d73d2e126819b112da6e2201fd41985ea19b104e, live layer 02",
        "layer-cli: freeze2 exit 0",
        "layer-cli: freeze3: froze layer 02, root 3bc50ebe564e154f265a64777f0cd4bd4377cbc44ad490e9fe55fa1daf24aa1c, chain e5920141fa85bc531522018f370b829c4e414efe4ce503d1ac0fed13b71137dd, live layer 03",
        "layer-cli: freeze3 exit 0",
        "layer-cli: rollback: rolled back to layer 01, live layer 04",
        "layer-cli: rollback: programs that hold directories of the root get EIO; a reboot is the clean way",
        "layer-cli: rollback exit 0",
        "layer-cli: cli-two is there",
        "layer-cli: cli-three is gone",
        "layer-cli: list2: [packages] -",
        "layer-cli: list2: 00 frozen sealed 4dd7182d9d98 4dd7182d9d98 5447 2026-12-03 12:54:22 first",
        "layer-cli: list2: 01 frozen sealed f5998fcbd8c8 d704b2bde5a1 4 2026-12-03 12:54:22 second",
        "layer-cli: list2: 02 deferred sealed 3bc50ebe564e e5920141fa85 6 2026-12-03 12:54:23 third",
        "layer-cli: list2: 04 live unsealed - - 0 2026-12-03 12:54:23",
        "layer-cli: list2 exit 0",
        "layer-cli: squash: squashed layers 00 to 01 into layer 05, root a745e42dce7b0671e98c275d8165bd1838a4cb0154fb708227781af420f8cd06, chain a745e42dce7b0671e98c275d8165bd1838a4cb0154fb708227781af420f8cd06",
        "layer-cli: squash exit 0",
        "layer-cli: list3: [packages] -",
        "layer-cli: list3: 05 frozen sealed a745e42dce7b a745e42dce7b 5451 2026-12-03 12:54:23",
        "layer-cli: list3: 00 removing sealed 4dd7182d9d98 4dd7182d9d98 5447 2026-12-03 12:54:22 first",
        "layer-cli: list3: 02 deferred sealed 3bc50ebe564e 196bc216a71a 6 2026-12-03 12:54:23 third",
        "layer-cli: list3: 04 live unsealed - - 0 2026-12-03 12:54:23",
        "layer-cli: list3 exit 0",
        "layer-cli: remove: removed 1 layer",
        "layer-cli: remove: the files go in the background",
        "layer-cli: remove exit 0",
        "layer-cli: list4: [packages] -",
        "layer-cli: list4: 05 frozen sealed a745e42dce7b a745e42dce7b 5451 2026-12-03 12:54:23",
        "layer-cli: list4: 04 live unsealed - - 0 2026-12-03 12:54:23",
        "layer-cli: list4 exit 0",
        "layer-cli: prefix: layer 05: 17 files match",
        "layer-cli: prefix exit 0",
        "layer-cli: checkone: layer 05: 17 files match",
        "layer-cli: checkone exit 0",
        "layer-cli: nonroot: layer: only the superuser changes the layers",
        "layer-cli: nonroot exit 1",
        "layer-cli: reading: live layer: 04",
        "layer-cli: reading: names: 29 added, - changed, 3 deleted",
        "layer-cli: reading: bytes: -",
        "layer-cli: reading: layers: 2 of 16 held (1 frozen, 0 deferred, the live layer)",
        "layer-cli: reading: job: none",
        "layer-cli: reading: jobs waiting: 0",
        "layer-cli: reading: flags: none",
        "layer-cli: reading exit 0",
        "layer-cli: usage: usage: layer list [-v]",
        "layer-cli: usage: a layer is its number (one or two digits) or its chain id (64 hex digits, or the first 12 or more of them)",
        "layer-cli: usage: a note is at most 63 printable ASCII bytes",
        "layer-cli: usage exit 2",
        "layer-cli: missing: layer: rollback: NOT_FOUND: no layer has that number or chain id",
        "layer-cli: missing exit 1",
        "layer-cli: nochain: layer: rollback: NOT_FOUND: no frozen layer has a chain id that begins with 0123456789ab",
        "layer-cli: nochain exit 1",
        "layer-cli: freezebig: froze layer 04, root 3f8061316225040ae6a45f3ed7600331af491be3f89abbe5cad84f3aaaeddd2d, chain 3ee4fedcbf4c0cb831ac9de6b04137af2a61a4e9bdb6c952659e8ad66a78d8c8, live layer 06",
        "layer-cli: freezebig exit 0",
        "layer-cli: freezebigb: froze layer 06, root d71f295ca44bd3a31971527ae1390fe0dd319e369977484d78a691a068b05d41, chain 2be3b7dd5f0368cfd6b0db48dcf863626a567f9c64a2e6e909b620a4a1052d33, live layer 07",
        "layer-cli: freezebigb exit 0",
        "layer-cli: intcheck: layer 05: 17 files match",
        "layer-cli: intcheck: layer: check: cancelled, nothing was changed",
        "layer-cli: intcheck exit 1",
        "layer-cli: intfreeze: froze layer 07, not sealed yet, live layer 08",
        "layer-cli: intfreeze: sealing goes on in the background",
        "layer-cli: intfreeze exit 0",
        "layer-cli: listint: [packages] -",
        "layer-cli: listint: 05 frozen sealed a745e42dce7b a745e42dce7b 5451 2026-12-03 12:54:23",
        "layer-cli: listint: 04 frozen sealed 3f8061316225 3ee4fedcbf4c 8388608 2026-12-03 12:54:28 big",
        "layer-cli: listint: 06 frozen sealed d71f295ca44b 2be3b7dd5f03 8388608 2026-12-03 12:54:32 bigb",
        "layer-cli: listint: 07 frozen sealed ec0d020f966e 4261c3b4d48f 16777216 2026-12-03 12:54:40 big2",
        "layer-cli: listint: 08 live unsealed - - 0 -",
        "layer-cli: listint exit 0",
        "layer-cli: seal seen after 3 polls, live layer 08",
        "layerd: a rollback waits for its turn, 1 in the queue",
        "layer-cli: rollbackq: rolled back to layer 08, live layer 10",
        "layer-cli: rollbackq: programs that hold directories of the root get EIO; a reboot is the clean way",
        "layer-cli: rollbackq exit 0",
        "layer-cli: queuedfreeze: froze layer 08, root 5f8061316225040ae6a45f3ed7600331af491be3f89abbe5cad84f3aaaeddd2d, chain 5ee4fedcbf4c0cb831ac9de6b04137af2a61a4e9bdb6c952659e8ad66a78d8c8, live layer 09",
        "layer-cli: queuedfreeze exit 0",
        "layer-cli: freezewriters: layer: freeze: WRITERS: a file of the live layer is open for writing; close it or stop the program that holds it, then try again",
        "layer-cli: freezewriters exit 1",
        "layer-cli: freezereleased: froze layer 10, root 6f8061316225040ae6a45f3ed7600331af491be3f89abbe5cad84f3aaaeddd2d, chain 6ee4fedcbf4c0cb831ac9de6b04137af2a61a4e9bdb6c952659e8ad66a78d8c8, live layer 11",
        "layer-cli: freezereleased exit 0",
        "layer-cli: phase 1 done",
    ];

    const BOOT_TWO: &[&str] = &[
        "layer-cli: servers up after 1 s",
        "layer-cli: phase 2 begin",
        "layer-cli: freezestart: froze layer 08, root 7f8061316225040ae6a45f3ed7600331af491be3f89abbe5cad84f3aaaeddd2d, chain 7ee4fedcbf4c0cb831ac9de6b04137af2a61a4e9bdb6c952659e8ad66a78d8c8, live layer 09",
        "layer-cli: freezestart exit 0",
        "layer-cli: check: layer 05: /etc/cli-one differs",
        "layer-cli: check exit 1",
        "layer-cli: list: [packages] -",
        "layer-cli: list: 05 frozen sealed a745e42dce7b a745e42dce7b 5451 2026-12-03 12:54:23 damaged",
        "layer-cli: list: 04 frozen sealed 3f8061316225 3ee4fedcbf4c 8388608 2026-12-03 12:54:28 big",
        "layer-cli: list: 06 frozen sealed d71f295ca44b 2be3b7dd5f03 8388608 2026-12-03 12:54:32 bigb",
        "layer-cli: list: 07 frozen sealed ec0d020f966e 4261c3b4d48f 16777216 2026-12-03 12:54:40 big2",
        "layer-cli: list: 08 live unsealed - - 0 -",
        "layer-cli: list exit 0",
        "layer-cli: phase 2 done",
    ];

    /// The console of a boot: the lines of the script among the lines of the services, and a line
    /// of a service that began before the script's line came (two writers of one UART).
    fn console(script: &[&str]) -> Vec<String> {
        let mut lines = vec!["init: layerd READY".to_owned()];
        for (n, line) in script.iter().enumerate() {
            if n % 7 == 3 {
                lines.push("nvme: serve budget overran 12 times, 3 since the last line".to_owned());
            }
            if n % 11 == 5 {
                lines.push(format!("2026/12/03 11:59:46 [notice] 1#0: {line}"));
            } else {
                lines.push((*line).to_owned());
            }
        }
        lines
    }

    fn changed(script: &[&str], from: &str, to: &str) -> Vec<String> {
        let mut found = false;
        let lines = console(script)
            .into_iter()
            .map(|l| {
                if !found && l.contains(from) {
                    found = true;
                    l.replacen(from, to, 1)
                } else {
                    l
                }
            })
            .collect();
        assert!(found, "no line ends with {from:?}");
        lines
    }

    #[test]
    fn the_console_of_a_good_run_passes_both_boots() {
        let one = read_phase1(&console(BOOT_ONE)).unwrap();
        assert_eq!(one.squashed, "05");
        read_phase2(&console(BOOT_TWO), &one.squashed).unwrap();
    }

    /// Each step of boot 1 fails the probe when its exit code is not the one due.
    #[test]
    fn a_wrong_exit_code_fails_the_step_it_belongs_to() {
        for (step, due) in [
            ("status", 0),
            ("freeze1", 0),
            ("list1", 0),
            ("check1", 0),
            ("freeze2", 0),
            ("freeze3", 0),
            ("rollback", 0),
            ("list2", 0),
            ("squash", 0),
            ("list3", 0),
            ("remove", 0),
            ("list4", 0),
            ("prefix", 0),
            ("checkone", 0),
            ("nonroot", 1),
            ("reading", 0),
            ("usage", 2),
            ("missing", 1),
            ("nochain", 1),
            ("freezebig", 0),
            ("freezebigb", 0),
            ("intcheck", 1),
            ("intfreeze", 0),
            ("listint", 0),
            ("rollbackq", 0),
            ("queuedfreeze", 0),
            ("freezewriters", 1),
            ("freezereleased", 0),
        ] {
            let was = format!("{step} exit {due}");
            let line = format!("{step} exit {}", due + 5);
            let lines = changed(BOOT_ONE, &was, &line);
            let error = read_phase1(&lines).unwrap_err();
            assert!(
                error.contains(&format!("layer-cli: {step}: ")),
                "{step}: {error}"
            );
        }
    }

    #[test]
    fn a_line_that_is_not_the_one_due_fails_the_step() {
        // A command that is refused as the superuser's when it is run by the superuser.
        let lines = changed(
            BOOT_ONE,
            "layer: only the superuser changes the layers",
            "layer: no",
        );
        assert!(read_phase1(&lines).unwrap_err().contains("nonroot"));
        // A squash that leaves the layers it joined frozen.
        let lines = changed(BOOT_ONE, "00 removing sealed", "00 frozen sealed");
        assert!(read_phase1(&lines).unwrap_err().contains("list3"));
        // The root of the first layer is told with another chain id.
        let wrong = console(BOOT_ONE)
            .into_iter()
            .map(|l| {
                if l.starts_with("layer-cli: freeze1: ") {
                    l.replace(", chain ", ", chain 0")
                } else {
                    l
                }
            })
            .collect::<Vec<_>>();
        assert!(read_phase1(&wrong).unwrap_err().contains("freeze1"));
        // A boot whose script did not run to its end.
        let cut: Vec<String> = console(BOOT_ONE).into_iter().take(20).collect();
        assert!(
            read_phase1(&cut)
                .unwrap_err()
                .contains("did not run its script")
        );
    }

    /// A job that ended before the signal is said plainly.
    #[test]
    fn a_job_that_ended_before_the_signal_is_named() {
        let lines = changed(
            BOOT_ONE,
            "layer: check: cancelled, nothing was changed",
            "layer 04: 1 files match",
        );
        let lines: Vec<String> = lines
            .into_iter()
            .map(|l| l.replace("intcheck exit 1", "intcheck exit 0"))
            .collect();
        let error = read_phase1(&lines).unwrap_err();
        assert!(error.contains("ended before the signal came"), "{error}");
    }

    /// A rollback that met BUSY, a refusal that does not name the cause, and a seal that never
    /// showed in STATUS fail the probe.
    #[test]
    fn the_queued_rollback_and_the_named_refusal_are_checked() {
        let lines = changed(
            BOOT_ONE,
            "rolled back to layer 08, live",
            "BUSY: rolled back to layer 08, live",
        );
        assert!(read_phase1(&lines).unwrap_err().contains("rollbackq"));
        let lines = changed(
            BOOT_ONE,
            "WRITERS: a file of the live layer is open for writing",
            "BUSY: the layer service is busy",
        );
        assert!(read_phase1(&lines).unwrap_err().contains("freezewriters"));
        let lines = changed(
            BOOT_ONE,
            "seal seen after 3 polls",
            "seal seen after 2000 polls",
        );
        assert!(read_phase1(&lines).unwrap_err().contains("never showed"));
        let unqueued: Vec<String> = console(BOOT_ONE)
            .into_iter()
            .filter(|l| !l.contains("waits for its turn"))
            .collect();
        assert!(
            read_phase1(&unqueued)
                .unwrap_err()
                .contains("did not queue")
        );
        let lines = changed(BOOT_TWO, "freezestart exit 0", "freezestart exit 1");
        assert!(
            read_phase2(&lines, "05")
                .unwrap_err()
                .contains("freezestart")
        );
    }

    #[test]
    fn the_second_boot_names_the_file_and_the_damage() {
        read_phase2(&console(BOOT_TWO), "05").unwrap();
        // The break: a difference that exits with 0.
        let lines = changed(BOOT_TWO, "check exit 1", "check exit 0");
        let error = read_phase2(&lines, "05").unwrap_err();
        assert!(
            error.contains("`layer check all` exited with Some(0)"),
            "{error}"
        );
        // A check that names another file, one that finds nothing, and a list without the flag.
        let lines = changed(BOOT_TWO, "/etc/cli-one differs", "/etc/cli-two differs");
        assert!(read_phase2(&lines, "05").is_err());
        let lines = changed(BOOT_TWO, " damaged", "");
        assert!(read_phase2(&lines, "05").unwrap_err().contains("damaged"));
        assert!(read_phase2(&console(BOOT_TWO), "06").is_err());
    }

    #[test]
    fn only_the_two_images_of_the_probe_are_its_own() {
        assert!(is_image(IMAGE) && is_image(IMAGE_BREAK));
        assert!(!is_image(crate::net_try::IMAGE));
        // The break builds the command with the fault, the probe without it.
        let command = |broken| -> Vec<&'static str> {
            programs(broken)
                .iter()
                .filter(|p| p.1 == "layer")
                .flat_map(|p| p.3.iter().copied())
                .collect()
        };
        assert_eq!(command(false), Vec::<&str>::new());
        assert_eq!(command(true), [BREAK_FEATURE]);
        // The image of the probe is the try-out's with the script and the program of the user.
        assert_eq!(crate::rootfs::twin(IMAGE), crate::net_try::IMAGE);
        assert_eq!(crate::rootfs::twin(IMAGE_BREAK), crate::net_try::IMAGE);
        let rc = include_str!("../../tools/rc/layer-cli");
        assert!(rc.contains("layer-cli: phase 1 done") && rc.contains("layer-cli: phase 2 done"));
        assert_eq!(PHASE_ONE_DONE, "layer-cli: phase 1 done");
        assert_eq!(PHASE_TWO_DONE, "layer-cli: phase 2 done");
    }
}
