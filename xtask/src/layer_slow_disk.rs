// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-slow-disk [late|never|restart|limit|limit breaks|breaks|breaks restart]` (stafeto#1839): the full layered image of EC2
//! beside a data disk that takes long. Through the whole wait no service is taken for silent, the
//! machine does not reset, and the shell comes up.
//!
//! * With no argument the controller of the data disk fails after 16 s at every start
//!   (`probe-slow-fail`), with the limits the image ships: the disk service looks for the volume
//!   until init ends the search 120 s on, and everything behind the data file service waits with
//!   it. The shell comes up on the base root, and the console and the login say what is lost.
//! * `late`: the disk answers 40 s after its start (`probe-late-disk`), on a volume that an
//!   earlier boot left: the shell comes after it, on the layered root, with the stored host key.
//! * `never`: the search does not end (the failing disk and init's `break-search-unbounded`), so
//!   that any call for the volume is held for good, and the caps of the services that wait are
//!   shortened to 20 s (`probe-short-search-cap`): they go on with no volume and make no such
//!   call, and the layer service leaves its mark. The instance that gave up ends once
//!   (`probe-end-once-gave-up`), the next one keeps to the mark, the `layer` command names the
//!   late volume, and the machine stays up for 40 s more.
//! * `restart`: the data file service ends once during its start (`probe-end-once-in-start`):
//!   the services that wait connect to the new instance and use the volume.
//! * `limit`: the disk fails slowly until the machine has run 120 s and then comes up
//!   (`probe-slow-then-well`), init's search has no bound and the data file service has a limit of
//!   60 s on its start (`probe-short-start-limit`). The shell comes up, the programs that ask for
//!   `/data` get an I/O error, and once the volume is mounted `/data` works.
//! * `limit breaks`: the limit never passes (`break-datafs-no-start-limit`), and the run must say so.
//! * `breaks`: the layer service, then the host key service, makes the call that the search holds
//!   first (`break-layerd-call-first`, `break-datakey-call-first`) beside the failing disk: it is
//!   silent, and the run must say so. The instance of the layer service that follows the one which
//!   gave up makes a held call after READY (`break-layerd-stray-call`).
//! * `breaks restart`: each of the two does not connect again (`break-layerd-no-reconnect`,
//!   `break-datakey-no-reconnect`) and the boot has no volume; a wait after a served root keeps its
//!   cap (`break-layerd-cap-after-root`, a host test).

use crate::net_try::{self, DATA_SERIAL};
use crate::{ImageProgram, efi, probe_kernel, qemu};
use std::path::Path;
use std::time::{Duration, Instant};

/// The line of init that ends the search for the data volume.
const SEARCH_ENDS: &str = "broken: not found within 120 s";
/// The line of the boot script before the SSH server.
const SHELL_UP: &str = "dropbear: dropbear -F";
/// The prompt of the console's shell.
const PROMPT: &str = "/ # ";
/// The start of the line that shows the key of the SSH server.
const HOST_KEY: &str = "ssh: host key SHA256:";
/// What init says when it gives a service up for its silence, when it resets the machine and when
/// the launcher stops waiting.
const FORBIDDEN: [&str; 5] = [
    "resetting the system",
    "went silent",
    "layerd is silent and not restarted",
    "datakey is silent and not restarted",
    "not ready after",
];
/// What a boot with no volume says on the console and to a login shell (`/run/no-volume`): the
/// search ended with none, or it did not end in time.
const MISSING: (&str, &str) = (
    "no data volume",
    "There is no data volume: changes and the SSH host key do not survive a restart.",
);
const LATE: (&str, &str) = (
    "the data volume was not ready in time",
    "The data volume was not ready in time: changes and the SSH host key do not survive a restart.",
);
/// The bound of the search, the bring-up under way, the boot and the shell behind it.
const WITHIN: Duration = Duration::from_secs(240);

/// The features one program of the image gets on top of its own.
type Extra = (&'static str, &'static [&'static str]);

/// One boot of the image with `extra` features, on the data disk `data`.
struct Boot {
    run: qemu::Run,
}

impl Boot {
    fn start(dir: &Path, data: &Path, extra: &[Extra]) -> Result<Boot, String> {
        let mut programs = crate::aws_qemu_program_list(true, false);
        for &(package, features) in extra {
            let program: &mut ImageProgram = programs
                .iter_mut()
                .find(|p| p.1 == package)
                .ok_or(format!("no program {package}"))?;
            program.3 = Vec::leak([program.3, features].concat());
        }
        let mut kernel = probe_kernel(&programs)?;
        kernel.boot_image = net_try::image_with_programs(&programs)?;
        let firmware = efi::firmware()?;
        let loader = efi::build_loader(&[])?;
        let esp = dir.join("esp.raw");
        efi::make_disk(&loader, &kernel, &esp)?;
        let mut cmd = efi::command(&efi::EFI_2G, &firmware, &esp, true, "layer-slow-disk")?;
        net_try::data_drive(&mut cmd, DATA_SERIAL, data);
        cmd.args(qemu::net(&[]));
        Ok(Boot {
            run: qemu::Run::start(cmd, qemu::Input::Pipe)?,
        })
    }

    /// Waits until one of the lines holds `what`; a forbidden line ends the wait at once.
    fn wait(&mut self, what: &str, within: Duration) -> Result<(), String> {
        let began = Instant::now();
        loop {
            let lines = self.run.lines();
            clean(lines)?;
            if lines.iter().any(|l| l.contains(what)) {
                return Ok(());
            }
            if began.elapsed() > within {
                return Err(format!("no line with {what:?} in {} s", within.as_secs()));
            }
            // The read of the next line is what moves the lines on.
            let _ = self.run.expect_seen("\u{1}", Duration::from_millis(250));
        }
    }

    /// Reads the console for `time`; a forbidden line ends it at once.
    fn linger(&mut self, time: Duration) -> Result<(), String> {
        let began = Instant::now();
        while began.elapsed() < time {
            clean(self.run.lines())?;
            let _ = self.run.expect_seen("\u{1}", Duration::from_millis(250));
        }
        clean(self.run.lines())
    }

    /// The line a login shell shows first.
    fn login(&mut self) -> Result<(), String> {
        self.run.expect(PROMPT, Duration::from_secs(30))?;
        self.run.send("sh -l -c true; echo login-$((1+1))")?;
        self.run.expect_seen("login-2", Duration::from_secs(30))
    }

    fn stop(self) -> Vec<String> {
        self.run.stop().lines
    }
}

/// The first forbidden line among `lines`.
fn clean(lines: &[String]) -> Result<(), String> {
    match lines
        .iter()
        .find(|l| FORBIDDEN.iter().any(|f| l.contains(f)))
    {
        Some(line) => Err(format!("init gave a service up while it waited: {line}")),
        None => Ok(()),
    }
}

fn count(lines: &[String], what: &str) -> usize {
    lines.iter().filter(|l| l.contains(what)).count()
}

fn need(lines: &[String], what: &str, times: usize) -> Result<(), String> {
    match count(lines, what) {
        n if n == times => Ok(()),
        n => Err(format!("{n} lines with {what:?}, {times} wanted")),
    }
}

/// What a boot with no volume shows; `why` is `MISSING` or `LATE`.
fn no_volume(lines: &[String], why: (&str, &str)) -> Result<(), String> {
    let (said, note) = why;
    clean(lines)?;
    need(lines, "layerd: serve runs under its budget", 1)?;
    need(
        lines,
        &format!("layerd: {said}: the root is memory-only"),
        1,
    )?;
    need(
        lines,
        &format!("datakey: {said}: changes and the SSH host key do not survive a restart"),
        1,
    )?;
    if !lines.iter().any(|l| l == note) {
        return Err("the login said nothing about the lost changes".to_owned());
    }
    Ok(())
}

/// The failing disk and the limits that ship.
fn failing(dir: &Path, data: &Path, extra: &[Extra]) -> Result<(), String> {
    let mut all = vec![("nvme-blk", ["probe-slow-fail"].as_slice())];
    all.extend_from_slice(extra);
    let mut boot = Boot::start(dir, data, &all)?;
    let result = boot
        .wait(SEARCH_ENDS, WITHIN)
        .and_then(|()| boot.wait(SHELL_UP, Duration::from_secs(60)))
        .and_then(|()| boot.login());
    let lines = boot.stop();
    result?;
    no_volume(&lines, MISSING)?;
    need(&lines, SEARCH_ENDS, 1)?;
    need(&lines, "datakey: still looking for the data volume", 4).or_else(|e| {
        match count(&lines, "datakey: still looking for the data volume") {
            3 | 5 => Ok(()),
            _ => Err(e),
        }
    })
}

fn never(dir: &Path, data: &Path, extra: &[Extra]) -> Result<(), String> {
    let mut all = vec![
        ("nvme-blk", ["probe-slow-fail"].as_slice()),
        ("init", ["break-search-unbounded"].as_slice()),
        (
            "layerd",
            ["probe-short-search-cap", "probe-end-once-gave-up"].as_slice(),
        ),
        ("datakey", ["probe-short-search-cap"].as_slice()),
    ];
    all.extend_from_slice(extra);
    let mut boot = Boot::start(dir, data, &all)?;
    let result = boot
        .wait(SHELL_UP, WITHIN)
        .and_then(|()| boot.login())
        .and_then(|()| {
            boot.run.send("ls /run; echo listed-$((1+1))")?;
            boot.run.expect_seen("listed-2", Duration::from_secs(30))?;
            boot.linger(Duration::from_secs(40))?;
            boot.run.send("layer status; echo asked-$((1+1))")?;
            boot.run.expect_seen("asked-2", Duration::from_secs(30))?;
            boot.linger(Duration::from_secs(2))
        });
    let lines = boot.stop();
    result?;
    clean(&lines)?;
    need(
        &lines,
        "layerd: probe: this instance ends after it gave up",
        1,
    )?;
    need(
        &lines,
        "layerd: the volume was given up earlier in this boot",
        1,
    )?;
    need(
        &lines,
        "layerd: the data volume was not ready in time, no call",
        1,
    )?;
    need(
        &lines,
        "layerd: the data volume was not ready in time: the root is memory-only",
        2,
    )?;
    need(
        &lines,
        "datakey: the data volume was not ready in time: changes and the SSH host key do not survive a restart",
        1,
    )?;
    need(&lines, "layer: the data volume was not ready in time", 1)?;
    need(&lines, "building the index", 0)?;
    need(&lines, SEARCH_ENDS, 0)?;
    if !lines.iter().any(|l| l == LATE.1) {
        return Err(format!("the login showed no line {:?}", LATE.1));
    }
    if !lines
        .iter()
        .any(|l| l.contains("layerd-late-volume") && !l.starts_with("layerd:"))
    {
        return Err("the layer service left no mark in /run".to_owned());
    }
    Ok(())
}

/// The data file service ends once in its start, with the extra features `extra`.
fn restart(dir: &Path, data: &Path, extra: &[Extra]) -> Result<(), String> {
    let mut all = vec![("datafsd", ["probe-end-once-in-start"].as_slice())];
    all.extend_from_slice(extra);
    let mut boot = Boot::start(dir, data, &all)?;
    let result = boot.wait(SHELL_UP, WITHIN);
    let lines = boot.stop();
    result?;
    clean(&lines)?;
    need(&lines, "datafs: probe: this instance ends in its start", 1)?;
    need(&lines, "init: layerd ended", 0)?;
    need(&lines, "layerd: not serving", 0)?;
    need(&lines, "building the index", 1)?;
    need(&lines, "changes and the SSH host key do not survive", 0)
}

/// The line of the data file service at the limit of its start.
const PAST_LIMIT: &str = "datafs: the data volume is not mounted after 60 s";
/// The programs that ask for `/data` while the start goes on: more than the jobs one process tree
/// has (8), so that the rest wait in the queue of SESSION requests.
const ASKERS: usize = 12;

/// A disk that comes up after the limit of the data file service, with the extra features `extra`.
fn limit(dir: &Path, data: &Path, extra: &[Extra]) -> Result<(), String> {
    let mut all = vec![
        ("nvme-blk", ["probe-slow-then-well"].as_slice()),
        ("init", ["break-search-unbounded"].as_slice()),
        ("datafsd", ["probe-short-start-limit"].as_slice()),
        ("layerd", ["probe-short-search-cap"].as_slice()),
        ("datakey", ["probe-short-search-cap"].as_slice()),
    ];
    all.extend_from_slice(extra);
    let mut boot = Boot::start(dir, data, &all)?;
    let result = boot
        .wait(SHELL_UP, WITHIN)
        .and_then(|()| boot.login())
        .and_then(|()| {
            boot.run.send(&format!(
                "i=0; while [ $i -lt {ASKERS} ]; do ls /data & i=$((i+1)); done; wait; echo asked-$((1+1))"
            ))?;
            // Long enough for the mount too: with no limit the programs end only then.
            boot.run.expect_seen("asked-2", Duration::from_secs(240))?;
            boot.wait("datafs: ready after", WITHIN)?;
            boot.run
                .send("ls /data && echo kept >/data/later && cat /data/later; echo end-$((2+2))")?;
            boot.run.expect_seen("end-4", Duration::from_secs(30))
        });
    let lines = boot.stop();
    result?;
    clean(&lines)?;
    need(&lines, PAST_LIMIT, 1)?;
    // Every program was held when the limit passed: the shed answered them.
    need(
        &lines,
        &format!("datafs: {ASKERS} held requests refused"),
        1,
    )?;
    let refused = count(&lines, "I/O error");
    if refused != ASKERS {
        return Err(format!(
            "{refused} lines with \"I/O error\", {ASKERS} wanted"
        ));
    }
    if !lines.iter().any(|l| l == "kept") {
        return Err("the mounted volume did not take a file".to_owned());
    }
    for line in lines.iter().filter(|l| l.contains("held requests refused")) {
        println!("layer-slow-disk limit: {line}");
    }
    Ok(())
}

/// The key line of a boot.
fn host_key(lines: &[String]) -> Result<String, String> {
    lines
        .iter()
        .find_map(|l| l.find(HOST_KEY).map(|at| l[at..].to_owned()))
        .ok_or("no line with the host key".to_owned())
}

fn late(dir: &Path, data: &Path) -> Result<(), String> {
    let mut boot = Boot::start(dir, data, &[])?;
    let result = boot.wait(SHELL_UP, WITHIN).and_then(|()| {
        boot.run.expect(PROMPT, Duration::from_secs(30))?;
        boot.run.send("sync; echo synced-$((1+1))")?;
        boot.run.expect_seen("synced-2", Duration::from_secs(60))
    });
    let first = boot.stop();
    result?;
    clean(&first)?;
    let key = host_key(&first)?;

    let mut boot = Boot::start(dir, data, &[("nvme-blk", &["probe-late-disk"])])?;
    let result = boot.wait(SHELL_UP, WITHIN);
    let lines = boot.stop();
    result?;
    clean(&lines)?;
    let ready = lines
        .iter()
        .position(|l| l.starts_with("datafs: READY at "))
        .ok_or("the data file service said no READY")?;
    let shell = lines
        .iter()
        .position(|l| l.contains("ash-launch: ash on tty"))
        .ok_or("no shell")?;
    if shell < ready {
        return Err("the shell came before the volume".to_owned());
    }
    let ms: u64 = lines[ready]
        .split_whitespace()
        .nth(3)
        .and_then(|n| n.parse().ok())
        .ok_or("the READY line has no time")?;
    if ms < 40_000 {
        return Err(format!("the disk was not late: READY at {ms} ms"));
    }
    need(&lines, "building the index", 1)?;
    need(&lines, "changes and the SSH host key do not survive", 0)?;
    match host_key(&lines)? {
        k if k == key => Ok(()),
        k => Err(format!(
            "another host key: {k:?}, the first boot had {key:?}"
        )),
    }
}

/// Runs `job` on a directory of its own with an empty data disk.
fn with_disk(job: impl FnOnce(&Path, &Path) -> Result<(), String>) -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    crate::probe_ca::ensure(false)?;
    let tag = format!("layer-slow-disk-{}", crate::unique_id());
    let dir = crate::target_dir().join(&tag);
    std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
    let data = dir.join("data.raw");
    let result = qemu::store_file(&data, 64 << 20, true).and_then(|()| job(&dir, &data));
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn limit_breaks() -> Result<(), String> {
    let feature = "break-datafs-no-start-limit";
    let result =
        with_disk(|dir, data| limit(dir, data, &[("datafsd", &["break-datafs-no-start-limit"])]));
    let words = format!("0 lines with {PAST_LIMIT:?}, 1 wanted");
    let e = crate::caught::probe(result, feature, &words)?;
    println!("layer-slow-disk limit breaks: {feature} is caught ({e})");
    Ok(())
}

fn breaks() -> Result<(), String> {
    for (package, feature, name) in [
        ("layerd", "break-layerd-call-first", "layerd"),
        ("datakey", "break-datakey-call-first", "datakey"),
    ] {
        let features: &'static [&'static str] = Vec::leak(vec![feature]);
        let result = with_disk(|dir, data| failing(dir, data, &[(package, features)]));
        let e = crate::caught::probe(result, feature, &format!("init: {name} went silent"))?;
        println!("layer-slow-disk breaks: {feature} is caught ({e})");
    }
    let stray =
        with_disk(|dir, data| never(dir, data, &[("layerd", &["break-layerd-stray-call"])]));
    let e = crate::caught::probe(stray, "break-layerd-stray-call", "init: layerd went silent")?;
    println!("layer-slow-disk breaks: break-layerd-stray-call is caught ({e})");
    Ok(())
}

fn breaks_restart() -> Result<(), String> {
    for (package, feature, words) in [
        (
            "layerd",
            "break-layerd-no-reconnect",
            "lines with \"init: layerd ended\"",
        ),
        (
            "datakey",
            "break-datakey-no-reconnect",
            "lines with \"changes and the SSH host key do not survive\"",
        ),
    ] {
        let features: &'static [&'static str] = Vec::leak(vec![feature]);
        let result = with_disk(|dir, data| restart(dir, data, &[(package, features)]));
        let e = crate::caught::probe(result, feature, words)?;
        println!("layer-slow-disk breaks: {feature} is caught ({e})");
    }
    crate::caught::host_break(
        &[
            "-p",
            "layerd",
            "--lib",
            "--features",
            "break-layerd-cap-after-root",
        ],
        "gaveup::tests::a_boot_that_lived_on_the_layers_waits_with_no_cap",
        "assertion `left == right` failed",
    )?;
    println!("layer-slow-disk breaks: break-layerd-cap-after-root fails the host tests of layerd");
    Ok(())
}

pub fn command(arg: Option<&str>) -> Result<(), String> {
    let named = |e: String| format!("layer-slow-disk: {e}");
    let said = match arg {
        None => {
            with_disk(|dir, data| failing(dir, data, &[])).map_err(named)?;
            "the search ends without a volume and the shell comes up"
        }
        Some("late") => {
            with_disk(late).map_err(named)?;
            "the shell comes after a late disk, on the layered root, with the stored host key"
        }
        Some("never") => {
            with_disk(|dir, data| never(dir, data, &[])).map_err(named)?;
            "the caps end a wait for a search that does not end, with no call for the volume"
        }
        Some("restart") => {
            with_disk(|dir, data| restart(dir, data, &[])).map_err(named)?;
            "a data file service that ends in its start is waited for again"
        }
        Some("limit") => {
            with_disk(|dir, data| limit(dir, data, &[])).map_err(named)?;
            "a start past its limit refuses the requests, and the volume works once mounted"
        }
        Some("limit breaks") => return limit_breaks(),
        Some("breaks") => return breaks(),
        Some("breaks restart") => return breaks_restart(),
        Some(other) => return Err(format!("layer-slow-disk: unknown argument {other:?}")),
    };
    println!("layer-slow-disk: {said}: ok");
    Ok(())
}
