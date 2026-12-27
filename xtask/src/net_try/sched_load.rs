// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask sched-load [1|2]`: a control loop and the echo of an SSH session while a package
//! is installed and a large file is written, measured on the present order of the levels (#1569).
//!
//! The guest is the image of `net-try` with the layered root and a data volume, on EFI's machine
//! under HVF: the run measures time, so an emulated CPU says nothing. The loop is the mode `loop`
//! of the program of `sched-recipe` (tests/sched-recipe), copied into `/tmp` of the guest, so that
//! the image stays the one of `net-try`. In one boot: the loop at SCHED_FIFO 10 and 32 on a quiet
//! machine, then `PAIRS` alternated pairs of them beside the load, then the echo of one open
//! session, quiet and beside the load. With two CPUs the loop stands on CPU 1.
//!
//! The probe measures and sets no limit on time. It fails when the loop did not finish its
//! periods or the load made no round.

use std::io::{BufRead, BufReader, Write};
use std::process::Stdio;

use super::*;

/// The periods of 1 ms of one run of the loop.
const PERIODS: u32 = 10_000;
/// The pairs of runs beside the load.
const PAIRS: usize = 5;
/// The echoes of one series, and the pause between two.
const ECHOES: usize = 200;
const ECHO_PAUSE: Duration = Duration::from_millis(20);

/// One round of the load: Doom installed (the download, the hashes and the files), 8 MiB in files of 1 MiB written
/// to the root, both taken away again.
const LOAD: &str = "while [ -e /tmp/go ]; do
  if pkg install doom >/tmp/pkg.out 2>&1; then echo install >>/tmp/rounds; else echo failed >>/tmp/rounds; cat /tmp/pkg.out; fi
  mkdir -p /root/big
  n=0
  while [ $n -lt 8 ] && dd if=/dev/zero of=/root/big/$n bs=1048576 count=1 >/tmp/dd.out 2>&1; do n=$((n + 1)); done
  if [ $n -eq 8 ]; then echo write >>/tmp/rounds; sync >/tmp/sync.out 2>&1 || echo \"nosync: $? $(tail -n 1 /tmp/sync.out)\" >>/tmp/rounds; else echo \"unwritten after $n MiB: $(tail -n 2 /tmp/dd.out)\" >>/tmp/rounds; fi
  rm -rf /root/big
  pkg remove doom >/dev/null 2>&1
done
echo over >>/tmp/rounds
";

/// The program of `sched-recipe`, stripped.
fn loop_program() -> Result<Vec<u8>, String> {
    let mut cmd = crate::cargo();
    cmd.arg("build").args(BOOT_PROFILE.args());
    cmd.args([
        "--target",
        crate::PROGRAM_TARGET,
        "--package",
        "sched-recipe",
    ]);
    crate::run_cmd(&mut cmd)?;
    let built = crate::cargo_output(
        &crate::target_dir(),
        crate::PROGRAM_TARGET,
        BOOT_PROFILE,
        "sched-recipe",
    );
    let stripped = crate::target_dir().join("sched-load-loop");
    std::fs::copy(&built, &stripped).map_err(|e| format!("{}: {e}", built.display()))?;
    crate::strip_elf(&stripped, &crate::llvm_tool("llvm-objcopy")?)?;
    std::fs::read(&stripped).map_err(|e| format!("{}: {e}", stripped.display()))
}

/// Writes `bytes` to `path` of the guest through `head`, which ends at their count: the input of
/// `run_for` stays open for as long as the session lasts.
fn put(client: &Client, key: &Path, path: &str, bytes: &[u8]) -> Result<(), String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(format!(
        "head -c {} > {path} && chmod 755 {path}",
        bytes.len()
    ));
    let said = run_for(ssh, bytes, SSH_WITHIN)?;
    if said.code != Some(0) {
        return Err(format!("{path}: {:?} {}", said.code, said.stderr));
    }
    Ok(())
}

/// One run of the loop at `priority` on `cpu`: its line.
fn run_loop(
    client: &Client,
    key: &Path,
    priority: u32,
    cpu: u32,
    what: &str,
) -> Result<(), String> {
    let said = guest_ok(
        client,
        key,
        &format!("/tmp/rtloop loop {priority} {PERIODS} {cpu}"),
        SSH_WITHIN,
    )?;
    let line = said
        .lines()
        .find(|l| l.starts_with("loop: "))
        .filter(|l| l.contains(&format!(" {PERIODS} periods,")))
        .ok_or_else(|| format!("the loop at {priority} did not finish: {said:?}"))?;
    println!("sched-load: {what}: {line}");
    Ok(())
}

/// The times of `ECHOES` lines there and back through one session: the median and the 95th
/// percentile in microseconds.
fn echo(client: &Client, key: &Path) -> Result<(u128, u128), String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = ssh.spawn().map_err(|e| format!("ssh: {e}"))?;
    let mut input = child.stdin.take().ok_or("no stdin of ssh")?;
    let mut output = BufReader::new(child.stdout.take().ok_or("no stdout of ssh")?);
    let mut times = Vec::with_capacity(ECHOES);
    let mut line = String::new();
    // The first line waits for the session to open and is left out.
    for i in 0..=ECHOES {
        let began = Instant::now();
        writeln!(input, "echo {i}").map_err(|e| format!("the session ended: {e}"))?;
        line.clear();
        output
            .read_line(&mut line)
            .map_err(|e| format!("the session ended: {e}"))?;
        if line.trim() != format!("echo {i}") {
            let _ = child.kill();
            return Err(format!("the echo {i} came back as {line:?}"));
        }
        if i > 0 {
            times.push(began.elapsed().as_micros());
        }
        std::thread::sleep(ECHO_PAUSE);
    }
    drop(input);
    let _ = child.wait();
    times.sort_unstable();
    Ok((times[times.len() / 2], times[times.len() * 95 / 100]))
}

fn steps(client: &Client, key: &Path, program: &[u8], cpu: u32) -> Result<(), String> {
    let say = |command: &str| guest_ok(client, key, command, PKG_WITHIN);
    put(client, key, "/tmp/rtloop", program)?;
    put(client, key, "/tmp/load.sh", LOAD.as_bytes())?;
    println!(
        "sched-load: the loop ({} bytes) and the script are on the guest",
        program.len()
    );
    say("pkg update 2>&1")?;
    println!("sched-load: pkg update done");
    for priority in [32, 10] {
        run_loop(client, key, priority, cpu, "quiet")?;
    }
    let (median, high) = echo(client, key)?;
    println!("sched-load: echo quiet: median {median} us, 95th percentile {high} us");
    say("touch /tmp/go; (ash /tmp/load.sh </dev/null >/tmp/load.log 2>&1 &)")?;
    for pair in 1..=PAIRS {
        for priority in [32, 10] {
            run_loop(client, key, priority, cpu, &format!("load, pair {pair}"))?;
        }
    }
    let (median, high) = echo(client, key)?;
    println!("sched-load: echo beside the load: median {median} us, 95th percentile {high} us");
    let rounds = say("cat /tmp/rounds 2>/dev/null; rm -f /tmp/go")?;
    let count = |word: &str| rounds.lines().filter(|l| *l == word).count();
    println!(
        "sched-load: the load made {} installations and {} writes of 8 MiB in files of 1 MiB, {} failed",
        count("install"),
        count("write"),
        count("failed")
    );
    if let Some(line) = rounds.lines().find(|l| l.starts_with("nosync")) {
        println!("sched-load: the first failed sync: {line}");
    }
    if count("install") == 0 || count("write") == 0 {
        return Err(format!("the load made no round: {rounds:?}"));
    }
    Ok(())
}

fn run_on(cpus: u32) -> Result<(), String> {
    let dir = crate::target_dir().join(format!("sched-load-{cpus}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let good = crate::net_ssh::run_key()?;
    let program = loop_program()?;
    let kernel = probe_kernel(&crate::aws_qemu_program_list(true, false))?;
    let ca = probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    let www = dir.join("www");
    let series = crate::pkg::series();
    let repository =
        pkg_probe::make_repository(&dir.join("repository"), &["doomgeneric", "freedoom"], 2)?;
    pkg_probe::point_at(&www.join(&series).join("aarch64"), &repository)?;
    let image = build_image(true)?;
    let mirror = pkg_probe::Mirror::start(
        &www,
        MIRROR_PORT,
        &ca.join("host-a.crt"),
        &ca.join("host-a.key"),
        None,
    )?;
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = crate::target_dir().join("efi-disk-sched-load.raw");
    let artifacts = Artifacts {
        boot_image: image,
        ..kernel.clone()
    };
    efi::make_disk(&loader, &artifacts, &esp)?;
    let volume = dir.join("data-volume.raw");
    qemu::store_file(&volume, VOLUME_BYTES, true)?;
    let rig = Rig {
        firmware,
        esp,
        elf: &kernel.elf,
        good: &good,
        dir: &dir,
    };
    CORES.store(cpus, std::sync::atomic::Ordering::SeqCst);
    HVF.store(true, std::sync::atomic::Ordering::SeqCst);
    println!("sched-load: {cpus} CPUs");
    let booted = boot_with_volume(
        &rig,
        &Volume::Serial(DATA_SERIAL, &volume),
        "sched-load",
        &[],
        &|client, key| steps(client, key, &program, cpus - 1).map(|()| String::new()),
    );
    drop(mirror);
    let lines = booted?.lines;
    let _ = std::fs::write(dir.join("console.log"), lines.join("\n"));
    Ok(())
}

/// Everything a run builds, with no guest: run apart, so that a measurement holds the machine
/// only while its guest runs.
fn build() -> Result<(), String> {
    loop_program()?;
    probe_kernel(&crate::aws_qemu_program_list(true, false))?;
    pkg_probe::make_repository(
        &crate::target_dir().join("sched-load-repository"),
        &["doomgeneric", "freedoom"],
        2,
    )?;
    build_image(true)?;
    efi::build_loader(&[])?;
    Ok(())
}

/// `cargo xtask sched-load [build|1|2]`, both numbers of CPUs without an argument.
pub(crate) fn command(args: &[String]) -> Result<(), String> {
    let cpus: &[u32] = match args {
        [] => &[1, 2],
        [b] if b == "build" => &[],
        [n] if n == "1" => &[1],
        [n] if n == "2" => &[2],
        _ => return Err("usage: cargo xtask sched-load [build|1|2]".to_owned()),
    };
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    if cpus.is_empty() {
        return build();
    }
    for &n in cpus {
        run_on(n)?;
    }
    println!("sched-load: ok");
    Ok(())
}
