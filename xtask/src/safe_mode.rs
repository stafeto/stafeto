// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask safe-mode`: the safe mode of the system and the console alone (stafeto#1536) on
//! the image of the try-out (table `table-aws-qemu`), built with the short times of the ladder.
//!
//! Under edk2 the ladder is climbed through the EFI loader, one QEMU process a start, with the
//! variables of the firmware kept: the safe mode answers SSH and is kept by `/run/stay-safe`, the
//! console alone restarts by itself and the next start is a normal one. `cargo xtask safe-mode
//! console` boots the kernel by QEMU with the mode written into the boot image, the console alone is cancelled from its shell,
//! and a look at the file that never returns does not cancel the restart.

use crate::net_ssh::{Client, run_for};
use crate::{Artifacts, ImageProgram, efi, net_try, qemu};
use boot_ladder::{Mode, Start};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const BOOT_WITHIN: Duration = Duration::from_secs(300);
/// The longest wait for the restart that ends a mode, from the start of the system: the exit of
/// the console alone with the short times is 105 s.
const EXIT_WITHIN: Duration = Duration::from_secs(300);
const SSH_WITHIN: Duration = Duration::from_secs(120);

/// What the probes add to the features of init and of the power service in the lists of the
/// try-out (`aws_qemu_program_list`), which hold the features of their images already.
const SHORT: &[&str] = &["short-ladder"];
const NO_TIMER: &[&str] = &["short-ladder", "break-no-exit-timer"];
const HUNG: &[&str] = &["probe-hung-files"];
const CANCELS: &[&str] = &["probe-hung-files", "break-stay-error-cancels"];

const CANCELLED: &str = "power: /run/stay-safe is there, no restart";
const ENDS: &str = "power: the mode ends, the system restarts";

/// The programs of the image, with `init` and `power` added to the features of those two.
fn programs(init: &[&'static str], power: &[&'static str]) -> Vec<ImageProgram> {
    let mut programs = crate::aws_qemu_program_list(true, false);
    for p in &mut programs {
        let more = match p.0 {
            "init" => init,
            "power" => power,
            _ => continue,
        };
        let features: Vec<&'static str> = p.3.iter().chain(more).copied().collect();
        p.3 = features.leak();
    }
    programs
}

struct Rig {
    /// The folder of the job, locked for as long as the rig lives.
    dir: crate::row_lock::Owned,
    key: PathBuf,
}

impl Rig {
    /// `part` names the job: each empties a folder of its own.
    fn new(part: &str) -> Result<Rig, String> {
        let dir = crate::row_lock::own(&format!("safe-mode/{part}"))?;
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        // The key of the run goes first: the script of the image that writes it is made once.
        let key = crate::net_ssh::run_key()?;
        crate::relibc()?;
        crate::busybox_build()?;
        crate::nano_build()?;
        crate::net_build()?;
        crate::keys::dev_keys(&crate::root())?;
        Ok(Rig { dir, key })
    }

    /// The kernel and the boot image of `programs`, the image kept under `name`.
    fn build(&self, programs: &[ImageProgram], name: &str) -> Result<Artifacts, String> {
        let kernel = crate::probe_kernel(programs)?;
        let image = net_try::image_with_programs(programs)?;
        let kept = self.dir.join(name);
        std::fs::copy(&image, &kept).map_err(|e| format!("{}: {e}", kept.display()))?;
        Ok(Artifacts {
            boot_image: kept,
            ..kernel
        })
    }
}

/// Writes the start `count` in `mode` into the boot image, as the loader does.
fn stamp(image: &Path, count: u32, mode: Mode) -> Result<(), String> {
    let mut bytes = std::fs::read(image).map_err(|e| format!("{}: {e}", image.display()))?;
    if !boot_ladder::stamp(&mut bytes, Start { count, mode }) {
        return Err(format!("{}: no file boot-mode", image.display()));
    }
    std::fs::write(image, bytes).map_err(|e| format!("{}: {e}", image.display()))
}

/// Waits until `count` lines of the console hold `text`.
fn wait_for(run: &mut qemu::Run, text: &str, count: usize, within: Duration) -> Result<(), String> {
    let deadline = Instant::now() + within;
    loop {
        if said(run.lines(), text) >= count {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!(
                "the console did not show {text:?} {count} times within {} s; last lines: {:#?}",
                within.as_secs(),
                run.lines().iter().rev().take(30).collect::<Vec<_>>()
            ));
        }
        let _ = run.expect_line("more output", |_| false, Duration::from_millis(500));
    }
}

fn said(lines: &[String], text: &str) -> usize {
    lines.iter().filter(|l| l.contains(text)).count()
}

/// One start of the machine under edk2, with the variables of the one before (`kept`), and its
/// SSH port on the host.
fn efi_start(disk: &Path, kept: &Path, fresh: bool) -> Result<(qemu::Run, u16), String> {
    let fw = efi::firmware()?;
    let cmd = efi::command(&efi::EFI_2G, &fw, disk, true, "safe-mode")?;
    let vars = efi::vars_of(disk, "safe-mode");
    if !fresh {
        std::fs::copy(kept, &vars).map_err(|e| format!("{}: {e}", kept.display()))?;
    }
    let port = net_try::free_ports(1)?[0];
    let mut cmd = cmd;
    cmd.args(qemu::net(&[qemu::Forward {
        proto: qemu::Proto::Tcp,
        host: port,
        guest: 22,
    }]));
    let run = qemu::Run::start(cmd, qemu::Input::Null)?;
    Ok((run, port))
}

fn keep_vars(disk: &Path, kept: &Path) -> Result<(), String> {
    let vars = efi::vars_of(disk, "safe-mode");
    std::fs::copy(vars, kept)
        .map(drop)
        .map_err(|e| format!("{}: {e}", kept.display()))
}

/// A login over SSH that runs `command` as root; the server may not listen yet. Returns what the
/// server said before the login.
fn login(rig: &Rig, port: u16, name: &str, command: &str) -> Result<String, String> {
    let dir = rig.dir.join(format!("ssh-{name}"));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let client = Client { port, dir };
    let began = Instant::now();
    loop {
        let mut ssh = client.command("user", Some(&rig.key), true);
        ssh.arg(format!("doas ash -c '{command} && echo ssh-ok-$((6*7))'"));
        let answer = run_for(ssh, b"", SSH_WITHIN);
        match answer {
            Ok(end) if end.code == Some(0) && end.text().contains("ssh-ok-42") => {
                return Ok(end.stderr);
            }
            other if began.elapsed() > SSH_WITHIN => {
                return Err(format!(
                    "no login ({name}): {:?}",
                    other.map(|e| (e.code, e.text(), e.stderr))
                ));
            }
            _ => std::thread::sleep(Duration::from_secs(3)),
        }
    }
}

/// What a login shell on a terminal shows.
fn session(rig: &Rig, port: u16, name: &str) -> Result<String, String> {
    let client = Client {
        port,
        dir: rig.dir.join(format!("ssh-{name}")),
    };
    let mut ssh = client.command("user", Some(&rig.key), true);
    ssh.arg("-tt");
    Ok(run_for(ssh, b"exit\n", SSH_WITHIN)?.text())
}

/// The ladder under edk2 (see the module).
fn chain(rig: &Rig) -> Result<(), String> {
    let artifacts = rig.build(&programs(SHORT, &[]), "boot-safe-mode-efi.img")?;
    let loader = efi::build_loader(&["short-ladder"])?;
    let disk = crate::row_lock::own("efi-disk-safe-mode.raw")?;
    efi::make_disk(&loader, &artifacts, &disk)?;
    let kept = rig.dir.join("vars.fd");

    // Eight starts that do not last, then the ninth: the console alone, which restarts by
    // itself into a normal start.
    climb(&disk, &kept, 1..=8)?;
    let (mut run, port) = efi_start(&disk, &kept, false)?;
    let checked = (|| {
        wait_for(
            &mut run,
            "init: start 9 in a row: console mode",
            1,
            BOOT_WITHIN,
        )?;
        wait_for(&mut run, ENDS, 1, EXIT_WITHIN)?;
        if said(run.lines(), "net: lease ") > 0 {
            return Err("the console alone brought the network up".to_owned());
        }
        wait_for(
            &mut run,
            "efi-loader: start 1 in a row, mode normal",
            1,
            BOOT_WITHIN,
        )?;
        wait_for(&mut run, "net: lease ", 1, BOOT_WITHIN)?;
        wait_for(&mut run, "dropbear: dropbear -F", 1, BOOT_WITHIN)?;
        login(rig, port, "normal", "true")?;
        Ok(())
    })();
    run.stop();
    checked?;
    println!("safe-mode: the console alone restarts by itself, the next start is normal");

    // Again from new variables to the sixth: the safe mode.
    climb(&disk, &kept, 1..=5)?;
    let (mut run, port) = efi_start(&disk, &kept, false)?;
    let checked = (|| {
        wait_for(
            &mut run,
            "init: start 6 in a row: safe mode",
            1,
            BOOT_WITHIN,
        )?;
        wait_for(&mut run, "rc: Start 6 in a row", 1, BOOT_WITHIN)?;
        wait_for(&mut run, "net: lease ", 1, BOOT_WITHIN)?;
        wait_for(&mut run, "dropbear: dropbear -F", 1, BOOT_WITHIN)?;
        let before = login(rig, port, "safe", "true")?;
        if before.contains("Start 6 in a row") {
            return Err(format!("SSH says the mode before the login: {before:?}"));
        }
        let shown = session(rig, port, "safe")?;
        if !shown.contains("Start 6 in a row") || !shown.contains("/run/stay-safe") {
            return Err(format!("the login shell does not say the mode: {shown:?}"));
        }
        login(rig, port, "safe", "touch /run/stay-safe")?;
        wait_for(&mut run, CANCELLED, 1, EXIT_WITHIN)?;
        // `reboot` says the start and what gives a normal one, and works here (stafeto#1699).
        let said = stops_in_safe_mode(rig, port, "doas reboot")?;
        for words in ["This is start 6 in a row", "run for 10 minutes"] {
            if !said.contains(words) {
                return Err(format!("reboot in the safe mode said {said:?}"));
            }
        }
        println!("safe-mode: reboot says the start in a row and restarts the machine");
        wait_for(
            &mut run,
            "init: stopping the system (reset)",
            1,
            EXIT_WITHIN,
        )?;
        Ok(())
    })();
    let output = run.stop();
    checked?;
    for line in ["process fault", "pkgd:", "datafs", "nginx", "landing:"] {
        if said(&output.lines, line) > 0 {
            return Err(format!("the safe mode shows {line:?}"));
        }
    }
    println!("safe-mode: the sixth start is safe, the login shell says so, stay-safe keeps it");

    // `poweroff` in a safe start of its own.
    safe_start_stopped_by(
        rig,
        &disk,
        &kept,
        "doas poweroff",
        "init: stopping the system (off)",
    )?;
    println!("safe-mode: poweroff stops the machine in the safe mode");
    Ok(())
}

/// `command` of root in the safe mode, over SSH: what it printed on standard error.
fn stops_in_safe_mode(rig: &Rig, port: u16, command: &str) -> Result<String, String> {
    let client = Client {
        port,
        dir: rig.dir.join("ssh-safe"),
    };
    let mut ssh = client.command("user", Some(&rig.key), true);
    ssh.arg(command);
    Ok(run_for(ssh, b"", SSH_WITHIN)?.stderr)
}

/// Again from new variables to the sixth start, the safe mode: `command` of root stops the
/// machine with `stopped` among init's lines. A start that runs for longer than the window makes
/// the next one the first, so each command takes its own row of starts.
fn safe_start_stopped_by(
    rig: &Rig,
    disk: &Path,
    kept: &Path,
    command: &str,
    stopped: &str,
) -> Result<(), String> {
    climb(disk, kept, 1..=5)?;
    let (mut run, port) = efi_start(disk, kept, false)?;
    let checked = (|| {
        wait_for(
            &mut run,
            "init: start 6 in a row: safe mode",
            1,
            BOOT_WITHIN,
        )?;
        wait_for(&mut run, "dropbear: dropbear -F", 1, BOOT_WITHIN)?;
        login(rig, port, "safe", "true")?;
        // The session may end with the machine: the line of init below is what counts.
        let _ = stops_in_safe_mode(rig, port, command);
        wait_for(&mut run, stopped, 1, EXIT_WITHIN)
    })();
    run.stop();
    checked
}

/// The starts `counts` in a row, each stopped as soon as the loader has said its number; the
/// first of the whole row (1) begins with the variables of a new machine.
fn climb(disk: &Path, kept: &Path, counts: std::ops::RangeInclusive<u32>) -> Result<(), String> {
    for count in counts {
        let (mut run, _) = efi_start(disk, kept, count == 1)?;
        let mode = match count {
            ..=5 => "normal",
            _ => "safe",
        };
        let line = format!("efi-loader: start {count} in a row, mode {mode}");
        let checked = wait_for(&mut run, &line, 1, BOOT_WITHIN);
        run.stop();
        checked?;
        keep_vars(disk, kept)?;
    }
    Ok(())
}

/// A QEMU that boots the kernel over an image stamped as the console alone, with a pipe to its
/// shell.
fn console_alone(artifacts: &Artifacts) -> Result<qemu::Run, String> {
    stamp(&artifacts.boot_image, 9, Mode::Console)?;
    let machine = &qemu::VIRT_2G;
    let mut cmd = qemu::on_cpus(2, || {
        qemu::command(machine, &artifacts.image, Some(&artifacts.boot_image))
    });
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net_on(machine, &[]));
    qemu::Run::start(cmd, qemu::Input::Pipe)
}

/// The console alone cancelled from its shell: no restart.
fn cancelled_from_the_console(artifacts: &Artifacts) -> Result<(), String> {
    let mut run = console_alone(artifacts)?;
    let checked = (|| {
        wait_for(&mut run, "rc: Start 9 in a row", 1, BOOT_WITHIN)?;
        std::thread::sleep(Duration::from_secs(5));
        run.send("touch /run/stay-safe")?;
        wait_for(&mut run, CANCELLED, 1, EXIT_WITHIN)?;
        // Past the time of the restart.
        std::thread::sleep(Duration::from_secs(75));
        let _ = run.expect_line("more output", |_| false, Duration::from_millis(500));
        if said(run.lines(), "init: start 9 in a row") != 1 {
            return Err("the machine restarted with /run/stay-safe there".to_owned());
        }
        // The console alone has `poweroff` too.
        run.send("poweroff")?;
        wait_for(&mut run, "init: stopping the system (off)", 1, EXIT_WITHIN)?;
        Ok(())
    })();
    run.stop();
    checked
}

/// `reboot` of the console alone, typed as `command`: the restart, and `note` among the lines
/// before it where the note has a reader. Returns the lines of the run.
fn reboots_from_the_console(
    artifacts: &Artifacts,
    command: &str,
    note: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut run = console_alone(artifacts)?;
    let checked = (|| {
        wait_for(&mut run, "rc: Start 9 in a row", 1, BOOT_WITHIN)?;
        std::thread::sleep(Duration::from_secs(5));
        // The restart of the power service is off, so the one that comes is that of `reboot`.
        run.send("touch /run/stay-safe")?;
        wait_for(&mut run, CANCELLED, 1, EXIT_WITHIN)?;
        run.send(command)?;
        if let Some(note) = note {
            wait_for(&mut run, note, 1, EXIT_WITHIN)?;
        }
        wait_for(
            &mut run,
            "init: stopping the system (reset)",
            1,
            EXIT_WITHIN,
        )
    })();
    let output = run.stop();
    checked.map(|()| output.lines)
}

/// The console alone restarts although the file is there, when the look at it never returns.
/// The power service stays whole meanwhile: init says nothing of it.
fn restarts_when_the_look_fails(artifacts: &Artifacts) -> Result<(), String> {
    let mut run = console_alone(artifacts)?;
    let checked = (|| {
        wait_for(&mut run, "rc: Start 9 in a row", 1, BOOT_WITHIN)?;
        std::thread::sleep(Duration::from_secs(5));
        run.send("touch /run/stay-safe")?;
        wait_for(&mut run, ENDS, 1, EXIT_WITHIN)?;
        for line in [
            "init: power is silent",
            "init: power silent",
            "init: power missed",
            "init: power ended",
        ] {
            if said(run.lines(), line) > 0 {
                return Err(format!("the hung look shows {line:?}"));
            }
        }
        // A real reset: init starts a second time.
        wait_for(&mut run, "init: start 9 in a row", 2, BOOT_WITHIN)
    })();
    run.stop();
    checked
}

pub fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => chain(&Rig::new("ladder")?),
        Some("console") => console(),
        Some("break") => broken(),
        Some(other) => Err(format!("safe-mode: no argument {other}")),
    }
}

/// The console alone on the kernel booted by QEMU: cancelled, and not cancelled by a failure.
fn console() -> Result<(), String> {
    let rig = Rig::new("console")?;
    let short = rig.build(&programs(SHORT, &[]), "boot-safe-mode.img")?;
    cancelled_from_the_console(&short)?;
    reboots_from_the_console(&short, "reboot", Some("This is start 9 in a row"))?;
    println!("safe-mode: reboot works with the console alone and says the start");
    // The reader of the pipe is gone before `reboot` writes its note.
    reboots_from_the_console(&short, "{ sleep 2; reboot; } 2>&1 | true", None)?;
    println!("safe-mode: reboot with a note nobody reads restarts the machine");
    // The signal of a lost session comes in the second after the note: the reader of the pipe
    // sends it at the first line, to the process that the shell has put in a file.
    reboots_from_the_console(
        &short,
        "ash -c 'echo $$ >/run/rpid; exec reboot' 2>&1 | \
         { read line; kill -HUP $(cat /run/rpid) && echo sent-hup-$((6*7)); }",
        Some("sent-hup-42"),
    )?;
    println!("safe-mode: reboot goes on over a lost session");
    // A pipe that is full and not read: the note is dropped, and the stop comes. Writes of one
    // byte leave no room at all.
    reboots_from_the_console(
        &short,
        "{ dd if=/dev/zero bs=1 count=200000 >&2 & sleep 15; reboot; } 2>&1 | sleep 600",
        None,
    )?;
    println!("safe-mode: reboot with a full pipe for its note restarts the machine");
    // A note that is no regular file is not read: this one is a pipe that holds words, which
    // a reader that reads nothing keeps there.
    let lines = reboots_from_the_console(
        &short,
        "rm /run/reboot-note; mkfifo /run/reboot-note; sleep 200 </run/reboot-note & exec 3>/run/reboot-note; \
         echo from-a-fifo-$((6*7)) >&3; reboot",
        None,
    )?;
    if lines.iter().any(|l| l.contains("from-a-fifo-42")) {
        return Err("reboot read its note from a pipe".to_owned());
    }
    println!("safe-mode: reboot reads a note from a regular file alone");
    println!("safe-mode: touch /run/stay-safe at the console keeps the mode");
    let hung = rig.build(&programs(SHORT, HUNG), "boot-safe-hung.img")?;
    restarts_when_the_look_fails(&hung)?;
    println!("safe-mode: a look at the file that never returns does not cancel the restart");
    Ok(())
}

fn broken() -> Result<(), String> {
    let rig = Rig::new("break")?;
    let cancels = rig.build(&programs(SHORT, CANCELS), "boot-safe-cancels.img")?;
    match restarts_when_the_look_fails(&cancels) {
        Err(why) if why.contains(ENDS) => {
            println!("safe-mode break: break-stay-error-cancels is caught");
        }
        other => return Err(format!("safe-mode break: not caught: {other:?}")),
    }
    let timeless = rig.build(&programs(NO_TIMER, &[]), "boot-safe-timeless.img")?;
    match restarts_when_the_look_fails(&timeless) {
        Err(why) if why.contains(ENDS) => {
            println!("safe-mode break: break-no-exit-timer is caught");
            Ok(())
        }
        other => Err(format!("safe-mode break: not caught: {other:?}")),
    }
}
