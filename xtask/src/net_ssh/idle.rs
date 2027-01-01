// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A connection that starts nothing (#1841, a step of `cargo xtask net-ssh`): `ssh -N`
//! authenticates and opens no session, and the server closes it 60 s later
//! (tools/dropbear/session-start.patch), while a terminal that has been quiet for as long
//! stays. `cargo xtask net-ssh start-limit-break` runs the step alone on a server built
//! without that end, which fails it.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::qemu::{Forward, Proto};
use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, build_boot_image,
    build_script, busybox_build, nano_build, probe_kernel, qemu, relibc, root, run_cmd, symbolize,
};

use super::*;

/// The server closes an unused connection no sooner than this after the client saw its login
/// (`SESSION_START_TIMEOUT` is 60 s; the server's clock counts whole seconds and starts before
/// the client hears of the login), and no later than `LATEST`.
const EARLIEST: Duration = Duration::from_secs(55);
const LATEST: Duration = Duration::from_secs(90);

/// The words of the failure of the break.
const STAYS: &str = "a connection that started nothing stays";

/// The step.
pub(super) fn row(client: &Client, key: &Path) -> Result<(), String> {
    // The terminal comes first, so that it is older than the other connection all along.
    let mut command = client.command("user", Some(key), true);
    command
        .args(["-v", "-tt"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut terminal = command.spawn().map_err(|e| format!("ssh: {e}"))?;
    // The other connection waits for this login: of two that come within a few hundredths of a
    // millisecond QEMU's user network on macOS resets one by itself, often before the guest sees
    // its SYN.
    if let Err(e) = logged_in(&mut terminal, "the terminal") {
        let _ = terminal.kill();
        let _ = terminal.wait();
        return Err(e);
    }
    let mut command = client.command("user", Some(key), true);
    command
        .args(["-v", "-N"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut unused = command.spawn().map_err(|e| format!("ssh: {e}"))?;
    let waited = ended_after_login(&mut unused);
    let _ = unused.kill();
    let _ = unused.wait();
    let quiet = waited.and_then(|waited| quiet_answers(&mut terminal).map(|()| waited));
    let _ = terminal.kill();
    let _ = terminal.wait();
    let waited = quiet?;
    println!(
        "net-ssh: the server closed a connection that started nothing {} s after its login, and a quiet terminal stayed",
        waited.as_secs()
    );
    Ok(())
}

/// Waits until `ssh -v` says that it logged in; the error holds its last words.
fn logged_in(ssh: &mut std::process::Child, name: &str) -> Result<(), String> {
    let err = ssh.stderr.take().ok_or("ssh: no stderr")?;
    let (tx, rx) = std::sync::mpsc::channel();
    // The thread reads to the end, so that the client never waits for a reader.
    std::thread::spawn(move || {
        for line in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let mut said = Vec::new();
    let until = Instant::now() + LOGIN_WITHIN;
    loop {
        match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(line) if line.contains("Authenticated to ") => return Ok(()),
            Ok(line) => said.push(line),
            Err(_) => {
                let last = &said[said.len().saturating_sub(6)..];
                return Err(format!("{name} did not log in: {last:?}"));
            }
        }
    }
}

/// How long after its login `ssh -v -N` ended.
fn ended_after_login(ssh: &mut std::process::Child) -> Result<Duration, String> {
    logged_in(ssh, "ssh -N")?;
    let began = Instant::now();
    while ssh.try_wait().map_err(|e| format!("ssh: {e}"))?.is_none() {
        if began.elapsed() > LATEST {
            return Err(format!(
                "{STAYS}: ssh -N runs {} s after its login",
                LATEST.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let waited = began.elapsed();
    if waited < EARLIEST {
        return Err(format!(
            "ssh -N ended {} s after its login, wanted {} s at least",
            waited.as_secs(),
            EARLIEST.as_secs()
        ));
    }
    Ok(waited)
}

/// The shell of the quiet terminal still runs a command.
fn quiet_answers(ssh: &mut std::process::Child) -> Result<(), String> {
    let mut input = ssh.stdin.take().ok_or("ssh: no stdin")?;
    let mut out = ssh.stdout.take().ok_or("ssh: no stdout")?;
    input
        .write_all(b"echo quiet-$((6*7))\nexit\n")
        .and_then(|()| input.flush())
        .map_err(|e| format!("the quiet terminal is gone: {e}"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut said = Vec::new();
        let _ = out.read_to_end(&mut said);
        let _ = tx.send(String::from_utf8_lossy(&said).into_owned());
    });
    let said = rx
        .recv_timeout(LOGIN_WITHIN)
        .map_err(|_| "the quiet terminal did not end".to_owned())?;
    if !said.contains("quiet-42") {
        return Err(format!("the quiet terminal ran no command: {said:?}"));
    }
    Ok(())
}

/// `cargo xtask net-ssh start-limit-break`: the boot of the probe and the step alone on a
/// server built with `build-dropbear.py --no-start-limit`.
pub(super) fn start_limit_break(machine: &'static qemu::Machine) -> Result<(), String> {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let programs = LIST.get_or_init(|| {
        let mut list = programs().to_vec();
        for program in &mut list {
            if program.1 == "dropbear" {
                program.3 = &["dynamic", "no-start-limit"];
            }
        }
        list
    });
    println!("net-ssh: host client {}", host_ssh()?);
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    relibc()?;
    run_cmd(build_script(root().join("tools/build-dropbear.py")).arg("--no-start-limit"))?;
    let kernel = probe_kernel(programs)?;
    let dir = crate::row_lock::own("net-ssh-start-limit")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let good = run_key()?;
    let image = build_boot_image(IMAGE, programs, BOOT_PROFILE)?;
    let port = crate::net_curl::free_tcp_port()?;
    let client = Client {
        port,
        dir: dir.to_path_buf(),
    };
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net_on(
        machine,
        &[Forward {
            proto: Proto::Tcp,
            host: port,
            guest: 22,
        }],
    ));
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_line("the lease", |l| l.contains("net: lease "), BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        command_line(&mut run)?;
        row(&client, &good)
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    match talked {
        Err(e) if e.starts_with(STAYS) => {
            println!("net-ssh start-limit-break: a server with no start limit is caught: {e}");
            Ok(())
        }
        Err(e) => Err(format!("net-ssh start-limit-break failed another way: {e}")),
        Ok(()) => Err("net-ssh start-limit-break: the break was not caught".to_owned()),
    }
}
