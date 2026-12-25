// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask debug-probe`: the debug image in QEMU, and `gdbstub` over SSH
//! as a debugger sees it. A shell loop that writes a file now and then is the
//! program under the debugger; the probe speaks the GDB remote protocol
//! itself, so it needs no gdb on the host.
//!
//! 1. An ordinary account is refused.
//! 2. Attach stops the loop; registers and memory are read; a breakpoint at
//!    the place the loop stands at is hit again and memory shows the
//!    program's own bytes; a step; detach, and the loop writes on.
//! 3. A debugger whose connection is killed while the loop is stopped: the
//!    loop writes on, and the next debugger may attach.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use crate::debug_image::{IMAGE, programs};
use crate::net_ssh::{Client, run_for, run_key};
use crate::qemu::{self, Forward, Proto};
use crate::{BOOT_PROFILE, BOOT_TIMEOUT, SERVICES_STARTED, build_boot_image};

/// How long one login may take on an emulated CPU.
const LOGIN_WITHIN: Duration = Duration::from_secs(120);
/// How long one reply of the stub may take.
const REPLY_WITHIN: Duration = Duration::from_secs(60);

/// The program under the debugger: it computes and writes `/tmp/tick`.
const TARGET: &str = "sh -c 'n=0; while :; do n=$((n+1)); \
    [ $((n%2000)) = 0 ] && echo $n >/tmp/tick; done' >/dev/null 2>&1 </dev/null & echo $!";

/// The debugger's side of the protocol over an `ssh` that runs `gdbstub`.
struct Stub {
    child: Child,
    line: Option<ChildStdin>,
    said: Receiver<u8>,
}

impl Stub {
    fn start(mut ssh: Command) -> Result<Self, String> {
        let mut child = ssh
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("ssh: {e}"))?;
        let line = child.stdin.take();
        let mut out = child.stdout.take().ok_or("ssh: no stdout")?;
        let (hand, said) = channel();
        std::thread::spawn(move || {
            let mut byte = [0];
            while out.read(&mut byte).is_ok_and(|n| n == 1) {
                if hand.send(byte[0]).is_err() {
                    break;
                }
            }
        });
        Ok(Stub { child, line, said })
    }

    fn byte(&self, until: Instant, ask: &str) -> Result<u8, String> {
        self.said
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .map_err(|_| format!("no reply to {ask:?}"))
    }

    /// Sends the packet `ask` and gives the body of the reply.
    fn ask(&mut self, ask: &str) -> Result<String, String> {
        let sum: u8 = ask.bytes().fold(0, u8::wrapping_add);
        let line = self.line.as_mut().ok_or("the line is closed")?;
        write!(line, "${ask}#{sum:02x}")
            .and_then(|()| line.flush())
            .map_err(|e| format!("{ask:?}: {e}"))?;
        let until = Instant::now() + REPLY_WITHIN;
        while self.byte(until, ask)? != b'$' {}
        let mut body = Vec::new();
        loop {
            match self.byte(until, ask)? {
                b'#' => break,
                b => body.push(b),
            }
        }
        self.byte(until, ask)?;
        self.byte(until, ask)?;
        let line = self.line.as_mut().ok_or("the line is closed")?;
        line.write_all(b"+")
            .and_then(|()| line.flush())
            .map_err(|e| format!("{ask:?}: {e}"))?;
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    fn wanted(&mut self, ask: &str, start: &str) -> Result<String, String> {
        let reply = self.ask(ask)?;
        if !reply.starts_with(start) {
            return Err(format!("{ask:?} gave {reply:?}, wanted {start:?}"));
        }
        Ok(reply)
    }

    /// The PC of the thread the stub stands on, from the reply to `g`: it
    /// follows x0 to x30 and SP.
    fn pc(&mut self) -> Result<u64, String> {
        let registers = self.ask("g")?;
        let hex = registers
            .get(512..528)
            .ok_or_else(|| format!("g gave {registers:?}"))?;
        u64::from_str_radix(hex, 16)
            .map(u64::swap_bytes)
            .map_err(|e| format!("the PC {hex:?}: {e}"))
    }

    /// Ends the input and waits for the end of the session.
    fn end(mut self) -> Result<(), String> {
        self.line = None;
        let until = Instant::now() + LOGIN_WITHIN;
        while Instant::now() < until {
            if let Some(status) = self.child.try_wait().map_err(|e| e.to_string())? {
                return match status.code() {
                    Some(0) => Ok(()),
                    code => Err(format!("gdbstub ended with {code:?}")),
                };
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        Err("gdbstub goes on after the end of its input".to_owned())
    }
}

/// What a command of the ordinary account says.
fn said(client: &Client, key: &Path, command: &str) -> Result<String, String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(command);
    let ended = run_for(ssh, b"", LOGIN_WITHIN)?;
    if ended.code != Some(0) {
        return Err(format!(
            "{command:?} ended with {:?}: {}",
            ended.code, ended.stderr
        ));
    }
    Ok(ended.text())
}

/// The loop writes on.
fn runs(client: &Client, key: &Path, when: &str) -> Result<(), String> {
    // The loop's write empties the file for a moment: read until it holds a number.
    let text = said(
        client,
        key,
        "r() { v=; while [ -z \"$v\" ]; do v=$(cat /tmp/tick); done; echo $v; }; r; sleep 10; r",
    )?;
    let ticks: Vec<&str> = text.split_whitespace().collect();
    match ticks[..] {
        [before, after] if before != after => Ok(()),
        _ => Err(format!("the program does not run {when}: {text:?}")),
    }
}

fn attach(client: &Client, key: &Path, pid: &str) -> Result<Stub, String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(format!("doas gdbstub {pid}"));
    let mut stub = Stub::start(ssh)?;
    stub.wanted("?", "T")?;
    Ok(stub)
}

/// Waits for the server to take a login: the line of its host key comes
/// before it listens.
fn listening(client: &Client, key: &Path) -> Result<(), String> {
    let until = Instant::now() + LOGIN_WITHIN;
    loop {
        match said(client, key, "true") {
            Ok(_) => return Ok(()),
            Err(e) if Instant::now() >= until => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_secs(2)),
        }
    }
}

fn talk(client: &Client, key: &Path) -> Result<(), String> {
    listening(client, key)?;
    let pid = said(client, key, TARGET)?.trim().to_owned();
    said(client, key, "sleep 10")?;
    runs(client, key, "before anything")?;

    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(format!("gdbstub {pid}"));
    let refused = run_for(ssh, b"", LOGIN_WITHIN)?;
    if refused.code == Some(0) || !refused.stderr.contains("not permitted") {
        return Err(format!(
            "an ordinary account: {:?} {:?}",
            refused.code, refused.stderr
        ));
    }
    println!("debug-probe: an ordinary account is refused");

    let mut stub = attach(client, key, &pid)?;
    stub.wanted("qSupported:swbreak+", "")?;
    let pc = stub.pc()?;
    let own = stub.ask(&format!("m{pc:x},4"))?;
    if own.len() != 8 {
        return Err(format!("memory at the PC {pc:#x}: {own:?}"));
    }
    stub.wanted(&format!("Z0,{pc:x},4"), "OK")?;
    let under = stub.ask(&format!("m{pc:x},4"))?;
    if under != own {
        return Err(format!(
            "under a breakpoint: {under:?}, the program's {own:?}"
        ));
    }
    stub.wanted("c", "T05")?;
    stub.wanted("s", "T05")?;
    stub.wanted(&format!("z0,{pc:x},4"), "OK")?;
    stub.wanted("D", "OK")?;
    stub.end()?;
    runs(client, key, "after detach")?;
    println!("debug-probe: attach, registers, memory, breakpoint, step and detach");

    let mut stub = attach(client, key, &pid)?;
    let pc = stub.pc()?;
    stub.wanted(&format!("Z0,{pc:x},4"), "OK")?;
    stub.child.kill().map_err(|e| e.to_string())?;
    let _ = stub.child.wait();
    runs(client, key, "after its debugger was killed")?;
    let mut again = attach(client, key, &pid)?;
    again.wanted("D", "OK")?;
    again.end()?;
    println!("debug-probe: a killed debugger lets the program go, and the next one attaches");
    said(client, key, &format!("kill {pid}"))?;
    Ok(())
}

pub fn command() -> Result<(), String> {
    crate::local_relibc::refuse()?;
    let machine = &qemu::VIRT;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    crate::relibc()?;
    let kernel = crate::probe_kernel(programs())?;
    let dir = crate::target_dir().join("debug-probe");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let key = run_key()?;
    let image = build_boot_image(IMAGE, programs(), BOOT_PROFILE)?;
    let port = crate::net_curl::free_tcp_port()?;
    let client = Client {
        port,
        dir: dir.clone(),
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
        run.expect("ssh: host key SHA256:", LOGIN_WITHIN)?;
        talk(&client, &key)
    })();
    let outcome = run.stop();
    if talked.is_err() {
        for line in &outcome.lines {
            println!("{line}");
        }
    }
    talked
}
