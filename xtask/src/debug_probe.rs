// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask debug-probe`: the debug image in QEMU, and gdb over SSH as a
//! developer uses it. A shell loop that writes a file now and then is the
//! program under the debugger. The host needs a gdb for AArch64: the file
//! `STAFETO_GDB` names, `gdb-multiarch` or `gdb`.
//!
//! 1. An ordinary account is refused.
//! 2. gdb attaches to the loop: the code of the file with symbols is that of
//!    the program, a stack trace through the shell and the C library, a
//!    breakpoint, continue, steps, memory and registers, detach, and the loop
//!    writes on.
//! 3. Ctrl-C stops a running program.
//! 4. A gdb that is killed while the loop stands at a breakpoint: the loop
//!    writes on and no `gdbstub` is left.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::debug_image::{IMAGE, programs};
use crate::net_ssh::{Client, run_for, run_key};
use crate::qemu::{self, Forward, Proto};
use crate::{BOOT_PROFILE, BOOT_TIMEOUT, SERVICES_STARTED, build_boot_image};

/// The program under the debugger: it computes and writes `/tmp/tick`.
const TARGET: &str = "sh -c 'n=0; while :; do n=$((n+1)); \
    [ $((n%2000)) = 0 ] && echo $n >/tmp/tick; done' >/dev/null 2>&1 </dev/null & echo $!";

/// How long one session of gdb may take.
const SESSION_WITHIN: Duration = Duration::from_secs(240);
/// How long one login may take on an emulated CPU.
const LOGIN_WITHIN: Duration = Duration::from_secs(120);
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

/// The gdb of the host.
fn gdb() -> Result<PathBuf, String> {
    let named = std::env::var_os("STAFETO_GDB").map(PathBuf::from);
    let found = named
        .into_iter()
        .chain(["gdb-multiarch", "gdb"].map(PathBuf::from))
        .find(|gdb| {
            Command::new(gdb)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
    found.ok_or_else(|| "debug-probe needs a gdb: name it in STAFETO_GDB".to_owned())
}

/// The command `ssh` runs for the account `user`, as one line of a shell.
fn ssh_line(client: &Client, key: &Path, command: &str) -> String {
    let mut ssh = client.command("user", Some(key), true);
    ssh.args(["-o", "LogLevel=ERROR"]).arg(command);
    let quote =
        |word: &std::ffi::OsStr| format!("'{}'", word.to_string_lossy().replace('\'', "'\\''"));
    std::iter::once(ssh.get_program())
        .chain(ssh.get_args())
        .map(quote)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The start of every script: the files with symbols and the target, which is
/// `gdbstub` at the other end of `ssh`.
fn head(client: &Client, key: &Path, pid: &str) -> String {
    let built = crate::target_dir().join("libc-so");
    // libc.so is linked at the address it runs at.
    format!(
        "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
         file {}\nadd-symbol-file {} -o 0\ntarget remote | {}\n",
        built.join("programs/busybox-utils").display(),
        built.join("libc.so").display(),
        ssh_line(client, key, &format!("doas gdbstub {pid}"))
    )
}

/// A gdb in batch mode on `script`, its output in the file it names.
struct Gdb {
    child: Child,
    said: PathBuf,
}

impl Gdb {
    fn start(gdb: &Path, dir: &Path, name: &str, script: &str) -> Result<Self, String> {
        let file = dir.join(format!("{name}.gdb"));
        let said = dir.join(format!("{name}.log"));
        let fail = |e: std::io::Error| format!("{name}: {e}");
        std::fs::File::create(&file)
            .and_then(|mut f| f.write_all(script.as_bytes()))
            .map_err(fail)?;
        let out = std::fs::File::create(&said).map_err(fail)?;
        let child = Command::new(gdb)
            .args(["-nx", "-batch", "-x"])
            .arg(&file)
            .stdin(Stdio::null())
            .stderr(out.try_clone().map_err(fail)?)
            .stdout(out)
            .spawn()
            .map_err(fail)?;
        Ok(Gdb { child, said })
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.said).unwrap_or_default()
    }

    /// Waits until the output holds `what`.
    fn says(&mut self, what: &str) -> Result<(), String> {
        let until = Instant::now() + SESSION_WITHIN;
        while !self.text().contains(what) {
            if Instant::now() >= until || self.child.try_wait().is_ok_and(|s| s.is_some()) {
                if self.text().contains(what) {
                    break;
                }
                return Err(format!("gdb did not say {what:?}: {}", self.text()));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(())
    }

    /// Waits for the end of the script, and gives what gdb said.
    fn end(mut self) -> Result<String, String> {
        let until = Instant::now() + SESSION_WITHIN;
        loop {
            if let Some(status) = self.child.try_wait().map_err(|e| e.to_string())? {
                return match status.success() {
                    true => Ok(self.text()),
                    false => Err(format!("gdb ended with {status}: {}", self.text())),
                };
            }
            if Instant::now() >= until {
                let _ = self.child.kill();
                return Err(format!("gdb goes on: {}", self.text()));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// The lines of `said` hold each of `wanted`, in this order.
fn in_order(said: &str, wanted: &[&str]) -> Result<(), String> {
    let mut rest = said;
    for part in wanted {
        let at = rest
            .find(part)
            .ok_or_else(|| format!("gdb did not say {part:?}: {said}"))?;
        rest = &rest[at + part.len()..];
    }
    Ok(())
}

fn talk(client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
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

    let script = head(client, key, &pid)
        + "compare-sections .text\nbt\nbreak evalcommand\ncontinue\nbt\nstepi\nnext\n\
           x/2gx $sp\np/x $x0\nset var *(long *)$sp = *(long *)$sp\ninfo threads\ndelete\ndetach\n";
    let text = Gdb::start(gdb, &client.dir, "session", &script)?.end()?;
    in_order(
        &text,
        &[
            "matched.",
            "ash_main",
            "Breakpoint 1, ",
            " in evalcommand ()",
            "ash_main",
            "evaltree",
            "Target Id",
            "detached]",
        ],
    )?;
    runs(client, key, "after detach")?;
    println!("debug-probe: symbols, stack trace, breakpoint, steps, memory and detach");

    let script = head(client, key, &pid) + "continue\nbt 3\ndetach\n";
    let mut session = Gdb::start(gdb, &client.dir, "interrupt", &script)?;
    session.says("add symbol table")?;
    // The script is at `continue` once it printed the place of the attach.
    session.says(" in ")?;
    std::thread::sleep(Duration::from_secs(5));
    signal(&session.child, "-INT")?;
    let text = session.end()?;
    in_order(&text, &["SIGINT", "#0", "detached]"])?;
    println!("debug-probe: an interrupt stops the running program");

    let mark = client.dir.join("stopped");
    let script = head(client, key, &pid)
        + &format!(
            "break evalcommand\ncontinue\nshell touch '{}'; sleep 120\n",
            mark.display()
        );
    let mut session = Gdb::start(gdb, &client.dir, "killed", &script)?;
    session.says("Breakpoint 1, ")?;
    session.child.kill().map_err(|e| e.to_string())?;
    let _ = session.child.wait();
    std::thread::sleep(Duration::from_secs(5));
    runs(client, key, "after its debugger was killed")?;
    let left = said(client, key, "ps -o args | grep -c '^gdbstub' || true")?;
    if left.trim() != "0" {
        return Err(format!("processes of gdbstub left: {left:?}"));
    }
    println!("debug-probe: a killed debugger lets the program go");
    said(client, key, &format!("kill {pid}"))?;
    Ok(())
}

/// The signal of the terminal, sent with the host's `kill`.
fn signal(child: &Child, name: &str) -> Result<(), String> {
    let sent = Command::new("kill")
        .args([name, &child.id().to_string()])
        .status()
        .map_err(|e| format!("kill: {e}"))?;
    match sent.success() {
        true => Ok(()),
        false => Err(format!("kill ended with {sent}")),
    }
}

/// Keeps the guest for a session by hand: prints how to log in and waits
/// until the file `stop` appears in the probe's directory, 30 minutes at most.
fn hold(client: &Client, key: &Path) -> Result<(), String> {
    listening(client, key)?;
    println!(
        "debug-probe: holding: port {} key {} dir {}",
        client.port,
        key.display(),
        client.dir.display()
    );
    let until = Instant::now() + Duration::from_secs(30 * 60);
    while Instant::now() < until && !client.dir.join("stop").exists() {
        std::thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

pub fn command(args: &[String]) -> Result<(), String> {
    crate::local_relibc::refuse()?;
    // The gdb of the host is looked for before anything is built.
    let gdb = if args.iter().any(|a| a == "hold") {
        None
    } else {
        match gdb() {
            Ok(gdb) => Some(gdb),
            Err(e) if cfg!(target_os = "macos") && std::env::var_os("CI").is_none() => {
                println!("debug-probe: skipped, {e}");
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    };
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
        match &gdb {
            Some(gdb) => talk(&client, &key, gdb),
            None => hold(&client, &key),
        }
    })();
    let outcome = run.stop();
    if talked.is_err() {
        for line in &outcome.lines {
            println!("{line}");
        }
    }
    talked
}
