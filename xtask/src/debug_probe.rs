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
//! 5. A line that goes silent, a program of five threads, and a program that
//!    calls `exec` under the debugger.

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

/// What the file of the target's loop holds. A program that stands between the
/// emptying of the file and the write leaves it empty, so the read takes it as
/// it is.
fn tick(client: &Client, key: &Path) -> Result<String, String> {
    said(client, key, "cat /tmp/tick")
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
    refusals(client, key)?;

    // Each value that is written differs from the one that was there, and is
    // read back before the old one goes in again.
    let script = head(client, key, &pid)
        + "compare-sections .text\nbt\nbreak evalcommand\ncontinue\nbt\n\
           printf \"before %lx\\n\", $pc\nstepi\nprintf \"after %lx\\n\", $pc\nnext\n\
           set language c\n\
           set $old = *(long *)$sp\nset var *(long *)$sp = 0x5afe5afe\n\
           printf \"memory %lx\\n\", *(long *)$sp\nset var *(long *)$sp = $old\n\
           printf \"restored %d\\n\", *(long *)$sp == $old\n\
           set $old = $x19\nset $x19 = 0x1234abcd\nmaintenance flush register-cache\n\
           printf \"register %lx\\n\", $x19\nset $x19 = $old\ninfo threads\ndelete\ndetach\n";
    let text = Gdb::start(gdb, &client.dir, "session", &script)?.end()?;
    in_order(
        &text,
        &[
            "matched.",
            "ash_main",
            "Breakpoint 1, ",
            " in evalcommand ()",
            "ash_main",
            "which has no line number information",
            "in evaltree",
            "memory 5afe5afe",
            "restored 1",
            "register 1234abcd",
            "Target Id",
            "detached]",
        ],
    )?;
    let pc = |word: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(word))
            .map(str::to_owned)
    };
    if pc("before ").is_none() || pc("before ") == pc("after ") {
        return Err(format!("stepi left the program where it was: {text}"));
    }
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
    // The count below sees a debugger that is there.
    let during = said(client, key, "ps -o args | grep -c '^gdbstub' || true")?;
    if during.trim() != "1" {
        return Err(format!("processes of gdbstub during a session: {during:?}"));
    }
    session.child.kill().map_err(|e| e.to_string())?;
    let _ = session.child.wait();
    std::thread::sleep(Duration::from_secs(5));
    runs(client, key, "after its debugger was killed")?;
    let left = said(client, key, "ps -o args | grep -c '^gdbstub' || true")?;
    if left.trim() != "0" {
        return Err(format!("processes of gdbstub left: {left:?}"));
    }
    println!("debug-probe: a killed debugger lets the program go");
    lost_line(client, key, &pid)?;
    said(client, key, &format!("kill {pid}"))?;
    threads(client, key, gdb)?;
    exec(client, key, gdb)?;
    Ok(())
}

/// `command` must end with a failure whose words hold `words`.
fn refused(
    client: &Client,
    key: &Path,
    what: &str,
    command: &str,
    words: &str,
) -> Result<(), String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(command);
    let out = run_for(ssh, b"", LOGIN_WITHIN)?;
    if out.code == Some(0) || !out.stderr.contains(words) {
        return Err(format!("{what}: {:?} {:?}", out.code, out.stderr));
    }
    println!("debug-probe: {what} is refused: {words}");
    Ok(())
}

/// What the process service and the kernel refuse, seen from a shell. The
/// rules that need a chosen moment or two requests of one caller have host
/// tests (`posix_process_service::debug`).
fn refusals(client: &Client, key: &Path) -> Result<(), String> {
    const NOT: &str = "not permitted";
    let start = |command: &str| -> Result<String, String> {
        let line = format!("{command} >/dev/null 2>&1 </dev/null & echo $!");
        Ok(said(client, key, &line)?.trim().to_owned())
    };
    let roots = start("doas sleep 600")?;
    refused(
        client,
        key,
        "another account's program, to an ordinary account",
        &format!("gdbstub {roots}"),
        NOT,
    )?;
    // A child in a process group of its own debugs its parent, so that the
    // line of parents alone stands against it.
    refused(
        client,
        key,
        "a program above the debugger",
        "doas debug-target above",
        NOT,
    )?;
    let by_init = said(
        client,
        key,
        "ps -o pid,args | awk '$2 == \"ash-launcher\" { print $1 }'",
    )?;
    refused(
        client,
        key,
        "a program init started",
        &format!("doas gdbstub {}", by_init.trim()),
        NOT,
    )?;

    // The programs of the shell share a budget of memory that a process takes
    // much of, so the four debuggers are fed by one `sleep`: their lines are
    // one FIFO that stays open.
    let targets: Vec<String> = (0..4)
        .map(|_| start("sleep 600"))
        .collect::<Result<_, _>>()?;
    said(client, key, "mkfifo /tmp/line")?;
    // The redirections of the FIFO come last: an open of it waits for the
    // other end, and the streams of `ssh` are let go before that.
    let feeder = said(
        client,
        key,
        "sleep 600 >/dev/null 2>&1 </dev/null 3>/tmp/line & echo $!",
    )?
    .trim()
    .to_owned();
    // A debugger whose line stays open holds its session.
    let hold = |target: &str| {
        let line = format!("doas gdbstub {target} >/dev/null 2>&1 </tmp/line & echo $!");
        said(client, key, &line)
    };
    let mut debuggers = vec![hold(&targets[0])?];
    said(client, key, "sleep 3")?;
    refused(
        client,
        key,
        "a second debugger of one program",
        &format!("doas gdbstub {}", targets[0]),
        "has a debugger already",
    )?;
    for target in &targets[1..] {
        debuggers.push(hold(target)?);
    }
    said(client, key, "sleep 5")?;
    refused(
        client,
        key,
        "a fifth session",
        &format!("doas gdbstub {}", targets[0]),
        "too many debug sessions",
    )?;
    // The end of a debugger, by any way, gives its slot back.
    let debuggers: Vec<&str> = debuggers.iter().map(|pid| pid.trim()).collect();
    said(
        client,
        key,
        &format!("doas kill -9 {}; sleep 3", debuggers.join(" ")),
    )?;
    said(
        client,
        key,
        &format!("doas gdbstub {} </dev/null", targets[0]),
    )?;
    println!("debug-probe: a killed debugger gives its slot back");
    said(
        client,
        key,
        &format!(
            "doas kill {roots} {feeder} {} 2>/dev/null; rm /tmp/line",
            targets.join(" ")
        ),
    )?;
    Ok(())
}

/// A client that stops answering, as one behind a lost network: the server
/// ends its connection, and the program the debugger stood on runs again.
fn lost_line(client: &Client, key: &Path, pid: &str) -> Result<(), String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(format!("doas gdbstub {pid}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut ssh = ssh.spawn().map_err(|e| format!("ssh: {e}"))?;
    let gone = (|| {
        std::thread::sleep(Duration::from_secs(10));
        let at_attach = tick(client, key)?;
        std::thread::sleep(Duration::from_secs(5));
        if tick(client, key)? != at_attach {
            return Err("the program runs under a session that stopped it".to_owned());
        }
        signal(&ssh, "-STOP")?;
        // The server's three questions and room for a loaded host.
        let wait = u64::from(crate::rootfs::DEBUG_KEEP_ALIVE) * 6;
        std::thread::sleep(Duration::from_secs(wait));
        runs(client, key, "after its debugger's line went silent")
    })();
    let _ = ssh.kill();
    let _ = ssh.wait();
    gone?;
    println!("debug-probe: a silent line ends the session");
    Ok(())
}

/// A program that calls `exec` under the debugger: the session ends as with a
/// program killed, and the new image runs on.
fn exec(client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
    let start = "sh -c 'sleep 40; exec sleep 100' >/dev/null 2>&1 </dev/null & echo $!";
    let pid = said(client, key, start)?.trim().to_owned();
    let script = format!(
        "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
         set sysroot /nonexistent\ntarget remote | {}\ncontinue\n",
        ssh_line(client, key, &format!("doas gdbstub {pid}"))
    );
    let text = Gdb::start(gdb, &client.dir, "exec", &script)?.end()?;
    in_order(&text, &["Program terminated with signal SIGKILL"])?;
    let now = said(
        client,
        key,
        &format!("ps -o pid,args | grep -E '^ *{pid} '"),
    )?;
    // The shell is gone and `sleep` has its PID.
    if now.split_whitespace().nth(1) != Some("sleep") {
        return Err(format!("the program after its exec: {now:?}"));
    }
    said(client, key, &format!("kill {pid}"))?;
    println!("debug-probe: an exec ends the session and the new image runs on");
    Ok(())
}

/// The program of five threads: a breakpoint that one of them hits while the
/// others run, a step that holds the others, the end of the thread that runs
/// alone, and the end of the program while the debugger stands on it.
fn threads(client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
    let start = "doas debug-target >/dev/null 2>&1 </dev/null & sleep 3; \
                 ps -o pid,args | awk '$2 == \"debug-target\" { print $1 }'";
    let pid = said(client, key, start)?.trim().to_owned();
    let program = crate::target_dir().join("aarch64-unknown-none/release/debug-target");
    let mark = client.dir.join("standing");
    let killed = client.dir.join("killed");
    let script = format!(
        "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
         file {}\ntarget remote | {}\nset language c\ninfo threads\nbreak short_step\n\
         continue\nset $b = *(long *)&B_COUNT\ncontinue\n\
         printf \"others ran %d\\n\", *(long *)&B_COUNT > $b\ndelete\n\
         set scheduler-locking step\nset $b = *(long *)&B_COUNT\nstepi\n\
         printf \"others held %d\\n\", *(long *)&B_COUNT == $b\n\
         set var *(int *)&END_SHORT = 1\nset scheduler-locking on\ncontinue\n\
         set scheduler-locking off\nthread 1\n\
         shell touch '{}'; until [ -e '{}' ]; do sleep 1; done; sleep 5\n\
         continue\n",
        program.display(),
        ssh_line(client, key, &format!("doas gdbstub {pid}")),
        mark.display(),
        killed.display(),
    );
    let mut session = Gdb::start(gdb, &client.dir, "threads", &script)?;
    let until = Instant::now() + SESSION_WITHIN;
    while !mark.exists() {
        if Instant::now() >= until || session.child.try_wait().is_ok_and(|s| s.is_some()) {
            return Err(format!("the session of the threads: {}", session.text()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    said(client, key, &format!("doas kill -9 {pid}"))?;
    std::fs::write(&killed, "").map_err(|e| e.to_string())?;
    let text = session.end()?;
    in_order(
        &text,
        &[
            "5    Thread",
            "hit Breakpoint 1, ",
            "others ran 1",
            "others held 1",
            "No unwaited-for children left",
            "terminated with signal SIGKILL",
        ],
    )?;
    println!("debug-probe: threads, a step, the last running thread and the end of the program");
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
