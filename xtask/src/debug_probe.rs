// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask debug-probe [refusals|session|ends|lldb|start|hold]`: the debug image in
//! QEMU, and gdb over SSH as a developer uses it. The host needs a gdb for
//! AArch64: the file `STAFETO_GDB` names, `gdb-multiarch`,
//! `aarch64-elf-gdb` or `gdb`. Every wait ends on what it waits for.
//! The three parts:
//!
//! - `refusals`: an ordinary account and the rules of who may debug whom.
//! - `session`: gdb attaches to a shell loop: the code of the file with
//!   symbols is that of the program, a stack trace through the shell and the C
//!   library, a breakpoint, continue, steps, memory and registers, detach;
//!   Ctrl-C stops the running program; a gdb that is killed leaves it running
//!   and no `gdbstub`; last, Ctrl-C stops a loop that makes no system call.
//! - `ends`, on two CPUs: a line that goes silent, a program of five threads
//!   on one CPU and on two, two debuggers at work at once, a fault of an
//!   attached program and a program that calls `exec` under the debugger.
//!   After them the case of two CPUs runs on a `gdbstub` that resumes every
//!   thread where one was asked, and has to fail.
//! - `lldb`: the session with lldb (`STAFETO_LLDB`, or `lldb`) on the program
//!   of five threads, through a local port.
//! - `start`: `gdbstub -- PROGRAM`: the program stands at its first
//!   instruction with nothing done, runs as the account `doas` was called
//!   from, writes past the protocol; what `detach`, `kill`, a killed gdb
//!   before and after the first `continue` leave of it; the programs that are
//!   refused.

use std::io::{BufRead, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use crate::debug_image::{IMAGE, PROGRAM, programs};
use crate::net_ssh::{Client, run_for, run_key};
use crate::qemu::{self, Forward, Proto};
use crate::{BOOT_PROFILE, BOOT_TIMEOUT, ImageProgram, SERVICES_STARTED, build_boot_image};

/// The program under the debugger: it computes, writes `/tmp/tick` and naps
/// for a second in a `read` of a pipe nothing writes to, so that the logins
/// beside it take no longer than on an idle guest.
pub(crate) const TARGET: &str = "sleep 100000 2>/dev/null </dev/null | sh -c 'n=0; while :; do n=$((n+1)); \
    [ $((n%200)) = 0 ] && { echo $n >/tmp/tick; read -t 1 x; }; done' >/dev/null 2>&1 & echo $!";

/// The parts of the probe, each a job of `ci` with a boot of its own.
pub const PARTS: [&str; 5] = ["refusals", "session", "ends", "lldb", "start"];

/// How long one session of gdb may take.
pub(crate) const SESSION_WITHIN: Duration = Duration::from_secs(240);
/// How long one login may take on an emulated CPU.
pub(crate) const LOGIN_WITHIN: Duration = Duration::from_secs(120);
/// What a command of the ordinary account says.
pub(crate) fn said(client: &Client, key: &Path, command: &str) -> Result<String, String> {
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

/// The loop of the target writes a new number: the program runs.
pub(crate) fn runs(client: &Client, key: &Path, when: &str) -> Result<(), String> {
    // The loop's write empties the file for a moment, and the first number
    // may still be to come.
    let text = said(
        client,
        key,
        "i=0; a=; until [ -n \"$a\" ] || [ $i = 30 ]; do a=$(cat /tmp/tick); i=$((i+1)); \
         [ -n \"$a\" ] || sleep 1; done; b=$a; while { [ -z \"$b\" ] || [ \"$b\" = \"$a\" ]; } \
         && [ $i -lt 60 ]; do sleep 1; b=$(cat /tmp/tick); i=$((i+1)); done; echo $a $b",
    )?;
    let ticks: Vec<&str> = text.split_whitespace().collect();
    match ticks[..] {
        [before, after] if before != after => Ok(()),
        _ => Err(format!("the program does not run {when}: {text:?}")),
    }
}

/// Waits until no `gdbstub` is left, a minute at most.
fn no_gdbstub(client: &Client, key: &Path) -> Result<(), String> {
    let left = said(
        client,
        key,
        "i=0; while ps -o args | grep -q '^gdbstub' && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); \
         done; ps -o args | grep -c '^gdbstub' || true",
    )?;
    match left.trim() {
        "0" => Ok(()),
        _ => Err(format!("processes of gdbstub left: {left:?}")),
    }
}

/// Waits for the server to take a login: the line of its host key comes
/// before it listens.
pub(crate) fn listening(client: &Client, key: &Path) -> Result<(), String> {
    let until = Instant::now() + LOGIN_WITHIN;
    loop {
        match said(client, key, "true") {
            Ok(_) => return Ok(()),
            Err(e) if Instant::now() >= until => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// The gdb of the host.
pub(crate) fn gdb() -> Result<PathBuf, String> {
    let named = std::env::var_os("STAFETO_GDB").map(PathBuf::from);
    let found = named
        .into_iter()
        .chain(["gdb-multiarch", "aarch64-elf-gdb", "gdb"].map(PathBuf::from))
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
pub(crate) struct Gdb {
    pub(crate) child: Child,
    said: PathBuf,
}

impl Gdb {
    pub(crate) fn start(gdb: &Path, dir: &Path, name: &str, script: &str) -> Result<Self, String> {
        let file = dir.join(format!("{name}.gdb"));
        let said = dir.join(format!("{name}.log"));
        let fail = |e: std::io::Error| format!("{name}: {e}");
        // The packets of the session, printed with a failure.
        let packets = dir.join(format!("{name}.{PACKETS}"));
        let script = format!("set remotelogfile {}\n{script}", packets.display());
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

    /// What gdb has said so far.
    pub(crate) fn text(&self) -> String {
        read_said(&self.said)
    }

    /// Waits until the output holds `what`.
    pub(crate) fn says(&mut self, what: &str) -> Result<(), String> {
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
    pub(crate) fn end(mut self) -> Result<String, String> {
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

/// The text of the log `file`. A log holds whatever bytes a debugger and a
/// program wrote, and one that cannot be read is told as such: an empty text
/// would say that the debugger said nothing.
fn read_said(file: &Path) -> String {
    match std::fs::read(file) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => format!("(the log {} cannot be read: {e})", file.display()),
    }
}

/// The end of the name of a file of packets.
const PACKETS: &str = "packets";

/// The last packets of each session of gdb whose files are in `dir`.
pub(crate) fn print_packets(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        println!("no packets: {} cannot be read", dir.display());
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|e| e == PACKETS))
        .collect();
    files.sort();
    for file in files {
        println!("the last packets of {}:", file.display());
        println!("{}", last_lines(&read_said(&file), 30));
    }
}

/// The files of one part of the probe. `ci` runs parts side by side in one
/// tree, and each empties its directory before it boots: no part's directory
/// holds another's.
fn part_dir(part: Option<&str>) -> PathBuf {
    crate::target_dir()
        .join("debug-probe")
        .join(part.unwrap_or("all"))
}

/// The lines of `said` hold each of `wanted`, in this order.
pub(crate) fn in_order(said: &str, wanted: &[&str]) -> Result<(), String> {
    let mut rest = said;
    for part in wanted {
        let at = rest
            .find(part)
            .ok_or_else(|| format!("gdb did not say {part:?}: {said}"))?;
        rest = &rest[at + part.len()..];
    }
    Ok(())
}

/// What `gdbstub` says once it has stopped the program.
pub(crate) const ATTACHED: &str = "gdbstub: attached";

/// The account and the refusals.
fn refusals_part(client: &Client, key: &Path) -> Result<(), String> {
    let pid = said(
        client,
        key,
        "sleep 600 >/dev/null 2>&1 </dev/null & echo $!",
    )?;
    let pid = pid.trim();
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
    refusals(client, key)
}

/// One whole session, an interrupt and a debugger that is killed.
fn session_part(
    run: &mut qemu::Run,
    client: &Client,
    key: &Path,
    gdb: &Path,
) -> Result<(), String> {
    let pid = said(client, key, TARGET)?.trim().to_owned();
    runs(client, key, "before anything")?;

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
            // The attach stops the shell anywhere, in the middle of a request to a service too,
            // where gdb reads no stack past the first frame. The breakpoint shows the whole one.
            "#0 ",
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
    // The script is at `continue` once it printed the place of the attach,
    // and the program runs once gdb has sent it.
    session.says(" in ")?;
    runs(client, key, "under the session")?;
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
    runs(client, key, "after its debugger was killed")?;
    no_gdbstub(client, key)?;
    println!("debug-probe: a killed debugger lets the program go");
    said(client, key, &format!("kill {pid}"))?;
    computing(run, client, key, gdb)
}

/// Ctrl-C stops a program that computes and makes no system call. The loop
/// starts on a word from gdb and says so on the console, so that it slows
/// nothing but this case, the last of its part.
fn computing(run: &mut qemu::Run, client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
    let start = "doas sh -c 'debug-target spin >/dev/console 2>&1 </dev/null & echo $!'";
    let pid = said(client, key, start)?.trim().to_owned();
    let program = crate::target_dir().join("aarch64-unknown-none/release/debug-target");
    let script = format!(
        "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
         file {}\ntarget remote | {}\nset language c\nset var *(int *)&GO = 1\ncontinue\n\
         bt\nprintf \"computed %d\\n\", *(long *)&A_COUNT > 0\ndetach\n",
        program.display(),
        ssh_line(client, key, &format!("doas gdbstub {pid}"))
    );
    let session = Gdb::start(gdb, &client.dir, "computing", &script)?;
    run.expect("debug-target: spinning", SESSION_WITHIN)?;
    signal(&session.child, "-INT")?;
    let text = session.end()?;
    in_order(&text, &["SIGINT", "spinning", "computed 1", "detached]"])?;
    said(client, key, &format!("doas kill {pid}"))?;
    println!("debug-probe: an interrupt stops a program that computes with no system call");
    Ok(())
}

/// A silent line, the threads and an `exec`: the ends of a session that no
/// command of gdb asks for.
fn ends_part(run: &mut qemu::Run, client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
    let pid = said(client, key, TARGET)?.trim().to_owned();
    runs(client, key, "before anything")?;
    lost_line(run, client, key, &pid)?;
    said(client, key, &format!("kill {pid}"))?;
    threads(client, key, gdb)?;
    spread(client, key, gdb)?;
    two_debuggers(client, key, gdb)?;
    fault(client, key, gdb)?;
    exec(client, key, gdb)
}

/// Starts `debug-target MODE` as the superuser and waits until it is ready.
fn target_in(client: &Client, key: &Path, mode: &str, name: &str) -> Result<String, String> {
    let pid = said(
        client,
        key,
        &format!("doas sh -c 'debug-target {mode} >/tmp/{name} 2>&1 </dev/null & echo $!'"),
    )?
    .trim()
    .to_owned();
    said(
        client,
        key,
        &format!(
            "i=0; until grep -q ready /tmp/{name} || [ $i = 60 ]; do sleep 1; i=$((i+1)); done; \
             grep -q ready /tmp/{name}"
        ),
    )?;
    Ok(pid)
}

/// The script of a gdb on the `debug-target` that has `pid`, then `body`.
fn target_script(client: &Client, key: &Path, pid: &str, body: &str) -> String {
    let program = crate::target_dir().join("aarch64-unknown-none/release/debug-target");
    format!(
        "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
         file {}\ntarget remote | {}\nset language c\n{body}",
        program.display(),
        ssh_line(client, key, &format!("doas gdbstub {pid}")),
    )
}

/// What the case of two CPUs says when the other thread was not held.
const NOT_HELD: &str = "a thread on the other CPU ran while one was stepped";

/// The threads of a program on two CPUs: all stand at a stop, one is stepped
/// with the other held, and both run again.
fn spread(client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
    let pid = target_in(client, key, "spread", "spread")?;
    let counts = "set $a = *(long *)&A_COUNT\nset $b = *(long *)&B_COUNT\n";
    let body = format!(
        "info threads\nprintf \"cpus %d %d\\n\", *(int *)&A_CPU, *(int *)&B_CPU\n\
         set var *(int *)&GO = 1\ntbreak lap_a\ncontinue\ntbreak lap_b\ncontinue\n\
         {counts}shell sleep 1\n\
         printf \"all held %d\\n\", *(long *)&A_COUNT == $a && *(long *)&B_COUNT == $b\n\
         set scheduler-locking on\nstepi\n{counts}tbreak lap_b\ncontinue\n\
         printf \"others held %d\\n\", *(long *)&A_COUNT == $a\n\
         printf \"one ran %d\\n\", *(long *)&B_COUNT > $b\n\
         set scheduler-locking off\nset $a = *(long *)&A_COUNT\ntbreak lap_a\ncontinue\n\
         printf \"resumed %d\\n\", *(long *)&A_COUNT > $a\ndetach\n"
    );
    let script = target_script(client, key, &pid, &body);
    let text = Gdb::start(gdb, &client.dir, "spread", &script)?.end()?;
    said(client, key, &format!("doas kill {pid}"))?;
    in_order(&text, &["5    Thread", "cpus 0 1", "all held 1"])?;
    if !text.contains("others held 1") {
        return Err(format!("{NOT_HELD}: {text}"));
    }
    in_order(
        &text,
        &["others held 1", "one ran 1", "resumed 1", "detached]"],
    )?;
    println!(
        "debug-probe: threads on two CPUs stop, one is stepped with the other held, both go on"
    );
    Ok(())
}

/// Two debuggers on two programs, both standing at once, each on its own.
fn two_debuggers(client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
    let pids = [
        target_in(client, key, "wait", "first")?,
        target_in(client, key, "wait", "second")?,
    ];
    let marks = [
        client.dir.join("stands-first"),
        client.dir.join("stands-second"),
    ];
    unused(&[&marks[0], &marks[1]])?;
    let mut sessions = Vec::new();
    for (i, pid) in pids.iter().enumerate() {
        let body = format!(
            "break short_step\ncontinue\nset var *(int *)&GO = {own}\n\
             shell touch '{}'; until [ -e '{}' ]; do sleep 1; done\ncontinue\n\
             printf \"mine %d\\n\", *(int *)&GO\ndelete\ndetach\n",
            marks[i].display(),
            marks[1 - i].display(),
            own = 11 + i,
        );
        let script = target_script(client, key, pid, &body);
        let name = ["first-debugger", "second-debugger"][i];
        let mut session = Gdb::start(gdb, &client.dir, name, &script)?;
        // One log in at a time: the server holds two of one address that
        // have not said who they are.
        stands(&mut session, &marks[i])?;
        sessions.push(session);
    }
    for (i, session) in sessions.into_iter().enumerate() {
        let text = session.end()?;
        let mine = format!("mine {}", 11 + i);
        in_order(
            &text,
            &[
                "hit Breakpoint 1, ",
                "hit Breakpoint 1, ",
                &mine,
                "detached]",
            ],
        )?;
    }
    said(client, key, &format!("doas kill {}", pids.join(" ")))?;
    println!("debug-probe: two debuggers work on two programs at once");
    Ok(())
}

/// A fault of a program the debugger joined: gdb has it, with the place, and
/// the program ends by it.
fn fault(client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
    let pid = target_in(client, key, "fault", "fault")?;
    // The second stop is the one before the end by a signal, the third
    // `continue` lets the process go.
    let body = "set var *(int *)&GO = 1\ncontinue\nbt 1\ncontinue\ncontinue\n";
    let script = target_script(client, key, &pid, body);
    let text = Gdb::start(gdb, &client.dir, "fault", &script)?.end()?;
    in_order(
        &text,
        &[
            "Program received signal SIGSEGV",
            "fault_here",
            "Program received signal SIGSEGV",
            "Program terminated with signal SIGSEGV",
        ],
    )?;
    println!("debug-probe: a fault of an attached program reaches gdb, with its place");
    Ok(())
}

/// The lldb of the host: the file `STAFETO_LLDB` names, or `lldb`.
fn lldb() -> Result<PathBuf, String> {
    let lldb = std::env::var_os("STAFETO_LLDB").map_or_else(|| "lldb".into(), PathBuf::from);
    let version = Command::new(&lldb).arg("--version").output();
    match version.is_ok_and(|o| o.status.success()) {
        true => Ok(lldb),
        false => Err("debug-probe needs an lldb: name it in STAFETO_LLDB".to_owned()),
    }
}

/// The local port lldb connects to, with `gdbstub` behind it over `ssh`: one
/// connection, taken once `gdbstub` has attached. lldb has no `target remote |`.
fn relay(client: &Client, key: &Path, words: &str) -> Result<(u16, Child), String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.args(["-o", "LogLevel=ERROR"])
        .arg(format!("doas gdbstub {words}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut ssh = ssh.spawn().map_err(|e| format!("ssh: {e}"))?;
    let mut to_stub = ssh.stdin.take().ok_or("ssh: no stdin")?;
    let mut from_stub = ssh.stdout.take().ok_or("ssh: no stdout")?;
    let errors = ssh.stderr.take().ok_or("ssh: no stderr")?;
    let mut lines = std::io::BufReader::new(errors).lines();
    if !lines.any(|line| line.is_ok_and(|line| line.contains(ATTACHED))) {
        let _ = ssh.kill();
        return Err("ssh ended before gdbstub attached".to_owned());
    }
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("a port: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    std::thread::spawn(move || {
        let Ok((mut debugger, _)) = listener.accept() else {
            return;
        };
        let Ok(mut back) = debugger.try_clone() else {
            return;
        };
        std::thread::spawn(move || {
            pass_on(&mut from_stub, &mut back);
            let _ = back.shutdown(Shutdown::Both);
        });
        // The end of the debugger's side closes the input of `gdbstub`.
        pass_on(&mut debugger, &mut to_stub);
    });
    Ok((port, ssh))
}

/// The bytes of `from` to `to` until either side ends, by `read` and `write`.
/// `std::io::copy` splices between a socket and a pipe on Linux, and a splice
/// that waits on the socket keeps the lock of the pipe: `ssh` then stands in
/// its `read` of that pipe, answers no keepalive and passes nothing on.
fn pass_on(from: &mut impl Read, to: &mut impl Write) {
    let mut bytes = [0; 4096];
    loop {
        match from.read(&mut bytes) {
            Ok(0) => break,
            Ok(n) if to.write_all(&bytes[..n]).is_ok() => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            _ => break,
        }
    }
}

/// The last `count` lines of `text`.
fn last_lines(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(count)..].join("\n")
}

/// An lldb that reads its commands from the probe, as from a person: it runs
/// the program without waiting for a stop, so that `process interrupt` can
/// be typed.
struct Lldb {
    child: Child,
    input: ChildStdin,
    said: PathBuf,
    /// The packets of the session, printed with a failure.
    packets: PathBuf,
    /// Where the output the probe has not looked at starts.
    seen: usize,
}

impl Lldb {
    fn start(lldb: &Path, dir: &Path) -> Result<Self, String> {
        let said = dir.join("lldb.log");
        let fail = |e: std::io::Error| format!("lldb: {e}");
        let out = std::fs::File::create(&said).map_err(fail)?;
        let mut child = Command::new(lldb)
            .args(["--no-lldbinit", "--no-use-colors"])
            .stdin(Stdio::piped())
            .stderr(out.try_clone().map_err(fail)?)
            .stdout(out)
            .spawn()
            .map_err(fail)?;
        let input = child.stdin.take().ok_or("lldb: no stdin")?;
        Ok(Lldb {
            child,
            input,
            said,
            packets: dir.join("lldb-packets.log"),
            seen: 0,
        })
    }

    fn command(&mut self, line: &str) -> Result<(), String> {
        writeln!(self.input, "{line}").map_err(|e| format!("lldb: {e}"))
    }

    /// Sends `line` and waits until the output that follows holds `answer`.
    fn answers(&mut self, line: &str, answer: &str) -> Result<(), String> {
        self.command(line)?;
        self.says(answer)
    }

    fn says(&mut self, what: &str) -> Result<(), String> {
        let until = Instant::now() + SESSION_WITHIN;
        loop {
            let text = read_said(&self.said);
            if let Some(at) = text.get(self.seen..).and_then(|rest| rest.find(what)) {
                self.seen += at + what.len();
                return Ok(());
            }
            if Instant::now() >= until || self.child.try_wait().is_ok_and(|s| s.is_some()) {
                let packets = read_said(&self.packets);
                return Err(format!(
                    "lldb did not say {what:?}: {text}\nits last packets:\n{}",
                    last_lines(&packets, 40)
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Lldb {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The session of gdb, with lldb: attach, a breakpoint that one of five
/// threads hits, the stack, a step by instruction and one by line, the
/// threads, registers and memory, an interrupt of the computing program and
/// detach.
fn lldb_part(run: &mut qemu::Run, client: &Client, key: &Path, lldb: &Path) -> Result<(), String> {
    let start = "doas sh -c 'debug-target all-spin >/dev/console 2>&1 </dev/null & echo $!'";
    let pid = said(client, key, start)?.trim().to_owned();
    run.expect("debug-target: ready", SESSION_WITHIN)?;
    let program = crate::target_dir().join("aarch64-unknown-none/release/debug-target");
    let (port, mut ssh) = relay(client, key, &pid)?;
    let talked = (|| {
        let mut lldb = Lldb::start(lldb, &client.dir)?;
        lldb.command(&format!(
            "log enable -f '{}' gdb-remote packets",
            lldb.packets.display()
        ))?;
        lldb.command("settings set plugin.process.gdb-remote.packet-timeout 60")?;
        lldb.answers(
            &format!("target create {}", program.display()),
            "Current executable set",
        )?;
        lldb.answers(&format!("gdb-remote 127.0.0.1:{port}"), "stopped")?;
        lldb.command("target modules load --file debug-target --slide 0")?;
        lldb.answers("thread list", "thread #5")?;
        lldb.answers("breakpoint set -n short_step", "Breakpoint 1:")?;
        lldb.answers("continue", "stop reason = breakpoint 1.1")?;
        lldb.answers("bt", "debug-target`worker_short")?;
        lldb.answers("thread step-inst", "stop reason = instruction step into")?;
        lldb.answers("thread step-over", "stop reason = step over")?;
        lldb.command("register write x15 0x1234abcd")?;
        lldb.answers("register read x15", "x15 = 0x000000001234abcd")?;
        lldb.command("memory write -s 4 &END_SHORT 0x5afe")?;
        lldb.answers("memory read -s 4 -f x -c 1 &END_SHORT", "0x00005afe")?;
        lldb.command("memory write -s 4 &END_SHORT 0")?;
        lldb.command("memory write -s 4 &GO 1")?;
        lldb.answers("breakpoint delete -f", "All breakpoints removed")?;
        lldb.answers("continue", "resuming")?;
        run.expect("debug-target: spinning", SESSION_WITHIN)?;
        lldb.answers("process interrupt", "stop reason = signal SIGINT")?;
        lldb.answers("thread list", "thread #5")?;
        lldb.answers("detach", "detached")?;
        lldb.command("quit")
    })();
    let _ = ssh.kill();
    let _ = ssh.wait();
    talked?;
    println!("debug-probe: lldb attaches, breaks, steps, reads, interrupts and detaches");
    lldb_output(client, key, lldb)?;
    Ok(())
}

/// A program started under lldb: its output comes in `O` packets, before the
/// end of the program.
fn lldb_output(client: &Client, key: &Path, lldb: &Path) -> Result<(), String> {
    let program = crate::target_dir().join("libc-so/programs/busybox-utils");
    let (port, mut ssh) = relay(client, key, "-- id")?;
    let talked = (|| {
        let mut lldb = Lldb::start(lldb, &client.dir)?;
        lldb.command("settings set plugin.process.gdb-remote.packet-timeout 60")?;
        lldb.answers(
            &format!("target create {}", program.display()),
            "Current executable set",
        )?;
        lldb.answers(&format!("gdb-remote 127.0.0.1:{port}"), "stopped")?;
        lldb.answers("continue", "uid=1000(user)")?;
        lldb.says("exited with status = 0")?;
        lldb.command("quit")
    })();
    let _ = ssh.kill();
    let _ = ssh.wait();
    talked?;
    println!("debug-probe: a program started under lldb says its output before its end");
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
    // The wait forks nothing: the guest has no memory for more processes.
    let hold = |target: &str| {
        let line = format!(
            "doas gdbstub {target} >/dev/null 2>/tmp/held.{target} </tmp/line & echo $!; \
             i=0; x=; while [ $i -lt 100000 ]; do read x </tmp/held.{target}; \
             case $x in '{ATTACHED}'*) break;; esac; i=$((i+1)); done; \
             case $x in '{ATTACHED}'*) ;; *) echo \"$x\" >&2; false;; esac"
        );
        said(client, key, &line)
    };
    let mut debuggers = vec![hold(&targets[0])?];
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
        &format!("doas kill -9 {}", debuggers.join(" ")),
    )?;
    no_gdbstub(client, key)?;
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
fn lost_line(run: &mut qemu::Run, client: &Client, key: &Path, pid: &str) -> Result<(), String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(format!("doas gdbstub {pid}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut ssh = ssh.spawn().map_err(|e| format!("ssh: {e}"))?;
    let errors = ssh.stderr.take().ok_or("ssh: no stderr")?;
    let gone = (|| {
        let mut lines = std::io::BufReader::new(errors).lines();
        if !lines.any(|line| line.is_ok_and(|line| line.contains(ATTACHED))) {
            return Err("ssh ended before gdbstub attached".to_owned());
        }
        // The loop writes each second: three without a write are a stop.
        let still = said(client, key, "cat /tmp/tick; echo .; sleep 3; cat /tmp/tick")?;
        let stood = still.split_once(".\n");
        if stood.is_none_or(|(before, after)| before != after) {
            return Err(format!(
                "the program runs under a session that stopped it: {still:?}"
            ));
        }
        signal(&ssh, "-STOP")?;
        // The server's three questions and room for a loaded host.
        let within = Duration::from_secs(u64::from(crate::rootfs::DEBUG_KEEP_ALIVE) * 12);
        run.expect_line(
            "the server's end of the silent line",
            |line| line.contains("Keepalive timeout"),
            within,
        )?;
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
    let start = "mkfifo /tmp/go; sh -c 'read x </tmp/go; exec sleep 100' \
                 >/dev/null 2>&1 </dev/null & echo $!";
    let pid = said(client, key, start)?.trim().to_owned();
    let script = format!(
        "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
         set sysroot /nonexistent\ntarget remote | {}\ncontinue\n",
        ssh_line(client, key, &format!("doas gdbstub {pid}"))
    );
    let mut session = Gdb::start(gdb, &client.dir, "exec", &script)?;
    session.says(ATTACHED)?;
    said(client, key, "echo go >/tmp/go")?;
    let text = session.end()?;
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
    let start = "doas debug-target >/tmp/ready 2>&1 </dev/null & \
                 i=0; until grep -q ready /tmp/ready || [ $i = 60 ]; do sleep 1; i=$((i+1)); done; \
                 ps -o pid,args | awk '$2 == \"debug-target\" { print $1 }'";
    let pid = said(client, key, start)?.trim().to_owned();
    let program = crate::target_dir().join("aarch64-unknown-none/release/debug-target");
    let mark = client.dir.join("standing");
    let killed = client.dir.join("killed");
    unused(&[&mark, &killed])?;
    let script = format!(
        "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
         file {}\ntarget remote | {}\nset language c\ninfo threads\nbreak short_step\n\
         continue\nset $b = *(long *)&B_COUNT\ncontinue\n\
         printf \"others ran %d\\n\", *(long *)&B_COUNT > $b\ndelete\n\
         set scheduler-locking step\nset $b = *(long *)&B_COUNT\nstepi\n\
         printf \"others held %d\\n\", *(long *)&B_COUNT == $b\n\
         set var *(int *)&END_SHORT = 1\nset scheduler-locking on\ncontinue\n\
         set scheduler-locking off\nthread 1\n\
         shell touch '{}'; until [ -e '{}' ]; do sleep 1; done\n\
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
    let gone = format!(
        "doas kill -9 {pid}; i=0; while ps -o pid | grep -qx ' *{pid}' && [ $i -lt 60 ]; do \
         sleep 1; i=$((i+1)); done"
    );
    said(client, key, &gone)?;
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

/// The script of a gdb on a program `gdbstub` starts with `words`: it
/// stands at the debugger when `body` begins.
fn start_script(client: &Client, key: &Path, words: &str, body: &str) -> String {
    let built = crate::target_dir().join("libc-so");
    format!(
        "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
         file {}\nadd-symbol-file {} -o 0\ntarget remote | {}\n{body}",
        built.join("programs/busybox-utils").display(),
        built.join("libc.so").display(),
        ssh_line(client, key, &format!("doas gdbstub -- {words}"))
    )
}

/// The address of the first instruction of the program in `file`.
fn entry_of(file: &Path) -> Result<u64, String> {
    let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let word = bytes
        .get(24..32)
        .and_then(|w| w.try_into().ok())
        .ok_or_else(|| format!("{}: no header", file.display()))?;
    Ok(u64::from_le_bytes(word))
}

/// Waits until `gdb` has made the file `mark`.
/// Refuses marks a session is about to wait for that are there already: a run
/// in the directory of an earlier one is no evidence.
fn unused(marks: &[&Path]) -> Result<(), String> {
    match marks.iter().find(|mark| mark.exists()) {
        Some(mark) => Err(format!("{} is left from an earlier run", mark.display())),
        None => Ok(()),
    }
}

fn stands(gdb: &mut Gdb, mark: &Path) -> Result<(), String> {
    let until = Instant::now() + SESSION_WITHIN;
    while !mark.exists() {
        if Instant::now() >= until || gdb.child.try_wait().is_ok_and(|s| s.is_some()) {
            return Err(format!("gdb does not stand: {}", gdb.text()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Waits, a minute at most, until `count` processes have `args`.
fn processes(client: &Client, key: &Path, args: &str, count: u32) -> Result<(), String> {
    let left = said(
        client,
        key,
        &format!(
            "i=0; while n=$(ps -o args | grep -c '^{args}$'); [ $n != {count} ] && [ $i -lt 60 ]; \
             do sleep 1; i=$((i+1)); done; echo $n"
        ),
    )?;
    match left.trim() == count.to_string() {
        true => Ok(()),
        false => Err(format!(
            "{} processes of {args:?}, not {count}",
            left.trim()
        )),
    }
}

/// `gdbstub -- PROGRAM ARGS`.
fn start_part(client: &Client, key: &Path, gdb: &Path) -> Result<(), String> {
    let entry = entry_of(&crate::target_dir().join("libc-so/programs/busybox-utils"))?;
    // The program stands at its entry with nothing done, and `detach` before
    // any `continue` lets it run.
    let mark = client.dir.join("at-entry");
    let go = client.dir.join("go-on");
    let script = start_script(
        client,
        key,
        "sh -c 'echo out; echo ran >/tmp/started'",
        &format!(
            "printf \"pc %lx\\n\", $pc\nshell touch '{}'; until [ -e '{}' ]; do sleep 1; done\n\
             detach\n",
            mark.display(),
            go.display()
        ),
    );
    let mut session = Gdb::start(gdb, &client.dir, "start-entry", &script)?;
    stands(&mut session, &mark)?;
    said(client, key, "test ! -e /tmp/started")?;
    std::fs::write(&go, "").map_err(|e| e.to_string())?;
    let text = session.end()?;
    in_order(&text, &[ATTACHED, &format!("pc {entry:x}")])?;
    said(
        client,
        key,
        "i=0; until [ -s /tmp/started ] || [ $i = 60 ]; do sleep 1; i=$((i+1)); done; \
         grep -qx ran /tmp/started",
    )?;
    println!("debug-probe: a started program stands at its entry, and detach lets it run");

    let script = start_script(client, key, "id", "continue\n");
    let text = Gdb::start(gdb, &client.dir, "start-id", &script)?.end()?;
    in_order(&text, &["uid=1000(user)", "exited normally"])?;
    if !text.contains("(wheel)") {
        return Err(format!("the groups of the account: {text}"));
    }
    println!(
        "debug-probe: a started program runs as the account of doas, its output before its end"
    );

    // Output past the pipe and past a packet, from a program that ends at
    // once: every line comes, and before the end.
    let script = start_script(
        client,
        key,
        "sh -c 'i=1; while [ $i -le 4000 ]; do echo $i; i=$((i+1)); done'",
        "continue\n",
    );
    let text = Gdb::start(gdb, &client.dir, "start-long", &script)?.end()?;
    in_order(&text, &["\n3999\n4000\n", "exited normally"])?;
    let lines = text.lines().filter(|l| l.parse::<u32>().is_ok()).count();
    if lines != 4000 {
        return Err(format!("{lines} lines of 4000: {text}"));
    }
    println!("debug-probe: long output comes whole before the end");

    // The words of a program that dies come before the signal that ends it.
    let script = start_script(
        client,
        key,
        "sh -c 'echo dying >&2; kill -ABRT $$'",
        "continue\n",
    );
    let text = Gdb::start(gdb, &client.dir, "start-abort", &script)?.end()?;
    in_order(&text, &["dying", "SIGABRT"])?;
    println!("debug-probe: the last words of a program come before its signal");

    // A debugger that goes before the first continue takes the program with
    // it.
    let mark = client.dir.join("stands-987");
    let script = start_script(
        client,
        key,
        "sleep 987",
        &format!("shell touch '{}'; sleep 600\n", mark.display()),
    );
    let mut session = Gdb::start(gdb, &client.dir, "start-cut", &script)?;
    stands(&mut session, &mark)?;
    let _ = session.child.kill();
    let _ = session.child.wait();
    no_gdbstub(client, key)?;
    processes(client, key, "sleep 987", 0)?;
    // After it the program runs on.
    let script = start_script(
        client,
        key,
        "sh -c 'echo x >/tmp/ran; sleep 5; echo on; echo x >/tmp/still'",
        "continue\n",
    );
    let mut session = Gdb::start(gdb, &client.dir, "start-on", &script)?;
    said(
        client,
        key,
        "i=0; until [ -s /tmp/ran ] || [ $i = 60 ]; do sleep 1; i=$((i+1)); done; test -s /tmp/ran",
    )?;
    let _ = session.child.kill();
    let _ = session.child.wait();
    no_gdbstub(client, key)?;
    said(
        client,
        key,
        "i=0; until [ -s /tmp/still ] || [ $i = 60 ]; do sleep 1; i=$((i+1)); done; test -s /tmp/still",
    )?;
    println!("debug-probe: a line lost before the first continue ends the program, after it not");

    // A write to the line fails before its end has been read: the reader of
    // `gdbstub`'s output goes and the input stays open. The program prints
    // on to its end.
    said(
        client,
        key,
        "rm -f /tmp/alive; (printf '$vCont;c#a8'; sleep 20) | doas gdbstub -- sh -c \
         'i=0; while [ $i -lt 8 ]; do echo $i; echo $i >/tmp/alive; sleep 1; i=$((i+1)); done' \
         2>/dev/null | head -c 20 >/dev/null; grep -qx 7 /tmp/alive",
    )?;
    no_gdbstub(client, key)?;
    println!("debug-probe: a program that prints goes on after its debugger's line breaks");

    // The idle limit is a lost line too: before the first resume the program
    // is ended, after it the program runs on, and `gdbstub` says which.
    for (name, resume, said_is) in [
        ("start-idle", "", "the program is ended"),
        ("start-idle-on", "stepi\n", "the program runs on"),
    ] {
        said(client, key, "rm -f /tmp/idle /tmp/said")?;
        // gdb stops passing on what `gdbstub` says once the line is closed:
        // the guest keeps it in a file.
        let body = format!("{resume}shell sleep 600\n");
        let script = start_script(client, key, "sh -c 'echo x >/tmp/idle' 2>/tmp/said", &body)
            .replace("doas gdbstub --", "doas gdbstub --idle 5 --");
        let mut session = Gdb::start(gdb, &client.dir, name, &script)?;
        let words = format!("no packets for the idle limit, {said_is}");
        said(
            client,
            key,
            &format!(
                "i=0; until grep -q '{words}' /tmp/said || [ $i = 90 ]; \
                 do sleep 1; i=$((i+1)); done; grep -q '{words}' /tmp/said"
            ),
        )?;
        no_gdbstub(client, key)?;
        let written = if resume.is_empty() {
            "test ! -e /tmp/idle"
        } else {
            "i=0; until [ -s /tmp/idle ] || [ $i = 60 ]; do sleep 1; i=$((i+1)); done; test -s /tmp/idle"
        };
        said(client, key, written)?;
        let _ = session.child.kill();
        let _ = session.child.wait();
    }
    println!("debug-probe: the idle limit ends a program that never ran, and says so");

    let script = start_script(client, key, "sleep 321", "kill\n");
    Gdb::start(gdb, &client.dir, "start-kill", &script)?.end()?;
    no_gdbstub(client, key)?;
    processes(client, key, "sleep 321", 0)?;
    println!("debug-probe: kill ends a started program");

    said(
        client,
        key,
        "printf '#!/bin/sh\\n' >/tmp/script && chmod +x /tmp/script",
    )?;
    for (what, words, refusal) in [
        ("no such program", "/no/such", "no such program"),
        ("a set-ID program", "su", "a set-ID program"),
        ("a script", "/tmp/script", "a script"),
    ] {
        refused(
            client,
            key,
            what,
            &format!("doas gdbstub -- {words}"),
            refusal,
        )?;
    }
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

/// `debug-probe [refusals|session|ends|lldb|start|hold]`: without a word, all the
/// parts in one boot.
pub fn command(args: &[String]) -> Result<(), String> {
    crate::local_relibc::refuse()?;
    let part = args.first().map(String::as_str);
    if part.is_some_and(|p| p != "hold" && !PARTS.contains(&p)) {
        return Err(
            "usage: cargo xtask debug-probe [refusals|session|ends|lldb|start|hold]".to_owned(),
        );
    }
    // The debuggers of the host are looked for before anything is built.
    let wanted = |name: &str| part.is_none_or(|p| p == name);
    let found = |debugger: Result<PathBuf, String>| match debugger {
        Ok(path) => Ok(Some(path)),
        Err(e) if cfg!(target_os = "macos") && std::env::var_os("CI").is_none() => {
            println!("debug-probe: skipped, {e}");
            Ok(None)
        }
        Err(e) => Err(e),
    };
    let gdb = if wanted("session") || wanted("ends") || wanted("start") {
        found(gdb())?
    } else {
        None
    };
    let lldb = if wanted("lldb") { found(lldb())? } else { None };
    // A part whose debugger the host lacks boots nothing.
    if part.is_some_and(|p| {
        (matches!(p, "session" | "ends" | "start") && gdb.is_none())
            || (p == "lldb" && lldb.is_none())
    }) {
        return Ok(());
    }
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    crate::relibc()?;
    let kernel = crate::probe_kernel(programs())?;
    let dir = part_dir(part);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let key = run_key()?;
    // `ends` has threads on two CPUs.
    let cpus = if wanted("ends") { 2 } else { 1 };
    with_guest(
        &kernel.image,
        programs(),
        cpus,
        &dir,
        &key,
        |run, client| {
            if part == Some("hold") {
                return hold(client, &key);
            }
            if wanted("refusals") {
                refusals_part(client, &key)?;
            }
            if let Some(gdb) = &gdb {
                if wanted("session") {
                    session_part(run, client, &key, gdb)?;
                }
                if wanted("ends") {
                    ends_part(run, client, &key, gdb)?;
                }
                if wanted("start") {
                    start_part(client, &key, gdb)?;
                }
            }
            match &lldb {
                Some(lldb) => lldb_part(run, client, &key, lldb),
                None => Ok(()),
            }
        },
    )?;
    match &gdb {
        Some(gdb) if wanted("ends") => {
            // Deliberate breakage: the case of two CPUs runs on it and has to
            // fail with its own words.
            let ran = with_guest(&kernel.image, step_all(), cpus, &dir, &key, |_, client| {
                spread(client, &key, gdb)
            });
            let caught = crate::caught::probe(ran, "break-gdbstub-step-all", NOT_HELD)?;
            println!("debug-probe: break-gdbstub-step-all is caught ({caught:.80})");
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The programs of the debug image with a `gdbstub` that resumes every thread
/// where one was asked (`break-gdbstub-step-all`).
fn step_all() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut list = programs().to_vec();
        for program in &mut list {
            if program.1 == PROGRAM {
                program.3 = &["break-gdbstub-step-all"];
            }
        }
        list
    })
}

/// Boots the debug image of `programs` on `cpus` CPUs, waits for its SSH
/// server and runs `talk` on it.
fn with_guest(
    kernel: &Path,
    programs: &'static [ImageProgram],
    cpus: usize,
    dir: &Path,
    key: &Path,
    talk: impl FnOnce(&mut qemu::Run, &Client) -> Result<(), String>,
) -> Result<(), String> {
    let machine = &qemu::VIRT;
    let image = build_boot_image(IMAGE, programs, BOOT_PROFILE)?;
    let port = crate::net_curl::free_tcp_port()?;
    let client = Client {
        port,
        dir: dir.to_owned(),
    };
    let mut cmd = qemu::command(machine, kernel, Some(&image));
    cmd.args(qemu::HEADLESS);
    if cpus > 1 {
        cmd.args(["-smp", &cpus.to_string()]);
    }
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
        listening(&client, key)?;
        talk(&mut run, &client)
    })();
    let outcome = run.stop();
    if talked.is_err() {
        for line in &outcome.lines {
            println!("{line}");
        }
        print_packets(dir);
    }
    talked
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A part that empties its directory while another runs takes nothing
    /// from it.
    #[test]
    fn no_part_of_the_probe_holds_the_directory_of_another() {
        let dirs: Vec<PathBuf> = PARTS
            .iter()
            .map(|p| part_dir(Some(p)))
            .chain([part_dir(None), part_dir(Some("hold"))])
            .collect();
        for (i, a) in dirs.iter().enumerate() {
            for (j, b) in dirs.iter().enumerate() {
                assert!(i == j || !b.starts_with(a), "{a:?} holds {b:?}");
            }
        }
    }

    /// A shell script in place of gdb, started as gdb is.
    fn stand_in(name: &str, body: &str) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("debug-probe-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("stand-in");
        std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, program)
    }

    #[test]
    fn a_byte_that_is_no_text_leaves_the_words_of_gdb() {
        let (dir, program) = stand_in("bytes", r"printf 'Breakpoint 1, \377 here\n'");
        let session = Gdb::start(&program, &dir, "bytes", "").unwrap();
        let said = session.end().unwrap();
        assert!(said.starts_with("Breakpoint 1, "), "{said:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_log_that_is_gone_is_told_and_not_read_as_silence() {
        let (dir, program) = stand_in("gone", r#"echo words; rm "$(dirname "$0")/gone.log""#);
        let session = Gdb::start(&program, &dir, "gone", "").unwrap();
        let said = session.end().unwrap();
        assert!(said.contains("cannot be read"), "{said:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
