// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask debug-serial`: the debug image in QEMU and gdb on the serial
//! line of the console, with `gdbstub --serial`. The probe types at the
//! shell of the console; once `gdbstub` has attached it passes the bytes of
//! the line to a gdb that connects to a port of the host. A loop of the shell
//! writes lines of the log with the characters of the protocol to the same
//! console all the while. It checks:
//!
//! - a session by value: breakpoint, stack trace, memory, step and detach,
//!   with the lines of the log between the packets;
//! - Ctrl-C before the first packet gives the line up, and SIGTERM ends
//!   `gdbstub`;
//! - no limit while the program runs, and after the line is cut the limit
//!   releases a program that a breakpoint stopped;
//! - the mode of the terminal is the same after each of these ends.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::debug_image::{IMAGE, programs};
use crate::debug_probe::{
    ATTACHED, Gdb, LOGIN_WITHIN, SESSION_WITHIN, gdb, in_order, listening, said,
};
use crate::net_ssh::{Client, run_key};
use crate::qemu::{self, Forward, Proto};
use crate::{BOOT_PROFILE, BOOT_TIMEOUT, build_boot_image};

/// The loop that writes to the console: what a log line can hold that a
/// packet or an acknowledgement is made of.
const NOISE: &str = "while :; do for i in 1 2 3 4 5; do echo 'noise + - $ # % line'; done; \
                     sleep 1; done & NOISE=$!";

/// The idle limit of the parts that wait for it, in seconds.
const IDLE: u64 = 5;

/// The console of the guest: QEMU's serial line on its standard streams.
struct Console {
    child: Child,
    input: Arc<Mutex<ChildStdin>>,
    /// Every byte the guest wrote.
    said: Arc<Mutex<Vec<u8>>>,
    /// Where the bytes of the guest go as well, during a session.
    bridge: Arc<Mutex<Option<TcpStream>>>,
    /// The end of what a wait has found.
    seen: usize,
}

impl Console {
    fn start(mut command: std::process::Command) -> Result<Self, String> {
        let mut child = command
            .args(qemu::HEADLESS)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("qemu: {e}"))?;
        let input = child.stdin.take().ok_or("qemu: no stdin")?;
        let mut output = child.stdout.take().ok_or("qemu: no stdout")?;
        let said = Arc::new(Mutex::new(Vec::new()));
        let bridge: Arc<Mutex<Option<TcpStream>>> = Arc::default();
        let (all, to) = (said.clone(), bridge.clone());
        std::thread::spawn(move || {
            let mut bytes = [0; 4096];
            while let Ok(n @ 1..) = output.read(&mut bytes) {
                all.lock().unwrap().extend_from_slice(&bytes[..n]);
                let mut to = to.lock().unwrap();
                if to
                    .as_mut()
                    .is_some_and(|to| to.write_all(&bytes[..n]).is_err())
                {
                    *to = None;
                }
            }
        });
        Ok(Console {
            child,
            input: Arc::new(Mutex::new(input)),
            said,
            bridge,
            seen: 0,
        })
    }

    fn send(&self, bytes: &[u8]) -> Result<(), String> {
        let mut input = self.input.lock().unwrap();
        input
            .write_all(bytes)
            .and_then(|()| input.flush())
            .map_err(|e| format!("the console: {e}"))
    }

    /// Types a line at the shell.
    fn line(&self, line: &str) -> Result<(), String> {
        self.send(format!("{line}\n").as_bytes())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.said.lock().unwrap()).into_owned()
    }

    /// Waits for `what` past what the waits before have found, and gives the
    /// rest of its line.
    fn expect(&mut self, what: &str, within: Duration) -> Result<String, String> {
        let until = Instant::now() + within;
        loop {
            let said = self.said.lock().unwrap().clone();
            let rest = &said[self.seen.min(said.len())..];
            if let Some(at) = rest.windows(what.len()).position(|w| w == what.as_bytes()) {
                let after = &rest[at + what.len()..];
                if let Some(end) = after.iter().position(|&b| b == b'\n') {
                    self.seen += at + what.len();
                    return Ok(String::from_utf8_lossy(&after[..end]).trim().to_owned());
                }
            }
            if Instant::now() >= until || self.child.try_wait().is_ok_and(|s| s.is_some()) {
                return Err(format!("the console did not say {what:?}: {}", self.text()));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The mode of the terminal, as `stty -g` says it.
    fn mode(&mut self) -> Result<String, String> {
        self.line("echo \"mode=\"$(stty -g)")?;
        // The echo of the command holds a quote after the sign.
        loop {
            let mode = self.expect("mode=", LOGIN_WITHIN)?;
            if !mode.starts_with('"') {
                return Ok(mode);
            }
        }
    }

    /// Starts `command` in the background and gives its PID.
    fn start_job(&mut self, command: &str) -> Result<u32, String> {
        self.line(&format!("{command} & echo \"job=\"$!"))?;
        loop {
            let word = self.expect("job=", LOGIN_WITHIN)?;
            if !word.starts_with('"') {
                return word.parse().map_err(|_| format!("no PID: {word:?}"));
            }
        }
    }

    /// Runs `gdbstub` in the foreground and waits until it has attached.
    fn gdbstub(&mut self, words: &str, pid: u32) -> Result<(), String> {
        self.line(&format!(
            "gdbstub --serial {words} {pid}; echo \"status=\"$?"
        ))?;
        self.expect(ATTACHED, LOGIN_WITHIN).map(drop)
    }

    /// Waits for the end of `gdbstub`, which must have `status` and have said
    /// `words`, and checks the mode of the terminal.
    fn ended(&mut self, words: Option<&str>, status: u32, mode: &str) -> Result<(), String> {
        if let Some(words) = words {
            self.expect(words, LOGIN_WITHIN)?;
        }
        let got = self.expect("status=", LOGIN_WITHIN)?;
        if got != status.to_string() {
            return Err(format!(
                "gdbstub ended with {got}, not {status}: {}",
                self.text()
            ));
        }
        let after = self.mode()?;
        if after != mode {
            return Err(format!("the terminal was left in {after}, was {mode}"));
        }
        Ok(())
    }

    /// A port of the host whose first connection gets the line, and the gdb
    /// that makes it.
    fn connect(
        &self,
        gdb: &Path,
        dir: &Path,
        name: &str,
        file: &Path,
        commands: &str,
    ) -> Result<Gdb, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("a port: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (input, bridge) = (self.input.clone(), self.bridge.clone());
        std::thread::spawn(move || {
            let Ok((mut from, _)) = listener.accept() else {
                return;
            };
            *bridge.lock().unwrap() = from.try_clone().ok();
            let mut bytes = [0; 4096];
            while let Ok(n @ 1..) = from.read(&mut bytes) {
                let mut input = input.lock().unwrap();
                if input
                    .write_all(&bytes[..n])
                    .and_then(|()| input.flush())
                    .is_err()
                {
                    break;
                }
            }
            *bridge.lock().unwrap() = None;
        });
        let script = format!(
            "set pagination off\nset confirm off\nset auto-load off\nset remotetimeout 60\n\
             set sysroot /nonexistent\nfile {}\ntarget remote 127.0.0.1:{port}\n\
             set language c\n{commands}",
            file.display()
        );
        Gdb::start(gdb, dir, name, &script)
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A breakpoint, the stack, memory, a step and detach on the program of five
/// threads, while the lines of the log go by.
fn session(console: &mut Console, gdb: &Path, client: &Client, key: &Path) -> Result<(), String> {
    let mode = console.mode()?;
    let pid = console.start_job("debug-target >/dev/null 2>&1 </dev/null")?;
    let program = crate::target_dir().join("aarch64-unknown-none/release/debug-target");
    console.gdbstub("", pid)?;
    let from = console.said.lock().unwrap().len();
    let mark = client.dir.join("standing");
    let logged = client.dir.join("logged");
    let commands = format!(
        "break spin_a\ncontinue\nbt\nshell touch '{}'; until [ -e '{}' ]; do sleep 1; done\n\
         set var *(long *)&SHORT_COUNT = 0x5afe5afe\n\
         printf \"memory %lx\\n\", *(long *)&SHORT_COUNT\n\
         set $i = 0\nwhile $i < 8\n  continue\n  set $i = $i + 1\nend\n\
         printf \"count %ld\\n\", *(long *)&A_COUNT\n\
         printf \"before %lx\\n\", $pc\nstepi\nprintf \"after %lx\\n\", $pc\ndelete\ndetach\n",
        mark.display(),
        logged.display()
    );
    let mut session = console.connect(gdb, &client.dir, "serial", &program, &commands)?;
    let until = Instant::now() + SESSION_WITHIN;
    while !mark.exists() {
        if Instant::now() >= until || session.child.try_wait().is_ok_and(|s| s.is_some()) {
            return Err(format!("the session on the line: {}", session.text()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // A login, whose lines the server logs to the same console.
    said(client, key, "true")?;
    std::fs::write(&logged, "").map_err(|e| e.to_string())?;
    let text = session.end()?;
    in_order(
        &text,
        &[
            "Breakpoint 1, ",
            "spin_a",
            "worker_a",
            "memory 5afe5afe",
            "count 8",
            "detached]",
        ],
    )?;
    let value = |word: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(word))
            .map(str::to_owned)
    };
    if value("before ").is_none() || value("before ") == value("after ") {
        return Err(format!("stepi left the program where it was: {text}"));
    }
    console.ended(None, 0, &mode)?;
    let during = String::from_utf8_lossy(&console.said.lock().unwrap()[from..]).into_owned();
    for line in ["noise + - $ # % line", "Pubkey auth succeeded"] {
        if !during.contains(line) {
            return Err(format!("no line {line:?} came during the session"));
        }
    }
    console.line(&format!("kill {pid}"))?;
    println!("debug-serial: a session by value with the log on the same line");
    Ok(())
}

/// The ends that need no debugger: Ctrl-C before the first packet, and
/// SIGTERM.
fn given_up(console: &mut Console, client: &Client, key: &Path) -> Result<(), String> {
    let mode = console.mode()?;
    let pid = console.start_job("sleep 100000 </dev/null >/dev/null 2>&1")?;
    console.gdbstub("", pid)?;
    console.send(b"\x03")?;
    console.ended(Some("given up before a debugger spoke"), 1, &mode)?;
    println!("debug-serial: Ctrl-C gives up a line with no debugger");
    console.gdbstub("", pid)?;
    said(client, key, "doas killall -TERM gdbstub")?;
    console.ended(None, 1, &mode)?;
    console.line(&format!("kill {pid}"))?;
    println!("debug-serial: SIGTERM ends gdbstub and the terminal has its mode");
    Ok(())
}

/// No limit while the program runs; after the line is cut, a breakpoint stops
/// the program and the limit releases it.
fn silent(console: &mut Console, gdb: &Path, client: &Client, key: &Path) -> Result<(), String> {
    let mode = console.mode()?;
    let pid = console.start_job(
        "sh -c 'while [ ! -e /tmp/go ]; do sleep 1; done; \
         echo gone >/tmp/after' </dev/null >/dev/null 2>&1",
    )?;
    let program = crate::target_dir().join("libc-so/programs/busybox-utils");
    console.gdbstub(&format!("--idle {IDLE}"), pid)?;
    let mut session = console.connect(
        gdb,
        &client.dir,
        "silent",
        &program,
        "break echocmd\ncontinue\n",
    )?;
    session.says(" in ")?;
    // Twice the limit with the program running and gdb silent.
    std::thread::sleep(Duration::from_secs(2 * IDLE));
    let alive = said(client, key, "ps -o args | grep -c '^gdbstub' || true")?;
    if alive.trim() != "1" {
        return Err(format!(
            "gdbstub did not last while the program ran: {alive:?} {}",
            console.text()
        ));
    }
    // The line is cut: the debugger is gone and nothing says so.
    *console.bridge.lock().unwrap() = None;
    let _ = session.child.kill();
    let _ = session.child.wait();
    said(client, key, "touch /tmp/go")?;
    console.ended(Some("no packets for the idle limit"), 1, &mode)?;
    said(
        client,
        key,
        "i=0; until grep -q gone /tmp/after || [ $i = 30 ]; do sleep 1; i=$((i+1)); done; \
         grep gone /tmp/after",
    )?;
    println!("debug-serial: the limit releases a program that stood behind a cut line");
    Ok(())
}

pub fn command() -> Result<(), String> {
    crate::local_relibc::refuse()?;
    let gdb = match gdb() {
        Ok(gdb) => gdb,
        Err(e) if cfg!(target_os = "macos") && std::env::var_os("CI").is_none() => {
            println!("debug-serial: skipped, {e}");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let machine = &qemu::VIRT;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    crate::relibc()?;
    let kernel = crate::probe_kernel(programs())?;
    let dir = crate::target_dir().join("debug-serial");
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
    cmd.args(qemu::net_on(
        machine,
        &[Forward {
            proto: Proto::Tcp,
            host: port,
            guest: 22,
        }],
    ));
    let mut console = Console::start(cmd)?;
    let talked = (|| {
        console.expect("net: lease ", BOOT_TIMEOUT + LOGIN_WITHIN)?;
        console.expect("ssh: host key SHA256:", LOGIN_WITHIN)?;
        listening(&client, &key)?;
        console.line(NOISE)?;
        given_up(&mut console, &client, &key)?;
        session(&mut console, &gdb, &client, &key)?;
        silent(&mut console, &gdb, &client, &key)?;
        console.line("kill $NOISE")
    })();
    if talked.is_err() {
        println!("{}", console.text());
    }
    talked
}
