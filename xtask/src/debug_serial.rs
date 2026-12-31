// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask debug-serial`: the debug image in QEMU and gdb on the serial
//! line of the console, with `gdbstub --serial`. The probe types at the
//! shell of the console; once `gdbstub` has attached it passes the bytes of
//! the line to a gdb that connects to a port of the host, through the filter
//! of `gdbproto::filter`. A loop of the shell writes to the same console all
//! the while: the characters of the protocol and a whole false packet. It
//! checks:
//!
//! - a session by value through the filter: breakpoint, stack trace, memory
//!   written and read back, a pause, a step with the PC compared, Ctrl-C and
//!   detach, with the text of the line still given to the person;
//! - a short session with gdb on the bare line while it is quiet;
//! - a session of `cargo xtask debug` over the line, one that joins a line cut
//!   while the program ran, and one over SSH;
//! - Ctrl-C before the first packet gives the line up, and SIGTERM ends
//!   `gdbstub`;
//! - no limit while the program runs, and after the line is cut the limit
//!   releases a program that a breakpoint stopped;
//! - the mode of the terminal is the same after each of these ends.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gdbproto::filter::{Filter, Out};

use crate::debug_image::{IMAGE, programs};
use crate::debug_probe::{
    ATTACHED, Gdb, LOGIN_WITHIN, SESSION_WITHIN, gdb, in_order, listening, said,
};
use crate::net_ssh::{Client, run_key};
use crate::qemu::{self, Forward, Proto};
use crate::{BOOT_PROFILE, BOOT_TIMEOUT, build_boot_image};

/// A line of output that holds what a packet and an acknowledgement are made
/// of, and a false packet.
const NOISY_LINE: &str = "noise + - $ # % line $OK#00";

/// The idle limit of the parts that wait for it, in seconds.
const IDLE: u64 = 5;

/// Bytes on their way through the filter.
enum From {
    Debugger(Vec<u8>),
    Device(Vec<u8>),
}

/// What crossed the filter, a line for each piece, with the milliseconds
/// since the filter started: a session that fails shows the last of them.
type Passed = Arc<Mutex<Vec<String>>>;

/// How many of those lines a failure prints.
const SHOWN: usize = 40;

/// One line of [`Passed`].
fn note(passed: &Passed, now: u64, way: &str, bytes: &[u8]) {
    let start = String::from_utf8_lossy(&bytes[..bytes.len().min(60)]).into_owned();
    passed
        .lock()
        .unwrap()
        .push(format!("{now:>7} {way} {} bytes: {start:?}", bytes.len()));
}

/// Notes the bytes of a bare line that hold a part of a packet.
fn note_bare(passed: &Passed, since: Instant, way: &str, bytes: &[u8]) {
    if bytes.iter().any(|b| matches!(b, b'$' | b'#' | b'-')) {
        note(passed, since.elapsed().as_millis() as u64, way, bytes);
    }
}

/// Where the bytes of the guest go during a session.
enum Line {
    /// Straight to the other end, and noted with the time since the port was made.
    Bare(TcpStream, Passed, Instant),
    Filtered(Sender<From>),
}

/// The console of the guest: QEMU's serial line on its standard streams.
struct Console {
    child: Child,
    input: Arc<Mutex<ChildStdin>>,
    /// Every byte the guest wrote.
    said: Arc<Mutex<Vec<u8>>>,
    /// The text of the line the filter gave to the person.
    text_out: Arc<Mutex<Vec<u8>>>,
    line: Arc<Mutex<Option<Line>>>,
    passed: Passed,
    /// The end of what a wait has found.
    seen: usize,
}

/// Writes to QEMU's standard input.
fn type_bytes(input: &Mutex<ChildStdin>, bytes: &[u8]) -> std::io::Result<()> {
    let mut input = input.lock().unwrap();
    input.write_all(bytes).and_then(|()| input.flush())
}

/// The filter between gdb and the console, on a thread of its own.
fn filter(
    mut debugger: TcpStream,
    input: Arc<Mutex<ChildStdin>>,
    text: Arc<Mutex<Vec<u8>>>,
    from: mpsc::Receiver<From>,
    passed: Passed,
) {
    let mut filter = Box::new(Filter::new());
    let start = Instant::now();
    loop {
        let came = from.recv_timeout(Duration::from_millis(100));
        let now = start.elapsed().as_millis() as u64;
        let mut out = |out: Out| {
            match out {
                Out::Device(bytes) => note(&passed, now, "to the stub", bytes),
                Out::Debugger(bytes) => note(&passed, now, "to gdb", bytes),
                Out::Text(_) => {}
            }
            let _ = match out {
                Out::Device(bytes) => type_bytes(&input, bytes),
                Out::Debugger(bytes) => debugger.write_all(bytes),
                Out::Text(bytes) => {
                    text.lock().unwrap().extend_from_slice(bytes);
                    Ok(())
                }
            };
        };
        match came {
            Ok(From::Debugger(bytes)) => {
                note(&passed, now, "from gdb", &bytes);
                filter.from_debugger(&bytes, now, &mut out);
            }
            Ok(From::Device(bytes)) => filter.from_device(&bytes, now, &mut out),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if filter.tick(now, &mut out).is_err() {
            println!("debug-serial: the filter had no answer to a command");
            let _ = debugger.shutdown(std::net::Shutdown::Both);
            return;
        }
    }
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
        let line: Arc<Mutex<Option<Line>>> = Arc::default();
        let (all, to) = (said.clone(), line.clone());
        std::thread::spawn(move || {
            let mut bytes = [0; 4096];
            while let Ok(n @ 1..) = output.read(&mut bytes) {
                all.lock().unwrap().extend_from_slice(&bytes[..n]);
                let mut to = to.lock().unwrap();
                let gone = match to.as_mut() {
                    Some(Line::Bare(to, passed, since)) => {
                        note_bare(passed, *since, "from the stub", &bytes[..n]);
                        to.write_all(&bytes[..n]).is_err()
                    }
                    Some(Line::Filtered(to)) => to.send(From::Device(bytes[..n].to_vec())).is_err(),
                    None => false,
                };
                if gone {
                    *to = None;
                }
            }
        });
        Ok(Console {
            child,
            input: Arc::new(Mutex::new(input)),
            said,
            text_out: Arc::default(),
            line,
            passed: Arc::default(),
            seen: 0,
        })
    }

    fn send(&self, bytes: &[u8]) -> Result<(), String> {
        type_bytes(&self.input, bytes).map_err(|e| format!("the console: {e}"))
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
        // The echo of the command holds a quote after the sign, and a line of
        // the log may cut it there.
        loop {
            let mode = self.expect("mode=", LOGIN_WITHIN)?;
            if !mode.is_empty() && !mode.starts_with('"') {
                return Ok(mode);
            }
        }
    }

    /// Starts `command` in the background and gives its PID.
    fn start_job(&mut self, command: &str) -> Result<u32, String> {
        self.line(&format!("{command} & echo \"job=\"$!"))?;
        loop {
            let word = self.expect("job=", LOGIN_WITHIN)?;
            if !word.is_empty() && !word.starts_with('"') {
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
                "gdbstub ended with {got} where {status} was due: {}",
                self.text()
            ));
        }
        // A line of the log may cut the answer of `stty`: ask up to three times.
        let mut after = self.mode()?;
        for _ in 0..2 {
            if after == mode {
                break;
            }
            after = self.mode()?;
        }
        if after != mode {
            return Err(format!("the terminal was left in {after}, was {mode}"));
        }
        Ok(())
    }

    /// A port of the host whose first connection gets the line, through the
    /// filter or bare.
    fn port(&self, filtered: bool) -> Result<u16, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("a port: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (input, line, text) = (self.input.clone(), self.line.clone(), self.text_out.clone());
        let passed = self.passed.clone();
        std::thread::spawn(move || {
            let Ok((mut from, _)) = listener.accept() else {
                return;
            };
            let Ok(to) = from.try_clone() else {
                return;
            };
            let since = Instant::now();
            let through = if filtered {
                let (send, receive) = mpsc::channel();
                let (input, text) = (input.clone(), text.clone());
                let passed = passed.clone();
                std::thread::spawn(move || filter(to, input, text, receive, passed));
                *line.lock().unwrap() = Some(Line::Filtered(send.clone()));
                Some(send)
            } else {
                *line.lock().unwrap() = Some(Line::Bare(to, passed.clone(), since));
                None
            };
            let mut bytes = [0; 4096];
            while let Ok(n @ 1..) = from.read(&mut bytes) {
                let sent = match &through {
                    Some(to) => to.send(From::Debugger(bytes[..n].to_vec())).is_ok(),
                    None => {
                        note_bare(&passed, since, "to the stub", &bytes[..n]);
                        type_bytes(&input, &bytes[..n]).is_ok()
                    }
                };
                if !sent {
                    break;
                }
            }
            *line.lock().unwrap() = None;
        });
        Ok(port)
    }

    /// gdb on such a port.
    fn connect(
        &self,
        gdb: &Path,
        dir: &Path,
        name: &str,
        file: &Path,
        filtered: bool,
        commands: &str,
    ) -> Result<Gdb, String> {
        let port = self.port(filtered)?;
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

/// The program of five threads.
fn target() -> std::path::PathBuf {
    crate::target_dir().join("aarch64-unknown-none/release/debug-target")
}

/// Waits until `session` has made the file `mark`.
fn reached(session: &mut Gdb, mark: &Path) -> Result<(), String> {
    let until = Instant::now() + SESSION_WITHIN;
    while !mark.exists() {
        if Instant::now() >= until || session.child.try_wait().is_ok_and(|s| s.is_some()) {
            return Err(format!("the session on the line: {}", session.text()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Through the filter, with the noise on the line: breakpoint, stack, memory,
/// a pause, a step, Ctrl-C and detach on the program of five threads.
fn session(console: &mut Console, gdb: &Path, client: &Client, key: &Path) -> Result<(), String> {
    let mode = console.mode()?;
    let pid = console.start_job("debug-target >/dev/null 2>&1 </dev/null")?;
    console.gdbstub("", pid)?;
    let mark = client.dir.join("standing");
    let logged = client.dir.join("logged");
    let running = client.dir.join("running");
    let commands = format!(
        "break spin_a\ncontinue\nbt\nshell touch '{}'; until [ -e '{}' ]; do sleep 1; done\n\
         set var *(long *)&SHORT_COUNT = 0x5afe5afe\n\
         printf \"memory %lx\\n\", *(long *)&SHORT_COUNT\n\
         set $a = *(long *)&A_COUNT\nset $i = 0\nwhile $i < 8\n  continue\n  set $i = $i + 1\nend\n\
         printf \"grew %d\\n\", *(long *)&A_COUNT > $a\n\
         shell sleep 10\n\
         printf \"before %lx\\n\", $pc\nstepi\nprintf \"after %lx\\n\", $pc\ndelete\n\
         shell touch '{}'\ncontinue\nbt 1\ndetach\n",
        mark.display(),
        logged.display(),
        running.display()
    );
    let mut session = console.connect(gdb, &client.dir, "serial", &target(), true, &commands)?;
    reached(&mut session, &mark)?;
    // A login, whose lines the server writes to the same console.
    said(client, key, "true")?;
    std::fs::write(&logged, "").map_err(|e| e.to_string())?;
    reached(&mut session, &running)?;
    // The script is at `continue`; the program runs once gdb has sent it.
    std::thread::sleep(Duration::from_secs(3));
    let sent = Command::new("kill")
        .args(["-INT", &session.child.id().to_string()])
        .status()
        .map_err(|e| format!("kill: {e}"))?;
    if !sent.success() {
        return Err(format!("kill ended with {sent}"));
    }
    let text = session.end()?;
    in_order(
        &text,
        &[
            "Breakpoint 1, ",
            "spin_a",
            "worker_a",
            "memory 5afe5afe",
            "grew 1",
            "SIGINT",
            "#0",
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
    let person = String::from_utf8_lossy(&console.text_out.lock().unwrap()).into_owned();
    for line in [NOISY_LINE, "Pubkey auth succeeded"] {
        if !person.contains(line) {
            return Err(format!(
                "the filter did not give {line:?} as text: {person}"
            ));
        }
    }
    console.line(&format!("kill {pid}"))?;
    println!("debug-serial: a session by value through the filter, among noise");
    Ok(())
}

/// gdb on the bare line while nothing else writes to it.
fn bare(console: &mut Console, gdb: &Path, client: &Client) -> Result<(), String> {
    let mode = console.mode()?;
    let pid = console.start_job("debug-target >/dev/null 2>&1 </dev/null")?;
    console.gdbstub("", pid)?;
    let session = console.connect(
        gdb,
        &client.dir,
        "bare",
        &target(),
        false,
        "break spin_a\ncontinue\nbt\ndelete\ndetach\n",
    )?;
    let text = session.end()?;
    in_order(&text, &["Breakpoint 1, ", "worker_a", "detached]"])?;
    console.ended(None, 0, &mode)?;
    console.line(&format!("kill {pid}"))?;
    println!("debug-serial: a session of gdb on the quiet line");
    Ok(())
}

/// `cargo xtask debug` itself: on the serial line of the console among the
/// noise, its own filter on a bare port, then over SSH. gdb takes the commands
/// from the command's standard input.
fn the_command(
    console: &mut Console,
    gdb: &Path,
    client: &Client,
    key: &Path,
) -> Result<(), String> {
    let script = client.dir.join("command.gdb");
    std::fs::write(&script, "break spin_a\ncontinue\nbt\ndelete\ndetach\n")
        .map_err(|e| format!("{}: {e}", script.display()))?;
    let debug = |transport: Vec<std::ffi::OsString>| -> Result<(), String> {
        let said = client.dir.join("command.log");
        let fail = |e: std::io::Error| format!("`cargo xtask debug`: {e}");
        let out = std::fs::File::create(&said).map_err(fail)?;
        // The command reads its input to the end before it starts gdb.
        let mut child = Command::new(std::env::current_exe().map_err(fail)?)
            .env("STAFETO_GDB", gdb)
            .args(["debug", "--batch"])
            .args(&transport)
            .stdin(std::fs::File::open(&script).map_err(fail)?)
            .stderr(out.try_clone().map_err(fail)?)
            .stdout(out)
            .spawn()
            .map_err(fail)?;
        let until = Instant::now() + SESSION_WITHIN;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(fail)? {
                break Some(status);
            }
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        let text = String::from_utf8_lossy(&std::fs::read(&said).map_err(fail)?).into_owned();
        if !status.is_some_and(|status| status.success()) {
            return Err(format!("the command ended with {status:?}: {text}"));
        }
        in_order(
            &text,
            &["Breakpoint 1, ", "spin_a", "worker_a", "detached]"],
        )
    };
    // A failure shows the packets of this part: the session before is dropped from the log.
    console.passed.lock().unwrap().clear();
    let mode = console.mode()?;
    let pid = console.start_job("debug-target >/dev/null 2>&1 </dev/null")?;
    console.gdbstub("", pid)?;
    let port = console.port(false)?;
    debug(vec!["--serial".into(), format!("127.0.0.1:{port}").into()])?;
    console.ended(None, 0, &mode)?;
    // The line is cut while the program runs, and the command joins it again.
    console.gdbstub("", pid)?;
    let program = target();
    let mut lost = console.connect(
        gdb,
        &client.dir,
        "lost",
        &program,
        true,
        "echo running\\n\ncontinue\n",
    )?;
    lost.says("running")?;
    std::thread::sleep(Duration::from_secs(2));
    *console.line.lock().unwrap() = None;
    let _ = lost.child.kill();
    let _ = lost.child.wait();
    let port = console.port(false)?;
    debug(vec!["--serial".into(), format!("127.0.0.1:{port}").into()])?;
    console.ended(None, 0, &mode)?;
    println!("debug-serial: a line cut while the program ran is joined again");
    let ssh = client.command("user", Some(key), true);
    let mut words = vec!["--".into(), ssh.get_program().to_owned()];
    words.extend(ssh.get_args().map(ToOwned::to_owned));
    words.extend(["doas", "gdbstub", &pid.to_string()].map(Into::into));
    debug(words)?;
    console.line(&format!("kill {pid}"))?;
    println!("debug-serial: `cargo xtask debug` over the serial line and over SSH");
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
    let end = "doas kill -TERM $(ps -o pid,args | awk '$2 == \"gdbstub\" { print $1 }')";
    said(client, key, end)?;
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
        true,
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
    *console.line.lock().unwrap() = None;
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
    let dir = crate::row_lock::own("debug-serial")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let key = run_key()?;
    let image = build_boot_image(IMAGE, programs(), BOOT_PROFILE)?;
    let port = crate::net_curl::free_tcp_port()?;
    let client = Client {
        port,
        dir: dir.to_path_buf(),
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
        console.line(&format!(
            "while :; do for i in 1 2 3 4 5; do echo '{NOISY_LINE}'; done; sleep 1; done & NOISE=$!"
        ))?;
        given_up(&mut console, &client, &key)?;
        session(&mut console, &gdb, &client, &key)?;
        silent(&mut console, &gdb, &client, &key)?;
        the_command(&mut console, &gdb, &client, &key)?;
        console.line("kill $NOISE")?;
        bare(&mut console, &gdb, &client)
    })();
    if talked.is_err() {
        println!("{}", console.text());
        let passed = console.passed.lock().unwrap();
        let from = passed.len().saturating_sub(SHOWN);
        crate::debug_probe::print_packets(&dir);
        println!("the last pieces of the line:");
        for line in &passed[from..] {
            println!("{line}");
        }
    }
    talked
}
