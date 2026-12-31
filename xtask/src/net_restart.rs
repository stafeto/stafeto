// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask net-try restart [tcg]`: the network service of the try-out image ends with a fault
//! twice, and the servers come back (#757).
//!
//! The image is `boot-aws-qemu-restart.img`: the image of the try-out on QEMU with the network
//! service built with its feature `probe`, which has the method CRASH (`fast-echo 7 --crash` on the
//! console). The shipped image and the plain image of `net-try` have no such method.
//!
//! 1. The boot, as in `net-try`: the console says the SSH host key, the page, the certificate,
//!    nginx on 80 and 443 and nginx-fast on 8080; the page is served on the three ports and the
//!    login with the key of the probe works.
//! 2. Before the fault: an SSH session with a terminal and an HTTP connection with keep-alive.
//! 3. `fast-echo 7 --crash` on the console: one line `init: net ended: fault`.
//! 4. Within 10 s: the SSH session and the connection are closed, and every process of dropbear,
//!    nginx and nginx-fast that ran before the fault has said the line of the rule of the library
//!    (`posix: network service gone, process N ends (75)`). Processes that wait in `select` and
//!    `epoll_wait` wake, so this is also the check of the wake of a wait when the service dies.
//! 5. Within 30 s of the fault: the login with the key works, the host key is the one the console
//!    named, the page is served on 80, 443 (the same certificate) and 8080.
//! 6. The processes: one listening dropbear, as many processes of nginx and of nginx-fast as
//!    before, no process of before the fault.
//! 7. No idle circle: the lines of the rule of the processes started after the fault stay few, and
//!    the shell of the console answers.
//! 8. Steps 2 to 7 again: the shell the first fault left with a dead session runs the second
//!    `fast-echo 7 --crash` and its children are healed, and the loops of the scripts go on.
//! 9. The console has no other fault than the two of the network service.
//!
//! `cargo xtask net-try restart breaks` runs the probe on two builds that must fail it: the loader
//! that leaves a dead session of the network service in a new process (`break-no-net-heal`: step 5
//! or 7) and the library that answers ENETDOWN as before (`break-net-lost-stays`: step 4 or 5).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::net_ssh::Client;
use crate::net_try::{
    BOOT_WITHIN, OPEN, SSH_WITHIN, check_built, console_lines, free_ports, https_get,
};
use crate::qemu::{Forward, Proto};
use crate::{
    BOOT_PROFILE, ImageProgram, SERVICES_STARTED, busybox_build, keys, nano_build, pkg_probe,
    probe_ca, probe_kernel, qemu, relibc, symbolize,
};

/// The image of the probe, and the one with the loader that does not heal the session of the
/// network service. Two names, so that the two builds write no file together.
pub const IMAGE: &str = "boot-aws-qemu-restart.img";
pub const IMAGE_LOADER_BREAK: &str = "boot-aws-qemu-restart-loader.img";

/// The feature of the library that keeps the old answer ENETDOWN, and the one of the loader.
const BREAK_LIBRARY: &str = "break-net-lost-stays";
const BREAK_LOADER: &str = "break-no-net-heal";

/// The line of the rule of the library: a process that met the end of the network service.
const RULE: &str = "posix: network service gone, process ";

/// Whether `name` is an image of the probe.
pub fn is_image(name: &str) -> bool {
    name == IMAGE || name == IMAGE_LOADER_BREAK
}

/// The programs of the image: those of the try-out on QEMU with the layered root and the network
/// service with the method CRASH (and the loader with the break when `loader_break`).
pub fn programs(loader_break: bool) -> Vec<ImageProgram> {
    let mut list = crate::aws_qemu_program_list(true, false);
    let probe: &'static [&'static str] = &["probe"];
    for p in list.iter_mut().filter(|p| p.1 == "netd") {
        p.3 = probe;
    }
    if loader_break {
        let features: &'static [&'static str] = &[BREAK_LOADER];
        for p in list.iter_mut().filter(|p| p.1 == "loader") {
            p.3 = features;
        }
    }
    list
}

/// The time the servers have to end after the fault.
const ENDS_WITHIN: Duration = Duration::from_secs(10);
/// The time from the fault to the login and the pages.
const BACK_WITHIN: Duration = Duration::from_secs(30);
/// The lines of the rule of processes started after the fault that the probe accepts.
const CIRCLE_MAX: usize = 5;
/// The faults the probe makes.
const ROUNDS: usize = 2;

/// The error of a step, which the breaks recognise by its prefix.
fn step<T>(n: u32, result: Result<T, String>) -> Result<T, String> {
    result.map_err(|e| format!("step {n}: {e}"))
}

/// The pids in the lines of the rule, in order.
fn rule_pids(lines: &[String]) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in lines {
        let mut rest = line.as_str();
        while let Some(at) = rest.find(RULE) {
            rest = &rest[at + RULE.len()..];
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(pid) = digits.parse() {
                pids.push(pid);
            }
        }
    }
    pids
}

/// One process of the listing the shell of the console printed.
#[derive(Clone, Debug, PartialEq)]
struct Proc {
    pid: u32,
    ppid: u32,
    name: String,
}

/// The processes of the lines `<tag> PID PPID CMDLINE...`.
fn parse_processes(lines: &[String], tag: &str) -> Vec<Proc> {
    let mut found = Vec::new();
    for line in lines {
        let Some(at) = line.find(&format!("{tag} ")) else {
            continue;
        };
        let mut words = line[at + tag.len() + 1..].split_whitespace();
        let (Some(pid), Some(ppid)) = (
            words.next().and_then(|w| w.parse().ok()),
            words.next().and_then(|w| w.parse().ok()),
        ) else {
            continue;
        };
        let name = words
            .next()
            .and_then(|w| w.rsplit('/').next())
            .unwrap_or("")
            .to_owned();
        found.push(Proc { pid, ppid, name });
    }
    found
}

/// The processes of the servers among `all`.
fn servers(all: &[Proc]) -> Vec<&Proc> {
    all.iter()
        .filter(|p| matches!(p.name.as_str(), "dropbear" | "nginx" | "nginx-fast"))
        .collect()
}

/// How many processes of `name` are in `all`, and how many of them are the listener (a dropbear
/// whose parent is no dropbear: the sessions are its children).
fn count_of(all: &[Proc], name: &str) -> usize {
    all.iter().filter(|p| p.name == name).count()
}

fn listeners(all: &[Proc]) -> usize {
    let drops: Vec<u32> = all
        .iter()
        .filter(|p| p.name == "dropbear")
        .map(|p| p.pid)
        .collect();
    all.iter()
        .filter(|p| p.name == "dropbear" && !drops.contains(&p.ppid))
        .count()
}

/// The rule lines of processes that are not in `before`: the processes the loops started after the
/// fault (their sessions with the service were dead, or the service had not an address yet).
fn circle(lines: &[String], before: &[u32]) -> usize {
    rule_pids(lines)
        .into_iter()
        .filter(|pid| !before.contains(pid))
        .count()
}

/// Takes in what the console printed, for up to `pause`.
fn pump(run: &mut qemu::Run, pause: Duration) {
    let _ = run.expect_line("more output", |_| false, pause);
}

/// Waits until `done` is true of the lines of the console, for up to `within`.
fn wait_for(
    run: &mut qemu::Run,
    within: Duration,
    what: &str,
    mut done: impl FnMut(&[String]) -> bool,
) -> Result<Duration, String> {
    let began = Instant::now();
    loop {
        if done(run.lines()) {
            return Ok(began.elapsed());
        }
        if began.elapsed() > within {
            return Err(format!(
                "{what} did not come within {} s; last lines: {:?}",
                within.as_secs(),
                run.lines().iter().rev().take(10).collect::<Vec<_>>()
            ));
        }
        pump(run, Duration::from_millis(200));
    }
}

/// The listing of the processes made by the shell of the console (a login would add sessions of
/// its own to it).
fn listing(run: &mut qemu::Run, tag: &str) -> Result<Vec<Proc>, String> {
    let start = run.lines().len();
    run.send(&format!(
        "for p in /proc/[0-9]*; do c=$(tr '\\0' ' ' < $p/cmdline 2>/dev/null); \
         pp=$(sed -n 's/^PPid:[[:space:]]*//p' $p/status 2>/dev/null); \
         echo \"{tag} ${{p#/proc/}} ${{pp:-0}} $c\"; done; echo {tag}-done-$((6*7))"
    ))?;
    let end = format!("{tag}-done-42");
    wait_for(run, SSH_WITHIN, "the listing of the processes", |lines| {
        lines[start..].iter().any(|l| l.trim() == end)
    })?;
    Ok(parse_processes(&run.lines()[start..], tag))
}

// ---- the clients -------------------------------------------------------------------------

/// The SSH session with a terminal that the fault must end: `ssh -tt` with a request of the
/// server's life signs every second (a session that sends nothing would not see the end).
struct Session {
    child: Child,
    _input: Option<std::process::ChildStdin>,
}

impl Session {
    fn open(client: &Client, key: &Path) -> Result<Session, String> {
        let command = client.command("user", Some(key), true);
        let mut args: Vec<std::ffi::OsString> =
            command.get_args().map(std::ffi::OsString::from).collect();
        let destination = args.pop().ok_or("no destination of ssh")?;
        let mut child = Command::new("ssh")
            .args(args)
            .args(["-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2"])
            .arg("-tt")
            .arg(destination)
            .arg("echo session-up; sleep 600")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("ssh: {e}"))?;
        let out = child.stdout.take().ok_or("no stdout of ssh")?;
        // The input stays open as long as the session: an end of input would end it.
        let input = child.stdin.take();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(out);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                if line.contains("session-up") {
                    let _ = tx.send(());
                }
                line.clear();
            }
        });
        rx.recv_timeout(SSH_WITHIN)
            .map_err(|_| "the session with a terminal did not come up".to_owned())?;
        Ok(Session {
            child,
            _input: input,
        })
    }

    /// Whether the client has ended.
    fn ended(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An HTTP connection with keep-alive, held open across the fault.
struct KeepAlive {
    stream: TcpStream,
}

const KEEP_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: probe\r\nConnection: keep-alive\r\n\r\n";

impl KeepAlive {
    fn open(port: u16) -> Result<KeepAlive, String> {
        let address: SocketAddr = ([127, 0, 0, 1], port).into();
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(30))
            .map_err(|e| format!("keep-alive on {port}: {e}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| e.to_string())?;
        stream
            .write_all(KEEP_REQUEST)
            .map_err(|e| format!("keep-alive on {port}: {e}"))?;
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        // The head and the body by Content-Length.
        loop {
            let n = stream
                .read(&mut buf)
                .map_err(|e| format!("keep-alive on {port}: {e}"))?;
            if n == 0 {
                return Err("the server closed the keep-alive connection".to_owned());
            }
            seen.extend_from_slice(&buf[..n]);
            if let Some(split) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&seen[..split]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .ok_or("no Content-Length in the answer")?;
                if seen.len() >= split + 4 + length {
                    break;
                }
            }
        }
        Ok(KeepAlive { stream })
    }

    /// Whether the connection is closed: a second request gets no answer, an end or a reset.
    fn closed(&mut self) -> bool {
        if self.stream.write_all(KEEP_REQUEST).is_err() {
            return true;
        }
        let _ = self
            .stream
            .set_read_timeout(Some(Duration::from_millis(500)));
        let mut buf = [0u8; 4096];
        match self.stream.read(&mut buf) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) => !matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
        }
    }
}

/// A GET of `/` with short waits: the body when the answer is 200, None otherwise.
fn quick_page(port: u16) -> Option<Vec<u8>> {
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n")
        .ok()?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).ok()?;
    let split = reply.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&reply[..split]);
    if head.lines().next()?.contains("200") && reply.len() > split + 4 {
        Some(reply[split + 4..].to_vec())
    } else {
        None
    }
}

/// The page of `port`, asked again until it comes: the time it took, and the body.
fn page_after(
    run: &mut qemu::Run,
    port: u16,
    within: Duration,
    since: Instant,
) -> Result<(Duration, Vec<u8>), String> {
    loop {
        if let Some(body) = quick_page(port) {
            return Ok((since.elapsed(), body));
        }
        if since.elapsed() > within {
            return Err(format!(
                "the page on port {port} did not come within {} s",
                within.as_secs()
            ));
        }
        pump(run, Duration::from_millis(250));
    }
}

/// One login with the key: whether it ran a command.
fn try_login(client: &Client, key: &Path) -> bool {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg("echo ssh-ok-$((6*7))");
    crate::net_ssh::run_for(ssh, b"", Duration::from_secs(20))
        .is_ok_and(|said| said.code == Some(0) && said.text().contains("ssh-ok-42"))
}

/// The login with the key, asked again until it works: the time it took.
fn login_after(
    run: &mut qemu::Run,
    client: &Client,
    key: &Path,
    within: Duration,
    since: Instant,
) -> Result<Duration, String> {
    loop {
        if try_login(client, key) {
            return Ok(since.elapsed());
        }
        if since.elapsed() > within {
            return Err(format!(
                "the login with the key did not work within {} s",
                within.as_secs()
            ));
        }
        pump(run, Duration::from_millis(250));
    }
}

/// The fingerprint of the host key the server shows now (`ssh-keyscan`).
fn host_key_now(dir: &Path, port: u16) -> Result<String, String> {
    let scan = Command::new("ssh-keyscan")
        .args([
            "-T",
            "10",
            "-t",
            "ed25519",
            "-p",
            &port.to_string(),
            "127.0.0.1",
        ])
        .output()
        .map_err(|e| format!("ssh-keyscan: {e}"))?;
    let file = dir.join("scanned_host_key");
    std::fs::write(&file, &scan.stdout).map_err(|e| format!("{}: {e}", file.display()))?;
    let said = Command::new("ssh-keygen")
        .arg("-l")
        .arg("-f")
        .arg(&file)
        .output()
        .map_err(|e| format!("ssh-keygen: {e}"))?;
    let text = String::from_utf8_lossy(&said.stdout).into_owned();
    text.split_whitespace()
        .find(|w| w.starts_with("SHA256:"))
        .map(str::to_owned)
        .ok_or_else(|| format!("no host key from the server: {text:?}"))
}

/// The fingerprint of the certificate nginx shows on `port` (the host's `openssl`).
fn served_certificate(port: u16) -> Result<String, String> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "openssl s_client -connect 127.0.0.1:{port} </dev/null 2>/dev/null | \
             openssl x509 -noout -fingerprint -sha256"
        ))
        .output()
        .map_err(|e| format!("openssl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if text.is_empty() {
        return Err(format!("no certificate on port {port}"));
    }
    Ok(text)
}

// ---- the run -----------------------------------------------------------------------------

/// What the probe measured of a fault.
struct Timing {
    login: Duration,
    page: Duration,
    ended: Duration,
}

/// What the rounds share.
struct Rig<'a> {
    client: &'a Client,
    key: &'a Path,
    dir: &'a Path,
    http: u16,
    https: u16,
    fast: u16,
    fingerprint: &'a str,
    certificate: &'a str,
    page: &'a [u8],
}

fn faults(lines: &[String]) -> usize {
    lines
        .iter()
        .filter(|l| l.contains("init: net ended: fault"))
        .count()
}

/// One fault of the network service and the way back (steps 2 to 7).
fn round(run: &mut qemu::Run, rig: &Rig<'_>, n: usize) -> Result<Timing, String> {
    // 2. A session with a terminal and a connection with keep-alive.
    let mut session = step(2, Session::open(rig.client, rig.key))?;
    let mut keep = step(2, KeepAlive::open(rig.http))?;
    let before = step(2, listing(run, &format!("before{n}")))?;
    let running = servers(&before);
    let names = ["dropbear", "nginx", "nginx-fast"].map(|name| (name, count_of(&before, name)));
    println!(
        "net-try restart: fault {n}: before it {} processes of the servers ({:?}), {} listening dropbear",
        running.len(),
        names,
        listeners(&before)
    );
    if names.iter().any(|(_, count)| *count == 0) || listeners(&before) != 1 {
        return Err(format!(
            "step 2: the servers are not all running before the fault: {names:?}"
        ));
    }
    let expected: Vec<u32> = running.iter().map(|p| p.pid).collect();
    let faults_before = faults(run.lines());
    let lines_before = run.lines().len();

    // 3. The fault.
    run.send("fast-echo 7 --crash")?;
    let at = Instant::now();
    step(
        3,
        wait_for(run, SSH_WITHIN, "the line of the fault", |lines| {
            faults(lines) > faults_before
        }),
    )?;
    pump(run, Duration::from_millis(300));
    if faults(run.lines()) != faults_before + 1 {
        return Err(format!(
            "step 3: {} lines `init: net ended: fault`, wanted one",
            faults(run.lines()) - faults_before
        ));
    }

    // 4. The servers end: the client sessions are closed and every process of the servers says the
    // line of the rule.
    step(
        4,
        wait_for(
            run,
            ENDS_WITHIN,
            "the lines of the rule of every server",
            |lines| {
                let said = rule_pids(&lines[lines_before..]);
                expected.iter().all(|pid| said.contains(pid))
            },
        )
        .map_err(|e| {
            format!(
                "{e}; the servers were {:?}, the rule was said by {:?}",
                running,
                rule_pids(&run.lines()[lines_before..])
            )
        }),
    )?;
    let deadline = Instant::now() + ENDS_WITHIN;
    while !session.ended() {
        if Instant::now() > deadline {
            return Err("step 4: the SSH session was still open".to_owned());
        }
        pump(run, Duration::from_millis(200));
    }
    if !keep.closed() {
        return Err("step 4: the HTTP connection with keep-alive was still open".to_owned());
    }
    let ended = at.elapsed();
    drop(session);
    println!(
        "net-try restart: fault {n}: the session, the connection and {} processes of the servers ended in {} ms (rule lines {})",
        expected.len(),
        ended.as_millis(),
        rule_pids(&run.lines()[lines_before..]).len()
    );

    // 5. The way back.
    let (mut login, mut page_time, mut page) = (None, None, Vec::new());
    loop {
        if page_time.is_none()
            && let Some(body) = quick_page(rig.http)
        {
            page_time = Some(at.elapsed());
            page = body;
        }
        if login.is_none() && try_login(rig.client, rig.key) {
            login = Some(at.elapsed());
        }
        if login.is_some() && page_time.is_some() {
            break;
        }
        if at.elapsed() > BACK_WITHIN {
            return Err(format!(
                "step 5: within {} s of the fault the login {} and the page on 80 {}",
                BACK_WITHIN.as_secs(),
                if login.is_some() {
                    "worked"
                } else {
                    "did not work"
                },
                if page_time.is_some() {
                    "came"
                } else {
                    "did not come"
                }
            ));
        }
        pump(run, Duration::from_millis(250));
    }
    let (login, page_time) = (login.unwrap_or_default(), page_time.unwrap_or_default());
    if page != rig.page {
        return Err("step 5: the page on 80 is not the one of before".to_owned());
    }
    let (_, fast_page) = step(5, page_after(run, rig.fast, BACK_WITHIN, at))?;
    if fast_page != rig.page {
        return Err("step 5: the page on 8080 is not the page on 80".to_owned());
    }
    let (tls, _) = step(5, https_get(rig.https))?;
    if tls != rig.page {
        return Err("step 5: the page on 443 is not the page on 80".to_owned());
    }
    let certificate = step(5, served_certificate(rig.https))?;
    if certificate != rig.certificate {
        return Err(format!(
            "step 5: the certificate on 443 is {certificate:?}, it was {:?}",
            rig.certificate
        ));
    }
    let host_key = step(5, host_key_now(rig.dir, rig.client.port))?;
    if host_key != rig.fingerprint {
        return Err(format!(
            "step 5: the host key is {host_key}, the console named {}",
            rig.fingerprint
        ));
    }
    println!(
        "net-try restart: fault {n}: the login came {} ms and the page on 80 {} ms after the fault; 443 (the same certificate) and 8080 answer, the host key is the same",
        login.as_millis(),
        page_time.as_millis()
    );

    // 6. The processes.
    let after = step(6, listing(run, &format!("after{n}")))?;
    for (name, count) in names {
        if name == "dropbear" {
            let listening = listeners(&after);
            if listening != 1 {
                return Err(format!(
                    "step 6: {listening} listening dropbear, wanted one"
                ));
            }
            continue;
        }
        let now = count_of(&after, name);
        if now != count {
            return Err(format!("step 6: {now} processes of {name}, wanted {count}"));
        }
    }
    if let Some(old) = servers(&after).iter().find(|p| expected.contains(&p.pid)) {
        return Err(format!(
            "step 6: the process {old:?} of before the fault is still there"
        ));
    }

    // 7. No idle circle; the shell of the console answers.
    let started_after = circle(&run.lines()[lines_before..], &expected);
    if started_after > CIRCLE_MAX {
        return Err(format!(
            "step 7: {started_after} lines of the rule from processes started after the fault, at most {CIRCLE_MAX}"
        ));
    }
    let mark = run.lines().len();
    run.send("echo ok-$((6*7))")?;
    step(
        7,
        wait_for(run, SSH_WITHIN, "the answer of the shell", |lines| {
            lines[mark..].iter().any(|l| l.trim() == "ok-42")
        }),
    )?;
    println!(
        "net-try restart: fault {n}: {started_after} lines of the rule from processes started after the fault; the shell answers"
    );
    Ok(Timing {
        login,
        page: page_time,
        ended,
    })
}

/// The image of the probe, with the loader that does not heal when `loader_break`.
fn build_image(loader_break: bool) -> Result<PathBuf, String> {
    let roots = pkg_probe::roots_path();
    let roots_text = roots.display().to_string();
    let name = if loader_break {
        IMAGE_LOADER_BREAK
    } else {
        IMAGE
    };
    let image = crate::write_boot_image_files(
        name,
        &programs(loader_break),
        BOOT_PROFILE,
        &[("STAFETO_PKG_ROOTS", &roots_text)],
        vec![crate::rootfs::fast_echo_file()],
    )?;
    check_built(&image)?;
    Ok(image)
}

/// The run: boots the image and makes the faults. The error of a step starts with `step N:`.
fn run_probe(machine: &'static qemu::Machine, loader_break: bool) -> Result<Vec<Timing>, String> {
    if machine.ram() < 2 << 30 {
        return Err(format!(
            "net-try restart needs a machine of 2 GiB, {} has {}",
            machine.name, machine.memory
        ));
    }
    let dir = crate::row_lock::own(&format!(
        "net-try-restart-{}",
        if loader_break { "loader" } else { "plain" }
    ))?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let good = crate::net_ssh::run_key()?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = probe_kernel(&programs(loader_break))?;
    probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    let image = build_image(loader_break)?;

    let host_ports = free_ports(OPEN.len())?;
    let forwards: Vec<Forward> = host_ports
        .iter()
        .zip(OPEN)
        .map(|(host, guest)| Forward {
            proto: Proto::Tcp,
            host: *host,
            guest,
        })
        .collect();
    let (ssh_port, http, https, fast) =
        (host_ports[0], host_ports[1], host_ports[2], host_ports[3]);
    let client = Client {
        port: ssh_port,
        dir: dir.to_path_buf(),
    };
    let mut cmd = qemu::on_cpus(2, || qemu::command(machine, &kernel.image, Some(&image)));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net_on(machine, &forwards));
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let started = Instant::now();
    let timings = (|| {
        // 1. The boot.
        let lines = console_lines(
            &mut run,
            &[
                ("the end of the start of the services", SERVICES_STARTED),
                ("the SSH host key", "ssh: host key SHA256:"),
                ("the certificate", "web: certificate "),
                ("nginx", "web: nginx on 80 and 443"),
                ("nginx-fast", "fast: nginx-fast on 8080"),
                ("the seed of the entropy service", "entropy: seeded"),
            ],
            BOOT_WITHIN,
        )
        .map_err(|e| format!("step 1: {e}"))?;
        let fingerprint = format!(
            "SHA256:{}",
            lines[1].split_once("SHA256:").map_or("", |(_, f)| f).trim()
        );
        let (_, page) = step(1, page_after(&mut run, http, BOOT_WITHIN, Instant::now()))?;
        let (_, fast_page) = step(1, page_after(&mut run, fast, BOOT_WITHIN, Instant::now()))?;
        let (tls, _) = step(1, https_get(https))?;
        if fast_page != page || tls != page {
            return Err("step 1: the pages of 80, 443 and 8080 differ".to_owned());
        }
        let certificate = step(1, served_certificate(https))?;
        step(
            1,
            login_after(&mut run, &client, &good, SSH_WITHIN, Instant::now()),
        )?;
        let first = step(1, host_key_now(&dir, ssh_port))?;
        if first != fingerprint {
            return Err(format!(
                "step 1: the host key is {first}, the console named {fingerprint}"
            ));
        }
        // The shell of the console is up.
        let mark = run.lines().len();
        run.send("echo up-$((6*7))")?;
        step(
            1,
            wait_for(&mut run, SSH_WITHIN, "the shell of the console", |lines| {
                lines[mark..].iter().any(|l| l.trim() == "up-42")
            }),
        )?;
        println!(
            "net-try restart: the boot of the image is good: three pages, the login, the host key {fingerprint}"
        );

        let rig = Rig {
            client: &client,
            key: &good,
            dir: &dir,
            http,
            https,
            fast,
            fingerprint: &fingerprint,
            certificate: &certificate,
            page: &page,
        };
        let mut timings = Vec::new();
        for n in 1..=ROUNDS {
            timings.push(round(&mut run, &rig, n)?);
        }
        // 9. No other fault.
        let said = faults(run.lines());
        if said != ROUNDS {
            return Err(format!(
                "step 9: {said} lines `init: net ended: fault`, wanted {ROUNDS}"
            ));
        }
        Ok::<Vec<Timing>, String>(timings)
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    let timings = timings?;
    // The kernel says `process fault:` for each fault of the network service (the two the probe
    // makes); any other fault, panic or lack of memory fails it.
    let faulted = output
        .lines
        .iter()
        .filter(|l| l.contains("process fault:"))
        .count();
    if faulted != ROUNDS {
        return Err(format!(
            "step 9: {faulted} lines `process fault:`, wanted the {ROUNDS} of the network service"
        ));
    }
    if let Some(line) = output
        .lines
        .iter()
        .find(|l| l.contains("KERNEL PANIC") || l.contains("out of memory"))
    {
        return Err(format!("step 9: the console shows {line:?}"));
    }
    println!(
        "net-try restart: passed in {:.0} s",
        started.elapsed().as_secs_f64()
    );
    Ok(timings)
}

/// `cargo xtask net-try restart [tcg]` and `... restart breaks`.
pub fn command(args: &[String]) -> Result<(), String> {
    let (breaks, args) = match args {
        [first, rest @ ..] if first == "breaks" => (true, rest),
        _ => (false, args),
    };
    let machine = match args {
        [] => &qemu::VIRT_2G,
        [name] if name == "tcg" => &qemu::VIRT_2G,
        _ => {
            return Err("usage: cargo xtask net-try restart [breaks] [tcg]".to_owned());
        }
    };
    if breaks {
        return breaks_run(machine);
    }
    let timings = run_probe(machine, false)?;
    for (n, t) in timings.iter().enumerate() {
        println!(
            "net-try restart: fault {}: login {} ms, page on 80 {} ms, servers ended in {} ms",
            n + 1,
            t.login.as_millis(),
            t.page.as_millis(),
            t.ended.as_millis()
        );
    }
    Ok(())
}

/// A build that must fail the probe at one of the steps `steps`: the error names the step.
fn must_fail(
    what: &str,
    machine: &'static qemu::Machine,
    loader_break: bool,
    steps: &[u32],
) -> Result<(), String> {
    match run_probe(machine, loader_break) {
        Ok(_) => Err(format!(
            "net-try restart breaks: {what} did not fail the probe"
        )),
        Err(e) if steps.iter().any(|n| e.starts_with(&format!("step {n}:"))) => {
            println!("net-try restart breaks: {what} fails the probe: {e}");
            Ok(())
        }
        Err(e) => Err(format!(
            "net-try restart breaks: {what} failed the probe at the wrong place (wanted a step of {steps:?}): {e}"
        )),
    }
}

/// The two builds that fail the probe. The break of the library goes in through
/// `STAFETO_LAYER_EXTRA_FEATURES` of the builder of libc.so (a run of this command in a child
/// process), and libc.so is built again as it was at the end.
fn breaks_run(machine: &'static qemu::Machine) -> Result<(), String> {
    must_fail(
        "the loader that does not heal the session of the network service",
        machine,
        true,
        &[5, 7],
    )?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = Command::new(&exe)
        .args(["net-try", "restart"])
        .env("STAFETO_LAYER_EXTRA_FEATURES", BREAK_LIBRARY)
        .output()
        .map_err(|e| e.to_string())?;
    let text =
        String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    let restored = Command::new(&exe)
        .arg("libc-so")
        .status()
        .map_err(|e| e.to_string())?;
    if !restored.success() {
        return Err("net-try restart breaks: libc.so was not built again".to_owned());
    }
    if out.status.success() {
        return Err(format!(
            "net-try restart breaks: {BREAK_LIBRARY} did not fail the probe"
        ));
    }
    let error = text
        .lines()
        .rev()
        .find(|l| l.starts_with("xtask: step "))
        .unwrap_or("");
    if ![4, 5].iter().any(|n| error.contains(&format!("step {n}:"))) {
        return Err(format!(
            "net-try restart breaks: {BREAK_LIBRARY} failed the probe at the wrong place: {error:?}; the end of the output: {:?}",
            text.lines().rev().take(8).collect::<Vec<_>>()
        ));
    }
    println!("net-try restart breaks: {BREAK_LIBRARY} fails the probe: {error}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|l| (*l).to_owned()).collect()
    }

    #[test]
    fn the_rule_lines_name_their_pids_even_when_two_are_glued() {
        let said = lines(&[
            "posix: network service gone, process 17 ends (75)",
            "x posix: network service gone, process 23 ends (75)posix: network service gone, process 31 ends (75)",
            "an ordinary line",
        ]);
        assert_eq!(rule_pids(&said), vec![17, 23, 31]);
    }

    #[test]
    fn a_listing_gives_the_pid_the_parent_and_the_program() {
        let said = lines(&[
            "before1 12 1 /bin/dropbear -F -s -j -k -w -r /etc/key",
            "before1 40 12 /bin/dropbear -F -s -j -k -w -r /etc/key",
            "before1 41 7 /bin/nginx -c /etc/nginx/nginx-try.conf",
            "before1 42 41 /bin/nginx-fast -c /x",
            "after1 99 1 /bin/nginx",
            "before1 7 1 ",
        ]);
        let all = parse_processes(&said, "before1");
        assert_eq!(all.len(), 5);
        assert_eq!(servers(&all).len(), 4);
        assert_eq!(count_of(&all, "nginx"), 1);
        // The session is a child of the listener.
        assert_eq!(listeners(&all), 1);
    }

    #[test]
    fn the_circle_counts_the_rule_of_new_processes_only() {
        let said = lines(&[
            "posix: network service gone, process 17 ends (75)",
            "posix: network service gone, process 90 ends (75)",
            "posix: network service gone, process 91 ends (75)",
        ]);
        assert_eq!(circle(&said, &[17]), 2);
    }

    #[test]
    fn the_images_of_the_probe_are_twins_of_the_try_out() {
        assert!(is_image(IMAGE) && is_image(IMAGE_LOADER_BREAK));
        assert!(!is_image(crate::net_try::IMAGE));
        assert_eq!(crate::rootfs::twin(IMAGE), crate::net_try::IMAGE);
        assert_eq!(
            crate::rootfs::twin(IMAGE_LOADER_BREAK),
            crate::net_try::IMAGE
        );
    }

    fn netd_features(list: &[ImageProgram]) -> Vec<&'static [&'static str]> {
        list.iter().filter(|p| p.1 == "netd").map(|p| p.3).collect()
    }

    /// The method CRASH of the network service is in the image of the probe alone: the images of
    /// EC2 and the plain image of `net-try` build the service with no feature `probe`.
    #[test]
    fn only_the_image_of_the_probe_has_the_crash_method_in_its_network_service() {
        for (name, list) in [
            ("aws plain", crate::aws_program_list(false, false)),
            ("aws layered", crate::aws_program_list(true, false)),
            ("net-try plain", crate::aws_qemu_program_list(false, false)),
            ("net-try layered", crate::aws_qemu_program_list(true, false)),
        ] {
            let all = netd_features(&list);
            assert!(!all.is_empty(), "{name} has no netd");
            assert!(
                all.iter().all(|f| !f.contains(&"probe")),
                "{name} builds netd with the feature probe"
            );
        }
        for loader_break in [false, true] {
            let all = netd_features(&programs(loader_break));
            assert!(!all.is_empty() && all.iter().all(|f| f.contains(&"probe")));
        }
        let broken = programs(true);
        assert!(
            broken
                .iter()
                .any(|p| p.1 == "loader" && p.3.contains(&BREAK_LOADER))
        );
        assert!(
            programs(false)
                .iter()
                .all(|p| p.1 != "loader" || !p.3.contains(&BREAK_LOADER))
        );
    }
}
