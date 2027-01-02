// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the boot data of the VPN image (`cargo xtask vpn-boot-data [break]`): the VPN
//! image on QEMU's user network with the fake of the instance metadata service on the host
//! behind `guestfwd` (the way of `net-ec2-key`), one boot for each case:
//!
//! * `ok`: the token, the user data, two peers; the probe calls of init (a deadline too far
//!   ahead, an object of a wrong size, a second call after the answer) are refused with the codes
//!   of the protocol, and after the answer no request reaches the fake;
//! * `slow`: the fake refuses the first three connections (a slow start of the service);
//! * `nodata` (404), `denied` (401): the line a person can act on, `wgd` never attaches;
//! * `big` (16 384 bytes) fits, `over` (16 385) is its own error;
//! * `cut`: the connection is cut in the middle of the body once;
//! * `restart`: the network service faults once it holds the token, init starts the exchange over
//!   with the same deadline, and the data comes;
//! * `silent`: the fake never answers for the whole window; init kills the entropy service 5 s in
//!   and restarts it while the window runs, nothing is reported silent or broken, the line of the
//!   deadline comes, and no request reaches the fake after it.
//!
//! `break` runs `ok` on an image whose network service keeps its latch open after the answer; the
//! second call is then accepted, goes out to the fake, and the probe must fail on it.
//!
//! The fake is `cargo xtask vpn-boot-data-imds DIR`: one connection on stdin and stdout, the
//! case from `DIR/mode`, a line in `DIR/log` for each request.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::net_probe::{ENTROPY, RAM, RNG};
use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, build_boot_image, net::NETD_STACK_SIZE,
    probe_kernel, qemu,
};

const IMDS: &str = "169.254.169.254";
const TOKEN: &str = "AQAEAVPNTOKENxtask0123456789abcdefghijklmnopqrstuvwxyz==";
const K1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
/// The public key of the peer `lib/wg/examples/peer.rs` (private key 0x01 repeated).
pub const PEER: &str = "pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk=";
const K2: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

/// `/etc/netd.conf` of the images: an address on a /28 of QEMU's network, so that the metadata
/// service is off the link.
pub const NETD_CONF: &[u8] = b"address 169.254.169.5/28\ngateway 169.254.169.2\nswitch 1\n";

/// `/etc/netd.conf` of the image of `efi-identity`: the network of QEMU's user mode is
/// 169.0.0.0/8, so that the metadata service (169.254.169.254) is behind `guestfwd` and the host
/// the peer's datagrams come from (169.0.0.2) is outside 169.254.0.0/16, to which the switch
/// refuses every frame of the tunnel service.
pub const NETD_CONF_WIDE: &[u8] = b"address 169.0.0.5/8\ngateway 169.0.0.2\nswitch 1\n";

/// `/etc/netd.conf` of the twin of the VPN image in `vpn-writes`: the service's address is on the
/// /24 169.0.2.0 of QEMU's network (169.0.0.0/8, whose host is 169.0.2.2), so that the echo server
/// of the host (169.0.3.100) lies outside the subnet the tunnel service keeps its peers away from,
/// and the metadata service (169.254.169.254) is reached through the gateway.
pub const NETD_CONF_TWIN: &[u8] = b"address 169.0.2.5/24\ngateway 169.0.2.2\nswitch 1\n";

/// `/etc/netd.conf` of the VPN image of EC2: the lease gives the address, the switch has the one
/// consumer, the tunnel service.
pub const NETD_CONF_AWS: &[u8] = b"switch 1\n";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Case {
    Ok,
    Slow,
    NoData,
    Denied,
    Big,
    Over,
    Cut,
    Restart,
    Silent,
    Hang,
}

impl Case {
    const ALL: [Case; 10] = [
        Case::Ok,
        Case::Slow,
        Case::NoData,
        Case::Denied,
        Case::Big,
        Case::Over,
        Case::Cut,
        Case::Restart,
        Case::Silent,
        Case::Hang,
    ];

    fn name(self) -> &'static str {
        match self {
            Case::Ok => "ok",
            Case::Slow => "slow",
            Case::NoData => "nodata",
            Case::Denied => "denied",
            Case::Big => "big",
            Case::Over => "over",
            Case::Cut => "cut",
            Case::Restart => "restart",
            Case::Silent => "silent",
            Case::Hang => "hang",
        }
    }
}

// ---- the fake --------------------------------------------------------------------

/// The user data of the case: two peers, or the size that is asked for.
fn user_data(case: &str) -> Vec<u8> {
    // The cases of `efi-identity`: the peer of `lib/wg/examples/peer.rs`, with and without the
    // line `identity boot`.
    match case {
        "identity" => return format!("peer {PEER} 10.8.0.2\n").into_bytes(),
        "identity-boot" => return format!("identity boot\npeer {PEER} 10.8.0.2\n").into_bytes(),
        _ => {}
    }
    let mut text = format!("# the probe\npeer {K2} 10.8.0.2\npeer {K1} 10.8.0.3\n").into_bytes();
    let size = match case {
        "big" => 16384,
        "over" => 16385,
        _ => return text,
    };
    text.push(b'#');
    text.resize(size, b'x');
    text
}

fn respond(head: &[u8], dir: &Path, case: &str, index: usize) -> (Option<Vec<u8>>, String) {
    let text = String::from_utf8_lossy(head);
    let mut first = text.split("\r\n").next().unwrap_or("").split(' ');
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let header = |name: &str| {
        text.split("\r\n").find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    };
    let reply = |code: u16, reason: &str, body: &[u8], cut: bool| {
        let mut out = format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(if cut { &body[..body.len() / 2] } else { body });
        out
    };
    if case == "slow" && index < 3 {
        return (None, format!("connection {index} refused"));
    }
    if case == "silent" {
        return (None, format!("{method} {path} silent"));
    }
    if method == "PUT" && path == "/latest/api/token" {
        let ok = header("x-aws-ec2-metadata-token-ttl-seconds")
            .and_then(|t| t.parse::<u32>().ok())
            .is_some_and(|t| (1..=21600).contains(&t));
        return if ok {
            (
                Some(reply(200, "OK", TOKEN.as_bytes(), false)),
                "PUT token -> 200".to_owned(),
            )
        } else {
            (
                Some(reply(400, "Bad Request", b"", false)),
                "PUT token -> 400".to_owned(),
            )
        };
    }
    let token = header("x-aws-ec2-metadata-token").is_some_and(|t| t == TOKEN);
    if method != "GET" || path != "/latest/user-data" || !token {
        return (
            Some(reply(401, "Unauthorized", b"", false)),
            format!("{method} {path} token={token} -> 401"),
        );
    }
    match case {
        "nodata" => (
            Some(reply(404, "Not Found", b"", false)),
            "GET user-data -> 404".to_owned(),
        ),
        "denied" => (
            Some(reply(401, "Unauthorized", b"", false)),
            "GET user-data -> 401".to_owned(),
        ),
        "cut" if !dir.join("cut-done").exists() => {
            let _ = std::fs::write(dir.join("cut-done"), "");
            (
                Some(reply(200, "OK", &user_data("ok"), true)),
                "GET user-data -> cut".to_owned(),
            )
        }
        _ => {
            let body = user_data(case);
            let line = format!("GET user-data -> 200 {} bytes", body.len());
            (Some(reply(200, "OK", &body, false)), line)
        }
    }
}

/// `cargo xtask vpn-boot-data-imds DIR`: one connection of the guest on stdin and stdout.
pub fn imds_command(args: &[String]) -> Result<(), String> {
    let [dir] = args else {
        return Err("usage: cargo xtask vpn-boot-data-imds DIR".to_owned());
    };
    let dir = Path::new(dir);
    let case = std::fs::read_to_string(dir.join("mode")).unwrap_or_default();
    let case = case.trim();
    let count = dir.join("count");
    let index = std::fs::read_to_string(&count)
        .ok()
        .and_then(|t| t.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let _ = std::fs::write(&count, (index + 1).to_string());
    let mut head = Vec::new();
    let mut chunk = [0u8; 512];
    let mut stdin = std::io::stdin();
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 8192 {
        let n = stdin.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..n]);
    }
    let (answer, line) = respond(&head, dir, case, index);
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("log"))
        .map_err(|e| format!("log: {e}"))?;
    writeln!(log, "{line}").map_err(|e| format!("log: {e}"))?;
    match answer {
        Some(bytes) => {
            let mut out = std::io::stdout();
            out.write_all(&bytes)
                .and_then(|()| out.flush())
                .map_err(|e| format!("write: {e}"))
        }
        // No answer: a refused connection ends at once, a silent one waits for the guest to
        // give up (at most 90 s).
        None if case == "silent" => {
            let until = Instant::now() + Duration::from_secs(90);
            while Instant::now() < until {
                if stdin.read(&mut chunk).map_or(true, |n| n == 0) {
                    break;
                }
            }
            Ok(())
        }
        None => Ok(()),
    }
}

// ---- the probe ----------------------------------------------------------------------

pub struct Fake {
    dir: PathBuf,
}

impl Fake {
    /// A directory for each case, and one more for its break: ci runs the jobs at the same time,
    /// and the log of a shared directory would hold the requests of two guests.
    fn new(case: Case, break_run: bool) -> Result<Fake, String> {
        let of = if break_run { "-break" } else { "" };
        Fake::in_dir(&format!("vpn-boot-data-{}{of}", case.name()), case.name())
    }

    /// The fake in `target/<name>` serving the case `mode` (`user_data`).
    pub fn in_dir(name: &str, mode: &str) -> Result<Fake, String> {
        let dir = crate::root().join("target").join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::fs::write(dir.join("mode"), mode).map_err(|e| format!("mode: {e}"))?;
        std::fs::write(dir.join("log"), "").map_err(|e| format!("log: {e}"))?;
        Ok(Fake { dir })
    }

    pub fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub fn netdev(&self) -> Result<String, String> {
        self.netdev_in("169.254.169.0/24")
    }

    /// The user network `net` with the metadata service behind `guestfwd`. The address of the
    /// metadata service must lie in `net`.
    pub fn netdev_in(&self, net: &str) -> Result<String, String> {
        let exe = std::env::current_exe().map_err(|e| format!("the path of xtask: {e}"))?;
        let command = format!(
            "{} vpn-boot-data-imds {}",
            exe.display(),
            self.dir.display()
        );
        if command.contains(',') {
            return Err(format!("a comma in the command of the fake: {command}"));
        }
        Ok(format!(
            "user,id=n0,net={net},guestfwd=tcp:{IMDS}:80-cmd:{command}"
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Image {
    Plain,
    Crash,
    Break,
    /// The network service hangs inside the first call and init kills it.
    Hang,
    /// The same with init's old order: the kill waits behind the worker's call.
    HangBreak,
}

fn programs(image: Image) -> Vec<ImageProgram> {
    let netd: &'static [&'static str] = match image {
        Image::Plain => &["boot-peers"],
        Image::Crash => &["boot-crash-once"],
        Image::Break => &["break-boot-data-after-window"],
        Image::Hang | Image::HangBreak => &["boot-hang-once"],
    };
    let init: &'static [&'static str] = match image {
        Image::HangBreak => &[
            "table-vpn",
            "vpn-boot-probe",
            "break-boot-kill-behind-worker",
        ],
        _ => &["table-vpn", "vpn-boot-probe"],
    };
    vec![
        ("init", "init", INIT_STACK_SIZE, init),
        RAM,
        RNG,
        ENTROPY,
        ("netd", "netd", NETD_STACK_SIZE, netd),
        ("wgd", "wgd", 512 * 1024, &["boot-peers"]),
    ]
}

fn image_name(image: Image) -> &'static str {
    match image {
        Image::Plain => "boot-vpn-data.img",
        Image::Crash => "boot-vpn-data-crash.img",
        Image::Break => "boot-vpn-data-break.img",
        Image::Hang => "boot-vpn-data-hang.img",
        Image::HangBreak => "boot-vpn-data-hangbreak.img",
    }
}

fn find(lines: &[String], what: &str) -> Option<usize> {
    lines.iter().position(|l| l.contains(what))
}

fn count(lines: &[String], what: &str) -> usize {
    lines.iter().filter(|l| l.contains(what)).count()
}

/// Boots the image with the fake in `case` and checks what the case says.
fn run_case(case: Case, image: Image, break_run: bool) -> Result<(), String> {
    let programs: &'static [ImageProgram] = Box::leak(programs(image).into_boxed_slice());
    let image_path = build_boot_image(image_name(image), programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let fake = Fake::new(case, break_run)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image_path));
    cmd.args(["-smp", "2"]);
    cmd.args(qemu::HEADLESS);
    let mut net_args = qemu::net(&[]);
    if net_args.get(1).is_none_or(|n| !n.starts_with("user,id=n0")) {
        return Err(format!(
            "the user network of the probe changed: {net_args:?}"
        ));
    }
    net_args[1] = fake.netdev()?;
    cmd.args(net_args);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = steps(&mut run, &fake, case, break_run);
    let output = run.stop();
    if result.is_err() {
        let from = output.lines.len().saturating_sub(40);
        println!(
            "vpn-boot-data {}: the last lines of the console:",
            case.name()
        );
        for line in &output.lines[from..] {
            println!("  {line}");
        }
        println!(
            "vpn-boot-data {}: the log of the fake: {:?}",
            case.name(),
            fake.log()
        );
    }
    result?;
    if output
        .lines
        .iter()
        .any(|l| l.contains(TOKEN) || l.contains(K1) || l.contains(K2))
    {
        return Err("the token or a key of the user data reached the console".into());
    }
    if output
        .lines
        .iter()
        .any(|l| l.contains("process fault:") && !(case == Case::Restart))
    {
        return Err("a process faulted".into());
    }
    Ok(())
}

fn steps(run: &mut qemu::Run, fake: &Fake, case: Case, break_run: bool) -> Result<(), String> {
    let wait = Duration::from_secs(150);
    run.expect("init: services started", crate::BOOT_TIMEOUT)?;
    if break_run && case == Case::Hang {
        return steps_break_kill(run);
    }
    match case {
        Case::Ok | Case::Slow | Case::Big | Case::Cut | Case::Restart | Case::Hang => {
            run.expect_seen("vpn: user data read, 1 peers", Duration::from_secs(1))
                .ok();
            let peers = 2;
            let line = format!("vpn: user data read, {peers} peers");
            run.expect_seen(&line, wait)?;
            run.expect_seen("wgd: ready", wait)?;
            if case == Case::Ok {
                run.expect_seen(
                    "init: boot probe: a deadline too far ahead is answered 706",
                    wait,
                )?;
                run.expect_seen(
                    "init: boot probe: an object of a wrong size is answered 739",
                    wait,
                )?;
                let second = "init: boot probe: a second call after the answer is answered 724";
                if run.expect_seen(second, wait).is_err() {
                    return Err("a second call after the answer was accepted".into());
                }
                let log = fake.log();
                if log
                    != [
                        "PUT token -> 200".to_owned(),
                        format!("GET user-data -> 200 {} bytes", user_data("ok").len()),
                    ]
                {
                    return Err(format!("the requests of the exchange: {log:?}"));
                }
                // No request reaches the fake after the answer.
                std::thread::sleep(Duration::from_secs(4));
                if fake.log().len() != log.len() {
                    return Err("a request reached the metadata service after the answer".into());
                }
            }
            let log = fake.log();
            match case {
                Case::Slow if count(&log, "refused") < 3 => {
                    return Err(format!("the slow start was not retried: {log:?}"));
                }
                Case::Cut if count(&log, "-> cut") != 1 => {
                    return Err(format!("the cut did not happen once: {log:?}"));
                }
                Case::Hang => {
                    // The hung life answered nothing and sent nothing: one exchange in the log.
                    if log.len() != 2 {
                        return Err(format!("the exchange after the hang: {log:?}"));
                    }
                    let lines = run.lines();
                    let ended = find(lines, "init: net ")
                        .ok_or("init did not act on the hung network service")?;
                    let data = find(lines, "vpn: user data read").ok_or("no user data")?;
                    if ended > data {
                        return Err("the data came before init acted on the network service".into());
                    }
                    let kill = find(lines, "init: boot probe: killed entropy")
                        .ok_or("the probe did not restart another service")?;
                    if !lines[kill..].iter().any(|l| l.contains("entropy: seeded")) {
                        return Err("another service did not restart while the service hung".into());
                    }
                }
                Case::Restart => {
                    if count(&log, "PUT token -> 200") < 2 {
                        return Err(format!("no second exchange after the restart: {log:?}"));
                    }
                    if find(run.lines(), "init: net ").is_none() {
                        return Err("init did not report the end of the network service".into());
                    }
                }
                Case::Big if !log.iter().any(|l| l.contains("16384 bytes")) => {
                    return Err(format!("the 16 KiB were not served: {log:?}"));
                }
                _ => {}
            }
        }
        Case::NoData | Case::Denied | Case::Over | Case::Silent => {
            let line = match case {
                Case::NoData => {
                    "vpn: no user data: add one line \"peer <public key> 10.8.0.2\" and start the instance again"
                }
                Case::Denied => {
                    "vpn: the metadata service refused the request: allow IMDSv2 on the instance and start it again"
                }
                Case::Over => {
                    "vpn: the user data is not a text of at most 16 KiB: replace it with peer lines and start the instance again"
                }
                _ => "vpn: the metadata service did not answer for 60 seconds",
            };
            run.expect_seen(line, Duration::from_secs(200))?;
            if case == Case::Silent {
                let lines = run.lines().to_vec();
                let kill = find(&lines, "init: boot probe: killed entropy")
                    .ok_or("the probe did not restart another service")?;
                let end = find(&lines, line).ok_or("no line of the deadline")?;
                let seeded = lines[kill..end]
                    .iter()
                    .filter(|l| l.contains("entropy: seeded"))
                    .count();
                if seeded == 0 {
                    return Err("the entropy service did not restart while the window ran".into());
                }
                if lines
                    .iter()
                    .any(|l| l.contains("went silent") || l.contains("broken"))
                {
                    return Err("init reported a service silent or broken during the window".into());
                }
            }
            let log = fake.log();
            std::thread::sleep(Duration::from_secs(6));
            if fake.log().len() != log.len() {
                return Err("a request reached the metadata service after the end".into());
            }
            if run
                .lines()
                .iter()
                .any(|l| l.contains("wgd: ready") || l.contains("wgd: generation"))
            {
                return Err("wgd answered packets with no valid user data".into());
            }
        }
    }
    let _ = break_run;
    Ok(())
}

fn image_of(case: Case) -> Image {
    match case {
        Case::Restart => Image::Crash,
        Case::Hang => Image::Hang,
        _ => Image::Plain,
    }
}

/// The break of init's old order (the kill of the network service waits behind the worker's
/// call): the sign of its own fault is that the watchdog fired and said it killed the service,
/// and then no second instance of the service started and the entropy service that the probe
/// killed did not restart, for 40 s: the worker is stuck in its call. Any other end is not
/// this fault.
fn steps_break_kill(run: &mut qemu::Run) -> Result<(), String> {
    run.expect_seen("init: boot probe: killed entropy", Duration::from_secs(60))
        .map_err(|e| format!("the probe did not start its kill: {e}"))?;
    let fired = |lines: &[String]| {
        lines
            .iter()
            .any(|l| l.starts_with("init: net went silent, kill asked"))
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while !fired(run.lines()) {
        if Instant::now() > deadline {
            return Err("the watchdog did not fire on the hung network service".into());
        }
        let _ = run.expect("\u{1}never", Duration::from_secs(1));
    }
    let _ = run.expect("\u{1}never", Duration::from_secs(40));
    let lines = run.lines().to_vec();
    let started = count(&lines, "net: static ");
    let killed = find(&lines, "init: boot probe: killed entropy").unwrap_or(usize::MAX);
    let restarted_entropy = lines
        .get(killed..)
        .is_some_and(|l| l.iter().any(|x| x.contains("entropy: seeded")));
    let data = lines.iter().any(|l| l.contains("vpn: "));
    if started == 1 && !restarted_entropy && !data {
        return Err(
            "the kill of the network service waits behind the worker: netd not killed after the watchdog fired, the other service not restarted"
                .into(),
        );
    }
    Ok(())
}

/// `cargo xtask vpn-boot-data [break|break-kill|CASE...]`.
pub fn command(args: &[String]) -> Result<(), String> {
    match args {
        [] => {
            let start = Instant::now();
            for case in Case::ALL {
                let image = image_of(case);
                run_case(case, image, false)
                    .map_err(|e| format!("vpn-boot-data {}: {e}", case.name()))?;
                println!("vpn-boot-data {}: ok", case.name());
            }
            println!(
                "vpn-boot-data passed in {:.0} s",
                start.elapsed().as_secs_f64()
            );
            Ok(())
        }
        [a] if a == "break" => match run_case(Case::Ok, Image::Break, true) {
            Err(e)
                if e.contains("a second call after the answer was accepted")
                    || e.contains("a request reached the metadata service after the answer")
                    || e.contains("the requests of the exchange") =>
            {
                println!("vpn-boot-data break: caught: {e}");
                Ok(())
            }
            Err(e) => Err(format!(
                "vpn-boot-data break: the probe failed for another reason: {e}"
            )),
            Ok(()) => Err("vpn-boot-data break: the probe passed with the latch open".into()),
        },
        [a] if a == "break-kill" => match run_case(Case::Hang, Image::HangBreak, true) {
            Err(e) if e.contains("the kill of the network service waits behind the worker") => {
                println!("vpn-boot-data break-kill: caught: {e}");
                Ok(())
            }
            Err(e) => Err(format!(
                "vpn-boot-data break-kill: the probe failed for another reason: {e}"
            )),
            Ok(()) => Err(
                "vpn-boot-data break-kill: the probe passed with the kill behind the worker".into(),
            ),
        },
        names => {
            for name in names {
                let case = Case::ALL
                    .into_iter()
                    .find(|c| c.name() == name)
                    .ok_or_else(|| {
                        format!(
                            "usage: cargo xtask vpn-boot-data [break|CASE...], CASE one of {}",
                            Case::ALL.map(Case::name).join(" ")
                        )
                    })?;
                let image = image_of(case);
                run_case(case, image, false)
                    .map_err(|e| format!("vpn-boot-data {}: {e}", case.name()))?;
                println!("vpn-boot-data {}: ok", case.name());
            }
            Ok(())
        }
    }
}
