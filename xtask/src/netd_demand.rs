// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask netd-demand`: the sliding maximum of the demand of the network switch's periodic
//! thread (stafeto#1259). The image is that of `fast-probe switch` (one network device, the
//! switch with `switch 8`, `nginx-fast` under nobody as its consumer) with the network service
//! built with `demand-record`: every activation of the switch thread is one record in a ring of
//! the service (`netd::demand`, which says how the windows are taken). The first `posix-net stat`
//! opens the window and the second ends it, both while the load runs; the third, after the load,
//! makes the service say what the sliding windows of 250 us to 16 ms hold, which holds its stack
//! for a long turn.

use std::net::{SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::qemu::{self, Forward, Proto};
use crate::{
    BOOT_PROFILE, ImageProgram, build_boot_image, busybox_build, fast_nginx, fast_switch,
    nano_build, probe_kernel, relibc,
};

/// The images: with the record, without it (for the cost), and with a ring too short.
pub const IMAGE: &str = "boot-netd-demand.img";
pub const IMAGE_OFF: &str = "boot-netd-demand-off.img";
pub const IMAGE_BREAK: &str = "boot-netd-demand-break.img";

pub fn is_image(name: &str) -> bool {
    name == IMAGE || name == IMAGE_OFF || name == IMAGE_BREAK
}

const USAGE: &str = "usage: cargo xtask netd-demand [short | break | hvf ceiling|half|flood [--off] [--seconds N] [--rate N] | show FILE]";

/// Four workers, as `fast-probe switch` starts them.
const CONF: &str = "/etc/nginx/nginx-fast-4.conf";
/// The path the loads take.
const PATH: &str = "/10k.bin";
const STEP: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Load {
    /// `wrk` with 64 connections: nginx-fast at what this host gives.
    Ceiling,
    /// `vegeta` at a fixed rate (`--rate`, half of the ceiling).
    Half,
    /// Datagrams of 18 bytes from the host to a port nobody holds, with no pause.
    Flood,
}

struct Options {
    load: Load,
    record: bool,
    seconds: u32,
    rate: u32,
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("short") if args.len() == 1 => short(IMAGE, &["demand-record"]),
        Some("break") if args.len() == 1 => {
            match short(IMAGE_BREAK, &["break-demand-ring-small"]) {
                Err(e) if e.contains(NO_MAXIMUM) => {
                    println!("netd-demand break: the run with drops was refused");
                    Ok(())
                }
                Err(e) => Err(e),
                Ok(()) => Err("netd-demand break: a ring of 64 records passed".to_owned()),
            }
        }
        Some("show") if args.len() == 2 => {
            let text =
                std::fs::read_to_string(&args[1]).map_err(|e| format!("{}: {e}", args[1]))?;
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            report(&lines).map(drop)
        }
        Some("hvf") if args.len() >= 2 => hvf(&options(&args[1..])?),
        _ => Err(USAGE.to_owned()),
    }
}

fn options(args: &[String]) -> Result<Options, String> {
    let load = match args.first().map(String::as_str) {
        Some("ceiling") => Load::Ceiling,
        Some("half") => Load::Half,
        Some("flood") => Load::Flood,
        _ => return Err(USAGE.to_owned()),
    };
    let mut found = Options {
        load,
        record: true,
        seconds: 5,
        rate: 0,
    };
    let mut rest = args[1..].iter();
    while let Some(flag) = rest.next() {
        let mut number = || {
            rest.next()
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| USAGE.to_owned())
        };
        match flag.as_str() {
            "--off" => found.record = false,
            "--seconds" => found.seconds = number()?,
            "--rate" => found.rate = number()?,
            _ => return Err(USAGE.to_owned()),
        }
    }
    if found.load == Load::Half && found.rate == 0 {
        return Err("netd-demand hvf half takes --rate, half of the ceiling".to_owned());
    }
    Ok(found)
}

/// The programs of the image: those of `fast-probe switch` with netd's features `features`.
fn programs(features: &'static [&'static str]) -> &'static [ImageProgram] {
    let mut list = fast_nginx::programs(fast_nginx::Kind::Switch).to_vec();
    for program in &mut list {
        if program.0 == "netd" {
            program.3 = features;
        }
    }
    Box::leak(list.into_boxed_slice())
}

struct Guest {
    run: qemu::Run,
    nginx: SocketAddr,
    udp: u16,
    stats: u32,
}

/// Starts the guest with nginx-fast in it, gives it to `body` and ends it on every way out; the
/// lines of the console follow what `body` gave.
fn with_guest<T>(
    machine: &'static qemu::Machine,
    name: &'static str,
    features: &'static [&'static str],
    icount: bool,
    body: impl FnOnce(&mut Guest) -> Result<T, String>,
) -> Result<(T, Vec<String>), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    crate::probe_ca::ensure(false)?;
    let programs = programs(features);
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let port = crate::net_curl::free_tcp_port()?;
    let udp = fast_switch::free_udp_port()?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[
        Forward {
            proto: Proto::Tcp,
            host: port,
            guest: 80,
        },
        Forward {
            proto: Proto::Udp,
            host: udp,
            guest: 9,
        },
    ]));
    if icount {
        cmd.args(["-icount", "shift=4,sleep=on"]);
    }
    let mut guest = Guest {
        run: qemu::Run::start(cmd, qemu::Input::Pipe)?,
        nginx: ([127, 0, 0, 1], port).into(),
        udp,
        stats: 0,
    };
    let result = fast_switch::booted(&mut guest.run)
        .and_then(|()| fast_nginx::started(&mut guest.run, CONF))
        .and_then(|_| body(&mut guest));
    // `stop` kills the emulator and waits for it.
    let output = guest.run.stop();
    Ok((result?, output.lines))
}

impl Guest {
    /// One `posix-net stat`, which steps the service's record.
    fn stat(&mut self) -> Result<(), String> {
        self.stats += 1;
        let tag = format!("stat{}", self.stats);
        self.run.send("posix-net stat")?;
        crate::nginx_probe::marker(&mut self.run, &tag, STEP)
    }

    /// Ends the window; the sums wait for `report`.
    fn end_window(&mut self) -> Result<(), String> {
        self.stat()
    }

    /// Asks for the sums of the ended window and waits for them.
    fn report(&mut self) -> Result<(), String> {
        self.stat()?;
        // The service says its lines after it answered the command, so they may come before or
        // after the marker of the shell.
        let said = |l: &str| l.contains("netd: demand own ");
        if !self.run.lines().iter().any(|l| said(l)) {
            self.run
                .expect_line("the last line of the record", said, STEP)?;
        }
        Ok(())
    }
}

/// One CPU under `-icount`: a few hundred requests from the host, the record, its report and
/// what it cost.
fn short(name: &'static str, features: &'static [&'static str]) -> Result<(), String> {
    let ((), lines) = with_guest(&qemu::VIRT, name, features, true, |guest| {
        guest.stat()?;
        let started = Instant::now();
        for _ in 0..200 {
            get(guest.nginx)?;
        }
        println!(
            "netd-demand short: 200 requests in {:.1} s of the host",
            started.elapsed().as_secs_f64()
        );
        guest.end_window()?;
        guest.report()
    })?;
    let dir = dir()?;
    std::fs::write(dir.join("short.txt"), lines.join("\n")).map_err(|e| e.to_string())?;
    report(&lines).map(drop)
}

fn get(address: SocketAddr) -> Result<(), String> {
    use std::io::{Read, Write};
    let mut stream =
        std::net::TcpStream::connect_timeout(&address, STEP).map_err(|e| format!("nginx: {e}"))?;
    stream
        .set_read_timeout(Some(STEP))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(format!("GET {PATH} HTTP/1.0\r\nHost: probe\r\n\r\n").as_bytes())
        .map_err(|e| format!("nginx: {e}"))?;
    let mut reply = Vec::new();
    stream
        .read_to_end(&mut reply)
        .map_err(|e| format!("nginx: {e}"))?;
    if !reply.starts_with(b"HTTP/1.1 200") {
        return Err("nginx did not answer 200".to_owned());
    }
    Ok(())
}

fn dir() -> Result<std::path::PathBuf, String> {
    let dir = crate::target_dir().join("netd-demand");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

/// A load on HVF for `seconds`, the window open inside it.
fn hvf(options: &Options) -> Result<(), String> {
    crate::hvf_host().map_err(|why| format!("hvf needs macOS on Apple Silicon: {why}"))?;
    let (name, features): (_, &'static [&'static str]) = if options.record {
        (IMAGE, &["demand-record"])
    } else {
        (IMAGE_OFF, &[])
    };
    let (said, lines) = with_guest(&qemu::HVF_V3, name, features, false, |guest| {
        load_and_record(guest, options)
    })?;
    let dir = dir()?;
    let what = format!(
        "{:?}{}",
        options.load,
        if options.record { "" } else { "-off" }
    )
    .to_lowercase();
    println!("netd-demand {what}: {said}");
    std::fs::write(dir.join(format!("{what}-load.txt")), &said).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(format!("{what}.txt")), lines.join("\n")).map_err(|e| e.to_string())?;
    if options.record {
        report(&lines)?;
    }
    Ok(())
}

/// The load from the host, with the window open inside it; what the load printed.
fn load_and_record(guest: &mut Guest, options: &Options) -> Result<String, String> {
    // The load runs 4 s longer than the window: 2 s of warm-up and 2 s after it.
    let length = options.seconds + 4;
    let stop = Arc::new(AtomicBool::new(false));
    let url = format!("http://{}{PATH}", guest.nginx);
    let load = {
        let (kind, rate, udp, stop) = (options.load, options.rate, guest.udp, stop.clone());
        std::thread::spawn(move || -> Result<String, String> {
            match kind {
                Load::Flood => {
                    let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
                    let mut sent = 0u64;
                    let end = Instant::now() + Duration::from_secs(u64::from(length));
                    while Instant::now() < end && !stop.load(Ordering::Relaxed) {
                        sent += u64::from(socket.send_to(&[0; 18], ("127.0.0.1", udp)).is_ok());
                    }
                    Ok(format!("{sent} datagrams of 18 bytes sent in {length} s\n"))
                }
                Load::Ceiling => tool(
                    "wrk",
                    &[
                        "-t2".to_owned(),
                        "-c64".to_owned(),
                        format!("-d{length}s"),
                        url,
                    ],
                    None,
                ),
                Load::Half => tool(
                    "sh",
                    &[
                        "-c".to_owned(),
                        format!(
                            "vegeta attack -rate={rate} -duration={length}s -max-workers=1000 | vegeta report"
                        ),
                    ],
                    Some(format!("GET {url}\n")),
                ),
            }
        })
    };
    std::thread::sleep(Duration::from_secs(2));
    let began = Instant::now();
    if options.record {
        guest.stat()?;
    }
    std::thread::sleep(Duration::from_secs(u64::from(options.seconds)));
    if options.record {
        // The second read ends the window while the load runs.
        guest.end_window()?;
        println!(
            "netd-demand: the window was open for {:.1} s of the host",
            began.elapsed().as_secs_f64()
        );
    }
    let said = load.join().map_err(|_| "the load panicked".to_owned())?;
    stop.store(true, Ordering::Relaxed);
    if options.record {
        // The sums hold the stack for a long turn: they are asked for with no load.
        guest.report()?;
    }
    said
}

/// Runs `program args` with `input` on its standard input and gives what it printed.
fn tool(program: &str, args: &[String], input: Option<String>) -> Result<String, String> {
    use std::io::Write;
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e} (brew install vegeta wrk)"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.unwrap_or_default().as_bytes())
            .map_err(|e| format!("{program}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{program}: {e}"))?;
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("{program}: {}: {text}", out.status));
    }
    Ok(text)
}

// ---- the report ------------------------------------------------------------------------------

/// The words of a run with drops.
const NO_MAXIMUM: &str = "a run with drops gives no maximum";

/// The numbers after `name` in the line of the record that begins with `netd: demand {first}`.
fn number(lines: &[String], first: &str, name: &str) -> Result<u64, String> {
    let line = lines
        .iter()
        .filter_map(|l| l.split_once("netd: demand "))
        .map(|(_, rest)| rest)
        .find(|rest| rest.starts_with(first))
        .ok_or_else(|| format!("no line {first:?} of the record in the console"))?;
    let mut words = line.split_whitespace();
    words
        .by_ref()
        .find(|w| *w == name)
        .and_then(|_| words.next())
        .and_then(|w| w.parse().ok())
        .ok_or_else(|| format!("no {name} in {line:?}"))
}

/// The record's lines (`services/netd/src/main.rs`) as a text in microseconds.
fn report(lines: &[String]) -> Result<Vec<String>, String> {
    let ns_per_mtick = number(lines, "records ", "ns_per_mtick")?;
    let us = |ticks: u64| ticks as f64 * ns_per_mtick as f64 / 1e9;
    let records = number(lines, "records ", "records")?;
    let dropped = number(lines, "records ", "dropped")?;
    let span = number(lines, "records ", "span")?;
    let mut said = vec![format!(
        "netd-demand: {records} activations over {:.1} ms, {dropped} dropped",
        us(span) / 1000.0
    )];
    if dropped != 0 {
        println!("{}", said[0]);
        return Err(format!("netd-demand: {NO_MAXIMUM}"));
    }
    if records == 0 {
        return Err("netd-demand: the record is empty".to_owned());
    }
    for width in ["250", "500", "1000", "2000", "4000", "8000", "16000"] {
        let first = format!("window {width} ");
        said.push(format!(
            "netd-demand: window of {width} us: observed by begin {:.1} us, by time inside {:.1} us, at most {} activations",
            us(number(lines, &first, "by_begin")?),
            us(number(lines, &first, "inside")?),
            number(lines, &first, "count")?
        ));
    }
    said.push(format!(
        "netd-demand: largest activation {:.1} us; cut by the budget: {} of {:.1} us in sum",
        us(number(lines, "largest ", "largest")?),
        number(lines, "largest ", "cut")?,
        us(number(lines, "largest ", "cut_sum")?)
    ));
    said.push(format!(
        "netd-demand: longest activation from wake to block, preemption included: {:.1} us",
        us(number(lines, "largest ", "longest")?)
    ));
    said.push(format!(
        "netd-demand: the kernel counted {:.1} ms to the thread and {:.1} ms to its budget at the thread's own level; the record took {:.2} us an activation",
        us(number(lines, "own ", "all")?) / 1000.0,
        us(number(lines, "own ", "own")?) / 1000.0,
        us(number(lines, "own ", "cost")?) / records as f64
    ));
    for line in &said {
        println!("{line}");
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(dropped: u32) -> Vec<String> {
        [
            "netd: demand on".to_owned(),
            format!("netd: demand records 2 dropped {dropped} span 5000 ns_per_mtick 1000000000"),
            "netd: demand window 1000 by_begin 210 inside 190 count 3".to_owned(),
            "netd: demand window 2000 by_begin 260 inside 250 count 4".to_owned(),
            "netd: demand window 250 by_begin 90 inside 80 count 1".to_owned(),
            "netd: demand window 500 by_begin 90 inside 80 count 1".to_owned(),
            "netd: demand window 4000 by_begin 260 inside 250 count 4".to_owned(),
            "netd: demand window 8000 by_begin 260 inside 250 count 4".to_owned(),
            "netd: demand window 16000 by_begin 260 inside 250 count 4".to_owned(),
            "netd: demand largest 80 cut 1 cut_sum 80 longest 120".to_owned(),
            "netd: demand own 70 all 90 cost 4".to_owned(),
        ]
        .to_vec()
    }

    #[test]
    fn the_lines_of_the_record_are_read_and_drops_give_no_maximum() {
        let said = report(&lines(0)).unwrap();
        assert!(said[3].contains("window of 1000 us: observed by begin 210.0 us, by time inside 190.0 us, at most 3 activations"), "{said:?}");
        assert!(said[9].contains("from wake to block, preemption included: 120.0"));
        assert!(said[8].contains("largest activation 80.0 us; cut by the budget: 1 of 80.0"));
        assert!(report(&lines(1)).unwrap_err().contains(NO_MAXIMUM));
        assert!(report(&lines(0)[..3]).is_err(), "lines missing");
    }
}
