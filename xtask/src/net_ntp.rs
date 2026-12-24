// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask net-ntp`: the time of a guest from an NTP server of the host
//! (BusyBox `ntpd`, stafeto#1000). The image is the shell with the network on two
//! CPUs; the server answers on a port of the host, which the guest reaches
//! through 10.0.2.2, with the host's time moved by the run's offset, a time of
//! 2001, or nothing. The program of the guest is tests/posix-so/dyn/ntp-watch.c.
//!
//! `cargo xtask net-ntp` runs the whole probe. `cargo xtask net-ntp breaks` runs the
//! publication of the time page with a clock service that waits 5 ms before it
//! publishes: with the check of the counter no reading goes back, and without it
//! (the feature `break-publish-late`) the program must see one.

use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::net_wget::{capture, step};
use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, build_boot_image,
    busybox_build, nano_build, net, probe_kernel, qemu, relibc, symbolize,
};

/// What the server answers.
const SILENT: u8 = 0;
const OFFSET: u8 = 1;
const OLD: u8 = 2;

/// The seconds from 1900 (the era of NTP) to 1970.
const NTP_TO_UNIX: u64 = 2_208_988_800;
/// The time the server of `OLD` gives: 2001-09-09.
const OLD_SECONDS: u64 = 1_000_000_000;

struct Server {
    port: u16,
    mode: Arc<AtomicU8>,
    /// Microseconds added to the host's time.
    offset: Arc<AtomicI64>,
    queries: Arc<AtomicUsize>,
}

impl Server {
    fn start() -> Result<Server, String> {
        let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("the NTP port: {e}"))?;
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();
        let mode = Arc::new(AtomicU8::new(SILENT));
        let offset = Arc::new(AtomicI64::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let (m, o, q) = (mode.clone(), offset.clone(), queries.clone());
        std::thread::spawn(move || {
            let mut packet = [0u8; 128];
            while let Ok((n, peer)) = socket.recv_from(&mut packet) {
                if n < 48 {
                    continue;
                }
                q.fetch_add(1, Ordering::SeqCst);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                let time = match m.load(Ordering::SeqCst) {
                    OFFSET => {
                        let micros = now.as_micros() as i64 + o.load(Ordering::SeqCst);
                        Duration::from_micros(micros.max(0) as u64)
                    }
                    OLD => Duration::from_secs(OLD_SECONDS),
                    _ => continue,
                };
                let originate: [u8; 8] = packet[40..48].try_into().unwrap_or_default();
                let _ = socket.send_to(&reply(time, originate), peer);
            }
        });
        Ok(Server {
            port,
            mode,
            offset,
            queries,
        })
    }

    fn give(&self, seconds: f64) {
        self.offset.store((seconds * 1e6) as i64, Ordering::SeqCst);
        self.mode.store(OFFSET, Ordering::SeqCst);
    }
}

/// The timestamp of NTP (32 bits of seconds and 32 of the fraction) of a time
/// since 1970.
fn stamp(time: Duration) -> [u8; 8] {
    let seconds = (time.as_secs() + NTP_TO_UNIX) as u32;
    let fraction = ((u64::from(time.subsec_nanos()) << 32) / 1_000_000_000) as u32;
    let mut out = [0; 8];
    out[..4].copy_from_slice(&seconds.to_be_bytes());
    out[4..].copy_from_slice(&fraction.to_be_bytes());
    out
}

/// The answer of a server of stratum 1 whose clock reads `time`.
fn reply(time: Duration, originate: [u8; 8]) -> [u8; 48] {
    let mut out = [0; 48];
    out[0] = 0x24; // no leap warning, version 4, mode server
    out[1] = 1; // stratum
    out[2] = 5; // poll
    out[3] = 0xec; // precision 2^-20
    out[11] = 0x10; // root dispersion, 16 / 65536 s
    out[12..16].copy_from_slice(b"XTSK");
    out[16..24].copy_from_slice(&stamp(time.saturating_sub(Duration::from_secs(1))));
    out[24..32].copy_from_slice(&originate);
    out[32..40].copy_from_slice(&stamp(time));
    out[40..48].copy_from_slice(&stamp(time));
    out
}

/// The builds of the clock service.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Build {
    Normal,
    /// 5 ms between the words of a place and the store of the counter.
    Delay,
    /// The same without the check of the counter.
    Late,
}

fn programs(build: Build) -> &'static [ImageProgram] {
    let features: &'static [&'static str] = match build {
        Build::Normal => &[],
        Build::Delay => &["publish-delay"],
        Build::Late => &["publish-delay", "break-publish-late"],
    };
    let mut programs = net::programs().to_vec();
    for p in programs.iter_mut() {
        if p.0 == "posix-clock-service" {
            p.3 = features;
        }
    }
    programs.leak()
}

/// Boots the image of `build` and gives the shell to `talk`.
fn boot(
    build: Build,
    talk: impl FnOnce(&mut qemu::Run) -> Result<(), String>,
) -> Result<(), String> {
    let programs = programs(build);
    let image = build_boot_image(net::IMAGE, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[]));
    cmd.args(["-smp", "2"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_line(
            "the lease",
            |l| l.contains("net: lease 10.0.2.15/24"),
            BOOT_TIMEOUT,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.expect_seen("net: resolv.conf 10.0.2.3", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        talk(&mut run)
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    if talked.is_err() {
        let from = output.lines.len().saturating_sub(60);
        println!("net-ntp: the last lines of the console:");
        for line in &output.lines[from..] {
            println!("  {line}");
        }
    }
    talked?;
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
    }) {
        return Err("the image of the NTP probe faulted".into());
    }
    Ok(())
}

/// The last line `ntp-watch: ...` of `command` that has `what`.
fn watch(
    run: &mut qemu::Run,
    command: &str,
    what: &str,
    within: Duration,
) -> Result<String, String> {
    run.send(command)?;
    let line = run.expect_line(
        command,
        |l| {
            let l = l.trim();
            l.starts_with("ntp-watch: ") && (l.contains(what) || l.contains("failed"))
        },
        within,
    )?;
    if line.contains("failed") {
        return Err(format!("{command}: {line}"));
    }
    println!("net-ntp: {}", line.trim());
    Ok(line.trim().to_owned())
}

/// The number before `unit` in a line of `ntp-watch`.
fn number(line: &str, unit: &str) -> Result<i64, String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    words
        .windows(2)
        .find(|w| w[1].trim_end_matches(',') == unit)
        .and_then(|w| w[0].parse().ok())
        .ok_or_else(|| format!("no number before {unit:?} in {line:?}"))
}

/// (microseconds CLOCK_REALTIME moved against CLOCK_MONOTONIC, readings that went back)
fn drift(run: &mut qemu::Run, seconds: u64) -> Result<(i64, i64), String> {
    let line = watch(
        run,
        &format!("ntp-watch drift {seconds}"),
        "drift",
        Duration::from_secs(seconds + 30),
    )?;
    let moved = number(&line, "us")?;
    let back = line
        .split(", ")
        .nth(1)
        .and_then(|p| p.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("no count of readings in {line:?}"))?;
    Ok((moved, back))
}

/// Waits for a line of /tmp/ntpd.log that has `text`.
fn wait_log(run: &mut qemu::Run, text: &str, within: Duration) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let found = capture(
            run,
            &format!("grep -c -- '{text}' /tmp/ntpd.log"),
            "log",
            DIALOG_STEP,
        )?;
        if found
            .iter()
            .any(|l| l.trim().parse::<u64>().is_ok_and(|n| n > 0))
        {
            println!(
                "net-ntp: ntpd said {text:?} after {} s",
                started.elapsed().as_secs()
            );
            return Ok(());
        }
        if started.elapsed() > within {
            let tail = capture(run, "tail -n 20 /tmp/ntpd.log", "tail", DIALOG_STEP)?;
            return Err(format!("ntpd never said {text:?}: {tail:#?}"));
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn start_daemon(run: &mut qemu::Run) -> Result<(), String> {
    run.send("/bin/busybox ntpd -n -dd > /tmp/ntpd.log 2>&1 & N=$!")?;
    run.expect("# ", DIALOG_STEP)
}

fn stop_daemon(run: &mut qemu::Run) -> Result<(), String> {
    run.send("kill $N; wait $N")?;
    run.expect("# ", DIALOG_STEP)
}

fn publication(run: &mut qemu::Run) -> Result<i64, String> {
    let line = watch(
        run,
        "ntp-watch publish 15",
        "went back",
        Duration::from_secs(60),
    )?;
    let readings = number(&line, "readings")?;
    if readings < 100_000 {
        return Err(format!("the reader made {readings} readings only"));
    }
    number(&line, "went")
}

/// The cost of `clock_gettime`, five rounds of 100 000 calls.
fn cost(run: &mut qemu::Run) -> Result<(), String> {
    watch(run, "ntp-watch cost", "cost done", Duration::from_secs(60))?;
    Ok(())
}

fn scenarios(run: &mut qemu::Run, server: &Server) -> Result<(), String> {
    // Without /etc/ntp.conf the boot script does nothing.
    step(
        run,
        "off",
        "out=$(sh /etc/rc.d/ntpd 2>&1); [ -z \"$out\" ]",
        DIALOG_STEP,
    )?;
    if server.queries.load(Ordering::SeqCst) != 0 {
        return Err("a query without /etc/ntp.conf".into());
    }
    cost(run)?;
    step(
        run,
        "conf",
        &format!("echo 'server 10.0.2.2:{}' > /etc/ntp.conf", server.port),
        DIALOG_STEP,
    )?;

    // A server that answers nothing, then one that says 2001: the clock stays.
    for (name, mode) in [("silent", SILENT), ("old", OLD)] {
        server.mode.store(mode, Ordering::SeqCst);
        let before = server.queries.load(Ordering::SeqCst);
        start_daemon(run)?;
        if mode == OLD {
            wait_log(run, "is before 2026", Duration::from_secs(60))?;
        }
        let (moved, back) = drift(run, 20)?;
        if moved.abs() > 1000 || back != 0 {
            return Err(format!("{name} server: moved {moved} us, {back} back"));
        }
        if server.queries.load(Ordering::SeqCst) == before {
            return Err(format!("{name} server: ntpd asked nothing"));
        }
        stop_daemon(run)?;
    }

    // A server 100 s ahead: the first answer steps the clock.
    server.give(100.0);
    start_daemon(run)?;
    wait_log(run, "setting time to", Duration::from_secs(60))?;
    stop_daemon(run)?;

    // Then 300 ms ahead of that: the clock slews, and nothing goes back.
    server.give(100.3);
    start_daemon(run)?;
    wait_log(run, "update from", Duration::from_secs(60))?;
    let (moved, back) = drift(run, 60)?;
    // 500 ppm at most: 30 ms in 60 s of sleeps. Measured 30 070 and 30 343 us.
    if !(20_000..=33_000).contains(&moved) || back != 0 {
        return Err(format!("slewing: moved {moved} us in 60 s, {back} back"));
    }

    // The same daemon and a server 5000 s further: the sample is left out.
    server.give(5100.0);
    // The daemon asks every 32 s and takes eight answers: 267 s in two runs.
    wait_log(run, "is over 1000 s", Duration::from_secs(450))?;
    let (moved, back) = drift(run, 20)?;
    // The slew of 300 ms goes on: 10 ms in 20 s (measured 10 067 and 10 068 us).
    if moved.abs() > 12_000 || back != 0 {
        return Err(format!("far server: moved {moved} us, {back} back"));
    }
    stop_daemon(run)?;

    let back = publication(run)?;
    if back != 0 {
        return Err(format!(
            "{back} readings went back under changes of the rates"
        ));
    }
    watch(
        run,
        "ntp-watch waits",
        "waits done, 0 wrong",
        Duration::from_secs(90),
    )?;

    // With the file, the boot script starts the daemon.
    server.give(100.0);
    let before = server.queries.load(Ordering::SeqCst);
    run.send("sh /etc/rc.d/ntpd")?;
    run.expect("ntpd: started with /etc/ntp.conf", DIALOG_STEP)?;
    let started = Instant::now();
    while server.queries.load(Ordering::SeqCst) == before {
        if started.elapsed() > Duration::from_secs(60) {
            return Err("the daemon of the boot script asked nothing".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

fn build_all() -> Result<(), String> {
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    relibc()
}

pub fn probe() -> Result<(), String> {
    build_all()?;
    let server = Server::start()?;
    boot(Build::Normal, |run| scenarios(run, &server))?;
    println!("net-ntp passed");
    Ok(())
}

pub fn breaks() -> Result<(), String> {
    build_all()?;
    boot(Build::Delay, |run| match publication(run)? {
        0 => Ok(()),
        back => Err(format!("delayed publication: {back} readings went back")),
    })?;
    boot(Build::Late, |run| match publication(run)? {
        0 => Err("the break of the counter check was not seen".into()),
        _ => Ok(()),
    })?;
    println!("net-ntp breaks passed");
    Ok(())
}

/// The cost alone, to compare two builds (`cargo xtask net-ntp cost`).
fn measure() -> Result<(), String> {
    build_all()?;
    boot(Build::Normal, cost)
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args {
        [] => probe(),
        [mode] if mode == "breaks" => breaks(),
        [mode] if mode == "cost" => measure(),
        _ => Err("usage: cargo xtask net-ntp [breaks | cost]".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reply_answers_the_query_with_the_given_time() {
        let originate = [1, 2, 3, 4, 5, 6, 7, 8];
        let out = reply(Duration::new(1_800_000_000, 500_000_000), originate);
        assert_eq!((out[0], out[1]), (0x24, 1));
        assert_eq!(out[24..32], originate);
        let seconds = u32::from_be_bytes([out[40], out[41], out[42], out[43]]);
        assert_eq!(u64::from(seconds), 1_800_000_000 + NTP_TO_UNIX);
        assert_eq!(out[44], 0x80);
    }

    #[test]
    fn the_number_before_a_word_is_read() {
        let line = "ntp-watch: drift -12 us in 60 s, 0 of 100 readings went back";
        assert_eq!(number(line, "us"), Ok(-12));
        let line = "ntp-watch: publish 500 changes, 9000 readings, 3 went back, deepest 5 ns";
        assert_eq!(number(line, "readings"), Ok(9000));
        assert_eq!(number(line, "went"), Ok(3));
    }
}
