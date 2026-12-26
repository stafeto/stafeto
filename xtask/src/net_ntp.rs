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
//! (the feature `break-publish-late`) the program must see one. The publications
//! run twice: under changes of the rates at 500 ppm, and under changes of the
//! phase offset of the loop, which slews at 125 000 ppm. The absolute waits have a break
//! of libc.so (the feature `break-sleep-once-converted`, `net-ntp waits-once`): a sleep
//! that converts its deadline once, without the slew, ends before its time.
//!
//! Two phases look at what `ntpd` takes from its servers: `majority` (the first
//! setting of the clock with two and three servers) and `replies` (packets that
//! are no answer of the server). Each is a command of its own too, and `breaks`
//! runs both with a BusyBox of its own whose `ntpd` has the break
//! (`build-busybox.py --ntpd-break`), where each must fail.

use std::net::UdpSocket;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::net_wget::{capture, step};
use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, build_boot_image,
    build_script, busybox_build, libc_so, nano_build, net, probe_kernel, qemu, relibc, root,
    run_cmd, symbolize,
};

/// What the server answers.
const SILENT: u8 = 0;
const OFFSET: u8 = 1;
const OLD: u8 = 2;
/// Answers that carry the time of `OFFSET` and are wrong in one way each.
const SHORT: u8 = 3;
const WRONG_MODE: u8 = 4;
const WRONG_COOKIE: u8 = 5;
const WRONG_SOURCE: u8 = 6;
const STRATUM_0: u8 = 7;
const STRATUM_16: u8 = 8;

/// A year in seconds: the lie of the server that answers first.
const YEAR: f64 = 31_536_000.0;

/// The seconds from 1900 (the era of NTP) to 1970.
const NTP_TO_UNIX: u64 = 2_208_988_800;
/// The time the server of `OLD` gives: 2001-09-09.
const OLD_SECONDS: u64 = 1_000_000_000;

struct Server {
    port: u16,
    mode: Arc<AtomicU8>,
    /// Microseconds added to the host's time.
    offset: Arc<AtomicI64>,
    /// Parts in 10^6 by which its time runs faster than the host's, counted
    /// from its start.
    rate: Arc<AtomicI64>,
    queries: Arc<AtomicUsize>,
    /// Milliseconds before an answer goes.
    delay: Arc<AtomicU64>,
    /// The queries it answers, counted from its start.
    answers: Arc<AtomicUsize>,
}

impl Server {
    fn start() -> Result<Server, String> {
        let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("the NTP port: {e}"))?;
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();
        let mode = Arc::new(AtomicU8::new(SILENT));
        let offset = Arc::new(AtomicI64::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let delay = Arc::new(AtomicU64::new(0));
        let rate = Arc::new(AtomicI64::new(0));
        let (r, started) = (rate.clone(), Instant::now());
        let answers = Arc::new(AtomicUsize::new(usize::MAX));
        let limit = answers.clone();
        let other = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("the other port: {e}"))?;
        let (m, o, q, d) = (mode.clone(), offset.clone(), queries.clone(), delay.clone());
        std::thread::spawn(move || {
            let mut packet = [0u8; 128];
            while let Ok((n, peer)) = socket.recv_from(&mut packet) {
                if n < 48 {
                    continue;
                }
                if q.fetch_add(1, Ordering::SeqCst) >= limit.load(Ordering::SeqCst) {
                    continue;
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                let mode = m.load(Ordering::SeqCst);
                let time = match mode {
                    SILENT => continue,
                    OLD => Duration::from_secs(OLD_SECONDS),
                    _ => {
                        let gained = started.elapsed().as_micros() as i64
                            * r.load(Ordering::SeqCst)
                            / 1_000_000;
                        let micros = now.as_micros() as i64 + o.load(Ordering::SeqCst) + gained;
                        Duration::from_micros(micros.max(0) as u64)
                    }
                };
                let originate: [u8; 8] = packet[40..48].try_into().unwrap_or_default();
                let mut out = reply(time, originate);
                let length = spoil(&mut out, mode);
                std::thread::sleep(Duration::from_millis(d.load(Ordering::SeqCst)));
                let from = if mode == WRONG_SOURCE {
                    &other
                } else {
                    &socket
                };
                let _ = from.send_to(&out[..length], peer);
            }
        });
        Ok(Server {
            port,
            mode,
            offset,
            rate,
            queries,
            delay,
            answers,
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

/// Makes `out` wrong in the way of `mode`; the count of bytes to send.
fn spoil(out: &mut [u8; 48], mode: u8) -> usize {
    match mode {
        SHORT => return 40,
        // A broadcast (mode 5).
        WRONG_MODE => out[0] = 0x25,
        WRONG_COOKIE => out[31] ^= 1,
        STRATUM_0 => out[1] = 0,
        STRATUM_16 => out[1] = 16,
        _ => {}
    }
    48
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
    boot_with(&qemu::VIRT, programs(build), talk)
}

fn boot_with(
    machine: &'static qemu::Machine,
    programs: &'static [ImageProgram],
    talk: impl FnOnce(&mut qemu::Run) -> Result<(), String>,
) -> Result<(), String> {
    let image = build_boot_image(net::IMAGE, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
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

/// Ends the daemon and waits until the shell has it back: a signal that comes
/// between two polls of `ntpd` is seen when the poll after it ends. A stop
/// that does not end fails the probe, after the state of both processes.
fn stop_daemon(run: &mut qemu::Run) -> Result<(), String> {
    run.send("kill $N; wait $N; echo stopped-$S")?;
    run.expect("stopped-ok", Duration::from_secs(90))
        .inspect_err(|_| match stop_state(run) {
            Ok(lines) => {
                println!("net-ntp: the state after a stop that did not end:");
                for line in lines {
                    println!("  {line}");
                }
            }
            Err(e) => println!("net-ntp: no state after the stop: {e}"),
        })
}

/// Ctrl-C ends the shell's `wait` and leaves the daemon, which is a job of its
/// own; the shell then says what became of the daemon.
fn stop_state(run: &mut qemu::Run) -> Result<Vec<String>, String> {
    run.send("\x03")?;
    run.expect("# ", DIALOG_STEP)?;
    capture(
        run,
        "ps; cat /proc/$N/status; cat /proc/$$/status; grep MemFree /proc/meminfo; \
         tail -n 40 /tmp/ntpd.log",
        "state",
        DIALOG_STEP,
    )
}

/// The least rate a slew of the phase shows in the guest; the loop takes
/// 125 000 ppm for the longest offset with the time constant 0.
const PHASE_PPM: i64 = 100_000;

/// The changes of the discipline the readers run under.
#[derive(Clone, Copy)]
enum Changes {
    /// The frequency and a one-time correction, at 500 ppm each.
    Rates,
    /// The phase offset of the loop.
    Phase,
}

/// The readings of `ntp-watch publish` or `ntp-watch phase` behind an earlier
/// one, of the same CPU or of the other.
fn publication(run: &mut qemu::Run, changes: Changes) -> Result<i64, String> {
    let within = Duration::from_secs(60);
    let line = match changes {
        Changes::Rates => watch(run, "ntp-watch publish 15", "went back", within)?,
        Changes::Phase => {
            let slewed = watch(run, "ntp-watch phase 15", "slewed", within)?;
            let fastest = number(&slewed, "ppm")?;
            if fastest < PHASE_PPM {
                return Err(format!("the phase slewed at {fastest} ppm at most"));
            }
            let line = run.expect_line(
                "the count of the readings",
                |l| l.trim().starts_with("ntp-watch: ") && l.contains("went back"),
                within,
            )?;
            println!("net-ntp: {}", line.trim());
            line.trim().to_owned()
        }
    };
    let readings = number(&line, "readings")?;
    if readings < 100_000 {
        return Err(format!("the reader made {readings} readings only"));
    }
    Ok(number(&line, "went")? + number(&line, "behind")?)
}

/// The cost of `clock_gettime`, five rounds of 100 000 calls.
fn cost(run: &mut qemu::Run) -> Result<(), String> {
    watch(run, "ntp-watch cost", "cost done", Duration::from_secs(60))?;
    Ok(())
}

fn configure(run: &mut qemu::Run, servers: &[&Server]) -> Result<(), String> {
    let ports: Vec<String> = servers.iter().map(|s| s.port.to_string()).collect();
    step(
        run,
        "conf",
        &format!(
            "printf 'server 10.0.2.2:%s\\n' {} > /etc/ntp.conf",
            ports.join(" ")
        ),
        DIALOG_STEP,
    )?;
    Ok(())
}

/// The seconds of CLOCK_REALTIME in the guest.
fn date(run: &mut qemu::Run) -> Result<i64, String> {
    let lines = capture(run, "date +%s", "date", DIALOG_STEP)?;
    lines
        .iter()
        .find_map(|l| l.trim().parse().ok())
        .ok_or_else(|| format!("no time in {lines:?}"))
}

/// How far the guest's clock stands from the host's, in seconds.
fn ahead(run: &mut qemu::Run) -> Result<i64, String> {
    let guest = date(run)?;
    let host = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Ok(guest - host.as_secs() as i64)
}

/// The shell waits for a job that ends at once, again and again: the job's
/// SIGCHLD lands anywhere in the shell's `sigsuspend`, on two CPUs.
fn waits(run: &mut qemu::Run) -> Result<(), String> {
    run.send("i=0; while [ $i -lt 200 ]; do /bin/busybox true & wait $!; i=$((i+1)); done; echo waits-$i")?;
    run.expect("waits-200", Duration::from_secs(90))?;
    run.expect("# ", DIALOG_STEP)
}

/// The first setting after a boot: it needs more than half of the servers that
/// answered. Leaves the clock 100 s ahead of the host's.
fn majority(run: &mut qemu::Run) -> Result<(), String> {
    waits(run)?;
    let [a, b, liar] = [Server::start()?, Server::start()?, Server::start()?];
    a.give(100.0);
    b.give(100.0);
    liar.give(YEAR);
    a.delay.store(300, Ordering::SeqCst);
    b.delay.store(300, Ordering::SeqCst);
    let before = ahead(run)?;

    // Two that disagree: no majority, the clock stays. The honest one answers one
    // query and no more, so that the liar is the one server fit for selection.
    a.answers.store(1, Ordering::SeqCst);
    configure(run, &[&liar, &a])?;
    start_daemon(run)?;
    // The daemon speaks once it has judged the liar: it waits 20 s for the other
    // server and then for the next sample. A build that trusts one server sets
    // the clock, and the check below sees it.
    wait_log(
        run,
        "setting time to\\|no majority of the servers",
        Duration::from_secs(120),
    )?;
    stop_daemon(run)?;
    let now = ahead(run)?;
    if (now - before).abs() > 5 {
        return Err(format!(
            "two servers that disagree moved the clock to {now} s"
        ));
    }

    a.answers.store(usize::MAX, Ordering::SeqCst);

    // Three, the liar answering first: the two that agree set the clock.
    configure(run, &[&liar, &a, &b])?;
    start_daemon(run)?;
    wait_log(run, "setting time to", Duration::from_secs(90))?;
    stop_daemon(run)?;
    let now = ahead(run)?;
    if (now - 100).abs() > 30 {
        return Err(format!(
            "three servers, one a year off: the clock is {now} s ahead of the host"
        ));
    }
    println!("net-ntp: the first setting took the majority");
    Ok(())
}

/// Packets that are no answer of the server: the clock, which was set, takes
/// none of them. Each gives its own time, so that one taken shows as a step.
fn replies(run: &mut qemu::Run, server: &Server) -> Result<(), String> {
    configure(run, &[server])?;
    let mut taken = Vec::new();
    for (name, mode, seconds) in [
        ("another mode", WRONG_MODE, 600.0),
        ("another source", WRONG_SOURCE, 800.0),
        ("a short packet", SHORT, 400.0),
        ("another cookie", WRONG_COOKIE, 700.0),
        ("stratum 0", STRATUM_0, 500.0),
        ("stratum 16", STRATUM_16, 300.0),
    ] {
        server.give(seconds);
        server.mode.store(mode, Ordering::SeqCst);
        let before = ahead(run)?;
        let asked = server.queries.load(Ordering::SeqCst);
        start_daemon(run)?;
        let started = Instant::now();
        while server.queries.load(Ordering::SeqCst) < asked + 3
            && started.elapsed() < Duration::from_secs(40)
        {
            std::thread::sleep(Duration::from_millis(200));
        }
        if server.queries.load(Ordering::SeqCst) == asked {
            return Err(format!("{name}: ntpd asked nothing"));
        }
        std::thread::sleep(Duration::from_secs(3));
        stop_daemon(run)?;
        let moved = ahead(run)? - before;
        println!("net-ntp: {name}: the clock moved {moved} s");
        if moved.abs() > 50 {
            taken.push(name);
        }
    }
    if !taken.is_empty() {
        return Err(format!("replies taken: {}", taken.join(", ")));
    }
    Ok(())
}

/// Sets the clock from one server, so that the replies phase finds it set.
fn set_once(run: &mut qemu::Run, server: &Server) -> Result<(), String> {
    server.give(100.0);
    configure(run, &[server])?;
    start_daemon(run)?;
    wait_log(run, "setting time to", Duration::from_secs(90))?;
    stop_daemon(run)
}

fn first_scenarios(run: &mut qemu::Run, server: &Server) -> Result<(), String> {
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
    watch(run, "ntp-watch seeds", "seeds done, 0 wrong", DIALOG_STEP)?;
    configure(run, &[server])?;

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

    // Servers 100 s ahead and one a year off: the majority steps the clock.
    majority(run)?;
    configure(run, &[server])?;

    // Then 300 ms ahead of that: the clock slews, and nothing goes back.
    server.give(100.3);
    start_daemon(run)?;
    wait_log(run, "update from", Duration::from_secs(60))?;
    let (moved, back) = drift(run, 60)?;
    // The phase of the loop is spread over 64 s, so most of the offset is gone in 60 s of
    // sleeps; 500 ppm, the most of the frequency, would give 30 ms. The offset is 300 ms
    // give or take the 150 ms the delayed replies of the majority left in the clock
    // (measured 274 919, 275 894 and 410 939 us).
    if !(100_000..=460_000).contains(&moved) || back != 0 {
        return Err(format!("slewing: moved {moved} us in 60 s, {back} back"));
    }

    stop_daemon(run)
}

fn far_scenarios(run: &mut qemu::Run, server: &Server) -> Result<(), String> {
    // A clock set, and a daemon that slews 300 ms.
    set_once(run, server)?;
    server.give(100.3);
    start_daemon(run)?;
    wait_log(run, "update from", Duration::from_secs(60))?;

    // The same daemon and a server 5000 s further: the sample is left out.
    server.give(5100.0);
    // The daemon asks every 32 s and takes eight answers: 267 s in two runs.
    wait_log(run, "is over 1000 s", Duration::from_secs(450))?;
    let (moved, back) = drift(run, 20)?;
    // The slew of 300 ms ended long ago, and a sample left out gives no new one.
    if moved.abs() > 12_000 || back != 0 {
        return Err(format!("far server: moved {moved} us, {back} back"));
    }
    stop_daemon(run)?;

    // A daemon started again knows the clock was set, and leaves the sample out.
    start_daemon(run)?;
    wait_log(run, "is over 1000 s", Duration::from_secs(90))?;
    stop_daemon(run)?;
    let now = ahead(run)?;
    if (now - 100).abs() > 30 {
        return Err(format!("after a restart the clock is {now} s ahead"));
    }

    Ok(())
}

/// A server whose time runs 200 parts in 10^6 fast: the daemon measures the
/// frequency over its first minute (`NTPD_FREQUENCY_SECONDS`, 300 s without it)
/// and sets it. The loop alone holds the frequency for eleven updates or more
/// and learns it over hours. With a window of a minute the daemon takes round
/// trips that bound the figure to 15 parts in 10^6.
fn frequency_scenarios(run: &mut qemu::Run, server: &Server) -> Result<(), String> {
    set_once(run, server)?;
    server.rate.store(200, Ordering::SeqCst);
    run.send("NTPD_FREQUENCY_SECONDS=60 /bin/busybox ntpd -n -dd > /tmp/ntpd.log 2>&1 & N=$!")?;
    run.expect("# ", DIALOG_STEP)?;
    wait_log(
        run,
        r"clock drift:\(1[6-9]\|2[0-3]\)[0-9]\.",
        Duration::from_secs(420),
    )?;
    for line in capture(run, "grep 'update from' /tmp/ntpd.log", "log", DIALOG_STEP)? {
        println!("net-ntp: {line}");
    }
    stop_daemon(run)
}

fn rest_scenarios(run: &mut qemu::Run, server: &Server) -> Result<(), String> {
    set_once(run, server)?;
    for (changes, what) in [(Changes::Rates, "rates"), (Changes::Phase, "phase")] {
        let back = publication(run, changes)?;
        if back != 0 {
            return Err(format!(
                "{back} readings behind an earlier one under changes of the {what}"
            ));
        }
    }
    watch(
        run,
        "ntp-watch waits",
        "waits done, 0 wrong",
        Duration::from_secs(150),
    )?;

    replies(run, server)?;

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

/// The C library first: BusyBox and the packages are built against it.
fn build_all() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()
}

pub fn probe() -> Result<(), String> {
    first()?;
    far()?;
    rest()?;
    println!("net-ntp passed");
    Ok(())
}

/// The boot script, the cost of a read, a silent and an old server, the first setting by a
/// majority and the slew: a boot and a job of `ci` of its own.
pub fn first() -> Result<(), String> {
    build_all()?;
    let server = Server::start()?;
    boot(Build::Normal, |run| first_scenarios(run, &server))?;
    println!("net-ntp first passed");
    Ok(())
}

/// The server far from a set clock, also after a restart of the daemon (a boot of its own).
pub fn far() -> Result<(), String> {
    build_all()?;
    let server = Server::start()?;
    boot(Build::Normal, |run| far_scenarios(run, &server))?;
    println!("net-ntp far passed");
    Ok(())
}

/// The readings under changes of the rates, the absolute waits, the replies and the boot script
/// with its file (a boot of its own).
pub fn rest() -> Result<(), String> {
    build_all()?;
    let server = Server::start()?;
    boot(Build::Normal, |run| rest_scenarios(run, &server))?;
    println!("net-ntp rest passed");
    Ok(())
}

/// The frequency of a server that runs fast (a boot of its own).
pub fn frequency() -> Result<(), String> {
    build_all()?;
    let server = Server::start()?;
    boot(Build::Normal, |run| frequency_scenarios(run, &server))?;
    println!("net-ntp frequency passed");
    Ok(())
}

/// The majority of the first setting, or the replies, in a boot of its own.
fn phase(name: &str) -> Result<(), String> {
    build_all()?;
    let server = Server::start()?;
    boot(Build::Normal, |run| match name {
        "majority" => majority(run),
        _ => {
            set_once(run, &server)?;
            replies(run, &server)
        }
    })?;
    println!("net-ntp {name} passed");
    Ok(())
}

/// The programs of the image with `ntpd` of the break.
fn broken_programs() -> &'static [ImageProgram] {
    let mut programs = programs(Build::Normal).to_vec();
    for p in programs.iter_mut() {
        if p.0 == "busybox-probe" {
            p.3 = &["dynamic", "utilities", "ntpd-break"];
        }
    }
    programs.leak()
}

/// The phase `name` with `ntpd` of the break; it must fail with `caught` in
/// what it says.
fn broken(name: &str, caught: &str) -> Result<(), String> {
    let server = Server::start()?;
    let result = boot_with(&qemu::VIRT, broken_programs(), |run| match name {
        "majority" => majority(run),
        _ => {
            set_once(run, &server)?;
            replies(run, &server)
        }
    });
    match result {
        Err(why) if why.contains(caught) => {
            println!("net-ntp: the break of ntpd was seen by {name}: {why}");
            Ok(())
        }
        other => Err(format!(
            "the break of ntpd was not seen by {name}: {other:?}"
        )),
    }
}

/// The feature of libc.so that converts the deadline of an absolute sleep once.
const BREAK_SLEEP: &str = "break-sleep-once-converted";
/// What `net-ntp waits-once` says when the waits under the slew saw the break.
const SEEN: &str = "net-ntp: the sleep that converts its deadline once ended early under the slew";

/// The absolute waits on a libc.so with `BREAK_SLEEP`: the sleep under the slew ends before its
/// time, and no other wait is wrong.
fn waits_once() -> Result<(), String> {
    build_all()?;
    libc_so()?;
    boot(Build::Normal, |run| {
        run.send("ntp-watch waits")?;
        let within = Duration::from_secs(150);
        let slewed = run.expect_line(
            "the sleep under the slew",
            |l| l.contains("ntp-watch: slew nanosleep ended "),
            within,
        )?;
        if !slewed.contains("slew nanosleep ended -") {
            return Err(format!("the sleep under the slew ended in time: {slewed}"));
        }
        let done = run.expect_line(
            "the end of the waits",
            |l| l.contains("ntp-watch: waits done, "),
            within,
        )?;
        if !done.contains("waits done, 1 wrong") {
            return Err(format!("another wait was wrong too: {done}"));
        }
        println!("{SEEN}: {}", slewed.trim());
        Ok(())
    })
}

/// `waits_once` in a child run of this command, so that the builder of libc.so takes the break
/// from the environment; libc.so is built again as it was at the end.
fn broken_sleep() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = Command::new(&exe)
        .args(["net-ntp", "waits-once"])
        .env("STAFETO_LAYER_EXTRA_FEATURES", BREAK_SLEEP)
        .output()
        .map_err(|e| e.to_string())?;
    let restored = Command::new(&exe)
        .arg("libc-so")
        .status()
        .map_err(|e| e.to_string())?;
    if !restored.success() {
        return Err("net-ntp breaks: libc.so was not built again".to_owned());
    }
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    match text.lines().find(|l| l.starts_with(SEEN)) {
        Some(line) if out.status.success() => {
            println!("{line}");
            Ok(())
        }
        _ => {
            let lines: Vec<&str> = text.lines().collect();
            Err(format!(
                "net-ntp breaks: {BREAK_SLEEP} was not seen by the waits: {:#?}",
                &lines[lines.len().saturating_sub(30)..]
            ))
        }
    }
}

/// Every break of the probe, one part after the other.
pub fn breaks() -> Result<(), String> {
    server_breaks()?;
    publication_breaks()?;
    sleep_breaks()
}

/// The breaks of ntpd against servers of the host that lie.
pub fn server_breaks() -> Result<(), String> {
    build_all()?;
    run_cmd(build_script(root().join("tools/build-busybox.py")).arg("--ntpd-break"))?;
    broken("majority", "two servers that disagree moved the clock")?;
    broken("replies", "replies taken: another mode, another source")?;
    println!("net-ntp breaks: the breaks of ntpd passed");
    Ok(())
}

/// The publication of the time page with 5 ms in the middle, with its check of the counter and
/// without it.
pub fn publication_breaks() -> Result<(), String> {
    build_all()?;
    boot(Build::Delay, |run| {
        for changes in [Changes::Rates, Changes::Phase] {
            match publication(run, changes)? {
                0 => {}
                back => {
                    return Err(format!(
                        "delayed publication: {back} readings behind an earlier one"
                    ));
                }
            }
        }
        Ok(())
    })?;
    boot(Build::Late, |run| {
        for changes in [Changes::Rates, Changes::Phase] {
            if publication(run, changes)? == 0 {
                return Err("the break of the counter check was not seen".into());
            }
        }
        Ok(())
    })?;
    println!("net-ntp breaks: the publication breaks passed");
    Ok(())
}

/// The sleep that converts its deadline once, on a libc.so of its own: the run builds the library
/// with the break under `target/` and then the sound one again, so it runs alone.
pub fn sleep_breaks() -> Result<(), String> {
    build_all()?;
    broken_sleep()?;
    println!("net-ntp breaks: the sleep break passed");
    Ok(())
}

/// Everything the guest runs need, built without a guest (`cargo xtask net-ntp build`).
fn built() -> Result<(), String> {
    build_all()?;
    for build in [Build::Normal, Build::Delay, Build::Late] {
        let programs = programs(build);
        build_boot_image(net::IMAGE, programs, BOOT_PROFILE)?;
        probe_kernel(programs)?;
    }
    Ok(())
}

/// The cost of a read alone, to compare two builds (`cargo xtask net-ntp cost
/// [hvf]`), or the publications under two readers for ten minutes, a change of
/// the rates each 500 us (`cargo xtask net-ntp publish [hvf]`).
fn measure(what: &str, machine: &'static qemu::Machine) -> Result<(), String> {
    if machine.is_hvf() {
        crate::hvf_host().map_err(|why| format!("hvf needs macOS on Apple Silicon: {why}"))?;
    }
    build_all()?;
    boot_with(machine, programs(Build::Normal), |run| match what {
        "cost" => cost(run),
        _ => {
            let line = watch(
                run,
                "ntp-watch publish 600 500",
                "went back",
                Duration::from_secs(700),
            )?;
            if number(&line, "went")? != 0 || number(&line, "behind")? != 0 {
                return Err(format!("a reading went back: {line}"));
            }
            Ok(())
        }
    })
}

const USAGE: &str = "usage: cargo xtask net-ntp [breaks [ntpd | publication | sleep] | waits-once | build | first | far | rest | frequency | majority | replies | cost [hvf] | publish [hvf]]";

pub fn command(args: &[String]) -> Result<(), String> {
    match args {
        [] => probe(),
        [mode] if mode == "breaks" => breaks(),
        [mode, part] if mode == "breaks" && part == "ntpd" => server_breaks(),
        [mode, part] if mode == "breaks" && part == "publication" => publication_breaks(),
        [mode, part] if mode == "breaks" && part == "sleep" => sleep_breaks(),
        [mode] if mode == "build" => built(),
        [mode] if mode == "waits-once" => waits_once(),
        [mode] if mode == "first" => first(),
        [mode] if mode == "far" => far(),
        [mode] if mode == "rest" => rest(),
        [mode] if mode == "frequency" => frequency(),
        [mode] if mode == "majority" || mode == "replies" => phase(mode),
        [mode] if mode == "cost" || mode == "publish" => measure(mode, &qemu::VIRT),
        [mode, hvf] if (mode == "cost" || mode == "publish") && hvf == "hvf" => {
            measure(mode, &qemu::HVF_V3)
        }
        _ => Err(USAGE.into()),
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
    fn each_wrong_answer_is_wrong_in_its_own_way() {
        let good = reply(Duration::from_secs(1_800_000_000), [0; 8]);
        for mode in [SHORT, WRONG_MODE, WRONG_COOKIE, STRATUM_0, STRATUM_16] {
            let mut out = good;
            let length = spoil(&mut out, mode);
            assert!(out != good || length < good.len(), "{mode}");
        }
        for mode in [OFFSET, WRONG_SOURCE] {
            let mut out = good;
            assert_eq!((spoil(&mut out, mode), out), (48, good));
        }
    }

    #[test]
    fn the_number_before_a_word_is_read() {
        let line = "ntp-watch: drift -12 us in 60 s, 0 of 100 readings went back";
        assert_eq!(number(line, "us"), Ok(-12));
        let line = "ntp-watch: publish 500 changes, 9000 readings, 3 went back, deepest 5 ns, by CPU 1 and 2, 0 behind the other CPU";
        assert_eq!(number(line, "readings"), Ok(9000));
        assert_eq!(number(line, "went"), Ok(3));
        assert_eq!(number(line, "behind"), Ok(0));
    }
}
