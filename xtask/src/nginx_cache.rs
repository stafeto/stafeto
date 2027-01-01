// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the cache of file data blocks of the data file service (`cargo xtask nginx-probe
//! cache`, stafeto/stafeto#951): the image of the shell with the network service, nginx, the Virtio
//! disk with a data volume and the data file service (`boot-nginx-cache.img`) on QEMU's user network.
//! The service is built with `count` (it says the reads of the disk, the hits of its caches and the
//! CPU of its worker) and `probe-disk-delay` (each read of the disk takes 600 us at the least, the
//! sleep of a read of a gp3 volume with the CPU free).
//!
//! 1. The shell makes `/data/www` and `/tmp/www` and copies the page of 4,188 bytes (two blocks of
//!    the list of a littlefs file) into both.
//! 2. `nginx -c /etc/nginx/nginx.conf &` with `tools/nginx/cache.conf`: port 80 serves from `/data/www`,
//!    port 8081 from `/tmp/www` (the row of reference).
//! 3. 200 requests warm the caches; 2,000 requests of HTTP/1.1 over 4 connections that stay open
//!    follow, every body the page byte for byte. The line `count` of the service before and after
//!    them gives the reads of the disk, the hits of the cache of data and the jobs and CPU of the
//!    worker; the same 2,200 requests go to port 8081.
//!
//! The verdict is by counts (docs/data.md: a probe judges counts, the times are printed): fewer than
//! 0.01 reads of the disk for a request, that is at most 19 in 2,000, and no service preads.
//! A build of the service with `break-datafs-data-cache-off` (the cache of metadata alone,
//! `cargo xtask nginx-probe cache break`) must show 2 or more reads for a request, or the probe catches
//! nothing. The rate with the cache, the rate of the reference and the CPU of the worker for a
//! request are printed: under QEMU's TCG the rates depend on the machine, and the ratio the issue wants
//! (5 times the rate without the cache) is judged on EC2 (`cargo xtask aws bench --diag`).
//!
//! `cargo xtask nginx-probe cache files` boots the same image and asks for 40 distinct files at
//! once and for 100 distinct files one after another (#1847), and once more with a table of 24
//! files (`break-datafs-files-24`), which must refuse.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::nginx_probe::{self, Connection};
use crate::qemu::{self, Forward, Proto};
use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, build_boot_image,
    probe_kernel, symbolize, target_dir,
};

/// The images of the probe and of its run with the break.
pub const IMAGE: &str = "boot-nginx-cache.img";
pub const BREAK_IMAGE: &str = "boot-nginx-cache-off.img";
/// The break of the service that the probe must catch.
pub const BREAK: &str = "break-datafs-data-cache-off";

/// The image of the break of the row of the files, and the break: a table of 24 open files.
pub const FILES_BREAK_IMAGE: &str = "boot-nginx-cache-files-24.img";
pub const FILES_BREAK: &str = "break-datafs-files-24";

/// nginx's settings of the probe.
pub const CONF: &str = include_str!("../../tools/nginx/cache.conf");

/// Whether `name` is an image of the probe.
pub fn is_image(name: &str) -> bool {
    name == IMAGE || name == BREAK_IMAGE || name == FILES_BREAK_IMAGE
}

/// The length of the page: two blocks of a list of a file of littlefs.
const PAGE_LEN: usize = 4188;
/// The requests that warm the caches, the requests that are counted, and the connections.
const WARM: usize = 200;
const COUNTED: usize = 2000;
const CONNECTIONS: usize = 4;
/// The reads of the disk for a request that the probe accepts (at most 19 in 2,000), and the reads
/// the break must show.
const READS_MAX: f64 = 0.01;
const READS_BREAK_MIN: f64 = 2.0;
/// The size of the data volume.
const VOLUME_BYTES: u64 = 64 << 20;
/// The wait for a line of the service after the last request: it says its counts after 100 ms of quiet.
const QUIET: Duration = Duration::from_millis(600);
/// The whole run.
const RUN_WITHIN: Duration = Duration::from_secs(900);

/// The bytes of `/www/page.html` of the image.
pub fn page() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| nginx_probe::noise(0x3c6e_f372_fe94_f82b, PAGE_LEN))
}

/// The programs of the image: those of the probe of nginx with init's table of this probe, the disk
/// service and the data file service counting, with the break `BREAK` when `broken`.
pub fn programs(broken: bool) -> &'static [ImageProgram] {
    static PLAIN: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    static BROKEN: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let cell = if broken { &BROKEN } else { &PLAIN };
    cell.get_or_init(|| {
        let mut programs = nginx_probe::programs().to_vec();
        programs[0].3 = &["table-nginx-cache"];
        programs.push((
            "virtio-blk",
            "virtio-blk",
            crate::blk_probe::BLK_STACK_SIZE,
            &[],
        ));
        // `STAFETO_READ_COST=1`: the service times the stages of each job (`readcost.rs`).
        let cost = std::env::var_os("STAFETO_READ_COST").is_some();
        let datafs: &'static [&'static str] = match (broken, cost) {
            (true, _) => &["count", "probe-disk-delay", BREAK],
            (false, true) => &["count", "probe-disk-delay", "read-cost"],
            (false, false) => &["count", "probe-disk-delay"],
        };
        programs.push(("datafsd", "datafsd", 32 * 1024, datafs));
        programs
    })
}

/// The counts the service says: `datafs: disk reads R writes W flushes F cache meta H/L data H/L
/// calls C jobs J cpu-ns N`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub reads: u64,
    pub meta_hits: u64,
    pub data_hits: u64,
    pub data_loads: u64,
    pub calls: u64,
    pub jobs: u64,
    pub preads: u64,
    pub cpu_ns: u64,
}

/// The counts of a line of the service, or None for any other line.
pub fn counts_of(line: &str) -> Option<Counts> {
    let at = line.find("datafs: disk reads ")?;
    let words: Vec<&str> = line[at..].split_whitespace().collect();
    // datafs: disk reads R writes W flushes F cache meta H/L data H/L calls C jobs J cpu-ns N
    let after = |word: &str| -> Option<&str> {
        let i = words.iter().position(|w| *w == word)?;
        words.get(i + 1).copied()
    };
    let pair = |word: &str| -> Option<(u64, u64)> {
        let (hits, loads) = after(word)?.split_once('/')?;
        Some((hits.parse().ok()?, loads.parse().ok()?))
    };
    let number = |word: &str| -> Option<u64> { after(word)?.parse().ok() };
    let (meta_hits, _) = pair("meta")?;
    let (data_hits, data_loads) = pair("data")?;
    Some(Counts {
        reads: number("reads")?,
        meta_hits,
        data_hits,
        data_loads,
        calls: number("calls")?,
        jobs: number("jobs")?,
        preads: number("preads")?,
        cpu_ns: number("cpu-ns")?,
    })
}

/// The last counts said before the line `mark` (the console line the shell prints for `marker`).
fn counts_before(lines: &[String], mark: &str) -> Result<Counts, String> {
    let at = lines
        .iter()
        .position(|l| l.trim_end().ends_with(mark))
        .ok_or_else(|| format!("no line {mark} on the console"))?;
    lines[..at]
        .iter()
        .rev()
        .find_map(|l| counts_of(l))
        .ok_or_else(|| format!("no counts of the service before {mark}"))
}

/// What one batch of requests cost.
#[derive(Clone, Copy, Debug)]
pub struct Batch {
    pub requests: usize,
    pub seconds: f64,
    pub before: Counts,
    pub after: Counts,
}

impl Batch {
    pub fn reads_per_request(&self) -> f64 {
        (self.after.reads - self.before.reads) as f64 / self.requests as f64
    }

    pub fn rate(&self) -> f64 {
        self.requests as f64 / self.seconds
    }

    pub fn cpu_us_per_request(&self) -> f64 {
        (self.after.cpu_ns - self.before.cpu_ns) as f64 / 1000.0 / self.requests as f64
    }

    pub fn jobs_per_request(&self) -> f64 {
        (self.after.jobs - self.before.jobs) as f64 / self.requests as f64
    }

    pub fn data_hits(&self) -> u64 {
        self.after.data_hits - self.before.data_hits
    }
}

/// `requests` GETs of the page over `CONNECTIONS` connections that stay open, each body the page.
fn requests(connections: &mut [Connection], requests: usize) -> Result<Duration, String> {
    let started = Instant::now();
    let per = requests / CONNECTIONS;
    std::thread::scope(|scope| {
        let threads: Vec<_> = connections
            .iter_mut()
            .map(|connection| {
                scope.spawn(move || -> Result<(), String> {
                    for k in 0..per {
                        let body = connection
                            .get("/page.html")
                            .map_err(|e| format!("request {} of the connection: {e}", k + 1))?;
                        nginx_probe::same("the page", &body, page())?;
                    }
                    Ok(())
                })
            })
            .collect();
        let mut failed = Vec::new();
        for thread in threads {
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(why)) => failed.push(why),
                Err(_) => failed.push("a request thread panicked".to_owned()),
            }
        }
        if failed.is_empty() {
            Ok(started.elapsed())
        } else {
            Err(failed.join("; "))
        }
    })
}

/// The first request, which waits for nginx to listen.
fn first(address: SocketAddr, tag: &str) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let mut latency = Duration::ZERO;
        let answer = Connection::open(address, Duration::from_secs(2)).and_then(|mut c| {
            let sent = Instant::now();
            c.get_observed("/page.html", || latency = sent.elapsed())
        });
        match answer {
            Ok(body) => {
                nginx_probe::same("the first page", &body, page())?;
                println!("nginx-cache: {tag} first byte {} us", latency.as_micros());
                return Ok(());
            }
            Err(_) if started.elapsed() < Duration::from_secs(60) => {
                std::thread::sleep(Duration::from_millis(300))
            }
            Err(why) => return Err(format!("the first request of {address}: {why}")),
        }
    }
}

/// A warm batch and a counted batch against `address`, the counts of the service from the console
/// between the marks the shell prints.
fn measure(run: &mut qemu::Run, address: SocketAddr, tag: &str) -> Result<Batch, String> {
    first(address, tag)?;
    // reuseport can route new connections to workers with cold file caches.
    let mut connections = (0..CONNECTIONS)
        .map(|_| Connection::open(address, Duration::from_secs(30)))
        .collect::<Result<Vec<_>, _>>()?;
    requests(&mut connections, WARM)?;
    std::thread::sleep(QUIET);
    nginx_probe::marker(run, &format!("{tag}-a"), Duration::from_secs(30))?;
    let took = requests(&mut connections, COUNTED)?;
    std::thread::sleep(QUIET);
    nginx_probe::marker(run, &format!("{tag}-b"), Duration::from_secs(30))?;
    let lines = run.lines().to_vec();
    Ok(Batch {
        requests: COUNTED,
        seconds: took.as_secs_f64(),
        before: counts_before(&lines, &format!("ngx-{tag}-a-end"))?,
        after: counts_before(&lines, &format!("ngx-{tag}-b-end"))?,
    })
}

/// The two batches of a run: the data volume and the reference.
#[derive(Debug)]
pub struct Measured {
    pub data: Batch,
    pub reference: Batch,
}

/// Once warm the process serves every pread.
pub fn verdict(m: &Measured) -> Result<(), String> {
    let reads = m.data.reads_per_request();
    if reads >= READS_MAX {
        return Err(format!(
            "{reads:.3} reads of the disk for a request ({} in {}), the bound is {READS_MAX}",
            m.data.after.reads - m.data.before.reads,
            m.data.requests
        ));
    }
    if m.data.after.preads != m.data.before.preads || m.data.before.preads == 0 {
        return Err(format!(
            "expected service preads during warmup only: {} -> {}",
            m.data.before.preads, m.data.after.preads
        ));
    }
    Ok(())
}

/// A guest of the probe, started: its console, its kernel and the ports of the host.
struct Booted {
    guest: qemu::Run,
    kernel: crate::Artifacts,
    port: u16,
    port_ram: u16,
}

/// The programs of the break of the row of the files.
pub fn files_break_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs(false).to_vec();
        for program in &mut programs {
            if program.0 == "datafsd" {
                program.3 = &["count", "probe-disk-delay", FILES_BREAK];
            }
        }
        programs
    })
}

/// Builds the image and starts the guest with a fresh data volume.
fn boot(
    machine: &'static qemu::Machine,
    name: &'static str,
    programs: &'static [ImageProgram],
) -> Result<Booted, String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    crate::probe_ca::ensure(false)?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let port = crate::net_curl::free_tcp_port()?;
    let port_ram = crate::net_curl::free_tcp_port()?;
    // `ci` runs the probe and its break side by side: each has a folder of its own.
    let dir = target_dir()
        .join("nginx-cache")
        .join(name.trim_end_matches(".img"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let disk = dir.join("data.img");
    crate::data_image::make(&disk, VOLUME_BYTES)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    // `STAFETO_READ_COST_ICOUNT=1`: the guest's clock counts its instructions (16 ns each).
    if std::env::var_os("STAFETO_READ_COST_ICOUNT").is_some() {
        cmd.args(["-icount", "shift=4,sleep=on"]);
    }
    cmd.args(qemu::store(&disk, None));
    cmd.args(qemu::net(&[
        Forward {
            proto: Proto::Tcp,
            host: port,
            guest: 80,
        },
        Forward {
            proto: Proto::Tcp,
            host: port_ram,
            guest: 8081,
        },
    ]));
    let guest = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    Ok(Booted {
        guest,
        kernel,
        port,
        port_ram,
    })
}

/// Opens at once and one after another in the row of the files, and the bytes of a file of the
/// first: past what the queues of a connection hold, so that nginx keeps each open while its
/// client reads nothing.
const AT_ONCE: usize = 40;
const IN_TURN: usize = 100;
/// The data volume of the row holds 31 MiB, so the files sent at once take 20 MiB of it.
const LARGE: usize = 1 << 19;
/// The time the answers of the files in turn come within: nginx keeps none of them that long.
const IN_TURN_WITHIN: Duration = Duration::from_secs(60);

/// `cargo xtask nginx-probe cache files`: four workers of nginx under `nobody` send 40 distinct
/// files of the data volume at once and then 100 distinct files one after another, every answer
/// 200 with the whole file (#1847).
pub fn files(machine: &'static qemu::Machine) -> Result<(), String> {
    files_run(machine, IMAGE, programs(false))?;
    // The same with a table of 24 files: the files sent at once do not fit it.
    match files_run(machine, FILES_BREAK_IMAGE, files_break_programs()) {
        Err(why) if why.starts_with("nginx-cache files at once") => {
            println!("nginx-cache: the break {FILES_BREAK} is caught: {why}");
            Ok(())
        }
        Err(why) => Err(format!(
            "the break {FILES_BREAK} failed in another way: {why}"
        )),
        Ok(()) => Err(format!(
            "the break {FILES_BREAK} passed the row of the files"
        )),
    }
}

fn files_run(
    machine: &'static qemu::Machine,
    name: &'static str,
    programs: &'static [ImageProgram],
) -> Result<(), String> {
    let Booted {
        mut guest,
        kernel,
        port,
        ..
    } = boot(machine, name, programs)?;
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    let talked = (|| {
        guest.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        guest.expect_line("the lease", |l| l.contains("net: lease "), BOOT_TIMEOUT)?;
        guest.expect("# ", DIALOG_STEP)?;
        guest.send("S=ok")?;
        guest.expect("# ", DIALOG_STEP)?;
        guest.send(&format!(
            "mkdir -p /data/www && cp /www/page.html /data/www/page.html && i=0; while [ $i -lt {IN_TURN} ]; do cp /www/page.html /data/www/s$i; i=$((i+1)); done; i=0; while [ $i -lt {AT_ONCE} ]; do dd if=/dev/zero of=/data/www/l$i bs=65536 count={} 2>/dev/null; i=$((i+1)); done",
            LARGE / 65536
        ))?;
        nginx_probe::marker(&mut guest, "files", Duration::from_secs(600))?;
        whole_files(&mut guest)?;
        nginx_probe::start(&mut guest, "/etc/nginx/nginx.conf")?;
        first(address, "files")?;
        at_once(address)?;
        in_turn(address)
    })();
    let output = guest.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    for line in output.lines.iter().filter(|l| l.contains("open()")).take(3) {
        println!("{line}");
    }
    talked?;
    nginx_probe::verdict(&output.lines)
}

/// Every file of the row has its size before nginx starts: a volume with no room makes a short
/// one, which nginx would send as it is.
fn whole_files(guest: &mut qemu::Run) -> Result<(), String> {
    guest.send(&format!(
        "n=0; i=0; while [ $i -lt {AT_ONCE} ]; do [ $(wc -c </data/www/l$i) -eq {LARGE} ] && n=$((n+1)); i=$((i+1)); done"
    ))?;
    guest.send(&format!(
        "i=0; while [ $i -lt {IN_TURN} ]; do [ $(wc -c </data/www/s$i) -eq {} ] && n=$((n+1)); i=$((i+1)); done; echo whole-$n",
        page().len()
    ))?;
    let line = guest.expect_line(
        "the count",
        |l| l.starts_with("whole-"),
        Duration::from_secs(600),
    )?;
    let whole = line.trim_start_matches("whole-").trim();
    if whole != (AT_ONCE + IN_TURN).to_string() {
        return Err(format!(
            "nginx-cache files: {whole} of {} files have their size: the data volume has no room for the rest",
            AT_ONCE + IN_TURN
        ));
    }
    guest.expect("# ", DIALOG_STEP)
}

/// Every client asks for a file of its own and reads nothing for 8 s.
fn at_once(address: SocketAddr) -> Result<(), String> {
    use std::io::{Read, Write};
    let mut clients = Vec::new();
    for i in 0..AT_ONCE {
        let mut client = crate::net_curl::connect_forwarded(&address, Duration::from_secs(30))
            .map_err(|e| format!("connect: {e}"))?;
        write!(client, "GET /l{i} HTTP/1.0\r\n\r\n").map_err(|e| format!("send: {e}"))?;
        clients.push(client);
    }
    std::thread::sleep(Duration::from_secs(8));
    // All are read at once: nginx gives up a client that takes nothing for 60 s.
    let readers: Vec<_> = clients
        .into_iter()
        .map(|mut client| {
            std::thread::spawn(move || {
                let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
                let mut got = Vec::new();
                let _ = client.read_to_end(&mut got);
                got
            })
        })
        .collect();
    let mut whole = 0;
    let mut refused = Vec::new();
    for reader in readers {
        let got = reader.join().map_err(|_| "a reader panicked".to_owned())?;
        let status = String::from_utf8_lossy(&got[..got.len().min(12)]).into_owned();
        if status == "HTTP/1.1 200" && got.len() > LARGE {
            whole += 1;
        } else {
            refused.push((status, got.len()));
        }
    }
    println!("nginx-cache: {whole} of {AT_ONCE} distinct files sent at once came whole");
    if whole != AT_ONCE {
        return Err(format!(
            "nginx-cache files at once: {whole} of {AT_ONCE} came whole; the others: {refused:?}"
        ));
    }
    Ok(())
}

/// Distinct files one after another, each on its own connection.
fn in_turn(address: SocketAddr) -> Result<(), String> {
    let began = Instant::now();
    for i in 0..IN_TURN {
        let mut client = Connection::open(address, Duration::from_secs(30))?;
        let body = client
            .get(&format!("/s{i}"))
            .map_err(|why| format!("nginx-cache files in turn: file {i} of {IN_TURN}: {why}"))?;
        nginx_probe::same("a file in turn", &body, page())?;
    }
    let took = began.elapsed();
    println!(
        "nginx-cache: {IN_TURN} distinct files one after another came whole in {:.1} s",
        took.as_secs_f64()
    );
    if took > IN_TURN_WITHIN {
        return Err(format!(
            "nginx-cache files in turn: they took past {} s",
            IN_TURN_WITHIN.as_secs()
        ));
    }
    Ok(())
}

/// The run: the image, the guest, the requests. `broken` is the image with the service built with
/// `BREAK`.
pub fn run(machine: &'static qemu::Machine, broken: bool) -> Result<Measured, String> {
    let Booted {
        mut guest,
        kernel,
        port,
        port_ram,
    } = boot(
        machine,
        if broken { BREAK_IMAGE } else { IMAGE },
        programs(broken),
    )?;
    let started = Instant::now();
    let talked = (|| {
        guest.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        guest.expect_line("the lease", |l| l.contains("net: lease "), BOOT_TIMEOUT)?;
        guest.expect("# ", DIALOG_STEP)?;
        guest.send("S=ok")?;
        guest.expect("# ", DIALOG_STEP)?;
        // 1. The page on the data volume and in the RAM files. The first call under /data waits for
        // the service to mount the volume.
        guest.send(
            "mkdir -p /data/www /tmp/www && cp /www/page.html /data/www/page.html && cp /www/page.html /tmp/www/page.html",
        )?;
        nginx_probe::marker(&mut guest, "copied", Duration::from_secs(120))?;
        guest.send("ls -l /data/www /tmp/www")?;
        nginx_probe::marker(&mut guest, "listed", Duration::from_secs(30))?;
        // 2. nginx.
        if broken || std::env::var_os("STAFETO_CACHE_BASELINE").is_some() {
            guest.send("export STAFETO_FILE_CACHE=0")?;
            nginx_probe::marker(&mut guest, "direct", Duration::from_secs(30))?;
        }
        nginx_probe::start(&mut guest, "/etc/nginx/nginx.conf")?;
        // 3. The requests.
        let data = measure(&mut guest, ([127, 0, 0, 1], port).into(), "data")?;
        let reference = measure(&mut guest, ([127, 0, 0, 1], port_ram).into(), "ram")?;
        Ok::<Measured, String>(Measured { data, reference })
    })();
    let output = guest.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    let measured = talked?;
    if !output
        .lines
        .iter()
        .any(|l| l.contains("datafs: read floor 600 us"))
    {
        return Err("nginx-cache: missing 600 us disk delay".into());
    }
    nginx_probe::verdict(&output.lines)?;
    let elapsed = started.elapsed();
    if elapsed > RUN_WITHIN {
        return Err(format!(
            "the run took {:.0} s, past {} s",
            elapsed.as_secs_f64(),
            RUN_WITHIN.as_secs()
        ));
    }
    Ok(measured)
}

fn print(label: &str, b: &Batch) {
    let preads = b.after.preads - b.before.preads;
    let other = b.after.jobs - b.before.jobs - preads;
    println!(
        "nginx-cache: {label}: {preads} service preads, {other} other jobs; {:.5} preads, {:.5} other jobs and {:.3} us worker CPU per request",
        preads as f64 / b.requests as f64,
        other as f64 / b.requests as f64,
        b.cpu_us_per_request()
    );
    println!(
        "nginx-cache: {label}: {} requests, {:.2} reads of the disk for a request, {:.1} jobs of the worker and {:.0} us of its CPU for a request, {} reads answered by the cache of data, {:.0} requests a second",
        b.requests,
        b.reads_per_request(),
        b.jobs_per_request(),
        b.cpu_us_per_request(),
        b.data_hits(),
        b.rate()
    );
}

/// The nightly compares two otherwise identical batches on the same host.
pub fn delayed() -> Result<(), String> {
    let measured = run(&qemu::VIRT, false)?;
    print("data volume", &measured.data);
    print("RAM files", &measured.reference);
    rate_gate(&measured)
}

fn rate_gate(m: &Measured) -> Result<(), String> {
    verdict(m)?;
    let data = m.data.rate();
    let ram = m.reference.rate();
    if !ram.is_finite() || ram <= 0.0 || !data.is_finite() || data < ram * 0.5 {
        return Err(format!(
            "disk-delay: {data:.1} answers/s below half the RAM rate of {ram:.1} answers/s or invalid measurement"
        ));
    }
    println!(
        "disk-delay: {data:.1} answers/s, {:.1}% of RAM, {:.5} reads/request",
        100.0 * data / ram,
        m.data.reads_per_request()
    );
    Ok(())
}

/// `cargo xtask nginx-probe cache [break] [MACHINE]` and `nginx-probe cache files`.
pub fn command(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("files") {
        return files(&qemu::VIRT);
    }
    let (broken, rest) = match args.first().map(String::as_str) {
        Some("break") => (true, &args[1..]),
        _ => (false, args),
    };
    let machine = match rest {
        [] => &qemu::VIRT,
        [name] => qemu::machine(Some(name))?,
        _ => return Err("usage: cargo xtask nginx-probe cache [break] [MACHINE]".to_owned()),
    };
    let started = Instant::now();
    let m = run(machine, broken)?;
    print("data volume", &m.data);
    print("RAM files", &m.reference);
    println!(
        "nginx-cache: the rate from the data volume is {:.2} of the rate from the RAM files",
        m.data.rate() / m.reference.rate()
    );
    if broken {
        // The probe with the break in the service must fail, with the reads the break costs.
        let reads = m.data.reads_per_request();
        if reads < READS_BREAK_MIN {
            return Err(format!(
                "the break {BREAK} shows {reads:.2} reads of the disk for a request, 2 or more expected: the probe catches nothing"
            ));
        }
        if verdict(&m).is_ok() {
            return Err(format!("the break {BREAK} passed the verdict"));
        }
        println!(
            "nginx-cache: the break {BREAK} is caught: {reads:.2} reads of the disk for a request"
        );
        return Ok(());
    }
    if std::env::var_os("STAFETO_CACHE_BASELINE").is_some() {
        if m.data.after.preads - m.data.before.preads < COUNTED as u64 || m.data.data_hits() == 0 {
            return Err("direct baseline missed the service data cache".to_owned());
        }
    } else {
        verdict(&m)?;
    }
    println!(
        "nginx-cache passed in {:.0} s on {}",
        started.elapsed().as_secs_f64(),
        machine.name
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "datafs: disk reads 120 writes 40 flushes 12 cache meta 900/30 data 4000/2 calls 4930 jobs 2210 cpu-ns 880000000 preads 200";

    #[test]
    fn the_line_of_the_service_is_read_whole() {
        let c = counts_of(LINE).unwrap();
        assert_eq!(
            c,
            Counts {
                reads: 120,
                meta_hits: 900,
                data_hits: 4000,
                data_loads: 2,
                calls: 4930,
                jobs: 2210,
                preads: 200,
                cpu_ns: 880_000_000,
            }
        );
        // The console glues other text before it.
        assert_eq!(counts_of(&format!("[1.2] {LINE}")).unwrap(), c);
        assert!(counts_of("datafs: disk reads 1 writes 2 flushes 3").is_none());
        assert!(counts_of("net: lease 10.0.2.15").is_none());
    }

    #[test]
    fn a_batch_says_reads_and_cpu_for_a_request() {
        let before = counts_of(LINE).unwrap();
        let after = Counts {
            reads: before.reads + 10,
            jobs: before.jobs + 4000,
            cpu_ns: before.cpu_ns + 600_000_000,
            data_hits: before.data_hits + 4000,
            ..before
        };
        let b = Batch {
            requests: 2000,
            seconds: 2.0,
            before,
            after,
        };
        assert!((b.reads_per_request() - 0.005).abs() < 1e-9);
        assert!((b.rate() - 1000.0).abs() < 1e-9);
        assert!((b.cpu_us_per_request() - 300.0).abs() < 1e-9);
        assert!((b.jobs_per_request() - 2.0).abs() < 1e-9);
        let ok = Measured {
            data: b,
            reference: b,
        };
        assert!(verdict(&ok).is_ok());
        assert!(rate_gate(&ok).is_ok());
        assert!(
            rate_gate(&Measured {
                data: Batch { seconds: 4.01, ..b },
                reference: b
            })
            .is_err()
        );
        let two = Batch {
            after: Counts {
                reads: before.reads + 4000,
                ..after
            },
            ..b
        };
        assert!(
            verdict(&Measured {
                data: two,
                reference: b
            })
            .is_err()
        );
        let none = Batch {
            after: Counts {
                preads: before.preads + 1,
                ..after
            },
            ..b
        };
        assert!(
            verdict(&Measured {
                data: none,
                reference: b
            })
            .is_err()
        );
    }

    #[test]
    fn the_settings_serve_the_data_volume_on_80_and_the_ram_files_on_8081() {
        assert!(CONF.contains("listen 80 reuseport;"));
        assert!(CONF.contains("root /data/www;"));
        assert!(CONF.contains("listen 8081 reuseport;"));
        assert!(CONF.contains("root /tmp/www;"));
        assert!(CONF.contains("sendfile off;"));
        assert!(CONF.contains("open_file_cache max=10 inactive=10s;"));
        assert_eq!(page().len(), PAGE_LEN);
        assert!(is_image(IMAGE) && is_image(BREAK_IMAGE));
        assert_eq!(programs(false)[0].3, &["table-nginx-cache"]);
        assert!(programs(true).iter().any(|p| p.3.contains(&BREAK)));
        assert!(!programs(false).iter().any(|p| p.3.contains(&BREAK)));
    }
}
