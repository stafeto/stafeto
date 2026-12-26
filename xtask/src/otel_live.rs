// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the live OpenTelemetry export (`cargo xtask otel-live`, #952): the image of the
//! shell with the network service and `traced` (init's table `table-net-traced`) on QEMU's user
//! network and the kernel with its time stamps. A collector on the host (tools/otlp_receiver.py)
//! keeps the bodies of the `POST /v1/traces` it gets, and the decoder of lib/otlp reads them. The
//! run has four parts, in one boot:
//!
//! 1. No `/etc/otel.conf`: `traced` says so once, the guest serves requests, and the collector
//!    gets nothing.
//! 2. A file with a wrong line: the whole file is refused, said once, and the collector still
//!    gets nothing.
//! 3. A file with `collector 10.0.2.2:PORT`: the guest serves requests. The collector answers
//!    the first two POSTs with 503 and `Retry-After`; the third is the first again, byte for
//!    byte, and the answer is 200. The spans decoded have the service name of the file, the
//!    IPC calls with their serves as children in one trace, only the attributes the program may
//!    send, and the times of the host's clock.
//! 4. The conservation of the reader: the records the kernel wrote to its rings are the records
//!    the program read or counted lost, up to what the last pass had not yet read.
//!
//! `cargo xtask otel-live breaks` runs the probe against images that carry a deliberate fault (a
//! reader of `traced` that drops every second record, a sender that never retries, a program that
//! sends where it was built to whatever the file says, wrong or missing serials of init and of the
//! process service, a network service with no live marks), and each must fail the check that
//! names it.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::qemu::{Forward, Proto};
use crate::{
    Artifacts, BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, Variant,
    build, build_boot_image, busybox_build, nano_build, net, net_curl, qemu, relibc, symbolize,
};

/// The stack of `traced`: the frames of the pass and of the line of counters, with room.
const STACK_SIZE: u32 = 128 * 1024;

/// The name the file gives the service.
const SERVICE: &str = "otel-qemu";

/// The name the file gives the service in one run, and the directory of its bodies: the process
/// and the number of the run in it, so that two runs at once (the jobs of the ci run in one
/// process) share no directory and a request of one that reaches the other's collector is told
/// apart by its service.
fn run_name() -> String {
    static RUNS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{SERVICE}-{}-{n}", std::process::id())
}
/// The port of the break that sends where it was built to (`main.rs` of traced).
const BREAK_PORT: u16 = 4318;
/// The calls the run must show at least, a request of the guest's `httpd` makes many.
const MIN_CALLS: usize = 20;
/// The programs whose names the spans must carry: the network service (init's table) and the
/// program that makes the requests (the process service's).
const WANTED_NAMES: &[&str] = &["net", "httpd"];
/// The program whose serial init tells on the console, and that the spans must name by it.
const NETWORK: &str = "net";
/// The spans that carry the serial and the name of the network service at least.
const MIN_CHECKED: usize = 3;
/// The time the collector may take to hold the spans of the run after its traffic.
const SPANS_WITHIN: Duration = Duration::from_secs(60);
/// The time of the single requests after the traffic within which a `netd.request` must arrive.
const NETD_WITHIN: Duration = Duration::from_secs(30);
/// The least of the records the reader may leave unread when the line of counters is told.
const BACKLOG_FLOOR: u64 = 3000;

/// What a deliberately broken `traced` is built with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    DropEverySecond,
    NoRetry,
    IgnoreConfig,
    /// Init gives the pairs of serial and name shifted by one record.
    InitShift,
    /// The process service has its method SERIALS off.
    ProcessOff,
    /// The network service publishes no live marks (built with no `live-ring`).
    NoMarks,
}

impl Fault {
    /// The feature of `traced` the fault is built with.
    fn feature(self) -> Option<&'static str> {
        match self {
            Fault::None | Fault::InitShift | Fault::ProcessOff | Fault::NoMarks => None,
            Fault::DropEverySecond => Some("break-drop-every-second"),
            Fault::NoRetry => Some("break-no-retry"),
            Fault::IgnoreConfig => Some("break-ignore-config"),
        }
    }

    fn image(self) -> &'static str {
        match self {
            Fault::None => "boot-otel-live.img",
            Fault::DropEverySecond => "boot-otel-live-drop.img",
            Fault::NoRetry => "boot-otel-live-no-retry.img",
            Fault::IgnoreConfig => "boot-otel-live-ignore.img",
            Fault::InitShift => "boot-otel-live-init-shift.img",
            Fault::ProcessOff => "boot-otel-live-process-off.img",
            Fault::NoMarks => "boot-otel-live-no-marks.img",
        }
    }
}

/// Every image of the probe.
const FAULTS: [Fault; 7] = [
    Fault::None,
    Fault::DropEverySecond,
    Fault::NoRetry,
    Fault::IgnoreConfig,
    Fault::InitShift,
    Fault::ProcessOff,
    Fault::NoMarks,
];

/// Whether `name` is one of the images of the probe: the files of the image of the shell with the
/// network (`rootfs::twin`).
pub fn is_image(name: &str) -> bool {
    FAULTS.iter().any(|f| f.image() == name)
}

/// The programs of the image: those of the shell with the network, init with the table that has
/// `traced`, and `traced` itself.
pub fn programs(fault: Fault) -> &'static [ImageProgram] {
    let mut programs = net::programs().to_vec();
    // Init and the process service serve the serials of their processes (SERIALS).
    programs[0].3 = match fault {
        Fault::InitShift => &["live-ring", "table-net-traced", "break-serials-shift"],
        _ if cfg!(feature = "break-live-write") => &["break-live-write", "table-net-traced"],
        _ => &["live-ring", "table-net-traced"],
    };
    for program in &mut programs {
        if program.1 == "netd" {
            program.3 = match fault {
                Fault::NoMarks => &["instances-2"],
                _ => &["instances-2", "live-ring"],
            };
        }
        if program.1 == "posix-process-service" {
            program.3 = match fault {
                Fault::ProcessOff => &["trace", "break-serials-off"],
                _ => &["trace"],
            };
        }
    }
    let features: &'static [&'static str] = match fault.feature() {
        Some(f) => Box::leak(vec![f, "live-ring"].into_boxed_slice()),
        None if cfg!(feature = "break-live-mark") => &["break-live-mark"],
        None => &["live-ring"],
    };
    programs.push(("traced", "traced", STACK_SIZE, features));
    Box::leak(programs.into_boxed_slice())
}

/// The collector on the host: tools/otlp_receiver.py and the directory of its bodies.
struct Collector {
    child: Child,
    dir: PathBuf,
    port: u16,
}

/// A request the collector kept: its number, the status it answered and the body.
struct Post {
    status: u16,
    body: Vec<u8>,
}

impl Collector {
    fn start(script: &str, port: u16, name: &str) -> Result<Collector, String> {
        let dir = crate::target_dir().join(format!("otel-live-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        let mut child = Command::new("python3")
            .arg(crate::root().join("tools/otlp_receiver.py"))
            .args(["--out", &dir.display().to_string()])
            .args(["--port", &port.to_string(), "--script", script])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("the collector: {e}"))?;
        let stdout = child.stdout.take().ok_or("the collector has no output")?;
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(stdout), &mut line)
            .map_err(|e| format!("the collector: {e}"))?;
        let port = line
            .trim()
            .strip_prefix("listening 127.0.0.1:")
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| format!("the collector said {line:?} (is port {port} taken?)"))?;
        Ok(Collector { child, dir, port })
    }

    /// The requests so far in the order they came.
    fn posts(&self) -> Vec<Post> {
        let mut files: Vec<_> = std::fs::read_dir(&self.dir)
            .map(|d| d.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        files.sort();
        files
            .iter()
            .filter_map(|path| {
                let name = path.file_name()?.to_str()?;
                let status = name.strip_suffix(".bin")?.split_once('-')?.1.parse().ok()?;
                Some(Post {
                    status,
                    body: std::fs::read(path).ok()?,
                })
            })
            .collect()
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What the spans of the run must be, judged from the bodies the collector kept. `now_ns` is the
/// host's Unix time when the run ended.
#[cfg(test)]
pub fn judge(posts: &[(u16, Vec<u8>)], now_ns: u64) -> Result<usize, String> {
    judge_for(posts, now_ns, SERVICE)
}

/// `judge` for a run whose file names `service`: a request with another service came from
/// another run, and the error says so.
pub fn judge_for(posts: &[(u16, Vec<u8>)], now_ns: u64, service: &str) -> Result<usize, String> {
    // The first two answers are 503: the third request is the first again, byte for byte.
    let statuses: Vec<u16> = posts.iter().map(|p| p.0).collect();
    if statuses.len() < 3 || statuses[..3] != [503, 503, 200] {
        return Err(format!(
            "the collector's first answers were {:?}, wanted 503, 503, 200: the sender did not try the batch again",
            &statuses[..statuses.len().min(5)]
        ));
    }
    if posts[0].1 != posts[2].1 {
        return Err("the third request is not the first again, byte for byte".to_owned());
    }
    let allowed = [
        "stafeto.netd.lane",
        "stafeto.netd.mark",
        "stafeto.netd.begin",
        "stafeto.netd.dispatch.thread",
        "stafeto.caller.thread",
        "stafeto.callee.thread",
        "stafeto.thread",
        "process.executable.name",
        "callee.process.executable.name",
        "stafeto.process.serial",
        "stafeto.caller.process.serial",
        "stafeto.callee.process.serial",
    ];
    let mut calls = 0;
    let mut named = std::collections::BTreeSet::new();
    for (n, (status, body)) in posts.iter().enumerate() {
        if body.len() > otlp::MAX_BATCH {
            return Err(format!("request {} is {} bytes", n + 1, body.len()));
        }
        let request = otlp::decode::request(body)
            .map_err(|_| format!("request {} does not decode as OTLP", n + 1))?;
        if request.service != service && request.service.starts_with(SERVICE) {
            return Err(format!(
                "request {} is a foreign request: it names the service {:?}, this run is {service:?}, so a guest of another run reached this collector",
                n + 1,
                request.service
            ));
        }
        if request.service != service || !request.resource_attributes.is_empty() {
            return Err(format!(
                "request {} has the service {:?} and resource attributes {:?}",
                n + 1,
                request.service,
                request.resource_attributes
            ));
        }
        if request.spans.is_empty() {
            return Err(format!("request {} has no span", n + 1));
        }
        if *status != 200 {
            continue;
        }
        let spans = &request.spans;
        for s in spans {
            if s.trace_id == [0; 16] || s.span_id == [0; 8] || s.end_unix_ns < s.start_unix_ns {
                return Err(format!(
                    "request {}: a span with an empty ID or time",
                    n + 1
                ));
            }
            if let Some(a) = s
                .attributes
                .iter()
                .find(|(k, _)| !allowed.contains(&k.as_str()))
            {
                return Err(format!(
                    "request {}: the attribute {:?} is not allowed",
                    n + 1,
                    a.0
                ));
            }
            for (key, value) in &s.attributes {
                if key.ends_with("process.executable.name") {
                    match value {
                        otlp::decode::Any::Text(name) if !name.is_empty() => {
                            named.insert(name.clone());
                        }
                        _ => {
                            return Err(format!(
                                "request {}: the name of a program is no text",
                                n + 1
                            ));
                        }
                    }
                }
            }
            // The guest's clock is the host's, read at its start.
            let day = 86_400_000_000_000u64;
            if s.start_unix_ns > now_ns + 5_000_000_000 || s.start_unix_ns + day < now_ns {
                return Err(format!(
                    "request {}: a span at {} ns, the host's time is {now_ns}",
                    n + 1,
                    s.start_unix_ns
                ));
            }
        }
        for s in spans.iter().filter(|s| s.name == "ipc.serve") {
            let parent = s
                .parent
                .ok_or(format!("request {}: a serve with no parent", n + 1))?;
            let call = spans
                .iter()
                .find(|c| c.name == "ipc.call" && c.span_id == parent)
                .ok_or(format!(
                    "request {}: a serve whose parent is no call of the request",
                    n + 1
                ))?;
            if call.trace_id != s.trace_id
                || s.start_unix_ns < call.start_unix_ns
                || s.end_unix_ns > call.end_unix_ns
            {
                return Err(format!(
                    "request {}: a serve outside its call or in another trace",
                    n + 1
                ));
            }
        }
        for c in spans.iter().filter(|s| s.name == "ipc.call") {
            if c.parent.is_some() {
                return Err(format!("request {}: a call with a parent", n + 1));
            }
            if !spans
                .iter()
                .any(|s| s.name == "ipc.serve" && s.parent == Some(c.span_id))
            {
                return Err(format!("request {}: a call with no serve", n + 1));
            }
            calls += 1;
        }
    }
    // The names come from the tables of init and of the process service: the programs the
    // probe's traffic runs through must be among them.
    if calls > 0 {
        for want in WANTED_NAMES {
            if !named.contains(*want) {
                return Err(format!(
                    "no span names the program {want:?} (the names seen: {named:?})"
                ));
            }
        }
    }
    Ok(calls)
}

/// The ground truth of the probe: the pairs `init: serial N NAME` init tells on the console, once
/// for each record, from the record's own name (a break that shifts the pairs it serves does not
/// touch them).
pub fn truth(lines: &[String]) -> std::collections::BTreeMap<u32, String> {
    lines
        .iter()
        .filter_map(|l| {
            let rest = l.split("init: serial ").nth(1)?;
            let mut words = rest.split_whitespace();
            let serial = words.next()?.parse().ok()?;
            Some((serial, words.next()?.to_owned()))
        })
        .collect()
}

/// The names the spans give to the processes that init named itself must be init's: a span that
/// carries a serial init told and names another program is wrong, and so is a run in which fewer
/// than `MIN_CHECKED` spans show the network service's serial with its name. A name the process
/// service gave (a serial init did not tell) is not judged here.
pub fn match_truth(
    posts: &[(u16, Vec<u8>)],
    truth: &std::collections::BTreeMap<u32, String>,
) -> Result<usize, String> {
    if !truth.values().any(|n| n == NETWORK) {
        return Err(format!(
            "init told no serial for {NETWORK:?} on the console (told: {truth:?})"
        ));
    }
    let (mut checked, mut network) = (0, 0);
    for (status, body) in posts {
        if *status != 200 {
            continue;
        }
        let request = otlp::decode::request(body).map_err(|_| "a body does not decode")?;
        for s in &request.spans {
            let int = |key: &str| {
                s.attributes.iter().find_map(|(k, v)| match v {
                    otlp::decode::Any::Int(i) if k == key => u32::try_from(*i).ok(),
                    _ => None,
                })
            };
            let text = |key: &str| {
                s.attributes.iter().find_map(|(k, v)| match v {
                    otlp::decode::Any::Text(t) if k == key => Some(t.as_str()),
                    _ => None,
                })
            };
            let ends = [
                ("stafeto.process.serial", "process.executable.name"),
                ("stafeto.caller.process.serial", "process.executable.name"),
                (
                    "stafeto.callee.process.serial",
                    "callee.process.executable.name",
                ),
            ];
            // The serve has its own serial and name; a call has two ends, the caller's name
            // under the plain key and the callee's under its own.
            for (serial_key, name_key) in ends {
                if serial_key == "stafeto.process.serial" && s.name != "ipc.serve" {
                    continue;
                }
                if serial_key != "stafeto.process.serial" && s.name != "ipc.call" {
                    continue;
                }
                let (Some(serial), Some(name)) = (int(serial_key), text(name_key)) else {
                    continue;
                };
                let Some(told) = truth.get(&serial) else {
                    continue;
                };
                checked += 1;
                if told != name {
                    return Err(format!(
                        "the names do not match what init told: a span names serial {serial} {name:?}, init's own record is {told:?}"
                    ));
                }
                if told == NETWORK {
                    network += 1;
                }
            }
        }
    }
    if network < MIN_CHECKED {
        return Err(format!(
            "only {network} spans show the serial of {NETWORK:?} with its name ({checked} checked), at least {MIN_CHECKED} are needed"
        ));
    }
    Ok(checked)
}

/// The programs init told on the console run for as long as the guest, so their thread numbers
/// never pass on: every end of a span on such a thread must carry a name. A thread is one of
/// theirs when some span gives it a serial init told. Ends on other threads may have none: a
/// child of `httpd` or a command of the shell is often gone when the reader, which lags under the
/// traffic, comes to its records, and how many are is a matter of the host's speed. Returns the
/// ends judged.
pub fn long_lived_named(
    posts: &[(u16, Vec<u8>)],
    truth: &std::collections::BTreeMap<u32, String>,
) -> Result<usize, String> {
    let mut ends = Vec::new();
    for (status, body) in posts {
        if *status != 200 {
            continue;
        }
        let request = otlp::decode::request(body).map_err(|_| "a body does not decode")?;
        for s in &request.spans {
            let keys: &[(&str, &str, &str)] = match s.name.as_str() {
                "ipc.serve" => &[(
                    "stafeto.thread",
                    "stafeto.process.serial",
                    "process.executable.name",
                )],
                "ipc.call" => &[
                    (
                        "stafeto.caller.thread",
                        "stafeto.caller.process.serial",
                        "process.executable.name",
                    ),
                    (
                        "stafeto.callee.thread",
                        "stafeto.callee.process.serial",
                        "callee.process.executable.name",
                    ),
                ],
                _ => &[],
            };
            let value = |key: &str| s.attributes.iter().find(|(k, _)| k == key).map(|a| &a.1);
            for (thread_key, serial_key, name_key) in keys {
                let Some(otlp::decode::Any::Int(thread)) = value(thread_key) else {
                    return Err(format!("a span {:?} has no {thread_key:?}", s.name));
                };
                let told = matches!(value(serial_key), Some(otlp::decode::Any::Int(i))
                    if u32::try_from(*i).is_ok_and(|i| truth.contains_key(&i)));
                ends.push((*thread, told, value(name_key).is_some()));
            }
        }
    }
    let theirs: std::collections::BTreeSet<i64> =
        ends.iter().filter(|e| e.1).map(|e| e.0).collect();
    let judged = ends.iter().filter(|e| theirs.contains(&e.0));
    if let Some((thread, ..)) = judged.clone().find(|e| !e.2) {
        return Err(format!(
            "a span end on thread {thread}, of a program that runs as long as the guest, has no name ({} of {} such ends)",
            judged.clone().filter(|e| !e.2).count(),
            judged.count()
        ));
    }
    let judged = judged.count();
    if judged == 0 {
        return Err("no span end is on a thread of a program init told".to_owned());
    }
    Ok(judged)
}

/// Whether a request the collector accepted holds a span `netd.request`.
fn netd_request_arrived(posts: &[Post]) -> bool {
    posts.iter().filter(|p| p.status == 200).any(|p| {
        otlp::decode::request(&p.body)
            .is_ok_and(|r| r.spans.iter().any(|s| s.name == "netd.request"))
    })
}

/// The counters of the last line `traced: produced N read R lost L ...`: produced, read, lost.
pub fn counters(lines: &[String]) -> Option<(u64, u64, u64)> {
    let line = lines
        .iter()
        .rev()
        .find(|l| l.contains("traced: produced "))?;
    let words: Vec<&str> = line.split("traced: ").nth(1)?.split_whitespace().collect();
    let number = |key: &str| -> Option<u64> {
        let at = words.iter().position(|w| *w == key)?;
        words.get(at + 1)?.parse().ok()
    };
    Some((number("produced")?, number("read")?, number("lost")?))
}

/// The `skipped` counter of the last line of counters.
pub fn skipped(lines: &[String]) -> Option<u64> {
    let line = lines
        .iter()
        .rev()
        .find(|l| l.contains("traced: produced "))?;
    let words: Vec<&str> = line.split("traced: ").nth(1)?.split_whitespace().collect();
    let at = words.iter().position(|w| *w == "skipped")?;
    words.get(at + 1)?.parse().ok()
}

/// `file` and `dir` are lines of `ls -ldn` for /etc/otel.conf and /etc, `uid` is what `id -u`
/// says in the shell that wrote the file: both belong to the superuser, and no one else may write
/// either.
pub fn file_is_private(file: &str, dir: &str, uid: &str) -> Result<(), String> {
    for (name, line) in [("/etc/otel.conf", file), ("/etc", dir)] {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (Some(perms), Some(owner)) = (words.first(), words.get(2)) else {
            return Err(format!("the listing of {name} is odd: {line:?}"));
        };
        if perms.len() < 10 {
            return Err(format!("the listing of {name} is odd: {line:?}"));
        }
        if *owner != "0" {
            return Err(format!(
                "{name} is owned by uid {owner} and must be owned by uid 0"
            ));
        }
        if perms.as_bytes()[5] == b'w' || perms.as_bytes()[8] == b'w' {
            return Err(format!("{name} ({perms}) is writable by group or others"));
        }
    }
    if uid.trim() != "0" {
        return Err(format!("the shell that wrote the file runs as uid {uid}"));
    }
    Ok(())
}

/// The reader must have read or counted lost all it was given, less the last pass's backlog.
pub fn conserved(produced: u64, read: u64, lost: u64) -> Result<(), String> {
    let slack = BACKLOG_FLOOR.max(produced / 20);
    if read + lost > produced + slack || produced > read + lost + slack {
        return Err(format!(
            "the reader's books do not close: the kernel wrote {produced} records, the program read {read} and counted {lost} lost"
        ));
    }
    Ok(())
}

fn host_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

fn local(port: u16) -> std::net::SocketAddr {
    ([127, 0, 0, 1], port).into()
}

/// Takes the console's output in for `time` (the run reads it only when it waits).
fn listen(run: &mut qemu::Run, time: Duration) {
    let end = Instant::now() + time;
    while Instant::now() < end {
        let _ = run.expect_line("nothing", |_| false, Duration::from_millis(500));
    }
}

fn wait_for(what: &str, within: Duration, mut done: impl FnMut() -> bool) -> Result<(), String> {
    let deadline = Instant::now() + within;
    while !done() {
        if Instant::now() > deadline {
            return Err(format!("timed out waiting for {what}"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

/// The words of part 1 when `traced` sends with no file that names a collector.
const SENDS_WITH_NO_FILE: &str = "traced says it is sending although there is no /etc/otel.conf";

/// One boot, the four parts. An error names the check that failed.
fn run(fault: Fault, kernel: &Artifacts, image: &Path) -> Result<String, String> {
    let machine = &qemu::VIRT;
    // The break that sends where it was built to needs the collector at that address.
    let service = run_name();
    let collector = Collector::start(
        "503,503",
        if fault == Fault::IgnoreConfig {
            BREAK_PORT
        } else {
            0
        },
        &service,
    )?;
    let tcp = net_curl::free_tcp_port()?;
    let forwards = [Forward {
        proto: Proto::Tcp,
        host: tcp,
        guest: 80,
    }];
    let mut cmd = qemu::command(machine, &kernel.image, Some(image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net_on(machine, &forwards));
    let mut run = match qemu::Run::start(cmd, qemu::Input::Pipe) {
        Ok(run) => run,
        Err(e) => {
            collector.stop();
            return Err(e);
        }
    };
    let started = Instant::now();
    let port = collector.port;
    let judged = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_line("the lease", |l| l.contains("net: lease "), BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("httpd -f -p 80 -h /www &")?;
        run.expect("# ", DIALOG_STEP)?;
        // 1. No file.
        net_curl::requests(local(tcp), started)?;
        std::thread::sleep(Duration::from_secs(3));
        // What `traced` says of the file comes first: it says it sends long
        // before a request of its own reaches the collector.
        let deadline = Instant::now() + BOOT_TIMEOUT;
        loop {
            let read = run.expect_seen(
                "traced: no /etc/otel.conf, nothing is sent",
                Duration::from_millis(500),
            );
            if run
                .lines()
                .iter()
                .any(|l| l.contains("traced: sending to "))
            {
                return Err(format!("part 1: {SENDS_WITH_NO_FILE}"));
            }
            match read {
                Ok(()) => break,
                Err(e) if Instant::now() > deadline => return Err(format!("part 1: {e}")),
                Err(_) => {}
            }
        }
        let early = collector.posts().len();
        if early != 0 {
            return Err(format!(
                "part 1: the collector got {early} requests before any file named it"
            ));
        }
        // 2. A file with a wrong line.
        run.send(&format!(
            "echo 'collector 10.0.2.2:{port} extra' > /etc/otel.conf"
        ))?;
        run.expect("# ", DIALOG_STEP)?;
        run.expect_seen(
            "traced: /etc/otel.conf line 1 is wrong, nothing is sent",
            Duration::from_secs(20),
        )
        .map_err(|e| format!("part 2: {e}"))?;
        net_curl::get_within(local(tcp), Duration::from_secs(10))
            .map_err(|e| format!("part 2: {e}"))?;
        std::thread::sleep(Duration::from_secs(3));
        let wrong = collector.posts().len();
        if wrong != 0 {
            return Err(format!(
                "part 2: the collector got {wrong} requests from a file with a wrong line"
            ));
        }
        // 3. The file that names the collector, and traffic.
        run.send(&format!(
            "printf 'collector 10.0.2.2:{port}\\nservice {service}\\nsample 1\\n' > /etc/otel.conf"
        ))?;
        run.expect("# ", DIALOG_STEP)?;
        run.expect_seen(
            &format!("traced: sending to 10.0.2.2:{port} as {service}, one call in 1"),
            Duration::from_secs(20),
        )
        .map_err(|e| format!("part 3: {e}"))?;
        // The file names the place the spans go to: only the superuser may write it.
        let mut listing = Vec::new();
        for command in ["ls -ldn /etc/otel.conf", "ls -ldn /etc"] {
            run.send(command)?;
            let wanted = if command.ends_with("conf") {
                "-rw"
            } else {
                "d"
            };
            let line = run
                .expect_line(
                    "the owner of the file",
                    |l| l.starts_with(wanted),
                    DIALOG_STEP,
                )
                .map_err(|e| format!("part 3: {e}"))?;
            listing.push(line);
            run.expect("# ", DIALOG_STEP)?;
        }
        run.send("echo UID $(id -u)")?;
        let me = run
            .expect_line("the uid", |l| l.starts_with("UID "), DIALOG_STEP)
            .map_err(|e| format!("part 3: {e}"))?;
        run.expect("# ", DIALOG_STEP)?;
        file_is_private(&listing[0], &listing[1], me.trim_start_matches("UID "))
            .map_err(|e| format!("part 3: {e}"))?;
        net_curl::requests(local(tcp), Instant::now())?;
        wait_for("the spans at the collector", SPANS_WITHIN, || {
            collector.posts().iter().filter(|p| p.status == 200).count() >= 1
        })
        .map_err(|e| format!("part 3: {e}"))?;
        // Under the traffic the reader lags, and the 64 marks of a lane of netd are written over
        // before the records of their requests are read, so a `netd.request` from the burst is a
        // matter of chance. Single requests, with the reader caught up, give one.
        let mut singles = 0;
        let until = Instant::now() + NETD_WITHIN;
        while !netd_request_arrived(&collector.posts()) && Instant::now() < until {
            net_curl::get_within(local(tcp), Duration::from_secs(10))
                .map_err(|e| format!("part 3: {e}"))?;
            singles += 1;
            listen(&mut run, Duration::from_secs(1));
        }
        // The traffic ended; the counters line comes every 5 s while they change.
        listen(&mut run, Duration::from_secs(12));
        // 4. The books of the reader (judged before the spans: a reader that loses records
        // makes spans that are well formed).
        let (produced, read, lost) =
            counters(run.lines()).ok_or("part 4: the program told no counters")?;
        conserved(produced, read, lost).map_err(|e| format!("part 4: {e}"))?;
        let skipped = skipped(run.lines()).ok_or("part 4: the counters have no skipped records")?;
        if skipped != 0 {
            return Err(format!(
                "part 4: the reader's books do not close: it skipped {skipped} records of the batches the kernel's cursors counted as read"
            ));
        }
        let posts: Vec<(u16, Vec<u8>)> = collector
            .posts()
            .into_iter()
            .map(|p| (p.status, p.body))
            .collect();
        let told = truth(run.lines());
        match_truth(&posts, &told).map_err(|e| format!("part 3: {e}"))?;
        long_lived_named(&posts, &told).map_err(|e| format!("part 3: {e}"))?;
        let calls = judge_for(&posts, host_ns(), &service).map_err(|e| format!("part 3: {e}"))?;
        let mut observed = 0;
        let marks: std::collections::BTreeSet<_> = run
            .lines()
            .iter()
            .filter_map(|line| {
                let mut fields = line.split_once("netd: live ")?.1.split_whitespace();
                Some((
                    fields.next()?.parse::<i64>().ok()?,
                    fields.next()?.parse::<i64>().ok()?,
                    fields.next()?.parse::<i64>().ok()?,
                ))
            })
            .collect();
        let mut lanes = std::collections::BTreeMap::new();
        for (_, body) in posts.iter().filter(|p| p.0 == 200) {
            let spans = otlp::decode::request(body)
                .map_err(|_| "invalid live body")?
                .spans;
            for child in spans.iter().filter(|s| s.name == "netd.request") {
                let number = |s: &otlp::decode::Span, key: &str| {
                    s.attributes.iter().find_map(|(k, v)| match v {
                        otlp::decode::Any::Int(n) if k == key => Some(*n),
                        _ => None,
                    })
                };
                let lane = number(child, "stafeto.netd.lane")
                    .filter(|n| (0..2).contains(n))
                    .ok_or("invalid netd lane")?;
                let mark = number(child, "stafeto.netd.mark").ok_or("missing netd mark")?;
                let begin = number(child, "stafeto.netd.begin").ok_or("missing netd begin")?;
                if !marks.contains(&(lane, mark, begin)) {
                    return Err(format!(
                        "no netd producer mark for lane {lane} request {mark} at {begin}"
                    ));
                }
                let thread = number(child, "stafeto.netd.dispatch.thread")
                    .ok_or("missing dispatch thread")?;
                if lanes.insert(lane, thread).is_some_and(|old| old != thread)
                    || lanes
                        .iter()
                        .any(|(&other, &value)| other != lane && value == thread)
                {
                    return Err("netd lane changed serving thread".into());
                }
                if !spans.iter().any(|p| {
                    p.name == "ipc.serve"
                        && number(p, "stafeto.thread") == Some(thread)
                        && Some(p.span_id) == child.parent
                        && p.trace_id == child.trace_id
                        && p.start_unix_ns <= child.start_unix_ns
                        && child.end_unix_ns <= p.end_unix_ns
                        && p.attributes.iter().any(|(k, v)| {
                            k == "process.executable.name"
                                && matches!(v, otlp::decode::Any::Text(n) if n == "net")
                        })
                }) {
                    return Err("netd request outside its serve".into());
                }
                observed += 1;
            }
        }
        if observed == 0 {
            return Err(format!(
                "part 3: the collector missed netd.request, after {singles} single requests"
            ));
        }
        println!("otel-live: {observed} netd.request children, after {singles} single requests");
        if calls < MIN_CALLS {
            return Err(format!(
                "part 3: {calls} calls arrived, at least {MIN_CALLS} were made"
            ));
        }
        Ok::<String, String>(format!(
            "{} requests, {calls} calls with their serves, kernel wrote {produced}, read {read}, lost {lost}",
            posts.len()
        ))
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    collector.stop();
    let summary = judged?;
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
    }) {
        return Err("the image faulted".to_owned());
    }
    Ok(summary)
}

/// The images of the runs are built one at a time, in this process and across processes: `traced`,
/// init and the process service are built with the features of each run into one target
/// directory, so a build that comes between another's build and the assembly of its image puts
/// the wrong program in it (a plain run with the program that drops records, a break that passes
/// with the plain one). The lock goes at the end of the assembly.
fn build_all(fault: Fault) -> Result<(Artifacts, PathBuf), String> {
    let path = crate::target_dir().join("otel-live-build.lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    lock.lock()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let built = build_images(fault);
    drop(lock);
    built
}

fn build_images(fault: Fault) -> Result<(Artifacts, PathBuf), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = build(Variant::Stamps)?;
    let image = build_boot_image(fault.image(), programs(fault), BOOT_PROFILE)?;
    Ok((kernel, image))
}

pub fn probe() -> Result<(), String> {
    let started = Instant::now();
    let (kernel, image) = build_all(Fault::None)?;
    let summary = run(Fault::None, &kernel, &image)?;
    println!(
        "otel-live passed in {:.0} s: {summary}",
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

/// The break that asks the kernel for the process of a thread at the export, after the merge. The
/// run on QEMU cannot tell it from the sound program: the export follows the read by one pass at
/// most, and the threads that end with no name are gone before the read (measured: free ends are
/// 54% to 62% of the spans with the sound program and 56% to 61% with the break). So the host test
/// of a lagging reader, where a number passes on between the two, must fail with it.
fn resolve_late() -> Result<(), String> {
    crate::caught::host_break(
        &["-p", "traced", "--lib", "--features", "break-resolve-late"],
        "tests::a_lagging_reader_keeps_the_process_a_thread_held_when_its_record_was_read",
        "assertion `left == right` failed",
    )?;
    println!("otel-live break resolve-late: caught (the test of a lagging reader fails)");
    Ok(())
}

/// Each deliberate fault must fail the part that names it.
pub fn breaks() -> Result<(), String> {
    resolve_late()?;
    let wanted = [
        (
            Fault::DropEverySecond,
            "part 4: the reader's books do not close",
        ),
        (
            Fault::NoRetry,
            "part 3: the third request is not the first again",
        ),
        (Fault::IgnoreConfig, SENDS_WITH_NO_FILE),
        (Fault::InitShift, "part 3: "),
        (
            Fault::ProcessOff,
            "part 3: no span names the program \"httpd\"",
        ),
        (Fault::NoMarks, "part 3: the collector missed netd.request"),
    ];
    for (fault, expect) in wanted {
        let (kernel, image) = build_all(fault)?;
        match run(fault, &kernel, &image) {
            Err(why) if why.contains(expect) => {
                println!("otel-live break {fault:?}: caught ({why})");
            }
            Err(why) => {
                return Err(format!(
                    "the break {fault:?} failed a check other than the one that names it: {why}"
                ));
            }
            Ok(summary) => {
                return Err(format!("the break {fault:?} passed the probe: {summary}"));
            }
        }
    }
    Ok(())
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args {
        [] => probe(),
        [b] if b == "breaks" => breaks(),
        // The images alone, with no guest run: a check that they build.
        [b] if b == "build" => {
            for fault in FAULTS {
                let (_, image) = build_all(fault)?;
                println!("otel-live: built {}", image.display());
            }
            Ok(())
        }
        _ => Err("usage: cargo xtask otel-live [breaks|build]".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000_000_000;

    #[test]
    fn the_file_is_the_superusers_alone() {
        let file = "-rw-r--r--    1 0        0               60 Dec 19 10:00 /etc/otel.conf";
        let dir = "drwxr-xr-x    2 0        0                0 Dec 19 10:00 /etc";
        assert_eq!(file_is_private(file, dir, "0"), Ok(()));
        assert!(file_is_private(&file.replace("rw-r--r--", "rw-rw-rw-"), dir, "0").is_err());
        assert!(file_is_private(file, &dir.replace("rwxr-xr-x", "rwxrwxrwx"), "0").is_err());
        assert!(
            file_is_private(
                file,
                &dir.replace("rwxr-xr-x    2 0 ", "rwxr-xr-x    2 1000"),
                "0"
            )
            .is_err()
        );
        assert!(file_is_private(file, dir, "1000").is_err());
        assert!(file_is_private("", dir, "0").is_err());
    }

    fn body(service: &str, pairs: usize, attrs: bool) -> Vec<u8> {
        body_named(service, pairs, attrs, "httpd", "net")
    }

    fn body_named(service: &str, pairs: usize, attrs: bool, caller: &str, callee: &str) -> Vec<u8> {
        let a = [
            ("stafeto.caller.thread", otlp::Value::Int(5)),
            ("process.executable.name", otlp::Value::Text(caller)),
            ("callee.process.executable.name", otlp::Value::Text(callee)),
        ];
        let named = [("process.executable.name", otlp::Value::Text(callee))];
        let b = [("bad", otlp::Value::Int(1))];
        let mut spans = Vec::new();
        for i in 0..pairs {
            let id = (i as u64 + 1).to_be_bytes();
            let sid = (i as u64 + 1000).to_be_bytes();
            let attributes: &[otlp::Attribute<'_>] = if attrs { &b } else { &a };
            spans.push(otlp::Span {
                trace_id: [i as u8 + 1; 16],
                span_id: id,
                parent: None,
                name: "ipc.call",
                kind: otlp::Kind::Client,
                start_unix_ns: NOW,
                end_unix_ns: NOW + 100,
                attributes,
                status: otlp::Status::Unset,
            });
            spans.push(otlp::Span {
                trace_id: [i as u8 + 1; 16],
                span_id: sid,
                parent: Some(id),
                name: "ipc.serve",
                kind: otlp::Kind::Server,
                start_unix_ns: NOW + 10,
                end_unix_ns: NOW + 100,
                attributes: &named,
                status: otlp::Status::Unset,
            });
        }
        let mut out = vec![0; 4096];
        let n = otlp::encode(&mut out, service, &[], "s", &spans).unwrap();
        out.truncate(n);
        out
    }

    fn good() -> Vec<(u16, Vec<u8>)> {
        let first = body(SERVICE, 3, false);
        vec![
            (503, first.clone()),
            (503, body(SERVICE, 1, false)),
            (200, first),
        ]
    }

    fn posts_named(caller: &str, callee: &str) -> Vec<(u16, Vec<u8>)> {
        let first = body_named(SERVICE, 3, false, caller, callee);
        vec![
            (503, first.clone()),
            (503, body_named(SERVICE, 1, false, caller, callee)),
            (200, first),
        ]
    }

    #[test]
    fn spans_that_do_not_name_the_programs_of_the_run_fail() {
        assert_eq!(judge(&posts_named("httpd", "net"), NOW), Ok(3));
        // A shifted table names another program for the network service.
        let shifted = judge(&posts_named("httpd", "datafs"), NOW).unwrap_err();
        assert!(shifted.contains("no span names"), "{shifted}");
        // A table that is off leaves the caller with no name.
        assert!(judge(&posts_named("", "net"), NOW).is_err());
        let other = judge(&posts_named("busybox", "net"), NOW).unwrap_err();
        assert!(other.contains("httpd"), "{other}");
    }

    #[test]
    fn two_runs_at_once_share_neither_a_directory_nor_a_service() {
        let (a, b) = (run_name(), run_name());
        assert_ne!(a, b);
        assert!(a.len() <= 64 && a.starts_with(SERVICE));
        // A request of run b that reaches the collector of run a is called foreign.
        let posts = vec![
            (503, body(&b, 3, false)),
            (503, body(&b, 1, false)),
            (200, body(&b, 3, false)),
        ];
        let why = judge_for(&posts, NOW, &a).unwrap_err();
        assert!(why.contains("foreign request"), "{why}");
        assert!(judge_for(&good_for(&a), NOW, &a).is_ok());
    }

    fn good_for(service: &str) -> Vec<(u16, Vec<u8>)> {
        let first = body(service, 3, false);
        vec![
            (503, first.clone()),
            (503, body(service, 1, false)),
            (200, first),
        ]
    }

    /// One request with a call and its serve for each pair `(serial, name)` of the callee: the
    /// serial and the name go on the serve and on the call's callee end.
    fn posts_to(callees: &[(i64, &str)]) -> Vec<(u16, Vec<u8>)> {
        let attrs: Vec<[otlp::Attribute<'_>; 4]> = callees
            .iter()
            .map(|(serial, name)| {
                [
                    ("process.executable.name", otlp::Value::Text("httpd")),
                    ("callee.process.executable.name", otlp::Value::Text(name)),
                    ("stafeto.caller.process.serial", otlp::Value::Int(77)),
                    ("stafeto.callee.process.serial", otlp::Value::Int(*serial)),
                ]
            })
            .collect();
        let serve: Vec<[otlp::Attribute<'_>; 2]> = callees
            .iter()
            .map(|(serial, name)| {
                [
                    ("process.executable.name", otlp::Value::Text(name)),
                    ("stafeto.process.serial", otlp::Value::Int(*serial)),
                ]
            })
            .collect();
        let mut spans = Vec::new();
        for i in 0..callees.len() {
            let id = (i as u64 + 1).to_be_bytes();
            spans.push(otlp::Span {
                trace_id: [i as u8 + 1; 16],
                span_id: id,
                parent: None,
                name: "ipc.call",
                kind: otlp::Kind::Client,
                start_unix_ns: NOW,
                end_unix_ns: NOW + 100,
                attributes: &attrs[i],
                status: otlp::Status::Unset,
            });
            spans.push(otlp::Span {
                trace_id: [i as u8 + 1; 16],
                span_id: (i as u64 + 1000).to_be_bytes(),
                parent: Some(id),
                name: "ipc.serve",
                kind: otlp::Kind::Server,
                start_unix_ns: NOW + 10,
                end_unix_ns: NOW + 100,
                attributes: &serve[i],
                status: otlp::Status::Unset,
            });
        }
        let mut out = vec![0; 4096];
        let n = otlp::encode(&mut out, SERVICE, &[], "s", &spans).unwrap();
        out.truncate(n);
        vec![(503, out.clone()), (503, out.clone()), (200, out)]
    }

    fn told() -> std::collections::BTreeMap<u32, String> {
        truth(&[
            "noise".to_owned(),
            "init: serial 10 net".to_owned(),
            "init: serial 11 clock".to_owned(),
        ])
    }

    #[test]
    fn names_that_are_known_but_on_the_wrong_threads_fail() {
        // The calls go to the programs init named, in any mix: the share of the network service
        // is of no consequence (httpd also calls entropy, pipe and tty).
        let right = posts_to(&[(10, "net"), (11, "clock"), (10, "net"), (11, "clock")]);
        assert_eq!(match_truth(&right, &told()), Ok(8));
        let few = posts_to(&[(10, "net"), (11, "clock"), (11, "clock")]);
        assert_eq!(match_truth(&few, &told()), Err(
            "only 2 spans show the serial of \"net\" with its name (6 checked), at least 3 are needed".to_owned()));
        // Init's pairs shifted by one: every program is named, and the serial of the network
        // service goes with the name of the record next to it.
        let shifted = posts_to(&[(10, "clock"), (11, "net"), (10, "clock"), (11, "net")]);
        let why = match_truth(&shifted, &told()).unwrap_err();
        assert!(why.contains("do not match what init told"), "{why}");
        // No serial told for the network service is no ground truth.
        assert!(match_truth(&right, &truth(&[])).is_err());
    }

    #[test]
    fn an_end_with_no_name_on_a_thread_of_a_long_lived_program_fails() {
        // Thread 5 calls: it is netd's by the serial init told (10); thread 30 is a child's.
        let request = |ends: &[(i64, Option<i64>, Option<&str>)]| {
            let attributes: Vec<Vec<otlp::Attribute<'_>>> = ends
                .iter()
                .map(|(thread, serial, name)| {
                    let mut a = vec![("stafeto.thread", otlp::Value::Int(*thread))];
                    a.extend(serial.map(|s| ("stafeto.process.serial", otlp::Value::Int(s))));
                    a.extend(name.map(|n| ("process.executable.name", otlp::Value::Text(n))));
                    a
                })
                .collect();
            let spans: Vec<_> = attributes
                .iter()
                .enumerate()
                .map(|(i, attributes)| otlp::Span {
                    trace_id: [1; 16],
                    span_id: (i as u64 + 1).to_be_bytes(),
                    parent: None,
                    name: "ipc.serve",
                    kind: otlp::Kind::Server,
                    start_unix_ns: NOW,
                    end_unix_ns: NOW + 100,
                    attributes,
                    status: otlp::Status::Unset,
                })
                .collect();
            let mut out = vec![0; 4096];
            let n = otlp::encode(&mut out, SERVICE, &[], "s", &spans).unwrap();
            out.truncate(n);
            vec![(200, out)]
        };
        let net = (5, Some(10), Some("net"));
        // Short processes with no name are no fault, however many they are.
        let gone = (30, None, None);
        assert_eq!(
            long_lived_named(&request(&[net, gone, gone, gone, net]), &told()),
            Ok(2)
        );
        // netd's thread read as free, or with a serial nobody named.
        for lost in [(5, None, None), (5, Some(99), None)] {
            let why = long_lived_named(&request(&[net, lost, gone]), &told()).unwrap_err();
            assert!(why.contains("thread 5") && why.contains("1 of 2"), "{why}");
        }
        assert!(long_lived_named(&request(&[gone]), &told()).is_err());
    }

    #[test]
    fn good_posts_pass() {
        assert_eq!(judge(&good(), NOW), Ok(3));
    }

    #[test]
    fn a_batch_that_is_not_sent_again_fails() {
        let mut posts = good();
        posts[2].1 = body(SERVICE, 2, false);
        assert!(judge(&posts, NOW).unwrap_err().contains("byte for byte"));
        let dropped = vec![
            (503, body(SERVICE, 1, false)),
            (200, body(SERVICE, 1, false)),
        ];
        assert!(judge(&dropped, NOW).unwrap_err().contains("did not try"));
    }

    #[test]
    fn a_forbidden_attribute_a_wrong_service_and_a_broken_parent_fail() {
        let mut posts = good();
        posts[2].1 = body(SERVICE, 3, true);
        posts[0].1 = posts[2].1.clone();
        assert!(judge(&posts, NOW).unwrap_err().contains("not allowed"));
        let mut posts = good();
        posts[2].1 = body("other", 3, false);
        posts[0].1 = posts[2].1.clone();
        assert!(judge(&posts, NOW).unwrap_err().contains("service"));
        // One parent ID changed in a body that decodes: the serve finds no call.
        let mut posts = good();
        let bytes = &mut posts[2].1;
        let at = bytes
            .windows(8)
            .position(|w| w == 1u64.to_be_bytes())
            .unwrap();
        let parent = bytes
            .windows(8)
            .enumerate()
            .skip(at + 8)
            .find(|(_, w)| *w == 1u64.to_be_bytes())
            .unwrap()
            .0;
        bytes[parent + 7] ^= 0x40;
        posts[0].1 = posts[2].1.clone();
        assert!(judge(&posts, NOW).unwrap_err().contains("parent"));
    }

    #[test]
    fn a_time_far_from_the_hosts_fails() {
        assert!(judge(&good(), NOW + 3 * 86_400_000_000_000).is_err());
    }

    #[test]
    fn the_books_of_the_reader() {
        let line = "traced: produced 90000 read 87000 lost 2500 unsampled 0".to_owned();
        let lines = ["x".to_owned(), line];
        assert_eq!(counters(&lines), Some((90000, 87000, 2500)));
        assert_eq!(
            skipped(&["traced: produced 1 read 1 lost 0 skipped 7 spans 3".to_owned()]),
            Some(7)
        );
        assert!(conserved(90000, 87000, 2500).is_ok());
        assert!(conserved(90000, 45000, 0).is_err());
        assert!(conserved(1000, 600, 0).is_ok());
        assert!(conserved(100_000, 100_000, 50_000).is_err());
    }
}
