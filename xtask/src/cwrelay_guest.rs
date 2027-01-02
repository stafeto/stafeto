// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The guest test of the CloudWatch reporter (`cargo xtask net-cwrelay`, #1012): the image of
//! the shell with the network service and the launcher that runs `/etc/rc` (as on EC2), init's
//! table with the records `cwrelay` and `relay-probe` (the stand-in for `traced`), and on the
//! host `tools/cwrelay_fake.py`: a fake of the instance metadata service on 169.254.169.254:80
//! and a fake of the three CloudWatch endpoints with a certificate the probe CA signed, which
//! the guest reaches through QEMU's `guestfwd`. The program is built with the feature
//! `test-routes`, which sends its HTTPS requests to the fake's address and nowhere else; the
//! requests keep the URL, the host name and the certificate check of a real instance, and the
//! signature of each is checked against the secret of the fake. No AWS call is made.
//!
//! Two boots:
//!
//! 1. Off by default. The instance has no user data: `cwrelay` asks for the token and for the
//!    user data, says `no opt-in block, off` and ends; the fake of the endpoints sees nothing, the
//!    metadata fake saw those two requests only, and the stand-in's call finds the channel closed.
//! 2. On with the block. The user data has `#stafeto-cloudwatch` with logs, metrics and spans:
//!    the console lines of the program arrive as log events (a stream made, then events), its
//!    counters as metrics, and the batch of the stand-in as spans, each signed and checked; the
//!    batch past the buffer, the empty batch and the short message are refused; neither the
//!    secret, the key id nor the token of the role nor the token of the metadata service is in
//!    the console, in the arguments of any process, in a file of the guest, or in what the
//!    fake received as log text. A control that plants one of them in a file shows the search
//!    finds it. Then the fake closes every connection (a dead endpoint): the circuit opens, the
//!    stand-in's batches come back as retries, the program's memory stays where it was; the
//!    fake answers again and the data goes on. Before the outage the figures of the system are
//!    checked (`cwrelay_guest/metrics.rs`), and at the end no request may have been taken in part.

mod load;
mod metrics;

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::net_wget::{capture, capture_line};
use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, Variant, build,
    build_boot_image, busybox_build, nano_build, net, probe_kernel, qemu, relibc, symbolize,
};

/// The image of the probe.
pub const IMAGE: &str = "boot-cwrelay.img";
/// The image whose init refuses to start `cwrelay` (the buffer is mapped for writing, feature
/// `break-relay-write`): the program fails early and never takes the channel.
pub const EARLY_IMAGE: &str = "boot-cwrelay-early.img";

/// Where the metadata service is, and the address the three endpoints are reached at.
const IMDS: &str = "169.254.169.254";
const ENDPOINTS: &str = "169.254.169.250";

/// `/etc/cwrelay-test` of the image: the route of curl's connect-to and the file of the trusted
/// certificates (the root certificates with the probe CA).
pub const ROUTES: &[u8] = b"::169.254.169.250:443\n/etc/ssl/certs/ca-certificates.crt\n";

/// The values the fake gives the program; none may appear where the program must not put them
/// (services/cwrelay/test.py).
const SECRETS: [&str; 4] = [
    "test-only-signer-value",
    "TESTONLYIDENTIFIER",
    "test-only-session-value",
    "local-metadata-value",
];

/// The command that plants a secret in a file, and the marker `capture` types it with.
const PLANT: (&str, &str) = ("echo test-only-signer-value > /tmp/planted", "p2");

/// The command that searches the files of the guest for `secret`.
fn search(secret: &str) -> String {
    format!("grep -rl {secret} /etc /tmp /home /var /run /root /usr 2>/dev/null")
}

/// The marker of the searches for the other secrets.
const SEARCH_MARKER: &str = "p5";

/// The lines the probe types that hold a secret of the fake.
fn typed_with_secrets() -> Vec<String> {
    std::iter::once(capture_line(PLANT.0, PLANT.1))
        .chain(
            SECRETS[1..]
                .iter()
                .map(|s| capture_line(&search(s), SEARCH_MARKER)),
        )
        .collect()
}

/// The user data of the instance of the second boot: a script with the block in the middle.
const USER_DATA_ON: &str = "#!/bin/sh\necho hello\n#stafeto-cloudwatch\nlogs /stafeto/test\nmetrics 10\nspans /stafeto/spans\n#end\necho after\n";

const BOOT_WITHIN: Duration = Duration::from_secs(240);
const STEP_WITHIN: Duration = Duration::from_secs(150);

/// The programs of the image: those of the shell with the network service with init's table
/// `table-net-relay` and the launcher that runs `/etc/rc`, the reporter built with the routes
/// of the test, and the stand-in.
/// The images of the probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The console feed on, the stand-in for `traced`.
    Mirror,
    /// The console feed off: the program reads no page.
    Plain,
    /// The console feed off and init refuses to start the program.
    Early,
    /// The console feed on, the kernel with its time stamps and the real `traced`.
    Traced,
    /// The mirror of 64 records (a deliberate break of the check of the boot lines).
    BreakRing,
    /// The reader that starts after the user data (a deliberate break of the slow start).
    BreakPoll,
    /// Counters that go up as their gain since the report before (a deliberate break of the
    /// metrics).
    BreakDelta,
    /// Memory usage goes as a sum that is not monotonic (a deliberate break of the check of the
    /// requests taken in part).
    BreakSum,
    /// `cwrelay` at level 1 with no share of a busy CPU (a deliberate break of the load check).
    BreakFloor,
    /// `cwrelay` at level 32 with no budget and a loop that no longer waits (a deliberate break
    /// of the check of its share).
    BreakHog,
    /// The first connection with a limit that no first handshake fits (the break of
    /// `net-cwrelay first`).
    BreakFirst,
    /// The console feed on, and the driver ends with a fault when a client writes the marker
    /// `crash-uart-2` (feature `restart-probe`): init starts it again.
    Restart,
    /// `Restart` with init counting no restart on its status page (a deliberate break of the
    /// check of that page).
    BreakSilent,
    /// The console feed on, the data volume on a Virtio disk and its file service.
    Data,
    /// The console feed on and a SCHED_FIFO program that takes the CPU a minute after the boot.
    Fifo,
}

impl Kind {
    pub const fn image(self) -> &'static str {
        match self {
            Kind::Mirror => IMAGE,
            Kind::Plain => "boot-cwrelay-plain.img",
            Kind::Early => EARLY_IMAGE,
            Kind::Traced => "boot-cwrelay-traced.img",
            Kind::BreakRing => "boot-cwrelay-ring.img",
            Kind::BreakPoll => "boot-cwrelay-poll.img",
            Kind::BreakDelta => "boot-cwrelay-delta.img",
            Kind::BreakSum => "boot-cwrelay-sum.img",
            Kind::Restart => "boot-cwrelay-restart.img",
            Kind::BreakSilent => "boot-cwrelay-silent.img",
            Kind::Data => "boot-cwrelay-data.img",
            Kind::BreakFloor => "boot-cwrelay-floor.img",
            Kind::BreakHog => "boot-cwrelay-hog.img",
            Kind::BreakFirst => "boot-cwrelay-limit.img",
            Kind::Fifo => "boot-cwrelay-fifo.img",
        }
    }
}

pub fn programs(kind: Kind) -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<[Vec<ImageProgram>; 15]> = std::sync::OnceLock::new();
    let lists = LIST.get_or_init(|| {
        [
            Kind::Mirror,
            Kind::Plain,
            Kind::Early,
            Kind::Traced,
            Kind::BreakRing,
            Kind::BreakPoll,
            Kind::BreakDelta,
            Kind::BreakSum,
            Kind::BreakFloor,
            Kind::BreakHog,
            Kind::BreakFirst,
            Kind::Restart,
            Kind::BreakSilent,
            Kind::Data,
            Kind::Fifo,
        ]
        .map(|kind| {
            let mut programs = if kind == Kind::Traced {
                crate::otel_live::programs(crate::otel_live::Fault::None).to_vec()
            } else {
                net::programs().to_vec()
            };
            programs[0].3 = match kind {
                Kind::Mirror
                | Kind::BreakPoll
                | Kind::Restart
                | Kind::BreakDelta
                | Kind::BreakSum
                | Kind::BreakFirst => &["table-net-relay", "net-rc"],
                Kind::BreakRing => &["table-net-relay", "net-rc", "break-small-ring"],
                Kind::Plain => &["table-net-relay", "net-rc"],
                Kind::Early => &["table-net-relay", "net-rc", "break-relay-write"],
                Kind::Traced => &["live-ring", "table-net-relay-traced", "net-rc"],
                Kind::BreakSilent => &["table-net-relay", "net-rc", "break-restart-silent"],
                Kind::BreakFloor => &["table-net-relay", "net-rc", "break-cwrelay-floor"],
                Kind::BreakHog => &["table-net-relay", "net-rc", "break-cwrelay-hog"],
                Kind::Data => &["table-net-relay-data", "net-rc"],
                Kind::Fifo => &["table-net-relay", "net-rc", "probe-beat-spin"],
            };
            let relay: &'static [&'static str] = match kind {
                Kind::BreakRing => &["test-routes", "break-small-ring"],
                Kind::BreakPoll => &["test-routes", "break-poll-late"],
                Kind::BreakDelta => &["test-routes", "break-metrics-delta"],
                Kind::BreakSum => &["test-routes", "break-metrics-sum"],
                Kind::BreakHog => &["test-routes", "break-busy"],
                Kind::BreakFirst => &["test-routes", "break-first-limit"],
                _ => &["test-routes"],
            };
            programs.push(("cwrelay", "cwrelay", crate::CWRELAY_STACK_SIZE, relay));
            if kind != Kind::Traced {
                programs.push(("relay-probe", "relay-probe", 64 * 1024, &[]));
            }
            if kind == Kind::Fifo {
                programs.push(("console-flood", "console-flood", 16 * 1024, &[]));
            }
            if kind == Kind::Data {
                programs.push((
                    "virtio-blk",
                    "virtio-blk",
                    crate::blk_probe::BLK_STACK_SIZE,
                    &[],
                ));
                programs.push(("datafsd", "datafsd", DATAFS_STACK_SIZE, &[]));
            }
            if !matches!(kind, Kind::Plain | Kind::Early) {
                crate::console_feed(&mut programs);
            }
            if matches!(kind, Kind::Restart | Kind::BreakSilent) {
                for program in programs.iter_mut().filter(|p| p.0 == "uart") {
                    program.3 = &["mirror", "restart-probe"];
                }
            }
            if kind == Kind::BreakRing {
                for program in programs.iter_mut().filter(|p| p.0 == "uart") {
                    program.3 = &["mirror", "break-small-ring"];
                }
            }
            programs
        })
    });
    &lists[kind as usize]
}

// ---- the fakes on the host ------------------------------------------------------

/// The fakes of `tools/cwrelay_fake.py` and the directory of their settings and log.
struct Fake {
    dir: crate::row_lock::Owned,
    child: Child,
    imds_port: u16,
    tls_port: u16,
}

impl Fake {
    fn start(name: &str, user_data: Option<&[u8]>) -> Result<Fake, String> {
        let ca = crate::probe_ca::ensure(false)?;
        let dir = crate::row_lock::own(&format!("net-cwrelay-{name}"))?;
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if let Some(text) = user_data {
            std::fs::write(dir.join("user-data"), text).map_err(|e| format!("user-data: {e}"))?;
        }
        let mut child = Command::new("python3")
            .arg(crate::root().join("tools/cwrelay_fake.py"))
            .arg("serve")
            .arg(&dir)
            .arg(&ca)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("the fake: {e}"))?;
        let stdout = child.stdout.take().ok_or("the fake has no output")?;
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(stdout), &mut line)
            .map_err(|e| format!("the fake: {e}"))?;
        let ports: Vec<u16> = line
            .trim()
            .strip_prefix("listening ")
            .map(|p| p.split(' ').filter_map(|n| n.parse().ok()).collect())
            .unwrap_or_default();
        let [imds_port, tls_port] = ports[..] else {
            let _ = child.kill();
            return Err(format!("the fake said {line:?}"));
        };
        Ok(Fake {
            dir,
            child,
            imds_port,
            tls_port,
        })
    }

    fn set(&self, file: &str, text: &str) -> Result<(), String> {
        std::fs::write(self.dir.join(file), text).map_err(|e| format!("{file}: {e}"))
    }

    /// The lines of the fake's log so far.
    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The log events that went up, in the order they came, one text each.
    fn events(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("events"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Whether `text` is in the body of any request the endpoints got.
    fn bodies_hold(&self, text: &str) -> bool {
        let Ok(dir) = std::fs::read_dir(self.dir.join("bodies")) else {
            return false;
        };
        dir.flatten().any(|f| {
            std::fs::read(f.path())
                .map(|b| b.windows(text.len()).any(|w| w == text.as_bytes()))
                .unwrap_or(false)
        })
    }

    /// The lines that name `what` (and each of `also`).
    fn lines(&self, what: &str) -> Vec<String> {
        self.log()
            .into_iter()
            .filter(|l| l.contains(what))
            .collect()
    }

    /// Waits for a line of the log that `test` accepts.
    fn wait(
        &self,
        what: &str,
        within: Duration,
        test: impl Fn(&str) -> bool,
    ) -> Result<String, String> {
        let until = Instant::now() + within;
        loop {
            if let Some(line) = self.log().into_iter().find(|l| test(l)) {
                return Ok(line);
            }
            if Instant::now() > until {
                return Err(format!(
                    "no {what} in the log of the fake in {} s: {:?}",
                    within.as_secs(),
                    self.log()
                ));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// The `-netdev` text of the user network with the two fakes behind `guestfwd`.
    fn netdev(&self) -> Result<String, String> {
        let script = crate::root().join("tools/cwrelay_fake.py");
        let bridge = |port: u16| format!("python3 {} bridge {port}", script.display());
        let (a, b) = (bridge(self.imds_port), bridge(self.tls_port));
        // QEMU reads a comma in an option as the next option.
        if a.contains(',') || b.contains(',') {
            return Err(format!("a comma in the command of the fake: {a}"));
        }
        Ok(format!(
            "user,id=n0,net=169.254.169.0/24,guestfwd=tcp:{IMDS}:80-cmd:{a},guestfwd=tcp:{ENDPOINTS}:443-cmd:{b}"
        ))
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---- the guest ------------------------------------------------------------------

/// Boots the image with the fakes behind its network.
fn boot(
    machine: &'static qemu::Machine,
    kernel: &Path,
    image: &Path,
    fake: &Fake,
) -> Result<qemu::Run, String> {
    boot_with(machine, kernel, image, fake, &[])
}

/// `boot` with more words for QEMU.
fn boot_with(
    machine: &'static qemu::Machine,
    kernel: &Path,
    image: &Path,
    fake: &Fake,
    more: &[&str],
) -> Result<qemu::Run, String> {
    let mut cmd = qemu::command(machine, kernel, Some(image));
    cmd.args(qemu::HEADLESS);
    cmd.args(more);
    let mut net_args = qemu::net(&[]);
    if net_args.get(1).is_none_or(|n| !n.starts_with("user,id=n0")) {
        return Err(format!(
            "the user network of the probe changed: {net_args:?}"
        ));
    }
    net_args[1] = fake.netdev()?;
    cmd.args(net_args);
    qemu::Run::start(cmd, qemu::Input::Pipe)
}

/// The counters of the line `cwrelay: stat sent S refused R retries T dropped D circuits C rss K
/// kB cpu M ms`: sent, refused, circuits, rss.
fn stat(line: &str) -> Option<(u64, u64, u64, u64)> {
    let words: Vec<&str> = line
        .split("cwrelay: stat ")
        .nth(1)?
        .split_whitespace()
        .collect();
    let value = |name: &str| -> Option<u64> {
        let at = words.iter().position(|w| *w == name)?;
        words.get(at + 1)?.parse().ok()
    };
    Some((
        value("sent")?,
        value("refused")?,
        value("circuits")?,
        value("rss")?,
    ))
}

/// The numbers of the `relay-probe: tick N` lines among `events`, in order.
fn ticks_of(events: &[String]) -> Vec<u32> {
    events
        .iter()
        .filter_map(|e| e.strip_prefix("relay-probe: tick ")?.parse().ok())
        .collect()
}

/// The last line `cwrelay: console lost A malformed B refused C terminal D bytes` of the console:
/// the four numbers.
fn console_counts(lines: &[String]) -> Option<(u64, u64, u64, u64)> {
    lines.iter().rev().find_map(|l| {
        let w: Vec<&str> = l
            .split("cwrelay: console lost ")
            .nth(1)?
            .split_whitespace()
            .collect();
        Some((
            w.first()?.parse().ok()?,
            w.get(2)?.parse().ok()?,
            w.get(4)?.parse().ok()?,
            w.get(6)?.parse().ok()?,
        ))
    })
}

/// Waits until the last console line of the program satisfies `test`.
fn wait_console(
    run: &mut qemu::Run,
    what: &str,
    within: Duration,
    test: impl Fn(&(u64, u64, u64, u64)) -> bool,
) -> Result<(u64, u64, u64, u64), String> {
    let until = Instant::now() + within;
    loop {
        if let Some(c) = console_counts(run.lines()).filter(|c| test(c)) {
            return Ok(c);
        }
        if Instant::now() > until {
            return Err(format!("{what}: {:?}", console_counts(run.lines())));
        }
        let _ = run.expect_line("a new line", |_| false, Duration::from_millis(500));
    }
}

/// The stat lines of the console so far.
fn stats(run: &qemu::Run) -> Vec<(u64, u64, u64, u64)> {
    run.lines().iter().filter_map(|l| stat(l)).collect()
}

/// Waits until `test` accepts the stat lines of the console.
fn wait_stats(
    run: &mut qemu::Run,
    what: &str,
    within: Duration,
    test: impl Fn(&[(u64, u64, u64, u64)]) -> bool,
) -> Result<Vec<(u64, u64, u64, u64)>, String> {
    let until = Instant::now() + within;
    let mut seen = run.lines().len();
    loop {
        let all = stats(run);
        if test(&all) {
            return Ok(all);
        }
        if Instant::now() > until {
            return Err(format!("{what}: the stat lines are {all:?}"));
        }
        // Wait for a new line of the console.
        let _ = run.expect_line("a new line", |_| false, Duration::from_millis(500));
        seen = seen.max(run.lines().len());
    }
}

pub fn probe(machine: &'static qemu::Machine) -> Result<(), String> {
    run(machine, None)
}

/// The boots of the probe, dealt into the jobs of `ci`: every boot is in one part.
pub const PARTS: [&[&str]; 7] = [
    &["off", "binary", "early", "plain"],
    &["on"],
    &["slow", "ring", "poll"],
    &["restart", "load"],
    &["boot-log-break", "traced", "delta", "sum"],
    &["first"],
    &["metrics"],
];

/// The boots `boots` of the probe, a job of `ci`.
pub fn part(machine: &'static qemu::Machine, boots: &'static [&'static str]) -> Result<(), String> {
    run(machine, Some(boots))
}

fn run(
    machine: &'static qemu::Machine,
    part: Option<&'static [&'static str]>,
) -> Result<(), String> {
    if machine.is_hvf() {
        crate::hvf_host().map_err(|why| format!("hvf needs macOS on Apple Silicon: {why}"))?;
    }
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    relibc()?;
    crate::probe_ca::ensure(false)?;
    let kernel = probe_kernel(programs(Kind::Mirror))?;
    let started = Instant::now();
    // STAFETO_CWRELAY_ONLY=off|binary|early|plain|slow|ring|poll|delta|sum|restart|load|first|boot-log-break|on|metrics|traced (a comma list) runs one boot, for work on it.
    let only = std::env::var("STAFETO_CWRELAY_ONLY").ok();
    let wanted = |name: &str| {
        part.is_none_or(|p| p.contains(&name))
            && only
                .as_deref()
                .is_none_or(|o| o.split(',').any(|x| x == name))
    };
    let (k, e) = (&kernel.image, &kernel.elf);
    // Each boot builds the image it starts, so that a part of the probe (`PARTS`) builds only
    // its own; Cargo builds an image that another boot of the run already asked for at once.
    let of = |kind: Kind| build_boot_image(kind.image(), programs(kind), BOOT_PROFILE);
    let mirror = || build_boot_image(IMAGE, programs(Kind::Mirror), BOOT_PROFILE);
    if wanted("off") {
        off(machine, k, e, &mirror()?)?;
    }
    if wanted("binary") {
        binary(machine, k, e, &mirror()?)?;
    }
    if wanted("early") {
        early_failure(machine, k, e, &of(Kind::Early)?)?;
    }
    if wanted("plain") {
        plain_feed(machine, k, e, &of(Kind::Plain)?)?;
    }
    if wanted("on") {
        on(machine, k, e, &mirror()?)?;
    }
    if wanted("metrics") {
        system_figures(machine, k, e, &of(Kind::Data)?)?;
    }
    if wanted("slow") {
        slow_start(machine, k, e, &mirror()?, "slow")?;
    }
    if wanted("ring") {
        slow_start(machine, k, e, &of(Kind::BreakRing)?, "ring")?;
    }
    if wanted("poll") {
        slow_start(machine, k, e, &of(Kind::BreakPoll)?, "poll")?;
    }
    if wanted("delta") {
        metrics::delta_break(machine, k, e, &of(Kind::BreakDelta)?)?;
    }
    if wanted("sum") {
        metrics::sum_break(machine, k, e, &of(Kind::BreakSum)?)?;
    }
    if wanted("restart") {
        driver_restart(machine, k, e, &of(Kind::Restart)?, false)?;
        driver_restart(machine, k, e, &of(Kind::BreakSilent)?, true)?;
    }
    if wanted("load") {
        load::share(machine, k, e, &mirror()?)?;
        load::floor_break(machine, k, e, &of(Kind::BreakFloor)?)?;
        load::hog_break(machine, k, e, &of(Kind::BreakHog)?)?;
        load::beside_fifo(machine, k, e, &of(Kind::Fifo)?)?;
    }
    if wanted("first") {
        load::first_connection(machine, k, e, &mirror()?)?;
        load::first_connection_floor_break(machine, k, e, &of(Kind::BreakFloor)?)?;
        load::first_connection_limit_break(machine, k, e, &of(Kind::BreakFirst)?)?;
    }
    if wanted("boot-log-break") {
        boot_log_break(machine, &mirror()?)?;
    }
    if wanted("traced") {
        let stamps = build(Variant::Stamps)?;
        traced_run(machine, &stamps.image, &stamps.elf, &of(Kind::Traced)?)?;
    }
    println!(
        "net-cwrelay passed in {:.0} s on {}",
        started.elapsed().as_secs_f64(),
        machine.name
    );
    Ok(())
}

fn faulted(run_lines: &[String]) -> bool {
    run_lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
            || line.contains("init: net ended: fault")
            || line.contains("init: cwrelay ended: fault")
            || line.contains("ash-launch: cannot start")
    })
}

/// Stops the run, shows the end of the console when `result` failed, and checks the whole
/// console for a fault and for the secrets of the fake.
fn finish(
    run: qemu::Run,
    elf: &Path,
    fake: &Fake,
    result: Result<(), String>,
    name: &str,
) -> Result<(), String> {
    let output = run.stop();
    symbolize::backtrace(&output.lines, elf);
    // The whole console of every boot is kept, for the measurements and for a failure.
    let whole = crate::target_dir().join(format!("net-cwrelay-{name}.console"));
    let _ = std::fs::write(&whole, output.lines.join("\n"));
    if result.is_err() {
        println!(
            "net-cwrelay {name}: the whole console is in {}",
            whole.display()
        );
        let from = output.lines.len().saturating_sub(60);
        println!("net-cwrelay {name}: the last lines of the console:");
        for line in &output.lines[from..] {
            println!("  {line}");
        }
        println!("net-cwrelay {name}: the log of the fake: {:?}", fake.log());
    }
    result?;
    if faulted(&output.lines) {
        return Err(format!("{name}: the image faulted"));
    }
    if let Some(line) = leaked(&output.lines) {
        return Err(format!("{name}: a secret reached the console: {line:?}"));
    }
    Ok(())
}

/// The first line of the console that holds a secret of the fake outside the echo of a command
/// the probe typed (`typed_with_secrets`). The echo is compared byte for byte with those
/// commands, because another program can cut it at any place and the shell wraps a long one:
/// - its head stands behind a prompt, as far as it agrees with a command;
/// - after a head that stopped short, the rest of that command can end a later line, or the
///   same one behind the other program's text.
///
/// A secret is excused only when the whole of it lies in such a piece.
fn leaked(lines: &[String]) -> Option<&String> {
    let typed = typed_with_secrets();
    // For each command, the longest head that stopped short of its end.
    let mut cut: Vec<Option<usize>> = vec![None; typed.len()];
    lines.iter().find(|line| {
        let text = line.as_bytes();
        let mut echo: Vec<(usize, usize)> = Vec::new();
        for (at, prompt) in line.match_indices("# ") {
            let start = at + prompt.len();
            for (typed_line, cut) in typed.iter().zip(&mut cut) {
                let head = text[start..]
                    .iter()
                    .zip(typed_line.as_bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                echo.push((start, start + head));
                if head < typed_line.len() {
                    *cut = Some(cut.map_or(head, |c| c.max(head)));
                }
            }
        }
        for (typed_line, cut) in typed.iter().zip(&cut) {
            let tail = text
                .iter()
                .rev()
                .zip(typed_line.as_bytes().iter().rev())
                .take_while(|(a, b)| a == b)
                .count();
            if cut.is_some_and(|head| tail >= typed_line.len() - head) {
                echo.push((text.len() - tail, text.len()));
            }
        }
        SECRETS.iter().any(|secret| {
            line.match_indices(secret).any(|(at, _)| {
                !echo
                    .iter()
                    .any(|&(from, to)| from <= at && at + secret.len() <= to)
            })
        })
    })
}

/// Boot 1: no user data, nothing leaves the guest.
fn off(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("off", None)?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_seen("cwrelay: no opt-in block, off", BOOT_WITHIN)?;
        println!("net-cwrelay: off without user data: the program says so ok");
        run.expect_seen("relay-probe: the channel is closed", STEP_WITHIN)?;
        println!("net-cwrelay: the channel of the stand-in is closed once the program ended ok");
        // A few seconds more: nothing may follow.
        std::thread::sleep(Duration::from_secs(8));
        // The boot script asks for the key and the page (a token with a life of 300 s); the
        // program asks for a token with a life of 21 600 s and for the user data, and for nothing
        // else.
        let imds: Vec<String> = fake.lines("imds");
        let tokens = imds.iter().filter(|l| l.contains("ttl=21600")).count();
        let user_data: Vec<&String> = imds.iter().filter(|l| l.contains("user-data")).collect();
        let credentials = imds
            .iter()
            .filter(|l| l.contains("placement") || l.contains("instance-id") || l.contains("iam"))
            .count();
        if tokens != 1
            || user_data.len() != 1
            || user_data[0] != "imds GET /latest/user-data -> 404"
            || credentials != 0
        {
            return Err(format!("the metadata requests of the program: {imds:?}"));
        }
        if fake.log().iter().any(|l| l.starts_with("tls")) {
            return Err(format!("a request reached an endpoint: {:?}", fake.log()));
        }
        if run.lines().iter().any(|l| l.contains("cwrelay: on")) {
            return Err("the program says it is on".into());
        }
        println!("net-cwrelay: one token request, one request for the user data, nothing else ok");
        Ok(())
    })();
    finish(run, elf, &fake, result, "off")
}

/// Boot 2: user data that exists and has no block, a gzip body with zero bytes (as cloud-init
/// sends): a definite answer at once, one request for it and none again, nothing else leaves.
fn binary(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start(
        "binary",
        Some(b"\x1f\x8b\x08\x00binary user data\x00\x01\x02"),
    )?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        // The 120 s the program waits for a metadata service that does not answer are far past.
        run.expect_seen("cwrelay: no opt-in block, off", Duration::from_secs(60))?;
        std::thread::sleep(Duration::from_secs(6));
        let asked = fake.lines("GET /latest/user-data").len();
        if asked != 1
            || fake
                .log()
                .iter()
                .any(|l| l.starts_with("tls") || l.contains("iam"))
        {
            return Err(format!("user data with a zero byte: {:?}", fake.log()));
        }
        println!(
            "net-cwrelay: user data with zero bytes and no block: off at once, asked for once ok"
        );
        Ok(())
    })();
    finish(run, elf, &fake, result, "binary")
}

/// Boot 3: init cannot start `cwrelay` (the buffer is writable): the channel closes at once, the
/// stand-in finds it closed and the system goes on.
fn early_failure(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("early", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_seen(
            "init: the buffer of cwrelay is writable; the program does not start",
            BOOT_WITHIN,
        )?;
        run.expect_seen("relay-probe: the channel is closed", STEP_WITHIN)?;
        if run.lines().iter().any(|l| l.contains("cwrelay: starting")) {
            return Err("the program started".into());
        }
        run.expect_seen(
            "fast: no nginx-fast in this image, 8080 stays off",
            STEP_WITHIN,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        let ok = capture(&mut run, "echo alive-$S", "e1", DIALOG_STEP)?;
        if ok != ["alive-ok"] {
            return Err(format!("the shell after the failure: {ok:?}"));
        }
        if !fake.log().iter().all(|l| !l.starts_with("tls")) {
            return Err("a request reached an endpoint".into());
        }
        println!(
            "net-cwrelay: the program fails to start: the channel closes, the stand-in goes on, the shell answers ok"
        );
        Ok(())
    })();
    finish(run, elf, &fake, result, "early")
}

/// The lines of a boot in the stream (#1153): what the log stream holds, against what the console
/// printed.
///
/// * It begins with the first line of the kernel and holds, in order and whole, every line the
///   console printed before the first line of the driver (`uart: ...`): the 27 lines of QEMU, about
///   44 on EC2, the long line of init among them. The kernel keeps them in its boot log and the
///   driver gives them to the mirror at its start, once.
/// * No line is there more often than the console printed it, and the numbered lines of the
///   stand-in (ticks, fills) are strictly increasing.
/// * The reader counted no line lost.
fn boot_stream(events: &[String], console: &[String]) -> Result<(), String> {
    let first_driver = console
        .iter()
        .position(|l| l.starts_with("uart: "))
        .ok_or("no line of the driver on the console")?;
    let kernel: Vec<&str> = console[..first_driver].iter().map(|l| l.trim()).collect();
    if kernel.is_empty() {
        return Err("the console has no line of the kernel before the driver's".into());
    }
    for (i, want) in kernel.iter().enumerate() {
        match events.get(i) {
            Some(got) if got.trim() == *want => {}
            got => {
                return Err(format!(
                    "line {} of the stream is {got:?}; the line of the kernel on the console is {want:?} (the stream must begin with the {} lines the kernel printed)",
                    i + 1,
                    kernel.len()
                ));
            }
        }
    }
    // A line that came more than once must have been printed as often (a line the console shows
    // with a prompt in front of it still counts).
    let mut sent = std::collections::HashMap::<&str, usize>::new();
    for e in events {
        *sent.entry(e.trim()).or_default() += 1;
    }
    for (line, n) in sent.iter().filter(|(_, n)| **n > 1) {
        let printed = console.iter().filter(|l| l.contains(*line)).count();
        if *n > printed {
            return Err(format!(
                "a line is in the stream {n} times and the console printed it {printed} times: {line:?}"
            ));
        }
    }
    for prefix in ["relay-probe: tick ", "relay-probe: fill "] {
        let numbers: Vec<u32> = events
            .iter()
            .filter_map(|e| e.strip_prefix(prefix)?.trim().parse().ok())
            .collect();
        if numbers.windows(2).any(|w| w[1] <= w[0]) {
            return Err(format!(
                "the lines {prefix:?} are twice or out of order: {numbers:?}"
            ));
        }
    }
    let lost = console
        .iter()
        .filter_map(|l| console_counts(std::slice::from_ref(l)))
        .map(|c| c.0)
        .max();
    if lost != Some(0) {
        return Err(format!("the reader counted lines lost: {lost:?}"));
    }
    Ok(())
}

/// Waits for line `what` among the events and returns the check of the stream.
fn stream_after(
    fake: &Fake,
    run: &mut qemu::Run,
    what: &str,
    within: Duration,
) -> Result<(), String> {
    let until = Instant::now() + within;
    // The console is read as it is waited on: the lines are pumped in by `expect_line`.
    while !fake.events().iter().any(|e| e.trim() == what) {
        if Instant::now() > until {
            return Err(format!("{what:?} did not arrive"));
        }
        let _ = run.expect_line("a new line", |_| false, Duration::from_millis(500));
    }
    let _ = run.expect_line("a new line", |_| false, Duration::from_secs(2));
    boot_stream(&fake.events(), run.lines())
}

/// A slow start of the network: the metadata service is silent until the stand-in has printed its lines, so the program reads
/// the console for a long time before it knows it is on, and the stand-in prints 300 numbered
/// lines meanwhile (more than the mirror holds). With `broken` the reader starts only once the
/// user data has come, and the check must say that lines were lost; so it must when the mirror
/// has the 64 records of its first version (`name` "ring"), since the stand-in prints 300 lines
/// in twelve groups.
fn slow_start(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
    name: &str,
) -> Result<(), String> {
    let broken = name != "slow";
    let fake = Fake::start(name, Some(USER_DATA_ON.as_bytes()))?;
    fake.set("imds-hold", "1")?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        // The metadata service is silent until the stand-in has printed its 300 lines: the
        // program (which waits 120 s from its start) has read the console all that time and
        // knows nothing of its user data.
        run.expect_line(
            "the last fill line",
            |l| l.contains("relay-probe: fill 300"),
            BOOT_WITHIN,
        )?;
        std::fs::remove_file(fake.dir.join("imds-hold")).map_err(|e| e.to_string())?;
        run.expect_seen(
            "cwrelay: on, logs yes, metrics every 10 s, spans yes",
            BOOT_WITHIN,
        )?;
        let checked = stream_after(
            &fake,
            &mut run,
            "relay-probe: fill 300",
            Duration::from_secs(240),
        )
        .and_then(|()| {
            let fills = fake
                .events()
                .iter()
                .filter_map(|e| {
                    e.strip_prefix("relay-probe: fill ")?
                        .trim()
                        .parse::<u32>()
                        .ok()
                })
                .collect::<Vec<_>>();
            if fills == (1..=300).collect::<Vec<_>>() {
                Ok(())
            } else {
                Err(format!(
                    "the 300 lines of the stand-in are not whole in the stream: {} of them",
                    fills.len()
                ))
            }
        });
        match (broken, checked) {
            (false, Ok(())) => {
                println!(
                    "net-cwrelay: a slow start of the network loses none of 300 lines, none twice ok"
                );
                Ok(())
            }
            (false, Err(why)) => Err(format!("the slow start lost lines: {why}")),
            (true, Err(why)) => {
                println!("net-cwrelay: the break {name} is caught: {why}");
                Ok(())
            }
            (true, Ok(())) => Err(format!(
                "the check of the slow start passed in the break {name}"
            )),
        }
    })();
    finish(run, elf, &fake, result, name)
}

/// The driver restarts (init starts it again after a fault): the stream says once that the
/// console output was interrupted, and the lines of the boot are not given a second time.
fn driver_restart(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
    silent: bool,
) -> Result<(), String> {
    let fake = Fake::start("restart", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_seen(
            "cwrelay: on, logs yes, metrics every 10 s, spans yes",
            BOOT_WITHIN,
        )?;
        stream_after(&fake, &mut run, "relay-probe: tick 3", STEP_WITHIN)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo crash-uart-$((1+1))")?;
        let until = Instant::now() + STEP_WITHIN;
        while !fake
            .events()
            .iter()
            .any(|e| e.contains("console output interrupted"))
        {
            if Instant::now() > until {
                return Err("the stream never said that the console output was interrupted".into());
            }
            let _ = run.expect_line("a new line", |_| false, Duration::from_millis(500));
        }
        let drivers = |lines: &[String]| {
            lines
                .iter()
                .filter(|l| l.starts_with("uart: pl011"))
                .count()
        };
        if drivers(run.lines()) != 2 {
            return Err(format!(
                "the driver started {} times, 2 expected",
                drivers(run.lines())
            ));
        }
        // Later lines of the stand-in arrive after the restart: the feed goes on.
        let ticks = ticks_of(&fake.events());
        let last = ticks.last().copied().unwrap_or(0);
        let want = format!("relay-probe: tick {}", last + 2);
        stream_after(&fake, &mut run, &want, STEP_WITHIN)?;
        let events = fake.events();
        let count = |f: &dyn Fn(&str) -> bool| events.iter().filter(|e| f(e)).count();
        let interrupted = count(&|e| e.contains("console output interrupted"));
        let banners = count(&|e| e.starts_with("stafeto ") && e.contains(" booting"));
        let boot_lines = count(&|e| e.starts_with("uart: boot log "));
        if interrupted != 1 || banners != 1 || boot_lines != 1 {
            return Err(format!(
                "after the restart the stream holds {interrupted} interruptions, {banners} banners and {boot_lines} lines of the boot log, 1 of each expected"
            ));
        }
        match (metrics::restarted(&fake, &mut run), silent) {
            (Ok(()), false) => {
                println!(
                    "net-cwrelay: init's page counts one restart of the driver and no other ok"
                )
            }
            (Err(why), true) if why.contains("uart restarted 0 times") => {
                println!("net-cwrelay: the break break-restart-silent is caught: {why}");
                return Ok(());
            }
            (Ok(()), true) => {
                return Err(
                    "the page counted the restart in the break break-restart-silent".into(),
                );
            }
            (Err(why), _) => return Err(why),
        }
        println!(
            "net-cwrelay: a restart of the driver is told once, and the lines of the boot do not come again ok"
        );
        Ok(())
    })();
    finish_restart(run, elf, &fake, result)
}

/// `finish` for the restart: the console holds the driver's fault by design.
fn finish_restart(
    run: qemu::Run,
    elf: &Path,
    fake: &Fake,
    result: Result<(), String>,
) -> Result<(), String> {
    let output = run.stop();
    symbolize::backtrace(&output.lines, elf);
    let whole = crate::target_dir().join("net-cwrelay-restart.console");
    let _ = std::fs::write(&whole, output.lines.join("\n"));
    if result.is_err() {
        println!(
            "net-cwrelay restart: the whole console is in {}",
            whole.display()
        );
        println!("net-cwrelay restart: the log of the fake: {:?}", fake.log());
    }
    result?;
    if output.lines.iter().any(|l| l.contains("KERNEL PANIC")) {
        return Err("restart: the kernel panicked".into());
    }
    if let Some(line) = leaked(&output.lines) {
        return Err(format!("restart: a secret reached the console: {line:?}"));
    }
    Ok(())
}

/// The break of the boot log: the kernel drops the fourth write to its boot log
/// (kernel feature `break-boot-log`), so that a line of the kernel is missing from the
/// stream. The full check of the boot lines must refuse the stream.
fn boot_log_break(machine: &'static qemu::Machine, image: &Path) -> Result<(), String> {
    let broken = build(Variant::BootLogBreak)?;
    let fake = Fake::start("boot-log-break", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, &broken.image, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_seen(
            "cwrelay: on, logs yes, metrics every 10 s, spans yes",
            BOOT_WITHIN,
        )?;
        match stream_after(&fake, &mut run, "relay-probe: tick 3", STEP_WITHIN) {
            Err(why) if why.contains("kernel") => {
                println!("net-cwrelay: the break boot-log-break is caught: {why}");
                Ok(())
            }
            Err(why) => Err(format!(
                "the break boot-log-break failed the stream for another reason: {why}"
            )),
            Ok(()) => Err("the check of the boot lines passed in the break boot-log-break".into()),
        }
    })();
    finish(run, &broken.elf, &fake, result, "boot-log-break")
}

/// The image with the console feed off: the program reads no page. The logs hold its own lines and
/// no line of the stand-in or of the shell, and the counts of the feed are zero.
fn plain_feed(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("plain", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_seen(
            "cwrelay: on, logs yes, metrics every 10 s, spans yes",
            BOOT_WITHIN,
        )?;
        run.expect_seen("relay-probe: batch 1: sent", STEP_WITHIN)?;
        run.expect_seen("relay-probe: tick 3", STEP_WITHIN)?;
        let until = Instant::now() + STEP_WITHIN;
        while !fake
            .events()
            .iter()
            .any(|e| e.starts_with("cwrelay: console lost"))
        {
            if Instant::now() > until {
                return Err(format!(
                    "no line of the program in the logs: {:?}",
                    fake.events()
                ));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let events = fake.events();
        if let Some(e) = events.iter().find(|e| !e.starts_with("cwrelay: ")) {
            return Err(format!("a line that is not the program's went up: {e:?}"));
        }
        if console_counts(run.lines()) != Some((0, 0, 0, 0)) {
            return Err(format!(
                "the counts of the feed: {:?}",
                console_counts(run.lines())
            ));
        }
        println!(
            "net-cwrelay: with the feature off nothing is read: only the program's own lines go up ok"
        );
        Ok(())
    })();
    finish(run, elf, &fake, result, "plain")
}

/// The real `traced` on the kernel with its time stamps hands batches through the channel: the
/// file says `relay on`, the batch arrives signed in the group of the block with the service
/// name of the file, and the channel stays open.
fn traced_run(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("traced", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_seen(
            "cwrelay: on, logs yes, metrics every 10 s, spans yes",
            BOOT_WITHIN,
        )?;
        run.expect_seen(
            "fast: no nginx-fast in this image, 8080 stays off",
            STEP_WITHIN,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        capture(
            &mut run,
            "printf 'relay on\\nservice cwrelay-t\\nsample 1\\n' > /etc/otel.conf",
            "t1",
            DIALOG_STEP,
        )?;
        run.expect_seen(
            "traced: handing batches to cwrelay as cwrelay-t, one call in 1",
            STEP_WITHIN,
        )?;
        // Some IPC for the spans to be made of; the console is busy with the lines of the
        // kernel's counters in this image, so the commands are sent and not waited for.
        for _ in 0..4 {
            run.send("ls -l /bin > /dev/null")?;
            std::thread::sleep(Duration::from_secs(2));
        }
        let spans = fake.wait("spans of traced", Duration::from_secs(240), |l| {
            l.contains("tls service=xray")
        })?;
        if !spans.contains("sig=ok")
            || !spans.contains("body=traced")
            || !spans.contains("group=/stafeto/spans")
            || !spans.ends_with("-> 200")
        {
            return Err(format!("the request of spans of traced: {spans}"));
        }
        if run
            .lines()
            .iter()
            .any(|l| l.contains("the channel to cwrelay is closed"))
        {
            return Err("the channel closed".into());
        }
        println!(
            "net-cwrelay: the real traced hands a batch through the channel: it arrives signed with its service name ok"
        );
        Ok(())
    })();
    finish(run, elf, &fake, result, "traced")
}

/// The size of the disk of the data volume in the boot of the figures.
const DATA_DISK_BYTES: u64 = 64 << 20;
const DATAFS_STACK_SIZE: u32 = 32 * 1024;

/// The figures of the system in the metrics: a boot of its own, so that no one boot of a run
/// holds all the waits for reports.
fn system_figures(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let at = |what: &str| println!("net-cwrelay: {what} ok");
    let fake = Fake::start("metrics", Some(USER_DATA_ON.as_bytes()))?;
    // A disk of zeros: the service writes its table and formats the volume.
    let disk = fake.dir.join("data.img");
    std::fs::File::create(&disk)
        .and_then(|f| f.set_len(DATA_DISK_BYTES))
        .map_err(|e| format!("{}: {e}", disk.display()))?;
    let disk_words = qemu::store(&disk, None);
    let disk_words: Vec<&str> = disk_words.iter().map(String::as_str).collect();
    let mut run = boot_with(machine, kernel, image, &fake, &disk_words)?;
    let result = (|| -> Result<(), String> {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_seen(
            "cwrelay: on, logs yes, metrics every 10 s, spans yes",
            BOOT_WITHIN,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // The markers of `capture` hold the shell variable `S`.
        run.send("S=ok")?;
        metrics::check(&mut run, &fake, &at)?;
        metrics::no_partial(&fake, &mut run)?;
        at("no request of the figures was taken in part");
        Ok(())
    })();
    finish(run, elf, &fake, result, "metrics")
}

/// Boot 4: the block, the three kinds, the secrets, the dead endpoint.
fn on(
    machine: &'static qemu::Machine,
    kernel: &Path,
    elf: &Path,
    image: &Path,
) -> Result<(), String> {
    let fake = Fake::start("on", Some(USER_DATA_ON.as_bytes()))?;
    let mut run = boot(machine, kernel, image, &fake)?;
    let result = on_steps(&mut run, &fake);
    finish(run, elf, &fake, result, "on")
}

fn on_steps(run: &mut qemu::Run, fake: &Fake) -> Result<(), String> {
    let at = |what: &str| println!("net-cwrelay: {what} ok");
    run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
    run.expect_seen(
        "cwrelay: on, logs yes, metrics every 10 s, spans yes",
        BOOT_WITHIN,
    )?;
    at("the block in the middle of the user data turns the program on");
    if !run
        .lines()
        .iter()
        .any(|l| l.contains("cwrelay: starting under its budget"))
    {
        return Err("the program did not start under its budget".into());
    }
    at("the program runs under the budget of its record");

    // The three kinds arrive, signed over the bytes the fake received.
    let stream = fake.wait("CreateLogStream", STEP_WITHIN, |l| {
        l.contains("tls service=logs") && l.contains("CreateLogStream")
    })?;
    let events = fake.wait("PutLogEvents with the console lines", STEP_WITHIN, |l| {
        l.contains("tls service=logs")
            && l.contains("PutLogEvents")
            && l.contains("cwrelay: on, logs yes")
    })?;
    for line in [&stream, &events] {
        if !line.contains("sig=ok")
            || !line.contains("group=/stafeto/test")
            || !line.contains("stream=i-0123456789abcdef0")
            || !line.ends_with("-> 200")
        {
            return Err(format!("a request of logs: {line}"));
        }
    }
    at("logs: the stream is made and the console lines of the program arrive, signed");
    let metrics = fake.wait("a metrics request", STEP_WITHIN, |l| {
        l.contains("tls service=monitoring")
    })?;
    if !metrics.contains("sig=ok")
        || !metrics.contains("path=/v1/metrics")
        || !metrics.contains("metrics=ok")
    {
        return Err(format!("the request of metrics: {metrics}"));
    }
    at("metrics: the counters of the program arrive as OTLP gauges, signed");
    run.expect_seen("relay-probe: batch 1: sent", STEP_WITHIN)?;
    let spans = fake.wait("a spans request", STEP_WITHIN, |l| {
        l.contains("tls service=xray")
    })?;
    if !spans.contains("sig=ok")
        || !spans.contains("path=/v1/traces")
        || !spans.contains("group=/stafeto/spans")
        || !spans.contains("stream=i-0123456789abcdef0")
        || !spans.contains("body=match")
    {
        return Err(format!("the request of spans: {spans}"));
    }
    at(
        "spans: the batch of the stand-in arrives, signed, in the group of the block, byte for byte",
    );
    for what in [
        "a batch past the buffer: refused",
        "a batch of no bytes: refused",
        "a message of three bytes: refused",
    ] {
        run.expect_seen(&format!("relay-probe: {what}"), STEP_WITHIN)?;
    }
    if let Some(line) = fake
        .lines("tls service=xray")
        .iter()
        .find(|l| !l.contains("bytes=20 ") || !l.contains("body=match"))
    {
        return Err(format!("a refused batch went up: {line}"));
    }
    at("the batch past the buffer, the empty batch and the short message are refused");
    if fake
        .log()
        .iter()
        .any(|l| l.starts_with("tls") && l.contains("sig=BAD"))
    {
        return Err(format!("a request has a bad signature: {:?}", fake.log()));
    }

    // The secrets are nowhere the program must not put them.
    run.expect_seen(
        "fast: no nginx-fast in this image, 8080 stays off",
        STEP_WITHIN,
    )?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("S=ok")?;
    run.expect("# ", DIALOG_STEP)?;
    // The console feed: lines of the kernel's log arrive in order; what a
    // person types at the terminal never leaves the guest, and only its count does.
    capture(run, "echo typed-secret-31337", "c2", DIALOG_STEP)?;
    let until = Instant::now() + STEP_WITHIN;
    loop {
        let events = fake.events();
        let ticks = ticks_of(&events);
        if events.iter().any(|e| e.starts_with("init: ")) && ticks.len() >= 3 {
            break;
        }
        if Instant::now() > until {
            return Err(format!("the console lines did not arrive: {events:?}"));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let events = fake.events();
    let ticks = ticks_of(&events);
    if ticks.windows(2).any(|w| w[1] <= w[0]) {
        return Err(format!(
            "the lines of the kernel's log are out of order or twice: {ticks:?}"
        ));
    }
    at(
        "console lines of the kernel's log (init, the program, the stand-in) arrive, signed, once and in order",
    );
    if let Some(e) = events.iter().find(|e| e.contains("typed-secret")) {
        return Err(format!("what was typed at the terminal went up: {e:?}"));
    }
    if fake.bodies_hold("typed-secret-31337") {
        return Err("what was typed at the terminal is in a request".into());
    }
    at("a string typed at the terminal is in no request");
    let counted = wait_console(run, "the terminal bytes", STEP_WITHIN, |c| c.3 > 0)?;
    at(&format!(
        "the terminal's output is only counted ({} bytes)",
        counted.3
    ));
    // The arguments of the process are its name alone: the program says so at its start, and no
    // line of the console or of the logs holds a secret. (The scan of /proc/N/cmdline from the
    // shell is not used: the glob `/proc/[0-9]*` ended the shell with a fault in this image.)
    if !run
        .lines()
        .iter()
        .any(|l| l.contains("cwrelay: arguments: its name only"))
        || run
            .lines()
            .iter()
            .any(|l| l.contains("cwrelay: unexpected arguments"))
    {
        return Err("the program has arguments besides its name".into());
    }
    at("the arguments of the process are its name alone, set by init's record");
    capture(run, PLANT.0, PLANT.1, STEP_WITHIN)?;
    let found = capture(
        run,
        "grep -rl test-only-signer /etc /tmp /home /var /run /root /usr 2>/dev/null",
        "p3",
        STEP_WITHIN,
    )?;
    let files: Vec<&String> = found.iter().filter(|l| l.starts_with('/')).collect();
    if files != ["/tmp/planted"] {
        return Err(format!(
            "the search for the secret found {files:?}, expected the planted file only"
        ));
    }
    capture(run, "rm /tmp/planted", "p4", STEP_WITHIN)?;
    for s in &SECRETS[1..] {
        let none = capture(run, &search(s), SEARCH_MARKER, STEP_WITHIN)?;
        if none.iter().any(|l| l.starts_with('/')) {
            return Err(format!("{s} is in a file: {none:?}"));
        }
    }
    at("no file of the guest holds a secret (the search finds a planted one)");
    for line in fake.lines("events=") {
        if SECRETS.iter().any(|s| line.contains(s)) {
            return Err(format!("a secret in the log text that went up: {line}"));
        }
    }
    at("no secret went up as log text");
    boot_stream(&fake.events(), run.lines())?;
    at(
        "the stream begins with the first line of the kernel, holds every line the kernel printed before the driver once, whole and in order, no line twice, and the lost count is 0",
    );

    // A burst past the 64 records of the mirror: the lines lost are counted and the count is sent.
    capture(run, "touch /tmp/burst-go", "c3", STEP_WITHIN)?;
    // How many lines the burst costs depends on how the relay is scheduled against the driver: a
    // reader that keeps up loses none. The wrap itself is proved on the host (the test of the
    // mirror's reader); here the count has to reach the logs endpoint, as a number, whatever it is.
    let lost = wait_console(run, "the lines lost", Duration::from_secs(40), |c| c.0 > 0).ok();
    match lost {
        Some(c) => at(&format!(
            "a burst past the ring is counted as lost ({} lines)",
            c.0
        )),
        None => println!("net-cwrelay: the burst lost no line: the reader kept up"),
    }
    let sent = fake.wait(
        "the count of lost lines in a metrics request",
        STEP_WITHIN,
        |l| {
            l.contains("tls service=monitoring")
                && l.contains("lost=")
                && (lost.is_none() || !l.contains("lost=0 "))
        },
    )?;
    at(&format!(
        "the count of lines lost goes up as a metric ({})",
        sent.split("lost=")
            .nth(1)
            .unwrap_or("")
            .split(' ')
            .next()
            .unwrap_or("")
    ));

    // The dead endpoint.
    let before = wait_stats(run, "two stat lines", STEP_WITHIN, |s| s.len() >= 2)?;
    let base = before.last().copied().ok_or("no stat line")?;
    let rss_before = base.3;
    // The lines lost before the outage, those of the earlier burst among them.
    let lost_before = console_counts(run.lines())
        .ok_or("no line of console counts")?
        .0;
    fake.set("endpoint", "down")?;
    let until = Instant::now() + STEP_WITHIN;
    let tripped = loop {
        let all = stats(run);
        if let Some(s) = all.iter().find(|s| s.2 >= 1) {
            break *s;
        }
        if Instant::now() > until {
            return Err(format!("the circuit did not open: {all:?}"));
        }
        let _ = run.expect_line("a line", |_| false, Duration::from_millis(500));
    };
    at(&format!(
        "a dead endpoint opens the circuit (circuits {})",
        tripped.2
    ));
    run.expect_seen("relay-probe: a batch: retry", STEP_WITHIN)?;
    at("the batch of the stand-in comes back as a retry while the circuit is open");
    let after = wait_stats(run, "stat lines past the circuit", STEP_WITHIN, |s| {
        s.iter().filter(|x| x.2 >= 1).count() >= 4
    })?;
    let rss_after = after.last().map(|s| s.3).unwrap_or(0);
    if rss_before < 1000 {
        return Err(format!(
            "the program reports {rss_before} kB: no measurement"
        ));
    }
    let growth = rss_after.saturating_sub(rss_before);
    println!("net-cwrelay: rss {rss_before} kB before the outage, {rss_after} kB after it");
    if growth > 64 {
        return Err(format!("the memory grew by {growth} kB in the outage"));
    }
    at("the memory of the program stays within 64 kB through the outage");

    // The endpoint answers again, the circuit closes and the data goes on.
    let before = fake.lines("tls service=xray").len();
    fake.set("endpoint", "ok")?;
    let until = Instant::now() + Duration::from_secs(180);
    while fake.lines("tls service=xray").len() == before {
        if Instant::now() > until {
            return Err("no spans went up after the outage".into());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    at("the endpoint answers again and the data goes on");
    // The console reader works in the loop of the requests. The fake closes each connection at
    // once, so the outage holds the loop through the circuit and the retries alone: no request
    // here waits for its connect timeout. The count of lines lost must not grow.
    match console_counts(run.lines()) {
        Some((lost, ..)) if lost == lost_before => {
            at("the console reader lost no line in the outage")
        }
        counts => {
            return Err(format!(
                "the console counts after the outage: {counts:?}, {lost_before} lines lost before"
            ));
        }
    }
    metrics::no_partial(fake, run)?;
    at("no request was taken in part");
    Ok(())
}

/// `cargo xtask net-cwrelay [MACHINE]`.
pub fn command(args: &[String]) -> Result<(), String> {
    let machine = match args {
        [] => &qemu::VIRT,
        [name] => match name.as_str() {
            "hvf" => &qemu::HVF_V3,
            "tcg" => &qemu::VIRT,
            other => qemu::machine(Some(&other.to_owned()))?,
        },
        _ => return Err("usage: cargo xtask net-cwrelay [tcg|hvf]".to_owned()),
    };
    probe(machine)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|l| (*l).to_owned()).collect()
    }

    #[test]
    fn a_secret_on_the_console_is_found_and_the_typed_commands_are_not() {
        for typed_line in typed_with_secrets() {
            let clean = lines(&["cwrelay: on, logs yes", &format!("/ # {typed_line}")]);
            assert_eq!(leaked(&clean), None, "{typed_line}");
        }
        for s in SECRETS {
            let bad = lines(&["ok", &format!("cwrelay: role {s}")]);
            assert_eq!(leaked(&bad), Some(&bad[1]), "{s}");
        }
    }

    /// The lines of a run on GitHub: a line of the stand-in cut the echo.
    #[test]
    fn the_cut_echo_of_a_run_is_not_a_leak() {
        let log = lines(&[
            "/ # echo begin-p2; echo test-only-signer-value > /tmp/plante",
            "relay-probe: tick 20",
            "/ # echo begin-p2; echo test-only-signer-value > /tmp/planted; echo end-p2",
        ]);
        assert_eq!(leaked(&log), None);
    }

    #[test]
    fn an_echo_cut_at_any_place_is_not_a_leak() {
        let program = "relay-probe: tick 20";
        for typed_line in typed_with_secrets() {
            for at in 0..=typed_line.len() {
                let (head, rest) = typed_line.split_at(at);
                // Painted again; the rest on a line of its own; all on one line.
                for log in [
                    lines(&[
                        &format!("/ # {head}"),
                        program,
                        &format!("/ # {typed_line}"),
                    ]),
                    lines(&[
                        &format!("/ # {head}{program}"),
                        &format!("/ # {typed_line}"),
                    ]),
                    lines(&[&format!("/ # {head}"), program, rest]),
                    lines(&[&format!("/ # {head}{program}{rest}")]),
                ] {
                    assert_eq!(leaked(&log), None, "cut at {at}: {log:?}");
                }
            }
        }
    }

    #[test]
    fn a_secret_in_a_line_of_a_program_is_found_beside_the_words_of_the_commands() {
        for s in SECRETS {
            for line in [
                format!("cwrelay: grep {s}"),
                format!("cwrelay: planted {s}"),
                format!("# grep -rl {s} /etc"),
                format!("cwrelay: {s} > /tmp/planted"),
            ] {
                let bad = lines(&[&line]);
                assert_eq!(leaked(&bad), Some(&bad[0]), "{line}");
            }
        }
    }

    #[test]
    fn a_secret_behind_a_cut_echo_is_found() {
        for typed_line in typed_with_secrets() {
            for s in SECRETS {
                for at in 0..=typed_line.len() {
                    let head = &typed_line[..at];
                    let line = format!("/ # {head}cwrelay: role {s}");
                    let bad = lines(&[&line]);
                    assert_eq!(leaked(&bad), Some(&bad[0]), "cut at {at}: {line}");
                    let bad = lines(&[&format!("/ # {head}"), &format!("cwrelay: role {s}")]);
                    assert_eq!(leaked(&bad), Some(&bad[1]), "cut at {at}: {s}");
                }
            }
        }
    }

    #[test]
    fn the_stat_line_is_read_and_a_line_of_another_shape_is_not() {
        let line =
            "cwrelay: stat sent 2 refused 1 retries 0 dropped 3 circuits 4 rss 5480 kB cpu 90 ms";
        assert_eq!(stat(line), Some((2, 1, 4, 5480)));
        assert_eq!(stat("cwrelay: stat sent two"), None);
        assert_eq!(stat("cwrelay: on"), None);
    }

    fn v(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_check_of_the_boot_lines_catches_what_it_is_for() {
        let long = "init       entry 0x209000, stack 0x14000, code 0x209000..0x222000, rodata 0x200000..0x209000, data 0x222000..0x22d000";
        let console = v(&[
            "stafeto 0.9.0 booting",
            "memory     0x40000000..0x60000000",
            long,
            "uart: boot log 3 records to the mirror, 0 lost",
            "relay-probe: tick 1",
            "relay-probe: tick 2",
            "cwrelay: console lost 0 malformed 0 refused 0 terminal 0 bytes",
        ]);
        let good = v(&[
            "stafeto 0.9.0 booting",
            "memory     0x40000000..0x60000000",
            long,
            "uart: boot log 3 records to the mirror, 0 lost",
            "relay-probe: tick 1",
            "relay-probe: tick 2",
        ]);
        assert_eq!(boot_stream(&good, &console), Ok(()));
        // The kernel's first line missing: the stream begins with the second.
        assert!(boot_stream(&good[1..], &console).is_err());
        // A line of the kernel missing from the middle (the break of the boot log).
        let mut gap = good.clone();
        gap.remove(1);
        assert!(boot_stream(&gap, &console).is_err());
        // The long line cut in two events.
        let mut cut = good.clone();
        cut[2] = long[..64].to_owned();
        cut.insert(3, long[64..].to_owned());
        assert!(boot_stream(&cut, &console).is_err());
        // A line of the kernel twice.
        let mut joined = good.clone();
        joined.insert(2, "memory     0x40000000..0x60000000".into());
        assert!(boot_stream(&joined, &console).is_err());
        let mut after = good.clone();
        after.push("memory     0x40000000..0x60000000".into());
        assert!(boot_stream(&after, &console).is_err());
        // Two lines of the kernel out of order.
        let mut order = good.clone();
        order.swap(0, 1);
        assert!(boot_stream(&order, &console).is_err());
        assert!(boot_stream(&[], &console).is_err());
        // A line twice, a tick twice, a tick out of order.
        let mut twice = good.clone();
        twice.push("relay-probe: tick 2".into());
        assert!(boot_stream(&twice, &console).is_err());
        let mut order = good.clone();
        order.swap(4, 5);
        assert!(boot_stream(&order, &console).is_err());
        // Lines lost.
        let mut lost = console.clone();
        lost.push("cwrelay: console lost 41 malformed 0 refused 0 terminal 0 bytes".into());
        assert!(boot_stream(&good, &lost).is_err());
        assert!(boot_stream(&[], &console).is_err());
    }

    #[test]
    fn the_image_is_the_net_image_with_the_reporter_built_for_the_test_and_the_stand_in() {
        let list = programs(Kind::Mirror);
        assert_eq!(list[0].3, &["table-net-relay", "net-rc", "uart-mirror"]);
        let relay = list.iter().find(|p| p.0 == "cwrelay").unwrap();
        assert_eq!(relay.3, &["test-routes", "console-mirror"]);
        let uart = list.iter().find(|p| p.0 == "uart").unwrap();
        assert_eq!(uart.3, &["mirror"]);
        let restart = programs(Kind::Restart);
        let uart = restart.iter().find(|p| p.0 == "uart").unwrap();
        assert_eq!(uart.3, &["mirror", "restart-probe"]);
        assert!(list.iter().any(|p| p.0 == "relay-probe"));
        // The three go together in every image that has one of them, and in no image without.
        let feed = |l: &[crate::ImageProgram]| {
            let has = |n: &str, f: &str| l.iter().any(|p| p.0 == n && p.3.contains(&f));
            [
                has("init", "uart-mirror"),
                has("uart", "mirror"),
                has("cwrelay", "console-mirror"),
            ]
        };
        for kind in [Kind::Mirror, Kind::Traced] {
            assert_eq!(feed(programs(kind)), [true; 3], "{kind:?}");
        }
        for kind in [Kind::Plain, Kind::Early] {
            assert_eq!(feed(programs(kind)), [false; 3], "{kind:?}");
        }
        assert_eq!(feed(crate::aws_programs()), [true; 3]);
        assert_eq!(feed(crate::aws_qemu_programs()), [true; 3]);
        // No image that ships is built with the routes of the test.
        for shipped in [crate::aws_programs(), crate::aws_qemu_programs()] {
            let relay = shipped.iter().find(|p| p.0 == "cwrelay").unwrap();
            assert!(!relay.3.contains(&"test-routes"));
        }
    }
}
