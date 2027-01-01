// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the descriptors and sockets of a process that serves many
//! (`cargo xtask posix-net`, stage P4a of subproject 6): the shell image
//! with the network service on QEMU's user network, where xtask runs
//! `posix-net ADDRESS` (tests/posix-so/dyn/posix-net.c) over the serial port:
//! the limit of 1 024 descriptors, 1 000 sockets, a fork and an exec with
//! many descriptors, the buffers of the sockets by their place in the
//! service, and (stage P4a-2) epoll, poll and select over more than 64
//! descriptors and 1 000 sockets in one set. The program prints a line for
//! each check and xtask compares them with its own list. The run needs no
//! `-icount`.
//!
//! `cargo xtask posix-net steps` runs the same under -icount with the service
//! counting its steps, and judges every step against 0.9 of term B and the
//! steps of CLONE and CLONE_MORE against 0.8: the cost of a fork of a process
//! with hundreds of sockets.

use std::time::{Duration, Instant};

use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, SERVICES_STARTED, build_boot_image, busybox_build,
    nano_build, net, net_curl, net_probe, probe_kernel, qemu, relibc, symbolize,
};

/// The checks of `posix-net` for stages P4a-1, P4a-2, P4a-3 and P4b-1, in the order the
/// program runs them.
pub const CHECKS: [&str; 77] = [
    "limits",
    "nofile-low",
    "rcvbuf-tiers",
    "fds-1000",
    "fork-900",
    "clofork-many",
    "exec-64",
    "spawn-high",
    "sockets-1000",
    "ephemeral-block",
    "bind-reuse-accepted",
    "epoll-basic",
    "epoll-200",
    "epoll-lt",
    "epoll-zero-held",
    "epoll-zero-many",
    "epoll-zero-parked",
    "epoll-et",
    "epoll-et-out",
    "epoll-et-pipe",
    "epoll-oneshot",
    "epoll-close",
    "epoll-fork",
    "epoll-exec",
    "epoll-errors",
    "epoll-rdhup",
    "epoll-err-rst",
    "epoll-signal",
    "epoll-stale-list",
    "epoll-et-inout",
    "epoll-listener",
    "epoll-threads",
    "poll-1000",
    "select-high",
    "fionread",
    "epoll-1000",
    "listen-again",
    "syn-full",
    "timewait-syn",
    "closed-four",
    "reuseport-4",
    "reuseport-handoff",
    "reuseport-churn",
    "reuseport-uid",
    "linger-0",
    "linger-wait",
    "rcvtimeo",
    "sndtimeo",
    "accept-clofork",
    "scm-net",
    "scm-five",
    "scm-mixed",
    "scm-wait",
    "scm-dead-receiver",
    "scm-close-socket",
    "scm-ctrunc",
    "scm-retry",
    "scm-root",
    "scm-depart",
    "epoll-exclusive",
    "buffer-send",
    "buffer-recv",
    "buffer-nonblock",
    "buffer-writev",
    "buffer-threads",
    "buffer-fork",
    "buffer-exec",
    "buffer-signal",
    "fsetown",
    "epoll-rdhup-unix",
    "fast-claim-off",
    "wait-churn",
    "home-fork",
    "reap-queue",
    "clone-share",
    "stale-asks",
    "moved-asks",
];

/// The check of the stack instances (`cargo xtask posix-net instances`): one worker on each CPU
/// of the process makes sockets, connects to the next worker's listener on the loopback and
/// answers it, and each says the instance that holds its session (the one on its CPU) and how many
/// of its calls came from another CPU (none).
pub const SOLO: &str = "instances";

/// The other check that runs alone: a second user's fork beside a flood of the process
/// service (#1837), `cargo xtask posix-net flood-fork`.
const FLOOD_FORK: &str = "flood-fork";

/// The check of the network measured beside a flood of binds with SO_REUSEPORT (#1848), which
/// runs alone, in an image whose netd takes 50 ms to learn a right to a port.
const BIND_FLOOD: &str = "bind-flood";
/// The check of 16 binds at once and of a bind whose socket closes or whose process is killed
/// while it waits, in the image of `bind-flood`; it runs alone.
const BIND_REPEAT: &str = "bind-repeat";
/// The check of a bind when the network service never gets its session with the process service;
/// it runs alone.
const BIND_SILENT: &str = "bind-silent";
/// The check of two binds that wait while the session with the process service comes late; it
/// runs alone.
const BIND_LATE: &str = "bind-late";
/// The check of how long a thread stands while another forks and netd is slow to learn the
/// identity of the CLONE; it runs alone.
const FORK_STALL: &str = "fork-stall";

/// The image of the run with the counted steps of the network service and
/// the pipe service (the passes of SCM_RIGHTS wait there).
const STEPS_IMAGE: &str = "boot-posix-net-steps.img";

/// The tag under which the pipe service prints its steps.
const PIPE_TAG: &str = "4";

/// The programs of that image: the shell's image with `netd` and `pipe` that
/// print their longest steps.
pub fn steps_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = net_curl::steps_programs().to_vec();
        for program in &mut programs {
            if program.0 == "pipe" {
                program.3 = &["steps"];
            }
        }
        programs
    })
}

/// How long the checks may take in all: a guard against a guest that hangs. They take about 40 s
/// on an idle host and passed 100 s in a full local run.
const CHECKS_WITHIN: Duration = Duration::from_secs(300);
/// Under -icount the guest runs slower than the host's clock.
const CHECKS_WITHIN_STEPS: Duration = Duration::from_secs(500);

/// What a line says after `posix-net: `; the first line may follow the
/// prompt on the same line.
fn text_of(line: &str) -> Option<&str> {
    line.split_once("posix-net: ").map(|(_, text)| text)
}

/// The time the check `name` printed, in milliseconds.
fn took_ms(lines: &[String], name: &str) -> Option<u64> {
    lines.iter().find_map(|l| {
        let rest = text_of(l)?.strip_prefix(name)?.strip_prefix(" took ")?;
        rest.strip_suffix(" ms")?.parse().ok()
    })
}

/// `posix-net` for all its checks: a line for each, then the count.
///
/// `POSIX_NET_ONLY=NAME` runs the one check, for finding the cause of a failure.
fn checks(
    run: &mut qemu::Run,
    address: &str,
    within: Duration,
    only: Option<String>,
) -> Result<(), String> {
    if only.as_deref() == Some("boundaries") {
        for (i, (name, limit)) in crate::limits::GUEST.into_iter().enumerate() {
            if i > 0 {
                run.expect("# ", DIALOG_STEP)?;
            }
            run.send(&format!("posix-net boundary {name} {limit}"))?;
            let line = run.expect_line("boundary result", |l| text_of(l).is_some(), within)?;
            if text_of(&line) != Some(&format!("{name} {limit} ok")) {
                return Err(format!("boundary {name} {limit}: {line}"));
            }
        }
        return Ok(());
    }
    // The check `instances` runs alone, in a process that has made no socket (it is no member
    // of the list of the full run).
    let wanted: Vec<&str> = if only.as_deref() == Some(SOLO) {
        vec![SOLO]
    } else if let Some(alone) = [
        FLOOD_FORK,
        BIND_FLOOD,
        BIND_REPEAT,
        BIND_SILENT,
        BIND_LATE,
        FORK_STALL,
    ]
    .into_iter()
    .find(|&name| only.as_deref() == Some(name))
    {
        vec![alone]
    } else {
        CHECKS
            .iter()
            .copied()
            .filter(|name| only.as_deref().is_none_or(|only| only == *name))
            .collect()
    };
    match &only {
        Some(name) => run.send(&format!("posix-net {address} {name}"))?,
        None => run.send(&format!("posix-net {address}"))?,
    }
    let mut seen = 0;
    let end = Instant::now() + within;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        let line = run.expect_line("a line of posix-net", |l| text_of(l).is_some(), left)?;
        let text = text_of(&line).unwrap_or_default();
        if text.contains("failed") {
            return Err(format!("posix-net: {text}"));
        }
        if text.contains(" took ") || text.contains(" note: ") {
            continue;
        }
        if let Some(count) = text.strip_suffix(" checks ok") {
            if count != wanted.len().to_string() || seen != wanted.len() {
                return Err(format!(
                    "posix-net ran {count} checks, {seen} lines said ok, xtask knows {}",
                    wanted.len()
                ));
            }
            return Ok(());
        }
        let name = text
            .strip_suffix(" ok")
            .ok_or_else(|| format!("an unknown line of posix-net: {line:?}"))?;
        if wanted.get(seen) != Some(&name) {
            return Err(format!(
                "check {} is {name}, wanted {:?}",
                seen + 1,
                wanted.get(seen)
            ));
        }
        seen += 1;
    }
}

/// `cargo xtask posix-net [steps] [MACHINE]`.
pub fn command(args: &[String]) -> Result<(), String> {
    if args == ["clone-share-smp"] {
        return clone_share_smp();
    }
    if args == ["clone-share-break"] {
        return clone_share_break();
    }
    if args == [FLOOD_FORK] {
        return flood_fork_smp();
    }
    if args == [BIND_REPEAT] {
        return run_bind_check(BIND_REPEAT, bind_flood_programs());
    }
    if args == [FORK_STALL] {
        return run_bind_check(FORK_STALL, fork_stall_programs());
    }
    if args == [BIND_FLOOD] {
        return bind_flood();
    }
    if args == ["bind-flood-break"] {
        return bind_flood_break();
    }
    if args == ["stale-asks-break"] {
        return stale_asks_break();
    }
    if args == ["moved-asks"] {
        return probe_only(&qemu::VIRT, false, Some("moved-asks".to_owned()));
    }
    if args == ["moved-asks-break"] {
        return moved_asks_break();
    }
    if args == ["boundaries"] {
        crate::limits::host()?;
        return probe_only(&qemu::VIRT, false, Some("boundaries".into()));
    }
    if args.first().map(String::as_str) == Some(SOLO) {
        return instances_smp();
    }
    let (steps, rest) = match args.first().map(String::as_str) {
        Some("steps") => (true, &args[1..]),
        _ => (false, args),
    };
    let machine = match rest {
        [] => &qemu::VIRT,
        [name] => match name.as_str() {
            "hvf" => &qemu::HVF_V3,
            "tcg" => &qemu::VIRT,
            other => qemu::machine(Some(&other.to_owned()))?,
        },
        _ => return Err("usage: cargo xtask posix-net [steps] [tcg|hvf]".to_owned()),
    };
    probe(machine, steps)
}

pub fn probe(machine: &'static qemu::Machine, steps: bool) -> Result<(), String> {
    probe_only(machine, steps, std::env::var("POSIX_NET_ONLY").ok())
}

/// The check of the users' shares of the network service's clones (#1837).
const CLONE_SHARE: &str = "clone-share";

/// The programs of the break of `clone-share`: netd counts a clone for no user. The image keeps
/// the name of the network image, which says what goes into it beside the programs.
fn clone_break_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = net::programs().to_vec();
        for program in &mut programs {
            if program.0 == "netd" {
                program.3 = &["instances-2", "break-net-clone-share"];
            }
        }
        programs
    })
}

/// The programs of `bind-flood`: netd's question about a right to a port takes 50 ms. The
/// image keeps the name of the network image, which says what goes into it beside the programs.
fn bind_flood_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with_netd(&["instances-2", "probe-slow-vouch"]))
}

/// The programs of its break: the loop of netd itself waits for the process service at a bind.
fn bind_break_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with_netd(&["instances-2", "probe-slow-vouch", "break-net-bind-vouch"]))
}

/// The programs of the network image with netd's features `features`.
fn with_netd(features: &'static [&'static str]) -> Vec<crate::ImageProgram> {
    let mut programs = net::programs().to_vec();
    for program in &mut programs {
        if program.0 == "netd" {
            program.3 = features;
        }
    }
    programs
}

/// The programs whose netd never gets its session with the process service.
fn bind_silent_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with_netd(&["instances-2", "probe-no-notary"]))
}

/// The programs of its break: a request waits for that session without a bound.
fn bind_silent_break_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with_netd(&["instances-2", "probe-no-notary", "break-net-silent-wait"]))
}

/// The programs whose netd gets the session of the process service once a request was refused.
fn bind_late_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with_netd(&["instances-2", "probe-late-notary"]))
}

/// The programs of its break: a refusal frees every place of the session in the queue.
fn bind_late_break_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        with_netd(&[
            "instances-2",
            "probe-late-notary",
            "break-net-silent-forgets-all",
        ])
    })
}

/// The programs whose netd takes 300 ms to learn the identity of a CLONE.
fn fork_stall_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with_netd(&["instances-2", "probe-slow-vouch", "probe-slow-clone-vouch"]))
}

fn run_bind_check(check: &str, programs: &'static [crate::ImageProgram]) -> Result<(), String> {
    probe_image(
        &qemu::VIRT,
        false,
        Some(check.to_owned()),
        (net::IMAGE, programs),
    )
}

/// `bind-flood`: the network answers beside the binds that wait, 16 binds at once all succeed, a
/// bind with no process service to ask ends, and a fork beside a thread does not hold it long.
pub fn bind_flood() -> Result<(), String> {
    run_bind_check(BIND_FLOOD, bind_flood_programs())?;
    run_bind_check(BIND_REPEAT, bind_flood_programs())?;
    run_bind_check(BIND_SILENT, bind_silent_programs())?;
    run_bind_check(BIND_LATE, bind_late_programs())?;
    run_bind_check(FORK_STALL, fork_stall_programs())
}

/// Takes the failure `why` of a break's run, which must name `said`.
fn caught(run: Result<(), String>, what: &str, said: &str) -> Result<(), String> {
    match run {
        Err(why) if why.contains(said) => {
            println!("posix-net {what} break: {why}");
            Ok(())
        }
        Err(why) => Err(format!("the break of {what} failed in another way: {why}")),
        Ok(()) => Err(format!("the break of {what} passed")),
    }
}

/// A run of the row `check` in a child process with libc.so built with the break `feature`;
/// libc.so is built again as it was at the end.
fn library_break(check: &str, feature: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = std::process::Command::new(&exe)
        .args(["posix-net", check])
        .env("STAFETO_LAYER_EXTRA_FEATURES", feature)
        .output()
        .map_err(|e| e.to_string())?;
    let text =
        String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    let restored = std::process::Command::new(&exe)
        .arg("libc-so")
        .status()
        .map_err(|e| e.to_string())?;
    if !restored.success() {
        return Err(format!(
            "posix-net {check} break: libc.so was not built again"
        ));
    }
    let note = format!("{check} note");
    for line in text.lines().filter(|l| l.contains(&note)) {
        println!("{line}");
    }
    let run = if out.status.success() {
        Ok(())
    } else {
        Err(text
            .lines()
            .rev()
            .find(|l| l.starts_with("xtask: "))
            .unwrap_or("no verdict")
            .to_owned())
    };
    caught(run, check, &format!("{check} failed"))
}

/// The deliberate breaks of the four rows: netd waits for the process service in its loop
/// (`break-net-bind-vouch`: a call that asks nobody waits behind the binds), a request waits
/// without a bound (`break-net-silent-wait`), and in libc.so the first ENOBUFS is the answer
/// (`break-bind-no-repeat`) and a fork beside threads asks for a second
/// (`break-fork-threads-full-wait`).
pub fn bind_flood_break() -> Result<(), String> {
    caught(
        run_bind_check(BIND_FLOOD, bind_break_programs()),
        "bind-flood",
        "bind-flood failed: late <= BIND_LATE_MOST",
    )?;
    caught(
        run_bind_check(BIND_SILENT, bind_silent_break_programs()),
        "bind-silent",
        "timed out waiting for a line of posix-net",
    )?;
    caught(
        run_bind_check(BIND_LATE, bind_late_break_programs()),
        "bind-late",
        "timed out waiting for a line of posix-net",
    )?;
    library_break(BIND_REPEAT, "break-bind-no-repeat")?;
    library_break(FORK_STALL, "break-fork-threads-full-wait")
}

/// `clone-share` on two CPUs: the flood and the forks on the instance of the second one, away
/// from the home of the sessions the children start with.
pub fn clone_share_smp() -> Result<(), String> {
    qemu::on_cpus(2, || {
        probe_run(&qemu::VIRT, false, Some(CLONE_SHARE.to_owned()))
    })
}

/// The deliberate break `break-net-clone-share`: with no share of a user, the flood takes the
/// tree and the fork of the superuser beside it fails.
pub fn clone_share_break() -> Result<(), String> {
    let run = probe_image(
        &qemu::VIRT,
        false,
        Some(CLONE_SHARE.to_owned()),
        (net::IMAGE, clone_break_programs()),
    );
    match run {
        Err(why) if why.contains("clone-share failed: error == 0") => {
            println!("posix-net clone-share break: {why}");
            Ok(())
        }
        Err(why) => Err(format!(
            "the break of clone-share failed in another way: {why}"
        )),
        Ok(()) => Err("clone-share passed with break-net-clone-share".into()),
    }
}

/// The programs of the break of `stale-asks`: netd keeps an answer until its session takes it.
fn stale_break_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = net::programs().to_vec();
        for program in &mut programs {
            if program.0 == "netd" {
                program.3 = &["instances-2", "break-net-stale-asks"];
            }
        }
        programs
    })
}

/// The deliberate break `break-net-stale-asks`: the sessions that asked and went silent keep
/// every place of the queue, and the fork of the superuser fails.
pub fn stale_asks_break() -> Result<(), String> {
    let run = probe_image(
        &qemu::VIRT,
        false,
        Some("stale-asks".to_owned()),
        (net::IMAGE, stale_break_programs()),
    );
    match run {
        Err(why) if why.contains("stale-asks failed: socket_and_fork(0") => {
            println!("posix-net stale-asks break: {why}");
            Ok(())
        }
        Err(why) => Err(format!(
            "the break of stale-asks failed in another way: {why}"
        )),
        Ok(()) => Err("stale-asks passed with break-net-stale-asks".into()),
    }
}

/// The programs of the break of `moved-asks`: netd charges a session whose credentials moved
/// as one that no answer ever came for.
fn moved_break_programs() -> &'static [crate::ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<crate::ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = net::programs().to_vec();
        for program in &mut programs {
            if program.0 == "netd" {
                program.3 = &["instances-2", "break-net-moved-asks"];
            }
        }
        programs
    })
}

/// The deliberate break `break-net-moved-asks`: the sessions that keep asking with moved
/// credentials hold every place of the queue, and the fork of the superuser fails.
pub fn moved_asks_break() -> Result<(), String> {
    let run = probe_image(
        &qemu::VIRT,
        false,
        Some("moved-asks".to_owned()),
        (net::IMAGE, moved_break_programs()),
    );
    match run {
        Err(why) if why.contains("moved-asks failed: socket_and_fork(0") => {
            println!("posix-net moved-asks break: {why}");
            Ok(())
        }
        Err(why) => Err(format!(
            "the break of moved-asks failed in another way: {why}"
        )),
        Ok(()) => Err("moved-asks passed with break-net-moved-asks".into()),
    }
}

/// The check `wait-churn` on two CPUs, where the answers to a wait come late
/// from the other CPU (stafeto-design#569).
pub fn wait_churn_smp() -> Result<(), String> {
    qemu::on_cpus(2, || {
        probe_run(&qemu::VIRT, false, Some("wait-churn".to_owned()))
    })
}

/// The check `instances` on two CPUs: the stack of the service has an instance on each, and one
/// worker stands on each.
pub fn instances_smp() -> Result<(), String> {
    qemu::on_cpus(2, || probe_only(&qemu::VIRT, false, Some(SOLO.to_owned())))
}

/// `flood-fork` on four CPUs.
pub fn flood_fork_smp() -> Result<(), String> {
    qemu::on_cpus(4, || {
        probe_only(&qemu::VIRT, false, Some(FLOOD_FORK.to_owned()))
    })
}

fn probe_only(
    machine: &'static qemu::Machine,
    steps: bool,
    only: Option<String>,
) -> Result<(), String> {
    probe_run(machine, steps, only)
}

fn suite_prerequisites() -> Result<(), String> {
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    relibc()?;
    crate::libc_so()
}

/// The deliberate break `break-tls-gap` of relibc (a local clone, #1225): the
/// thread pointer of a static program stays 16 bytes below its TLS block. The
/// two static programs with aligned thread-locals must fail and the others pass.
pub fn kit_probe_break_tls_gap() -> Result<(), String> {
    // SAFETY: xtask is single-threaded here; the child builds read the variable.
    unsafe { std::env::set_var("STAFETO_RELIBC_FEATURES", "break-tls-gap") };
    let result = kit_probe_with(true);
    // SAFETY: as above.
    unsafe { std::env::remove_var("STAFETO_RELIBC_FEATURES") };
    result
}

pub fn kit_probe() -> Result<(), String> {
    kit_probe_with(false)
}

fn kit_probe_with(broken: bool) -> Result<(), String> {
    suite_prerequisites()?;
    crate::run_cmd(
        crate::build_script(crate::root().join("tools/kit-probe.py"))
            .arg(env!("CARGO_PKG_VERSION")),
    )?;
    kit_errata()?;
    run_suite("boot-kit.img", |run| {
        for (command, expected) in [
            ("kit-static", "kit c ok"),
            ("kit-dynamic", "kit c ok"),
            ("kit-echo -e 'kit\\x20echo'", "kit echo"),
            ("kit-fmt", "A | B"),
            ("kit-std", "kit std ok"),
            ("kit-tls", "kit tls ok"),
            ("kit-tls-dynamic", "kit tls ok"),
            ("kit-align", "kit align ok"),
            ("kit-math", "kit math ok"),
            ("kit-c11", "kit c11 ok"),
        ] {
            let (code, lines) =
                crate::net_tls::coded(run, command, "kitcheck", Duration::from_secs(20))?;
            println!("{command}: {code} {lines:?}");
            let passed = code == 0 && lines.iter().any(|line| line.trim() == expected);
            // Under the break the programs with aligned thread-locals fail.
            let must_fail = broken && matches!(command, "kit-tls" | "kit-align");
            if passed == must_fail {
                return Err(format!(
                    "{command}: expected {expected:?} and exit 0{}",
                    if must_fail {
                        " not to happen under break-tls-gap"
                    } else {
                        ""
                    }
                ));
            }
        }
        Ok(())
    })
}

pub fn event_suites(overflow: bool) -> Result<(), String> {
    suite_prerequisites()?;
    let mut builder = std::process::Command::new("python3");
    builder.arg(crate::root().join("tools/event-suites.py"));
    let name = if overflow {
        builder.arg("overflow");
        "boot-rust-overflow.img"
    } else {
        "boot-event-suites.img"
    };
    crate::run_cmd(&mut builder)?;
    run_suite(name, |run| run_events(run, overflow))
}

/// The errata of the Cortex-A53 in the programs the kit linked: no sequence of 843419 in any of
/// them (the linker rewrites them), and no pair of 835769 in the C ones (`stafeto-cc` compiles
/// them with the fix). The prebuilt `std` of Rust holds such pairs, so the Rust programs are not
/// read for them.
fn kit_errata() -> Result<(), String> {
    let objdump = crate::llvm_tool("llvm-objdump")?;
    let out = crate::root().join("target/kit-probe");
    for (name, c) in [
        ("kit-static", true),
        ("kit-dynamic", true),
        ("kit-echo", true),
        ("kit-tls", true),
        ("kit-tls-dynamic", true),
        ("kit-math", true),
        ("kit-c11", true),
        ("kit-std", false),
        ("kit-fmt", false),
        ("kit-align", false),
    ] {
        let elf = out.join(name);
        if let Some(found) = crate::disasm::report_843419(&elf)? {
            return Err(found);
        }
        if c {
            crate::disasm::kit_erratum_835769(&elf, &objdump)?;
        }
    }
    println!("kit-probe: no sequence of erratum 843419, no pair of 835769 in the C programs ok");
    Ok(())
}

fn run_suite(
    name: &'static str,
    check: impl FnOnce(&mut qemu::Run) -> Result<(), String>,
) -> Result<(), String> {
    let kernel = probe_kernel(net::programs())?;
    let image = build_boot_image(name, net::programs(), BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::net(&[]));
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let verdict = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        check(&mut run)
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    verdict
}

fn run_events(run: &mut qemu::Run, overflow: bool) -> Result<(), String> {
    let cases = include_str!("../../tools/libuv-pass.txt");
    let mut failed = vec![];
    if overflow {
        for role in ["main", "worker"] {
            let (code, lines) = crate::net_tls::coded(
                run,
                &format!("rust-overflow {role} 2>&1"),
                &format!("overflow{role}"),
                std::time::Duration::from_secs(15),
            )?;
            println!("rust-overflow {role} {code} {lines:?}");
            // Rust's install_main_guard_linux_musl returns None. Only the
            // worker has a known guard range for std's overflow report.
            let diagnostic = lines
                .iter()
                .any(|line| line.contains("has overflowed its stack"));
            let passed = if role == "main" {
                code == 139
                    && !diagnostic
                    && !lines.iter().any(|line| line.contains("stack overflow"))
            } else {
                code == 134 && diagnostic
            };
            if !passed {
                failed.push(role);
            }
        }
        return if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("unexpected std overflow result: {failed:?}"))
        };
    }
    let mio = include_str!("../../tools/mio-pass.txt");
    if cases.trim().is_empty() || mio.trim().is_empty() {
        return Err("empty event suite".into());
    }
    for (index, name) in cases.lines().chain(mio.lines()).enumerate() {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':'))
        {
            return Err(format!("invalid event case: {name:?}"));
        }
        let command = if name.contains("::") {
            format!("mio-tests {name}")
        } else {
            format!("uv-tests {name}")
        };
        let (code, lines) = crate::net_tls::coded(
            run,
            &format!("{command} 2>&1"),
            &format!("ev{index}"),
            std::time::Duration::from_secs(15),
        )?;
        println!("events {name} {code} {lines:?}");
        if code != 0 || name.contains("::") && !lines.iter().any(|l| l.trim() == "mio passed") {
            failed.push(name);
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("Failed: {failed:?}"))
    }
}

fn probe_run(
    machine: &'static qemu::Machine,
    steps: bool,
    only: Option<String>,
) -> Result<(), String> {
    let image = if steps {
        (STEPS_IMAGE, steps_programs())
    } else {
        (net::IMAGE, net::programs())
    };
    probe_image(machine, steps, only, image)
}

/// The thread of netd that asks the process service says the level the kernel holds it at.
fn require_root_level(lines: &[String]) -> Result<(), String> {
    let want = format!(
        "net: the thread of the root runs at level {}",
        levels::NETD_ROOTS.level
    );
    if lines.iter().any(|l| l.ends_with(&want)) {
        Ok(())
    } else {
        Err(format!("no line {want:?}"))
    }
}

fn probe_image(
    machine: &'static qemu::Machine,
    steps: bool,
    only: Option<String>,
    (name, programs): (&'static str, &'static [crate::ImageProgram]),
) -> Result<(), String> {
    if machine.is_hvf() {
        crate::hvf_host().map_err(|why| format!("hvf needs macOS on Apple Silicon: {why}"))?;
    }
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    relibc()?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[]));
    if steps {
        cmd.args(["-icount", "shift=4,sleep=on"]);
    }
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let started = Instant::now();
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        let only = only.clone();
        let lease = run.expect_line("the lease", |l| l.contains("net: lease "), BOOT_TIMEOUT)?;
        let address = net_curl::lease_address(&lease).ok_or(format!("the lease line {lease:?}"))?;
        run.expect("# ", DIALOG_STEP)?;
        net_probe::require_budget_lines(run.lines())?;
        require_root_level(run.lines())?;
        checks(
            &mut run,
            &address,
            if steps {
                CHECKS_WITHIN_STEPS
            } else {
                CHECKS_WITHIN
            },
            only,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        Ok::<(), String>(())
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    talked?;
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
            || line.contains("init: net ended: fault")
    }) {
        return Err("the network image faulted".into());
    }
    net_probe::placing_fault(&output.lines)?;
    if steps {
        let pipe = net_probe::longest_over_starts_of(&output.lines, PIPE_TAG);
        crate::step_line::within_b(&output.lines, PIPE_TAG, crate::step_line::Kinds::All)?;
        if let Some(row) = pipe.iter().find(|r| r.1 > net_probe::STEP_MAX) {
            return Err(format!(
                "the pipe service: a step past 0.9 of term B ({}): {row:?}",
                net_probe::STEP_MAX
            ));
        }
        let worst_pipe = pipe.iter().max_by_key(|r| r.1).copied().unwrap_or_default();
        println!(
            "posix-net steps: the longest step of the pipe service is kind {} with {} ticks and detail {}; every kind: {pipe:?}",
            worst_pipe.0, worst_pipe.1, worst_pipe.2
        );
        let rows = steps_verdict(&output.lines, only.is_none())?;
        if only.is_none() || only.as_deref() == Some(REAP) {
            let reap = reap_counters(&output.lines)?;
            println!(
                "posix-net steps: the accept queue of port {}: syn_dropped {}, queue_reaped {}, embryo_recycled {}; the longest step of the service in the run is {} ticks, of its own work (kind 65, where the frames are routed) {} ticks",
                reap.port,
                reap.syn_dropped,
                reap.queue_reaped,
                reap.embryo_recycled,
                rows.iter().map(|r| r.1).max().unwrap_or(0),
                rows.iter().find(|r| r.0 == 65).map_or(0, |r| r.1)
            );
        }
        let worst = rows.iter().max_by_key(|r| r.1).copied().unwrap_or_default();
        println!(
            "posix-net steps: the longest step is kind {} with {} ticks and detail {} (the bound is {}); every kind: {rows:?}",
            worst.0,
            worst.1,
            worst.2,
            net_probe::STEP_MAX
        );
    }
    if only.as_deref() == Some("boundaries") {
        println!(
            "posix-net boundaries: {} guest limits passed on {}",
            crate::limits::GUEST.len(),
            machine.name
        );
        return Ok(());
    }
    let took = |name: &str| {
        took_ms(&output.lines, name).map_or("no time".to_owned(), |ms| format!("{ms} ms"))
    };
    println!(
        "posix-net passed in {:.0} s on {}: {} checks, a fork with 900 descriptors took {}, a poll of 1000 {}, 1000 events of epoll {}",
        started.elapsed().as_secs_f64(),
        machine.name,
        CHECKS.len(),
        took("fork-900"),
        took("poll-1000"),
        took("epoll-1000")
    );
    Ok(())
}

/// The check that fills an accept queue, resets its connections and connects again.
const REAP: &str = "reap-queue";

/// What the service says of the listener of the check `reap-queue`.
#[derive(Debug, PartialEq, Eq)]
struct Reap {
    port: u16,
    syn_dropped: u32,
    queue_reaped: u32,
    embryo_recycled: u32,
}

/// The counters of the accept queue of the check `reap-queue`, from its note
/// `port P resets N` and the line `net: listener place X port P [syn_seen S] syn_dropped D
/// queue_reaped R embryo_recycled E` that the build with the feature `probe`
/// prints while the listener stands. The one SYN that finds the queue full is
/// dropped, and each of the N resets of queue sockets is replaced by the SYN
/// that follows it.
fn reap_counters(lines: &[String]) -> Result<Reap, String> {
    let note = lines
        .iter()
        .find_map(|l| text_of(l)?.strip_prefix("reap-queue note: port "))
        .ok_or("posix-net: no note of reap-queue")?;
    let words: Vec<&str> = note.split_whitespace().collect();
    let [port, "resets", resets] = words.as_slice() else {
        return Err(format!("posix-net: the note of reap-queue is {note:?}"));
    };
    let (port, resets): (u16, u32) = (
        port.parse().map_err(|_| format!("the port {port:?}"))?,
        resets
            .parse()
            .map_err(|_| format!("the resets {resets:?}"))?,
    );
    let reap = lines
        .iter()
        .filter_map(|l| {
            let mut w: Vec<&str> = l.split_whitespace().collect();
            // The service counts the SYNs it saw before the ones it dropped.
            if w.get(6) == Some(&"syn_seen") {
                w.drain(6..8);
            }
            let [
                "net:",
                "listener",
                "place",
                _,
                "port",
                p,
                "syn_dropped",
                d,
                "queue_reaped",
                r,
                "embryo_recycled",
                e,
            ] = w.as_slice()
            else {
                return None;
            };
            Some(Reap {
                port: p.parse().ok()?,
                syn_dropped: d.parse().ok()?,
                queue_reaped: r.parse().ok()?,
                embryo_recycled: e.parse().ok()?,
            })
        })
        .rfind(|r| r.port == port)
        .ok_or_else(|| format!("posix-net: no line `net: listener` for port {port}"))?;
    if reap.syn_dropped < 1 || reap.queue_reaped < resets {
        return Err(format!(
            "posix-net: the queue of port {port} dropped {} SYNs and replaced {} sockets, wanted at least 1 and {resets}",
            reap.syn_dropped, reap.queue_reaped
        ));
    }
    Ok(reap)
}

/// The longest step of each kind in the lines of a run under -icount, judged
/// against the bound; CLONE and CLONE_MORE against the portion bound.
fn steps_verdict(lines: &[String], whole: bool) -> Result<Vec<(usize, u64, u64)>, String> {
    let rows = net_probe::longest_over_starts(lines);
    crate::step_line::within_b(lines, net_probe::NET_TAG, crate::step_line::Kinds::All)?;
    // The run of one check (POSIX_NET_ONLY) has no fork in it.
    if whole && !rows.iter().any(|r| r.0 == 19) {
        return Err(format!("no step of CLONE: {rows:?}"));
    }
    if whole && !rows.iter().any(|r| r.0 == 20) {
        return Err(format!("no step of CLONE_MORE: {rows:?}"));
    }
    if let Some(row) = rows.iter().find(|r| r.1 > net_probe::STEP_MAX) {
        return Err(format!(
            "the network service: a step past 0.9 of term B ({}): {row:?}",
            net_probe::STEP_MAX
        ));
    }
    if let Some(row) = rows
        .iter()
        .find(|r| (r.0 == 19 || r.0 == 20) && r.1 > net_probe::PORTION_MAX)
    {
        return Err(format!(
            "the network service: CLONE or CLONE_MORE past 0.8 of term B ({}): {row:?}",
            net_probe::PORTION_MAX
        ));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The checks xtask expects are those the program runs, in its order.
    #[test]
    fn the_checks_are_those_of_the_program() {
        let source =
            std::fs::read_to_string(crate::root().join("tests/posix-so/dyn/posix-net.c")).unwrap();
        let table = source.split("CHECKS[] = {").nth(1).unwrap();
        let table = table.split("};").next().unwrap();
        let names: Vec<&str> = table
            .lines()
            .filter_map(|l| l.trim().strip_prefix("{ \""))
            .filter_map(|l| l.split('"').next())
            .collect();
        assert_eq!(names, CHECKS);
    }

    #[test]
    fn the_lines_of_the_program_are_read() {
        assert_eq!(text_of("posix-net: limits ok"), Some("limits ok"));
        assert_eq!(text_of("/ # posix-net: limits ok"), Some("limits ok"));
        assert_eq!(text_of("net-sock: limits ok"), None);
        let lines = vec!["posix-net: fork-900 took 37 ms".to_owned()];
        assert_eq!(took_ms(&lines, "fork-900"), Some(37));
        assert_eq!(took_ms(&lines, "epoll-1000"), None);
        assert_eq!(took_ms(&[], "fork-900"), None);
    }

    #[test]
    fn a_step_past_the_bound_or_a_clone_past_its_portion_fails() {
        let line =
            |kind: u32, ticks: u32| format!("service step: 14 kind {kind} {ticks} ticks detail 0");
        let ok = vec![line(19, 8_000), line(20, 8_600), line(65, 10_000)];
        assert!(steps_verdict(&ok, true).is_ok());
        let long = vec![line(19, 8_000), line(20, 17_000), line(65, 10_000)];
        assert!(steps_verdict(&long, true).unwrap_err().contains("past 0.8"));
        let slow = vec![line(19, 8_000), line(20, 8_000), line(65, 19_000)];
        assert!(steps_verdict(&slow, true).unwrap_err().contains("past 0.9"));
        let none = vec![line(65, 10_000)];
        assert!(
            steps_verdict(&none, true)
                .unwrap_err()
                .contains("no step of CLONE")
        );
    }

    #[test]
    fn the_counters_of_the_reaped_queue_are_read_and_judged() {
        let said = |port: u16, dropped: u32, reaped: u32| {
            vec![
                "posix-net: reap-queue note: port 40001 resets 16".to_owned(),
                format!(
                    "net: listener place 9 port {port} syn_seen 40 syn_dropped {dropped} queue_reaped {reaped} embryo_recycled 0"
                ),
            ]
        };
        let ok = reap_counters(&said(40001, 1, 16)).unwrap();
        assert_eq!((ok.syn_dropped, ok.queue_reaped), (1, 16));
        assert!(reap_counters(&said(40001, 0, 16)).is_err());
        assert!(reap_counters(&said(40001, 1, 15)).is_err());
        assert!(reap_counters(&said(40002, 1, 16)).is_err());
        assert!(reap_counters(&[]).is_err());
    }

    #[test]
    fn a_run_of_one_check_needs_no_clone() {
        let rows = vec!["service step: 14 kind 65 10000 ticks detail 0".to_owned()];
        assert!(steps_verdict(&rows, false).is_ok());
        assert!(steps_verdict(&rows, true).is_err());
    }
}
