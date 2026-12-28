// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the network service (services/netd) on QEMU's virtio-net
//! device and user-mode networking, which also runs under HVF. One client
//! of the service (tests/net-probe, roles `c` and `k`) asks for the
//! interface's address, pings the gateway 300 times (more than the 256
//! buffers of the ring of receiving, so a buffer that never goes back
//! shows), kills the service, and asks again through a new session. Three
//! runs:
//!
//! 1. `boot-net-probe.img`: DHCP. Two starts of the device (the second after
//!    the restart), two leases, DHCP frames sent, the lines of the client.
//! 2. `boot-net-probe-static.img`: the same with `/etc/netd.conf` giving the
//!    address of the user network. Two static lines, no lease, and no DHCP
//!    frame in any counter.
//! 3. `boot-net-steps.img` under -icount: the first run again with the
//!    service counting its steps. Every step stays under 0.9 of term B.
//!
//! The client has more roles than the first stage had: `b` (the registry of
//! ports and the sessions) and `sN` (N places of the table filled, half of
//! them sockets of connections that carry 64 KiB each way on the loopback).
//! The images run `b` and `s` at the limit of the sockets (`SOCKETS_LIMIT`).
//! `cargo xtask net-probe steps` is the measurement that chose the frames
//! of a step and that limit: `s` at 8, 64 and 256 places with each batch of
//! frames, and the rule of `netd::choose` over the longest steps.
//!
//! The echo to the gateway is the one ICMP slirp answers; the stack's own
//! answer to a ping (feature `auto-icmp-echo-reply` of smoltcp) is
//! invisible to this probe, so a test reads the manifest of the service for
//! the feature.

use std::time::{Duration, Instant};

use crate::qemu::{Input, Run, marker_in};
use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, TERM_B, build_boot_image, probe_kernel, qemu,
    run_until,
};

pub use crate::net::NETD_STACK_SIZE;

pub(crate) const RNG: ImageProgram = (
    "virtio-rng",
    "virtio-rng",
    crate::entropy::RNG_STACK_SIZE,
    &[],
);
pub(crate) const ENTROPY: ImageProgram = (
    "entropy",
    "entropy",
    crate::entropy::ENTROPY_STACK_SIZE,
    &[],
);
/// The stack of the client: the roles keep tables of 64 connections.
const PROBE_STACK_SIZE: u32 = 128 * 1024;
pub(crate) const RAM: ImageProgram = ("ramfs", "ramfs", crate::RAMFS_STACK_SIZE, &[]);

/// Public test fixtures confined to the loopback probe.
pub fn vpn_fixture() -> [u8; 111] {
    let mut f = [0; 111];
    f[..4].copy_from_slice(b"WGD1");
    f[4..36].fill(2);
    f[36..41].copy_from_slice(&[10, 0, 2, 0, 24]);
    f[41..43].copy_from_slice(&1420u16.to_be_bytes());
    f[43..75].copy_from_slice(&[
        164, 224, 146, 146, 182, 81, 194, 120, 185, 119, 44, 86, 159, 95, 169, 187, 19, 217, 6,
        180, 106, 182, 140, 157, 249, 220, 43, 68, 9, 248, 162, 9,
    ]);
    f[75..79].copy_from_slice(&[192, 0, 2, 1]);
    f
}

pub fn wgd(args: &[String]) -> Result<(), String> {
    let restart = match args {
        [] => false,
        [a] if a == "restart" => true,
        _ => return Err("usage: cargo xtask wgd-probe [restart]".into()),
    };
    wgd_run(restart, None, None, false).map(drop)
}

/// The deliberate breaks of `net-wgd`.
#[derive(Clone, Copy)]
enum Break {
    /// The image whose snapshot of the configuration is writable.
    Snapshot,
    /// The network service lets the session of `wgd` through for every method.
    Methods,
    /// The image whose init gives every instance of `wgd` a fresh key.
    Key,
    /// The network service answers a JOIN when the command is queued, and the switch applies it
    /// late: the first handshake of the probe, sent with the ready line, finds no member.
    Join,
}

/// The probe of the tunnel service in the ci (`cargo xtask net-wgd [ready|break|break-methods|break-join]`): the
/// public configuration path of `wgd-probe restart` with a user-space peer
/// (`lib/wg/examples/peer.rs`), which needs neither Docker nor privilege, and the probe of the
/// session of `wgd` with the network service (`services/wgd/src/session_probe.rs`). `break`
/// boots the image whose snapshot of the configuration is writable and requires the probe to
/// fail on it; `break-methods` boots the image whose network service lets that session use
/// every method and requires the probe to fail on it. `ready` sends the first handshake of the
/// peer with the line `wgd: ready` (the answer to JOIN says the membership is in force, #1198), and
/// `break-join` runs that on the image whose network service answers a JOIN at once and applies it
/// late; the probe must fail on it.
pub fn net_wgd(args: &[String]) -> Result<(), String> {
    let (broken, ready) = match args {
        [] => (None, false),
        [a] if a == "ready" => (None, true),
        [a] if a == "break" => (Some(Break::Snapshot), false),
        [a] if a == "break-methods" => (Some(Break::Methods), false),
        [a] if a == "break-join" => (Some(Break::Join), true),
        [a] if a == "break-key" => (Some(Break::Key), false),
        _ => {
            return Err(
                "usage: cargo xtask net-wgd [ready|break|break-methods|break-join|break-key]"
                    .into(),
            );
        }
    };
    // WGD_PEER names another user-space peer with the same line protocol (an independent
    // implementation, see docs/design/vpn.md).
    let peer = peer_binary()?;
    let output = wgd_run(true, Some(&peer), broken, ready)?;
    let (name, marker) = match broken {
        None => return Ok(()),
        Some(Break::Snapshot) => ("net-wgd break", "the snapshot of the tunnel can be written"),
        Some(Break::Methods) => ("net-wgd break-methods", "wgd: session probe open:"),
        Some(Break::Key) => (
            "net-wgd break-key",
            "the key of the tunnel changed after a restart of the service",
        ),
        Some(Break::Join) => ("net-wgd break-join", "port unreachable after ready"),
    };
    match output {
        None => Err(format!("{name}: the probe passed on the broken image")),
        Some(text) if text.contains(marker) => {
            for line in text.lines().filter(|l| l.contains("session probe")) {
                println!("{line}");
            }
            println!("{name}: caught: {marker}");
            Ok(())
        }
        Some(text) => Err(format!(
            "{name}: the probe failed for another reason:\n{text}"
        )),
    }
}

/// The user-space peer of the probes (`lib/wg/examples/peer.rs`): `WGD_PEER` when it is set, else
/// the example built here.
pub fn peer_binary() -> Result<std::path::PathBuf, String> {
    match std::env::var_os("WGD_PEER") {
        Some(other) => Ok(std::path::PathBuf::from(other)),
        None => {
            crate::run_cmd(crate::cargo().args([
                "build",
                "--locked",
                "-p",
                "wg",
                "--example",
                "peer",
            ]))?;
            Ok(crate::target_dir().join("debug/examples/peer"))
        }
    }
}

/// Runs `tools/wgd-probe.py`. With `peer` the peer is that program. With `broken` the probe must
/// fail, and its text is returned (`None` when it passed). With `ready` the probe sends the
/// first handshake with the line `wgd: ready` (`WGD_PORT_PROBE=ready`).
fn wgd_run(
    restart: bool,
    peer: Option<&std::path::Path>,
    broken: Option<Break>,
    ready: bool,
) -> Result<Option<String>, String> {
    const VPN: [ImageProgram; 6] = [
        ("init", "init", INIT_STACK_SIZE, &["table-vpn"]),
        RAM,
        RNG,
        ENTROPY,
        ("netd", "netd", NETD_STACK_SIZE, &[]),
        ("wgd", "wgd", 512 * 1024, &[]),
    ];
    const RESTART: [ImageProgram; 6] = {
        let mut programs = VPN;
        programs[0].3 = &["vpn-public"];
        programs[5].3 = &["restart-probe", "session-probe"];
        programs
    };
    const PORT: [ImageProgram; 6] = {
        let mut programs = RESTART;
        programs[5].3 = &["port-probe", "session-probe"];
        programs
    };
    const WRITABLE: [ImageProgram; 6] = {
        let mut programs = RESTART;
        programs[0].3 = &["break-vpn-snapshot-writable"];
        programs
    };
    const FRESH: [ImageProgram; 6] = {
        let mut programs = RESTART;
        programs[0].3 = &["break-vpn-fresh-key"];
        programs
    };
    const OPEN: [ImageProgram; 6] = {
        let mut programs = RESTART;
        programs[4].3 = &["break-vpn-methods-open"];
        programs
    };
    const LATE_JOIN: [ImageProgram; 6] = {
        let mut programs = PORT;
        programs[4].3 = &["break-join-answers-early"];
        programs
    };
    let (name, programs) = match (restart, broken) {
        (_, Some(Break::Snapshot)) => ("boot-wgd-writable.img", &WRITABLE),
        (_, Some(Break::Methods)) => ("boot-wgd-open.img", &OPEN),
        (_, Some(Break::Key)) => ("boot-wgd-fresh-key.img", &FRESH),
        (_, Some(Break::Join)) => ("boot-wgd-late-join.img", &LATE_JOIN),
        (true, None) if ready || std::env::var_os("WGD_PORT_PROBE").is_some() => {
            ("boot-wgd-restart.img", &PORT)
        }
        (true, None) => ("boot-wgd-restart.img", &RESTART),
        (false, None) => ("boot-wgd-probe.img", &VPN),
    };
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut command = std::process::Command::new("python3");
    command
        .arg(crate::root().join("tools/wgd-probe.py"))
        .args(restart.then_some("restart"))
        .args(qemu::args(&qemu::VIRT, &kernel.image, Some(&image)))
        .args(qemu::HEADLESS);
    if let Some(peer) = peer {
        command.env("WGD_PEER", peer);
    }
    if ready {
        command.env("WGD_PORT_PROBE", "ready");
    }
    if broken.is_none() {
        return crate::run_cmd(&mut command).map(|()| None);
    }
    let output = command.output().map_err(|e| format!("{command:?}: {e}"))?;
    if output.status.success() {
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr),
    ))
}

/// `cargo xtask wgd-flood --phases g:u:r:ms,... [--echo N] [--sources N] [--shift S]`: a flood of
/// handshake initiations on `wgd` under -icount on one CPU, with an honest peer beside it
/// (`tools/wgd-flood.py`, `lib/wg/examples/flood.rs`). Rates are per second of guest time.
pub fn wgd_flood(args: &[String]) -> Result<(), String> {
    wgd_peer_run("boot-wgd-flood.img", &FLOOD, "wgd-flood", args)
}

/// `cargo xtask wgd-burst [break]`: the peer of `wgd-flood` sends 3 000 echoes of 1 420 bytes in
/// each second of the guest's clock, 48 back to back, for 8 s under -icount on one CPU, and the
/// sending ring of `wgd` may refuse at most 3 % of the frames it is given. `break` gives the ring
/// 64 places (`break-wgd-tx-ring-64`), and the run must refuse more.
///
/// The host enters the count: the peer paces its echoes by the markers of the guest, and a harness
/// that falls behind sends several bursts back to back. The limit lies between the two groups of
/// values. A ring of 256 refused from 0.00 to 0.69 % in 14 runs of ci, 1.06 % in one run on a host
/// that paused and 1.17 % on a loaded Mac. A ring of 64 refused from 15 to 19 %, and the loop
/// before its repair (#1605) from 10.3 to 22.8 %.
pub fn wgd_burst(args: &[String]) -> Result<(), String> {
    const RUN: [&str; 14] = [
        "--phases",
        "0:0:0:8000",
        "--echo",
        "3000",
        "--size",
        "1420",
        "--burst",
        "48",
        "--ring-loss",
        "3",
        "--limit",
        "900",
        "--shift",
        "0",
    ];
    let run: Vec<String> = RUN.iter().map(|a| (*a).to_owned()).collect();
    match args {
        [] => wgd_peer_run("boot-wgd-burst.img", &FLOOD, "wgd-burst", &run),
        [a] if a == "break" => {
            match wgd_peer_run("boot-wgd-burst.img", &SHORT_RING, "wgd-burst", &run) {
                Err(e) => {
                    let log =
                        std::fs::read_to_string(crate::target_dir().join("wgd-burst.verdict"))
                            .unwrap_or_default();
                    if log.contains("the sending ring refused") && log.contains("more than 3") {
                        println!("wgd-burst break: caught: {}", log.trim());
                        Ok(())
                    } else {
                        Err(format!("wgd-burst break: failed for another reason: {e}"))
                    }
                }
                Ok(()) => Err("wgd-burst break: a ring of 64 passed the burst".into()),
            }
        }
        _ => Err("usage: cargo xtask wgd-burst [break]".into()),
    }
}

/// The programs of the images of `wgd-flood` and `wgd-burst`; `SHORT_RING` is the break of the
/// latter.
const FLOOD: [ImageProgram; 6] = flood_programs(&["flood-probe"]);
const SHORT_RING: [ImageProgram; 6] = flood_programs(&["flood-probe", "break-wgd-tx-ring-64"]);
const fn flood_programs(wgd: &'static [&'static str]) -> [ImageProgram; 6] {
    [
        ("init", "init", INIT_STACK_SIZE, &["vpn-public"]),
        RAM,
        RNG,
        ENTROPY,
        ("netd", "netd", NETD_STACK_SIZE, &[]),
        ("wgd", "wgd", 512 * 1024, wgd),
    ]
}

/// The image `name` of `programs` on QEMU against the peer of `tools/wgd-flood.py` with its
/// options `args`. `stem` names the console and verdict files.
fn wgd_peer_run(
    name: &'static str,
    programs: &'static [ImageProgram; 6],
    stem: &str,
    args: &[String],
) -> Result<(), String> {
    crate::run_cmd(crate::cargo().args([
        "build",
        "--locked",
        "--release",
        "-p",
        "wg",
        "--example",
        "flood",
    ]))?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let log = crate::target_dir().join(format!("{stem}.console"));
    crate::run_cmd(
        std::process::Command::new("python3")
            .arg(crate::root().join("tools/wgd-flood.py"))
            .arg("--peer")
            .arg(crate::target_dir().join("release/examples/flood"))
            .arg("--log")
            .arg(log)
            .arg("--verdict")
            .arg(crate::target_dir().join(format!("{stem}.verdict")))
            .args(args)
            .arg("--")
            .args(qemu::args(&qemu::VIRT, &kernel.image, Some(&image)))
            .args(qemu::HEADLESS),
    )
}

/// `cargo xtask wgd-idle [break]`: the production loop of `wgd` (the feature `idle-probe` only
/// adds the counts of the thread) idles for 120 s of guest time under -icount on one CPU with no
/// traffic. The lines `wgd-idle:` give, for each 10 s, the longest stretch of each piece of the
/// loop and the overruns the kernel counts for the data budget. The verdict is the budget `data`
/// with no overrun. Under -icount an instruction takes 16 ns, so the 300 us of the budget are
/// 18 750 instructions here and about 900 000 on a core of three instructions in a nanosecond: a
/// pass of the idle loop that fits here fits there by a factor of 48. `break` adds a scan of 400 us
/// of guest time to the pass that runs every 100 ms (the feature `break-idle-scan`): the budget
/// must run out.
pub fn wgd_idle(args: &[String]) -> Result<(), String> {
    const IDLE: [ImageProgram; 6] = idle_programs(&["idle-probe"]);
    const BROKEN: [ImageProgram; 6] = idle_programs(&["idle-probe", "break-idle-scan"]);
    const fn idle_programs(wgd: &'static [&'static str]) -> [ImageProgram; 6] {
        [
            ("init", "init", INIT_STACK_SIZE, &["vpn-public"]),
            RAM,
            RNG,
            ENTROPY,
            ("netd", "netd", NETD_STACK_SIZE, &[]),
            ("wgd", "wgd", 512 * 1024, wgd),
        ]
    }
    let broken = match args {
        [] => false,
        [a] if a == "break" => true,
        _ => return Err("usage: cargo xtask wgd-idle [break]".into()),
    };
    let programs: &'static [ImageProgram] = if broken { &BROKEN } else { &IDLE };
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-wgd-idle.img", programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    // The wire leads to a port nobody reads: the service has its static address and no traffic.
    let (peer, own) = (free_tcp_port()?, free_tcp_port()?);
    cmd.args([
        "-netdev",
        &format!("socket,id=n0,udp=127.0.0.1:{peer},localaddr=127.0.0.1:{own}"),
        "-device",
        "virtio-net-device,netdev=n0,bus=virtio-mmio-bus.7,mac=52:54:00:12:34:56",
    ]);
    cmd.args(qemu::ICOUNT);
    cmd.args(["-smp", "1"]);
    let output = run_until(
        cmd,
        crate::BOOT_TIMEOUT * 40,
        Some("wgd-idle: end"),
        &kernel.elf,
    )?;
    let (mut overruns, mut wakes) = (0, 0);
    for line in output.lines.iter().filter(|l| l.contains("wgd-idle: at=")) {
        println!("{line}");
        let field = |name: &str| {
            line.split_whitespace()
                .find_map(|f| f.strip_prefix(name))
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| format!("{line}: no {name}"))
        };
        overruns = field("overruns=")?;
        wakes = field("wakes=")?;
    }
    if !output.lines.iter().any(|l| l.contains("wgd-idle: end")) {
        return Err("wgd-idle: the run ended before 120 s of guest time".into());
    }
    if wakes < 100_000 {
        return Err(format!(
            "wgd-idle: {wakes} passes of the loop in 120 s, 100000 expected"
        ));
    }
    match (broken, overruns) {
        (false, 0) => {
            println!("wgd-idle: no overrun of the data budget in {wakes} passes of 120 s");
            Ok(())
        }
        (false, n) => Err(format!(
            "wgd-idle: the data budget of the idle service overran {n} times in 120 s"
        )),
        (true, 0) => Err("wgd-idle break: the scan of 400 us did not run the budget out".into()),
        (true, n) => {
            println!("wgd-idle break: caught: {n} overruns");
            Ok(())
        }
    }
}

/// The probe's image: the RAM files (which hold `/etc`), the entropy device
/// and service, the network service with PING and CRASH, the client.
pub const PROGRAMS: [ImageProgram; 6] = [
    ("init", "init", INIT_STACK_SIZE, &["table-net-probe"]),
    RAM,
    RNG,
    ENTROPY,
    // With the profile's counters: CONFIG prints their records, which the
    // check below reads whole.
    ("netd", "netd", NETD_STACK_SIZE, &["probe", "profile"]),
    ("net-probe", "net-probe", PROBE_STACK_SIZE, &[]),
];

/// The probe's image on the machine with an ITS (qemu::VIRT_ITS): the
/// service's record on MSI-X (init's feature `net-its`).
pub const ITS_PROGRAMS: [ImageProgram; 6] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-net-probe", "net-its"],
    ),
    RAM,
    RNG,
    ENTROPY,
    ("netd", "netd", NETD_STACK_SIZE, &["probe", "profile"]),
    ("net-probe", "net-probe", PROBE_STACK_SIZE, &[]),
];

/// The image of two network devices: the probe's image with init's table of
/// two devices (`table-net-probe-two`).
pub const TWO_PROGRAMS: [ImageProgram; 6] = [
    ("init", "init", INIT_STACK_SIZE, &["table-net-probe-two"]),
    RAM,
    RNG,
    ENTROPY,
    ("netd", "netd", NETD_STACK_SIZE, &["probe", "profile"]),
    ("net-probe", "net-probe", PROBE_STACK_SIZE, &[]),
];

/// A free port of the host, taken and given back.
fn free_tcp_port() -> Result<u16, String> {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("a free port: {e}"))?;
    Ok(listener
        .local_addr()
        .map_err(|e| format!("a free port: {e}"))?
        .port())
}

/// How long the second connection must stay open.
const SILENT_FOR: Duration = Duration::from_secs(1);

/// Whether a connection to the port stays open for `SILENT_FOR`: the second
/// device's stack answers a SYN with a reset when its filter lets one in,
/// and slirp closes the connection of the host at once. A closed connection
/// is the fault. The first reset of a stack that does not know its gateway's
/// address is lost (the stack asks for the address instead), so a first
/// connection makes that exchange and the second one is judged.
pub fn silent_port(port: u16) -> Result<(), String> {
    use std::io::Read;
    let address: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    let connect = || {
        std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))
            .map_err(|e| format!("connect to the forward of the second device: {e}"))
    };
    let first = connect()?;
    std::thread::sleep(Duration::from_millis(500));
    let mut stream = connect()?;
    stream
        .set_read_timeout(Some(SILENT_FOR))
        .map_err(|e| format!("timeout: {e}"))?;
    let mut byte = [0u8; 1];
    let read = stream.read(&mut byte);
    drop(first);
    match read {
        Ok(_) => Err("the second device closed a connection to its port 81: it answered a SYN (the filter of the second device does not hold)".to_owned()),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Ok(()),
        Err(e) => Err(format!("the connection to the second device ended: {e}")),
    }
}

/// The second device's lines at each start: the transport, its line, the
/// device's status and its MAC; and the lease the second user network gives
/// (10.0.3.0/24).
pub const DEVICE_LINE_TWO: &str =
    "virtio-net1: virtio-mmio at 0xa001c00, line 62, status 0x0, mac 52:54:00:12:34:57";
const LEASE_TWO: &str = "net: lease1 10.0.3.15/24 gw 10.0.3.2 dns 10.0.3.3";

/// Judges the lines of the run of two devices beyond `verdict`'s: each
/// device started twice (the second time after the restart), each leased
/// its address twice, said its first interrupt twice (once per start), and
/// the first device's did not mix with the second's.
pub fn two_verdict(lines: &[String]) -> Result<(), String> {
    let count = |marker: &str| lines.iter().filter(|l| l.as_str() == marker).count();
    for (marker, wanted) in [
        (DEVICE_LINE_TWO, 2),
        (LEASE_TWO, 2),
        ("virtio-net1: first interrupt", 2),
        ("virtio-net: first interrupt", 2),
    ] {
        if count(marker) != wanted {
            let found: Vec<_> = lines
                .iter()
                .filter(|l| l.starts_with("virtio-net") || l.starts_with("net: lease"))
                .collect();
            return Err(format!(
                "{} lines {marker:?}, {wanted} expected; the service said {found:?}",
                count(marker)
            ));
        }
    }
    Ok(())
}

/// The image of two devices under -icount: the service counts its steps.
pub const TWO_STEPS_PROGRAMS: [ImageProgram; 6] = [
    ("init", "init", INIT_STACK_SIZE, &["table-net-probe-two"]),
    RAM,
    RNG,
    ENTROPY,
    ("netd", "netd", NETD_STACK_SIZE, &["probe", "steps"]),
    ("net-probe", "net-probe", PROBE_STACK_SIZE, &[]),
];

/// The image of the run under -icount: the service counts its steps.
#[allow(dead_code)] // the list of images of rootfs.rs names it.
pub const STEPS_PROGRAMS: [ImageProgram; 6] = [
    ("init", "init", INIT_STACK_SIZE, &["table-net-probe"]),
    RAM,
    RNG,
    ENTROPY,
    ("netd", "netd", NETD_STACK_SIZE, &["probe", "steps"]),
    ("net-probe", "net-probe", PROBE_STACK_SIZE, &[]),
];

/// An image of the measurement of the steps: the role features of `init`
/// (`roles`, none for the default roles of the ci run) and the features of
/// the service on top of PING, CRASH, HOLD and the counting of steps. The
/// lists of features live as long as the program.
fn measured_programs(
    roles: Option<&'static str>,
    netd: &[&'static str],
) -> &'static [ImageProgram] {
    fn leak(features: Vec<&'static str>) -> &'static [&'static str] {
        Box::leak(features.into_boxed_slice())
    }
    let mut init = vec!["table-net-probe"];
    init.extend(roles);
    let mut service = vec!["probe", "steps"];
    service.extend_from_slice(netd);
    let mut programs = vec![
        ("init", "init", INIT_STACK_SIZE, leak(init)),
        RAM,
        RNG,
        ENTROPY,
        ("netd", "netd", NETD_STACK_SIZE, leak(service)),
        ("net-probe", "net-probe", PROBE_STACK_SIZE, &[]),
    ];
    // The role `x` also talks to the pipe service.
    if roles == Some("net-passes") {
        programs.push(("pipe", "pipe", crate::PIPE_STACK_SIZE, &[]));
    }
    Box::leak(programs.into_boxed_slice())
}

/// The name of an image of the measurement.
fn measured_name(what: &str) -> &'static str {
    Box::leak(format!("boot-net-steps-{what}.img").into_boxed_str())
}

/// The service's line at each start: the transport, its line, the device's
/// status as the driver found it (0: init stopped the device before the new
/// instance) and the MAC.
pub const DEVICE_LINE: &str =
    "virtio-net: virtio-mmio at 0xa000e00, line 55, status 0x0, mac 52:54:00:12:34:56";
/// The same on the machine with an ITS: the function and its two vectors.
pub const DEVICE_LINE_MSI: &str =
    "virtio-net: 1af4:1041 at 0x3f010000, msi-x 2 vectors, status 0x0, mac 52:54:00:12:34:56";
const LEASE: &str = "net: lease 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3";
const STATIC: &str = "net: static 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3";
const CONFIG: &str =
    "net-probe: config 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3 mac 52:54:00:12:34:56";
const CONFIG_AFTER: &str =
    "net-probe: after restart config 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3 mac 52:54:00:12:34:56";
const PINGS: &str = "net-probe: ping 10.0.2.2 ok 300";
const PINGS_AFTER: &str = "net-probe: after restart ping 10.0.2.2 ok 10";
const BIND: &str = "net-probe: bind ok";
const FULL_BATCH: &str = "net-probe: full batch ok";
const ALL_GROUPS: &str = "net-probe: all groups ok";
const WAKES: &str = "net-probe: wakes ok 16 and 128";
const IDLE: &str = "net-probe: idle ok";
const LISTENERS: &str = "net-probe: listeners ok";
const TIMERS_PREFIX: &str = "net-probe: timers ok";
const PING_TIMED_OUT: &str = "net: ping timed out, 0 echo requests queued";
const WIRE_PREFIX: &str = "net-probe: wire ok 150";
const WIRE_ECHO_READY: &str = "net-probe: wire echo ready 7000";
const WIRE_ECHO_OK: &str = "net-probe: wire echo ok 2000";
const CLONE_OK: &str = "net-probe: clone ok 1000 in 16 portions";
const ABANDON_OK: &str = "net-probe: abandon ok 16 in 4 asks";
const EPOLL_OK: &str = "net-probe: epoll ok";
const PASSES_OK: &str = "net-probe: passes ok";
const PORTION_PREFIX: &str = "net-probe: portion ok 1048576 ";
const BUFFERS_PREFIX: &str = "net-probe: buffers ok 64 then 64";
const EPOLL_WAKE: &str = "net-probe: epoll wake ok 15";
const EPOLL_REQUESTS: &str = "net-probe: epoll requests ok";
const EPOLL_CLOSE: &str = "net-probe: epoll close ok";
const EPOLL_WAIT_OK: &str = "net-probe: epoll wait ok 64 after 64 stale";
const EPOLL_HELD_OK: &str = "net-probe: epoll wait after a send while the steps are held ok";
const KILLED: &str = "net-probe: the service was killed";
const OK: &str = "net-probe: ok";
const ENDED: &str = "init: net-probe ended: exit code 0, not restarted";
const ENDED_PREFIX: &str = "init: net-probe ended: ";
const RTT: &str = "net-probe: ping rtt max ";
const FRAMES: &str = "net: frames rx ";
const SERVICE_ENDED: &str = "init: net ended: fault";

/// The tag of the service's lines of steps (rt::service::report_steps).
pub const NET_TAG: &str = "14";
/// The kinds of steps that must come: CONFIG (21), PING (62) and the
/// service's own steps (65: the interrupt, the continuation and the
/// deadline).
const STEP_KINDS: [(usize, &str); 3] = [(21, "Config"), (62, "Ping"), (65, "the own steps")];
/// The most one step of the service may take (spec 6): 0.9 of term B.
pub const STEP_MAX: u64 = TERM_B * 9 / 10;
/// The longest step the service aims at: 10 percent under `STEP_MAX` (`netd::ring::STEP_MARGIN`).
/// A probe that sees a step above it says so, long before the bound fails a run.
pub const STEP_MARGIN: u64 = netd::ring::STEP_MARGIN as u64;
/// The most the step of a CLONE of 64 descriptions may take: a portion, 0.8 of
/// term B.
pub const PORTION_MAX: u64 = TERM_B * 8 / 10;
/// The kinds of steps: CLONE, and the service's own steps.
const CLONE_KIND: usize = 19;
const CLONE_MORE_KIND: usize = 20;
const ABANDON_KIND: usize = 18;
const EPOLL_SET_KIND: usize = 22;
const EXPORT_KIND: usize = 23;
const ADOPT_KIND: usize = 24;
const EPOLL_DROP_KIND: usize = 32;
const EPOLL_WAIT_KIND: usize = 33;
const OWN_KIND: usize = 65;
/// How often the run at 8 places is made again when its longest own step is far shorter.
const EVEN_AGAIN: usize = 2;
const BIND_KIND: usize = 2;
const SEND_KIND: usize = 8;
const RECV_KIND: usize = 10;
const BUFFER_KIND: usize = 25;

/// How the interface got its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Dhcp,
    Static,
}

/// What the client ran besides `c` and `k`: whether `b`, the places of `s`
/// if it ran, and the roles `f`, `a` and `w`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roles {
    pub bind: bool,
    pub places: Option<usize>,
    pub full_batch: bool,
    pub all_groups: bool,
    pub wakes: bool,
    pub idle: bool,
    pub listeners: bool,
    pub timers: bool,
    pub wire: bool,
    pub wire_echo: bool,
    pub clone_many: bool,
    pub abandon_many: bool,
    pub epoll_sets: bool,
    pub passes: bool,
    pub buffers: bool,
}

impl Roles {
    const NONE: Roles = Roles {
        bind: false,
        places: None,
        full_batch: false,
        all_groups: false,
        wakes: false,
        idle: false,
        listeners: false,
        timers: false,
        wire: false,
        wire_echo: false,
        clone_many: false,
        abandon_many: false,
        epoll_sets: false,
        passes: false,
        buffers: false,
    };

    /// The images of the ci run: the registry, and the table filled to the
    /// limit.
    pub const LIMIT: Roles = Roles {
        bind: true,
        places: Some(SOCKETS_LIMIT),
        ..Roles::NONE
    };

    pub const fn places(places: usize) -> Roles {
        Roles {
            places: Some(places),
            ..Roles::NONE
        }
    }

    pub const FULL_BATCH: Roles = Roles {
        full_batch: true,
        ..Roles::NONE
    };
    pub const ALL_GROUPS: Roles = Roles {
        all_groups: true,
        ..Roles::NONE
    };
    pub const WAKES: Roles = Roles {
        wakes: true,
        ..Roles::NONE
    };
    pub const IDLE: Roles = Roles {
        idle: true,
        ..Roles::NONE
    };
    pub const LISTENERS: Roles = Roles {
        listeners: true,
        ..Roles::NONE
    };
    pub const TIMERS: Roles = Roles {
        timers: true,
        ..Roles::NONE
    };
    pub const WIRE: Roles = Roles {
        wire: true,
        ..Roles::NONE
    };
    pub const WIRE_ECHO: Roles = Roles {
        wire_echo: true,
        ..Roles::NONE
    };
    pub const CLONE_MANY: Roles = Roles {
        clone_many: true,
        ..Roles::NONE
    };
    pub const ABANDON_MANY: Roles = Roles {
        abandon_many: true,
        ..Roles::NONE
    };
    pub const EPOLL_SETS: Roles = Roles {
        epoll_sets: true,
        ..Roles::NONE
    };
    pub const PASSES: Roles = Roles {
        passes: true,
        ..Roles::NONE
    };
    pub const BUFFERS: Roles = Roles {
        buffers: true,
        ..Roles::NONE
    };
}

/// The sockets the service serves at once (the limit of its table).
pub const SOCKETS_LIMIT: usize = netd::places::SOCKETS_LIMIT;

/// The numbers after `max` and `median` of the line of round trips.
fn rtts(line: &str) -> Option<(u64, u64)> {
    let rest = line.strip_prefix(RTT)?;
    let words: Vec<&str> = rest.split_whitespace().collect();
    let [max, "us", "median", median, "us"] = words.as_slice() else {
        return None;
    };
    Some((max.parse().ok()?, median.parse().ok()?))
}

/// The records `net: prof <id> <name> <value> ...` of the profile's counters
/// (the image of the probe carries them): at least one snapshot, each record
/// at most 63 bytes with pairs of a name and a number, each snapshot with its
/// first counter and its last (a record lost in the console's ring leaves a
/// snapshot without one of them).
fn profile_records(lines: &[String]) -> Result<(), String> {
    let mut snapshots: Vec<(u64, bool, bool)> = Vec::new();
    for line in lines.iter().filter(|l| l.starts_with("net: prof ")) {
        let line = line.trim_end();
        if line.len() > 63 {
            return Err(format!(
                "a profile record of {} bytes: {line:?}",
                line.len()
            ));
        }
        let words: Vec<&str> = line.split(' ').collect();
        let id = words.get(2).and_then(|w| w.parse::<u64>().ok());
        let pairs = &words[3.min(words.len())..];
        let whole = pairs.len().is_multiple_of(2)
            && pairs
                .chunks(2)
                .all(|p| p[1].parse::<u64>().is_ok() && !p[0].is_empty());
        let Some(id) = id.filter(|_| whole && !pairs.is_empty()) else {
            return Err(format!("a profile record that is cut: {line:?}"));
        };
        if snapshots.last().is_none_or(|s| s.0 != id) {
            snapshots.push((id, false, false));
        }
        let last = snapshots.last_mut().unwrap();
        last.1 |= pairs.contains(&"step_rx");
        last.2 |= pairs.contains(&"call_max");
    }
    if snapshots.is_empty() {
        return Err("the service printed no profile record".to_owned());
    }
    match snapshots.iter().find(|s| !s.1 || !s.2) {
        Some(s) => Err(format!("profile snapshot {} is not whole: {s:?}", s.0)),
        None => Ok(()),
    }
}

/// The counters of a line `net: frames rx R tx T dhcp D dropped X martian M
/// listen_short S syn_dropped D set_barred A syn_stray Y orphan_reused O bad_sum B demux_probe P`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Frames {
    dropped: u64,
    dhcp: u64,
    martian: u64,
    listen_short: u64,
    /// The SYNs a full queue dropped: not a fault.
    #[allow(dead_code)]
    syn_dropped: u64,
    /// Queue sockets of a group member the sets had no place for.
    set_barred: u64,
    /// SYNs taken by the queue of another member than the chosen one.
    syn_stray: u64,
    /// Closed streams a new SYN took over before the sweep: not a fault.
    #[allow(dead_code)]
    orphan_reused: u64,
    bad_sum: u64,
    demux_probe: u64,
}

fn frames(line: &str) -> Option<Frames> {
    let rest = line.strip_prefix(FRAMES)?;
    let words: Vec<&str> = rest.split_whitespace().collect();
    let [
        rx,
        "tx",
        tx,
        "dhcp",
        dhcp,
        "dropped",
        dropped,
        "martian",
        martian,
        "listen_short",
        listen_short,
        "syn_dropped",
        syn_dropped,
        "set_barred",
        set_barred,
        "syn_stray",
        syn_stray,
        "orphan_reused",
        orphan_reused,
        "bad_sum",
        bad_sum,
        "demux_probe",
        demux_probe,
    ] = words.as_slice()
    else {
        return None;
    };
    rx.parse::<u64>().ok()?;
    tx.parse::<u64>().ok()?;
    Some(Frames {
        dropped: dropped.parse().ok()?,
        dhcp: dhcp.parse().ok()?,
        martian: martian.parse().ok()?,
        listen_short: listen_short.parse().ok()?,
        syn_dropped: syn_dropped.parse().ok()?,
        set_barred: set_barred.parse().ok()?,
        syn_stray: syn_stray.parse().ok()?,
        orphan_reused: orphan_reused.parse().ok()?,
        bad_sum: bad_sum.parse().ok()?,
        demux_probe: demux_probe.parse().ok()?,
    })
}

/// The lines `net: bells tx B frames F`: the doorbells of the queue of
/// sending against the frames sent. The switch rings once for a run of steps
/// of the stack and for 32 frames at most, so a burst of replies rings
/// less than once in a frame and a quarter; a service that rings for each
/// frame (the breakage this check is for) rings once in one.
const BELLS: &str = "net: bells tx ";
/// Under this many frames a line says nothing (a few replies ring each).
const BELLS_FROM: u64 = 1000;
/// The most doorbells a burst may ring, in fifths of the frames: 4 of 5. The
/// switch serves about two frames a bell in the burst of `net-curl` (about
/// 0.53 bells a frame on QEMU), a service that rings for each frame, one.
const BELLS_MOST: u64 = 4;

/// The lines that carry at least `BELLS_FROM` frames, each judged; an error
/// for a line that does not parse or rings too often. How many were judged.
pub fn bells_serve_frames(lines: &[String]) -> Result<usize, String> {
    let mut judged = 0;
    for line in lines {
        let Some(rest) = line.strip_prefix(BELLS) else {
            continue;
        };
        let words: Vec<&str> = rest.split_whitespace().collect();
        let [bells, "frames", sent] = words.as_slice() else {
            return Err(format!("a line of bells that does not parse: {line:?}"));
        };
        let (Ok(bells), Ok(sent)) = (bells.parse::<u64>(), sent.parse::<u64>()) else {
            return Err(format!("a line of bells that does not parse: {line:?}"));
        };
        if sent >= BELLS_FROM {
            judged += 1;
            if bells * 5 > sent * BELLS_MOST {
                return Err(format!(
                    "the queue of sending rang {bells} times for {sent} frames: a bell serves too few frames (at most {BELLS_MOST} bells for 5 frames)"
                ));
            }
        }
    }
    Ok(judged)
}

/// The lines the service prints when a SYN went to a queue other than the
/// chosen one, and when a queue socket of a group member found no set free of
/// other members' queue sockets: faults of the placing, and the run fails.
pub fn placing_fault(lines: &[String]) -> Result<(), String> {
    match lines
        .iter()
        .find(|l| l.contains("netd: syn_stray") || l.contains("netd: set_barred"))
    {
        Some(line) => Err(format!(
            "the service counted a fault of the placing: {line:?}"
        )),
        None => Ok(()),
    }
}

/// The `dhcp` counter of a line of frames.
fn dhcp_count(line: &str) -> Option<u64> {
    frames(line).map(|f| f.dhcp)
}

/// The time of the first CONNECT on the loopback after the start, in
/// microseconds, from the line of the role `b`.
fn loopback_connect(lines: &[String]) -> Option<u64> {
    lines.iter().find_map(|l| {
        l.strip_prefix("net-probe: loopback connect ")?
            .strip_suffix(" us")?
            .parse()
            .ok()
    })
}

/// The most the first CONNECT on the loopback may take by the guest's clock:
/// the ARP through the loop must not wait for a timer (spec 6).
pub const CONNECT_MAX_US: u64 = 200_000;
/// The longest chain the table of destinations may walk in a run.
const DEMUX_PROBE_MAX: u64 = netd::demux::PROBE_LIMIT as u64;

/// Waits for a line that holds `marker` (`marker_in`: the console may glue it to the end of
/// another line). A timeout that finds the marker as a substring of a collected line says so.
fn expect_marker_line(
    run: &mut Run,
    what: &str,
    marker: &str,
    within: Duration,
) -> Result<String, String> {
    run.expect_line(what, |l| marker_in(l, marker), within)
        .map_err(|e| {
            if run.text().iter().any(|l| l.contains(marker)) {
                format!("{e}; marker arrived glued to another line")
            } else {
                e
            }
        })
}

/// Judges the lines of a run: the device started twice, the address came
/// each time as `mode` says, the client printed every line once and did
/// not fail, and the service was killed once and restarted by init.
pub fn verdict(lines: &[String], mode: Mode, roles: Roles) -> Result<(), String> {
    let count = |marker: &str| lines.iter().filter(|l| marker_in(l, marker)).count();
    let has_prefix = |prefix: &str| lines.iter().any(|l| l.contains(prefix));
    if let Some(failed) = lines.iter().find(|l| l.contains("net-probe: failed")) {
        return Err(failed.clone());
    }
    if lines.iter().any(|l| l.contains("net: tell from a request")) {
        return Err("a request told a wait of an interest set itself".to_owned());
    }
    let (addressed, other) = match mode {
        Mode::Dhcp => (LEASE, "net: static"),
        Mode::Static => (STATIC, "net: lease"),
    };
    let sockets = roles.places.map(|n| format!("net-probe: sockets {n} ok"));
    let device = if count(DEVICE_LINE_MSI) > 0 {
        DEVICE_LINE_MSI
    } else {
        DEVICE_LINE
    };
    let mut once = vec![
        (device, 2),
        (addressed, 2),
        (CONFIG, 1),
        (PINGS, 1),
        (KILLED, 1),
        (CONFIG_AFTER, 1),
        (PINGS_AFTER, 1),
        (OK, 1),
        (ENDED, 1),
    ];
    if roles.bind {
        once.push((BIND, 1));
    }
    if roles.full_batch {
        once.push((FULL_BATCH, 1));
    }
    if roles.all_groups {
        once.push((ALL_GROUPS, 1));
    }
    if roles.wakes {
        once.push((WAKES, 1));
    }
    if roles.idle {
        once.push((IDLE, 1));
    }
    if roles.listeners {
        once.push((LISTENERS, 1));
    }
    if roles.wire && !has_prefix(WIRE_PREFIX) {
        return Err(format!("no line {WIRE_PREFIX:?}"));
    }
    if roles.wire_echo {
        once.push((WIRE_ECHO_READY, 1));
        once.push((WIRE_ECHO_OK, 1));
    }
    if roles.clone_many {
        once.push((CLONE_OK, 1));
    }
    if roles.abandon_many {
        once.push((ABANDON_OK, 1));
    }
    if roles.passes {
        once.push((PASSES_OK, 1));
    }
    if roles.epoll_sets {
        once.push((EPOLL_WAKE, 1));
        once.push((EPOLL_WAIT_OK, 1));
        once.push((EPOLL_HELD_OK, 1));
        once.push((EPOLL_CLOSE, 1));
        once.push((EPOLL_REQUESTS, 1));
        once.push((EPOLL_OK, 1));
    }
    if roles.buffers {
        for prefix in [PORTION_PREFIX, BUFFERS_PREFIX] {
            if !has_prefix(prefix) {
                return Err(format!("no line {prefix:?}"));
            }
        }
    }
    if roles.timers && !has_prefix(TIMERS_PREFIX) {
        return Err(format!("no line {TIMERS_PREFIX:?}"));
    }
    // A PING that timed out leaves no echo request in the queue of the ICMP socket.
    if roles.timers && !lines.iter().any(|l| l.contains(PING_TIMED_OUT)) {
        return Err(format!("no line {PING_TIMED_OUT:?}"));
    }
    if let Some(sockets) = &sockets {
        once.push((sockets.as_str(), 1));
    }
    for (marker, wanted) in once {
        if count(marker) != wanted {
            let found: Vec<_> = lines
                .iter()
                .filter(|l| {
                    l.starts_with("virtio-net: ")
                        || l.starts_with("net: ")
                        || l.starts_with("init: net")
                })
                .collect();
            return Err(format!(
                "{} lines {marker:?}, {wanted} expected; the service said {found:?}",
                count(marker)
            ));
        }
    }
    if let Some(line) = lines.iter().find(|l| l.starts_with(other)) {
        return Err(format!(
            "{line:?} in a run that gets its address by {mode:?}"
        ));
    }
    // The images with the profile's counters print their records; the images
    // of the steps measurement carry none.
    if lines.iter().any(|l| l.starts_with("net: prof ")) {
        profile_records(lines)?;
    }
    let counters: Vec<Frames> = lines.iter().filter_map(|l| frames(l)).collect();
    // A frame of 127.0.0.0/8 on the wire is a fault of the stack; a queue of
    // `listen` that `accept` could not refill is a fault of the table.
    if let Some(f) = counters.iter().find(|f| {
        f.martian != 0
            || f.listen_short != 0
            || f.bad_sum != 0
            || f.dropped != 0
            || f.syn_stray != 0
    }) {
        return Err(format!("the service counted {f:?}"));
    }
    if let Some(f) = counters.iter().find(|f| f.demux_probe > DEMUX_PROBE_MAX) {
        return Err(format!(
            "the table of destinations walked {} places, {DEMUX_PROBE_MAX} at most: {f:?}",
            f.demux_probe
        ));
    }
    let dhcp: Vec<u64> = lines.iter().filter_map(|l| dhcp_count(l)).collect();
    if dhcp.is_empty() {
        return Err("the service printed no line of frames".to_owned());
    }
    match mode {
        Mode::Dhcp if dhcp.iter().copied().max() < Some(2) => {
            return Err(format!("DHCP frames sent: {dhcp:?}, 2 expected at least"));
        }
        Mode::Static if dhcp.iter().any(|&d| d != 0) => {
            return Err(format!("DHCP frames sent in a static run: {dhcp:?}"));
        }
        _ => {}
    }
    if !lines.iter().any(|l| rtts(l).is_some()) {
        return Err("no line of round trips".to_owned());
    }
    let restarts = lines
        .iter()
        .filter(|l| l.starts_with(SERVICE_ENDED) && l.contains("restarts in"))
        .count();
    if restarts != 1 {
        return Err(format!(
            "{restarts} lines of the service's fault with a restart, 1 expected"
        ));
    }
    Ok(())
}

/// The longest step of each kind in `lines`: (kind, ticks, detail). The
/// service starts again in the run (the role `k` kills it), and each start
/// counts from nothing, so the longest is taken over all the lines of a
/// kind.
pub fn longest_over_starts(lines: &[String]) -> Vec<(usize, u64, u64)> {
    longest_over_starts_of(lines, NET_TAG)
}

/// `longest_over_starts` for the service that prints its steps under `tag`
/// (the pipe service prints under 4).
pub fn longest_over_starts_of(lines: &[String], tag: &str) -> Vec<(usize, u64, u64)> {
    crate::step_line::longest_warned(lines, tag, STEP_MAX)
}

/// The longest step of waking (`which` "wake") or of departure ("cleanup")
/// the service printed in a run of the role `E` (builds with the feature `probe`).
fn longest_named(lines: &[String], which: &str) -> u64 {
    let prefix = format!("net: step {which} ");
    lines
        .iter()
        .filter_map(|l| {
            l.strip_prefix(&prefix)?
                .strip_suffix(" ticks")?
                .parse::<u64>()
                .ok()
        })
        .max()
        .unwrap_or(0)
}

/// The longest step of EPOLL_SET for each number of records (the detail of
/// its lines), the numbers 4, 8 and 16 the batch is chosen from.
fn epoll_set_by_batch(lines: &[String]) -> Vec<(usize, u64)> {
    let mut out: Vec<(usize, u64)> = Vec::new();
    for step in lines.iter().filter_map(|l| crate::step_line::parse(l)) {
        let (kind, ticks, detail) = (step.kind, step.least(), step.detail as usize);
        if step.tag != NET_TAG {
            continue;
        }
        if kind != EPOLL_SET_KIND || ![4, 8, 16].contains(&detail) {
            continue;
        }
        match out.iter_mut().find(|(d, _)| *d == detail) {
            Some(row) if row.1 >= ticks => {}
            Some(row) => row.1 = ticks,
            None => out.push((detail, ticks)),
        }
    }
    out.sort_unstable();
    out
}

/// What a step of the service may exceed the budget of a batch by, in ticks: the cost of one
/// preemption inside the step, charged to the thread that was preempted (its entry, handler and
/// decision, and on the way back the other thread's exit and its own restore, about 1 400 ticks).
/// The services of the budgets work at levels above netd, so a step of netd can have one. It is
/// to be replaced by the value the kernel test measures (PR #381).
const SWITCH_ALLOWANCE: u64 = 1_400;

/// The batch of EPOLL_SET: the largest of 16, 8 and 4 records whose step on
/// places that hold fifteen records stays within the budget of a step and `SWITCH_ALLOWANCE`
/// (the first boot decides; no choice over boots).
fn epoll_batch_choice(rows: &[(usize, u64)]) -> Option<usize> {
    [16, 8, 4].into_iter().find(|&size| {
        rows.iter()
            .any(|&(d, ticks)| d == size && ticks <= netd::choose::BUDGET + SWITCH_ALLOWANCE)
    })
}

/// The rows of `epoll_set_by_batch` that exceed the budget and pass by the allowance.
fn epoll_allowed(rows: &[(usize, u64)]) -> Vec<(usize, u64)> {
    rows.iter()
        .copied()
        .filter(|&(_, ticks)| {
            ticks > netd::choose::BUDGET && ticks <= netd::choose::BUDGET + SWITCH_ALLOWANCE
        })
        .collect()
}

/// The steps of the service: every kind came and every row stays under
/// STEP_MAX, and a CLONE (kind 19) under PORTION_MAX when the run made one.
pub fn steps_verdict(lines: &[String]) -> Result<Vec<(usize, u64, u64)>, String> {
    let rows = longest_over_starts(lines);
    crate::step_line::within_b(lines, NET_TAG, crate::step_line::Kinds::All)?;
    for (kind, name) in STEP_KINDS {
        if !rows.iter().any(|(k, ..)| *k == kind) {
            return Err(format!("the network service: no step {name}: {rows:?}"));
        }
    }
    if let Some(row) = rows.iter().find(|r| r.1 > STEP_MAX) {
        return Err(format!(
            "the network service: a step past 0.9 of term B ({STEP_MAX}): {row:?}"
        ));
    }
    if let Some(row) = rows
        .iter()
        .find(|r| (r.0 == CLONE_KIND || r.0 == CLONE_MORE_KIND) && r.1 > PORTION_MAX)
    {
        return Err(format!(
            "the network service: CLONE past 0.8 of term B ({PORTION_MAX}): {row:?}"
        ));
    }
    Ok(rows)
}

/// The steps of the service under real traffic (`cargo xtask net-curl
/// steps`): the kinds the traffic makes came (the service's own steps, ACCEPT,
/// SEND, RECV, CLONE, WATCH_TAKE), and every row stays under STEP_MAX, a CLONE
/// under PORTION_MAX.
pub fn traffic_verdict(lines: &[String]) -> Result<Vec<(usize, u64, u64)>, String> {
    const KINDS: [(usize, &str); 6] = [
        (65, "the own steps"),
        (6, "Accept"),
        (8, "Send"),
        (10, "Recv"),
        (19, "Clone"),
        (28, "WatchTake"),
    ];
    let rows = longest_over_starts(lines);
    crate::step_line::within_b(lines, NET_TAG, crate::step_line::Kinds::All)?;
    for (kind, name) in KINDS {
        if !rows.iter().any(|(k, ..)| *k == kind) {
            return Err(format!("the network service: no step {name}: {rows:?}"));
        }
    }
    if let Some(row) = rows.iter().find(|r| r.1 > STEP_MAX) {
        return Err(format!(
            "the network service: a step past 0.9 of term B ({STEP_MAX}): {row:?}"
        ));
    }
    if let Some(row) = rows
        .iter()
        .find(|r| (r.0 == CLONE_KIND || r.0 == CLONE_MORE_KIND) && r.1 > PORTION_MAX)
    {
        return Err(format!(
            "the network service: CLONE past 0.8 of term B ({PORTION_MAX}): {row:?}"
        ));
    }
    Ok(rows)
}

/// A run on `machine` of the image `name` with `programs`: the machine
/// starts, and the lines are read until the client ends. The time to the
/// first address is the host's wall time. With `two` the machine has the
/// second network device too (`qemu::net_two`) and the lines of both are
/// judged.
fn run(
    machine: &qemu::Machine,
    name: &'static str,
    programs: &'static [ImageProgram],
    mode: Mode,
    roles: Roles,
    two: bool,
) -> Result<(), String> {
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net_on(machine, &[]));
    let forward = if two { Some(free_tcp_port()?) } else { None };
    if two {
        cmd.args(qemu::net_two(forward));
    }
    let began = Instant::now();
    let mut run = Run::start(cmd, Input::Null)?;
    let within = Duration::from_secs(60);
    let first = match mode {
        Mode::Dhcp => LEASE,
        Mode::Static => STATIC,
    };
    let result = expect_marker_line(&mut run, first, first, within)
        .map(|_| began.elapsed())
        .and_then(|took| {
            // The client ends with any code: a failure is read from its lines.
            run.expect_line(ENDED, |l| l.starts_with(ENDED_PREFIX), within)
                .map(|_| took)
        });
    // The second device sends no reset: a connection to its port 81 through
    // the forward stays open (the stack never sees the SYN).
    let silent = match (result.as_ref(), forward) {
        (Ok(_), Some(port)) => silent_port(port),
        _ => Ok(()),
    };
    let outcome = run.stop();
    let took = result.map_err(|e| format!("net-probe on {} ({name}): {e}", machine.name))?;
    if programs.iter().any(|p| p.3.contains(&"probe-zc-pad"))
        && !outcome.lines.iter().any(|l| l.trim() == "pad: ok")
    {
        return Err("missing TX padding check".into());
    }
    silent.map_err(|e| format!("net-probe on {} ({name}): {e}", machine.name))?;
    verdict(&outcome.lines, mode, roles)
        .map_err(|e| format!("net-probe on {} ({name}): {e}", machine.name))?;
    // These images carry the profile: its records must have come whole.
    profile_records(&outcome.lines)
        .map_err(|e| format!("net-probe on {} ({name}): {e}", machine.name))?;
    if two {
        two_verdict(&outcome.lines)
            .map_err(|e| format!("net-probe on {} ({name}): {e}", machine.name))?;
    }
    if let Some(us) = loopback_connect(&outcome.lines)
        && us > CONNECT_MAX_US
    {
        return Err(format!(
            "net-probe on {} ({name}): the first CONNECT on the loopback took {us} us, {CONNECT_MAX_US} at most",
            machine.name
        ));
    }
    let rtt = outcome.lines.iter().find_map(|l| rtts(l));
    println!(
        "net-probe on {} ({name}): the address after {} ms of the host's time, {} round trips: ok",
        machine.name,
        took.as_millis(),
        rtt.map_or_else(
            || "no".to_owned(),
            |(max, median)| format!("max {max} us, median {median} us;")
        )
    );
    Ok(())
}

/// One run under -icount of an image of `programs`: the lines it printed.
fn steps_lines(
    machine: &qemu::Machine,
    name: &'static str,
    programs: &'static [ImageProgram],
    roles: Roles,
    strict: bool,
) -> Result<Vec<String>, String> {
    steps_lines_with(machine, name, programs, roles, strict, false)
}

/// `steps_lines`, with the second network device when `two`.
fn steps_lines_with(
    machine: &qemu::Machine,
    name: &'static str,
    programs: &'static [ImageProgram],
    roles: Roles,
    strict: bool,
    two: bool,
) -> Result<Vec<String>, String> {
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[]));
    if two {
        cmd.args(qemu::net_two(None));
    }
    cmd.args(qemu::ICOUNT);
    // One CPU. The service alone on CPU 0 of two (the feature `net-alone` of
    // init, `-smp 2`) was tried: under -icount the counter is the instructions
    // of all the CPUs, so a step of the service holds the slices of the other
    // CPU and the longest step comes out in millions of ticks.
    let output = run_until(
        cmd,
        crate::BOOT_TIMEOUT * 20,
        Some(ENDED_PREFIX),
        &kernel.elf,
    )?;
    if strict {
        verdict(&output.lines, Mode::Dhcp, roles)
            .map_err(|e| format!("net-probe under -icount on {} ({name}): {e}", machine.name))?;
        if two {
            two_verdict(&output.lines).map_err(|e| {
                format!("net-probe under -icount on {} ({name}): {e}", machine.name)
            })?;
        }
        crate::check_waits(&output.lines, &[NET_TAG], "net-probe")?;
    }
    Ok(output.lines)
}

/// The longest steps of such a run.
fn steps_run(
    machine: &qemu::Machine,
    name: &'static str,
    programs: &'static [ImageProgram],
    roles: Roles,
    strict: bool,
) -> Result<Vec<(usize, u64, u64)>, String> {
    Ok(longest_over_starts(&steps_lines(
        machine, name, programs, roles, strict,
    )?))
}

/// The three longest kinds of `rows`, longest first: `(kind, ticks)`.
pub fn three_longest(rows: &[(usize, u64, u64)]) -> Vec<(usize, u64)> {
    let mut all: Vec<(usize, u64)> = rows.iter().map(|&(kind, ticks, _)| (kind, ticks)).collect();
    all.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    all.truncate(3);
    all
}

/// The line of the three longest kinds, and a warning line for each kind above `STEP_MARGIN`.
pub fn margin_lines(what: &str, rows: &[(usize, u64, u64)]) -> Vec<String> {
    let top = three_longest(rows);
    let text: Vec<_> = top
        .iter()
        .map(|(kind, ticks)| format!("kind {kind} {ticks}"))
        .collect();
    let mut lines = vec![format!(
        "the three longest steps, {what}: {} (margin {STEP_MARGIN}, bound {STEP_MAX})",
        text.join(", ")
    )];
    for &(kind, ticks, _) in rows {
        if ticks > STEP_MARGIN {
            lines.push(format!(
                "warning: the step of kind {kind} takes {ticks} ticks in {what}, above the margin {STEP_MARGIN} ({} ticks of the bound {STEP_MAX} left)",
                STEP_MAX.saturating_sub(ticks)
            ));
        }
    }
    lines
}

/// Says `margin_lines` on the console.
pub fn say_margin(what: &str, rows: &[(usize, u64, u64)]) {
    for line in margin_lines(what, rows) {
        println!("{line}");
    }
}

fn print_rows(machine: &qemu::Machine, what: &str, rows: &[(usize, u64, u64)]) {
    let text: Vec<_> = rows
        .iter()
        .map(|(kind, ticks, detail)| format!("kind {kind} {ticks} (detail {detail})"))
        .collect();
    println!(
        "net-probe on {}: the longest steps under -icount, {what}, ticks (0.9 of term B {STEP_MAX}): {}",
        machine.name,
        text.join(", ")
    );
    say_margin(what, rows);
}

/// The check of `steps_verdict` over rows already read.
fn steps_verdict_rows(rows: &[(usize, u64, u64)]) -> Result<Vec<(usize, u64, u64)>, String> {
    let lines: Vec<String> = rows
        .iter()
        .map(|(kind, ticks, detail)| {
            format!("service step: {NET_TAG} kind {kind} {ticks} ticks detail {detail}")
        })
        .collect();
    steps_verdict(&lines)
}

/// The longest step of kind `kind` in `rows`: ticks and detail.
fn step_of(rows: &[(usize, u64, u64)], kind: usize) -> Option<(u64, u64)> {
    rows.iter().find(|r| r.0 == kind).map(|r| (r.1, r.2))
}

/// The longest steps of one run of the acceptance, by its name.
type Rows = (&'static str, Vec<(usize, u64, u64)>);

/// The runs under -icount that the acceptance reads: the default roles of
/// the ci run (the registry and the table filled), `s` at 8 places for the
/// evenness, and the roles `f`, `a` and `w` that bring the worst steps.
/// `netd` is the features of the service on top of the counting of steps
/// (the batch and the groups per step).
fn acceptance_runs(netd: &[&'static str]) -> Vec<(&'static str, &'static [ImageProgram], Roles)> {
    let mut runs = all_runs(netd);
    // `NET_PROBE_RUNS=x,E` keeps the named runs, to find the cause of a failure.
    if let Ok(only) = std::env::var("NET_PROBE_RUNS") {
        runs.retain(|(what, _, _)| only.split(',').any(|name| name == *what));
    }
    runs
}

fn all_runs(netd: &[&'static str]) -> Vec<(&'static str, &'static [ImageProgram], Roles)> {
    vec![
        ("s1280", measured_programs(None, netd), Roles::LIMIT),
        (
            "s8",
            measured_programs(Some("net-sockets-8"), netd),
            Roles::places(8),
        ),
        (
            "f",
            measured_programs(Some("net-full-batch"), netd),
            Roles::FULL_BATCH,
        ),
        (
            "a",
            measured_programs(Some("net-all-groups"), netd),
            Roles::ALL_GROUPS,
        ),
        (
            "w",
            measured_programs(Some("net-wakes"), netd),
            Roles::WAKES,
        ),
        ("i", measured_programs(Some("net-idle"), netd), Roles::IDLE),
        (
            "l",
            measured_programs(Some("net-listen"), netd),
            Roles::LISTENERS,
        ),
        (
            "r",
            measured_programs(Some("net-timers"), netd),
            Roles::TIMERS,
        ),
        ("u", measured_programs(Some("net-wire"), netd), Roles::WIRE),
        (
            "C",
            measured_programs(Some("net-clone"), netd),
            Roles::CLONE_MANY,
        ),
        (
            "A",
            measured_programs(Some("net-abandon"), netd),
            Roles::ABANDON_MANY,
        ),
        (
            "E",
            measured_programs(Some("net-epoll"), netd),
            Roles::EPOLL_SETS,
        ),
        (
            "x",
            measured_programs(Some("net-passes"), netd),
            Roles::PASSES,
        ),
        (
            "B",
            measured_programs(Some("net-buffers"), netd),
            Roles::BUFFERS,
        ),
    ]
}

/// The datagrams the host sends in a burst before it reads their echoes
/// (the socket of the guest keeps 16).
const WIRE_BURST: usize = 8;
const WIRE_DATAGRAMS: usize = 2_000;
const WIRE_SIZE: usize = 1_472;
/// What the guest sends back of each datagram (DATA_MAX of the protocol).
const WIRE_ECHOED: usize = 800;

/// The run of role `W` under -icount: the host sends 2 000 datagrams of
/// 1 472 bytes through a forwarded UDP port, in bursts of eight, and reads the
/// first 800 bytes of each back. The lines the machine printed.
fn wire_echo_lines(
    machine: &qemu::Machine,
    name: &'static str,
    programs: &'static [ImageProgram],
    strict: bool,
) -> Result<Vec<String>, String> {
    use std::net::UdpSocket;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("udp socket: {e}"))?;
    // The forwarded port must differ from the socket the host reads on.
    let forwarded = {
        let probe = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("udp socket: {e}"))?;
        probe
            .local_addr()
            .map_err(|e| format!("udp address: {e}"))?
            .port()
    };
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[qemu::Forward {
        proto: qemu::Proto::Udp,
        host: forwarded,
        guest: 7000,
    }]));
    cmd.args(["-icount", "shift=4,sleep=on"]);
    let mut run = Run::start(cmd, Input::Null)?;
    let long = crate::BOOT_TIMEOUT * 20;
    let target: std::net::SocketAddr = ([127, 0, 0, 1], forwarded).into();
    let sent = (|| {
        expect_marker_line(&mut run, "the echo socket", WIRE_ECHO_READY, long)?;
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .map_err(|e| format!("udp timeout: {e}"))?;
        let mut datagram = [0u8; WIRE_SIZE];
        let mut back = [0u8; WIRE_SIZE];
        let mut sent = 0;
        while sent < WIRE_DATAGRAMS {
            let burst = WIRE_BURST.min(WIRE_DATAGRAMS - sent);
            for k in 0..burst {
                let n = (sent + k) as u32;
                for (i, b) in datagram.iter_mut().enumerate() {
                    *b = (n as usize).wrapping_mul(31).wrapping_add(i) as u8;
                }
                socket
                    .send_to(&datagram, target)
                    .map_err(|e| format!("udp send: {e}"))?;
            }
            for k in 0..burst {
                let n = (sent + k) as u32;
                let (got, _) = socket
                    .recv_from(&mut back)
                    .map_err(|e| format!("no echo of datagram {n}: {e}"))?;
                if got != WIRE_ECHOED {
                    return Err(format!("the echo of datagram {n} has {got} bytes"));
                }
                let first = (n as usize).wrapping_mul(31) as u8;
                if back[0] != first {
                    return Err(format!("the echo of datagram {n} is another datagram's"));
                }
            }
            sent += burst;
        }
        run.expect_line(
            "the end of the client",
            |l| l.starts_with(ENDED_PREFIX),
            long,
        )?;
        Ok::<(), String>(())
    })();
    let output = run.stop();
    sent.map_err(|e| format!("net-probe wire echo on {} ({name}): {e}", machine.name))?;
    if strict {
        verdict(&output.lines, Mode::Dhcp, Roles::WIRE_ECHO)
            .map_err(|e| format!("net-probe wire echo on {} ({name}): {e}", machine.name))?;
        crate::check_waits(&output.lines, &[NET_TAG], "net-probe")?;
    }
    Ok(output.lines)
}

/// The acceptance of the step (reports/2026-11-04-net-p1a): every row of
/// every run within the bound, the longest own step at 256 places within
/// FLATNESS of that at 8, and the counters. Prints the rows and returns
/// them by run.
fn acceptance(
    machine: &qemu::Machine,
    tag: &str,
    netd: &[&'static str],
    strict: bool,
) -> Result<Vec<Rows>, String> {
    let mut all = Vec::new();
    let mut epoll_run = Vec::new();
    let mut pass_run = Vec::new();
    let mut buffer_run = Vec::new();
    for (what, programs, roles) in acceptance_runs(netd) {
        let lines = steps_lines(
            machine,
            measured_name(&format!("{tag}-{what}")),
            programs,
            roles,
            strict,
        )?;
        let rows = longest_over_starts(&lines);
        if strict {
            crate::step_line::within_b(&lines, NET_TAG, crate::step_line::Kinds::All)
                .map_err(|e| format!("run {what}: {e}"))?;
        }
        if what == "E" {
            epoll_run = lines;
        } else if what == "x" {
            pass_run = lines;
        } else if what == "B" {
            buffer_run = lines;
        }
        let rows = if strict {
            steps_verdict_rows(&rows).map_err(|e| format!("run {what}: {e}"))?
        } else {
            rows
        };
        print_rows(machine, &format!("{tag} run {what}"), &rows);
        all.push((what, rows));
    }
    let lines = wire_echo_lines(
        machine,
        measured_name(&format!("{tag}-W")),
        measured_programs(Some("net-wire-echo"), netd),
        strict,
    )?;
    let rows = longest_over_starts(&lines);
    if strict {
        crate::step_line::within_b(&lines, NET_TAG, crate::step_line::Kinds::All)
            .map_err(|e| format!("run W: {e}"))?;
    }
    let rows = if strict {
        steps_verdict_rows(&rows).map_err(|e| format!("run W: {e}"))?
    } else {
        rows
    };
    print_rows(machine, &format!("{tag} run W"), &rows);
    all.push(("W", rows));
    let own = |what: &str| {
        all.iter()
            .find(|(w, _)| *w == what)
            .and_then(|(_, rows)| step_of(rows, OWN_KIND))
            .map(|(ticks, _)| ticks)
            .unwrap_or(0)
    };
    // The longest own step is a rare one, and a run now and then has none of it: the run at 8
    // places is then made again, twice at most. A step that grows with the places stays uneven.
    let mut at_8 = own("s8");
    for again in 1..=EVEN_AGAIN {
        if !strict || netd::choose::flat(at_8, own("s1280")) {
            break;
        }
        println!(
            "net-probe: the longest own step is {} ticks at 256 places and {at_8} at 8: run s8 again ({again} of {EVEN_AGAIN})",
            own("s1280")
        );
        let (_, programs, roles) = acceptance_runs(netd)
            .into_iter()
            .find(|(what, ..)| *what == "s8")
            .ok_or("no run s8")?;
        let name = measured_name(&format!("{tag}-s8-again-{again}"));
        let lines = steps_lines(machine, name, programs, roles, strict)?;
        crate::step_line::within_b(&lines, NET_TAG, crate::step_line::Kinds::All)
            .map_err(|e| format!("run s8 again: {e}"))?;
        let rows = steps_verdict_rows(&longest_over_starts(&lines))
            .map_err(|e| format!("run s8 again: {e}"))?;
        at_8 = at_8.max(step_of(&rows, OWN_KIND).map_or(0, |(ticks, _)| ticks));
    }
    if strict && !netd::choose::flat(at_8, own("s1280")) {
        return Err(format!(
            "the longest step is not even: {} ticks at 256 places, {at_8} at 8 (the spread {} at most)",
            own("s1280"),
            netd::choose::FLATNESS
        ));
    }
    println!(
        "net-probe: the longest own step: s8 {}, s1280 {}, f {}, a {}, w {}, i {}, l {}, r {}, u {}, W {}, C {}, A {}, E {}, x {} (bound {STEP_MAX}, evenness {} at most)",
        own("s8"),
        own("s1280"),
        own("f"),
        own("a"),
        own("w"),
        own("i"),
        own("l"),
        own("r"),
        own("u"),
        own("W"),
        own("C"),
        own("A"),
        own("E"),
        own("x"),
        netd::choose::FLATNESS
    );
    let kind = |run: &str, kind: usize| {
        all.iter()
            .find(|(w, _)| *w == run)
            .and_then(|(_, rows)| step_of(rows, kind))
            .map_or(0, |(ticks, _)| ticks)
    };
    println!(
        "net-probe: CLONE of 64 {}, CLONE_MORE of 64 {} (portion bound {PORTION_MAX}), ABANDON of 4 of 16 operations {}",
        kind("C", CLONE_KIND),
        kind("C", CLONE_MORE_KIND),
        kind("A", ABANDON_KIND)
    );
    println!(
        "net-probe: EXPORT {}, ADOPT {}, BIND {}, the longest own step with the passes that went {}, the step of waking after the time limits {} (bound {STEP_MAX})",
        kind("x", EXPORT_KIND),
        kind("x", ADOPT_KIND),
        kind("x", BIND_KIND),
        kind("x", OWN_KIND),
        longest_named(&pass_run, "wake"),
    );
    println!(
        "net-probe: with the shared buffers (portion {} KiB): SEND {}, RECV {}, BUFFER {}, ABANDON with an unmap {}, the step of departure with an unmap {}; {} (bound {STEP_MAX})",
        netd::ring::BUFFER_PORTION / 1024,
        kind("B", SEND_KIND),
        kind("B", RECV_KIND),
        kind("B", BUFFER_KIND),
        kind("B", ABANDON_KIND),
        longest_named(&buffer_run, "cleanup"),
        buffer_lines(&buffer_run).join("; ")
    );
    if strict && !buffer_run.is_empty() {
        copy_verdict(&buffer_run, netd::ring::BUFFER_PORTION).map_err(|e| format!("run B: {e}"))?;
    }
    if strict && longest_named(&buffer_run, "cleanup") > STEP_MAX {
        return Err(format!(
            "the step of departure with the buffers took {} ticks, {STEP_MAX} at most",
            longest_named(&buffer_run, "cleanup")
        ));
    }
    let by_batch = epoll_set_by_batch(&epoll_run);
    println!(
        "net-probe: EPOLL_SET by batch {by_batch:?}, EPOLL_WAIT of 64 pairs {}, EPOLL_DROP {} (chosen batch {})",
        kind("E", EPOLL_WAIT_KIND),
        kind("E", EPOLL_DROP_KIND),
        proto_net::sockets::EPOLL_BATCH
    );
    println!(
        "net-probe: RECV {} and SEND {} on places with 16 records, the step of waking with records on its places {}, the step of departure of sets {} (bound {STEP_MAX})",
        kind("E", 10),
        kind("E", 8),
        longest_named(&epoll_run, "wake"),
        longest_named(&epoll_run, "cleanup")
    );
    if strict {
        for which in ["wake", "cleanup"] {
            let ticks = longest_named(&epoll_run, which);
            if ticks > STEP_MAX {
                return Err(format!(
                    "the step of {which} took {ticks} ticks, {STEP_MAX} at most"
                ));
            }
        }
        let allowed = epoll_allowed(&by_batch);
        if !allowed.is_empty() {
            println!(
                "net-probe: rows over the budget {} that pass by the allowance of one preemption ({SWITCH_ALLOWANCE}): {allowed:?}",
                netd::choose::BUDGET
            );
        }
        let chosen = epoll_batch_choice(&by_batch);
        if chosen != Some(proto_net::sockets::EPOLL_BATCH) {
            return Err(format!(
                "EPOLL_BATCH is {} but the steps {by_batch:?} choose {chosen:?} (budget {})",
                proto_net::sockets::EPOLL_BATCH,
                netd::choose::BUDGET
            ));
        }
    }
    Ok(all)
}

/// The run under -icount for the ci: the acceptance at the batch and the
/// groups per step the code has.
fn steps(machine: &qemu::Machine) -> Result<(), String> {
    acceptance(machine, "ci", &[], true).map(|_| ())
}

/// The 90th percentiles of the parts of the steps from the lines
/// `net: split <part> n <samples> p50 <..> p90 <..> max <..>`: for each part
/// the line with the most samples, which is the service that ran the load (the
/// one the role `k` restarts has few).
fn split_parts(lines: &[String]) -> Option<netd::choose::Parts> {
    let p90 = |part: &str| -> Option<u64> {
        lines
            .iter()
            .filter_map(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                let [
                    "net:",
                    "split",
                    name,
                    "n",
                    n,
                    "p50",
                    _,
                    "p90",
                    p90,
                    "max",
                    _,
                ] = w.as_slice()
                else {
                    return None;
                };
                (*name == part).then_some((n.parse::<u64>().ok()?, p90.parse::<u64>().ok()?))
            })
            .max_by_key(|&(n, _)| n)
            .map(|(_, p90)| p90)
    };
    Some(netd::choose::Parts {
        fixed_rx: p90("fixed_rx")?,
        fixed_tx: p90("fixed_tx")?,
        frame_rx: p90("frame_rx")?,
        frame_tx: p90("frame_tx")?,
        frame_rx_wire: p90("frame_rx_wire")?,
        frame_tx_wire: p90("frame_tx_wire")?,
        group: p90("group")?,
    })
}

/// `cargo xtask net-probe split`: the breakdown of the steps alone, for the
/// table of an intermediate state of the code.
fn split_only(machine: &qemu::Machine) -> Result<(), String> {
    let lines = steps_lines(
        machine,
        measured_name("split"),
        measured_programs(None, &["split"]),
        Roles::LIMIT,
        false,
    )?;
    let parts = split_parts(&lines).ok_or("no breakdown of the steps in the lines")?;
    println!("net-probe: the parts of the steps, p90 ticks: {parts:?}");
    println!(
        "net-probe: a step of receiving of one frame {}, a step of sending of one group and one frame {} (budget {})",
        parts.receiving(1),
        parts.sending(1, 1),
        netd::choose::BUDGET
    );
    print_rows(machine, "split image", &longest_over_starts(&lines));
    let wire = steps_lines(
        machine,
        measured_name("split-wire"),
        measured_programs(Some("net-wire"), &["split"]),
        Roles::WIRE,
        false,
    )?;
    let echo = wire_echo_lines(
        machine,
        measured_name("split-wire-echo"),
        measured_programs(Some("net-wire-echo"), &["split"]),
        false,
    )?;
    for (what, lines) in [("ping", &wire), ("echo", &echo)] {
        for line in lines.iter().filter(|l| l.starts_with("net: split ")) {
            println!("net-probe on {} ({what}): {line}", machine.name);
        }
    }
    Ok(())
}

/// `cargo xtask net-probe steps`: the measurement that chooses the frames of
/// a step and the groups the pass of sending visits (the rule is
/// `netd::choose`): the image with the breakdown of the step (feature
/// `split`) runs `s` at 256 places, the rule reads the 90th percentiles of its
/// parts, and the acceptance runs at the numbers `netd::ring` has and fails
/// when a measured step passes the bound; the rule's own choice is printed
/// and a difference from the code is a note.
pub fn series(machine: &qemu::Machine) -> Result<(), String> {
    use netd::choose;
    let split_programs = measured_programs(None, &["split"]);
    let lines = steps_lines(
        machine,
        measured_name("split"),
        split_programs,
        Roles::LIMIT,
        false,
    )?;
    for line in lines
        .iter()
        .filter(|l| l.starts_with("net: split "))
        .take(5)
    {
        println!("net-probe on {}: {line}", machine.name);
    }
    let mut parts = split_parts(&lines).ok_or("no breakdown of the step in the lines")?;
    println!("net-probe: the parts of the step, p90 ticks: {parts:?}");
    // The frames of the loop carry no sums; the frames of the wire do. Two
    // images measure the frames of the wire: role `u` (echo requests that fill
    // a frame, both ways) and role `W` (the host's datagrams of 1 514 bytes
    // received and answered); the dearer 90th percentile of each side is the
    // price of the wire.
    let wire_lines = steps_lines(
        machine,
        measured_name("split-wire"),
        measured_programs(Some("net-wire"), &["split"]),
        Roles::WIRE,
        false,
    )?;
    let echo_lines = wire_echo_lines(
        machine,
        measured_name("split-wire-echo"),
        measured_programs(Some("net-wire-echo"), &["split"]),
        false,
    )?;
    let by_ping = split_parts(&wire_lines).ok_or("no breakdown of the wire frames (ping)")?;
    let by_echo = split_parts(&echo_lines).ok_or("no breakdown of the wire frames (echo)")?;
    println!(
        "net-probe: the cost of a frame of the wire, p90 ticks: received {} (ping) and {} (echo), sent {} (ping) and {} (echo)",
        by_ping.frame_rx_wire, by_echo.frame_rx_wire, by_ping.frame_tx_wire, by_echo.frame_tx_wire
    );
    parts.frame_rx_wire = by_ping.frame_rx_wire.max(by_echo.frame_rx_wire);
    parts.frame_tx_wire = by_ping.frame_tx_wire.max(by_echo.frame_tx_wire);
    println!("net-probe: the parts the rule reads: {parts:?}");
    // The step the constant `netd::ring::TX_SOFT_MEASURED` is set from: the margin less the
    // measured group, the measured sent frame and the measured fixed part.
    println!(
        "net-probe: the step of sending with a second group: group {} + sent frame {} + fixed {} ticks (p90); the room for TX_SOFT_MEASURED is {} (the code has {}, TX_GROUP_TICKS {}, WIRE_TX_FRAME_TICKS {}, TX_FIXED_TICKS {})",
        parts.group,
        parts.tx_price(),
        parts.fixed_tx,
        parts.tx_soft_room(),
        netd::ring::TX_SOFT_MEASURED,
        netd::ring::TX_GROUP_TICKS,
        netd::ring::WIRE_TX_FRAME_TICKS,
        netd::ring::TX_FIXED_TICKS
    );
    // How often the second group of sending ran and how often the share held it back, per run.
    for (what, run) in [
        ("s", &lines),
        ("wire", &wire_lines),
        ("wire-echo", &echo_lines),
    ] {
        for line in run
            .iter()
            .filter(|l| l.contains("net: split second_group "))
        {
            println!("net-probe: second group of sending ({what}): {line}");
        }
    }
    // The checks between the rule and the constants of the code. Each failure is printed as it
    // is found and returned at the end, after the acceptance, so that the measured steps stay
    // in the log. The rule on the constants must give the numbers of the code. A measured
    // 90th percentile above its constant is a warning (the target); it fails only when the
    // step would pass the bound, which the ceilings derive from the constants.
    let mut strict_errors: Vec<String> = Vec::new();
    let mut fail = |message: String| {
        println!("net-probe: FAIL: {message}");
        strict_errors.push(message);
    };
    let in_code = choose::Choice {
        receive: netd::ring::STEP_RX,
        groups: netd::ring::EGRESS_GROUPS,
        send: netd::ring::STEP_TX,
    };
    match choose::choose(&choose::Parts::of_ring()) {
        Ok(c) if c == in_code => {}
        other => fail(format!(
            "the rule on the constants of netd::ring gives {other:?}; netd::ring has {in_code:?}"
        )),
    }
    let ceilings = choose::Ceilings::of_ring();
    for (what, measured, constant, ceiling) in [
        (
            "a received frame of the wire (WIRE_FRAME_TICKS)",
            parts.frame_rx_wire,
            netd::ring::WIRE_FRAME_TICKS as u64,
            ceilings.frame_rx_wire,
        ),
        (
            "a sent frame of the wire (WIRE_TX_FRAME_TICKS)",
            parts.frame_tx_wire,
            netd::ring::WIRE_TX_FRAME_TICKS as u64,
            ceilings.frame_tx_wire,
        ),
        (
            "the pass over a group (TX_GROUP_TICKS)",
            parts.group,
            netd::ring::TX_GROUP_TICKS as u64,
            ceilings.group,
        ),
        (
            "the fixed part of a step of sending (TX_FIXED_TICKS)",
            parts.fixed_tx,
            netd::ring::TX_FIXED_TICKS as u64,
            ceilings.fixed_tx,
        ),
    ] {
        if measured > ceiling {
            fail(format!(
                "{what} costs {measured} ticks (p90), over {constant} and over {ceiling}, where the step passes the bound {}",
                choose::BOUND
            ));
        } else if measured > constant {
            println!(
                "net-probe: warning: {what} costs {measured} ticks (p90), over {constant} (the step stays under the bound up to {ceiling})"
            );
        }
    }
    let choice = match choose::choose(&parts) {
        Ok(choice) => choice,
        Err(stop) => {
            // The gate is not passed. For the expert's note: the steps of the
            // smallest choice in the acceptance runs, which nothing in the
            // code adopts.
            println!(
                "net-probe: the gate is not passed: a step of receiving of one frame {} ticks, a step of sending of one group and one frame {} (budget {})",
                stop.receiving,
                stop.sending,
                choose::BUDGET
            );
            acceptance(machine, "smallest", &choice_features(1, 1, 1), false)?;
            return Err("the gate is not passed; the stage waits for the expert".to_owned());
        }
    };
    println!(
        "net-probe: receiving {} frames, sending {} frames in {} groups (estimates {} and {} ticks, budget {})",
        choice.receive,
        choice.send,
        choice.groups,
        parts.receiving(choice.receive),
        parts.sending(choice.groups, choice.send),
        choose::BUDGET
    );
    // The code's own numbers are what ships, so the acceptance runs at them and
    // judges the measured steps against the bound. The rule's choice is an
    // estimate from 90th percentiles with a margin of 15 percent: when it picks
    // smaller numbers than the code has, the prices of the frames of the wire
    // have grown since the code adopted its numbers, and the note says so.
    if in_code != choice {
        println!(
            "net-probe: note: the rule picks {choice:?}; netd::ring has {in_code:?} (estimates {} and {} ticks against the budget {}); the acceptance judges the measured steps of the code",
            parts.receiving(in_code.receive),
            parts.sending(in_code.groups, in_code.send),
            choose::BUDGET
        );
    }
    acceptance(
        machine,
        "code",
        &choice_features(in_code.receive, in_code.groups, in_code.send),
        true,
    )?;
    portion_series(machine)?;
    if strict_errors.is_empty() {
        Ok(())
    } else {
        Err(strict_errors.join("; "))
    }
}

/// The lines of a run of role `B` about the buffers: the quota of the service
/// at the first and the sixty-fourth, and the role's own line.
fn buffer_lines(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter(|l| l.starts_with("net: buffers ") || l.starts_with(BUFFERS_PREFIX))
        .map(String::as_str)
        .collect()
}

/// The portion of the service and the most bytes one request with a cell
/// copied, from the line `net: buffer portion P largest copy L` (the largest
/// L of the run).
fn largest_copy(lines: &[String]) -> Option<(usize, usize)> {
    lines
        .iter()
        .filter_map(|l| {
            let rest = l.strip_prefix("net: buffer portion ")?;
            let (portion, largest) = rest.split_once(" largest copy ")?;
            Some((portion.parse().ok()?, largest.parse().ok()?))
        })
        .max_by_key(|&(_, largest)| largest)
}

/// A request with a cell copied more than the portion of the service, or the
/// service has another portion than `portion`.
fn copy_verdict(lines: &[String], portion: usize) -> Result<(), String> {
    match largest_copy(lines) {
        Some((p, largest)) if p == portion && largest <= portion => Ok(()),
        Some((p, largest)) => Err(format!(
            "a request with a cell copied {largest} bytes; the portion is {p} ({portion} built)"
        )),
        None => Err("no line of the copies of the shared buffers".to_owned()),
    }
}

/// The 90th percentile of a part of the breakdown (`net: split <part> n ..
/// p90 ..`) in the line with the most samples.
fn split_p90(lines: &[String], part: &str) -> Option<u64> {
    lines
        .iter()
        .filter_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            match words.as_slice() {
                [
                    "net:",
                    "split",
                    name,
                    "n",
                    n,
                    "p50",
                    _,
                    "p90",
                    p90,
                    "max",
                    _,
                ] if *name == part => Some((n.parse::<u64>().ok()?, p90.parse::<u64>().ok()?)),
                _ => None,
            }
        })
        .max_by_key(|&(n, _)| n)
        .map(|(_, p90)| p90)
}

/// The feature of the service that builds the portion `bytes`.
fn portion_feature(bytes: usize) -> &'static str {
    match bytes {
        16_384 => "portion-16",
        8_192 => "portion-8",
        _ => "portion-4",
    }
}

/// The measurement that chooses the portion of a copy of the shared buffer
/// (`netd::ring::BUFFER_PORTION`): the roles `G` and `B` under -icount with
/// the service built at each of `netd::choose::PORTIONS` (and the breakdown
/// of the copies), the longest steps of SEND and RECV with a cell, and the
/// rule `netd::choose::portion`. Fails when the code has another portion.
pub fn portion_series(machine: &qemu::Machine) -> Result<usize, String> {
    let mut rows = Vec::new();
    for bytes in netd::choose::PORTIONS {
        let features: &'static [&'static str] =
            Box::leak(vec!["split", portion_feature(bytes)].into_boxed_slice());
        let lines = steps_lines(
            machine,
            measured_name(&format!("portion-{}", bytes / 1024)),
            measured_programs(Some("net-buffers"), features),
            Roles::BUFFERS,
            true,
        )?;
        copy_verdict(&lines, bytes).map_err(|e| format!("portion {bytes}: {e}"))?;
        let longest = longest_over_starts(&lines);
        let send = step_of(&longest, SEND_KIND).map_or(0, |(t, _)| t);
        let recv = step_of(&longest, RECV_KIND).map_or(0, |(t, _)| t);
        println!(
            "net-probe: portion {} KiB: SEND {send}, RECV {recv}, buf_copy_tx p90 {}, buf_copy_rx p90 {}, BUFFER {}, ABANDON {}, departure {} (budget {})",
            bytes / 1024,
            split_p90(&lines, "buf_copy_tx").unwrap_or(0),
            split_p90(&lines, "buf_copy_rx").unwrap_or(0),
            step_of(&longest, BUFFER_KIND).map_or(0, |(t, _)| t),
            step_of(&longest, ABANDON_KIND).map_or(0, |(t, _)| t),
            longest_named(&lines, "cleanup"),
            netd::choose::BUDGET
        );
        // The breakdown makes CONFIG print its lines, a long step of its own:
        // the bound of every step is the acceptance's (run `B`, no breakdown).
        rows.push((bytes, send, recv));
    }
    let chosen = netd::choose::portion(&rows)
        .ok_or_else(|| format!("no portion fits the budget: {rows:?}"))?;
    println!(
        "net-probe: the portion of a copy of the shared buffer is {} KiB",
        chosen / 1024
    );
    if chosen != netd::ring::BUFFER_PORTION {
        return Err(format!(
            "the measurement chooses a portion of {chosen} bytes; netd::ring has {}",
            netd::ring::BUFFER_PORTION
        ));
    }
    Ok(chosen)
}

/// The features of the service that build the choice: the frames of receiving
/// (`batch-N`), the groups per step (`egress-N`) and the frames of sending
/// (`send-N`); the chosen values are the defaults of the code.
fn choice_features(receive: usize, groups: usize, send: usize) -> Vec<&'static str> {
    let mut features = Vec::new();
    features.extend(match receive {
        16 => Some("batch-16"),
        8 => Some("batch-8"),
        4 => Some("batch-4"),
        1 => Some("batch-1"),
        _ => None,
    });
    features.extend(match groups {
        1 => Some("egress-1"),
        4 => Some("egress-4"),
        _ => None,
    });
    features.extend(match send {
        16 => Some("send-16"),
        8 => Some("send-8"),
        4 => Some("send-4"),
        2 => Some("send-2"),
        _ => None,
    });
    features
}

/// The Virtio driver shares the stack points and receives no ENA mappings.
pub fn timeline_virtio() -> Result<(), String> {
    const IMAGE: [ImageProgram; 6] = {
        let mut programs = PROGRAMS;
        programs[4].3 = &["probe", "timeline"];
        programs
    };
    run(
        &qemu::VIRT,
        "boot-net-probe.img",
        &IMAGE,
        Mode::Dhcp,
        Roles::LIMIT,
        false,
    )
}

/// `cargo xtask net-probe [MACHINE]` and the job of `ci`: the three runs.
/// The steps run needs the emulation's own clock, so it runs on QEMU's
/// TCG only.
pub fn probe(machine: &qemu::Machine) -> Result<(), String> {
    // On the machine with an ITS the device is the function with MSI-X: the
    // images of one device, with the lease and with the static address.
    if machine.msi() {
        for (name, mode) in [
            ("boot-net-probe-its.img", Mode::Dhcp),
            ("boot-net-probe-its-static.img", Mode::Static),
        ] {
            run(machine, name, &ITS_PROGRAMS, mode, Roles::LIMIT, false)?;
        }
        return Ok(());
    }
    run(
        machine,
        "boot-net-probe.img",
        &PROGRAMS,
        Mode::Dhcp,
        Roles::LIMIT,
        false,
    )?;
    run(
        machine,
        "boot-net-probe-static.img",
        &PROGRAMS,
        Mode::Static,
        Roles::LIMIT,
        false,
    )?;
    run(
        machine,
        "boot-net-probe-two.img",
        &TWO_PROGRAMS,
        Mode::Dhcp,
        Roles::NONE,
        true,
    )?;
    if !machine.is_hvf() {
        steps(machine)?;
    }
    Ok(())
}

fn pad_programs(mut programs: [ImageProgram; 6]) -> [ImageProgram; 6] {
    programs
        .iter_mut()
        .find(|p| p.0 == "netd")
        .expect("netd in net probe")
        .3 = &["probe-zc-pad"];
    programs
}

/// The line `netd` with the feature `census-count` prints for a walk of its connections.
const CENSUS_WALK: &str = "net: census walk";

/// What `net-census` reads: no walk between the listener of the role `n` and its first STATS, and
/// a walk after it.
fn census_verdict(lines: &[String]) -> Result<(usize, usize), String> {
    let at = |mark: &str| {
        lines
            .iter()
            .position(|l| l.contains(mark))
            .ok_or_else(|| format!("no line `{mark}`"))
    };
    let (idle, asks) = (at("net-probe: census idle")?, at("net-probe: census asks")?);
    let walks = |part: &[String]| part.iter().filter(|l| l.contains(CENSUS_WALK)).count();
    let unasked = walks(&lines[idle..asks]);
    if unasked != 0 {
        return Err(format!(
            "{unasked} walks of the connections with no STATS asked"
        ));
    }
    at("net-probe: census ok")?;
    match walks(&lines[asks..]) {
        0 => Err("no walk of the connections after a STATS".into()),
        asked => Ok((unasked, asked)),
    }
}

/// `cargo xtask net-census [break|counted-early]`: the network service walks its connections when STATS is
/// asked and at no other time. `netd` prints a line for each walk (`census-count`), and the role
/// `n` of `net-probe` idles for 10 s and asks STATS twice. `break` builds `netd` with
/// `break-census-unasked`, and the walks of the idle time must be found; `counted-early` builds
/// it with `break-census-counted-early`, and the role must refuse the first reply.
pub fn net_census(args: &[String]) -> Result<(), String> {
    const fn programs(netd: &'static [&'static str]) -> [ImageProgram; 6] {
        [
            (
                "init",
                "init",
                INIT_STACK_SIZE,
                &["table-net-probe", "net-census"],
            ),
            RAM,
            RNG,
            ENTROPY,
            ("netd", "netd", NETD_STACK_SIZE, netd),
            ("net-probe", "net-probe", PROBE_STACK_SIZE, &[]),
        ]
    }
    const ASKED: [ImageProgram; 6] = programs(&["probe", "census-count"]);
    const UNASKED: [ImageProgram; 6] = programs(&["probe", "census-count", "break-census-unasked"]);
    const EARLY: [ImageProgram; 6] =
        programs(&["probe", "census-count", "break-census-counted-early"]);
    let (name, programs, broken) = match args {
        [] => ("boot-net-census.img", &ASKED, false),
        [a] if a == "break" => ("boot-net-census-break.img", &UNASKED, true),
        [a] if a == "counted-early" => ("boot-net-census-early.img", &EARLY, true),
        _ => return Err("usage: cargo xtask net-census [break|counted-early]".into()),
    };
    let early = name == "boot-net-census-early.img";
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[]));
    let output = run_until(
        cmd,
        crate::BOOT_TIMEOUT * 4,
        Some(ENDED_PREFIX),
        &kernel.elf,
    )?;
    match (census_verdict(&output.lines), broken) {
        (Ok((_, asked)), false) => {
            println!("net-census: no walk in 10 s with no STATS asked, {asked} after: ok");
            Ok(())
        }
        (Err(e), false) => Err(format!("net-census: {e}")),
        (Err(e), true) if !early && e.ends_with("with no STATS asked") => {
            println!("net-census break: caught: {e}");
            Ok(())
        }
        (Err(_), true)
            if early
                && output
                    .lines
                    .iter()
                    .any(|l| l.contains("the first STATS counts before any walk")) =>
        {
            println!("net-census counted-early: caught");
            Ok(())
        }
        (Err(e), true) => Err(format!("net-census break: failed for another reason: {e}")),
        (Ok(_), true) => Err("net-census break: the check passed".into()),
    }
}

/// `cargo xtask net-probe [MACHINE]`: the machine is `tcg` (the default),
/// `hvf` or the name of one of qemu::MACHINES; `steps` is the measurement.
pub fn command(args: &[String]) -> Result<(), String> {
    if args == ["zc-pad"] {
        static IMAGE: std::sync::LazyLock<[ImageProgram; 6]> =
            std::sync::LazyLock::new(|| pad_programs(PROGRAMS));
        return run(
            &qemu::VIRT,
            "boot-net-probe.img",
            &*IMAGE,
            Mode::Dhcp,
            Roles::LIMIT,
            false,
        );
    }
    // `steps RECEIVE GROUPS SEND`: the acceptance runs at that choice, read
    // without judging them (for the note of the expert).
    if let [first, receive, groups, send] = args
        && first == "steps"
    {
        let number = |text: &String, what: &str| -> Result<usize, String> {
            text.parse().map_err(|_| format!("{what} is a number"))
        };
        let (receive, groups, send) = (
            number(receive, "RECEIVE")?,
            number(groups, "GROUPS")?,
            number(send, "SEND")?,
        );
        let features: &'static [&'static str] =
            Box::leak(choice_features(receive, groups, send).into_boxed_slice());
        let tag: &'static str = Box::leak(format!("r{receive}g{groups}s{send}").into_boxed_str());
        return acceptance(&qemu::VIRT, tag, features, false).map(|_| ());
    }
    // `role NAME`: one run of the acceptance (s1280, s8, f, a, w, i, l or r),
    // judged; for the deliberate breakages.
    if let [first, name] = args
        && first == "role"
    {
        if name == "W" {
            let lines = wire_echo_lines(
                &qemu::VIRT,
                measured_name("role-W"),
                measured_programs(Some("net-wire-echo"), &[]),
                true,
            )?;
            crate::step_line::within_b(&lines, NET_TAG, crate::step_line::Kinds::All)
                .map_err(|e| format!("run W: {e}"))?;
            let rows = steps_verdict_rows(&longest_over_starts(&lines))
                .map_err(|e| format!("run W: {e}"))?;
            print_rows(&qemu::VIRT, "role W", &rows);
            return Ok(());
        }
        let (what, programs, roles) = acceptance_runs(&[])
            .into_iter()
            .find(|(what, ..)| what == name)
            .ok_or_else(|| format!("no role {name}"))?;
        let rows = steps_run(
            &qemu::VIRT,
            measured_name(&format!("role-{what}")),
            programs,
            roles,
            true,
        )?;
        let rows = steps_verdict_rows(&rows).map_err(|e| format!("run {what}: {e}"))?;
        print_rows(&qemu::VIRT, &format!("role {what}"), &rows);
        return Ok(());
    }
    // `two-steps`: the image of two devices under -icount, judged by the
    // same bound as the others.
    if args == ["two-steps"] {
        let lines = steps_lines_with(
            &qemu::VIRT,
            "boot-net-steps-two.img",
            &TWO_STEPS_PROGRAMS,
            Roles::NONE,
            true,
            true,
        )?;
        let rows = steps_verdict(&lines).map_err(|e| format!("two devices: {e}"))?;
        print_rows(&qemu::VIRT, "two devices", &rows);
        return Ok(());
    }
    if args == ["split"] {
        return split_only(&qemu::VIRT);
    }
    // `portion`: the measurement of the portion of a copy of the shared
    // buffer alone (`series` runs it too).
    if args == ["portion"] {
        return portion_series(&qemu::VIRT).map(drop);
    }
    let (steps, args) = match args.split_first() {
        Some((first, rest)) if first == "steps" => (true, rest),
        _ => (false, args),
    };
    let machine = match args {
        [] => &qemu::VIRT,
        [name] => match name.as_str() {
            "hvf" => &qemu::HVF_V3,
            "tcg" => &qemu::VIRT,
            other => qemu::machine(Some(&other.to_owned()))?,
        },
        _ => return Err("usage: cargo xtask net-probe [steps] [hvf|tcg|MACHINE]".to_owned()),
    };
    if machine.is_hvf() {
        crate::hvf_host().map_err(|why| format!("net-probe on {}: {why}", machine.name))?;
    }
    if steps {
        if machine.is_hvf() {
            return Err(
                "the measurement of the steps needs the emulation's clock (tcg)".to_owned(),
            );
        }
        return series(machine);
    }
    probe(machine)?;
    if machine.is_hvf() {
        rates(machine)?;
    }
    Ok(())
}

/// The rates of the loopback through the service on the machine (role `e`).
fn rates(machine: &qemu::Machine) -> Result<(), String> {
    static ECHO: [ImageProgram; 6] = [
        (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-net-probe", "net-echo"],
        ),
        RAM,
        RNG,
        ENTROPY,
        ("netd", "netd", NETD_STACK_SIZE, &["probe"]),
        ("net-probe", "net-probe", PROBE_STACK_SIZE, &[]),
    ];
    let kernel = probe_kernel(&ECHO)?;
    let image = build_boot_image("boot-net-echo.img", &ECHO, BOOT_PROFILE)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[]));
    let mut run = Run::start(cmd, Input::Null)?;
    let within = Duration::from_secs(90);
    let result = run.expect_line(ENDED, |l| l.starts_with(ENDED_PREFIX), within);
    let outcome = run.stop();
    result.map_err(|e| format!("net-probe echo on {}: {e}", machine.name))?;
    let echo: Vec<&String> = outcome
        .lines
        .iter()
        .filter(|l| l.starts_with("net-probe: echo "))
        .collect();
    if echo.len() != 2 {
        return Err(format!(
            "net-probe echo: {} lines of rates, 2 expected",
            echo.len()
        ));
    }
    for line in echo {
        println!("net-probe on {}: {line}", machine.name);
    }
    Ok(())
}

/// The network service has told that its switch thread and its stack run under their kernel
/// budgets (`budgets.rs`): a service whose budget is refused does not start, and one that took
/// none would leave the levels below it without protection; the same for the request threads of
/// the RAM file, pipe and terminal services (`rt::budget`).
pub fn require_budget_lines(lines: &[String]) -> Result<(), String> {
    for what in ["the switch", "the stack"] {
        let wanted = format!("net: {what} runs under its budget");
        if !lines.iter().any(|l| l.contains(&wanted)) {
            return Err(format!("no line {wanted:?}: the service runs unbudgeted"));
        }
    }
    // The RAM, pipe and terminal services of the image tell the same of their request threads.
    crate::service_budget::require_service_budget_lines(lines)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_margin_is_ten_percent_under_the_bound_and_names_the_kinds_above_it() {
        assert_eq!(STEP_MAX, 18_369);
        assert_eq!(STEP_MARGIN, 16_500);
        let rows = [
            (65, 14_440, 0),
            (21, 16_501, 0),
            (25, 9_000, 0),
            (67, 15_096, 0),
        ];
        assert_eq!(
            three_longest(&rows),
            [(21, 16_501), (67, 15_096), (65, 14_440)]
        );
        let lines = margin_lines("run B", &rows);
        assert!(lines[0].contains("kind 21 16501, kind 67 15096, kind 65 14440"));
        assert_eq!(lines.len(), 2);
        assert!(lines[1].starts_with("warning:") && lines[1].contains("kind 21"));
        // At the margin and under it: no warning.
        let calm = [(21, 16_500, 0), (65, 100, 0)];
        assert_eq!(margin_lines("run B", &calm).len(), 1);
        assert!(three_longest(&[]).is_empty());
    }

    use super::*;

    #[test]
    fn a_line_of_the_client_cut_or_glued_by_the_service_still_holds_its_marker() {
        let long = "net-probe: after restart config 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3 mac 52:54:00:12:34:56";
        // Whole, after the start of a line of the service, and cut in the middle by one.
        assert!(marker_in(long, long));
        assert!(marker_in(
            &format!("net: frames rx 304 tx 307 listen{long}"),
            long
        ));
        let head =
            "net-probe: after restart config 10.0.2.15/24 gw 10.0.2.2 dnnet: frames rx 2 tx 4";
        assert!(!marker_in(head, long));
        let recovered =
            qemu::rejoin_lines(&[head.into(), "s 10.0.2.3 mac 52:54:00:12:34:56".into()]);
        assert!(recovered.iter().any(|l| marker_in(l, long)));
        assert!(!marker_in(&format!("{}wrong MAC", &long[..59]), long));
        // Another line of the client, or a short line cut short, is not it.
        assert!(!marker_in(
            "net-probe: config 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3",
            long
        ));
        assert!(!marker_in("net-probe: timers", "net-probe: timers ok"));
    }

    const COUNTERS: &str = "martian 0 listen_short 0 syn_dropped 0 set_barred 0 syn_stray 0 orphan_reused 0 bad_sum 0 demux_probe 2";

    fn good_run(mode: Mode) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let address = match mode {
            Mode::Dhcp => LEASE,
            Mode::Static => STATIC,
        };
        let dhcp = if mode == Mode::Dhcp { 3 } else { 0 };
        let places = SOCKETS_LIMIT;
        for round in 0..2 {
            lines.push(DEVICE_LINE.to_owned());
            lines.push(address.to_owned());
            if round == 0 {
                lines.push("net: prof 1 step_rx 4 step_tx 3 step_wake 0".to_owned());
                lines.push("net: prof 1 ring_max 7 call_max 9 c5 2".to_owned());
                lines.push(CONFIG.to_owned());
                lines.push(format!("{FRAMES}12 tx 9 dhcp {dhcp} dropped 0 {COUNTERS}"));
                lines.push(PINGS.to_owned());
                lines.push(BIND.to_owned());
                lines.push(format!("net-probe: sockets {places} ok"));
                lines.push(format!("{RTT}900 us median 300 us"));
                lines.push(KILLED.to_owned());
                lines.push(
                    "init: net ended: fault ESR=0x1 FAR=0x0 ELR=0x2; restarts in 100 ms".to_owned(),
                );
            }
        }
        lines.push(CONFIG_AFTER.to_owned());
        lines.push(PINGS_AFTER.to_owned());
        lines.push(OK.to_owned());
        lines.push(ENDED.to_owned());
        lines
    }

    fn two_run() -> Vec<String> {
        let mut lines = good_run(Mode::Dhcp);
        for _ in 0..2 {
            lines.push(DEVICE_LINE_TWO.to_owned());
            lines.push(LEASE_TWO.to_owned());
            lines.push("virtio-net1: first interrupt".to_owned());
            lines.push("virtio-net: first interrupt".to_owned());
        }
        lines
    }

    #[test]
    fn a_bell_for_each_frame_fails_the_run() {
        let line = |b: u64, f: u64| format!("net: bells tx {b} frames {f}");
        assert!(bells_serve_frames(&[line(300, 2304)]).is_ok());
        assert!(bells_serve_frames(&[line(2304, 2304)]).is_err());
        assert!(bells_serve_frames(&[line(1900, 2304)]).is_err());
        assert!(
            bells_serve_frames(&[line(4, 4)]).is_ok(),
            "few frames say nothing"
        );
        assert!(bells_serve_frames(&["net: bells tx x frames 4".to_owned()]).is_err());
        assert!(bells_serve_frames(&["net: frames rx 1".to_owned()]).is_ok());
    }

    #[test]
    fn a_run_of_two_devices_needs_the_lines_of_both() {
        assert_eq!(two_verdict(&two_run()), Ok(()));
        for marker in [
            DEVICE_LINE_TWO,
            LEASE_TWO,
            "virtio-net1: first interrupt",
            "virtio-net: first interrupt",
        ] {
            let mut lines = two_run();
            let at = lines.iter().position(|l| l == marker).unwrap();
            lines.remove(at);
            assert!(
                two_verdict(&lines).unwrap_err().contains(marker),
                "{marker}"
            );
        }
        // The second user network's lease is not the first's.
        assert!(two_verdict(&good_run(Mode::Dhcp)).is_err());
    }

    #[test]
    fn the_second_device_sits_on_the_transport_of_init_s_table() {
        let args = qemu::net_two(Some(4321)).join(" ");
        assert!(args.contains("hostfwd=tcp:127.0.0.1:4321-10.0.3.15:81"));
        assert!(!qemu::net_two(None).join(" ").contains("hostfwd"));
        assert!(args.contains("bus=virtio-mmio-bus.14"));
        assert!(args.contains(&format!("mac={}", qemu::NET_MAC_TWO)));
        assert!(args.contains("net=10.0.3.0/24"));
        assert_eq!(TWO_PROGRAMS[0].3, &["table-net-probe-two"]);
        assert_eq!(TWO_STEPS_PROGRAMS[4].3, &["probe", "steps"]);
    }

    #[test]
    fn a_run_with_every_line_passes() {
        assert_eq!(
            verdict(&good_run(Mode::Dhcp), Mode::Dhcp, Roles::LIMIT),
            Ok(())
        );
        assert_eq!(
            verdict(&good_run(Mode::Static), Mode::Static, Roles::LIMIT),
            Ok(())
        );
    }

    #[test]
    fn a_missing_line_is_named() {
        for marker in [
            DEVICE_LINE,
            LEASE,
            CONFIG,
            PINGS,
            KILLED,
            CONFIG_AFTER,
            PINGS_AFTER,
            OK,
            BIND,
        ] {
            let mut lines = good_run(Mode::Dhcp);
            let at = lines.iter().rposition(|l| l == marker).unwrap();
            lines.remove(at);
            assert!(
                verdict(&lines, Mode::Dhcp, Roles::LIMIT)
                    .unwrap_err()
                    .contains(marker),
                "{marker}"
            );
        }
    }

    #[test]
    fn a_failure_of_the_client_is_the_verdict() {
        let mut lines = good_run(Mode::Dhcp);
        lines.push("net-probe: failed: a PING of the gateway failed".to_owned());
        assert!(
            verdict(&lines, Mode::Dhcp, Roles::LIMIT)
                .unwrap_err()
                .contains("PING")
        );
    }

    #[test]
    fn dhcp_must_send_frames_and_a_static_run_none() {
        let mut lines = good_run(Mode::Dhcp);
        for l in lines.iter_mut().filter(|l| l.starts_with(FRAMES)) {
            *l = format!("{FRAMES}12 tx 9 dhcp 1 dropped 0 {COUNTERS}");
        }
        assert!(
            verdict(&lines, Mode::Dhcp, Roles::LIMIT)
                .unwrap_err()
                .contains("DHCP")
        );
        // The line of the other way to get an address is a fault.
        let mut lines = good_run(Mode::Static);
        lines.push(LEASE.to_owned());
        assert!(verdict(&lines, Mode::Static, Roles::LIMIT).is_err());
        let mut lines = good_run(Mode::Static);
        for l in lines.iter_mut().filter(|l| l.starts_with(FRAMES)) {
            *l = format!("{FRAMES}12 tx 9 dhcp 2 dropped 0 {COUNTERS}");
        }
        assert!(
            verdict(&lines, Mode::Static, Roles::LIMIT)
                .unwrap_err()
                .contains("static")
        );
    }

    #[test]
    fn a_profile_snapshot_must_come_whole() {
        let lines = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(
            profile_records(&lines(&[
                "net: prof 1 step_rx 4 x 5",
                "net: prof 1 call_max 9 c5 2"
            ]))
            .is_ok()
        );
        // A record lost from the middle of the ring leaves no call_max.
        assert!(profile_records(&lines(&["net: prof 1 step_rx 4"])).is_err());
        // A record cut in the middle of a pair.
        assert!(profile_records(&lines(&["net: prof 1 step_rx 4 x"])).is_err());
        assert!(profile_records(&lines(&["net: prof 1 step_rx 4 x 5z"])).is_err());
        assert!(profile_records(&[]).is_err());
        let long = format!("net: prof 1 step_rx 4 {}", "a 1 ".repeat(20));
        assert!(profile_records(&lines(&[&long])).is_err());
    }

    #[test]
    fn a_bad_sum_or_a_long_chain_is_a_fault() {
        let mut lines = good_run(Mode::Dhcp);
        let at = lines.iter().position(|l| l.starts_with(FRAMES)).unwrap();
        lines[at] = format!(
            "{FRAMES}12 tx 9 dhcp 3 dropped 0 martian 0 listen_short 0 syn_dropped 0 set_barred 0 syn_stray 0 orphan_reused 0 bad_sum 1 demux_probe 2"
        );
        assert!(
            verdict(&lines, Mode::Dhcp, Roles::LIMIT)
                .unwrap_err()
                .contains("counted")
        );
        lines[at] = format!(
            "{FRAMES}12 tx 9 dhcp 3 dropped 0 martian 0 listen_short 0 syn_dropped 0 set_barred 0 syn_stray 0 orphan_reused 0 bad_sum 0 demux_probe 25"
        );
        assert!(
            verdict(&lines, Mode::Dhcp, Roles::LIMIT)
                .unwrap_err()
                .contains("walked")
        );
    }

    #[test]
    fn the_roles_f_a_and_w_name_their_lines() {
        for (roles, line) in [
            (Roles::FULL_BATCH, FULL_BATCH),
            (Roles::ALL_GROUPS, ALL_GROUPS),
            (Roles::WAKES, WAKES),
        ] {
            let mut lines = good_run(Mode::Dhcp);
            lines.retain(|l| !l.starts_with("net-probe: sockets") && l != BIND);
            assert!(
                verdict(&lines, Mode::Dhcp, roles)
                    .unwrap_err()
                    .contains(line)
            );
            lines.push(line.to_owned());
            assert_eq!(verdict(&lines, Mode::Dhcp, roles), Ok(()));
        }
    }

    #[test]
    fn the_roles_g_and_b_name_their_lines() {
        let mut lines = good_run(Mode::Dhcp);
        lines.retain(|l| !l.starts_with("net-probe: sockets") && l != BIND);
        assert!(
            verdict(&lines, Mode::Dhcp, Roles::BUFFERS)
                .unwrap_err()
                .contains("portion ok")
        );
        lines.push("net-probe: portion ok 1048576 buffered 2048 KiB".to_owned());
        assert!(
            verdict(&lines, Mode::Dhcp, Roles::BUFFERS)
                .unwrap_err()
                .contains("buffers ok")
        );
        lines.push("net-probe: buffers ok 64 then 64, object mappings 65".to_owned());
        assert_eq!(verdict(&lines, Mode::Dhcp, Roles::BUFFERS), Ok(()));
        assert_eq!(
            split_p90(
                &[
                    "net: split buf_copy_tx n 3 p50 256 p90 512 max 600".to_owned(),
                    "net: split buf_copy_tx n 90 p50 256 p90 3584 max 4000".to_owned(),
                ],
                "buf_copy_tx"
            ),
            Some(3584)
        );
        assert_eq!(portion_feature(netd::ring::BUFFER_PORTION), "portion-16");
        let copies = |line: &str| vec!["x".to_owned(), line.to_owned()];
        assert_eq!(
            copy_verdict(&copies("net: buffer portion 4096 largest copy 4096"), 4096),
            Ok(())
        );
        assert!(
            copy_verdict(&copies("net: buffer portion 4096 largest copy 16384"), 4096).is_err()
        );
        assert!(
            copy_verdict(&copies("net: buffer portion 16384 largest copy 4096"), 4096).is_err()
        );
        assert!(copy_verdict(&[], 4096).is_err());
    }

    #[test]
    fn a_dropped_frame_of_the_loop_is_a_fault() {
        let mut lines = good_run(Mode::Dhcp);
        let at = lines.iter().position(|l| l.starts_with(FRAMES)).unwrap();
        lines[at] = format!(
            "{FRAMES}12 tx 9 dhcp 3 dropped 1 martian 0 listen_short 0 syn_dropped 0 set_barred 0 syn_stray 0 orphan_reused 0 bad_sum 0 demux_probe 2"
        );
        assert!(
            verdict(&lines, Mode::Dhcp, Roles::LIMIT)
                .unwrap_err()
                .contains("counted")
        );
    }

    #[test]
    fn the_roles_i_l_and_r_name_their_lines() {
        for (roles, line) in [
            (Roles::IDLE, IDLE),
            (Roles::LISTENERS, LISTENERS),
            (
                Roles::TIMERS,
                "net-probe: timers ok (a segment sent again after 1004 ms)",
            ),
        ] {
            let mut lines = good_run(Mode::Dhcp);
            lines.retain(|l| !l.starts_with("net-probe: sockets") && l != BIND);
            assert!(verdict(&lines, Mode::Dhcp, roles).is_err());
            lines.push(line.to_owned());
            if roles.timers {
                // A PING that timed out with a request left in the queue is no good.
                assert!(verdict(&lines, Mode::Dhcp, roles).is_err());
                lines.push("net: ping timed out, 1 echo requests queued".to_owned());
                assert!(verdict(&lines, Mode::Dhcp, roles).is_err());
                lines.push(PING_TIMED_OUT.to_owned());
            }
            assert_eq!(verdict(&lines, Mode::Dhcp, roles), Ok(()));
        }
    }

    #[test]
    fn the_time_of_the_first_connect_is_read() {
        let lines = vec!["net-probe: loopback connect 1523 us".to_owned()];
        assert_eq!(loopback_connect(&lines), Some(1523));
        assert_eq!(loopback_connect(&[]), None);
    }

    #[test]
    fn the_parts_of_the_step_are_read_as_the_largest_p90_of_the_run() {
        let line =
            |part: &str, p90: u64| format!("net: split {part} n 100 p50 100 p90 {p90} max 9999");
        let mut lines: Vec<String> = [
            ("fixed_rx", 5000),
            ("fixed_tx", 6000),
            ("frame_rx", 1800),
            ("frame_tx", 1500),
            ("frame_rx_wire", 3100),
            ("frame_tx_wire", 2900),
            ("group", 1300),
        ]
        .iter()
        .map(|(n, v)| line(n, *v))
        .collect();
        // The restarted service has fewer samples: its line does not count.
        lines.push("net: split fixed_rx n 3 p50 1 p90 9000 max 9999".to_owned());
        lines.push(line("fixed_rx", 5000));
        let parts = split_parts(&lines).unwrap();
        assert_eq!(parts.fixed_rx, 5000);
        assert_eq!(parts.fixed_tx, 6000);
        assert_eq!(parts.group, 1300);
        assert_eq!((parts.frame_rx_wire, parts.frame_tx_wire), (3100, 2900));
        assert!(netd::choose::choose(&parts).is_ok());
        assert_eq!(split_parts(&lines[..6]), None, "a part is missing");
    }

    #[test]
    fn the_service_must_restart_once() {
        let mut lines = good_run(Mode::Dhcp);
        lines.retain(|l| !l.starts_with(SERVICE_ENDED));
        assert!(
            verdict(&lines, Mode::Dhcp, Roles::LIMIT)
                .unwrap_err()
                .contains("restart")
        );
    }

    #[test]
    fn the_lines_of_numbers_are_read() {
        assert_eq!(
            rtts("net-probe: ping rtt max 900 us median 300 us"),
            Some((900, 300))
        );
        assert_eq!(rtts("net-probe: ping rtt max x us median 300 us"), None);
        assert_eq!(
            dhcp_count(
                "net: frames rx 12 tx 9 dhcp 3 dropped 1 martian 0 listen_short 0 syn_dropped 0 set_barred 0 syn_stray 0 orphan_reused 0 bad_sum 0 demux_probe 1"
            ),
            Some(3)
        );
        assert_eq!(dhcp_count("net: frames rx 12 tx 9 dropped 1"), None);
    }

    fn step(kind: usize, ticks: u64) -> String {
        format!("service step: {NET_TAG} kind {kind} {ticks} ticks detail 0")
    }

    #[test]
    fn steps_under_the_bound_pass_and_past_it_fail() {
        // A CLONE past a portion fails, the other kinds past the bound too.
        let clone: Vec<String> = [(21, 3000), (62, 4000), (65, 9000), (19, PORTION_MAX + 1)]
            .iter()
            .map(|&(k, t)| step(k, t))
            .collect();
        assert!(steps_verdict(&clone).unwrap_err().contains("CLONE"));
        let ok: Vec<String> = [(21, 3000), (62, 4000), (65, 9000), (64, 100)]
            .iter()
            .map(|&(k, t)| step(k, t))
            .collect();
        assert_eq!(steps_verdict(&ok).map(|r| r.len()), Ok(4));
        let mut over = ok.clone();
        over.push(step(65, STEP_MAX + 1));
        assert!(steps_verdict(&over).is_err());
        let missing: Vec<String> = ok
            .iter()
            .filter(|l| !l.contains("kind 62"))
            .cloned()
            .collect();
        assert!(steps_verdict(&missing).unwrap_err().contains("Ping"));
        assert_eq!(STEP_MAX, 18_369);
    }

    /// The service answers the pings of the network with the stack's own
    /// code: without this feature of smoltcp it stays silent, which no
    /// probe on the user network sees (slirp sends the guest no echo).
    #[test]
    fn the_steps_of_waking_and_departure_are_read_by_name() {
        let lines: Vec<String> = [
            "net: step wake 324 ticks",
            "net: step cleanup 3205 ticks",
            "net: step wake 6518 ticks",
            "net: step wakes 99999 ticks",
        ]
        .iter()
        .map(|l| (*l).to_owned())
        .collect();
        assert_eq!(longest_named(&lines, "wake"), 6518);
        assert_eq!(longest_named(&lines, "cleanup"), 3205);
        assert_eq!(longest_named(&[], "wake"), 0);
    }

    #[test]
    fn the_batch_of_epoll_set_is_the_largest_within_the_budget() {
        let budget = netd::choose::BUDGET + SWITCH_ALLOWANCE;
        assert_eq!(
            epoll_batch_choice(&[(4, 7_000), (8, 9_000), (16, budget)]),
            Some(16)
        );
        assert_eq!(
            epoll_batch_choice(&[(4, 7_000), (8, 9_000), (16, budget + 1)]),
            Some(8)
        );
        assert_eq!(
            epoll_batch_choice(&[(16, budget + 1), (8, budget + 1)]),
            None
        );
        let line = |detail: usize, ticks: u64| {
            format!("service step: 14 kind 22 {ticks} ticks detail {detail}")
        };
        let lines = vec![line(8, 100), line(16, 300), line(16, 200), line(1, 9_999)];
        assert_eq!(epoll_set_by_batch(&lines), [(8, 100), (16, 300)]);
        // A step over the budget by less than one preemption passes and is named; more fails.
        let over = netd::choose::BUDGET + 1;
        let beyond = netd::choose::BUDGET + SWITCH_ALLOWANCE + 1;
        assert_eq!(epoll_batch_choice(&[(8, 9_000), (16, over)]), Some(16));
        assert_eq!(epoll_batch_choice(&[(8, 9_000), (16, beyond)]), Some(8));
        assert_eq!(epoll_allowed(&[(8, 9_000), (16, over)]), [(16, over)]);
        assert_eq!(epoll_allowed(&[(16, beyond), (8, 9_000)]), []);
    }

    #[test]
    fn the_stack_answers_ping_by_its_feature() {
        let manifest = std::fs::read_to_string(crate::root().join("services/netd/Cargo.toml"))
            .expect("the manifest of netd");
        let smoltcp = manifest
            .split("smoltcp = {")
            .nth(1)
            .and_then(|rest| rest.split("] }").next())
            .expect("the dependency on smoltcp");
        for feature in [
            "auto-icmp-echo-reply",
            "proto-ipv4",
            "medium-ethernet",
            "socket-dhcpv4",
            "socket-icmp",
            "iface-neighbor-cache-count-16",
        ] {
            assert!(
                smoltcp.contains(&format!("\"{feature}\"")),
                "smoltcp lacks {feature}"
            );
        }
        assert!(
            smoltcp.contains("default-features = false"),
            "the stack builds without std"
        );
    }

    /// The probe is a client of the protocol alone: the graph of its build
    /// for the guest has neither the package of the service nor the stack
    /// and the driver the service builds on.
    #[test]
    fn the_probe_does_not_build_the_service() {
        let output = std::process::Command::new(env!("CARGO"))
            .args([
                "tree",
                "-p",
                "net-probe",
                "--target",
                "aarch64-unknown-none",
            ])
            .current_dir(crate::root())
            .output()
            .expect("cargo tree");
        assert!(output.status.success(), "{output:?}");
        let tree = String::from_utf8_lossy(&output.stdout);
        for package in ["netd ", "smoltcp ", "virtio-drivers ", "posix-fs "] {
            assert!(
                !tree.lines().any(|l| l.contains(package)),
                "the probe's graph holds {package}"
            );
        }
        assert!(tree.contains("proto-net "));
    }

    /// The images run the role `s` at the limit of the sockets, which the
    /// table of init spells out.
    #[test]
    fn the_roles_of_the_images_name_the_sockets_limit() {
        let table = std::fs::read_to_string(crate::root().join("services/init/src/table/net.rs"))
            .expect("the table of the network service");
        assert!(
            table.contains(&format!("b\"cbs{SOCKETS_LIMIT}k\"")),
            "the roles of the probe name another limit than {SOCKETS_LIMIT}"
        );
        const { assert!(SOCKETS_LIMIT <= netd::places::SOCKETS_MAX) };
        assert_eq!(Roles::LIMIT.places, Some(SOCKETS_LIMIT));
    }

    /// The image of the shell holds the service built without PING and
    /// CRASH; only the probe's images have them.
    #[test]
    fn a_fault_of_the_placing_is_named() {
        let line = "net: frames rx 12 tx 9 dhcp 3 dropped 0 martian 0 listen_short 0 syn_dropped 0 set_barred 0 syn_stray 2 orphan_reused 0 bad_sum 0 demux_probe 1";
        assert_eq!(frames(line).map(|f| f.syn_stray), Some(2));
        let quiet = vec!["netd: ready".to_owned()];
        assert!(placing_fault(&quiet).is_ok());
        let stray =
            vec!["netd: syn_stray: a SYN went to a queue other than the chosen one".to_owned()];
        assert!(placing_fault(&stray).is_err());
        let barred =
            vec!["netd: set_barred: no set without another member's queue sockets".to_owned()];
        assert!(placing_fault(&barred).is_err());
    }

    #[test]
    fn the_images_of_the_probe_build_the_service_with_its_features() {
        let features = |list: &[ImageProgram]| -> Vec<&'static str> {
            list.iter().find(|p| p.0 == "netd").unwrap().3.to_vec()
        };
        assert_eq!(features(&PROGRAMS), ["probe", "profile"]);
        let mut reordered = PROGRAMS;
        reordered.reverse();
        assert_eq!(features(&pad_programs(reordered)), ["probe-zc-pad"]);
        assert_eq!(features(&STEPS_PROGRAMS), ["probe", "steps"]);
        assert_eq!(PROGRAMS[0].3, &["table-net-probe"]);
    }

    #[test]
    fn the_table_stands_for_the_traffic_lines_lost_in_the_burst() {
        let all = [
            (65, 3000),
            (6, 2000),
            (8, 2500),
            (10, 2600),
            (19, 4000),
            (28, 1500),
        ];
        let lines: Vec<String> = all
            .iter()
            .map(|(k, t)| format!("service step: {NET_TAG} kind {k} {t} ticks detail 0"))
            .collect();
        let lost = crate::step_line::tabled(&lines);
        assert_eq!(traffic_verdict(&lost).map(|r| r.len()), Ok(6));
        // The service starts again in a run: each start has its table, the longest of all wins.
        let mut twice = lost.clone();
        twice.push(format!(
            "service table: {NET_TAG} kind 8 {} ticks detail 0 preempts 0",
            STEP_MAX + 1
        ));
        assert!(traffic_verdict(&twice).is_err());
        assert!(
            traffic_verdict(&lost[1..])
                .unwrap_err()
                .contains("own steps")
        );
    }
}
