// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask vpn-writes [break]`: the proof that the VPN image writes nothing to its root disk
//! (#886: the image "writes no state to disk").
//!
//! The VPN image boots under edk2 with a software TPM as the efi-identity probe does, with the
//! root disk on an NVMe controller, the path of EBS on EC2, and with no snapshot mode: every request
//! of the guest reaches the file. One boot covers the firmware, the loader, the kernel and init, a
//! handshake with a peer of lib/wg followed by 2 MiB sent through the tunnel and echoed back (a TCP
//! connection to an echo server of the host, every byte compared), a restart of the tunnel service
//! (the instance ends after 5 s without traffic and init starts the next one), the same exchange
//! again and the orderly stop of the system (init stops it when the tunnel service has ended for the
//! second time: `vpn-stop-probe`, as the power button's service asks for it on EC2).
//!
//! The same run reads the whole console: no line holds the peer's public key, its address in the
//! tunnel or the address it connected to.
//!
//! The guest is not its own judge. The host counts:
//!
//! * the requests of the device from QEMU's block statistics through QMP (`query-blockstats`:
//!   reads, writes, flushes, unmaps);
//! * every command of the NVMe controller from its trace (`pci_nvme_io_cmd` and
//!   `pci_nvme_admin_cmd`, the opcode of every command), against two lists of what may appear:
//!   I/O commands READ and FLUSH, admin commands the few a boot of the firmware's driver needs.
//!   Any other command fails the run, whatever it is (write, write zeroes, discard, format,
//!   sanitize, a command no list names);
//! * the disk file before and after: its SHA-256 is the same.
//!
//! The trace is sampled when the host saw the first line of the kernel. Everything the firmware and
//! the loader sent is before it; the number of commands after it is 0. The lists hold for the whole
//! run, wherever the sample falls. The number of reads and of admin IDENTIFY commands is above 0 (a
//! counter that sees nothing is no proof). `break` builds the loader with a planted fault
//! (`break-writes-sector`: it reads sector 0 and writes the same bytes back, one WRITE) and the
//! probe must fail on the count; the file stays the same, so the count is the proof and the file's
//! hash alone would not catch it. The host tests of the counter run recorded traces with a format,
//! a sanitize, a write zeroes, a discard and an unlisted admin command, each of which must fail.

use crate::efi::{self, EFI};
use crate::efi_tpm::{new_state, start_swtpm};
use crate::efi_vpn::{Expect, WAIT, free_port, steps_with};
use crate::focus_probe::Qmp;
use crate::net_probe::{ENTROPY, RAM, RNG};
use crate::qemu::{self, Input, Run};
use crate::vpn_boot_data::Fake;
use crate::{INIT_STACK_SIZE, ImageProgram};
use crate::{net::NETD_STACK_SIZE, target_dir};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The programs of the twin of the VPN image on QEMU: the virtio network device and the virtio RNG
/// in the place of the ENA and the boot seed's alone, and no power button's service (the
/// PL061 has no place under edk2 with ACPI); init stops the system itself (`vpn-stop-probe`).
const PROGRAMS: [ImageProgram; 6] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["vpn-boot-data", "vpn-stop-probe"],
    ),
    RAM,
    RNG,
    ENTROPY,
    ("netd", "netd", NETD_STACK_SIZE, &["boot-peers"]),
    ("wgd", "wgd", 512 * 1024, &["stop-probe"]),
];

/// The I/O commands of the controller that may appear before the kernel starts.
const IO_ALLOWED: [&str; 2] = ["NVME_NVM_CMD_READ", "NVME_NVM_CMD_FLUSH"];

/// The admin commands that may appear before the kernel starts: what the firmware's driver of the
/// controller needs to find the namespace and make its queue.
const ADMIN_ALLOWED: [&str; 3] = [
    "NVME_ADM_CMD_IDENTIFY",
    "NVME_ADM_CMD_CREATE_CQ",
    "NVME_ADM_CMD_CREATE_SQ",
];

/// The commands of the trace by kind (`io`, `admin`) and opcode name.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Trace {
    pub io: BTreeMap<String, u64>,
    pub admin: BTreeMap<String, u64>,
}

impl Trace {
    pub(crate) fn of(log: &str) -> Trace {
        Trace {
            io: trace_commands(log, "pci_nvme_io_cmd"),
            admin: trace_commands(log, "pci_nvme_admin_cmd"),
        }
    }

    fn total(&self) -> u64 {
        self.io.values().chain(self.admin.values()).sum()
    }

    /// The commands of `self` that `earlier` has fewer of.
    fn since(&self, earlier: &Trace) -> Trace {
        let less = |now: &BTreeMap<String, u64>, then: &BTreeMap<String, u64>| {
            now.iter()
                .filter_map(|(k, n)| {
                    let d = n.saturating_sub(then.get(k).copied().unwrap_or(0));
                    (d > 0).then(|| (k.clone(), d))
                })
                .collect()
        };
        Trace {
            io: less(&self.io, &earlier.io),
            admin: less(&self.admin, &earlier.admin),
        }
    }
}

/// The counts of the requests the host saw for the root disk.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    /// QEMU's block statistics of the drive.
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub unmaps: u64,
    /// The trace of the controller over the whole run and at the first line of the kernel.
    pub trace: Trace,
    pub at_kernel: Trace,
}

impl Counts {
    /// The verdict: reads on both counters, no write or discard in the statistics, no command
    /// the lists do not name, and no command at all after the first line of the kernel.
    pub(crate) fn verdict(&self) -> Result<(), String> {
        let reads = self.trace.io.get("NVME_NVM_CMD_READ").copied().unwrap_or(0);
        if self.reads == 0 || reads == 0 {
            return Err(format!(
                "the counters saw no read of the disk ({self:?}): they count nothing"
            ));
        }
        if self
            .trace
            .admin
            .get("NVME_ADM_CMD_IDENTIFY")
            .is_none_or(|&n| n == 0)
        {
            return Err(format!(
                "the trace saw no IDENTIFY of the controller ({self:?}): it counts no admin command"
            ));
        }
        let mut found = Vec::new();
        if self.writes > 0 {
            found.push(format!("{} writes (block statistics)", self.writes));
        }
        if self.unmaps > 0 {
            found.push(format!("{} discards (block statistics)", self.unmaps));
        }
        for (kind, commands, allowed) in [
            ("I/O", &self.trace.io, &IO_ALLOWED[..]),
            ("admin", &self.trace.admin, &ADMIN_ALLOWED[..]),
        ] {
            for (name, n) in commands
                .iter()
                .filter(|(k, _)| !allowed.contains(&k.as_str()))
            {
                found.push(format!("{n} {kind} commands {name} (not in the list)"));
            }
        }
        let after = self.trace.since(&self.at_kernel);
        if after.total() > 0 {
            found.push(format!(
                "{} commands after the first line of the kernel ({after:?})",
                after.total()
            ));
        }
        if found.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "requests reached the root disk: {}",
                found.join(", ")
            ))
        }
    }
}

/// The number `key` of the `stats` object of the drive `device` in the reply of `query-blockstats`.
/// The entry of a drive has the statistics of the protocol node under `parent` and its own under
/// `stats`: the own are the requests of the guest, found by the depth of the braces.
pub(crate) fn blockstat(reply: &str, device: &str, key: &str) -> Result<u64, String> {
    let at = reply
        .find(&format!("\"device\": \"{device}\""))
        .or_else(|| reply.find(&format!("\"device\":\"{device}\"")))
        .ok_or_else(|| format!("no drive {device} in the block statistics"))?;
    let tail = &reply[at..];
    let mut depth = 0i32;
    let mut stats = None;
    for (i, c) in tail.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
            '"' if depth == 0 && tail[i..].starts_with("\"stats\"") => {
                stats = Some(&tail[i..]);
                break;
            }
            _ => {}
        }
    }
    let stats = stats.ok_or("the drive has no statistics of its own")?;
    let end = stats.find('}').ok_or("the statistics are cut")?;
    let stats = &stats[..end];
    let found = stats
        .find(&format!("\"{key}\""))
        .ok_or_else(|| format!("no {key} in the statistics"))?;
    let rest = stats[found + key.len() + 2..].trim_start_matches([' ', ':']);
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().map_err(|_| format!("{key}: {digits:?}"))
}

/// The commands of the controller the trace of QEMU lists for `event`: the lines `<event> ... opname
/// 'NAME'`, counted by name.
pub(crate) fn trace_commands(log: &str, event: &str) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for line in log.lines().filter(|l| l.contains(event)) {
        let Some(at) = line.find("opname '") else {
            continue;
        };
        let rest = &line[at + 8..];
        if let Some(end) = rest.find('\'') {
            *counts.entry(rest[..end].to_owned()).or_insert(0) += 1;
        }
    }
    counts
}

fn read_trace(trace: &Path) -> Result<Trace, String> {
    let text = std::fs::read_to_string(trace).map_err(|e| format!("trace: {e}"))?;
    Ok(Trace::of(&text))
}

fn disk(broken: bool) -> Result<crate::row_lock::Owned, String> {
    // The boot image is the same with the break: only the loader differs.
    let name: &'static str = "boot-vpn-writes.img";
    let features: &[&str] = if broken {
        &["vpn-identity", "break-writes-sector"]
    } else {
        &["vpn-identity"]
    };
    let out = crate::row_lock::own(if broken {
        "vpn-writes-break-disk.raw"
    } else {
        "vpn-writes-disk.raw"
    })?;
    crate::aws::vpn_image::build_disk(name, &PROGRAMS, features, &out)?;
    Ok(out)
}

/// The echo server of the host that the peer's TCP connection reaches through the tunnel: the
/// user network of QEMU forwards the connections to `FORWARDED` to it.
struct Echo {
    port: u16,
    stop: Arc<AtomicBool>,
    bytes: Arc<AtomicU64>,
}

/// The address the guest connects to, inside QEMU's network and outside the subnet of the
/// service's address (169.0.2.0/24), and its port.
const FORWARDED: &str = "169.0.3.100:7000";

impl Echo {
    fn start() -> Result<Echo, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("echo: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("echo: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (stop, bytes) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        );
        let (flag, count) = (stop.clone(), bytes.clone());
        std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                let (flag, count) = (flag.clone(), count.clone());
                std::thread::spawn(move || {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut buf = [0u8; 4096];
                    while !flag.load(Ordering::Relaxed) {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                                count.fetch_add(n as u64, Ordering::Relaxed);
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) => {}
                            Err(_) => break,
                        }
                    }
                });
            }
        });
        Ok(Echo { port, stop, bytes })
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// What the console may never hold in this run: the peer's public key, its address in the
/// tunnel and the address it connected to through the tunnel. The run has user data of one
/// peer, a handshake and traffic in each of two instances of the tunnel service, so a line that
/// printed any of the three would be seen.
const PEER_MARKS: [&str; 3] = [crate::vpn_boot_data::PEER, "10.8.0.2", "169.0.3.100"];

/// Fails on the first line of the console that holds one of `PEER_MARKS`.
fn console_names_no_peer(lines: &[String]) -> Result<(), String> {
    for line in lines {
        if let Some(mark) = PEER_MARKS.iter().find(|mark| line.contains(*mark)) {
            return Err(format!("the console names a peer ({mark}): {line}"));
        }
    }
    Ok(())
}

/// The KiB the peer sends in each exchange and gets back.
const EXCHANGE_KIB: u64 = 2048;

fn bulk_binary() -> Result<PathBuf, String> {
    match std::env::var_os("WGD_BULK") {
        Some(other) => Ok(PathBuf::from(other)),
        None => {
            crate::run_cmd(crate::cargo().args([
                "build",
                "--locked",
                "-p",
                "wg",
                "--example",
                "bulk",
            ]))?;
            Ok(target_dir().join("debug/examples/bulk"))
        }
    }
}

/// One exchange: the peer makes the handshake with the service whose public key is `public`, opens
/// a TCP connection through the tunnel to the echo server, sends `EXCHANGE_KIB` KiB of a fixed
/// stream and compares every byte of the echo. The host's server counts the bytes it echoed.
fn exchange(bulk: &Path, public: &str, port: u16, echo: &Echo) -> Result<(), String> {
    let key = unhex_key(public)?;
    let before = echo.bytes.load(Ordering::Relaxed);
    let mut child = Command::new(bulk)
        .arg(&key)
        .arg(port.to_string())
        .arg(EXCHANGE_KIB.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", bulk.display()))?;
    let deadline = Instant::now() + Duration::from_secs(900);
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if Instant::now() > deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("the exchange through the tunnel did not end in 15 minutes".into());
            }
            None => std::thread::sleep(Duration::from_millis(200)),
        }
    };
    let (mut out, mut err) = (String::new(), String::new());
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut out);
    }
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let want = EXCHANGE_KIB * 1024;
    if !status.success() || out.trim() != format!("ok {want}") {
        return Err(format!(
            "the exchange through the tunnel failed ({status}): {} {}",
            out.trim(),
            err.trim()
        ));
    }
    let echoed = echo.bytes.load(Ordering::Relaxed) - before;
    if echoed < want {
        return Err(format!(
            "the echo server of the host saw {echoed} of {want} bytes"
        ));
    }
    println!(
        "vpn-writes: {EXCHANGE_KIB} KiB through the tunnel and back, every byte compared ({echoed} bytes seen by the echo server of the host)"
    );
    Ok(())
}

/// The hex of the 32 bytes of the base64 public key.
fn unhex_key(public: &str) -> Result<String, String> {
    Ok(crate::efi_vpn::hex(&crate::efi_vpn::unbase64(public)?))
}

/// One boot of `disk` (a private copy: the guest may write to it), with the counts the host made
/// and the hashes of the file before and after.
fn boot(disk: &Path, tpm: &Path, name: &str) -> Result<(Counts, String, String), String> {
    let work = crate::row_lock::own(&format!("vpn-writes-{name}"))?;
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let copy = work.join("disk.raw");
    std::fs::copy(disk, &copy).map_err(|e| format!("{}: {e}", copy.display()))?;
    // The firmware flushes its disk and gives a command a few seconds: the host writes the copy
    // out now, so that no flush of the guest waits for the whole of it (stafeto#1838).
    std::fs::File::open(&copy)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("{}: {e}", copy.display()))?;
    let before = crate::aws::vpn_image::sha256_hex(&copy)?;
    let fw = efi::firmware()?;
    let bulk = bulk_binary()?;
    let echo = Echo::start()?;
    let sock = work.join("swtpm.sock");
    let _swtpm = start_swtpm(tpm, &sock)?;
    let fake = Fake::in_dir(&format!("vpn-writes-fake-{name}"), "identity")?;
    let port = free_port()?;
    // No snapshot mode: a write of the guest changes the copy.
    let mut cmd = efi::command_with_entropy(&EFI, &fw, &copy, false, name, true)?;
    let qmp_socket = work.join("qmp.sock");
    let trace = work.join("trace.log");
    cmd.arg("-chardev")
        .arg(format!("socket,id=chrtpm,path={}", sock.display()))
        .args(["-tpmdev", "emulator,id=tpm0,chardev=chrtpm"])
        .args(["-device", "tpm-tis-device,tpmdev=tpm0"])
        .args([
            "-qmp",
            &format!("unix:{},server,nowait", qmp_socket.display()),
        ])
        // After the system's end QEMU stays, so that its statistics can be read.
        .arg("-no-shutdown")
        .args(["-trace", "pci_nvme_io_cmd"])
        .args(["-trace", "pci_nvme_admin_cmd"])
        .arg("-D")
        .arg(&trace);
    let netdev = format!(
        "{},guestfwd=tcp:{FORWARDED}-tcp:127.0.0.1:{},hostfwd=udp:127.0.0.1:{port}-169.0.2.5:51820",
        fake.netdev_in("169.0.0.0/8")?,
        echo.port
    );
    cmd.args(["-netdev", &netdev]).args([
        "-device",
        &format!(
            "virtio-net-device,netdev=n0,bus=virtio-mmio-bus.7,mac={}",
            qemu::NET_MAC
        ),
    ]);
    if let Some(file) = std::env::var_os("STAFETO_PCAP").filter(|f| !f.is_empty()) {
        cmd.args([
            "-object",
            &format!(
                "filter-dump,id=f0,netdev=n0,file={}",
                file.to_string_lossy()
            ),
        ]);
    }
    let mut run = Run::start(cmd, Input::Null)?;
    let result = (|| -> Result<Counts, String> {
        // The first line of the kernel: everything the firmware and the loader sent is before it.
        run.expect_seen(" booting", WAIT)?;
        let at_kernel = read_trace(&trace)?;
        // The boot, an exchange, the restart of the tunnel service, a second exchange.
        steps_with(&mut run, Expect::Tpm, true, &mut || Ok(()), &mut |key| {
            exchange(&bulk, key, port, &echo)
        })?;
        // The orderly stop: init's lines and the end of the system.
        run.expect_seen(
            "init: probe: the tunnel service ended twice, stopping the system",
            WAIT,
        )?;
        run.expect_seen(qemu::SYSTEM_OFF_LINE, WAIT)?;
        let mut qmp = Qmp::connect(&qmp_socket, Duration::from_secs(20))?;
        let reply = qmp.query(r#"{"execute":"query-blockstats"}"#)?;
        let _ = std::fs::write(work.join("blockstats.json"), &reply);
        let stat = |key| blockstat(&reply, "esp", key);
        let counts = Counts {
            reads: stat("rd_operations")?,
            writes: stat("wr_operations")?,
            flushes: stat("flush_operations")?,
            unmaps: stat("unmap_operations")?,
            trace: Trace::default(),
            at_kernel,
        };
        let _ = qmp.query(r#"{"execute":"quit"}"#);
        Ok(counts)
    })();
    let output = run.stop();
    let mut counts = result.map_err(|e| {
        let from = output.lines.len().saturating_sub(30);
        format!(
            "{name}: {e}\nthe last lines of the console:\n  {}",
            output.lines[from..].join("\n  ")
        )
    })?;
    console_names_no_peer(&output.lines).map_err(|e| format!("{name}: {e}"))?;
    counts.trace = read_trace(&trace)?;
    let after = crate::aws::vpn_image::sha256_hex(&copy)?;
    Ok((counts, before, after))
}

/// `cargo xtask vpn-writes [break]`.
pub fn run(args: &[String]) -> Result<(), String> {
    let broken = match args {
        [] => false,
        [one] if one == "break" => true,
        _ => return Err("usage: cargo xtask vpn-writes [break]".into()),
    };
    let disk = disk(broken)?;
    let name = if broken { "break" } else { "plain" };
    // A state of its own: ci runs the probe and its break at the same time.
    let tpm = crate::row_lock::own(&format!("vpn-writes-tpm-{name}"))?;
    new_state(&tpm, None)?;
    let (counts, before, after) = boot(&disk, &tpm, name)?;
    println!("vpn-writes: the requests of the root disk: {counts:?}");
    println!(
        "vpn-writes: {} commands before the first line of the kernel (firmware and loader), {} after it",
        counts.at_kernel.total(),
        counts.trace.since(&counts.at_kernel).total()
    );
    println!("vpn-writes: the disk file {before} before, {after} after");
    let verdict = counts.verdict();
    if broken {
        return match verdict {
            Err(e) if e.contains("requests reached the root disk") => {
                println!("vpn-writes break: caught: {e}");
                Ok(())
            }
            Err(e) => Err(format!(
                "vpn-writes break: the probe failed for another reason: {e}"
            )),
            Ok(()) => Err("vpn-writes break: the probe passed with a sector written".into()),
        };
    }
    verdict?;
    if before != after {
        return Err("the file of the root disk changed".into());
    }
    println!(
        "vpn-writes: a boot, two exchanges of {EXCHANGE_KIB} KiB through the tunnel, a restart of the tunnel service and the orderly stop sent the root disk only the listed commands, all before the kernel started ({} reads, {} flush commands), and the file is the same",
        counts.reads,
        counts
            .trace
            .io
            .get("NVME_NVM_CMD_FLUSH")
            .copied()
            .unwrap_or(0)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLY: &str = r##"{"return": [{"device": "esp", "parent": {"stats": {"rd_operations": 0, "wr_operations": 0}, "node-name": "#block1"}, "qdev": "/machine/x", "stats": {"unmap_operations": 0, "rd_operations": 214, "wr_operations": 3, "flush_operations": 1}}, {"device": "other", "stats": {"rd_operations": 9, "wr_operations": 9}}]}"##;

    #[test]
    fn a_console_line_with_a_peer_is_caught() {
        let clean = ["vpn: user data read, 1 peers".to_owned()];
        console_names_no_peer(&clean).unwrap();
        for mark in PEER_MARKS {
            let lines = [clean[0].clone(), format!("wgd: {mark} came")];
            assert!(console_names_no_peer(&lines).is_err(), "{mark}");
        }
    }

    #[test]
    fn the_statistics_of_the_drive_are_read_by_name() {
        assert_eq!(blockstat(REPLY, "esp", "rd_operations"), Ok(214));
        assert_eq!(blockstat(REPLY, "esp", "wr_operations"), Ok(3));
        assert_eq!(blockstat(REPLY, "esp", "unmap_operations"), Ok(0));
        assert_eq!(blockstat(REPLY, "other", "wr_operations"), Ok(9));
        assert!(blockstat(REPLY, "none", "wr_operations").is_err());
    }

    #[test]
    fn the_trace_is_counted_by_the_name_of_the_command() {
        let log = "1 pci_nvme_io_cmd cid 1 nsid 1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n\
                   2 pci_nvme_io_cmd cid 2 nsid 1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'\n\
                   3 pci_nvme_io_cmd cid 3 nsid 1 sqid 1 opc 0x1 opname 'NVME_NVM_CMD_WRITE'\n\
                   4 pci_nvme_admin_cmd cid 1 sqid 0 opc 0x6 opname 'NVME_ADM_CMD_IDENTIFY'\n\
                   5 other line\n";
        let trace = Trace::of(log);
        assert_eq!(trace.io["NVME_NVM_CMD_READ"], 2);
        assert_eq!(trace.io["NVME_NVM_CMD_WRITE"], 1);
        assert_eq!(trace.io.len(), 2);
        assert_eq!(trace.admin["NVME_ADM_CMD_IDENTIFY"], 1);
    }

    /// A trace as the boot records it: the firmware reads, flushes and sets up the queues.
    const BOOT: &str = "\
pci_nvme_admin_cmd cid 1 sqid 0 opc 0x6 opname 'NVME_ADM_CMD_IDENTIFY'
pci_nvme_admin_cmd cid 2 sqid 0 opc 0x5 opname 'NVME_ADM_CMD_CREATE_CQ'
pci_nvme_admin_cmd cid 3 sqid 0 opc 0x1 opname 'NVME_ADM_CMD_CREATE_SQ'
pci_nvme_io_cmd cid 1 nsid 1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'
pci_nvme_io_cmd cid 2 nsid 1 sqid 1 opc 0x0 opname 'NVME_NVM_CMD_FLUSH'
pci_nvme_io_cmd cid 3 nsid 1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'
";

    fn run_of(extra: &str, at_kernel_log: &str) -> Counts {
        Counts {
            reads: 2,
            trace: Trace::of(&format!("{BOOT}{extra}")),
            at_kernel: Trace::of(at_kernel_log),
            ..Counts::default()
        }
    }

    #[test]
    fn the_recorded_boot_passes_and_the_lists_name_every_command_of_it() {
        assert!(run_of("", BOOT).verdict().is_ok());
        let trace = Trace::of(BOOT);
        assert!(trace.io.keys().all(|k| IO_ALLOWED.contains(&k.as_str())));
        assert!(
            trace
                .admin
                .keys()
                .all(|k| ADMIN_ALLOWED.contains(&k.as_str()))
        );
    }

    #[test]
    fn a_trace_with_no_admin_command_is_no_proof() {
        let mut counts = run_of("", "");
        counts.trace.admin.clear();
        counts.at_kernel.admin.clear();
        assert!(counts.verdict().unwrap_err().contains("no IDENTIFY"));
    }

    #[test]
    fn a_command_no_list_names_fails_whatever_it_is() {
        for line in [
            "pci_nvme_io_cmd cid 9 nsid 1 sqid 1 opc 0x1 opname 'NVME_NVM_CMD_WRITE'",
            "pci_nvme_io_cmd cid 9 nsid 1 sqid 1 opc 0x8 opname 'NVME_NVM_CMD_WRITE_ZEROES'",
            "pci_nvme_io_cmd cid 9 nsid 1 sqid 1 opc 0x9 opname 'NVME_NVM_CMD_DSM'",
            "pci_nvme_io_cmd cid 9 nsid 1 sqid 1 opc 0x4 opname 'NVME_NVM_CMD_WRITE_UNCOR'",
            "pci_nvme_io_cmd cid 9 nsid 1 sqid 1 opc 0xff opname 'NVME_NVM_CMD_UNKNOWN'",
            "pci_nvme_admin_cmd cid 9 sqid 0 opc 0x80 opname 'NVME_ADM_CMD_FORMAT_NVM'",
            "pci_nvme_admin_cmd cid 9 sqid 0 opc 0x84 opname 'NVME_ADM_CMD_SANITIZE'",
            "pci_nvme_admin_cmd cid 9 sqid 0 opc 0x9 opname 'NVME_ADM_CMD_SET_FEATURES'",
            "pci_nvme_admin_cmd cid 9 sqid 0 opc 0x4 opname 'NVME_ADM_CMD_DELETE_CQ'",
            "pci_nvme_admin_cmd cid 9 sqid 0 opc 0x15 opname 'NVME_ADM_CMD_NS_MANAGEMENT'",
        ] {
            // The command came before the kernel: it is still outside the lists.
            let err = run_of(&format!("{line}\n"), &format!("{BOOT}{line}\n"))
                .verdict()
                .unwrap_err();
            assert!(err.contains("not in the list"), "{line}: {err}");
        }
    }

    #[test]
    fn a_listed_command_after_the_first_line_of_the_kernel_fails() {
        for line in [
            "pci_nvme_io_cmd cid 9 nsid 1 sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'",
            "pci_nvme_io_cmd cid 9 nsid 1 sqid 1 opc 0x0 opname 'NVME_NVM_CMD_FLUSH'",
            "pci_nvme_admin_cmd cid 9 sqid 0 opc 0x6 opname 'NVME_ADM_CMD_IDENTIFY'",
        ] {
            let err = run_of(&format!("{line}\n"), BOOT).verdict().unwrap_err();
            assert!(
                err.contains("after the first line of the kernel"),
                "{line}: {err}"
            );
        }
    }

    #[test]
    fn a_write_or_a_discard_of_the_statistics_fails() {
        let mut writes = run_of("", BOOT);
        writes.writes = 1;
        assert!(writes.verdict().unwrap_err().contains("1 writes"));
        let mut unmap = run_of("", BOOT);
        unmap.unmaps = 1;
        assert!(unmap.verdict().unwrap_err().contains("discards"));
    }

    #[test]
    fn counters_that_saw_no_read_prove_nothing() {
        assert!(Counts::default().verdict().unwrap_err().contains("no read"));
        let mut one_sided = run_of("", BOOT);
        one_sided.reads = 0;
        assert!(one_sided.verdict().is_err());
    }
}
