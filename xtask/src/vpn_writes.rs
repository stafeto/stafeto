// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask vpn-writes [break]`: the proof that the VPN image writes nothing to its root disk
//! (#886, the owner's words: the image "writes no state to disk").
//!
//! The VPN image boots under edk2 with a software TPM as the efi-identity probe does, with the
//! root disk on an NVMe controller, the path of EBS on EC2, and with no snapshot mode: every request
//! of the guest reaches the file. One boot covers the firmware, the loader, the kernel and init, a
//! handshake with a peer of lib/wg, a restart of the tunnel service (the instance ends 5 s after
//! its handshake and init starts the next one), a second handshake and the orderly stop of the
//! system (init stops it when the tunnel service has ended for the second time:
//! `vpn-stop-probe`, as the power button's service asks for it on EC2).
//!
//! The guest is not its own judge. The host counts:
//!
//! * the requests of the device by their kind, from QEMU's block statistics through QMP
//!   (`query-blockstats`: reads, writes, flushes, unmaps) and from the trace of the NVMe
//!   controller (`pci_nvme_io_cmd`: the opcode of every command, so a write zeroes command is
//!   counted apart from a write);
//! * the disk file before and after: its SHA-256 is the same.
//!
//! The wanted number of writes, of write zeroes and of discards is 0; flushes are counted apart and
//! reported (the firmware's driver of the volume sends them while it opens the files, before the
//! kernel starts; a flush with no write before it changes nothing), and so is the number of
//! commands after the first line of init. The number of reads is above 0 (a counter that sees nothing is no proof). `break` builds the loader with a
//! planted fault (`break-writes-sector`: it reads sector 0 and writes the same bytes back, one
//! WRITE) and the probe must fail on the count; the file stays the same, so the count is the proof
//! and the file's hash alone would not catch it.

use crate::efi::{self, EFI};
use crate::efi_tpm::{new_state, start_swtpm};
use crate::efi_vpn::{Expect, WAIT, free_port, steps_with};
use crate::focus_probe::Qmp;
use crate::net_probe::{ENTROPY, RAM, RNG, peer_binary};
use crate::qemu::{self, Input, Run};
use crate::vpn_boot_data::Fake;
use crate::{INIT_STACK_SIZE, ImageProgram};
use crate::{net::NETD_STACK_SIZE, target_dir};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// The counts of the requests the host saw for the root disk.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    /// QEMU's block statistics of the drive.
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub unmaps: u64,
    /// The trace of the controller, by opcode name.
    pub commands: BTreeMap<String, u64>,
    /// The commands of the trace up to the first line of init (the firmware and the loader) and
    /// after it (the kernel and every program): the second is 0 when no program of the image
    /// reaches the disk.
    pub before_kernel: u64,
    pub since_kernel: u64,
}

impl Counts {
    fn command(&self, name: &str) -> u64 {
        self.commands.get(name).copied().unwrap_or(0)
    }

    /// The requests that change the disk or may: writes, write zeroes, discards and flushes,
    /// by the statistics and by the trace.
    fn changes(&self) -> Vec<String> {
        let mut found = Vec::new();
        let mut say = |what: &str, n: u64| {
            if n > 0 {
                found.push(format!("{n} {what}"));
            }
        };
        say("writes (block statistics)", self.writes);
        say("discards (block statistics)", self.unmaps);
        say("write commands (trace)", self.command("NVME_NVM_CMD_WRITE"));
        say(
            "write zeroes commands (trace)",
            self.command("NVME_NVM_CMD_WRITE_ZEROES"),
        );
        say("discard commands (trace)", self.command("NVME_NVM_CMD_DSM"));
        found
    }

    /// The verdict: nothing that changes the disk, and reads on both counters.
    pub(crate) fn verdict(&self) -> Result<(), String> {
        if self.reads == 0 || self.command("NVME_NVM_CMD_READ") == 0 {
            return Err(format!(
                "the counters saw no read of the disk ({self:?}): they count nothing"
            ));
        }
        let changes = self.changes();
        if changes.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "requests reached the root disk: {}",
                changes.join(", ")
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

/// The commands of the trace so far.
fn trace_total(trace: &Path) -> Result<u64, String> {
    let text = std::fs::read_to_string(trace).map_err(|e| format!("trace: {e}"))?;
    Ok(trace_commands(&text).values().sum())
}

/// The commands of the controller the trace of QEMU lists: the lines `pci_nvme_io_cmd ... opname
/// 'NAME'`, counted by name.
pub(crate) fn trace_commands(log: &str) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for line in log.lines().filter(|l| l.contains("pci_nvme_io_cmd")) {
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

fn disk(broken: bool) -> Result<PathBuf, String> {
    // The boot image is the same with the break: only the loader differs.
    let name: &'static str = "boot-vpn-writes.img";
    let features: &[&str] = if broken {
        &["vpn-identity", "break-writes-sector"]
    } else {
        &["vpn-identity"]
    };
    let out = target_dir().join(if broken {
        "vpn-writes-break-disk.raw"
    } else {
        "vpn-writes-disk.raw"
    });
    crate::aws::vpn_image::build_disk(name, &PROGRAMS, features, &out)?;
    Ok(out)
}

/// One boot of `disk` (a private copy: the guest may write to it), with the counts the host made
/// and the hashes of the file before and after.
fn boot(disk: &Path, tpm: &Path, name: &str) -> Result<(Counts, String, String), String> {
    let work = target_dir().join(format!("vpn-writes-{name}"));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let copy = work.join("disk.raw");
    std::fs::copy(disk, &copy).map_err(|e| format!("{}: {e}", copy.display()))?;
    let before = crate::aws::vpn_image::sha256_hex(&copy)?;
    let fw = efi::firmware()?;
    let peer = peer_binary()?;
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
        .arg("-D")
        .arg(&trace);
    let netdev = format!(
        "{},hostfwd=udp:127.0.0.1:{port}-169.0.0.5:51820",
        fake.netdev_in("169.0.0.0/8")?
    );
    cmd.args(["-netdev", &netdev]).args([
        "-device",
        &format!(
            "virtio-net-device,netdev=n0,bus=virtio-mmio-bus.7,mac={}",
            qemu::NET_MAC
        ),
    ]);
    let mut run = Run::start(cmd, Input::Null)?;
    let result = (|| -> Result<Counts, String> {
        // The boot, a handshake, the restart of the tunnel service, a second handshake.
        // The requests of the controller up to the first line of init: those of the firmware and
        // the loader, which read the kernel and the boot image.
        let mut before_kernel = 0;
        steps_with(&mut run, &peer, port, Expect::Tpm, true, &mut || {
            before_kernel = trace_total(&trace)?;
            Ok(())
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
            commands: BTreeMap::new(),
            before_kernel,
            since_kernel: 0,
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
    counts.commands =
        trace_commands(&std::fs::read_to_string(&trace).map_err(|e| format!("trace: {e}"))?);
    counts.since_kernel = counts
        .commands
        .values()
        .sum::<u64>()
        .saturating_sub(counts.before_kernel);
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
    let tpm = target_dir().join("vpn-writes-tpm");
    new_state(&tpm, None)?;
    let (counts, before, after) = boot(&disk, &tpm, if broken { "break" } else { "plain" })?;
    println!("vpn-writes: the requests of the root disk: {counts:?}");
    println!(
        "vpn-writes: {} commands before the first line of init (firmware and loader), {} after it",
        counts.before_kernel, counts.since_kernel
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
        "vpn-writes: a boot, two handshakes, a restart of the tunnel service and the orderly stop sent no write, write zeroes or discard to the root disk ({} reads, {} flush commands of the firmware before the kernel started), and the file is the same",
        counts.reads,
        counts.command("NVME_NVM_CMD_FLUSH")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLY: &str = r##"{"return": [{"device": "esp", "parent": {"stats": {"rd_operations": 0, "wr_operations": 0}, "node-name": "#block1"}, "qdev": "/machine/x", "stats": {"unmap_operations": 0, "rd_operations": 214, "wr_operations": 3, "flush_operations": 1}}, {"device": "other", "stats": {"rd_operations": 9, "wr_operations": 9}}]}"##;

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
                   4 other line\n";
        let counts = trace_commands(log);
        assert_eq!(counts["NVME_NVM_CMD_READ"], 2);
        assert_eq!(counts["NVME_NVM_CMD_WRITE"], 1);
        assert_eq!(counts.len(), 2);
    }

    fn reading() -> Counts {
        Counts {
            reads: 10,
            commands: BTreeMap::from([("NVME_NVM_CMD_READ".to_owned(), 10)]),
            ..Counts::default()
        }
    }

    #[test]
    fn reads_alone_pass() {
        assert!(reading().verdict().is_ok());
    }

    #[test]
    fn one_write_of_either_counter_fails() {
        let mut by_stats = reading();
        by_stats.writes = 1;
        assert!(by_stats.verdict().unwrap_err().contains("1 writes"));
        let mut by_trace = reading();
        by_trace.commands.insert("NVME_NVM_CMD_WRITE".to_owned(), 1);
        assert!(by_trace.verdict().unwrap_err().contains("write commands"));
    }

    #[test]
    fn a_write_zeroes_and_a_discard_fail_each_apart_and_a_flush_is_reported() {
        for (name, word) in [
            ("NVME_NVM_CMD_WRITE_ZEROES", "write zeroes"),
            ("NVME_NVM_CMD_DSM", "discard"),
        ] {
            let mut c = reading();
            c.commands.insert(name.to_owned(), 1);
            assert!(c.verdict().unwrap_err().contains(word), "{name}");
        }
        let mut unmap = reading();
        unmap.unmaps = 1;
        assert!(unmap.verdict().unwrap_err().contains("discards"));
        // A flush with nothing written before it is the firmware's: counted, no failure.
        let mut flush = reading();
        flush.commands.insert("NVME_NVM_CMD_FLUSH".to_owned(), 11);
        flush.flushes = 1;
        assert!(flush.verdict().is_ok());
    }

    #[test]
    fn counters_that_saw_no_read_prove_nothing() {
        assert!(Counts::default().verdict().unwrap_err().contains("no read"));
        let mut one_sided = reading();
        one_sided.commands.clear();
        assert!(one_sided.verdict().is_err());
    }
}
