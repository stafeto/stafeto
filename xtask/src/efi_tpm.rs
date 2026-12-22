// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask efi-tpm`: the probe build of the EFI loader (`tpm-probe`) under edk2 on QEMU
//! with a software TPM (swtpm and `tpm-tis-device`), the proof of stafeto-design
//! tasks/2026-12-22-vpn-keys-decision.md, section 1, that needs no AWS: the same fingerprint over
//! two boots with the same TPM state, another one with a fresh state, no TPM, a TPM that lacks
//! commands, a TPM that answers with errors. Every boot goes on to the shell, so that a failing
//! TPM is shown not to stop the boot. The lines are checked for the one thing they must never
//! hold: the HMAC output, the private key and the random bytes are not in the console (the
//! check recomputes the public values the loader hashes and looks for none of the secrets by
//! their length: no line has a 64-digit hexadecimal number except the fingerprint).

use crate::efi::{self, EFI, Firmware};
use crate::qemu;
use crate::{Artifacts, Variant, build};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// A TPM profile (libtpms 0.10) that has every command the probe uses, except the ones named.
/// `Commands` lists the allowed command codes as ranges, which may name implemented commands
/// only: the list below is the one of the profile of libtpms 0.9 (swtpm_setup prints it).
fn profile_without(cc: &[u32]) -> String {
    let implemented = [
        (0x11f, 0x122),
        (0x124, 0x12e),
        (0x130, 0x140),
        (0x142, 0x159),
        (0x15b, 0x15e),
        (0x160, 0x165),
        (0x167, 0x174),
        (0x176, 0x178),
        (0x17a, 0x193),
        (0x197, 0x197),
    ];
    let all: Vec<u32> = implemented.iter().flat_map(|&(a, b)| a..=b).collect();
    let mut ranges: Vec<String> = Vec::new();
    let mut start: Option<u32> = None;
    let mut prev = 0;
    for c in all.into_iter().filter(|c| !cc.contains(c)) {
        match start {
            Some(_) if c == prev + 1 => {}
            Some(s) => {
                ranges.push(format!("{s:#x}-{prev:#x}"));
                start = Some(c);
            }
            None => start = Some(c),
        }
        prev = c;
    }
    if let Some(s) = start {
        ranges.push(format!("{s:#x}-{prev:#x}"));
    }
    format!(
        "{{\"Name\":\"custom\",\"Description\":\"without {} commands\",\"StateFormatLevel\":2,\"Commands\":\"{}\"}}",
        cc.len(),
        ranges.join(",")
    )
}

/// A TPM state directory made by `swtpm_setup`, with `profile` when given. The tool starts a
/// swtpm of its own and sometimes times out on a loaded host: three attempts.
fn new_state(dir: &Path, profile: Option<&str>) -> Result<(), String> {
    let mut last = Err(String::new());
    for _ in 0..3 {
        last = new_state_once(dir, profile);
        if last.is_ok() {
            break;
        }
    }
    last
}

fn new_state_once(dir: &Path, profile: Option<&str>) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut c = Command::new("swtpm_setup");
    c.args(["--tpm2", "--config", "/dev/null", "--tpmstate"])
        .arg(dir);
    if let Some(p) = profile {
        c.arg("--profile").arg(p);
    }
    let out = c
        .output()
        .map_err(|e| format!("swtpm_setup: {e} (brew install swtpm)"))?;
    if !out.status.success() {
        return Err(format!(
            "swtpm_setup failed: {}",
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .chain(String::from_utf8_lossy(&out.stderr).lines())
                .rev()
                .take(5)
                .collect::<Vec<_>>()
                .join(" | ")
        ));
    }
    Ok(())
}

struct Swtpm {
    child: Child,
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        // The child of this process, killed through its handle (its PID); no kill by name.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_swtpm(dir: &Path, sock: &Path) -> Result<Swtpm, String> {
    let _ = std::fs::remove_file(sock);
    let child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--terminate", "--tpmstate"])
        .arg(format!("dir={}", dir.display()))
        .arg("--ctrl")
        .arg(format!("type=unixio,path={}", sock.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("swtpm: {e} (brew install swtpm)"))?;
    let swtpm = Swtpm { child };
    for _ in 0..100 {
        if sock.exists() {
            return Ok(swtpm);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("swtpm made no socket {}", sock.display()))
}

/// One boot of the probe disk to the shell; `tpm` is the state directory of the TPM, None for a
/// machine with no TPM device. The lines of the console.
fn boot(fw: &Firmware, disk: &Path, tpm: Option<&Path>, name: &str) -> Result<Vec<String>, String> {
    let sock = crate::target_dir().join(format!("swtpm-{name}.sock"));
    let _swtpm;
    let mut cmd = efi::command(&EFI, fw, disk, true, name)?;
    if let Some(dir) = tpm {
        _swtpm = Some(start_swtpm(dir, &sock)?);
        cmd.arg("-chardev")
            .arg(format!("socket,id=chrtpm,path={}", sock.display()))
            .args(["-tpmdev", "emulator,id=tpm0,chardev=chrtpm"])
            .args(["-device", "tpm-tis-device,tpmdev=tpm0"]);
    } else {
        _swtpm = None;
    }
    let o = qemu::run_until(cmd, Duration::from_secs(240), Some(crate::SHELL_CONNECTED))?;
    if !o.lines.iter().any(|l| l == crate::SHELL_CONNECTED) {
        return Err(format!(
            "{name}: no shell; last lines: {:?}",
            o.lines.iter().rev().take(15).collect::<Vec<_>>()
        ));
    }
    for l in tpm_lines(&o.lines) {
        println!("efi-tpm: [{name}] {l}");
    }
    Ok(o.lines)
}

fn tpm_lines(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter(|l| l.contains("efi-loader: tpm: ") || l.contains("efi-loader: tpm:"))
        .map(String::as_str)
        .collect()
}

fn fingerprint(lines: &[String]) -> Option<String> {
    lines.iter().find_map(|l| {
        l.split("tpm: identity fingerprint ")
            .nth(1)
            .map(|r| r.trim().to_string())
    })
}

/// A 64-digit hexadecimal run in a line: what a 32-byte secret would print as.
fn long_hex(line: &str) -> bool {
    let mut run = 0;
    for c in line.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run >= 64 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn expect(lines: &[String], what: &str, part: &str) -> Result<(), String> {
    if lines.iter().any(|l| l.contains(part)) {
        Ok(())
    } else {
        Err(format!(
            "{what}: no line with {part:?}; the probe said {:#?}",
            tpm_lines(lines)
        ))
    }
}

/// Nothing but the fingerprint line holds a long hexadecimal number.
fn no_secret(lines: &[String], what: &str) -> Result<(), String> {
    for l in lines {
        if l.contains("efi-loader: tpm") && long_hex(l) && !l.contains("identity fingerprint") {
            return Err(format!(
                "{what}: a probe line holds a long hexadecimal number: {l}"
            ));
        }
    }
    Ok(())
}

pub fn run() -> Result<(), String> {
    crate::relibc()?;
    let fw = efi::firmware()?;
    let a: Artifacts = build(Variant::Normal)?;
    let loader = efi::build_loader(&["tpm-probe"])?;
    let disk = crate::target_dir().join("efi-disk-tpm.raw");
    efi::make_disk(&loader, &a, &disk)?;
    let work = crate::target_dir().join("efi-tpm");
    let (state_a, state_b, state_c, state_d) = (
        work.join("a"),
        work.join("b"),
        work.join("lacks"),
        work.join("errors"),
    );
    new_state(&state_a, None)?;
    new_state(&state_b, None)?;
    new_state(&state_c, Some(&profile_without(&[0x155])))?;
    new_state(&state_d, Some(&profile_without(&[0x17b, 0x155])))?;

    let b1 = boot(&fw, &disk, Some(&state_a), "tpm-a1")?;
    expect(&b1, "state A, boot 1", "EFI_TCG2_PROTOCOL found")?;
    expect(&b1, "state A, boot 1", "ReadClock: ok")?;
    expect(&b1, "state A, boot 1", "GetRandom: ok")?;
    expect(
        &b1,
        "state A, boot 1",
        "the TPM lists every command the probe uses",
    )?;
    expect(
        &b1,
        "state A, boot 1",
        "second derivation in this boot: same fingerprint",
    )?;
    no_secret(&b1, "state A, boot 1")?;
    let fa = fingerprint(&b1).ok_or("state A, boot 1: no fingerprint")?;
    println!("efi-tpm: state A, boot 1: fingerprint {fa}");

    let b2 = boot(&fw, &disk, Some(&state_a), "tpm-a2")?;
    let fa2 = fingerprint(&b2).ok_or("state A, boot 2: no fingerprint")?;
    println!("efi-tpm: state A, boot 2: fingerprint {fa2}");
    if fa != fa2 {
        return Err(format!(
            "the same TPM state gave two fingerprints: {fa} and {fa2}"
        ));
    }

    let b3 = boot(&fw, &disk, Some(&state_b), "tpm-b1")?;
    let fb = fingerprint(&b3).ok_or("state B: no fingerprint")?;
    println!("efi-tpm: fresh state B: fingerprint {fb}");
    if fb == fa {
        return Err("a fresh TPM state gave the fingerprint of another".into());
    }

    let none = boot(&fw, &disk, None, "tpm-none")?;
    expect(&none, "no TPM", "no EFI_TCG2_PROTOCOL")?;
    if fingerprint(&none).is_some() {
        return Err("no TPM, and a fingerprint".into());
    }
    println!("efi-tpm: no TPM device: the loader says so and the boot reaches the shell");

    let lacks = boot(&fw, &disk, Some(&state_c), "tpm-lacks")?;
    expect(&lacks, "TPM without HMAC", "the TPM lacks HMAC")?;
    expect(&lacks, "TPM without HMAC", "no identity fingerprint")?;
    no_secret(&lacks, "TPM without HMAC")?;
    println!("efi-tpm: a TPM without TPM2_HMAC: named, no fingerprint, the boot reaches the shell");

    let errors = boot(&fw, &disk, Some(&state_d), "tpm-errors")?;
    expect(
        &errors,
        "TPM with errors",
        "GetRandom: failed: response code 0x143",
    )?;
    expect(&errors, "TPM with errors", "the TPM lacks GetRandom")?;
    expect(
        &errors,
        "TPM with errors",
        "HMAC: failed: response code 0x143",
    )?;
    expect(&errors, "TPM with errors", "no identity fingerprint")?;
    no_secret(&errors, "TPM with errors")?;
    println!(
        "efi-tpm: a TPM that answers with errors: each step has its line, the boot reaches the shell"
    );
    Ok(())
}
