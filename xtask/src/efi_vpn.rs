// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The VPN half of `cargo xtask efi-identity`: the whole way of the server key, from the TPM to a
//! completed handshake with a peer. The VPN image (init with the boot data exchange, the network
//! service, `wgd` that kills itself 5 s after its first handshake) boots through the loader of
//! the VPN image under edk2 with swtpm, the fake of the metadata service on the host behind
//! `guestfwd` gives the user data, and the user-space peer of `lib/wg` talks to `wgd` through a
//! forwarded UDP port.
//!
//! Boots (`TPM state A` is one swtpm state directory kept across boots):
//!
//! * `a1`, state A: the key of the TPM. The public key `wgd` says is the public key the loader
//!   said; a handshake completes; `wgd` ends, its second instance says the same public key and a
//!   second handshake completes.
//! * `a2`, state A again: the same public key as `a1`, a handshake completes.
//! * `boot`, state A and the line `identity boot` in the user data: another public key, the same
//!   over the restart of `wgd`, a handshake completes.
//! * `failed`, a TPM without HMAC and no `identity boot`: the line with the reason and the way
//!   out, no tunnel.
//! * `failed-boot`, the same TPM with `identity boot`: the tunnel starts on a key of this boot.
//!
//! No line of the console holds a 44 character base64 text but the public keys.
//!
//! `break-key` runs `a1` on an image whose init gives every instance of `wgd` a fresh key: the
//! key after the restart differs and the probe must say so.

use crate::efi::{self, EFI};
use crate::efi_tpm::{identity_line, new_state, profile_without, start_swtpm};
use crate::net_probe::{ENTROPY, RAM, RNG, peer_binary};
use crate::qemu::{self, Input, Run};
use crate::vpn_boot_data::Fake;
use crate::{Artifacts, BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, probe_kernel};
use crate::{build_boot_image, net::NETD_STACK_SIZE};
use std::io::{BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

pub(crate) const WAIT: Duration = Duration::from_secs(300);

fn programs(broken: bool) -> &'static [ImageProgram] {
    let init: &'static [&'static str] = if broken {
        &["vpn-boot-data", "break-vpn-fresh-key"]
    } else {
        &["vpn-boot-data"]
    };
    Box::leak(Box::new([
        ("init", "init", INIT_STACK_SIZE, init),
        RAM,
        RNG,
        ENTROPY,
        ("netd", "netd", NETD_STACK_SIZE, &["boot-peers"]),
        ("wgd", "wgd", 512 * 1024, &["restart-probe"]),
    ]))
}

/// What a boot of the VPN image shows.
struct Seen {
    /// The public key of the loader's line, when it said one.
    loader: Option<String>,
    /// The public keys of the instances of `wgd`, in order.
    wgd: Vec<String>,
}

/// The text of base64 in a word: 43 characters and `=`.
pub(crate) fn is_key(word: &str) -> bool {
    word.len() == 44
        && word.ends_with('=')
        && word[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

pub(crate) fn unbase64(text: &str) -> Result<Vec<u8>, String> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::new();
    for chunk in text.trim_end_matches('=').as_bytes().chunks(4) {
        let mut bits = 0u32;
        for &c in chunk {
            bits = bits << 6 | u32::from(value(c).ok_or("a character outside base64")?);
        }
        let n = chunk.len();
        bits <<= 6 * (4 - n) as u32;
        let bytes = bits.to_be_bytes();
        out.extend_from_slice(&bytes[1..n]);
    }
    Ok(out)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|e| format!("hex: {e}")))
        .collect()
}

/// One handshake of the peer with the server whose public key is `public` through the UDP port
/// `port` of the host, which QEMU forwards to the guest. The peer sends its initiation, the
/// service answers, and the peer opens the answer: it then writes its first sealed packets, which
/// no one could make without the key that answered.
pub(crate) fn handshake(peer: &Path, public: &str, port: u16) -> Result<(), String> {
    let key = unbase64(public)?;
    let mut last = String::new();
    // The guest answers an initiation slowly under emulation (the curve operations run on the
    // budget of the handshake): one initiation, a long wait, and a new peer on a new socket only
    // when the wait ran out, so that no late answer reaches the wrong peer.
    for attempt in 1..=2 {
        let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("socket: {e}"))?;
        socket
            .connect(("127.0.0.1", port))
            .map_err(|e| format!("socket: {e}"))?;
        socket
            .set_read_timeout(Some(Duration::from_secs(120)))
            .map_err(|e| format!("socket: {e}"))?;
        let mut child = Command::new(peer)
            .arg(hex(&key))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("{}: {e}", peer.display()))?;
        let mut input = child.stdin.take().ok_or("the peer has no stdin")?;
        let mut output = BufReader::new(child.stdout.take().ok_or("the peer has no stdout")?);
        let mut line = String::new();
        let result = (|| -> Result<(), String> {
            output
                .read_line(&mut line)
                .map_err(|e| format!("peer: {e}"))?;
            socket
                .send(&unhex(line.trim())?)
                .map_err(|e| format!("send: {e}"))?;
            let mut answer = [0u8; 2048];
            let n = socket
                .recv(&mut answer)
                .map_err(|e| format!("no answer to the initiation (attempt {attempt}): {e}"))?;
            writeln!(input, "{}", hex(&answer[..n])).map_err(|e| format!("peer: {e}"))?;
            input.flush().map_err(|e| format!("peer: {e}"))?;
            line.clear();
            output
                .read_line(&mut line)
                .map_err(|e| format!("peer: {e}"))?;
            if unhex(line.trim()).is_ok_and(|b| !b.is_empty()) {
                Ok(())
            } else {
                Err("the peer could not open the answer".to_owned())
            }
        })();
        drop(input);
        let _ = child.kill();
        let _ = child.wait();
        match result {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(format!("no handshake: {last}"))
}

pub(crate) fn free_port() -> Result<u16, String> {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .map_err(|e| format!("a free port: {e}"))
}

/// Which line of the server key init says, and what `wgd` does after it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    /// The key of the TPM: the public key `wgd` says is the one the loader said.
    Tpm,
    /// The user data say `identity boot`.
    Boot,
    /// A TPM that gave no identity and no `identity boot`: no tunnel.
    NoTunnel,
    /// The same TPM with `identity boot`.
    BootAfterFailure,
}

/// One boot. The fake serves `mode` (`vpn_boot_data::user_data`); `tpm` is the state directory.
fn boot(
    disk: &Path,
    tpm: &Path,
    mode: &str,
    expect: Expect,
    restart: bool,
    name: &str,
) -> Result<Seen, String> {
    let fw = efi::firmware()?;
    let peer = peer_binary()?;
    let sock = crate::target_dir().join(format!("swtpm-{name}.sock"));
    let _swtpm = start_swtpm(tpm, &sock)?;
    let fake = Fake::in_dir(&format!("efi-identity-{name}"), mode)?;
    let port = free_port()?;
    let mut cmd = efi::command_with_entropy(&EFI, &fw, disk, true, name, true)?;
    cmd.arg("-chardev")
        .arg(format!("socket,id=chrtpm,path={}", sock.display()))
        .args(["-tpmdev", "emulator,id=tpm0,chardev=chrtpm"])
        .args(["-device", "tpm-tis-device,tpmdev=tpm0"]);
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
    let result = steps(&mut run, &peer, port, expect, restart);
    let output = run.stop();
    let (loader, wgd) = result.map_err(|e| {
        let from = output.lines.len().saturating_sub(30);
        format!(
            "{name}: {e}\nthe last lines of the console:\n  {}\nthe log of the fake: {:?}",
            output.lines[from..].join("\n  "),
            fake.log()
        )
    })?;
    let mut allowed: Vec<&String> = wgd.iter().collect();
    if let Some(l) = &loader {
        allowed.push(l);
    }
    for line in &output.lines {
        for word in line.split_whitespace().filter(|w| is_key(w)) {
            if !allowed.iter().any(|k| k.as_str() == word) {
                return Err(format!(
                    "{name}: a key of 44 characters on the console that is no public key of the server: {line}"
                ));
            }
        }
    }
    Ok(Seen { loader, wgd })
}

pub(crate) type Keys = (Option<String>, Vec<String>);

fn generation_key(line: &str, generation: u32) -> Option<String> {
    // The restart image (`restart-probe`) says `wgd: g<N> <key>`, other builds `wgd: generation
    // <N> public key <key>`.
    let rest = line
        .split(&format!("wgd: g{generation} "))
        .nth(1)
        .or_else(|| {
            line.split(&format!("wgd: generation {generation} public key "))
                .nth(1)
        })?;
    let key = rest.split_whitespace().next()?;
    is_key(key).then(|| key.to_owned())
}

pub(crate) fn steps(
    run: &mut Run,
    peer: &Path,
    port: u16,
    expect: Expect,
    restart: bool,
) -> Result<Keys, String> {
    steps_with(run, expect, restart, &mut || Ok(()), &mut |key| {
        handshake(peer, key, port)
    })
}

/// `steps`, with `after_said` called once init has said where the server key comes from: the
/// kernel and init are running by then.
/// `exchange` is called with the public key `wgd` said, for each generation, and makes whatever
/// the peer does with the tunnel (at least one handshake).
pub(crate) fn steps_with(
    run: &mut Run,
    expect: Expect,
    restart: bool,
    after_said: &mut dyn FnMut() -> Result<(), String>,
    exchange: &mut dyn FnMut(&str) -> Result<(), String>,
) -> Result<Keys, String> {
    let mut loader = None;
    if expect == Expect::Tpm || expect == Expect::Boot {
        let line = run.expect_line(
            "the loader's public key",
            |l| l.contains("efi-loader: identity: public key "),
            WAIT,
        )?;
        loader = Some(
            identity_line(&[line])
                .ok_or("the loader's line has no public key")?
                .0,
        );
    }
    let said = match expect {
        Expect::Tpm => "vpn: the server key comes from the TPM of this instance",
        Expect::Boot => {
            "vpn: this server key lasts until the next boot: identity boot is set in the user data"
        }
        Expect::NoTunnel => {
            "vpn: no tunnel: the TPM gave no identity (the TPM lacks a command); stop and start the instance once, and only if the TPM fails again add the line \"identity boot\" to the user data: it gives a new key at every boot, and every client must then take the new public key"
        }
        Expect::BootAfterFailure => {
            "vpn: this server key lasts until the next boot: identity boot is set and the TPM gave no identity (the TPM lacks a command)"
        }
    };
    run.expect_seen(said, WAIT)?;
    after_said()?;
    if expect == Expect::NoTunnel {
        // The tunnel service stays idle: no ready line, no key, for as long as a start takes.
        let _ = run.expect("\u{1}never", Duration::from_secs(20));
        if run
            .lines()
            .iter()
            .any(|l| l.contains("wgd: ready") || l.contains("wgd: generation"))
        {
            return Err("the tunnel started with no server key".into());
        }
        return Ok((None, Vec::new()));
    }
    let mut keys = Vec::new();
    let generations = if restart { 2 } else { 1 };
    for generation in 1..=generations {
        let line = run.expect_line(
            "a public key of wgd",
            |l| generation_key(l, generation).is_some(),
            WAIT,
        )?;
        let key = generation_key(&line, generation).ok_or("no key")?;
        if let Some(first) = keys.first()
            && *first != key
        {
            return Err(format!(
                "the key of the tunnel changed after a restart of wgd: generation 1 said {first}, generation {generation} said {key}"
            ));
        }
        if expect == Expect::Tpm && loader.as_ref() != Some(&key) {
            return Err(format!(
                "wgd says the public key {key}, the loader said {:?}",
                loader
            ));
        }
        if expect == Expect::Boot && loader.as_ref() == Some(&key) {
            return Err("identity boot gave the key of the TPM".into());
        }
        run.expect_times("wgd: ready", generation as usize, WAIT)?;
        exchange(&key)?;
        println!(
            "efi-identity: generation {generation}: a handshake with the public key {key} completed"
        );
        keys.push(key);
        if generation == 1 && restart {
            run.expect_seen("wgd: probe kill generation 1", WAIT)?;
        }
    }
    Ok((loader, keys))
}

/// Builds the disk of the VPN image: the loader of `vpn-identity`, the kernel and the image.
fn disk(broken: bool) -> Result<crate::row_lock::Owned, String> {
    let a: Artifacts = probe_kernel(programs(broken))?;
    let name = if broken {
        "boot-vpn-identity-break.img"
    } else {
        "boot-vpn-identity.img"
    };
    let image = build_boot_image(name, programs(broken), BOOT_PROFILE)?;
    let a = Artifacts {
        boot_image: image,
        ..a
    };
    let loader = efi::build_loader(&["vpn-identity"])?;
    let path = crate::row_lock::own(if broken {
        "efi-disk-vpn-identity-break.raw"
    } else {
        "efi-disk-vpn-identity.raw"
    })?;
    efi::make_disk(&loader, &a, &path)?;
    Ok(path)
}

/// `cargo xtask efi-identity` after its boots of the loader: the boots of the VPN image.
pub fn run() -> Result<(), String> {
    crate::relibc()?;
    let disk = disk(false)?;
    let work = crate::row_lock::own("efi-identity-tpm")?;
    let (a, f) = (work.join("a"), work.join("failed"));
    new_state(&a, None)?;
    new_state(&f, Some(&profile_without(&[0x155])))?;
    let a1 = boot(&disk, &a, "identity", Expect::Tpm, true, "vpn-a1")?;
    let a2 = boot(&disk, &a, "identity", Expect::Tpm, false, "vpn-a2")?;
    if a1.loader != a2.loader || a1.wgd.first() != a2.wgd.first() {
        return Err("the same TPM state gave two server keys over two boots".into());
    }
    println!(
        "efi-identity: one TPM state, two boots, two instances of wgd in the first: one public key, a handshake each time"
    );
    let b = boot(&disk, &a, "identity-boot", Expect::Boot, true, "vpn-boot")?;
    if b.wgd.first() == a1.wgd.first() {
        return Err("identity boot gave the public key of the TPM".into());
    }
    println!("efi-identity: identity boot: another key, the same over the restart of wgd");
    boot(&disk, &f, "identity", Expect::NoTunnel, false, "vpn-failed")?;
    println!("efi-identity: a failed TPM, no identity boot: the line with the reason, no tunnel");
    boot(
        &disk,
        &f,
        "identity-boot",
        Expect::BootAfterFailure,
        false,
        "vpn-failed-boot",
    )?;
    println!("efi-identity: a failed TPM with identity boot: a key of this boot, a handshake");
    Ok(())
}

/// `cargo xtask efi-identity break-key`: init gives every instance of `wgd` a fresh key, and the
/// probe must see the key change over the restart.
pub fn break_key() -> Result<(), String> {
    crate::relibc()?;
    let disk = disk(true)?;
    let work = crate::row_lock::own("efi-identity-tpm-break")?;
    let a = work.join("a");
    new_state(&a, None)?;
    match boot(&disk, &a, "identity", Expect::Tpm, true, "vpn-break") {
        Err(e) if e.contains("the key of the tunnel changed after a restart of wgd") => {
            println!(
                "efi-identity break-key: caught: the key of the tunnel changed after a restart of wgd"
            );
            Ok(())
        }
        Err(e) => Err(format!(
            "efi-identity break-key: the probe failed for another reason: {e}"
        )),
        Ok(_) => {
            Err("efi-identity break-key: the probe passed with a fresh key at every start".into())
        }
    }
}
