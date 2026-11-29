// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-tamper`: the check of a sealed layer and the start from its MANIFEST, on a disk
//! the host changes between three boots.
//!
//! Boot 1 makes two layers of known files and freezes each; the freeze waits for the seal. The host
//! opens the disk image with the model of the data file service and changes one byte of a file of
//! the second layer in place. Boot 2: the check names that file and the layer is `damaged` in
//! LIST, and the root of COMPOSITION is the one the freeze gave (a check never raises it). The host
//! then changes one byte of the MANIFEST of the second layer. Boot 3: the start finds the root of
//! that MANIFEST is not the one COMPOSITION has and raises the root (STATUS_DEGRADED and the line),
//! the names of that layer are gone, and those of the layer below read the same.
//!
//! `cargo xtask layer-cut seal`: the service is cut in the middle of the seal of a layer
//! (`probe-cut` points `SEAL_MID` and `SEAL_RENAMED`) and the machine is killed; the next boot on
//! the same disk ends the seal, with the root the host computed for the same files with code of
//! its own (`layer_seal`), and `work/` empty.

use crate::layer_posix::{
    Build, DISK_BYTES, ENDS, LIMIT, PREFIX, boot_on, boot_until, mine, read_checks, small_disk,
};
use crate::{layer_seal, qemu};

const CHECK_TAMPER: &str = "two layers are frozen and sealed and a check finds them clean";
const CHECK_NAMES: &str = "a check names the changed file and the root stays";
const CHECK_RAISED: &str = "the layer of the bad manifest is gone and the one below reads the same";
const CHECK_CUT: &str = "the layer is sealed when the service has started again";
/// The checks of the probes of this file, which the C program of the probe holds (each once).
#[cfg(test)]
pub(crate) const TAMPER_CHECKS: [&str; 5] = [
    CHECK_TAMPER,
    CHECK_NAMES,
    CHECK_RAISED,
    CHECK_CHAIN,
    CHECK_CUT,
];
const PASSED_TAMPER: &str = "layer-posix: tamper checks passed";
const PASSED_NAMES: &str = "layer-posix: tamper check checks passed";
const PASSED_RAISED: &str = "layer-posix: tamper reread checks passed";
const CHECK_CHAIN: &str = "a chain id that is not the roots raises the root";
const PASSED_CHAIN: &str = "layer-posix: tamper chain checks passed";
const PASSED_CUT: &str = "layer-posix: cut seal verify checks passed";

/// The text after `key` up to a space, in the first line of the console that has `needle`.
fn field<'a>(lines: &'a [String], needle: &str, key: &str) -> Option<&'a str> {
    let line = lines.iter().find(|l| l.contains(needle))?;
    let at = line.find(key)? + key.len();
    line[at..].split_whitespace().next()
}

/// The `COMPOSITION` on the disk.
fn composition(disk: &std::path::Path) -> Result<String, String> {
    let text = crate::data_image::read_volume_file(disk, b"/.layers/COMPOSITION")?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// The line of the layer `n` in a COMPOSITION text.
fn layer_line(text: &str, n: u8) -> Result<&str, String> {
    let head = format!("layer {n:02} ");
    text.lines()
        .find(|l| l.starts_with(&head))
        .ok_or_else(|| format!("COMPOSITION has no layer {n:02}: {text:?}"))
}

pub fn tamper(machine: &qemu::Machine) -> Result<(), String> {
    let disk = small_disk("tamper", DISK_BYTES)?;
    let (first, first_seconds) = boot_on(
        machine,
        Build {
            probe: &["phase-tamper"],
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&first.lines, &[CHECK_TAMPER], PASSED_TAMPER)?;
    // The roots the two freezes told, and the same in COMPOSITION.
    let sealed: Vec<(String, String)> = first
        .lines
        .iter()
        .filter(|l| l.contains("layer-names: freeze ok"))
        .filter_map(|l| {
            let at = |k: &str| {
                let i = l.find(k)? + k.len();
                l[i..].split_whitespace().next().map(str::to_owned)
            };
            Some((at("root=")?, at("chain=")?))
        })
        .collect();
    if sealed.len() != 2 {
        return Err(format!(
            "layer-tamper: the probe froze {} layers with a root, 2 were due",
            sealed.len()
        ));
    }
    let text = composition(&disk.0)?;
    for (n, (root, chain)) in sealed.iter().enumerate() {
        let want = format!("layer {n:02} frozen sealed {root} {chain}");
        if !text.contains(&want) {
            return Err(format!(
                "layer-tamper: COMPOSITION lacks {want:?}: {text:?}"
            ));
        }
    }
    // The chain id of the second layer is the hash of the text of the first one's chain and the
    // second's root, which the host works out with its own code.
    let parse = |h: &str| -> Result<[u8; 32], String> {
        let mut out = [0u8; 32];
        if h.len() != 64 {
            return Err(format!("{h:?} is no digest"));
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
        }
        Ok(out)
    };
    let (r0, r1) = (parse(&sealed[0].0)?, parse(&sealed[1].0)?);
    let c1 = layer_seal::hex(&layer_seal::chain(Some(r0), r1));
    if sealed[0].0 != sealed[0].1 || sealed[1].1 != c1 {
        return Err(format!(
            "layer-tamper: the chain ids the service gave are not the host's: {sealed:?} against {c1}"
        ));
    }
    // One byte of a file of the second layer.
    crate::data_image::flip_volume_byte(&disk.0, b"/.layers/01/tp/b", 3)?;
    let (second, second_seconds) = boot_on(
        machine,
        Build {
            probe: &["phase-tampercheck"],
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&second.lines, &[CHECK_NAMES], PASSED_NAMES)?;
    let bad = second
        .lines
        .iter()
        .find(|l| l.contains("layer-names: check bad"))
        .ok_or("layer-tamper: the check did not name a file")?;
    if !bad.contains("layer=1 path=/tp/b") {
        return Err(format!("layer-tamper: the check named {bad:?}"));
    }
    if field(&second.lines, "layer-names: list ok", "damaged=") != Some("1") {
        return Err("layer-tamper: LIST does not show the layer damaged".to_owned());
    }
    let flags: u32 = field(&second.lines, "layer-names: status ok", "flags=")
        .and_then(|f| f.parse().ok())
        .ok_or("layer-tamper: no STATUS in the second boot")?;
    if flags & 8 != 0 {
        return Err(format!(
            "layer-tamper: the second boot raised the root (flags {flags})"
        ));
    }
    let text = composition(&disk.0)?;
    let want = format!("layer 01 frozen sealed {} {}", sealed[1].0, sealed[1].1);
    let line = layer_line(&text, 1)?;
    if !line.starts_with(&want) || !line.contains(" damaged ") {
        return Err(format!(
            "layer-tamper: COMPOSITION after the check: {line:?} (the root stays and the flag is set)"
        ));
    }
    // One byte of the MANIFEST of the second layer.
    crate::data_image::flip_volume_byte(&disk.0, b"/.layers/01.MANIFEST", 3)?;
    let (third, third_seconds) = boot_on(
        machine,
        Build {
            probe: &["phase-tamperreread"],
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&third.lines, &[CHECK_RAISED], PASSED_RAISED)?;
    if !third.lines.iter().any(|l| {
        l.contains("layerd: layer 01 does not match its manifest, the root is raised to 03")
    }) {
        return Err("layer-tamper: the start did not say it raised the root".to_owned());
    }
    let flags: u32 = field(&third.lines, "layer-names: status ok", "flags=")
        .and_then(|f| f.parse().ok())
        .ok_or("layer-tamper: no STATUS in the third boot")?;
    if flags & 8 == 0 {
        return Err(format!(
            "layer-tamper: STATUS_DEGRADED is not set in the third boot (flags {flags})"
        ));
    }
    let text = composition(&disk.0)?;
    for (n, state) in [
        (0u8, "frozen"),
        (1, "deferred"),
        (2, "deferred"),
        (3, "live"),
    ] {
        let line = layer_line(&text, n)?;
        if !line.starts_with(&format!("layer {n:02} {state} ")) {
            return Err(format!(
                "layer-tamper: COMPOSITION after the raise: {line:?}"
            ));
        }
    }
    // Only the chain id of the first layer is changed in COMPOSITION (its root and its MANIFEST stay):
    // the start works the chain id out again from the roots and raises the root over that layer.
    let text = composition(&disk.0)?;
    let line_at = text
        .find("layer 00 frozen sealed ")
        .ok_or("layer-tamper: no layer 00 in COMPOSITION")?;
    let chain_at = line_at + "layer 00 frozen sealed ".len() + 65;
    let flip = (0..64)
        .find(|k| matches!(text.as_bytes()[chain_at + k], b'0'..=b'9' | b'b'..=b'e'))
        .ok_or("layer-tamper: no digit to change")?;
    crate::data_image::flip_volume_byte(
        &disk.0,
        b"/.layers/COMPOSITION",
        (chain_at + flip) as u32,
    )?;
    let (fourth, fourth_seconds) = boot_on(
        machine,
        Build {
            probe: &["phase-tamperchain"],
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&fourth.lines, &[CHECK_CHAIN], PASSED_CHAIN)?;
    if !fourth
        .lines
        .iter()
        .any(|l| l.contains("layerd: layer 00 does not match its manifest, the root is raised to"))
    {
        return Err(
            "layer-tamper: the start did not raise the root over a chain id alone".to_owned(),
        );
    }
    println!(
        "layer-tamper on {}: two layers sealed in {first_seconds} s, the check names /tp/b of layer 01 and keeps its root in {second_seconds} s, the start raises the root over a changed MANIFEST in {third_seconds} s and over a changed chain id alone in {fourth_seconds} s: ok",
        machine.name
    );
    Ok(())
}

/// `cargo xtask layer-tamper breaks`: the service whose check compares the names and sizes and skips
/// the sums (`break-layerd-check-no-read`) must fail the probe after a byte of a file is changed:
/// the second boot's check finds nothing.
pub fn breaks(machine: &qemu::Machine) -> Result<(), String> {
    let feature = "break-layerd-check-no-read";
    let layerd: &'static [&'static str] = Box::leak(vec![feature].into_boxed_slice());
    let disk = small_disk("tamperbreak", DISK_BYTES)?;
    let (first, _) = boot_on(
        machine,
        Build {
            probe: &["phase-tamper"],
            layerd,
            ..Build::default()
        },
        &disk,
    )?;
    // The first boot passes: its check finds the layers clean, with the break as without it.
    read_checks(&first.lines, &[CHECK_TAMPER], PASSED_TAMPER)?;
    crate::data_image::flip_volume_byte(&disk.0, b"/.layers/01/tp/b", 3)?;
    let (second, seconds) = boot_on(
        machine,
        Build {
            probe: &["phase-tampercheck"],
            layerd,
            ..Build::default()
        },
        &disk,
    )?;
    let lines = mine(&second.lines);
    if lines.iter().any(|l| *l == &PASSED_NAMES[PREFIX.len()..]) {
        return Err(format!(
            "layer-tamper breaks: {feature} did not fail the probe"
        ));
    }
    let wanted = format!("{CHECK_NAMES} FAILED");
    if !lines.iter().any(|l| l.starts_with(&wanted)) {
        return Err(format!(
            "layer-tamper breaks: {feature} did not fail {CHECK_NAMES:?}; the lines: {lines:?}"
        ));
    }
    println!(
        "layer-tamper breaks: {feature} is caught by {CHECK_NAMES:?} after a byte of a file is changed (in {seconds} s)"
    );
    Ok(())
}

/// The files of the layer the cut probe seals: the five of `cutseal_first`, in the layer 00 of the
/// volume of the probe.
fn cut_entries() -> Vec<crate::data_image::LayerEntry> {
    use crate::data_image::{LAYER_POSIX_VOLUME_ENTRIES, LayerEntry};
    let mut entries: Vec<LayerEntry> = LAYER_POSIX_VOLUME_ENTRIES.to_vec();
    entries.push(LayerEntry::dir("/.layers/00/cs", 0o755, 0, 0));
    for i in 0..5 {
        let path: &'static str = Box::leak(format!("/.layers/00/cs/f{i}").into_boxed_str());
        let bytes: &'static [u8] =
            Box::leak(format!("file number {i}\n").into_bytes().into_boxed_slice());
        entries.push(LayerEntry::file(path, 0o644, 0, 0, bytes));
    }
    entries
}

fn cut_point(machine: &qemu::Machine, point: u8, what: &str) -> Result<(), String> {
    let disk = small_disk(&format!("cutseal{point}"), DISK_BYTES)?;
    let at = point.to_string();
    let marker = format!("layerd: cut point {point}");
    let (cut, cut_seconds) = boot_until(
        machine,
        Build {
            probe: &["phase-cutseal"],
            layerd: &["probe-cut"],
            ..Build::default()
        },
        &disk,
        Vec::new(),
        LIMIT,
        &[("STAFETO_LAYERD_CUT_AT", &at)],
        &marker,
    )?;
    if !cut.stopped_on_marker {
        return Err(format!(
            "layer-cut seal {point}: the service never said {marker:?}: {:?}",
            cut.lines
                .iter()
                .filter(|l| l.contains("layer-posix:") || l.contains("layerd:"))
                .collect::<Vec<_>>()
        ));
    }
    let (verify, verify_seconds) = boot_until(
        machine,
        Build {
            probe: &["phase-cutsealverify"],
            ..Build::default()
        },
        &disk,
        Vec::new(),
        LIMIT,
        &[],
        ENDS,
    )
    .map_err(|e| format!("layer-cut seal {point}: {e}"))?;
    read_checks(&verify.lines, &[CHECK_CUT], PASSED_CUT)
        .map_err(|e| format!("layer-cut seal {point} ({what}): {e}"))?;
    // The layer ends sealed with the root the host computed for the same files.
    let host = layer_seal::seal(&cut_entries(), 0);
    let text = composition(&disk.0)?;
    let line = layer_line(&text, 0)?;
    let want = format!(
        "layer 00 frozen sealed {} {}",
        layer_seal::hex(&host.root),
        layer_seal::hex(&host.root)
    );
    if !line.starts_with(&want) {
        return Err(format!(
            "layer-cut seal {point} ({what}): COMPOSITION says {line:?}, the host's root is {want:?}"
        ));
    }
    for name in [&b"/.layers/work/m00"[..], b"/.layers/work/i00"] {
        if crate::data_image::volume_has(&disk.0, name)? {
            return Err(format!(
                "layer-cut seal {point} ({what}): {} is left in work/",
                String::from_utf8_lossy(name)
            ));
        }
    }
    if mine(&verify.lines).iter().any(|l| l.contains("FAILED")) {
        return Err(format!("layer-cut seal {point}: a check failed"));
    }
    println!(
        "layer-cut seal {point}: cut when {what} ({cut_seconds} s), the layer ends sealed with the host's root and work/ is empty ({verify_seconds} s): ok"
    );
    Ok(())
}

/// The two points of the cut of the seal.
const CUT_POINTS: [(u8, &str); 2] = [
    (7, "the second file of the layer is hashed"),
    (
        8,
        "the MANIFEST and INODES are in place and the layer is still unsealed",
    ),
];

pub fn cut(args: &[String], machine: &qemu::Machine) -> Result<(), String> {
    match args {
        [] => {
            for (point, what) in CUT_POINTS {
                cut_point(machine, point, what)?;
            }
            Ok(())
        }
        [point] => {
            let point: u8 = point.parse().map_err(|_| format!("{point} is no point"))?;
            let (_, what) = CUT_POINTS
                .iter()
                .copied()
                .find(|(p, _)| *p == point)
                .ok_or_else(|| format!("layer-cut seal: no point {point}"))?;
            cut_point(machine, point, what)
        }
        _ => Err("layer-cut seal [point 7 or 8]".to_owned()),
    }
}

#[allow(dead_code)]
const _KEEP: &str = PREFIX;
