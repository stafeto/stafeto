// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-cut freeze|rollback|squash|remove [point]`: the layer service is cut in the
//! middle of an operation on the layers (`probe-cut` points of `layerd::cut`), the machine is
//! killed on the line, and the same disk is started again.
//!
//! The first boot makes two frozen layers of known files and a live layer, then runs the
//! operation through the helper `layer-names`; the service stops at the point and the host kills
//! the machine. The second boot must find COMPOSITION whole (the layer service starts), the names
//! one of the two views whole (the one before the operation or the one after it), the operation
//! ended by itself (`status wait`), and `work/` empty; the host then reads the disk: no line of
//! COMPOSITION says `squash` or `removing`, and no list of moves is left in `work/`.

use crate::layer_posix::{Build, DISK_BYTES, ENDS, LIMIT, boot_until, read_checks, small_disk};
use crate::qemu;

const CHECK: &str = "the names are one of the two views whole and the operation ends";
const PASSED: &str = "layer-posix: cut ops verify checks passed";

/// The checks of the C program that this file's probes run, each once.
#[cfg(test)]
pub(crate) const CUT_OPS_CHECKS: [&str; 1] = [CHECK];

/// The points of each operation: the point of `layerd::cut` and what the service has done when it
/// stops there.
pub const POINTS: [(&str, &[(u8, &str)]); 4] = [
    (
        "freeze",
        &[
            (
                9,
                "COMPOSITION is written and synced, the rename is not made",
            ),
            (
                10,
                "the rename of COMPOSITION is made, the loop does not know",
            ),
        ],
    ),
    (
        "rollback",
        &[
            (
                9,
                "COMPOSITION is written and synced, the rename is not made",
            ),
            (
                10,
                "the rename of COMPOSITION is made, the loop does not know",
            ),
        ],
    ),
    (
        "squash",
        &[
            (
                11,
                "the list of the moves is whole and no commit names the new layer",
            ),
            (
                9,
                "the first COMPOSITION is written and synced, the rename is not made",
            ),
            (
                10,
                "the rename of the first COMPOSITION is made, no name has moved",
            ),
            (12, "half the names have moved"),
            (
                13,
                "the files of the new layer are in place and COMPOSITION says squash",
            ),
        ],
    ),
    (
        "remove",
        &[
            (
                9,
                "COMPOSITION is written and synced, the rename is not made",
            ),
            (10, "the rename of COMPOSITION is made, no file is removed"),
            (14, "half the files of a layer are removed"),
            (
                15,
                "the line of one layer of the removal is dropped, the next is not",
            ),
        ],
    ),
];

fn phase(op: &str) -> &'static [&'static str] {
    match op {
        "freeze" => &["phase-cutfreeze"],
        "rollback" => &["phase-cutrollback"],
        "squash" => &["phase-cutsquash"],
        _ => &["phase-cutremove"],
    }
}

fn cut_point(machine: &qemu::Machine, op: &str, point: u8, what: &str) -> Result<(), String> {
    let disk = small_disk(&format!("cutops-{op}-{point}"), DISK_BYTES)?;
    let at = point.to_string();
    let marker = format!("layerd: cut point {point}");
    let (cut, cut_seconds) = boot_until(
        machine,
        Build {
            probe: phase(op),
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
            "layer-cut {op} {point}: the service never said {marker:?}: {:?}",
            cut.lines
                .iter()
                .filter(|l| l.contains("layer-posix:") || l.contains("layerd:"))
                .collect::<Vec<_>>()
        ));
    }
    let (verify, verify_seconds) = boot_until(
        machine,
        Build {
            probe: &["phase-cutopsverify"],
            ..Build::default()
        },
        &disk,
        Vec::new(),
        LIMIT,
        &[],
        ENDS,
    )
    .map_err(|e| format!("layer-cut {op} {point}: {e}"))?;
    read_checks(&verify.lines, &[CHECK], PASSED)
        .map_err(|e| format!("layer-cut {op} {point} ({what}): {e}"))?;
    // The disk after the second boot: nothing of the operation is left half done.
    let text = crate::data_image::read_volume_file(&disk.0, b"/.layers/COMPOSITION")?;
    let text = String::from_utf8_lossy(&text);
    for bad in [" squash ", " removing "] {
        if text.contains(bad) {
            return Err(format!(
                "layer-cut {op} {point} ({what}): COMPOSITION still has {bad:?}: {text:?}"
            ));
        }
    }
    for name in [
        &b"/.layers/work/qtmp"[..],
        b"/.layers/work/q03",
        b"/.layers/work/m03",
        b"/.layers/work/i03",
    ] {
        if crate::data_image::volume_has(&disk.0, name)? {
            return Err(format!(
                "layer-cut {op} {point} ({what}): {} is left in work/",
                String::from_utf8_lossy(name)
            ));
        }
    }
    println!(
        "layer-cut {op} {point}: cut when {what} ({cut_seconds} s), the boot after it shows a whole view and the operation ends ({verify_seconds} s): ok"
    );
    Ok(())
}

pub fn cut(op: &str, args: &[String], machine: &qemu::Machine) -> Result<(), String> {
    let Some((_, points)) = POINTS.iter().find(|(name, _)| *name == op) else {
        return Err(format!("layer-cut: no operation {op}"));
    };
    match args {
        [] => {
            for (point, what) in *points {
                cut_point(machine, op, *point, what)?;
            }
            Ok(())
        }
        [point] => {
            let point: u8 = point.parse().map_err(|_| format!("{point} is no point"))?;
            let (_, what) = points
                .iter()
                .find(|(p, _)| *p == point)
                .ok_or_else(|| format!("layer-cut {op}: no point {point}"))?;
            cut_point(machine, op, point, what)
        }
        _ => Err(format!("layer-cut {op} [point]")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_points_are_those_of_the_service_and_each_operation_has_some() {
        let known: [u8; 7] = [9, 10, 11, 12, 13, 14, 15];
        for (op, points) in POINTS {
            assert!(!points.is_empty(), "{op}");
            for (p, _) in points {
                assert!(known.contains(p), "{op} {p}");
            }
        }
        assert_eq!(POINTS.len(), 4);
        assert_eq!(phase("squash"), ["phase-cutsquash"]);
    }
}
