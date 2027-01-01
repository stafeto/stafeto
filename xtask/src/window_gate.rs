// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The source gate of the device windows (stafeto#1533). The programs are built without
//! `strict-align`, so the compiler may read or write a word at any address with one access, and
//! device memory takes aligned accesses alone. In the crates that map device windows, registers
//! are reached through the wrappers of `WRAPPERS`; two rules keep it so:
//!
//! 1. every other file has the number of raw accesses of `PINNED`, each with what it reaches
//!    (DMA memory, shared pages, the program's own memory), so a new one is read before it lands;
//! 2. a window address is never cast to a pointer, but for the bases handed to `virtio-drivers`,
//!    whose accesses are the `ldr` and `str` of `safe-mmio` (its feature `custom-mmio` stays off);
//! 3. the wrappers read with a load of acquire semantics alone (`ldar`), so that a register where
//!    nothing answers may end the reading program alone (stafeto#1627).

use std::path::{Path, PathBuf};

/// The crates that map device windows or hold the access to them. A test holds the services of
/// init's table with windows to this list.
const CRATES: [&str; 18] = [
    "lib/rt",
    "lib/ena",
    "lib/nvme",
    "lib/virtio-net",
    "lib/virtio-mmio",
    "lib/gem-hw",
    "services/clock",
    "services/netd",
    "services/nvme",
    "services/power",
    "services/rp1",
    "services/uart",
    "services/virtio-blk",
    "services/virtio-console",
    "services/virtio-gpu",
    "services/virtio-input",
    "services/virtio-rng",
    "services/wdog",
];

/// The files where access to registers lives.
const WRAPPERS: [&str; 5] = [
    "lib/rt/src/mmio.rs",
    "lib/ena/src/mmio.rs",
    "lib/nvme/src/mmio.rs",
    "lib/virtio-net/src/mmio.rs",
    "lib/ena/src/llq.rs",
];

/// The loads a wrapper reads a register with. Another load of a wrapper may raise an SError, or
/// lack the order the drivers rely on.
const ACQUIRE_LOADS: [&str; 3] = ["\"ldar ", "\"ldarb ", "\"ldarh "];

/// What counts as a raw access.
const RAW: [&str; 10] = [
    "as *const",
    "as *mut",
    "read_volatile",
    "write_volatile",
    "read_unaligned",
    "write_unaligned",
    "copy_nonoverlapping",
    "from_raw_parts",
    "write_bytes",
    "asm!",
];

/// The names under which the services hold the address of a device window.
const WINDOWS: [&str; 13] = [
    "BAR_AT",
    "ECAM_AT",
    "MSIX_AT",
    "MSIX_PBA_AT",
    "GEM_AT",
    "REGS_AT",
    "RTC_AT",
    "RP1_AT",
    "BRIDGE_AT",
    "LLQ_AT",
    "bar_at",
    "ecam_at",
    "mmio_at",
];

/// The files that hand the base of a window to `virtio-drivers`, one cast each.
const HAND_OVERS: [(&str, usize); 3] = [
    ("services/virtio-blk/src/main.rs", 1),
    ("services/virtio-console/src/main.rs", 1),
    ("services/virtio-rng/src/main.rs", 1),
];

/// The raw accesses of every other file, and what they reach.
const PINNED: [(&str, usize, &str); 43] = [
    ("lib/ena/src/device.rs", 4, "DMA memory of the admin queues"),
    (
        "lib/ena/src/io.rs",
        9,
        "DMA memory of the I/O rings and buffers",
    ),
    (
        "lib/gem-hw/src/lib.rs",
        4,
        "DMA memory of the descriptor rings",
    ),
    (
        "lib/nvme/src/device.rs",
        8,
        "DMA memory of the queues and lists",
    ),
    (
        "lib/rt/src/dma.rs",
        7,
        "cache maintenance, barriers and CTR_EL0",
    ),
    ("lib/rt/src/lib.rs", 2, "the program's own memory"),
    (
        "lib/rt/src/loader.rs",
        2,
        "the loader's mapping of a program's memory",
    ),
    ("lib/rt/src/msgbuf.rs", 3, "the thread's message buffer"),
    ("lib/rt/src/sys.rs", 7, "the system calls"),
    ("lib/rt/src/time.rs", 5, "the counter's registers"),
    (
        "lib/rt/src/upcall.rs",
        5,
        "the upcall context in the message buffer",
    ),
    (
        "lib/virtio-mmio/src/lib.rs",
        5,
        "DMA pages, a barrier and the base handed to virtio-drivers",
    ),
    ("lib/virtio-net/src/barrier.rs", 2, "barriers"),
    (
        "lib/virtio-net/src/copy.rs",
        6,
        "frames in DMA memory and the program's own",
    ),
    (
        "lib/virtio-net/src/ffi.rs",
        11,
        "frames in DMA memory and the pointers of the C face",
    ),
    (
        "lib/virtio-net/src/host.rs",
        2,
        "DMA pages and the base handed to virtio-drivers",
    ),
    (
        "lib/virtio-net/src/port.rs",
        1,
        "an index word of a shared ring",
    ),
    ("lib/virtio-net/src/rings.rs", 4, "buffers in DMA memory"),
    (
        "lib/virtio-net/src/transport.rs",
        1,
        "the base handed to virtio-drivers",
    ),
    (
        "services/clock/src/main.rs",
        4,
        "the boot image and the shared clock pages",
    ),
    (
        "services/netd/src/bypass.rs",
        7,
        "the shared pages of a bypass client",
    ),
    (
        "services/netd/src/calls.rs",
        3,
        "a client's cell in shared memory",
    ),
    (
        "services/netd/src/cells.rs",
        7,
        "cells in memory shared with clients",
    ),
    ("services/netd/src/copy.rs", 1, "the program's own memory"),
    (
        "services/netd/src/demand.rs",
        1,
        "memory shared with a client",
    ),
    ("services/netd/src/device.rs", 2, "buffers in DMA memory"),
    ("services/netd/src/gemwire.rs", 2, "buffers in DMA memory"),
    (
        "services/netd/src/instance.rs",
        1,
        "the argument of a thread",
    ),
    (
        "services/netd/src/main.rs",
        7,
        "memory shared with stacks and clients, and a deliberate fault of a probe",
    ),
    ("services/netd/src/net.rs", 4, "the program's own buffers"),
    (
        "services/netd/src/pad_probe.rs",
        1,
        "a probe's shared pages",
    ),
    (
        "services/netd/src/roots.rs",
        1,
        "the process service's page of the credentials generations",
    ),
    (
        "services/netd/src/switch.rs",
        1,
        "the table of ports, shared with the switch thread",
    ),
    (
        "services/netd/src/switchlogic/commands.rs",
        3,
        "the command ring between threads",
    ),
    (
        "services/netd/src/switchlogic/ring.rs",
        4,
        "the frame rings between threads",
    ),
    (
        "services/netd/src/timeline.rs",
        6,
        "the shared timeline of a probe",
    ),
    (
        "services/nvme/src/main.rs",
        4,
        "staging cells in DMA memory, client buffers and barriers",
    ),
    (
        "services/uart/src/main.rs",
        2,
        "system instructions of the console",
    ),
    (
        "services/virtio-blk/src/main.rs",
        8,
        "DMA pages, client buffers and the base handed to virtio-drivers",
    ),
    (
        "services/virtio-console/src/main.rs",
        10,
        "DMA pages, shared text and the base handed to virtio-drivers",
    ),
    (
        "services/virtio-gpu/src/main.rs",
        21,
        "command buffers and pictures in DMA and shared memory",
    ),
    (
        "services/virtio-input/src/main.rs",
        5,
        "event buffers in DMA memory",
    ),
    (
        "services/virtio-rng/src/main.rs",
        12,
        "DMA pages, shared memory and the base handed to virtio-drivers",
    ),
];

/// The lines of code of `text`: without comments and without the test module at its end.
fn code(text: &str) -> impl Iterator<Item = &str> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let end = (0..lines.len())
        .find(|&i| {
            lines[i] == "#[cfg(test)]"
                && lines
                    .get(i + 1)
                    .is_some_and(|l| l.starts_with("mod ") && l.ends_with('{'))
        })
        .unwrap_or(lines.len());
    lines.into_iter().take(end).filter(|l| !l.starts_with("//"))
}

fn raw_accesses(line: &str) -> usize {
    RAW.iter().map(|p| line.matches(p).count()).sum()
}

fn names_a_window(line: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| WINDOWS.contains(&word))
}

/// The files of the crates, by the path from `root`, with their text; tests and models left out.
fn sources(root: &Path) -> Result<Vec<(String, String)>, String> {
    fn walk(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
        let why = |e: std::io::Error| format!("{}: {e}", dir.display());
        for entry in std::fs::read_dir(dir).map_err(why)? {
            let path = entry.map_err(why)?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if path.is_dir() {
                if name != "tests" {
                    walk(&path, found)?;
                }
            } else if name.ends_with(".rs") && name != "tests.rs" && !name.starts_with("model") {
                found.push(path);
            }
        }
        Ok(())
    }
    let mut paths = Vec::new();
    for name in CRATES {
        walk(&root.join(name).join("src"), &mut paths)?;
    }
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let relative = path.strip_prefix(root).unwrap_or(&path);
            Ok((relative.display().to_string(), text))
        })
        .collect()
}

/// What the two rules find wrong in `sources`.
fn judge(sources: &[(String, String)]) -> Vec<String> {
    let mut wrong = Vec::new();
    for (path, text) in sources {
        if WRAPPERS.contains(&path.as_str()) {
            // The host's tests build the volatile access of core where the target has the instruction.
            let plain = code(text)
                .filter(|l| l.contains("\"ld") && !ACQUIRE_LOADS.iter().any(|a| l.contains(a)))
                .count();
            if plain != 0 {
                wrong.push(format!(
                    "{path}: {plain} loads other than `ldar`: a register is read with it (stafeto#1627)"
                ));
            }
            continue;
        }
        let found: usize = code(text).map(raw_accesses).sum();
        let pinned = PINNED
            .iter()
            .find(|(p, _, _)| p == path)
            .map_or(0, |&(_, n, _)| n);
        if found != pinned {
            wrong.push(format!(
                "{path}: {found} raw accesses, {pinned} pinned: a register goes through rt::mmio; \
                 another access is pinned with what it reaches in PINNED of xtask/src/window_gate.rs"
            ));
        }
        let casts = code(text)
            .filter(|l| names_a_window(l) && raw_accesses(l) > 0)
            .count();
        let allowed = HAND_OVERS
            .iter()
            .find(|(p, _)| p == path)
            .map_or(0, |&(_, n)| n);
        if casts != allowed {
            wrong.push(format!(
                "{path}: {casts} raw accesses to a device window's address, {allowed} listed: \
                 a register goes through rt::mmio"
            ));
        }
    }
    for (path, _, _) in PINNED {
        if !sources.iter().any(|(p, _)| p == path) {
            wrong.push(format!("{path}: pinned in PINNED and not there"));
        }
    }
    wrong
}

pub fn check(root: &Path) -> Result<(), String> {
    let mut wrong = judge(&sources(root)?);
    // `safe-mmio` reaches a register of `virtio-drivers` with one `ldr` or `str` unless a crate
    // asks for its own functions.
    for name in CRATES {
        let manifest = root.join(name).join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest)
            .map_err(|e| format!("{}: {e}", manifest.display()))?;
        if text.contains("custom-mmio") {
            wrong.push(format!(
                "{name}/Cargo.toml: turns on safe-mmio's `custom-mmio`"
            ));
        }
    }
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!("device windows:\n  {}", wrong.join("\n  ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tree_keeps_the_rules() {
        check(&crate::root()).unwrap();
    }

    /// The break of the gate: a plain unaligned read of a register, planted in a driver.
    #[test]
    fn an_unaligned_read_in_a_driver_is_red_by_both_rules() {
        let uart = "services/uart/src/main.rs";
        let mut all = sources(&crate::root()).unwrap();
        let text = &mut all.iter_mut().find(|(p, _)| p == uart).unwrap().1;
        *text = format!(
            "let v = unsafe {{ core::ptr::read_unaligned((REGS_AT + 1) as *const u32) }};\n{text}"
        );
        let wrong = judge(&all);
        assert_eq!(wrong.len(), 2, "{wrong:?}");
        assert!(wrong.iter().all(|w| w.starts_with(uart)));
    }

    /// The break of the third rule: a wrapper that reads with another load.
    #[test]
    fn a_plain_load_in_a_wrapper_is_red() {
        for (path, load) in WRAPPERS[..4]
            .iter()
            .flat_map(|p| ["\"ldr ", "\"ldur ", "\"ldp ", "\"ldxr "].map(|l| (p, l)))
        {
            let mut all = sources(&crate::root()).unwrap();
            let text = &mut all.iter_mut().find(|(p, _)| p == path).unwrap().1;
            assert!(text.contains("\"ldar "), "{path}");
            *text = text.replacen("\"ldar ", load, 1);
            let wrong = judge(&all);
            assert_eq!(wrong.len(), 1, "{wrong:?}");
            assert!(wrong[0].starts_with(path), "{wrong:?}");
        }
    }

    #[test]
    fn the_services_with_windows_are_in_the_gate() {
        for record in init::table::TABLE.iter().filter(|r| !r.windows.is_empty()) {
            let name = format!("services/{}", record.program);
            assert!(CRATES.contains(&name.as_str()), "{name} maps a window");
        }
    }

    #[test]
    fn the_wrappers_are_files_of_the_crates() {
        let all = sources(&crate::root()).unwrap();
        for path in WRAPPERS {
            assert!(all.iter().any(|(p, _)| p == path), "{path}");
        }
    }
}
