// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rule of the kernel of the probe images (#702, #711): an image with no console service
//! runs on the kernel that keeps the headers of line pieces (`Variant::KeepPieces`), so that
//! `Untag` puts a line back whole when another writer's record lands between its pieces. The
//! function `probe_kernel` makes the choice; a probe builds its kernel through it.
//!
//! The host test here scans the sources of xtask for a use of `Variant::Normal` that does not
//! go through the function, and fails on each one that the list `EXCEPTIONS` does not name.

use std::path::Path;

/// Where `Variant::Normal` stays: the file, the function that holds it, and why the image there
/// has a console service or is no probe image.
pub(crate) const EXCEPTIONS: &[(&str, &str, &str)] = &[
    (
        "smp_check.rs",
        "artifacts",
        "test init writes each line with one debug_write, and the report is judged from the raw \
         console of EC2, where nothing untags pieces",
    ),
    // The rule itself and the lists of kernels.
    (
        "main.rs",
        "probe_variant",
        "the rule: the plain kernel for an image with a console service",
    ),
    ("main.rs", "ALL", "the list of every variant"),
    (
        "main.rs",
        "built_kernels",
        "the list of the kernels that the group build makes",
    ),
    (
        "main.rs",
        "build",
        "the plain kernel of a measurement image gives way to the one the measurement names",
    ),
    (
        "main.rs",
        "main",
        "`cargo xtask build` builds the plain kernel and no image",
    ),
    (
        "main.rs",
        "test",
        "the kernels the boots of `test` share, built before they start",
    ),
    (
        "ci.rs",
        "all_steps",
        "the kernels the steps share, and the disassembly of the shipping kernel",
    ),
    (
        "tests.rs",
        "each_kind_of_test_build_has_an_el0_image",
        "a host test of the variants",
    ),
    // The kernel and no probe image: its code, its size, the release.
    ("kernel_size.rs", "command", "the size of the kernel"),
    (
        "pc_profile.rs",
        "identity_break",
        "the code sections of the kernel",
    ),
    ("release.rs", "build", "the shipped release"),
    ("aws_release.rs", "stage_disks", "the shipped image of EC2"),
    (
        "aws.rs",
        "image",
        "the shipped image of EC2, with the driver of the UART",
    ),
    (
        "aws_vpn.rs",
        "build_disk",
        "the shipped VPN image of EC2, with the driver of the UART",
    ),
    // The boot image of the build: BOOT_PROGRAMS or its test lists, with the driver of the UART.
    ("main.rs", "run", "the boot image of the build"),
    ("main.rs", "boot_smoke", "the boot image of the build"),
    ("main.rs", "smp_boots", "the boot image of the build"),
    ("main.rs", "smp_boot", "the boot image of the build"),
    ("main.rs", "smp_left_out", "the boot image of the build"),
    ("main.rs", "two_gib_boot", "the boot image of the build"),
    ("main.rs", "console_dialog", "the boot image of the build"),
    (
        "main.rs",
        "elf_boot_reports_missing_device_tree",
        "the boot image of the build",
    ),
    (
        "main.rs",
        "bad_boot_images_stop_the_boot",
        "the boot image of the build",
    ),
    (
        "main.rs",
        "init_fault_stops_the_machine",
        "the boot image of the build",
    ),
    (
        "main.rs",
        "panic_prints_the_log_nobody_showed",
        "the boot image of the build",
    ),
    (
        "main.rs",
        "no_u128_division_is_linked",
        "the code of the kernel",
    ),
    (
        "main.rs",
        "init_tests_on",
        "the init tests on the boot image of the build",
    ),
    (
        "main.rs",
        "power_button",
        "POWER_BUTTON_PROGRAMS has the driver of the UART",
    ),
    ("main.rs", "gdb", "the boot image of the build"),
    ("main.rs", "write_measures", "the sizes of the build"),
    (
        "efi.rs",
        "run",
        "the boot image of the build behind the firmware",
    ),
    (
        "efi.rs",
        "fixtures",
        "the boot image of the build behind the firmware",
    ),
    (
        "efi.rs",
        "breaks",
        "the boot image of the build behind the firmware",
    ),
    (
        "efi_tpm.rs",
        "run",
        "the boot image of the build behind the firmware",
    ),
    (
        "efi_tpm.rs",
        "identity",
        "the boot image of the build behind the firmware",
    ),
    (
        "base_image.rs",
        "command",
        "the images of the packages, with the shell",
    ),
    (
        "pkg_probes.rs",
        "boot",
        "the images of the packages, with the shell",
    ),
    // Timing runs and a window: the plain kernel, whatever the list.
    (
        "rtbench.rs",
        "priority",
        "a timing run of the image RTBENCH_PROGRAMS (no console service) on the kernel that ships",
    ),
    (
        "rtbench.rs",
        "lazy",
        "a timing run of the image RTBENCH_PROGRAMS (no console service) on the kernel that ships, HVF",
    ),
    (
        "rtbench.rs",
        "run",
        "a timing run of the image RTBENCH_PROGRAMS (no console service) on the kernel that ships, TCG and HVF",
    ),
    (
        "desk.rs",
        "window",
        "the manual window inherits stdout: a kept header would reach the terminal",
    ),
    // The images of the shell with the network, which have the driver of the UART, on the plain
    // kernel or on the kernel of the time stamps.
    (
        "net_bench.rs",
        "prepare",
        "the images of the shell with the network (the UART)",
    ),
    (
        "switch_response.rs",
        "prepare_of",
        "the images of the shell with the network (the UART)",
    ),
    // The probe that takes the plain kernel through `probe_kernel` itself.
    (
        "budget_hog.rs",
        "run",
        "`probe` sends the plain kernel through probe_kernel; the kernels with a break keep their own",
    ),
];

/// A use of `Variant::Normal` that builds or names the plain kernel: the file's line number and
/// the function that holds it. A line of a comment, a match arm (`Variant::Normal =>`), a call of
/// a method (`Variant::Normal.feature()`) and a comparison (`== Variant::Normal`) are no use.
pub(crate) fn uses(source: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut current = String::new();
    for (index, line) in source.lines().enumerate() {
        let text = line.trim_start();
        if text.starts_with("//") {
            continue;
        }
        if let Some(name) = function_name(text) {
            current = name;
        }
        let mut from = 0;
        while let Some(at) = line[from..].find("Variant::Normal") {
            let start = from + at;
            let end = start + "Variant::Normal".len();
            from = end;
            let rest = line[end..].trim_start();
            let before = line[..start]
                .trim_end()
                .trim_end_matches("crate::")
                .trim_end_matches("super::")
                .trim_end();
            let skipped = rest.starts_with("=>")
                || rest.starts_with('.')
                || rest.starts_with("if ")
                || before.ends_with("==")
                || before.ends_with("!=")
                || line[end..].starts_with(|c: char| c.is_alphanumeric() || c == '_');
            if !skipped {
                found.push((index + 1, current.clone()));
            }
        }
    }
    found
}

/// The name of the function that a line declares, if it does; the list of the variants (`const
/// ALL`) names a place of its own.
fn function_name(text: &str) -> Option<String> {
    let mut rest = text;
    for word in ["pub(crate) ", "pub "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    if let Some(item) = rest.strip_prefix("const ") {
        let name: String = item
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
            .collect();
        if name == "ALL" && item[name.len()..].starts_with(':') {
            return Some(name);
        }
    }
    rest = text;
    for word in ["pub(crate) ", "pub ", "const ", "async ", "unsafe "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The uses in `source`, of the file `file`, that the list does not name.
pub(crate) fn unlisted(
    file: &str,
    source: &str,
    exceptions: &[(&str, &str, &str)],
) -> Vec<(usize, String)> {
    uses(source)
        .into_iter()
        .filter(|(_, function)| {
            !exceptions
                .iter()
                .any(|(f, g, _)| *f == file && g == function)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ImageProgram, Variant, probe_variant};

    /// The sources of xtask, the files of the folders below `src` too, by their path under it.
    fn sources() -> Vec<(String, String)> {
        fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    walk(&path, base, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let name = path
                        .strip_prefix(base)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    out.push((name, std::fs::read_to_string(&path).unwrap()));
                }
            }
        }
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut out = Vec::new();
        walk(&base, &base, &mut out);
        out
    }

    /// Every probe builds its kernel through `probe_kernel`: a use of `Variant::Normal` outside
    /// the list `EXCEPTIONS` fails here, so that a new probe cannot leave the plain kernel under
    /// an image with no console service.
    #[test]
    fn probes_build_their_kernel_through_probe_kernel() {
        let all = sources();
        // The scan reaches the folders below src.
        assert!(all.iter().any(|(name, _)| name == "ostest/full.rs"));
        let mut bad = Vec::new();
        for (name, text) in all {
            if name == "probe_kernel_rule.rs" {
                continue;
            }
            for (line, function) in unlisted(&name, &text, EXCEPTIONS) {
                bad.push(format!("{name}:{line} in {function}"));
            }
        }
        assert!(
            bad.is_empty(),
            "build the kernel of a probe image with `probe_kernel(&PROGRAMS)`; the plain kernel stays only where the image has a console service and the list EXCEPTIONS of probe_kernel_rule.rs names the place:\n{}",
            bad.join("\n")
        );
    }

    /// Each place of the list holds a use still, so that the list does not outlive the code.
    #[test]
    fn every_exception_names_a_use_that_exists() {
        let all = sources();
        for (file, function, reason) in EXCEPTIONS {
            assert!(!reason.is_empty(), "{file} {function}: say why");
            let text = all
                .iter()
                .find(|(name, _)| name == file)
                .map(|(_, text)| text)
                .unwrap_or_else(|| panic!("{file}: no such file"));
            assert!(
                uses(text).iter().any(|(_, f)| f == function),
                "{file} {function}: no use of Variant::Normal there; drop the entry"
            );
        }
    }

    /// The scan catches the form that a new probe would write.
    #[test]
    fn the_scan_finds_the_plain_kernel_in_a_probe() {
        let probe = "fn probe() -> Result<(), String> {\n    let kernel = build(Variant::Normal)?;\n    Ok(())\n}\n";
        assert_eq!(unlisted("x.rs", probe, &[]), vec![(2, "probe".to_owned())]);
        let through = "fn probe() -> Result<(), String> {\n    let kernel = probe_kernel(&PROGRAMS)?;\n    Ok(())\n}\n";
        assert!(unlisted("x.rs", through, &[]).is_empty());
        let named = [("x.rs", "probe", "an image with the console service")];
        assert!(unlisted("x.rs", probe, &named).is_empty());
        let by_if = "fn probe() {\n    let kernel = build(if x {\n        Variant::Stamps\n    } else {\n        Variant::Normal\n    })?;\n}\n";
        assert_eq!(unlisted("x.rs", by_if, &[]), vec![(5, "probe".to_owned())]);
        let arm = "fn feature() {\n    match v {\n        Variant::Normal => None,\n    }\n}\n// build(Variant::Normal)\n";
        assert!(unlisted("x.rs", arm, &[]).is_empty());
    }

    /// An image with no console service gets the kernel that keeps the pieces, an image with the
    /// driver of the UART or of the virtio console the plain one.
    #[test]
    fn the_kernel_follows_the_console_service_of_the_image() {
        let none: [ImageProgram; 2] = [("init", "init", 4096, &[]), ("ramfs", "ramfs", 4096, &[])];
        assert_eq!(probe_variant(&none), Variant::KeepPieces);
        assert_eq!(probe_variant(&[]), Variant::KeepPieces);
        let uart: [ImageProgram; 2] = [("init", "init", 4096, &[]), ("uart", "uart", 4096, &[])];
        assert_eq!(probe_variant(&uart), Variant::Normal);
        let virtio: [ImageProgram; 1] = [("virtio-console", "virtio-console", 4096, &[])];
        assert_eq!(probe_variant(&virtio), Variant::Normal);
        // The probe that failed on 22.12 has none.
        assert_eq!(
            probe_variant(&crate::net_probe::PROGRAMS),
            Variant::KeepPieces
        );
        assert_eq!(probe_variant(crate::shell_programs()), Variant::Normal);
    }
}
