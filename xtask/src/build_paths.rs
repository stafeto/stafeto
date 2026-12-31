// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What is built for the target names the directories of the build machine by
//! fixed names (tools/build_paths.py, the one list), so that no release file
//! holds them and one tree gives the same bytes in any folder. The paths in
//! the debug information of an ELF file then start with `TREE`.

use std::process::Command;
use std::sync::OnceLock;

/// The name of the tree in what is built (`TREE` of tools/build_paths.py).
pub const TREE: &str = "/stafeto";

/// The targets of the kernel, the programs and the EFI loader, as cargo's
/// variables of the environment name them.
const TARGETS: [&str; 3] = [
    "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
    "CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_RUSTFLAGS",
    "CARGO_TARGET_AARCH64_UNKNOWN_UEFI_RUSTFLAGS",
];

/// Whether `name` is a variable `apply` sets; the line of a cargo build leaves
/// them out, their values hold the paths they replace.
pub fn sets(name: &str) -> bool {
    TARGETS.contains(&name)
}

/// The path inside the workspace of a path of debug information that starts
/// with `TREE`.
pub fn in_tree(path: &str) -> Option<&str> {
    path.strip_prefix(TREE)?.strip_prefix('/')
}

/// The flags of rustc for the pairs tools/build_paths.py prints.
fn flags() -> &'static str {
    static FLAGS: OnceLock<String> = OnceLock::new();
    FLAGS.get_or_init(|| {
        let list = crate::root().join("tools/build_paths.py");
        let output = Command::new("python3")
            .arg("-B")
            .arg(&list)
            .output()
            .unwrap_or_else(|e| panic!("python3 {}: {e}", list.display()));
        assert!(
            output.status.success(),
            "{}: {}",
            list.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        let flags: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| {
                let (from, to) = line.split_once('\t').expect("from<tab>to");
                // Cargo splits the value of the variable at spaces.
                assert!(
                    !from.contains(char::is_whitespace),
                    "a path of the build holds a space: {from}"
                );
                format!("--remap-path-prefix={from}={to}")
            })
            .collect();
        flags.join(" ")
    })
}

/// Sets the flags for every build of `cmd` for the target; cargo joins them
/// with those of .cargo/config.toml. A script that sets `RUSTFLAGS` of its own
/// maps the paths itself (tools/build-libc-so.py).
pub fn apply(cmd: &mut Command) {
    for name in TARGETS {
        let value = match std::env::var(name) {
            Ok(own) => format!("{own} {}", flags()),
            Err(_) => flags().to_owned(),
        };
        cmd.env(name, value);
    }
}
