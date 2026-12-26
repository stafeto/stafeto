// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The names libc.so exports (`tools/libc-so-names.txt`): the list in the
//! repository, the check of the built library against it, and the images of
//! the probes, which take probe/libc.so when a program of theirs imports a
//! hook of the probes (tools/build-libc-so.py).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The list in the repository.
const LIST: &str = "tools/libc-so-names.txt";

const HEADER: &str = "\
# The names libc.so exports: programs may rely on each of them, and a name leaves the list only
# with a new series. One name a line, sorted. `cargo xtask libc-names` compares the list with the
# built library; `cargo xtask libc-names --update` writes it anew. The hooks of the probes are in
# probe/libc.so alone (tools/build-libc-so.py).
";

/// The variables that build a libc.so of another list: a measurement or a deliberate break.
const VARIANTS: [&str; 5] = [
    "STAFETO_TRACE",
    "STAFETO_FAST_SENDFILE",
    "STAFETO_BREAK_WINDOW_SO",
    "STAFETO_BREAK_TLS_MARK",
    "STAFETO_LAYER_EXTRA_FEATURES",
];

fn built(library: &Path) -> Result<BTreeSet<String>, String> {
    let out = crate::stdout_of(
        Command::new(crate::llvm_tool("llvm-nm")?)
            .args(["-D", "--defined-only", "--format=just-symbols"])
            .arg(library),
    )?;
    let names: BTreeSet<String> = out.split_whitespace().map(str::to_string).collect();
    if names.is_empty() {
        return Err(format!("{} exports nothing", library.display()));
    }
    Ok(names)
}

fn listed(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn render(names: &BTreeSet<String>) -> String {
    let mut text = HEADER.to_owned();
    for name in names {
        text.push_str(name);
        text.push('\n');
    }
    text
}

/// The difference of the list `text` from the names `built`, or an error of its order.
fn compare(text: &str, built: &BTreeSet<String>) -> Result<(), String> {
    let list = listed(text);
    let known: BTreeSet<&str> = list.iter().copied().collect();
    let new: Vec<&str> = built
        .iter()
        .map(String::as_str)
        .filter(|n| !known.contains(n))
        .collect();
    let gone: Vec<&str> = known
        .iter()
        .copied()
        .filter(|n| !built.contains(*n))
        .collect();
    if !new.is_empty() || !gone.is_empty() {
        return Err(format!(
            "libc.so differs from {LIST}; new: {}; gone: {} (cargo xtask libc-names --update)",
            new.join(" "),
            gone.join(" ")
        ));
    }
    if !list.iter().copied().eq(known.iter().copied()) {
        return Err(format!("{LIST} is not sorted with one line a name"));
    }
    Ok(())
}

fn library() -> PathBuf {
    crate::target_dir().join("libc-so/libc.so")
}

/// Compares the libc.so of `target/libc-so` with the list.
fn check_built(library: &Path) -> Result<(), String> {
    let path = crate::root().join(LIST);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    compare(&text, &built(library)?)
}

/// The check that follows the build of libc.so in ci, and its deliberate break: a library with a
/// hook of the probes among its exports, which the check must name.
pub(crate) fn check() -> Result<(), String> {
    if let Some(variable) = VARIANTS.iter().find(|v| std::env::var_os(v).is_some()) {
        println!("libc-names: {variable} is set, the list is of the release library: not compared");
        return Ok(());
    }
    check_built(&library())?;
    println!("libc-names: libc.so matches {LIST}");
    breaks()
}

fn breaks() -> Result<(), String> {
    crate::run_cmd(
        crate::build_script(crate::root().join("tools/build-libc-so.py")).arg("link-break"),
    )?;
    let broken = crate::target_dir().join("libc-so/break/libc.so");
    let why = crate::caught::probe(
        check_built(&broken),
        "libc.so names break",
        "new: stafeto_probe_heap; gone: ",
    )?;
    println!("libc-names: the break is caught: {why}");
    Ok(())
}

/// The file the image holds at /lib/libc.so: probe/libc.so when one of `programs`, the files of
/// its dynamic programs, imports a hook of the probes.
pub(crate) fn image_library(target: &Path, programs: &[PathBuf]) -> PathBuf {
    let hooks = programs.iter().any(|p| {
        let mut marker = p.clone().into_os_string();
        marker.push(".probe-lib");
        Path::new(&marker).exists()
    });
    let built = target.join("libc-so");
    if hooks {
        built.join("probe/libc.so")
    } else {
        built.join("libc.so")
    }
}

/// `cargo xtask libc-names [--update]`.
pub(crate) fn command(args: &[String]) -> Result<(), String> {
    let update = match args {
        [] => false,
        [word] if word == "--update" => true,
        _ => return Err("usage: cargo xtask libc-names [--update]".to_owned()),
    };
    crate::libc_so()?;
    if !update {
        return check();
    }
    let path = crate::root().join(LIST);
    std::fs::write(&path, render(&built(&library())?))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    println!("libc-names: {LIST} written");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(n: &[&str]) -> BTreeSet<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_new_and_a_gone_name_are_named() {
        let list = "# header\nmalloc\nread\n";
        assert_eq!(compare(list, &names(&["malloc", "read"])), Ok(()));
        let why = compare(list, &names(&["malloc", "stafeto_probe_heap"])).unwrap_err();
        assert!(
            why.contains("new: stafeto_probe_heap; gone: read ("),
            "{why}"
        );
    }

    #[test]
    fn the_list_is_sorted_without_repeats() {
        for list in ["read\nmalloc\n", "malloc\nmalloc\nread\n"] {
            assert!(compare(list, &names(&["malloc", "read"])).is_err());
        }
    }

    #[test]
    fn the_list_holds_no_hook_of_the_probes() {
        let text = std::fs::read_to_string(crate::root().join(LIST)).unwrap();
        let hooks: Vec<&str> = listed(&text)
            .into_iter()
            .filter(|n| n.starts_with("stafeto_") && n.contains("probe_"))
            .collect();
        assert!(hooks.is_empty(), "{hooks:?}");
        assert!(listed(&text).contains(&"stafeto_start"));
    }

    /// The images that a debugger or a user takes hold the release libc.so: none of their
    /// programs imports a hook of the probes. A debugger reads the symbols of
    /// target/libc-so/libc.so, which have other addresses than those of probe/libc.so.
    #[test]
    fn debug_and_net_images_hold_no_program_of_a_hook() {
        for image in [
            crate::debug_image::IMAGE,
            crate::debug_image::PI5_IMAGE,
            crate::net_ssh::IMAGE,
            crate::net::IMAGE,
        ] {
            let files = crate::rootfs::files_of(image);
            let hooked: Vec<&str> = crate::rootfs::sources(&files)
                .iter()
                .filter_map(crate::rootfs::Source::program)
                .filter(|p| HOOKED.contains(p))
                .collect();
            assert!(hooked.is_empty(), "{image}: {hooked:?}");
        }
    }

    /// The programs that import a hook of the probes (the marks `.probe-lib` of the build).
    const HOOKED: [&str; 6] = [
        "fast-echo",
        "fast-layer",
        "so-image",
        "so-tls",
        "so-tls-rs",
        "window-poll",
    ];

    /// Only the programs of `rootfs::SHARED` and `fast-layer` are linked against probe/libc.so:
    /// none of them is in a shipped image.
    #[test]
    fn shipped_images_hold_no_program_of_the_probes() {
        for image in [
            crate::base_image::BASE_IMAGE,
            crate::base_image::FULL_IMAGE,
            "boot-aws.img",
            "boot-aws-vpn.img",
        ] {
            let files = crate::rootfs::files_of(image);
            let probes: Vec<&str> = crate::rootfs::sources(&files)
                .iter()
                .filter_map(crate::rootfs::Source::program)
                .filter(|p| {
                    *p == "fast-layer"
                        || (*p != "libc.so" && crate::rootfs::shared_path(p).is_some())
                })
                .collect();
            assert!(probes.is_empty(), "{image}: {probes:?}");
        }
    }
}
