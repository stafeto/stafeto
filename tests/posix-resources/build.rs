// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use std::{env, path::PathBuf, process::Command};

fn run(cmd: &mut Command) {
    assert!(
        cmd.status().expect("C tool is missing").success(),
        "{cmd:?}"
    );
}

fn main() {
    println!("cargo:rerun-if-changed=resources.c");
    println!("cargo:rerun-if-changed=main-stack.c");
    println!("cargo:rerun-if-changed=boundaries.h");
    println!("cargo:rerun-if-env-changed=STAFETO_RELIBC_SYSROOT");
    println!("cargo:rerun-if-env-changed=STAFETO_C_TOOL_DIR");
    let manifest =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let sysroot = env::var_os("STAFETO_RELIBC_SYSROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../target/relibc/sysroot"));
    let tools = env::var_os("STAFETO_C_TOOL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let brew = PathBuf::from("/opt/homebrew/opt/llvm/bin");
            if brew.exists() { brew } else { PathBuf::new() }
        });
    let target = env::var("TARGET").expect("Cargo sets TARGET");
    assert_eq!(
        target, "aarch64-unknown-none",
        "posix-resources-probe is a guest program"
    );
    let lib = sysroot.join("lib");
    assert!(
        lib.join("libc.a").exists(),
        "build relibc first: cargo xtask relibc"
    );
    println!("cargo:rerun-if-changed={}", lib.join("libc.a").display());
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let breaks =
        env::vars_os().any(|(key, _)| key.to_string_lossy().starts_with("CARGO_FEATURE_BREAK_"));
    run(Command::new(tools.join("clang"))
        .args([
            format!("-DCHECK_BOUNDARIES={}", u8::from(!breaks)),
            format!(
                "-DSTART_FAILS={}",
                u8::from(env::var_os("CARGO_FEATURE_PROBE_START_COMMIT_FAILS").is_some())
            ),
            format!("-DLIMIT_BACKLOG={}", proto_pipe::sock::BACKLOG_MAX),
            format!("-DLIMIT_ENTRIES={}", ramfs::storage::DENTRY_SHARE),
            format!("-DLIMIT_DGRAM={}", proto_pipe::sock::SEND_MAX),
            format!("-DLIMIT_RIGHTS={}", proto_pipe::sock::FDS_MAX),
            format!("-DLIMIT_TEXT={}", proto_pipe::ipc::TEXT_MAX),
            format!("-DLIMIT_SEM={}", pipe::ipc::SEM_VALUE_MAX),
            format!("-DLIMIT_OPS={}", pipe::ipc::SEMOPS_MAX),
            format!("-DLIMIT_GROUPS={}", proto_process::SUPPLEMENTARY_MAX),
            format!("-DLIMIT_FDS={}", posix_fd::OPEN_MAX),
            format!("-DLIMIT_PATH={}", posix_path::PATHNAME_MAX),
            format!("-DLIMIT_NAME={}", posix_path::NAME_MAX),
            format!("-DLIMIT_LINKS={}", proto_fs::LINKS_MAX),
            format!("-DLIMIT_ARGS={}", proto_loader::ARG_MAX),
            format!("-DLIMIT_GUARD={}", posix_map::space::ROOM_PAGES),
        ])
        .args([
            // The Linux C ABI relibc's headers describe.
            "--target=aarch64-linux-gnu",
            // Cortex-A53 erratum 835769 (the PinePhone's A64).
            "-mfix-cortex-a53-835769",
            "-nostdinc",
            "-fstack-protector-strong",
            "-fno-pic",
            "-std=c11",
            "-O2",
            // malloc and the others are calls: a probe's allocation is never
            // folded away.
            "-fno-builtin",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-isystem",
        ])
        .arg(sysroot.join("include"))
        .args(["-c", "resources.c", "-o"])
        .arg(out.join("resources.o")));
    run(Command::new(tools.join("llvm-ar"))
        .arg("crs")
        .arg(out.join("libposixresourcesprobe.a"))
        .arg(out.join("resources.o")));
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=posixresourcesprobe");
    println!("cargo:rustc-link-lib=static=c");
}
