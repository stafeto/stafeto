// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Compiles the C files of the probe (every `*.c` here, a file for each part) with relibc's
//! headers and links relibc's libc.a, both from the sysroot tools/build-relibc.py builds
//! (cargo xtask relibc).

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn run(cmd: &mut Command) {
    let status = cmd.status().expect("C compiler or archiver is missing");
    assert!(status.success(), "command failed: {cmd:?}");
}

fn main() {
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
        "posix-fdx is a guest program"
    );
    let lib = sysroot.join("lib");
    assert!(
        lib.join("libc.a").exists(),
        "build relibc first: cargo xtask relibc"
    );
    println!("cargo:rerun-if-changed={}", lib.join("libc.a").display());
    println!("cargo:rerun-if-changed={}", manifest.display());
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let mut sources: Vec<PathBuf> = fs::read_dir(&manifest)
        .expect("the crate directory")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "c" || x == "h"))
        .collect();
    sources.sort();
    for source in &sources {
        println!("cargo:rerun-if-changed={}", source.display());
    }
    let mut objects = Vec::new();
    for source in sources.iter().filter(|p| p.extension().unwrap() == "c") {
        let object = out.join(source.file_stem().unwrap()).with_extension("o");
        run(Command::new(tools.join("clang"))
            .args([
                // The Linux C ABI relibc's headers describe.
                "--target=aarch64-linux-gnu",
                // Cortex-A53 erratum 835769 (the PinePhone's A64).
                "-mfix-cortex-a53-835769",
                "-nostdinc",
                "-fstack-protector-strong",
                "-fno-pic",
                "-std=gnu11",
                "-O2",
                // Every call stays a call: a probe's check is never folded away.
                "-fno-builtin",
                // The guest starts itself from its file once (main.c).
                "-DFDX_GUEST",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-isystem",
            ])
            .arg(sysroot.join("include"))
            .arg("-c")
            .arg(source)
            .arg("-o")
            .arg(&object));
        objects.push(object);
    }
    run(Command::new(tools.join("llvm-ar"))
        .arg("crs")
        .arg(out.join("libposixfdx.a"))
        .args(&objects));
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=posixfdx");
    println!("cargo:rustc-link-lib=static=c");
}
