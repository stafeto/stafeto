// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Compiles layer.c with relibc's headers and links relibc's libc.a, both
//! from the sysroot tools/build-relibc.py builds (cargo xtask relibc).

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn run(cmd: &mut Command) {
    let status = cmd.status().expect("C compiler or archiver is missing");
    assert!(status.success(), "command failed: {cmd:?}");
}

fn main() {
    println!("cargo:rerun-if-changed=layer.c");
    println!("cargo:rerun-if-changed=../posix-data/slash.h");
    println!("cargo:rerun-if-env-changed=STAFETO_RELIBC_SYSROOT");
    println!("cargo:rerun-if-env-changed=STAFETO_C_TOOL_DIR");
    println!("cargo:rerun-if-env-changed=STAFETO_LAYER_POSIX_MODE");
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
    // The role the init-started launcher passes to the program: the image of this probe
    // names it (`run`).
    let mut mode = env::var("STAFETO_LAYER_POSIX_MODE").unwrap_or_else(|_| "run".to_owned());
    // The write probe has two boots on one disk: the phases are features (`cargo xtask layer-posix
    // write`).
    if env::var_os("CARGO_FEATURE_PHASE_WRITE").is_some() {
        mode = "write".to_owned();
    }
    if env::var_os("CARGO_FEATURE_PHASE_REREAD").is_some() {
        mode = "reread".to_owned();
    }
    // The copy probe has two boots on one disk as well (`cargo xtask layer-posix copy`).
    if env::var_os("CARGO_FEATURE_PHASE_COPY").is_some() {
        mode = "copy".to_owned();
    }
    if env::var_os("CARGO_FEATURE_PHASE_COPYREREAD").is_some() {
        mode = "copyreread".to_owned();
    }
    // The probe of the stack of layers (`cargo xtask layer-posix freeze`).
    if env::var_os("CARGO_FEATURE_PHASE_FREEZE").is_some() {
        mode = "freeze".to_owned();
    }
    if env::var_os("CARGO_FEATURE_PHASE_FREEZEREREAD").is_some() {
        mode = "freezereread".to_owned();
    }
    if env::var_os("CARGO_FEATURE_PHASE_SEALFIRST").is_some() {
        mode = "sealfirst".to_owned();
    }
    // The probes of the races, of the full volume and of the cut (`cargo xtask layer-posix copy
    // race|full`, `cargo xtask layer-cut copy`).
    for (feature, name) in [
        ("CARGO_FEATURE_PHASE_GROWTH", "growth"),
        ("CARGO_FEATURE_PHASE_SCRIPT", "script"),
        ("CARGO_FEATURE_PHASE_BARE", "bare"),
        ("CARGO_FEATURE_PHASE_CLONESHARE", "cloneshare"),
        ("CARGO_FEATURE_PHASE_RESTART", "restart"),
        ("CARGO_FEATURE_PHASE_BUILDING", "building"),
        ("CARGO_FEATURE_PHASE_STARVED", "starved"),
        ("CARGO_FEATURE_PHASE_LATE", "late"),
        ("CARGO_FEATURE_PHASE_WALKING", "walking"),
        ("CARGO_FEATURE_PHASE_LEND_LOCK", "lend-lock"),
        ("CARGO_FEATURE_PHASE_LEND_WALK", "lend-walk"),
        ("CARGO_FEATURE_PHASE_LEND_KILL", "lend-kill"),
        ("CARGO_FEATURE_PHASE_STATSTORM", "statstorm"),
        ("CARGO_FEATURE_PHASE_RESTARTLOOP", "restartloop"),
        ("CARGO_FEATURE_PHASE_DIECHAIN", "diechain"),
        ("CARGO_FEATURE_PHASE_POISON", "poison"),
        ("CARGO_FEATURE_PHASE_ROLLBACK", "rollback"),
        ("CARGO_FEATURE_PHASE_ROLLBACKREREAD", "rollbackreread"),
        ("CARGO_FEATURE_PHASE_COPYRACE", "copyrace"),
        ("CARGO_FEATURE_PHASE_COPYFULL", "copyfull"),
        ("CARGO_FEATURE_PHASE_COPYPLACE", "copyplace"),
        ("CARGO_FEATURE_PHASE_COPYFULLREREAD", "copyfullreread"),
        ("CARGO_FEATURE_PHASE_CUT", "cut"),
        ("CARGO_FEATURE_PHASE_CUTVERIFY", "cutverify"),
        ("CARGO_FEATURE_PHASE_SYNC", "sync"),
        ("CARGO_FEATURE_PHASE_SYNCVERIFY", "syncverify"),
        ("CARGO_FEATURE_PHASE_TAMPER", "tamper"),
        ("CARGO_FEATURE_PHASE_TAMPERCHECK", "tampercheck"),
        ("CARGO_FEATURE_PHASE_TAMPERREREAD", "tamperreread"),
        ("CARGO_FEATURE_PHASE_TAMPERCHAIN", "tamperchain"),
        ("CARGO_FEATURE_PHASE_CUTSEAL", "cutseal"),
        ("CARGO_FEATURE_PHASE_CUTSEALVERIFY", "cutsealverify"),
        ("CARGO_FEATURE_PHASE_CUTFREEZE", "cutfreeze"),
        ("CARGO_FEATURE_PHASE_CUTROLLBACK", "cutrollback"),
        ("CARGO_FEATURE_PHASE_CUTSQUASH", "cutsquash"),
        ("CARGO_FEATURE_PHASE_CUTREMOVE", "cutremove"),
        ("CARGO_FEATURE_PHASE_CUTOPSVERIFY", "cutopsverify"),
    ] {
        if env::var_os(feature).is_some() {
            mode = name.to_owned();
        }
    }
    assert!(
        mode.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
        "STAFETO_LAYER_POSIX_MODE {mode:?} is a role name"
    );
    let target = env::var("TARGET").expect("Cargo sets TARGET");
    assert_eq!(
        target, "aarch64-unknown-none",
        "layer-posix is a guest program"
    );
    let lib = sysroot.join("lib");
    assert!(
        lib.join("libc.a").exists(),
        "build relibc first: cargo xtask relibc"
    );
    println!("cargo:rerun-if-changed={}", lib.join("libc.a").display());
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let small = env::var_os("CARGO_FEATURE_GROWTH_SMALL").is_some();
    run(Command::new(tools.join("clang"))
        .args(small.then_some("-DGROWTH_BYTES=(64UL*1024UL*1024UL)"))
        .args((mode == "restart").then_some("-DLP_RESOLVER"))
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
        .arg(format!("-DLAYER_POSIX_MODE=\"{mode}\""))
        .args(["-c", "layer.c", "-o"])
        .arg(out.join("data.o")));
    run(Command::new(tools.join("llvm-ar"))
        .arg("crs")
        .arg(out.join("liblayerposix.a"))
        .arg(out.join("data.o")));
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=layerposix");
    println!("cargo:rustc-link-lib=static=c");
}
