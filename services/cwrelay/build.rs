// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Builds the C side of the program: runs the scripts of curl and OpenSSL (which skip what is
//! built), compiles the sources of this directory against relibc's headers and the headers of
//! curl, and links them with libcurl.a, libssl.a, libcrypto.a and relibc's libc.a. The sysroot
//! comes from `cargo xtask relibc`.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const SOURCES: [&str; 4] = ["main.c", "config.c", "transport.c", "logs.c"];

fn run(cmd: &mut Command) {
    let status = cmd.status().expect("a build tool is missing");
    assert!(status.success(), "command failed: {cmd:?}");
}

fn main() {
    println!("cargo:rerun-if-env-changed=STAFETO_RELIBC_SYSROOT");
    println!("cargo:rerun-if-env-changed=STAFETO_C_TOOL_DIR");
    if env::var("TARGET").as_deref() != Ok("aarch64-unknown-none") {
        return;
    }
    let manifest =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    // The canonical path: -fmacro-prefix-map must match the text of __FILE__.
    let root = manifest
        .join("../..")
        .canonicalize()
        .expect("the workspace root exists");
    for file in SOURCES.iter().chain(&["relay.h"]) {
        println!("cargo:rerun-if-changed={}", manifest.join(file).display());
    }
    for file in [
        "tools/build-curl.py",
        "tools/build-openssl.py",
        "packages/curl.toml",
        "packages/openssl.toml",
        "tools/openssl/ccm-nonce.patch",
        "packages/cwrelay.toml",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(file).display());
    }
    let sysroot = env::var_os("STAFETO_RELIBC_SYSROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/relibc/sysroot"));
    let tools = env::var_os("STAFETO_C_TOOL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let brew = PathBuf::from("/opt/homebrew/opt/llvm/bin");
            if brew.exists() { brew } else { PathBuf::new() }
        });
    let lib = sysroot.join("lib");
    assert!(
        lib.join("libc.a").exists(),
        "build relibc first: cargo xtask relibc"
    );
    println!("cargo:rerun-if-changed={}", lib.join("libc.a").display());
    run(Command::new("python3").arg(root.join("tools/build-openssl.py")));
    run(Command::new("python3").arg(root.join("tools/build-curl.py")));
    let curl = root.join("target/curl");
    let version = {
        let text = std::fs::read_to_string(root.join("packages/curl.toml")).expect("curl.toml");
        text.lines()
            .find_map(|l| {
                l.strip_prefix("version = \"")?
                    .strip_suffix('"')
                    .map(str::to_owned)
            })
            .expect("the version of curl")
    };
    let headers = curl.join(format!("curl-{version}/include"));
    let libcurl = curl.join("build/lib/.libs");
    let openssl = root.join("target/openssl/install/lib");
    for built in [
        libcurl.join("libcurl.a"),
        openssl.join("libssl.a"),
        openssl.join("libcrypto.a"),
    ] {
        assert!(built.exists(), "{} is not built", built.display());
        println!("cargo:rerun-if-changed={}", built.display());
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let mut objects: Vec<PathBuf> = Vec::new();
    for file in SOURCES {
        let object = out.join(Path::new(file).with_extension("o"));
        let mut cc = Command::new(tools.join("clang"));
        cc.args([
            // The Linux C ABI relibc's headers describe.
            "--target=aarch64-linux-gnu",
            // Cortex-A53 erratum 835769 (the PinePhone's A64).
            "-mfix-cortex-a53-835769",
            "-nostdinc",
            "-fstack-protector-strong",
            "-fno-pic",
            "-std=gnu11",
            "-Os",
            "-funsigned-char",
            "-fwrapv",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-mno-outline-atomics",
            "-fasynchronous-unwind-tables",
            "-mllvm",
            "-enable-machine-outliner=never",
        ]);
        // The counters main.c hands to `relay_metrics`: all of `names::OWN` but the last,
        // which the Rust side keeps. main.c holds its list against this number.
        cc.arg(format!(
            "-DRELAY_OWN={}",
            otlp_metrics::names::OWN.len() - 1
        ));
        if env::var_os("CARGO_FEATURE_TEST_ROUTES").is_some() {
            cc.arg("-DRELAY_TEST");
        }
        if env::var_os("CARGO_FEATURE_BREAK_POLL_LATE").is_some() {
            cc.arg("-DRELAY_BREAK_POLL_LATE");
        }
        if env::var_os("CARGO_FEATURE_BREAK_FIRST_LIMIT").is_some() {
            cc.arg("-DRELAY_BREAK_FIRST_LIMIT");
        }
        if env::var_os("CARGO_FEATURE_BREAK_BUSY").is_some() {
            cc.arg("-DRELAY_BREAK_BUSY");
        }
        if env::var_os("CARGO_FEATURE_CONSOLE_MIRROR").is_some() {
            cc.arg("-DRELAY_MIRROR");
        }
        cc.arg(format!("-fmacro-prefix-map={}=.", root.display()))
            .arg("-isystem")
            .arg(sysroot.join("include"))
            .arg("-isystem")
            .arg(&headers)
            .arg("-isystem")
            .arg(root.join("target/openssl/install/include"))
            .arg("-c")
            .arg(manifest.join(file))
            .arg("-o")
            .arg(&object);
        run(&mut cc);
        objects.push(object);
    }
    let archive = out.join("libcwrelayc.a");
    let mut ar = Command::new(tools.join("llvm-ar"));
    ar.arg("crs").arg(&archive).args(&objects);
    run(&mut ar);
    // The stack of a program that init starts is the size its image asks for (xtask); this is the
    // PT_GNU_STACK a start from a file would use.
    println!("cargo:rustc-link-arg-bins=-zstack-size=131072");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-search=native={}", libcurl.display());
    println!("cargo:rustc-link-search=native={}", openssl.display());
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=cwrelayc");
    println!("cargo:rustc-link-lib=static=curl");
    println!("cargo:rustc-link-lib=static=ssl");
    println!("cargo:rustc-link-lib=static=crypto");
    println!("cargo:rustc-link-lib=static=c");
}
