// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The physical address of the PL011 the stage marks of the feature `early-marks-pl011` write to
//! when the loader passes no port (STAFETO_EARLY_PL011, set by `cargo xtask pi5 --marks`); 0, no
//! marks, without it.

fn main() {
    println!("cargo:rerun-if-env-changed=STAFETO_EARLY_PL011");
    let port = std::env::var("STAFETO_EARLY_PL011").unwrap_or_else(|_| "0".into());
    println!("cargo:rustc-env=STAFETO_EARLY_PL011={port}");
}
