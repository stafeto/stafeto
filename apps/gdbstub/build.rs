// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stack of the program: it is started from its file, so its stack is the
//! PT_GNU_STACK asked for here (the loader gives at least 64 KiB). The
//! buffers of the protocol are on it.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size=131072");
}
