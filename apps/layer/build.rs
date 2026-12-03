// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stack of a program started from its file is its PT_GNU_STACK (the loader gives at least
//! 64 KiB): this build asks the linker for 128 KiB, the frames of the requests and the replies.
//! xtask holds the same number (`base_image::LAYER_STACK_SIZE`) and tests it against the file.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size=131072");
}
