// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Exercise std's own startup and stack overflow handler (#1115).
use std::hint::black_box;

#[inline(never)]
fn descend(depth: usize) {
    let pad = [depth; 128];
    if black_box(depth) != 0 {
        descend(depth - 1);
    }
    black_box(&pad);
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("main") => descend(65536),
        Some("worker") => std::thread::Builder::new()
            .name("worker".into())
            .stack_size(256 * 1024)
            .spawn(|| descend(65536))
            .unwrap()
            .join()
            .unwrap(),
        _ => std::process::exit(2),
    }
}
