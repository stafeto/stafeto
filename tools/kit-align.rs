// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A static Rust program whose thread-local is aligned to 128: the main
//! thread and two threads read the initial value and the address.

use std::cell::Cell;
use std::thread;

#[repr(align(128))]
struct Aligned(Cell<u64>);

thread_local! {
    static ALIGNED: Aligned = const { Aligned(Cell::new(0x1234_5678_9abc)) };
}

fn check() -> Result<(), String> {
    ALIGNED.with(|value| {
        let address = value as *const Aligned as usize;
        if address % 128 != 0 {
            return Err(format!("address {address:#x}"));
        }
        if value.0.get() != 0x1234_5678_9abc {
            return Err(format!("value {:#x}", value.0.get()));
        }
        // A store that other threads must not see makes this a variable of the
        // block, never a constant.
        value.0.set(value.0.get() + 1);
        Ok(())
    })
}

fn main() {
    let mut failed = check().err();
    let workers: Vec<_> = (0..2).map(|_| thread::spawn(check)).collect();
    for worker in workers {
        failed = failed.or(worker.join().unwrap().err());
    }
    if let Some(why) = failed {
        eprintln!("kit align: {why}");
        std::process::exit(1);
    }
    println!("kit align ok");
}
