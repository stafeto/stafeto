// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The guest probe of whole lines on the console (stafeto#667): several
//! copies of this program print lines of every length at once, and xtask
//! checks that each line reaches the console whole, once, with no text of
//! another writer inside it.
//!
//! The writer is the byte of its arguments ('0' to '9'). It prints ROUNDS
//! rounds of four lines, each of the form
//! `console-lines w<W> n<NNN> k<K> <filler> end`, where the filler is one
//! letter repeated to a length that depends on the kind K:
//!
//! - `s`: a short line, in one record of the kernel log;
//! - `m`: a line of about 100 bytes, two pieces;
//! - `l`: a line of about 200 bytes, four pieces;
//! - `p`: a line of about 150 bytes whose writer stops for STALL_MS after
//!   its first piece, as a writer under load does.
//!
//! The last line is `console-lines: w<W> done`.

#![no_std]
#![no_main]

use core::fmt;
use proto_init::ServiceArgs;
use rt::handle::Resource;
use rt::time;

rt::entry!(main);

/// The rounds of four lines each writer prints.
const ROUNDS: usize = 24;
/// How long the writer of a `p` line stops after its first 64 bytes: more
/// than the console's driver takes empty batches of the log for in the
/// original bound (two periods of 2.5 ms).
const STALL_NS: u64 = 12_000_000;
/// The pause after each line: the six writers together stay under the rate
/// the kernel's ring of 64 records holds between two takes of the driver (3
/// records a millisecond), so that no record is lost and a missing line
/// means a line cut.
const PACE_NS: u64 = 6_000_000;

fn spin(ns: u64) {
    let end = time::now() + time::ns_to_ticks(ns);
    while time::now() < end {
        core::hint::spin_loop();
    }
}

/// The line `console-lines w<W> n<N> k<K> <filler> end`.
struct Line {
    writer: u8,
    n: usize,
    kind: char,
    fill: usize,
    stall: bool,
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let letter = b'a' + (((self.writer - b'0') as usize * 7 + self.n) % 26) as u8;
        write!(
            f,
            "console-lines w{} n{:03} k{} ",
            self.writer as char, self.n, self.kind
        )?;
        for i in 0..self.fill {
            if self.stall && i == 45 {
                // The first piece of the line is out: the writer stops.
                spin(STALL_NS);
            }
            f.write_str(core::str::from_utf8(&[letter]).unwrap_or("?"))?;
        }
        f.write_str(" end")
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    let writer =
        ServiceArgs::read(start.args()).map_or(b'?', |a| a.own.first().copied().unwrap_or(b'?'));
    for n in 0..ROUNDS {
        for (kind, fill, stall) in [
            ('s', 12, false),
            ('m', 70, false),
            ('l', 170, false),
            ('p', 120, true),
        ] {
            rt::println!(
                "{}",
                Line {
                    writer,
                    n,
                    kind,
                    fill,
                    stall
                }
            );
            spin(PACE_NS);
        }
    }
    rt::println!("console-lines: w{} done", writer as char);
    0
}
