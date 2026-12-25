// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The console of a real machine (`smp-only`, stafeto#1283). The serial console of EC2 connects
//! to a running instance alone and gives no past bytes, so the run waits for it at the start,
//! keeps every line, and at its end holds the machine up and writes the whole log again and
//! again: the kernel's report of the boot (from the boot log) and the lines of the tests. The
//! rows of the counters of the kernel `smp-measure` go to the console once, as they are made:
//! the kernel writes them to its port and keeps no copy a program could read. A panic of init
//! ends the same way. `cargo xtask smp-check` judges the last whole copy.

use abi::{LOG_BATCH, LOG_KERNEL_KIND, LOG_RECORD, LOG_TEXT};
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use rt::{sys, time};

use crate::harness::resource;

/// The seconds the run waits at its start.
const START_SECS: u64 = 30;
/// The seconds between two summary lines at the end, the summaries the end lasts, and how many
/// of them there are to one copy of the log: 6 minutes, a copy every two minutes, so that the
/// rows of the counters stay within the 64 KiB of the EC2 console output longer.
const ROUND_SECS: u64 = 10;
const ROUNDS: u32 = 36;
const ROUNDS_A_COPY: u32 = 12;
/// The room for the kept lines. The console output of the EC2 API holds 64 KiB, and a copy of
/// the log with the summaries after it must fit.
const ROOM: usize = 60 * 1024;
/// The longest line kept.
const LINE: usize = 768;

struct Room(UnsafeCell<[u8; ROOM]>);
// SAFETY: a writer takes its own span of the room by `LEN` before it writes there, and the
// copies read it once the writers are done.
unsafe impl Sync for Room {}

static KEPT: Room = Room(UnsafeCell::new([0; ROOM]));
static LEN: AtomicUsize = AtomicUsize::new(0);
static DROPPED: AtomicUsize = AtomicUsize::new(0);

struct Text {
    bytes: [u8; LINE],
    len: usize,
}

impl Text {
    const fn new() -> Text {
        Text {
            bytes: [0; LINE],
            len: 0,
        }
    }

    fn push(&mut self, byte: u8) {
        if self.len < LINE {
            self.bytes[self.len] = byte;
            self.len += 1;
        }
    }

    fn str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len])
            .unwrap_or("smp-check: a line that is not text")
    }
}

impl Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.bytes().for_each(|b| self.push(b));
        Ok(())
    }
}

fn keep(line: &str) {
    let n = line.len() + 1;
    let taken = LEN.fetch_update(Relaxed, Relaxed, |at| (at + n <= ROOM).then_some(at + n));
    let Ok(at) = taken else {
        DROPPED.fetch_add(1, Relaxed);
        return;
    };
    // SAFETY: `at..at + n` is inside the room and this writer's alone.
    unsafe {
        let to = KEPT.0.get().cast::<u8>().add(at);
        core::ptr::copy_nonoverlapping(line.as_ptr(), to, line.len());
        to.add(line.len()).write(b'\n');
    }
}

/// Prints a line of the tests and keeps it.
pub(crate) fn line(args: fmt::Arguments<'_>) {
    let mut text = Text::new();
    let _ = text.write_fmt(args);
    rt::println!("{}", text.str());
    keep(text.str());
}

/// The texts of the kernel's records of `batch`, byte by byte, into the lines `take` gets whole.
fn lines_of(
    records: &[[u8; LOG_RECORD]],
    partial: &mut Text,
    take: &mut impl FnMut(&str) -> bool,
) -> bool {
    for r in records {
        if r[abi::LOG_KIND_AT] != LOG_KERNEL_KIND {
            continue;
        }
        let len = usize::from(r[abi::LOG_LEN_AT]).min(LOG_TEXT);
        for &b in &r[abi::LOG_TEXT_AT..abi::LOG_TEXT_AT + len] {
            match b {
                b'\r' => {}
                b'\n' => {
                    if !take(partial.str()) {
                        return false;
                    }
                    partial.len = 0;
                }
                b => partial.push(b),
            }
        }
    }
    true
}

/// Keeps the kernel's report of the boot: the boot log up to the first line of the run.
fn keep_boot_report() {
    let mut records = [[0; LOG_RECORD]; LOG_BATCH];
    let mut partial = Text::new();
    let mut next = 1;
    for _ in 0..64 {
        let Ok((batch, after)) = sys::log_peek_boot(&resource(), next, &mut records) else {
            break;
        };
        let count = (batch.count as usize).min(LOG_BATCH);
        let more = lines_of(&records[..count], &mut partial, &mut |line| {
            let ours = line.starts_with("smp-check:");
            if !ours {
                keep(line);
            }
            !ours
        });
        if count == 0 || !more {
            break;
        }
        next = after;
    }
}

fn wait(secs: u64) {
    let until = time::now() + secs * time::frequency();
    while time::now() < until {
        core::hint::spin_loop();
    }
}

/// The wait for the console at the start of the run.
pub(crate) fn start() {
    for left in (1..=START_SECS / 5).rev() {
        rt::println!(
            "smp-check: the tests start in {} s (time for the console)",
            left * 5
        );
        wait(5);
    }
    keep_boot_report();
    rt::println!("smp-check: the tests start");
}

/// The kept log, whole, between the two lines that mark a copy.
fn copy() {
    rt::println!("smp-check: log begins");
    let len = LEN.load(Relaxed);
    // SAFETY: the bytes below `len` are written; a writer that goes on takes a span past them.
    let kept = unsafe { core::slice::from_raw_parts(KEPT.0.get().cast::<u8>(), len) };
    for line in kept.split(|&b| b == b'\n') {
        if !line.is_empty() {
            rt::println!(
                "{}",
                core::str::from_utf8(line).unwrap_or("smp-check: a line that is not text")
            );
        }
    }
    rt::println!(
        "smp-check: log complete: {len} bytes, {} lines dropped",
        DROPPED.load(Relaxed)
    );
}

/// Holds the machine up past the end of the run: `summary` every 10 s and the whole log every
/// two minutes, for 6 minutes.
pub(crate) fn hold(summary: fmt::Arguments<'_>) {
    for round in 0..ROUNDS {
        if round % ROUNDS_A_COPY == 0 {
            copy();
        }
        rt::println!("smp-check: {summary}");
        wait(ROUND_SECS);
    }
}

/// init's panic: the same hold, so that a late console reads what happened.
fn panicked(info: &core::panic::PanicInfo<'_>) {
    line(format_args!("panic: {info}"));
    hold(format_args!(
        "init panicked, see the line panic: in the log"
    ));
}

/// Holds a panic of init as well.
pub(crate) fn hold_panics() {
    rt::set_panic_hold(panicked);
}
