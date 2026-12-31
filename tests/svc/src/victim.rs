// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The victim of the probe `user-flood` (stafeto#1825): a thread at 40 on CPU 0. In each slot of
//! 100 ms of the counter it spins for the first 70 ms and counts the time it ran, and sleeps the
//! rest, so that the programs below it go on. It prints its share of each slot at the end.

use crate::late;
use rt::startup::Startup;
use rt::{println, time};

const MS: u64 = 1_000_000;
const SLOT_NS: u64 = 100 * MS;
const SPIN_NS: u64 = 70 * MS;
/// A gap between two looks at the counter longer than this is time it did not run.
const GAP_NS: u64 = 20_000;
/// The witness of CPU 0 in the timer boot of `user-flood`: sleeps of 10 ms of the kernel's own
/// timer at a level above the services, which say how late the machine woke it.
pub fn witness(mut s: Startup) -> u64 {
    late::console(&mut s);
    let mut worst = 0;
    let mut said = now_ns();
    loop {
        let until = now_ns() + 10 * MS;
        if !late::sleep(&s, 10 * MS) {
            return crate::FAILED;
        }
        let now = now_ns();
        let late = now.saturating_sub(until);
        worst = worst.max(late);
        if late > 12 * MS {
            println!(
                "user-flood: slow witness0 at {} late {}",
                now / MS,
                late / 1000
            );
        }
        if now - said >= 200 * MS {
            println!(
                "user-flood: witness 0 at {} late {}",
                now / MS,
                worst / 1000
            );
            (worst, said) = (0, now);
        }
    }
}

/// The slots of the run: longer than the flood of the probe.
const SLOTS: usize = if cfg!(feature = "short-victim") {
    400
} else {
    1300
};
const PER_LINE: usize = 10;

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

pub fn run(mut s: Startup) -> u64 {
    late::console(&mut s);
    let mut ran = [0u16; SLOTS];
    let first = now_ns() / SLOT_NS + 1;
    loop {
        let slot = now_ns() / SLOT_NS;
        if slot >= first + SLOTS as u64 {
            break;
        }
        let start = slot * SLOT_NS;
        if slot >= first {
            // The time before the thread ran at all is time it did not run.
            let mut last = now_ns();
            let mut sum = 0;
            while last < start + SPIN_NS {
                let t = now_ns();
                if t - last <= GAP_NS {
                    sum += t.min(start + SPIN_NS) - last;
                }
                last = t;
            }
            ran[(slot - first) as usize] = (sum / (SPIN_NS / 1000)) as u16;
        }
        let next = start + SLOT_NS;
        if next > now_ns() && !late::sleep(&s, next - now_ns()) {
            return crate::FAILED;
        }
    }
    // Ten slots a line with a pause after it: the kernel log keeps the lines of a slow reader
    // only so long.
    let (lines, _) = ran.as_chunks::<PER_LINE>();
    for (n, &[a, b, c, d, e, f, g, h, i, j]) in lines.iter().enumerate() {
        let at = (first + (n * PER_LINE) as u64) * (SLOT_NS / MS);
        println!("user-flood: slots {at} {a} {b} {c} {d} {e} {f} {g} {h} {i} {j}");
        if !late::sleep(&s, 50 * MS) {
            return crate::FAILED;
        }
    }
    println!("user-flood: victim done");
    0
}
