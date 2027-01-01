// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the idle data thread (`cargo xtask wgd-idle`, feature `idle-probe`): the longest
//! stretch each piece of the loop runs between two waits, in counter ticks of the guest clock,
//! and the overruns that the kernel counts for the data budget. Under -icount the ticks are
//! exact.

use rt::handle::Budget;
use rt::sys;
use rt::time;

const PIECES: usize = 6;
pub const NAMES: [&str; PIECES] = ["announce", "arp", "tick", "receive", "notify", "stint"];
/// The report comes every 10 s of guest time; the run ends at `END_S` s.
const REPORT_NS: u64 = 10_000_000_000;
const END_S: u64 = 120;

pub struct Idle {
    begin: u64,
    last: u64,
    max: [u64; PIECES],
    next: u64,
    overruns: u64,
    /// The overruns that came while a report was written: a line on the console takes more
    /// than the budget, and the loop that ships writes none. The kernel counts an overrun when the
    /// last of the budget goes, which can be after the line, in the rest of its pass or in the next
    /// one, so the count is taken two periods of the budget later.
    reports: u64,
    /// The count before the last line and the time to take the next one.
    settling: Option<(u64, u64)>,
    wakes: u64,
}

impl Idle {
    pub fn new() -> Idle {
        let now = time::now();
        Idle {
            begin: now,
            last: now,
            max: [0; PIECES],
            next: time::ticks_to_ns(now) + REPORT_NS,
            overruns: 0,
            reports: 0,
            settling: None,
            wakes: 0,
        }
    }

    /// The loop begins a pass.
    pub fn begin(&mut self) {
        self.begin = time::now();
        self.last = self.begin;
        self.wakes += 1;
    }

    /// A piece of the pass ended.
    pub fn lap(&mut self, piece: usize) {
        let now = time::now();
        self.max[piece] = self.max[piece].max(now - self.last);
        self.last = now;
    }

    /// The pass ends with a wait. Prints a report when one is due.
    pub fn end(&mut self, data: &rt::Handle<Budget>, thread: &rt::Handle<rt::handle::Thread>) {
        let now = time::now();
        self.max[5] = self.max[5].max(now - self.begin);
        if let Some((counted, at)) = self.settling
            && time::ticks_to_ns(now) >= at
        {
            self.reports += sys::budget_info(data).map_or(0, |i| i.overruns - counted);
            self.settling = None;
        }
        if time::ticks_to_ns(now) < self.next {
            return;
        }
        self.next += REPORT_NS;
        let info = sys::budget_info(data).ok();
        let (ran, system) = sys::thread_times(thread).unwrap_or((0, 0));
        let counted = info.map_or(0, |i| i.overruns);
        let overruns = counted - self.reports;
        let ns = time::ticks_to_ns;
        rt::println!(
            "wgd-idle: at={} wakes={} overruns={} new={} ran_ns={} sys_ns={} budget_ns={} {}={} {}={} {}={} {}={} {}={} {}={}",
            ns(now) / 1_000_000_000,
            self.wakes,
            overruns,
            overruns - self.overruns,
            ns(ran),
            ns(system),
            info.map_or(0, |i| ns(i.budget)),
            NAMES[0],
            ns(self.max[0]),
            NAMES[1],
            ns(self.max[1]),
            NAMES[2],
            ns(self.max[2]),
            NAMES[3],
            ns(self.max[3]),
            NAMES[4],
            ns(self.max[4]),
            NAMES[5],
            ns(self.max[5]),
        );
        let period = info.map_or(0, |i| ns(i.period));
        self.settling = Some((counted, ns(time::now()) + 2 * period));
        self.overruns = overruns;
        self.max = [0; PIECES];
        if ns(now) / 1_000_000_000 >= END_S {
            rt::println!("wgd-idle: end");
        }
    }
}
