// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The reading of the dump of the kernel's time stamps that `cargo xtask switch-response stamps`
//! asks for (issue 752, the measure that names what holds the CPU in a long step of the switch).
//! The service freezes the rings of the kernel at the first step of its switch thread longer than
//! 2 ms and says where the step lay on the counter (`netd: switch stamps seq N long free F end E
//! hz H step S`); the records of CPU 0 around it follow as `tr k0 POINT TICKS KEY` (hexadecimal,
//! the points of `abi::STAMP_*`). This turns them into a list of the threads that held CPU 0
//! between the moment the step was free to run and its end.
//!
//! A stint is the time from the record "thread N got the CPU" to the next such record or the
//! CPU's entry into `wfi`. Everything the kernel does on the CPU in between belongs to the stint
//! of the thread that was running (the portions of its cleanup run at the level of the thread
//! that caused them, `docs/non-preemptible-paths.md`), so a stint is the thread and the kernel
//! work done for it. The kernel does not name a thread's process or level in the stamps; the
//! table below says what is known of each number from the records alone.

/// The points of the kernel's stamps (`abi::STAMP_*`).
const RUN: u8 = abi::STAMP_RUN;
const READY: u8 = abi::STAMP_READY;
const WFI: u8 = abi::STAMP_WFI;
const HOLDER: u8 = abi::STAMP_HOLDER;
const IRQ: u8 = abi::STAMP_IRQ;

/// The prefix of the service's lines about the freeze.
const PREFIX: &str = "netd: switch stamps seq ";

/// Where the long step lay, as the service said it, in counter ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Long {
    /// The moment the step was free to run (the release of its period or the end of the step before).
    pub free: u64,
    /// The moment it ended and the rings were frozen.
    pub end: u64,
    /// The counter's frequency, Hz.
    pub hz: u64,
}

impl Long {
    /// The microseconds in `ticks`.
    pub fn us(&self, ticks: u64) -> f64 {
        ticks as f64 * 1e6 / self.hz as f64
    }
}

/// The step the service froze at, from its line, if it said one.
pub fn long_step(lines: &[String]) -> Option<Long> {
    lines.iter().find_map(|line| {
        let rest = &line[line.find(PREFIX)? + PREFIX.len()..];
        let mut words = rest.split_whitespace();
        words.next()?;
        if words.next()? != "long" {
            return None;
        }
        let mut get = |label: &str| -> Option<u64> {
            (words.next()? == label).then_some(())?;
            words.next()?.parse().ok()
        };
        let free = get("free")?;
        let end = get("end")?;
        let hz = get("hz")?;
        (hz > 0).then_some(Long { free, end, hz })
    })
}

/// A record of the ring of CPU 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub t: u64,
    pub point: u8,
    pub key: u32,
}

/// The records of CPU 0 in the lines, in time order, once each (the console may say a line twice
/// when a dump is asked again; it never says one in another place). Lines that are cut or glued
/// to other text are dropped when their three numbers are not whole.
pub fn records(lines: &[String]) -> Vec<Stamp> {
    let mut out: Vec<Stamp> = lines
        .iter()
        .filter_map(|line| {
            let rest = &line[line.find("tr k0 ")? + "tr k0 ".len()..];
            let mut w = rest.split_whitespace();
            let point = u8::from_str_radix(w.next()?, 16).ok()?;
            let t = u64::from_str_radix(w.next()?, 16).ok()?;
            let key = u32::from_str_radix(w.next()?, 16).ok()?;
            (point != 0).then_some(Stamp { t, point, key })
        })
        .collect();
    out.sort_by_key(|s| (s.t, s.point, s.key));
    out.dedup();
    out
}

/// The CPU is held by thread `thread` from `from` to `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stint {
    pub thread: u32,
    pub from: u64,
    pub to: u64,
}

/// What the CPU did in a stretch: the stints of threads in it, in order. The CPU idles (`wfi`)
/// between stints with no thread; the stretch of an idle CPU is not a stint.
pub fn stints(stamps: &[Stamp], from: u64, to: u64) -> Vec<Stint> {
    let mut out: Vec<Stint> = Vec::new();
    let mut current: Option<(u32, u64)> = None;
    let close = |current: &mut Option<(u32, u64)>, at: u64, out: &mut Vec<Stint>| {
        if let Some((thread, began)) = current.take() {
            let (a, b) = (began.max(from), at.min(to));
            if b > a {
                out.push(Stint {
                    thread,
                    from: a,
                    to: b,
                });
            }
        }
    };
    for s in stamps {
        match s.point {
            RUN => {
                close(&mut current, s.t, &mut out);
                current = Some((s.key & 0xffff, s.t));
            }
            // Into `wfi`: no thread has the CPU until a thread runs again.
            WFI if s.key == 0 => close(&mut current, s.t, &mut out),
            _ => {}
        }
    }
    close(&mut current, to, &mut out);
    out
}

/// What the records say of one thread.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    pub thread: u32,
    /// Ticks on the CPU in the stretch.
    pub ticks: u64,
    pub count: u32,
    /// The longest stint, ticks.
    pub longest: u64,
    /// The first stint began this many ticks after the start of the stretch.
    pub first: u64,
    /// The causes (`abi::WAKE_*`) of its wake-ups in the stretch and how many of each.
    pub woken: Vec<(u8, u32)>,
    /// The level a record of a channel's holder gave for it, if one did (`STAMP_HOLDER`).
    pub level: Option<u8>,
}

/// The threads that held the CPU in `from..to`, the longest holder first.
pub fn held(stamps: &[Stamp], from: u64, to: u64) -> Vec<Held> {
    let mut by: Vec<Held> = Vec::new();
    for st in stints(stamps, from, to) {
        let at = by
            .iter()
            .position(|h| h.thread == st.thread)
            .unwrap_or_else(|| {
                by.push(Held {
                    thread: st.thread,
                    first: st.from - from,
                    ..Held::default()
                });
                by.len() - 1
            });
        let h = &mut by[at];
        h.ticks += st.to - st.from;
        h.count += 1;
        h.longest = h.longest.max(st.to - st.from);
    }
    for s in stamps.iter().filter(|s| s.t >= from && s.t <= to) {
        let number = s.key & 0xffff;
        let Some(h) = by.iter_mut().find(|h| h.thread == number) else {
            continue;
        };
        match s.point {
            READY => {
                let cause = ((s.key >> 16) & 0xff) as u8;
                match h.woken.iter_mut().find(|(c, _)| *c == cause) {
                    Some((_, n)) => *n += 1,
                    None => h.woken.push((cause, 1)),
                }
            }
            HOLDER => h.level = Some(((s.key >> 18) & 63) as u8),
            _ => {}
        }
    }
    by.sort_by_key(|h| std::cmp::Reverse(h.ticks));
    by
}

/// The name of a cause of waking a thread (`abi::WAKE_*`).
fn cause_name(cause: u8) -> &'static str {
    match cause {
        abi::WAKE_NOTIFY => "notify",
        abi::WAKE_REPLY => "reply",
        abi::WAKE_REQUEST => "request",
        abi::WAKE_OTHER => "other",
        abi::WAKE_COMMAND => "command",
        abi::WAKE_TIMER => "timer",
        abi::WAKE_IRQ => "irq",
        _ => "?",
    }
}

/// A stint of at least this many microseconds is listed one by one.
const LISTED_US: f64 = 100.0;

/// The report of the dump: the step, the threads that held the CPU in it, and its long stints in
/// order. `None` for a dump with no step or no record.
pub fn report(lines: &[String]) -> Option<String> {
    let long = long_step(lines)?;
    let stamps = records(lines);
    if stamps.is_empty() {
        return None;
    }
    let mut out = String::new();
    let window = long.end.saturating_sub(long.free);
    out += &format!(
        "the long step: {:.0} us ({} ticks at {} Hz), free at tick {}, ended at tick {}\n",
        long.us(window),
        window,
        long.hz,
        long.free,
        long.end
    );
    let (first, last) = (stamps[0].t, stamps[stamps.len() - 1].t);
    out += &format!(
        "records of CPU 0: {} from {:.0} us before the step's free moment to {:.0} us after its end\n",
        stamps.len(),
        long.us(long.free.saturating_sub(first)),
        long.us(last.saturating_sub(long.end))
    );
    // The rings stop at the end of the step, and the thread that ran last makes no record after
    // its first: only a start of the dump after the free moment leaves the step uncovered.
    if first > long.free {
        out += "WARNING: the records do not reach back to the start of the step\n";
    }
    let who = held(&stamps, long.free, long.end);
    let last_run = stints(&stamps, long.free, long.end)
        .last()
        .map(|s| s.thread);
    out += "threads that held CPU 0 between the free moment and the end of the step:\n";
    out += "  thread   held us   share  stints  longest us  first at us  woken by\n";
    for h in &who {
        let causes: Vec<String> = h
            .woken
            .iter()
            .map(|(c, n)| format!("{}x{n}", cause_name(*c)))
            .collect();
        out += &format!(
            "  {:>6} {:>9.0} {:>6.1}% {:>7} {:>11.0} {:>12.0}  {}{}{}\n",
            h.thread,
            long.us(h.ticks),
            100.0 * h.ticks as f64 / window.max(1) as f64,
            h.count,
            long.us(h.longest),
            long.us(h.first),
            causes.join(" "),
            h.level.map_or(String::new(), |l| format!("  level {l}")),
            if Some(h.thread) == last_run {
                "  (ran at the end: the switch)"
            } else {
                ""
            },
        );
    }
    let busy: u64 = who.iter().map(|h| h.ticks).sum();
    out += &format!(
        "  CPU 0 idle in the step: {:.0} us; threads in all: {}\n",
        long.us(window.saturating_sub(busy)),
        who.len()
    );
    out += &format!(
        "the stints of at least {LISTED_US:.0} us, in order (offset from the free moment, thread, length):\n"
    );
    for st in stints(&stamps, long.free, long.end) {
        let len = long.us(st.to - st.from);
        if len >= LISTED_US {
            out += &format!(
                "  +{:>8.0} us  thread {:>5}  {:>8.0} us\n",
                long.us(st.from - long.free),
                st.thread,
                len
            );
        }
    }
    // The switch is the thread that ran at the end (it froze the rings). Its budget lets it run
    // C of each T at its own level, and at the level `low` after that: a share of the CPU at
    // or above C/T over a step of many periods says the step was held up by the budget.
    if let Some(switch) = last_run {
        let budget = levels::NETD_SWITCH.budget();
        let own: u64 = who
            .iter()
            .filter(|h| h.thread == switch)
            .map(|h| h.ticks)
            .sum();
        out += &format!(
            "the switch (thread {switch}) held {:.0} us of the {:.0} us ({:.1} %); its budget is {} us of each {} us ({:.1} %)\n",
            long.us(own),
            long.us(window),
            100.0 * own as f64 / window.max(1) as f64,
            budget.c_ns / 1_000,
            budget.t_ns / 1_000,
            100.0 * budget.c_ns as f64 / budget.t_ns as f64
        );
    }
    let irqs = stamps
        .iter()
        .filter(|s| s.point == IRQ && s.t >= long.free && s.t <= long.end)
        .count();
    out += &format!("interrupts of CPU 0 in the step: {irqs}\n");
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(point: u8, t: u64, key: u32) -> String {
        format!("tr k0 {point:x} {t:x} {key:x}")
    }

    fn lines(spec: &[(u8, u64, u32)]) -> Vec<String> {
        spec.iter().map(|&(p, t, k)| line(p, t, k)).collect()
    }

    #[test]
    fn the_service_says_where_the_step_lay() {
        let l = vec![
            "noise".to_owned(),
            "netd: switch stamps seq 6 long free 1000 end 9000 hz 62500000 step 4000".to_owned(),
        ];
        let long = long_step(&l).unwrap();
        assert_eq!((long.free, long.end, long.hz), (1000, 9000, 62_500_000));
        assert!((long.us(62) - 0.992).abs() < 1e-9);
        assert_eq!(
            long_step(&["netd: switch stamps seq 6 none".to_owned()]),
            None
        );
        assert_eq!(
            long_step(&["netd: switch stamps seq 6 long free 1 end 2 hz 0".to_owned()]),
            None
        );
    }

    #[test]
    fn a_record_is_three_hexadecimal_words_and_a_cut_line_is_dropped() {
        let mut l = lines(&[(RUN, 0x20, 7), (RUN, 0x10, 3)]);
        l.push("tr k0 3 4".to_owned());
        l.push("xx tr k0 3 30 5".to_owned());
        // The line that ends a ring (point 0) is no record; a line of another CPU is not CPU 0's.
        l.push("tr k0 0 2000 1ffe".to_owned());
        l.push("tr k1 3 40 9".to_owned());
        let r = records(&l);
        assert_eq!(
            r.iter().map(|s| (s.t, s.key)).collect::<Vec<_>>(),
            [(0x10, 3), (0x20, 7), (0x30, 5)]
        );
        // A line said twice is one record.
        let twice = [lines(&[(RUN, 5, 1)]), lines(&[(RUN, 5, 1)])].concat();
        assert_eq!(records(&twice).len(), 1);
    }

    #[test]
    fn a_stint_runs_to_the_next_run_or_the_wfi_and_is_cut_at_the_stretch() {
        let s = records(&lines(&[
            (RUN, 100, 4),
            (RUN, 150, 9),
            (WFI, 170, 0),
            (WFI, 190, 1),
            (RUN, 200, 4),
            (RUN, 260, 2),
        ]));
        let got = stints(&s, 120, 250);
        assert_eq!(
            got,
            [
                Stint {
                    thread: 4,
                    from: 120,
                    to: 150
                },
                Stint {
                    thread: 9,
                    from: 150,
                    to: 170
                },
                Stint {
                    thread: 4,
                    from: 200,
                    to: 250
                },
            ]
        );
    }

    #[test]
    fn the_threads_are_listed_by_the_time_they_held_with_the_causes_of_their_wakes() {
        let cause = |c: u8, n: u32| n | u32::from(c) << 16;
        let s = records(&lines(&[
            (RUN, 100, 4),
            (READY, 105, cause(abi::WAKE_REQUEST, 9)),
            (RUN, 150, 9),
            (READY, 155, cause(abi::WAKE_TIMER, 4)),
            (RUN, 400, 4),
            (HOLDER, 410, 4 | 40 << 18),
        ]));
        let h = held(&s, 100, 500);
        // Thread 9 held 250 ticks in one stint, thread 4 held 50 and 100 in two.
        assert_eq!(h[0].thread, 9);
        assert_eq!(h[0].ticks, 250);
        assert_eq!(h[1].thread, 4);
        assert_eq!(h[1].ticks, 50 + 100);
        assert_eq!(h[1].count, 2);
        assert_eq!(h[1].longest, 100);
        assert_eq!(h[1].level, Some(40));
        assert_eq!(h[1].woken, [(abi::WAKE_TIMER, 1)]);
        assert_eq!(h[0].woken, [(abi::WAKE_REQUEST, 1)]);
    }

    #[test]
    fn the_report_names_the_step_the_threads_and_the_long_stints() {
        let mut l = vec!["netd: switch stamps seq 6 long free 1000 end 9000 hz 1000000".to_owned()];
        l.extend(lines(&[
            (RUN, 500, 2),
            (RUN, 1000, 7),
            (RUN, 8000, 3),
            (RUN, 8900, 5),
            (IRQ, 9000, 27),
        ]));
        let text = report(&l).unwrap();
        assert!(text.contains("the long step: 8000 us"), "{text}");
        assert!(text.contains("  thread     7  "), "{text}");
        assert!(!text.contains("WARNING"), "{text}");
        assert!(text.contains("(ran at the end: the switch)"), "{text}");
        assert!(
            text.contains("the switch (thread 5) held 100 us of the 8000 us (1.2 %); its budget is 400 us of each 1000 us (40.0 %)"),
            "{text}"
        );
        // Thread 7 held 7000 us in one stint.
        assert!(text.contains("7000 us"), "{text}");
        assert!(report(&["netd: switch stamps seq 6 none".to_owned()]).is_none());
    }

    #[test]
    fn a_dump_that_does_not_reach_the_step_says_so() {
        let mut l = vec!["netd: switch stamps seq 6 long free 1000 end 9000 hz 1000000".to_owned()];
        l.extend(lines(&[(RUN, 2000, 7), (RUN, 3000, 3)]));
        assert!(report(&l).unwrap().contains("WARNING"));
    }
}
