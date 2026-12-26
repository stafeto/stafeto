// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The counters of `OBJ` under load: what `aws bench --obj-watch` reads from the console of a
//! server with the image of `aws image --obj-watch`.
//!
//! The program in the image (tests/obj-watch) puts each window of the kernel's `smp-measure`
//! count between `obj-watch: window N begin` and `obj-watch: window N end`; the client marks
//! where each of its loads begins and ends (`obj-mark: SYSTEM ROUND PHASE begin|end`). A window
//! inside one load is counted against the answers of that load: the window's length times the
//! requests a second of the run (its ceiling, or the fixed rate). So the takes of `OBJ` for one
//! answer and the hold of one take come from one run.

use crate::smpmeasure::{parse_cpu_line, parse_kind_line, parse_window_line};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The two kinds of load of a run.
pub(super) const PHASES: [&str; 2] = ["ceiling", "open"];

/// One window of the count inside one load.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Window {
    pub round: u32,
    pub phase: String,
    pub hz: u64,
    /// The length of the window in ticks.
    pub ticks: u64,
    /// The time the CPUs spent in the kernel, waits for `OBJ` included.
    pub kernel: u64,
    /// For each kind of section: takes, ticks held, ticks waited for.
    pub kinds: BTreeMap<u64, [u64; 3]>,
}

/// The text of a line from the first `word` on, so that a prefix of the console stays out.
fn from<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    line.find(word).map(|at| line[at..].trim_end())
}

/// Adds the windows of one copy of the console to `into`, by their number: copies overlap, and a
/// window counts once.
pub(super) fn read_console(text: &str, into: &mut BTreeMap<u32, Window>) {
    let mut load: Option<(u32, String)> = None;
    let mut open: Option<(u32, Window)> = None;
    for line in text.lines() {
        if let Some(mark) = from(line, "obj-mark: ") {
            let w: Vec<&str> = mark["obj-mark: ".len()..].split_whitespace().collect();
            load = match w[..] {
                ["stafeto", round, phase, "begin"] => {
                    round.parse().ok().map(|r| (r, phase.to_string()))
                }
                _ => None,
            };
            // A window that a mark cuts belongs to no load.
            open = None;
        } else if let Some(said) = from(line, "obj-watch: window ") {
            let w: Vec<&str> = said["obj-watch: window ".len()..]
                .split_whitespace()
                .collect();
            let Some(number) = w.first().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            match w.get(1) {
                Some(&"begin") => {
                    open = load.as_ref().map(|(round, phase)| {
                        (
                            number,
                            Window {
                                round: *round,
                                phase: phase.clone(),
                                hz: 0,
                                ticks: 0,
                                kernel: 0,
                                kinds: BTreeMap::new(),
                            },
                        )
                    });
                }
                Some(&"end") => {
                    if let Some((n, window)) = open.take()
                        && n == number
                        && window.hz > 0
                        && window.ticks > 0
                        && !window.kinds.is_empty()
                    {
                        into.insert(n, window);
                    }
                }
                _ => open = None,
            }
        } else if let Some((_, window)) = &mut open
            && let Some(said) = from(line, "smp-measure ")
        {
            if let Some(hz) = said
                .strip_prefix("smp-measure counter ")
                .and_then(|r| r.strip_suffix(" Hz"))
            {
                window.hz = hz.parse().unwrap_or(0);
            } else if let Some((_, row)) = parse_cpu_line(said) {
                window.kernel += row[0];
            } else if let Some([kind, takes, hold, wait]) = parse_kind_line(said) {
                window.kinds.insert(kind, [takes, hold, wait]);
            } else if let Some(ticks) = parse_window_line(said) {
                window.ticks = ticks;
            }
        }
    }
}

/// The sums over the windows of one phase.
#[derive(Default)]
struct Sum {
    windows: u32,
    seconds: f64,
    answers: f64,
    ticks: f64,
    kernel: f64,
    hz: f64,
    kinds: BTreeMap<u64, [f64; 3]>,
}

fn ratio(a: f64, b: f64) -> f64 {
    if b > 0.0 { a / b } else { 0.0 }
}

/// The tables of the report. `rps` gives the requests a second of the load of a round and phase,
/// `None` when the run did not come back.
pub(super) fn report(
    windows: &BTreeMap<u32, Window>,
    rps: impl Fn(u32, &str) -> Option<f64>,
) -> String {
    let mut o = String::from(
        "\nOBJ under load. The kernel of this image counts every take (`smp-measure`), so its ceilings and latencies are not to be compared with those of other images.\n",
    );
    for phase in PHASES {
        let mut sum = Sum::default();
        for w in windows.values().filter(|w| w.phase == phase) {
            let Some(rps) = rps(w.round, phase) else {
                continue;
            };
            let seconds = w.ticks as f64 / w.hz as f64;
            sum.windows += 1;
            sum.seconds += seconds;
            sum.answers += seconds * rps;
            sum.ticks += w.ticks as f64;
            sum.kernel += w.kernel as f64;
            sum.hz = w.hz as f64;
            for (kind, v) in &w.kinds {
                let to = sum.kinds.entry(*kind).or_default();
                for (to, from) in to.iter_mut().zip(v) {
                    *to += *from as f64;
                }
            }
        }
        if sum.windows == 0 {
            let _ = writeln!(o, "\nNo window inside a {phase} load.");
            continue;
        }
        let total = |i: usize| sum.kinds.values().map(|v| v[i]).sum::<f64>();
        let (takes, hold, wait) = (total(0), total(1), total(2));
        let us = |ticks: f64, n: f64| ratio(ticks, n) / sum.hz * 1e6;
        let _ = writeln!(
            o,
            "\nThe {phase} load: {} window(s), {:.0} s, {:.0} answers. {:.2} takes for one answer, {:.2} us held for one take, the lock held {:.1} % of the time, waits {:.1} % of the kernel time.\n",
            sum.windows,
            sum.seconds,
            sum.answers,
            ratio(takes, sum.answers),
            us(hold, takes),
            100.0 * ratio(hold, sum.ticks),
            100.0 * ratio(wait, sum.kernel)
        );
        let _ = writeln!(
            o,
            "| kind | takes for one answer | us held for one take | of the holds | of the waits |\n|---|---|---|---|---|"
        );
        let mut rows: Vec<_> = sum.kinds.iter().collect();
        rows.sort_by(|a, b| b.1[1].total_cmp(&a.1[1]).then(a.0.cmp(b.0)));
        for (kind, v) in rows {
            let name = match kind {
                0 => "unnamed".to_string(),
                k => crate::obj_kind_name(*k as usize),
            };
            let _ = writeln!(
                o,
                "| {name} | {:.3} | {:.2} | {:.1} % | {:.1} % |",
                ratio(v[0], sum.answers),
                us(v[1], v[0]),
                100.0 * ratio(v[1], hold),
                100.0 * ratio(v[2], wait)
            );
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(number: u32) -> String {
        format!(
            "obj-watch: window {number} begin\n\
             smp-measure counter 1000000 Hz\n\
             [  12.5] smp-measure cpu 0: entries 5, kernel 3000000 ticks, longest entry 9, OBJ taken 4 times, wait 1 ticks, longest wait 1\n\
             smp-measure cpu 1: entries 5, kernel 1000000 ticks, longest entry 9, OBJ taken 4 times, wait 1 ticks, longest wait 1\n\
             smp-measure window 10000000 ticks\n\
             smp-measure kind 4: taken 200000 times, hold 1000000 ticks, wait 400000 ticks\n\
             smp-measure kind 40: taken 100000 times, hold 3000000 ticks, wait 0 ticks\n\
             obj-watch: window {number} end\n"
        )
    }

    #[test]
    fn a_window_counts_when_it_lies_inside_one_load_and_once_for_all_copies() {
        let text = format!(
            "{}obj-mark: stafeto 1 ceiling begin\n{}{}obj-watch: window 3 begin\nobj-mark: stafeto 1 ceiling end\nsmp-measure window 5 ticks\nobj-watch: window 3 end\nobj-mark: stafeto 1 open begin\nobj-watch: window 4 begin\nobj-watch: window 4 dropped\n{}obj-mark: stafeto 1 open end\n",
            window(1),
            window(2),
            "",
            window(5)
        );
        let mut windows = BTreeMap::new();
        read_console(&text, &mut windows);
        // Window 1 came before any load, 3 was cut by the end of a load, 4 was dropped.
        assert_eq!(windows.keys().collect::<Vec<_>>(), [&2, &5]);
        read_console(&text, &mut windows);
        assert_eq!(windows.len(), 2);
        let w = &windows[&2];
        assert_eq!((w.round, w.phase.as_str(), w.hz), (1, "ceiling", 1_000_000));
        assert_eq!((w.ticks, w.kernel), (10_000_000, 4_000_000));
        assert_eq!(w.kinds[&4], [200_000, 1_000_000, 400_000]);
        assert_eq!(windows[&5].phase, "open");

        // 10 s at 30,000 answers a second: one take for one answer of the two kinds together.
        let md = report(&windows, |_, phase| {
            Some(if phase == "ceiling" {
                30_000.0
            } else {
                15_000.0
            })
        });
        assert!(
            md.contains("The ceiling load: 1 window(s), 10 s, 300000 answers. 1.00 takes for one answer, 13.33 us held for one take, the lock held 40.0 % of the time, waits 10.0 % of the kernel time."),
            "{md}"
        );
        assert!(
            md.contains("The open load: 1 window(s), 10 s, 150000 answers. 2.00 takes"),
            "{md}"
        );
        assert!(md.contains("| 0.333 | 30.00 | 75.0 % | 0.0 % |"), "{md}");
        // A run that did not come back gives its windows no answers.
        let md = report(&windows, |_, _| None);
        assert!(md.contains("No window inside a ceiling load."), "{md}");
    }
}
