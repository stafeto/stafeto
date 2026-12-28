// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The counters of `OBJ` under load: what `aws bench --obj-watch` reads from the console of a
//! server with the image of `aws image --obj-watch`.
//!
//! The program in the image (tests/obj-watch) puts each window of the kernel's `smp-measure`
//! count between `obj-watch: window N begin` and `obj-watch: window N end`; the client marks
//! where each of its loads begins and ends (`obj-mark: SYSTEM ROUND PHASE begin|end`). A window
//! inside one load is counted against the answers of that load: the window's length times the
//! requests a second of the run (its ceiling, or the answers it gave over its time). So the takes
//! of `OBJ` for one answer and the hold of one take come from one run. A window whose report is
//! not whole is refused and counted as such.

use crate::smpmeasure::{parse_cpu_line, parse_kind_line, parse_window_line};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The two kinds of load of a run.
pub(crate) const PHASES: [&str; 2] = ["ceiling", "open"];

/// One window of the count inside one load.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Window {
    pub round: u32,
    pub phase: String,
    pub hz: u64,
    /// The length of the window in ticks.
    pub ticks: u64,
    /// For each CPU: the time it spent in the kernel (waits for `OBJ` included), its takes and
    /// the time it waited.
    pub cpus: BTreeMap<usize, [u64; 3]>,
    /// A line of the kernel log said that records were lost inside the window.
    lost: bool,
    /// For each kind of section: takes, ticks held, ticks waited for.
    pub kinds: BTreeMap<u64, [u64; 3]>,
    /// The longest wait for `OBJ` of any CPU, in ticks.
    pub longest_wait: u64,
    /// The holds of each kind.
    pub holds: BTreeMap<u64, Hold>,
    /// For each CPU: the most ticks held and the most long holds in a window of 1 ms, then of
    /// 10 ms.
    pub busiest: BTreeMap<usize, [u64; 4]>,
    /// The holds of no name by the kind before them: their number and the longest.
    pub unnamed: BTreeMap<String, [u64; 2]>,
    /// The parts of the holds that came whole, one bit each.
    parts: u8,
    /// The lines of the part being read.
    part_lines: u32,
}

/// The holds of one kind in one window, or in several.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Hold {
    pub longest: u64,
    /// The CPU and the thread of the longest.
    pub place: (u64, u64),
    /// Holds by the power of two of their ticks.
    pub buckets: BTreeMap<u32, u64>,
}

/// The number that follows `after` in `line`.
fn number(line: &str, after: &str) -> Option<u64> {
    line.split_once(after)?
        .1
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

impl Window {
    /// Reads a line of the report of the holds; `rest` follows `smp-measure holds `.
    fn read_holds(&mut self, rest: &str) {
        if let Some(part) = rest.strip_prefix("part ") {
            let lines = std::mem::take(&mut self.part_lines);
            if let Some(n) = number(part, "")
                && n < 4
                && number(part, "end: ") == Some(u64::from(lines))
            {
                self.parts |= 1 << n;
            }
            return;
        }
        self.part_lines += 1;
        if let Some(cpu) = rest.strip_prefix("cpu ") {
            let (short, long) = cpu.split_once("; 10 ms ").unwrap_or((cpu, ""));
            if let Some(at) = number(cpu, "") {
                self.busiest.insert(
                    at as usize,
                    [
                        number(short, "1 ms held most ").unwrap_or(0),
                        number(short, "long holds most ").unwrap_or(0),
                        number(long, "held most ").unwrap_or(0),
                        number(long, "long holds most ").unwrap_or(0),
                    ],
                );
            }
        } else if let Some(kind) = rest.strip_prefix("kind ") {
            let Some(at) = number(kind, "") else { return };
            let buckets = kind.split_once(", buckets").map_or("", |(_, b)| b);
            self.holds.insert(
                at,
                Hold {
                    longest: number(kind, "longest ").unwrap_or(0),
                    place: (
                        number(kind, " cpu ").unwrap_or(0),
                        number(kind, " thread ").unwrap_or(0),
                    ),
                    buckets: buckets
                        .split_whitespace()
                        .filter_map(|b| {
                            let (n, count) = b.split_once(':')?;
                            Some((n.parse().ok()?, count.parse().ok()?))
                        })
                        .collect(),
                },
            );
        } else if let Some(after) = rest.strip_prefix("unnamed after ")
            && let Some((name, numbers)) = after.split_once(": ")
        {
            self.unnamed.insert(
                name.to_owned(),
                [
                    number(numbers, "count ").unwrap_or(0),
                    number(numbers, "longest ").unwrap_or(0),
                ],
            );
        }
    }
}

/// The text of a line from the first `word` on, so that a prefix of the console stays out.
fn from<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    line.find(word).map(|at| line[at..].trim_end())
}

/// Why a window with its report in `w` cannot be counted. The kernel prints a line for each CPU
/// that entered it in the window, so CPU 0, which wakes the watcher, has one in every whole
/// report; the line of another CPU that went missing shows in the takes.
fn refusal(w: &Window) -> Option<&'static str> {
    if w.lost {
        return Some("records of the kernel log were lost");
    }
    if w.hz == 0 || w.ticks == 0 || w.kinds.is_empty() {
        return Some("the report is not whole");
    }
    if !w.cpus.contains_key(&0) {
        return Some("the line of CPU 0 is missing");
    }
    // Every take is counted once by its CPU and once by its kind.
    let by_cpu: u64 = w.cpus.values().map(|c| c[1]).sum();
    let by_kind: u64 = w.kinds.values().map(|k| k[0]).sum();
    if by_cpu.abs_diff(by_kind) * 100 > by_cpu.max(by_kind) {
        return Some("the takes by CPU and by kind differ");
    }
    (w.parts != 0b1111).then_some("the holds are not whole")
}

/// The windows of a server: those counted and those refused with the reason, by their number:
/// copies of the console overlap, and a window counts once.
#[derive(Debug, Default)]
pub(crate) struct Windows {
    pub counted: BTreeMap<u32, Window>,
    pub refused: BTreeMap<u32, &'static str>,
    /// The CPUs of the server.
    pub cpus: usize,
}

impl Windows {
    pub(crate) fn is_empty(&self) -> bool {
        self.counted.is_empty()
    }

    /// Adds the windows of one copy of the console.
    pub(crate) fn read_console(&mut self, text: &str) {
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
                                    cpus: BTreeMap::new(),
                                    lost: false,
                                    kinds: BTreeMap::new(),
                                    longest_wait: 0,
                                    holds: BTreeMap::new(),
                                    busiest: BTreeMap::new(),
                                    unnamed: BTreeMap::new(),
                                    parts: 0,
                                    part_lines: 0,
                                },
                            )
                        });
                    }
                    Some(&"end") => {
                        if let Some((n, window)) = open.take()
                            && n == number
                        {
                            match refusal(&window) {
                                None => {
                                    self.refused.remove(&n);
                                    self.counted.insert(n, window);
                                }
                                Some(why) if !self.counted.contains_key(&n) => {
                                    self.refused.insert(n, why);
                                }
                                Some(_) => {}
                            }
                        }
                    }
                    _ => open = None,
                }
            } else if let Some((_, window)) = &mut open {
                // "1 record lost" or "N records lost".
                if line.contains("[kernel log: ") && line.contains(" lost]") {
                    window.lost = true;
                }
                let Some(said) = from(line, "smp-measure ") else {
                    continue;
                };
                if let Some(rest) = said.strip_prefix("smp-measure holds ") {
                    window.read_holds(rest);
                } else if let Some(hz) = said
                    .strip_prefix("smp-measure counter ")
                    .and_then(|r| r.strip_suffix(" Hz"))
                {
                    window.hz = hz.parse().unwrap_or(0);
                } else if let Some((at, row)) = parse_cpu_line(said) {
                    window.cpus.insert(at, [row[0], row[2], row[3]]);
                    window.longest_wait = window.longest_wait.max(row[4]);
                } else if let Some([kind, takes, hold, wait]) = parse_kind_line(said) {
                    window.kinds.insert(kind, [takes, hold, wait]);
                } else if let Some(ticks) = parse_window_line(said) {
                    window.ticks = ticks;
                }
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
    /// The sum over the CPUs of each window's ticks.
    cpu_ticks: f64,
    cpus: BTreeMap<usize, [f64; 3]>,
    /// For each round: takes and answers.
    rounds: BTreeMap<u32, [f64; 2]>,
    hz: f64,
    kinds: BTreeMap<u64, [f64; 3]>,
}

fn ratio(a: f64, b: f64) -> f64 {
    if b > 0.0 { a / b } else { 0.0 }
}

/// The tables of the report. `rps` gives the answers a second of the load of a round and phase,
/// `None` when the run did not come back.
pub(crate) fn report(windows: &Windows, rps: impl Fn(u32, &str) -> Option<f64>) -> String {
    let mut o = String::from(
        "\nOBJ under load. The kernel of this image counts every take (`smp-measure`). What the count costs is read against a run of the same settings on an image without `--obj-watch`: within 5 % of its ceiling the shares below stand as they are, above that they are upper bounds. \"Held\" leaves out the handover of the lock between CPUs, and a wait includes the take that found it free; a run on one core gives that floor.\n",
    );
    let mut reasons: BTreeMap<&str, u32> = BTreeMap::new();
    for why in windows.refused.values() {
        *reasons.entry(why).or_default() += 1;
    }
    let _ = writeln!(
        o,
        "\nWindows counted: {}. Refused: {}{}.",
        windows.counted.len(),
        windows.refused.len(),
        reasons
            .iter()
            .map(|(why, n)| format!("; {n}, {why}"))
            .collect::<String>()
    );
    for phase in PHASES {
        let mut sum = Sum::default();
        for w in windows.counted.values().filter(|w| w.phase == phase) {
            let Some(rps) = rps(w.round, phase) else {
                continue;
            };
            let seconds = w.ticks as f64 / w.hz as f64;
            let takes: u64 = w.kinds.values().map(|k| k[0]).sum();
            sum.windows += 1;
            sum.seconds += seconds;
            sum.answers += seconds * rps;
            sum.ticks += w.ticks as f64;
            sum.cpu_ticks += w.ticks as f64 * windows.cpus.max(w.cpus.len()) as f64;
            sum.hz = w.hz as f64;
            let round = sum.rounds.entry(w.round).or_default();
            round[0] += takes as f64;
            round[1] += seconds * rps;
            for (cpu, v) in &w.cpus {
                let to = sum.cpus.entry(*cpu).or_default();
                for (to, from) in to.iter_mut().zip(v) {
                    *to += *from as f64;
                }
            }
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
        let kernel: f64 = sum.cpus.values().map(|c| c[0]).sum();
        let us = |ticks: f64, n: f64| ratio(ticks, n) / sum.hz * 1e6;
        let rounds: Vec<String> = sum
            .rounds
            .iter()
            .map(|(r, v)| format!("round {r}: {:.2}", ratio(v[0], v[1])))
            .collect();
        let _ = writeln!(
            o,
            "\nThe {phase} load: {} window(s), {:.0} s, {:.0} answers. {:.2} takes for one answer ({}), {:.2} us held for one take, the lock held {:.1} % of the time, waits {:.1} % of the kernel time, kernel time {:.1} % of all CPU time.\n",
            sum.windows,
            sum.seconds,
            sum.answers,
            ratio(takes, sum.answers),
            rounds.join(", "),
            us(hold, takes),
            100.0 * ratio(hold, sum.ticks),
            100.0 * ratio(wait, kernel),
            100.0 * ratio(kernel, sum.cpu_ticks)
        );
        let _ = writeln!(
            o,
            "| CPU | kernel, % of the window | waiting, % of the window | takes for one answer |\n|---|---|---|---|"
        );
        for (cpu, v) in &sum.cpus {
            let _ = writeln!(
                o,
                "| {cpu} | {:.1} % | {:.1} % | {:.3} |",
                100.0 * ratio(v[0], sum.ticks),
                100.0 * ratio(v[2], sum.ticks),
                ratio(v[1], sum.answers)
            );
        }
        let _ = writeln!(
            o,
            "\n| kind | takes for one answer | us held for one take | of the holds | of the waits |\n|---|---|---|---|---|"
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
    holds_tables(&mut o, windows);
    o
}

/// The holds over all the windows counted, whatever their load: the longest and the histogram of
/// each kind, and the busiest windows of 1 ms and 10 ms of each CPU. Observed maxima.
fn holds_tables(o: &mut String, windows: &Windows) {
    let mut kinds: BTreeMap<u64, Hold> = BTreeMap::new();
    let mut busiest: BTreeMap<usize, [u64; 4]> = BTreeMap::new();
    let mut unnamed: BTreeMap<&str, [u64; 2]> = BTreeMap::new();
    let mut hz = 0;
    for w in windows.counted.values() {
        hz = w.hz;
        for (kind, hold) in &w.holds {
            let to = kinds.entry(*kind).or_default();
            if hold.longest >= to.longest {
                (to.longest, to.place) = (hold.longest, hold.place);
            }
            for (bucket, count) in &hold.buckets {
                *to.buckets.entry(*bucket).or_default() += count;
            }
        }
        for (cpu, v) in &w.busiest {
            let to = busiest.entry(*cpu).or_default();
            for (to, from) in to.iter_mut().zip(v) {
                *to = (*to).max(*from);
            }
        }
        for (name, v) in &w.unnamed {
            let to = unnamed.entry(name).or_default();
            (to[0], to[1]) = (to[0] + v[0], to[1].max(v[1]));
        }
    }
    if hz == 0 {
        return;
    }
    let us = |ticks: u64| ticks as f64 / hz as f64 * 1e6;
    let _ = writeln!(
        o,
        "\nHolds of OBJ in the windows counted: observed maxima, the ISB before the last read of the counter included. A bucket `from:count` counts holds from that many us up to twice as many.\n\n| kind | longest, us | on CPU, thread | holds by bucket |\n|---|---|---|---|"
    );
    let mut rows: Vec<_> = kinds.into_iter().collect();
    rows.sort_by(|a, b| b.1.longest.cmp(&a.1.longest).then(a.0.cmp(&b.0)));
    for (kind, hold) in rows {
        let name = match kind {
            0 => "unnamed".to_string(),
            k => crate::obj_kind_name(k as usize),
        };
        let buckets: Vec<String> = hold
            .buckets
            .iter()
            .map(|(&n, count)| {
                let from = if n == 0 { 0 } else { 1u64 << n };
                format!("{:.2}:{count}", us(from))
            })
            .collect();
        let _ = writeln!(
            o,
            "| {name} | {:.2} | {}, {} | {} |",
            us(hold.longest),
            hold.place.0,
            hold.place.1,
            buckets.join(" ")
        );
    }
    let _ = writeln!(
        o,
        "\n| CPU | most held in 1 ms, us | long holds in it | most held in 10 ms, us | long holds in it |\n|---|---|---|---|---|"
    );
    for (cpu, v) in busiest {
        let _ = writeln!(
            o,
            "| {cpu} | {:.1} | {} | {:.1} | {} |",
            us(v[0]),
            v[1],
            us(v[2]),
            v[3]
        );
    }
    for (name, v) in unnamed {
        let _ = writeln!(
            o,
            "\nUnnamed sections after {name}: {}, longest {:.2} us.",
            v[0],
            us(v[1])
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(number: u32) -> String {
        format!(
            "obj-watch: window {number} begin\n\
             smp-measure counter 1000000 Hz\n\
             [  12.5] smp-measure cpu 0: entries 5, kernel 3000000 ticks, longest entry 9, OBJ taken 100000 times, wait 300000 ticks, longest wait 1\n\
             smp-measure cpu 1: entries 5, kernel 1000000 ticks, longest entry 9, OBJ taken 200000 times, wait 100000 ticks, longest wait 1\n\
             smp-measure window 10000000 ticks\n\
             smp-measure kind 4: taken 200000 times, hold 1000000 ticks, wait 400000 ticks\n\
             smp-measure kind 40: taken 100000 times, hold 3000000 ticks, wait 0 ticks\n\
             smp-measure holds counter 1000000 Hz, long from 8 us; a remark\n\
             smp-measure holds cpu 0: 1 ms held most 700 ticks, long holds most 6; 10 ms held most 5000 ticks, long holds most 50\n\
             smp-measure holds kind 4 Send: count 200000, longest 900 ticks at 5 cpu 1 thread 3, by kind 900, buckets 2:199999 9:1\n\
             smp-measure holds unnamed after ReplyReceive: count 7, longest 40 ticks\n\
             smp-measure holds part 0 end: 4 lines\n\
             smp-measure holds part 1 end: 0 lines\n\
             smp-measure holds part 2 end: 0 lines\n\
             smp-measure holds part 3 end: 0 lines\n\
             obj-watch: window {number} end\n"
        )
    }

    #[test]
    fn a_window_counts_when_it_lies_inside_one_load_and_once_for_all_copies() {
        let text = format!(
            "{}obj-mark: stafeto 1 ceiling begin\n{}obj-watch: window 3 begin\nobj-mark: stafeto 1 ceiling end\nsmp-measure window 5 ticks\nobj-watch: window 3 end\nobj-mark: stafeto 1 open begin\nobj-watch: window 4 begin\nobj-watch: window 4 dropped\n{}obj-mark: stafeto 1 open end\n",
            window(1),
            window(2),
            window(5)
        );
        let mut windows = Windows {
            cpus: 2,
            ..Windows::default()
        };
        windows.read_console(&text);
        // Window 1 came before any load, 3 was cut by the end of a load, 4 was dropped.
        assert_eq!(windows.counted.keys().collect::<Vec<_>>(), [&2, &5]);
        assert!(windows.refused.is_empty(), "{:?}", windows.refused);
        windows.read_console(&text);
        assert_eq!(windows.counted.len(), 2);
        let w = &windows.counted[&2];
        assert_eq!((w.round, w.phase.as_str(), w.hz), (1, "ceiling", 1_000_000));
        assert_eq!(w.ticks, 10_000_000);
        assert_eq!(w.cpus[&0], [3_000_000, 100_000, 300_000]);
        assert_eq!(w.kinds[&4], [200_000, 1_000_000, 400_000]);
        assert_eq!(windows.counted[&5].phase, "open");

        // 10 s at 30,000 answers a second: one take for one answer of the two kinds together.
        let md = report(&windows, |_, phase| {
            Some(if phase == "ceiling" {
                30_000.0
            } else {
                15_000.0
            })
        });
        assert!(md.contains("Windows counted: 2. Refused: 0."), "{md}");
        assert!(
            md.contains("The ceiling load: 1 window(s), 10 s, 300000 answers. 1.00 takes for one answer (round 1: 1.00), 13.33 us held for one take, the lock held 40.0 % of the time, waits 10.0 % of the kernel time, kernel time 20.0 % of all CPU time."),
            "{md}"
        );
        assert!(md.contains("| 0 | 30.0 % | 3.0 % | 0.333 |"), "{md}");
        assert!(
            md.contains("The open load: 1 window(s), 10 s, 150000 answers. 2.00 takes"),
            "{md}"
        );
        assert!(md.contains("| 0.333 | 30.00 | 75.0 % | 0.0 % |"), "{md}");
        assert_eq!(w.holds[&4].longest, 900);
        assert_eq!(w.holds[&4].place, (1, 3));
        assert_eq!(w.busiest[&0], [700, 6, 5000, 50]);
        assert_eq!(w.unnamed["ReplyReceive"], [7, 40]);
        assert!(
            md.contains("| Send | 900.00 | 1, 3 | 4.00:399998 512.00:2 |"),
            "{md}"
        );
        assert!(md.contains("| 0 | 700.0 | 6 | 5000.0 | 50 |"), "{md}");
        // A run that did not come back gives its windows no answers.
        let md = report(&windows, |_, _| None);
        assert!(md.contains("No window inside a ceiling load."), "{md}");
    }

    #[test]
    fn a_window_with_a_cut_report_is_refused_and_told() {
        let load = |w: String| format!("obj-mark: stafeto 1 ceiling begin\n{w}");
        let cut = |number: u32, without: &str| {
            window(number)
                .lines()
                .filter(|l| !l.contains(without))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n"
        };
        // The oldest records go first: the counter's line, then a CPU's, then a kind's.
        let lost = window(4).replace(
            "smp-measure counter",
            "[kernel log: 3 records lost]\nsmp-measure counter",
        );
        let one = window(5).replace(
            "smp-measure counter",
            "[kernel log: 1 record lost]\nsmp-measure counter",
        );
        // A line of the holds that went missing shows in the count of its part.
        let short = cut(6, "holds kind 4");
        let text = load(format!(
            "{}{}{}{lost}{one}{short}",
            cut(1, "counter"),
            cut(2, "cpu 0:"),
            cut(3, "kind 40")
        ));
        let mut windows = Windows::default();
        windows.read_console(&text);
        assert!(windows.counted.is_empty(), "{windows:?}");
        assert_eq!(windows.refused.len(), 6);
        assert_eq!(windows.refused[&6], "the holds are not whole");
        assert_eq!(windows.refused[&5], "records of the kernel log were lost");
        assert_eq!(windows.refused[&1], "the report is not whole");
        assert_eq!(windows.refused[&2], "the line of CPU 0 is missing");
        assert_eq!(windows.refused[&3], "the takes by CPU and by kind differ");
        assert_eq!(windows.refused[&4], "records of the kernel log were lost");
        let md = report(&windows, |_, _| Some(1.0));
        assert!(md.contains("Refused: 6; 2, records"), "{md}");
        // A later copy that holds the window whole counts it.
        windows.read_console(&load(window(3)));
        assert_eq!(windows.counted.len(), 1);
        assert_eq!(windows.refused.len(), 5);
    }
}
