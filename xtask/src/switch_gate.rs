// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask switch-response aligned-gate --before FILE... --after FILE...`: the gate of the
//! phase `aligned` of the mode `two` for the change of the levels (issue 752, note section 15.1),
//! as a command. The files are the console logs of `cargo xtask switch-response two N` of the two
//! sides (the output of the command redirected to a file); the gate reads every run in them, in
//! the order they stand, so that nothing is picked.
//!
//! A run is valid when the share of late periods in the control phase at the same points is at
//! most 1 % and the load of the host at its start (the first of its three numbers) is at most 16.
//! Each side needs at least 7 valid runs. The gate passes when all of these hold: the median of the
//! shares of the windows after is at most 5 %; it is at most a third of the median before; at most
//! one run after in each 7 valid ones is above 5 %; and the one-sided test of Mann and Whitney at
//! 0.01 finds the shares after lower than those before (U, the pairs in which a share after is
//! above a share before, a tie counting half, is at most the critical value of the exact
//! distribution for the two sample sizes). The longest response is not judged; the runs with a
//! window period longer than 20 ms (a stall of the host) are told for both sides.

/// A run of the mode `two` as its log says it.
#[derive(Clone, Debug, PartialEq)]
pub struct Run {
    /// The first number of the host's load at the start of the run.
    pub load: f64,
    /// The periods the timer began at the windows of the barrier, and the late ones.
    pub windows: u64,
    pub late: u64,
    /// The same at the same points of the control phase.
    pub control_windows: u64,
    pub control_late: u64,
    /// The longest window period of the run, microseconds.
    pub longest_us: u64,
}

pub const MAX_LOAD: f64 = 16.0;
/// The most late periods of the control, as a fraction, for a valid run.
pub const MAX_CONTROL: f64 = 0.01;
/// The share of the windows above which a run after counts as over, in percent.
pub const OVER_PERCENT: f64 = 5.0;
/// The runs each side needs, and the length of a window period that tells a stall of the host.
pub const MIN_RUNS: usize = 7;
pub const STALL_US: u64 = 20_000;

impl Run {
    /// The late share of the windows, percent.
    pub fn share(&self) -> f64 {
        100.0 * self.late as f64 / self.windows.max(1) as f64
    }

    pub fn control_share(&self) -> f64 {
        100.0 * self.control_late as f64 / self.control_windows.max(1) as f64
    }

    /// Whether the run counts: a control with at most 1 % late and a host load at most 16.
    pub fn valid(&self) -> bool {
        self.control_windows > 0
            && self.control_late as f64 <= MAX_CONTROL * self.control_windows as f64
            && self.load <= MAX_LOAD
    }
}

/// The runs in the lines of a log, in order: the load of the line `host load at the start of the
/// run: A B C (two CPUs ...)` and the line of the verdict that follows it.
pub fn runs(lines: &[String]) -> Vec<Run> {
    const LOAD: &str = "host load at the start of the run: ";
    const WINDOWS: &str = "late periods the timer began at the windows of the barrier: ";
    const CONTROL: &str = "at the same points of the control phase: ";
    let number = |text: &str| -> Option<(f64, u64, u64)> {
        // `19.4 % (20 of 103)`
        let mut w = text.split_whitespace();
        let share: f64 = w.next()?.parse().ok()?;
        w.next()?;
        let late: u64 = w.next()?.trim_start_matches('(').parse().ok()?;
        w.next()?;
        let of: u64 = w.next()?.trim_end_matches([')', ';']).parse().ok()?;
        Some((share, late, of))
    };
    let mut load = None;
    let mut out = Vec::new();
    for line in lines {
        if let Some(at) = line.find(LOAD) {
            let rest = &line[at + LOAD.len()..];
            if rest.contains("two CPUs") {
                load = rest.split_whitespace().next().and_then(|n| n.parse().ok());
            }
            continue;
        }
        let (Some(w), Some(c)) = (line.find(WINDOWS), line.find(CONTROL)) else {
            continue;
        };
        let (Some((_, late, windows)), Some((_, control_late, control_windows))) = (
            number(&line[w + WINDOWS.len()..]),
            number(&line[c + CONTROL.len()..]),
        ) else {
            continue;
        };
        let longest_us = line
            .split("longest ")
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        if let Some(load) = load.take() {
            out.push(Run {
                load,
                windows,
                late,
                control_windows,
                control_late,
                longest_us,
            });
        }
    }
    out
}

/// The exact numbers of the arrangements of two samples of `n1` and `n2` with the statistic U
/// equal to `u`, for u from 0 to n1 * n2 (U counts the pairs in which an element of the first
/// sample is above one of the second).
pub fn u_counts(n1: usize, n2: usize) -> Vec<f64> {
    // f[i][j] is the distribution of U for the samples of i and j: the largest element is of the
    // first sample (it is above all j of the second: U grows by j) or of the second (U stays).
    let mut f: Vec<Vec<Vec<f64>>> = vec![vec![Vec::new(); n2 + 1]; n1 + 1];
    for i in 0..=n1 {
        for j in 0..=n2 {
            let mut d = vec![0.0; i * j + 1];
            if i == 0 || j == 0 {
                d[0] = 1.0;
            } else {
                for (u, c) in f[i - 1][j].iter().enumerate() {
                    d[u + j] += c;
                }
                for (u, c) in f[i][j - 1].iter().enumerate() {
                    d[u] += c;
                }
            }
            f[i][j] = d;
        }
    }
    f[n1][n2].clone()
}

/// The critical value of U for the one-sided test at the level `alpha`: the largest `u` with
/// P(U <= u) <= alpha under the null, or None when no value qualifies.
pub fn u_critical(n1: usize, n2: usize, alpha: f64) -> Option<usize> {
    let counts = u_counts(n1, n2);
    let total: f64 = counts.iter().sum();
    let mut sum = 0.0;
    let mut best = None;
    for (u, c) in counts.iter().enumerate() {
        sum += c;
        if sum / total <= alpha + 1e-12 {
            best = Some(u);
        } else {
            break;
        }
    }
    best
}

/// U of the sample `after` against `before`: the pairs where a share after is above one before, a
/// tie counting half.
pub fn u_statistic(after: &[f64], before: &[f64]) -> f64 {
    let mut u = 0.0;
    for a in after {
        for b in before {
            if a > b {
                u += 1.0;
            } else if (a - b).abs() < 1e-9 {
                u += 0.5;
            }
        }
    }
    u
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    match s.len() {
        0 => 0.0,
        n if n % 2 == 1 => s[n / 2],
        n => (s[n / 2 - 1] + s[n / 2]) / 2.0,
    }
}

/// The verdict of the gate, with the text that says how it came out.
#[derive(Debug, PartialEq)]
pub struct Verdict {
    pub passes: bool,
    pub text: String,
}

/// The gate over the runs of both sides, every run in order.
pub fn judge(before_all: &[Run], after_all: &[Run]) -> Verdict {
    let mut text = String::new();
    let mut side = |name: &str, all: &[Run]| -> Vec<Run> {
        text += &format!("{name}: {} runs\n", all.len());
        for (i, r) in all.iter().enumerate() {
            text += &format!(
                "  run {:>2}: windows {:>5.1} % ({} of {}), control {:>4.1} % ({} of {}), load {:>5.2}, longest {} us{}{}\n",
                i + 1,
                r.share(),
                r.late,
                r.windows,
                r.control_share(),
                r.control_late,
                r.control_windows,
                r.load,
                r.longest_us,
                if r.valid() { "" } else { "  NOT VALID" },
                if r.longest_us > STALL_US {
                    "  (a stall of the host)"
                } else {
                    ""
                }
            );
        }
        all.iter().filter(|r| r.valid()).cloned().collect()
    };
    let before = side("before", before_all);
    let after = side("after", after_all);
    let (nb, na) = (before.len(), after.len());
    text += &format!("valid runs: {nb} before, {na} after (at least {MIN_RUNS} each)\n");
    let stalls = |v: &[Run]| v.iter().filter(|r| r.longest_us > STALL_US).count();
    text += &format!(
        "host stalls over {} ms inside the windows, in the valid runs: {} before, {} after (told, not judged)\n",
        STALL_US / 1000,
        stalls(&before),
        stalls(&after)
    );
    if nb < MIN_RUNS || na < MIN_RUNS {
        text += "the gate cannot judge: add runs\n";
        return Verdict {
            passes: false,
            text,
        };
    }
    let sb: Vec<f64> = before.iter().map(Run::share).collect();
    let sa: Vec<f64> = after.iter().map(Run::share).collect();
    let (mb, ma) = (median(&sb), median(&sa));
    let over = sa.iter().filter(|&&s| s > OVER_PERCENT).count();
    let allowed = na / MIN_RUNS;
    let u = u_statistic(&sa, &sb);
    let critical = u_critical(na, nb, 0.01);
    let checks = [
        (
            format!("median after {ma:.1} % is at most {OVER_PERCENT:.0} %"),
            ma <= OVER_PERCENT,
        ),
        (
            format!(
                "median after {ma:.1} % is at most a third of the median before {mb:.1} % ({:.2} %)",
                mb / 3.0
            ),
            ma <= mb / 3.0,
        ),
        (
            format!(
                "{over} runs after above {OVER_PERCENT:.0} %, at most {allowed} for {na} valid runs"
            ),
            over <= allowed,
        ),
        (
            format!(
                "U = {u} (pairs with a share after above a share before), critical value {} for {na} and {nb} at 0.01",
                critical.map_or("none".to_owned(), |c| c.to_string())
            ),
            critical.is_some_and(|c| u <= c as f64),
        ),
    ];
    let mut passes = true;
    for (what, ok) in &checks {
        text += &format!("  {}: {what}\n", if *ok { "holds" } else { "FAILS" });
        passes &= ok;
    }
    text += if passes {
        "the gate passes\n"
    } else {
        "the gate does not pass\n"
    };
    Verdict { passes, text }
}

/// `aligned-gate --before FILE... --after FILE...`.
pub fn command(args: &[String]) -> Result<(), String> {
    const USAGE: &str = "usage: cargo xtask switch-response aligned-gate --before FILE... --after FILE... (logs of `switch-response two N`)";
    let (mut before, mut after) = (Vec::new(), Vec::new());
    let mut into = None;
    for a in args {
        match a.as_str() {
            "--before" => into = Some(&mut before),
            "--after" => into = Some(&mut after),
            file => into
                .as_deref_mut()
                .ok_or_else(|| USAGE.to_owned())?
                .push(file.to_owned()),
        }
    }
    if before.is_empty() || after.is_empty() {
        return Err(USAGE.to_owned());
    }
    let read = |files: &[String]| -> Result<Vec<Run>, String> {
        let mut all = Vec::new();
        for f in files {
            let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            all.extend(runs(&lines));
        }
        Ok(all)
    };
    let verdict = judge(&read(&before)?, &read(&after)?);
    print!("{}", verdict.text);
    if verdict.passes {
        Ok(())
    } else {
        Err("the gate of the phase aligned does not pass".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A run with a share of `late` of 100 windows and a quiet control.
    fn run(late: u64) -> Run {
        Run {
            load: 9.0,
            windows: 100,
            late,
            control_windows: 100,
            control_late: 0,
            longest_us: 900,
        }
    }

    fn runs_of(shares: &[u64]) -> Vec<Run> {
        shares.iter().map(|&s| run(s)).collect()
    }

    #[test]
    fn the_exact_critical_values_are_the_table_ones() {
        // One-sided 0.01 (two-sided 0.02), the values of the tables of the test: 5 and 5: 1,
        // 6 and 6: 3, 7 and 7: 6, 8 and 8: 9, 9 and 9: 14, 10 and 10: 19.
        for (n, want) in [(5, 1), (6, 3), (7, 6), (8, 9), (9, 14), (10, 19)] {
            assert_eq!(u_critical(n, n, 0.01), Some(want), "{n} and {n}");
        }
        // Four and four have none at this level; 7 and 8 and 8 and 7 are the same test.
        assert_eq!(u_critical(4, 4, 0.01), None);
        assert_eq!(u_critical(7, 8, 0.01), u_critical(8, 7, 0.01));
    }

    #[test]
    fn the_distribution_of_u_is_complete_and_symmetric() {
        let c = u_counts(7, 7);
        assert_eq!(c.len(), 50);
        assert_eq!(c.iter().sum::<f64>(), 3432.0);
        for u in 0..=49 {
            assert_eq!(c[u], c[49 - u]);
        }
        // P(U <= 6) = 30 / 3432 = 0.0087 and P(U <= 7) = 45 / 3432 = 0.0131 for 7 and 7.
        let upto = |k: usize| c[..=k].iter().sum::<f64>() / 3432.0;
        assert!((upto(6) - 0.0087).abs() < 1e-4, "{}", upto(6));
        assert!((upto(7) - 0.0131).abs() < 1e-4, "{}", upto(7));
    }

    #[test]
    fn u_counts_the_pairs_with_a_tie_for_half() {
        assert_eq!(u_statistic(&[1.0, 2.0], &[3.0, 4.0]), 0.0);
        assert_eq!(u_statistic(&[5.0], &[3.0, 4.0, 5.0]), 2.5);
        assert_eq!(u_statistic(&[9.0, 9.0], &[1.0]), 2.0);
    }

    /// The runs of the report of step 8 (note 15.1): after 4.8, 12.8, 0.0, 2.9, 1.9, 1.0, 1.0 and
    /// before 43.6, 8.7, 11.5, 18.0, 15.4, 21.2, 12.1, as late periods of 1 000 windows.
    fn reported() -> (Vec<Run>, Vec<Run>) {
        let of = |v: &[f64]| -> Vec<Run> {
            v.iter()
                .map(|&s| Run {
                    windows: 1000,
                    late: (s * 10.0).round() as u64,
                    control_windows: 1000,
                    ..run(0)
                })
                .collect()
        };
        (
            of(&[43.6, 8.7, 11.5, 18.0, 15.4, 21.2, 12.1]),
            of(&[4.8, 12.8, 0.0, 2.9, 1.9, 1.0, 1.0]),
        )
    }

    #[test]
    fn the_runs_of_the_report_pass() {
        let (before, after) = reported();
        let v = judge(&before, &after);
        assert!(v.passes, "{}", v.text);
        assert!(v.text.contains("median after 1.9 %"), "{}", v.text);
        assert!(v.text.contains("1 runs after above 5 %, at most 1 for 7"));
        assert!(v.text.contains("U = 3 "), "{}", v.text);
        assert!(v.text.contains("critical value 6 for 7 and 7"));
    }

    #[test]
    fn two_runs_above_five_percent_of_seven_fail() {
        let (before, _) = reported();
        let after = runs_of(&[4, 12, 0, 3, 2, 1, 7]);
        let v = judge(&before, &after);
        assert!(!v.passes, "{}", v.text);
        assert!(
            v.text.contains("FAILS: 2 runs after above 5 %"),
            "{}",
            v.text
        );
    }

    #[test]
    fn a_median_above_five_percent_fails() {
        let (before, _) = reported();
        let after = runs_of(&[6, 7, 9, 6, 8, 1, 2]);
        let v = judge(&before, &after);
        assert!(!v.passes, "{}", v.text);
        assert!(v.text.contains("FAILS: median after 6.0 % is at most 5 %"));
    }

    #[test]
    fn a_u_of_seven_fails_though_the_medians_and_the_count_hold() {
        // Before low, after a little above: the median after (4 %) is under 5 % and over a third of
        // the median before (3 %), and one run only is above 5 %; U is 7 or more.
        let before = runs_of(&[1, 2, 3, 3, 4, 5, 6]);
        let after = runs_of(&[3, 4, 4, 4, 5, 5, 6]);
        let v = judge(&before, &after);
        assert!(!v.passes, "{}", v.text);
        assert!(v.text.contains("FAILS: U = "), "{}", v.text);
        // U of 7: one share after above seven of the shares before.
        let u7 = u_statistic(
            &[9.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0],
        );
        assert_eq!(u7, 7.0);
        assert!(u7 > u_critical(7, 7, 0.01).unwrap() as f64);
    }

    #[test]
    fn too_few_valid_runs_cannot_be_judged_and_the_invalid_ones_are_left_out() {
        let (before, after) = reported();
        // A load above 16 or a control above 1 % takes a run out; 6 valid are too few.
        let mut hot = after.clone();
        hot[0].load = 16.5;
        let v = judge(&before, &hot);
        assert!(!v.passes);
        assert!(v.text.contains("6 after"), "{}", v.text);
        assert!(v.text.contains("add runs"));
        let mut loud = after;
        loud[1].control_late = 11;
        assert!(!loud[1].valid());
        // A control of exactly 1 % is valid.
        loud[1].control_late = 10;
        assert!(loud[1].valid());
    }

    #[test]
    fn the_runs_come_from_the_log_in_order_with_their_load() {
        let lines: Vec<String> = [
            "switch-response: host load at the start of the run: 15.94 15.92 17.17 (two CPUs under MTTCG, no -icount)",
            "  the two CPUs: late periods the timer began at the windows of the barrier: 19.4 % (20 of 103); at the same points of the control phase: 0.0 % (0 of 95); longest 2540 us against 706 us; the rule of the note (above 5 % with the control at 1 % or less) says the step 8 goes",
            "switch-response: host load at the start of the run: 11.40 15.33 16.85 (two CPUs under MTTCG, no -icount)",
            "  the two CPUs: late periods the timer began at the windows of the barrier: 20.5 % (23 of 112); at the same points of the control phase: 1.1 % (1 of 95); longest 33988 us against 648 us; the rule",
            "noise",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let r = runs(&lines);
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].load, r[0].late, r[0].windows), (15.94, 20, 103));
        assert_eq!((r[0].control_late, r[0].control_windows), (0, 95));
        assert_eq!(r[0].longest_us, 2540);
        assert_eq!((r[1].load, r[1].longest_us), (11.40, 33_988));
        assert!(r[0].valid());
        assert!(!r[1].valid(), "a control of 1.05 % is over 1 %");
    }
}
