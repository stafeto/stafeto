// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The phase `aligned` of `cargo xtask switch-response` in the mode `one` (issue 752, the worst
//! coincidence of the budgets). The services above the switch (the console driver, the terminal,
//! the RAM file service, the pipe service, the data file service) each get from clients of level
//! 30 so much work queued that their budgets are spent; after 10 ms or more of silence the clients
//! are let go by one barrier a few microseconds before a deadline of the switch's sweep timer
//! (the measurement build sets that timer on a grid of 100 ms of the clock, `netd::response`), and
//! this repeats 100 times. The phase reports the longest response and the late periods of the
//! switch in it; there is no gate.
//!
//! The result says something only if the coincidence was built. Two things show it: the program's
//! own lines (each repetition: the barrier opened this long before the deadline) and the journal
//! of init, which says for each budget the kernel's count of its overruns
//! (`init: NAME budget serve: ... kernel counts N`): the count of each service must have grown by
//! at least the repetitions in the phase, since a service that spends its budget once in each
//! repetition overruns once in each. A service that has no line in the journal is named, and the
//! phase fails when a service of the list below grew by less.

use crate::switch_response::Report;

/// The repetitions, the grid of the deadlines in milliseconds, the lead of the barrier before the
/// deadline in microseconds, and the threads of each of the four kinds of work (a process has 64 threads at most, so the 24 threads for each service of `service-budget` do not fit one program).
pub const REPS: u32 = 100;
pub const GRID_MS: u32 = 100;
pub const LEAD_US: u32 = 20;
pub const PER_KIND: u32 = 15;
/// The CPUs of the clients in the mode `two`: CPU 1 (a mask).
pub const CLIENT_CPUS: u32 = 0b10;
/// The decision of note 13.1: the step 8 goes when more than this share of the periods begun at the
/// windows are late, and the control phase has no more than the other.
pub const WINDOW_LATE_SHARE: f64 = 0.05;
pub const CONTROL_LATE_SHARE: f64 = 0.01;

/// A number from the environment (`STAFETO_SWR_ALIGNED_REPS`, `_PER_KIND`), for a look at the
/// phase with fewer repetitions or threads.
pub fn knob(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(default)
}

/// The budgets (records and their budget names in the journal of init) that the repetitions must
/// spend: the services above the switch that the image has. The data file service has a loop but
/// no disk under QEMU's try-out image: its requests are answered with errors and cost it little,
/// so it is told in the table and does not decide.
pub const SPENT: [&str; 3] = ["ramfs", "pipe", "tty"];
pub const TOLD: [&str; 2] = ["uart", "datafs"];

/// A repetition as the program says it: the deadline (nanoseconds of the clock), how long before
/// it the barrier was released, how long the opening took and when the last call of the
/// repetition returned (microseconds after the release).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rep {
    pub deadline_ns: u64,
    pub release_before_us: i64,
    pub opened_after_us: u64,
    pub done_after_us: u64,
}

/// The repetitions in the lines of the console.
pub fn reps(lines: &[String]) -> Vec<Rep> {
    const KEY: &str = "switch-probe: aligned rep ";
    lines
        .iter()
        .filter_map(|line| {
            let rest = &line[line.find(KEY)? + KEY.len()..];
            let mut w = rest.split_whitespace();
            w.next()?.parse::<u32>().ok()?;
            let mut get = |label: &str| -> Option<i64> {
                (w.next()? == label).then_some(())?;
                w.next()?.parse().ok()
            };
            Some(Rep {
                deadline_ns: get("deadline_ns")? as u64,
                release_before_us: get("release_before_us")?,
                opened_after_us: get("opened_after_us")? as u64,
                done_after_us: get("done_after_us")? as u64,
            })
        })
        .collect()
}

/// The kernel's count of the overruns of the budget of `service` in the last line of the journal
/// in `lines` that names it: `init: NAME budget serve: at least A overruns, at least B in all,
/// kernel counts C`.
pub fn kernel_count(lines: &[String], service: &str) -> Option<u64> {
    let key = format!("init: {service} budget ");
    lines.iter().rev().find_map(|line| {
        let rest = &line[line.find(&key)? + key.len()..];
        rest.split("kernel counts ")
            .nth(1)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

/// What a service's budget did in the phase: the count before (the last line before it, 0 when the
/// journal had none) and after (the last line after it), None for a service with no line after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Overruns {
    pub service: &'static str,
    pub before: u64,
    pub after: Option<u64>,
}

impl Overruns {
    pub fn grew(&self) -> Option<u64> {
        self.after.map(|a| a.saturating_sub(self.before))
    }
}

/// The overruns of the services in the lines `all`, the phase beginning at `from` and the journal
/// read to its end.
pub fn overruns(all: &[String], from: usize) -> Vec<Overruns> {
    SPENT
        .iter()
        .chain(TOLD.iter())
        .map(|&service| Overruns {
            service,
            before: kernel_count(&all[..from.min(all.len())], service).unwrap_or(0),
            after: kernel_count(&all[from.min(all.len())..], service),
        })
        .collect()
}

/// What shows that the coincidence was not built: the periods the timer began on the grid fewer
/// than the repetitions, and the services of `SPENT` whose budget grew by less than `reps` in the
/// phase.
pub fn unbuilt(o: &[Overruns], grid: u64, reps: u32) -> Vec<String> {
    let mut wrong = Vec::new();
    if grid < u64::from(reps) {
        wrong.push(format!(
            "the switch's timer began {grid} periods on the grid for {reps} repetitions"
        ));
    }
    wrong.extend(unspent(o, reps));
    wrong
}

fn unspent(o: &[Overruns], reps: u32) -> Vec<String> {
    o.iter()
        .filter(|o| SPENT.contains(&o.service))
        .filter_map(|o| match o.grew() {
            Some(g) if g >= u64::from(reps) => None,
            Some(g) => Some(format!("{}: {g} overruns in {reps} repetitions", o.service)),
            None => Some(format!("{}: no line in the journal", o.service)),
        })
        .collect()
}

/// The phase: the switch's report of it, what the program said of each repetition, and the
/// overruns of the services.
#[derive(Clone, Debug)]
pub struct AlignedRun {
    pub report: Report,
    pub reps: Vec<Rep>,
    pub overruns: Vec<Overruns>,
    /// The mode `two`: the clients on CPU 1, the services and the switch on CPU 0.
    pub two_cpus: bool,
}

fn median(mut v: Vec<i64>) -> i64 {
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or(0)
}

/// The text of the phase: the response of the switch, the evidence that the coincidence was built.
pub fn text(a: &AlignedRun) -> String {
    let r = &a.report;
    let timer = &r.kinds[0];
    let mut out = String::from(
        "  the phase aligned (the worst coincidence of the budgets, built on purpose):\n",
    );
    out += &format!(
        "    the switch: {} periods begun by the timer (longest {} us, {} late), {} by events (longest {} us, {} late); the longest of both {} us, late {}, the budget of the switch ran out {} times\n",
        timer.periods,
        timer.max_us,
        timer.late,
        r.kinds[1].periods,
        r.kinds[1].max_us,
        r.kinds[1].late,
        r.max_us(),
        r.late(),
        r.spent()
    );
    out += &format!(
        "    the periods the timer began on the grid of the deadlines: {} (the barrier opened before {} of them), the longest {} us, {} of the timer's periods longer than 1 ms\n",
        timer.grid,
        a.reps.len(),
        timer.grid_max_us,
        timer.late
    );
    if !a.reps.is_empty() {
        let opened: Vec<i64> = a.reps.iter().map(|r| r.opened_after_us as i64).collect();
        let done: Vec<i64> = a.reps.iter().map(|r| r.done_after_us as i64).collect();
        // The first call of a thread comes when the barrier has opened: the lead of the release
        // less the time the opening took. The first repetition has no earlier opening to correct
        // by and is left out.
        let lead: Vec<i64> = a
            .reps
            .iter()
            .skip(1)
            .map(|r| r.release_before_us - r.opened_after_us as i64)
            .collect();
        out += &format!(
            "    the program: {} repetitions; the barrier opened (the first calls of the threads) {} us before the deadline (median of the repetitions after the first; least {}, most {}), the opening took {} us, and the calls of a repetition returned {} us after the release (median, most {})\n",
            a.reps.len(),
            median(lead.clone()),
            lead.iter().min().unwrap_or(&0),
            lead.iter().max().unwrap_or(&0),
            median(opened),
            median(done.clone()),
            done.iter().max().unwrap_or(&0)
        );
    }
    out +=
        "    the kernel's count of overruns of each budget in the phase (the journal of init):\n";
    for o in &a.overruns {
        out += &format!(
            "      {:<8} before {:>7}, after {:>7}, grew {}\n",
            o.service,
            o.before,
            o.after.map_or("none".to_owned(), |a| a.to_string()),
            o.grew().map_or("no line".to_owned(), |g| g.to_string())
        );
    }
    out
}

/// The share of the periods begun at the points of the windows that were late, as a fraction.
fn window_share(r: &Report) -> Option<f64> {
    let k = &r.kinds[0];
    (k.window > 0).then(|| k.window_late as f64 / k.window as f64)
}

/// The rule of note 13.1 for the mode `two`: the step 8 goes only when more than 5 % of the periods
/// the timer began at the windows of the barrier are late and the control phase of the same run
/// has no more than 1 % at the same points.
pub fn verdict(a: &AlignedRun, control: &Report) -> String {
    let (win, ctl) = (window_share(&a.report), window_share(control));
    let show = |s: Option<f64>, r: &Report| match s {
        Some(s) => format!(
            "{:.1} % ({} of {})",
            s * 100.0,
            r.kinds[0].window_late,
            r.kinds[0].window
        ),
        None => "no period".to_owned(),
    };
    let goes = matches!((win, ctl), (Some(w), Some(c)) if w > WINDOW_LATE_SHARE && c <= CONTROL_LATE_SHARE);
    format!(
        "  the two CPUs: late periods the timer began at the windows of the barrier: {}; at the same points of the control phase: {}; longest {} us against {} us; the rule of the note (above {:.0} % with the control at {:.0} % or less) says the step 8 {}\n",
        show(win, &a.report),
        show(ctl, control),
        a.report.kinds[0].window_max_us,
        control.kinds[0].window_max_us,
        WINDOW_LATE_SHARE * 100.0,
        CONTROL_LATE_SHARE * 100.0,
        if goes { "goes" } else { "does not go" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_repetition_is_what_the_program_says() {
        let l = lines(&[
            "noise",
            "switch-probe: aligned rep 3 deadline_ns 300000000 release_before_us 41 opened_after_us 22 done_after_us 9000",
            "Lxxxswitch-probe: aligned rep 4 deadline_ns 400000000 release_before_us -5 opened_after_us 30 done_after_us 8000",
            "switch-probe: aligned rep x deadline_ns 1",
            "switch-probe: aligned done reps 2 threads 96",
        ]);
        let r = reps(&l);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].deadline_ns, 300_000_000);
        assert_eq!(r[0].release_before_us, 41);
        assert_eq!(r[1].release_before_us, -5);
        assert_eq!(r[1].done_after_us, 8000);
    }

    #[test]
    fn the_count_is_the_kernels_in_the_last_line_that_names_the_service() {
        let l = lines(&[
            "init: ramfs budget serve: at least 3 overruns, at least 3 in all, kernel counts 3",
            "init: pipe budget serve: at least 1 overruns, at least 1 in all, kernel counts 1",
            "init: ramfs budget serve: at least 120 overruns, at least 123 in all, kernel counts 130",
        ]);
        assert_eq!(kernel_count(&l, "ramfs"), Some(130));
        assert_eq!(kernel_count(&l, "pipe"), Some(1));
        assert_eq!(kernel_count(&l, "tty"), None);
        // A line of another record that has the name in it is none of this one's.
        assert_eq!(kernel_count(&l, "ram"), None);
    }

    #[test]
    fn the_phase_must_have_spent_each_budget_once_in_each_repetition() {
        let mut all = lines(&[
            "init: ramfs budget serve: at least 3 overruns, at least 3 in all, kernel counts 3",
            "init: pipe budget serve: at least 3 overruns, at least 3 in all, kernel counts 3",
            "init: tty budget serve: at least 3 overruns, at least 3 in all, kernel counts 3",
        ]);
        let from = all.len();
        all.extend(lines(&[
            "init: ramfs budget serve: at least 100 overruns, at least 103 in all, kernel counts 103",
            "init: pipe budget serve: at least 100 overruns, at least 103 in all, kernel counts 103",
            "init: tty budget serve: at least 40 overruns, at least 43 in all, kernel counts 43",
        ]));
        let o = overruns(&all, from);
        assert_eq!(o[0].grew(), Some(100));
        assert_eq!(o[2].grew(), Some(40));
        let wrong = unbuilt(&o, 100, 100);
        assert_eq!(wrong.len(), 1, "{wrong:?}");
        assert!(wrong[0].starts_with("tty"), "{wrong:?}");
        // A service with no line at all after the start is told, and the services that only
        // inform are not asked.
        let none = overruns(&all[..from], from);
        assert_eq!(unbuilt(&none, 100, 100).len(), 3);
        // A timer that began fewer periods on the grid than there were repetitions is told too.
        assert_eq!(unbuilt(&none, 99, 100).len(), 4);
        assert!(
            none.iter()
                .any(|o| o.service == "uart" && o.grew().is_none())
        );
    }

    fn report_with(window: u64, late: u64) -> Report {
        let mut r = Report::default();
        r.kinds[0].window = window;
        r.kinds[0].window_late = late;
        r
    }

    #[test]
    fn the_step_goes_only_above_five_percent_late_in_the_windows_with_the_control_at_one_or_less() {
        let aligned = |late| AlignedRun {
            report: report_with(100, late),
            reps: Vec::new(),
            overruns: Vec::new(),
            two_cpus: true,
        };
        let control = report_with(100, 1);
        assert!(verdict(&aligned(6), &control).contains("the step 8 goes"));
        assert!(verdict(&aligned(5), &control).contains("does not go"));
        // A control with more than 1 % takes the verdict away, and so does an empty phase.
        assert!(verdict(&aligned(30), &report_with(100, 2)).contains("does not go"));
        assert!(verdict(&aligned(30), &report_with(0, 0)).contains("does not go"));
    }
}
