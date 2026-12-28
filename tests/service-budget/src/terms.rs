// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The arithmetic of the starvation gate, in microseconds, with no dependency: `cargo xtask
//! service-budget` includes this file (`#[path]`) to judge the lines of the probe and to test
//! the numbers on the host, and the probe takes its constants from it.
//!
//! A window is ten cycles of the victim, from the start of the first to the end of the tenth,
//! sleeps included. `R` is the time the victim ran in it, `W` the time it was awake and `l` the
//! length of the window by the clock. The victim lost `L = W - R`.
//!
//! Four budgets are above the victim on its CPU (`BUDGETS`: `ramfs`, `pipe`, `tty` and the stub
//! of the console driver), and init with no budget. For each budget `j` the victim reads `ran`
//! and `overruns` just before each awake span and just after it, and init's own run time the
//! same way (`ran_w`, `k_w`, `init_w`, sums over the awake spans of the window); over the whole
//! window it has `ran_l` and `k_l`. The gate is three checks (`Account::breaches`):
//!
//! ```text
//! ran_l_j <= S_j(l)                 S = n C + min(C, l - n T) + OVERRUN_US   n = l / T
//! -(E_w + 20) <= left <= B_K        left = L - sum ran_w - init_w - E_w - 20
//!                                   E_w = sum over the active budgets of 2 e_j (k_w_j + 1)
//! init_w <= INIT_CAP_US
//! ```
//!
//! A budget is active when it ran or overran in the window. The loose bound of the loss,
//! `sum [S_j(l) + 2 e_j (k_l_j + 1)] + 20 + INIT_CAP_US`, follows from the checks and is only
//! printed.

// The probe prints the terms and the gate reads them: each uses only part of this file.
#![allow(dead_code)]

/// The loss of a window, `W - R`.
pub const fn loss_us(r: u64, w: u64) -> u64 {
    w.saturating_sub(r)
}

/// The part of the window a budget of `c` of each `t` may take at its own level: `n c +
/// min(c, l - n t)` and one overrun `b` at the edge.
pub const fn service_us(c: u64, t: u64, b: u64, l: u64) -> u64 {
    let n = l / t;
    let rest = l - n * t;
    n * c + if rest < c { rest } else { c } + b
}

/// The timer events of the chunks of the budget in the window: the exhaustion and the
/// replenishment of each of `k + 1` chunks, `e` each of the two, `k` the overruns counted.
pub const fn events_us(e: u64, k: u64) -> u64 {
    2 * e * (k + 1)
}

/// The kernel's entries into the victim's own run that are no work of the victim (two of 10
/// microseconds).
pub const ENTRIES_US: u64 = 20;

/// The budgets above the victim on its CPU, in the order of the probe's lines: C and T in
/// microseconds.
pub const BUDGETS: [(&str, u64, u64); 4] = [
    ("ramfs", 250, 5_000),
    ("pipe", 75, 5_000),
    ("tty", 75, 5_000),
    ("uart", 150, 10_000),
];
/// The longest stretch of the kernel (`budget-hog`).
pub const B_K_US: u64 = 150;
/// The longest step of a service, microseconds: the bound of a notice or a request of the
/// services (`xtask` holds each step under 18 369 ticks, 294 us at 62.5 MHz).
pub const STEP_LIMIT_US: u64 = 294;
/// What one overrun of a budget is: the kernel charges a loan at the end of the request, so a
/// budget runs over by at most one step of its service before the next replenishment repays it.
pub const OVERRUN_US: u64 = B_K_US + STEP_LIMIT_US;
/// What init (level 63, no budget) takes from one window for one service: the answer to its
/// heartbeat (43 us: in the time stamps of the kernel, `STAMP_RUN` records of a window with a
/// heartbeat of the RAM service, init ran 2 688 ticks) and up to two notifications of the
/// overruns of its budget (13 us each: 824 and 766 ticks), 69 us in all.
pub const INIT_PER_SERVICE_US: u64 = 70;
/// What init may run in the victim's awake spans of one window: each service of the image that
/// beats or sends overrun notices (the four of `BUDGETS`) once, their beats of one period
/// falling together.
pub const INIT_CAP_US: u64 = INIT_PER_SERVICE_US * BUDGETS.len() as u64;

/// What the probe read of one window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub loss: u64,
    pub l: u64,
    pub ran_w: [u64; 4],
    pub k_w: [u64; 4],
    pub ran_l: [u64; 4],
    pub k_l: [u64; 4],
    pub init_w: u64,
}

impl Account {
    fn active(&self, j: usize) -> bool {
        self.ran_l[j] != 0 || self.k_l[j] != 0
    }

    /// The timer events of the active budgets over the awake spans, `e[j]` the cost of one
    /// event of budget `j`.
    pub fn events_w(&self, e: [u64; 4]) -> u64 {
        (0..4)
            .filter(|&j| self.active(j))
            .map(|j| events_us(e[j], self.k_w[j]))
            .sum()
    }

    /// What is left of the loss when every counted term is taken off.
    pub fn left(&self, e: [u64; 4]) -> i64 {
        self.loss as i64
            - (self.ran_w.iter().sum::<u64>() + self.init_w + self.events_w(e) + ENTRIES_US) as i64
    }

    /// The lowest `left` the account allows: `2 e (k + 1)` is an upper estimate of the events,
    /// and the entries are in no counter.
    pub fn floor(&self, e: [u64; 4]) -> i64 {
        -((self.events_w(e) + ENTRIES_US) as i64)
    }

    /// The most budget `j` may take of the window.
    pub fn share_of(&self, j: usize) -> u64 {
        let (_, c, t) = BUDGETS[j];
        service_us(c, t, OVERRUN_US, self.l)
    }

    /// The loose bound of the loss, which the three checks imply.
    pub fn loose_bound(&self, e: [u64; 4]) -> u64 {
        (0..4)
            .map(|j| self.share_of(j) + events_us(e[j], self.k_l[j]))
            .sum::<u64>()
            + ENTRIES_US
            + INIT_CAP_US
    }

    /// The checks the window breaks, in words.
    #[cfg(not(target_os = "none"))]
    pub fn breaches(&self, e: [u64; 4]) -> Vec<String> {
        let mut broken = Vec::new();
        for (j, (name, ..)) in BUDGETS.iter().enumerate() {
            if self.ran_l[j] > self.share_of(j) {
                broken.push(format!(
                    "the budget of {name} ran {} us of the window of {} us, over its {} us",
                    self.ran_l[j],
                    self.l,
                    self.share_of(j)
                ));
            }
        }
        let left = self.left(e);
        if left > B_K_US as i64 {
            broken.push(format!(
                "{left} us of the loss is explained by no counter, over {B_K_US} us"
            ));
        }
        if left < self.floor(e) {
            broken.push(format!(
                "the remainder {left} us is under the floor {} us: the accounting is broken",
                self.floor(e)
            ));
        }
        if self.init_w > INIT_CAP_US {
            broken.push(format!(
                "init ran {} us of the window, over {INIT_CAP_US} us",
                self.init_w
            ));
        }
        broken
    }
}

/// The share, per mille, the victim keeps at least when it loses no more than `bound` in a
/// window in which it ran `r`: `1000 R / (R + bound)`.
pub fn share_bound_permille(r: u64, bound: u64) -> u64 {
    (1000 * r).checked_div(r + bound).unwrap_or(1000)
}

/// The sum over the cycles of a window of what a counter grew by between the two samples of the
/// cycle (just before its awake span and just after it): `pairs` are `(start, end)` of each
/// cycle. The sleeps of the victim between the cycles are not in it.
pub fn awake_sum(pairs: impl IntoIterator<Item = (u64, u64)>) -> u64 {
    pairs
        .into_iter()
        .map(|(start, end)| end.saturating_sub(start))
        .sum()
}

/// The terms of the control phase's worst window, where the victim runs against a spinner under
/// a budget of `c` and no service: what the budget and its events (`e` from the median window of
/// the same phase, two events a period) explain is `n c + min(c, l - n t) + 2 e n + 20`; the
/// loss over that is left.
pub const fn control_left_us(loss: u64, c: u64, t: u64, l: u64, e: u64) -> i64 {
    let n = l / t;
    loss as i64 - service_us(c, t, 0, l) as i64 - 2 * (e * n) as i64 - ENTRIES_US as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    const E: [u64; 4] = [30; 4];
    const L: u64 = 11_000;

    /// A window of 11 ms whose loss the counters explain: the budget of the pipe ran 75 us in
    /// the awake spans with one overrun, and init 40 us.
    fn good() -> Account {
        Account {
            loss: 75 + 40 + 120 + 20 + 100,
            l: L,
            ran_w: [0, 75, 0, 0],
            k_w: [0, 1, 0, 0],
            ran_l: [0, 150, 0, 0],
            k_l: [0, 2, 0, 0],
            init_w: 40,
        }
    }

    #[test]
    fn a_window_the_counters_explain_breaks_nothing() {
        assert_eq!(good().left(E), 100);
        assert!(good().breaches(E).is_empty());
    }

    #[test]
    fn each_side_of_each_check_is_caught() {
        let has = |a: Account, word: &str| {
            let broken = a.breaches(E);
            assert!(
                broken.iter().any(|b| b.contains(word)),
                "{word}: {broken:?}"
            );
        };
        let good = good();
        // Check 1: the budget of the pipe over its share of 11 ms (2 * 75 + 75 + 444), and at it.
        let share = good.share_of(1);
        assert_eq!(share, 3 * 75 + OVERRUN_US);
        let mut a = good;
        a.ran_l[1] = share;
        assert!(a.breaches(E).is_empty());
        a.ran_l[1] += 1;
        has(a, "budget of pipe");
        // Check 2: a remainder over B_K, and at it.
        let mut a = good;
        a.loss += 50;
        assert_eq!(a.left(E), 150);
        assert!(a.breaches(E).is_empty());
        a.loss += 1;
        has(a, "no counter");
        // The floor, and under it.
        let mut a = good;
        a.loss = (a.loss as i64 - 100 - (a.events_w(E) + ENTRIES_US) as i64) as u64;
        assert_eq!(a.left(E), a.floor(E));
        assert!(a.breaches(E).is_empty());
        a.loss -= 1;
        has(a, "floor");
        // Check 3: init over its cap, and at it.
        let mut a = good;
        a.init_w = INIT_CAP_US;
        a.loss += INIT_CAP_US - 40;
        assert!(a.breaches(E).is_empty());
        a.init_w += 1;
        a.loss += 1;
        has(a, "init ran");
    }

    #[test]
    fn an_idle_budget_adds_no_events() {
        let mut a = good();
        assert_eq!(a.events_w(E), events_us(30, 1));
        a.ran_l[3] = 10;
        assert_eq!(a.events_w(E), events_us(30, 1) + events_us(30, 0));
    }

    /// The pipe window of ci run 44468779564: loss 650 us, the driver ran 32 us while the victim
    /// was awake and the pipe service none. 538 us were explained by neither, and with the
    /// other counters at zero the window fails.
    #[test]
    fn the_unexplained_loss_of_run_44468779564_is_caught() {
        let a = Account {
            loss: 650,
            l: 11_054,
            ran_w: [0, 0, 0, 32],
            k_w: [0; 4],
            ran_l: [0, 75, 0, 32],
            k_l: [0, 1, 0, 0],
            init_w: 0,
        };
        assert_eq!(a.left(E), 650 - 32 - 120 - 20);
        assert_eq!(a.breaches(E).len(), 1);
    }

    #[test]
    fn the_loose_bound_counts_every_budget() {
        let a = good();
        let shares: u64 = (0..4).map(|j| a.share_of(j)).sum();
        assert_eq!(
            a.loose_bound(E),
            shares + 3 * events_us(30, 0) + events_us(30, 2) + ENTRIES_US + INIT_CAP_US
        );
    }

    #[test]
    fn the_third_c_is_in_a_window_longer_than_two_periods() {
        assert_eq!(service_us(250, 5_000, 0, 10_830), 750);
        assert_eq!(service_us(75, 5_000, 0, 10_210), 225);
        assert_eq!(service_us(250, 5_000, 0, 10_100), 750 - 150);
        assert_eq!(service_us(250, 5_000, 0, 10_000), 500);
    }

    #[test]
    fn the_awake_spans_leave_out_the_sleeps() {
        let pairs = [(100, 110), (150, 160), (200, 210)];
        assert_eq!(awake_sum(pairs), 30);
        assert_eq!(awake_sum([(5, 3), (3, 9)]), 6);
        assert_eq!(awake_sum([]), 0);
    }

    #[test]
    fn the_control_window_is_judged_by_its_own_terms() {
        assert_eq!(
            control_left_us(620, 250, 5_000, 10_000, 30),
            620 - 500 - 120 - 20
        );
        assert_eq!(control_left_us(1010, 250, 5_000, 10_000, 30), 1010 - 640);
    }
}
