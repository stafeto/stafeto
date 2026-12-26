// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The time budget of a thread (spec 8): a sporadic server with the budget
//! `c` for each period `t` that drops its thread to the level `low` when
//! the budget is gone and gives it back when a replenishment arrives. The
//! rules are those of the corrected sporadic server of Stanovich, Baker,
//! Wang and Gonzalez Harbour, "Defects of the POSIX Sporadic Server and How
//! to Correct Them" (RTAS 2010, section 6.5, figures 6.3 to 6.5 of the
//! thesis), with the replenishments kept in a queue of at most
//! `MAX_REPLENISHMENTS` entries:
//!
//! - The queue holds replenishments (time, amount) in the order of their
//!   times, and the amounts add up to `c`. The server has capacity while the
//!   head's time is not after `now`: the head's amount less the usage, the
//!   time its thread ran at its own level since the head's time.
//! - `unblock` (the thread became ready, the activation of the server): with
//!   capacity, the head's time moves to `now`, and the replenishments that
//!   are available meanwhile merge into it; without, the head's time is the
//!   time of the replenishment event.
//! - `stop` (the thread left the CPU): its stint counts as usage; with the
//!   capacity gone, the heads that the usage used up go `t` later, as new
//!   replenishments at the tail; what is left of the usage is an overrun,
//!   which is charged against the next head by moving its time later (the
//!   correction of the budget amplification); two heads whose chunks touch
//!   merge (the correction of the premature replenishment); with no
//!   capacity left the thread is in the background, and the replenishment
//!   event is the head's time, whether the thread waits or is ready. When
//!   the thread blocks, `split` makes what it
//!   used a replenishment of its own at its activation time plus `t`; with
//!   `MAX_REPLENISHMENTS` entries already, what was used merges into the last
//!   entry at the later time and the remnant stays available now: a
//!   replenishment moves later, so the bound below still holds).
//!   With one entry only, the whole chunk goes `t` later.
//!   A budget that leaves its thread ends the activation too: the stint that
//!   runs is closed as at a block, and a ready thread's usage is set aside
//!   the same way (`set_aside`).
//! - `replenish` (the event): the thread returns to its own level.
//!
//! One rule departs from the paper (and TR-091026, figure 3, lines 18 and
//! 19), where a server that blocks with no capacity gets its event at the
//! next `unblock`. There the level of a waiting server matters to nobody.
//! Here the thread that serves a request inherits the level of its waiting
//! client (spec 6.6), so a client left at `low` holds its server there with
//! no bound. A budget in the background therefore always has its event
//! armed. The event gives a waiting thread its level and no time: it does
//! not run, and `unblock` dates the activation as before, so what a thread
//! runs at its own level is the same under both rules.
//!
//! The debt of a waiting thread (`owe`) only adds to its usage, and
//! `unblock` settles it: a settlement during the wait would have no event
//! armed for it, and in the background the next debt would count nowhere.
//!
//! What the rules guarantee is the equivalence with a periodic task of the
//! budget `c` and the period `t`, released at the activation times. In a
//! window of `l` ticks the thread runs at its own level at most
//! `n * c + min(c, l + j - n * t)` ticks, with `n = (l + j) / t` rounded
//! down, plus one overrun at the edge of the window. `j` is how long a chunk
//! lags behind its activation while the thread is ready with capacity and a
//! level above it runs (at most `r - c` by the response analysis; the
//! thread's own blocking is not in `j`). The statement "at most `c` in any
//! window of `t`" holds only where `j` is small, that is, when nothing runs
//! above the thread: a higher level that holds the CPU over the activation
//! lets the thread run its chunk and the next one back to back, and a thread that stays ready through the return of a chunk lags as well (`replenish` keeps the head's time in the past). The levels
//! below all the budgets of a CPU need no `j`: in any window of `l` ticks they
//! get at least `l` less the sum over the servers of `ceil(l / t) * c` (and
//! the work above that has no budget), by the argument of the busy period,
//! and less the loans: a client with a budget that sends a request in the
//! window adds up to one request of its server's work, `S_srv`, to what
//! the levels above `low` take in `l` (`take_loan`, `owe`).
//!
//! The time the thread runs in the background is not charged to it: it costs
//! the levels at `low` and below, which the budget does not promise anything.
//! The time it runs there for a client above `low` is lent: the reply (or the
//! next receive) gives it to the client's own server (`take_loan`, `owe`), so
//! that a client with a budget pays for the work it asked for, at the rate
//! of its budget, `c` for each `t`, up to DEBT_PERIODS_MAX periods for one
//! wait, where the server has a budget. A longer debt costs that many periods,
//! so a client whose requests take more than about DEBT_PERIODS_MAX `c` of a
//! server's work can take more than `c / t`. A window holds one request on
//! top, and the client works at `low` for about `S_srv / c` periods after a
//! long one.
//! A client that is itself a server on loan passes it on along the chain of
//! requests. A server with no budget runs at its own level, and the kernel's
//! `settle_loan` returns at once for it, so no budget pays its work; the
//! requests of a client are limited by the client's own budget, so that work
//! in one period is at most `c / C_send` times `S_srv`, with `C_send` the
//! cost of one send and `S_srv` the work of the server for one request.
//! Every loop is bounded by `MAX_REPLENISHMENTS`. The scheduler
//! (kcore::sched) applies the levels; the kernel keeps the event in the
//! heaps of the timers.

/// The most pending replenishments: `_POSIX_SS_REPL_MAX`.
pub const MAX_REPLENISHMENTS: usize = 4;
const _: () = ::core::assert!(MAX_REPLENISHMENTS as u64 == abi::SS_REPL_MAX);

/// A chunk of budget that comes back at `time` ticks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Replenishment {
    pub time: u64,
    pub amount: u64,
}

/// The least budget and period and the longest period the kernel accepts, in
/// nanoseconds: budget_create checks them (spec 11).
pub use abi::{MAX_PERIOD_NS, MIN_BUDGET_NS, MIN_PERIOD_NS};

/// The periods one settlement of a debt costs at most (`unblock`). A step of a
/// service is held to 20,410 ticks, 326 us, which is 13 of the smallest budget
/// a service has (25 us), so the debt of a step is paid in full.
pub const DEBT_PERIODS_MAX: u64 = 32;

/// The units of work a section that ends or wakes threads counts more for a
/// thread whose budget holds an event (`Server::holds_event`), on top
/// of the unit of the budget. Measured under -icount for the end of a thread in
/// the stage Threads of a teardown (#1321), about 2 170 instructions in all:
/// 370 for the thread and a budget with no event, 680 for the removal of the
/// event from a heap of 13 levels, 1 120 for the walk of the 63 levels that
/// finds the nearest deadline again (`Levels::renew`). The walk reads the kept
/// tops since #1302 and takes 11 instructions a level, about 700 in all; the
/// weight stays as measured before, on the safe side.
pub const EVENT_UNITS: usize = 7;

/// The sporadic server of one thread, in counter ticks.
pub struct Server {
    c: u64,
    t: u64,
    q: [Replenishment; MAX_REPLENISHMENTS],
    /// Ticks the thread ran at its own level since the head's time.
    usage: u64,
    /// The counter at which the running thread's time began to count, and
    /// at which its budget ends if it keeps running (`run`).
    fg_since: u64,
    exhaust_at: u64,
    /// The time of the replenishment event the server wants, and the one the
    /// kernel holds an entry at (0 for none: a time that is a future never
    /// is 0). The entry may stand before the wanted time, or when none is
    /// wanted: taking it out of the heap costs a walk of its levels, so it
    /// stays until it fires, which is soon (`event_change`).
    event: u64,
    armed: u64,
    /// The sum of the ticks that were charged, and the budgets that ran out.
    ran: u64,
    /// The ticks the thread ran in the background for a client that stands
    /// above `low` and has not yet been given to that client (`take_loan`).
    lent: u64,
    overruns: u32,
    /// The overruns that the notification place has been told of
    /// (`take_notice`).
    told: u32,
    low: u8,
    /// The most replenishments pending at once, 1 to `MAX_REPLENISHMENTS`
    /// (`_POSIX_SS_REPL_MAX` of the thread that has it).
    max: u8,
    background: bool,
    /// The budget has a notification place: an overrun wants an event at
    /// once, for the kernel to post it under OBJ (`check`).
    watched: bool,
    len: u8,
}

/// The effect of an operation on the queue, for tests and the kernel's
/// report: the replenishment event the server wants now.
pub type Event = Option<u64>;

impl Server {
    /// A server with the budget `c` for each period `t` ticks, whose thread
    /// drops to `low` when the budget is gone; full at `now`. The caller
    /// checked 0 < c <= t (budget_create).
    pub const fn new(c: u64, t: u64, low: u8, now: u64) -> Server {
        let mut q = [Replenishment { time: 0, amount: 0 }; MAX_REPLENISHMENTS];
        q[0] = Replenishment {
            time: now,
            amount: c,
        };
        Server {
            c,
            t,
            q,
            usage: 0,
            fg_since: 0,
            exhaust_at: 0,
            event: 0,
            armed: 0,
            ran: 0,
            lent: 0,
            overruns: 0,
            told: 0,
            low,
            max: MAX_REPLENISHMENTS as u8,
            background: false,
            watched: false,
            len: 1,
        }
    }

    pub fn budget(&self) -> u64 {
        self.c
    }

    pub fn period(&self) -> u64 {
        self.t
    }

    /// The level the thread falls to when the budget is gone.
    pub fn low(&self) -> u8 {
        self.low
    }

    /// Whether a wake of the thread at `now` puts an event into the heap: it
    /// has nothing left, by a debt or by a replenishment that is not due, and
    /// `unblock` sends it to the background. A thread there holds its entry
    /// already. A section that wakes several threads weighs such a one
    /// (kernel/src/sched.rs, `wake_units`).
    pub fn wake_inserts(&self, now: u64) -> bool {
        !self.background && self.capacity(now) == 0
    }

    /// Whether the end of the thread has more to do than to let the budget
    /// go: its event stands in a heap (`armed`). The stage Threads of a
    /// teardown weighs such a thread (kernel/src/process/teardown.rs).
    pub fn holds_event(&self) -> bool {
        self.armed != 0
    }

    /// Whether the thread is in the background: its budget is gone, and it
    /// waits for a replenishment.
    pub fn background(&self) -> bool {
        self.background
    }

    /// The pending replenishments, the earliest first.
    pub fn queue(&self) -> &[Replenishment] {
        &self.q[..usize::from(self.len)]
    }

    /// The usage since the head's time.
    pub fn usage(&self) -> u64 {
        self.usage
    }

    /// The queue holds `max` replenishments at most, 1 to
    /// `MAX_REPLENISHMENTS` (the caller checked): a chunk that would make
    /// one more merges into the last entry, later, never earlier (`split`).
    pub fn set_max(&mut self, max: u8) {
        assert!(max >= 1 && usize::from(max) <= MAX_REPLENISHMENTS);
        self.max = max;
    }

    /// The most replenishments the queue holds.
    pub fn max(&self) -> u8 {
        self.max
    }

    /// The budget has a notification place from now on: each overrun asks
    /// for an event at once, which `take_notice` answers.
    pub fn watch(&mut self) {
        self.watched = true;
    }

    /// The event of a watched budget fired: whether an overrun is not told
    /// yet. The rule is one notification for each firing that finds an
    /// overrun not told: overruns that come between two firings merge into
    /// one (a period holds at most `MAX_REPLENISHMENTS` of them), and a thread
    /// that overruns once for each period, with its event served in time,
    /// gives one notification for each period.
    pub fn take_notice(&mut self) -> bool {
        let pending = self.overruns != self.told;
        self.told = self.overruns;
        // The break: the overrun is counted as told and nothing is posted.
        pending && !cfg!(feature = "break-budget-overrun-silent")
    }

    /// The thread of the budget ended: what the place was not told of stays
    /// untold for the next thread (`break-budget-exit-forgets`: it is told
    /// of nothing, as if the place had heard it).
    pub fn ended(&mut self) {
        #[cfg(feature = "break-budget-exit-forgets")]
        {
            self.told = self.overruns;
        }
    }

    /// The sum of the ticks charged so far.
    pub fn ran(&self) -> u64 {
        self.ran
    }

    /// The number of times the budget ran out.
    pub fn overruns(&self) -> u32 {
        self.overruns
    }

    /// The ticks the thread may still run at its own level at `now`.
    pub fn capacity(&self, now: u64) -> u64 {
        let head = self.q[0];
        if head.time > now {
            0
        } else {
            head.amount.saturating_sub(self.usage)
        }
    }

    /// The counter at which the running thread's budget ends. Meaningful
    /// while it runs at its own level.
    pub fn exhaust_at(&self) -> u64 {
        self.exhaust_at
    }

    /// The thread begins to run at `now` (a decision chose it, or its
    /// budget came back while it runs): its time counts from here, and the
    /// budget ends at `now` plus the capacity.
    pub fn run(&mut self, now: u64) {
        self.fg_since = now;
        if !self.background {
            self.exhaust_at = now.saturating_add(self.capacity(now));
        }
    }

    /// The ticks lent to the client of the request the thread works on and
    /// not yet given back.
    pub fn lent(&self) -> u64 {
        self.lent
    }

    /// The thread hands the work of a request back (a reply, or the next
    /// receive): the ticks it ran in the background for the client, with the
    /// running stint closed at `now` when `loan` says the thread works at
    /// its client's level. They are the client's debt (`owe`), and the loan
    /// is empty after this call.
    #[inline(never)]
    pub fn take_loan(&mut self, now: u64, loan: bool) -> u64 {
        if self.background {
            #[cfg(not(feature = "break-budget-forgive-loan"))]
            if loan {
                self.lent = self.lent.saturating_add(now.saturating_sub(self.fg_since));
            }
            #[cfg(feature = "break-budget-forgive-loan")]
            let _ = loan;
            self.fg_since = now;
        }
        core::mem::take(&mut self.lent)
    }

    /// `ticks` of a server's work for a request of this thread, which waits
    /// for the reply, are this thread's time. A thread that works for a
    /// client of its own (`on_loan`) passes them on in its loan. Any other
    /// adds them to its usage, and `unblock` settles it at the wake: the
    /// thread keeps its level while it waits, however much it owes, and each
    /// later debt is added to the same usage. A thread in the background pays
    /// nothing, since the time it spends there is never charged (the work ran
    /// at its own `low` or below).
    pub fn owe(&mut self, ticks: u64, on_loan: bool) {
        if on_loan {
            self.lent = self.lent.saturating_add(ticks);
        } else if !self.background {
            #[cfg(not(feature = "break-budget-lose-debt"))]
            {
                self.usage = self.usage.saturating_add(ticks);
            }
            #[cfg(feature = "break-budget-lose-debt")]
            {
                self.usage = self.usage.max(ticks);
            }
        }
    }

    /// The change of the replenishment event the kernel has to make: Some
    /// with the new time when the server wants an event and holds no entry,
    /// or only a later one; this call then counts it as held. An entry that
    /// stands before the wanted time stays (`replenish` asks for the event
    /// again when it fires), and so does one that is no longer wanted. Only
    /// `event_off` and `event_again` take an entry out.
    pub fn event_change(&mut self) -> Option<Event> {
        #[cfg(not(feature = "break-budget-wake-removes"))]
        if self.armed != 0 && (self.event == 0 || self.armed < self.event) {
            return None;
        }
        if self.event == self.armed {
            return None;
        }
        self.armed = self.event;
        Some((self.event != 0).then_some(self.event))
    }

    /// No event is wanted any more: the thread goes, or its budget leaves
    /// it. The change that takes the entry out, when one is held.
    pub fn event_off(&mut self) -> Option<Event> {
        self.event = 0;
        (core::mem::take(&mut self.armed) != 0).then_some(None)
    }

    /// The kernel holds the entry in the heap of a level that is not the
    /// thread's base any more: the change that moves it to the wanted time
    /// in the right heap, or takes it out when none is wanted; None when no
    /// entry is held.
    pub fn event_again(&mut self) -> Option<Event> {
        if self.armed == 0 {
            return None;
        }
        self.armed = self.event;
        Some((self.event != 0).then_some(self.event))
    }

    fn pop(&mut self) -> Replenishment {
        let head = self.q[0];
        // The whole array moves up by one, whatever `len` is: three fixed
        // moves are less code than a call of memmove for a size that varies.
        self.q[0] = self.q[1];
        self.q[1] = self.q[2];
        self.q[2] = self.q[3];
        self.len -= 1;
        head
    }

    /// Adds `r` after the entries that are not after its time.
    fn add(&mut self, r: Replenishment) {
        let mut at = usize::from(self.len);
        while at > 0 && self.q[at - 1].time > r.time {
            self.q[at] = self.q[at - 1];
            at -= 1;
        }
        self.q[at] = r;
        self.len += 1;
        debug_assert!(usize::from(self.len) <= MAX_REPLENISHMENTS);
    }

    /// Budget_Check (figure 6.3): the usage is up to date at `now`.
    #[inline(never)]
    fn check(&mut self, now: u64) {
        if self.capacity(now) > 0 {
            return;
        }
        // The usage the passes below can take in is two budgets; what lies
        // above is charged at once by the same shift of the head that charges
        // an overrun (the correction of the budget amplification), so that
        // no usage is forgiven and no loop is longer.
        let excess = self.usage.saturating_sub(2 * self.c);
        self.usage -= excess;
        for _ in 0..2 * MAX_REPLENISHMENTS {
            if self.q[0].amount > self.usage {
                break;
            }
            self.usage -= self.q[0].amount;
            let mut r = self.pop();
            #[cfg(feature = "break-budget-short-period")]
            {
                r.time += self.t / 2;
            }
            #[cfg(not(feature = "break-budget-short-period"))]
            {
                r.time += self.t;
            }
            self.add(r);
        }
        #[cfg(not(feature = "break-budget-forgive-overrun"))]
        {
            self.q[0].time += excess;
        }
        if self.usage > 0 {
            // The overrun is time received early: the next chunk comes
            // later by as much.
            #[cfg(not(feature = "break-budget-no-overrun"))]
            {
                self.q[0].time += self.usage;
            }
            #[cfg(feature = "break-budget-no-overrun")]
            {
                self.usage = 0;
            }
        }
        // Chunks that touch are one replenishment (figure 6.3, line 10).
        #[cfg(not(feature = "break-budget-merge-always"))]
        let touch = self.len > 1 && self.q[0].time + self.q[0].amount >= self.q[1].time;
        #[cfg(feature = "break-budget-merge-always")]
        let touch = self.len > 1;
        if touch {
            let (amount, time) = (self.q[0].amount, self.q[0].time);
            self.pop();
            self.q[0].amount += amount;
            self.q[0].time = time;
        }
        if self.capacity(now) == 0 {
            if !self.background {
                self.overruns = self.overruns.saturating_add(1);
            }
            self.background = true;
            self.event = self.q[0].time;
        }
        self.want_notice(now);
    }

    /// An overrun that the place has not been told of: the kernel posts it
    /// under OBJ, which a scheduler section cannot take, from the event of
    /// this budget, asked for at once, or as it stands when that is earlier
    /// already (a later check does not push it back).
    fn want_notice(&mut self, now: u64) {
        if self.watched && self.overruns != self.told {
            self.event = match self.armed {
                0 => now,
                armed => armed.min(now),
            };
        }
    }

    /// Split_Check (figure 6.4): the thread blocked at `now`.
    #[inline(never)]
    fn split(&mut self, now: u64) {
        if self.usage == 0 || self.q[0].time > now {
            return;
        }
        let remnant = self.q[0].amount - self.usage;
        let mut r = Replenishment {
            time: self.q[0].time,
            amount: self.usage,
        };
        // A full queue keeps the remnant available now and lets what was used
        // join the last entry, later; with one entry, or nothing left, the
        // chunk goes `t` later whole.
        #[cfg(not(feature = "break-budget-full-queue-delay"))]
        let spare = self.len >= self.max && self.len > 1 && remnant > 0;
        #[cfg(feature = "break-budget-full-queue-delay")]
        let spare = false;
        if self.len >= self.max && !spare {
            // The remnant goes to the next entry: later, never earlier.
            self.pop();
            if self.len > 0 {
                self.q[0].amount += remnant;
            } else {
                r.amount += remnant;
            }
        } else {
            self.q[0].amount = remnant;
            self.q[0].time += self.usage;
            // The remnant starts later: it may stand behind entries that
            // came back meanwhile.
            let head = self.pop();
            self.add(head);
        }
        r.time += self.t;
        if spare {
            // The queue is full: the replenishment moves later, so the
            // bound on the window stands.
            // The last of two to four entries, with no index to check.
            let at = match self.len {
                2 => 1,
                3 => 2,
                _ => 3,
            };
            let last = &mut self.q[at];
            last.amount += r.amount;
            last.time = last.time.max(r.time);
        } else {
            self.add(r);
        }
        self.usage = 0;
    }

    /// The thread leaves the CPU at `now`, `blocked` when it waits (Budget_
    /// Check, and Split_Check for a block). Its stint counts when it ran at
    /// its own level; the time in the background counts nowhere, except that
    /// with `loan` (the thread works at the level of a client above `low`)
    /// it is lent to that client.
    #[inline(never)]
    pub fn stop(&mut self, now: u64, blocked: bool, loan: bool) {
        if self.background {
            // The stint is a client's when the thread works at its level:
            // it goes into the loan.
            #[cfg(not(feature = "break-budget-forgive-loan"))]
            if loan {
                self.lent = self.lent.saturating_add(now.saturating_sub(self.fg_since));
            }
            #[cfg(feature = "break-budget-forgive-loan")]
            let _ = loan;
            self.fg_since = now;
            return;
        }
        let ran = now.saturating_sub(self.fg_since);
        self.ran = self.ran.saturating_add(ran);
        self.usage = self.usage.saturating_add(ran);
        self.fg_since = now;
        self.check(now);
        // The break: the rule of the paper, no event for a thread that
        // blocks (its notice is asked for as before).
        #[cfg(feature = "break-budget-blocked-no-event")]
        if blocked && self.background {
            self.event = 0;
            self.want_notice(now);
        }
        if blocked {
            self.split(now);
        }
    }

    /// The thread becomes ready at `now` (Unblock_Check, figure 6.5).
    #[inline(never)]
    pub fn unblock(&mut self, now: u64) {
        // The debts of the wait (`owe`) are settled first: `check` does
        // nothing while capacity is left, and a thread that owes nothing and
        // used nothing is left alone.
        if !self.background && self.usage > 0 {
            // A debt of two budgets or more goes off here in whole budgets,
            // each of which moves every replenishment a period later: C for
            // each T, at O(1). `check` alone would forgive it, since the
            // head's time lies before the wait in which the server ran it up.
            // One settlement costs DEBT_PERIODS_MAX periods at most, and the
            // usage above that is dropped: the counter also counts the time
            // in which a host takes a virtual CPU away, and a long pause of
            // that kind must not hold a client back for as many periods.
            if self.usage >= 2 * self.c && !cfg!(feature = "break-budget-forgive-debt") {
                let whole = (self.usage / self.c - 1).min(DEBT_PERIODS_MAX);
                self.usage -= whole * self.c;
                if self.usage >= 2 * self.c {
                    self.usage = self.c + self.usage % self.c;
                }
                let shift = whole.saturating_mul(self.t);
                for r in &mut self.q[..usize::from(self.len)] {
                    r.time = r.time.saturating_add(shift);
                }
            }
            self.check(now);
        }
        if self.capacity(now) > 0 {
            self.background = false;
            self.event = 0;
            // An overrun the place was not told of keeps its event.
            self.want_notice(now);
            self.q[0].time = now;
            // The replenishments that arrive while the chunk runs are part
            // of it.
            while self.len > 1 {
                let a = self.q[0].amount;
                if self.q[1].time > now + a - self.usage {
                    break;
                }
                self.pop();
                self.q[0].amount += a;
                self.q[0].time = now;
            }
        } else {
            self.background = true;
            self.event = self.q[0].time;
            self.want_notice(now);
        }
    }

    /// The budget leaves a thread that is ready and does not run: what the
    /// thread used since the head's time becomes a replenishment of its own,
    /// as at a block. The stint of a thread that runs is closed by `stop`.
    #[inline(never)]
    pub fn set_aside(&mut self, now: u64) {
        if !self.background && self.capacity(now) > 0 {
            self.split(now);
        }
    }

    /// The replenishment event at `now`: the thread returns to its own
    /// level when it has capacity. An entry that stood past its use finds
    /// the budget at its level and changes nothing: the debts of a thread
    /// that waits are for `unblock` to settle.
    #[inline(never)]
    pub fn replenish(&mut self, now: u64) {
        self.armed = 0;
        self.event = 0;
        if !self.background {
            return;
        }
        // The event came for the place, before the replenishment: the head
        // is not due, and the usage that `check` took in is not taken in
        // twice. The event of the replenishment goes back.
        #[cfg(not(feature = "break-budget-early-replenish"))]
        if self.background && self.q[0].time > now {
            self.event = self.q[0].time;
            return;
        }
        #[cfg(feature = "break-budget-refill")]
        {
            let _ = now;
        }
        #[cfg(not(feature = "break-budget-refill"))]
        {
            self.check(now);
            if self.capacity(now) > 0 {
                self.background = false;
            }
        }
    }

    /// The sum of the amounts, which is the budget whatever happens.
    #[cfg(test)]
    fn sum(&self) -> u64 {
        self.queue().iter().map(|r| r.amount).sum()
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // The fourth split has to merge with the tail before any chunk returns.
    #[kani::proof]
    #[kani::unwind(9)]
    fn bounded_replenishments() {
        let c = u64::from(kani::any::<u8>());
        kani::assume((5..=9).contains(&c));
        let t = if kani::any() { 16 } else { 17 };
        let mut server = Server::new(c, t, 1, 0);
        let mut now = 0;
        let mut used = 0;
        for i in 0..4 {
            if i > 0 {
                now += if kani::any() { 1 } else { 2 };
            }
            let burst = if kani::any() { 1 } else { 2 };
            used += burst;
            kani::assume(used < c);
            server.unblock(now);
            server.run(now);
            now += burst;
            server.stop(now, true, false);
            assert!(server.queue().len() <= MAX_REPLENISHMENTS);
            assert!(server.queue().iter().map(|r| r.amount).sum::<u64>() == c);
        }
        assert!(server.queue().len() == 4);
        ::core::assert!(server.capacity(now) == c - used);
    }

    // Dispatch immediately and stop on time: the window bound needs zero lag.
    #[kani::proof]
    #[kani::unwind(5)]
    fn foreground_windows() {
        let c = if kani::any() { 2 } else { 3 };
        let t = if kani::any() { 4 } else { 5 };
        let mut server = Server::new(c as u64, t, 1, 0);
        let mut now = 0;
        let mut history = [0; 4];
        server.unblock(now);
        for i in 0..4 {
            if server.background() {
                now = server.queue()[0].time;
                server.replenish(now);
            }
            server.run(now);
            assert!(!server.background() && server.exhaust_at() > now);
            // C+1 foreground ticks fit in a window iff their endpoints are less than T apart.
            if i >= c {
                ::core::assert!(now - history[i - c] >= t);
            }
            history[i] = now;
            now += 1;
            let block = kani::any();
            server.stop(now, block, false);
            // A budget in the background has its event armed, waiting or not.
            if server.background() {
                ::core::assert!(server.event == server.queue()[0].time);
            }
            if block {
                now += 1;
                // The event may fire while the thread waits.
                if server.background() && kani::any() {
                    now = now.max(server.event);
                    server.replenish(now);
                    ::core::assert!(!server.background());
                }
                server.unblock(now);
            }
        }
    }

    // Three complete foreground bursts, with no blocking or dispatch lag.
    #[kani::proof]
    #[kani::unwind(5)]
    fn consecutive_burst_windows() {
        let c = u64::from(kani::any::<u8>());
        let t = u64::from(kani::any::<u8>());
        kani::assume((2..=8).contains(&c) && t > c && t <= 32);
        let mut s = Server::new(c, t, 1, 0);
        s.unblock(0);
        let mut start = 0;
        for _ in 0..3 {
            s.run(start);
            ::core::assert!(s.exhaust_at() == start + c);
            s.stop(start + c, false, false);
            let next = s.queue()[0].time;
            // Equal offsets in successive bursts must be at least T apart.
            ::core::assert!(next >= start + t);
            s.replenish(next);
            start = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One overrun of a watched server is one notice: its event is asked for
    /// at once, `take_notice` answers it once, and the replenishment event
    /// comes back with the replenishment at the head.
    #[test]
    fn a_watched_overrun_asks_for_one_notice_at_once() {
        let mut s = Server::new(10, 100, 1, 0);
        s.watch();
        s.run(0);
        s.stop(12, false, false);
        assert!(s.background());
        assert_eq!(s.overruns(), 1);
        assert_eq!(s.event_change(), Some(Some(12)));
        // The event fires early: the notice is told, the head is not due. The
        // head stays where it was (12 ticks ran of 10: the overrun of 2 moved
        // it to 100 + 2) and the usage is not taken in twice.
        assert_eq!(s.queue()[0].time, 102);
        assert!(s.take_notice());
        s.replenish(12);
        assert!(s.background());
        assert_eq!((s.queue()[0].time, s.usage()), (102, 2));
        assert_eq!(s.event_change(), Some(Some(102)));
        assert!(!s.take_notice());
        // The head's time comes: the thread is back, and no notice is owed.
        let at = s.queue()[0].time;
        assert_eq!(at, 102);
        s.replenish(at);
        assert!(!s.background());
        assert!(!s.take_notice());
        // The next period's overrun is the next notice.
        s.unblock(at);
        s.run(at);
        s.stop(at + 11, false, false);
        assert_eq!(s.overruns(), 2);
        assert!(s.take_notice());
        assert!(!s.take_notice());
    }

    /// A queue limit below 4 merges the remnant into the next entry, so the
    /// queue never holds more than the limit and the sum stays the budget.
    #[test]
    fn a_queue_limit_holds_the_queue_to_it() {
        for max in 1..=4u8 {
            let mut s = Server::new(40, 1000, 1, 0);
            s.set_max(max);
            let mut now = 0;
            for _ in 0..30 {
                s.unblock(now);
                s.run(now);
                now += 3;
                s.stop(now, true, false);
                assert!(s.queue().len() <= usize::from(max));
                assert_eq!(s.sum(), 40);
                now += 5;
            }
        }
    }

    /// A budget with no place keeps the events it had: an overrun asks for the
    /// replenishment only.
    #[test]
    fn an_unwatched_overrun_asks_for_the_replenishment_only() {
        let mut s = Server::new(10, 100, 1, 0);
        s.run(0);
        s.stop(12, false, false);
        let head = s.queue()[0].time;
        assert_eq!(s.event_change(), Some(Some(head)));
        assert!(head > 12);
    }

    /// An overrun of a thread that blocks asks for its notice as well, and a
    /// check that comes while the event stands does not push it later.
    #[test]
    fn a_blocked_overrun_is_told_and_a_later_check_leaves_the_event() {
        let mut s = Server::new(10, 100, 1, 0);
        s.watch();
        s.run(0);
        s.stop(12, true, false);
        assert_eq!(s.event_change(), Some(Some(12)));
        s.unblock(20);
        assert_eq!(s.event_change(), None);
        assert!(s.take_notice());
    }

    /// A wake whose budget came back meanwhile leaves the due entry in the
    /// heap: it fires, finds the budget at its level and changes nothing. A
    /// thread that goes takes a held entry out, and a moved base moves it.
    #[test]
    fn a_wake_leaves_the_due_entry_and_an_end_takes_it() {
        let waits = || {
            let mut s = Server::new(10, 100, 1, 0);
            s.run(0);
            s.stop(12, true, false);
            assert!(s.background());
            assert_eq!(s.event_change(), Some(Some(102)));
            s.unblock(150);
            assert!(!s.background());
            assert_eq!(s.event_change(), None, "the wake took the entry out");
            assert!(s.holds_event());
            s
        };
        let mut s = waits();
        let (queue, usage) = (*s.queue().first().unwrap(), s.usage());
        s.replenish(160);
        assert_eq!((*s.queue().first().unwrap(), s.usage()), (queue, usage));
        assert!(!s.holds_event());
        assert_eq!(s.event_change(), None);
        let mut s = waits();
        assert_eq!(s.event_off(), Some(None));
        assert_eq!(s.event_off(), None);
        let mut s = waits();
        assert_eq!(s.event_again(), Some(None));
        assert_eq!(s.event_again(), None);
    }

    /// A thread runs out and blocks, its budget comes back before the wake,
    /// so the entry stays in its heap.
    fn holds_a_stale_entry() -> Server {
        let mut s = Server::new(10, 100, 1, 0);
        s.run(0);
        s.stop(12, true, false);
        assert_eq!(s.event_change(), Some(Some(102)));
        s.unblock(150);
        assert_eq!(s.event_change(), None);
        s
    }

    /// The stale entry fires while the thread waits and owes: the debt stays
    /// for `unblock`, which settles it and arms the event.
    #[test]
    fn a_stale_entry_leaves_the_debt_of_a_wait_to_the_wake() {
        let mut s = holds_a_stale_entry();
        s.run(150);
        s.stop(152, true, false);
        s.owe(50, false);
        let usage = s.usage();
        let head = *s.queue().first().unwrap();
        s.replenish(160);
        assert_eq!((*s.queue().first().unwrap(), s.usage()), (head, usage));
        assert_eq!(s.event_change(), None);
        s.unblock(170);
        assert!(s.background());
        let due = s.queue()[0].time;
        assert!(due > 170);
        assert_eq!(s.event_change(), Some(Some(due)));
    }

    /// A new overrun before the stale entry fires keeps the entry, which is
    /// early for it: the firing leaves the queue as it is and asks for the
    /// new time.
    #[test]
    fn a_new_overrun_is_asked_for_when_the_stale_entry_fires() {
        let mut s = holds_a_stale_entry();
        s.run(150);
        s.stop(162, true, false);
        assert!(s.background());
        let due = s.queue()[0].time;
        assert!(due > 162);
        assert_eq!(s.event_change(), None, "an earlier entry stands");
        let before: Vec<Replenishment> = s.queue().to_vec();
        let usage = s.usage();
        s.replenish(163);
        assert_eq!((s.queue(), s.usage()), (&before[..], usage));
        assert!(s.background());
        assert_eq!(s.event_change(), Some(Some(due)));
    }

    /// A waiting thread is charged for several requests: no debt is lost, and
    /// none moves it to the background before the wake, which arms the event.
    #[test]
    fn every_debt_of_a_wait_is_settled_at_the_wake() {
        let waits = || {
            let mut s = Server::new(10, 100, 1, 0);
            s.run(0);
            s.stop(2, true, false);
            assert_eq!(s.event_change(), None);
            s
        };
        let mut s = waits();
        for debt in [8, 50] {
            s.owe(debt, false);
            assert!(!s.background());
            assert_eq!(s.event_change(), None);
        }
        assert_eq!(s.usage(), 58);
        s.unblock(5);
        assert!(s.background());
        assert_eq!(s.queue()[0].time, 600);
        assert_eq!(s.event_change(), Some(Some(600)));
        assert_eq!(s.sum(), 10);
        assert_eq!(s.overruns(), 1);
        // One charge of the sum comes to the same budget.
        let mut once = waits();
        once.owe(58, false);
        once.unblock(5);
        assert_eq!(once.queue(), s.queue());
    }

    /// A client that sends long requests to a server on loan: over a long
    /// run its own work and the work lent to it take C / T, and one request
    /// on top at most.
    #[test]
    fn a_long_loan_is_paid_at_the_rate_of_the_budget() {
        let (c, t) = (10, 100);
        for d in [5 * c, 25 * c] {
            let mut s = Server::new(c, t, 1, 0);
            s.run(0);
            let (mut now, mut taken) = (0u64, 0u64);
            while now < 2_000_000 {
                if s.background() {
                    now = now.max(s.queue()[0].time);
                    s.replenish(now);
                    s.event_change();
                    continue;
                }
                s.run(now);
                now += 1;
                s.stop(now, true, false);
                taken += 1;
                if !s.background() {
                    now += d;
                    taken += d;
                    s.owe(d, false);
                    s.unblock(now);
                }
                s.event_change();
            }
            assert!(
                taken <= now * c / t + d + 2 * c,
                "requests of {d}: {taken} of {now}"
            );
        }
    }

    #[test]
    fn a_debt_beyond_the_limit_costs_the_limit_in_periods() {
        let (c, t) = (10, 100);
        let mut s = Server::new(c, t, 1, 0);
        s.run(0);
        s.stop(1, true, false);
        s.owe(500 * c, false);
        s.unblock(1);
        assert!(s.background());
        let time = s.queue()[0].time;
        assert!(
            (DEBT_PERIODS_MAX * t..=(DEBT_PERIODS_MAX + 2) * t).contains(&time),
            "the next replenishment at {time}"
        );
    }

    /// An overrun of the thread's own stays where `check` puts it: the limit
    /// and the whole periods are for debts.
    #[test]
    fn an_own_overrun_is_back_within_two_periods() {
        let (c, t) = (10, 100);
        let mut s = Server::new(c, t, 1, 0);
        s.unblock(0);
        s.run(0);
        s.stop(125 * c, false, false);
        assert!(s.background());
        let time = s.queue()[0].time;
        assert!(time <= 125 * c + 2 * t, "the next replenishment at {time}");
    }

    /// Xorshift: the same numbers on every run.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// One thread of a fixed priority CPU, in steps of one tick: it wants
    /// the CPU in random bursts, a higher level takes the CPU from it at
    /// random, and the server charges what it ran at its own level.
    /// Returns the ticks it ran at its own level, a 1 for each, the server,
    /// and the lag `j`: the most that a chunk was behind its activation
    /// (`now + 1 - head.time - usage`) in the ticks where the thread was ready
    /// with capacity and did not run, because a higher level did.
    fn simulate(
        c: u64,
        t: u64,
        seed: u64,
        steps: u64,
        bursts: u64,
        interference: bool,
    ) -> (Vec<u8>, Server, u64) {
        let mode = Mode {
            interference,
            max: MAX_REPLENISHMENTS as u8,
            short: false,
        };
        simulate_with(c, t, seed, steps, bursts, mode)
    }

    /// What differs between the runs of `simulate_with`.
    struct Mode {
        interference: bool,
        max: u8,
        short: bool,
    }

    /// `simulate` with a queue limit of `mode.max`, and with `mode.short` the
    /// bursts are a few ticks long (a server that serves many small requests).
    fn simulate_with(
        c: u64,
        t: u64,
        seed: u64,
        steps: u64,
        bursts: u64,
        mode: Mode,
    ) -> (Vec<u8>, Server, u64) {
        let Mode {
            interference,
            max,
            short,
        } = mode;
        let mut rng = Rng(seed | 1);
        let mut s = Server::new(c, t, 1, 0);
        s.set_max(max);
        let mut fg = vec![0u8; steps as usize];
        // Waiting, or ready (maybe running).
        let mut ready = false;
        let mut running = false;
        let mut work = 0u64;
        let mut away = 0u64;
        let mut heap: Option<u64> = None;
        let mut lag = 0u64;
        for now in 0..steps {
            // The event of the heap.
            if let Some(change) = s.event_change() {
                heap = change;
            }
            if heap.is_some_and(|at| at <= now) {
                heap = None;
                s.replenish(now);
                if let Some(change) = s.event_change() {
                    heap = change;
                }
                if running && !s.background() {
                    s.run(now);
                }
            }
            // The thread's own demand and the interference.
            if work == 0 && rng.below(bursts) == 0 {
                work = if short {
                    1 + rng.below(3)
                } else {
                    1 + rng.below(c + 3)
                };
            }
            if interference && away == 0 && rng.below(7 * bursts) == 0 {
                away = 1 + rng.below(c + 2);
            }
            if work > 0 && !ready {
                ready = true;
                s.unblock(now);
                if let Some(change) = s.event_change() {
                    heap = change;
                }
            }
            let gone = away > 0;
            if running && (gone || work == 0) {
                running = false;
                s.stop(now, work == 0, false);
                if let Some(change) = s.event_change() {
                    heap = change;
                }
                if work == 0 {
                    ready = false;
                }
            }
            if ready && !running && !gone && !s.background() {
                running = true;
                s.run(now);
            }
            if running {
                // The budget ends exactly: the timer of the kernel. A chunk
                // that is available already goes on in the same tick.
                if now >= s.exhaust_at() {
                    s.stop(now, false, false);
                    if let Some(change) = s.event_change() {
                        heap = change;
                    }
                    if s.background() || gone {
                        running = false;
                    } else {
                        s.run(now);
                    }
                }
                if running {
                    fg[now as usize] = 1;
                    work -= 1;
                }
            }
            if ready && !running && s.capacity(now) > 0 {
                lag = lag.max((now + 1).saturating_sub(s.queue()[0].time + s.usage()));
            }
            away = away.saturating_sub(1);
            assert_eq!(s.sum(), c, "the amounts add up to the budget at {now}");
            assert!(s.queue().len() <= MAX_REPLENISHMENTS);
            assert!(
                s.queue().windows(2).all(|w| w[0].time <= w[1].time),
                "the queue is in order at {now}: {:?}",
                s.queue()
            );
            if work == 0 && running {
                // Ends its burst: blocks at the next step.
            }
        }
        (fg, s, lag)
    }

    /// The most ticks run in any window of `t` ticks.
    fn busiest(fg: &[u8], t: u64) -> u64 {
        let t = t as usize;
        let mut sum: u64 = fg.iter().take(t).map(|&x| u64::from(x)).sum();
        let mut most = sum;
        for i in t..fg.len() {
            sum += u64::from(fg[i]);
            sum -= u64::from(fg[i - t]);
            most = most.max(sum);
        }
        most
    }

    /// The most a server of the budget `c` and the period `t` runs in a
    /// window of `l` ticks when a chunk lags `j` ticks behind its activation
    /// (the corrected guarantee, see the module documentation).
    fn window_bound(l: u64, c: u64, t: u64, j: u64) -> u64 {
        let n = (l + j) / t;
        n * c + c.min(l + j - n * t)
    }

    #[test]
    fn a_thread_alone_on_its_cpu_that_always_wants_it_gets_the_budget_in_a_period() {
        // Alone on its CPU (nothing runs above it, so `j` is 0), wanting the
        // CPU all the time: the server is a periodic task of the budget and
        // the period, and a window of `l` ticks holds at most the budget for
        // each period it touches.
        let mut ran = 0;
        for seed in 1..300u64 {
            let t = 20 + (seed * 7) % 180;
            let c = 1 + (seed * 13) % t;
            let (fg, s, j) = simulate(c, t, seed.wrapping_mul(0x9e37_79b9), 6_000, 1, false);
            for l in [t / 2 + 1, t, t + 1, 2 * t, 5 * t] {
                let most = busiest(&fg, l);
                assert!(
                    most <= window_bound(l, c, t, j),
                    "C {c} T {t} seed {seed} lag {j}: {most} ticks in {l}"
                );
            }
            ran += s.ran();
        }
        assert!(ran > 100_000, "the runs did something: {ran}");
    }

    #[test]
    fn a_thread_alone_on_its_cpu_that_blocks_and_wakes_gets_the_budget_in_a_period() {
        // Alone on its CPU (nothing above it, `j` is 0), with bursts of work
        // and sleeps between them: a window of `l` ticks holds at most the
        // budget for each period it touches.
        for seed in 1..400u64 {
            let t = 20 + (seed * 7) % 180;
            let c = 1 + (seed * 13) % t;
            for bursts in [2, 5, 20] {
                let (fg, _, j) =
                    simulate(c, t, seed.wrapping_mul(0x9e37_79b9), 8_000, bursts, false);
                for l in [t / 2 + 1, t, t + 1, 2 * t, 5 * t, 10 * t] {
                    let most = busiest(&fg, l);
                    assert!(
                        most <= window_bound(l, c, t, j),
                        "C {c} T {t} seed {seed} bursts {bursts} lag {j}: {most} ticks in {l}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_window_holds_with_and_without_a_level_above_for_every_queue_limit_and_short_stints() {
        // Without a level above (`interference: false`) the lag is 0 and the
        // window is the budget for each period it touches; with one, the
        // bound has the lag the run measured.
        for interference in [false, true] {
            for max in 1..=4u8 {
                for seed in 1..200u64 {
                    let t = 20 + (seed * 7) % 180;
                    let c = 1 + (seed * 13) % t;
                    for bursts in [1, 2, 5, 20] {
                        for short in [false, true] {
                            let (fg, _, j) = simulate_with(
                                c,
                                t,
                                seed.wrapping_mul(0x9e37_79b9),
                                6_000,
                                bursts,
                                Mode {
                                    interference,
                                    max,
                                    short,
                                },
                            );
                            for l in [t / 2 + 1, t, t + 1, 2 * t, 5 * t, 10 * t] {
                                let most = busiest(&fg, l);
                                assert!(
                                    most <= window_bound(l, c, t, j),
                                    "above {interference} max {max} C {c} T {t} seed {seed} bursts {bursts} short {short} lag {j}: {most} ticks in {l}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// A server that serves many small requests keeps its level while it
    /// has capacity: each stint is far below C/max, and the queue is full
    /// after `max` of them, yet the thread stays at its own level until it
    /// has used C in the window (issue 744).
    #[test]
    fn short_stints_keep_the_level_until_the_budget_is_used() {
        for max in 2..=4u8 {
            let (c, t) = (40, 1000);
            let mut s = Server::new(c, t, 1, 0);
            s.set_max(max);
            let mut now = 0;
            for i in 0..30u64 {
                s.unblock(now);
                assert!(!s.background(), "max {max}: demoted at stint {i}");
                assert_eq!(s.capacity(now), c - i, "max {max}: stint {i}");
                s.run(now);
                now += 1;
                s.stop(now, true, false);
                assert_eq!(s.sum(), c);
                assert!(s.queue().len() <= usize::from(max));
                now += 4;
            }
            assert_eq!(s.overruns(), 0);
            // 30 of the 40 are used: the next 10 are all that is left, and
            // only then the thread falls.
            for i in 30..40u64 {
                s.unblock(now);
                assert!(!s.background(), "max {max}: demoted at stint {i}");
                s.run(now);
                now += 1;
                s.stop(now, true, false);
                now += 4;
            }
            s.unblock(now);
            assert!(s.background(), "max {max}: the budget is used");
        }
    }

    #[test]
    fn a_server_kept_off_the_cpu_by_a_higher_level_keeps_its_queue_in_order() {
        // The level above holds the thread ready and away for stretches: the
        // chunks come back late, and the queue stays what it must be (the
        // checks inside `simulate`) while the thread still runs, and the
        // window holds with the lag `j` the run measured.
        let mut ran = 0;
        let mut lagged = 0;
        for seed in 1..300u64 {
            let t = 20 + (seed * 7) % 180;
            let c = 1 + (seed * 13) % t;
            for bursts in [2, 5, 20] {
                let (fg, s, j) =
                    simulate(c, t, seed.wrapping_mul(0x9e37_79b9), 8_000, bursts, true);
                ran += s.ran();
                lagged += u64::from(j > 0);
                for l in [t / 2 + 1, t, t + 1, 2 * t, 5 * t] {
                    let most = busiest(&fg, l);
                    assert!(
                        most <= window_bound(l, c, t, j),
                        "C {c} T {t} seed {seed} bursts {bursts} lag {j}: {most} ticks in {l}"
                    );
                }
            }
        }
        assert!(ran > 100_000, "the runs did something: {ran}");
        assert!(lagged > 100, "the interference lagged the chunks: {lagged}");
    }

    #[test]
    fn a_level_above_that_holds_the_cpu_lets_the_server_run_two_chunks_back_to_back() {
        // C = 14, T = 27, activated at 0 with a higher level on the CPU over
        // 0..13: the thread runs 13..41, which is 27 ticks in a window of 27
        // and 28 in a window of 28. The lag is 13, and the bound of the
        // guarantee is met exactly (a window of `t` is not limited to `c`).
        let (c, t) = (14, 27);
        let mut s = Server::new(c, t, 1, 0);
        s.unblock(0);
        let mut fg = vec![0u8; 120];
        let (mut heap, mut running, mut lag) = (None, false, 0);
        for now in 0..120u64 {
            if let Some(change) = s.event_change() {
                heap = change;
            }
            if heap.is_some_and(|at| at <= now) {
                heap = None;
                s.replenish(now);
                if let Some(change) = s.event_change() {
                    heap = change;
                }
            }
            if !running && now >= 13 && !s.background() {
                running = true;
                s.run(now);
            }
            if running {
                if now >= s.exhaust_at() {
                    s.stop(now, false, false);
                    if let Some(change) = s.event_change() {
                        heap = change;
                    }
                    if s.background() {
                        running = false;
                    } else {
                        s.run(now);
                    }
                }
                if running {
                    fg[now as usize] = 1;
                }
            }
            if !running && s.capacity(now) > 0 {
                lag = lag.max((now + 1).saturating_sub(s.queue()[0].time + s.usage()));
            }
        }
        assert_eq!(lag, 13);
        assert!(fg[13..41].iter().all(|&x| x == 1) && fg[41] == 0 && fg[12] == 0);
        assert_eq!(busiest(&fg, 27), 27);
        assert_eq!(busiest(&fg, 28), 28);
        assert_eq!(window_bound(27, c, t, lag), 27);
        assert_eq!(window_bound(28, c, t, lag), 28);
        // The lag is what allows it: with none, a window of `t` holds `c`.
        assert_eq!(window_bound(27, c, t, 0), 14);
    }

    /// What `simulate_share` returns.
    type Share = (Vec<u8>, Vec<(u64, u64)>, (u64, u64));

    /// One server of the share model.
    struct Member {
        server: Server,
        level: u64,
        bursts: u64,
        ready: bool,
        running: bool,
        work: u64,
        heap: Option<u64>,
    }

    /// The share model: 1 to 4 servers (budget `c`, period `t`, equal levels
    /// allowed, greedy or in bursts), a sporadic task with no budget above
    /// all of them (`hc` ticks, released at least `ht` apart), and a victim
    /// below that is always ready. The timer is exact. Returns the ticks the
    /// victim ran, the (c, t) of the servers and the (hc, ht) of the task
    /// above.
    fn simulate_share(seed: u64, steps: u64) -> Share {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        for _ in 0..8 {
            rng.below(2);
        }
        let n = 1 + rng.below(4) as usize;
        let mut members = Vec::new();
        for _ in 0..n {
            let t = 8 + rng.below(60);
            let c = 1 + rng.below(t / (n as u64 + 1));
            members.push(Member {
                server: Server::new(c, t, 1, 0),
                level: rng.below(3),
                bursts: [1, 1, 3, 12][rng.below(4) as usize],
                ready: false,
                running: false,
                work: 0,
                heap: None,
            });
        }
        let ht = 10 + rng.below(60);
        let hc = 1 + rng.below(ht / 3);
        let hbursts = [1, 1, 4][rng.below(3) as usize];
        let (mut hi_work, mut hi_next) = (0u64, 0u64);
        let mut victim = vec![0u8; steps as usize];
        for now in 0..steps {
            for m in &mut members {
                if let Some(change) = m.server.event_change() {
                    m.heap = change;
                }
                if m.heap.is_some_and(|at| at <= now) {
                    m.heap = None;
                    m.server.replenish(now);
                    if let Some(change) = m.server.event_change() {
                        m.heap = change;
                    }
                }
                if m.work == 0 && rng.below(m.bursts) == 0 {
                    m.work = 1 + rng.below(m.server.budget() + 3);
                }
            }
            if hi_work == 0 && now >= hi_next && rng.below(hbursts) == 0 {
                hi_work = hc;
                hi_next = now + ht;
            }
            for m in &mut members {
                if m.running && m.work == 0 {
                    m.running = false;
                    m.ready = false;
                    m.server.stop(now, true, false);
                    if let Some(change) = m.server.event_change() {
                        m.heap = change;
                    }
                }
                if m.work > 0 && !m.ready {
                    m.ready = true;
                    m.server.unblock(now);
                    if let Some(change) = m.server.event_change() {
                        m.heap = change;
                    }
                }
            }
            // The one that runs: the task above, else the highest level
            // (the lowest index of equals) that is ready with capacity.
            let top = loop {
                let top = if hi_work > 0 {
                    Some(n)
                } else {
                    (0..n)
                        .filter(|&i| members[i].ready && !members[i].server.background())
                        .max_by_key(|&i| (members[i].level, n - i))
                };
                for (i, m) in members.iter_mut().enumerate() {
                    if m.running && top != Some(i) {
                        m.running = false;
                        m.server.stop(now, false, false);
                        if let Some(change) = m.server.event_change() {
                            m.heap = change;
                        }
                    }
                }
                let Some(i) = top.filter(|&i| i < n) else {
                    break top;
                };
                let m = &mut members[i];
                if !m.running {
                    m.running = true;
                    m.server.run(now);
                }
                if now >= m.server.exhaust_at() {
                    m.server.stop(now, false, false);
                    if let Some(change) = m.server.event_change() {
                        m.heap = change;
                    }
                    if m.server.background() {
                        m.running = false;
                        continue;
                    }
                    m.server.run(now);
                }
                break top;
            };
            match top {
                Some(i) if i == n => hi_work -= 1,
                Some(i) => members[i].work -= 1,
                None => victim[now as usize] = 1,
            }
            for m in &members {
                assert_eq!(m.server.sum(), m.server.budget());
                assert!(m.server.queue().windows(2).all(|w| w[0].time <= w[1].time));
            }
        }
        let servers = members
            .iter()
            .map(|m| (m.server.budget(), m.server.period()))
            .collect();
        (victim, servers, (hc, ht))
    }

    #[test]
    fn the_levels_below_all_the_budgets_get_the_share_the_busy_period_leaves() {
        // In any sliding window of `l` ticks the victim gets at least `l`
        // less the sum of ceil(l / t) * c over the servers and the work of
        // the level above: no lag term (the argument of the busy period).
        // `tight` counts the windows that meet the bound, so that the model
        // is not an empty one: a kernel whose servers get less than their
        // budget, or none at all, leaves the victim more than the bound.
        let (mut windows, mut tight, mut tight_long) = (0u64, 0u64, 0u64);
        for seed in 1..1500u64 {
            let (victim, servers, (hc, ht)) = simulate_share(seed, 2_000);
            for l in [5u64, 10, 17, 27, 50, 100, 200, 500] {
                let owed: u64 = servers.iter().map(|&(c, t)| l.div_ceil(t) * c).sum::<u64>()
                    + l.div_ceil(ht) * hc;
                let bound = l as i64 - owed as i64;
                let l = l as usize;
                let mut sum: u64 = victim[..l].iter().map(|&x| u64::from(x)).sum();
                let mut least = sum;
                for i in l..victim.len() {
                    sum += u64::from(victim[i]);
                    sum -= u64::from(victim[i - l]);
                    least = least.min(sum);
                }
                assert!(
                    least as i64 >= bound,
                    "seed {seed} servers {servers:?} above {:?}: the victim got {least} in {l}, the bound is {bound}",
                    (hc, ht)
                );
                if bound > 0 {
                    windows += 1;
                    tight += u64::from(least as i64 == bound);
                    tight_long += u64::from(least as i64 == bound && l >= 100);
                }
            }
        }
        assert!(windows > 3_000, "the windows with a bound: {windows}");
        assert!(tight > 300, "windows on the bound: {tight} of {windows}");
        assert!(tight_long > 100, "long windows on the bound: {tight_long}");
    }

    #[test]
    fn preemption_can_carry_capacity_past_two_periods() {
        let mut s = Server::new(2, 5, 1, 0);
        s.unblock(0);
        s.run(0);
        s.stop(1, false, false);
        // A higher level runs until 11. No block or new activation.
        assert_eq!(s.capacity(11), 1);
        for (start, end) in [(11, 12), (12, 14), (14, 16)] {
            s.run(start);
            assert_eq!(s.exhaust_at(), end);
            s.stop(end, false, false);
        }
        // The chunk due at 15 is already available.
        assert_eq!(s.capacity(16), 2);
    }

    #[test]
    fn a_budget_comes_back_after_its_period() {
        let mut s = Server::new(30, 100, 1, 0);
        s.unblock(0);
        s.run(0);
        assert_eq!(s.exhaust_at(), 30);
        s.stop(30, false, false);
        assert!(s.background());
        assert_eq!(
            s.queue(),
            &[Replenishment {
                time: 100,
                amount: 30
            }]
        );
        assert_eq!(s.event_change(), Some(Some(100)));
        assert_eq!(s.capacity(99), 0);
        s.replenish(100);
        assert!(!s.background());
        assert_eq!(s.capacity(100), 30);
    }

    #[test]
    fn what_a_thread_used_before_it_blocked_comes_back_at_its_activation_plus_the_period() {
        let mut s = Server::new(30, 100, 1, 0);
        s.unblock(10);
        s.run(10);
        s.stop(20, true, false);
        assert!(!s.background());
        // 10 ticks used from the activation at 10 return at 110; the rest
        // of the chunk, 20 ticks, is available from 20 on.
        assert_eq!(
            s.queue(),
            &[
                Replenishment {
                    time: 20,
                    amount: 20
                },
                Replenishment {
                    time: 110,
                    amount: 10
                },
            ]
        );
        assert_eq!(s.capacity(20), 20);
    }

    #[test]
    fn the_fifth_replenishment_merges_into_the_last_and_comes_later() {
        let (c, t) = (40, 1000);
        let mut s = Server::new(c, t, 1, 0);
        let mut now = 0;
        // Wake, run 5 ticks, block: a replenishment each time.
        for i in 0..6 {
            s.unblock(now);
            s.run(now);
            now += 5;
            s.stop(now, true, false);
            assert!(s.queue().len() <= MAX_REPLENISHMENTS, "round {i}");
            assert_eq!(s.sum(), c);
            now += 5;
        }
        assert_eq!(s.queue().len(), MAX_REPLENISHMENTS);
        // The time of no entry moved before the first replenishment's
        // activation plus the period.
        assert!(s.queue().iter().skip(1).all(|r| r.time >= t));
        assert!(s.queue().windows(2).all(|w| w[0].time <= w[1].time));
    }

    #[test]
    fn an_overrun_is_charged_against_the_next_replenishment() {
        let (c, t) = (30, 100);
        let mut s = Server::new(c, t, 1, 0);
        s.unblock(0);
        s.run(0);
        // The thread ran on for 7 ticks past its budget before the kernel
        // looked (a poll of the way out of the kernel).
        s.stop(37, false, false);
        assert!(s.background());
        // The chunk comes back at 100, and the overrun moves it by 7.
        assert_eq!(
            s.queue(),
            &[Replenishment {
                time: 107,
                amount: 30
            }]
        );
        assert_eq!(s.event_change(), Some(Some(107)));
        s.replenish(107);
        assert_eq!(s.capacity(107), 23, "the overrun stays in the usage");
    }

    #[test]
    fn overruns_do_not_amplify_the_budget() {
        // Every period the thread runs 3 ticks past each chunk: the work in
        // a long run stays at the budget per period plus one overrun.
        let (c, t) = (30, 100);
        let mut s = Server::new(c, t, 1, 0);
        let mut now = 0;
        let mut total = 0;
        let mut heap: Option<u64> = None;
        s.unblock(0);
        for _ in 0..200 {
            if let Some(change) = s.event_change() {
                heap = change;
            }
            if let Some(at) = heap.filter(|&at| at <= now) {
                let _ = at;
                heap = None;
                s.replenish(now);
            }
            if s.background() {
                now += 1;
                continue;
            }
            s.run(now);
            // Runs to the end of its budget and 3 ticks past it.
            let len = s.capacity(now) + 3;
            now += len;
            total += len;
            s.stop(now, false, false);
        }
        // Whole run: `now` ticks, in periods of 100; the work per period
        // averages the budget.
        assert!(
            total <= (now / t + 1) * c + 3 * (now / t + 1) / 10 + 3,
            "total {total} in {now} ticks"
        );
    }

    #[test]
    fn a_usage_beyond_two_budgets_is_charged_whole() {
        // C 10 per T 50, and the thread ran 100 ticks before the kernel
        // looked: the passes take 20 of them, and the 80 above shift the next
        // replenishment as an overrun does, so nothing is forgiven.
        let mut s = Server::new(10, 50, 1, 0);
        s.unblock(0);
        s.run(0);
        s.stop(100, false, false);
        assert!(s.background());
        assert_eq!(
            s.queue(),
            &[Replenishment {
                time: 180,
                amount: 10
            }]
        );
        assert_eq!(s.event_change(), Some(Some(180)));
        assert_eq!(s.capacity(179), 0);
    }

    #[test]
    fn time_in_the_background_is_not_charged() {
        let mut s = Server::new(30, 100, 1, 0);
        s.unblock(0);
        s.run(0);
        s.stop(30, false, false);
        assert!(s.background());
        let before = (s.usage(), s.ran());
        s.stop(80, false, false);
        s.stop(90, true, false);
        assert_eq!((s.usage(), s.ran()), before);
    }

    #[test]
    fn a_thread_that_wakes_with_no_capacity_waits_for_the_event() {
        let mut s = Server::new(30, 100, 1, 0);
        s.unblock(0);
        s.run(0);
        s.stop(30, true, false);
        assert!(s.background());
        assert_eq!(s.event_change(), Some(Some(100)));
        s.unblock(50);
        assert!(s.background());
        assert_eq!(s.event_change(), None, "the event stands where it was");
        s.replenish(100);
        assert!(!s.background());
    }

    /// The stint that a block closes ends the budget: the event is armed,
    /// with the overrun in the time of the head.
    #[test]
    fn a_budget_that_ends_at_a_block_asks_for_its_replenishment() {
        let mut s = Server::new(10, 100, 1, 0);
        s.run(0);
        s.stop(12, true, false);
        assert!(s.background());
        assert_eq!(s.event_change(), Some(Some(102)));
    }

    /// The event of a thread that waits gives it its level back before it
    /// wakes, and the wake finds a full budget.
    #[test]
    fn a_replenishment_while_the_thread_waits_ends_the_background() {
        let mut s = Server::new(10, 100, 1, 0);
        s.run(0);
        s.stop(12, true, false);
        assert_eq!(s.event_change(), Some(Some(102)));
        s.replenish(102);
        assert!(!s.background());
        assert_eq!(s.event_change(), None);
        s.unblock(150);
        assert!(!s.background());
        assert_eq!(s.queue()[0].time, 150);
        assert_eq!(s.capacity(150), 8, "the overrun stays in the usage");
    }

    /// The rule of the paper beside the rule of this kernel, over the same
    /// runs of random servers whose stops come late, so that budgets end at
    /// blocks: the queue, the usage and, whenever the thread is ready, the
    /// background are the same at every step. The rules differ in the level
    /// of a waiting thread and in the events that give it back.
    #[test]
    fn an_event_for_a_waiting_thread_gives_it_no_time() {
        let (mut ends_at_block, mut early_returns) = (0u64, 0u64);
        for seed in 1..2000u64 {
            let mut rng = Rng(seed);
            let t = 8 + rng.below(60);
            let c = 1 + rng.below(t / 2);
            let max = 1 + rng.below(MAX_REPLENISHMENTS as u64) as u8;
            let mut new = Server::new(c, t, 1, 0);
            let mut old = Server::new(c, t, 1, 0);
            new.set_max(max);
            old.set_max(max);
            let (mut now, mut ready, mut running) = (0u64, false, false);
            let (mut new_heap, mut old_heap) = (None, None);
            for _ in 0..2000 {
                now += 1 + rng.below(3);
                for (s, heap) in [(&mut new, &mut new_heap), (&mut old, &mut old_heap)] {
                    if let Some(change) = s.event_change() {
                        *heap = change;
                    }
                    if heap.is_some_and(|at| at <= now) {
                        *heap = None;
                        s.replenish(now);
                        if running && !s.background() {
                            s.run(now);
                        }
                    }
                }
                match rng.below(4) {
                    0 if !ready => {
                        ready = true;
                        new.unblock(now);
                        old.unblock(now);
                    }
                    1 if ready && !running && !new.background() => {
                        running = true;
                        new.run(now);
                        old.run(now);
                    }
                    2 if running => {
                        // A preemption.
                        running = false;
                        new.stop(now, false, false);
                        old.stop(now, false, false);
                    }
                    3 if running => {
                        (running, ready) = (false, false);
                        let was = old.background();
                        new.stop(now, true, false);
                        old.stop(now, true, false);
                        if old.background() && !was {
                            // The rule of the paper.
                            old.event = 0;
                            old.armed = 0;
                            old_heap = None;
                            ends_at_block += 1;
                        }
                    }
                    _ => {}
                }
                // The timer of the running thread, which may come late.
                if running && now >= new.exhaust_at() && rng.below(2) == 0 {
                    new.stop(now, false, false);
                    old.stop(now, false, false);
                    if new.background() {
                        running = false;
                    } else {
                        new.run(now);
                        old.run(now);
                    }
                }
                assert_eq!(new.queue(), old.queue(), "seed {seed} at {now}");
                assert_eq!(new.usage(), old.usage(), "seed {seed} at {now}");
                assert_eq!(new.ran(), old.ran(), "seed {seed} at {now}");
                if ready {
                    assert_eq!(new.background(), old.background(), "seed {seed} at {now}");
                } else {
                    early_returns += u64::from(old.background() && !new.background());
                }
            }
        }
        assert!(
            ends_at_block > 1000,
            "budgets ended at blocks: {ends_at_block}"
        );
        assert!(
            early_returns > 1000,
            "waits with the level back: {early_returns}"
        );
    }

    #[test]
    fn a_new_chunk_merges_with_those_that_arrive_while_it_runs() {
        let mut s = Server::new(40, 100, 1, 0);
        s.unblock(0);
        s.run(0);
        s.stop(10, true, false);
        // 10 used: (10, 30) and (100, 10); the thread wakes at 95 and the
        // second chunk arrives within the 30 it can run.
        s.unblock(95);
        assert_eq!(
            s.queue(),
            &[Replenishment {
                time: 95,
                amount: 40
            }]
        );
        assert_eq!(s.capacity(95), 40);
    }

    /// A thread that always has work, alone above the background (the CPU below it is busy and
    /// runs nothing at the level `low`), on one CPU with the switch's own numbers: C = 400 us,
    /// T = 1000 us, 1 tick a microsecond. It runs to the end of its budget and the timer that
    /// ends it comes 2 to 5 ticks late; with `bursts` it also blocks for 1 to 20 ticks after a
    /// burst of 50 to 250 (steps of the switch with a gap in `receive`). Returns the stints at
    /// its own level and, at each end of a stint, how far ahead of it the head of the queue
    /// stood.
    fn overloaded(periods: u64, bursts: bool, seed: u64) -> (Vec<(u64, u64)>, u64) {
        const C: u64 = 400;
        const T: u64 = 1000;
        let mut rng = Rng(seed | 1);
        let mut s = Server::new(C, T, 1, 0);
        let mut now = 0u64;
        let mut stints: Vec<(u64, u64)> = Vec::new();
        let mut farthest = 0u64;
        let mut heap: Option<u64> = None;
        s.unblock(now);
        while (stints.len() as u64) < periods * 2 && now < periods * T * 3 {
            if s.background() {
                // Ready and kept off the CPU: the replenishment event is the head's time.
                if let Some(change) = s.event_change() {
                    heap = change;
                }
                let at = heap.expect("a thread in the background has an event");
                now = now.max(at);
                heap = None;
                s.replenish(now);
                if let Some(change) = s.event_change() {
                    heap = change;
                }
                continue;
            }
            s.run(now);
            let began = now;
            let burst = if bursts {
                50 + rng.below(201)
            } else {
                u64::MAX / 4
            };
            let cap = s.capacity(now);
            if burst >= cap {
                // To the end of the budget, and the timer that ends it is late.
                now = s.exhaust_at() + 2 + rng.below(4);
                s.stop(now, false, false);
            } else {
                now += burst;
                s.stop(now, true, false);
                stints.push((began, now));
                now += 1 + rng.below(20);
                s.unblock(now);
                farthest = farthest.max(s.queue()[0].time.saturating_sub(now));
                continue;
            }
            stints.push((began, now));
            farthest = farthest.max(s.queue()[0].time.saturating_sub(now));
        }
        (stints, farthest)
    }

    /// The least time the stints give in a window of `window` ticks that starts between `from`
    /// and `to`. The time at its own level before `x` is a line that bends at the ends of the
    /// stints, so the least of a window lies where one of its edges is at an end.
    fn least_in_windows(stints: &[(u64, u64)], from: u64, to: u64, window: u64) -> u64 {
        let mut before = Vec::with_capacity(stints.len() + 1);
        let mut total = 0;
        before.push(0);
        for &(a, b) in stints {
            total += b - a;
            before.push(total);
        }
        // The time at its own level before `x`.
        let upto = |x: u64| -> u64 {
            let at = stints.partition_point(|&(_, b)| b <= x);
            let partial = stints
                .get(at)
                .map_or(0, |&(a, b)| x.min(b).saturating_sub(a));
            before[at] + partial
        };
        let mut least = u64::MAX;
        for &(a, b) in stints {
            for edge in [a, b, a.saturating_sub(window), b.saturating_sub(window)] {
                if edge >= from && edge + window <= to {
                    least = least.min(upto(edge + window) - upto(edge));
                }
            }
        }
        least
    }

    /// A thread whose demand passes its budget, that never blocks (the kernel's own rules, on the
    /// numbers of the switch, #877): in every window of one period it runs at its own level for the
    /// budget less the overrun that moved the head, and the head of the queue never stands more
    /// than one period ahead of the end of a stint.
    #[test]
    fn a_thread_that_always_wants_more_than_its_budget_gets_it_in_every_window_of_a_period() {
        for seed in 1..6u64 {
            let (stints, farthest) = overloaded(10_000, false, seed);
            assert!(stints.len() >= 10_000, "{} stints", stints.len());
            let end = stints.last().map(|s| s.1).unwrap();
            let one = least_in_windows(&stints, 1000, end - 1000, 1000);
            assert!(
                one >= 400 - 40,
                "seed {seed}: the least in a window of 1 ms is {one} of 400"
            );
            assert!(
                farthest <= 1000,
                "seed {seed}: the head stood {farthest} ahead"
            );
        }
    }

    /// The same thread when it blocks for a few ticks after each burst of a step (the switch with
    /// its steps and a gap in `receive`): the chunks come back one period after each activation,
    /// so a window of one period can hold much less than the budget (the least seen is about 150
    /// of 400 ticks, 455 of 800 in two periods, 1 560 of 2 000 in five, 3 440 of 4 000 in ten):
    /// the rules promise at most C in a window of T and the rate C / T over a long time, and the
    /// shortfall of a window stays about one and a half budgets. The head never stands more than
    /// one period ahead.
    #[test]
    fn a_thread_that_blocks_between_steps_keeps_its_rate_and_its_head_close() {
        for seed in 1..6u64 {
            let (stints, farthest) = overloaded(10_000, true, seed);
            assert!(stints.len() >= 10_000, "{} stints", stints.len());
            let end = stints.last().map(|s| s.1).unwrap();
            for (periods, least) in [(2u64, 400u64), (5, 1_400), (10, 3_200)] {
                let got = least_in_windows(&stints, 1000, end - periods * 1000, periods * 1000);
                assert!(
                    got >= least,
                    "seed {seed}: the least in a window of {periods} ms is {got}, wanted {least}"
                );
            }
            assert!(
                farthest <= 1000,
                "seed {seed}: the head stood {farthest} ahead"
            );
        }
    }

    /// The least a thread that blocks between steps gets in windows of 1, 2, 5 and 10 periods,
    /// printed for the report (`cargo test -p kcore least_of_a_thread -- --ignored --nocapture`).
    #[test]
    #[ignore]
    fn least_of_a_thread_that_blocks_between_steps() {
        for seed in 1..6u64 {
            let (stints, farthest) = overloaded(10_000, true, seed);
            let end = stints.last().map(|s| s.1).unwrap();
            let least: Vec<u64> = [1, 2, 5, 10]
                .iter()
                .map(|&n| least_in_windows(&stints, 1000, end - n * 1000, n * 1000))
                .collect();
            println!(
                "seed {seed}: least of 1, 2, 5, 10 periods {least:?}, head ahead at most {farthest}"
            );
        }
    }

    #[test]
    fn a_budget_that_never_comes_back_is_caught() {
        // The same run as the first one: a replenishment that is never
        // applied leaves the thread in the background for good.
        let (c, t) = (30, 100);
        let (fg, _, _) = simulate(c, t, 5, 5_000, 1, false);
        let total: u64 = fg.iter().map(|&x| u64::from(x)).sum();
        assert!(
            total > 2 * c,
            "the thread ran {total} ticks: its budget never came back"
        );
    }
}
