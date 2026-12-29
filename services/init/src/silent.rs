// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lines init prints when the watchdog finds a service silent, before it kills it: what the
//! kernel says of the service's thread and of the console driver's thread, and of their time
//! budgets, at the moment of the finding. They tell a thread that waits for a reply no one sends
//! (`AwaitingReply` or `Sending`, with the driver in `Receiving`), a thread that is ready and
//! gets no CPU (`Ready` at a low level, or a driver whose time `ran` stands still between two
//! findings), and a clock that jumped (init's reading and how late its expiry was handled).
//!
//! The place of the thread (`object_info` THREAD_PLACE: its CPU, what the CPU does, whether a wake
//! command stands for it) is read at the nudge and at the silence, and the line tells both in
//! words, with a verdict that a wake-up is lost only by the rule of `judge`. The timers of the
//! thread's CPU (`object_info` CPU_TIMERS) are read at the nudge and at the silence too, and
//! `firing` tells from them whether the timer of the service's heartbeat waits, was not armed or
//! is missing. What a blocked thread
//! waits on the kernel does not give init: the state says whether it waits for a request to be
//! taken or for a reply, and names no one.
//!
//! This module only renders values; `serve.rs` reads them and prints.

use abi::{
    BUDGET_FREE, BUDGET_FULL, BUDGET_GONE, CpuTimers, PLACE_BELL, PLACE_IDLE, PLACE_POLLING,
    PlaceState, ThreadPlace, ThreadState,
};
use core::fmt;

/// What `object_info` gives of a thread, with its time in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadLook {
    pub state: ThreadState,
    pub base: u8,
    pub level: u8,
    /// The time the thread has run, and the times a higher level took it off the CPU.
    pub ran_us: u64,
    pub preempts: u64,
}

/// What `object_info` gives of a time budget, in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetLook {
    pub name: &'static str,
    pub budget_us: u64,
    pub period_us: u64,
    pub left_us: u64,
    pub low: u64,
    pub state: u64,
    pub overruns: u64,
    pub pending: u64,
}

impl BudgetLook {
    /// A place to fill.
    pub const EMPTY: BudgetLook = BudgetLook {
        name: "",
        budget_us: 0,
        period_us: 0,
        left_us: 0,
        low: 0,
        state: BUDGET_FREE,
        overruns: 0,
        pending: 0,
    };
}

/// One thread of the report: the record, its role and what was read.
pub struct Look<'a> {
    pub name: &'a str,
    /// "silent service" or "console driver".
    pub role: &'a str,
    /// The CPUs the record asks for (a mask).
    pub cpus: u64,
    /// Init's clock and the lateness of the expiry, on the line of the silent service.
    pub moment: Option<Moment>,
    /// None when init holds no handle to the thread or the call failed.
    pub thread: Option<ThreadLook>,
    pub budgets: &'a [BudgetLook],
    /// What init knows besides the thread: its refused HEARTBEATs, the service's channel and
    /// the CPUs' sleep. Only the line of a silent service has it.
    pub diag: Option<Diag<'a>>,
}

/// What a CPU counts of its time, in microseconds (`object_info` CPU).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuSleep {
    /// The time since the CPU started, and the time it slept in `wfi`.
    pub since_us: u64,
    pub idle_us: u64,
}

/// The CPUs whose sleep the line of a silent service tells.
pub const DIAG_CPUS: usize = 32;

/// What init noted at the first miss of a service, when it sent the nudge: its own clock and what
/// each CPU counted then. The line of the silence tells the sleep of each CPU since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nudged {
    pub at_us: u64,
    pub up: usize,
    pub cpus: [CpuSleep; DIAG_CPUS],
    /// Where the service's thread stood then (`object_info` THREAD_PLACE), None when init could
    /// not read it.
    pub place: Option<PlaceReading>,
    /// The timers of that thread's CPU then, None when init could not read them.
    pub timers: Option<TimersReading>,
}

impl Nudged {
    /// The sleep of CPU `n` and the time it ran since the nudge, given what it counts now. None
    /// for a CPU not noted at the nudge.
    pub fn window(&self, n: usize, now: CpuSleep) -> Option<CpuSleep> {
        let then = *self.cpus[..self.up].get(n)?;
        Some(CpuSleep {
            since_us: now.since_us.saturating_sub(then.since_us),
            idle_us: now.idle_us.saturating_sub(then.idle_us),
        })
    }
}

/// The state of the service's channel (`object_info` CHANNEL): requests queued and receivers
/// waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelLook {
    pub queued: u64,
    pub receivers: u64,
}

/// What init adds to the line of a silent service, to tell where its sign of life got lost: a
/// service whose HEARTBEATs init refused (the count and the instant of the last answered 0), a
/// channel with a request queued or no receiver, a CPU that slept through the service's deadline.
pub struct Diag<'a> {
    /// The instants of the service's REGISTER and of the last answer to a CONNECT init held back
    /// (the watchdog counts from the first and stands while init holds a CONNECT of the service).
    pub registered_us: Option<u64>,
    pub connect_answered_us: Option<u64>,
    /// How long a CONNECT of the service has been held back, when one still is: a service whose
    /// watchdog was paused for it and found silent after the bound of the pause.
    pub held_us: Option<u64>,
    pub refused: u32,
    pub last_beat_us: Option<u64>,
    /// None when init holds no channel to the service or the call failed.
    pub channel: Option<ChannelLook>,
    /// The CPU init runs on, and what each CPU of the machine counts, in the order of its number.
    pub init_cpu: Option<u64>,
    pub cpus: &'a [CpuSleep],
    /// What init noted when it sent the nudge, None when none went.
    pub nudged: Option<Nudged>,
    /// Where the service's thread stands, read at the nudge and at the silence.
    pub place: Option<PlaceLook>,
    /// The timers of the thread's CPU at the silence.
    pub timers: Option<TimersLook>,
}

/// One reading of `object_info` THREAD_PLACE with init's counter before and after the call, in
/// ticks: the kernel read its words between the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaceReading {
    pub place: ThreadPlace,
    pub before: u64,
    pub after: u64,
}

/// One reading of the timers of a CPU (`object_info` CPU_TIMERS) with init's counter, in ticks,
/// just before the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimersReading {
    pub cpu: u64,
    pub at: u64,
    pub timers: CpuTimers,
}

/// What init knows of a silent service's heartbeat, to judge the timers of its CPU by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beat {
    /// The level of the heartbeat's timer: the service's base level.
    pub level: u8,
    /// The time by which the next heartbeat's timer expires, in ticks: a period after the
    /// last heartbeat, or after REGISTER with none. None when init knows neither.
    pub due: Option<u64>,
    /// The service's thread waits in receive with nothing queued in its channel: no expiry
    /// has reached it. None when init could not read the thread or the channel.
    pub waits: Option<bool>,
    /// The HEARTBEATs init refused. A refused beat leaves `due` behind the service's own
    /// timer, so it says nothing of an entry.
    pub refused: u32,
    /// How long ago a deadline must have passed to count as not armed, in ticks: a younger
    /// one may be in the middle of its expiry.
    pub min_age: u64,
}

/// What the timers of the CPU say of the service's heartbeat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Firing {
    /// The expiry is known to the kernel and waits: the service's level is pending. Another
    /// timer of the same level in transit reads the same way, mostly on init's own CPU while
    /// init runs at 63; the numbers beside the verdict let a reader judge.
    Waits,
    /// The same deadline, passed `Beat::min_age` ago or more, in both readings, and the CPU's
    /// timer off or armed for a later time.
    NotArmed,
    /// The heartbeat is due, none reached the service, and no timer of the CPU stands at or
    /// before the time it was due. A send or an arming that failed inside the service looks
    /// the same; the service's own line for the nudge (send_errors, last_arm) tells them apart.
    NoEntry,
    /// The timers show nothing amiss.
    InOrder,
    /// The two readings disagree, a deadline is just passing, or init lacks what it needs to
    /// judge the beat.
    Unclear,
}

fn firing_of(r: &TimersReading, beat: &Beat) -> Firing {
    let t = &r.timers;
    if t.pending & (1 << (beat.level & 63)) != 0 {
        return Firing::Waits;
    }
    if t.nearest != 0 && t.nearest <= r.at {
        return if t.armed == 0 || t.armed > t.nearest {
            Firing::NotArmed
        } else {
            Firing::Unclear
        };
    }
    match (beat.due, beat.waits) {
        (Some(due), Some(waits)) if beat.refused == 0 => {
            if waits && due <= r.at && (t.nearest == 0 || t.nearest > due) {
                Firing::NoEntry
            } else {
                Firing::InOrder
            }
        }
        _ => Firing::Unclear,
    }
}

/// The verdict of two readings taken one after the other: what both say, else `Unclear`.
pub fn firing(first: &TimersReading, second: &TimersReading, beat: &Beat) -> Firing {
    let (a, b) = (firing_of(first, beat), firing_of(second, beat));
    let old = |r: &TimersReading| r.at.saturating_sub(r.timers.nearest) >= beat.min_age;
    let lasted = first.timers.nearest == second.timers.nearest && old(first) && old(second);
    if a != b || (a == Firing::NotArmed && !lasted) {
        Firing::Unclear
    } else {
        a
    }
}

impl fmt::Display for Firing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Firing::Waits => "firing waits",
            Firing::NotArmed => "not armed",
            Firing::NoEntry => "no entry",
            Firing::InOrder => "in order",
            Firing::Unclear => "unclear",
        })
    }
}

/// The timers of the silent service's CPU as the line tells them.
#[derive(Clone, Copy)]
pub struct TimersLook {
    /// Read at the silence, one after the other.
    pub first: TimersReading,
    pub second: TimersReading,
    pub beat: Beat,
    /// Counter ticks to microseconds.
    pub to_us: fn(u64) -> u64,
}

/// The words of one reading: `cpu C, pending 0xM, nearest <when>, armed <when>, cleanup top L
/// of Q items`.
struct Timers<'a>(&'a TimersReading, fn(u64) -> u64);

/// A deadline against the reading's clock.
struct Due {
    deadline: u64,
    at: u64,
    to_us: fn(u64) -> u64,
}

impl fmt::Display for Due {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.deadline {
            0 => f.write_str("none"),
            d if d > self.at => write!(f, "in {}", Ms((self.to_us)(d - self.at))),
            d => write!(f, "passed {} ago", Ms((self.to_us)(self.at - d))),
        }
    }
}

impl fmt::Display for Timers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Timers(r, to_us) = *self;
        let due = |deadline| Due {
            deadline,
            at: r.at,
            to_us,
        };
        write!(
            f,
            "cpu {}, pending {:#x}, nearest {}, armed {}, cleanup top {} of {}",
            r.cpu,
            r.timers.pending,
            due(r.timers.nearest),
            due(r.timers.armed),
            r.timers.cleanup_top,
            r.timers.cleanup_len
        )
    }
}

/// The least time between the two readings that may call a wake-up lost, in microseconds: more than two
/// of the windows in which a busy CPU serves a section of the commands for ordinary programs
/// (abi::INFO_THREAD_PLACE).
pub const STUCK_GAP_US: u64 = 25_000;

/// The time a timer has to be overdue before the line of a silent service calls it so.
pub const OVERDUE_US: u64 = 10_000;

/// What the two readings of a thread's place say of a wake-up that did not arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Both readings are at least `STUCK_GAP_US` apart, give the wake standing with the same
    /// flags, and the CPU served no commands between them: the command stood that long.
    Stuck(Picture),
    /// The two readings do not meet that rule: the thread was woken, or never waited on a
    /// standing wake-up.
    NotStuck,
    /// The rule cannot be applied: a reading is missing, or the two are too close.
    Unjudged(&'static str),
}

/// Which loss of a wake-up a `Stuck` verdict looks like, from the second reading
/// (abi::INFO_THREAD_PLACE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Picture {
    /// A thread stands in the queues to its CPU, the bell was rung and the CPU sleeps in `wfi`:
    /// no SGI was sent or none arrived.
    BellRungCpuAsleep,
    /// A thread stands in the queues, the bell is clear and the CPU did not serve the commands:
    /// the poll took the bell and no drain followed.
    BellTakenNoDrain,
    /// Nothing stands in the queues to the CPU: the command was lost at the sender.
    NotQueued,
    /// A thread stands in the queues in a way the three above do not describe.
    Other,
}

/// The rule for a wake-up that is lost (the description of abi::INFO_THREAD_PLACE, decision
/// tasks/2026-11-20-thread-place-kernel-decision.md, M4): stuck only when two readings at least
/// `min_gap_ticks` (25 ms) apart both give the wake standing, the same command flags, and the
/// second reading's ticks since the CPU served its commands are at least the first's plus the time
/// between them. Nothing else is called stuck: a single reading of the wake standing is the way
/// every wake-up from another CPU passes.
pub fn judge(
    first: Option<&PlaceReading>,
    second: Option<&PlaceReading>,
    min_gap_ticks: u64,
) -> Verdict {
    let (Some(first), Some(second)) = (first, second) else {
        return Verdict::Unjudged("a reading is missing");
    };
    // The kernel read its words after the first call began and before the second ended; between
    // the end of the first call and the start of the second is a time it certainly let pass.
    let gap = second.before.saturating_sub(first.after);
    if gap < min_gap_ticks {
        return Verdict::Unjudged("the readings are less than 25 ms apart");
    }
    let (a, b) = (&first.place, &second.place);
    let standing = a.state == Some(PlaceState::WakeStanding)
        && b.state == Some(PlaceState::WakeStanding)
        && a.cmds == b.cmds
        && b.drained_ticks >= a.drained_ticks.saturating_add(gap);
    if !standing {
        return Verdict::NotStuck;
    }
    Verdict::Stuck(if b.queued == 0 {
        Picture::NotQueued
    } else if b.cpu_flags & PLACE_BELL != 0
        && b.cpu_flags & PLACE_IDLE != 0
        && b.cpu_flags & PLACE_POLLING == 0
    {
        Picture::BellRungCpuAsleep
    } else if b.cpu_flags & PLACE_BELL == 0 {
        Picture::BellTakenNoDrain
    } else {
        Picture::Other
    })
}

/// The two readings of a silent service's thread, to print, and what is needed to judge and to
/// convert them.
#[derive(Clone, Copy)]
pub struct PlaceLook {
    pub first: Option<PlaceReading>,
    pub second: Option<PlaceReading>,
    /// The ticks of `STUCK_GAP_US`.
    pub min_gap_ticks: u64,
    /// Counter ticks to microseconds.
    pub to_us: fn(u64) -> u64,
}

/// The flags of the commands of a thread as words, `none` for 0.
struct Flags(u64);

impl fmt::Display for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: [(u64, &str); 6] = [
            (1, "wake"),
            (2, "start"),
            (4, "unpark"),
            (8, "level"),
            (16, "boost"),
            (32, "end"),
        ];
        if self.0 == 0 {
            return f.write_str("none");
        }
        let mut first = true;
        for (bit, name) in NAMES {
            if self.0 & bit != 0 {
                write!(f, "{}{name}", if first { "" } else { "+" })?;
                first = false;
            }
        }
        let rest = self.0 & !63;
        if rest != 0 {
            write!(f, "{}{rest:#x}", if first { "" } else { "+" })?;
        }
        Ok(())
    }
}

fn place_name(state: Option<PlaceState>) -> &'static str {
    match state {
        Some(PlaceState::Stopped) => "stopped",
        Some(PlaceState::Running) => "running",
        Some(PlaceState::Ready) => "ready in the queue of its cpu",
        Some(PlaceState::Waiting) => "waiting in a channel",
        Some(PlaceState::WakeStanding) => "wait over, wake command standing for its cpu",
        Some(PlaceState::WakeTaken) => "wait over, wake taken and not yet served",
        Some(PlaceState::Parked) => "parked",
        Some(PlaceState::Ended) => "ended",
        None => "in a place this init does not know",
    }
}

fn cpu_name(flags: u64) -> &'static str {
    match (flags & PLACE_IDLE != 0, flags & PLACE_POLLING != 0) {
        (false, _) => "awake",
        (true, true) => "idle polling",
        (true, false) => "idle in wfi",
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verdict::Stuck(p) => write!(
                f,
                "stuck, {}",
                match p {
                    Picture::BellRungCpuAsleep =>
                        "picture: bell rung, cpu asleep in wfi, no SGI sent or arrived",
                    Picture::BellTakenNoDrain =>
                        "picture: bell taken by the poll, commands not served",
                    Picture::NotQueued =>
                        "picture: no thread queued to the cpu, command lost at the sender",
                    Picture::Other => "picture: a thread queued, none of the known pictures",
                }
            ),
            Verdict::NotStuck => f.write_str("not stuck"),
            Verdict::Unjudged(why) => write!(f, "not judged, {why}"),
        }
    }
}

impl fmt::Display for PlaceLook {
    /// `; place at the nudge: cpu C, <state>, cmds <flags>, queued Q, cpu <idle|awake>, bell
    /// <rung|clear>, level L for S ms, drained D ms ago; place now: ...; place verdict: <verdict>`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = |ticks| Ms((self.to_us)(ticks));
        for (when, reading) in [("at the nudge", &self.first), ("now", &self.second)] {
            match reading {
                None => write!(f, "; place {when}: unknown")?,
                Some(r) => {
                    let p = &r.place;
                    write!(
                        f,
                        "; place {when}: cpu {}, {}, cmds {}, queued {}, cpu {}, bell {}, level {} for {}, drained {} ago",
                        p.cpu,
                        place_name(p.state),
                        Flags(p.cmds),
                        p.queued,
                        cpu_name(p.cpu_flags),
                        if p.cpu_flags & PLACE_BELL != 0 {
                            "rung"
                        } else {
                            "clear"
                        },
                        p.level,
                        ms(p.stint_ticks),
                        ms(p.drained_ticks)
                    )?;
                }
            }
        }
        let verdict = judge(
            self.first.as_ref(),
            self.second.as_ref(),
            self.min_gap_ticks,
        );
        write!(f, "; place verdict: {verdict}")
    }
}

/// Microseconds as `S.mmm ms`.
struct Ms(u64);

impl fmt::Display for Ms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:03} ms", self.0 / 1000, self.0 % 1000)
    }
}

impl fmt::Display for Diag<'_> {
    /// `; registered at T ms|never; held connect answered at T ms|never; heartbeats refused R, last accepted at T ms|never; channel queued Q, receivers V|unknown;
    /// init on cpu C; nudged at T ms; cpu 0 slept I of S ms, W of U ms since the nudge; cpu 1 ...`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (what, us) in [
            ("registered", self.registered_us),
            ("held connect answered", self.connect_answered_us),
        ] {
            match us {
                Some(us) => write!(f, "; {what} at {}", Ms(us))?,
                None => write!(f, "; {what} never")?,
            }
        }
        if let Some(us) = self.held_us {
            write!(f, "; connect held {}", Ms(us))?;
        }
        write!(f, "; heartbeats refused {}, last accepted ", self.refused)?;
        match self.last_beat_us {
            Some(us) => write!(f, "at {}", Ms(us))?,
            None => f.write_str("never")?,
        }
        match self.channel {
            Some(c) => write!(
                f,
                "; channel queued {}, receivers {}",
                c.queued, c.receivers
            )?,
            None => f.write_str("; channel unknown")?,
        }
        match self.init_cpu {
            Some(cpu) => write!(f, "; init on cpu {cpu}")?,
            None => f.write_str("; init on cpu ?")?,
        }
        if let Some(n) = &self.nudged {
            write!(f, "; nudged at {}", Ms(n.at_us))?;
        }
        if let Some(place) = &self.place {
            write!(f, "{place}")?;
        }
        if let Some(look) = &self.timers {
            if let Some(then) = self.nudged.and_then(|n| n.timers) {
                write!(f, "; timers at the nudge: {}", Timers(&then, look.to_us))?;
            }
            write!(
                f,
                "; timers now: {}; timer verdict: {}",
                Timers(&look.second, look.to_us),
                firing(&look.first, &look.second, &look.beat)
            )?;
        }
        for (n, c) in self.cpus.iter().enumerate() {
            write!(f, "; cpu {n} slept {} of {}", Ms(c.idle_us), Ms(c.since_us))?;
            if let Some(w) = self.nudged.and_then(|nudged| nudged.window(n, *c)) {
                write!(
                    f,
                    ", {} of {} since the nudge",
                    Ms(w.idle_us),
                    Ms(w.since_us)
                )?;
            }
        }
        Ok(())
    }
}

/// Init's clock and the lateness of the expiry that found the service silent.
pub struct Moment {
    pub now_us: u64,
    /// How long after its deadline the second expiry was handled.
    pub late_us: u64,
    /// The times in a row an expiry came too late to judge (`Watched::late`).
    pub late_count: u32,
}

fn state_name(state: ThreadState) -> StateName {
    StateName(state)
}

struct StateName(ThreadState);

impl fmt::Display for StateName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ThreadState::Stopped => f.write_str("stopped"),
            ThreadState::Ready => f.write_str("ready"),
            ThreadState::Running => f.write_str("running"),
            ThreadState::Receiving => f.write_str("receiving"),
            ThreadState::Sending => f.write_str("sending (request queued)"),
            ThreadState::AwaitingReply => f.write_str("awaiting a reply"),
            ThreadState::Ended => f.write_str("ended"),
            ThreadState::Parked => f.write_str("parked"),
            ThreadState::Unknown(code) => write!(f, "state {code}"),
        }
    }
}

fn budget_state(state: u64) -> &'static str {
    match state {
        BUDGET_FREE => "free",
        BUDGET_FULL => "full",
        BUDGET_GONE => "gone",
        _ => "?",
    }
}

impl fmt::Display for Moment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "at {}.{:03} ms, expiry {}.{:03} ms late, late {} times in a row",
            self.now_us / 1000,
            self.now_us % 1000,
            self.late_us / 1000,
            self.late_us % 1000,
            self.late_count
        )
    }
}

impl fmt::Display for Look<'_> {
    /// `init: <name> <role> [<moment>]: thread <state> base B level L cpus 0xM ran N us preempts P;
    /// budget <name> left L of C us per T us, <state>, low V, overruns O, pending Q`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "init: {} {}", self.name, self.role)?;
        if let Some(moment) = &self.moment {
            write!(f, " {moment}")?;
        }
        f.write_str(": ")?;
        match self.thread {
            Some(t) => write!(
                f,
                "thread {} base {} level {} cpus {:#x} ran {} us preempts {}",
                state_name(t.state),
                t.base,
                t.level,
                self.cpus,
                t.ran_us,
                t.preempts
            )?,
            None => write!(f, "thread unknown, cpus {:#x}", self.cpus)?,
        }
        for b in self.budgets {
            write!(
                f,
                "; budget {} left {} of {} us per {} us, {}, low {}, overruns {}, pending {}",
                b.name,
                b.left_us,
                b.budget_us,
                b.period_us,
                budget_state(b.state),
                b.low,
                b.overruns,
                b.pending
            )?;
        }
        if let Some(diag) = &self.diag {
            write!(f, "{diag}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::{String, ToString};

    fn thread(state: ThreadState) -> ThreadLook {
        ThreadLook {
            state,
            base: 50,
            level: 32,
            ran_us: 1234,
            preempts: 7,
        }
    }

    const SERVE: BudgetLook = BudgetLook {
        name: "serve",
        budget_us: 75,
        period_us: 5000,
        left_us: 20,
        low: 32,
        state: BUDGET_GONE,
        overruns: 63,
        pending: 2,
    };

    #[test]
    fn the_line_of_a_silent_service_names_state_levels_time_and_budget() {
        let budgets = [SERVE];
        let look = Look {
            name: "tty",
            role: "silent service",
            cpus: 1,
            moment: Some(Moment {
                now_us: 52_123_456,
                late_us: 3_200,
                late_count: 0,
            }),
            thread: Some(thread(ThreadState::AwaitingReply)),
            budgets: &budgets,
            diag: None,
        };
        assert_eq!(
            look.to_string(),
            "init: tty silent service at 52123.456 ms, expiry 3.200 ms late, late 0 times in a row: \
             thread awaiting a reply base 50 level 32 cpus 0x1 \
             ran 1234 us preempts 7; budget serve left 20 of 75 us per 5000 us, gone, low 32, \
             overruns 63, pending 2"
        );
    }

    #[test]
    fn every_state_has_a_word_and_a_thread_that_could_not_be_read_says_so() {
        let mut seen = String::new();
        for state in [
            ThreadState::Stopped,
            ThreadState::Ready,
            ThreadState::Running,
            ThreadState::Receiving,
            ThreadState::Sending,
            ThreadState::AwaitingReply,
            ThreadState::Ended,
            ThreadState::Parked,
            ThreadState::Unknown(9),
        ] {
            let look = Look {
                name: "uart",
                role: "console driver",
                cpus: 2,
                moment: None,
                thread: Some(thread(state)),
                budgets: &[],
                diag: None,
            };
            let line = look.to_string();
            assert!(!seen.contains(&line));
            seen.push_str(&line);
            assert!(line.starts_with("init: uart console driver: thread "));
            assert!(!line.contains("budget"));
        }
        let unknown = Look {
            name: "uart",
            role: "console driver",
            cpus: 2,
            moment: None,
            thread: None,
            budgets: &[],
            diag: None,
        };
        assert_eq!(
            unknown.to_string(),
            "init: uart console driver: thread unknown, cpus 0x2"
        );
    }

    #[test]
    fn the_budget_states_and_the_clock_are_written_out() {
        assert_eq!(budget_state(BUDGET_FREE), "free");
        assert_eq!(budget_state(BUDGET_FULL), "full");
        assert_eq!(budget_state(BUDGET_GONE), "gone");
        assert_eq!(budget_state(9), "?");
        let moment = Moment {
            now_us: 52_123_456,
            late_us: 3_200,
            late_count: 2,
        };
        assert_eq!(
            moment.to_string(),
            "at 52123.456 ms, expiry 3.200 ms late, late 2 times in a row"
        );
    }

    #[test]
    fn two_budgets_are_two_clauses_on_the_one_line() {
        let two = [
            SERVE,
            BudgetLook {
                name: "work",
                ..SERVE
            },
        ];
        let look = Look {
            name: "x",
            role: "silent service",
            cpus: 3,
            moment: None,
            thread: Some(thread(ThreadState::Ready)),
            budgets: &two,
            diag: None,
        };
        let line = look.to_string();
        assert_eq!(line.matches("; budget ").count(), 2);
        assert!(!line.contains('\n'));
    }

    /// The planted fault of path 3 and 7: HEARTBEATs refused, a request queued with no receiver,
    /// and a CPU that slept through the deadline, all on the one line of the silent service.
    #[test]
    fn the_line_of_a_silent_service_adds_the_refusals_the_channel_and_the_sleep_of_the_cpus() {
        let budgets = [SERVE];
        let cpus = [
            CpuSleep {
                since_us: 1_666_399_000,
                idle_us: 1_600_000_500,
            },
            CpuSleep {
                since_us: 1_660_000_000,
                idle_us: 12,
            },
        ];
        let look = Look {
            name: "tty",
            role: "silent service",
            cpus: 1,
            moment: Some(Moment {
                now_us: 1_666_399,
                late_us: 2_050,
                late_count: 0,
            }),
            thread: Some(thread(ThreadState::Receiving)),
            budgets: &budgets,
            diag: Some(Diag {
                registered_us: Some(1_000),
                connect_answered_us: Some(1_400_000),
                held_us: None,
                refused: 3,
                last_beat_us: Some(1_100_250),
                channel: Some(ChannelLook {
                    queued: 1,
                    receivers: 0,
                }),
                init_cpu: Some(1),
                cpus: &cpus,
                nudged: None,
                place: None,
                timers: None,
            }),
        };
        let line = look.to_string();
        assert!(line.starts_with("init: tty silent service at 1666.399 ms, "));
        assert!(line.ends_with(
            "pending 2; registered at 1.000 ms; held connect answered at 1400.000 ms; \
             heartbeats refused 3, last accepted at 1100.250 ms; \
             channel queued 1, receivers 0; init on cpu 1; \
             cpu 0 slept 1600000.500 ms of 1666399.000 ms; cpu 1 slept 0.012 ms of 1660000.000 ms"
        ));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn what_init_could_not_read_is_said_so_and_a_boot_with_no_fault_prints_none_of_it() {
        let diag = Diag {
            registered_us: None,
            connect_answered_us: None,
            held_us: None,
            refused: 0,
            last_beat_us: None,
            channel: None,
            init_cpu: None,
            cpus: &[],
            nudged: None,
            place: None,
            timers: None,
        };
        assert_eq!(
            diag.to_string(),
            "; registered never; held connect answered never; heartbeats refused 0, last accepted never; channel unknown; init on cpu ?"
        );
        // The line of the console driver has no `diag`: no new words there.
        let driver = Look {
            name: "uart",
            role: "console driver",
            cpus: 2,
            moment: None,
            thread: None,
            budgets: &[],
            diag: None,
        };
        assert!(!driver.to_string().contains("heartbeats"));
    }

    /// The planted fault of the window: CPU 1 slept 200 ms of the 250 ms between the nudge and the
    /// silence, CPU 0 slept none of it, and a CPU that came up after the nudge has no window.
    #[test]
    fn the_line_tells_the_sleep_of_each_cpu_since_the_nudge() {
        let at = |since_us, idle_us| CpuSleep { since_us, idle_us };
        let mut then = [at(0, 0); DIAG_CPUS];
        then[0] = at(2_000_000, 88_000);
        then[1] = at(1_950_000, 190_000);
        let nudged = Nudged {
            timers: None,
            at_us: 2_133_940,
            up: 2,
            cpus: then,
            place: None,
        };
        let now = [
            at(2_250_100, 88_107),
            at(2_200_300, 390_926),
            at(2_337_623, 643_436),
        ];
        assert_eq!(nudged.window(0, now[0]), Some(at(250_100, 107)));
        assert_eq!(nudged.window(1, now[1]), Some(at(250_300, 200_926)));
        assert_eq!(nudged.window(2, now[2]), None);
        assert_eq!(
            nudged.window(0, at(1, 1)),
            Some(at(0, 0)),
            "a counter that reads lower saturates at 0"
        );
        let diag = Diag {
            timers: None,
            registered_us: None,
            connect_answered_us: None,
            held_us: None,
            refused: 0,
            last_beat_us: None,
            channel: None,
            init_cpu: Some(0),
            cpus: &now,
            nudged: Some(nudged),
            place: None,
        };
        assert_eq!(
            diag.to_string(),
            "; registered never; held connect answered never; heartbeats refused 0, last accepted never; channel unknown; init on cpu 0; \
             nudged at 2133.940 ms; \
             cpu 0 slept 88.107 ms of 2250.100 ms, 0.107 ms of 250.100 ms since the nudge; \
             cpu 1 slept 390.926 ms of 2200.300 ms, 200.926 ms of 250.300 ms since the nudge; \
             cpu 2 slept 643.436 ms of 2337.623 ms"
        );
    }

    fn reading(
        state: PlaceState,
        cmds: u64,
        queued: u64,
        cpu_flags: u64,
        drained: u64,
        before: u64,
    ) -> PlaceReading {
        PlaceReading {
            place: ThreadPlace {
                cpu: 1,
                state: Some(state),
                cmds,
                level: 0,
                cpu_flags,
                drained_ticks: drained,
                stint_ticks: 12_345,
                queued,
            },
            before,
            after: before + 3,
        }
    }

    const GAP: u64 = STUCK_GAP_US;

    /// The pictures of the lost wake-up of abi::INFO_THREAD_PLACE: two readings 250 ms apart, the
    /// wake standing with the same flags and no drain in between.
    #[test]
    fn two_readings_of_a_standing_wake_that_no_drain_served_are_stuck_with_their_picture() {
        let at = |flags, queued| {
            (
                reading(PlaceState::WakeStanding, 1, queued, flags, 100, 1_000),
                reading(
                    PlaceState::WakeStanding,
                    1,
                    queued,
                    flags,
                    100 + 250_000,
                    251_000,
                ),
            )
        };
        let (a, b) = at(PLACE_IDLE | PLACE_BELL, 1);
        assert_eq!(
            judge(Some(&a), Some(&b), GAP),
            Verdict::Stuck(Picture::BellRungCpuAsleep)
        );
        let (a, b) = at(PLACE_IDLE, 1);
        assert_eq!(
            judge(Some(&a), Some(&b), GAP),
            Verdict::Stuck(Picture::BellTakenNoDrain)
        );
        let (a, b) = at(PLACE_IDLE, 0);
        assert_eq!(
            judge(Some(&a), Some(&b), GAP),
            Verdict::Stuck(Picture::NotQueued)
        );
        let (a, b) = at(PLACE_IDLE | PLACE_BELL | PLACE_POLLING, 2);
        assert_eq!(
            judge(Some(&a), Some(&b), GAP),
            Verdict::Stuck(Picture::Other)
        );
    }

    /// Anything short of the whole rule is not stuck: one reading of the wake standing is how a
    /// wake-up from another CPU passes.
    #[test]
    fn the_rule_calls_nothing_stuck_that_misses_one_of_its_parts() {
        let first = reading(PlaceState::WakeStanding, 1, 1, PLACE_IDLE, 100, 1_000);
        let later =
            |state, cmds, drained, before| reading(state, cmds, 1, PLACE_IDLE, drained, before);
        let stuck = later(PlaceState::WakeStanding, 1, 100 + 250_000, 251_000);
        assert_eq!(
            judge(Some(&first), Some(&stuck), GAP),
            Verdict::Stuck(Picture::BellTakenNoDrain)
        );
        // The second reading found the thread served.
        for state in [
            PlaceState::Waiting,
            PlaceState::Ready,
            PlaceState::Running,
            PlaceState::WakeTaken,
        ] {
            let second = later(state, 1, 100 + 250_000, 251_000);
            assert_eq!(judge(Some(&first), Some(&second), GAP), Verdict::NotStuck);
        }
        // Other flags: a new command stood meanwhile.
        let second = later(PlaceState::WakeStanding, 3, 100 + 250_000, 251_000);
        assert_eq!(judge(Some(&first), Some(&second), GAP), Verdict::NotStuck);
        // The CPU drained between the two readings: its count since the drain fell.
        let second = later(PlaceState::WakeStanding, 1, 40, 251_000);
        assert_eq!(judge(Some(&first), Some(&second), GAP), Verdict::NotStuck);
        // It drained, but the count did not grow by the whole gap.
        let second = later(PlaceState::WakeStanding, 1, 100 + 249_000, 251_000);
        assert_eq!(judge(Some(&first), Some(&second), GAP), Verdict::NotStuck);
        // The first reading was not the wake standing.
        let waiting = reading(PlaceState::Waiting, 0, 0, PLACE_IDLE, 100, 1_000);
        assert_eq!(judge(Some(&waiting), Some(&stuck), GAP), Verdict::NotStuck);
    }

    /// On a busy CPU a command for an ordinary program stands while the sections of the windows serve
    /// others: each starts the ticks since the last service anew. The gap is over two such windows, so
    /// two readings hold at least one section. A command that no section passes over is lost.
    #[test]
    fn a_command_deferred_over_windows_is_no_lost_wake() {
        const WINDOW_US: u64 = kcore::cmdgate::WINDOW_NS / 1000;
        const { assert!(STUCK_GAP_US > 2 * WINDOW_US) };
        let at = |us: u64, drained: u64| PlaceReading {
            before: us,
            after: us,
            place: ThreadPlace {
                cpu: 1,
                state: Some(PlaceState::WakeStanding),
                cmds: 1,
                level: 40,
                cpu_flags: 0,
                drained_ticks: drained,
                stint_ticks: us,
                queued: 9,
            },
        };
        for gap in [STUCK_GAP_US, 100_000, 250_000] {
            for phase in 0..WINDOW_US / 1000 {
                let since = |us: u64| (us + phase * 1000) % WINDOW_US;
                let (first, second) = (at(0, since(0)), at(gap, since(gap)));
                assert_eq!(
                    judge(Some(&first), Some(&second), STUCK_GAP_US),
                    Verdict::NotStuck
                );
            }
            let (first, second) = (at(0, 3), at(gap, 3 + gap));
            assert!(matches!(
                judge(Some(&first), Some(&second), STUCK_GAP_US),
                Verdict::Stuck(_)
            ));
        }
    }

    /// With the gap just short of 25 ms, or a reading missing, the rule is not applied at all.
    #[test]
    fn the_rule_is_not_applied_to_readings_less_than_the_gap_apart_or_missing() {
        let first = reading(PlaceState::WakeStanding, 1, 1, PLACE_IDLE, 100, 1_000);
        let close = reading(
            PlaceState::WakeStanding,
            1,
            1,
            PLACE_IDLE,
            100 + 9_000,
            1_000 + 9_000,
        );
        assert!(matches!(
            judge(Some(&first), Some(&close), GAP),
            Verdict::Unjudged(_)
        ));
        // The gap counts from the end of the first call to the start of the second.
        let edge = reading(
            PlaceState::WakeStanding,
            1,
            1,
            PLACE_IDLE,
            100 + GAP + 3,
            1_003 + GAP,
        );
        assert_eq!(first.after, 1_003);
        assert_eq!(
            judge(Some(&first), Some(&edge), GAP),
            Verdict::Stuck(Picture::BellTakenNoDrain)
        );
        let short = reading(
            PlaceState::WakeStanding,
            1,
            1,
            PLACE_IDLE,
            100 + GAP + 2,
            1_002 + GAP,
        );
        assert!(matches!(
            judge(Some(&first), Some(&short), GAP),
            Verdict::Unjudged(_)
        ));
        assert!(matches!(
            judge(None, Some(&first), GAP),
            Verdict::Unjudged(_)
        ));
        assert!(matches!(
            judge(Some(&first), None, GAP),
            Verdict::Unjudged(_)
        ));
        assert!(matches!(judge(None, None, GAP), Verdict::Unjudged(_)));
    }

    /// The line tells each reading in words and ends with the verdict.
    #[test]
    fn the_line_tells_the_place_in_words_and_the_verdict() {
        let first = reading(
            PlaceState::WakeStanding,
            1,
            1,
            PLACE_IDLE | PLACE_BELL,
            100,
            1_000,
        );
        let second = reading(PlaceState::Waiting, 0, 0, PLACE_IDLE, 5, 251_000);
        let look = PlaceLook {
            first: Some(first),
            second: Some(second),
            min_gap_ticks: GAP,
            to_us: |t| t,
        };
        assert_eq!(
            look.to_string(),
            "; place at the nudge: cpu 1, wait over, wake command standing for its cpu, cmds wake, queued 1, \
             cpu idle in wfi, bell rung, level 0 for 12.345 ms, drained 0.100 ms ago; \
             place now: cpu 1, waiting in a channel, cmds none, queued 0, cpu idle in wfi, bell clear, \
             level 0 for 12.345 ms, drained 0.005 ms ago; place verdict: not stuck"
        );
        let stuck = PlaceLook {
            second: Some(reading(
                PlaceState::WakeStanding,
                1,
                1,
                PLACE_IDLE | PLACE_BELL,
                250_100,
                251_000,
            )),
            ..look
        };
        assert!(stuck.to_string().ends_with(
            "; place verdict: stuck, picture: bell rung, cpu asleep in wfi, no SGI sent or arrived"
        ));
        let unknown = PlaceLook {
            first: None,
            second: None,
            ..look
        };
        assert_eq!(
            unknown.to_string(),
            "; place at the nudge: unknown; place now: unknown; place verdict: not judged, a reading is missing"
        );
        assert_eq!(Flags(0).to_string(), "none");
        assert_eq!(Flags(1 | 8 | 32).to_string(), "wake+level+end");
        assert_eq!(Flags(64).to_string(), "0x40");
        assert_eq!(cpu_name(0), "awake");
        assert_eq!(cpu_name(PLACE_IDLE | PLACE_POLLING), "idle polling");
        // Every place has its own words, and a code the abi does not know says so.
        let mut seen = std::vec::Vec::new();
        for code in 0..8 {
            let name = place_name(PlaceState::from_word(code));
            assert!(!seen.contains(&name));
            seen.push(name);
        }
        assert_eq!(place_name(None), "in a place this init does not know");
    }

    /// The place goes into the line of a silent service, before the sleep of the CPUs.
    #[test]
    fn the_place_is_one_clause_of_the_line_of_a_silent_service() {
        let diag = Diag {
            timers: None,
            registered_us: None,
            connect_answered_us: None,
            held_us: None,
            refused: 0,
            last_beat_us: None,
            channel: None,
            init_cpu: Some(0),
            cpus: &[],
            nudged: None,
            place: Some(PlaceLook {
                first: None,
                second: None,
                min_gap_ticks: GAP,
                to_us: |t| t,
            }),
        };
        let line = diag.to_string();
        assert!(line.contains("; init on cpu 0; place at the nudge: unknown"));
        assert!(!line.contains('\n'));
    }

    fn timers_at(at: u64, pending: u64, nearest: u64, armed: u64) -> TimersReading {
        TimersReading {
            cpu: 0,
            at,
            timers: CpuTimers {
                pending,
                nearest,
                armed,
                cleanup_top: 0,
                cleanup_len: 0,
            },
        }
    }

    const BEAT: Beat = Beat {
        level: 48,
        due: Some(1_000),
        waits: Some(true),
        refused: 0,
        min_age: 100,
    };

    fn verdict(r: TimersReading, beat: Beat) -> Firing {
        firing(&r, &r, &beat)
    }

    #[test]
    fn a_pending_level_is_a_firing_that_waits() {
        assert_eq!(
            verdict(timers_at(2_000, 1 << 48, 0, 0), BEAT),
            Firing::Waits
        );
    }

    #[test]
    fn a_passed_deadline_with_a_timer_off_or_later_is_not_armed() {
        assert_eq!(verdict(timers_at(2_000, 0, 900, 0), BEAT), Firing::NotArmed);
        assert_eq!(
            verdict(timers_at(2_000, 0, 900, 5_000), BEAT),
            Firing::NotArmed
        );
        assert_eq!(
            verdict(timers_at(2_000, 0, 900, 900), BEAT),
            Firing::Unclear
        );
    }

    #[test]
    fn a_beat_that_is_due_with_no_timer_before_it_has_no_entry() {
        assert_eq!(verdict(timers_at(2_000, 0, 0, 0), BEAT), Firing::NoEntry);
        assert_eq!(
            verdict(timers_at(2_000, 0, 9_000, 9_000), BEAT),
            Firing::NoEntry
        );
        // An expiry that reached the service, or a beat not yet due, is no lost entry.
        let reached = Beat {
            waits: Some(false),
            ..BEAT
        };
        assert_eq!(verdict(timers_at(2_000, 0, 0, 0), reached), Firing::InOrder);
        assert_eq!(verdict(timers_at(500, 0, 900, 900), BEAT), Firing::InOrder);
    }

    #[test]
    fn a_beat_init_cannot_judge_is_unclear() {
        let blind = [
            Beat { due: None, ..BEAT },
            Beat {
                waits: None,
                ..BEAT
            },
            Beat { refused: 1, ..BEAT },
        ];
        for beat in blind {
            assert_eq!(verdict(timers_at(2_000, 0, 0, 0), beat), Firing::Unclear);
            assert_eq!(verdict(timers_at(500, 0, 900, 900), beat), Firing::Unclear);
        }
    }

    #[test]
    fn a_young_or_a_changing_passed_deadline_is_not_called_lost() {
        assert_eq!(
            verdict(timers_at(2_000, 0, 1_950, 0), BEAT),
            Firing::Unclear
        );
        let first = timers_at(2_000, 0, 900, 0);
        let second = timers_at(2_001, 0, 1_000, 0);
        assert_eq!(firing(&first, &second, &BEAT), Firing::Unclear);
    }

    #[test]
    fn two_readings_that_disagree_are_unclear() {
        let first = timers_at(2_000, 1 << 48, 0, 0);
        let second = timers_at(2_001, 0, 9_000, 9_000);
        assert_eq!(firing(&first, &second, &BEAT), Firing::Unclear);
    }

    #[test]
    fn the_line_tells_the_timers_at_the_nudge_and_at_the_silence() {
        let look = TimersLook {
            first: timers_at(2_000, 0, 1_500, 0),
            second: timers_at(2_000, 0, 1_500, 0),
            beat: BEAT,
            to_us: |ticks| ticks,
        };
        let diag = Diag {
            registered_us: None,
            connect_answered_us: None,
            held_us: None,
            refused: 0,
            last_beat_us: None,
            channel: None,
            init_cpu: None,
            cpus: &[],
            nudged: Some(Nudged {
                at_us: 1_000,
                up: 0,
                cpus: [CpuSleep::default(); DIAG_CPUS],
                place: None,
                timers: Some(timers_at(1_000, 0, 1_500, 1_500)),
            }),
            place: None,
            timers: Some(look),
        };
        assert!(diag.to_string().ends_with(
            "; timers at the nudge: cpu 0, pending 0x0, nearest in 0.500 ms, armed in 0.500 ms, \
             cleanup top 0 of 0; timers now: cpu 0, pending 0x0, nearest passed 0.500 ms ago, \
             armed none, cleanup top 0 of 0; timer verdict: not armed"
        ));
    }
}
