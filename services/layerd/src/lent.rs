// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The level the layer service lends its worker thread and its hasher thread (stafeto#752, the
//! levels map 4.3 and 9.3). Both stand at the floor of the services (`FLOOR`, 33, under a budget)
//! and work at the level of the highest request they serve (`rt::lend`). Each piece of work
//! carries the level of the request it serves (`Request::level`); the service's own work has none
//! and stands at the floor.
//!
//! A piece of work lends its level from the moment it is queued for the thread to the moment it
//! ends. The service keeps one level for each reason a thread works (`Reason`): the level of the
//! highest program that waits for a copy, the level of the programs whose changes wait for the
//! worker, the level of the FREEZE, ROLLBACK, REMOVE or SQUASH whose write is at the thread, the
//! level of the operation a write of COMPOSITION or a hash job of the hasher belongs to. `Held`
//! keeps the levels lent now and, when the loop looks again at its state, gives the `add` for each
//! level that is new and the `remove` for each that went. An order in the queue of the service
//! (`queue`) lends nothing: it has no write at the worker until it starts.

/// The level of the floor of the services (the base of the worker and of the hasher under their
/// budgets).
pub const FLOOR: u8 = levels::LAYERD_WORKER.level;

/// Why the worker thread has work for a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A program waits for a copy up (a WAIT is held).
    Copy,
    /// A change job waits for the table of the copies, the counter of numbers or the lock of a
    /// write of COMPOSITION.
    Change,
    /// A FREEZE, a ROLLBACK or a REMOVE has its write of COMPOSITION ordered or at the thread.
    Order,
    /// A write of COMPOSITION that the hasher asked for is ordered or at the thread.
    Commit,
}

/// The number of reasons.
pub const REASONS: usize = 4;

/// What the loop sees of its state, with the levels of the requests behind it. A level of 0 is
/// none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wants {
    /// The highest level of the programs that wait for a copy.
    pub copy: u8,
    /// The table of the copies is full, or the counter of numbers waits for a write, or a change
    /// job waits for the lock while a write of COMPOSITION holds it.
    pub change_waits: bool,
    /// The highest level of the change jobs the loop holds.
    pub jobs: u8,
    /// The level of the FREEZE, ROLLBACK or REMOVE whose write is ordered or at the thread.
    pub order: u8,
    /// A write of COMPOSITION that the hasher asked for is ordered or at the thread.
    pub commit_busy: bool,
    /// The level of those who wait for the end of a walk that holds back a write of COMPOSITION
    /// (`waiting`), 0 with no such write.
    pub walk_write: u8,
    /// The highest level of the long operations that run (a FREEZE up to its seal, a ROLLBACK,
    /// REMOVE or SQUASH, a CHECK of a client).
    pub ops: u8,
    /// The highest level of the orders of the data thread that are posted or at the thread (the
    /// level of the request each is for; the build and the service's own work have none).
    pub data: u8,
    /// The same for the orders of the change thread (#910): the level of the request each is for,
    /// 33 for the commit and the reaper.
    pub changes: u8,
}

impl Wants {
    /// The level each reason lends the worker thread.
    pub fn worker(&self) -> [u8; REASONS] {
        let mut out = [0; REASONS];
        out[Reason::Copy as usize] = self.copy;
        let change = if self.change_waits { self.jobs } else { 0 };
        // The break `break-layerd-walk-write-unlent` leaves the write that the walk sent back to
        // the thread's own level.
        let walk = if cfg!(feature = "break-layerd-walk-write-unlent") {
            0
        } else {
            self.walk_write
        };
        out[Reason::Change as usize] = change.max(walk);
        out[Reason::Order as usize] = self.order;
        out[Reason::Commit as usize] = if self.commit_busy { self.ops } else { 0 };
        out
    }

    /// The level the hasher thread works at while a long operation of a client runs (a seal, a
    /// check, the merge of a SQUASH, the removal of layers): the level of that operation.
    pub fn hasher(&self) -> u8 {
        self.ops
    }

    /// The level the data thread works at while orders are posted: the highest of their requests.
    pub fn data(&self) -> u8 {
        self.data
    }
}

/// The level of those who wait behind the orders of the change thread (stafeto#1784,
/// stafeto#1764), 0 for none. The thread is lent it, and the data file service, where an order
/// that was sent already keeps the level it came with, is told it (LEND).
///
/// `jobs` are the change jobs of the loop, each with the level of its request and whether it holds
/// the lock of the names. With no walk the waiters are the jobs behind the job that holds the lock
/// (`locked`). Through a walk of the data file service they are the programs held for its end
/// (`walk`, the highest level of them) and every change job, the holder included: it is held for
/// the end as well. `queued` is the level of the orders posted behind the one the thread has in
/// hand (`Orders::level_behind`): a job that holds no lock (an open of a file that is there) posts
/// an order too, and the holder of the lock can be the one behind it.
pub fn waiting(
    walking: bool,
    walk: u8,
    locked: bool,
    queued: u8,
    jobs: impl IntoIterator<Item = (u8, bool)>,
) -> u8 {
    let jobs = jobs.into_iter();
    if walking {
        // The break `break-layerd-walk-waiter-unlent`: the walk is lent nothing.
        if cfg!(feature = "break-layerd-walk-waiter-unlent") {
            return 0;
        }
        return jobs.map(|(level, _)| level).fold(walk.max(queued), u8::max);
    }
    // The break `break-layerd-lock-waiter-unlent`: the jobs behind the lock lend nothing.
    if !locked || cfg!(feature = "break-layerd-lock-waiter-unlent") {
        return queued;
    }
    jobs.filter(|(_, holds)| !holds)
        .map(|(level, _)| level)
        .fold(queued, u8::max)
}

/// What the data file service was told with LEND. LEND is a call the loop waits for, so it is made
/// when the level to tell moved, and again only when the record of the service may be gone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Told {
    level: u8,
    ended: u32,
    walking: bool,
    beat: bool,
}

impl Told {
    /// The beat of the service during a walk.
    pub fn beat(&mut self) {
        self.beat = true;
    }

    /// Whether `due` would say something. `ended` counts the orders of the change thread that were
    /// answered. The level is said when it moved, a fall to 0 included: a waiter that was killed
    /// or served must not lend on. The same level is said again in three cases. An order was
    /// answered: the service drops the record with the last job of the session, so the next order
    /// would have none. A walk began: the orders it sent back ended their jobs, and from now on
    /// the record stands with no job. A beat of a walk: the service drops the records at the end
    /// of a walk, the loop learns of that end later, and a walk that began in between finds none.
    pub fn moved(&self, waiting: u8, ended: u32, walking: bool) -> bool {
        // The break `break-layerd-lend-kept`: a level that fell is not told.
        if waiting < self.level && cfg!(feature = "break-layerd-lend-kept") {
            return false;
        }
        waiting != self.level
            || (waiting != 0 && (ended != self.ended || (walking && !self.walking) || self.beat))
    }

    /// The level to tell now that `waiting` is the level of those who wait, if `moved`.
    pub fn due(&mut self, waiting: u8, ended: u32, walking: bool) -> Option<u8> {
        let tell = self.moved(waiting, ended, walking);
        // The break `break-layerd-lend-kept` keeps the level it told: a waiter of a lower level
        // that comes later does not take it down either.
        let level = if cfg!(feature = "break-layerd-lend-kept") {
            waiting.max(self.level)
        } else {
            waiting
        };
        *self = Told {
            level,
            ended,
            walking,
            beat: false,
        };
        tell.then_some(waiting)
    }
}

/// The level of the data thread: that of the orders posted since the beat, and of the build while it
/// runs (`build`).
pub fn data(posted: u8, build: u8) -> u8 {
    if cfg!(feature = "break-layerd-build-data-unlent") {
        posted
    } else {
        posted.max(build)
    }
}

/// The level the build of the index is done at: 0 when the data thread has its budget (its base is
/// the floor of the services). With no budget the build shares the CPU with the ordinary programs
/// (`ORDINARY`), and a program that waits for READY at a higher level lends it that level, at most
/// `SERVICE_FREE`.
pub fn build_level(budgeted: bool, waiter: u8) -> u8 {
    if budgeted {
        0
    } else {
        let waiter = if cfg!(feature = "break-layerd-ready-waiter-unlent") {
            0
        } else {
            waiter
        };
        waiter.clamp(levels::ORDINARY, levels::SERVICE_FREE)
    }
}

/// The level the build of the index lends the hasher thread, and through a write of COMPOSITION
/// of the build the worker thread: `level` (`datathread::build_level`) while the service is
/// starting, 0 from READY on. With one CPU a load of a sealed layer and the write that raises the
/// root are behind a busy program without it.
pub fn build(starting: bool, level: u8) -> u8 {
    if starting { level } else { 0 }
}

/// Why the step of a notification looks at the reasons again (`maintenance`). With one CPU the
/// threads have no budget and stand at the level of the ordinary programs, so beside a busy program
/// of a higher level they run only by the lend: a reason that appeared with no call of `lend_sync`
/// of its own is looked for here. The break `break-layerd-posted-unlent` leaves a posted level
/// where it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Look {
    /// An order with a level was posted (`Posted::posted_waits`).
    pub posted: bool,
    /// The kernel refused a change of a level, which is made again.
    pub pending: bool,
    /// A write of COMPOSITION is ordered or under way: a change job that arrives behind it is not
    /// runnable, so no step of its own looks.
    pub commit_busy: bool,
    /// The level of the build (`build`) is another than the last look lent: the service is
    /// starting, or it came to READY.
    pub build_moved: bool,
    /// The data file service is to be told the level of who waits (`Told::moved`): a job came to
    /// wait behind the lock or a walk began, which no step of its own looks at.
    pub waiting_moved: bool,
}

impl Look {
    pub fn due(self) -> bool {
        (self.posted && !cfg!(feature = "break-layerd-posted-unlent"))
            || self.pending
            || self.commit_busy
            || self.build_moved
            || self.waiting_moved
    }
}

/// What `Held::sync` asks of the counts of the thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A piece of work at this level is queued.
    Add(u8),
    /// A piece of work at this level ended.
    Remove(u8),
}

/// The levels a thread has been lent, one for each reason (0 for none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held<const N: usize> {
    held: [u8; N],
}

impl<const N: usize> Default for Held<N> {
    fn default() -> Self {
        Held::new()
    }
}

impl<const N: usize> Held<N> {
    pub const fn new() -> Held<N> {
        Held { held: [0; N] }
    }

    /// The levels lent now.
    pub fn levels(&self) -> [u8; N] {
        self.held
    }

    /// Takes the levels the reasons lend now: `Step::Add` for each level that is new and
    /// `Step::Remove` for each that went, the adds first, so a reason that moves from one level to
    /// a higher one never lets the thread fall to the base in between.
    pub fn sync(&mut self, now: [u8; N], mut each: impl FnMut(Step)) {
        for (held, now) in self.held.iter().zip(now) {
            if *held != now && now != 0 {
                each(Step::Add(now));
            }
        }
        for (held, now) in self.held.iter_mut().zip(now) {
            if *held != now && *held != 0 {
                each(Step::Remove(*held));
            }
            *held = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_floor_is_the_level_of_the_worker_row() {
        assert_eq!(FLOOR, 33);
        assert_eq!(FLOOR, levels::LAYERD_HASHER.level);
    }

    #[test]
    fn a_wait_for_a_copy_lends_the_level_of_the_program() {
        let w = Wants {
            copy: 31,
            ..Wants::default()
        };
        assert_eq!(w.worker(), [31, 0, 0, 0]);
    }

    #[test]
    fn a_change_job_lends_only_while_it_waits_for_the_worker() {
        let mut w = Wants {
            jobs: 25,
            ..Wants::default()
        };
        assert_eq!(w.worker(), [0; REASONS]);
        w.change_waits = true;
        assert_eq!(w.worker(), [0, 25, 0, 0]);
    }

    #[test]
    fn the_order_and_its_commit_lend_the_level_of_their_request() {
        let w = Wants {
            order: 20,
            ..Wants::default()
        };
        assert_eq!(w.worker(), [0, 0, 20, 0]);
        // A commit of the hasher belongs to the operation that waits for it.
        let w = Wants {
            commit_busy: true,
            ops: 27,
            ..Wants::default()
        };
        assert_eq!(w.worker(), [0, 0, 0, 27]);
        assert_eq!(w.hasher(), 27);
        // A commit with no operation of a client behind it is the service's own work: no level.
        let w = Wants {
            commit_busy: true,
            ..Wants::default()
        };
        assert_eq!(w.worker(), [0; REASONS]);
        assert_eq!(w.hasher(), 0);
    }

    #[test]
    fn a_change_job_behind_a_commit_write_lends_its_level_and_takes_it_back() {
        // A write with no client behind it (no operation, so no level of its own) is out, and a
        // change job arrives: the step looks, and the worker is lent the level of the job.
        let look = Look {
            commit_busy: true,
            ..Look::default()
        };
        assert!(look.due());
        let mut held: Held<REASONS> = Held::new();
        let mut w = Wants {
            commit_busy: true,
            change_waits: true,
            jobs: 30,
            ..Wants::default()
        };
        held.sync(w.worker(), |_| {});
        assert_eq!(held.levels(), [0, 30, 0, 0]);
        // The write ended and the job went on.
        w.commit_busy = false;
        w.change_waits = false;
        let mut steps = Vec::new();
        held.sync(w.worker(), |s| steps.push(s));
        assert_eq!(steps, [Step::Remove(30)]);
        assert_eq!(held.levels(), [0; REASONS]);
    }

    #[test]
    fn the_build_lends_the_hasher_and_its_write_until_ready() {
        assert_eq!(
            build_level(false, 0),
            2,
            "no waiter: with the ordinary programs"
        );
        assert_eq!(build_level(false, 20), 20, "the level of who waits");
        assert_eq!(
            build_level(false, 33),
            31,
            "no higher than the services with no budget"
        );
        assert_eq!(build_level(true, 20), 0);
        assert_eq!(build(true, 2), 2);
        assert_eq!(
            data(2, build(true, 20)),
            20,
            "an order posted before the waiter"
        );
        assert_eq!(data(20, build(false, 30)), 20);
        assert_eq!(build(true, 0), 0, "a thread with a budget is lent nothing");
        let mut hasher: Held<1> = Held::new();
        let starting = Wants {
            ops: build(true, 2),
            commit_busy: true,
            ..Wants::default()
        };
        assert_eq!(starting.hasher(), 2);
        assert_eq!(starting.worker(), [0, 0, 0, 2], "the write of the build");
        hasher.sync([starting.hasher()], |_| {});
        // READY: the level of the build is gone, the look is due, and the lend comes back.
        let ready = Wants {
            ops: build(false, 2),
            ..Wants::default()
        };
        assert!(
            Look {
                build_moved: build(false, 2) != 2,
                ..Look::default()
            }
            .due()
        );
        let mut steps = Vec::new();
        hasher.sync([ready.hasher()], |s| steps.push(s));
        assert_eq!(steps, [Step::Remove(2)]);
    }

    #[test]
    fn each_reason_makes_the_step_look_and_none_does_not() {
        assert!(!Look::default().due());
        for k in 0..5 {
            let look = Look {
                posted: k == 0,
                pending: k == 1,
                commit_busy: k == 2,
                build_moved: k == 3,
                waiting_moved: k == 4,
            };
            assert!(look.due(), "{look:?}");
        }
    }

    #[test]
    fn the_data_thread_is_lent_the_level_of_the_highest_order() {
        let w = Wants {
            data: 27,
            ..Wants::default()
        };
        assert_eq!(w.data(), 27);
        // The orders lend the data thread alone: the worker and the hasher stay at their levels.
        assert_eq!(w.worker(), [0; REASONS]);
        assert_eq!(w.hasher(), 0);
        assert_eq!(Wants::default().data(), 0);
    }

    #[test]
    fn an_order_in_the_queue_lends_nothing() {
        // The order that waits is in no field of `Wants`: only the order that started has `order`.
        assert_eq!(Wants::default().worker(), [0; REASONS]);
    }

    fn run<const N: usize>(held: &mut Held<N>, now: [u8; N]) -> (Vec<u8>, Vec<u8>) {
        let (mut a, mut r) = (Vec::new(), Vec::new());
        held.sync(now, |step| match step {
            Step::Add(l) => a.push(l),
            Step::Remove(l) => r.push(l),
        });
        (a, r)
    }

    #[test]
    fn sync_adds_what_is_new_and_removes_what_went() {
        let mut h = Held::<REASONS>::new();
        assert_eq!(run(&mut h, [31, 0, 0, 0]), (vec![31], vec![]));
        // Nothing moved: no call.
        assert_eq!(run(&mut h, [31, 0, 0, 0]), (vec![], vec![]));
        // Another reason at the same level adds one piece more.
        assert_eq!(run(&mut h, [31, 0, 31, 0]), (vec![31], vec![]));
        // The wait for the copy moves to a higher program: add first, then remove.
        assert_eq!(run(&mut h, [36, 0, 31, 0]), (vec![36], vec![31]));
        assert_eq!(run(&mut h, [0, 0, 0, 0]), (vec![], vec![36, 31]));
        assert_eq!(h.levels(), [0; REASONS]);
    }

    #[test]
    fn the_counts_a_thread_would_hold_follow_the_reasons() {
        // The counts of `rt::lend` after any run of states are the levels the reasons hold: one
        // piece for each reason that has a level, and the highest of them (not below the base).
        let mut counts = [0i32; 64];
        let mut h = Held::<REASONS>::new();
        let states = [
            [31, 0, 0, 0],
            [31, 30, 0, 0],
            [0, 30, 31, 0],
            [0, 0, 0, 36],
            [31, 31, 31, 31],
            [0, 0, 0, 0],
        ];
        for now in states {
            h.sync(now, |step| match step {
                Step::Add(l) => counts[usize::from(l)] += 1,
                Step::Remove(l) => counts[usize::from(l)] -= 1,
            });
            assert!(counts.iter().all(|c| *c >= 0), "{now:?}");
            let mut want = [0i32; 64];
            for l in now.iter().filter(|l| **l != 0) {
                want[usize::from(*l)] += 1;
            }
            assert_eq!(counts, want, "{now:?}");
        }
    }

    #[test]
    fn the_jobs_behind_the_lock_lend_their_level() {
        // The holder at 2, a job of 20 and one of 8 behind it.
        let jobs = [(2, true), (20, false), (8, false)];
        assert_eq!(waiting(false, 0, true, 0, jobs), 20);
        assert_eq!(
            waiting(false, 0, false, 0, jobs),
            0,
            "no lock, nothing waits for it"
        );
        assert_eq!(
            waiting(false, 0, true, 0, [(30, true)]),
            0,
            "the holder alone"
        );
        // The holder of the lock is queued behind the order of a job that holds none.
        assert_eq!(waiting(false, 0, true, 20, [(20, true), (2, false)]), 20);
        assert_eq!(waiting(false, 0, false, 20, []), 20);
    }

    #[test]
    fn those_who_wait_for_the_end_of_a_walk_lend_their_level() {
        assert_eq!(waiting(true, 20, false, 0, []), 20);
        assert_eq!(waiting(true, 8, true, 0, [(30, true), (2, false)]), 30);
        assert_eq!(waiting(true, 0, false, 0, []), 0);
    }

    #[test]
    fn the_data_file_service_is_told_when_the_level_moved_and_when_its_record_may_be_gone() {
        let mut told = Told::default();
        assert_eq!(told.due(0, 0, false), None, "nobody waits");
        assert_eq!(told.due(20, 0, false), Some(20));
        assert!(!told.moved(20, 0, false));
        assert_eq!(told.due(20, 0, false), None, "the record stands");
        assert_eq!(told.due(20, 1, false), Some(20), "an order was answered");
        assert_eq!(told.due(20, 1, true), Some(20), "a walk began");
        assert_eq!(told.due(20, 1, true), None);
        told.beat();
        assert_eq!(told.due(20, 1, true), Some(20), "a beat of the walk");
        assert_eq!(told.due(20, 1, true), None, "one saying to a beat");
    }

    #[test]
    fn a_level_that_fell_is_told_at_once() {
        let mut told = Told::default();
        assert_eq!(told.due(20, 0, true), Some(20));
        assert_eq!(told.due(8, 0, true), Some(8), "the higher waiter went");
        assert_eq!(told.due(0, 0, true), Some(0), "the last waiter went");
        told.beat();
        assert_eq!(told.due(0, 1, true), None, "nothing to say again");
    }

    #[test]
    fn a_write_the_walk_holds_back_lends_the_worker_the_level_of_who_waits() {
        let w = Wants {
            walk_write: 20,
            ..Wants::default()
        };
        assert_eq!(w.worker()[Reason::Change as usize], 20);
    }
}
