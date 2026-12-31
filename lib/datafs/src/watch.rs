// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The look of the request thread at the worker: whether it has stopped making progress.
//!
//! The heartbeat of the service comes from the request thread, which stays alive while the worker is
//! caught in a loop on a damaged volume. A job can legitimately run for minutes (the walk of the
//! whole file system that fills the allocator's window: the first one after the mount, the refresh
//! walk after many removals, and the one a write or `Statfs` makes when it arrives first; a volume
//! of 2 GiB takes 14 to 50 s at 10,000 reads a second), so the age of a job tells nothing. What a
//! healthy worker does all the time is complete disk calls and jobs. The worker stamps the instant of
//! each (`Progress`), and the request thread ends the service when a job is in the table and neither a
//! disk call nor a job has completed for `STUCK_NS`: init starts a new instance, which mounts the
//! volume again. The jobs count because a call in parts that is served from the cache makes no disk
//! call, and the job that waits for its lease may be in the table for longer than `STUCK_NS`.

use core::sync::atomic::{AtomicU64, Ordering};

/// The longest the worker may go without completing a disk call or a job while a job is in the table: 20 s.
/// One disk call (at most 16 KiB, or a flush) takes milliseconds on a healthy volume and a bounded
/// wait of the disk service on a failing one, so 20 s is far above the time of one call.
pub const STUCK_NS: u64 = 20_000_000_000;

/// The quiet after which the worker is raised to its ceiling until its next unit of work: with its base at
/// the level of the programs a busy real-time thread keeps it off the CPU, and the look above would
/// end a healthy service.
pub const BOOST_NS: u64 = 5_000_000_000;

/// The instant, in nanoseconds, of the last disk call or job the worker completed.
pub struct Progress(AtomicU64);

impl Progress {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Progress {
        Progress(AtomicU64::new(0))
    }

    /// A disk call completed at `now`.
    pub fn disk_call(&self, now: u64) {
        self.0.store(now, Ordering::Release);
    }

    /// A job completed at `now`, with or without a disk call.
    pub fn job(&self, now: u64) {
        if !cfg!(feature = "break-datafs-watch-jobs") {
            self.0.store(now, Ordering::Release);
        }
    }

    pub fn last(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

/// The raise of the worker to its ceiling: 0 for none, else the ticket of the job it is for (tickets
/// start at 1 and only grow). The request thread sets it, for a request above the programs and for
/// the oldest job of a worker that stays quiet; the worker ends it with the first unit of work of
/// that job or of a later one.
///
/// The request thread may queue a job and raise the worker at any instant, so also between the end
/// of a job and the step of idle work that follows it. A unit therefore ends only a raise it answers
/// for: the end of any raise would leave the new job at the level of the programs, beneath a busy
/// real-time thread, until the watch raises it after `BOOST_NS`.
///
/// The jobs before the raised one run at the ceiling too, one unit each (a job in steps goes behind
/// it after a step), since it waits for them. The first heartbeat that sees progress since the raise
/// ends it whatever waits (`watch_worker`), which bounds that time.
pub struct Raise(AtomicU64);

impl Raise {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Raise {
        Raise(AtomicU64::new(0))
    }

    /// The ticket of a raise with no job of its own (a client held for the end of a walk): the next
    /// unit of any work ends it.
    pub const ANY: u64 = 1;

    /// Raises the worker for the job `ticket`, which is in the table already, or for `ANY`. A raise
    /// for a later job stays.
    pub fn set(&self, ticket: u64) {
        self.0.fetch_max(ticket, Ordering::AcqRel);
    }

    /// Ends any raise: the request thread's.
    pub fn clear(&self) {
        self.0.store(0, Ordering::Release);
    }

    pub fn is_set(&self) -> bool {
        self.seen() != 0
    }

    /// The raise the worker sees before it looks at the queue, for `end_of_idle_step`.
    pub fn seen(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    /// A unit of the job that had `ticket` when it was chosen is made, or an idle step right after
    /// that job. Whether a raise ended.
    pub fn end_of_unit(&self, ticket: u64) -> bool {
        let raised = self.seen();
        (raised <= ticket || cfg!(feature = "break-datafs-raise-any")) && self.end(raised)
    }

    /// An idle step is made after a look at the queue that found nothing to run; `seen` is the raise
    /// before that look. The job of that raise was in the table and could not run (it waits for a
    /// lease or a copy), so idle work does not go on at the ceiling for it. Whether a raise ended.
    pub fn end_of_idle_step(&self, seen: u64) -> bool {
        if cfg!(feature = "break-datafs-raise-any") {
            return self.end(self.seen());
        }
        self.end(seen)
    }

    /// Ends the raise `raised` unless the request thread has set another since.
    fn end(&self, raised: u64) -> bool {
        raised != 0
            && self
                .0
                .compare_exchange(raised, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }
}

/// Whether the worker is stuck at `now`: a job was queued at one of the `queued` instants and neither a
/// disk call nor a job has completed for more than `limit`. The silence counts from the latest of `progress` (the
/// last completed disk call or job, `Progress::last`), `since` (the instant the worker finished its start, which has its own
/// limits) and the queueing of the oldest job (an idle worker has no call to complete). With no job
/// in the table the worker is not stuck. Times are nanoseconds.
pub fn stuck(
    now: u64,
    since: u64,
    progress: u64,
    queued: impl IntoIterator<Item = u64>,
    limit: u64,
) -> bool {
    let Some(oldest) = queued.into_iter().min() else {
        return false;
    };
    let quiet_from = oldest.max(progress).max(since);
    now.saturating_sub(quiet_from) > limit
}

/// Whether the service ends for a stuck worker: `stuck`, except while the service stops. During the
/// stop the look is `stop::silent`, which is stricter.
pub fn must_exit(
    stopping: bool,
    now: u64,
    since: u64,
    progress: u64,
    queued: impl IntoIterator<Item = u64>,
    limit: u64,
) -> bool {
    !stopping && stuck(now, since, progress, queued, limit)
}

/// Whether the request thread raises the worker at `now`: quiet for `BOOST_NS` with a job waiting.
/// The break `break-datafs-worker-unboosted` never raises it.
pub fn must_boost(
    stopping: bool,
    now: u64,
    since: u64,
    progress: u64,
    queued: impl IntoIterator<Item = u64>,
) -> bool {
    !cfg!(feature = "break-datafs-worker-unboosted")
        && !stopping
        && stuck(now, since, progress, queued, BOOST_NS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stuck_worker_ends_the_service_except_while_it_stops() {
        assert!(must_exit(false, 200, 0, 100, [0], 50));
        assert!(!must_exit(true, 200, 0, 100, [0], 50));
        assert!(!must_exit(false, 150, 0, 100, [0], 50));
    }

    #[test]
    fn a_worker_quiet_for_five_seconds_with_a_job_is_raised_well_before_it_is_stuck() {
        const S: u64 = 1_000_000_000;
        assert!(!must_boost(false, 5 * S, 0, 0, [0]));
        assert!(must_boost(false, 6 * S, 0, 0, [0]));
        assert!(!must_boost(true, 6 * S, 0, 0, [0]));
        assert!(!must_boost(false, 6 * S, 0, 2 * S, [0]));
        assert!(!must_boost(false, 6 * S, 0, 0, []));
        const _: () = assert!(BOOST_NS * 2 < STUCK_NS);
    }

    #[test]
    fn a_raise_ends_with_the_unit_of_its_job() {
        let raise = Raise::new();
        assert!(!raise.is_set() && !raise.end_of_unit(4) && !raise.end_of_idle_step(0));
        raise.set(5);
        assert!(raise.is_set());
        assert!(raise.end_of_unit(5) && !raise.is_set());
        // The job of the raise waits for a lease and a later one runs.
        raise.set(5);
        assert!(raise.end_of_unit(6) && !raise.is_set());
        // It waits and nothing can run: one idle step at the ceiling.
        raise.set(5);
        let seen = raise.seen();
        assert!(raise.end_of_idle_step(seen) && !raise.is_set());
    }

    #[test]
    fn a_raise_outlives_the_units_before_its_job() {
        let raise = Raise::new();
        // Job 4 ends, the request thread queues job 5 and raises, and the idle step after job 4 ends.
        assert!(!raise.end_of_unit(4));
        raise.set(5);
        assert!(
            !raise.end_of_unit(4) && raise.is_set(),
            "the step after an older job ended the raise"
        );
        assert!(raise.end_of_unit(5));
        // The queue is empty at the look, and job 6 comes during the idle step.
        let seen = raise.seen();
        raise.set(6);
        assert!(
            !raise.end_of_idle_step(seen) && raise.is_set(),
            "the idle step ended the raise of a job that came during it"
        );
        // A client held for the walk leaves the raise of the job alone, and alone it is any unit's.
        raise.set(Raise::ANY);
        assert!(!raise.end_of_unit(5) && raise.end_of_unit(6));
        raise.set(Raise::ANY);
        assert!(raise.end_of_unit(6));
        // The same with an older raise in sight before the look.
        raise.set(6);
        let seen = raise.seen();
        raise.set(7);
        assert!(!raise.end_of_idle_step(seen) && raise.is_set());
    }

    #[test]
    fn a_long_job_with_steady_disk_calls_is_never_stuck() {
        // Queued at 0; a disk call completes every 10 for a long time.
        for now in (10..10_000).step_by(10) {
            assert!(!stuck(now, 0, now - 5, [0], 50), "at {now}");
        }
    }

    #[test]
    fn a_walk_of_a_slow_disk_is_never_stuck_while_its_reads_come() {
        // A walk of 90 s (a volume of 2 GiB on a disk of 3,000 reads a second), a job queued at its
        // start, a read completing every 10 ms: the silence is never over the limit of 20 s.
        const MS: u64 = 1_000_000;
        for now in (10..90_000).step_by(10) {
            assert!(
                !stuck(now * MS, 0, (now - 10) * MS, [MS], 20_000 * MS),
                "at {now} ms"
            );
        }
        // The same walk with the disk silent from 30 s on: stuck 20 s later.
        assert!(!stuck(50_000 * MS, 0, 30_000 * MS, [MS], 20_000 * MS));
        assert!(stuck(50_001 * MS, 0, 30_000 * MS, [MS], 20_000 * MS));
    }

    #[test]
    fn a_job_with_no_disk_call_for_over_the_limit_is_stuck() {
        assert!(stuck(200, 0, 100, [0], 50));
        assert!(!stuck(150, 0, 100, [0], 50));
        assert!(stuck(151, 0, 100, [0], 50));
    }

    #[test]
    fn an_empty_table_is_not_stuck() {
        assert!(!stuck(u64::MAX, 0, 0, [], 50));
    }

    #[test]
    fn the_start_is_excluded() {
        // Queued at 10 during a mount that ended at 90: the silence is 10 long at 100.
        assert!(!stuck(100, 90, 0, [10], 50));
        assert!(stuck(200, 90, 0, [10], 50));
    }

    #[test]
    fn an_idle_worker_that_gets_a_job_is_not_stuck_at_once() {
        // The last call was long ago, the job has just come.
        assert!(!stuck(1_000, 0, 5, [990], 50));
        assert!(stuck(1_100, 0, 5, [990], 50));
    }

    #[test]
    fn a_clock_behind_the_stamps_is_no_silence() {
        assert!(!stuck(5, 0, 10, [10], 1));
    }
}
