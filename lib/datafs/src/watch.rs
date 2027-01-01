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

/// The most a connection in the making counts as progress: the disk's shutdown (30 s at most),
/// init's pause before the next start and a bring-up of 60 s, with room.
pub const CONNECT_MOST_NS: u64 = 120_000_000_000;

/// The instant, in nanoseconds, of the last disk call or job the worker completed, and the
/// instant it began to connect to its disk service again (0: it does not).
pub struct Progress(AtomicU64, AtomicU64);

impl Progress {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Progress {
        Progress(AtomicU64::new(0), AtomicU64::new(0))
    }

    /// The worker begins at `now` to connect to a disk service that starts again: init holds
    /// the CONNECT while the device stops, and the new instance answers after its controller
    /// came up, which together may take longer than `STUCK_NS`. Init watches that service, and
    /// keeps the CONNECT over every new start of it, so the wait counts as progress for
    /// `CONNECT_MOST_NS` alone.
    pub fn connect_sent(&self, now: u64) {
        self.1.store(now.max(1), Ordering::Release);
    }

    /// The connection stands or is given up, at `now`.
    pub fn connect_answered(&self, now: u64) {
        self.disk_call(now);
        self.1.store(0, Ordering::Release);
    }

    /// The progress a look at `now` sees: a connection in the making is progress up to its
    /// bound, and the silence counts from there.
    pub fn seen(&self, now: u64) -> u64 {
        let since = self.1.load(Ordering::Acquire);
        // Deliberate break (host test `a_held_connect_is_progress`).
        if since == 0 || cfg!(feature = "break-datafs-connect-counts-silent") {
            return self.last();
        }
        // Deliberate break (host test `a_connect_held_for_150_s_ends_the_service`).
        if cfg!(feature = "break-datafs-connect-unbounded") {
            return now;
        }
        now.min(since.saturating_add(CONNECT_MOST_NS))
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

/// The raise of the worker to its ceiling, for one job: the ticket of that job (tickets start at 1),
/// 0 for none. The request thread sets it, for a request above the programs and for the oldest job of
/// a worker that stays quiet; the worker ends it with the first unit of work of that job.
///
/// The request thread may queue a job and raise the worker at any instant, so also between the end
/// of a job and the step of idle work that follows it, and the worker may run a later job first (a
/// part of the holder of a lease takes the place of an older job that waits for the file). A unit of
/// other work therefore leaves the raise of a job that is ready to run: without it the job would stay
/// at the level of the programs, beneath a busy real-time thread, until the watch raises the worker
/// after `BOOST_NS`. A job that waits for a lease or a copy keeps no raise.
///
/// The cost: the work that goes before the raised job runs at the ceiling too, above the real-time
/// programs, since the job waits for it. On one CPU, where the worker has no budget, ordinary programs
/// can put 16 jobs there (`admit::ROOT_JOBS`, 8, for each of two trees) and the parts of calls that
/// hold a lease: one unit of each (a job in steps goes behind the raised one after a step). A longer
/// unit loses the raise at a heartbeat (`Beats`). With two CPUs the budget of the worker bounds all of
/// it. Of two raised jobs the later keeps the raise: when it runs first, the other waits for the watch.
pub struct Raise {
    /// The ticket of the raised job.
    raised: AtomicU64,
    /// The ticket of the last job the worker began a unit of.
    begun: AtomicU64,
}

impl Raise {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Raise {
        Raise {
            raised: AtomicU64::new(0),
            begun: AtomicU64::new(0),
        }
    }

    /// The ticket of a raise with no job of its own (a client held for the end of a walk): the next
    /// unit of any work ends it.
    pub const ANY: u64 = 1;

    /// Raises the worker for the job `ticket`, which is in the table already, or for `ANY`. A raise
    /// for a later job stays.
    pub fn set(&self, ticket: u64) {
        self.raised.fetch_max(ticket, Ordering::AcqRel);
    }

    /// Ends any raise: the request thread's.
    pub fn clear(&self) {
        self.raised.store(0, Ordering::Release);
    }

    pub fn is_set(&self) -> bool {
        self.seen() != 0
    }

    /// The raise the worker sees before it looks at the queue, for `end_of_idle_step`.
    pub fn seen(&self) -> u64 {
        self.raised.load(Ordering::Acquire)
    }

    /// The worker begins a unit of the job `ticket`.
    pub fn unit_begins(&self, ticket: u64) {
        self.begun.store(ticket, Ordering::Release);
    }

    /// A unit of the job that had `ticket` when it was chosen is made, or an idle step right after
    /// that job. `ready` says whether a job with the ticket given is in the table and waits for
    /// nothing but the worker. Whether a raise ended.
    pub fn end_of_unit(&self, ticket: u64, ready: impl FnOnce(u64) -> bool) -> bool {
        let raised = self.seen();
        if raised == 0 {
            return false;
        }
        // The break `break-datafs-raise-by-ticket` takes the order of the tickets for the order the
        // jobs run in.
        let ends = if cfg!(feature = "break-datafs-raise-any") {
            true
        } else if cfg!(feature = "break-datafs-raise-by-ticket") {
            raised <= ticket
        } else {
            raised == ticket || raised == Self::ANY || !ready(raised)
        };
        ends && self.end(raised)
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
                .raised
                .compare_exchange(raised, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }
}

/// The look of the heartbeats at a raise: the first beat that sees progress since the raise ends it,
/// so that a long unit of work (a walk made in one piece) does not go on at the ceiling. A raised job
/// that is ready and not begun keeps it for as long as the worker begins a unit between two beats;
/// with none begun a long unit stands before the job, and the second beat ends the raise.
pub struct Beats {
    /// The unit in hand at the last beat with this raise; None at the first.
    begun: Option<u64>,
}

impl Beats {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Beats {
        Beats { begun: None }
    }

    /// The worker is raised, and was not before.
    pub fn restart(&mut self) {
        self.begun = None;
    }

    /// A beat, with the worker raised; `progress` says whether a disk call or a job completed since
    /// the raise, `ready` is as for `Raise::end_of_unit`. Whether the beat ends the raise.
    pub fn must_end(
        &mut self,
        raise: &Raise,
        progress: bool,
        ready: impl FnOnce(u64) -> bool,
    ) -> bool {
        let raised = raise.seen();
        let begun = raise.begun.load(Ordering::Acquire);
        let same = self.begun.replace(begun) == Some(begun);
        let waits =
            begun != raised && !same && !cfg!(feature = "break-datafs-raise-beat") && ready(raised);
        progress && !waits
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
    fn a_connect_held_for_150_s_ends_the_service() {
        const S: u64 = 1_000_000_000;
        let progress = Progress::new();
        progress.connect_sent(S);
        let stuck = |now| must_exit(false, now, 0, progress.seen(now), [2 * S], STUCK_NS);
        assert!(!stuck(140 * S));
        assert!(stuck(151 * S), "the service waits for its disk for ever");
    }

    #[test]
    fn a_held_connect_is_progress() {
        const S: u64 = 1_000_000_000;
        let progress = Progress::new();
        progress.disk_call(S);
        progress.connect_sent(S);
        let stuck = |now| must_exit(false, now, 0, progress.seen(now), [2 * S], STUCK_NS);
        assert!(!stuck(30 * S), "the service ends while init holds the call");
        progress.connect_answered(31 * S);
        assert!(!stuck(50 * S));
        assert!(stuck(52 * S), "silence counts again after the answer");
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

    /// The job is in the table and ready.
    fn ready(_: u64) -> bool {
        true
    }

    /// The job is parked, or done.
    fn away(_: u64) -> bool {
        false
    }

    #[test]
    fn a_raise_ends_with_the_unit_of_its_job() {
        let raise = Raise::new();
        assert!(!raise.is_set() && !raise.end_of_unit(4, away) && !raise.end_of_idle_step(0));
        raise.set(5);
        assert!(raise.is_set());
        assert!(raise.end_of_unit(5, ready) && !raise.is_set());
        // The job of the raise waits for a lease and another runs.
        raise.set(5);
        assert!(raise.end_of_unit(6, away) && !raise.is_set());
        // It waits and nothing can run: one idle step at the ceiling.
        raise.set(5);
        let seen = raise.seen();
        assert!(raise.end_of_idle_step(seen) && !raise.is_set());
        // A client held for the walk: any unit ends it.
        raise.set(Raise::ANY);
        assert!(raise.end_of_unit(6, ready) && !raise.is_set());
    }

    #[test]
    fn a_raise_outlives_the_units_before_its_job() {
        let raise = Raise::new();
        // Job 4 ends, the request thread queues job 5 and raises, and the idle step after job 4 ends.
        assert!(!raise.end_of_unit(4, ready));
        raise.set(5);
        assert!(
            !raise.end_of_unit(4, ready) && raise.is_set(),
            "the step after an older job ended the raise"
        );
        // A client held for the walk leaves the raise of the job alone.
        raise.set(Raise::ANY);
        assert!(!raise.end_of_unit(4, ready) && raise.end_of_unit(5, ready));
        // The queue is empty at the look, and job 6 comes during the idle step.
        let seen = raise.seen();
        raise.set(6);
        assert!(
            !raise.end_of_idle_step(seen) && raise.is_set(),
            "the idle step ended the raise of a job that came during it"
        );
        // The same with an older raise in sight before the look.
        let seen = raise.seen();
        raise.set(7);
        assert!(!raise.end_of_idle_step(seen) && raise.is_set());
    }

    #[test]
    fn a_later_job_that_runs_first_leaves_the_raise() {
        // Job 3 waits for a lease, job 5 is raised and ready, and the part 9 of the holder takes the
        // place of job 3.
        let raise = Raise::new();
        raise.set(5);
        assert!(
            !raise.end_of_unit(9, |ticket| ticket == 5) && raise.is_set(),
            "a part of a lease ended the raise of a job it went before"
        );
        assert!(raise.end_of_unit(5, away));
    }

    #[test]
    fn a_beat_leaves_the_raise_of_a_job_that_is_not_begun() {
        let (raise, mut beats) = (Raise::new(), Beats::new());
        raise.unit_begins(4);
        raise.set(6);
        beats.restart();
        assert!(!beats.must_end(&raise, false, ready), "no progress yet");
        // Job 5 goes before it, and progress is made.
        raise.unit_begins(5);
        assert!(
            !beats.must_end(&raise, true, ready),
            "a beat ended the raise of a job that waits"
        );
        // Job 5 is long: the next beat finds it in hand still.
        assert!(beats.must_end(&raise, true, ready), "a long unit keeps it");
        // The first beat after the raise knows no unit before.
        beats.restart();
        assert!(!beats.must_end(&raise, true, ready));
        // The job itself is begun and long, or it is parked.
        raise.unit_begins(6);
        assert!(beats.must_end(&raise, true, ready), "its own long unit");
        raise.unit_begins(7);
        assert!(beats.must_end(&raise, true, away), "a parked job");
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
