// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Independent checks run at the same time. Every guest boots on one
//! core of the host and the host has many, so a run of `test`, `ci` or
//! `os-test` gives its boots to a pool of threads. A job's output is kept
//! (out.rs) and printed whole when the jobs before it have printed theirs,
//! so the log reads in the same order whatever the pace. A failed job is
//! named in the summary; the jobs not yet started are dropped after the
//! first failure (the jobs started form a prefix of the list, so every
//! output has its turn).

use std::cell::Cell;
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

/// When set, a failed job does not stop the jobs after it: every job runs
/// and the error names all the failed ones (`cargo xtask ci`).
static KEEP_GOING: AtomicBool = AtomicBool::new(false);

/// The start of the error of a job that has not ended: it failed in a way that a second run alone
/// will judge. The log says `deferred` (never `ok` or `FAILED`) and the job is no failure of the
/// run; the owner of the job makes the second run.
pub const DEFERRED: &str = "DEFERRED: ";

fn is_deferred(error: &str) -> bool {
    error.starts_with(DEFERRED)
}

pub fn keep_going(on: bool) {
    KEEP_GOING.store(on, Ordering::Relaxed);
}

fn keeps_going() -> bool {
    KEEP_GOING.load(Ordering::Relaxed)
}

/// A check that stands alone: it shares with the others only what the
/// builds of xtask guard (`once`, BUILD_LOCK).
pub struct Job {
    name: String,
    /// The expected seconds of the job: while a gate is open (`open_gate`) the waiting job with
    /// the most of them takes the next free place.
    weight: u32,
    run: Box<dyn FnOnce() -> Result<(), String> + Send>,
}

impl Job {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The same job with the expected seconds `weight`.
    pub fn weighted(mut self, weight: u32) -> Job {
        self.weight = weight;
        self
    }

    /// The name and the check, to wrap it in another job.
    pub fn into_parts(self) -> (String, Box<dyn FnOnce() -> Result<(), String> + Send>) {
        (self.name, self.run)
    }
}

pub fn job(name: &str, run: impl FnOnce() -> Result<(), String> + Send + 'static) -> Job {
    Job {
        name: name.to_owned(),
        weight: 0,
        run: Box::new(run),
    }
}

/// The places of the jobs of several `run_all` calls that run at the same time (the pool of a full
/// `cargo xtask ci`): a job takes one place for its run, and when several wait, the one of the most
/// expected seconds goes first (the longest first), the earlier arrival among equals.
struct Gate {
    state: Mutex<GateState>,
    freed: Condvar,
}

struct GateState {
    free: usize,
    next: u64,
    /// The waiting jobs: their weight and arrival.
    waiting: Vec<(u32, u64)>,
}

static GATE: Mutex<Option<Arc<Gate>>> = Mutex::new(None);

thread_local! {
    /// Set on a thread that holds a place: a `run_all` made from it is nested in that place and
    /// takes no other.
    static HOLDS_PLACE: Cell<bool> = const { Cell::new(false) };
}

/// Opens a gate of `places`: until `close_gate`, every job of every `run_all` takes a place of it
/// before it runs.
pub fn open_gate(places: usize) {
    *GATE.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(Gate {
        state: Mutex::new(GateState {
            free: places.max(1),
            next: 0,
            waiting: Vec::new(),
        }),
        freed: Condvar::new(),
    }));
}

/// Takes the calling thread out of the gate for good: the runs it makes take no place. The stream
/// of the host in a full run is such a thread; what it runs is no guest.
pub fn outside_gate() {
    HOLDS_PLACE.with(|h| h.set(true));
}

/// Closes the gate; the jobs that hold a place keep it until they end.
pub fn close_gate() {
    *GATE.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

fn gate() -> Option<Arc<Gate>> {
    if HOLDS_PLACE.with(Cell::get) {
        return None;
    }
    GATE.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// A place of the gate, given back when it drops.
struct Place(Arc<Gate>);

impl Place {
    fn take(gate: Arc<Gate>, weight: u32) -> Place {
        let mut state = gate.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = (weight, state.next);
        state.next += 1;
        state.waiting.push(mine);
        loop {
            let first = state
                .waiting
                .iter()
                .copied()
                .min_by_key(|&(w, at)| (std::cmp::Reverse(w), at));
            if state.free > 0 && first == Some(mine) {
                state.waiting.retain(|&w| w != mine);
                state.free -= 1;
                let more = state.free > 0 && !state.waiting.is_empty();
                drop(state);
                // Another waiter may be first now, with a place left for it.
                if more {
                    gate.freed.notify_all();
                }
                HOLDS_PLACE.with(|h| h.set(true));
                return Place(gate);
            }
            state = gate
                .freed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        HOLDS_PLACE.with(|h| h.set(false));
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.free += 1;
        drop(state);
        self.0.freed.notify_all();
    }
}

/// The default number of jobs at a time: half the cores of the host.
pub fn default_jobs() -> usize {
    std::thread::available_parallelism().map_or(1, |n| (n.get() / 2).max(1))
}

/// The number after `--jobs` in `args`, or the default; an error for any
/// other argument.
pub fn parse_jobs(command: &str, args: &[String]) -> Result<usize, String> {
    match args {
        [] => Ok(default_jobs()),
        [flag, n] if flag == "--jobs" => n
            .parse::<usize>()
            .ok()
            .filter(|&n| n >= 1)
            .ok_or_else(|| format!("{command} --jobs expects a number from 1")),
        _ => Err(format!("usage: cargo xtask {command} [--jobs N]")),
    }
}

struct Done {
    result: Result<(), String>,
    output: String,
    took: Duration,
}

/// Runs `jobs` with at most `limit` at a time. With one, they run in
/// their order on this thread with live output, and the first failure
/// stops the run. With more, each job's output comes whole in the order
/// of `jobs`, then a line of its end, and the error names the failed
/// jobs.
pub fn run_all(jobs: Vec<Job>, limit: usize) -> Result<(), String> {
    // Read here, on the calling thread: a run nested in a job that holds a place takes none.
    let gate = gate();
    if limit <= 1 {
        let mut failed = Vec::new();
        for job in jobs {
            let _place = gate.clone().map(|g| Place::take(g, job.weight));
            let began = Instant::now();
            let result = crate::loader_watch::in_row(&job.name, job.run)
                .map_err(|e| format!("{}: {e}", job.name));
            crate::release_private_images(result.is_err());
            // The line a run of several jobs prints, so that the weights of ci
            // (xtask/src/ci.rs) come from the lines of any lane.
            if result.is_ok() {
                println!(
                    "== ok: {} ({:.1} s)",
                    job.name,
                    began.elapsed().as_secs_f64()
                );
            }
            match result {
                Err(e) if e.contains(DEFERRED) => {
                    println!("== deferred: {}", e.replacen(DEFERRED, "", 1));
                }
                Err(e) if keeps_going() => {
                    println!("== FAILED: {e}");
                    failed.push(e);
                }
                other => other?,
            }
        }
        return if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("{} failed: {}", failed.len(), failed.join(", ")))
        };
    }
    let start = Instant::now();
    let names: Vec<String> = jobs.iter().map(|j| j.name.clone()).collect();
    let total = jobs.len();
    let queue: Mutex<VecDeque<(usize, Job)>> = Mutex::new(jobs.into_iter().enumerate().collect());
    let failed = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<(usize, Done)>();
    let mut results: Vec<Option<Done>> = (0..total).map(|_| None).collect();
    std::thread::scope(|scope| {
        for _ in 0..limit.min(total) {
            let tx = tx.clone();
            let (queue, failed, gate) = (&queue, &failed, &gate);
            scope.spawn(move || {
                loop {
                    if failed.load(Ordering::Relaxed) {
                        break;
                    }
                    let next = queue
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .pop_front();
                    let Some((index, job)) = next else { break };
                    // A job of a pooled run waits for a place of the gate (the time it waits is
                    // no part of its own).
                    let _place = gate.clone().map(|g| Place::take(g, job.weight));
                    let began = Instant::now();
                    // Order 0 is outside the jobs: the jobs count from 1.
                    let (result, output) = crate::out::capture(index + 1, || {
                        catch_unwind(AssertUnwindSafe(|| {
                            crate::loader_watch::in_row(&job.name, job.run)
                        }))
                        .unwrap_or_else(|_| Err("panicked".to_owned()))
                    });
                    crate::release_private_images(result.is_err());
                    if result.as_ref().is_err_and(|e| !is_deferred(e)) && !keeps_going() {
                        failed.store(true, Ordering::Relaxed);
                    }
                    let done = Done {
                        result,
                        output,
                        took: began.elapsed(),
                    };
                    if tx.send((index, done)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut next = 0;
        while let Ok((index, done)) = rx.recv() {
            results[index] = Some(done);
            while let Some(done) = results.get(next).and_then(Option::as_ref) {
                print!("{}", done.output);
                match &done.result {
                    Ok(()) => println!(
                        "== ok: {} ({:.1} s) [{}/{total}]",
                        names[next],
                        done.took.as_secs_f64(),
                        next + 1
                    ),
                    Err(e) if is_deferred(e) => println!(
                        "== deferred: {} ({:.1} s): {} [{}/{total}]",
                        names[next],
                        done.took.as_secs_f64(),
                        &e[DEFERRED.len()..],
                        next + 1
                    ),
                    Err(e) => println!(
                        "== FAILED: {} ({:.1} s): {e}",
                        names[next],
                        done.took.as_secs_f64()
                    ),
                }
                next += 1;
            }
        }
    });
    let failures: Vec<String> = results
        .iter()
        .enumerate()
        .filter_map(|(i, done)| match done.as_ref()?.result.as_ref() {
            Err(why) if is_deferred(why) => None,
            Err(why) => Some(format!(
                "{} ({})",
                names[i],
                why.lines().next().unwrap_or_default()
            )),
            Ok(()) => None,
        })
        .collect();
    let skipped = results.iter().filter(|done| done.is_none()).count();
    println!(
        "{} jobs, {limit} at a time, {:.0} s",
        total - skipped,
        start.elapsed().as_secs_f64()
    );
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} failed: {}{}",
            failures.len(),
            failures.join(", "),
            if skipped > 0 {
                format!("; {skipped} not run")
            } else {
                String::new()
            }
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(name: &str) -> Job {
        job(name, || Ok(()))
    }

    #[test]
    fn jobs_in_a_pool_all_run() {
        let jobs = (0..9).map(|i| ok(&format!("j{i}"))).collect();
        assert_eq!(run_all(jobs, 4), Ok(()));
    }

    #[test]
    fn concurrent_package_writers_keep_their_own_bytes_until_publish() {
        let path = std::env::temp_dir().join(format!("pkg-{}.stpkg", crate::unique_id()));
        std::fs::write(&path, b"old").unwrap();
        let (a, first) = std::sync::mpsc::channel();
        let (b, second) = std::sync::mpsc::channel();
        let writer = |name: &'static str,
                      tx: std::sync::mpsc::Sender<std::path::PathBuf>,
                      rx: std::sync::mpsc::Receiver<std::path::PathBuf>| {
            let path = path.clone();
            job(name, move || {
                crate::publish(&path, |part| {
                    std::fs::write(part, name).unwrap();
                    tx.send(part.to_owned()).unwrap();
                    let other = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
                    assert_ne!(part, other);
                    assert_eq!(std::fs::read_to_string(part).unwrap(), name);
                    Ok(())
                })
            })
        };
        let jobs = vec![
            writer("net-try", a, second),
            writer("net-try restart", b, first),
        ];
        run_all(jobs, 2).unwrap();
        let kept = std::fs::read_to_string(&path).unwrap();
        assert!(matches!(kept.as_str(), "net-try" | "net-try restart"));
        let failed = crate::publish(&path, |part| {
            std::fs::write(part, "partial").unwrap();
            Err::<(), _>("interrupted".to_owned())
        });
        assert!(failed.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), kept);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_failure_is_named() {
        let jobs = vec![ok("a"), job("b", || Err("broken".to_owned()))];
        let e = run_all(jobs, 3).unwrap_err();
        assert!(e.contains("b"), "{e}");
    }

    /// A job that panics ends as `panicked` in the summary.
    #[test]
    fn a_panic_is_caught_and_named() {
        let jobs = vec![job("boom", || panic!("boom"))];
        let e = run_all(jobs, 2).unwrap_err();
        assert_eq!(e, "1 failed: boom (panicked)");
    }

    #[test]
    fn one_job_at_a_time_stops_at_the_first_failure() {
        let jobs = vec![job("a", || Err("x".to_owned())), job("b", || Ok(()))];
        assert_eq!(run_all(jobs, 1), Err("a: x".to_owned()));
    }

    /// A deferred job is no failure and is never reported as ok.
    #[test]
    fn a_deferred_job_is_no_failure() {
        let jobs = vec![
            ok("a"),
            job("b", || Err(format!("{DEFERRED}later"))),
            ok("c"),
        ];
        assert_eq!(run_all(jobs, 2), Ok(()));
        let jobs = vec![job("b", || Err(format!("{DEFERRED}later"))), ok("c")];
        assert_eq!(run_all(jobs, 1), Ok(()));
    }

    /// The places of a gate go to the waiting job of the most expected seconds, and no more jobs
    /// hold a place than the gate has.
    #[test]
    fn a_gate_serves_the_heaviest_first_and_holds_its_width() {
        let gate = Arc::new(Gate {
            state: Mutex::new(GateState {
                free: 1,
                next: 0,
                waiting: Vec::new(),
            }),
            freed: Condvar::new(),
        });
        let order = Mutex::new(Vec::new());
        let held = Place::take(Arc::clone(&gate), 1);
        std::thread::scope(|scope| {
            for weight in [5, 50, 10] {
                let (gate, order) = (Arc::clone(&gate), &order);
                scope.spawn(move || {
                    let _place = Place::take(gate, weight);
                    order.lock().unwrap().push(weight);
                    std::thread::sleep(Duration::from_millis(20));
                });
            }
            // All three wait while the first place is held.
            while gate.state.lock().unwrap().waiting.len() < 3 {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(order.lock().unwrap().is_empty());
            drop(held);
        });
        assert_eq!(*order.lock().unwrap(), [50, 10, 5]);
    }

    /// A job that holds a place and runs jobs itself takes no second place: the run inside it does
    /// not wait for the gate.
    #[test]
    fn a_run_inside_a_job_takes_no_place_of_the_gate() {
        let gate = Arc::new(Gate {
            state: Mutex::new(GateState {
                free: 1,
                next: 0,
                waiting: Vec::new(),
            }),
            freed: Condvar::new(),
        });
        let _place = Place::take(gate, 1);
        assert!(super::gate().is_none());
    }

    #[test]
    fn jobs_flag() {
        assert_eq!(parse_jobs("ci", &["--jobs".into(), "3".into()]), Ok(3));
        assert!(parse_jobs("ci", &["--jobs".into(), "0".into()]).is_err());
        assert!(parse_jobs("ci", &["--bogus".into()]).is_err());
        assert!(parse_jobs("ci", &[]).unwrap() >= 1);
    }
}
