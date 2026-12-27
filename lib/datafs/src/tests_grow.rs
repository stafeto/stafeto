// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The growth of a file by a gap in steps (stafeto#1671), with the jobs served as the worker serves
//! them: `pick`, then `grow_step`, then the request.

use crate::fs::{Fs, Storage};
use crate::mem::{MemDevice, Survive};
use crate::server::{Candidate, GROW_SLICE, Growth};
use crate::tests_perm::{OTHER, OWNER, Rig};
use crate::{BLOCK, Device};
use proto_data as p;
use proto_wire::{Status, Writer};
use std::boxed::Box;
use std::vec::Vec;

const MIB: u64 = 1 << 20;

struct Job {
    id: usize,
    ticket: u64,
    who: u64,
    request: Vec<u8>,
}

struct Queue {
    jobs: Vec<Job>,
    next: u64,
}

/// What a run of a job did: its id, the answer (None after a step of a growth) and the sectors
/// written.
struct Ran {
    id: usize,
    answer: Option<Result<Vec<u8>, Status>>,
    written: u64,
}

impl Queue {
    fn new() -> Queue {
        Queue {
            jobs: Vec::new(),
            next: 1,
        }
    }

    fn add(&mut self, id: usize, who: u64, build: impl FnOnce(&mut Writer) -> Result<(), Status>) {
        let mut w = Writer::new();
        build(&mut w).unwrap();
        let ticket = self.next;
        self.next += 1;
        self.jobs.push(Job {
            id,
            ticket,
            who,
            request: w.as_bytes().to_vec(),
        });
    }

    /// One run of the job the server picks.
    fn run(&mut self, rig: &mut Rig, stopping: bool) -> Ran {
        let pick = {
            let cands: Vec<Candidate<'_>> = self
                .jobs
                .iter()
                .map(|j| Candidate {
                    id: j.id,
                    ticket: j.ticket,
                    owner: j.who,
                    queued_at: 0,
                    request: &j.request,
                })
                .collect();
            rig.server.pick(&cands).run
        };
        let id = pick.expect("a job can run");
        let at = self.jobs.iter().position(|j| j.id == id).unwrap();
        let before = rig.fs.device().written;
        let step = rig.server.grow_step(
            &mut rig.fs,
            self.jobs[at].who,
            &self.jobs[at].request,
            id,
            stopping,
        );
        let reply = match step {
            Growth::More => {
                self.jobs[at].ticket = self.next;
                self.next += 1;
                None
            }
            Growth::Refused(status) => {
                let mut w = Writer::new();
                w.u32(status.code()).unwrap();
                Some(w)
            }
            Growth::Run => {
                let job = &self.jobs[at];
                Some(rig.server.handle(&mut rig.fs, job.who, 0, &job.request))
            }
        };
        let answer = reply.map(|reply| {
            self.jobs.remove(at);
            p::reply(reply.as_bytes()).map(|mut r| r.bytes(r.left()).unwrap().to_vec())
        });
        Ran {
            id,
            answer,
            written: rig.fs.device().written - before,
        }
    }

    fn drain(&mut self, rig: &mut Rig) -> Vec<Ran> {
        let mut log = Vec::new();
        while !self.jobs.is_empty() {
            log.push(self.run(rig, false));
        }
        log
    }
}

fn rig() -> Rig {
    let mut rig = Rig::on(MemDevice::new(32_768));
    rig.mkdir(crate::tests_perm::ROOT, b"/d", 0o777).unwrap();
    rig
}

fn open(rig: &mut Rig, who: u64, path: &[u8]) -> u32 {
    let h = rig
        .open(who, path, p::READ | p::WRITE | p::CREATE, 0o666)
        .unwrap();
    rig.ok(who, |w| p::handle_call(p::Method::Fsync, h, w));
    h
}

fn size(rig: &mut Rig, path: &[u8]) -> u64 {
    rig.stat(OWNER, path).unwrap().size
}

/// The sectors one step may write: its slice and some commits and pointers around it.
const STEP_SECTORS: u64 = 2 * (GROW_SLICE as u64 / 512);

#[test]
fn a_long_truncate_runs_in_steps_and_the_jobs_of_other_files_run_between() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    let other = open(&mut rig, OTHER, b"/d/g");
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, 4 * MIB, w));
    q.add(2, OTHER, |w| p::pwrite(other, 0, b"x", w));
    q.add(3, OTHER, |w| p::path_call(p::Method::Stat, b"/d/f", w));
    let log = q.drain(&mut rig);
    let at = |id: usize| {
        log.iter()
            .position(|r| r.id == id && r.answer.is_some())
            .unwrap()
    };
    assert!(
        at(2) < at(1),
        "the write of another file waited for the growth"
    );
    assert!(at(1) < at(3), "a stat of the file saw it while it grew");
    let steps = log.iter().filter(|r| r.answer.is_none()).count() as u64;
    assert!(steps >= 4 * MIB / u64::from(GROW_SLICE), "{steps} steps");
    for r in log.iter().filter(|r| r.id == 1) {
        assert!(
            r.written <= STEP_SECTORS,
            "a run wrote {} sectors",
            r.written
        );
    }
    let stat = log[at(3)].answer.clone().unwrap().unwrap();
    assert_eq!(p::Stat::from_bytes(&stat).unwrap().size, 4 * MIB);
    let tail = rig.ok(OWNER, |w| p::pread(f, 100, 4 * MIB - 100, w));
    assert_eq!(&tail[tail.len() - 100..], &[0u8; 100]);
}

#[test]
fn a_write_past_the_end_grows_in_steps_and_then_writes() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::pwrite(f, 2 * MIB, b"Z", w));
    let log = q.drain(&mut rig);
    assert!(log.len() > 10);
    assert!(log.iter().all(|r| r.written <= STEP_SECTORS));
    assert_eq!(size(&mut rig, b"/d/f"), 2 * MIB + 1);
    let got = rig.ok(OWNER, |w| p::pread(f, 4, 0, w));
    assert_eq!(&got[got.len() - 4..], b"abc\0");
    // After a seek, a write goes the same way.
    rig.ok(OWNER, |w| p::seek(f, 3 * MIB as i64, p::SEEK_SET, w));
    let mut q = Queue::new();
    q.add(2, OWNER, |w| p::write(f, b"Y", w));
    assert!(q.drain(&mut rig).len() > 10);
    assert_eq!(size(&mut rig, b"/d/f"), 3 * MIB + 1);
}

#[test]
fn a_volume_that_fills_half_way_gives_no_space_and_the_old_size() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    let g = open(&mut rig, OTHER, b"/d/g");
    let room = BLOCK as u64 * rig.fs.free_blocks().unwrap();
    let want = room * 3 / 4;
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, want, w));
    for _ in 0..3 {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    let chunk = [7u8; 900];
    let mut at = 0;
    while at < room / 2 {
        rig.call(OTHER, |w| p::pwrite(g, at, &chunk, w)).unwrap();
        at += chunk.len() as u64;
    }
    let log = q.drain(&mut rig);
    // No room, or a walk could find the blocks the rewrites of the other file gave back: the
    // caller is told to ask again.
    let answer = log.last().unwrap().answer.clone().unwrap();
    assert!(
        answer == Err(p::code(p::NO_SPACE)) || answer == Err(p::code(p::WALKING)),
        "{answer:?}"
    );
    assert_eq!(size(&mut rig, b"/d/f"), 3);
}

#[test]
fn a_growth_whose_session_goes_or_that_meets_the_stop_leaves_the_old_size() {
    for stop in [false, true] {
        let mut rig = rig();
        let f = open(&mut rig, OWNER, b"/d/f");
        rig.write(OWNER, f, b"abc").unwrap();
        rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
        let mut q = Queue::new();
        q.add(1, OWNER, |w| p::truncate(f, 4 * MIB, w));
        for _ in 0..5 {
            assert!(q.run(&mut rig, false).answer.is_none());
        }
        if stop {
            let answer = q.run(&mut rig, true).answer.unwrap();
            assert_eq!(answer, Err(Status::Kernel(abi::Error::BadState)));
        } else {
            rig.server.gone(&mut rig.fs, OWNER);
        }
        assert_eq!(rig.stat(OTHER, b"/d/f").unwrap().size, 3);
    }
}

#[test]
fn a_cut_of_the_power_in_a_growth_leaves_the_old_size() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, 4 * MIB, w));
    for _ in 0..20 {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    // Other jobs commit between the steps.
    let g = open(&mut rig, OTHER, b"/d/g");
    rig.write(OTHER, g, b"y").unwrap();
    rig.ok(OTHER, |w| p::handle_call(p::Method::Fsync, g, w));
    let Rig { fs, .. } = rig;
    let mut device = fs.into_device();
    device.power_cycle(Survive::All);
    let state: &'static mut Storage = Box::leak(Storage::boxed());
    let mut fs = Fs::new(device, state).unwrap();
    fs.mount().unwrap();
    let file = fs.open(b"/d/f", crate::fs::Open::READ).unwrap();
    assert_eq!(fs.size(file).unwrap(), 3);
    let _ = fs.device().flush();
}
