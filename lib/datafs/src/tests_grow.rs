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
                let reply = rig.server.handle(&mut rig.fs, job.who, 0, &job.request);
                rig.server
                    .grow_end(&mut rig.fs, job.who, id, reply.as_bytes());
                Some(reply)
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
    let second = open(&mut rig, OTHER, b"/d/f");
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, 4 * MIB, w));
    q.add(2, OTHER, |w| p::pwrite(other, 0, b"x", w));
    q.add(3, OTHER, |w| p::pwrite(second, 0, b"y", w));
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
    assert!(
        at(1) < at(3),
        "a second writer of the file wrote while it grew"
    );
    let steps = log.iter().filter(|r| r.answer.is_none()).count() as u64;
    assert!(steps >= 4 * MIB / u64::from(GROW_SLICE), "{steps} steps");
    for r in log.iter().filter(|r| r.id == 1) {
        assert!(
            r.written <= STEP_SECTORS,
            "a run wrote {} sectors",
            r.written
        );
    }
    assert_eq!(size(&mut rig, b"/d/f"), 4 * MIB);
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

#[test]
fn a_stat_of_a_growing_file_answers_its_old_size_at_once() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    let other = open(&mut rig, OTHER, b"/d/f");
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, 4 * MIB, w));
    assert!(q.run(&mut rig, false).answer.is_none());
    q.add(2, OTHER, |w| p::path_call(p::Method::Stat, b"/d/f", w));
    q.add(3, OTHER, |w| p::handle_call(p::Method::Fstat, other, w));
    for _ in 0..4 {
        q.run(&mut rig, false);
    }
    assert_eq!(q.jobs.len(), 1, "a STAT waited for the growth");
    assert_eq!(size(&mut rig, b"/d/f"), 3);
}

/// The last close of a growing file waits for the end of the growth.
#[test]
fn the_last_close_of_a_growing_file_waits() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, MIB, w));
    assert!(q.run(&mut rig, false).answer.is_none());
    q.add(2, OWNER, |w| p::handle_call(p::Method::Close, f, w));
    let log = q.drain(&mut rig);
    let at = |id: usize| {
        log.iter()
            .position(|r| r.id == id && r.answer.is_some())
            .unwrap()
    };
    assert!(at(1) < at(2), "it ran while the file grew");
    assert!(log.iter().all(|r| !matches!(r.answer, Some(Err(_)))));
}

/// The changes of the name of a growing file, with a second file beside it: what each leaves at the
/// names `/d/f` and `/d/n`, the size of the growing file standing for it (None: no file).
type Change = (
    fn(&mut Writer) -> Result<(), Status>,
    [Option<u64>; 2],
    [Option<u64>; 2],
);

const CHANGES: [Change; 4] = [
    (
        |w| p::path_call(p::Method::Unlink, b"/d/f", w),
        [Some(3), None],
        [None, None],
    ),
    (
        |w| p::rename(b"/d/f", b"/d/n", w),
        [Some(3), None],
        [None, Some(3)],
    ),
    // Over a file, and over the growing file.
    (
        |w| p::rename(b"/d/f", b"/d/n", w),
        [Some(3), Some(5)],
        [None, Some(3)],
    ),
    (
        |w| p::rename(b"/d/n", b"/d/f", w),
        [Some(3), Some(5)],
        [Some(5), None],
    ),
];

/// `/d/f` of 3 bytes grows for the job 1, and `/d/n` has 5 bytes when the change needs it; every write
/// before the growth is synced.
fn growing_with(second: bool) -> (Rig, u32, Queue) {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    if second {
        let n = open(&mut rig, OTHER, b"/d/n");
        rig.write(OTHER, n, b"hello").unwrap();
        rig.ok(OTHER, |w| p::handle_call(p::Method::Fsync, n, w));
        rig.ok(OTHER, |w| p::handle_call(p::Method::Close, n, w));
    }
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, 4 * MIB, w));
    for _ in 0..20 {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    (rig, f, q)
}

/// An unlink or a rename of a growing file, and a rename over it, run between two steps
/// (stafeto#1702); the growth goes on to its end on the file wherever its name is, and a later sync
/// finds the entry.
#[test]
fn the_name_of_a_growing_file_changes_between_two_steps() {
    for (n, (change, before, after)) in CHANGES.into_iter().enumerate() {
        let (mut rig, f, mut q) = growing_with(before[1].is_some());
        q.add(2, crate::tests_perm::ROOT, change);
        let log: Vec<Ran> = (0..3).map(|_| q.run(&mut rig, false)).collect();
        let ran = log
            .iter()
            .find(|r| r.id == 2)
            .and_then(|r| r.answer.clone())
            .unwrap_or_else(|| panic!("change {n} waited for the growth"));
        ran.unwrap();
        let sizes = |rig: &mut Rig| {
            [b"/d/f", b"/d/n"].map(|path| rig.stat(OWNER, path).ok().map(|s| s.size))
        };
        assert_eq!(sizes(&mut rig), after, "change {n}: the names");
        for r in q.drain(&mut rig) {
            assert!(!matches!(r.answer, Some(Err(_))), "change {n}: the growth");
        }
        // The descriptor sees the whole file, and what is written to it is under the new name.
        rig.ok(OWNER, |w| p::pwrite(f, 4 * MIB, b"end", w));
        rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
        assert_eq!(
            rig.call(OWNER, |w| p::pread(f, 8, 4 * MIB - 2, w)).unwrap(),
            b"\x05\0\0\0\0\0end"
        );
        let grown = after.map(|s| s.map(|s| if s == 3 { 4 * MIB + 3 } else { s }));
        assert_eq!(sizes(&mut rig), grown, "change {n}: after the growth");
        rig.ok(OWNER, |w| p::handle_call(p::Method::Close, f, w));
        assert_eq!(sizes(&mut rig), grown, "change {n}: after the close");
    }
}

/// Many names beside the file, so that its entry moves to another pair with the rename and the pairs
/// split and are written again while the handle has no entry: the growth ends in the file of the name.
#[test]
fn a_growing_file_keeps_its_entry_through_splits() {
    let mut rig = rig();
    rig.mkdir(crate::tests_perm::ROOT, b"/e", 0o777).unwrap();
    let f = open(&mut rig, OWNER, b"/d/m");
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, 8 * MIB, w));
    assert!(q.run(&mut rig, false).answer.is_none());
    let mut name = b"/d/m".to_vec();
    for round in 0..40u32 {
        let dir = if round % 3 == 0 { "/e" } else { "/d" };
        // Names on both sides of the file's, long enough to fill the pairs.
        for side in ["a", "z"] {
            let filler = std::format!("{dir}/{side}{round:03}{}", "x".repeat(180));
            let h = rig
                .open(OWNER, filler.as_bytes(), p::WRITE | p::CREATE, 0o644)
                .unwrap();
            rig.ok(OWNER, |w| p::handle_call(p::Method::Close, h, w));
        }
        let next = std::format!(
            "{dir}/m{round:03}{}",
            "y".repeat((round as usize * 37) % 200)
        );
        q.add(2, OWNER, |w| p::rename(&name, next.as_bytes(), w));
        name = next.into_bytes();
        while q.jobs.iter().any(|j| j.id == 2) {
            let r = q.run(&mut rig, false);
            assert!(r.id == 1 || r.answer.unwrap().is_ok(), "round {round}");
        }
    }
    assert!(q.jobs.len() == 1, "the growth ended before the renames");
    q.drain(&mut rig);
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    rig.ok(OWNER, |w| p::handle_call(p::Method::Close, f, w));
    assert_eq!(size(&mut rig, &name), 8 * MIB);
    let Rig { fs, .. } = rig;
    let mut fs = again(fs.into_device(), Survive::All);
    let file = fs.open(&name, crate::fs::Open::READ).unwrap();
    assert_eq!(fs.size(file).unwrap(), 8 * MIB);
}

/// The volume after a loss of the power.
fn again(mut device: MemDevice, survive: Survive) -> Fs<'static, MemDevice> {
    device.power_cycle(survive);
    let state: &'static mut Storage = Box::leak(Storage::boxed());
    let mut fs = Fs::new(device, state).unwrap();
    fs.mount().expect("the volume mounts after the cut");
    crate::server::recover_orphans(&mut fs).expect("the recovery runs");
    fs
}

/// The power goes at each sector of such a change and of the steps after it: the names are those before
/// it or those after it, and the growing file has its old size under the one it has.
#[test]
fn a_cut_in_the_change_of_a_growing_name_leaves_one_name_and_the_old_size() {
    let run = |change: &Change, cut: Option<u64>, survive: Survive| {
        let (mut rig, _, mut q) = growing_with(change.1[1].is_some());
        let before = rig.fs.device().written;
        rig.fs.device().cut_after(cut);
        q.add(2, crate::tests_perm::ROOT, change.0);
        for _ in 0..4 {
            if !q.jobs.is_empty() {
                q.run(&mut rig, false);
            }
        }
        let written = rig.fs.device().written - before;
        let mut fs = again(rig.fs.into_device(), survive);
        let sizes = [b"/d/f", b"/d/n"].map(|path| fs.stat(path).ok().map(|i| u64::from(i.size)));
        (sizes, written)
    };
    for (n, change) in CHANGES.iter().enumerate() {
        let (whole, total) = run(change, None, Survive::All);
        assert_eq!(whole, change.2, "change {n} without a cut");
        for cut in 0..total {
            for survive in [
                Survive::None,
                Survive::All,
                Survive::Random(cut * 2 + 1),
                Survive::Prefix(cut as usize % 5),
            ] {
                let (sizes, _) = run(change, Some(cut), survive);
                assert!(
                    sizes == change.1 || sizes == change.2,
                    "change {n}: cut {cut} {survive:?}: {sizes:?}"
                );
            }
        }
    }
}

/// The rename over a growing file fails after the file went under the orphans: it comes back to its name,
/// and the growth ends there.
#[test]
fn a_growing_file_comes_back_when_the_rename_over_it_fails() {
    let (mut rig, f, mut q) = growing_with(true);
    rig.server.fail_second = true;
    q.add(2, crate::tests_perm::ROOT, |w| {
        p::rename(b"/d/n", b"/d/f", w)
    });
    let log: Vec<Ran> = (0..3).map(|_| q.run(&mut rig, false)).collect();
    assert!(
        log.iter()
            .any(|r| r.id == 2 && matches!(r.answer, Some(Err(_))))
    );
    rig.server.fail_second = false;
    assert_eq!((size(&mut rig, b"/d/f"), size(&mut rig, b"/d/n")), (3, 5));
    for r in q.drain(&mut rig) {
        assert!(!matches!(r.answer, Some(Err(_))), "the growth");
    }
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    rig.ok(OWNER, |w| p::handle_call(p::Method::Close, f, w));
    let Rig { fs, .. } = rig;
    let mut fs = again(fs.into_device(), Survive::All);
    assert_eq!(u64::from(fs.stat(b"/d/f").unwrap().size), 4 * MIB);
}

/// The entry of the moved file is not found again: the rename holds, the file is given up, and its
/// descriptions answer IO. Another file opened meanwhile is not reached through them.
#[test]
fn a_growing_file_that_loses_its_entry_answers_io() {
    let (mut rig, f, mut q) = growing_with(false);
    rig.server.fail_reopen = true;
    q.add(2, OWNER, |w| p::rename(b"/d/f", b"/d/n", w));
    let mut answers = Vec::new();
    for r in q.drain(&mut rig) {
        answers.extend(r.answer.map(|a| (r.id, a.map(drop))));
    }
    rig.server.fail_reopen = false;
    answers.sort_by_key(|a| a.0);
    assert_eq!(
        answers,
        [(1, Err(p::code(p::IO))), (2, Ok(()))],
        "the growth and the rename"
    );
    let g = open(&mut rig, OTHER, b"/d/g");
    rig.write(OTHER, g, b"whole").unwrap();
    assert_eq!(
        rig.call(OWNER, |w| p::pwrite(f, 0, b"x", w)).unwrap_err(),
        p::code(p::IO)
    );
    assert_eq!(size(&mut rig, b"/d/n"), 3);
    assert_eq!(
        rig.call(OTHER, |w| p::pread(g, 8, 0, w)).unwrap(),
        b"\x05\0\0\0whole"
    );
}

/// The layer service opens a growing file with truncation for a program, on the one thread that asks for
/// every program: the answer comes at once and says to ask again, and no walk is owed for it.
#[test]
fn an_open_with_truncation_for_a_program_is_told_to_come_again() {
    let (mut rig, _, mut q) = growing_with(false);
    let flags = p::WRITE | p::TRUNCATE | p::FOR_PROGRAM;
    q.add(2, crate::tests_perm::ROOT, |w| {
        p::open(b"/d/f", flags, 0, w)
    });
    let log: Vec<Ran> = (0..3).map(|_| q.run(&mut rig, false)).collect();
    let answer = log
        .iter()
        .find(|r| r.id == 2)
        .and_then(|r| r.answer.clone());
    assert_eq!(answer, Some(Err(p::code(p::WALKING))));
    assert!(!rig.server.walk_pending(&rig.fs), "a walk is owed");
    q.drain(&mut rig);
    q.add(3, crate::tests_perm::ROOT, |w| {
        p::open(b"/d/f", flags, 0, w)
    });
    assert!(q.run(&mut rig, false).answer.unwrap().is_ok());
    assert_eq!(size(&mut rig, b"/d/f"), 0);
}

/// The same for a file opened into a place of the program (OPEN_INTO): the layer service sends it on
/// the same thread.
#[test]
fn an_open_into_a_place_with_truncation_is_told_to_come_again() {
    let (mut rig, _, mut q) = growing_with(false);
    let place = rig
        .call(OTHER, |w| p::header_only(p::Method::Empty, w))
        .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
        .unwrap();
    let into = p::OpenInto {
        handle: place,
        pid: 2100,
        flags: p::WRITE | p::TRUNCATE,
        mode: 0,
        path: b"/d/f",
        name: b"",
    };
    q.add(2, crate::tests_perm::ROOT, |w| p::open_into(&into, w));
    let log: Vec<Ran> = (0..3).map(|_| q.run(&mut rig, false)).collect();
    let answer = log
        .iter()
        .find(|r| r.id == 2)
        .and_then(|r| r.answer.clone());
    assert_eq!(answer, Some(Err(p::code(p::WALKING))));
    assert!(!rig.server.walk_pending(&rig.fs), "a walk is owed");
    q.drain(&mut rig);
    q.add(3, crate::tests_perm::ROOT, |w| p::open_into(&into, w));
    assert!(q.run(&mut rig, false).answer.unwrap().is_ok());
    assert_eq!(size(&mut rig, b"/d/f"), 0);
}

/// Walks beside the changes in the middle of a growth, one of them after a change of the mode: the
/// growing file keeps its blocks, and nothing of the growth reaches the volume.
#[test]
fn walks_in_a_growth_keep_its_blocks() {
    for dirty in [false, true] {
        let mut rig = rig();
        let f = open(&mut rig, OWNER, b"/d/f");
        let g = open(&mut rig, OTHER, b"/d/g");
        rig.write(OWNER, f, b"abc").unwrap();
        if !dirty {
            rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
        }
        let mut q = Queue::new();
        q.add(1, OWNER, |w| p::truncate(f, 4 * MIB, w));
        for _ in 0..80 {
            assert!(q.run(&mut rig, false).answer.is_none());
        }
        assert!(rig.server.begin_live_walk(&mut rig.fs));
        rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
        for _ in 0..80 {
            assert!(q.run(&mut rig, false).answer.is_none());
        }
        rig.ok(OWNER, |w| p::fchmod(f, 0o600, w));
        assert!(rig.server.begin_live_walk(&mut rig.fs));
        rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
        let chunk = [7u8; 900];
        let mut at = 0u64;
        while at < 11 * MIB {
            if rig.call(OTHER, |w| p::pwrite(g, at, &chunk, w)).is_err() {
                break;
            }
            at += 900;
        }
        rig.ok(OTHER, |w| p::handle_call(p::Method::Fsync, g, w));
        let log = q.drain(&mut rig);
        assert!(log.last().unwrap().answer.clone().unwrap().is_ok());
        for (handle, who, len, byte) in [(f, OWNER, 4 * MIB, 0u8), (g, OTHER, at, 7)] {
            let mut o = if byte == 0 { 3 } else { 0 };
            while o < len {
                let got = rig
                    .call(who, |w| p::pread(handle, 512, o, w))
                    .unwrap_or_else(|e| panic!("dirty {dirty}: the read at {o}: {e:?}"));
                assert!(
                    got[4..].iter().all(|&x| x == byte),
                    "dirty {dirty}: bytes of another file at {o}"
                );
                o += 512;
            }
        }
    }
}

#[test]
fn a_cut_of_the_power_after_a_walk_in_a_growth_leaves_the_old_size() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    rig.write(OWNER, f, b"def").unwrap();
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, 4 * MIB, w));
    for _ in 0..20 {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    let Rig { fs, .. } = rig;
    let mut device = fs.into_device();
    device.power_cycle(Survive::All);
    let state: &'static mut Storage = Box::leak(Storage::boxed());
    let mut fs = Fs::new(device, state).unwrap();
    fs.mount().unwrap();
    let file = fs.open(b"/d/f", crate::fs::Open::READ).unwrap();
    assert_eq!(fs.size(file).unwrap(), 3, "the walk committed the growth");
}

/// A write past the end that does not find the room for its own first block leaves the file as it
/// was, whatever the room left for the gap.
#[test]
fn a_write_past_the_end_that_has_no_room_for_itself_leaves_the_old_size() {
    for back in [0u64, 1, 2, 4, 8, 16, 32] {
        let mut rig = rig();
        let f = open(&mut rig, OWNER, b"/d/f");
        rig.write(OWNER, f, b"abc").unwrap();
        rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
        let room = BLOCK as u64 * (rig.fs.free_blocks().unwrap() - crate::attr::RESERVE_BLOCKS);
        let to = 3 + room - back * BLOCK as u64;
        let mut q = Queue::new();
        q.add(1, OWNER, |w| p::pwrite(f, to, b"Z", w));
        let log = q.drain(&mut rig);
        let answer = log.last().unwrap().answer.clone().unwrap();
        let got = size(&mut rig, b"/d/f");
        assert!(
            (answer.is_ok() && got == to + 1) || (answer.is_err() && got == 3),
            "back {back}: {answer:?}, size {got} of {to}"
        );
    }
}

/// The growth is done, and before the write runs another file takes the room it had: the write
/// is refused and the file has its old size (stafeto#1766).
#[test]
fn a_write_after_a_growth_that_lost_its_room_leaves_the_old_size() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    let g = open(&mut rig, OTHER, b"/d/g");
    rig.write(OWNER, f, b"abc").unwrap();
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    let to = 4 * u64::from(GROW_SLICE);
    let chunk = [7u8; 900];
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::pwrite(f, to, &chunk, w));
    let steps = (to - 3).div_ceil(u64::from(GROW_SLICE));
    for _ in 0..steps {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    let mut at = 0;
    while rig.call(OTHER, |w| p::pwrite(g, at, &chunk, w)).is_ok() {
        at += chunk.len() as u64;
    }
    let log = q.drain(&mut rig);
    let answer = log.last().unwrap().answer.clone().unwrap();
    assert!(
        answer == Err(p::code(p::NO_SPACE)) || answer == Err(p::code(p::WALKING)),
        "{answer:?}"
    );
    assert_eq!(size(&mut rig, b"/d/f"), 3);
}

/// The growth is done and the device refuses the write it was for: the file has its old size and
/// the bytes it had.
#[test]
fn a_write_the_device_refuses_after_its_growth_leaves_the_old_size() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    let to = 4 * u64::from(GROW_SLICE);
    let steps = (to - 3).div_ceil(u64::from(GROW_SLICE));
    let mut q = Queue::new();
    // With SYNC the write reaches the device in its own job.
    let s = rig
        .open(OWNER, b"/d/f", p::READ | p::WRITE | p::SYNC, 0)
        .unwrap();
    q.add(1, OWNER, |w| p::pwrite(s, to, &[7u8; 900], w));
    for _ in 0..steps {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    rig.fs.device().fail_write_after(Some(0));
    assert_eq!(q.run(&mut rig, false).answer, Some(Err(p::code(p::IO))));
    assert_eq!(
        size(&mut rig, b"/d/f"),
        3,
        "the refused write kept the growth"
    );
    let got = rig.call(OWNER, |w| p::pread(f, 8, 0, w)).unwrap();
    assert_eq!(&got[4..], b"abc");
}

/// The worker answers some requests itself after their growth (a cell it cannot map): an answer
/// that is an error gives the old size back.
#[test]
fn a_request_answered_with_an_error_after_its_growth_leaves_the_old_size() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    let mut w = Writer::new();
    p::truncate(f, 2 * u64::from(GROW_SLICE), &mut w).unwrap();
    let step = |rig: &mut Rig| {
        rig.server
            .grow_step(&mut rig.fs, OWNER, w.as_bytes(), 1, false)
    };
    assert!(matches!(step(&mut rig), Growth::More));
    assert!(matches!(step(&mut rig), Growth::More));
    assert!(matches!(step(&mut rig), Growth::Run));
    let code = p::code(p::IO).code().to_le_bytes();
    rig.server.grow_end(&mut rig.fs, OWNER, 1, &code);
    assert_eq!(size(&mut rig, b"/d/f"), 3);
}

/// A call in parts that has the short parts it may have, and then one past the end by a megabyte: the
/// lease does not go on, and the part is answered with status 0, `LAPSED` and no bytes.
fn lapse_past_the_end(rig: &mut Rig, flags: u32) {
    let f = rig
        .open(
            OWNER,
            b"/d/f",
            p::READ | p::WRITE | p::CREATE | flags,
            0o666,
        )
        .unwrap();
    let part = |offset: u64, lease: u32| p::Part {
        handle: f,
        count: 4,
        offset,
        cell: p::INLINE,
        flags: p::MORE,
        lease,
    };
    let reply = |bytes: &[u8]| {
        let r = p::read_part_reply(proto_wire::Reader::new(bytes), false).unwrap();
        (r.count, r.flags, r.lease)
    };
    let first = rig.ok(OWNER, |w| p::pwrite_from(&part(0, 0), b"abcd", w));
    let lease = reply(&first).2;
    assert_ne!(lease, 0, "the call has a lease");
    for n in 1..u64::from(crate::server::LEASE_SHORT_PARTS) {
        rig.ok(OWNER, |w| p::pwrite_from(&part(4 * n, lease), b"abcd", w));
    }
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::pwrite_from(&part(MIB, lease), b"abcd", w));
    let log = q.drain(rig);
    assert!(log.len() > 2, "the part grew the file in steps");
    let answer = log.last().unwrap().answer.clone().unwrap().unwrap();
    let (count, flags, _) = reply(&answer);
    assert_eq!((count, flags & p::LAPSED), (0, p::LAPSED));
}

const SHORT_PARTS: u64 = 4 * crate::server::LEASE_SHORT_PARTS as u64;

/// The growth made for a part that did not run goes with its lease (stafeto#1779).
#[test]
fn a_part_that_lapsed_after_its_growth_leaves_the_old_size() {
    let mut rig = rig();
    lapse_past_the_end(&mut rig, 0);
    assert_eq!(size(&mut rig, b"/d/f"), SHORT_PARTS, "the growth was kept");
}

/// The end of a lease with `SYNC` makes the parts before it durable, and not the growth.
#[test]
fn the_sync_of_a_lapsed_call_commits_no_growth() {
    let mut rig = rig();
    lapse_past_the_end(&mut rig, p::SYNC);
    let Rig { fs, .. } = rig;
    let mut device = fs.into_device();
    device.power_cycle(Survive::None);
    let state: &'static mut Storage = Box::leak(Storage::boxed());
    let mut fs = Fs::new(device, state).unwrap();
    fs.mount().unwrap();
    let file = fs.open(b"/d/f", crate::fs::Open::READ).unwrap();
    assert_eq!(fs.size(file).unwrap(), SHORT_PARTS);
}

/// A file closed with no commit has no file of littlefs any more, and the next file opened gets
/// its slot: an open of the old name reaches the old file.
#[test]
fn an_open_after_a_discard_leaves_other_files_alone() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, MIB, w));
    for _ in 0..3 {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    rig.fs.device().fail_writes(true);
    rig.server.grows_abort(&mut rig.fs);
    rig.fs.device().fail_writes(false);
    let h = open(&mut rig, OTHER, b"/d/h");
    rig.write(OTHER, h, b"other").unwrap();
    let again = rig
        .open(OWNER, b"/d/f", p::READ | p::WRITE | p::TRUNCATE, 0)
        .unwrap();
    assert_eq!(
        size(&mut rig, b"/d/h"),
        5,
        "the open truncated another file"
    );
    rig.write(OWNER, again, b"new").unwrap();
    rig.ok(OWNER, |w| p::handle_call(p::Method::Close, again, w));
    let got = rig.call(OTHER, |w| p::pread(h, 8, 0, w)).unwrap();
    assert_eq!(&got[4..], b"other");
    // The description from before the loss goes on answering IO.
    let read = rig.call(OWNER, |w| p::pread(f, 8, 0, w));
    assert_eq!(read, Err(p::code(p::IO)));
}

/// The device refuses the write after a growth and the cut back too: the file that is given up
/// holds no walk of the volume back while its description stays open.
#[test]
fn a_discard_after_the_last_step_leaves_the_walk_free() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    rig.write(OWNER, f, b"abc").unwrap();
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    let s = rig
        .open(OWNER, b"/d/f", p::READ | p::WRITE | p::SYNC, 0)
        .unwrap();
    let to = 4 * u64::from(GROW_SLICE);
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::pwrite(s, to, &[7u8; 900], w));
    for _ in 0..(to - 3).div_ceil(u64::from(GROW_SLICE)) {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    rig.fs.device().fail_writes(true);
    assert_eq!(q.run(&mut rig, false).answer, Some(Err(p::code(p::IO))));
    rig.fs.device().fail_writes(false);
    let read = rig.call(OWNER, |w| p::pread(f, 8, 0, w));
    assert_eq!(read, Err(p::code(p::IO)), "the cut back failed too");
    assert!(
        rig.server.begin_live_walk(&mut rig.fs),
        "the file given up holds the walk back"
    );
}

/// A description of a file that was given up changes nothing by its name, which may be another
/// file's by now, and its directory can go.
#[test]
fn a_description_of_a_file_given_up_reaches_no_other_file() {
    let mut rig = rig();
    rig.mkdir(OWNER, b"/d/s", 0o777).unwrap();
    let f = open(&mut rig, OWNER, b"/d/s/f");
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, MIB, w));
    for _ in 0..3 {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    rig.fs.device().fail_writes(true);
    rig.server.grows_abort(&mut rig.fs);
    rig.fs.device().fail_writes(false);
    rig.ok(OWNER, |w| p::path_call(p::Method::Unlink, b"/d/s/f", w));
    let new = open(&mut rig, OWNER, b"/d/s/f");
    let mode = rig.stat(OWNER, b"/d/s/f").unwrap().mode;
    let changed = rig.call(OWNER, |w| p::fchmod(f, 0o600, w));
    assert_eq!(changed.map(|_| ()), Err(p::code(p::IO)));
    assert_eq!(rig.stat(OWNER, b"/d/s/f").unwrap().mode, mode);
    rig.ok(OWNER, |w| p::handle_call(p::Method::Close, new, w));
    rig.ok(OWNER, |w| p::path_call(p::Method::Unlink, b"/d/s/f", w));
    rig.ok(OWNER, |w| p::path_call(p::Method::Rmdir, b"/d/s", w));
    rig.ok(OWNER, |w| p::handle_call(p::Method::Close, f, w));
}

/// A growth that cannot be cut back discards what was written before it and not synced: the
/// close of each description says so (stafeto#1767).
#[test]
fn a_growth_that_cannot_be_cut_back_tells_each_close_of_the_loss() {
    let mut rig = rig();
    let f = open(&mut rig, OWNER, b"/d/f");
    let f2 = rig.open(OTHER, b"/d/f", p::READ | p::WRITE, 0).unwrap();
    rig.write(OWNER, f, b"abc").unwrap();
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, MIB, w));
    for _ in 0..3 {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    rig.fs.device().fail_writes(true);
    rig.server.grows_abort(&mut rig.fs);
    rig.fs.device().fail_writes(false);
    for (who, fd) in [(OWNER, f), (OTHER, f2)] {
        let closed = rig.call(who, |w| p::handle_call(p::Method::Close, fd, w));
        assert_eq!(
            closed.map(|_| ()),
            Err(p::code(p::IO)),
            "{who}: the close told nothing of the loss"
        );
    }
}

/// A walk in the middle of a long growth counts the growing file in steps: no step reads more than
/// the ceiling, and the file keeps its blocks.
#[test]
fn a_walk_in_a_long_growth_counts_the_file_in_steps() {
    let mut rig = Rig::on(MemDevice::new(65_536));
    rig.mkdir(crate::tests_perm::ROOT, b"/d", 0o777).unwrap();
    let f = open(&mut rig, OWNER, b"/d/f");
    let g = open(&mut rig, OTHER, b"/d/g");
    let mut q = Queue::new();
    q.add(1, OWNER, |w| p::truncate(f, 13 * MIB, w));
    for _ in 0..12 * MIB / u64::from(GROW_SLICE) {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    let ceiling = u64::from(crate::reads::VOLUME_WALK_STEP_READS);
    let mut steps = 0;
    while rig.fs.walk_is_live() {
        let before = rig.fs.device().reads;
        let step = rig
            .server
            .live_step(&mut rig.fs, crate::reads::VOLUME_WALK_STEP_READS);
        assert!(!matches!(step, crate::fs::WalkStep::Failed(_)));
        let read = rig.fs.device().reads - before;
        assert!(read <= ceiling + 16, "a step of the walk read {read}");
        steps += 1;
        // The growth goes on between the steps of the walk.
        if !q.jobs.is_empty() {
            q.run(&mut rig, false);
        }
    }
    assert!(steps > 4, "{steps} steps");
    let chunk = [7u8; 900];
    let mut at = 0u64;
    while at < 16 * MIB {
        if rig.call(OTHER, |w| p::pwrite(g, at, &chunk, w)).is_err() {
            break;
        }
        at += 900;
    }
    q.drain(&mut rig);
    let mut o = 0;
    while o < 13 * MIB {
        let got = rig.ok(OWNER, |w| p::pread(f, 512, o, w));
        assert!(
            got[4..].iter().all(|&x| x == 0),
            "bytes of another file at {o}"
        );
        o += 4096;
    }
}

/// A growth that cannot be cut back is closed with no commit, and littlefs's file goes back: more
/// of them than there are files at once.
#[test]
fn a_growth_that_cannot_be_cut_back_gives_its_file_back() {
    let mut rig = rig();
    for i in 0..100u32 {
        let f = open(&mut rig, OWNER, b"/d/f");
        let mut q = Queue::new();
        q.add(1, OWNER, |w| p::truncate(f, MIB, w));
        for _ in 0..3 {
            assert!(q.run(&mut rig, false).answer.is_none());
        }
        rig.fs.device().fail_writes(true);
        rig.server.grows_abort(&mut rig.fs);
        rig.fs.device().fail_writes(false);
        rig.ok(OWNER, |w| p::handle_call(p::Method::Close, f, w));
        let size = rig.stat(OTHER, b"/d/f").unwrap().size;
        assert_eq!(size, 0, "round {i}");
    }
}

/// Four files that grow at once are counted one in a step each: their lists together pass the
/// ceiling of a step.
#[test]
fn a_walk_counts_one_growing_file_in_a_step() {
    let mut rig = Rig::on(MemDevice::new(65_536));
    rig.mkdir(crate::tests_perm::ROOT, b"/d", 0o777).unwrap();
    let mut q = Queue::new();
    let names: [&[u8]; 4] = [b"/d/a", b"/d/b", b"/d/c", b"/d/e"];
    for (job, name) in names.into_iter().enumerate() {
        let f = open(&mut rig, OWNER, name);
        q.add(job + 1, OWNER, |w| p::truncate(f, 2 * MIB, w));
    }
    for _ in 0..4 * 7 * MIB / 4 / u64::from(GROW_SLICE) {
        assert!(q.run(&mut rig, false).answer.is_none());
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    let ceiling = u64::from(crate::reads::VOLUME_WALK_STEP_READS);
    while rig.fs.walk_is_live() {
        let before = rig.fs.device().reads;
        let step = rig
            .server
            .live_step(&mut rig.fs, crate::reads::VOLUME_WALK_STEP_READS);
        assert!(!matches!(step, crate::fs::WalkStep::Failed(_)));
        let read = rig.fs.device().reads - before;
        assert!(read <= ceiling + 16, "a step of the walk read {read}");
    }
}

/// A client that goes between the steps of a growth: the end of its session waits for the job.
#[test]
fn a_client_gone_between_the_steps_of_a_growth_ends_after_its_job() {
    let mut rig = rig();
    let h = open(&mut rig, OWNER, b"/d/f");
    let mut queue = Queue::new();
    queue.add(0, OWNER, |w| p::truncate(h, 1 << 20, w));
    assert!(queue.run(&mut rig, false).answer.is_none(), "a step ran");
    let job = &queue.jobs[0];
    let cand = |id, ticket, request| Candidate {
        id,
        ticket,
        owner: OWNER,
        queued_at: 0,
        request,
    };
    // The end arrived before the step ran, so its ticket is the earlier one.
    let cands = [
        cand(0, job.ticket, &job.request[..]),
        cand(1, job.ticket - 1, crate::server::GONE_REQUEST),
    ];
    assert_eq!(rig.server.pick(&cands).run, Some(0));
    queue.drain(&mut rig);
}

/// A growth and a walk of a program that ends half done, their jobs dropped as the worker drops
/// them (an empty request, which nothing holds back, then `grow_end` with no reply and
/// `prewalk_end`), with the end of the session before them and after them (stafeto#1950).
#[test]
fn dropped_jobs_of_an_ended_session_leave_nothing() {
    for end_first in [false, true] {
        let mut rig = rig();
        let mut far = std::string::String::new();
        for _ in 0..4 {
            far.push_str("/z");
            rig.mkdir(crate::tests_perm::ROOT, far.as_bytes(), 0o777)
                .unwrap();
            // Names that sort before the next directory: a look for it reads every pair.
            for i in 0..320 {
                let name = std::format!("{far}/{i:03}-{}", "x".repeat(200));
                rig.put(crate::tests_perm::ROOT, name.as_bytes(), 0o666, b"");
            }
        }
        far.push_str("/f");
        rig.put(crate::tests_perm::ROOT, far.as_bytes(), 0o666, b"");
        let held = rig.server.test_descriptions();
        let h = open(&mut rig, OWNER, b"/d/f");
        rig.fs.unmount().unwrap();
        rig.fs.mount().unwrap();
        rig.fs.set_cache(true);
        let mut w = Writer::new();
        p::truncate(h, 1 << 20, &mut w).unwrap();
        let grow = w.as_bytes().to_vec();
        let mut w = Writer::new();
        p::path_call(p::Method::Stat, far.as_bytes(), &mut w).unwrap();
        let walk = w.as_bytes().to_vec();
        let step = rig.server.grow_step(&mut rig.fs, OWNER, &grow, 0, false);
        assert!(matches!(step, Growth::More), "the growth is half done");
        let step = rig.server.prewalk(&mut rig.fs, OWNER, &walk, 1);
        assert_eq!(step, crate::server::Prewalk::More, "the walk is half done");
        assert_eq!(rig.server.deep_owner(), Some(1));
        if end_first {
            rig.server.gone(&mut rig.fs, OWNER);
        }
        let cands = [0, 1].map(|id| Candidate {
            id,
            ticket: id as u64,
            owner: OWNER,
            queued_at: 0,
            request: &[],
        });
        let pick = rig.server.pick(&cands);
        assert_eq!((pick.run, pick.parked), (Some(0), 0));
        for id in [0, 1] {
            rig.server.grow_end(&mut rig.fs, OWNER, id, &[]);
            rig.server.prewalk_end(id);
        }
        if !end_first {
            rig.server.gone(&mut rig.fs, OWNER);
        }
        assert_eq!(rig.server.test_sessions(OWNER), 0);
        assert_eq!(rig.server.test_descriptions(), held);
        assert_eq!(rig.server.deep_owner(), None);
        let size = rig.stat(crate::tests_perm::ROOT, b"/d/f").unwrap().size;
        assert_eq!(size, 0, "the size before the growth");
    }
}
