// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The walk of the volume beside the changes (#632): a request that needs blocks no longer walks
//! the volume inside its job. The walk runs in steps of at most `VOLUME_WALK_STEP_READS` reads
//! between the jobs; the jobs that commit meanwhile take blocks from the old window, and every
//! block they take is marked in the bits the walk builds.

use crate::reads::VOLUME_WALK_STEP_READS;
use crate::tests_perm::{ROOT, Rig};
use crate::tests_window::pattern;
use proto_data as p;
use proto_wire::{Status, Writer};
use std::format;
use std::vec::Vec;

/// A call with no pause for a walk: a WALKING answer is the caller's to handle.
fn raw(
    rig: &mut Rig,
    build: impl FnOnce(&mut Writer) -> Result<(), Status>,
) -> Result<Vec<u8>, Status> {
    let mut w = Writer::new();
    build(&mut w).unwrap();
    let reply = rig.server.handle(&mut rig.fs, ROOT, 0, w.as_bytes());
    p::reply(reply.as_bytes()).map(|mut r| r.bytes(r.left()).unwrap().to_vec())
}

/// One step of the walk the worker runs between jobs; the reads it made.
fn step(rig: &mut Rig) -> (bool, u64) {
    let before = rig.fs.device().reads;
    let done = !matches!(
        rig.fs.walk_step(VOLUME_WALK_STEP_READS),
        crate::fs::WalkStep::More
    );
    (done, rig.fs.device().reads - before)
}

/// Writes `data` at the end of the open file through raw calls, the steps of a walk between the
/// jobs: the most reads a step made.
fn write_through_walks(rig: &mut Rig, h: u32, at: &mut u64, data: &[u8], worst: &mut u64) {
    let mut tries = 0;
    loop {
        match raw(rig, |w| p::pwrite(h, *at, data, w)) {
            Ok(r) => {
                assert_eq!(
                    u32::from_le_bytes(r[..4].try_into().unwrap()) as usize,
                    data.len()
                );
                *at += data.len() as u64;
                return;
            }
            Err(s) if s.code() == p::WALKING => {
                tries += 1;
                assert!(tries < 200, "the walk never ends");
                loop {
                    let (done, reads) = step(rig);
                    *worst = (*worst).max(reads);
                    if done || !rig.fs.walk_is_live() {
                        break;
                    }
                }
            }
            Err(e) => panic!("write at {at}: {e:?}"),
        }
    }
}

/// A file of `data`, written in parts and closed.
fn put_big(rig: &mut Rig, path: &[u8], data: &[u8]) {
    let h = rig.open(ROOT, path, p::WRITE | p::CREATE, 0o644).unwrap();
    for part in data.chunks(900) {
        assert_eq!(rig.write(ROOT, h, part).unwrap() as usize, part.len());
    }
    rig.close(ROOT, h);
}

fn fill_volume(rig: &mut Rig, dir: &str) -> usize {
    rig.mkdir(ROOT, dir.as_bytes(), 0o777).unwrap();
    let chunk = pattern(5, 900);
    let mut n = 0;
    loop {
        let path = format!("{dir}/f{n}");
        let h = rig
            .open(ROOT, path.as_bytes(), p::WRITE | p::CREATE, 0o644)
            .unwrap();
        for _ in 0..32 {
            if !matches!(rig.write(ROOT, h, &chunk), Ok(900)) {
                rig.close(ROOT, h);
                return n;
            }
        }
        rig.close(ROOT, h);
        n += 1;
    }
}

#[test]
fn a_large_unlink_then_writes_walk_in_steps_of_at_most_a_step_of_reads() {
    let mut rig = Rig::new();
    let n = fill_volume(&mut rig, "/d");
    assert!(n > 10);
    for k in 0..n {
        let path = format!("/d/f{k}");
        rig.ok(ROOT, |w| {
            p::path_call(p::Method::Unlink, path.as_bytes(), w)
        });
    }
    let h = rig
        .open(ROOT, b"/big", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let (mut at, mut worst) = (0u64, 0u64);
    let chunk = pattern(9, 900);
    let reads_in_jobs = rig.fs.device().reads;
    for _ in 0..(n * 30) {
        write_through_walks(&mut rig, h, &mut at, &chunk, &mut worst);
    }
    assert!(at > 0);
    assert!(
        worst <= u64::from(VOLUME_WALK_STEP_READS),
        "a step made {worst} reads"
    );
    assert!(rig.fs.device().reads > reads_in_jobs);
    rig.close(ROOT, h);
}

#[test]
fn an_empty_window_answers_walking_and_the_reads_go_on() {
    let mut rig = Rig::new();
    let n = fill_volume(&mut rig, "/d");
    for k in 0..n / 2 {
        let path = format!("/d/f{k}");
        rig.ok(ROOT, |w| {
            p::path_call(p::Method::Unlink, path.as_bytes(), w)
        });
    }
    // Take what the window holds; the blocks the unlinks gave back are in no window yet.
    let h = rig
        .open(ROOT, b"/more", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let chunk = pattern(2, 900);
    let mut at = 0u64;
    let mut walking = false;
    for _ in 0..10_000 {
        match raw(&mut rig, |w| p::pwrite(h, at, &chunk, w)) {
            Ok(_) => at += 900,
            Err(s) if s.code() == p::WALKING => {
                walking = true;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(walking, "the window ran out with no WALKING answer");
    assert!(rig.fs.walk_is_live());
    // A read goes on beside the walk.
    let g = rig
        .open(ROOT, format!("/d/f{}", n - 1).as_bytes(), p::READ, 0)
        .unwrap();
    assert_eq!(rig.read(ROOT, g, 100).unwrap().len(), 100);
    // The change waits until the walk ends, then goes through.
    let mut worst = 0;
    write_through_walks(&mut rig, h, &mut at, &chunk, &mut worst);
    assert!(!rig.fs.walk_is_live());
}

#[test]
fn a_block_allocated_during_a_walk_is_never_handed_out_twice() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/a", 0o777).unwrap();
    rig.mkdir(ROOT, b"/b", 0o777).unwrap();
    for k in 0..24 {
        put_big(&mut rig, format!("/b/old{k}").as_bytes(), &pattern(k, 6000));
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    let mut made = Vec::new();
    let mut k = 0usize;
    // A few reads of the walk, then files made and written: some land in places the walk has
    // passed, and only the marks of the allocator count their blocks.
    loop {
        let before = rig.fs.device().reads;
        let more = matches!(rig.fs.walk_step(6), crate::fs::WalkStep::More);
        let _ = before;
        let name = format!("/a/new{k}");
        let data = pattern(100 + k, 9000);
        put_big(&mut rig, name.as_bytes(), &data);
        made.push((name, data));
        k += 1;
        if !more || !rig.fs.walk_is_live() {
            break;
        }
        assert!(k < 400, "the walk never ends");
    }
    assert!(!rig.fs.walk_is_live());
    // Fill the rest of the volume: a block the window hands out twice overwrites a file.
    let _ = fill_volume(&mut rig, "/c");
    for (name, data) in &made {
        let h = rig.open(ROOT, name.as_bytes(), p::READ, 0).unwrap();
        let mut got = Vec::new();
        loop {
            let part = rig.read(ROOT, h, 900).unwrap();
            if part.is_empty() {
                break;
            }
            got.extend_from_slice(&part);
        }
        assert!(&got == data, "{name} was overwritten");
        rig.close(ROOT, h);
    }
}

#[test]
fn the_walk_begins_early_when_the_window_falls_below_a_quarter() {
    let mut rig = Rig::new();
    let n = fill_volume(&mut rig, "/d");
    for k in 0..n {
        let path = format!("/d/f{k}");
        rig.ok(ROOT, |w| {
            p::path_call(p::Method::Unlink, path.as_bytes(), w)
        });
    }
    assert!(rig.fs.window_free() * 4 < rig.fs.blocks());
    assert!(!rig.fs.walk_is_live());
    rig.server.maybe_begin_live_walk(&mut rig.fs);
    assert!(rig.fs.walk_is_live());
    let mut steps = 0;
    while rig.fs.walk_is_live() {
        let (_, reads) = step(&mut rig);
        assert!(reads <= u64::from(VOLUME_WALK_STEP_READS));
        steps += 1;
        assert!(steps < 10_000);
    }
    assert!(rig.fs.window_free() * 4 >= rig.fs.blocks());
    // The walk found what there was: the next one waits for more to gain.
    assert!(rig.fs.walk_gain() < rig.fs.blocks() / 32);
}

#[test]
fn a_full_volume_answers_no_space_and_does_not_walk_again_and_again() {
    let mut rig = Rig::new();
    let _ = fill_volume(&mut rig, "/d");
    let h = rig
        .open(ROOT, b"/more", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let chunk = pattern(3, 900);
    let (mut at, mut worst) = (0u64, 0u64);
    let mut ended = false;
    for _ in 0..2000 {
        let mut tries = 0;
        loop {
            match raw(&mut rig, |w| p::pwrite(h, at, &chunk, w)) {
                Ok(_) => {
                    at += 900;
                    break;
                }
                Err(s) if s.code() == p::NO_SPACE => {
                    ended = true;
                    break;
                }
                Err(s) if s.code() == p::WALKING => {
                    tries += 1;
                    assert!(tries < 6, "the writes wait for walks that find nothing");
                    while rig.fs.walk_is_live() {
                        worst = worst.max(step(&mut rig).1);
                    }
                    if !rig.fs.walk_is_live() && tries > 1 {
                        continue;
                    }
                    rig.server.begin_live_walk(&mut rig.fs);
                    while rig.fs.walk_is_live() {
                        worst = worst.max(step(&mut rig).1);
                    }
                }
                Err(e) => panic!("{e:?}"),
            }
        }
        if ended {
            break;
        }
    }
    assert!(ended, "no NO_SPACE on a full volume");
    assert!(worst <= u64::from(VOLUME_WALK_STEP_READS));
}
