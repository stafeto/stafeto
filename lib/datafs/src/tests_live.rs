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

/// `raw` as another session.
fn raw_as(
    rig: &mut Rig,
    who: u64,
    build: impl FnOnce(&mut Writer) -> Result<(), Status>,
) -> Result<Vec<u8>, Status> {
    let mut w = Writer::new();
    build(&mut w).unwrap();
    let reply = rig.server.handle(&mut rig.fs, who, 0, w.as_bytes());
    p::reply(reply.as_bytes()).map(|mut r| r.bytes(r.left()).unwrap().to_vec())
}

/// One step of the walk the worker runs between jobs; the reads it made.
fn step(rig: &mut Rig) -> (bool, u64) {
    let before = rig.fs.device().reads;
    let done = !matches!(
        rig.server.live_step(&mut rig.fs, VOLUME_WALK_STEP_READS),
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
    for k in 0..60 {
        put_big(&mut rig, format!("/b/old{k}").as_bytes(), &pattern(k, 6000));
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    let mut made = Vec::new();
    let mut k = 0usize;
    // The walk goes on to the pairs after the root and /a (the second pass marks the blocks), then
    // files are made and written in /a: they land in a place the walk has passed, and only the
    // marks of the allocator count their blocks.
    let mut warm = 0;
    while rig.fs.walk_info().pass == 0 || rig.fs.walk_info().pairs < 2 {
        rig.server.live_step(&mut rig.fs, 3);
        warm += 1;
        assert!(warm < 2_000 && rig.fs.walk_is_live());
    }
    loop {
        let before = rig.fs.device().reads;
        let more = matches!(
            rig.server.live_step(&mut rig.fs, 1),
            crate::fs::WalkStep::More
        );
        let _ = before;
        let name = format!("/a/new{k}");
        let data = pattern(100 + k, 5000);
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

/// A file read back whole.
fn read_all(rig: &mut Rig, name: &str) -> Vec<u8> {
    let h = rig.open(ROOT, name.as_bytes(), p::READ, 0).unwrap();
    let mut got = Vec::new();
    loop {
        let part = rig.read(ROOT, h, 900).unwrap();
        if part.is_empty() {
            break;
        }
        got.extend_from_slice(&part);
    }
    rig.close(ROOT, h);
    got
}

#[test]
fn a_steady_stream_of_removals_and_renames_does_not_keep_the_walk_from_ending() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/a", 0o777).unwrap();
    rig.mkdir(ROOT, b"/b", 0o777).unwrap();
    let mut keep: Vec<(String, Vec<u8>)> = Vec::new();
    for k in 0..30 {
        let name = format!("/a/keep{k}");
        let data = pattern(k, 5000);
        put_big(&mut rig, name.as_bytes(), &data);
        keep.push((name, data));
    }
    for k in 0..60 {
        put_big(&mut rig, format!("/b/old{k}").as_bytes(), &pattern(k, 3000));
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    let (mut renamed, mut blocked, mut steps) = (0, 0, 0);
    let mut n = 0;
    while rig.fs.walk_is_live() {
        // Small steps, so that the walk lasts through many changes.
        rig.server.live_step(&mut rig.fs, 4);
        steps += 1;
        assert!(steps < 5_000, "the walk never ends");
        // One file made and removed in each directory the walk may be in, and a rename of a
        // file that stays between the two.
        for dir in ["/a", "/b"] {
            let name = format!("{dir}/tmp{n}");
            put_big(&mut rig, name.as_bytes(), &pattern(n, 2000));
            n += 1;
            rig.ok(ROOT, |w| {
                p::path_call(p::Method::Unlink, name.as_bytes(), w)
            });
        }
        let (from, to) = (format!("/a/keep{}", n % 30), format!("/b/mv{n}"));
        if let Some(at) = keep.iter().position(|(k, _)| *k == from) {
            match raw(&mut rig, |w| p::rename(from.as_bytes(), to.as_bytes(), w)) {
                Ok(_) => {
                    renamed += 1;
                    keep[at].0 = to;
                }
                Err(s) if s.code() == p::WALKING => blocked += 1,
                Err(e) => panic!("{e:?}"),
            }
        }
    }
    assert!(
        renamed >= 2 && blocked >= 1,
        "{renamed} renames, {blocked} waited"
    );
    // Every file that stays is where the walk's window says it is: none is handed out again.
    let _ = fill_volume(&mut rig, "/c");
    for (name, data) in &keep {
        assert!(&read_all(&mut rig, name) == data, "{name} was overwritten");
    }
}

#[test]
fn many_open_dirty_files_are_synced_a_few_at_a_step_within_the_bound() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/o", 0o777).unwrap();
    let mut open = Vec::new();
    for k in 0..20 {
        let h = rig
            .open(
                ROOT,
                format!("/o/f{k}").as_bytes(),
                p::WRITE | p::CREATE,
                0o644,
            )
            .unwrap();
        rig.write(ROOT, h, &pattern(k, 900)).unwrap();
        open.push(h);
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    assert!(rig.fs.walk_prepared());
    let (mut steps, mut prep_steps) = (0, 0);
    while rig.fs.walk_is_live() {
        let prepared = rig.fs.walk_prepared();
        let (_, reads) = step(&mut rig);
        assert!(
            reads <= u64::from(VOLUME_WALK_STEP_READS),
            "{reads} reads in a step"
        );
        steps += 1;
        prep_steps += usize::from(prepared);
        assert!(steps < 5_000);
    }
    assert!(prep_steps >= 5, "{prep_steps} steps of sync for 20 files");
    // A client that never syncs: its later writes are marked by the allocator's hook.
    for (k, h) in open.iter().enumerate() {
        rig.write(ROOT, *h, &pattern(k + 100, 900)).unwrap();
        rig.close(ROOT, *h);
    }
    let _ = fill_volume(&mut rig, "/c");
    for k in 0..20 {
        let mut want = pattern(k, 900);
        want.extend_from_slice(&pattern(k + 100, 900));
        assert!(read_all(&mut rig, &format!("/o/f{k}")) == want, "f{k}");
    }
}

#[test]
fn inside_the_reserve_removals_and_the_services_own_writes_go_on_and_growing_writes_wait() {
    use crate::tests_perm::OWNER;
    let mut rig = Rig::new();
    let n = fill_volume(&mut rig, "/d");
    assert!(n > 12);
    let mine = rig
        .open(ROOT, b"/mine", p::WRITE | p::CREATE, 0o666)
        .unwrap();
    // Blocks come back, a walk shows them, and writes take them down to inside the reserve.
    for k in 0..6 {
        let path = format!("/d/f{k}");
        rig.ok(ROOT, |w| {
            p::path_call(p::Method::Unlink, path.as_bytes(), w)
        });
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    let chunk = pattern(4, 900);
    let (mut at, mut worst) = (0u64, 0u64);
    while rig.fs.window_free() > 10 {
        write_through_walks(&mut rig, mine, &mut at, &chunk, &mut worst);
    }
    assert!(rig.fs.window_free() > 0 && rig.fs.window_free() < 16);
    for k in 6..9 {
        let path = format!("/d/f{k}");
        rig.ok(OWNER, |w| {
            p::path_call(p::Method::Unlink, path.as_bytes(), w)
        });
    }
    // The service's own write (a native session) goes on.
    assert!(raw(&mut rig, |w| p::pwrite(mine, at, &chunk, w)).is_ok());
    at += 900;
    // A user's growing write waits for the walk.
    let h = rig.open(OWNER, b"/mine", p::WRITE, 0).unwrap();
    let answer = raw_as(&mut rig, OWNER, |w| p::pwrite(h, at, &chunk, w));
    assert!(
        matches!(answer, Err(s) if s.code() == p::WALKING),
        "{answer:?}"
    );
}

/// Steps the walk (a read at a time) until it stands in the entries of the directory pair number
/// `pair` of its list with its place at `id` or later; the walk must be in its second pass.
fn reach(rig: &mut Rig, pair: u32, id: u32) {
    for _ in 0..5_000 {
        let i = rig.fs.walk_info();
        if i.pass == 1 && i.state != 0 && i.pairs == pair && i.id >= id {
            return;
        }
        assert!(
            rig.fs.walk_is_live(),
            "the walk ended before pair {pair} id {id}"
        );
        rig.server.live_step(&mut rig.fs, 1);
    }
    panic!("never reached pair {pair} id {id}");
}

fn unlink(rig: &mut Rig, name: &str) {
    rig.ok(ROOT, |w| {
        p::path_call(p::Method::Unlink, name.as_bytes(), w)
    });
}

#[test]
fn a_removal_shifts_the_walks_place_only_in_the_pair_it_stands_in_and_below_its_place() {
    // Same pair, below the place: the place moves down by one. Another directory, one the walk has
    // not reached, and the root it has passed: the place stays.
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/a", 0o777).unwrap();
    rig.mkdir(ROOT, b"/b", 0o777).unwrap();
    for k in 0..10 {
        put_big(&mut rig, format!("/a/f{k}").as_bytes(), &pattern(k, 9000));
        put_big(&mut rig, format!("/b/f{k}").as_bytes(), &pattern(k, 9000));
    }
    put_big(&mut rig, b"/r", &pattern(50, 9000));
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    // A new directory goes into the list right after the root: the list is the root, /b, /a, the
    // orphans' directory, and /b is the second pair.
    reach(&mut rig, 2, 5);
    let id = rig.fs.walk_info().id;
    unlink(&mut rig, "/a/f0");
    assert_eq!(
        rig.fs.walk_info().id,
        id,
        "a directory the walk has not reached"
    );
    unlink(&mut rig, "/r");
    assert_eq!(
        rig.fs.walk_info().id,
        id,
        "the root, which the walk has passed"
    );
    unlink(&mut rig, "/b/f9");
    assert_eq!(rig.fs.walk_info().id, id, "the same pair, above the place");
    unlink(&mut rig, "/b/f0");
    assert_eq!(
        rig.fs.walk_info().id,
        id - 1,
        "the same pair, below the place"
    );
    rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    let _ = fill_volume(&mut rig, "/c");
    for k in 1..9 {
        assert!(
            read_all(&mut rig, &format!("/b/f{k}")) == pattern(k, 9000),
            "/b/f{k}"
        );
    }
}

/// A directory of `n` files with long names, which spans two pairs.
fn split_dir(rig: &mut Rig, n: usize) {
    rig.mkdir(ROOT, b"/s", 0o777).unwrap();
    for k in 0..n {
        let name = format!("/s/{}{k:03}", "n".repeat(200));
        put_big(rig, name.as_bytes(), &pattern(k, 9000));
    }
}

#[test]
fn a_removal_in_the_other_half_of_a_split_directory_leaves_the_walks_place_alone() {
    const N: usize = 40;
    let mut rig = Rig::new();
    split_dir(&mut rig, N);
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    // The directory made last is the second pair of the list; its first pair holds `first` entries.
    reach(&mut rig, 2, 0);
    let first = rig.fs.walk_info().count;
    assert!(
        first >= 4 && (first as usize) < N - 6,
        "the first pair holds {first} entries"
    );
    reach(&mut rig, 2, first - 1);
    let id = rig.fs.walk_info().id;
    // An entry of the second pair has a small id there, below the place of the walk.
    let victim = format!("/s/{}{:03}", "n".repeat(200), first + 2);
    unlink(&mut rig, &victim);
    assert_eq!(rig.fs.walk_info().id, id, "the other half of the directory");
    let below = format!("/s/{}{:03}", "n".repeat(200), 1);
    unlink(&mut rig, &below);
    assert_eq!(rig.fs.walk_info().id, id - 1, "this half, below the place");
}

#[test]
fn syncing_an_open_file_240_deep_stays_within_a_step_of_reads() {
    let mut rig = Rig::new();
    let mut dir = String::new();
    for _ in 0..240 {
        dir.push_str("/x");
        rig.mkdir(ROOT, dir.as_bytes(), 0o777).unwrap();
    }
    let path = format!("{dir}/f");
    let h = rig
        .open(ROOT, path.as_bytes(), p::WRITE | p::CREATE, 0o644)
        .unwrap();
    rig.write(ROOT, h, &pattern(1, 900)).unwrap();
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    assert!(rig.fs.walk_prepared());
    let before = rig.fs.device().reads;
    rig.server.live_step(&mut rig.fs, VOLUME_WALK_STEP_READS);
    let reads = rig.fs.device().reads - before;
    assert!(
        !rig.fs.walk_prepared(),
        "the one file is synced in the first step"
    );
    assert!(
        reads <= u64::from(VOLUME_WALK_STEP_READS),
        "{reads} reads for the sync"
    );
    rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    rig.close(ROOT, h);
}

#[test]
fn the_walk_is_pending_while_it_is_on_or_owed_and_not_after() {
    let mut rig = Rig::new();
    assert!(!rig.server.walk_pending(&rig.fs));
    // The walk of the mount holds the changes.
    rig.server.set_walking(true);
    assert!(rig.server.walk_pending(&rig.fs));
    rig.server.set_walking(false);
    assert!(!rig.server.walk_pending(&rig.fs));
    // A walk beside the changes is pending until it ends.
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    assert!(rig.server.walk_pending(&rig.fs));
    rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    assert!(!rig.server.walk_pending(&rig.fs));
    // A walk owed to a client that was told WALKING begins when the worker looks, and is not owed
    // any more after that.
    rig.server.owe_walk();
    assert!(rig.server.walk_pending(&rig.fs));
    assert!(!rig.server.owed_walk(&mut rig.fs));
    assert!(rig.fs.walk_is_live() && rig.server.walk_pending(&rig.fs));
    rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    assert!(!rig.server.walk_pending(&rig.fs));
    // A walk that cannot begin (the volume is not mounted) is not owed for ever.
    rig.server.owe_walk();
    rig.fs.unmount().unwrap();
    assert!(!rig.server.owed_walk(&mut rig.fs));
    assert!(!rig.server.walk_pending(&rig.fs));
}

#[test]
fn an_owed_walk_copies_the_tail_of_a_leased_file_and_runs_beside_the_lease() {
    use crate::server::Candidate;
    use crate::tests_window::{cells, head};
    use proto_data::Method;
    const PART: usize = 988;
    let mut rig = Rig::new();
    let old = pattern(1, 40 * PART);
    put_big(&mut rig, b"/m", &old);
    let n = fill_volume(&mut rig, "/d");
    for k in 0..n / 2 {
        let path = format!("/d/f{k}");
        rig.ok(ROOT, |w| {
            p::path_call(p::Method::Unlink, path.as_bytes(), w)
        });
    }
    // One walk to the end, so that the window holds blocks again.
    let x = rig.open(ROOT, b"/x", p::WRITE | p::CREATE, 0o644).unwrap();
    let (mut at, mut worst) = (0u64, 0u64);
    let chunk = pattern(9, 900);
    write_through_walks(&mut rig, x, &mut at, &chunk, &mut worst);
    // The writer's call: its first part takes the lease and rewrites the head of /m.
    let mut c = cells();
    let new = pattern(2, old.len());
    let h = rig.open(ROOT, b"/m", p::WRITE, 0).unwrap();
    let mono = 1_000_000_000u64;
    rig.server.set_mono(mono);
    rig.server.set_job_queued(mono);
    let first = rig
        .part(
            ROOT,
            Method::PwriteFrom,
            head(h, PART, 0, p::INLINE, p::MORE),
            &new[..PART],
            &mut c,
        )
        .unwrap();
    rig.server.leases_stamp(mono);
    let lease = first.lease;
    assert!(lease != 0 && first.count as usize == PART);
    // Another file takes what the window holds: the walk is owed and cannot begin while /m holds a
    // tail under the lease.
    let mut told = false;
    for _ in 0..10_000 {
        match raw(&mut rig, |w| p::pwrite(x, at, &chunk, w)) {
            Ok(_) => at += 900,
            Err(s) if s.code() == p::WALKING => {
                told = true;
                break;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(told, "the window ran out with no WALKING answer");
    assert!(!rig.fs.walk_is_live(), "the walk began beside a held tail");
    // The holder's next part is queued in time and stays queued. The worker copies the tail of /m
    // and runs the walk with the lease held, and the part runs once the copy is over.
    let mut part = head(h, PART, PART as u64, p::INLINE, p::MORE);
    part.lease = lease;
    let mut next = Writer::new();
    p::pwrite_from(&part, &new[PART..2 * PART], &mut next).unwrap();
    let queued = [Candidate {
        id: 0,
        ticket: 1,
        owner: ROOT,
        queued_at: mono,
        request: next.as_bytes(),
    }];
    let mut waited = false;
    let mut rounds = 0;
    while rig.server.walk_pending(&rig.fs) {
        rounds += 1;
        assert!(rounds < 100_000, "the walk waits for the end of the call");
        rig.server.leases_sweep(&mut rig.fs, &queued);
        assert_eq!(rig.server.lease_count(), 1);
        if rig.server.tail_running() {
            assert_eq!(
                rig.server.pick(&queued).run,
                None,
                "a write beside the copy"
            );
            waited = true;
        }
        if !rig.server.tail_step(&mut rig.fs)
            && !rig.server.owed_walk(&mut rig.fs)
            && rig.fs.walk_is_live()
        {
            step(&mut rig);
        }
    }
    assert!(waited, "no tail was copied");
    assert_eq!(rig.server.pick(&queued).run, Some(0));
}

/// Issue 1049: a call in parts whose part is told WALKING keeps its lease while it waits for the
/// walk. The walk cannot begin while the file the call rewrites holds a tail, and the lease used to
/// lapse by the gap during the wait: the call came back short with its prefix in the file, and a
/// reader that waited for it read the prefix of the new bytes over the old ones. Now the tail of the
/// held file is copied, the walk runs, the lease outlives the wait, the readers of the file wait as
/// they wait for any lease, and the part sent again goes on where the call stopped.
#[test]
fn a_part_told_walking_keeps_its_lease_through_the_walk() {
    use crate::server::{Candidate, LEASE_GAP_NS};
    use crate::tests_window::{cells, head};
    use proto_data::Method;
    const PART: usize = 988;
    let mut rig = Rig::new();
    let old = pattern(1, 40 * PART);
    put_big(&mut rig, b"/m", &old);
    let n = fill_volume(&mut rig, "/d");
    for k in 0..n / 2 {
        let path = format!("/d/f{k}");
        rig.ok(ROOT, |w| {
            p::path_call(p::Method::Unlink, path.as_bytes(), w)
        });
    }
    // One walk to the end, so that the window holds blocks again.
    let x = rig.open(ROOT, b"/x", p::WRITE | p::CREATE, 0o644).unwrap();
    let (mut at, mut worst) = (0u64, 0u64);
    let chunk = pattern(9, 900);
    write_through_walks(&mut rig, x, &mut at, &chunk, &mut worst);
    // The writer's call: its first part takes the lease and rewrites the head of /m.
    let mut c = cells();
    let new = pattern(2, old.len());
    let h = rig.open(ROOT, b"/m", p::WRITE, 0).unwrap();
    let mut mono = 1_000_000_000u64;
    rig.server.set_mono(mono);
    rig.server.set_job_queued(mono);
    let first = rig
        .part(
            ROOT,
            Method::PwriteFrom,
            head(h, PART, 0, p::INLINE, p::MORE),
            &new[..PART],
            &mut c,
        )
        .unwrap();
    rig.server.leases_stamp(mono);
    let lease = first.lease;
    assert!(lease != 0 && first.count as usize == PART);
    // Another file takes what the window holds: the walk is owed and cannot begin while /m holds a
    // tail under the lease.
    let mut told = false;
    for _ in 0..10_000 {
        match raw(&mut rig, |w| p::pwrite(x, at, &chunk, w)) {
            Ok(_) => at += 900,
            Err(s) if s.code() == p::WALKING => {
                told = true;
                break;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(told, "the window ran out with no WALKING answer");
    assert!(!rig.fs.walk_is_live(), "the walk began beside a held tail");
    // The next part of the call is told WALKING; it is sent again once the walk has ended.
    let mut part = head(h, PART, PART as u64, p::INLINE, p::MORE);
    part.lease = lease;
    let walking = rig.part(ROOT, Method::PwriteFrom, part, &new[PART..2 * PART], &mut c);
    assert!(
        matches!(walking, Err(s) if s.code() == p::WALKING),
        "{walking:?}"
    );
    let reader = rig.open(ROOT, b"/m", p::READ, 0).unwrap();
    let mut read = Writer::new();
    p::pread(reader, 100, 0, &mut read).unwrap();
    let read = read.as_bytes().to_vec();
    // The worker: the copy of the tail, the walk, and the sweeps of the leases, for seconds.
    let mut rounds = 0;
    while rig.server.walk_pending(&rig.fs) {
        rounds += 1;
        assert!(rounds < 100_000, "the walk never ends");
        mono += LEASE_GAP_NS / 4;
        rig.server.set_mono(mono);
        let queued = [Candidate {
            id: 0,
            ticket: 1,
            owner: ROOT,
            queued_at: mono,
            request: &read,
        }];
        rig.server.leases_sweep(&mut rig.fs, &queued);
        assert_eq!(
            rig.server.lease_count(),
            1,
            "the lease lapsed while its part waited for the walk"
        );
        assert_eq!(
            rig.server.pick(&queued).run,
            None,
            "a reader ran inside the call"
        );
        // The worker is busy elsewhere for two gaps of a lease: the hold, and nothing else, keeps
        // the lease over the wait (#1255: with a short walk the row passed on its break).
        if rounds > 8
            && !rig.server.tail_step(&mut rig.fs)
            && !rig.server.owed_walk(&mut rig.fs)
            && rig.fs.walk_is_live()
        {
            step(&mut rig);
        }
    }
    // The part sent again goes on, and so does the rest of the call.
    mono += 1_000_000;
    rig.server.set_mono(mono);
    rig.server.leases_sweep(&mut rig.fs, &[]);
    assert_eq!(rig.server.lease_count(), 1);
    let parts = new.len() / PART;
    let mut lease = lease;
    for k in 1..parts {
        rig.server.set_job_queued(mono);
        let mut part = head(
            h,
            PART,
            (k * PART) as u64,
            p::INLINE,
            if k + 1 < parts { p::MORE } else { 0 },
        );
        part.lease = lease;
        let r = rig
            .part(
                ROOT,
                Method::PwriteFrom,
                part,
                &new[k * PART..(k + 1) * PART],
                &mut c,
            )
            .unwrap();
        assert_eq!((r.count as usize, r.flags), (PART, 0), "part {k}");
        rig.server.leases_stamp(mono);
        lease = r.lease;
    }
    assert_eq!(rig.server.lease_count(), 0);
    assert_eq!(read_all(&mut rig, "/m"), new);
}
