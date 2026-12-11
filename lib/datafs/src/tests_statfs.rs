// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! STATFS and the walk of the volume in steps (issue #749). A STATFS never walks the volume itself:
//! it answers at once, with a count of free blocks that is never above the true one, and the walk
//! that fills the allocator's window runs in steps of at most 256 device reads that the worker puts
//! between its jobs. The jobs that change the tree wait for the end of the walk.

use crate::fs::WalkStep;
use crate::mem::MemDevice;
use crate::reads::{READS_CEILING, VOLUME_WALK_STEP_READS};
use crate::server::Candidate;
use crate::tests_perm::{ROOT, Rig};
use proto_data as p;
use std::vec::Vec;

/// A volume of 1,023 MiB with a file of 16 MiB, a thousand small files and some directories, mounted
/// again so that its window is empty and STATFS has no walk behind it.
fn volume() -> Rig {
    let mut rig = Rig::on(MemDevice::new(1023 * 2048));
    let chunk = std::vec![0x41u8; p::MAX_WRITE];
    let h = rig
        .open(ROOT, b"/big", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    for _ in 0..(16 * 1024 * 1024 / p::MAX_WRITE) {
        rig.write(ROOT, h, &chunk).unwrap();
    }
    rig.close(ROOT, h);
    rig.mkdir(ROOT, b"/d", 0o755).unwrap();
    for n in 0..300 {
        rig.put(ROOT, std::format!("/d/f{n:03}").as_bytes(), 0o644, b"small");
    }
    rig.fs.unmount().unwrap();
    rig.fs.mount().unwrap();
    rig.fs.lazy_walk = false;
    rig
}

/// The reply of STATFS: the blocks of the volume and the free blocks.
fn statfs(rig: &mut Rig) -> (u64, u64) {
    let r = rig.call(ROOT, p::statfs).unwrap();
    (
        u64::from_le_bytes(r[..8].try_into().unwrap()),
        u64::from_le_bytes(r[8..16].try_into().unwrap()),
    )
}

#[test]
fn statfs_on_a_volume_just_mounted_reads_almost_nothing_and_says_no_more_than_there_is() {
    let mut rig = volume();
    assert_eq!(rig.fs.window_state().2, 0);
    let before = rig.fs.device().reads;
    let (blocks, free) = statfs(&mut rig);
    let reads = rig.fs.device().reads - before;
    assert!(reads <= 8, "{reads} reads for a STATFS at the mount");
    // The true count, from a walk of the volume.
    let true_free = blocks - rig.fs.used_blocks().unwrap();
    assert!(free <= true_free, "{free} free said, {true_free} are");
}

#[test]
fn the_walk_in_steps_ends_with_the_exact_count_and_no_step_reads_more_than_the_ceiling() {
    let mut rig = volume();
    let total = rig.fs.blocks();
    rig.fs.walk_begin();
    let (mut worst, mut steps, mut said) = (0u64, 0u32, Vec::new());
    loop {
        let before = rig.fs.device().reads;
        let step = rig.fs.walk_step(VOLUME_WALK_STEP_READS);
        let reads = rig.fs.device().reads - before;
        worst = worst.max(reads);
        steps += 1;
        // A STATFS between two steps reads nothing and never says more than the end will.
        let before = rig.fs.device().reads;
        said.push(statfs(&mut rig).1);
        assert!(rig.fs.device().reads - before <= 8);
        match step {
            WalkStep::Done => break,
            WalkStep::More => {}
            WalkStep::Failed(e) => panic!("{e:?}"),
        }
        assert!(steps < 100_000);
    }
    assert!(
        worst <= u64::from(READS_CEILING),
        "a step read {worst} blocks"
    );
    assert!(steps > 2, "the walk took {steps} steps");
    let (_, exact) = statfs(&mut rig);
    // The window now holds the volume, and the count is the exact one of a walk made at once.
    assert_eq!(rig.fs.window_state().2 as u64, total);
    let true_free = total - rig.fs.used_blocks().unwrap();
    assert_eq!(exact, true_free);
    assert!(said.iter().all(|free| *free <= true_free), "{said:?}");
    // The first pass ends with the exact count: from then on STATFS says it.
    assert_eq!(*said.last().unwrap(), true_free);
}

#[test]
fn the_free_count_of_a_walk_in_steps_is_the_free_count_of_a_walk_at_once() {
    let mut stepped = volume();
    stepped.fs.walk_begin();
    stepped.fs.walk_steps_to_the_end().unwrap();
    let mut whole = volume();
    whole.fs.walk().unwrap();
    assert_eq!(
        stepped.fs.window_free(),
        whole.fs.window_free(),
        "the bits of the window"
    );
    assert_eq!(statfs(&mut stepped), {
        whole.fs.lazy_walk = true;
        statfs(&mut whole)
    });
}

#[test]
fn the_jobs_that_change_the_tree_wait_while_the_volume_is_walked() {
    let mut rig = volume();
    let req = |build: &dyn Fn(&mut proto_wire::Writer) -> Result<(), proto_wire::Status>| {
        let mut w = proto_wire::Writer::new();
        build(&mut w).unwrap();
        w.as_bytes().to_vec()
    };
    let mkdir = req(&|w| p::mkdir(b"/new", 0o755, w));
    let stat = req(&|w| p::path_call(p::Method::Stat, b"/d", w));
    let statfs_request = req(&p::statfs);
    let create = req(&|w| p::open(b"/c", p::WRITE | p::CREATE, 0o644, w));
    let read = req(&|w| p::open(b"/big", p::READ, 0, w));
    let jobs: Vec<Candidate<'_>> = [&mkdir, &stat, &statfs_request, &create, &read]
        .iter()
        .enumerate()
        .map(|(i, r)| Candidate {
            id: i,
            ticket: i as u64 + 1,
            owner: ROOT,
            queued_at: 0,
            request: r,
        })
        .collect();
    // Not walking: the oldest goes.
    assert_eq!(rig.server.pick(&jobs).run, Some(0));
    rig.server.set_walking(true);
    let pick = rig.server.pick(&jobs);
    // The MKDIR and the create are held back; the STAT is the oldest that goes.
    assert_eq!(pick.run, Some(1));
    assert_eq!(pick.parked, 0b01001);
    assert!(crate::server::changes_tree(&mkdir));
    assert!(crate::server::changes_tree(&create));
    assert!(!crate::server::changes_tree(&stat));
    assert!(!crate::server::changes_tree(&statfs_request));
    assert!(!crate::server::changes_tree(&read));
    rig.server.set_walking(false);
    assert_eq!(rig.server.pick(&jobs).run, Some(0));
}
