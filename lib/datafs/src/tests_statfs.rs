// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! STATFS and the walk of the volume in steps (issue #749). A STATFS never walks the volume itself:
//! it answers at once, with a count of free blocks that is never above the true one, and the walk
//! that fills the allocator's window runs in steps of at most 256 device reads that the worker puts
//! between its jobs. The requests that change the tree are answered WALKING until the end of the walk;
//! a clean stop saves the window, and the next mount needs no walk.

use crate::fs::WalkStep;
use crate::mem::MemDevice;
use crate::reads::{READS_CEILING, VOLUME_WALK_STEP_READS};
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

/// The service put the volume away as at a clean stop: the walk made, the window saved, the volume
/// unmounted; and it is mounted again with no window.
fn clean_stop_and_mount(rig: &mut Rig) {
    rig.fs.lazy_walk = false;
    if u64::from(rig.fs.window_state().2) != rig.fs.blocks() {
        rig.fs.walk_begin();
        rig.fs.walk_steps_to_the_end().unwrap();
    }
    assert!(rig.fs.save_window().unwrap());
    rig.fs.unmount().unwrap();
    rig.fs.mount().unwrap();
    assert_eq!(rig.fs.window_state().2, 0);
}

#[test]
fn a_volume_that_was_stopped_clean_is_mounted_with_its_window_and_a_write_needs_no_walk() {
    let mut rig = volume();
    let before_stop = {
        rig.fs.walk_begin();
        rig.fs.walk_steps_to_the_end().unwrap();
        statfs(&mut rig).1
    };
    clean_stop_and_mount(&mut rig);
    assert_eq!(rig.fs.restore_window().unwrap(), crate::fs::Restored::Whole);
    let total = rig.fs.blocks();
    assert_eq!(
        rig.fs.window_state().2 as u64,
        total,
        "the window is the volume's"
    );
    // STATFS answers at once from the saved window: a little under the free count the stop left (the
    // blocks kept back for the commit of the record), never above the true one.
    let reads = rig.fs.device().reads;
    let (_, free) = statfs(&mut rig);
    assert!(rig.fs.device().reads - reads <= 8);
    assert!(
        free <= before_stop && before_stop - free <= 64,
        "{free} against {before_stop}"
    );
    assert!(free <= total - rig.fs.used_blocks().unwrap());
    // The first change needs no walk: no read beyond the commit and the call itself.
    let reads = rig.fs.device().reads;
    rig.mkdir(ROOT, b"/after", 0o755).unwrap();
    let h = rig
        .open(ROOT, b"/after/f", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    for _ in 0..8 {
        rig.write(ROOT, h, &std::vec![7u8; p::MAX_WRITE]).unwrap();
    }
    rig.close(ROOT, h);
    assert!(
        rig.fs.device().reads - reads < READS_CEILING as u64 * 4,
        "a walk before the write?"
    );
    assert_eq!(rig.fs.window_state().2 as u64, total);
}

#[test]
fn a_change_between_the_save_and_the_stop_makes_the_next_mount_walk() {
    let mut rig = volume();
    clean_stop_and_mount(&mut rig);
    assert_eq!(rig.fs.restore_window().unwrap(), crate::fs::Restored::Whole);
    assert!(rig.fs.window_is_clean());
    // A change after the mount marks the record dirty before it is made.
    rig.mkdir(ROOT, b"/changed", 0o755).unwrap();
    assert!(!rig.fs.window_is_clean());
    // The stop that follows is not clean (nothing saves the window again): the next mount has no window.
    rig.fs.unmount().unwrap();
    rig.fs.mount().unwrap();
    assert_eq!(rig.fs.restore_window().unwrap(), crate::fs::Restored::No);
    assert_eq!(rig.fs.window_state().2, 0);
}

#[test]
fn a_volume_that_was_not_stopped_clean_is_walked_and_the_requests_that_change_it_are_answered_walking()
 {
    let mut rig = volume();
    // No record at all (a crash before any save).
    assert_eq!(rig.fs.restore_window().unwrap(), crate::fs::Restored::No);
    rig.fs.walk_begin();
    rig.server.set_walking(true);
    // A change is answered WALKING, a read and a STATFS are served.
    let busy = rig
        .call(ROOT, |w| p::mkdir(b"/early", 0o755, w))
        .unwrap_err();
    assert_eq!(busy.code(), p::WALKING);
    let busy = rig
        .call(ROOT, |w| {
            p::open(b"/early2", p::WRITE | p::CREATE, 0o644, w)
        })
        .unwrap_err();
    assert_eq!(busy.code(), p::WALKING);
    assert!(rig.stat(ROOT, b"/d").is_ok());
    statfs(&mut rig);
    // The walk ends and the same request goes through.
    rig.fs.walk_steps_to_the_end().unwrap();
    rig.server.set_walking(false);
    rig.mkdir(ROOT, b"/early", 0o755).unwrap();
}

#[test]
fn a_record_that_kept_only_the_longest_runs_says_so_and_its_free_count_is_low() {
    let mut rig = volume();
    // A volume whose free space is in more runs than a record holds: the files made and removed in
    // turns leave a block free between two used ones.
    for n in 0..260 {
        let h = rig
            .open(
                ROOT,
                std::format!("/d/g{n:03}").as_bytes(),
                p::WRITE | p::CREATE,
                0o644,
            )
            .unwrap();
        for _ in 0..5 {
            rig.write(ROOT, h, &std::vec![n as u8; p::MAX_WRITE])
                .unwrap();
        }
        rig.close(ROOT, h);
    }
    for n in (0..260).step_by(2) {
        rig.call(ROOT, |w| {
            p::path_call(p::Method::Unlink, std::format!("/d/g{n:03}").as_bytes(), w)
        })
        .unwrap();
    }
    rig.fs.unmount().unwrap();
    rig.fs.mount().unwrap();
    clean_stop_and_mount_with_truncation(&mut rig);
}

fn clean_stop_and_mount_with_truncation(rig: &mut Rig) {
    rig.fs.lazy_walk = false;
    rig.fs.walk_begin();
    rig.fs.walk_steps_to_the_end().unwrap();
    let true_free = rig.fs.blocks() - rig.fs.used_blocks().unwrap();
    assert!(rig.fs.save_window().unwrap());
    rig.fs.unmount().unwrap();
    rig.fs.mount().unwrap();
    let restored = rig.fs.restore_window().unwrap();
    assert_eq!(restored, crate::fs::Restored::Truncated);
    let (_, free) = statfs(rig);
    assert!(free <= true_free, "{free} free said, {true_free} are");
}

/// Files of a pattern made and half of them removed, so that the free blocks lie between the used
/// ones; the window saved at a clean stop and restored at the mount.
#[test]
fn a_change_right_after_a_clean_mount_allocates_only_inside_the_saved_free_runs() {
    let mut rig = volume();
    let pattern = |n: usize| std::vec![(n % 251) as u8 + 1; p::MAX_WRITE];
    for n in 0..120 {
        let h = rig
            .open(
                ROOT,
                std::format!("/d/p{n:03}").as_bytes(),
                p::WRITE | p::CREATE,
                0o644,
            )
            .unwrap();
        for _ in 0..4 {
            rig.write(ROOT, h, &pattern(n)).unwrap();
        }
        rig.close(ROOT, h);
    }
    for n in (0..120).step_by(2) {
        rig.call(ROOT, |w| {
            p::path_call(p::Method::Unlink, std::format!("/d/p{n:03}").as_bytes(), w)
        })
        .unwrap();
    }
    clean_stop_and_mount(&mut rig);
    assert_eq!(rig.fs.restore_window().unwrap(), crate::fs::Restored::Whole);
    // The change goes at once: 80 files of 256 KiB, more than the free runs between the files that
    // were kept hold at the front of the volume.
    for n in 0..80 {
        let h = rig
            .open(
                ROOT,
                std::format!("/d/q{n:03}").as_bytes(),
                p::WRITE | p::CREATE,
                0o644,
            )
            .unwrap();
        for _ in 0..4 {
            rig.write(ROOT, h, &pattern(1000 + n)).unwrap();
        }
        rig.close(ROOT, h);
    }
    // A block handed out that a kept file uses would show as another content in that file.
    let check = |rig: &mut Rig, path: String, want: &[u8]| {
        let h = rig.open(ROOT, path.as_bytes(), p::READ, 0).unwrap();
        for _ in 0..4 {
            assert_eq!(
                rig.read(ROOT, h, p::MAX_WRITE as u32).unwrap(),
                want,
                "{path}"
            );
        }
        rig.close(ROOT, h);
    };
    for n in (1..120).step_by(2) {
        check(&mut rig, std::format!("/d/p{n:03}"), &pattern(n));
    }
    for n in 0..80 {
        check(&mut rig, std::format!("/d/q{n:03}"), &pattern(1000 + n));
    }
    let h = rig.open(ROOT, b"/big", p::READ, 0).unwrap();
    for _ in 0..(16 * 1024 * 1024 / p::MAX_WRITE) {
        assert!(
            rig.read(ROOT, h, p::MAX_WRITE as u32)
                .unwrap()
                .iter()
                .all(|b| *b == 0x41)
        );
    }
    rig.close(ROOT, h);
}
