// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A walk of the volume beside the changes counts the blocks of every file that was written and not
//! synced (stafeto#1698): in no entry of the tree, they would be handed to another file.

use crate::BLOCK;
use crate::fs::{Fs, Storage};
use crate::mem::{MemDevice, Survive};
use crate::tests_perm::{OTHER, OWNER, ROOT, Rig};
use proto_data as p;
use std::boxed::Box;

const MIB: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    Control,
    Chmod,
    Fchmod,
    Utimens,
    ChmodInPrep,
    ChmodThenSync,
    FailedWrite,
    NoWalkChmod,
    WalkAtOnce,
}

fn go(way: Way) {
    let mut rig = Rig::on(MemDevice::new(32_768));
    rig.mkdir(ROOT, b"/d", 0o777).unwrap();
    let f = rig
        .open(OWNER, b"/d/f", p::READ | p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let g = rig
        .open(OTHER, b"/d/g", p::READ | p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let one = [1u8; 900];
    let mut end = 0u64;
    if way == Way::FailedWrite {
        rig.write(OWNER, f, &one).unwrap();
        rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
        rig.fs.device().fail_write_after(Some(100));
        let r = rig.call(OWNER, |w| p::pwrite(f, MIB, &one, w)).map(|_| ());
        rig.fs.device().fail_write_after(None);
        assert!(r.is_err(), "the write past the failing device");
    } else {
        while end < MIB {
            rig.call(OWNER, |w| p::pwrite(f, end, &one, w)).unwrap();
            end += 900;
        }
    }
    match way {
        Way::Chmod | Way::NoWalkChmod | Way::WalkAtOnce => {
            rig.chmod(OWNER, b"/d/f", 0o600).unwrap()
        }
        Way::Fchmod => drop(rig.ok(OWNER, |w| p::fchmod(f, 0o600, w))),
        Way::Utimens => drop(rig.ok(OWNER, |w| {
            p::futimens(f, p::TimeSpec::Now, p::TimeSpec::Now, w)
        })),
        Way::ChmodThenSync => {
            rig.chmod(OWNER, b"/d/f", 0o600).unwrap();
            rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
        }
        _ => {}
    }
    if way == Way::WalkAtOnce {
        rig.fs.walk().unwrap();
    } else if way != Way::NoWalkChmod {
        assert!(rig.server.begin_live_walk(&mut rig.fs));
        if way == Way::ChmodInPrep {
            rig.chmod(OWNER, b"/d/f", 0o600).unwrap();
        }
        rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    }
    let seven = [7u8; 900];
    let mut at = 0u64;
    while at < 13 * MIB {
        if rig.call(OTHER, |w| p::pwrite(g, at, &seven, w)).is_err() {
            break;
        }
        at += 900;
    }
    if way == Way::FailedWrite {
        let s = rig.stat(OWNER, b"/d/f").unwrap().size;
        let r = rig.call(OWNER, |w| p::pwrite(f, s, &one, w)).map(|_| ());
        let _ = r;
        end = s;
    }
    let _ = (
        rig.call(OWNER, |w| p::handle_call(p::Method::Close, f, w))
            .map(|_| ()),
        rig.call(OTHER, |w| p::handle_call(p::Method::Close, g, w))
            .map(|_| ()),
    );
    // What a mount finds afterwards.
    let Rig { fs, .. } = rig;
    let mut device = fs.into_device();
    device.power_cycle(Survive::All);
    let state: &'static mut Storage = Box::leak(Storage::boxed());
    let mut fs = Fs::new(device, state).unwrap();
    fs.mount().unwrap();
    let mut count = |path: &[u8], bad: &dyn Fn(u8) -> bool, len: u64| -> u64 {
        let file = fs.open(path, crate::fs::Open::READ).unwrap();
        let n = u64::from(fs.size(file).unwrap() as u32).min(len.max(1));
        let (mut o, mut wrong) = (0u64, 0u64);
        let mut buf = [0u8; BLOCK];
        while o < n {
            match fs.read(file, &mut buf) {
                Ok(0) => break,
                Ok(k) => {
                    wrong += buf[..k].iter().filter(|&&x| bad(x)).count() as u64;
                    o += k as u64;
                }
                Err(e) => panic!("{way:?}: the read of {path:?} at {o} gives {e:?}"),
            }
        }
        wrong
    };
    let limit = if way == Way::FailedWrite { 1 } else { 0 };
    let ones = |x: u8| if limit == 1 { x > 1 } else { x != 1 };
    assert_eq!(
        count(b"/d/f", &ones, end),
        0,
        "{way:?}: bytes of another file in the written one"
    );
    assert_eq!(
        count(b"/d/g", &|x| x != 7, at),
        0,
        "{way:?}: bytes of another file in the second one"
    );
}

#[test]
fn a_walk_after_a_write_and_a_change_of_the_attributes_keeps_the_written_blocks() {
    for way in [Way::Control, Way::Chmod] {
        go(way);
    }
}

#[test]
fn a_walk_after_fchmod_keeps_the_written_blocks() {
    go(Way::Fchmod);
}

#[test]
fn a_walk_after_utimens_keeps_the_written_blocks() {
    go(Way::Utimens);
}

#[test]
fn a_chmod_between_the_start_of_a_walk_and_its_syncs_keeps_the_written_blocks() {
    go(Way::ChmodInPrep);
}

#[test]
fn a_walk_after_a_write_that_failed_keeps_the_blocks_of_the_file() {
    go(Way::FailedWrite);
}

#[test]
fn a_walk_with_no_change_of_attributes_and_one_after_a_sync_are_sound() {
    for way in [Way::NoWalkChmod, Way::ChmodThenSync] {
        go(way);
    }
}

/// A file whose copy of the tail failed holds blocks of the half made copy, and whatever call comes
/// next goes on with it: a walk counts them.
#[test]
fn a_walk_after_a_failed_copy_of_the_tail_keeps_the_blocks_of_the_file() {
    let mut rig = Rig::on(MemDevice::new(32_768));
    rig.mkdir(ROOT, b"/d", 0o777).unwrap();
    let f = rig
        .open(OWNER, b"/d/f", p::READ | p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let g = rig
        .open(OTHER, b"/d/g", p::READ | p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let one = [1u8; 900];
    let mut end = 0u64;
    while end < 2 * MIB {
        rig.call(OWNER, |w| p::pwrite(f, end, &one, w)).unwrap();
        end += 900;
    }
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    rig.call(OWNER, |w| p::pwrite(f, 0, &one, w)).unwrap();
    assert!(
        !rig.server.begin_live_walk(&mut rig.fs),
        "a copy runs first"
    );
    for _ in 0..4 {
        assert!(rig.server.tail_step(&mut rig.fs));
    }
    rig.fs.device().fail_write_after(Some(0));
    while rig.server.tail_step(&mut rig.fs) {}
    rig.fs.device().fail_write_after(None);
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    let seven = [7u8; 900];
    let mut at = 0u64;
    // The second file takes all but what the rest of the copy needs.
    while rig.fs.free_blocks().unwrap() > 600 {
        if rig.call(OTHER, |w| p::pwrite(g, at, &seven, w)).is_err() {
            break;
        }
        at += 900;
    }
    rig.ok(OTHER, |w| p::handle_call(p::Method::Fsync, g, w));
    // The first call that flushes answers the error of the copy, the next ones go on.
    assert!(
        rig.call(OWNER, |w| p::handle_call(p::Method::Fsync, f, w))
            .is_err(),
        "the copy failed"
    );
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    for (handle, label, byte, len) in [(f, OWNER, 1, end), (g, OTHER, 7, at)] {
        let mut o = 0;
        while o < len {
            let got = rig
                .call(label, |w| p::pread(handle, 512, o, w))
                .unwrap_or_else(|e| panic!("the read at {o} of the file of {byte}: {e:?}"));
            assert!(
                got[4..].iter().all(|&x| x == byte),
                "bytes of another file at {o} of the file of {byte}"
            );
            o += 512;
        }
    }
}

/// The walk in one call, which the service makes while no request waits, goes through the open
/// files itself (littlefs's own traversal), with no sync.
#[test]
fn a_walk_at_once_counts_the_open_files_itself() {
    go(Way::WalkAtOnce);
}

/// Who syncs the written file first and meets the failure.
#[derive(Clone, Copy, Debug, PartialEq)]
enum First {
    /// The walk beside the changes: the program is told nothing.
    Walk,
    /// The program's own FSYNC, which answers the error.
    Fsync,
    /// A RENAME of the file, which answers the error to its caller.
    Rename,
}

/// A file of 1 MiB with no sync, a sync of it that meets one failed write of the device, and the
/// last close with the device sound (`again` false) or failing still.
fn close_after_a_failed_sync(first: First, again: bool) {
    let mut rig = Rig::on(MemDevice::new(32_768));
    rig.mkdir(ROOT, b"/d", 0o777).unwrap();
    let f = rig
        .open(OWNER, b"/d/f", p::READ | p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let one = [1u8; 900];
    let mut end = 0u64;
    while end < MIB {
        rig.call(OWNER, |w| p::pwrite(f, end, &one, w)).unwrap();
        end += 900;
    }
    match first {
        First::Walk => {
            assert!(rig.server.begin_live_walk(&mut rig.fs));
            rig.fs.device().fail_write_after(Some(0));
            rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
        }
        First::Fsync => {
            rig.fs.device().fail_write_after(Some(0));
            assert!(
                rig.call(OWNER, |w| p::handle_call(p::Method::Fsync, f, w))
                    .is_err()
            );
        }
        First::Rename => {
            rig.fs.device().fail_write_after(Some(0));
            assert!(rig.call(OWNER, |w| p::rename(b"/d/f", b"/d/e", w)).is_err());
        }
    }
    rig.fs.device().fail_write_after(None);
    rig.fs.device().fail_writes(again);
    let closed = rig
        .call(OWNER, |w| p::handle_call(p::Method::Close, f, w))
        .map(|_| ());
    rig.fs.device().fail_writes(false);
    if again {
        assert!(
            closed.is_err(),
            "{first:?}: the close lost the file in silence"
        );
    } else {
        assert!(closed.is_ok(), "{first:?}: {closed:?}");
        assert_eq!(
            rig.stat(OWNER, b"/d/f").unwrap().size,
            end,
            "{first:?}: the file is short after its close"
        );
    }
}

#[test]
fn a_close_after_a_sync_that_failed_in_a_walk_keeps_the_file() {
    close_after_a_failed_sync(First::Walk, false);
}

#[test]
fn a_close_that_cannot_sync_after_a_walk_answers_the_error() {
    close_after_a_failed_sync(First::Walk, true);
}

#[test]
fn a_close_after_a_failed_rename_syncs_again() {
    close_after_a_failed_sync(First::Rename, false);
    close_after_a_failed_sync(First::Rename, true);
}

#[test]
fn a_close_after_a_failed_fsync_syncs_again() {
    close_after_a_failed_sync(First::Fsync, false);
    close_after_a_failed_sync(First::Fsync, true);
}

/// A rewrite that has no room left to be flushed: the walk's sync gives up, the close answers the
/// error, and the file stays as it was last synced.
#[test]
fn a_close_on_a_full_volume_after_a_walk_answers_the_error() {
    let mut rig = Rig::on(MemDevice::new(8_192));
    rig.mkdir(ROOT, b"/d", 0o777).unwrap();
    let f = rig
        .open(OWNER, b"/d/f", p::READ | p::WRITE | p::CREATE, 0o644)
        .unwrap();
    let one = [1u8; 900];
    let mut end = 0u64;
    while end < 60 * 1024 {
        rig.call(OWNER, |w| p::pwrite(f, end, &one, w)).unwrap();
        end += 900;
    }
    rig.ok(OWNER, |w| p::handle_call(p::Method::Fsync, f, w));
    rig.call(OWNER, |w| p::pwrite(f, end, &one, w)).unwrap();
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    rig.call(OWNER, |w| p::pwrite(f, 0, &[2u8], w)).unwrap();
    // The volume is filled to the last block, the reserve of the service included.
    let h = rig
        .fs
        .open(
            b"/d/h",
            crate::fs::Open::READ_WRITE.with(crate::fs::Open::CREATE),
        )
        .unwrap();
    // It stays open, so its blocks stay taken.
    while rig.fs.write(h, &one).is_ok() {}
    rig.server.live_steps_to_the_end(&mut rig.fs).unwrap();
    let closed = rig
        .call(OWNER, |w| p::handle_call(p::Method::Close, f, w))
        .map(|_| ());
    assert!(
        closed.is_err(),
        "the close answered success and the rewrite is gone"
    );
    assert_eq!(
        rig.stat(OWNER, b"/d/f").unwrap().size,
        end,
        "the synced file lost bytes"
    );
}
