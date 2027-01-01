// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A flush of the disk that fails, whoever asked for it: the disk may have dropped writes it had
//! answered (stafeto#1712, stafeto#1768) and littlefs still counts on them, so the volume takes no
//! further change and the service mounts it again from what the medium holds.

use crate::Device;
use crate::mem::MemDevice;
use crate::server::Candidate;
use crate::tests_lease::{fixture, read_job};
use crate::tests_perm::{OTHER, OWNER, ROOT, Rig};
use proto_data as p;
use proto_data::Method;
use proto_wire::Status;

const IO: u32 = p::code(p::IO).code();

/// The writes of 900 bytes that make the large file.
const PARTS: u32 = 400;

/// A synced file, a large one and a small one with data no flush has carried. A flush that fails
/// from here on drops the cache of the disk.
struct World {
    rig: Rig,
    big: u32,
    big2: u32,
    small: u32,
}

fn world() -> World {
    let mut rig = Rig::on(MemDevice::new(32_768));
    rig.mkdir(ROOT, b"/d", 0o777).unwrap();
    let rw = p::READ | p::WRITE;
    let kept = rig.open(OTHER, b"/d/kept", rw | p::CREATE, 0o666).unwrap();
    rig.call(OTHER, |w| p::pwrite(kept, 0, &[7u8; 900], w))
        .unwrap();
    assert_eq!(fsync(&mut rig, OTHER, kept), 0);
    assert_eq!(close(&mut rig, OTHER, kept), 0);
    let big = rig.open(OWNER, b"/d/big", rw | p::CREATE, 0o666).unwrap();
    let big2 = rig.open(OTHER, b"/d/big", rw, 0).unwrap();
    let small = rig.open(OTHER, b"/d/small", rw | p::CREATE, 0o666).unwrap();
    rig.fs.device().drop_cache_on_failed_flush(true);
    for k in 0..PARTS {
        rig.call(OWNER, |w| p::pwrite(big, (k * 900).into(), &[1u8; 900], w))
            .unwrap();
    }
    rig.call(OTHER, |w| p::pwrite(small, 0, &[2u8; 900], w))
        .unwrap();
    World {
        rig,
        big,
        big2,
        small,
    }
}

fn fail_next_flush(rig: &mut Rig) {
    rig.fs.device().fail_flush_after(Some(0));
}

fn code(done: Result<(), Status>) -> u32 {
    done.err().map_or(0, |status| status.code())
}

fn fsync(rig: &mut Rig, who: u64, fd: u32) -> u32 {
    code(
        rig.call(who, |w| p::handle_call(p::Method::Fsync, fd, w))
            .map(|_| ()),
    )
}

fn close(rig: &mut Rig, who: u64, fd: u32) -> u32 {
    code(
        rig.call(who, |w| p::handle_call(p::Method::Close, fd, w))
            .map(|_| ()),
    )
}

/// What the next instance of the service finds: a volume the walk takes, the synced file whole,
/// the others empty, and room for a new file.
fn mounted_again(rig: Rig) {
    let Rig { server: _, fs } = rig;
    let mut rig = Rig::unconverted(fs.into_device());
    rig.fs.walk().expect("the walk of the volume");
    assert_eq!(rig.stat(OWNER, b"/d/big").unwrap().size, 0);
    assert_eq!(rig.stat(OWNER, b"/d/small").unwrap().size, 0);
    let kept = rig.open(OTHER, b"/d/kept", p::READ, 0).unwrap();
    assert_eq!(rig.read(OTHER, kept, 900).unwrap(), [7u8; 900]);
    assert_eq!(close(&mut rig, OTHER, kept), 0);
    let new = rig
        .open(OWNER, b"/d/new", p::READ | p::WRITE | p::CREATE, 0o666)
        .unwrap();
    for k in 0..PARTS {
        rig.call(OWNER, |w| p::pwrite(new, (k * 900).into(), &[3u8; 900], w))
            .expect("a write of a new file");
    }
    assert_eq!(fsync(&mut rig, OWNER, new), 0);
    assert_eq!(close(&mut rig, OWNER, new), 0);
    rig.fs.walk().expect("the walk after the new file");
}

/// What the programs do after the failure: none of it is committed. The service answers every
/// request IO once the volume takes no change and then ends, so only the first answer of the
/// call that met the failure is the server's own.
fn goes_on_and_is_mounted_again(mut w: World) {
    let stopped = w.rig.fs.commit_failed();
    let _ = fsync(&mut w.rig, OWNER, w.big);
    let _ = close(&mut w.rig, OWNER, w.big);
    let _ = close(&mut w.rig, OTHER, w.big2);
    let _ = close(&mut w.rig, OTHER, w.small);
    mounted_again(w.rig);
    assert!(stopped, "the volume takes changes");
}

#[test]
fn a_cache_lost_under_an_fsync_of_a_large_file_leaves_a_whole_volume() {
    let mut w = world();
    fail_next_flush(&mut w.rig);
    assert_eq!(fsync(&mut w.rig, OWNER, w.big), IO);
    goes_on_and_is_mounted_again(w);
}

/// The same with no second fsync: the close alone commits what the first one failed to.
#[test]
fn a_close_after_an_fsync_that_lost_the_cache_commits_nothing() {
    let mut w = world();
    assert_eq!(close(&mut w.rig, OTHER, w.big2), 0);
    fail_next_flush(&mut w.rig);
    assert_eq!(fsync(&mut w.rig, OWNER, w.big), IO);
    let _ = close(&mut w.rig, OWNER, w.big);
    mounted_again(w.rig);
}

#[test]
fn a_cache_lost_under_a_close_of_a_large_file_leaves_a_whole_volume() {
    let mut w = world();
    assert_eq!(close(&mut w.rig, OTHER, w.big2), 0);
    fail_next_flush(&mut w.rig);
    assert_eq!(close(&mut w.rig, OWNER, w.big), IO, "the loss is not told");
    goes_on_and_is_mounted_again(w);
}

#[test]
fn a_flush_of_a_walk_that_fails_stops_every_commit() {
    let mut w = world();
    assert!(w.rig.server.begin_live_walk(&mut w.rig.fs));
    fail_next_flush(&mut w.rig);
    let _ = w.rig.server.live_step(&mut w.rig.fs, 256);
    goes_on_and_is_mounted_again(w);
}

#[test]
fn a_flush_that_failed_for_a_mkdir_stops_every_commit() {
    let mut w = world();
    fail_next_flush(&mut w.rig);
    assert!(w.rig.mkdir(OTHER, b"/d/x", 0o755).is_err());
    goes_on_and_is_mounted_again(w);
}

/// A disk that refuses every flush fails the commit every start makes (the epoch), so the bound
/// of the service on the mounts of a start (it gives up after five) holds for such a disk.
#[test]
fn a_disk_that_refuses_every_flush_fails_the_commit_of_every_start() {
    let w = world();
    let Rig { server: _, fs } = w.rig;
    let mut device = fs.into_device();
    device.refuse_flushes(true);
    let state: &'static mut crate::Storage = Box::leak(crate::Storage::boxed());
    let mut fs = crate::Fs::new(device, state).unwrap();
    fs.mount().unwrap();
    assert!(crate::server::bump_epoch(&mut fs).is_err());
    assert!(
        fs.commit_failed(),
        "the service would serve and end again for ever"
    );
}

#[test]
fn a_write_that_fails_in_a_walk_is_not_a_lost_flush() {
    let mut w = world();
    assert!(w.rig.server.begin_live_walk(&mut w.rig.fs));
    w.rig.fs.device().fail_write_after(Some(0));
    let _ = w.rig.server.live_step(&mut w.rig.fs, 256);
    w.rig.fs.device().fail_write_after(None);
    assert!(!w.rig.fs.commit_failed());
    assert_eq!(fsync(&mut w.rig, OWNER, w.big), 0);
    let _ = w.rig.fs.device().flush();
}

/// The client of the lease tests with a description with SYNC of `/d/f`.
const B: u64 = 12;
const C: u64 = 13;

#[test]
fn a_lapse_whose_sync_fails_stops_every_commit() {
    let mut fx = fixture();
    let h = fx.rig.open(B, b"/d/f", p::WRITE | p::SYNC, 0).unwrap();
    let lease = fx
        .part(B, Method::PwriteFrom, h, 4000, 0, true)
        .unwrap()
        .lease;
    assert!(lease != 0);
    fx.rig.fs.device().drop_cache_on_failed_flush(true);
    fail_next_flush(&mut fx.rig);
    // A waiter, and a client that takes 1.2 s: the lapse syncs for SYNC and drops the error.
    let waiter = read_job(fx.hc);
    let queued = [Candidate {
        id: 0,
        ticket: 1,
        owner: C,
        queued_at: 1_200_000_000,
        request: &waiter,
    }];
    fx.sweep(1_200_000_000, &queued);
    assert_eq!(fx.rig.server.lease_count(), 0, "the lease did not lapse");
    assert!(fx.rig.fs.commit_failed(), "the volume takes changes");
}

#[test]
fn a_part_that_fails_and_syncs_stops_every_commit() {
    let mut fx = fixture();
    let h = fx.rig.open(B, b"/d/f", p::WRITE | p::SYNC, 0).unwrap();
    let lease = fx
        .part(B, Method::PwriteFrom, h, 4000, 0, true)
        .unwrap()
        .lease;
    fx.rig.fs.device().drop_cache_on_failed_flush(true);
    fail_next_flush(&mut fx.rig);
    // A part past the largest offset writes nothing: what the parts before it wrote is synced
    // for SYNC, and the error of that sync goes to nobody: the volume keeps it.
    fx.next.insert(lease, p::FILE_MAX);
    let failed = fx.part(B, Method::PwriteFrom, h, 4000, lease, true);
    assert!(failed.is_err(), "the part was run");
    assert_eq!(fx.rig.server.lease_count(), 0);
    assert!(fx.rig.fs.commit_failed(), "the volume takes changes");
}
