// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A flush of the disk that fails and loses its cache, whoever asked for it (stafeto#1712): every
//! description of a file with unsynced data answers IO once.

use crate::Device;
use crate::mem::MemDevice;
use crate::server::Candidate;
use crate::tests_lease::{fixture, read_job};
use crate::tests_perm::{OTHER, OWNER, ROOT, Rig};
use proto_data as p;
use proto_data::Method;
use proto_wire::Status;

const IO: u32 = p::code(p::IO).code();

/// The writer's file with two descriptions, another file, both with data no flush has carried.
struct World {
    rig: Rig,
    f: u32,
    f2: u32,
    g: u32,
}

fn world() -> World {
    let mut rig = Rig::on(MemDevice::new(32_768));
    rig.mkdir(ROOT, b"/d", 0o777).unwrap();
    let rw = p::READ | p::WRITE;
    let f = rig.open(OWNER, b"/d/f", rw | p::CREATE, 0o666).unwrap();
    let f2 = rig.open(OTHER, b"/d/f", rw, 0).unwrap();
    let g = rig.open(OTHER, b"/d/g", rw | p::CREATE, 0o666).unwrap();
    rig.fs.device().drop_cache_on_failed_flush(true);
    let one = [1u8; 900];
    for k in 0..20 {
        rig.call(OWNER, |w| p::pwrite(f, k * 900, &one, w)).unwrap();
    }
    rig.call(OTHER, |w| p::pwrite(g, 0, &one, w)).unwrap();
    World { rig, f, f2, g }
}

fn fail_next_flush(rig: &mut Rig) {
    rig.fs.device().fail_flush_after(Some(0));
}

fn walk(rig: &mut Rig) {
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    fail_next_flush(rig);
    let _ = rig.server.live_step(&mut rig.fs, 256);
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

/// Each description of `/d/f` hears it once, then success.
fn told_once(w: &mut World) {
    assert_eq!(fsync(&mut w.rig, OWNER, w.f), IO, "the loss is not told");
    assert_eq!(fsync(&mut w.rig, OWNER, w.f), 0);
    assert_eq!(fsync(&mut w.rig, OTHER, w.f2), IO, "the second holder");
    assert_eq!(fsync(&mut w.rig, OTHER, w.f2), 0);
    assert_eq!(close(&mut w.rig, OWNER, w.f), 0);
}

#[test]
fn a_flush_of_a_walk_that_fails_is_told_to_every_holder() {
    let mut w = world();
    walk(&mut w.rig);
    told_once(&mut w);
}

#[test]
fn the_last_close_tells_a_flush_of_a_walk_that_failed() {
    let mut w = world();
    assert_eq!(close(&mut w.rig, OTHER, w.f2), 0);
    walk(&mut w.rig);
    assert_eq!(close(&mut w.rig, OWNER, w.f), IO, "the loss is not told");
}

#[test]
fn a_walk_step_that_fails_at_one_file_tells_the_next_one_too() {
    let mut w = world();
    walk(&mut w.rig);
    assert_eq!(
        fsync(&mut w.rig, OTHER, w.g),
        IO,
        "the second file of the step"
    );
    assert_eq!(fsync(&mut w.rig, OTHER, w.g), 0);
}

#[test]
fn a_flush_that_failed_for_another_file_is_told() {
    let mut w = world();
    fail_next_flush(&mut w.rig);
    assert_eq!(fsync(&mut w.rig, OTHER, w.g), IO);
    assert_eq!(fsync(&mut w.rig, OTHER, w.g), 0, "told twice");
    told_once(&mut w);
}

/// The flush of a commit fails: the volume takes no further change, so each holder hears it at every call
/// that would need one.
#[test]
fn a_flush_that_failed_for_a_mkdir_is_told() {
    let mut w = world();
    fail_next_flush(&mut w.rig);
    assert!(w.rig.mkdir(OTHER, b"/d/x", 0o755).is_err());
    assert!(w.rig.fs.commit_failed());
    for _ in 0..2 {
        assert_eq!(fsync(&mut w.rig, OWNER, w.f), IO, "the loss is not told");
        assert_eq!(fsync(&mut w.rig, OTHER, w.f2), IO, "the second holder");
    }
    assert!(w.rig.mkdir(OTHER, b"/d/y", 0o755).is_err());
}

/// The flush before the commit of a third file fails.
fn fail_elsewhere(rig: &mut Rig) {
    let z = rig
        .open(ROOT, b"/d/z", p::WRITE | p::CREATE, 0o666)
        .unwrap();
    rig.call(ROOT, |w| p::pwrite(z, 0, b"z", w)).unwrap();
    fail_next_flush(rig);
    assert_eq!(fsync(rig, ROOT, z), IO);
    assert!(!rig.fs.commit_failed());
}

#[test]
fn the_fsync_of_one_holder_that_fails_is_told_to_the_other() {
    let mut w = world();
    fail_next_flush(&mut w.rig);
    assert_eq!(fsync(&mut w.rig, OTHER, w.f2), IO);
    assert_eq!(fsync(&mut w.rig, OTHER, w.f2), 0, "told twice");
    assert_eq!(fsync(&mut w.rig, OWNER, w.f), IO, "the loss is not told");
    assert_eq!(fsync(&mut w.rig, OWNER, w.f), 0);
}

#[test]
fn a_synced_file_and_a_later_description_hear_nothing() {
    let mut w = world();
    assert_eq!(fsync(&mut w.rig, OTHER, w.g), 0);
    fail_elsewhere(&mut w.rig);
    assert_eq!(
        fsync(&mut w.rig, OTHER, w.g),
        0,
        "a file with nothing unsynced"
    );
    let late = w.rig.open(OWNER, b"/d/f", p::READ, 0).unwrap();
    assert_eq!(
        fsync(&mut w.rig, OWNER, late),
        0,
        "opened after the failure"
    );
    assert_eq!(fsync(&mut w.rig, OWNER, w.f), IO);
}

#[test]
fn a_write_with_sync_tells_the_loss() {
    let mut w = world();
    let s = w.rig.open(OWNER, b"/d/f", p::WRITE | p::SYNC, 0).unwrap();
    fail_elsewhere(&mut w.rig);
    let done = w
        .rig
        .call(OWNER, |r| p::pwrite(s, 0, b"two", r))
        .map(|_| ());
    assert_eq!(code(done), IO, "the loss is not told");
    let done = w
        .rig
        .call(OWNER, |r| p::pwrite(s, 0, b"two", r))
        .map(|_| ());
    assert_eq!(code(done), 0);
}

#[test]
fn a_write_that_fails_in_a_walk_is_not_a_lost_flush() {
    let mut w = world();
    assert!(w.rig.server.begin_live_walk(&mut w.rig.fs));
    w.rig.fs.device().fail_write_after(Some(0));
    let _ = w.rig.server.live_step(&mut w.rig.fs, 256);
    w.rig.fs.device().fail_write_after(None);
    assert_eq!(fsync(&mut w.rig, OWNER, w.f), 0);
    let _ = w.rig.fs.device().flush();
}

#[test]
fn the_close_of_one_description_tells_it_though_another_keeps_the_file() {
    // With and without an open in between, which counts the failure on the node by itself.
    for noted in [false, true] {
        let mut w = world();
        fail_elsewhere(&mut w.rig);
        if noted {
            w.rig.open(OWNER, b"/d/f", p::READ, 0).unwrap();
        }
        assert_eq!(
            close(&mut w.rig, OWNER, w.f),
            IO,
            "noted {noted}: the loss is not told"
        );
        assert_eq!(fsync(&mut w.rig, OTHER, w.f2), IO, "the second holder");
        assert_eq!(fsync(&mut w.rig, OTHER, w.f2), 0);
    }
}

/// The client of the lease tests with a description with SYNC of `/d/f`.
const B: u64 = 12;
const C: u64 = 13;

#[test]
fn a_lapse_whose_sync_fails_is_told_to_the_writer() {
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
    assert_eq!(close(&mut fx.rig, B, h), IO, "the loss is not told");
}

#[test]
fn a_part_that_fails_and_syncs_tells_the_loss_later() {
    let mut fx = fixture();
    let h = fx.rig.open(B, b"/d/f", p::WRITE | p::SYNC, 0).unwrap();
    let lease = fx
        .part(B, Method::PwriteFrom, h, 4000, 0, true)
        .unwrap()
        .lease;
    fx.rig.fs.device().drop_cache_on_failed_flush(true);
    fail_next_flush(&mut fx.rig);
    // A part past the largest offset writes nothing: what the parts before it wrote is synced
    // for SYNC, and the error of that sync goes to nobody.
    fx.next.insert(lease, p::FILE_MAX);
    let failed = fx.part(B, Method::PwriteFrom, h, 4000, lease, true);
    assert!(failed.is_err(), "the part was run");
    assert_eq!(fx.rig.server.lease_count(), 0);
    assert_eq!(close(&mut fx.rig, B, h), IO, "the loss is not told");
}
