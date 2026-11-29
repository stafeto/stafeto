// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! WRITERS (45): the descriptions open for writing under a path.

use crate::tests_perm::{OWNER, ROOT, Rig};
use proto_data as p;
use proto_wire::Status;

fn writers(rig: &mut Rig, who: u64, path: &[u8]) -> Result<u32, Status> {
    rig.call(who, |w| p::path_call(p::Method::Writers, path, w))
        .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
}

fn tree() -> Rig {
    let mut rig = Rig::new();
    for dir in [&b"/l"[..], b"/l/01", b"/l/01/sub", b"/l/010"] {
        rig.mkdir(ROOT, dir, 0o777).unwrap();
    }
    rig
}

#[test]
fn a_write_open_under_the_prefix_counts_and_a_read_open_does_not() {
    let mut rig = tree();
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(0));
    let w = rig
        .open(ROOT, b"/l/01/sub/a", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(1));
    assert_eq!(writers(&mut rig, ROOT, b"/l/01/sub"), Ok(1));
    assert_eq!(writers(&mut rig, ROOT, b"/l/01/sub/a"), Ok(1));
    assert_eq!(writers(&mut rig, ROOT, b"/"), Ok(1));
    // A read open of the same file adds nothing; a second write open adds one.
    let r = rig.open(ROOT, b"/l/01/sub/a", p::READ, 0).unwrap();
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(1));
    let w2 = rig
        .open(ROOT, b"/l/01/sub/a", p::READ | p::WRITE, 0)
        .unwrap();
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(2));
    rig.close(ROOT, w);
    rig.close(ROOT, w2);
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(0));
    rig.close(ROOT, r);
}

#[test]
fn a_file_beside_the_prefix_is_not_under_it() {
    let mut rig = tree();
    let h = rig
        .open(ROOT, b"/l/010/b", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    // `/l/01` is a prefix of `/l/010/b` as text and no ancestor of it.
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(0));
    assert_eq!(writers(&mut rig, ROOT, b"/l/010"), Ok(1));
    let g = rig
        .open(ROOT, b"/l/01/c", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(1));
    assert_eq!(writers(&mut rig, ROOT, b"/l/010"), Ok(1));
    rig.close(ROOT, h);
    rig.close(ROOT, g);
}

#[test]
fn an_unlinked_open_file_does_not_count() {
    let mut rig = tree();
    let h = rig
        .open(ROOT, b"/l/01/gone", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(1));
    rig.call(ROOT, |w| p::path_call(p::Method::Unlink, b"/l/01/gone", w))
        .unwrap();
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(0));
    assert_eq!(writers(&mut rig, ROOT, b"/.orphans"), Ok(0));
    assert_eq!(writers(&mut rig, ROOT, b"/"), Ok(0));
    rig.close(ROOT, h);
}

#[test]
fn a_renamed_open_file_counts_at_its_new_path() {
    let mut rig = tree();
    let h = rig
        .open(ROOT, b"/l/01/a", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    rig.call(ROOT, |w| p::rename(b"/l/01/a", b"/l/010/a", w))
        .unwrap();
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(0));
    assert_eq!(writers(&mut rig, ROOT, b"/l/010"), Ok(1));
    rig.close(ROOT, h);
}

#[test]
fn a_posix_session_is_refused() {
    let mut rig = tree();
    let h = rig
        .open(ROOT, b"/l/01/a", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    assert_eq!(
        writers(&mut rig, OWNER, b"/l/01"),
        Err(p::code(p::PERMISSION))
    );
    assert_eq!(writers(&mut rig, ROOT, b"/l/01"), Ok(1));
    rig.close(ROOT, h);
}
