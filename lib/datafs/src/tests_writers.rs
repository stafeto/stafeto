// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! WRITERS (45): the descriptions open for writing under a path.

use crate::tests_perm::{OTHER, OWNER, ROOT, Rig, user};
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

#[test]
fn a_description_of_a_file_under_a_read_only_directory_changes_nothing() {
    let mut rig = tree();
    rig.put(ROOT, b"/l/01/f", 0o644, b"x");
    rig.put(ROOT, b"/l/010/g", 0o644, b"y");
    let f = rig.open(ROOT, b"/l/01/f", p::READ, 0).unwrap();
    let g = rig.open(ROOT, b"/l/010/g", p::READ, 0).unwrap();
    // Before the mark a description changes its file.
    rig.call(ROOT, |w| p::fchmod(f, 0o600, w)).unwrap();
    // A POSIX session cannot send it; a native one can, twice.
    assert_eq!(
        rig.call(OWNER, |w| p::path_call(p::Method::ReadOnly, b"/l/01", w)),
        Err(p::code(p::PERMISSION))
    );
    for _ in 0..2 {
        rig.call(ROOT, |w| p::path_call(p::Method::ReadOnly, b"/l/01", w))
            .unwrap();
    }
    let erofs = Err(p::code(p::READ_ONLY));
    assert_eq!(rig.call(ROOT, |w| p::fchmod(f, 0o644, w)).map(drop), erofs);
    assert_eq!(rig.call(ROOT, |w| p::fchown(f, 5, 6, w)).map(drop), erofs);
    assert_eq!(
        rig.call(ROOT, |w| p::futimens(
            f,
            p::TimeSpec::Now,
            p::TimeSpec::Now,
            w
        ))
        .map(drop),
        erofs
    );
    // A file beside the prefix is not under it.
    rig.call(ROOT, |w| p::fchmod(g, 0o600, w)).unwrap();
    // The change by a path of a native client is the service's own and is not refused.
    rig.call(ROOT, |w| p::chmod(b"/l/01/f", 0o640, w)).unwrap();
}

fn call_path(rig: &mut Rig, who: u64, method: p::Method, path: &[u8]) -> Result<(), Status> {
    rig.call(who, |w| p::path_call(method, path, w)).map(drop)
}

#[test]
fn read_write_takes_a_path_out_of_the_table_and_the_table_fills_again() {
    let mut rig = tree();
    rig.put(ROOT, b"/l/01/f", 0o644, b"x");
    let f = rig.open(ROOT, b"/l/01/f", p::READ, 0).unwrap();
    let erofs = Err(p::code(p::READ_ONLY));
    // Forgetting a path that is not there is no error, and a POSIX session cannot send it.
    assert_eq!(
        call_path(&mut rig, ROOT, p::Method::ReadWrite, b"/l/01"),
        Ok(())
    );
    assert_eq!(
        call_path(&mut rig, OWNER, p::Method::ReadWrite, b"/l/01"),
        Err(p::code(p::PERMISSION))
    );
    call_path(&mut rig, ROOT, p::Method::ReadOnly, b"/l/01").unwrap();
    assert_eq!(rig.call(ROOT, |w| p::fchmod(f, 0o600, w)).map(drop), erofs);
    // Forgotten: the description changes its file again; forgotten twice is no error.
    for _ in 0..2 {
        call_path(&mut rig, ROOT, p::Method::ReadWrite, b"/l/01").unwrap();
    }
    rig.call(ROOT, |w| p::fchmod(f, 0o600, w)).unwrap();
    // The table holds its 16 paths, is full for a 17th, and a forget makes room again; the paths
    // that stay keep their mark.
    let names: Vec<Vec<u8>> = (0..crate::server::READ_ONLY_MAX)
        .map(|i| format!("/l/p{i}").into_bytes())
        .collect();
    for n in &names {
        call_path(&mut rig, ROOT, p::Method::ReadOnly, n).unwrap();
    }
    assert_eq!(
        call_path(&mut rig, ROOT, p::Method::ReadOnly, b"/l/01"),
        Err(p::code(p::TABLE_FULL))
    );
    call_path(&mut rig, ROOT, p::Method::ReadWrite, &names[3]).unwrap();
    call_path(&mut rig, ROOT, p::Method::ReadOnly, b"/l/01").unwrap();
    assert_eq!(rig.call(ROOT, |w| p::fchmod(f, 0o644, w)).map(drop), erofs);
    // The layer's number is used again: the path leaves and joins, and the other 15 stay.
    call_path(&mut rig, ROOT, p::Method::ReadWrite, b"/l/01").unwrap();
    rig.call(ROOT, |w| p::fchmod(f, 0o644, w)).unwrap();
    for n in names.iter().filter(|n| **n != names[3]) {
        call_path(&mut rig, ROOT, p::Method::ReadOnly, n).unwrap();
    }
    assert_eq!(
        call_path(&mut rig, ROOT, p::Method::ReadOnly, b"/l/01"),
        Ok(())
    );
}

#[test]
fn programs_leave_the_last_files_to_a_native_client() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/m", 0o777).unwrap();
    for i in 0..crate::FILES {
        rig.put(ROOT, format!("/m/f{i}").as_bytes(), 0o666, b"x");
    }
    let keep = crate::server::NATIVE_FILES;
    // Two sessions of programs of the superuser, whom no share of a user holds, open the files
    // that are open at once (two sessions: one holds `HELD_MAX`).
    rig.bind(201, user(0, 0, &[]));
    rig.bind(202, user(0, 0, &[]));
    for i in 0..crate::FILES - keep {
        let who = if i < crate::server::HELD_MAX {
            201
        } else {
            202
        };
        rig.open(who, format!("/m/f{i}").as_bytes(), p::READ, 0)
            .unwrap();
    }
    // Another program is refused the next one, the native client is not, and a name that is open
    // already needs no place.
    let next = format!("/m/f{}", crate::FILES - keep);
    assert_eq!(
        rig.open(OTHER, next.as_bytes(), p::READ, 0),
        Err(p::code(p::TABLE_FULL))
    );
    assert!(rig.open(OTHER, b"/m/f0", p::READ, 0).is_ok());
    for i in 0..keep {
        let name = format!("/m/f{}", crate::FILES - keep + i);
        rig.open(ROOT, name.as_bytes(), p::READ, 0).unwrap();
    }
}

#[test]
fn an_open_a_native_client_makes_for_a_program_takes_from_the_places_of_programs() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/m", 0o777).unwrap();
    for i in 0..crate::FILES {
        rig.put(ROOT, format!("/m/f{i}").as_bytes(), 0o666, b"x");
    }
    let keep = crate::server::NATIVE_FILES;
    rig.bind(201, user(0, 0, &[]));
    rig.bind(202, user(0, 0, &[]));
    for i in 0..crate::FILES - keep {
        let who = if i < crate::server::HELD_MAX {
            201
        } else {
            202
        };
        rig.open(who, format!("/m/f{i}").as_bytes(), p::READ, 0)
            .unwrap();
    }
    let next = format!("/m/f{}", crate::FILES - keep);
    // The layered file service opening for a program is refused as the program is.
    assert_eq!(
        rig.open(ROOT, next.as_bytes(), p::READ | p::FOR_PROGRAM, 0),
        Err(p::code(p::TABLE_FULL))
    );
    // Its own open (a copy up, a freeze) still goes through.
    assert!(rig.open(ROOT, next.as_bytes(), p::READ, 0).is_ok());
}
