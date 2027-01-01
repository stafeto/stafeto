// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The empty place (EMPTY, OPEN_INTO, DROP_EMPTY): a client of the service opens a file into a
//! description the session of a program made and holds.

use crate::admit;
use crate::server::HELD_MAX;
use crate::tests_perm::{OTHER, OWNER, ROOT, Rig, user};
use crate::vouching::{before_job, looked_at};
use proto_data as p;
use proto_wire::Status;
use std::format;
use std::vec::Vec;

/// The process of the session `OWNER`.
const PID: u32 = 1100;

fn code(code: u32) -> Status {
    Status::Unknown(code)
}

fn empty(rig: &mut Rig, who: u64) -> Result<u32, Status> {
    rig.call(who, |w| p::header_only(p::Method::Empty, w))
        .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
}

fn fill(rig: &mut Rig, handle: u32, pid: u32, flags: u32, path: &[u8]) -> Result<(), Status> {
    let request = p::OpenInto {
        handle,
        pid,
        flags,
        mode: 0o644,
        path,
        name: b"",
    };
    rig.call(ROOT, |w| p::open_into(&request, w)).map(drop)
}

fn close(rig: &mut Rig, who: u64, handle: u32) -> Result<(), Status> {
    rig.call(who, |w| p::handle_call(p::Method::Close, handle, w))
        .map(drop)
}

#[test]
fn a_place_is_filled_by_a_client_of_the_service_and_keeps_its_handle() {
    let mut rig = Rig::new();
    rig.put(ROOT, b"/f", 0o600, b"old bytes");
    let h = empty(&mut rig, OWNER).unwrap();
    // The caller decides the rights: a file the owner of the place could not open itself.
    fill(&mut rig, h, PID, p::READ | p::WRITE, b"/f").unwrap();
    assert_eq!(rig.read(OWNER, h, 3).unwrap(), b"old");
    assert_eq!(rig.write(OWNER, h, b"NEW").unwrap(), 3);
    assert_eq!(
        fill(&mut rig, h, PID, p::READ, b"/f"),
        Err(code(p::BAD_HANDLE))
    );
    close(&mut rig, OWNER, h).unwrap();
    assert_eq!(rig.server.open_count(), 0);
    assert_eq!(rig.server.node_count(), 0);
}

#[test]
fn an_empty_place_takes_close_alone() {
    let mut rig = Rig::new();
    let h = empty(&mut rig, OWNER).unwrap();
    for method in [p::Method::Fstat, p::Method::Fsync, p::Method::Where] {
        assert_eq!(
            rig.call(OWNER, |w| p::handle_call(method, h, w)),
            Err(code(p::BAD_HANDLE)),
            "an empty place names nothing: {method:?}"
        );
    }
    assert_eq!(rig.read(OWNER, h, 1), Err(code(p::BAD_HANDLE)));
    assert_eq!(rig.clone_session(OWNER, 99, &[h]), Err(code(p::BAD_HANDLE)));
    // It holds no directory of the volume: a directory is removed and made beside it.
    rig.mkdir(ROOT, b"/d", 0o755).unwrap();
    rig.ok(ROOT, |w| p::path_call(p::Method::Rmdir, b"/d", w));
    close(&mut rig, OWNER, h).unwrap();
    assert_eq!(rig.server.open_count(), 0);
}

#[test]
fn only_a_client_of_the_service_fills_the_place_of_the_process_it_names() {
    let mut rig = Rig::new();
    rig.put(ROOT, b"/f", 0o666, b"whole");
    let h = empty(&mut rig, OWNER).unwrap();
    let request = p::OpenInto {
        handle: h,
        pid: PID,
        flags: p::WRITE | p::TRUNCATE,
        mode: 0,
        path: b"/f",
        name: b"",
    };
    assert_eq!(
        rig.call(OWNER, |w| p::open_into(&request, w)),
        Err(code(p::PERMISSION))
    );
    assert_eq!(
        fill(&mut rig, h, PID + 1, p::WRITE | p::TRUNCATE, b"/f"),
        Err(code(p::BAD_HANDLE)),
        "the place of another process"
    );
    // A place that is closed is refused before the file is cut.
    close(&mut rig, OWNER, h).unwrap();
    assert_eq!(
        fill(&mut rig, h, PID, p::WRITE | p::TRUNCATE, b"/f"),
        Err(code(p::BAD_HANDLE))
    );
    assert_eq!(rig.stat(ROOT, b"/f").unwrap().size, 5);
    // A session that lost its identity fills nothing.
    let h = empty(&mut rig, OWNER).unwrap();
    rig.server.unbind(OWNER);
    assert_eq!(
        fill(&mut rig, h, PID, p::WRITE | p::TRUNCATE, b"/f"),
        Err(code(p::PLACE_LAPSED))
    );
    assert_eq!(rig.stat(ROOT, b"/f").unwrap().size, 5);
    assert_eq!(rig.server.place_owner(h), Some(OWNER));
}

/// The layer service is a client with no identity of its own: the binding that counts before its
/// OPEN_INTO is the one of the program that holds the place. A look that the process service does not
/// answer ends that binding, and the place waits for BIND.
#[test]
fn an_open_into_looks_at_the_session_of_the_place_first() {
    let mut rig = Rig::new();
    rig.put(ROOT, b"/f", 0o666, b"x");
    let h = empty(&mut rig, OWNER).unwrap();
    let mut w = proto_wire::Writer::new();
    let into = p::OpenInto {
        handle: h,
        pid: PID,
        flags: p::READ,
        mode: 0,
        path: b"/f",
        name: b"",
    };
    p::open_into(&into, &mut w).unwrap();
    let looked = looked_at(&rig.server, ROOT, w.as_bytes());
    assert_eq!(
        looked,
        [Some(ROOT), Some(OWNER)],
        "the session of the place"
    );
    // The generation of the program's record moved (a `setuid`), and Vouch has no answer.
    for owner in looked.into_iter().flatten() {
        before_job(&mut rig.server, owner, |_| 2, || None);
    }
    assert_eq!(
        fill(&mut rig, h, PID, p::READ, b"/f"),
        Err(code(p::PLACE_LAPSED))
    );
    rig.server.bind(OWNER, user(1000, 100, &[])).unwrap();
    fill(&mut rig, h, PID, p::READ, b"/f").unwrap();
    assert_eq!(rig.read(OWNER, h, 1).unwrap(), b"x");
}

/// A new file of the layer is made under a name of its own and opens into the place: the same job
/// gives it its name, so a refused open leaves no name.
#[test]
fn an_open_into_gives_the_file_its_name_in_the_same_job() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/work", 0o700).unwrap();
    rig.put(ROOT, b"/work/c1", 0o600, b"");
    let name = |rig: &mut Rig, handle: u32, pid: u32| {
        let request = p::OpenInto {
            handle,
            pid,
            flags: p::READ | p::WRITE,
            mode: 0,
            path: b"/work/c1",
            name: b"/f",
        };
        rig.call(ROOT, |w| p::open_into(&request, w)).map(drop)
    };
    let h = empty(&mut rig, OWNER).unwrap();
    assert_eq!(name(&mut rig, h, PID + 1), Err(code(p::BAD_HANDLE)));
    assert_eq!(
        rig.stat(ROOT, b"/f").err(),
        Some(code(p::NO_ENTRY)),
        "no name"
    );
    name(&mut rig, h, PID).unwrap();
    let old = rig.stat(ROOT, b"/work/c1").err();
    assert_eq!(old, Some(code(p::NO_ENTRY)), "the file took its name");
    assert_eq!(rig.write(OWNER, h, b"new").unwrap(), 3);
    assert_eq!(rig.stat(ROOT, b"/f").unwrap().size, 3);
}

#[test]
fn drop_empty_closes_the_empty_places_alone_and_unbinds() {
    let mut rig = Rig::new();
    rig.put(ROOT, b"/f", 0o666, b"x");
    let filled = empty(&mut rig, OWNER).unwrap();
    fill(&mut rig, filled, PID, p::READ, b"/f").unwrap();
    let a = empty(&mut rig, OWNER).unwrap();
    empty(&mut rig, OWNER).unwrap();
    let r = rig.ok(OWNER, |w| p::header_only(p::Method::DropEmpty, w));
    assert_eq!(u32::from_le_bytes(r[..4].try_into().unwrap()), 2);
    assert_eq!(rig.server.open_count(), 1);
    assert_eq!(close(&mut rig, OWNER, a), Err(code(p::BAD_HANDLE)));
    assert_eq!(empty(&mut rig, OWNER), Err(code(p::NOT_BOUND)));
    assert_eq!(rig.read(OWNER, filled, 1).unwrap(), b"x");
}

#[test]
fn the_limits_of_a_place_are_asked_at_empty_and_cost_the_file_nothing() {
    let mut rig = Rig::new();
    rig.put(ROOT, b"/f", 0o666, b"whole");
    let mut places = Vec::new();
    while places.len() < HELD_MAX {
        places.push(empty(&mut rig, OWNER).unwrap());
    }
    assert_eq!(empty(&mut rig, OWNER), Err(code(p::TOO_MANY_OPEN)));
    // A full session still has its places filled.
    fill(&mut rig, places[0], PID, p::READ, b"/f").unwrap();
}

#[test]
fn an_open_for_reading_cuts_with_the_write_right_alone() {
    let mut rig = Rig::new();
    rig.put(ROOT, b"/mine", 0o600, b"whole");
    rig.chown(ROOT, b"/mine", 1000, 100).unwrap();
    rig.put(ROOT, b"/theirs", 0o644, b"whole");
    assert_eq!(
        rig.open(OWNER, b"/theirs", p::READ | p::TRUNCATE, 0),
        Err(code(p::ACCESS))
    );
    assert_eq!(rig.stat(ROOT, b"/theirs").unwrap().size, 5);
    let h = rig.open(OWNER, b"/mine", p::READ | p::TRUNCATE, 0).unwrap();
    assert_eq!(rig.stat(ROOT, b"/mine").unwrap().size, 0);
    assert_eq!(rig.write(OWNER, h, b"x"), Err(code(p::BAD_HANDLE)));
}

#[test]
fn the_share_of_files_is_asked_when_a_place_is_filled() {
    let mut rig = Rig::new();
    let mut name = 0;
    let mut open = |rig: &mut Rig, who: u64| {
        name += 1;
        let path = format!("/n{name}").into_bytes();
        let h = rig.open(who, &path, p::WRITE | p::CREATE, 0o666);
        h.map(|_| path)
    };
    rig.chmod(ROOT, b"/", 0o777).unwrap();
    // The user of OWNER holds its share of files over two sessions.
    rig.bind(OTHER + 1, user(1000, 100, &[]));
    for i in 0..admit::USER_FILES {
        open(&mut rig, if i < HELD_MAX { OWNER } else { OTHER + 1 }).unwrap();
    }
    rig.put(ROOT, b"/f", 0o666, b"whole");
    rig.bind(OTHER + 2, user(1000, 100, &[]));
    let h = empty(&mut rig, OTHER + 2).unwrap();
    assert_eq!(
        fill(&mut rig, h, PID, p::WRITE | p::TRUNCATE, b"/f"),
        Err(code(p::TABLE_FULL)),
        "the share of files"
    );
    assert_eq!(rig.stat(ROOT, b"/f").unwrap().size, 5, "the file is whole");
    // A file the user holds already costs it nothing.
    fill(&mut rig, h, PID, p::READ, b"/n1").unwrap();
}

/// OPEN_INTO with a name, answered at once: a WALKING is the caller's.
fn fill_named(
    rig: &mut Rig,
    handle: u32,
    flags: u32,
    path: &[u8],
    name: &[u8],
) -> Result<(), Status> {
    let request = p::OpenInto {
        handle,
        pid: PID,
        flags,
        mode: 0o644,
        path,
        name,
    };
    let mut w = proto_wire::Writer::new();
    p::open_into(&request, &mut w).unwrap();
    let reply = rig.server.handle(&mut rig.fs, ROOT, 0, w.as_bytes());
    p::reply(reply.as_bytes()).map(drop)
}

/// The open makes its file in the directory of the name, which changes that directory between the
/// look for the name and the rename.
#[test]
fn a_named_open_into_makes_its_file_in_the_directory_of_the_name() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/d", 0o755).unwrap();
    let h = empty(&mut rig, OWNER).unwrap();
    let flags = p::READ | p::WRITE | p::CREATE;
    assert_eq!(
        fill_named(&mut rig, h, flags, b"/d/work", b"/d/a-longer-name"),
        Ok(())
    );
    assert_eq!(rig.write(OWNER, h, b"new"), Ok(3));
    close(&mut rig, OWNER, h).unwrap();
    assert_eq!(rig.stat(ROOT, b"/d/a-longer-name").unwrap().size, 3);
    assert_eq!(rig.stat(ROOT, b"/d/work").err(), Some(code(p::NO_ENTRY)));
    // The count of the directory is the one name: it can be emptied and removed.
    rig.call(ROOT, |w| {
        p::path_call(p::Method::Unlink, b"/d/a-longer-name", w)
    })
    .unwrap();
    rig.call(ROOT, |w| p::path_call(p::Method::Rmdir, b"/d", w))
        .unwrap();
}

/// A path equal to the name: the open makes the name, and the rename to itself does nothing.
#[test]
fn a_named_open_into_of_the_name_itself_makes_it_once() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/d", 0o755).unwrap();
    let h = empty(&mut rig, OWNER).unwrap();
    let flags = p::READ | p::WRITE | p::CREATE;
    assert_eq!(fill_named(&mut rig, h, flags, b"/d/f", b"/d/f"), Ok(()));
    assert_eq!(rig.write(OWNER, h, b"new"), Ok(3));
    close(&mut rig, OWNER, h).unwrap();
    assert_eq!(rig.stat(ROOT, b"/d/f").unwrap().size, 3);
    // With the name there, the job says so and the place stays empty.
    let h = empty(&mut rig, OWNER).unwrap();
    assert_eq!(
        fill_named(&mut rig, h, flags, b"/d/f", b"/d/f"),
        Err(code(p::EXISTS))
    );
    rig.call(ROOT, |w| p::path_call(p::Method::Unlink, b"/d/f", w))
        .unwrap();
    rig.call(ROOT, |w| p::path_call(p::Method::Rmdir, b"/d", w))
        .unwrap();
}

#[test]
fn a_place_takes_no_name_that_exists() {
    let mut rig = Rig::new();
    rig.put(ROOT, b"/new", 0o600, b"new bytes");
    rig.put(ROOT, b"/f", 0o600, b"old bytes");
    let h = empty(&mut rig, OWNER).unwrap();
    assert_eq!(
        fill_named(&mut rig, h, p::READ, b"/new", b"/f"),
        Err(code(p::EXISTS)),
        "the name is taken"
    );
    // The place is empty still, and both files are where they were.
    fill(&mut rig, h, PID, p::READ, b"/f").unwrap();
    assert_eq!(rig.read(OWNER, h, 3).unwrap(), b"old");
    close(&mut rig, OWNER, h).unwrap();
    let h = rig.open(ROOT, b"/new", p::READ, 0).unwrap();
    assert_eq!(rig.read(ROOT, h, 3).unwrap(), b"new");
}

#[test]
fn a_steady_stream_of_named_opens_into_places_does_not_keep_the_walk_from_ending() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/a", 0o777).unwrap();
    rig.mkdir(ROOT, b"/w", 0o777).unwrap();
    // Files enough for the walk to last through many requests.
    for k in 0..90 {
        let h = rig
            .open(
                ROOT,
                format!("/a/keep{k}").as_bytes(),
                p::WRITE | p::CREATE,
                0o600,
            )
            .unwrap();
        for _ in 0..5 {
            rig.write(ROOT, h, &crate::tests_window::pattern(k, 900))
                .unwrap();
        }
        close(&mut rig, ROOT, h).unwrap();
    }
    assert!(rig.server.begin_live_walk(&mut rig.fs));
    let (mut named, mut blocked, mut steps) = (0, 0, 0);
    let mut n = 0;
    while rig.fs.walk_is_live() {
        rig.server.live_step(&mut rig.fs, 4);
        steps += 1;
        assert!(steps < 5_000, "the walk never ends");
        for _ in 0..2 {
            let h = empty(&mut rig, OWNER).unwrap();
            let (path, name) = (format!("/w/n{n}"), format!("/a/new{n}"));
            n += 1;
            let flags = p::READ | p::WRITE | p::CREATE;
            match fill_named(&mut rig, h, flags, path.as_bytes(), name.as_bytes()) {
                Ok(()) => named += 1,
                Err(s) if s == code(p::WALKING) => blocked += 1,
                Err(e) => panic!("{e:?}"),
            }
            close(&mut rig, OWNER, h).unwrap();
            // The volume keeps its room: the file of this round goes.
            let mut w = proto_wire::Writer::new();
            p::path_call(p::Method::Unlink, name.as_bytes(), &mut w).unwrap();
            let _ = rig.server.handle(&mut rig.fs, ROOT, 0, w.as_bytes());
        }
    }
    assert!(
        named >= 2 && blocked >= 1,
        "{named} named, {blocked} waited"
    );
}
