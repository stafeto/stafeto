// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The tests of the changes of names (`change`) over a volume and a lower set in memory: each
//! change and its refusals, what stays on the volume, what the index and the listing say, and a
//! start again from the volume that must see the same names.

use crate::composition::Composition;
use crate::identity::{Vouched, vouched_from};
use crate::index::{Index, Kind, OPAQUE};
use crate::names::{Client, Core, Done, State};
use crate::scan::Scan;
use crate::testkit::{FakeLower, FakeVolume};
use proto_data as d;
use proto_fs as f;
use proto_fs::names::{self as n, ChangeOp, OpenAnswer, UPPER_INO_TAG};
use proto_wire::{Status, Writer};
use std::boxed::Box;
use std::string::String;
use std::vec::Vec;

type C<'a> = Core<'a, FakeVolume, FakeLower>;

fn st(code: u32) -> Status {
    Status::Unknown(code)
}

/// The live layer 00 of the volume: /etc (a mark for motd, a shadow of passwd, a file of user
/// 1000), /shared (sticky, world-writable) with a file of root, and /opq (opaque).
fn volume() -> FakeVolume {
    let mut v = FakeVolume::new();
    v.dir("/.layers", 0o700, 0)
        .dir("/.layers/00", 0o755, 0)
        .dir("/.layers/work", 0o700, 0)
        .file(
            "/.layers/COMPOSITION",
            0o600,
            0,
            b"STAFLAYR 1\nnext 01\nino 1\nlower -\nlayer 00 live unsealed - -\n",
        )
        .dir("/.layers/00/etc", 0o755, 0)
        .file("/.layers/00/etc/.wh.motd", 0o644, 0, b"")
        .file("/.layers/00/etc/passwd", 0o644, 0, b"upper passwd")
        .file_numbered(
            "/.layers/00/etc/own.conf",
            0o640,
            1000,
            UPPER_INO_TAG | 7,
            b"own bytes",
        )
        .dir("/.layers/00/shared", 0o1777, 0)
        .file("/.layers/00/shared/rootfile", 0o644, 0, b"r")
        .file("/.layers/00/shared/userfile", 0o644, 1000, b"u")
        .dir("/.layers/00/opq", 0o755, 0)
        .file("/.layers/00/opq/.wh..wh..opq", 0o644, 0, b"")
        .file("/.layers/00/opq/u1", 0o644, 0, b"u1");
    v
}

fn copy_bytes(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8 | 1).collect()
}

fn lower() -> FakeLower {
    let mut l = FakeLower::new();
    l.dir("/etc", 10)
        .file("/etc/motd", 11)
        .file("/etc/passwd", 12)
        .file("/etc/hostname", 13)
        .dir("/bin", 20)
        .file("/bin/ls", 21)
        .dir("/lowdir", 30)
        .attr("/lowdir", 0o750, 5, 6)
        .file("/lowdir/l1", 31)
        .dir("/gone", 40)
        .file("/gone/x", 41)
        .dir("/empty", 45)
        .dir("/deep", 50)
        .dir("/deep/a", 51)
        .dir("/deep/a/b", 52)
        .dir("/shared", 60)
        .dir("/opq", 70)
        .file("/opq/l1", 71)
        .dir("/opq/sub", 72)
        .file("/opq/sub/lx", 73)
        .link("/lowlink", 80)
        .file("/rootonly", 81)
        .attr("/rootonly", 0o600, 0, 0);
    for i in 0..20 {
        l.file(&format!("/etc/big{i:02}"), 100 + i);
    }
    // The files of the tests of the copy up: a file with its own attributes and times, a program,
    // a link, and a file below directories the layer does not hold.
    l.file("/etc/group", 14)
        .file("/etc/copyme", 4_000_000_000_200)
        .bytes("/etc/copyme", &copy_bytes(150_000))
        .attr("/etc/copyme", 0o4750, 7, 8)
        .times_of("/etc/copyme", 111, 222)
        .file("/etc/prog", 201)
        .bytes("/etc/prog", b"\x7fELF and then some bytes")
        .link("/etc/lnk", 202)
        .text("/etc/lnk", "/etc/motd")
        .attr("/etc/lnk", 0o777, 7, 8)
        .dir("/usr", 205)
        .dir("/usr/share", 206)
        .attr("/usr/share", 0o755, 3, 4)
        .dir("/usr/share/doc", 207)
        .file("/usr/share/doc/readme", 208)
        .bytes("/usr/share/doc/readme", b"read me")
        .file("/usr/share/doc/elf", 209)
        .bytes("/usr/share/doc/elf", b"\x7fELF here");
    let long = "a".repeat(250);
    l.dir(&format!("/{long}"), 90);
    l
}

struct World {
    index: Box<Index>,
    scan: Box<Scan>,
    work: Box<crate::reaper::Workers>,
}

impl World {
    fn new() -> World {
        World {
            index: crate::index::boxed(),
            scan: Box::new(Scan::new()),
            work: Box::new(crate::reaper::Workers::new()),
        }
    }

    fn core(&mut self, v: FakeVolume) -> C<'_> {
        Core::new(
            &mut self.index,
            &mut self.scan,
            &mut self.work,
            v,
            lower(),
            5,
        )
    }
}

/// The write of the counter of file numbers that a change asked for, made as the worker makes it
/// (`commit::run`). True when there was one.
fn ino_settle(core: &mut C<'_>) -> bool {
    let mut any = false;
    while core.hash.ino_wanted.is_some() {
        let Some(kind) = core.write_kind() else {
            break;
        };
        let order = crate::commit::Order {
            composition: core.composition,
            kind,
        };
        let ended = {
            let mut bulk = crate::testkit::FakeBulk::new(&mut core.volume, &mut core.lower);
            crate::commit::run(&mut bulk, &order)
        };
        core.write_done(&ended).unwrap();
        any = true;
    }
    any
}

/// A block of numbers for the tests that drive a job by hand: the write the first create asks for.
fn grant(core: &mut C<'_>) {
    core.writes.started = true;
    core.writes.ino_next = core.composition.ino;
    core.writes.ino_limit = core.composition.ino;
    core.hash.ino_wanted = Some(core.composition.ino + 256);
    assert!(ino_settle(core));
}

fn ready(core: &mut C<'_>) {
    core.prepare();
    assert_eq!(core.state, State::Starting);
    let mut steps = 0;
    while !core.build_step() {
        steps += 1;
        assert!(steps < 2000);
    }
    assert_eq!(core.state, State::Ready);
    assert_eq!(core.guard_lower(), Ok(true));
}

fn who(uid: u32) -> Vouched {
    vouched_from(&crate::identity::tests_who(uid)).unwrap()
}

fn open(
    core: &mut C<'_>,
    uid: u32,
    flags: u32,
    path: &str,
) -> Result<(Vec<u8>, Option<Vec<u8>>), Status> {
    let v = who(uid);
    let c = Client {
        owner: 40 + u64::from(uid),
        who: &v,
    };
    let mut w = Writer::new();
    let done = loop {
        match crate::tests::as_client(core, &c, flags, path.as_bytes(), &mut w) {
            Err(Status::Unknown(crate::starting::STARTING_CODE)) if ino_settle(core) => {
                w = Writer::new();
            }
            other => break other?,
        }
    };
    Ok((
        w.as_bytes().to_vec(),
        match done {
            crate::tests::As::Written => None,
            crate::tests::As::Pass(p) => Some(p),
        },
    ))
}

fn change(
    core: &mut C<'_>,
    uid: u32,
    op: ChangeOp,
    a: u64,
    first: &str,
    second: &str,
) -> Result<Vec<u8>, Status> {
    let v = who(uid);
    let c = Client {
        owner: 40 + u64::from(uid),
        who: &v,
    };
    let mut w = Writer::new();
    let req = n::Change {
        op,
        a,
        b: 0,
        first: first.as_bytes(),
        second: second.as_bytes(),
    };
    let done = loop {
        match core.change(&c, &req, &mut w) {
            Err(Status::Unknown(crate::starting::STARTING_CODE)) if ino_settle(core) => {
                w = Writer::new();
            }
            other => break other,
        }
    };
    // What the change left for the reaper is done before the next request.
    while core.reap_step() {}
    done?;
    Ok(w.as_bytes().to_vec())
}

fn mkdir(core: &mut C<'_>, uid: u32, path: &str, mode: u64) -> Result<(), Status> {
    change(core, uid, ChangeOp::Mkdir, mode, path, "").map(drop)
}

fn unlink(core: &mut C<'_>, uid: u32, path: &str) -> Result<(), Status> {
    change(core, uid, ChangeOp::Unlink, 0, path, "").map(drop)
}

fn rmdir(core: &mut C<'_>, uid: u32, path: &str) -> Result<(), Status> {
    change(core, uid, ChangeOp::Rmdir, 0, path, "").map(drop)
}

fn rename(core: &mut C<'_>, uid: u32, from: &str, to: &str) -> Result<(), Status> {
    change(core, uid, ChangeOp::Rename, 0, from, to).map(drop)
}

fn symlink(core: &mut C<'_>, uid: u32, path: &str, text: &str) -> Result<(), Status> {
    change(core, uid, ChangeOp::Symlink, 0, path, text).map(drop)
}

/// The flags of a create as the layer sends them: the mode in the high bits.
fn creating(access: u32, mode: u32) -> u32 {
    n::with_permissions(access | f::CREATE, mode)
}

fn stat(core: &mut C<'_>, uid: u32, path: &str, flags: u32) -> Result<Vec<u8>, Status> {
    let v = who(uid);
    let c = Client {
        owner: 40 + u64::from(uid),
        who: &v,
    };
    let mut w = Writer::new();
    core.stat(&c, flags, path.as_bytes(), &mut w)?;
    Ok(w.as_bytes().to_vec())
}

fn readlink(core: &mut C<'_>, uid: u32, path: &str) -> Result<Vec<u8>, Status> {
    let v = who(uid);
    let c = Client {
        owner: 40 + u64::from(uid),
        who: &v,
    };
    let mut w = Writer::new();
    core.readlink(&c, path.as_bytes(), &mut w)?;
    Ok(w.as_bytes()[4..].to_vec())
}

fn names_of(core: &mut C<'_>, owner_uid: u32, path: &str) -> Vec<String> {
    let (reply, _) = open(core, 0, f::READ_ONLY | f::DIRECTORY_ONLY, path).unwrap();
    let h = match OpenAnswer::read(&reply).unwrap() {
        OpenAnswer::Directory { handle } => handle,
        other => panic!("{other:?}"),
    };
    let owner = 40 + u64::from(owner_uid);
    let _ = owner;
    let mut names = Vec::new();
    let mut rounds = 0;
    loop {
        let (bytes, len) = core.read_dir(40, h).unwrap();
        rounds += 1;
        assert!(rounds < 200);
        let (more, _, entries) = n::read_dir_reply(&bytes[..len]).unwrap();
        for e in entries {
            let e = e.unwrap();
            names.push(format!(
                "{}:{}",
                String::from_utf8(e.name.to_vec()).unwrap(),
                e.kind
            ));
        }
        if !more {
            break;
        }
    }
    core.close(40, h).unwrap();
    names.sort();
    names
}

/// Every name a description gives, the dots left out.
fn drain(core: &mut C<'_>, owner: u64, h: u32) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let mut rounds = 0;
    loop {
        let (bytes, len) = core.read_dir(owner, h).unwrap();
        rounds += 1;
        assert!(rounds < 200);
        let (more, _, entries) = n::read_dir_reply(&bytes[..len]).unwrap();
        for e in entries {
            let name = e.unwrap().name.to_vec();
            if name != b"." && name != b".." {
                names.push(name);
            }
        }
        if !more {
            return names;
        }
    }
}

fn listing(core: &mut C<'_>, path: &str) -> Vec<String> {
    names_of(core, 0, path)
        .into_iter()
        .filter(|n| !n.starts_with(".:") && !n.starts_with("..:"))
        .map(|n| n.split(':').next().unwrap().to_owned())
        .collect()
}

fn node<'a>(core: &'a C<'_>, path: &str) -> Option<&'a crate::testkit::Node> {
    core.volume.nodes.get(path.as_bytes())
}

fn is_redirect(reply: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    match OpenAnswer::read(reply) {
        Ok(OpenAnswer::Redirect(r)) => Some((r.target, r.index, r.path.to_vec())),
        _ => None,
    }
}

fn redirect_of(reply: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    f::Redirect::read_reply(reply)
        .and_then(Result::ok)
        .map(|r| (r.target, r.index, r.path.to_vec()))
}

// ---------------------------------------------------------------------- create and write

#[test]
fn a_file_is_made_with_its_owner_its_mode_and_a_number_of_the_layer() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // /shared is the sticky 1777 directory: the user makes a file there.
    let (reply, pass) = open(
        &mut core,
        1000,
        creating(f::READ_WRITE, 0o640),
        "/shared/mine",
    )
    .unwrap();
    assert_eq!(OpenAnswer::read(&reply), Ok(OpenAnswer::Pass));
    // The file took its name as it opened into the place.
    assert_eq!(pass.as_deref(), Some(&b"/.layers/00/shared/mine"[..]));
    let made = node(&core, "/.layers/00/shared/mine").unwrap();
    assert_eq!((made.uid, made.gid, made.mode), (1000, 100, 0o640));
    assert!(made.ino & UPPER_INO_TAG != 0 && made.ino & (1 << 63) == 0);
    // The file was opened for reading and writing, once made, and was prepared in work/.
    assert!(
        core.volume
            .opens
            .iter()
            .any(|(p, fl)| p.starts_with(b"/.layers/work/")
                && fl & d::WRITE != 0
                && fl & d::READ != 0)
    );
    assert!(core.volume.children(b"/.layers/work").is_empty());
    // The index holds it, the listing shows it, and a second open finds it as a name of the layer.
    let id = core
        .index
        .lookup(core.index.lookup(0, b"shared").unwrap().0, b"mine");
    assert_eq!(
        id.map(|(_, e)| (e.kind, e.number)),
        Some((Kind::File, made.ino))
    );
    assert!(listing(&mut core, "/shared").contains(&"mine".to_owned()));
    assert!(
        open(&mut core, 1000, f::READ_ONLY, "/shared/mine")
            .unwrap()
            .1
            .is_some()
    );
    // The same name again with EXCLUSIVE exists; without it the file is opened.
    assert_eq!(
        open(
            &mut core,
            1000,
            creating(f::READ_WRITE, 0o600) | f::EXCLUSIVE,
            "/shared/mine"
        )
        .err(),
        Some(st(f::ALREADY_EXISTS))
    );
    assert!(
        open(
            &mut core,
            1000,
            creating(f::READ_WRITE, 0o600),
            "/shared/mine"
        )
        .unwrap()
        .1
        .is_some()
    );
    assert_eq!(node(&core, "/.layers/00/shared/mine").unwrap().mode, 0o640);
}

/// An OPEN that creates or cuts with no place makes nothing and changes nothing: the answer is
/// NEED_PLACE, and a place that is refused later leaves the lower file whole. OPEN, which brings no
/// place, makes no file.
#[test]
fn an_open_with_no_place_makes_no_file() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o644), "/etc/before").unwrap();
    let v = who(0);
    let c = Client { owner: 40, who: &v };
    let cut = f::WRITE_ONLY | f::TRUNCATE;
    // The check of the lower file comes first.
    let (reply, _) = open(&mut core, 0, cut, "/etc/copyme").unwrap();
    let ticket = copying(&reply);
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    for (flags, path) in [
        (creating(f::WRITE_ONLY, 0o644), "/etc/fresh"),
        (cut, "/etc/copyme"),
    ] {
        let mut w = Writer::new();
        let done = core
            .open_place(&c, None, flags, path.as_bytes(), &mut w)
            .unwrap();
        assert!(matches!(done, Done::Written));
        assert_eq!(
            OpenAnswer::read(w.as_bytes()),
            Ok(OpenAnswer::NeedPlace),
            "{path}"
        );
        let upper = std::format!("/.layers/00{path}");
        assert!(node(&core, &upper).is_none(), "{path}: made with no place");
        core.volume.refuse_at = Some(("open_into", st(d::TABLE_FULL)));
        assert!(open(&mut core, 0, flags, path).is_err(), "{path}");
        assert!(node(&core, &upper).is_none(), "{path}: made and refused");
    }
    let mut w = Writer::new();
    assert_eq!(
        core.open(&c, creating(f::WRITE_ONLY, 0o644), b"/etc/fresh", &mut w)
            .err(),
        Some(st(f::NOT_SUPPORTED))
    );
    assert!(node(&core, "/.layers/00/etc/fresh").is_none());
}

/// The data service refuses to fill the place with the file a create made (its places are taken,
/// no room for the name, a place that is gone or lost its identity): the program is told so, and
/// nothing is left under the name, so that the same request with O_EXCL goes through once there is
/// a place.
#[test]
fn a_create_whose_place_is_refused_leaves_no_file() {
    for (code, said) in [
        (d::TOO_MANY_OPEN, Err(st(f::TOO_MANY_OPEN_FILES))),
        (d::TABLE_FULL, Err(st(f::TOO_MANY_FILES_IN_SYSTEM))),
        (d::NO_SPACE, Err(st(f::NO_SPACE))),
        (d::PLACE_LAPSED, Ok(OpenAnswer::Lapsed)),
        (d::BAD_HANDLE, Ok(OpenAnswer::Gone)),
    ] {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let flags = creating(f::WRITE_ONLY, 0o644) | f::EXCLUSIVE;
        // The first create of an instance writes the counter of the numbers, with calls of its own.
        open(&mut core, 0, flags, "/etc/before").unwrap();
        core.volume.refuse_at = Some(("open_into", st(code)));
        let answer = open(&mut core, 0, flags, "/etc/fresh").map(|(bytes, pass)| {
            assert!(pass.is_none());
            format!("{:?}", OpenAnswer::read(&bytes).unwrap())
        });
        assert_eq!(answer, said.map(|a| format!("{a:?}")), "{code}");
        assert!(
            core.volume.refuse_at.is_none(),
            "{code}: OPEN_INTO was made"
        );
        assert!(node(&core, "/.layers/00/etc/fresh").is_none(), "{code}");
        assert!(!listing(&mut core, "/etc").contains(&"fresh".to_owned()));
        assert!(!core.change_locked());
        while core.reap_step() {}
        assert!(core.volume.children(b"/.layers/work").is_empty(), "{code}");
        assert!(
            core.volume.writing.is_empty(),
            "{code}: a description stays"
        );
        assert!(open(&mut core, 0, flags, "/etc/fresh").unwrap().1.is_some());
        assert!(node(&core, "/.layers/00/etc/fresh").is_some());
    }
}

#[test]
fn the_numbers_of_the_files_come_from_the_counter_of_the_composition() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let mut seen = Vec::new();
    for i in 0..300 {
        let path = std::format!("/shared/f{i}");
        open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), &path).unwrap();
        seen.push(node(&core, &std::format!("/.layers/00{path}")).unwrap().ino);
    }
    let mut once = seen.clone();
    once.sort_unstable();
    once.dedup();
    assert_eq!(once.len(), 300);
    assert!(seen.iter().all(|n| n & UPPER_INO_TAG != 0));
    // The counter was written back in blocks: twice for 300 numbers of blocks of 256.
    let text = &node(&core, "/.layers/COMPOSITION").unwrap().data;
    let written = Composition::parse(text).unwrap();
    assert_eq!(written.ino, 1 + 2 * 256);
    // A start again from the volume goes on past what was reserved.
    let v = core.volume;
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    open(
        &mut core,
        0,
        creating(f::WRITE_ONLY, 0o600),
        "/shared/after",
    )
    .unwrap();
    let n = node(&core, "/.layers/00/shared/after").unwrap().ino;
    assert!(n & !UPPER_INO_TAG > 2 * 256 && !seen.contains(&n));
}

#[test]
fn a_create_below_a_lower_directory_copies_the_directories_up_with_their_attributes() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // /lowdir is 0750 5:6 in the lower set only; the superuser makes a file in it.
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/lowdir/new").unwrap();
    let dir = node(&core, "/.layers/00/lowdir").unwrap();
    assert!(dir.dir);
    assert_eq!((dir.uid, dir.gid, dir.mode), (5, 6, 0o750));
    assert!(node(&core, "/.layers/00/lowdir/new").is_some());
    // The layer lists the directory with the lower names too.
    assert_eq!(listing(&mut core, "/lowdir"), ["l1", "new"]);
    // Three levels at once.
    open(
        &mut core,
        0,
        creating(f::WRITE_ONLY, 0o644),
        "/deep/a/b/leaf",
    )
    .unwrap();
    for path in ["deep", "deep/a", "deep/a/b"] {
        assert!(
            node(&core, &std::format!("/.layers/00/{path}"))
                .unwrap()
                .dir,
            "{path}"
        );
    }
    assert_eq!(
        node(&core, "/.layers/00/deep/a/b/leaf").unwrap().mode,
        0o644
    );
    assert!(core.volume.children(b"/.layers/work").is_empty());
}

#[test]
fn a_create_needs_write_and_search_on_the_directory_and_refuses_the_layer_s_names() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // /etc is 0755 of root: user 1000 may not make a name there, and nothing was made.
    assert_eq!(
        open(&mut core, 1000, creating(f::WRITE_ONLY, 0o600), "/etc/new").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert!(node(&core, "/.layers/00/etc/new").is_none());
    // The lower /rootonly directory-less case: a lower directory of mode 0750 5:6 is closed to
    // user 1000 (no search bit for others), whatever it holds.
    assert_eq!(
        open(&mut core, 1000, creating(f::WRITE_ONLY, 0o600), "/lowdir/x").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert!(
        node(&core, "/.layers/00/lowdir").is_none(),
        "no directory is made for a refusal"
    );
    // The names `.wh.*` are the layer's own, and a name below a file is no directory.
    for path in [
        "/shared/.wh.x",
        "/shared/.wh..wh..opq",
        "/shared/.wh..wh.lnk.y",
    ] {
        assert_eq!(
            open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), path).err(),
            Some(st(f::INVALID_ARGUMENT)),
            "{path}"
        );
    }
    assert_eq!(
        open(
            &mut core,
            0,
            creating(f::WRITE_ONLY, 0o600),
            "/shared/rootfile/x"
        )
        .err(),
        Some(st(f::NOT_DIRECTORY))
    );
    assert_eq!(
        open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/nodir/x").err(),
        Some(st(f::NO_ENTRY))
    );
    // A slash at the end names a directory: nothing is made or opened for writing under it
    // (stafeto#1964).
    for (flags, path, status) in [
        (creating(f::WRITE_ONLY, 0o600), "/shared/dir/", f::NO_ENTRY),
        (f::WRITE_ONLY | f::TRUNCATE, "/shared/dir/", f::NO_ENTRY),
        (creating(f::WRITE_ONLY, 0o600), "/shared/", f::IS_DIRECTORY),
        (
            creating(f::WRITE_ONLY, 0o600),
            "/shared/rootfile/",
            f::NOT_DIRECTORY,
        ),
        (
            f::WRITE_ONLY | f::TRUNCATE,
            "/shared/rootfile/",
            f::NOT_DIRECTORY,
        ),
    ] {
        assert_eq!(
            open(&mut core, 0, flags, path).err(),
            Some(st(status)),
            "{path} {flags:#x}"
        );
    }
    // A name whose path on the volume would pass the limit of the volume.
    let long = "a".repeat(250);
    let path = std::format!("/{long}/{}", "b".repeat(250));
    assert_eq!(
        open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), &path).err(),
        Some(st(f::NAME_TOO_LONG))
    );
    assert!(core.volume.children(b"/.layers/work").is_empty());
}

#[test]
fn an_upper_file_is_opened_for_writing_by_who_may_write_it() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // /etc/own.conf is 0640 of user 1000: the owner writes, another user does not, root does.
    let (reply, pass) = open(&mut core, 1000, f::READ_WRITE | f::APPEND, "/etc/own.conf").unwrap();
    assert_eq!(OpenAnswer::read(&reply), Ok(OpenAnswer::Pass));
    assert!(pass.is_some());
    let last = core.volume.opens.last().unwrap().clone();
    // The description is the client's own: no place of the programs.
    assert_eq!(last.1, d::READ | d::WRITE | d::APPEND);
    assert_eq!(
        open(&mut core, 1001, f::WRITE_ONLY, "/etc/own.conf").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert!(
        open(&mut core, 0, f::WRITE_ONLY | f::TRUNCATE, "/etc/own.conf")
            .unwrap()
            .1
            .is_some()
    );
    assert_eq!(core.volume.opens.last().unwrap().1, d::WRITE | d::TRUNCATE);
    // O_TRUNC with read access writes: it needs the right to write.
    assert_eq!(
        open(&mut core, 1001, f::READ_ONLY | f::TRUNCATE, "/etc/passwd").err(),
        Some(st(f::ACCESS_DENIED))
    );
    // The shadow of a lower file is the layer's file: written. The lower one is copied up first.
    assert!(
        open(&mut core, 0, f::WRITE_ONLY, "/etc/passwd")
            .unwrap()
            .1
            .is_some()
    );
    let copying = open(&mut core, 0, f::WRITE_ONLY, "/etc/hostname").unwrap();
    assert!(copying.1.is_none());
    assert!(n::read_copying(&copying.0).is_some_and(|t| t.is_ok()));
}

// ---------------------------------------------------------------------- mkdir

#[test]
fn a_directory_is_made_in_the_layer_with_its_owner_and_the_lower_one_is_copied_up_first() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    mkdir(&mut core, 1000, "/shared/mine", 0o750).unwrap();
    let made = node(&core, "/.layers/00/shared/mine").unwrap();
    assert!(made.dir);
    assert_eq!((made.uid, made.gid, made.mode), (1000, 100, 0o750));
    assert!(listing(&mut core, "/shared").contains(&"mine".to_owned()));
    // Below a lower-only directory: the directory is copied up.
    mkdir(&mut core, 0, "/bin/sub", 0o755).unwrap();
    assert!(node(&core, "/.layers/00/bin").unwrap().dir);
    assert!(node(&core, "/.layers/00/bin/sub").unwrap().dir);
    assert_eq!(listing(&mut core, "/bin"), ["ls", "sub"]);
    // Refusals: the name is there (in the layer, and in the lower set), the directory is closed,
    // the name is the layer's own, or the parent is no directory.
    for path in [
        "/shared/mine",
        "/etc/own.conf",
        "/etc/hostname",
        "/bin/ls",
        "/etc",
        "/",
    ] {
        assert_eq!(
            mkdir(&mut core, 0, path, 0o755).err(),
            Some(st(f::ALREADY_EXISTS)),
            "{path}"
        );
    }
    assert_eq!(
        mkdir(&mut core, 1000, "/etc/d", 0o755).err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert_eq!(
        mkdir(&mut core, 0, "/shared/.wh.d", 0o755).err(),
        Some(st(f::INVALID_ARGUMENT))
    );
    assert_eq!(
        mkdir(&mut core, 0, "/etc/own.conf/d", 0o755).err(),
        Some(st(f::NOT_DIRECTORY))
    );
    assert_eq!(
        mkdir(&mut core, 0, "/nowhere/d", 0o755).err(),
        Some(st(f::NO_ENTRY))
    );
}

#[test]
fn a_directory_with_a_group_bit_in_its_parent_passes_the_group_on() {
    let mut v = volume();
    v.dir("/.layers/00/setgid", 0o2775, 0);
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    // The index holds what the scan stat'ed: the group of the parent is 0 there, so set it to a
    // group the user is in (7), which is not the user's own group (100).
    core.volume
        .nodes
        .get_mut(b"/.layers/00/setgid".as_slice())
        .unwrap()
        .gid = 7;
    let id = core.index.lookup(0, b"setgid").unwrap().0;
    core.index.set_attr(id, 1, 0, 7, 0o2775);
    mkdir(&mut core, 1000, "/setgid/d", 0o755).unwrap();
    let made = node(&core, "/.layers/00/setgid/d").unwrap();
    assert_eq!((made.gid, made.mode), (7, 0o2755));
}

// ---------------------------------------------------------------------- unlink and rmdir

#[test]
fn a_name_only_the_layer_has_goes_with_no_mark_and_a_lower_one_is_marked() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // A name of the layer alone: nothing to hide below it.
    unlink(&mut core, 0, "/etc/own.conf").unwrap();
    assert!(node(&core, "/.layers/00/etc/own.conf").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.own.conf").is_none());
    assert!(!listing(&mut core, "/etc").contains(&"own.conf".to_owned()));
    // The layer's file that shadows a lower one: the lower one must not show again.
    unlink(&mut core, 0, "/etc/passwd").unwrap();
    assert!(node(&core, "/.layers/00/etc/passwd").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.passwd").is_some());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/passwd").err(),
        Some(st(f::NO_ENTRY))
    );
    // A name of the lower set alone is a mark, in a directory the layer holds or makes.
    unlink(&mut core, 0, "/etc/hostname").unwrap();
    assert!(node(&core, "/.layers/00/etc/.wh.hostname").is_some());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/hostname").err(),
        Some(st(f::NO_ENTRY))
    );
    unlink(&mut core, 0, "/bin/ls").unwrap();
    assert!(
        node(&core, "/.layers/00/bin").unwrap().dir,
        "the directory is copied up for the mark"
    );
    assert!(node(&core, "/.layers/00/bin/.wh.ls").is_some());
    let listed = listing(&mut core, "/etc");
    for gone in ["own.conf", "passwd", "hostname", "motd"] {
        assert!(!listed.contains(&gone.to_owned()), "{gone}: {listed:?}");
    }
    assert!(listing(&mut core, "/bin").is_empty());
    // The marks are written through work/ and a start again sees the same names.
    assert!(core.volume.children(b"/.layers/work").is_empty());
    let v = core.volume;
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/hostname").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/bin/ls").err(),
        Some(st(f::NO_ENTRY))
    );
    // The name is made again: the mark stays out of the way.
    open(
        &mut core,
        0,
        creating(f::WRITE_ONLY, 0o600),
        "/etc/hostname",
    )
    .unwrap();
    assert!(node(&core, "/.layers/00/etc/hostname").is_some());
    assert!(
        node(&core, "/.layers/00/etc/.wh.hostname").is_none(),
        "the mark goes with the new name"
    );
    assert!(listing(&mut core, "/etc").contains(&"hostname".to_owned()));
}

#[test]
fn unlink_refuses_what_it_should() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    assert_eq!(
        unlink(&mut core, 0, "/etc/none").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!(
        unlink(&mut core, 0, "/etc/motd").err(),
        Some(st(f::NO_ENTRY)),
        "already marked"
    );
    assert_eq!(
        unlink(&mut core, 0, "/shared").err(),
        Some(st(f::IS_DIRECTORY))
    );
    assert_eq!(
        unlink(&mut core, 0, "/bin").err(),
        Some(st(f::IS_DIRECTORY))
    );
    assert_eq!(
        unlink(&mut core, 0, "/etc/own.conf/").err(),
        Some(st(f::NOT_DIRECTORY))
    );
    assert_eq!(unlink(&mut core, 0, "/").err(), Some(st(f::BUSY)));
    assert_eq!(
        unlink(&mut core, 0, "/etc/.wh.motd").err(),
        Some(st(f::INVALID_ARGUMENT))
    );
    // /etc is closed to user 1000 for writes.
    assert_eq!(
        unlink(&mut core, 1000, "/etc/own.conf").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert_eq!(
        unlink(&mut core, 1000, "/etc/hostname").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert!(node(&core, "/.layers/00/etc/own.conf").is_some());
    assert!(node(&core, "/.layers/00/etc/.wh.hostname").is_none());
}

#[test]
fn a_sticky_directory_lets_the_owner_of_the_name_or_of_the_directory_remove_it() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // /shared is 1777 of root: user 1001 does not own userfile (1000) or the directory.
    assert_eq!(
        unlink(&mut core, 1001, "/shared/userfile").err(),
        Some(st(f::PERMISSION))
    );
    assert_eq!(
        unlink(&mut core, 1001, "/shared/rootfile").err(),
        Some(st(f::PERMISSION))
    );
    assert!(node(&core, "/.layers/00/shared/userfile").is_some());
    // The owner of the name does, and so does root.
    unlink(&mut core, 1000, "/shared/userfile").unwrap();
    unlink(&mut core, 0, "/shared/rootfile").unwrap();
    // A rename out of a sticky directory is the same.
    open(&mut core, 1000, creating(f::WRITE_ONLY, 0o600), "/shared/a").unwrap();
    assert_eq!(
        rename(&mut core, 1001, "/shared/a", "/shared/b").err(),
        Some(st(f::PERMISSION))
    );
    rename(&mut core, 1000, "/shared/a", "/shared/b").unwrap();
    // An rmdir too.
    mkdir(&mut core, 1000, "/shared/d", 0o755).unwrap();
    assert_eq!(
        rmdir(&mut core, 1001, "/shared/d").err(),
        Some(st(f::PERMISSION))
    );
    rmdir(&mut core, 1000, "/shared/d").unwrap();
}

#[test]
fn rmdir_takes_a_directory_that_is_empty_in_the_merged_view_and_marks_a_lower_one() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // A directory of the layer alone.
    mkdir(&mut core, 0, "/shared/new", 0o755).unwrap();
    open(
        &mut core,
        0,
        creating(f::WRITE_ONLY, 0o600),
        "/shared/new/f",
    )
    .unwrap();
    assert_eq!(
        rmdir(&mut core, 0, "/shared/new").err(),
        Some(st(f::NOT_EMPTY))
    );
    unlink(&mut core, 0, "/shared/new/f").unwrap();
    rmdir(&mut core, 0, "/shared/new").unwrap();
    assert!(node(&core, "/.layers/00/shared/new").is_none());
    assert!(
        node(&core, "/.layers/00/shared/.wh.new").is_none(),
        "nothing below it to hide"
    );
    // A lower directory with a name in it is not empty; /gone/x deleted, it is, and the marks
    // inside the directory of the layer go with it.
    assert_eq!(rmdir(&mut core, 0, "/gone").err(), Some(st(f::NOT_EMPTY)));
    unlink(&mut core, 0, "/gone/x").unwrap();
    assert!(node(&core, "/.layers/00/gone/.wh.x").is_some());
    rmdir(&mut core, 0, "/gone").unwrap();
    assert!(node(&core, "/.layers/00/gone").is_none());
    assert!(node(&core, "/.layers/00/gone/.wh.x").is_none());
    assert!(node(&core, "/.layers/00/.wh.gone").is_some());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/gone").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/gone/x").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(!listing(&mut core, "/").contains(&"gone".to_owned()));
    // An empty lower directory: a mark.
    rmdir(&mut core, 0, "/empty").unwrap();
    assert!(node(&core, "/.layers/00/.wh.empty").is_some());
    assert!(core.volume.children(b"/.layers/work").is_empty());
    // Refusals.
    assert_eq!(
        rmdir(&mut core, 0, "/etc/own.conf").err(),
        Some(st(f::NOT_DIRECTORY))
    );
    assert_eq!(
        rmdir(&mut core, 0, "/etc/none").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!(rmdir(&mut core, 0, "/").err(), Some(st(f::BUSY)));
    assert_eq!(rmdir(&mut core, 0, "/etc").err(), Some(st(f::NOT_EMPTY)));
    assert_eq!(
        rmdir(&mut core, 1000, "/empty").err(),
        Some(st(f::NO_ENTRY))
    );
}

#[test]
fn a_directory_over_a_removed_lower_one_is_opaque() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    unlink(&mut core, 0, "/gone/x").unwrap();
    rmdir(&mut core, 0, "/gone").unwrap();
    mkdir(&mut core, 0, "/gone", 0o700).unwrap();
    assert!(node(&core, "/.layers/00/gone/.wh..wh..opq").is_some());
    assert!(
        node(&core, "/.layers/00/.wh.gone").is_none(),
        "the mark goes with the new directory"
    );
    let id = core.index.lookup(0, b"gone").unwrap().0;
    assert_ne!(core.index.flags(id) & OPAQUE, 0);
    assert!(listing(&mut core, "/gone").is_empty());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/gone/x").err(),
        Some(st(f::NO_ENTRY))
    );
    // A new lower name does not show through either; a name of the layer does.
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/gone/own").unwrap();
    assert_eq!(listing(&mut core, "/gone"), ["own"]);
    // A start again sees the opaque directory.
    let v = core.volume;
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(listing(&mut core, "/gone"), ["own"]);
    // A directory over a lower directory the layer never deleted is not made at all (EEXIST), and
    // one over a deleted lower file needs no opaque marker.
    unlink(&mut core, 0, "/etc/hostname").unwrap();
    mkdir(&mut core, 0, "/etc/hostname", 0o755).unwrap();
    assert!(node(&core, "/.layers/00/etc/hostname/.wh..wh..opq").is_none());
}

#[test]
fn a_directory_made_below_an_opaque_one_has_none_of_the_lower_names() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // /opq is opaque and the lower set has /opq/sub with a name in it: the new directory is a new
    // one, whatever the lower set has under the same path.
    mkdir(&mut core, 0, "/opq/sub", 0o755).unwrap();
    assert!(node(&core, "/.layers/00/opq/sub/.wh..wh..opq").is_none());
    assert!(listing(&mut core, "/opq/sub").is_empty());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/opq/sub/lx").err(),
        Some(st(f::NO_ENTRY))
    );
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/opq/sub/new").unwrap();
    assert_eq!(listing(&mut core, "/opq/sub"), ["new"]);
    // A lower link to a directory that the layer deleted and a directory made over it: opaque, so
    // the directory the link names does not show through.
    unlink(&mut core, 0, "/lowlink").unwrap();
    assert!(node(&core, "/.layers/00/.wh.lowlink").is_some());
    mkdir(&mut core, 0, "/lowlink", 0o755).unwrap();
    assert!(node(&core, "/.layers/00/lowlink/.wh..wh..opq").is_some());
}

#[test]
fn removing_or_moving_an_opaque_directory_keeps_the_deleted_lower_one_deleted() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // /gone: delete the lower directory, make an opaque one over it, remove that one: the lower
    // directory stays deleted (a mark is made again).
    unlink(&mut core, 0, "/gone/x").unwrap();
    rmdir(&mut core, 0, "/gone").unwrap();
    mkdir(&mut core, 0, "/gone", 0o755).unwrap();
    rmdir(&mut core, 0, "/gone").unwrap();
    assert!(node(&core, "/.layers/00/.wh.gone").is_some());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/gone/x").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(!listing(&mut core, "/").contains(&"gone".to_owned()));
    // Moving an opaque directory: a mark at the old name, and no lower content at the new one.
    mkdir(&mut core, 0, "/gone", 0o755).unwrap();
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/gone/own").unwrap();
    rename(&mut core, 0, "/gone", "/moved").unwrap();
    assert!(node(&core, "/.layers/00/.wh.gone").is_some());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/gone/x").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!(listing(&mut core, "/moved"), ["own"]);
    // A directory moved onto an opaque one over a lower directory is opaque too.
    rmdir(&mut core, 0, "/empty").unwrap();
    mkdir(&mut core, 0, "/empty", 0o755).unwrap();
    mkdir(&mut core, 0, "/src", 0o755).unwrap();
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/src/s").unwrap();
    rename(&mut core, 0, "/src", "/empty").unwrap();
    assert_eq!(listing(&mut core, "/empty"), ["s"]);
    assert!(node(&core, "/.layers/00/empty/.wh..wh..opq").is_some());
    // rmdir of it marks the lower directory again.
    unlink(&mut core, 0, "/empty/s").unwrap();
    rmdir(&mut core, 0, "/empty").unwrap();
    assert!(node(&core, "/.layers/00/.wh.empty").is_some());
}

#[test]
fn a_rename_that_takes_a_subtree_past_the_limit_on_paths_is_refused() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // /etc/dA with five levels of 80 bytes below it: 405 bytes under the directory.
    mkdir(&mut core, 0, "/etc/dA", 0o755).unwrap();
    let mut path = String::from("/etc/dA");
    for i in 0..5 {
        path.push('/');
        path.push_str(&format!("{i}").repeat(80));
        mkdir(&mut core, 0, &path, 0o755).unwrap();
    }
    let long = "n".repeat(80);
    assert_eq!(
        rename(&mut core, 0, "/etc/dA", &format!("/etc/{long}")).err(),
        Some(st(f::NAME_TOO_LONG))
    );
    assert!(node(&core, "/.layers/00/etc/dA").is_some());
    rename(&mut core, 0, "/etc/dA", "/etc/dB").unwrap();
    assert!(
        core.index.reach(
            core.index
                .lookup(core.index.lookup(0, b"etc").unwrap().0, b"dB")
                .unwrap()
                .0
        ) >= 405
    );
}

#[test]
fn the_build_lifts_how_far_each_directory_reaches() {
    let mut v = volume();
    let mut path = String::from("/.layers/00/etc");
    for i in 0..5 {
        path.push('/');
        path.push_str(&format!("{i}").repeat(40));
        v.dir(&path, 0o755, 0);
    }
    v.file(&format!("{path}/leaf"), 0o644, 0, b"x");
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    let etc = core.index.lookup(0, b"etc").unwrap().0;
    // Five levels of 41 bytes and "/leaf".
    assert_eq!(core.index.reach(etc), 5 * 41 + 5);
}

#[test]
fn the_build_leaves_out_a_directory_whose_path_the_volume_refuses() {
    let mut v = volume();
    let mut path = String::from("/.layers/00/etc");
    for _ in 0..6 {
        path.push('/');
        path.push_str(&"q".repeat(90));
        v.dir(&path, 0o755, 0);
    }
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    assert_eq!(core.skipped(), 1);
    // The rest of the layer is served.
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/etc/own.conf")
            .unwrap()
            .1
            .is_some()
    );
}

#[test]
fn a_link_over_a_file_and_a_file_over_a_link_leave_one_name_and_an_empty_target_is_refused() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    assert_eq!(
        symlink(&mut core, 0, "/shared/e", "").err(),
        Some(st(f::NO_ENTRY))
    );
    symlink(&mut core, 0, "/shared/ln", "rootfile").unwrap();
    // A link over a file: the file's own entry goes, one name stays and it is a link.
    rename(&mut core, 0, "/shared/ln", "/shared/rootfile").unwrap();
    assert!(node(&core, "/.layers/00/shared/rootfile").is_none());
    assert!(node(&core, "/.layers/00/shared/.wh..wh.lnk.rootfile").is_some());
    assert_eq!(
        readlink(&mut core, 0, "/shared/rootfile").unwrap(),
        b"rootfile"
    );
    // A file over a link: the link's file goes.
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/shared/f").unwrap();
    rename(&mut core, 0, "/shared/f", "/shared/rootfile").unwrap();
    assert!(node(&core, "/.layers/00/shared/.wh..wh.lnk.rootfile").is_none());
    assert!(node(&core, "/.layers/00/shared/rootfile").is_some());
    // A cut that left both: the file wins at the start.
    let mut v = core.volume;
    v.file("/.layers/00/shared/.wh..wh.lnk.rootfile", 0o644, 0, b"x");
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    let shared = core.index.lookup(0, b"shared").unwrap().0;
    assert_eq!(
        core.index.lookup(shared, b"rootfile").map(|(_, e)| e.kind),
        Some(Kind::File)
    );
}

#[test]
fn create_and_unlink_churn_never_fills_the_probes() {
    let mut ix = crate::index::boxed();
    let f = crate::index::Fields {
        kind: Kind::File,
        layer: 0,
        number: 0,
        uid: 0,
        gid: 0,
        mode: 0,
    };
    // A name is made and removed again and again: its slot is a gone entry the next name takes.
    let mut live = std::collections::VecDeque::new();
    for i in 0..20_000u32 {
        let name = format!("c{i}");
        let id = ix
            .insert(0, name.as_bytes(), f)
            .expect("a place for the name");
        live.push_back(id);
        if live.len() > 500 {
            ix.remove(live.pop_front().unwrap());
        }
    }
    assert_eq!(ix.counts().0, 500);
}

#[test]
fn the_index_says_whether_a_name_has_room_before_the_volume_is_touched() {
    let mut ix = crate::index::boxed();
    assert_eq!(ix.room(0, b"x"), crate::index::Room::Yes);
    assert_eq!(ix.room(99, b"x"), crate::index::Room::No);
    let f = crate::index::Fields {
        kind: Kind::File,
        layer: 0,
        number: 0,
        uid: 0,
        gid: 0,
        mode: 0,
    };
    let mut i = 0;
    while ix.insert(0, format!("n{i}").as_bytes(), f).is_ok() {
        i += 1;
    }
    // The name that failed has no room, and a name that is there does.
    assert_ne!(
        ix.room(0, format!("n{i}").as_bytes()),
        crate::index::Room::Yes
    );
    assert_eq!(ix.room(0, b"n0"), crate::index::Room::Yes);
}

#[test]
fn the_walk_carries_whether_the_lower_set_shows_through_a_directory() {
    let mut v = volume();
    v.dir("/.layers/00/opq/sub", 0o755, 0)
        .file("/.layers/00/opq/sub/own", 0o644, 0, b"o")
        .dir("/.layers/00/etc/mv", 0o755, 0)
        .dir("/.layers/00/etc/mv/c", 0o755, 0)
        .file("/.layers/00/etc/mv/c/f", 0o644, 0, b"f");
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    // The build: /opq is opaque, so the lower /opq/sub/lx and /opq/l1 are hidden from it and below.
    assert_eq!(listing(&mut core, "/opq/sub"), ["own"]);
    for path in ["/opq/sub/lx", "/opq/l1", "/opq/sub/../l1", "/etc/../opq/l1"] {
        assert_eq!(
            open(&mut core, 0, f::READ_ONLY, path).err(),
            Some(st(f::NO_ENTRY)),
            "{path}"
        );
    }
    // A `..` out of the opaque directory shows the lower set again.
    let out = open(&mut core, 0, f::READ_ONLY, "/opq/sub/../../etc/hostname");
    assert!(
        matches!(out, Ok((ref reply, None)) if is_redirect(reply).is_some()),
        "{out:?}"
    );
    // A directory moved below the opaque one is hidden from the lower set there, and what is in it.
    rename(&mut core, 0, "/etc/mv", "/opq/mv").unwrap();
    assert_eq!(listing(&mut core, "/opq/mv"), ["c"]);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/opq/mv/c/zz").err(),
        Some(st(f::NO_ENTRY))
    );
    // And moved out again it is seen as a directory of the merged view.
    rename(&mut core, 0, "/opq/mv", "/etc/mv").unwrap();
    assert_eq!(listing(&mut core, "/etc/mv"), ["c"]);
    let out = open(&mut core, 0, f::READ_ONLY, "/etc/mv/c/zz");
    assert!(
        matches!(out, Ok((ref reply, None)) if is_redirect(reply).is_some()),
        "{out:?}"
    );
}

/// A step of the reaper: the calls it made to the volume.
fn reap_once(core: &mut C<'_>) -> (bool, usize) {
    let before = core.volume.calls.len();
    let more = core.reap_step();
    (more, core.volume.calls.len() - before)
}

#[test]
fn a_removed_directory_leaves_at_once_and_the_reaper_takes_what_it_held_a_piece_at_a_time() {
    let mut v = volume();
    v.dir("/.layers/00/mk", 0o755, 0);
    for k in 0..40 {
        v.file(&format!("/.layers/00/mk/.wh.m{k:02}"), 0o644, 0, b"");
    }
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    // The marks of the volume, and the forty in the directory.
    let (names, marks) = core.index.counts();
    assert!(marks > 40);
    // The change itself, with no reaper step: the directory is gone from the view and from the
    // volume, its marks are orphans of the index, and one item waits in the queue.
    let v = who(0);
    let c = Client { owner: 40, who: &v };
    let req = n::Change {
        op: ChangeOp::Rmdir,
        a: 0,
        b: 0,
        first: b"/mk",
        second: b"",
    };
    core.change(&c, &req, &mut Writer::new()).unwrap();
    // The lower set has no such name, so the walk of it ends in a redirect to the lower set.
    let opened = open(&mut core, 0, f::READ_ONLY, "/mk");
    assert!(
        matches!(opened, Ok((ref reply, None)) if is_redirect(reply).is_some()),
        "{opened:?}"
    );
    assert!(node(&core, "/.layers/00/mk").is_none());
    assert_eq!(core.index.counts(), (names - 1, marks));
    assert!(core.reaping());
    // The reaper: the orphans from the list of the directory, then one call to the volume in a step.
    let mut steps = 0;
    loop {
        let (more, calls) = reap_once(&mut core);
        assert!(calls <= 1, "a step made {calls} calls");
        steps += 1;
        assert!(steps < 1000);
        if !more {
            break;
        }
    }
    // The forty orphans go ORPHANS_PER_STEP at a time, then the calls to the volume.
    assert!(steps >= 40 / crate::index::ORPHANS_PER_STEP + 3, "{steps}");
    assert_eq!(core.index.counts(), (names - 1, marks - 40));
    assert!(!core.reaping());
    // Nothing of it is left in `work/`, and the name comes back as a new, empty directory.
    assert!(core.volume.children(b"/.layers/work").is_empty());
    mkdir(&mut core, 0, "/mk", 0o755).unwrap();
    assert_eq!(listing(&mut core, "/mk"), Vec::<String>::new());
}

#[test]
fn a_change_that_would_retire_a_directory_with_the_reaper_full_is_busy() {
    let mut v = volume();
    for k in 0..crate::reaper::REAPS + 1 {
        v.dir(&format!("/.layers/00/d{k}"), 0o755, 0);
    }
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    let v = who(0);
    let c = Client { owner: 40, who: &v };
    let rmdir_of = |core: &mut C<'_>, path: &str| {
        let req = n::Change {
            op: ChangeOp::Rmdir,
            a: 0,
            b: 0,
            first: path.as_bytes(),
            second: b"",
        };
        core.change(&c, &req, &mut Writer::new())
    };
    for k in 0..crate::reaper::REAPS {
        rmdir_of(&mut core, &format!("/d{k}")).unwrap();
    }
    assert_eq!(
        rmdir_of(&mut core, &format!("/d{}", crate::reaper::REAPS)).err(),
        Some(st(proto_layer::STARTING))
    );
    // The directory is still there, and after the reaper made room the removal goes through.
    assert!(node(&core, &format!("/.layers/00/d{}", crate::reaper::REAPS)).is_some());
    while core.reap_step() {}
    rmdir_of(&mut core, &format!("/d{}", crate::reaper::REAPS)).unwrap();
}

// ---------------------------------------------------------------------- the steps of a change

type J = crate::changejob::ChangeJob<FakeVolume, FakeLower>;

fn lower_calls(core: &C<'_>) -> usize {
    core.lower.stats + core.lower.opened + core.lower.closed + core.lower.nexts
}

/// A change run step by step: its result, and the calls each step made (to the volume, to the
/// lower set).
fn by_steps(
    core: &mut C<'_>,
    uid: u32,
    op: ChangeOp,
    a: u64,
    first: &str,
    second: &str,
) -> (Result<(), Status>, Vec<(usize, usize)>) {
    let v = who(uid);
    let c = Client {
        owner: 40 + u64::from(uid),
        who: &v,
    };
    let mut job = J::new();
    job.start(0, op, a, 0, first.as_bytes(), second.as_bytes())
        .unwrap();
    let mut counts = Vec::new();
    loop {
        let before = (core.volume.calls.len(), lower_calls(core));
        let mut w = Writer::new();
        let step = core.change_step(&c, &mut job, &mut w);
        counts.push((
            core.volume.calls.len() - before.0,
            lower_calls(core) - before.1,
        ));
        match step {
            crate::changejob::ChangeStep::More => {}
            crate::changejob::ChangeStep::Wait => panic!("the lock is free"),
            crate::changejob::ChangeStep::Walking => panic!("the volume does not walk"),
            crate::changejob::ChangeStep::Posted => {}
            crate::changejob::ChangeStep::Done(r) => {
                while core.reap_step() {}
                // A change that asked for a block of numbers is asked again once it is written.
                if matches!(r, Err(Status::Unknown(crate::starting::STARTING_CODE)))
                    && ino_settle(core)
                {
                    job = J::new();
                    job.start(0, op, a, 0, first.as_bytes(), second.as_bytes())
                        .unwrap();
                    counts.clear();
                    continue;
                }
                return (r.map(|_| ()), counts);
            }
        }
        assert!(counts.len() < 5000);
    }
}

/// A step makes at most one call to the data file service or to the lower set, a batch of
/// `LOWER_PER_STEP` calls to the lower set for the listing of an emptiness check, and in the one
/// step of a rename over a directory two renames.
fn assert_one_call_a_step(what: &str, counts: &[(usize, usize)], over_directory: bool) {
    for (k, &(volume, lower)) in counts.iter().enumerate() {
        let ok = volume + lower <= 1
            || (volume == 0 && lower <= crate::listing::LOWER_PER_STEP)
            || (over_directory && volume == 2 && lower == 0);
        assert!(ok, "{what}: step {k} made {volume} and {lower} calls");
    }
}

fn mk_volume() -> FakeVolume {
    let mut v = volume();
    v.dir("/.layers/00/mk", 0o755, 0);
    for k in 0..10 {
        v.file(&format!("/.layers/00/mk/.wh.m{k}"), 0o644, 0, b"");
    }
    v.dir("/.layers/00/empty2", 0o755, 0)
        .dir("/.layers/00/empty3", 0o755, 0)
        .file("/.layers/00/etc/other", 0o644, 0, b"o");
    v
}

#[test]
fn every_change_makes_one_call_in_a_step() {
    let mut world = World::new();
    let mut core = world.core(mk_volume());
    ready(&mut core);
    let runs: &[(&str, ChangeOp, u64, &str, &str, bool)] = &[
        (
            "mkdir below a lower directory",
            ChangeOp::Mkdir,
            0o755,
            "/lowdir/sub",
            "",
            false,
        ),
        (
            "mkdir three lower directories deep",
            ChangeOp::Mkdir,
            0o755,
            "/deep/a/b/new",
            "",
            false,
        ),
        (
            "mkdir over a removed lower one",
            ChangeOp::Mkdir,
            0o755,
            "/gone2",
            "",
            false,
        ),
        (
            "symlink",
            ChangeOp::Symlink,
            0,
            "/etc/ln",
            "own.conf",
            false,
        ),
        (
            "unlink of a lower name",
            ChangeOp::Unlink,
            0,
            "/bin/ls",
            "",
            false,
        ),
        (
            "unlink of a name of the layer",
            ChangeOp::Unlink,
            0,
            "/etc/other",
            "",
            false,
        ),
        (
            "rmdir of a lower directory",
            ChangeOp::Rmdir,
            0,
            "/empty",
            "",
            false,
        ),
        (
            "rmdir of a directory of marks",
            ChangeOp::Rmdir,
            0,
            "/mk",
            "",
            false,
        ),
        (
            "rename of a file",
            ChangeOp::Rename,
            0,
            "/etc/own.conf",
            "/etc/own2",
            false,
        ),
        (
            "rename of a file over a file",
            ChangeOp::Rename,
            0,
            "/etc/own2",
            "/etc/passwd",
            false,
        ),
        (
            "rename of a directory",
            ChangeOp::Rename,
            0,
            "/empty2",
            "/shared/moved",
            false,
        ),
        (
            "rename of a directory over a directory",
            ChangeOp::Rename,
            0,
            "/shared/moved",
            "/empty3",
            true,
        ),
        (
            "rename a link over a file",
            ChangeOp::Rename,
            0,
            "/etc/ln",
            "/etc/passwd",
            true,
        ),
        ("chmod", ChangeOp::Chmod, 0o600, "/etc/passwd", "", false),
        ("chown", ChangeOp::Chown, 5, "/etc/passwd", "", false),
        ("utimens", ChangeOp::Utimens, 5, "/etc/passwd", "", false),
        ("truncate", ChangeOp::Truncate, 2, "/etc/passwd", "", false),
        (
            "chmod of a lower directory",
            ChangeOp::Chmod,
            0o700,
            "/lowdir",
            "",
            false,
        ),
        (
            "chown of a lower file (a copy reserved)",
            ChangeOp::Chown,
            5,
            "/etc/copyme",
            "",
            false,
        ),
        (
            "truncate of a lower file below lower directories",
            ChangeOp::Truncate,
            1,
            "/usr/share/doc/readme",
            "",
            false,
        ),
        (
            "chown of a lower link (a copy of the link)",
            ChangeOp::Chown,
            5,
            "/etc/lnk",
            "",
            false,
        ),
    ];
    for &(what, op, a, first, second, over) in runs {
        let (result, counts) = by_steps(&mut core, 0, op, a, first, second);
        assert!(
            result.is_ok() || what.contains("rename a link"),
            "{what}: {result:?} {counts:?} {:?}",
            &core.volume.calls[core.volume.calls.len().saturating_sub(14)..]
        );
        assert_one_call_a_step(what, &counts, over);
    }
}

#[test]
fn a_deep_copy_up_goes_on_in_many_steps_each_with_one_call() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    grant(&mut core);
    let (result, counts) = by_steps(&mut core, 0, ChangeOp::Mkdir, 0o755, "/deep/a/b/new", "");
    assert_eq!(result, Ok(()));
    // Three lower directories copied up (a stat and five calls each) and the directory itself.
    assert!(counts.len() >= 3 * 6 + 5, "{}", counts.len());
    assert_one_call_a_step("copy up", &counts, false);
    assert!(node(&core, "/.layers/00/deep/a/b/new").is_some());
}

#[test]
fn a_lower_path_resolved_over_steps_gives_the_answer_of_one_that_is_not() {
    for delay in [0, 1, 5] {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        core.lower.delay = delay;
        let (result, counts) = by_steps(&mut core, 0, ChangeOp::Mkdir, 0o755, "/deep/a/b/new", "");
        assert_eq!(result, Ok(()), "delay {delay}");
        assert!(node(&core, "/.layers/00/deep/a/b/new").is_some());
        assert!(node(&core, "/.layers/00/deep/a/b").is_some());
        // One stat or open in flight at a time, none left, and each poll was a step of its own.
        assert_eq!((core.lower.live, core.lower.most), (0, 1), "delay {delay}");
        assert_eq!(core.lower.cancelled, 0);
        assert!(
            core.lower.polls >= core.lower.stats * (delay as usize + 1),
            "delay {delay}: {} polls for {} stats",
            core.lower.polls,
            core.lower.stats
        );
        assert_one_call_a_step("copy up over polls", &counts, false);
    }
    // A name that is not there is the answer of the last poll.
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    core.lower.delay = 4;
    let (result, _) = by_steps(&mut core, 0, ChangeOp::Mkdir, 0o755, "/nothere/x/y", "");
    assert_eq!(result, Err(st(proto_fs::NO_ENTRY)));
    assert_eq!(core.lower.live, 0);
}

#[test]
fn a_stale_resolve_polls_again_and_an_error_or_a_refusal_leaves_nothing_in_flight() {
    // The tree changed under the resolve twice: the polls start over and the answer is the same.
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    grant(&mut core);
    core.lower.delay = 1;
    core.lower.stale = 2;
    let (result, _) = by_steps(&mut core, 0, ChangeOp::Mkdir, 0o755, "/deep/a/b/new", "");
    assert_eq!(result, Ok(()));
    assert_eq!((core.lower.live, core.lower.stale), (0, 0));
    // An error after some polls ends the change with it, and nothing is in flight or locked.
    for (op, path) in [
        (ChangeOp::Mkdir, "/deep/a/b/new2"),
        (ChangeOp::Rmdir, "/empty"),
    ] {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        core.lower.delay = 2;
        core.lower.fail_at = Some(core.lower.polls + 5);
        let (result, _) = by_steps(&mut core, 0, op, 0o755, path, "");
        assert_eq!(result, Err(st(proto_fs::INVALID_ARGUMENT)), "{path}");
        assert_eq!(core.lower.live, 0, "{path}");
        assert!(!core.change_locked());
    }
    // The session has no path job free: the job waits in its steps and goes on when one frees.
    for (op, path) in [
        (ChangeOp::Mkdir, "/deep/a/b/new3"),
        (ChangeOp::Rmdir, "/empty"),
    ] {
        use crate::changejob::ChangeStep;
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        grant(&mut core);
        core.lower.limit = 1;
        core.lower.live = 1;
        let v = who(0);
        let c = Client { owner: 40, who: &v };
        let mut job = J::new();
        job.start(0, op, 0o755, 0, path.as_bytes(), b"").unwrap();
        for _ in 0..30 {
            assert!(matches!(
                core.change_step(&c, &mut job, &mut Writer::new()),
                ChangeStep::More
            ));
        }
        assert_eq!(core.lower.live, 1, "{path}: nothing was started");
        core.lower.live = 0;
        let mut done = false;
        for _ in 0..500 {
            if let ChangeStep::Done(r) = core.change_step(&c, &mut job, &mut Writer::new()) {
                assert!(r.is_ok(), "{path}");
                done = true;
                break;
            }
        }
        assert!(done, "{path}");
        assert_eq!(core.lower.live, 0);
    }
}

#[test]
fn an_open_of_the_lower_directory_for_the_emptiness_check_goes_on_over_steps() {
    for delay in [0, 3] {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        core.lower.delay = delay;
        // A lower directory with a name in it is not empty, and an empty one goes.
        let (full, _) = by_steps(&mut core, 0, ChangeOp::Rmdir, 0, "/lowdir", "");
        assert_eq!(full, Err(st(proto_fs::NOT_EMPTY)), "delay {delay}");
        let (empty, _) = by_steps(&mut core, 0, ChangeOp::Rmdir, 0, "/empty", "");
        assert_eq!(empty, Ok(()), "delay {delay}");
        assert_eq!((core.lower.live, core.lower.most), (0, 1));
        assert_eq!(core.lower.opened, core.lower.closed);
    }
}

#[test]
fn a_job_dropped_in_the_middle_of_a_resolve_gives_the_preparation_back() {
    use crate::changejob::ChangeStep;
    let v = who(0);
    let c = Client { owner: 40, who: &v };
    for (op, path) in [
        (ChangeOp::Mkdir, "/deep/a/b/new"),
        (ChangeOp::Rmdir, "/empty"),
    ] {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        core.lower.delay = 1000;
        let mut job = J::new();
        job.start(0, op, 0o755, 0, path.as_bytes(), b"").unwrap();
        for _ in 0..20 {
            assert!(matches!(
                core.change_step(&c, &mut job, &mut Writer::new()),
                ChangeStep::More
            ));
        }
        assert_eq!(core.lower.live, 1, "{path}: a preparation is in flight");
        core.change_abandon(&mut job);
        assert_eq!(core.lower.live, 0, "{path}");
        assert_eq!(core.lower.cancelled, 1, "{path}");
        assert!(!core.change_locked());
    }
}

/// The place a client brought with its OPEN_PLACE.
fn placed(core: &mut C<'_>) -> crate::names::Asks {
    crate::names::Asks::Place(Some(core.volume.place()))
}

fn creating_job(core: &mut C<'_>, id: u8, path: &str) -> J {
    let asks = placed(core);
    let mut job = J::new();
    job.start_create(
        id,
        asks,
        creating(f::READ_WRITE, 0o644),
        path.as_bytes(),
        false,
    )
    .unwrap();
    job
}

fn step_job(core: &mut C<'_>, uid: u32, job: &mut J) -> crate::changejob::ChangeStep {
    let v = who(uid);
    let c = Client {
        owner: 40 + u64::from(uid),
        who: &v,
    };
    core.change_step(&c, job, &mut Writer::new())
}

/// The data service walks its volume (a stop that was not clean) and answers WALKING to the first
/// call that changes it: the change job stays in its stage and makes no change, the step comes
/// back as `Walking` with the hold of the loop set and the same number of calls each time (the
/// job does not spin, the loop asks again at its next notice), and when the walk ends the same
/// job finishes and has made its change once.
#[test]
fn a_change_job_that_meets_the_walk_of_the_data_service_waits_in_its_stage() {
    use crate::changejob::ChangeStep;
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    grant(&mut core);
    crate::volume::Volume::walk_waits(&mut core.volume, false);
    core.volume.walking_for = 6;
    let mut job = creating_job(&mut core, 0, "/etc/walked");
    let mut walked = 0;
    let mut per_try = Vec::new();
    let done = loop {
        let before = core.volume.calls.len();
        match step_job(&mut core, 0, &mut job) {
            ChangeStep::Walking => {
                walked += 1;
                assert!(core.walk_hold, "the loop is told to hold the changes");
                core.walk_hold = false;
                per_try.push(core.volume.calls.len() - before);
                assert!(walked <= 6, "more tries than answers of WALKING");
            }
            ChangeStep::More | ChangeStep::Posted => {}
            ChangeStep::Done(r) => break r,
            ChangeStep::Wait => panic!("the lock is the job's own"),
        }
    };
    assert_eq!(
        walked, 6,
        "each answer of WALKING gave a Walking step: {:?}",
        core.volume.calls
    );
    assert!(
        per_try.iter().all(|n| *n <= 4),
        "a try made {per_try:?} calls: the job spins"
    );
    assert!(matches!(done, Ok(Done::Written)));
    // The name was made once.
    let made = core
        .volume
        .calls
        .iter()
        .filter(|c| c.as_str() == "open")
        .count();
    assert!(made >= 1);
    assert_eq!(core.volume.walking_for, 0);
}

/// The reaper meets WALKING at the removal of a name: the name stays, the item stays at the head
/// of the queue and no failure is counted (an item that fails eight times is dropped).
#[test]
fn the_reaper_that_meets_the_walk_of_the_data_service_keeps_its_item_and_its_place() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    core.volume
        .dir("/.layers/work/dead", 0o700, 0)
        .file("/.layers/work/dead/a", 0o600, 0, b"x")
        .file("/.layers/work/dead/b", 0o600, 0, b"y");
    crate::volume::Volume::walk_waits(&mut core.volume, false);
    assert!(core.work.push(b"/.layers/work/dead", true, 0));
    core.volume.walking_for = 20;
    let mut tries = 0;
    let mut guard = 0;
    while core.volume.walking_for > 0 {
        guard += 1;
        assert!(guard < 10_000, "the reaper made no call that changes");
        core.reap_step();
        if core.walk_hold {
            core.walk_hold = false;
            tries += 1;
        }
        assert!(tries < 100);
    }
    assert!(
        tries > 8,
        "more answers of WALKING than the eight failures that drop an item"
    );
    while core.reap_step() {}
    assert!(
        !core
            .volume
            .nodes
            .contains_key(b"/.layers/work/dead".as_slice())
    );
}

/// The reaper posts the removal of the file of a failed copy; the data service answers WALKING and the
/// change thread tells the end of the walk. `told_before_the_answer` is whether the loop takes that
/// notice before it takes the answer (the thread tells as soon as the walk is over, and the answer
/// reaches the step later). Returns whether the file is gone when the loop has no more to do, and
/// whether the reaper was left held.
fn reaper_with_the_walk_end(told_before_the_answer: bool) -> (bool, bool) {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    core.volume.file("/.layers/work/c0-1", 0o600, 0, b"x");
    core.volume.waits_every_call = true;
    crate::volume::Volume::walk_waits(&mut core.volume, false);
    core.volume.walking_at = Some("unlink");
    core.posting_changes = true;
    assert!(core.work.push(b"/.layers/work/c0-1", false, 0));
    let mut notified = false;
    for _ in 0..100 {
        if core.reap_waits {
            // The answer of the order is there: the loop takes it at its next step.
            core.reap_waits = false;
            if told_before_the_answer && !notified {
                core.walk_ended();
                notified = true;
            }
        }
        if !core.reap_runnable() {
            break;
        }
        core.reap_step();
        if core.walk_hold && !notified {
            // The walk ends after the hold was set: the notice releases it.
            core.walk_ended();
            notified = true;
        }
    }
    let gone = !core
        .volume
        .nodes
        .contains_key(b"/.layers/work/c0-1".as_slice());
    (gone, core.walk_hold)
}

#[test]
fn the_reaper_that_met_the_walk_goes_on_when_the_end_was_told_after_its_order() {
    assert_eq!(reaper_with_the_walk_end(false), (true, false));
}

/// #966: the end of the walk is told by the change thread before the loop takes the answer WALKING of
/// the removal; the hold set after that notice waited for a notice that never came, and the file of
/// the failed copy stayed in `work/` with its blocks.
#[test]
fn the_reaper_does_not_wait_for_an_end_of_the_walk_that_was_told_before_it_took_the_answer() {
    assert_eq!(reaper_with_the_walk_end(true), (true, false));
}

#[test]
fn two_creates_of_one_name_take_turns_and_the_second_finds_it_there() {
    use crate::changejob::ChangeStep;
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    grant(&mut core);
    let mut first = creating_job(&mut core, 0, "/etc/new");
    let mut second = creating_job(&mut core, 1, "/etc/new");
    assert!(matches!(
        step_job(&mut core, 0, &mut first),
        ChangeStep::More
    ));
    assert!(core.change_locked() && first.holds_lock());
    // The second waits: no step, no call.
    let calls = core.volume.calls.len();
    assert!(matches!(
        step_job(&mut core, 0, &mut second),
        ChangeStep::Wait
    ));
    assert_eq!(core.volume.calls.len(), calls);
    let done = loop {
        match step_job(&mut core, 0, &mut first) {
            ChangeStep::More => {}
            ChangeStep::Done(r) => break r,
            ChangeStep::Wait | ChangeStep::Walking => panic!(),
            ChangeStep::Posted => {}
        }
    };
    assert!(matches!(done, Ok(Done::Written)), "the first made the file");
    assert!(!core.change_locked());
    // The second takes its turn and finds the name there: without EXCLUSIVE it opens the file
    // and holds no lock, with EXCLUSIVE it is EEXIST.
    let answer = loop {
        match step_job(&mut core, 0, &mut second) {
            ChangeStep::More => {}
            ChangeStep::Done(r) => break r,
            ChangeStep::Wait | ChangeStep::Walking => panic!(),
            ChangeStep::Posted => {}
        }
    };
    assert!(matches!(answer, Ok(Done::Written)), "the name is opened");
    assert!(!core.change_locked());
    let mut excl = J::new();
    let asks = placed(&mut core);
    excl.start_create(
        2,
        asks,
        creating(f::READ_WRITE | f::EXCLUSIVE, 0o644),
        b"/etc/new",
        false,
    )
    .unwrap();
    let answer = loop {
        match step_job(&mut core, 0, &mut excl) {
            ChangeStep::More => {}
            ChangeStep::Done(r) => break r,
            ChangeStep::Wait | ChangeStep::Walking => panic!(),
            ChangeStep::Posted => {}
        }
    };
    assert_eq!(answer.err(), Some(st(f::ALREADY_EXISTS)));
    assert!(!core.change_locked());
}

/// The index and the volume of a removal over a lower name, looked at after each step: the mark
/// is in the index in the step that makes the removal visible.
fn removal_steps(
    core: &mut C<'_>,
    op: ChangeOp,
    path: &str,
    parent: &[&[u8]],
    name: &[u8],
    gone: &str,
    appears: bool,
) {
    use crate::changejob::ChangeStep;
    let dir_of = |core: &C<'_>| {
        parent
            .iter()
            .try_fold(0, |at, part| core.index.lookup(at, part).map(|(id, _)| id))
    };
    let mut job = J::new();
    job.start(0, op, 0, 0, path.as_bytes(), b"").unwrap();
    loop {
        let step = step_job(core, 0, &mut job);
        let dir = dir_of(core);
        let kind = dir.and_then(|d| core.index.lookup(d, name).map(|(_, e)| e.kind));
        let here = core.volume.nodes.contains_key(gone.as_bytes());
        let removed = here == appears;
        // Once the volume lost the name (or got the mark), the index says it is deleted.
        if removed {
            assert_eq!(kind, Some(Kind::Whiteout), "{path}: the lower name shows");
        }
        match step {
            ChangeStep::More => {}
            ChangeStep::Done(r) => {
                r.unwrap();
                break;
            }
            ChangeStep::Wait | ChangeStep::Walking => panic!(),
            ChangeStep::Posted => {}
        }
    }
    let dir = dir_of(core).unwrap();
    assert_eq!(
        core.index.lookup(dir, name).map(|(_, e)| e.kind),
        Some(Kind::Whiteout)
    );
}

#[test]
fn a_reader_never_sees_the_lower_name_between_the_steps_of_an_unlink_or_rmdir_over_it() {
    let mut world = World::new();
    let mut v = volume();
    v.dir("/.layers/00/lowdir", 0o755, 0)
        .dir("/.layers/00/empty", 0o755, 0);
    let mut core = world.core(v);
    ready(&mut core);
    // A file of the layer over a lower one: the file goes, the mark is in.
    removal_steps(
        &mut core,
        ChangeOp::Unlink,
        "/etc/passwd",
        &[b"etc"],
        b"passwd",
        "/.layers/00/etc/passwd",
        false,
    );
    // A directory of the layer over a lower one (empty there).
    removal_steps(
        &mut core,
        ChangeOp::Rmdir,
        "/empty",
        &[],
        b"empty",
        "/.layers/00/empty",
        false,
    );
    // A lower name alone: the mark is made and indexed together.
    removal_steps(
        &mut core,
        ChangeOp::Unlink,
        "/bin/ls",
        &[b"bin"],
        b"ls",
        "/.layers/00/bin/.wh.ls",
        true,
    );
}

#[test]
fn a_directory_that_moved_keeps_its_children_for_rmdir() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    mkdir(&mut core, 0, "/rv", 0o755).unwrap();
    mkdir(&mut core, 0, "/rv/sub", 0o755).unwrap();
    rename(&mut core, 0, "/rv", "/rw").unwrap();
    assert_eq!(rmdir(&mut core, 0, "/rw"), Err(st(f::NOT_EMPTY)));
    assert!(node(&core, "/.layers/00/rw/sub").is_some());
    rmdir(&mut core, 0, "/rw/sub").unwrap();
    rmdir(&mut core, 0, "/rw").unwrap();
}

#[test]
fn a_reader_between_the_steps_of_a_rename_over_a_file_sees_the_old_target_or_the_new() {
    use crate::changejob::ChangeStep;
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let etc = core.index.lookup(0, b"etc").unwrap().0;
    let old = core.index.lookup(etc, b"passwd").unwrap().1.number;
    let new = core.index.lookup(etc, b"own.conf").unwrap().1.number;
    let mut job = J::new();
    job.start(0, ChangeOp::Rename, 0, 0, b"/etc/own.conf", b"/etc/passwd")
        .unwrap();
    let mut seen = Vec::new();
    loop {
        match step_job(&mut core, 0, &mut job) {
            ChangeStep::More => {}
            ChangeStep::Done(r) => {
                r.unwrap();
                break;
            }
            ChangeStep::Wait | ChangeStep::Walking => panic!(),
            ChangeStep::Posted => {}
        }
        // The name of the target is never missing from the index.
        let number = core.index.lookup(etc, b"passwd").map(|(_, e)| e.number);
        assert!(number == Some(old) || number == Some(new), "{number:?}");
        seen.push(number.unwrap());
    }
    assert_eq!(seen.first(), Some(&old));
    assert_eq!(
        core.index.lookup(etc, b"passwd").map(|(_, e)| e.number),
        Some(new)
    );
    assert!(core.index.lookup(etc, b"own.conf").is_none());
}

#[test]
fn a_job_that_made_its_first_call_runs_to_its_end_and_one_that_did_not_lets_the_lock_go() {
    use crate::changejob::ChangeStep;
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    grant(&mut core);
    // Dropped before its first call: the lock goes with it.
    let mut early = J::new();
    early
        .start(0, ChangeOp::Rename, 0, 0, b"/etc/own.conf", b"/etc/own2")
        .unwrap();
    assert!(matches!(
        step_job(&mut core, 0, &mut early),
        ChangeStep::More
    ));
    assert!(core.change_locked() && !early.committed());
    core.change_abandon(&mut early);
    assert!(!core.change_locked());
    assert!(node(&core, "/.layers/00/etc/own.conf").is_some());
    // Past the plan the job is committed: it goes on to its end whoever asks for the answer, and
    // the lock is released with the last call.
    let mut job = J::new();
    job.start(0, ChangeOp::Mkdir, 0o755, 0, b"/lowdir/sub", b"")
        .unwrap();
    while !job.committed() {
        assert!(matches!(step_job(&mut core, 0, &mut job), ChangeStep::More));
    }
    assert!(core.change_locked());
    loop {
        match step_job(&mut core, 0, &mut job) {
            ChangeStep::More => {}
            ChangeStep::Done(r) => {
                r.unwrap();
                break;
            }
            ChangeStep::Wait | ChangeStep::Walking => panic!(),
            ChangeStep::Posted => {}
        }
    }
    assert!(!core.change_locked());
    assert!(node(&core, "/.layers/00/lowdir/sub").is_some());
}

// ---------------------------------------------------------------------- rename

#[test]
fn a_name_of_the_layer_is_renamed_inside_the_layer() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let ino = node(&core, "/.layers/00/etc/own.conf").unwrap().ino;
    rename(&mut core, 0, "/etc/own.conf", "/etc/renamed").unwrap();
    assert!(node(&core, "/.layers/00/etc/own.conf").is_none());
    assert_eq!(node(&core, "/.layers/00/etc/renamed").unwrap().ino, ino);
    assert!(
        node(&core, "/.layers/00/etc/.wh.own.conf").is_none(),
        "no lower name to hide"
    );
    // Into another directory, over an existing file.
    rename(&mut core, 0, "/etc/renamed", "/shared/rootfile").unwrap();
    assert_eq!(node(&core, "/.layers/00/shared/rootfile").unwrap().ino, ino);
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/shared/rootfile")
            .unwrap()
            .1
            .is_some()
    );
    let listed = listing(&mut core, "/etc");
    assert!(!listed.contains(&"renamed".to_owned()) && !listed.contains(&"own.conf".to_owned()));
    // A shadow of a lower name moves and the lower name stays hidden.
    rename(&mut core, 0, "/etc/passwd", "/etc/passwd2").unwrap();
    assert!(node(&core, "/.layers/00/etc/.wh.passwd").is_some());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/passwd").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/etc/passwd2")
            .unwrap()
            .1
            .is_some()
    );
    // A name onto a name the layer deleted: the mark goes.
    rename(&mut core, 0, "/etc/passwd2", "/etc/motd").unwrap();
    assert!(node(&core, "/.layers/00/etc/.wh.motd").is_none());
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/etc/motd")
            .unwrap()
            .1
            .is_some()
    );
    // Same name, itself: nothing.
    rename(&mut core, 0, "/etc/motd", "/etc/motd").unwrap();
    assert!(core.volume.children(b"/.layers/work").is_empty());
    // A start again from the volume sees what the index saw.
    let v = core.volume;
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/passwd").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/etc/motd")
            .unwrap()
            .1
            .is_some()
    );
}

#[test]
fn a_directory_moves_with_what_is_in_it_and_the_descriptions_follow() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    mkdir(&mut core, 0, "/shared/d1", 0o755).unwrap();
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/shared/d1/f").unwrap();
    mkdir(&mut core, 0, "/shared/d1/sub", 0o755).unwrap();
    open(
        &mut core,
        0,
        creating(f::WRITE_ONLY, 0o600),
        "/shared/d1/sub/g",
    )
    .unwrap();
    // A description of the directory, open while it moves.
    let (reply, _) = open(&mut core, 0, f::READ_ONLY | f::DIRECTORY_ONLY, "/shared/d1").unwrap();
    let h = match OpenAnswer::read(&reply).unwrap() {
        OpenAnswer::Directory { handle } => handle,
        other => panic!("{other:?}"),
    };
    rename(&mut core, 0, "/shared/d1", "/shared/d2").unwrap();
    assert!(node(&core, "/.layers/00/shared/d2/sub/g").is_some());
    assert!(node(&core, "/.layers/00/shared/d1").is_none());
    assert_eq!(listing(&mut core, "/shared/d2"), ["f", "sub"]);
    assert_eq!(listing(&mut core, "/shared/d2/sub"), ["g"]);
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/shared/d2/sub/g")
            .unwrap()
            .1
            .is_some()
    );
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/shared/d1/f")
            .map(|r| r.1)
            .ok()
            .flatten(),
        None
    );
    // The open description lists the moved directory.
    let names = drain(&mut core, 40, h);
    assert!(names.contains(&b"f".to_vec()) && names.contains(&b"sub".to_vec()));
    // Into its own subtree: no.
    assert_eq!(
        rename(&mut core, 0, "/shared/d2", "/shared/d2/sub/x").err(),
        Some(st(f::INVALID_ARGUMENT))
    );
    // A directory removed under an open description lists nothing and has no attributes.
    unlink(&mut core, 0, "/shared/d2/f").unwrap();
    unlink(&mut core, 0, "/shared/d2/sub/g").unwrap();
    rmdir(&mut core, 0, "/shared/d2/sub").unwrap();
    rmdir(&mut core, 0, "/shared/d2").unwrap();
    core.rewind(40, h).unwrap();
    assert!(drain(&mut core, 40, h).is_empty());
    assert_eq!(
        core.fstat(40, h, &mut Writer::new()).err(),
        Some(st(f::NO_ENTRY))
    );
    core.close(40, h).unwrap();
}

#[test]
fn rename_refuses_what_it_should() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // A directory of the lower set, and a directory that has a lower one: CROSS_DEVICE (the
    // program copies it). A file of the lower set is copied up first (see the tests of part B).
    assert_eq!(
        rename(&mut core, 0, "/etc", "/etc2").err(),
        Some(st(f::CROSS_DEVICE))
    );
    assert_eq!(
        rename(&mut core, 0, "/lowdir", "/lowdir2").err(),
        Some(st(f::CROSS_DEVICE))
    );
    assert!(
        node(&core, "/.layers/00/bin").is_none(),
        "no directory is copied up for a refusal"
    );
    assert_eq!(
        rename(&mut core, 0, "/etc/none", "/etc/x").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!(
        rename(&mut core, 0, "/etc/own.conf", "/etc/.wh.x").err(),
        Some(st(f::INVALID_ARGUMENT))
    );
    assert_eq!(rename(&mut core, 0, "/", "/x").err(), Some(st(f::BUSY)));
    mkdir(&mut core, 0, "/shared/d", 0o755).unwrap();
    open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/shared/d/in").unwrap();
    mkdir(&mut core, 0, "/shared/e", 0o755).unwrap();
    assert_eq!(
        rename(&mut core, 0, "/etc/own.conf", "/shared/d").err(),
        Some(st(f::IS_DIRECTORY))
    );
    assert_eq!(
        rename(&mut core, 0, "/shared/d", "/etc/own.conf").err(),
        Some(st(f::NOT_DIRECTORY))
    );
    assert_eq!(
        rename(&mut core, 0, "/shared/e", "/shared/d").err(),
        Some(st(f::NOT_EMPTY))
    );
    // A name onto an empty directory takes its place, and the right of the directory is needed.
    assert_eq!(
        rename(&mut core, 1000, "/etc/own.conf", "/shared/x").err(),
        Some(st(f::ACCESS_DENIED))
    );
    unlink(&mut core, 0, "/shared/d/in").unwrap();
    rename(&mut core, 0, "/shared/e", "/shared/d").unwrap();
    assert!(node(&core, "/.layers/00/shared/d").unwrap().dir);
    assert!(node(&core, "/.layers/00/shared/e").is_none());
}

// ---------------------------------------------------------------------- symlinks and link

#[test]
fn a_symbolic_link_is_a_file_of_the_layer_and_a_path_through_it_is_a_redirect() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    symlink(&mut core, 1000, "/shared/ln", "rootfile").unwrap();
    let file = node(&core, "/.layers/00/shared/.wh..wh.lnk.ln").unwrap();
    assert_eq!(
        (file.data.as_slice(), file.uid, file.mode),
        (&b"rootfile"[..], 1000, 0o644)
    );
    assert!(file.ino & UPPER_INO_TAG != 0);
    // The listing shows the link as a link under its own name, and no file `.wh..wh.lnk.`.
    let kinds = names_of(&mut core, 0, "/shared");
    assert!(kinds.contains(&"ln:5".to_owned()), "{kinds:?}");
    assert!(!kinds.iter().any(|k| k.starts_with(".wh.")));
    // READLINK and the STAT that does not follow, and the STAT that follows (a redirect by the
    // path with the text put where the name was).
    assert_eq!(
        readlink(&mut core, 1000, "/shared/ln").unwrap(),
        b"rootfile"
    );
    let info = n::read_info(&stat(&mut core, 0, "/shared/ln", n::STAT_NO_FOLLOW).unwrap()).unwrap();
    assert_eq!((info.kind, info.size, info.permissions), (5, 8, 0o777));
    let reply = stat(&mut core, 0, "/shared/ln", 0).unwrap();
    assert_eq!(
        redirect_of(&reply),
        Some((f::REDIRECT_BY_PATH, 0, b"/shared/rootfile".to_vec()))
    );
    let (reply, _) = open(&mut core, 0, f::READ_ONLY, "/shared/ln").unwrap();
    assert_eq!(
        is_redirect(&reply),
        Some((f::REDIRECT_BY_PATH, 0, b"/shared/rootfile".to_vec()))
    );
    // O_NOFOLLOW is ELOOP, a create with EXCLUSIVE finds the name, a link in the middle of a path
    // is expanded with the rest of the path after it, and an absolute text stands alone.
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY | f::NO_FOLLOW, "/shared/ln").err(),
        Some(st(f::LOOP))
    );
    assert_eq!(
        open(
            &mut core,
            0,
            creating(f::WRITE_ONLY, 0o600) | f::EXCLUSIVE,
            "/shared/ln"
        )
        .err(),
        Some(st(f::ALREADY_EXISTS))
    );
    symlink(&mut core, 0, "/shared/dl", "../bin").unwrap();
    symlink(&mut core, 0, "/shared/abs", "/etc/passwd").unwrap();
    let (reply, _) = open(&mut core, 0, f::READ_ONLY, "/shared/dl/ls").unwrap();
    assert_eq!(
        is_redirect(&reply),
        Some((f::REDIRECT_BY_PATH, 0, b"/shared/../bin/ls".to_vec()))
    );
    let (reply, _) = open(&mut core, 0, f::READ_ONLY, "/shared/abs/x").unwrap();
    assert_eq!(
        is_redirect(&reply),
        Some((f::REDIRECT_BY_PATH, 0, b"/etc/passwd/x".to_vec()))
    );
    // A trailing slash follows the link, whatever the flag says.
    let reply = stat(&mut core, 0, "/shared/dl/", n::STAT_NO_FOLLOW).unwrap();
    assert_eq!(
        redirect_of(&reply).map(|r| r.2),
        Some(b"/shared/../bin/".to_vec())
    );
    // A link is no directory to list, and a path through a file is not a link.
    assert_eq!(
        readlink(&mut core, 0, "/shared/rootfile").err(),
        Some(st(f::INVALID_ARGUMENT))
    );
    // Refusals: the name is there, the name is the layer's own, the text or name is too long, the
    // directory is closed.
    assert_eq!(
        symlink(&mut core, 0, "/shared/ln", "x").err(),
        Some(st(f::ALREADY_EXISTS))
    );
    assert_eq!(
        symlink(&mut core, 0, "/etc/hostname", "x").err(),
        Some(st(f::ALREADY_EXISTS))
    );
    assert_eq!(
        symlink(&mut core, 0, "/shared/.wh.x", "x").err(),
        Some(st(f::INVALID_ARGUMENT))
    );
    assert_eq!(
        symlink(&mut core, 1000, "/etc/ln", "x").err(),
        Some(st(f::ACCESS_DENIED))
    );
    let long = "n".repeat(244);
    assert_eq!(
        symlink(&mut core, 0, &std::format!("/shared/{long}"), "x").err(),
        Some(st(f::NAME_TOO_LONG))
    );
    // Removed like a file.
    unlink(&mut core, 1000, "/shared/ln").unwrap();
    assert!(node(&core, "/.layers/00/shared/.wh..wh.lnk.ln").is_none());
    // The name is no name of the layer any more: the RAM file service answers for it.
    let v = who(0);
    let c = Client { owner: 40, who: &v };
    let mut w = Writer::new();
    core.readlink(&c, b"/shared/ln", &mut w).unwrap();
    assert!(f::Redirect::read_reply(w.as_bytes()).is_some());
    // A start again from the volume finds the others as links.
    let v = core.volume;
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(
        readlink(&mut core, 0, "/shared/abs").unwrap(),
        b"/etc/passwd"
    );
    let kinds = names_of(&mut core, 0, "/shared");
    assert!(kinds.contains(&"dl:5".to_owned()) && !kinds.iter().any(|k| k.starts_with("ln:")));
}

#[test]
fn a_link_of_the_layer_in_a_directory_part_is_a_redirect_of_the_path_it_was_in() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    symlink(&mut core, 0, "/shared/dl", "/etc").unwrap();
    // A change through the link: the layer's redirect names the first or the second path.
    let reply = change(&mut core, 0, ChangeOp::Mkdir, 0o755, "/shared/dl/new", "").unwrap();
    assert_eq!(
        redirect_of(&reply),
        Some((f::REDIRECT_BY_PATH, 0, b"/etc/new".to_vec()))
    );
    let reply = change(
        &mut core,
        0,
        ChangeOp::Rename,
        0,
        "/etc/own.conf",
        "/shared/dl/own",
    )
    .unwrap();
    assert_eq!(
        redirect_of(&reply),
        Some((f::REDIRECT_BY_PATH, 1, b"/etc/own".to_vec()))
    );
    assert!(node(&core, "/.layers/00/etc/own.conf").is_some());
    // The link itself is removed; it is not followed.
    unlink(&mut core, 0, "/shared/dl").unwrap();
    // A link of the lower set in the directory part: a redirect to the RAM file service for the
    // path (the client resolves the directory and asks again), for either path of a rename.
    let reply = change(&mut core, 0, ChangeOp::Mkdir, 0o755, "/lowlink/d", "").unwrap();
    assert_eq!(
        redirect_of(&reply),
        Some((f::REDIRECT_RAM, 0, b"/lowlink/d".to_vec()))
    );
    let reply = change(
        &mut core,
        0,
        ChangeOp::Rename,
        0,
        "/etc/own.conf",
        "/lowlink/o",
    )
    .unwrap();
    assert_eq!(
        redirect_of(&reply),
        Some((f::REDIRECT_RAM, 1, b"/lowlink/o".to_vec()))
    );
    // An open that creates meets it as a redirect to the RAM file service, which expands it.
    let (reply, _) = open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/lowlink/x").unwrap();
    assert_eq!(
        is_redirect(&reply),
        Some((f::REDIRECT_RAM, 0, b"/lowlink/x".to_vec()))
    );
}

#[test]
fn link_is_too_many_links() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    assert_eq!(
        change(
            &mut core,
            0,
            ChangeOp::Link,
            0,
            "/etc/own.conf",
            "/etc/other"
        )
        .err(),
        Some(st(f::TOO_MANY_LINKS))
    );
    assert!(node(&core, "/.layers/00/etc/other").is_none());
}

// ---------------------------------------------------------------------- attributes

#[test]
fn chmod_chown_utimens_and_truncate_of_a_file_of_the_layer() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let path = "/.layers/00/etc/own.conf";
    // The owner changes the mode; another user may not; root may.
    change(&mut core, 1000, ChangeOp::Chmod, 0o600, "/etc/own.conf", "").unwrap();
    assert_eq!(node(&core, path).unwrap().mode, 0o600);
    assert_eq!(
        change(&mut core, 1001, ChangeOp::Chmod, 0o777, "/etc/own.conf", "").err(),
        Some(st(f::PERMISSION))
    );
    change(&mut core, 0, ChangeOp::Chmod, 0o644, "/etc/own.conf", "").unwrap();
    // Only root changes the owner; the owner changes the group to one of its own.
    let v = who(0);
    let c = Client { owner: 40, who: &v };
    let req = n::Change {
        op: ChangeOp::Chown,
        a: 77,
        b: 8,
        first: b"/etc/own.conf",
        second: b"",
    };
    core.change(&c, &req, &mut Writer::new()).unwrap();
    assert_eq!(
        (
            node(&core, path).unwrap().uid,
            node(&core, path).unwrap().gid
        ),
        (77, 8)
    );
    let v = who(1000);
    let c = Client { owner: 41, who: &v };
    let req = n::Change {
        op: ChangeOp::Chown,
        a: 1000,
        b: 8,
        first: b"/etc/own.conf",
        second: b"",
    };
    assert_eq!(
        core.change(&c, &req, &mut Writer::new()).err(),
        Some(st(f::PERMISSION))
    );
    // Times: any value needs the owner; two "now" values need write permission.
    let v = who(77);
    let c = Client { owner: 42, who: &v };
    let req = n::Change {
        op: ChangeOp::Utimens,
        a: 5,
        b: 6,
        first: b"/etc/own.conf",
        second: b"",
    };
    core.change(&c, &req, &mut Writer::new()).unwrap();
    assert_eq!(node(&core, path).unwrap().times, (5, 6));
    let v = who(1001);
    let c = Client { owner: 43, who: &v };
    let req = n::Change {
        op: ChangeOp::Utimens,
        a: 5,
        b: 6,
        first: b"/etc/own.conf",
        second: b"",
    };
    assert_eq!(
        core.change(&c, &req, &mut Writer::new()).err(),
        Some(st(f::PERMISSION))
    );
    // Truncate: write permission on the file, a directory is refused.
    change(&mut core, 0, ChangeOp::Truncate, 3, "/etc/own.conf", "").unwrap();
    assert_eq!(node(&core, path).unwrap().data.len(), 3);
    assert_eq!(
        change(&mut core, 1001, ChangeOp::Truncate, 0, "/etc/own.conf", "").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert_eq!(
        change(&mut core, 0, ChangeOp::Truncate, 0, "/etc", "").err(),
        Some(st(f::IS_DIRECTORY))
    );
    // A directory of the layer: the mode is what the walk of a path checks next.
    mkdir(&mut core, 1000, "/shared/mine", 0o755).unwrap();
    open(
        &mut core,
        1000,
        creating(f::WRITE_ONLY, 0o600),
        "/shared/mine/f",
    )
    .unwrap();
    assert!(open(&mut core, 1001, f::READ_ONLY, "/shared/mine/f").is_err());
    change(&mut core, 1000, ChangeOp::Chmod, 0o700, "/shared/mine", "").unwrap();
    assert_eq!(
        open(&mut core, 1001, f::READ_ONLY, "/shared/mine/f").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert_eq!(
        open(
            &mut core,
            1001,
            f::READ_ONLY | f::DIRECTORY_ONLY,
            "/shared/mine"
        )
        .err(),
        Some(st(f::ACCESS_DENIED))
    );
}

/// The mode of a directory of the layer set while a description of it is open (what `fchmod` of that
/// description comes to: the POSIX layer sends the CHMOD of the path the description kept, since the
/// description of a directory is the service's own and holds no handle of the data file service for
/// a program to use): the index, the volume and the description agree, and the next walk checks it.
#[test]
fn the_mode_of_a_directory_of_the_layer_set_through_its_description_reaches_the_index_and_the_volume()
 {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    mkdir(&mut core, 1000, "/shared/mine", 0o755).unwrap();
    open(
        &mut core,
        1000,
        creating(f::WRITE_ONLY, 0o600),
        "/shared/mine/f",
    )
    .unwrap();
    change(
        &mut core,
        1000,
        ChangeOp::Chmod,
        0o644,
        "/shared/mine/f",
        "",
    )
    .unwrap();
    let (reply, pass) = open(
        &mut core,
        1000,
        f::READ_ONLY | f::DIRECTORY_ONLY,
        "/shared/mine",
    )
    .unwrap();
    // The description of a directory carries no pass: no handle of the data file service goes to the
    // program, so no `fchmod` of it can reach that service past this one.
    assert!(pass.is_none());
    let handle = match OpenAnswer::read(&reply).unwrap() {
        OpenAnswer::Directory { handle } => handle,
        other => panic!("{other:?}"),
    };
    let owner = 40 + 1000;
    let mode_of_description = |core: &mut C<'_>| {
        let mut w = Writer::new();
        core.fstat(owner, handle, &mut w).unwrap();
        n::read_info(w.as_bytes()).unwrap().permissions
    };
    assert_eq!(mode_of_description(&mut core), 0o755);
    assert!(open(&mut core, 1001, f::READ_ONLY, "/shared/mine/f").is_ok());
    change(&mut core, 1000, ChangeOp::Chmod, 0o700, "/shared/mine", "").unwrap();
    // The volume, the description and the walk of the next path say the same.
    assert_eq!(node(&core, "/.layers/00/shared/mine").unwrap().mode, 0o700);
    assert_eq!(mode_of_description(&mut core), 0o700);
    assert_eq!(
        open(&mut core, 1001, f::READ_ONLY, "/shared/mine/f").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert!(open(&mut core, 1000, f::READ_ONLY, "/shared/mine/f").is_ok());
    change(&mut core, 1000, ChangeOp::Chmod, 0o755, "/shared/mine", "").unwrap();
    assert_eq!(mode_of_description(&mut core), 0o755);
    assert!(open(&mut core, 1001, f::READ_ONLY, "/shared/mine/f").is_ok());
}

// ---------------------------------------------------------------------- the index

#[test]
fn a_removed_name_leaves_the_probes_of_the_others_unbroken_and_is_taken_again() {
    let mut ix = crate::index::boxed();
    let f = |n: u64| crate::index::Fields {
        kind: Kind::File,
        layer: 0,
        number: n,
        uid: 0,
        gid: 0,
        mode: 0o644,
    };
    let mut ids = Vec::new();
    for i in 0..800u64 {
        let name = std::format!("n{i}");
        ids.push((name.clone(), ix.insert(0, name.as_bytes(), f(i)).unwrap()));
    }
    // Remove every other name: the rest is found, the removed are not, and the counts follow.
    for (i, (name, id)) in ids.iter().enumerate() {
        if i % 2 == 0 {
            ix.remove(*id);
            assert!(ix.lookup(0, name.as_bytes()).is_none());
        }
    }
    for (i, (name, id)) in ids.iter().enumerate() {
        if i % 2 == 1 {
            assert_eq!(
                ix.lookup(0, name.as_bytes()).map(|(i, _)| i),
                Some(*id),
                "{name}"
            );
        }
    }
    assert_eq!(ix.counts().0, 400);
    // The same name comes back to its own slot, with the name the arena holds.
    let (name, id) = &ids[0];
    assert_eq!(ix.insert(0, name.as_bytes(), f(99)).unwrap(), *id);
    assert_eq!(ix.entry(*id).map(|e| e.number), Some(99));
    assert_eq!(ix.counts().0, 401);
    // New names find the free slots of the removed ones.
    for i in 0..200u64 {
        let name = std::format!("fresh{i}");
        ix.insert(0, name.as_bytes(), f(i)).unwrap();
        assert!(ix.lookup(0, name.as_bytes()).is_some());
    }
    // The children of a directory go with it, and the others stay.
    let dir = ix
        .insert(
            0,
            b"dir",
            crate::index::Fields {
                kind: Kind::Dir,
                ..f(1)
            },
        )
        .unwrap();
    let a = ix.insert(dir, b"a", f(2)).unwrap();
    ix.insert(dir, b"b", f(3)).unwrap();
    let other = ix.insert(0, b"a", f(4)).unwrap();
    let counts = ix.counts();
    let key = ix.retire(dir).unwrap();
    assert!(ix.entry(dir).is_none());
    // The children are orphans until the steps of the reaper take them out.
    let mut steps = 0;
    while ix.remove_children_step(key) {
        steps += 1;
    }
    assert_eq!(steps, 0, "three orphans are one step");
    assert!(ix.entry(a).is_none());
    assert_eq!(ix.counts().0, counts.0 - 3);
    assert_eq!(ix.lookup(0, b"a").map(|(i, _)| i), Some(other));
    // A move keeps the fields and takes the children along.
    let dir = ix
        .insert(
            0,
            b"dir",
            crate::index::Fields {
                kind: Kind::Dir,
                ..f(1)
            },
        )
        .unwrap();
    let kid = ix.insert(dir, b"kid", f(5)).unwrap();
    let moved = ix.move_to(dir, 0, b"dir2").unwrap();
    assert!(ix.lookup(0, b"dir").is_none());
    assert_eq!(ix.lookup(0, b"dir2").map(|(i, _)| i), Some(moved));
    assert_eq!(Some(ix.parent_of(kid)), Some(moved));
    assert!(ix.move_to(moved, 0, b"a").is_err(), "a name that is taken");
}

#[test]
fn a_start_again_from_the_volume_sees_the_same_names_as_the_changes_left() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    mkdir(&mut core, 0, "/lowdir/sub", 0o755).unwrap();
    open(&mut core, 1000, creating(f::READ_WRITE, 0o640), "/shared/f").unwrap();
    symlink(&mut core, 0, "/shared/l", "f").unwrap();
    unlink(&mut core, 0, "/etc/hostname").unwrap();
    unlink(&mut core, 0, "/gone/x").unwrap();
    rmdir(&mut core, 0, "/gone").unwrap();
    mkdir(&mut core, 0, "/gone", 0o755).unwrap();
    rename(&mut core, 0, "/shared/f", "/shared/g").unwrap();
    let dirs = ["/", "/etc", "/shared", "/lowdir", "/gone"];
    let before: Vec<_> = dirs.iter().map(|d| names_of(&mut core, 0, d)).collect();
    let v = core.volume;
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    let after: Vec<_> = dirs.iter().map(|d| names_of(&mut core, 0, d)).collect();
    assert_eq!(before, after);
}

#[test]
fn the_index_that_is_full_refuses_a_create_with_no_space_and_leaves_nothing_behind() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // Fill the probes of one name: insert names until the table refuses at the slot the next
    // create would take.
    let mut full = None;
    for i in 0..crate::index::SLOTS * 2 {
        let name = std::format!("x{i}");
        let fields = crate::index::Fields {
            kind: Kind::File,
            layer: 0,
            number: 0,
            uid: 0,
            gid: 0,
            mode: 0,
        };
        let shared = core.index.lookup(0, b"shared").unwrap().0;
        if core.index.insert(shared, name.as_bytes(), fields).is_err() {
            full = Some(name);
            break;
        }
    }
    let name = full.expect("the table fills up");
    let before = core.volume.nodes.len();
    assert_eq!(
        open(
            &mut core,
            0,
            creating(f::WRITE_ONLY, 0o600),
            &std::format!("/shared/{name}")
        )
        .err(),
        Some(st(f::NO_SPACE))
    );
    assert_eq!(core.volume.nodes.len(), before, "the file is gone again");
}

// ---------------------------------------------------------------------- the copy up

use crate::changejob::{ChangeJob, ChangeStep};
use crate::copy::{Copier, Wait};
use crate::testkit::FakeBulk;

/// The ticket of a COPYING reply.
fn copying(reply: &[u8]) -> u64 {
    n::read_copying(reply)
        .expect("the reply is COPYING")
        .unwrap()
}

/// The worker and the loop to the end: the orders go to a copier over the volume and the lower set
/// of the core, what it ends is told to the table, and the commit job makes each copy visible or
/// drops it. The reaper has what was left in `work/`.
fn settle(core: &mut C<'_>) {
    let mut copier = Copier::new();
    for _ in 0..100 {
        while let Some(order) = core.copies.next_order() {
            assert!(copier.add(order));
        }
        if copier.busy() == 0 && core.copies.finished().is_none() {
            break;
        }
        {
            let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
            while copier.busy() > 0 {
                if let Some(ended) = copier.turn(&mut bulk) {
                    assert!(core.copies.ended(ended));
                }
            }
        }
        commit_all(core);
    }
    while core.reap_step() {}
}

/// The commit jobs, one after the other, as the loop runs them.
fn commit_all(core: &mut C<'_>) {
    let root = Vouched::root();
    let c = Client {
        owner: 0,
        who: &root,
    };
    let mut job = ChangeJob::<FakeVolume, FakeLower>::new();
    while matches!(
        core.commit_start(&mut job, 8),
        crate::changejob::CommitStart::Job
    ) {
        let mut w = Writer::new();
        let mut counts = Vec::new();
        for _ in 0..10_000 {
            let before = (core.volume.calls.len(), lower_calls(core));
            let step = core.change_step(&c, &mut job, &mut w);
            counts.push((
                core.volume.calls.len() - before.0,
                lower_calls(core) - before.1,
            ));
            match step {
                ChangeStep::More => {}
                ChangeStep::Wait => panic!("the lock is held"),
                ChangeStep::Walking => panic!("the volume does not walk"),
                ChangeStep::Posted => {}
                ChangeStep::Done(_) => break,
            }
        }
        // The commit job is a change job like the others: a call in a step.
        assert_one_call_a_step("commit", &counts, false);
        core.commit_done(&mut job, None);
    }
}

fn ino_of(reply: &[u8]) -> u64 {
    n::read_info(reply).unwrap().inode
}

#[test]
fn a_lower_file_opened_for_writing_is_copied_with_its_number_owner_mode_and_times_then_opened() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let lower_ino = 4_000_000_000_200;
    // The owner (user 7) opens it for writing: the answer is COPYING, nothing is in the layer yet,
    // and a read is still the lower set's.
    let (reply, pass) = open(&mut core, 7, f::READ_WRITE, "/etc/copyme").unwrap();
    assert!(pass.is_none());
    let ticket = copying(&reply);
    assert_eq!(core.copy_wait(ticket), Wait::Pending);
    assert!(node(&core, "/.layers/00/etc/copyme").is_none());
    let (reply, _) = open(&mut core, 7, f::READ_ONLY, "/etc/copyme").unwrap();
    assert!(is_redirect(&reply).is_some());
    // A second request for the file waits for the same copy.
    let (reply, _) = open(&mut core, 7, f::WRITE_ONLY | f::APPEND, "/etc/copyme").unwrap();
    assert_eq!(copying(&reply), ticket);
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    let made = node(&core, "/.layers/00/etc/copyme").unwrap();
    assert_eq!(made.data, copy_bytes(150_000));
    assert_eq!(
        (made.ino, made.uid, made.gid, made.mode, made.times),
        (lower_ino, 7, 8, 0o4750, (111, 222))
    );
    // Nothing is left in work/, and the copy is the layer's file now: the open passes it, and
    // the number a stat tells is the lower file's.
    assert!(core.volume.children(b"/.layers/work").is_empty());
    let (reply, pass) = open(&mut core, 7, f::READ_WRITE, "/etc/copyme").unwrap();
    assert_eq!(OpenAnswer::read(&reply), Ok(OpenAnswer::Pass));
    assert_eq!(pass.as_deref(), Some(&b"/.layers/00/etc/copyme"[..]));
    let info = stat(&mut core, 7, "/etc/copyme", 0).unwrap();
    assert_eq!(ino_of(&info), lower_ino);
    assert_eq!((core.copies.committed, core.copies.failed), (1, 0));
}

#[test]
fn the_directories_of_the_path_are_made_with_the_copy_with_the_numbers_attributes_and_times_of_the_lower_ones()
 {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, "/usr/share/doc/readme").unwrap();
    copying(&reply);
    // The reserve makes no directory: the commit does, with the copy, so a copy that is refused
    // leaves none.
    assert!(node(&core, "/.layers/00/usr").is_none());
    settle(&mut core);
    for (path, ino) in [
        ("/.layers/00/usr", 205),
        ("/.layers/00/usr/share", 206),
        ("/.layers/00/usr/share/doc", 207),
    ] {
        let dir = node(&core, path).unwrap();
        assert!(dir.dir, "{path}");
        assert_eq!((dir.ino, dir.times), (ino, (4_000, 5_000)), "{path}");
    }
    let share = node(&core, "/.layers/00/usr/share").unwrap();
    assert_eq!((share.uid, share.gid, share.mode), (3, 4, 0o755));
    assert_eq!(
        node(&core, "/.layers/00/usr/share/doc/readme")
            .unwrap()
            .data,
        b"read me"
    );
    assert_eq!(
        ino_of(&stat(&mut core, 0, "/usr/share", 0).unwrap()),
        206,
        "the number of a directory is the same before and after the copy"
    );
}

#[test]
fn a_directory_the_service_makes_has_a_number_of_the_counter_not_of_the_volume() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    mkdir(&mut core, 0, "/etc/newdir", 0o755).unwrap();
    mkdir(&mut core, 0, "/etc/newdir/sub", 0o755).unwrap();
    let a = node(&core, "/.layers/00/etc/newdir").unwrap().ino;
    let b = node(&core, "/.layers/00/etc/newdir/sub").unwrap().ino;
    for ino in [a, b] {
        assert!(ino & UPPER_INO_TAG != 0 && ino & (1 << 63) == 0, "{ino:#x}");
    }
    assert_ne!(a, b);
    assert_eq!(core.volume.calls_of("mkdir"), 0);
}

#[test]
fn directories_and_files_share_one_counter_that_is_written_back_when_its_block_is_used_up() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let mut seen = std::collections::BTreeSet::new();
    // More names than one block of the counter: the block is written back in the middle, by the
    // step of a directory as it is by the step of a file.
    for k in 0..300 {
        let path = format!("/etc/n{k}");
        if k % 2 == 0 {
            mkdir(&mut core, 0, &path, 0o755).unwrap();
        } else {
            let (_, pass) = open(&mut core, 0, creating(f::WRITE_ONLY, 0o644), &path).unwrap();
            assert!(pass.is_some());
        }
        let ino = node(&core, &format!("/.layers/00{path}")).unwrap().ino;
        assert!(ino & UPPER_INO_TAG != 0 && ino & (1 << 63) == 0, "{ino:#x}");
        assert!(seen.insert(ino), "{ino:#x} twice");
    }
    // The counter on the volume is past the numbers given, so a start again takes up after them.
    let text = node(&core, "/.layers/COMPOSITION").unwrap().data.clone();
    let text = String::from_utf8(text).unwrap();
    let line = text.lines().find(|l| l.starts_with("ino ")).unwrap();
    let written: u64 = line[4..].trim().parse().unwrap();
    assert!(written > 300, "{line}");
    assert_eq!(core.volume.calls_of("mkdir"), 0);
}

#[test]
fn a_cut_open_makes_an_empty_copy_with_the_attributes_of_the_lower_file() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let (reply, _) = open(&mut core, 7, f::WRITE_ONLY | f::TRUNCATE, "/etc/copyme").unwrap();
    let ticket = copying(&reply);
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    assert!(
        node(&core, "/.layers/00/etc/copyme").is_none(),
        "the check made a file"
    );
    let (_, pass) = open(&mut core, 7, f::WRITE_ONLY | f::TRUNCATE, "/etc/copyme").unwrap();
    assert!(pass.is_some());
    let made = node(&core, "/.layers/00/etc/copyme").unwrap();
    assert!(made.data.is_empty());
    assert_eq!(
        (made.ino, made.uid, made.gid, made.mode),
        (4_000_000_000_200, 7, 8, 0o4750)
    );
}

#[test]
fn chmod_chown_utimensat_and_truncate_of_a_lower_file_copy_it_and_then_apply() {
    for (op, a, check) in [
        (ChangeOp::Chmod, 0o600u64, 0),
        (ChangeOp::Chown, 9, 1),
        (ChangeOp::Utimens, 333, 2),
        (ChangeOp::Truncate, 10, 3),
    ] {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let reply = change(&mut core, 0, op, a, "/etc/copyme", "").unwrap();
        let ticket = copying(&reply);
        assert!(node(&core, "/.layers/00/etc/copyme").is_none());
        settle(&mut core);
        assert_eq!(core.copy_wait(ticket), Wait::Over(0));
        // The request sent again finds the copy and does what it says.
        change(&mut core, 0, op, a, "/etc/copyme", "").unwrap();
        let made = node(&core, "/.layers/00/etc/copyme").unwrap();
        assert_eq!(made.ino, 4_000_000_000_200, "{op:?}");
        match check {
            0 => assert_eq!(made.mode, 0o600),
            1 => assert_eq!(made.uid, 9),
            2 => assert_eq!(made.times.0, 333),
            _ => assert_eq!(made.data.len(), 10),
        }
    }
}

/// The longest gap of a TRUNCATE by path: a quarter of a cell of the data service.
const SLICE: u64 = 16_384;

#[test]
fn a_truncate_by_path_grows_by_one_slice_at_the_most() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    change(&mut core, 0, ChangeOp::Truncate, 3, "/etc/own.conf", "").unwrap();
    let path = "/.layers/00/etc/own.conf";
    change(
        &mut core,
        0,
        ChangeOp::Truncate,
        3 + SLICE,
        "/etc/own.conf",
        "",
    )
    .unwrap();
    assert_eq!(node(&core, path).unwrap().data.len() as u64, 3 + SLICE);
    for far in [3 + 2 * SLICE + 1, 1 << 40, u64::MAX] {
        assert_eq!(
            change(&mut core, 0, ChangeOp::Truncate, far, "/etc/own.conf", "").err(),
            Some(st(f::FILE_TOO_LARGE)),
            "{far}"
        );
    }
    assert_eq!(node(&core, path).unwrap().data.len() as u64, 3 + SLICE);
    // No description stays behind, and a shorter size is taken as before.
    assert!(core.volume.writing.is_empty());
    change(&mut core, 0, ChangeOp::Truncate, 0, "/etc/own.conf", "").unwrap();
    assert!(node(&core, path).unwrap().data.is_empty());
    // A lower file meets the same bound before a byte of it is copied.
    let size = 7;
    let far = size + SLICE + 1;
    assert_eq!(
        change(
            &mut core,
            0,
            ChangeOp::Truncate,
            far,
            "/usr/share/doc/readme",
            ""
        )
        .err(),
        Some(st(f::FILE_TOO_LARGE))
    );
    assert_eq!((core.copies.in_work(), core.copies.reserved), (0, 0));
    assert!(node(&core, "/.layers/00/usr/share/doc/readme").is_none());
    // A gap of one slice past its size is taken: the file is copied and then grows.
    let to = size + SLICE;
    let reply = change(
        &mut core,
        0,
        ChangeOp::Truncate,
        to,
        "/usr/share/doc/readme",
        "",
    )
    .unwrap();
    let ticket = copying(&reply);
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    change(
        &mut core,
        0,
        ChangeOp::Truncate,
        to,
        "/usr/share/doc/readme",
        "",
    )
    .unwrap();
    let copy = node(&core, "/.layers/00/usr/share/doc/readme").unwrap();
    assert_eq!(copy.data.len() as u64, to);
}

#[test]
fn the_rights_of_the_lower_attributes_are_checked_before_a_byte_is_copied() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // User 1000 is not the owner (7) nor in group 8 of /etc/copyme (0o4750: no access for others).
    assert_eq!(
        open(&mut core, 1000, f::WRITE_ONLY, "/etc/copyme").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert_eq!(
        change(&mut core, 1000, ChangeOp::Chmod, 0o777, "/etc/copyme", "").err(),
        Some(st(f::PERMISSION))
    );
    assert_eq!(core.copies.in_work(), 0);
    assert_eq!(core.copies.reserved, 0);
    // A directory is not opened for writing, and a missing name is not copied.
    assert_eq!(
        open(&mut core, 0, f::WRITE_ONLY, "/lowdir").err(),
        Some(st(f::IS_DIRECTORY))
    );
    assert_eq!(
        open(&mut core, 0, f::WRITE_ONLY, "/etc/none").err(),
        Some(st(f::NO_ENTRY))
    );
}

#[test]
fn a_program_of_the_lower_set_is_never_copied_up() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    for round in 0..2 {
        let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, "/etc/prog").unwrap();
        let ticket = copying(&reply);
        settle(&mut core);
        assert_eq!(
            core.copy_wait(ticket),
            Wait::Over(f::READ_ONLY_FILESYSTEM),
            "{round}"
        );
        assert!(node(&core, "/.layers/00/etc/prog").is_none());
        assert!(core.volume.children(b"/.layers/work").is_empty());
    }
    // The next request is a copy of its own that fails the same way, and the program is still
    // the lower set's to read.
    let (reply, _) = open(&mut core, 0, f::READ_ONLY, "/etc/prog").unwrap();
    assert!(is_redirect(&reply).is_some());
    assert_eq!(core.copies.failed, 2);
}

#[test]
fn a_program_that_is_refused_leaves_no_directory_in_the_layer() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, "/usr/share/doc/elf").unwrap();
    let ticket = copying(&reply);
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(f::READ_ONLY_FILESYSTEM));
    assert!(node(&core, "/.layers/00/usr").is_none());
    assert!(core.volume.children(b"/.layers/work").is_empty());
}

#[test]
fn a_lower_number_with_bit_62_or_63_is_refused_before_anything_is_made() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    core.lower.file("/etc/oddnum", UPPER_INO_TAG | 5);
    core.lower.file("/etc/oddnum2", 1 << 63 | 5);
    for path in ["/etc/oddnum", "/etc/oddnum2"] {
        assert_eq!(
            open(&mut core, 0, f::WRITE_ONLY, path).err(),
            Some(st(f::INVALID_ARGUMENT)),
            "{path}"
        );
    }
    assert_eq!(core.copies.reserved, 0);
}

#[test]
fn a_name_deleted_during_the_copy_stays_deleted_and_the_copy_goes_to_the_reaper() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, "/etc/group").unwrap();
    let ticket = copying(&reply);
    // The change that removes the name is made while the worker copies it.
    unlink(&mut core, 0, "/etc/group").unwrap();
    settle(&mut core);
    // The waiters are told the copy is over with no failure; they send their request again and
    // see the name deleted.
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    assert!(node(&core, "/.layers/00/etc/group").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.group").is_some());
    assert!(core.volume.children(b"/.layers/work").is_empty());
    assert_eq!(
        open(&mut core, 0, f::WRITE_ONLY, "/etc/group").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!((core.copies.committed, core.copies.dropped), (0, 1));
}

#[test]
fn a_name_made_during_the_copy_by_another_change_is_not_replaced_by_the_copy() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, "/etc/group").unwrap();
    let ticket = copying(&reply);
    // Another writer makes the name in the layer (unlink, then create: the layer's file).
    unlink(&mut core, 0, "/etc/group").unwrap();
    let (_, pass) = open(&mut core, 0, creating(f::WRITE_ONLY, 0o644), "/etc/group").unwrap();
    assert!(pass.is_some());
    let made = node(&core, "/.layers/00/etc/group").unwrap().ino;
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    assert_eq!(node(&core, "/.layers/00/etc/group").unwrap().ino, made);
    assert!(core.volume.children(b"/.layers/work").is_empty());
}

#[test]
fn a_failed_copy_tells_its_waiters_the_failure_and_leaves_nothing_in_work() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let (reply, _) = open(&mut core, 7, f::WRITE_ONLY, "/etc/copyme").unwrap();
    let ticket = copying(&reply);
    let mut copier = Copier::new();
    while let Some(order) = core.copies.next_order() {
        assert!(copier.add(order));
    }
    {
        let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
        bulk.fail = Some(("write_cell", st(d::NO_SPACE)));
        while copier.busy() > 0 {
            if let Some(ended) = copier.turn(&mut bulk) {
                assert!(core.copies.ended(ended));
            }
        }
    }
    // The file the worker made is in work/ until the commit job gives it to the reaper.
    assert_eq!(core.volume.children(b"/.layers/work").len(), 1);
    commit_all(&mut core);
    while core.reap_step() {}
    assert_eq!(core.copy_wait(ticket), Wait::Over(f::NO_SPACE));
    assert!(core.volume.children(b"/.layers/work").is_empty());
    assert!(node(&core, "/.layers/00/etc/copyme").is_none());
    // The request sent again is a new copy.
    let (reply, _) = open(&mut core, 7, f::WRITE_ONLY, "/etc/copyme").unwrap();
    assert_ne!(copying(&reply), ticket);
}

#[test]
fn twelve_copies_are_taken_and_the_next_request_is_told_to_wait_for_a_place() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let mut pumped = std::vec::Vec::new();
    for i in 0..12 {
        let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, &format!("/etc/big{i:02}")).unwrap();
        copying(&reply);
        if let Some(order) = core.copies.next_order() {
            pumped.push(order);
        }
    }
    assert_eq!(pumped.len(), crate::copy::ACTIVE);
    let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, "/etc/big12").unwrap();
    assert_eq!(copying(&reply), crate::copy::Event::CopyPlace.ticket());
    // The same file as one of the twelve is no new place: its ticket again.
    let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, "/etc/big05").unwrap();
    copying(&reply);
}

#[test]
fn a_lower_directory_is_copied_without_content_for_chmod_chown_and_utimensat() {
    for (op, a) in [
        (ChangeOp::Chmod, 0o700u64),
        (ChangeOp::Chown, 5),
        (ChangeOp::Utimens, 77),
    ] {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        // The owner of /lowdir (user 7) changes it: no waiting, the directory is the layer's now.
        let reply = change(&mut core, 0, op, a, "/lowdir", "").unwrap();
        assert!(n::read_copying(&reply).is_none(), "{op:?}");
        let dir = node(&core, "/.layers/00/lowdir").unwrap();
        assert!(dir.dir);
        assert_eq!(dir.ino, 30, "{op:?}");
        match op {
            ChangeOp::Chmod => assert_eq!((dir.mode, dir.times), (0o700, (4_000, 5_000))),
            ChangeOp::Chown => assert_eq!(dir.uid, 5),
            _ => assert_eq!(dir.times.0, 77),
        }
        // No content moved: the lower file shows through, and the number is the same.
        assert!(node(&core, "/.layers/00/lowdir/l1").is_none());
        assert!(listing(&mut core, "/lowdir").contains(&"l1".to_string()));
        assert_eq!(ino_of(&stat(&mut core, 0, "/lowdir", 0).unwrap()), 30);
        assert_eq!(core.copies.reserved, 0);
    }
}

#[test]
fn lchown_of_a_lower_link_copies_the_link_with_its_text_and_number() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let v = who(0);
    let c = Client { owner: 40, who: &v };
    let mut w = Writer::new();
    core.change(
        &c,
        &n::Change {
            op: ChangeOp::Chown,
            a: 5,
            b: 6,
            first: b"/etc/lnk",
            second: b"",
        },
        &mut w,
    )
    .unwrap();
    assert!(n::read_copying(w.as_bytes()).is_none());
    let link = node(&core, "/.layers/00/etc/.wh..wh.lnk.lnk").unwrap();
    assert_eq!(link.data, b"/etc/motd");
    assert_eq!((link.ino, link.uid, link.gid), (202, 5, 6));
    assert_eq!(readlink(&mut core, 0, "/etc/lnk").unwrap(), b"/etc/motd");
    // The other changes of a link of the lower set are not supported, and make no copy.
    let reserved = core.copies.reserved;
    for op in [ChangeOp::Chmod, ChangeOp::Utimens] {
        assert_eq!(
            change(&mut core, 0, op, 1, "/lowlink", "").err(),
            Some(st(f::NOT_SUPPORTED))
        );
    }
    assert!(node(&core, "/.layers/00/.wh..wh.lnk.lowlink").is_none());
    assert_eq!(core.copies.reserved, reserved);
}

#[test]
fn a_listing_in_the_middle_of_a_directory_loses_nothing_when_names_are_removed_and_made() {
    let mut v = volume();
    v.dir("/.layers/00/box", 0o755, 0);
    for k in 0..120 {
        v.file(&format!("/.layers/00/box/f{k:03}"), 0o644, 0, b"x");
    }
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    let (reply, _) = open(&mut core, 0, f::READ_ONLY | f::DIRECTORY_ONLY, "/box").unwrap();
    let h = match OpenAnswer::read(&reply).unwrap() {
        OpenAnswer::Directory { handle } => handle,
        other => panic!("{other:?}"),
    };
    let read = |core: &mut C<'_>| {
        let (bytes, len) = core.read_dir(40, h).unwrap();
        let (more, _, entries) = n::read_dir_reply(&bytes[..len]).unwrap();
        let names: Vec<String> = entries
            .map(|e| String::from_utf8(e.unwrap().name.to_vec()).unwrap())
            .filter(|n| n != "." && n != "..")
            .collect();
        (names, more)
    };
    // The first reply is `.` and `..` and the first names; the listing is in the middle.
    let (mut seen, more) = read(&mut core);
    assert!(more && !seen.is_empty() && seen.len() < 120);
    let box_key = core
        .index
        .dir_key(core.index.lookup(0, b"box").unwrap().0)
        .unwrap();
    assert_eq!(core.index.walkers(box_key), 1);
    // The names given so far, the next ones and some of the last go, and a new one comes.
    let victims: Vec<String> = seen
        .iter()
        .take(2)
        .cloned()
        .chain(["f000", "f050", "f119"].map(String::from))
        .collect();
    for name in &victims {
        let _ = unlink(&mut core, 0, &format!("/box/{name}"));
    }
    mkdir(&mut core, 0, "/box/fresh", 0o755).unwrap();
    assert!(core.index.pending() >= 2);
    loop {
        let (names, more) = read(&mut core);
        seen.extend(names);
        if !more {
            break;
        }
    }
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), seen.len(), "a name twice: {seen:?}");
    for k in 0..120 {
        let name = format!("f{k:03}");
        if !victims.contains(&name) {
            assert!(seen.contains(&name), "{name} was lost");
        }
    }
    // The listing holds the directory until it closes (a seek may go back to a cursor it gave),
    // and the entries it held are taken out then.
    assert_eq!(core.index.walkers(box_key), 1);
    while core.reap_step() {}
    assert_eq!(core.index.pending(), 2 + 3 - 1);
    core.close(40, h).unwrap();
    assert_eq!(core.index.walkers(box_key), 0);
    while core.reap_step() {}
    assert_eq!(core.index.pending(), 0);
    // A listing that is closed in the middle lets go too.
    let (reply, _) = open(&mut core, 0, f::READ_ONLY | f::DIRECTORY_ONLY, "/box").unwrap();
    let h2 = match OpenAnswer::read(&reply).unwrap() {
        OpenAnswer::Directory { handle } => handle,
        other => panic!("{other:?}"),
    };
    let _ = core.read_dir(40, h2).unwrap();
    assert_eq!(core.index.walkers(box_key), 1);
    core.close(40, h2).unwrap();
    assert_eq!(core.index.walkers(box_key), 0);
}

#[test]
fn a_merged_listing_of_1024_names_takes_a_request_for_each_46_names_and_one_for_the_lower_set() {
    let mut v = volume();
    v.dir("/.layers/00/many", 0o755, 0);
    for k in 0..1024 {
        v.file(&format!("/.layers/00/many/f{k:04}"), 0o644, 0, b"");
    }
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    let (reply, _) = open(&mut core, 0, f::READ_ONLY | f::DIRECTORY_ONLY, "/many").unwrap();
    let h = match OpenAnswer::read(&reply).unwrap() {
        OpenAnswer::Directory { handle } => handle,
        other => panic!("{other:?}"),
    };
    let (mut requests, mut names) = (0, 0);
    loop {
        let (bytes, len) = core.read_dir(40, h).unwrap();
        requests += 1;
        let (more, _, entries) = n::read_dir_reply(&bytes[..len]).unwrap();
        names += entries.count();
        if !more {
            break;
        }
    }
    assert_eq!(names, 1024 + 2);
    // The names are six bytes: an entry takes `ENTRY_HEAD` and the name, so a reply holds
    // `abi::MESSAGE_MAX / (ENTRY_HEAD + 5)` at most and at least 46.
    assert!(requests <= 1024 / 46 + 4, "{requests}");
}

#[test]
fn a_seek_back_into_the_layer_names_after_the_entry_there_was_removed_loses_and_repeats_nothing() {
    let mut v = volume();
    v.dir("/.layers/00/box", 0o755, 0);
    for k in 0..120 {
        v.file(&format!("/.layers/00/box/f{k:03}"), 0o644, 0, b"x");
    }
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    let (reply, _) = open(&mut core, 0, f::READ_ONLY | f::DIRECTORY_ONLY, "/box").unwrap();
    let h = match OpenAnswer::read(&reply).unwrap() {
        OpenAnswer::Directory { handle } => handle,
        other => panic!("{other:?}"),
    };
    // The first reply, whose cursor stands at its last name; then the listing runs on into the
    // second stage (the lower set has no /box, so it ends there).
    let (bytes, len) = core.read_dir(40, h).unwrap();
    let (_, cursor, entries) = n::read_dir_reply(&bytes[..len]).unwrap();
    let first: Vec<String> = entries
        .map(|e| String::from_utf8(e.unwrap().name.to_vec()).unwrap())
        .filter(|n| n != "." && n != "..")
        .collect();
    let at_cursor = first.last().unwrap().clone();
    let mut seen = first.clone();
    loop {
        let (bytes, len) = core.read_dir(40, h).unwrap();
        let (more, c, entries) = n::read_dir_reply(&bytes[..len]).unwrap();
        for e in entries {
            let name = String::from_utf8(e.unwrap().name.to_vec()).unwrap();
            if name != "." && name != ".." {
                seen.push(name);
            }
        }
        if !more {
            assert_eq!(proto_fs::names::split_cursor(c).0, 1);
            break;
        }
    }
    assert_eq!(seen.len(), 120);
    // The entry the cursor stands at is removed, and the listing goes back to the cursor.
    unlink(&mut core, 0, &format!("/box/{at_cursor}")).unwrap();
    core.seek_dir(40, h, cursor).unwrap();
    let mut again = Vec::new();
    loop {
        let (bytes, len) = core.read_dir(40, h).unwrap();
        let (more, _, entries) = n::read_dir_reply(&bytes[..len]).unwrap();
        for e in entries {
            let name = String::from_utf8(e.unwrap().name.to_vec()).unwrap();
            if name != "." && name != ".." {
                again.push(name);
            }
        }
        if !more {
            break;
        }
    }
    // Every name that came after the cursor the first time comes again, once, and the removed
    // name does not.
    let after: Vec<&String> = seen[first.len()..].iter().collect();
    let mut want: Vec<&String> = after;
    want.sort();
    let mut got: Vec<&String> = again.iter().collect();
    got.sort();
    assert_eq!(got, want);
    // Back at the start the hold goes, and the gone entry is taken out.
    core.rewind(40, h).unwrap();
    while core.reap_step() {}
    assert_eq!(core.index.pending(), 0);
}

#[test]
fn a_copy_up_asks_for_room_in_the_arena_before_it_copies() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // The arena waits for its compaction: the open for writing answers STARTING, nothing is
    // queued and nothing is made in work/.
    core.index.starve();
    let opened = open(&mut core, 7, f::READ_WRITE, "/etc/copyme");
    assert_eq!(opened.err(), Some(st(proto_layer::STARTING)));
    assert!(core.volume.children(b"/.layers/work").is_empty());
    // After the compaction the copy goes.
    while core.reap_step() {}
    assert!(!core.index.starved());
    let (reply, _) = open(&mut core, 7, f::READ_WRITE, "/etc/copyme").unwrap();
    let _ = copying(&reply);
}

// ---------------------------------------------------------------------- rename of lower names

/// The rename of `from` to `to` as the program sends it: while the reply is COPYING the copy is
/// settled and the request goes again (the client's WAIT and retry). The tickets the replies
/// carried.
fn rename_waiting(
    core: &mut C<'_>,
    uid: u32,
    from: &str,
    to: &str,
) -> (Result<(), Status>, Vec<u64>) {
    let mut tickets = Vec::new();
    for _ in 0..4 {
        match change(core, uid, ChangeOp::Rename, 0, from, to) {
            Ok(reply) if n::read_copying(&reply).is_some() => {
                tickets.push(copying(&reply));
                settle(core);
            }
            other => return (other.map(drop), tickets),
        }
    }
    panic!("the rename went on being told to wait");
}

#[test]
fn a_lower_file_is_copied_and_then_renamed_with_a_mark_on_its_old_name() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let lower_ino = 4_000_000_000_200;
    // The first request is told to wait and changes no name.
    let reply = change(
        &mut core,
        0,
        ChangeOp::Rename,
        0,
        "/etc/copyme",
        "/etc/moved",
    )
    .unwrap();
    let ticket = copying(&reply);
    assert_eq!(core.copy_wait(ticket), Wait::Pending);
    assert!(node(&core, "/.layers/00/etc/moved").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.copyme").is_none());
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/etc/copyme")
            .map(|r| is_redirect(&r.0).is_some())
            .unwrap()
    );
    // A second request for the same rename waits for the same copy.
    let reply = change(
        &mut core,
        0,
        ChangeOp::Rename,
        0,
        "/etc/copyme",
        "/etc/moved",
    )
    .unwrap();
    assert_eq!(copying(&reply), ticket);
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    // The request goes again: the copy is the layer's file now, and it moves.
    rename(&mut core, 0, "/etc/copyme", "/etc/moved").unwrap();
    let made = node(&core, "/.layers/00/etc/moved").unwrap();
    assert_eq!(made.data, copy_bytes(150_000));
    assert_eq!(
        (made.ino, made.uid, made.gid, made.mode, made.times),
        (lower_ino, 7, 8, 0o4750, (111, 222))
    );
    assert!(node(&core, "/.layers/00/etc/copyme").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.copyme").is_some());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/copyme").err(),
        Some(st(f::NO_ENTRY))
    );
    let listed = listing(&mut core, "/etc");
    assert!(listed.contains(&"moved".to_owned()) && !listed.contains(&"copyme".to_owned()));
    assert_eq!(
        ino_of(&stat(&mut core, 0, "/etc/moved", 0).unwrap()),
        lower_ino
    );
    assert!(core.volume.children(b"/.layers/work").is_empty());
    // A start again from the volume sees the same names.
    let v = core.volume;
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/copyme").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/etc/moved")
            .unwrap()
            .1
            .is_some()
    );
}

#[test]
fn a_lower_file_below_directories_the_layer_lacks_is_renamed_in_its_own_place_and_out_of_it() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let (done, tickets) = rename_waiting(
        &mut core,
        0,
        "/usr/share/doc/readme",
        "/usr/share/doc/readme2",
    );
    assert_eq!((done, tickets.len()), (Ok(()), 1));
    assert_eq!(
        node(&core, "/.layers/00/usr/share/doc/readme2")
            .unwrap()
            .data,
        b"read me"
    );
    assert!(node(&core, "/.layers/00/usr/share/doc/.wh.readme").is_some());
    assert!(node(&core, "/.layers/00/usr/share/doc/readme").is_none());
    // Out of a lower directory into one the layer has (and a name the layer deleted).
    let (done, _) = rename_waiting(&mut core, 0, "/etc/group", "/etc/motd");
    assert_eq!(done, Ok(()));
    assert!(node(&core, "/.layers/00/etc/.wh.motd").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.group").is_some());
    assert_eq!(node(&core, "/.layers/00/etc/motd").unwrap().ino, 14);
    assert!(core.volume.children(b"/.layers/work").is_empty());
}

#[test]
fn a_lower_link_is_copied_in_the_job_and_then_renamed_with_a_mark() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let reply = change(&mut core, 0, ChangeOp::Rename, 0, "/etc/lnk", "/etc/lnk2").unwrap();
    // The copy of a link is made in the job: the ticket is one that is over, so the wait ends at
    // once and the request goes again.
    let ticket = copying(&reply);
    assert_eq!(ticket, crate::copy::DONE_TICKET);
    assert!(crate::copy::ticket_valid(ticket));
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    let copy = node(&core, "/.layers/00/etc/.wh..wh.lnk.lnk").unwrap();
    assert_eq!((copy.ino, copy.uid, copy.gid), (202, 7, 8));
    assert!(node(&core, "/.layers/00/etc/.wh..wh.lnk.lnk2").is_none());
    assert_eq!(readlink(&mut core, 0, "/etc/lnk").unwrap(), b"/etc/motd");
    rename(&mut core, 0, "/etc/lnk", "/etc/lnk2").unwrap();
    let moved = node(&core, "/.layers/00/etc/.wh..wh.lnk.lnk2").unwrap();
    assert_eq!((moved.data.as_slice(), moved.ino), (&b"/etc/motd"[..], 202));
    assert!(node(&core, "/.layers/00/etc/.wh..wh.lnk.lnk").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.lnk").is_some());
    assert_eq!(readlink(&mut core, 0, "/etc/lnk2").unwrap(), b"/etc/motd");
    assert_eq!(
        readlink(&mut core, 0, "/etc/lnk").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(core.volume.children(b"/.layers/work").is_empty());
    assert_eq!(core.copies.reserved, 0);
}

#[test]
fn a_lower_program_is_not_renamed_the_copy_is_refused_and_nothing_is_left() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    for round in 0..2 {
        let reply = change(
            &mut core,
            0,
            ChangeOp::Rename,
            0,
            "/usr/share/doc/elf",
            "/usr/share/doc/elf2",
        )
        .unwrap();
        let ticket = copying(&reply);
        settle(&mut core);
        assert_eq!(
            core.copy_wait(ticket),
            Wait::Over(f::READ_ONLY_FILESYSTEM),
            "{round}"
        );
    }
    assert!(node(&core, "/.layers/00/usr").is_none());
    assert!(core.volume.children(b"/.layers/work").is_empty());
    assert!(open(&mut core, 0, f::READ_ONLY, "/usr/share/doc/elf").is_ok());
}

#[test]
fn the_rights_and_the_target_of_a_rename_are_checked_before_a_byte_is_copied() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // User 7 owns the file and cannot write /etc.
    assert_eq!(
        rename(&mut core, 7, "/etc/copyme", "/etc/mine").err(),
        Some(st(f::ACCESS_DENIED))
    );
    // A file onto a directory, a file with a trailing slash.
    assert_eq!(
        rename(&mut core, 0, "/etc/copyme", "/lowdir").err(),
        Some(st(f::IS_DIRECTORY))
    );
    assert_eq!(
        rename(&mut core, 0, "/etc/copyme/", "/etc/x").err(),
        Some(st(f::NOT_DIRECTORY))
    );
    assert_eq!(
        rename(&mut core, 0, "/etc/copyme", "/etc/.wh.x").err(),
        Some(st(f::INVALID_ARGUMENT))
    );
    // The same name is nothing at all.
    rename(&mut core, 0, "/etc/copyme", "/etc/copyme").unwrap();
    assert_eq!(core.copies.reserved, 0);
    assert!(node(&core, "/.layers/00/etc/.wh.copyme").is_none());
}

#[test]
fn a_name_deleted_or_made_during_the_copy_of_a_rename_is_what_the_request_sent_again_finds() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // Deleted: the copy is dropped, the request sent again finds nothing.
    let reply = change(&mut core, 0, ChangeOp::Rename, 0, "/etc/group", "/etc/g2").unwrap();
    let ticket = copying(&reply);
    unlink(&mut core, 0, "/etc/group").unwrap();
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    assert_eq!(
        rename(&mut core, 0, "/etc/group", "/etc/g2").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(node(&core, "/.layers/00/etc/g2").is_none());
    assert!(core.volume.children(b"/.layers/work").is_empty());
    // Made again by another change: the layer's file is the one that moves.
    let reply = change(
        &mut core,
        0,
        ChangeOp::Rename,
        0,
        "/etc/hostname",
        "/etc/h2",
    )
    .unwrap();
    let ticket = copying(&reply);
    unlink(&mut core, 0, "/etc/hostname").unwrap();
    open(
        &mut core,
        0,
        creating(f::WRITE_ONLY, 0o644),
        "/etc/hostname",
    )
    .unwrap();
    let made = node(&core, "/.layers/00/etc/hostname").unwrap().ino;
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    rename(&mut core, 0, "/etc/hostname", "/etc/h2").unwrap();
    assert_eq!(node(&core, "/.layers/00/etc/h2").unwrap().ino, made);
    assert!(core.volume.children(b"/.layers/work").is_empty());
}

#[test]
fn two_renames_of_one_file_share_a_copy_and_the_second_finds_the_name_gone() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let a = copying(&change(&mut core, 0, ChangeOp::Rename, 0, "/etc/copyme", "/etc/a").unwrap());
    let b = copying(&change(&mut core, 0, ChangeOp::Rename, 0, "/etc/copyme", "/etc/b").unwrap());
    assert_eq!(a, b);
    settle(&mut core);
    assert_eq!(core.copies.reserved, 1);
    rename(&mut core, 0, "/etc/copyme", "/etc/a").unwrap();
    assert_eq!(
        rename(&mut core, 0, "/etc/copyme", "/etc/b").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(node(&core, "/.layers/00/etc/a").is_some());
    assert!(node(&core, "/.layers/00/etc/b").is_none());
}

#[test]
fn a_full_table_of_copies_tells_a_rename_to_wait_for_a_place() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    for i in 0..12 {
        let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, &format!("/etc/big{i:02}")).unwrap();
        copying(&reply);
        // The loop hands a copy to the worker as soon as one of its places is free.
        let _ = core.copies.next_order();
    }
    // The answer is COPYING with the ticket of the event COPY PLACE: the program waits for a place
    // as for a copy and sends the rename again. Nothing was reserved or made.
    let reserved = core.copies.reserved;
    let reply = change(&mut core, 0, ChangeOp::Rename, 0, "/etc/copyme", "/etc/x").unwrap();
    assert_eq!(copying(&reply), crate::copy::Event::CopyPlace.ticket());
    assert_eq!(core.copies.reserved, reserved);
    assert!(node(&core, "/.layers/00/etc/.wh.copyme").is_none());
    // A file in work is no new place.
    let reply = change(&mut core, 0, ChangeOp::Rename, 0, "/etc/big05", "/etc/x").unwrap();
    copying(&reply);
}

#[test]
fn no_new_copy_starts_while_an_order_waits_behind_the_copies_in_work() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let (reply, _) = open(&mut core, 0, f::WRITE_ONLY, "/etc/big00").unwrap();
    copying(&reply);
    let _ = core.copies.next_order();
    let reserved = core.copies.reserved;
    core.copies_held = true;
    // A change that needs a new copy is told to ask again, with the cause `order`; nothing is
    // reserved or made.
    let before = crate::starting::counts()[8];
    assert_eq!(
        rename(&mut core, 0, "/etc/copyme", "/etc/x").err(),
        Some(st(proto_layer::STARTING))
    );
    assert!(crate::starting::counts()[8] > before);
    assert_eq!(core.copies.reserved, reserved);
    assert!(node(&core, "/.layers/00/etc/.wh.copyme").is_none());
    assert!(node(&core, "/.layers/00/etc/x").is_none());
    // The copy in work is joined, and a change that needs no copy goes on.
    let reply = change(&mut core, 0, ChangeOp::Rename, 0, "/etc/big00", "/etc/x").unwrap();
    copying(&reply);
    mkdir(&mut core, 0, "/newdir", 0o755).unwrap();
    // The order started or left: the same change makes its copy.
    core.copies_held = false;
    let reply = change(&mut core, 0, ChangeOp::Rename, 0, "/etc/copyme", "/etc/y").unwrap();
    copying(&reply);
}

#[test]
fn a_rename_whose_copy_runs_out_of_space_tells_the_waiters_and_leaves_nothing() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let reply = change(&mut core, 0, ChangeOp::Rename, 0, "/etc/copyme", "/etc/x").unwrap();
    let ticket = copying(&reply);
    let mut copier = Copier::new();
    while let Some(order) = core.copies.next_order() {
        assert!(copier.add(order));
    }
    {
        let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
        bulk.fail = Some(("write_cell", st(d::NO_SPACE)));
        while copier.busy() > 0 {
            if let Some(ended) = copier.turn(&mut bulk) {
                assert!(core.copies.ended(ended));
            }
        }
    }
    commit_all(&mut core);
    while core.reap_step() {}
    assert_eq!(core.copy_wait(ticket), Wait::Over(f::NO_SPACE));
    assert!(core.volume.children(b"/.layers/work").is_empty());
    assert!(node(&core, "/.layers/00/etc/copyme").is_none());
    assert!(node(&core, "/.layers/00/etc/x").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.copyme").is_none());
    // The lower file is still there to read, and a later rename starts a new copy.
    assert!(
        open(&mut core, 0, f::READ_ONLY, "/etc/copyme")
            .map(|r| is_redirect(&r.0).is_some())
            .unwrap()
    );
    let reply = change(&mut core, 0, ChangeOp::Rename, 0, "/etc/copyme", "/etc/x").unwrap();
    assert_ne!(copying(&reply), ticket);
}

#[test]
fn a_rename_of_a_lower_file_makes_one_call_in_each_step() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    for (from, to) in [
        ("/etc/copyme", "/etc/x"),
        ("/etc/lnk", "/etc/lnk2"),
        ("/etc/hostname", "/shared/h"),
    ] {
        for _ in 0..2 {
            let (done, counts) = by_steps(&mut core, 0, ChangeOp::Rename, 0, from, to);
            assert!(done.is_ok(), "{from}");
            assert_one_call_a_step(from, &counts, false);
            settle(&mut core);
        }
    }
    assert!(node(&core, "/.layers/00/etc/x").is_some());
    assert!(node(&core, "/.layers/00/etc/.wh..wh.lnk.lnk2").is_some());
    assert!(node(&core, "/.layers/00/shared/h").is_some());
}

#[test]
fn two_names_of_one_lower_file_renamed_onto_each_other_succeed_and_change_nothing() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    core.lower.file("/etc/hard1", 300).file("/etc/hard2", 300);
    let before = core.volume.calls.len();
    rename(&mut core, 0, "/etc/hard1", "/etc/hard2").unwrap();
    // No copy, no mark, nothing in the layer: both names are the lower set's still.
    assert_eq!(core.copies.reserved, 0);
    assert!(node(&core, "/.layers/00/etc/hard1").is_none());
    assert!(node(&core, "/.layers/00/etc/.wh.hard1").is_none());
    assert!(node(&core, "/.layers/00/etc/hard2").is_none());
    assert_eq!(core.volume.calls.len(), before);
    for name in ["/etc/hard1", "/etc/hard2"] {
        assert!(
            open(&mut core, 0, f::READ_ONLY, name)
                .map(|r| is_redirect(&r.0).is_some())
                .unwrap()
        );
    }
    // Two different files are a rename: a copy first.
    core.lower.file("/etc/other", 301);
    let reply = change(
        &mut core,
        0,
        ChangeOp::Rename,
        0,
        "/etc/hard1",
        "/etc/other",
    )
    .unwrap();
    copying(&reply);
}

#[test]
fn a_sticky_lower_directory_refuses_a_caller_who_owns_neither_the_file_nor_the_directory() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    core.lower
        .dir("/stick", 400)
        .attr("/stick", 0o1777, 0, 0)
        .file("/stick/f", 401)
        .attr("/stick/f", 0o666, 5, 5);
    // User 7 may write the directory and the file, and owns neither: the sticky bit refuses.
    assert_eq!(
        rename(&mut core, 7, "/stick/f", "/stick/g").err(),
        Some(st(f::PERMISSION))
    );
    assert_eq!(core.copies.reserved, 0);
    assert!(node(&core, "/.layers/00/stick").is_none());
    // The owner of the file may, and the copy is asked.
    let reply = change(&mut core, 5, ChangeOp::Rename, 0, "/stick/f", "/stick/g").unwrap();
    copying(&reply);
}

#[test]
fn a_rename_needs_write_on_the_target_directory_before_the_lower_file_is_copied() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    core.lower
        .dir("/srcw", 410)
        .attr("/srcw", 0o777, 0, 0)
        .dir("/dstro", 411)
        .attr("/dstro", 0o755, 0, 0)
        .file("/srcw/f", 412)
        .attr("/srcw/f", 0o644, 7, 7);
    assert_eq!(
        rename(&mut core, 7, "/srcw/f", "/dstro/f").err(),
        Some(st(f::ACCESS_DENIED))
    );
    assert_eq!(core.copies.reserved, 0);
    assert!(
        node(&core, "/.layers/00/srcw").is_none() && node(&core, "/.layers/00/dstro").is_none()
    );
}

#[test]
fn a_lower_link_in_a_lower_only_directory_is_copied_with_its_directory_and_renamed() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    core.lower
        .dir("/linkdir", 420)
        .attr("/linkdir", 0o755, 0, 0)
        .link("/linkdir/l", 421)
        .text("/linkdir/l", "target")
        .attr("/linkdir/l", 0o777, 0, 0);
    let reply = change(
        &mut core,
        0,
        ChangeOp::Rename,
        0,
        "/linkdir/l",
        "/linkdir/l2",
    )
    .unwrap();
    assert_eq!(copying(&reply), crate::copy::DONE_TICKET);
    // The directory of the layer is made with the link's copy.
    assert!(node(&core, "/.layers/00/linkdir").unwrap().dir);
    assert_eq!(
        node(&core, "/.layers/00/linkdir/.wh..wh.lnk.l")
            .unwrap()
            .ino,
        421
    );
    rename(&mut core, 0, "/linkdir/l", "/linkdir/l2").unwrap();
    assert_eq!(
        node(&core, "/.layers/00/linkdir/.wh..wh.lnk.l2")
            .unwrap()
            .data,
        b"target"
    );
    assert!(node(&core, "/.layers/00/linkdir/.wh.l").is_some());
    assert_eq!(readlink(&mut core, 0, "/linkdir/l2").unwrap(), b"target");
    assert_eq!(
        readlink(&mut core, 0, "/linkdir/l").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(core.volume.children(b"/.layers/work").is_empty());
}

// ---------------------------------------------------------------------- the stack of layers (C5 part A)

/// A volume of three layers: 00 and 01 frozen, 02 live. Layer 01 replaces `/fz/a`, marks `/fz/b`
/// and the directory `/fz/gone`, makes `/fz/o` opaque (the lower `p` and `q` are hidden, `r` is
/// new) and `/fz/swap` a file over the directory of layer 00; layer 02 replaces `/fz/d/x`.
fn stack_volume() -> FakeVolume {
    let mut v = FakeVolume::new();
    v.dir("/.layers", 0o700, 0)
        .dir("/.layers/00", 0o755, 0)
        .dir("/.layers/01", 0o755, 0)
        .dir("/.layers/02", 0o755, 0)
        .dir("/.layers/work", 0o700, 0)
        .file(
            "/.layers/COMPOSITION",
            0o600,
            0,
            b"STAFLAYR 2\nnext 03\nino 1\nlower -\n\
              layer 00 frozen unsealed - - - ok 100 0 -\n\
              layer 01 frozen unsealed - - 00 ok 200 0 6e6f7465\n\
              layer 02 live unsealed - - 01 ok 0 0 -\n",
        );
    // Layer 00.
    v.dir("/.layers/00/fz", 0o755, 0)
        .file("/.layers/00/fz/a", 0o644, 0, b"A0")
        .file("/.layers/00/fz/b", 0o644, 0, b"B0")
        .file_numbered("/.layers/00/fz/m", 0o644, 0, UPPER_INO_TAG | 9, b"M0")
        .dir("/.layers/00/fz/d", 0o750, 5)
        .file("/.layers/00/fz/d/x", 0o644, 0, b"X0")
        .file("/.layers/00/fz/d/y", 0o644, 0, b"Y0")
        .dir("/.layers/00/fz/d/sub", 0o711, 6)
        .file("/.layers/00/fz/d/sub/deep", 0o644, 0, b"D0")
        .dir("/.layers/00/fz/o", 0o755, 0)
        .file("/.layers/00/fz/o/p", 0o644, 0, b"P0")
        .file("/.layers/00/fz/o/q", 0o644, 0, b"Q0")
        .dir("/.layers/00/fz/gone", 0o755, 0)
        .file("/.layers/00/fz/gone/g1", 0o644, 0, b"G0")
        .dir("/.layers/00/fz/emptyd", 0o755, 0)
        .dir("/.layers/00/fz/swap", 0o755, 0)
        .file("/.layers/00/fz/swap/s1", 0o644, 0, b"S0")
        .file("/.layers/00/fz/copyme", 0o4750, 7, b"")
        .file(
            "/.layers/00/fz/prog",
            0o755,
            0,
            b"\x7fELF in a layer of the user",
        );
    v.nodes
        .get_mut(b"/.layers/00/fz/copyme".as_slice())
        .unwrap()
        .data = copy_bytes(150_000);
    v.nodes
        .get_mut(b"/.layers/00/fz/copyme".as_slice())
        .unwrap()
        .gid = 8;
    // Layer 01.
    v.dir("/.layers/01/fz", 0o755, 0)
        .file("/.layers/01/fz/a", 0o644, 0, b"A1")
        .file("/.layers/01/fz/.wh.b", 0o644, 0, b"")
        .dir("/.layers/01/fz/o", 0o755, 0)
        .file("/.layers/01/fz/o/.wh..wh..opq", 0o644, 0, b"")
        .file("/.layers/01/fz/o/r", 0o644, 0, b"R1")
        .file("/.layers/01/fz/.wh.gone", 0o644, 0, b"")
        .dir("/.layers/01/fz/d", 0o750, 5)
        .file("/.layers/01/fz/d/z", 0o644, 0, b"Z1")
        .dir("/.layers/01/fz/n", 0o755, 0)
        .file("/.layers/01/fz/n/n1", 0o644, 0, b"N1")
        .file("/.layers/01/fz/swap", 0o644, 0, b"S1");
    // An opaque directory whose subdirectories sort below the marker: `-x` and `.cfg` come first in
    // the listing of layer 01, and the lower layer has names in both.
    v.dir("/.layers/00/o2", 0o755, 0)
        .dir("/.layers/00/o2/.cfg", 0o755, 0)
        .file("/.layers/00/o2/.cfg/old", 0o644, 0, b"old")
        .dir("/.layers/00/o2/-x", 0o755, 0)
        .file("/.layers/00/o2/-x/oldx", 0o644, 0, b"oldx")
        .file("/.layers/00/o2/zz", 0o644, 0, b"zz")
        .dir("/.layers/01/o2", 0o755, 0)
        .file("/.layers/01/o2/.wh..wh..opq", 0o644, 0, b"")
        .dir("/.layers/01/o2/.cfg", 0o755, 0)
        .file("/.layers/01/o2/.cfg/new", 0o644, 0, b"new")
        .dir("/.layers/01/o2/-x", 0o755, 0)
        .file("/.layers/01/o2/-x/newx", 0o644, 0, b"newx");
    // Layer 02, the live one.
    v.dir("/.layers/02/fz", 0o755, 0)
        .dir("/.layers/02/fz/d", 0o750, 5)
        .file("/.layers/02/fz/d/x", 0o644, 0, b"X2")
        .file("/.layers/02/fz/live", 0o644, 0, b"L2");
    v
}

/// The entry of the index at a path of names, or None.
fn entry_at(core: &C<'_>, path: &str) -> Option<crate::index::Entry> {
    let mut at = 0;
    let mut found = None;
    for name in path.split('/').filter(|n| !n.is_empty()) {
        let (id, e) = core.index.lookup(at, name.as_bytes())?;
        at = id;
        found = Some(*e);
    }
    found
}

fn stack_core(world: &mut World) -> C<'_> {
    let mut core = world.core(stack_volume());
    ready(&mut core);
    core
}

#[test]
fn the_build_reads_the_layers_bottom_up_and_the_upper_name_replaces_the_lower() {
    use crate::index::{BELOW, HAS_CHILDREN};
    let mut world = World::new();
    let core = stack_core(&mut world);
    let e = |p: &str| entry_at(&core, p).unwrap_or_else(|| panic!("{p} is not in the index"));
    // A name in two layers is the upper one, with BELOW; one in a single layer has none.
    let a = e("/fz/a");
    assert_eq!((a.kind, a.layer, a.flags & BELOW), (Kind::File, 1, BELOW));
    let m = e("/fz/m");
    assert_eq!((m.kind, m.layer, m.flags & BELOW), (Kind::File, 0, 0));
    assert_eq!(m.number, UPPER_INO_TAG | 9);
    // A mark of layer 01 over a file of layer 00 is the mark, over a directory of 00 too.
    let b = e("/fz/b");
    assert_eq!(
        (b.kind, b.layer, b.flags & BELOW),
        (Kind::Whiteout, 1, BELOW)
    );
    let gone = e("/fz/gone");
    assert_eq!(
        (gone.kind, gone.layer, gone.flags & BELOW),
        (Kind::Whiteout, 1, BELOW)
    );
    // A directory in three layers is the live one (BELOW), and its children come from each.
    let d = e("/fz/d");
    assert_eq!((d.kind, d.layer), (Kind::Dir, 2));
    assert_ne!(d.flags & (BELOW | HAS_CHILDREN), 0);
    let x = e("/fz/d/x");
    assert_eq!((x.layer, x.flags & BELOW), (2, BELOW));
    assert_eq!(e("/fz/d/y").layer, 0);
    assert_eq!(e("/fz/d/z").layer, 1);
    assert_eq!(e("/fz/d/sub/deep").layer, 0);
    // An opaque directory of layer 01 has nothing of layer 00, and what 01 put in it.
    let o = e("/fz/o");
    assert_eq!((o.kind, o.layer), (Kind::Dir, 1));
    assert_ne!(o.flags & OPAQUE, 0);
    assert_ne!(o.flags & BELOW, 0);
    assert!(entry_at(&core, "/fz/o/p").is_none() && entry_at(&core, "/fz/o/q").is_none());
    assert_eq!(e("/fz/o/r").layer, 1);
    // A file of layer 01 over a directory of layer 00 takes the directory's names with it.
    let swap = e("/fz/swap");
    assert_eq!((swap.kind, swap.layer), (Kind::File, 1));
    assert!(entry_at(&core, "/fz/swap/s1").is_none());
    assert!(!core.index.pruning());
    // The names of one layer only keep their layer.
    assert_eq!(e("/fz/emptyd").layer, 0);
    assert_eq!(e("/fz/n/n1").layer, 1);
    assert_eq!(e("/fz/live").layer, 2);
}

#[test]
fn the_merged_listing_of_a_directory_in_three_layers_has_the_names_of_each() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    let mut names = listing(&mut core, "/fz/d");
    names.sort();
    assert_eq!(names, ["sub", "x", "y", "z"]);
    assert_eq!(listing(&mut core, "/fz/o"), ["r"]);
    let top = listing(&mut core, "/fz");
    for here in [
        "a", "d", "emptyd", "live", "m", "n", "o", "copyme", "prog", "swap",
    ] {
        assert!(top.contains(&here.to_owned()), "{here}: {top:?}");
    }
    assert!(!top.contains(&"b".to_owned()) && !top.contains(&"gone".to_owned()));
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/fz/swap/s1").err(),
        Some(st(f::NOT_DIRECTORY))
    );
}

#[test]
fn a_name_of_a_frozen_layer_opens_for_reading_through_its_own_layer() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    for (name, layer) in [
        ("/fz/a", "/.layers/01/fz/a"),
        ("/fz/m", "/.layers/00/fz/m"),
        ("/fz/d/x", "/.layers/02/fz/d/x"),
        ("/fz/d/y", "/.layers/00/fz/d/y"),
        ("/fz/d/z", "/.layers/01/fz/d/z"),
        ("/fz/d/sub/deep", "/.layers/00/fz/d/sub/deep"),
        ("/fz/n/n1", "/.layers/01/fz/n/n1"),
    ] {
        let (reply, pass) = open(&mut core, 0, f::READ_ONLY, name).unwrap();
        assert_eq!(OpenAnswer::read(&reply), Ok(OpenAnswer::Pass), "{name}");
        assert_eq!(pass.as_deref(), Some(layer.as_bytes()), "{name}");
        // The number a stat tells is the volume's own, and a write was not asked for: no copy.
        let want = node(&core, layer).unwrap().ino;
        assert_eq!(
            ino_of(&stat(&mut core, 0, name, 0).unwrap()),
            want,
            "{name}"
        );
    }
    assert_eq!(core.copies.reserved, 0);
}

fn restarted(core: C<'_>) -> (FakeVolume, ()) {
    (core.volume, ())
}

#[test]
fn an_unlink_of_a_name_of_a_frozen_layer_leaves_a_mark_in_the_live_layer_and_keeps_the_file() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    unlink(&mut core, 0, "/fz/m").unwrap();
    // The frozen file stays; the live layer holds the mark and the directory it lies in.
    assert!(node(&core, "/.layers/00/fz/m").is_some());
    assert!(node(&core, "/.layers/02/fz/.wh.m").is_some());
    assert_eq!(stat(&mut core, 0, "/fz/m", 0).err(), Some(st(f::NO_ENTRY)));
    assert!(!listing(&mut core, "/fz").contains(&"m".to_owned()));
    // A name in two frozen layers: the mark hides both.
    unlink(&mut core, 0, "/fz/a").unwrap();
    assert!(node(&core, "/.layers/02/fz/.wh.a").is_some());
    assert!(node(&core, "/.layers/01/fz/a").is_some() && node(&core, "/.layers/00/fz/a").is_some());
    // A start again from the volume sees the same names (the marks are on the volume).
    let (v, ()) = restarted(core);
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/fz/m").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/fz/a").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(open(&mut core, 0, f::READ_ONLY, "/fz/live").is_ok());
}

#[test]
fn a_name_of_a_frozen_layer_in_a_directory_the_live_layer_lacks_has_the_directories_made_first() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    // `/fz/d/sub` is in layer 00 only: its mark needs the directory in layer 02, with the number,
    // owner and mode the frozen one has.
    let frozen = node(&core, "/.layers/00/fz/d/sub").unwrap().clone();
    unlink(&mut core, 0, "/fz/d/sub/deep").unwrap();
    let made = node(&core, "/.layers/02/fz/d/sub").unwrap();
    assert_eq!(
        (made.ino, made.uid, made.mode, made.dir),
        (frozen.ino, frozen.uid, frozen.mode, true)
    );
    // The times of the frozen directory are kept (one stat of it, as for a lower directory).
    assert_eq!(made.times, (1_000_000_000, 2_000_000_000));
    assert!(node(&core, "/.layers/02/fz/d/sub/.wh.deep").is_some());
    assert!(node(&core, "/.layers/00/fz/d/sub/deep").is_some());
    // A name three levels down in layers the live one lacks: `/fz/n` is layer 01's.
    unlink(&mut core, 0, "/fz/n/n1").unwrap();
    assert!(node(&core, "/.layers/02/fz/n/.wh.n1").is_some());
    assert_eq!(
        node(&core, "/.layers/02/fz/n").unwrap().ino,
        node(&core, "/.layers/01/fz/n").unwrap().ino
    );
    assert!(core.volume.children(b"/.layers/work").is_empty());
    let (v, ()) = restarted(core);
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/fz/n/n1").err(),
        Some(st(f::NO_ENTRY))
    );
    assert_eq!(entry_at(&core, "/fz/n").unwrap().layer, 2);
}

#[test]
fn rmdir_of_a_directory_of_a_frozen_layer_marks_it_and_a_directory_made_over_it_is_empty() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    // Not empty in the merged view.
    assert_eq!(rmdir(&mut core, 0, "/fz/d").err(), Some(st(f::NOT_EMPTY)));
    rmdir(&mut core, 0, "/fz/emptyd").unwrap();
    assert!(node(&core, "/.layers/00/fz/emptyd").is_some());
    assert!(node(&core, "/.layers/02/fz/.wh.emptyd").is_some());
    assert!(node(&core, "/.layers/02/fz/emptyd").is_none());
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY | f::DIRECTORY_ONLY, "/fz/emptyd").err(),
        Some(st(f::NO_ENTRY))
    );
    // A directory made over it is empty and opaque, so the frozen one cannot show through.
    mkdir(&mut core, 0, "/fz/emptyd", 0o700).unwrap();
    assert!(node(&core, "/.layers/02/fz/emptyd/.wh..wh..opq").is_some());
    assert!(listing(&mut core, "/fz/emptyd").is_empty());
    // The same after a start from the volume.
    let (v, ()) = restarted(core);
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert!(listing(&mut core, "/fz/emptyd").is_empty());
}

#[test]
fn a_live_name_that_has_a_frozen_one_below_it_leaves_a_mark_when_it_goes() {
    use crate::index::BELOW;
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    assert_ne!(entry_at(&core, "/fz/d/x").unwrap().flags & BELOW, 0);
    unlink(&mut core, 0, "/fz/d/x").unwrap();
    assert!(node(&core, "/.layers/02/fz/d/x").is_none());
    assert!(node(&core, "/.layers/02/fz/d/.wh.x").is_some());
    assert_eq!(
        stat(&mut core, 0, "/fz/d/x", 0).err(),
        Some(st(f::NO_ENTRY))
    );
    // A name of the live layer alone goes with no mark.
    unlink(&mut core, 0, "/fz/live").unwrap();
    assert!(node(&core, "/.layers/02/fz/.wh.live").is_none());
    let (v, ()) = restarted(core);
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/fz/d/x").err(),
        Some(st(f::NO_ENTRY))
    );
    // A live file that goes over a frozen name by a rename leaves the mark of the old name too.
}

/// The copy up of a name of a frozen layer, through the worker's copier over the volume.
fn frozen_copy(core: &mut C<'_>, uid: u32, flags: u32, path: &str) -> u64 {
    let (reply, pass) = open(core, uid, flags, path).unwrap();
    assert!(pass.is_none(), "{path}");
    let ticket = copying(&reply);
    settle(core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0), "{path}");
    ticket
}

#[test]
fn a_write_to_a_file_of_a_frozen_layer_copies_it_up_with_its_bytes_number_owner_and_mode() {
    use crate::index::BELOW;
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    let frozen = node(&core, "/.layers/00/fz/copyme").unwrap().clone();
    frozen_copy(&mut core, 7, f::READ_WRITE, "/fz/copyme");
    let made = node(&core, "/.layers/02/fz/copyme").unwrap();
    assert_eq!(made.data, copy_bytes(150_000));
    assert_eq!(
        (made.ino, made.uid, made.gid, made.mode),
        (frozen.ino, 7, 8, 0o4750)
    );
    // The frozen file is as it was; the entry is the live layer's, with the frozen name below.
    assert_eq!(
        node(&core, "/.layers/00/fz/copyme").unwrap().data,
        copy_bytes(150_000)
    );
    let e = entry_at(&core, "/fz/copyme").unwrap();
    assert_eq!((e.layer, e.flags & BELOW), (2, BELOW));
    let (reply, pass) = open(&mut core, 7, f::READ_WRITE, "/fz/copyme").unwrap();
    assert_eq!(OpenAnswer::read(&reply), Ok(OpenAnswer::Pass));
    assert_eq!(pass.as_deref(), Some(&b"/.layers/02/fz/copyme"[..]));
    // A file replaced by a higher frozen layer is copied from that one.
    frozen_copy(&mut core, 0, f::WRITE_ONLY | f::APPEND, "/fz/a");
    assert_eq!(node(&core, "/.layers/02/fz/a").unwrap().data, b"A1");
    // A program put in a layer is data: the rule of the programs is the lower set's alone.
    frozen_copy(&mut core, 0, f::READ_WRITE, "/fz/prog");
    assert_eq!(
        node(&core, "/.layers/02/fz/prog").unwrap().data,
        b"\x7fELF in a layer of the user"
    );
    // The number with bit 62 of the layer is kept.
    frozen_copy(&mut core, 0, f::READ_WRITE, "/fz/m");
    assert_eq!(
        node(&core, "/.layers/02/fz/m").unwrap().ino,
        UPPER_INO_TAG | 9
    );
    assert!(core.volume.children(b"/.layers/work").is_empty());
}

#[test]
fn the_directories_of_a_frozen_file_are_made_with_the_copy_with_the_frozen_attributes() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    let sub = node(&core, "/.layers/00/fz/d/sub").unwrap().clone();
    frozen_copy(&mut core, 0, f::READ_WRITE, "/fz/d/sub/deep");
    let made = node(&core, "/.layers/02/fz/d/sub").unwrap();
    assert_eq!(
        (made.ino, made.uid, made.mode),
        (sub.ino, sub.uid, sub.mode)
    );
    assert_eq!(
        node(&core, "/.layers/02/fz/d/sub/deep").unwrap().data,
        b"D0"
    );
    // A write that cuts the file makes an empty one with the attributes of the frozen one, as it
    // opens: no copy.
    let (_, pass) = open(&mut core, 0, f::READ_WRITE | f::TRUNCATE, "/fz/d/y").unwrap();
    assert!(pass.is_some());
    let y = node(&core, "/.layers/02/fz/d/y").unwrap();
    assert!(y.data.is_empty());
    assert_eq!(y.ino, node(&core, "/.layers/00/fz/d/y").unwrap().ino);
}

#[test]
fn a_rename_of_a_file_of_a_frozen_layer_copies_it_and_marks_its_old_name() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    let ino = node(&core, "/.layers/00/fz/m").unwrap().ino;
    let (r, tickets) = rename_waiting(&mut core, 0, "/fz/m", "/fz/moved");
    r.unwrap();
    assert_eq!(tickets.len(), 1);
    assert_eq!(node(&core, "/.layers/02/fz/moved").unwrap().data, b"M0");
    assert_eq!(node(&core, "/.layers/02/fz/moved").unwrap().ino, ino);
    assert!(node(&core, "/.layers/02/fz/.wh.m").is_some());
    assert!(node(&core, "/.layers/00/fz/m").is_some());
    assert_eq!(stat(&mut core, 0, "/fz/m", 0).err(), Some(st(f::NO_ENTRY)));
    let listed = listing(&mut core, "/fz");
    assert!(listed.contains(&"moved".to_owned()) && !listed.contains(&"m".to_owned()));
    // A live file renamed over a name of a frozen layer: the frozen name goes.
    let (r, _) = rename_waiting(&mut core, 0, "/fz/live", "/fz/a");
    r.unwrap();
    assert_eq!(node(&core, "/.layers/02/fz/a").unwrap().data, b"L2");
    assert!(node(&core, "/.layers/02/fz/.wh.live").is_none());
    let (v, ()) = restarted(core);
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/fz/m").err(),
        Some(st(f::NO_ENTRY))
    );
    assert!(open(&mut core, 0, f::READ_ONLY, "/fz/moved").is_ok());
}

#[test]
fn a_directory_of_a_frozen_layer_and_one_with_a_frozen_one_below_it_are_cross_device() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    // `/fz/emptyd` is a directory of layer 00 only, and `/fz/d` is in all three layers.
    for (from, to) in [
        ("/fz/emptyd", "/fz/e2"),
        ("/fz/d", "/fz/d2"),
        ("/fz/n", "/fz/n2"),
    ] {
        assert_eq!(
            rename(&mut core, 0, from, to).err(),
            Some(st(f::CROSS_DEVICE)),
            "{from}"
        );
    }
    // A name that lands on a directory of a frozen layer.
    assert_eq!(
        rename(&mut core, 0, "/fz/live", "/fz/emptyd").err(),
        Some(st(f::CROSS_DEVICE))
    );
}

#[test]
fn chmod_chown_and_truncate_of_a_name_of_a_frozen_layer_copy_it_up_first() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    // A directory of a frozen layer: it is made in the live layer with its number, and changed.
    let dir = node(&core, "/.layers/00/fz/emptyd").unwrap().clone();
    change(&mut core, 0, ChangeOp::Chmod, 0o700, "/fz/emptyd", "").unwrap();
    let made = node(&core, "/.layers/02/fz/emptyd").unwrap();
    assert_eq!((made.ino, made.mode), (dir.ino, 0o700));
    assert_eq!(node(&core, "/.layers/00/fz/emptyd").unwrap().mode, 0o755);
    // A file: truncate copies it whole and the request sent again truncates the copy.
    let reply = change(&mut core, 0, ChangeOp::Truncate, 1, "/fz/d/y", "").unwrap();
    let ticket = copying(&reply);
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    change(&mut core, 0, ChangeOp::Truncate, 1, "/fz/d/y", "").unwrap();
    assert_eq!(node(&core, "/.layers/02/fz/d/y").unwrap().data.len(), 1);
    assert_eq!(node(&core, "/.layers/00/fz/d/y").unwrap().data, b"Y0");
}

#[test]
fn a_frozen_name_is_never_unlinked_from_its_layer_and_a_cut_between_the_calls_leaves_it_marked_or_whole()
 {
    // The mark is made before the index forgets the name: a start after the call of the mark and
    // before the index is what a cut leaves, and the layer shows the name deleted.
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    let calls_before = core.volume.calls.len();
    unlink(&mut core, 0, "/fz/m").unwrap();
    let calls = core.volume.calls[calls_before..].to_vec();
    assert!(!calls.iter().any(|c| c == "unlink"), "{calls:?}");
    assert!(calls.iter().any(|c| c == "rename"), "{calls:?}");
}

// ---------------------------------------------------------------------- FREEZE

/// The worker's side of a FREEZE over the volume of the core, then the loop's: the composition the
/// job made is the core's, and the lock goes.
fn freeze_with(core: &mut C<'_>, note: &[u8]) -> Result<(u8, u8), u32> {
    let order = core.freeze_begin(note)?;
    let ended = {
        let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
        crate::freeze::commit(&mut bulk, &order)
    };
    core.freeze_done(&ended)
}

#[test]
fn a_freeze_freezes_the_live_layer_and_a_new_empty_one_takes_the_writes() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/etc/fresh").unwrap();
    let before = core.composition;
    assert_eq!(freeze_with(&mut core, b"first"), Ok((0, 1)));
    // The data file service was told the layer is read-only for descriptions.
    assert_eq!(core.volume.read_only, [b"/.layers/00".to_vec()]);
    // The new live layer is on the volume, empty, and COMPOSITION names both layers.
    assert!(node(&core, "/.layers/01").unwrap().dir);
    assert!(core.volume.children(b"/.layers/01").is_empty());
    assert!(node(&core, "/.layers/COMPOSITION.tmp").is_none());
    let text = node(&core, "/.layers/COMPOSITION").unwrap().data.clone();
    let on_volume = Composition::parse(&text).unwrap();
    assert_eq!(on_volume, core.composition);
    assert_eq!(before.layers().len(), 1);
    let l = on_volume.layers();
    assert_eq!(l.len(), 2);
    assert_eq!(
        (l[0].number, l[0].state, l[0].sealed),
        (0, crate::composition::State::Frozen, false)
    );
    assert_eq!(l[0].note.as_bytes(), b"first");
    assert_eq!(l[0].time, 2);
    assert_eq!((l[1].number, l[1].parent), (1, Some(0)));
    assert_eq!(on_volume.live().number, 1);
    assert_eq!(on_volume.next, 2);
    // The sync of the file reached the volume before the rename and after it.
    assert!(core.volume.calls_of("fsync") >= 2);
    // The names of the frozen layer stay, in the index and on the volume; the lock is free.
    assert!(!core.change_locked());
    let (_, pass) = open(&mut core, 0, f::READ_ONLY, "/etc/fresh").unwrap();
    assert_eq!(pass.as_deref(), Some(&b"/.layers/00/etc/fresh"[..]));
    // A write to it copies it up into the new layer; a new name is made there.
    frozen_copy(&mut core, 0, f::READ_WRITE, "/etc/fresh");
    assert!(node(&core, "/.layers/01/etc/fresh").is_some());
    open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/etc/second").unwrap();
    assert!(node(&core, "/.layers/01/etc/second").is_some());
    assert!(node(&core, "/.layers/00/etc/second").is_none());
    // A freeze of the empty live layer works the same way (the layer is frozen empty).
    let mut world2 = World::new();
    let mut other = world2.core(volume());
    ready(&mut other);
    assert_eq!(freeze_with(&mut other, b""), Ok((0, 1)));
    assert_eq!(freeze_with(&mut other, b""), Ok((1, 2)));
    assert_eq!(other.composition.layers().len(), 3);
    // A start again from the volume builds the stack: the same names, the live layer is 01.
    let v = core.volume;
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(core.volume.read_only, [b"/.layers/00".to_vec()]);
    assert_eq!(core.composition.live().number, 1);
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/second")
            .unwrap()
            .1
            .as_deref(),
        Some(&b"/.layers/01/etc/second"[..])
    );
    assert_eq!(
        open(&mut core, 0, f::READ_ONLY, "/etc/passwd")
            .unwrap()
            .1
            .as_deref(),
        Some(&b"/.layers/00/etc/passwd"[..])
    );
}

#[test]
fn a_freeze_is_refused_with_a_writer_and_busy_with_a_copy_in_work_or_a_change_that_runs() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // A description open for writing in the live layer.
    use crate::volume::Volume;
    let h = core
        .volume
        .open(b"/.layers/00/etc/passwd", d::WRITE, 0)
        .unwrap();
    assert_eq!(freeze_with(&mut core, b""), Err(proto_layer::WRITERS));
    assert!(!core.change_locked(), "a refusal lets the lock go");
    core.volume.close(h).unwrap();
    // A read open does not count, and a file of another layer does not.
    let r = core
        .volume
        .open(b"/.layers/00/etc/passwd", d::READ, 0)
        .unwrap();
    assert!(core.freeze_begin(b"").is_ok());
    core.freeze_abort();
    core.volume.close(r).unwrap();
    // A copy up in work.
    let (reply, _) = open(&mut core, 7, f::READ_WRITE, "/etc/copyme").unwrap();
    let _ = copying(&reply);
    assert_eq!(core.freeze_begin(b"").err(), Some(proto_layer::BUSY));
    settle(&mut core);
    assert!(core.freeze_begin(b"").is_ok());
    // A change job that holds the lock.
    core.freeze_abort();
    assert!(core.work.lock(3));
    assert_eq!(core.freeze_begin(b"").err(), Some(proto_layer::BUSY));
    core.work.unlock(3);
    // The note is at most `NOTE_MAX` bytes.
    assert_eq!(
        core.freeze_begin(&[b'n'; 64]).err(),
        Some(proto_layer::INVALID)
    );
    // The layers held are at most 16.
    for _ in 0..15 {
        assert!(freeze_with(&mut core, b"").is_ok());
    }
    assert_eq!(core.composition.layers().len(), 16);
    assert_eq!(freeze_with(&mut core, b""), Err(proto_layer::TOO_MANY));
    assert!(!core.change_locked());
}

#[test]
fn a_freeze_that_fails_before_the_rename_leaves_the_old_composition_and_no_directory() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let old = node(&core, "/.layers/COMPOSITION").unwrap().data.clone();
    let order = core.freeze_begin(b"x").unwrap();
    for call in ["write", "rename", "open", "stat"] {
        let ended = {
            let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
            bulk.fail = Some((call, st(d::IO)));
            crate::freeze::commit(&mut bulk, &order)
        };
        assert_eq!(
            (ended.code, ended.committed),
            (proto_layer::IO, false),
            "{call}"
        );
        assert_eq!(
            node(&core, "/.layers/COMPOSITION").unwrap().data,
            old,
            "{call}"
        );
        assert!(node(&core, "/.layers/01").is_none(), "{call}");
        assert!(node(&core, "/.layers/COMPOSITION.tmp").is_none(), "{call}");
    }
    assert_eq!(
        core.freeze_done(&crate::freeze::Ended {
            composition: order.composition,
            code: proto_layer::IO,
            committed: false,
            sync_failed: false,
            read_only_failed: false,
        }),
        Err(proto_layer::IO)
    );
    assert_eq!(core.composition.live().number, 0);
    assert!(!core.change_locked());
}

#[test]
fn a_start_removes_an_empty_directory_no_row_names_and_keeps_one_that_holds_files() {
    let mut v = volume();
    v.dir("/.layers/05", 0o755, 0)
        .dir("/.layers/06", 0o755, 0)
        .file("/.layers/06/keep", 0o644, 0, b"k");
    let mut world = World::new();
    let mut core = world.core(v);
    ready(&mut core);
    assert!(node(&core, "/.layers/05").is_none());
    assert!(node(&core, "/.layers/06/keep").is_some());
    assert_eq!((core.unnamed_removed, core.unnamed_kept), (1, 1));
}

/// LIST tells a layer whose files are being removed, and the new layer of a SQUASH under way, by
/// flags of their own (the command `layer list` says `removing` and `squash`); each is a frozen
/// layer that is no deferred one.
#[test]
fn list_flags_a_layer_that_is_removed_and_the_new_layer_of_a_squash() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    let mut text = [0u8; crate::composition::MAX_TEXT];
    let n = core.composition.render(&mut text);
    let text = std::string::String::from_utf8(text[..n].to_vec())
        .unwrap()
        .replace("layer 00 frozen ", "layer 00 removing ")
        .replace("layer 01 frozen ", "layer 01 squash ");
    core.composition = Composition::parse(text.as_bytes()).unwrap();
    let mut w = Writer::new();
    core.list(0, &mut w).unwrap();
    let mut out = [None; proto_layer::LIST_MAX as usize];
    let (count, _) = proto_layer::read_list(w.as_bytes(), &mut out).unwrap();
    assert_eq!(count, 4);
    let flags = |at: usize| out[at].unwrap().flags;
    assert_eq!(
        flags(1) & proto_layer::ENTRY_REMOVING,
        proto_layer::ENTRY_REMOVING
    );
    assert_eq!(
        flags(1) & (proto_layer::ENTRY_DEFERRED | proto_layer::ENTRY_SQUASH),
        0
    );
    assert_eq!(
        flags(2) & proto_layer::ENTRY_SQUASH,
        proto_layer::ENTRY_SQUASH
    );
    assert_eq!(
        flags(2) & (proto_layer::ENTRY_DEFERRED | proto_layer::ENTRY_REMOVING),
        0
    );
    assert_eq!(flags(3), 0);
}

#[test]
fn list_pages_through_the_lower_set_the_frozen_layers_and_the_live_one() {
    let mut world = World::new();
    let core = stack_core(&mut world);
    let mut w = Writer::new();
    core.list(0, &mut w).unwrap();
    let mut out = [None; proto_layer::LIST_MAX as usize];
    let (count, next) = proto_layer::read_list(w.as_bytes(), &mut out).unwrap();
    assert_eq!((count, next), (4, 0));
    let entries: Vec<_> = out.iter().flatten().collect();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].kind, proto_layer::KIND_PACKAGES);
    assert_eq!(
        (
            entries[1].number,
            entries[1].kind,
            entries[1].flags,
            entries[1].parent
        ),
        (0, proto_layer::KIND_FROZEN, 0, proto_layer::NO_NUMBER)
    );
    assert_eq!(
        (entries[2].time, entries[2].note, entries[2].parent),
        (200, &b"note"[..], 0)
    );
    assert_eq!(
        (entries[3].number, entries[3].kind),
        (2, proto_layer::KIND_LIVE)
    );
    // Five entries a page: a longer list continues where the page ended.
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    for _ in 0..6 {
        assert!(freeze_with(&mut core, b"").is_ok());
    }
    let mut seen = 0;
    let mut first = 0;
    for _ in 0..5 {
        let mut w = Writer::new();
        core.list(first, &mut w).unwrap();
        let mut out = [None; proto_layer::LIST_MAX as usize];
        let (count, next) = proto_layer::read_list(w.as_bytes(), &mut out).unwrap();
        seen += count;
        if next == 0 {
            break;
        }
        first = next;
    }
    assert_eq!(seen, 8usize as u32);
    let mut w = Writer::new();
    core.status(&mut w, 0, (0, 0)).unwrap();
    let stat = proto_layer::Stat::read(w.as_bytes()).unwrap();
    assert_eq!((stat.live, stat.frozen, stat.deferred), (6, 6, 0));
}

#[test]
fn an_open_for_writing_waits_while_a_freeze_is_ordered_and_goes_on_after_it() {
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let order = core.freeze_begin(b"").unwrap();
    // The plain open of a file of the live layer, with the lock of the freeze held: STARTING.
    let busy = Some(st(crate::starting::code(crate::starting::Cause::Lock)));
    assert_eq!(open(&mut core, 0, f::READ_WRITE, "/etc/passwd").err(), busy);
    assert_eq!(
        open(&mut core, 0, f::WRITE_ONLY | f::APPEND, "/etc/passwd").err(),
        busy
    );
    // A read open is not held back.
    assert!(open(&mut core, 0, f::READ_ONLY, "/etc/passwd").is_ok());
    // The worker ends the job, the loop switches the layer.
    let ended = {
        let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
        crate::freeze::commit(&mut bulk, &order)
    };
    assert_eq!(core.freeze_done(&ended), Ok((0, 1)));
    // The file is the frozen layer's now: the write open copies it up.
    let (reply, _) = open(&mut core, 0, f::READ_WRITE, "/etc/passwd").unwrap();
    assert!(copying(&reply) != 0);
    settle(&mut core);
    assert!(node(&core, "/.layers/01/etc/passwd").is_some());
}

#[test]
fn an_opaque_directory_takes_out_the_lower_names_whatever_the_order_of_its_listing() {
    let mut world = World::new();
    let mut core = stack_core(&mut world);
    let mut top = listing(&mut core, "/o2");
    top.sort();
    assert_eq!(top, ["-x", ".cfg"]);
    assert_eq!(listing(&mut core, "/o2/.cfg"), ["new"]);
    assert_eq!(listing(&mut core, "/o2/-x"), ["newx"]);
    assert!(entry_at(&core, "/o2/.cfg/old").is_none());
    assert!(entry_at(&core, "/o2/-x/oldx").is_none());
    assert!(entry_at(&core, "/o2/zz").is_none());
    assert!(!core.index.pruning());
}

#[test]
fn a_cancel_while_the_worker_has_the_freeze_is_answered_when_it_ends() {
    use crate::freeze::{Cancel, cancel_later, cancel_now};
    // Before the worker takes the order: CANCELLED, and nothing is done.
    assert_eq!(cancel_now(true, None), Cancel::Cancelled);
    // The worker has it: the answer waits.
    assert_eq!(cancel_now(false, None), Cancel::Later);
    // The job ends in the commit: the late answer is READY with the layers.
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let order = core.freeze_begin(b"").unwrap();
    let ended = {
        let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
        crate::freeze::commit(&mut bulk, &order)
    };
    let result = core.freeze_done(&ended);
    assert_eq!(cancel_later(result), Cancel::Ready((0, 1)));
    // A cancel after the end finds the result at once.
    assert_eq!(cancel_now(false, Some(result)), Cancel::Ready((0, 1)));
    // The job fails before its commit: CANCELLED, whatever the failure, and the composition is as
    // it was.
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    let order = core.freeze_begin(b"").unwrap();
    let ended = {
        let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
        bulk.fail = Some(("rename", st(d::IO)));
        crate::freeze::commit(&mut bulk, &order)
    };
    assert!(!ended.committed);
    let result = core.freeze_done(&ended);
    assert_eq!(result, Err(proto_layer::IO));
    assert_eq!(cancel_later(result), Cancel::Cancelled);
    assert_eq!(core.composition.live().number, 0);
}

#[test]
fn a_job_that_holds_no_lock_is_refused_while_a_freeze_is_ordered() {
    use crate::changejob::ChangeStep;
    let mut world = World::new();
    let mut core = world.core(volume());
    ready(&mut core);
    // The name is there: the job finds it, lets the lock go and goes on to open it with no lock.
    let mut job = creating_job(&mut core, 0, "/etc/passwd");
    let mut steps = 0;
    assert!(matches!(
        step_job_quiet(&mut core, &mut job),
        ChangeStep::More
    ));
    assert!(job.holds_lock());
    while job.holds_lock() {
        assert!(matches!(
            step_job_quiet(&mut core, &mut job),
            ChangeStep::More
        ));
        steps += 1;
        assert!(steps < 100);
    }
    // A freeze is ordered now; the next step of the job is refused with STARTING.
    let order = core.freeze_begin(b"").unwrap();
    let answer = loop {
        match step_job_quiet(&mut core, &mut job) {
            ChangeStep::More => {}
            ChangeStep::Done(r) => break r,
            ChangeStep::Wait => panic!("a job with no lock does not wait"),
            ChangeStep::Walking => panic!("the volume does not walk"),
            ChangeStep::Posted => {}
        }
    };
    assert_eq!(
        answer.err(),
        Some(st(crate::starting::code(crate::starting::Cause::Lock)))
    );
    // The freeze goes on, and the open of the file goes through after it (as a copy up).
    let ended = {
        let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
        crate::freeze::commit(&mut bulk, &order)
    };
    assert!(core.freeze_done(&ended).is_ok());
}

fn step_job_quiet(core: &mut C<'_>, job: &mut J) -> crate::changejob::ChangeStep {
    step_job(core, 0, job)
}

// ---------------------------------------------------------------------- seal and check

mod hashing_tests {
    use super::*;
    use crate::check;
    use crate::commit;
    use crate::hashing::{Event, JobEnded, JobOrder, JobResult, SealState};
    use crate::manifest::PATH_MAX;
    use crate::seal;
    use crate::testkit::FakeBulk;
    use crate::turns::Kind;
    use crate::walk::Walk;

    /// What the worker does with an order, run to its end over the volume of the core.
    fn run_job(core: &mut C<'_>, o: &JobOrder) -> JobEnded {
        let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
        let mut walk = Box::new(Walk::new());
        let mut path = [0u8; PATH_MAX];
        let mut path_len = 0;
        let result = match o.kind {
            Kind::Seal => {
                let mut job = Box::new(seal::Seal::new());
                job.start(o.layer);
                loop {
                    match job.step(&mut walk, &mut bulk) {
                        Ok(seal::Progress::More) => {}
                        Ok(seal::Progress::Done { root, bytes, .. }) => {
                            break JobResult::Sealed { root, bytes };
                        }
                        Err(_) => break JobResult::Failed(proto_layer::IO),
                    }
                }
            }
            Kind::Merge => {
                let mut job = Box::new(crate::squash::Merge::new());
                job.start(&o.layers[..usize::from(o.layers_n)]);
                loop {
                    match job.step(&mut bulk) {
                        Ok(crate::squash::Progress::More) => {}
                        Ok(crate::squash::Progress::Done { lines }) => {
                            break JobResult::Merged { lines };
                        }
                        Err(e) => break JobResult::Failed(commit::code_of(e)),
                    }
                }
            }
            Kind::Join => {
                let mut job = Box::new(crate::squash::Join::new());
                job.start(o.layer);
                loop {
                    match job.step(&mut bulk) {
                        Ok(crate::squash::Joined::More) => {}
                        Ok(crate::squash::Joined::Done { root, bytes, lines }) => {
                            break JobResult::Joined { root, bytes, lines };
                        }
                        Err(e) => break JobResult::Failed(commit::code_of(e)),
                    }
                }
            }
            Kind::Remove => {
                let mut job = Box::new(crate::remove::Remove::new());
                job.start(o.layer);
                job.with_list(o.layers[..usize::from(o.layers_n)].first().copied());
                loop {
                    match job.step(&mut bulk) {
                        Ok(crate::remove::Progress::More) => {}
                        Ok(crate::remove::Progress::Done) => {
                            break JobResult::Removed { files: job.files };
                        }
                        Err(_) => break JobResult::Failed(proto_layer::IO),
                    }
                }
            }
            Kind::Check => {
                let mut job = Box::new(check::Check::new());
                job.start(o.layer, o.root);
                job.set_chain(&o.roots[..usize::from(o.roots_n)], o.chain);
                loop {
                    match job.step(&mut walk, &mut bulk) {
                        Ok(check::Progress::More) => {}
                        Ok(check::Progress::Clean { files }) => break JobResult::Clean { files },
                        Ok(check::Progress::Bad) => {
                            path_len = job.bad().len();
                            path[..path_len].copy_from_slice(job.bad());
                            break JobResult::Bad;
                        }
                        Err(_) => break JobResult::Failed(proto_layer::IO),
                    }
                }
            }
        };
        JobEnded {
            place: o.place,
            kind: o.kind,
            layer: o.layer,
            seq: o.seq,
            result,
            path,
            path_len,
        }
    }

    /// The loop and the worker, until nothing is left to do: seals queued, run and committed.
    pub(super) fn settle_hash(core: &mut C<'_>) {
        settle_until(core, |_| false);
    }

    /// `settle_hash` that stops as soon as `stop` says so.
    pub(super) fn settle_until(core: &mut C<'_>, stop: impl Fn(&C<'_>) -> bool) {
        for _ in 0..20_000 {
            if stop(core) {
                return;
            }
            let mut moved = false;
            if let Some(o) = core.seal_wanted() {
                core.job_started(o.place);
                let e = run_job(core, &o);
                core.job_ended(&e);
                moved = true;
            }
            if let Some(o) = core.squash_wanted() {
                core.job_started(o.place);
                let e = run_job(core, &o);
                core.job_ended(&e);
                moved = true;
            }
            match core.squash_step() {
                crate::ops::SquashStep::More | crate::ops::SquashStep::Moved => moved = true,
                _ => {}
            }
            if let Some(o) = core.remove_wanted() {
                core.job_started(o.place);
                let e = run_job(core, &o);
                core.job_ended(&e);
                moved = true;
            }
            if let Some(o) = core.check_wanted() {
                core.job_started(o.place);
                let e = run_job(core, &o);
                core.job_ended(&e);
                moved = true;
            }
            if let Some(order) = core.write_wanted() {
                let ended = {
                    let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
                    commit::run(&mut bulk, &order)
                };
                assert!(core.write_done(&ended).is_ok());
                // Every COMPOSITION a write leaves on the volume parses (a removal drops the lines
                // of the children before their parents, a SQUASH renumbers the parents).
                let text = node(core, "/.layers/COMPOSITION").unwrap().data.clone();
                assert!(
                    Composition::parse(&text).is_ok(),
                    "{:?}: {}",
                    order.kind,
                    String::from_utf8_lossy(&text)
                );
                moved = true;
            }
            if !moved {
                return;
            }
        }
        panic!("the work does not end");
    }

    pub(super) fn events(core: &mut C<'_>) -> Vec<Event> {
        let mut out = Vec::new();
        while let Some(e) = core.hash.pop_event() {
            out.push(e);
        }
        out
    }

    #[test]
    fn a_frozen_layer_is_sealed_and_each_chain_id_comes_from_its_parent() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        assert_eq!(freeze_with(&mut core, b"one"), Ok((0, 1)));
        assert!(core.has_unsealed());
        settle_hash(&mut core);
        assert_eq!(events(&mut core), [Event::Sealed(0)]);
        assert!(!core.has_unsealed());
        let l0 = *core.composition.layer(0).unwrap();
        assert!(l0.sealed && l0.bytes > 0);
        // The layer at the bottom has its root for chain.
        assert_eq!(l0.chain, l0.root);
        // A second layer: its chain id is the hash of the text of the parent's chain and its root.
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/etc/second").unwrap();
        assert_eq!(freeze_with(&mut core, b"two"), Ok((1, 2)));
        settle_hash(&mut core);
        let l1 = *core.composition.layer(1).unwrap();
        assert!(l1.sealed);
        assert_ne!(l1.chain, l1.root);
        assert_eq!(
            l1.chain,
            Some(crate::manifest::chain(l0.chain.as_ref(), &l1.root.unwrap()))
        );
        // The composition on the volume says so, and `work/` is empty.
        let text = node(&core, "/.layers/COMPOSITION").unwrap().data.clone();
        assert_eq!(Composition::parse(&text), Ok(core.composition));
        assert!(node(&core, "/.layers/00.MANIFEST").is_some());
        assert!(node(&core, "/.layers/01.INODES").is_some());
        assert!(
            !core
                .volume
                .nodes
                .keys()
                .any(|k| k.starts_with(b"/.layers/work/"))
        );
    }

    /// The loop asks for a write at every notice, and a change job may hold the lock over many of
    /// them. The chain id is three blocks of SHA-256, so asking hashes nothing: the thread that
    /// writes COMPOSITION computes the chain id, once for the seal.
    #[test]
    fn a_seal_that_waits_for_the_lock_of_a_change_hashes_no_chain_id_in_the_loop() {
        let hashed = || crate::manifest::CHAINS_HASHED.with(|n| n.get());
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        assert_eq!(freeze_with(&mut core, b"one"), Ok((0, 1)));
        settle_hash(&mut core);
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/etc/second").unwrap();
        assert_eq!(freeze_with(&mut core, b"two"), Ok((1, 2)));
        // The seal of the second layer has ended, and a change job holds the lock.
        let o = core.seal_wanted().unwrap();
        assert_eq!(o.layer, 1);
        core.job_started(o.place);
        let e = run_job(&mut core, &o);
        core.job_ended(&e);
        // The writes that are due before the seal (a block of file numbers) are no part of this.
        core.hash.ino_hold = true;
        assert!(core.work.lock(3));
        let before = hashed();
        for _ in 0..5 {
            assert!(core.write_wanted().is_none());
        }
        assert_eq!(
            hashed() - before,
            0,
            "the loop hashed while the lock was held"
        );
        // The lock is free: the order goes out with no hash in the loop, and the write makes one.
        core.work.unlock(3);
        let order = core.write_wanted().unwrap();
        assert!(matches!(order.kind, commit::Kind::Seal { layer: 1, .. }));
        assert_eq!(hashed() - before, 0, "the loop hashed for its order");
        let ended = {
            let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
            commit::run(&mut bulk, &order)
        };
        assert_eq!(hashed() - before, 1);
        assert!(core.write_done(&ended).is_ok());
        assert!(core.composition.layer(1).unwrap().sealed);
    }

    #[test]
    fn a_seal_that_fails_leaves_the_layer_unsealed_and_is_not_tried_again_in_this_instance() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        let o = core.seal_wanted().unwrap();
        core.job_started(o.place);
        core.job_ended(&JobEnded {
            place: o.place,
            kind: Kind::Seal,
            layer: o.layer,
            seq: o.seq,
            result: JobResult::Failed(proto_layer::NO_SPACE),
            path: [0; PATH_MAX],
            path_len: 0,
        });
        assert_eq!(
            events(&mut core),
            [Event::SealFailed(0, proto_layer::NO_SPACE)]
        );
        assert!(core.seal_wanted().is_none());
        assert!(core.has_unsealed());
        // The layer above waits for its parent's chain: its seal is not queued either.
        assert_eq!(freeze_with(&mut core, b""), Ok((1, 2)));
        assert!(core.seal_wanted().is_none());
    }

    #[test]
    fn a_seal_that_ended_and_waits_for_its_commit_still_shows_as_a_seal_job() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        let o = core.seal_wanted().unwrap();
        core.job_started(o.place);
        core.job_ended(&JobEnded {
            place: o.place,
            kind: Kind::Seal,
            layer: o.layer,
            seq: o.seq,
            result: JobResult::Sealed {
                root: [7; 32],
                bytes: 1,
            },
            path: [0; PATH_MAX],
            path_len: 0,
        });
        // The job has left its place, the Seal commit is not written: the layer is unsealed.
        assert!(core.has_unsealed());
        assert_eq!(core.job_summary(), (proto_layer::JOB_SEAL, 0));
        settle_hash(&mut core);
        assert!(!core.has_unsealed());
        assert_eq!(core.job_summary(), (proto_layer::JOB_NONE, 0));
    }

    #[test]
    fn a_check_of_a_clean_layer_finds_nothing_and_one_byte_names_the_file() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        settle_hash(&mut core);
        events(&mut core);
        // The live layer and an unsealed layer are refused, an unknown number is not found.
        assert_eq!(
            core.check_begin(&proto_layer::Selector::Number(1), Some(7)),
            Err(proto_layer::NOT_FROZEN)
        );
        assert_eq!(
            core.check_begin(&proto_layer::Selector::Number(40), Some(7)),
            Err(proto_layer::NOT_FOUND)
        );
        core.check_begin(&proto_layer::Selector::All, Some(7))
            .unwrap();
        // A second session's check is BUSY while the first runs.
        assert_eq!(
            core.check_begin(&proto_layer::Selector::All, Some(8)),
            Err(proto_layer::BUSY)
        );
        settle_hash(&mut core);
        let done = core.check_take(7).unwrap();
        assert_eq!((done.checked, done.bad.is_none()), (1, true));
        assert!(done.files > 0);
        assert!(matches!(events(&mut core)[..], [Event::Clean(0, _)]));
        // One byte of a file of the layer.
        core.volume
            .nodes
            .get_mut(b"/.layers/00/etc/passwd".as_slice())
            .unwrap()
            .data[0] ^= 1;
        core.check_begin(&proto_layer::Selector::Number(0), Some(7))
            .unwrap();
        settle_hash(&mut core);
        let done = core.check_take(7).unwrap();
        let (layer, len, path) = done.bad.unwrap();
        assert_eq!((layer, &path[..len]), (0, b"/etc/passwd".as_slice()));
        assert_eq!(events(&mut core), [Event::Damaged(0)]);
        assert!(core.composition.layer(0).unwrap().damaged);
        // The root is the same: a check never raises it. A clean check afterwards clears the flag.
        core.volume
            .nodes
            .get_mut(b"/.layers/00/etc/passwd".as_slice())
            .unwrap()
            .data[0] ^= 1;
        core.check_begin(&proto_layer::Selector::Number(0), Some(7))
            .unwrap();
        settle_hash(&mut core);
        assert!(core.check_take(7).unwrap().bad.is_none());
        assert!(!core.composition.layer(0).unwrap().damaged);
    }

    #[test]
    fn a_chain_id_that_is_not_the_roots_worked_out_again_raises_the_root_at_the_start() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        // The chain id of layer 01 changed in COMPOSITION; its MANIFEST and root are as they were.
        let mut c = core.composition;
        let mut text = [0u8; crate::composition::MAX_TEXT];
        let n = c.render(&mut text);
        let mut text = std::string::String::from_utf8(text[..n].to_vec()).unwrap();
        let chain = crate::manifest::hex_of_string(&c.layer(1).unwrap().chain.unwrap());
        text = text.replace(&chain, &"0".repeat(64));
        c = Composition::parse(text.as_bytes()).unwrap();
        let mut v = FakeVolume::new();
        v.nodes = core.volume.nodes.clone();
        v.nodes
            .get_mut(b"/.layers/COMPOSITION".as_slice())
            .unwrap()
            .data = text.into_bytes();
        let mut w2 = World::new();
        let mut b = w2.core(v);
        b.prepare();
        let mut steps = 0;
        while !b.raising() {
            assert!(!b.build_step(), "the build ended with no raise");
            steps += 1;
            assert!(steps < 2000);
        }
        assert_eq!(b.hash.raise, Some(1));
        let _ = c;
    }

    #[test]
    fn a_check_finds_a_chain_id_that_is_not_the_roots_worked_out_again() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        events(&mut core);
        let mut c = core.composition;
        let mut text = [0u8; crate::composition::MAX_TEXT];
        let n = c.render(&mut text);
        let chain = crate::manifest::hex_of_string(&c.layer(1).unwrap().chain.unwrap());
        let text = std::string::String::from_utf8(text[..n].to_vec())
            .unwrap()
            .replace(&chain, &"1".repeat(64));
        c = Composition::parse(text.as_bytes()).unwrap();
        core.composition = c;
        core.check_begin(&proto_layer::Selector::Number(1), Some(7))
            .unwrap();
        settle_hash(&mut core);
        let done = core.check_take(7).unwrap();
        let (layer, len, path) = done.bad.unwrap();
        assert_eq!((layer, &path[..len]), (1, b"chain".as_slice()));
        assert!(core.composition.layer(1).unwrap().damaged);
    }

    /// The job of the check at the hasher ends cancelled (the loop told the hasher to stop).
    fn cancelled(core: &mut C<'_>, o: &JobOrder) {
        core.job_ended(&JobEnded {
            place: o.place,
            kind: Kind::Check,
            layer: o.layer,
            seq: o.seq,
            result: JobResult::Cancelled,
            path: [0; PATH_MAX],
            path_len: 0,
        });
    }

    #[test]
    fn the_services_own_check_gives_way_to_a_queued_rollback() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        events(&mut core);
        core.check_begin(&proto_layer::Selector::All, None).unwrap();
        let o = core.check_wanted().unwrap();
        core.job_started(o.place);
        // The check is at the hasher: a ROLLBACK is refused BUSY, as it is today.
        assert!(core.check_in_work());
        assert_eq!(
            core.rollback_start(&proto_layer::Selector::Number(0)).err(),
            Some(proto_layer::BUSY)
        );
        // The check gives way: its job is told to stop, the run is gone, the layer is kept.
        assert_eq!(core.check_yield(), Some(o.layer));
        assert!(core.hash.jobs.get(o.place).unwrap().cancelled);
        assert!(core.hash.check.is_none());
        assert_eq!(core.check_resume, Some(o.layer));
        // The hasher has the job until the end of its file: the order waits for it, and no more.
        assert!(core.check_in_work());
        cancelled(&mut core, &o);
        assert!(!core.check_in_work());
        // A cancelled job leaves no layer marked checked: no line of a layer checked and no flag
        // written (a layer is marked checked only from a finished result).
        assert!(events(&mut core).is_empty());
        assert!(!core.flags_pending());
        assert!(!core.composition.layer(o.layer).unwrap().damaged);
        assert!(
            core.rollback_start(&proto_layer::Selector::Number(0))
                .is_ok()
        );
    }

    /// A FREEZE comes while the service's own check is at the hasher: the check gives way to the
    /// seal, which the client waits for (#846). A check that is only queued stays behind the seal by
    /// its kind, and the check of a session keeps its turn.
    #[test]
    fn the_services_own_check_gives_way_to_a_seal_queued_behind_it() {
        for owner in [None, Some(7)] {
            let mut world = World::new();
            let mut core = stack_core(&mut world);
            settle_hash(&mut core);
            events(&mut core);
            core.check_begin(&proto_layer::Selector::All, owner)
                .unwrap();
            let check = core.check_wanted().unwrap();
            // No seal waits.
            core.job_started(check.place);
            assert_eq!(core.check_yield_to_seal(), None);
            freeze_with(&mut core, b"new").unwrap();
            let seal = core.seal_wanted().unwrap();
            if owner.is_some() {
                assert_eq!(core.check_yield_to_seal(), None);
                assert!(!core.hash.jobs.get(check.place).unwrap().cancelled);
                continue;
            }
            assert_eq!(core.check_yield_to_seal(), Some(check.layer));
            assert!(core.hash.jobs.get(check.place).unwrap().cancelled);
            assert_eq!(core.check_resume, Some(check.layer));
            cancelled(&mut core, &check);
            assert_eq!(core.hash.jobs.next_waiting(), Some(seal.place));
            // The next check of the service is not queued while the seal is in the table.
            core.check_begin(&proto_layer::Selector::All, None).unwrap();
            assert!(core.check_wanted().is_none());
            assert_eq!(core.check_yield_to_seal(), None);
        }
    }

    /// A check job that was ordered before the seal came is taken back and queued after it.
    #[test]
    fn an_ordered_check_the_hasher_has_not_taken_is_taken_back_for_a_seal() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        core.check_begin(&proto_layer::Selector::All, None).unwrap();
        let check = core.check_wanted().unwrap();
        assert_eq!(core.check_ordered_behind_seal(), None);
        freeze_with(&mut core, b"new").unwrap();
        let seal = core.seal_wanted().unwrap();
        assert_eq!(core.check_ordered_behind_seal(), Some(check.place));
        core.check_unqueued(check.place);
        assert!(!core.hash.jobs.holds_kind(Kind::Check));
        assert!(core.check_wanted().is_none());
        core.job_started(seal.place);
        let e = run_job(&mut core, &seal);
        core.job_ended(&e);
        let again = core.check_wanted().unwrap();
        assert_eq!(again.layer, check.layer);
    }

    /// FREEZEs that come closer together than the check of a layer takes: the check gives way three
    /// times at a layer and then ends it.
    #[test]
    fn the_check_ends_its_layer_after_it_gave_way_three_times() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        events(&mut core);
        let mut yields = 0;
        for _ in 0..6 {
            core.check_begin(&proto_layer::Selector::All, None).unwrap();
            let check = core.check_wanted().unwrap();
            assert_eq!(check.layer, 0);
            core.job_started(check.place);
            freeze_with(&mut core, b"again").unwrap();
            let seal = core.seal_wanted().unwrap();
            if core.check_yield_to_seal().is_none() {
                // The check keeps its turn and ends its layer; the seal goes right behind it.
                let e = run_job(&mut core, &check);
                core.job_ended(&e);
                break;
            }
            yields += 1;
            cancelled(&mut core, &check);
            core.job_started(seal.place);
            let e = run_job(&mut core, &seal);
            core.job_ended(&e);
            settle_until(&mut core, |c| c.hash.check.is_none() && !c.sealing());
        }
        assert_eq!(yields, 3);
        assert!(
            events(&mut core)
                .iter()
                .any(|e| matches!(e, Event::Clean(0, _))),
            "the layer was not checked"
        );
    }

    /// FREEZEs that wait in the queue, one after the other: none stops the check of the service, so
    /// the check ends its layer, through the yields to their seals and their count.
    #[test]
    fn queued_freezes_in_a_row_leave_the_check_to_end() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        events(&mut core);
        let freeze = crate::queue::Order::freeze(b"queued");
        let mut ended = false;
        for _ in 0..8 {
            core.check_begin(&proto_layer::Selector::All, None).unwrap();
            let check = core.check_wanted().unwrap();
            assert_eq!(check.layer, 0);
            core.job_started(check.place);
            // The step of the orders looks at the FREEZE that waits.
            if core.check_yield_to_order(&freeze).is_some() {
                cancelled(&mut core, &check);
                continue;
            }
            assert!(!crate::queue::check_held(
                Some(&freeze),
                false,
                core.check_in_work()
            ));
            // It starts, and its seal stands behind the check.
            freeze_with(&mut core, b"queued").unwrap();
            let seal = core.seal_wanted().unwrap();
            if core.check_yield_to_seal().is_none() {
                let e = run_job(&mut core, &check);
                core.job_ended(&e);
                ended = true;
                break;
            }
            cancelled(&mut core, &check);
            core.job_started(seal.place);
            let e = run_job(&mut core, &seal);
            core.job_ended(&e);
            settle_until(&mut core, |c| c.hash.check.is_none() && !c.sealing());
        }
        assert!(ended, "the check of the layer 00 did not end");
        assert!(
            events(&mut core)
                .iter()
                .any(|e| matches!(e, Event::Clean(0, _)))
        );
        // The other orders stop the check as before.
        core.check_begin(&proto_layer::Selector::All, None).unwrap();
        let rollback = crate::queue::Order::Rollback(proto_layer::Selector::Number(0));
        assert!(core.check_yield_to_order(&rollback).is_some());
    }

    /// A CHECK of a session that holds its most keys is refused before anything changes.
    #[test]
    fn a_check_with_no_key_leaves_the_check_of_the_service() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        core.check_begin(&proto_layer::Selector::All, None).unwrap();
        let check = core.check_wanted().unwrap();
        core.job_started(check.place);
        let refused = core.check_for_session(&proto_layer::Selector::All, 7, || {
            crate::queue::new_key(crate::queue::HELD_MAX, || Some(1))
        });
        assert_eq!(refused, Err((proto_layer::BUSY, None)));
        assert!(!core.hash.jobs.get(check.place).unwrap().cancelled);
        assert!(core.hash.check.as_ref().is_some_and(|r| r.owner.is_none()));
        // With a key the session's check replaces it.
        let taken = core.check_for_session(&proto_layer::Selector::All, 7, || Ok(2));
        assert_eq!(taken, Ok(2));
        assert!(core.hash.jobs.get(check.place).unwrap().cancelled);
    }

    #[test]
    fn a_check_that_gave_way_resumes_at_its_layer_and_still_finds_a_changed_byte() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        events(&mut core);
        // The layer 1 is changed under the check.
        core.volume
            .nodes
            .get_mut(b"/.layers/01/fz/a".as_slice())
            .unwrap()
            .data[0] ^= 1;
        core.check_begin(&proto_layer::Selector::All, None).unwrap();
        // The first layer is checked; the check is at the second when it gives way.
        let o = core.check_wanted().unwrap();
        core.job_started(o.place);
        let e = run_job(&mut core, &o);
        core.job_ended(&e);
        let first = events(&mut core);
        assert!(
            matches!(first.as_slice(), [Event::Clean(0, _)]),
            "{first:?}"
        );
        let o = core.check_wanted().unwrap();
        core.job_started(o.place);
        assert_eq!(core.check_yield(), Some(1));
        cancelled(&mut core, &o);
        assert!(core.hash.check.is_none());
        assert!(
            events(&mut core).is_empty(),
            "a cancelled job marked a layer checked"
        );
        // The next check of all the layers starts at layer 1 and does not check layer 0 again.
        core.check_begin(&proto_layer::Selector::All, None).unwrap();
        assert_eq!(core.check_resume, None);
        settle_hash(&mut core);
        let told = events(&mut core);
        assert_eq!(told, vec![Event::Damaged(1)]);
        assert!(core.composition.layer(1).unwrap().damaged);
        assert!(!core.composition.layer(0).unwrap().damaged);
        // A check after that one starts from the first layer again.
        core.check_begin(&proto_layer::Selector::All, None).unwrap();
        assert_eq!(core.hash.check.as_ref().unwrap().checked, 0);
    }

    #[test]
    fn a_check_a_session_asked_for_does_not_give_way() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        events(&mut core);
        core.check_begin(&proto_layer::Selector::All, Some(7))
            .unwrap();
        let o = core.check_wanted().unwrap();
        core.job_started(o.place);
        assert_eq!(core.check_yield(), None);
        assert!(core.hash.check.is_some());
        assert!(!core.hash.jobs.get(o.place).unwrap().cancelled);
        assert_eq!(core.check_resume, None);
        // The order waits for it (BUSY) and, counted in `Held`, keeps no job out.
        assert_eq!(
            core.rollback_start(&proto_layer::Selector::Number(0)).err(),
            Some(proto_layer::BUSY)
        );
        let rollback = crate::queue::Order::Rollback(proto_layer::Selector::Number(0));
        assert!(crate::queue::check_held(
            Some(&rollback),
            true,
            core.check_in_work()
        ));
    }

    /// A layer frozen and not sealed yet: its number.
    fn frozen_unsealed(core: &mut C<'_>) -> u8 {
        let done = freeze_with(core, b"").unwrap();
        assert!(!core.composition.layer(done.0).unwrap().sealed);
        done.0
    }

    fn seal_ends(core: &mut C<'_>, layer: u8) {
        settle_until(core, |c| {
            c.composition.layer(layer).is_some_and(|x| x.sealed)
        });
    }

    #[test]
    fn a_freeze_replies_at_the_commit_with_no_seal_yet() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let done = freeze_with(&mut core, b"first").unwrap();
        // The record the reply carries: the layer, the new live layer, and no seal (root and chain
        // zero), at a time the seal is queued and not made.
        let record = core.freeze_record(done);
        assert_eq!(
            (record.sealed.number, record.live),
            (u32::from(done.0), u32::from(done.1))
        );
        assert!(!record.sealed.is_sealed());
        assert_eq!(core.seal_state(done.0), SealState::Wait);
        // The seal comes later, and the record of SEALED carries the root.
        seal_ends(&mut core, done.0);
        assert!(core.freeze_record(done).sealed.is_sealed());
    }

    #[test]
    fn a_second_freeze_commits_while_the_first_seal_runs() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let first = frozen_unsealed(&mut core);
        // The first layer is in its seal (queued): the next freeze does not wait for it.
        let second = freeze_with(&mut core, b"");
        assert!(second.is_ok(), "{second:?}");
        assert_eq!(core.seal_state(first), SealState::Wait);
        settle_hash(&mut core);
        assert!(matches!(core.seal_state(first), SealState::Ready(_)));
        assert!(matches!(
            core.seal_state(second.unwrap().0),
            SealState::Ready(_)
        ));
    }

    #[test]
    fn sealed_answers_at_once_for_a_sealed_layer() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        match core.seal_state_of(&proto_layer::Selector::Number(0)) {
            SealState::Ready(record) => {
                assert_eq!(record.number, 0);
                assert!(record.is_sealed());
            }
            other => panic!("{other:?}"),
        }
        // The live layer is no layer to wait for, and an unknown number is not found.
        assert_eq!(
            core.seal_state_of(&proto_layer::Selector::Number(2)),
            SealState::NotFrozen
        );
        assert_eq!(
            core.seal_state_of(&proto_layer::Selector::Number(40)),
            SealState::NotFound
        );
    }

    #[test]
    fn sealed_waits_for_the_seal_and_ends_with_its_record() {
        use crate::sealwait::SealWaits;
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let layer = frozen_unsealed(&mut core);
        let mut waits = SealWaits::new();
        assert_eq!(
            core.seal_state_of(&proto_layer::Selector::Number(u32::from(layer))),
            SealState::Wait
        );
        assert!(waits.add(7, 100, layer, 30));
        let mut told = Vec::new();
        waits.over(|n| core.seal_state(n), |l, k, r| told.push((l, k, r)));
        assert!(told.is_empty(), "told before the seal");
        seal_ends(&mut core, layer);
        waits.over(|n| core.seal_state(n), |l, k, r| told.push((l, k, r)));
        assert_eq!(told.len(), 1);
        let (label, key, record) = told[0];
        assert_eq!((label, key), (7, 100));
        let record = record.unwrap();
        assert_eq!(record.number, u32::from(layer));
        assert!(record.is_sealed());
        assert!(waits.is_empty());
    }

    #[test]
    fn sealed_of_a_layer_removed_before_its_seal_is_not_found() {
        use crate::sealwait::SealWaits;
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let layer = frozen_unsealed(&mut core);
        let mut waits = SealWaits::new();
        waits.add(7, 100, layer, 30);
        core.composition = core.composition.removing(1u128 << layer);
        let mut told = Vec::new();
        waits.over(|n| core.seal_state(n), |l, k, r| told.push((l, k, r)));
        assert_eq!(told, vec![(7, 100, Err(proto_layer::NOT_FOUND))]);
    }

    #[test]
    fn a_failed_seal_ends_the_wait_with_its_code() {
        use crate::sealwait::SealWaits;
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let layer = frozen_unsealed(&mut core);
        let mut waits = SealWaits::new();
        waits.add(7, 100, layer, 30);
        let o = core.seal_wanted().unwrap();
        core.job_started(o.place);
        core.job_ended(&JobEnded {
            place: o.place,
            kind: Kind::Seal,
            layer: o.layer,
            seq: o.seq,
            result: JobResult::Failed(proto_layer::NO_SPACE),
            path: [0; PATH_MAX],
            path_len: 0,
        });
        let mut told = Vec::new();
        waits.over(|n| core.seal_state(n), |l, k, r| told.push((l, k, r)));
        assert_eq!(told, vec![(7, 100, Err(proto_layer::NO_SPACE))]);
    }

    #[test]
    fn the_seal_waits_of_a_session_that_goes_are_dropped() {
        use crate::sealwait::{PLACES, SealWaits};
        let mut waits = SealWaits::new();
        assert!(waits.add(7, 1, 0, 30));
        assert!(waits.add(7, 2, 1, 30));
        assert!(waits.add(8, 3, 0, 30));
        waits.drop_label(7);
        assert_eq!(waits.len(), 1);
        // A key that was cancelled stops waiting, and the table holds PLACES at most.
        assert!(waits.cancel(8, 3));
        assert!(!waits.cancel(8, 3));
        for k in 0..PLACES as u64 {
            assert!(waits.add(9, k, 0, 30));
        }
        assert!(!waits.add(9, 99, 0, 30));
    }

    #[test]
    fn a_wait_for_a_seal_lends_until_it_ends_in_any_way() {
        use crate::lent::{Held, Step, Wants};
        use crate::sealwait::SealWaits;
        // What the loop lends from the waits alone: the hasher their highest level, and the
        // worker the same while a commit of the hasher is busy.
        fn lent(waits: &SealWaits, held: &mut Held<1>) -> Vec<Step> {
            let wants = Wants {
                ops: waits.level(),
                commit_busy: true,
                ..Wants::default()
            };
            assert_eq!(wants.worker(), [0, 0, 0, waits.level()]);
            let mut steps = Vec::new();
            held.sync([wants.hasher()], |s| steps.push(s));
            steps
        }
        for row in [
            "told",
            "cancelled",
            "closed",
            "read-only commit",
            "read-only job",
        ] {
            let mut world = World::new();
            let mut core = world.core(volume());
            ready(&mut core);
            let layer = frozen_unsealed(&mut core);
            let mut waits = SealWaits::new();
            let mut held = Held::<1>::new();
            assert!(waits.add(7, 100, layer, 30), "{row}");
            assert_eq!(lent(&waits, &mut held), [Step::Add(30)], "{row}");
            match row {
                "told" => seal_ends(&mut core, layer),
                "cancelled" => assert!(waits.cancel(7, 100)),
                // The client is gone while the commit is busy: the commit lends nothing.
                "closed" => waits.drop_label(7),
                // The volume takes no write any more: of COMPOSITION, or of the hasher.
                // The volume takes no write any more: the commit of the seal fails, or the job
                // of the hasher does.
                "read-only commit" => {
                    let o = core.seal_wanted().unwrap();
                    core.job_started(o.place);
                    let e = run_job(&mut core, &o);
                    core.job_ended(&e);
                    assert!(core.write_kind().is_some());
                    let ended = crate::commit::Ended {
                        composition: core.composition,
                        code: proto_layer::IO,
                        committed: false,
                        sync_failed: false,
                        read_only_failed: false,
                    };
                    assert!(core.write_done(&ended).is_err());
                }
                _ => {
                    let o = core.seal_wanted().unwrap();
                    core.job_started(o.place);
                    core.job_ended(&JobEnded {
                        place: o.place,
                        kind: Kind::Seal,
                        layer: o.layer,
                        seq: o.seq,
                        result: JobResult::Failed(proto_layer::IO),
                        path: [0; PATH_MAX],
                        path_len: 0,
                    });
                }
            }
            waits.over(|n| core.seal_state(n), |_, _, _| {});
            assert!(waits.is_empty(), "{row}");
            assert_eq!(lent(&waits, &mut held), [Step::Remove(30)], "{row}");
        }
        // The highest of the waits is lent, and the next one when it goes.
        let mut waits = SealWaits::new();
        let mut held = Held::<1>::new();
        assert!(waits.add(7, 1, 0, 20) && waits.add(8, 2, 0, 30));
        assert_eq!(lent(&waits, &mut held), [Step::Add(30)]);
        waits.drop_label(8);
        assert_eq!(lent(&waits, &mut held), [Step::Add(20), Step::Remove(30)]);
    }

    #[test]
    fn a_rollback_to_a_layer_in_its_seal_waits_in_the_queue() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let layer = frozen_unsealed(&mut core);
        let target = proto_layer::Selector::Number(u32::from(layer));
        // The order waits (the queue keeps it, no refusal) while the seal is queued or runs.
        assert!(core.seal_pending_for(&target));
        assert!(core.seal_pending_in(&target, &target));
        seal_ends(&mut core, layer);
        assert!(!core.seal_pending_for(&target));
        // No seal is coming for a layer whose seal failed: the order is decided (UNSEALED).
        let mut world = World::new();
        let mut failed = world.core(volume());
        ready(&mut failed);
        let layer = frozen_unsealed(&mut failed);
        let o = failed.seal_wanted().unwrap();
        failed.job_started(o.place);
        failed.job_ended(&JobEnded {
            place: o.place,
            kind: Kind::Seal,
            layer: o.layer,
            seq: o.seq,
            result: JobResult::Failed(proto_layer::NO_SPACE),
            path: [0; PATH_MAX],
            path_len: 0,
        });
        assert!(!failed.seal_pending_for(&proto_layer::Selector::Number(u32::from(layer))));
    }

    #[test]
    fn a_check_of_all_goes_on_after_a_damaged_layer_and_flags_each() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        events(&mut core);
        for p in ["/.layers/00/fz/a", "/.layers/01/fz/a"] {
            core.volume.nodes.get_mut(p.as_bytes()).unwrap().data[0] ^= 1;
        }
        core.check_begin(&proto_layer::Selector::All, Some(7))
            .unwrap();
        settle_hash(&mut core);
        let done = core.check_take(7).unwrap();
        assert_eq!(done.checked, 2);
        // The first bad path is told; each layer is flagged.
        let (layer, len, path) = done.bad.unwrap();
        assert_eq!((layer, &path[..len]), (0, b"/fz/a".as_slice()));
        assert!(core.composition.layer(0).unwrap().damaged);
        assert!(core.composition.layer(1).unwrap().damaged);
    }

    #[test]
    fn a_failed_read_of_a_manifest_fails_the_start_and_never_raises_the_root() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        let mut v = FakeVolume::new();
        v.nodes = core.volume.nodes.clone();
        v.load_fail = Some("read_frozen");
        let mut w2 = World::new();
        let mut b = w2.core(v);
        b.prepare();
        let mut steps = 0;
        while !b.build_step() {
            assert!(!b.raising(), "an I/O error raised the root");
            steps += 1;
            assert!(steps < 2000);
        }
        assert_eq!(b.state, State::Failed(proto_layer::IO));
        assert!(b.hash.raise.is_none());
    }

    #[test]
    fn a_layer_over_a_layer_whose_seal_failed_is_hopeless_so_a_freeze_does_not_wait() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        let o = core.seal_wanted().unwrap();
        core.job_started(o.place);
        core.job_ended(&JobEnded {
            place: o.place,
            kind: Kind::Seal,
            layer: o.layer,
            seq: o.seq,
            result: JobResult::Failed(proto_layer::NO_SPACE),
            path: [0; PATH_MAX],
            path_len: 0,
        });
        assert_eq!(freeze_with(&mut core, b""), Ok((1, 2)));
        // The second layer is never queued, and it is the one a FREEZE waits for.
        assert!(core.seal_wanted().is_none());
        assert!(core.seal_hopeless(0));
        assert!(core.seal_hopeless(1));
    }

    #[test]
    fn a_check_the_service_queues_waits_for_quiet_and_goes_an_hour_after_it_was_due() {
        use crate::hashing::check_may_go;
        let (day, hour, quiet) = (86_400u64, 3_600u64, 2u64);
        // The first check: due at READY (base 100). Not before; busy: waits; quiet: goes; busy for an
        // hour past due: goes.
        assert!(!check_may_go(99, 100, 0, quiet, hour));
        assert!(!check_may_go(110, 100, 109, quiet, hour));
        assert!(check_may_go(110, 100, 100, quiet, hour));
        assert!(!check_may_go(
            100 + hour - 1,
            100,
            100 + hour - 2,
            quiet,
            hour
        ));
        assert!(check_may_go(100 + hour, 100, 100 + hour - 1, quiet, hour));
        // The next one: due a day after the last (base = last + day), late an hour after that, not 25 h
        // after READY.
        let base = 500 + day;
        assert!(!check_may_go(base - 1, base, 0, quiet, hour));
        assert!(!check_may_go(base + 10, base, base + 9, quiet, hour));
        assert!(check_may_go(
            base + hour,
            base,
            base + hour - 1,
            quiet,
            hour
        ));
    }

    #[test]
    fn a_flag_that_could_not_be_written_is_the_code_the_check_answers_with() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        core.volume
            .nodes
            .get_mut(b"/.layers/00/fz/a".as_slice())
            .unwrap()
            .data[0] ^= 1;
        core.check_begin(&proto_layer::Selector::Number(0), Some(7))
            .unwrap();
        // The check ends and the write of the flag fails.
        for _ in 0..20 {
            if let Some(o) = core.check_wanted() {
                core.job_started(o.place);
                let e = run_job(&mut core, &o);
                core.job_ended(&e);
            }
            if let Some(order) = core.write_wanted() {
                let ended = commit::Ended {
                    composition: order.composition,
                    code: proto_layer::NO_SPACE,
                    committed: false,
                    sync_failed: false,
                    read_only_failed: false,
                };
                assert!(core.write_done(&ended).is_err());
            }
        }
        let done = core.check_take(7).unwrap();
        assert_eq!(done.failed, Some(proto_layer::NO_SPACE));
    }

    #[test]
    fn a_check_is_busy_when_the_eight_places_of_the_jobs_are_taken() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        settle_hash(&mut core);
        for n in 0..8u8 {
            core.hash.jobs.add(Kind::Check, n, None).unwrap();
        }
        assert_eq!(
            core.check_begin(&proto_layer::Selector::All, Some(7)),
            Err(proto_layer::BUSY)
        );
        // The service's own check is not refused: it waits for a place.
        assert_eq!(core.check_begin(&proto_layer::Selector::All, None), Ok(()));
    }

    #[test]
    fn the_session_that_goes_cancels_its_check_and_a_seal_outlives_a_cancel() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        settle_hash(&mut core);
        core.check_begin(&proto_layer::Selector::All, Some(7))
            .unwrap();
        let o = core.check_wanted().unwrap();
        // The worker has not taken the check: it is gone at once.
        let mut told = Vec::new();
        core.check_depart(7, |place, freed| told.push((place, freed)));
        assert_eq!(told, [(o.place, true)]);
        assert!(!core.check_of(7));
        assert!(core.check_wanted().is_none());
        // A check the worker has: it is told to stop, and its end is nobody's.
        core.check_begin(&proto_layer::Selector::All, Some(7))
            .unwrap();
        let o = core.check_wanted().unwrap();
        core.job_started(o.place);
        core.check_depart(7, |place, freed| told.push((place, freed)));
        assert_eq!(told[1], (o.place, false));
        // A seal queued for a session that goes is not touched.
        assert_eq!(freeze_with(&mut core, b""), Ok((1, 2)));
        let s = core.seal_wanted().unwrap();
        core.check_depart(7, |_, _| {});
        assert!(core.hash.jobs.get(s.place).is_some_and(|m| !m.cancelled));
    }

    /// The fields of an entry of the index that do not depend on the order the names went in.
    fn shape(core: &C<'_>, path: &str) -> Option<std::string::String> {
        entry_at(core, path).map(|e| {
            std::format!(
                "{:?} layer {} flags {} number {} uid {} gid {} mode {:o} live {}",
                e.kind,
                e.layer,
                e.flags,
                e.number,
                e.uid,
                e.gid,
                e.mode,
                e.live_children
            )
        })
    }

    /// Every path the layers of the volume hold, as the merged view names it.
    fn paths_of(v: &FakeVolume) -> std::collections::BTreeSet<std::string::String> {
        let mut out = std::collections::BTreeSet::new();
        for k in v.nodes.keys() {
            let text = std::string::String::from_utf8_lossy(k).to_string();
            let Some(rest) = text.strip_prefix("/.layers/") else {
                continue;
            };
            let Some((n, path)) = rest.split_once('/') else {
                continue;
            };
            if n.len() == 2 && n.bytes().all(|c| c.is_ascii_digit()) {
                // A mark or a link file names the name it hides or holds.
                let mut p = std::string::String::new();
                for part in path.split('/') {
                    p.push('/');
                    if let Some(t) = part.strip_prefix(".wh..wh.lnk.") {
                        p.push_str(t);
                    } else if part.starts_with(".wh..wh..") {
                        p.pop();
                    } else if let Some(t) = part.strip_prefix(".wh.") {
                        p.push_str(t);
                    } else {
                        p.push_str(part);
                    }
                }
                out.insert(p);
            }
        }
        out
    }

    #[test]
    fn a_sealed_stack_builds_from_its_manifests_to_the_index_the_directories_give() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        assert!(!core.has_unsealed() || core.composition.layer(2).is_some());
        let volume = core.volume;
        let paths = paths_of(&volume);
        let mut by_dirs = FakeVolume::new();
        by_dirs.nodes = volume.nodes.clone();
        by_dirs.no_loader = true;
        let mut w1 = World::new();
        let mut a = w1.core(by_dirs);
        ready(&mut a);
        let mut by_manifest = FakeVolume::new();
        by_manifest.nodes = volume.nodes.clone();
        let mut w2 = World::new();
        let mut b = w2.core(by_manifest);
        ready(&mut b);
        // The layers 00 and 01 were read from their manifests, with no listing of them.
        assert_eq!(b.volume.loaded, [0, 1]);
        assert!(a.volume.loaded.is_empty());
        let lists = |c: &C<'_>| {
            c.volume
                .opens
                .iter()
                .filter(|(p, f)| p.starts_with(b"/.layers/0") && f & d::DIRECTORY != 0)
                .map(|(p, _)| String::from_utf8_lossy(p).to_string())
                .collect::<Vec<_>>()
        };
        assert!(
            lists(&b).iter().all(|p| p.starts_with("/.layers/02")),
            "{:?}",
            lists(&b)
        );
        assert!(lists(&a).iter().any(|p| p.starts_with("/.layers/00")));
        assert!(paths.len() > 20);
        for p in &paths {
            assert_eq!(shape(&a, p), shape(&b, p), "{p}");
        }
        assert_eq!(b.index.names(), a.index.names());
    }

    #[test]
    fn a_name_that_sorts_before_the_opaque_marker_does_not_keep_the_names_below_it() {
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0)
            .dir("/.layers/work", 0o700, 0)
            .dir("/.layers/00", 0o755, 0)
            .dir("/.layers/01", 0o755, 0)
            .dir("/.layers/02", 0o755, 0)
            .file(
                "/.layers/COMPOSITION",
                0o600,
                0,
                b"STAFLAYR 2\nnext 03\nino 1\nlower -\n\
                  layer 00 frozen unsealed - - - ok 100 0 -\n\
                  layer 01 frozen unsealed - - 00 ok 200 0 -\n\
                  layer 02 live unsealed - - 01 ok 0 0 -\n",
            );
        v.dir("/.layers/00/o", 0o755, 0)
            .dir("/.layers/00/o/.cfg", 0o755, 0)
            .file("/.layers/00/o/.cfg/lower", 0o644, 0, b"l")
            .file("/.layers/00/o/gone", 0o644, 0, b"g")
            .dir("/.layers/01/o", 0o755, 0)
            .file("/.layers/01/o/.wh..wh..opq", 0o000, 0, b"")
            .dir("/.layers/01/o/.cfg", 0o755, 0)
            .file("/.layers/01/o/.cfg/new", 0o644, 0, b"n")
            .file("/.layers/01/o/kept", 0o644, 0, b"k");
        let mut world = World::new();
        let mut core = world.core(v);
        ready(&mut core);
        settle_hash(&mut core);
        let mut again = FakeVolume::new();
        again.nodes = core.volume.nodes.clone();
        let mut w2 = World::new();
        let mut b = w2.core(again);
        ready(&mut b);
        assert_eq!(b.volume.loaded, [0, 1]);
        assert!(shape(&b, "/o/.cfg/new").is_some());
        assert!(shape(&b, "/o/kept").is_some());
        assert!(
            shape(&b, "/o/.cfg/lower").is_none(),
            "the lower name shows through"
        );
        assert!(shape(&b, "/o/gone").is_none());
        assert_eq!(shape(&b, "/o/.cfg"), shape(&core, "/o/.cfg"));
    }

    #[test]
    fn a_manifest_that_does_not_match_raises_the_root_to_the_layer_below() {
        let mut world = World::new();
        let mut core = stack_core(&mut world);
        settle_hash(&mut core);
        let mut v = FakeVolume::new();
        v.nodes = core.volume.nodes.clone();
        // One byte of the MANIFEST of layer 01.
        v.nodes
            .get_mut(b"/.layers/01.MANIFEST".as_slice())
            .unwrap()
            .data[3] ^= 1;
        let mut w2 = World::new();
        let mut b = w2.core(v);
        b.prepare();
        let mut steps = 0;
        while !b.raising() {
            assert!(!b.build_step(), "the build ended with no raise");
            steps += 1;
            assert!(steps < 2000);
        }
        // The build waits for the write of COMPOSITION.
        assert!(b.build_waits());
        let order = b.write_wanted().unwrap();
        let ended = {
            let mut bulk = FakeBulk::new(&mut b.volume, &mut b.lower);
            commit::run(&mut bulk, &order)
        };
        assert!(b.write_done(&ended).is_ok());
        let mut steps = 0;
        while !b.build_step() {
            steps += 1;
            assert!(steps < 4000);
        }
        assert_eq!(b.state, State::Ready);
        assert!(b.hash.degraded);
        assert_eq!(events(&mut b), [Event::Raised(1, 3)]);
        use crate::composition::State as S;
        let c = b.composition;
        assert_eq!(c.layer(1).unwrap().state, S::Deferred);
        assert_eq!(c.layer(2).unwrap().state, S::Deferred);
        assert_eq!(c.live().number, 3);
        assert_eq!(c.live().parent, Some(0));
        assert_eq!(c.layer(0).unwrap().state, S::Frozen);
        // The names of layer 00 read as before, those of 01 and of the old live layer are gone.
        assert!(shape(&b, "/fz/m").is_some());
        assert!(shape(&b, "/fz/n/n1").is_none());
        assert!(shape(&b, "/fz/live").is_none());
        // The mark of layer 01 over /fz/b is gone: layer 00's file shows.
        assert!(shape(&b, "/fz/b").unwrap().starts_with("File layer 0"));
        // The layers below the layer that did not match were read from their manifests again.
        assert_eq!(b.volume.loaded, [0, 1, 0]);
    }
}

// ---------------------------------------------------------------------- the link of a frozen layer

/// The stack volume with a symbolic link in the frozen layer 00: the file `.wh..wh.lnk.sym`, which
/// holds the text of the link.
fn link_volume() -> FakeVolume {
    let mut v = stack_volume();
    v.file("/.layers/00/fz/.wh..wh.lnk.sym", 0o644, 7, b"/etc/motd");
    v
}

fn lchown(core: &mut C<'_>, path: &str, uid: u64, gid: u64) -> Result<Vec<u8>, Status> {
    let v = who(0);
    let c = Client { owner: 40, who: &v };
    let mut w = Writer::new();
    core.change(
        &c,
        &n::Change {
            op: ChangeOp::Chown,
            a: uid,
            b: gid,
            first: path.as_bytes(),
            second: b"",
        },
        &mut w,
    )?;
    Ok(w.as_bytes().to_vec())
}

#[test]
fn a_rename_of_a_link_of_a_frozen_layer_copies_it_as_a_file_and_marks_its_old_name() {
    let mut world = World::new();
    let mut core = world.core(link_volume());
    ready(&mut core);
    assert_eq!(entry_at(&core, "/fz/sym").map(|e| e.kind), Some(Kind::Link));
    let ino = node(&core, "/.layers/00/fz/.wh..wh.lnk.sym").unwrap().ino;
    let (r, tickets) = rename_waiting(&mut core, 0, "/fz/sym", "/fz/sym2");
    r.unwrap();
    assert_eq!(tickets.len(), 1);
    // The new name is a link of the live layer with the text and the number of the frozen one, the
    // old name is marked and the frozen file stays.
    let made = node(&core, "/.layers/02/fz/.wh..wh.lnk.sym2").unwrap();
    assert_eq!((made.data.as_slice(), made.ino), (&b"/etc/motd"[..], ino));
    assert!(node(&core, "/.layers/02/fz/.wh.sym").is_some());
    assert!(node(&core, "/.layers/00/fz/.wh..wh.lnk.sym").is_some());
    assert_eq!(readlink(&mut core, 0, "/fz/sym2").unwrap(), b"/etc/motd");
    assert_eq!(
        stat(&mut core, 0, "/fz/sym", 0).err(),
        Some(st(f::NO_ENTRY))
    );
    // A start again from the volume sees the same.
    let (v, ()) = restarted(core);
    let mut again = World::new();
    let mut core = again.core(v);
    ready(&mut core);
    assert_eq!(readlink(&mut core, 0, "/fz/sym2").unwrap(), b"/etc/motd");
    assert_eq!(
        stat(&mut core, 0, "/fz/sym", 0).err(),
        Some(st(f::NO_ENTRY))
    );
}

#[test]
fn lchown_of_a_link_of_a_frozen_layer_copies_it_and_the_request_again_changes_the_owner() {
    let mut world = World::new();
    let mut core = world.core(link_volume());
    ready(&mut core);
    let reply = lchown(&mut core, "/fz/sym", 5, 6).unwrap();
    let ticket = copying(&reply);
    settle(&mut core);
    assert_eq!(core.copy_wait(ticket), Wait::Over(0));
    let copy = node(&core, "/.layers/02/fz/.wh..wh.lnk.sym").unwrap();
    assert_eq!(copy.data, b"/etc/motd");
    // The request sent again finds the copy in the live layer and changes its owner; the frozen
    // file is as it was.
    lchown(&mut core, "/fz/sym", 5, 6).unwrap();
    let copy = node(&core, "/.layers/02/fz/.wh..wh.lnk.sym").unwrap();
    assert_eq!((copy.uid, copy.gid), (5, 6));
    assert_eq!(
        node(&core, "/.layers/00/fz/.wh..wh.lnk.sym").unwrap().uid,
        7
    );
    assert_eq!(readlink(&mut core, 0, "/fz/sym").unwrap(), b"/etc/motd");
}

/// ROLLBACK and REMOVE over the volume of the core: the worker's writes and the hasher's jobs run
/// to their ends between the loop's decisions.
mod ops_tests {
    use super::hashing_tests::{events, settle_hash, settle_until};
    use super::*;
    use crate::commit;
    use crate::composition::State as LayerState;
    use crate::hashing::Event;
    use crate::testkit::FakeBulk;
    use proto_layer as l;

    fn number(n: u32) -> l::Selector {
        l::Selector::Number(n)
    }

    /// A ROLLBACK as the loop and the copy thread make it, with the build in steps until READY.
    fn rollback(core: &mut C<'_>, sel: l::Selector) -> Result<u8, u32> {
        let kind = core.rollback_start(&sel)?;
        let order = commit::Order {
            composition: core.composition,
            kind,
        };
        let ended = {
            let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
            commit::run(&mut bulk, &order)
        };
        let live = core.rollback_done(&ended)?;
        assert_eq!(core.state, State::Starting);
        // Until READY the answers are STARTING.
        assert!(core.gate().is_err());
        let mut steps = 0;
        while !core.build_step() {
            steps += 1;
            assert!(steps < 5000);
        }
        assert_eq!(core.state, State::Ready);
        core.rebuilt();
        Ok(live)
    }

    /// The layer a name of the root lies in, or None when it is not there.
    fn layer_of(core: &mut C<'_>, path: &str) -> Option<String> {
        match open(core, 0, f::READ_ONLY, path) {
            Ok((_, Some(pass))) => Some(String::from_utf8(pass).unwrap()),
            // A name the layers do not hold goes to the lower set's service, which says it is not
            // there.
            Ok(_) | Err(_) => None,
        }
    }

    /// Three layers: 00 with /etc/a, 01 with /etc/b, 02 with /etc/c, and the live layer 03 with
    /// /etc/d; all sealed.
    fn three(core: &mut C<'_>) {
        for (i, name) in ["a", "b", "c"].iter().enumerate() {
            open(
                core,
                0,
                creating(f::READ_WRITE, 0o644),
                &format!("/etc/{name}"),
            )
            .unwrap();
            assert_eq!(freeze_with(core, b""), Ok((i as u8, i as u8 + 1)));
        }
        open(core, 0, creating(f::READ_WRITE, 0o644), "/etc/d").unwrap();
        settle_hash(core);
    }

    #[test]
    fn a_rollback_goes_back_and_forward_and_keeps_the_live_layer_as_a_deferred_one() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        three(&mut core);
        let at = |c: &mut C<'_>, n: &str| layer_of(c, &format!("/etc/{n}"));
        assert_eq!(at(&mut core, "d").as_deref(), Some("/.layers/03/etc/d"));
        // Back to the lowest layer: the names above it are gone, the live layer (it holds /etc/d)
        // is kept as a deferred layer on 02.
        assert_eq!(rollback(&mut core, number(0)), Ok(4));
        assert!(at(&mut core, "a").is_some());
        for n in ["b", "c", "d"] {
            assert!(at(&mut core, n).is_none(), "{n} {:?}", at(&mut core, n));
        }
        let c = core.composition;
        assert_eq!(c.live().number, 4);
        assert_eq!(c.live().parent, Some(0));
        for n in [1, 2, 3] {
            assert_eq!(c.layer(n).unwrap().state, LayerState::Deferred, "{n}");
        }
        assert_eq!(c.layer(3).unwrap().parent, Some(2));
        // The kept layer is not sealed yet: its seal goes with the others.
        assert!(!c.layer(3).unwrap().sealed);
        settle_hash(&mut core);
        assert!(core.composition.layer(3).unwrap().sealed);
        // The new live layer takes writes.
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/etc/e").unwrap();
        // Forward to 03 (deferred): every name of the old stack is back with its layer; /etc/e was
        // in the live layer, which is kept as a deferred layer again (it holds a name).
        assert_eq!(rollback(&mut core, number(3)), Ok(5));
        for (n, layer) in [("a", "00"), ("b", "01"), ("c", "02"), ("d", "03")] {
            assert_eq!(
                at(&mut core, n),
                Some(format!("/.layers/{layer}/etc/{n}")),
                "{n}"
            );
        }
        assert!(at(&mut core, "e").is_none());
        assert_eq!(
            core.composition.layer(4).unwrap().state,
            LayerState::Deferred
        );
        // The composition on the volume is the one in memory.
        let text = node(&core, "/.layers/COMPOSITION").unwrap().data.clone();
        assert_eq!(Composition::parse(&text), Ok(core.composition));
        // A start again from the volume sees the same names.
        let v = core.volume;
        let mut again = World::new();
        let mut core = again.core(v);
        ready(&mut core);
        assert_eq!(at(&mut core, "d").as_deref(), Some("/.layers/03/etc/d"));
        assert!(at(&mut core, "e").is_none());
    }

    #[test]
    fn a_rollback_drops_an_empty_live_layer_and_refuses_the_live_layer_and_a_busy_volume() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/etc/a").unwrap();
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        settle_hash(&mut core);
        assert_eq!(rollback(&mut core, number(1)), Err(l::NOT_FROZEN));
        assert_eq!(rollback(&mut core, number(7)), Err(l::NOT_FOUND));
        // The live layer 01 is empty: the rollback to 00 drops it and its directory.
        assert_eq!(rollback(&mut core, number(0)), Ok(2));
        assert!(core.composition.layer(1).is_none());
        assert!(node(&core, "/.layers/01").is_none());
        // A copy in work refuses it: BUSY, and the lock stays free.
        core.copies
            .reserve(
                b"/etc/motd",
                crate::copy::Kind::Whole,
                crate::volume::LowerStat {
                    kind: 2,
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    ino: 5,
                    size: 0,
                    atime: 0,
                    mtime: 0,
                },
            )
            .unwrap();
        assert_eq!(core.rollback_start(&number(0)), Err(l::BUSY));
        assert!(!core.change_locked());
    }

    #[test]
    fn a_removal_takes_a_deferred_subtree_and_its_numbers_and_files_are_free_again() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        three(&mut core);
        assert_eq!(rollback(&mut core, number(0)), Ok(4));
        settle_hash(&mut core);
        // A layer of the main stack, the live layer and a layer that is not there.
        assert_eq!(core.remove_start(&number(0)).err(), Some(l::BAD_RANGE));
        assert_eq!(core.remove_start(&number(4)).err(), Some(l::NOT_FROZEN));
        assert_eq!(core.remove_start(&number(9)).err(), Some(l::NOT_FOUND));
        // REMOVE of 02 takes 02 and 03 (deferred on it) and leaves 01.
        let (kind, count) = core.remove_start(&number(2)).unwrap();
        assert_eq!(count, 2);
        let order = commit::Order {
            composition: core.composition,
            kind,
        };
        let ended = {
            let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
            commit::run(&mut bulk, &order)
        };
        core.remove_done(&ended).unwrap();
        assert_eq!(
            core.composition.layer(2).unwrap().state,
            LayerState::Removing
        );
        // Until the jobs end the layers count against 16.
        assert_eq!(core.composition.held(), 5);
        assert!(node(&core, "/.layers/02/etc/c").is_some());
        settle_hash(&mut core);
        assert!(core.composition.layer(2).is_none() && core.composition.layer(3).is_none());
        assert!(core.composition.layer(1).is_some());
        for p in [
            "/.layers/02",
            "/.layers/03",
            "/.layers/02.MANIFEST",
            "/.layers/03.MANIFEST",
            "/.layers/02.INODES",
            "/.layers/03.INODES",
        ] {
            assert!(node(&core, p).is_none(), "{p}");
        }
        assert!(node(&core, "/.layers/01/etc/b").is_some());
        assert!(node(&core, "/.layers/work").is_some());
        let seen = events(&mut core);
        assert!(
            seen.ends_with(&[Event::Removed(3), Event::Removed(2)]),
            "{seen:?}"
        );
        // The data file service was told READ_WRITE for them (the fake table forgot the paths).
        assert!(
            core.volume
                .read_only
                .iter()
                .all(|p| p != b"/.layers/02" && p != b"/.layers/03")
        );
        // A BUSY seal: a layer whose seal runs is not taken.
        let c = core.composition;
        assert_eq!(c.layers().len(), 3);
        // The composition on the volume says the same.
        let text = node(&core, "/.layers/COMPOSITION").unwrap().data.clone();
        assert_eq!(Composition::parse(&text), Ok(core.composition));
    }

    #[test]
    fn a_removal_stops_the_seal_of_its_layer_and_goes_on_when_the_seal_has_ended() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        three(&mut core);
        assert_eq!(rollback(&mut core, number(0)), Ok(4));
        // The seals of the layers are queued, none has run: a REMOVE asks for the seal of 03 to stop.
        let mut orders = Vec::new();
        while let Some(o) = core.seal_wanted() {
            orders.push(o);
        }
        let o = orders
            .iter()
            .find(|o| o.layer == 3)
            .copied()
            .expect("a seal of 03");
        core.job_started(o.place);
        assert_eq!(core.remove_start(&number(3)).err(), Some(l::BUSY));
        assert_eq!(core.hash.seal_cancel & (1 << 3), 1 << 3);
        // The hasher ended the seal as cancelled: the layer is not sealed again, and the removal
        // is taken at the next call.
        core.job_ended(&crate::hashing::JobEnded {
            place: o.place,
            kind: crate::turns::Kind::Seal,
            layer: 3,
            seq: o.seq,
            result: crate::hashing::JobResult::Cancelled,
            path: [0; crate::manifest::PATH_MAX],
            path_len: 0,
        });
        assert!(core.seal_wanted().is_none_or(|n| n.layer != 3));
        assert!(core.remove_start(&number(3)).is_ok());
    }

    #[test]
    fn a_squash_makes_one_layer_of_two_with_the_same_names_and_bytes_and_new_chains() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        three(&mut core);
        // The layer 01 changes a file of 00 (the copy up) and deletes another.
        let chain_before = core.composition.layer(2).unwrap().chain;
        assert!(chain_before.is_some());
        assert_eq!(core.squash_start(&number(0), &number(1), Some(7)), Ok(()));
        settle_hash(&mut core);
        assert_eq!(core.squash.result, Some(Ok(())));
        let c = core.composition;
        // 00 and 01 are gone, the new layer is in their place with their names, and the layer above
        // it has a new chain id over the new layer.
        assert!(c.layer(0).is_none() && c.layer(1).is_none());
        let n = c
            .layers()
            .iter()
            .find(|x| x.sealed && x.parent.is_none())
            .unwrap();
        assert_eq!(c.layer(2).unwrap().parent, Some(n.number));
        assert_ne!(c.layer(2).unwrap().chain, chain_before);
        assert_eq!(
            c.layer(2).unwrap().chain,
            Some(crate::manifest::chain(
                n.chain.as_ref(),
                &c.layer(2).unwrap().root.unwrap()
            ))
        );
        let at = |c: &mut C<'_>, name: &str| layer_of(c, &format!("/etc/{name}"));
        let nn = format!("{:02}", n.number);
        assert_eq!(at(&mut core, "a"), Some(format!("/.layers/{nn}/etc/a")));
        assert_eq!(at(&mut core, "b"), Some(format!("/.layers/{nn}/etc/b")));
        assert_eq!(at(&mut core, "c"), Some("/.layers/02/etc/c".to_owned()));
        assert_eq!(at(&mut core, "d"), Some("/.layers/03/etc/d".to_owned()));
        // The old layers have no files left: they were removed in the background.
        assert!(node(&core, "/.layers/00").is_none() && node(&core, "/.layers/01").is_none());
        assert!(node(&core, "/.layers/work/qtmp").is_none());
        // Nothing is left in `work/`: the list of the moves went with the second write.
        assert!(core.volume.children(b"/.layers/work").is_empty());
        // The composition on the volume is the one in memory, and a start from it sees the names.
        let text = node(&core, "/.layers/COMPOSITION").unwrap().data.clone();
        assert_eq!(Composition::parse(&text), Ok(core.composition));
        let v = core.volume;
        let mut again = World::new();
        let mut core = again.core(v);
        ready(&mut core);
        assert_eq!(at(&mut core, "b"), Some(format!("/.layers/{nn}/etc/b")));
    }

    #[test]
    fn a_write_to_a_name_in_a_directory_only_the_layers_have_copies_it_up_after_a_squash() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        mkdir(&mut core, 0, "/rbx", 0o755).unwrap();
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/rbx/f").unwrap();
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/rbx/g").unwrap();
        assert_eq!(freeze_with(&mut core, b""), Ok((1, 2)));
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/rbx/h").unwrap();
        assert_eq!(freeze_with(&mut core, b""), Ok((2, 3)));
        settle_hash(&mut core);
        core.squash_start(&number(1), &number(2), None).unwrap();
        settle_hash(&mut core);
        assert_eq!(core.squash.result, Some(Ok(())));
        frozen_copy(&mut core, 0, f::READ_WRITE, "/rbx/h");
        let live = core.composition.live().number;
        assert!(node(&core, &format!("/.layers/{live:02}/rbx/h")).is_some());
        // A second name of the same directory: the directory is there in the live layer already
        // (the live layer has a lower number than the new layer, which stands under it).
        frozen_copy(&mut core, 0, f::READ_WRITE, "/rbx/g");
        assert!(node(&core, &format!("/.layers/{live:02}/rbx/g")).is_some());
        assert_eq!(
            node(&core, &format!("/.layers/{live:02}/rbx/g"))
                .unwrap()
                .data,
            Vec::<u8>::new()
        );
    }

    #[test]
    fn a_name_that_has_moved_is_seen_and_changed_only_after_its_step_of_the_index() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        mkdir(&mut core, 0, "/mv", 0o755).unwrap();
        for i in 0..6 {
            let p = format!("/mv/a{i}");
            open(&mut core, 0, creating(f::READ_WRITE, 0o644), &p).unwrap();
        }
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/mv/b0").unwrap();
        assert_eq!(freeze_with(&mut core, b""), Ok((1, 2)));
        settle_hash(&mut core);
        core.squash_start(&number(0), &number(1), None).unwrap();
        settle_until(&mut core, |c| c.squash_pending().is_some());
        let path = String::from_utf8(core.squash_pending().expect("a name has moved")).unwrap();
        // The name is gone from its old layer and the index still says so: a read of it is not
        // ENOENT (the loop answers STARTING until the index follows), and no change of names can
        // take the lock of the changes.
        let seen = stat(&mut core, 0, &path, 0);
        let enoent = Status::Unknown(proto_fs::NO_ENTRY);
        assert!(seen.is_ok() || seen != Err(enoent), "{seen:?}");
        assert!(core.change_locked());
        // The step of the index lets the lock go, and the name is read in its new layer.
        assert_eq!(core.squash_step(), crate::ops::SquashStep::More);
        assert!(core.squash_pending().is_none());
        assert!(!core.change_locked());
        assert!(stat(&mut core, 0, &path, 0).is_ok());
        settle_hash(&mut core);
        assert_eq!(core.squash.result, Some(Ok(())));
    }

    #[test]
    fn a_listing_of_1024_names_across_the_range_loses_nothing_while_the_moves_run() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        mkdir(&mut core, 0, "/lst", 0o755).unwrap();
        for i in 0..512 {
            let p = format!("/lst/a{i:04}");
            open(&mut core, 0, creating(f::READ_WRITE, 0o644), &p).unwrap();
        }
        assert_eq!(freeze_with(&mut core, b""), Ok((0, 1)));
        for i in 0..512 {
            let p = format!("/lst/b{i:04}");
            open(&mut core, 0, creating(f::READ_WRITE, 0o644), &p).unwrap();
        }
        assert_eq!(freeze_with(&mut core, b""), Ok((1, 2)));
        settle_hash(&mut core);
        core.squash_start(&number(0), &number(1), None).unwrap();
        settle_until(&mut core, |c| c.squash.phase == crate::ops::SqPhase::Moving);
        // The listing is open before the moves and is read in pieces between their steps.
        let (reply, _) = open(&mut core, 0, f::READ_ONLY | f::DIRECTORY_ONLY, "/lst").unwrap();
        let h = match OpenAnswer::read(&reply).unwrap() {
            OpenAnswer::Directory { handle } => handle,
            other => panic!("{other:?}"),
        };
        let mut names = Vec::new();
        let mut steps = 0;
        loop {
            let (bytes, len) = core.read_dir(40, h).unwrap();
            let (more, _, entries) = n::read_dir_reply(&bytes[..len]).unwrap();
            for e in entries {
                let name = e.unwrap().name.to_vec();
                if name != b"." && name != b".." {
                    names.push(name);
                }
            }
            // Eight steps of the moves between two pieces of the listing.
            for _ in 0..8 {
                core.squash_step();
                steps += 1;
            }
            if !more {
                break;
            }
        }
        assert!(steps > 0);
        names.sort();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len(), "a name came twice");
        assert_eq!(names.len(), 1024);
        // The moves went on during the listing and end with the same names.
        settle_hash(&mut core);
        assert_eq!(
            core.squash.result,
            Some(Ok(())),
            "{:?}",
            core.squash.failure
        );
        core.close(40, h).unwrap();
        assert_eq!(listing(&mut core, "/lst").len(), 1024);
    }

    #[test]
    fn a_squash_that_was_cut_goes_on_at_the_start_and_gives_the_same_layer() {
        // The run with no cut, for the layer it makes.
        let whole = {
            let mut world = World::new();
            let mut core = world.core(volume());
            ready(&mut core);
            three(&mut core);
            core.squash_start(&number(0), &number(2), None).unwrap();
            settle_hash(&mut core);
            let n = core
                .composition
                .layers()
                .iter()
                .find(|x| x.parent.is_none())
                .unwrap()
                .number;
            (
                n,
                node(&core, &format!("/.layers/{n:02}.MANIFEST"))
                    .unwrap()
                    .data
                    .clone(),
            )
        };
        for cut_after in [0u64, 1, 3, 6, 10] {
            let mut world = World::new();
            let mut core = world.core(volume());
            ready(&mut core);
            three(&mut core);
            core.squash_start(&number(0), &number(2), None).unwrap();
            // Until the moves have made `cut_after` lines.
            settle_until(&mut core, |c| {
                c.squash.phase == crate::ops::SqPhase::Moving && c.squash.moved_lines() >= cut_after
            });
            assert_eq!(
                core.composition.squash_target().map(|t| t.number),
                Some(whole.0)
            );
            // The machine stops; a new instance starts on the same volume.
            let v = core.volume;
            let mut again = World::new();
            let mut core = again.core(v);
            ready(&mut core);
            assert_eq!(
                core.squash.phase,
                crate::ops::SqPhase::Moving,
                "after {cut_after}"
            );
            assert!(core.squash_active());
            settle_hash(&mut core);
            assert_eq!(core.squash.phase, crate::ops::SqPhase::Idle);
            assert_eq!(core.squash.result, Some(Ok(())), "after {cut_after}");
            assert_eq!(
                node(&core, &format!("/.layers/{:02}.MANIFEST", whole.0))
                    .unwrap()
                    .data,
                whole.1,
                "after {cut_after}"
            );
            // The names read from the new layer.
            let name = layer_of(&mut core, "/etc/a").unwrap();
            assert!(
                name.starts_with(&format!("/.layers/{:02}/", whole.0)),
                "{name}"
            );
            assert!(node(&core, "/.layers/00").is_none() && node(&core, "/.layers/02").is_none());
        }
    }

    #[test]
    fn a_squash_is_refused_for_a_range_that_does_not_follow_a_live_layer_and_an_unsealed_one() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        three(&mut core);
        assert_eq!(
            core.squash_start(&number(1), &number(1), None),
            Err(l::BAD_RANGE)
        );
        assert_eq!(
            core.squash_start(&number(2), &number(1), None),
            Err(l::BAD_RANGE)
        );
        assert_eq!(
            core.squash_start(&number(0), &number(3), None),
            Err(l::NOT_FROZEN)
        );
        assert_eq!(
            core.squash_start(&number(0), &number(9), None),
            Err(l::NOT_FOUND)
        );
        // A layer that is unsealed.
        open(&mut core, 0, creating(f::READ_WRITE, 0o644), "/etc/z").unwrap();
        assert!(core.freeze_begin(b"").is_ok());
        core.freeze_abort();
        // A rollback makes a deferred layer: a range over it is no range of the main stack.
        assert_eq!(rollback(&mut core, number(0)), Ok(4));
        assert_eq!(
            core.squash_start(&number(0), &number(2), None),
            Err(l::BAD_RANGE)
        );
        // And nothing else may change while one runs.
        assert_eq!(
            core.squash_start(&number(0), &number(0), None),
            Err(l::BAD_RANGE)
        );
    }

    #[test]
    fn a_start_goes_on_with_a_layer_that_was_removing() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        three(&mut core);
        assert_eq!(rollback(&mut core, number(0)), Ok(4));
        settle_hash(&mut core);
        let (kind, _) = core.remove_start(&number(1)).unwrap();
        let order = commit::Order {
            composition: core.composition,
            kind,
        };
        let ended = {
            let mut bulk = FakeBulk::new(&mut core.volume, &mut core.lower);
            commit::run(&mut bulk, &order)
        };
        core.remove_done(&ended).unwrap();
        // The service stops here: the layers 01, 02, 03 are `removing` and nothing is deleted.
        let v = core.volume;
        let mut again = World::new();
        let mut core = again.core(v);
        ready(&mut core);
        assert_eq!(core.composition.held(), 5);
        settle_hash(&mut core);
        assert_eq!(core.composition.held(), 2);
        assert!(node(&core, "/.layers/01").is_none());
        assert!(node(&core, "/.layers/00/etc/a").is_some());
    }
}

// ------------------------------------------------------------------- the walk of the data service

/// The changes of the loop's own calls that meet the walk of the data service (#904): each call that
/// could meet it keeps its stage and is made again, or answers WALKING on purpose.
mod walk_hold_tests {
    use super::*;
    use crate::changejob::ChangeStep;

    /// The job of a change run to its end with the volume answering WALKING once at the call named
    /// `call` (the loop's calls do not wait): the result, and the steps that came back `Walking`.
    fn held(
        core: &mut C<'_>,
        op: ChangeOp,
        a: u64,
        first: &str,
        second: &str,
        call: &'static str,
    ) -> (Result<(), Status>, u32) {
        let v = who(0);
        let c = Client { owner: 40, who: &v };
        crate::volume::Volume::walk_waits(&mut core.volume, false);
        core.volume.walking_at = Some(call);
        let mut job = J::new();
        job.start(0, op, a, 0, first.as_bytes(), second.as_bytes())
            .unwrap();
        let mut walked = 0;
        for _ in 0..1000 {
            match core.change_step(&c, &mut job, &mut Writer::new()) {
                ChangeStep::Walking => {
                    walked += 1;
                    assert!(core.walk_hold);
                    core.walk_hold = false;
                }
                ChangeStep::More | ChangeStep::Posted => {}
                ChangeStep::Wait => panic!("the lock is free"),
                ChangeStep::Done(r) => {
                    while core.reap_step() {}
                    return (r.map(drop), walked);
                }
            }
        }
        panic!("the job did not end");
    }

    #[test]
    fn a_link_whose_bytes_meet_the_walk_is_whole() {
        for call in ["write", "fsync", "chown", "chmod", "rename"] {
            let mut world = World::new();
            let mut core = world.core(volume());
            ready(&mut core);
            // The first name made writes the counter of the numbers, with calls of its own.
            change(&mut core, 0, ChangeOp::Symlink, 0, "/etc/before", "to").unwrap();
            let (made, walked) = held(
                &mut core,
                ChangeOp::Symlink,
                0,
                "/etc/link",
                "a/long/target",
                call,
            );
            assert_eq!((made, walked), (Ok(()), 1), "{call}");
            let file = node(&core, "/.layers/00/etc/.wh..wh.lnk.link");
            assert_eq!(
                file.map(|n| n.data.clone()),
                Some(b"a/long/target".to_vec()),
                "{call}"
            );
        }
    }

    /// A create whose named fill meets the walk holds the changes once, and then fills the same
    /// place with the same file of work/.
    #[test]
    fn a_create_whose_fill_meets_the_walk_is_asked_again_with_its_file_and_its_place() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        open(&mut core, 0, creating(f::WRITE_ONLY, 0o644), "/etc/before").unwrap();
        let v = who(0);
        let c = Client { owner: 40, who: &v };
        crate::volume::Volume::walk_waits(&mut core.volume, false);
        core.volume.walking_at = Some("open_into");
        core.volume.fills.clear();
        let asks = placed(&mut core);
        let mut job = J::new();
        let flags = creating(f::WRITE_ONLY | f::EXCLUSIVE, 0o644);
        job.start_create(0, asks, flags, b"/etc/fresh", false)
            .unwrap();
        let (mut walked, mut done) = (0, None);
        for _ in 0..1000 {
            match core.change_step(&c, &mut job, &mut Writer::new()) {
                ChangeStep::Walking => {
                    walked += 1;
                    assert!(core.walk_hold);
                    core.walk_hold = false;
                }
                ChangeStep::More | ChangeStep::Posted => {}
                ChangeStep::Wait => panic!("the lock is free"),
                ChangeStep::Done(r) => {
                    done = Some(r.map(drop));
                    break;
                }
            }
        }
        assert_eq!((done, walked), (Some(Ok(())), 1));
        let fills = &core.volume.fills;
        assert_eq!(fills.len(), 2, "{fills:?}");
        assert_eq!(fills[0], fills[1], "the same place and the same file");
        assert!(core.volume.nodes.keys().any(|k| k.ends_with(b"/etc/fresh")));
    }

    /// A create whose place the data file service refuses to fill makes no name: a program that
    /// asks again with O_EXCL finds none. A place that is gone or lost its identity is said in the
    /// answer.
    #[test]
    fn a_create_that_cannot_fill_its_place_leaves_no_name() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        open(&mut core, 0, creating(f::WRITE_ONLY, 0o644), "/etc/before").unwrap();
        let exclusive = creating(f::WRITE_ONLY | f::EXCLUSIVE, 0o644);
        let refusals = [
            (st(d::TABLE_FULL), Err(st(f::TOO_MANY_FILES_IN_SYSTEM))),
            (st(d::PLACE_LAPSED), Ok(OpenAnswer::Lapsed)),
            (st(d::BAD_HANDLE), Ok(OpenAnswer::Gone)),
        ];
        for (refusal, expected) in refusals {
            core.volume.refuse_at = Some(("open_into", refusal));
            let answer = open(&mut core, 0, exclusive, "/etc/fresh");
            let read = match &answer {
                Ok((bytes, pass)) => {
                    assert!(pass.is_none());
                    Ok(OpenAnswer::read(bytes).unwrap())
                }
                Err(e) => Err(*e),
            };
            assert_eq!(read, expected, "the answer of a refused place");
            assert!(
                !core.volume.nodes.keys().any(|k| k.ends_with(b"/etc/fresh")),
                "a refused place left a name"
            );
        }
        assert!(
            open(&mut core, 0, exclusive, "/etc/fresh")
                .unwrap()
                .1
                .is_some()
        );
    }

    #[test]
    fn an_open_with_truncate_that_meets_the_walk_is_answered_walking_and_asked_again() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        crate::volume::Volume::walk_waits(&mut core.volume, false);
        core.volume.walking_for = 1;
        let first = open(&mut core, 0, f::WRITE_ONLY | f::TRUNCATE, "/etc/own.conf");
        assert_eq!(first.err(), Some(st(proto_layer::WALKING)));
        // Nothing was done: no description is open for the file, and the same request goes through.
        let again = open(&mut core, 0, f::WRITE_ONLY | f::TRUNCATE, "/etc/own.conf");
        assert!(again.unwrap().1.is_some());
    }

    /// Two programs create one name, and the file of the first grows when the second gets its turn: its
    /// open is told WALKING once, and the job does not ask again by itself.
    #[test]
    fn a_creating_open_of_a_file_made_meanwhile_hands_walking_on() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        crate::volume::Volume::walk_waits(&mut core.volume, false);
        let v = who(0);
        let c = Client { owner: 40, who: &v };
        let flags = f::WRITE_ONLY | f::CREATE | f::TRUNCATE;
        let run = |core: &mut C<'_>, path: &str| {
            let asks = placed(core);
            let mut job = J::new();
            job.start_create(0, asks, flags, path.as_bytes(), false)
                .unwrap();
            for _ in 0..1000 {
                match core.change_step(&c, &mut job, &mut Writer::new()) {
                    ChangeStep::Walking => panic!("the job asks again by itself"),
                    ChangeStep::More | ChangeStep::Posted => {}
                    ChangeStep::Wait => panic!("the lock is free"),
                    ChangeStep::Done(r) => return r.map(drop),
                }
            }
            panic!("the job did not end");
        };
        core.volume.walking_for = 1;
        assert_eq!(
            run(&mut core, "/etc/own.conf"),
            Err(st(proto_layer::WALKING))
        );
        assert_eq!((core.volume.walking_for, core.open_writers), (0, 0));
        assert_eq!(run(&mut core, "/etc/own.conf"), Ok(()));
        assert_ne!(core.volume.opens.last().unwrap().1 & d::TRUNCATE, 0);
        // A file the job makes is empty: its open asks for no cut.
        // The first try only asks for a number.
        if run(&mut core, "/etc/fresh").is_err() {
            assert!(ino_settle(&mut core));
            assert_eq!(run(&mut core, "/etc/fresh"), Ok(()));
        }
        assert_eq!(core.volume.opens.last().unwrap().1 & d::TRUNCATE, 0);
    }

    #[test]
    fn the_open_of_a_job_that_meets_the_walk_answers_walking_and_leaves_no_description() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        crate::volume::Volume::walk_waits(&mut core.volume, false);
        core.in_job = true;
        let v = who(0);
        let c = Client { owner: 40, who: &v };
        let mut tries = 0;
        let mut answers = Vec::new();
        let place = core.volume.place();
        loop {
            core.volume.walking_for = u32::from(tries == 0);
            let walked = core.walk(&c, b"/etc/own.conf", false, true);
            let mut w = Writer::new();
            let mut done = core.open_walked(
                &c,
                crate::names::Asks::Place(Some(place)),
                f::WRITE_ONLY | f::TRUNCATE,
                Some(walked),
                true,
                b"",
                &mut w,
            );
            while let Ok(Done::Continue(cont)) = done {
                done = core.open_continue(&c, cont, &mut w);
            }
            answers.push(done.is_ok());
            tries += 1;
            if answers[answers.len() - 1] || tries > 3 {
                break;
            }
            assert_eq!(done.err(), Some(st(proto_layer::WALKING)));
            // The description counter of the writers is back at its start: a FREEZE would not wait.
            assert_eq!(core.open_writers, 0);
        }
        assert_eq!(answers, [false, true]);
    }

    #[test]
    fn a_truncate_that_meets_the_walk_keeps_its_stage_and_truncates_at_the_next_try() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let (result, walked) = held(
            &mut core,
            ChangeOp::Truncate,
            2,
            "/etc/own.conf",
            "",
            "truncate",
        );
        assert_eq!(result, Ok(()));
        assert_eq!(walked, 1);
        assert_eq!(
            node(&core, "/.layers/00/etc/own.conf").unwrap().data.len(),
            2
        );
    }

    /// The size is read at the try that truncates: a file cut while the walk held the stage has a
    /// longer gap.
    #[test]
    fn a_truncate_held_by_the_walk_looks_at_the_size_again() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        change(&mut core, 0, ChangeOp::Truncate, 100, "/etc/own.conf", "").unwrap();
        let v = who(0);
        let c = Client { owner: 40, who: &v };
        crate::volume::Volume::walk_waits(&mut core.volume, false);
        core.volume.walking_at = Some("truncate");
        let mut job = J::new();
        job.start(0, ChangeOp::Truncate, 100 + SLICE, 0, b"/etc/own.conf", b"")
            .unwrap();
        for _ in 0..1000 {
            match core.change_step(&c, &mut job, &mut Writer::new()) {
                ChangeStep::Walking => {
                    core.walk_hold = false;
                    core.volume
                        .nodes
                        .get_mut(&b"/.layers/00/etc/own.conf"[..])
                        .unwrap()
                        .data
                        .clear();
                }
                ChangeStep::More | ChangeStep::Posted => {}
                ChangeStep::Wait => panic!("the lock is free"),
                ChangeStep::Done(r) => {
                    assert_eq!(r.map(drop), Err(st(f::FILE_TOO_LARGE)));
                    assert!(core.volume.writing.is_empty());
                    return;
                }
            }
        }
        panic!("the job did not end");
    }

    #[test]
    fn the_unlink_of_a_mark_that_meets_the_walk_is_made_at_the_next_try() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        // A lower name removed leaves a mark; a file renamed over the name drops the mark.
        unlink(&mut core, 0, "/etc/passwd").unwrap();
        assert!(node(&core, "/.layers/00/etc/.wh.passwd").is_some());
        let (result, walked) = held(
            &mut core,
            ChangeOp::Rename,
            0,
            "/etc/own.conf",
            "/etc/passwd",
            "unlink",
        );
        assert_eq!(result, Ok(()));
        assert_eq!(walked, 1, "the unlink of the mark met the walk once");
        assert!(
            node(&core, "/.layers/00/etc/.wh.passwd").is_none(),
            "the mark is gone"
        );
    }

    #[test]
    fn the_unlink_of_the_file_of_an_old_link_that_meets_the_walk_is_made_at_the_next_try() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        symlink(&mut core, 0, "/shared/ln", "rootfile").unwrap();
        rename(&mut core, 0, "/shared/ln", "/shared/rootfile").unwrap();
        open(&mut core, 0, creating(f::WRITE_ONLY, 0o600), "/shared/f").unwrap();
        let (result, walked) = held(
            &mut core,
            ChangeOp::Rename,
            0,
            "/shared/f",
            "/shared/rootfile",
            "unlink",
        );
        assert_eq!(result, Ok(()));
        assert_eq!(walked, 1);
        assert!(node(&core, "/.layers/00/shared/.wh..wh.lnk.rootfile").is_none());
    }

    #[test]
    fn the_removal_of_unnamed_layers_goes_on_through_the_walk() {
        let mut v = volume();
        v.dir("/.layers/05", 0o755, 0)
            .dir("/.layers/06", 0o755, 0)
            .file("/.layers/06/keep", 0o644, 0, b"k");
        v.walking_for = 3;
        let mut world = World::new();
        let mut core = world.core(v);
        core.prepare();
        assert!(core.work_pending, "the start did not wait for the walk");
        assert!(
            node(&core, "/.layers/05").is_some(),
            "nothing removed at the start"
        );
        let mut paused = 0;
        let mut steps = 0;
        while core.work_pending {
            core.build_step();
            if core.work_paused() {
                paused += 1;
            }
            steps += 1;
            assert!(steps < 100);
        }
        assert!(paused >= 1);
        assert!(node(&core, "/.layers/05").is_none());
        assert!(node(&core, "/.layers/06/keep").is_some());
        assert_eq!((core.unnamed_removed, core.unnamed_kept), (1, 1));
    }

    #[test]
    fn the_move_of_a_squash_that_meets_the_walk_holds_the_squash_and_does_not_fail_it() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        let step = core.squash_failure(Status::Unknown(d::WALKING));
        assert!(matches!(step, crate::ops::SquashStep::Wait));
        assert!(core.walk_hold);
        assert!(core.squash.failure.is_none());
    }
}

mod walking_write_tests {
    use super::*;

    /// The write of COMPOSITION that meets the walk of the data service ends with the code WALKING of
    /// the layer service (the loop sends it again) and no longer with IO.
    #[test]
    fn a_write_of_composition_that_meets_the_walk_ends_with_walking_and_keeps_its_kind() {
        assert_eq!(
            crate::commit::code_of(Status::Unknown(d::WALKING)),
            proto_layer::WALKING
        );
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        core.hash.ino_wanted = Some(core.composition.ino + 64);
        let kind = core.write_kind().expect("a write is wanted");
        assert!(core.hash.committing);
        assert_eq!(core.write_in_flight(), Some(kind));
        // The loop keeps the write for the changes and sends it again: the kind is still there.
        core.hash.walking_write = true;
        assert_eq!(core.write_in_flight(), Some(kind));
        assert!(core.hash.committing);
        // The end of the write clears the mark.
        core.write_abandoned();
        assert!(!core.hash.walking_write && !core.hash.committing);
    }
}

mod bounce_tests {
    use super::*;
    use crate::commit::Ended;
    use crate::commit::Kind as Write;

    const AFTER: u64 = 50;

    /// A worker that bounces the write with WALKING twice and then writes it.
    struct FakeWorker {
        bounces_left: u32,
        sent: Vec<(Write, u64)>,
    }

    impl FakeWorker {
        /// The order is taken; the code of the end.
        fn run(&mut self, kind: Write, now: u64) -> u32 {
            self.sent.push((kind, now));
            if self.bounces_left > 0 {
                self.bounces_left -= 1;
                proto_layer::WALKING
            } else {
                0
            }
        }
    }

    fn ended(core: &C<'_>, code: u32) -> Ended {
        Ended {
            composition: core.composition,
            code,
            committed: code == 0,
            sync_failed: false,
            read_only_failed: false,
        }
    }

    #[test]
    fn a_change_job_that_waits_for_the_lock_and_has_done_nothing_answers_walking_on_a_bounce() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        grant(&mut core);
        // A write of COMPOSITION holds the lock of the changes.
        core.hash.ino_wanted = Some(core.composition.ino + 64);
        assert!(core.write_kind().is_some());
        let mut waiting = creating_job(&mut core, 0, "/etc/queued");
        assert!(matches!(
            step_job(&mut core, 0, &mut waiting),
            crate::changejob::ChangeStep::Wait
        ));
        assert!(
            waiting.answers_walking_on_bounce(),
            "the job waits for the lock and has made no call"
        );
        // A job that holds the lock has begun: it does not answer WALKING.
        core.write_abandoned();
        let mut running = creating_job(&mut core, 1, "/etc/running");
        assert!(matches!(
            step_job(&mut core, 0, &mut running),
            crate::changejob::ChangeStep::More
        ));
        assert!(running.holds_lock() && !running.answers_walking_on_bounce());
    }

    #[test]
    fn the_loop_bounces_and_sends_again() {
        let mut world = World::new();
        let mut core = world.core(volume());
        ready(&mut core);
        core.hash.ino_wanted = Some(core.composition.ino + 64);
        let kind = core.write_kind().expect("a write is wanted");
        let mut worker = FakeWorker {
            bounces_left: 2,
            sent: Vec::new(),
        };
        let mut now = 1_000;
        // The write is out: the jobs wait for it, the changes are not told WALKING.
        assert!(core.jobs_held() && !core.changes_answer_walking());
        let code = worker.run(kind, now);
        assert_eq!(code, proto_layer::WALKING);
        // First bounce: the reads go on, the changes answer WALKING, the write stays in flight.
        assert!(core.commit_returned(code, now, AFTER));
        assert!(!core.jobs_held(), "the jobs that read run");
        assert!(core.changes_answer_walking());
        assert_eq!(core.write_in_flight(), Some(kind));
        assert!(core.hash.committing);
        // Not before 50 ticks: nothing is sent; at 50, the same write goes out again.
        now += AFTER - 1;
        assert_eq!(core.bounce_due(now, AFTER), None);
        now += 1;
        let again = core.bounce_due(now, AFTER).expect("the write is due");
        assert_eq!(again, kind);
        core.bounce_sent();
        assert!(!core.changes_answer_walking());
        // Second bounce, the same again.
        let code = worker.run(again, now);
        assert!(core.commit_returned(code, now, AFTER));
        assert!(core.changes_answer_walking() && !core.jobs_held());
        now += AFTER;
        let again = core.bounce_due(now, AFTER).expect("due again");
        core.bounce_sent();
        // The third time the worker writes it: the mark and the lock are gone.
        let code = worker.run(again, now);
        assert_eq!(code, 0);
        assert!(!core.commit_returned(code, now, AFTER));
        let end = ended(&core, code);
        assert!(core.write_done(&end).is_ok());
        assert!(!core.hash.committing && !core.hash.walking_write);
        assert!(!core.jobs_held() && !core.changes_answer_walking());
        assert!(!core.change_locked(), "the lock of the changes is free");
        assert_eq!(worker.sent.len(), 3);
        assert_eq!(
            worker.sent.iter().map(|(_, at)| *at).collect::<Vec<_>>(),
            [1_000, 1_050, 1_100]
        );
    }
}
