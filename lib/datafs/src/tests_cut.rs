// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The cut of the power through the server: the calls that move an open file (unlink while open,
//! rename over an open file, rename of an open file) and the recovery of the orphans, with a cut at
//! every sector they write and each of four things the cache can do. After the machine starts again
//! the volume mounts, `recover_orphans` runs, and each name is the old or the new, with no orphan
//! left and nothing to recover the second time.

use crate::attr::{ATTR_LEN, ATTR_TYPE, Attr};
use crate::fs::{Fs, Storage};
use crate::mem::{MemDevice, Survive};
use crate::server::{self, ORPHANS, Recovered, Server};
use crate::tests::{Node, Tree, pattern, read_tree};
use crate::{Device, Error};
use proto_data as p;
use proto_wire::{Status, Writer};
use std::string::{String, ToString};
use std::vec::Vec;

const SECTORS: u64 = 4096;
const A: u64 = 1;
const B: u64 = 2;

struct Rig<'a> {
    server: Server,
    fs: Fs<'a, MemDevice>,
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

impl Rig<'_> {
    fn call(
        &mut self,
        owner: u64,
        build: impl FnOnce(&mut Writer) -> Result<(), Status>,
    ) -> Result<Vec<u8>, Status> {
        let mut w = Writer::new();
        build(&mut w).unwrap();
        let reply = self.server.handle(&mut self.fs, owner, 0, w.as_bytes());
        p::reply(reply.as_bytes()).map(|mut r| r.bytes(r.left()).unwrap().to_vec())
    }

    fn open(&mut self, owner: u64, path: &[u8], flags: u32) -> u32 {
        word(
            &self
                .call(owner, |w| crate::tests::opening(path, flags, w))
                .unwrap(),
            0,
        )
    }

    /// A file made, written whole and synced, through the protocol; the description stays open.
    fn put(&mut self, owner: u64, path: &[u8], data: &[u8]) -> u32 {
        let h = self.open(owner, path, p::READ | p::WRITE | p::CREATE);
        for chunk in data.chunks(900) {
            self.call(owner, |w| p::write(h, chunk, w)).unwrap();
        }
        self.call(owner, |w| p::handle_call(p::Method::Fsync, h, w))
            .unwrap();
        h
    }
}

type Setup = fn(&mut Rig<'_>) -> u32;
type Action = fn(&mut Rig<'_>, u32);

struct Scenario {
    name: &'static str,
    setup: Setup,
    action: Action,
    allowed: Vec<Tree>,
}

fn tree(files: &[(&str, Vec<u8>)]) -> Tree {
    let mut t: Tree = Tree::new();
    for (path, data) in files {
        t.insert((*path).to_string(), Node::File(data.clone()));
    }
    t
}

fn old() -> Vec<u8> {
    pattern(9000, 1)
}

fn source() -> Vec<u8> {
    pattern(3000, 2)
}

fn tail() -> Vec<u8> {
    [source(), b"tail".to_vec()].concat()
}

fn scenarios() -> Vec<Scenario> {
    vec![
        Scenario {
            name: "unlink of an open file",
            setup: |t| t.put(A, b"/a", &old()),
            action: |t, h| {
                let _ = t.call(B, |w| p::path_call(p::Method::Unlink, b"/a", w));
                let _ = t.call(A, |w| p::handle_call(p::Method::Close, h, w));
            },
            allowed: vec![tree(&[("/a", old())]), tree(&[])],
        },
        Scenario {
            name: "rename over an open file",
            setup: |t| {
                t.put(B, b"/s", &source());
                t.put(A, b"/t", &old())
            },
            action: |t, h| {
                let _ = t.call(B, |w| p::rename(b"/s", b"/t", w));
                let _ = t.call(A, |w| p::handle_call(p::Method::Close, h, w));
            },
            allowed: vec![
                tree(&[("/s", source()), ("/t", old())]),
                tree(&[("/t", source())]),
            ],
        },
        Scenario {
            name: "rename of an open file with an unsynced write",
            setup: |t| t.put(A, b"/s", &source()),
            action: |t, h| {
                let _ = t.call(A, |w| p::write(h, b"tail", w));
                let _ = t.call(B, |w| p::rename(b"/s", b"/n", w));
                let _ = t.call(A, |w| p::handle_call(p::Method::Close, h, w));
            },
            // Before the sync of the move, the write is lost whole; after it, the file has it
            // wherever the name is.
            allowed: vec![
                tree(&[("/s", source())]),
                tree(&[("/s", tail())]),
                tree(&[("/n", tail())]),
            ],
        },
    ]
}

/// One run: the setup (durable), the action with a cut after `cut` sectors, the power back with
/// `survive`, the mount, the recovery. The tree, what the recovery did, and the sectors written.
fn run(s: &Scenario, cut: Option<u64>, survive: Survive) -> (Tree, Recovered, u64) {
    let mut state = Storage::boxed();
    let mut rig = Rig {
        server: Server::with_epoch(1),
        fs: Fs::new(MemDevice::new(SECTORS), &mut state).unwrap(),
    };
    rig.fs.format().unwrap();
    rig.fs.mount().unwrap();
    server::ensure_orphans(&mut rig.fs).unwrap();
    let h = (s.setup)(&mut rig);
    rig.fs.device().flush().unwrap();
    let before = rig.fs.device().written;
    rig.fs.device().cut_after(cut);
    (s.action)(&mut rig, h);
    let written = rig.fs.device().written - before;
    let mut device = rig.fs.into_device();
    device.power_cycle(survive);
    let mut state = Storage::boxed();
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.mount().expect("the volume mounts after the cut");
    let done = server::recover_orphans(&mut fs).expect("the recovery runs");
    // Nothing is left under the orphans, and a second recovery finds nothing.
    assert_eq!(server::recover_orphans(&mut fs), Ok(Recovered::default()));
    let mut found = read_tree(&mut fs).expect("the tree reads");
    found.remove(core::str::from_utf8(ORPHANS).unwrap());
    (found, done, written)
}

fn outline(t: &Tree) -> Vec<String> {
    t.iter()
        .map(|(p, n)| match n {
            Node::Dir => std::format!("{p}/"),
            Node::File(b) => std::format!("{p} {}", b.len()),
        })
        .collect()
}

#[test]
fn a_cut_at_every_sector_of_a_move_of_an_open_file_leaves_the_old_name_or_the_new() {
    for s in scenarios() {
        let (whole, _, total) = run(&s, None, Survive::All);
        assert!(
            s.allowed.contains(&whole),
            "{}: the run without a cut",
            s.name
        );
        assert!(total >= 2, "{}: {total} sectors", s.name);
        let (mut removed, mut restored) = (0, 0);
        for cut in 0..total {
            for survive in [
                Survive::None,
                Survive::All,
                Survive::Random(cut * 2 + 1),
                Survive::Prefix(cut as usize % 5),
            ] {
                let (found, done, _) = run(&s, Some(cut), survive);
                assert!(
                    s.allowed.contains(&found),
                    "{}: cut {cut} {survive:?}: the tree is {:?}",
                    s.name,
                    outline(&found)
                );
                removed += done.removed;
                restored += done.restored;
                assert_eq!(done.failed, 0);
            }
        }
        // The recovery has work in the runs: orphans removed in each scenario that makes them, and
        // a file put back where the cut came between the two commits of the rename over a file.
        if !s.name.starts_with("rename of an open") {
            assert!(removed > 0, "{}: no orphan was ever removed", s.name);
        }
        if s.name == "rename over an open file" {
            assert!(restored > 0, "no marked file was ever put back");
        } else {
            assert_eq!(restored, 0, "{}", s.name);
        }
    }
}

/// OPEN_INTO with a name: the file is open in the place and takes the name in one job.
#[test]
fn a_cut_at_every_sector_of_a_named_open_into_a_place_leaves_the_old_name_or_the_new() {
    const ROOT: u64 = p::SERVICE | 1;
    let dir = |files: &[(&str, Vec<u8>)]| {
        let mut t = tree(files);
        t.insert("/w".to_string(), Node::Dir);
        t
    };
    let s = Scenario {
        name: "a named open into a place",
        setup: |t| {
            t.server
                .bind_new(A, crate::tests_perm::user(1000, 100, &[]))
                .unwrap();
            t.call(ROOT, |w| p::mkdir(b"/w", 0o755, w)).unwrap();
            let h = t.put(ROOT, b"/w/1", &source());
            t.call(ROOT, |w| p::handle_call(p::Method::Close, h, w))
                .unwrap();
            word(
                &t.call(A, |w| p::header_only(p::Method::Empty, w)).unwrap(),
                0,
            )
        },
        action: |t, h| {
            let request = p::OpenInto {
                handle: h,
                pid: crate::tests_perm::user(1000, 100, &[]).pid,
                flags: p::READ | p::WRITE | p::CREATE,
                mode: 0o644,
                path: b"/w/1",
                name: b"/f",
            };
            let _ = t.call(ROOT, |w| p::open_into(&request, w));
        },
        allowed: vec![dir(&[("/w/1", source())]), dir(&[("/f", source())])],
    };
    let (whole, _, total) = run(&s, None, Survive::All);
    assert_eq!(whole, s.allowed[1], "the run without a cut");
    assert!(total >= 2, "{total} sectors");
    for cut in 0..total {
        for survive in [
            Survive::None,
            Survive::All,
            Survive::Random(cut * 2 + 1),
            Survive::Prefix(cut as usize % 5),
        ] {
            let (found, done, _) = run(&s, Some(cut), survive);
            assert!(
                s.allowed.contains(&found),
                "cut {cut} {survive:?}: the tree is {:?}",
                outline(&found)
            );
            assert_eq!(done.failed, 0);
        }
    }
}

/// Where the names of a move between two directories stand.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Layout {
    /// Neighbours on both sides of the entry that goes.
    Beside,
    /// The target directory is so full that the new name splits its pair.
    Split,
    /// The entry that goes is alone in the last pair of its directory, which goes with it, and every read
    /// is the device's.
    Last,
}

struct Move<'a> {
    rig: Rig<'a>,
    h: u32,
    other: u32,
    neighbours: Vec<(Vec<u8>, u32)>,
    /// The name that goes.
    from: &'static [u8],
}

fn before_a_move<'a>(state: &'a mut Storage, layout: Layout, open: bool) -> Move<'a> {
    let mut rig = Rig {
        server: Server::with_epoch(1),
        fs: Fs::new(MemDevice::new(SECTORS), state).unwrap(),
    };
    rig.fs.format().unwrap();
    rig.fs.mount().unwrap();
    server::ensure_orphans(&mut rig.fs).unwrap();
    for dir in [&b"/d"[..], b"/d/sub"] {
        rig.fs.mkdir(dir).unwrap();
    }
    let mut neighbours = Vec::new();
    let long = |k: usize| std::format!("/d/t{k:02}{}", "x".repeat(200));
    let last = layout == Layout::Last;
    for k in (0..16).filter(|_| last) {
        let h = rig.put(B, long(k).as_bytes(), b"e");
        rig.call(B, |w| p::handle_call(p::Method::Close, h, w))
            .unwrap();
    }
    let names = (0..3).map(|k| std::format!("/d/g{k}"));
    let fillers = (0..if layout == Layout::Split { 14 } else { 1 })
        .map(|k| std::format!("/d/sub/{k:02}{}", "x".repeat(200)));
    for (k, name) in names.chain(fillers).enumerate() {
        let h = rig.put(B, name.as_bytes(), &pattern(100 + k, 3));
        rig.call(B, |w| p::handle_call(p::Method::Close, h, w))
            .unwrap();
        neighbours.push((name.into_bytes(), 100 + k as u32));
    }
    let from: &[u8] = if last { b"/d/z" } else { b"/d/f" };
    let h = rig.put(A, from, &old());
    let other = rig.put(B, b"/other", b"o");
    if last {
        for k in 0..16 {
            rig.fs.remove(long(k).as_bytes()).unwrap();
        }
        rig.fs.set_cache(false);
    }
    if !open {
        rig.call(A, |w| p::handle_call(p::Method::Close, h, w))
            .unwrap();
    }
    rig.fs.device().flush().unwrap();
    Move {
        rig,
        h,
        other,
        neighbours,
        from,
    }
}

/// One call of the device fails in the middle of a move between two directories, and the device goes on
/// after it. The move is made of two commits, and what the disk has of a refused one is known to the next
/// mount alone: no change is taken before it (or nothing of the move was begun), and the mount finds the
/// file under one name and every neighbour whole.
#[test]
fn a_failed_call_of_the_device_in_a_move_leaves_one_name() {
    const TO: &[u8] = b"/d/sub/zz";
    type Fail = fn(&mut MemDevice, Option<u64>);
    let kinds: [(&str, Fail); 3] = [
        ("write", MemDevice::fail_write_after),
        ("flush", MemDevice::fail_flush_after),
        ("read", MemDevice::fail_read_after),
    ];
    for (kind, fail) in kinds {
        for (layout, open, survive) in [
            (Layout::Beside, false, Survive::All),
            (Layout::Beside, true, Survive::None),
            (Layout::Split, false, Survive::None),
            (Layout::Split, true, Survive::All),
            (Layout::Last, false, Survive::All),
            (Layout::Last, true, Survive::None),
        ] {
            let mut stopped = 0;
            for at in 0..200 {
                let what = std::format!("{kind} {at}, {layout:?}, open {open}");
                let mut state = Storage::boxed();
                let mut m = before_a_move(&mut state, layout, open);
                let from = m.from;
                fail(m.rig.fs.device(), Some(at));
                let moved = m.rig.call(B, |w| p::rename(from, TO, w));
                fail(m.rig.fs.device(), None);
                let refused = m.rig.fs.commit_failed();
                stopped += u32::from(refused);
                // The volume that goes on shows every neighbour before anything else is changed.
                for (name, bytes) in m.neighbours.iter().filter(|_| !refused) {
                    let found = m.rig.fs.stat(name).map(|i| i.size);
                    assert_eq!(found, Ok(*bytes), "{what}: a neighbour in memory");
                }
                let sync = |m: &mut Move<'_>, who, h, bytes: &[u8]| {
                    m.rig
                        .call(who, |w| p::write(h, bytes, w))
                        .and_then(|_| m.rig.call(who, |w| p::handle_call(p::Method::Fsync, h, w)))
                        .map(drop)
                };
                // A commit of another file would take the state of the failed move with it.
                let other = m.other;
                assert_eq!(sync(&mut m, B, other, b"more").is_err(), refused, "{what}");
                assert_eq!(m.rig.fs.mkdir(b"/later").is_err(), refused, "{what}");
                let mut size = 9000;
                if open && !refused {
                    let h = m.h;
                    if sync(&mut m, A, h, b"tail").is_ok() {
                        size += 4;
                    }
                }
                let mut device = m.rig.fs.into_device();
                device.power_cycle(survive);
                let mut state = Storage::boxed();
                let mut fs = Fs::new(device, &mut state).unwrap();
                fs.mount().unwrap();
                server::recover_orphans(&mut fs).unwrap();
                fs.mkdir(b"/after").unwrap();
                let names = [from, TO].map(|n| fs.stat(n).ok().map(|i| i.size));
                assert!(
                    names == [Some(size), None] || names == [None, Some(size)],
                    "{what}: {moved:?}, refused {refused}: {names:?}"
                );
                if !refused {
                    assert_eq!(names[1].is_some(), moved.is_ok(), "{what}");
                }
                for (name, bytes) in &m.neighbours {
                    assert_eq!(
                        fs.stat(name).map(|i| i.size),
                        Ok(*bytes),
                        "{what}: {}",
                        String::from_utf8_lossy(name)
                    );
                }
            }
            // Most reads of a move come before its first program, and the move is simply not made.
            assert!(stopped > 0 || kind == "read", "{kind}, {layout:?}");
        }
    }
}

/// A move into a full directory finds no block for the split: the volume goes on with the old name, whatever
/// is committed next.
#[test]
fn a_move_with_no_room_for_its_split_keeps_the_old_name() {
    let mut state = Storage::boxed();
    let mut fs = Fs::new(MemDevice::new(1024), &mut state).unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    fs.mkdir(b"/a").unwrap();
    fs.mkdir(b"/b").unwrap();
    let put = |fs: &mut Fs<'_, MemDevice>, path: &[u8], bytes: usize| {
        let f = fs.open(path, crate::fs::Open::WRITE.with(crate::fs::Open::CREATE))?;
        let wrote = fs.write(f, &pattern(bytes, 1)).and_then(|_| fs.sync(f));
        let _ = fs.close(f);
        wrote
    };
    put(&mut fs, b"/a/f", 100).unwrap();
    put(&mut fs, b"/other", 100).unwrap();
    let mut k = 0;
    while put(&mut fs, std::format!("/fill{k}").as_bytes(), 8000).is_ok() {
        k += 1;
    }
    let mut names = 0;
    while put(
        &mut fs,
        std::format!("/b/{names:03}{}", "z".repeat(240)).as_bytes(),
        0,
    )
    .is_ok()
    {
        names += 1;
    }
    assert!((2..500).contains(&names), "{names} names filled the pair");
    let from = b"/a/f".to_vec();
    let to = std::format!("/b/new{}", "y".repeat(245)).into_bytes();
    let why = fs.rename(&from, &to).unwrap_err();
    assert_eq!(why, Error::NoSpace);
    assert!(!fs.commit_failed());
    fs.setattr(b"/other", 9, b"x").unwrap();
    assert_eq!(
        (fs.stat(&from).is_ok(), fs.stat(&to).is_ok()),
        (true, false)
    );
    fs.remove(b"/other").unwrap();
    let mut device = fs.into_device();
    device.power_cycle(Survive::All);
    let mut state = Storage::boxed();
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.mount().unwrap();
    assert_eq!(
        (fs.stat(&from).is_ok(), fs.stat(&to).is_ok()),
        (true, false)
    );
}

/// The recovery is itself cut at each sector: a marked file whose home is free goes back, an
/// unmarked one goes, and a second pass after the next start finishes what the first began.
#[test]
fn a_cut_in_the_recovery_is_finished_by_the_next_one() {
    let data = pattern(7000, 5);
    let crafted = |cut: Option<u64>, survive: Survive| -> Tree {
        let mut state = Storage::boxed();
        let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
        fs.format().unwrap();
        fs.mount().unwrap();
        server::ensure_orphans(&mut fs).unwrap();
        // A marked orphan (token 7, home /t, which is missing) and an unmarked one.
        let f = fs
            .open(
                b"/.orphans/7",
                crate::fs::Open::WRITE.with(crate::fs::Open::CREATE),
            )
            .unwrap();
        fs.write(f, &data).unwrap();
        fs.close(f).unwrap();
        let mut mark = 7u64.to_le_bytes().to_vec();
        mark.extend_from_slice(b"/t");
        fs.setattr(b"/.orphans/7", 0x68, &mark).unwrap();
        let g = fs
            .open(
                b"/.orphans/8",
                crate::fs::Open::WRITE.with(crate::fs::Open::CREATE),
            )
            .unwrap();
        fs.write(g, b"gone").unwrap();
        fs.close(g).unwrap();
        fs.device().flush().unwrap();
        fs.device().cut_after(cut);
        let _ = server::recover_orphans(&mut fs);
        let mut device = fs.into_device();
        device.power_cycle(survive);
        let mut state = Storage::boxed();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().unwrap();
        server::recover_orphans(&mut fs).unwrap();
        assert_eq!(server::recover_orphans(&mut fs), Ok(Recovered::default()));
        let mut found = read_tree(&mut fs).unwrap();
        found.remove("/.orphans");
        found
    };
    let want = tree(&[("/t", data.clone())]);
    assert_eq!(crafted(None, Survive::All), want);
    let mut cuts = 0;
    for cut in 0..40 {
        for survive in [Survive::None, Survive::All, Survive::Random(cut + 3)] {
            assert_eq!(crafted(Some(cut), survive), want, "cut {cut} {survive:?}");
            cuts += 1;
        }
    }
    assert!(cuts > 100);
    let _ = (Error::Io, SECTORS);
}

/// A file written in parts of 64 KiB through the cells of a window (WRITE_FROM, the first part
/// takes a lease, the last ends it) and synced, with the power cut at every sector of the write: the
/// file is what a cut after `n` sectors of the parts left, a prefix of the bytes with its size
/// whole, never bytes from another place; a cut after the sync leaves all of it.
#[test]
fn a_cut_at_every_sector_of_a_write_in_parts_of_64_kib_leaves_a_prefix_and_a_synced_file_whole() {
    use crate::server::Cell;
    use crate::tests_window::head;
    // Three parts of a cell and a rest.
    let data = pattern(3 * p::CELL_BYTES + 1000, 6);
    let run = |cut: Option<u64>, survive: Survive| -> (Vec<u8>, u64, u64) {
        let mut state = Storage::boxed();
        let mut rig = Rig {
            server: Server::with_epoch(1),
            fs: Fs::new(MemDevice::new(SECTORS), &mut state).unwrap(),
        };
        rig.fs.format().unwrap();
        rig.fs.mount().unwrap();
        server::ensure_orphans(&mut rig.fs).unwrap();
        let h = rig.open(A, b"/big", p::READ | p::WRITE | p::CREATE);
        rig.server.set_window(A, true).unwrap();
        rig.fs.device().flush().unwrap();
        let before = rig.fs.device().written;
        rig.fs.device().cut_after(cut);
        let mut lease = 0;
        let mut synced = None;
        for (i, chunk) in data.chunks(p::CELL_BYTES).enumerate() {
            let more = (i + 1) * p::CELL_BYTES < data.len();
            let mut part = head(
                h,
                chunk.len(),
                0,
                (i % 2) as u32,
                if more { p::MORE } else { 0 },
            );
            part.lease = lease;
            let mut w = Writer::new();
            p::write_from(&part, &[], &mut w).unwrap();
            let reply =
                rig.server
                    .handle_with(&mut rig.fs, A, 0, w.as_bytes(), Cell::Source(chunk));
            // After the cut every call fails: the call stops there, as a client that got an error would.
            let Ok(r) = p::reply(reply.as_bytes()) else {
                break;
            };
            let Ok(got) = p::read_part_reply(r, false) else {
                break;
            };
            lease = got.lease;
            if !more {
                let sync = rig.call(A, |w| p::handle_call(p::Method::Fsync, h, w));
                if sync.is_ok() {
                    synced = Some(rig.fs.device().written - before);
                }
            }
        }
        let written = rig.fs.device().written - before;
        let mut device = rig.fs.into_device();
        device.power_cycle(survive);
        let mut state = Storage::boxed();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().expect("the volume mounts after the cut");
        server::recover_orphans(&mut fs).expect("the recovery runs");
        let found = match read_tree(&mut fs).expect("the tree reads").get("/big") {
            Some(Node::File(bytes)) => bytes.clone(),
            other => panic!("/big is {other:?}"),
        };
        (found, written, synced.unwrap_or(u64::MAX))
    };
    let (whole, total, synced) = run(None, Survive::All);
    assert!(whole == data, "the run without a cut");
    assert!(
        synced <= total && total >= 4 * 16,
        "{synced} of {total} sectors"
    );
    for cut in 0..total {
        for survive in [Survive::None, Survive::All, Survive::Random(cut * 2 + 1)] {
            let (found, _, _) = run(Some(cut), survive);
            assert!(
                found.len() <= data.len() && found[..] == data[..found.len()],
                "cut {cut} {survive:?}: {} bytes that are no prefix of the data",
                found.len()
            );
            // The sync is the last write of the call: a cut at or after it leaves the whole file.
            if cut >= synced && matches!(survive, Survive::All) {
                assert!(found == data, "cut {cut} after the sync at {synced}");
            }
        }
    }
}

/// The attribute of the version-3 server under the cut of the power at every sector: the creation
/// of a file with its record, CHMOD, and the conversion of a volume of version 2.
mod attributes {
    use super::*;
    use crate::fs::Open;
    use crate::tests_perm::convert_to_the_end;
    use crate::tests_perm::{OWNER, ROOT, Rig, SECTORS};

    const SURVIVE: [Survive; 3] = [Survive::None, Survive::All, Survive::Random(7)];

    /// The device of `rig` after the machine started again with `survive` of its cache.
    fn restarted(rig: Rig, survive: Survive) -> Rig {
        let mut device = rig.fs.into_device();
        device.power_cycle(survive);
        Rig::on(device)
    }

    /// A fresh device with `/d` (mode 0777), settled, as the base of a cut.
    fn base() -> MemDevice {
        let mut rig = Rig::new();
        rig.mkdir(ROOT, b"/d", 0o777).unwrap();
        rig.put(OWNER, b"/d/old", 0o644, b"data");
        rig.fs.unmount().unwrap();
        rig.fs.into_device()
    }

    #[test]
    fn a_cut_in_the_creation_of_a_file_leaves_no_entry_the_whole_entry_or_an_empty_closed_one() {
        // How many sectors the creation writes, uncut.
        let mut probe = Rig::on(base());
        let before = probe.fs.device().written;
        probe.put(OWNER, b"/d/new", 0o640, b"");
        let sectors = probe.fs.device().written - before;
        assert!(sectors >= 2);
        let (mut none, mut whole, mut closed) = (0, 0, 0);
        for cut in 0..=sectors {
            for survive in SURVIVE {
                let mut rig = Rig::on(base());
                rig.fs.device().cut_after(Some(cut));
                let _ = rig.open(OWNER, b"/d/new", p::WRITE | p::CREATE, 0o640);
                let mut rig = restarted(rig, survive);
                match rig.stat(ROOT, b"/d/new") {
                    Err(_) => none += 1,
                    Ok(st) if (st.uid, st.gid, st.mode) == (1000, 100, 0o640) => {
                        assert_eq!(st.size, 0);
                        whole += 1;
                    }
                    Ok(st) => {
                        // The name was committed and the record was not: the closed default.
                        assert_eq!(
                            (st.uid, st.gid, st.mode, st.size),
                            (0, 0, 0o600, 0),
                            "cut {cut}"
                        );
                        assert_eq!(
                            rig.open(OWNER, b"/d/new", p::READ, 0),
                            Err(p::code(p::ACCESS))
                        );
                        closed += 1;
                    }
                }
                // The file that was there still reads, and the volume takes the next create.
                let h = rig.open(ROOT, b"/d/old", p::READ, 0).unwrap();
                assert_eq!(rig.read(ROOT, h, 10).unwrap(), b"data");
                rig.put(OWNER, b"/d/next", 0o644, b"x");
                let next = rig.stat(ROOT, b"/d/next").unwrap();
                assert_eq!(next.uid, 1000);
                // The number of the entry that survived the cut is not the next file's.
                if let Ok(survivor) = rig.stat(ROOT, b"/d/new") {
                    assert_ne!(survivor.ino, next.ino, "cut {cut}");
                }
            }
        }
        assert!(
            none > 0 && whole > 0,
            "{none} none, {whole} whole, {closed} closed"
        );
    }

    #[test]
    fn a_cut_in_chmod_leaves_the_old_mode_or_the_new_and_nothing_else_changed() {
        let mut probe = Rig::on(base());
        let before = probe.fs.device().written;
        probe.chmod(OWNER, b"/d/old", 0o600).unwrap();
        let sectors = probe.fs.device().written - before;
        let (mut old, mut new) = (0, 0);
        for cut in 0..=sectors {
            for survive in SURVIVE {
                let mut rig = Rig::on(base());
                rig.fs.device().cut_after(Some(cut));
                let _ = rig.chmod(OWNER, b"/d/old", 0o600);
                let mut rig = restarted(rig, survive);
                let st = rig.stat(ROOT, b"/d/old").unwrap();
                assert!(
                    st.mode == 0o644 || st.mode == 0o600,
                    "cut {cut}: {:o}",
                    st.mode
                );
                assert_eq!((st.uid, st.gid, st.size), (1000, 100, 4));
                if st.mode == 0o600 {
                    new += 1;
                } else {
                    old += 1;
                }
            }
        }
        assert!(old > 0 && new > 0);
    }

    /// A volume as the 0.5 service left it: no attribute anywhere.
    fn version_two() -> MemDevice {
        let mut state = Storage::boxed();
        let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
        fs.format().unwrap();
        fs.mount().unwrap();
        for dir in [&b"/ssh"[..], b"/etc", b"/etc/inner"] {
            fs.mkdir(dir).unwrap();
        }
        for (path, data) in [
            (&b"/ssh/host_key"[..], &b"secret"[..]),
            (b"/etc/conf", b"c"),
            (b"/etc/inner/deep", b"d"),
            (b"/top", b"t"),
        ] {
            let f = fs.open(path, Open::WRITE.with(Open::CREATE)).unwrap();
            fs.write(f, data).unwrap();
            fs.close(f).unwrap();
        }
        fs.unmount().unwrap();
        fs.into_device()
    }

    /// A volume a build with inline data on left: small files inside the pairs of their directories.
    fn inline_volume() -> MemDevice {
        let mut state = Storage::boxed();
        let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
        fs.set_inline_max(0);
        fs.format().unwrap();
        fs.mount().unwrap();
        fs.mkdir(b"/ssh").unwrap();
        for (path, data) in INLINE_FILES {
            let f = fs.open(path, Open::WRITE.with(Open::CREATE)).unwrap();
            fs.write(f, data).unwrap();
            fs.close(f).unwrap();
        }
        fs.unmount().unwrap();
        fs.into_device()
    }

    const INLINE_FILES: [(&[u8], &[u8]); 3] = [
        (b"/ssh/host_key", b"0123456789abcdef0123456789abcdef"),
        (b"/note", b"a short note"),
        (b"/empty", b""),
    ];

    /// The bytes of the file at `path`, read from the volume directly.
    fn bytes_of(fs: &mut Fs<'_, MemDevice>, path: &[u8]) -> Vec<u8> {
        let f = fs.open(path, Open::READ).unwrap();
        let mut out = vec![0u8; 64];
        let n = fs.read(f, &mut out).unwrap();
        fs.close(f).unwrap();
        out.truncate(n);
        out
    }

    #[test]
    fn a_cut_at_every_sector_of_the_move_out_of_inline_files_leaves_the_old_file_or_the_moved_one()
    {
        // The sectors of the whole mount work, uncut.
        let mut state = Storage::boxed();
        let mut fs = Fs::new(inline_volume(), &mut state).unwrap();
        fs.mount().unwrap();
        let mut server = server::Server::new();
        let before = fs.device().written;
        let report = server.mount_work(&mut fs).unwrap();
        assert!(report.pending, "{report:?}");
        let (_, moved) = convert_to_the_end(&mut server, &mut fs);
        assert_eq!(moved, 2);
        let sectors = fs.device().written - before;
        assert!(sectors >= 4, "{sectors} sectors");
        for cut in 0..=sectors {
            for survive in SURVIVE {
                let mut state = Storage::boxed();
                let mut fs = Fs::new(inline_volume(), &mut state).unwrap();
                fs.mount().unwrap();
                let mut server = server::Server::new();
                fs.device().cut_after(Some(cut));
                let _ = server.mount_work(&mut fs);
                while server.conversion_pending() {
                    if server.convert_step(&mut fs).is_err() {
                        break;
                    }
                }
                let mut device = fs.into_device();
                device.power_cycle(survive);
                // The volume mounts, and every file is whole: the old bytes, moved or not.
                let mut state = Storage::boxed();
                let mut fs = Fs::new(device, &mut state).unwrap();
                fs.mount().unwrap();
                for (path, data) in INLINE_FILES {
                    assert_eq!(bytes_of(&mut fs, path), data, "cut {cut} {path:?}");
                }
                // The next start finishes the work, and a write in the middle of the old key works.
                let mut server = server::Server::new();
                let done = server.mount_work(&mut fs).unwrap();
                assert!(done.pending || done.complete, "cut {cut}: {done:?}");
                convert_to_the_end(&mut server, &mut fs);
                let f = fs.open(b"/ssh/host_key", Open::READ_WRITE).unwrap();
                fs.seek(f, 8, crate::fs::Whence::Set).unwrap();
                fs.write(f, b"NEW!").unwrap();
                fs.close(f).unwrap();
                assert_eq!(
                    bytes_of(&mut fs, b"/ssh/host_key"),
                    b"01234567NEW!cdef0123456789abcdef".to_vec(),
                    "cut {cut}"
                );
            }
        }
    }

    #[test]
    fn a_cut_in_the_conversion_of_a_volume_of_version_2_starts_again_and_ends() {
        let paths: [&[u8]; 8] = [
            b"/",
            b"/ssh",
            b"/ssh/host_key",
            b"/etc",
            b"/etc/conf",
            b"/etc/inner",
            b"/etc/inner/deep",
            b"/top",
        ];
        // The sectors of the whole conversion, uncut.
        let device = version_two();
        let mut state = Storage::boxed();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().unwrap();
        let mut server = server::Server::new();
        let before = fs.device().written;
        let report = server.mount_work(&mut fs).unwrap();
        assert!(report.pending, "{report:?}");
        let (converted, _) = convert_to_the_end(&mut server, &mut fs);
        assert!(converted >= 8, "{converted} records");
        let sectors = fs.device().written - before;
        assert!(sectors >= 9, "{sectors} sectors");
        for cut in 0..=sectors {
            for survive in SURVIVE {
                let mut state = Storage::boxed();
                let mut fs = Fs::new(version_two(), &mut state).unwrap();
                fs.mount().unwrap();
                let mut server = server::Server::new();
                fs.device().cut_after(Some(cut));
                let _ = server.mount_work(&mut fs);
                while server.conversion_pending() {
                    if server.convert_step(&mut fs).is_err() {
                        break;
                    }
                }
                let mut device = fs.into_device();
                device.power_cycle(survive);
                // The next start finishes it: every entry has its record, the mark is there, the
                // numbers are all different, and the key is still closed.
                let mut rig = Rig::on(device);
                let mut numbers = Vec::new();
                for path in paths {
                    let st = rig.stat(ROOT, path).unwrap();
                    let (mode, want) = (
                        st.mode,
                        if path == b"/" {
                            0o755
                        } else if st.kind == p::KIND_DIRECTORY {
                            0o700
                        } else {
                            0o600
                        },
                    );
                    assert_eq!(mode, want, "cut {cut} {}", String::from_utf8_lossy(path));
                    assert_eq!((st.uid, st.gid), (0, 0));
                    numbers.push(st.ino);
                }
                numbers.sort_unstable();
                numbers.dedup();
                assert_eq!(numbers.len(), paths.len(), "cut {cut}: {numbers:?}");
                let mut mark = [0u8; 4];
                rig.fs
                    .getattr(b"/", crate::attr::ATTR_FORMAT_TYPE, &mut mark)
                    .unwrap();
                assert_eq!(u32::from_le_bytes(mark), crate::attr::VOLUME_FORMAT);
                assert_eq!(
                    rig.open(OWNER, b"/ssh/host_key", p::READ, 0),
                    Err(p::code(p::ACCESS))
                );
            }
        }
    }

    /// A volume to convert, and the paths on it with the bytes of each file (None: a directory).
    type Unconverted = (
        fn() -> MemDevice,
        &'static [(&'static [u8], Option<&'static [u8]>)],
    );

    const UNCONVERTED: [Unconverted; 2] = [
        (
            version_two,
            &[
                (b"/", None),
                (b"/ssh", None),
                (b"/ssh/host_key", Some(b"secret")),
                (b"/etc", None),
                (b"/etc/conf", Some(b"c")),
                (b"/etc/inner", None),
                (b"/etc/inner/deep", Some(b"d")),
                (b"/top", Some(b"t")),
            ],
        ),
        (
            inline_volume,
            &[
                (b"/", None),
                (b"/ssh", None),
                (b"/ssh/host_key", Some(INLINE_FILES[0].1)),
                (b"/note", Some(INLINE_FILES[1].1)),
                (b"/empty", Some(INLINE_FILES[2].1)),
            ],
        ),
    ];

    fn marked(fs: &mut Fs<'_, MemDevice>) -> bool {
        let mut mark = [0u8; 4];
        matches!(
            fs.getattr(b"/", crate::attr::ATTR_FORMAT_TYPE, &mut mark),
            Ok(4) if u32::from_le_bytes(mark) == crate::attr::VOLUME_FORMAT
        )
    }

    /// Every entry has its record and no file is inline.
    fn converted(fs: &mut Fs<'_, MemDevice>, paths: &[(&[u8], Option<&[u8]>)]) -> bool {
        paths.iter().all(|&(path, data)| {
            let mut record = [0u8; 64];
            fs.getattr(path, crate::attr::ATTR_TYPE, &mut record)
                .is_ok()
                && (data.is_none() || !fs.outline(path, true).unwrap())
        })
    }

    /// One conversion of `device` with the fault `fault` set after the mount: whether a step
    /// failed or the disk refused a commit, and the device after it.
    fn converts_with(device: MemDevice, fault: impl Fn(&mut MemDevice)) -> (bool, bool, MemDevice) {
        let mut state = Storage::boxed();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().unwrap();
        let mut server = server::Server::new();
        server.mount_work(&mut fs).unwrap();
        fault(fs.device());
        let mut failed = false;
        while server.conversion_pending() {
            failed |= server.convert_step(&mut fs).is_err();
            // The worker parks at a refused commit, and gives the job up at an error.
            if failed || fs.commit_failed() {
                server.abandon_conversion(&mut fs);
            }
        }
        let refused = fs.commit_failed();
        let mut device = fs.into_device();
        device.fail_read_after(None);
        (failed, refused, device)
    }

    /// The next mount of `device` finishes the job, with every file whole.
    fn the_next_mount_finishes(device: MemDevice, paths: &[(&[u8], Option<&[u8]>)], what: &str) {
        let mut state = Storage::boxed();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().unwrap();
        for &(path, data) in paths {
            if let Some(data) = data {
                assert_eq!(bytes_of(&mut fs, path), data, "{what} {path:?}");
            }
        }
        let mut server = server::Server::new();
        server.mount_work(&mut fs).unwrap();
        convert_to_the_end(&mut server, &mut fs);
        assert!(marked(&mut fs) && converted(&mut fs, paths), "{what}");
    }

    #[test]
    fn each_flush_of_the_conversion_that_fails_leaves_no_mark() {
        for (volume, (make, paths)) in UNCONVERTED.into_iter().enumerate() {
            let mut k = 0;
            loop {
                let (_, refused, device) = converts_with(make(), |d| {
                    d.drop_cache_on_failed_flush(true);
                    d.fail_flush_after(Some(k));
                });
                // Past the last flush of the conversion.
                if !refused {
                    break;
                }
                let what = format!("volume {volume} flush {k}:");
                let mut state = Storage::boxed();
                let mut fs = Fs::new(device, &mut state).unwrap();
                fs.mount().unwrap();
                assert!(
                    !marked(&mut fs),
                    "{what} a mark over an unfinished conversion"
                );
                the_next_mount_finishes(fs.into_device(), paths, &what);
                k += 1;
            }
            assert!(k >= 5, "volume {volume}: {k} flushes");
        }
    }

    /// Fills the volume with files of the directory `/fill`, large ones first, until not even one
    /// of a block is taken; their paths.
    fn fill(fs: &mut Fs<'_, MemDevice>) -> Vec<String> {
        fs.mkdir(b"/fill").unwrap();
        let mut files = Vec::new();
        for blocks in [64, 8, 1] {
            loop {
                let path = format!("/fill/{}", files.len());
                let Ok(f) = fs.open(path.as_bytes(), Open::WRITE.with(Open::CREATE)) else {
                    break;
                };
                let whole = (0..blocks).all(|_| fs.write(f, &[7; 4096]) == Ok(4096));
                if fs.close(f).is_err() || !whole {
                    let _ = fs.remove(path.as_bytes());
                    break;
                }
                files.push(path);
            }
        }
        files
    }

    #[test]
    fn a_full_volume_in_the_conversion_leaves_no_mark() {
        // A directory of short names with no record, which take four times their room, and no free
        // block for its pairs to split into.
        let names: Vec<String> = (0..400).map(|i| format!("/full/{i:03}")).collect();
        let mut state = Storage::boxed();
        let mut fs = Fs::new(version_two(), &mut state).unwrap();
        fs.mount().unwrap();
        fs.mkdir(b"/full").unwrap();
        for name in &names {
            let f = fs
                .open(name.as_bytes(), Open::WRITE.with(Open::CREATE))
                .unwrap();
            fs.close(f).unwrap();
        }
        let filled = fill(&mut fs);
        fs.unmount().unwrap();
        let (left, device) = {
            let mut state = Storage::boxed();
            let mut fs = Fs::new(fs.into_device(), &mut state).unwrap();
            fs.mount().unwrap();
            let mut server = server::Server::new();
            server.mount_work(&mut fs).unwrap();
            let left = ends_with(&mut server, &mut fs);
            (left, fs.into_device())
        };
        let mut state = Storage::boxed();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().unwrap();
        let recorded = |fs: &mut Fs<'_, MemDevice>| {
            names.iter().all(|name| {
                let mut record = [0u8; 64];
                fs.getattr(name.as_bytes(), crate::attr::ATTR_TYPE, &mut record)
                    .is_ok()
            })
        };
        assert!(
            !marked(&mut fs) || recorded(&mut fs),
            "a mark over an entry passed over"
        );
        assert!(left > Some(0), "the volume took every record: {left:?}");
        // Each of them cost a look through the whole volume for a block.
        assert_eq!(left, Some(8), "entries that found no block");
        // With room again the next mount finishes the job.
        for path in filled {
            fs.remove(path.as_bytes()).unwrap();
        }
        let mut server = server::Server::new();
        server.mount_work(&mut fs).unwrap();
        convert_to_the_end(&mut server, &mut fs);
        assert!(marked(&mut fs) && recorded(&mut fs));
    }

    /// Steps the job of `server` to its end: the entries it left when it wrote no mark, None when
    /// it wrote the mark.
    fn ends_with(server: &mut server::Server, fs: &mut Fs<'_, MemDevice>) -> Option<usize> {
        while server.conversion_pending() {
            match server.convert_step(fs).expect("the job ended at one entry") {
                server::Step::More => {}
                server::Step::Done { .. } => return None,
                server::Step::Left { left, .. } => return Some(left),
            }
        }
        None
    }

    /// `/a`, `/b/x` and `/c`, with no record; `/b/x` only when `inner`.
    fn three_entries(inner: bool) -> MemDevice {
        let mut state = Storage::boxed();
        let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
        fs.format().unwrap();
        fs.mount().unwrap();
        fs.mkdir(b"/b").unwrap();
        let files: &[&[u8]] = if inner {
            &[b"/a", b"/b/x", b"/c"]
        } else {
            &[b"/a", b"/c"]
        };
        for path in files {
            let f = fs.open(path, Open::WRITE.with(Open::CREATE)).unwrap();
            fs.close(f).unwrap();
        }
        fs.unmount().unwrap();
        fs.into_device()
    }

    fn has_record(fs: &mut Fs<'_, MemDevice>, path: &[u8]) -> bool {
        let mut record = [0u8; 64];
        fs.getattr(path, crate::attr::ATTR_TYPE, &mut record)
            .is_ok()
    }

    /// Steps the job of `rig` until the entry at `path` has its record.
    fn step_to(rig: &mut Rig, path: &[u8]) {
        while !has_record(&mut rig.fs, path) {
            assert!(rig.server.conversion_pending());
            rig.server.convert_step(&mut rig.fs).unwrap();
        }
    }

    /// The job of `rig` ends with no mark, and the next mount finishes what it left.
    fn ends_unmarked_and_the_next_mount_finishes(mut rig: Rig, paths: &[&[u8]]) {
        let left = ends_with(&mut rig.server, &mut rig.fs);
        assert!(!marked(&mut rig.fs), "a mark over a skipped entry");
        assert_eq!(left, Some(0));
        let mut server = server::Server::new();
        server.mount_work(&mut rig.fs).unwrap();
        assert_eq!(ends_with(&mut server, &mut rig.fs), None);
        assert!(marked(&mut rig.fs));
        for path in paths {
            assert!(has_record(&mut rig.fs, path), "{path:?}");
        }
    }

    #[test]
    fn a_failing_entry_in_the_conversion_holds_up_no_other() {
        let mut rig = Rig::unconverted(three_entries(true));
        rig.server.fail_convert = Some(b"/a");
        let left = ends_with(&mut rig.server, &mut rig.fs);
        for path in [&b"/b"[..], b"/b/x", b"/c"] {
            assert!(has_record(&mut rig.fs, path), "{path:?}");
        }
        assert!(!has_record(&mut rig.fs, b"/a"));
        assert!(!marked(&mut rig.fs), "a mark over a failed entry");
        assert_eq!(left, Some(1));
    }

    #[test]
    fn a_removal_during_the_conversion_leaves_no_mark() {
        // The walk is inside `/b`: the root is opened again by a count of its entries, which a
        // removal or a rename before that place shifts.
        let mut rig = Rig::unconverted(three_entries(true));
        step_to(&mut rig, b"/b/x");
        rig.call(ROOT, |w| p::path_call(p::Method::Unlink, b"/a", w))
            .unwrap();
        ends_unmarked_and_the_next_mount_finishes(rig, &[b"/b/x", b"/c"]);
        // A rename of an entry not yet reached into a directory already read.
        let mut rig = Rig::unconverted(three_entries(true));
        step_to(&mut rig, b"/b/x");
        rig.call(ROOT, |w| p::rename(b"/c", b"/b/c", w)).unwrap();
        ends_unmarked_and_the_next_mount_finishes(rig, &[b"/a", b"/b/c"]);
    }

    #[test]
    fn a_directory_removed_between_steps_is_passed_over() {
        // Removed before the walk opens it, and with the walk's handle on it.
        for opened in [0, 1] {
            let mut rig = Rig::unconverted(three_entries(false));
            step_to(&mut rig, b"/b");
            for _ in 0..opened {
                rig.server.convert_step(&mut rig.fs).unwrap();
            }
            rig.call(ROOT, |w| p::path_call(p::Method::Rmdir, b"/b", w))
                .unwrap();
            ends_unmarked_and_the_next_mount_finishes(rig, &[b"/a", b"/c"]);
        }
    }
}

/* The name of a new directory or file and its record, with the power cut at every sector of the
 * call that makes it. */

const MAKER: u64 = p::SERVICE | 1;

/// A mkdir, or the creation of a `file`, on a volume that `fill` files in `/p` shaped, with wear
/// levelling every `cycles` compactions (-1 is off).
#[derive(Clone, Copy)]
struct Mkdir {
    fill: usize,
    cycles: i32,
    /// The name of the new directory in `/p`: "0" sorts before the files, so that it lands in the
    /// first pair of the parent.
    name: &'static str,
    file: bool,
}

/// What the mkdir did when no cut stopped it.
struct Made {
    written: u64,
    pairs_before: u64,
    pairs_added: u64,
    relocations: u32,
    /// The pairs on the list after the recovery and the mkdir of `/after`.
    pairs_after: u64,
}

impl Mkdir {
    fn path(&self) -> String {
        std::format!("/p/{}", self.name)
    }

    /// The run with a cut after `cut` sectors: None for the name when it is gone, Some of the mode
    /// of its record when it is there, None within when it has no record.
    fn run(&self, cut: Option<u64>, survive: Survive) -> (Option<Option<u32>>, Made) {
        let mut state = Storage::boxed();
        let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
        fs.set_block_cycles(self.cycles);
        let mut rig = Rig {
            server: Server::with_epoch(1),
            fs,
        };
        rig.fs.format().unwrap();
        rig.fs.mount().unwrap();
        server::ensure_orphans(&mut rig.fs).unwrap();
        rig.call(MAKER, |w| p::mkdir(b"/p", 0o755, w)).unwrap();
        for i in 0..self.fill {
            let name = std::format!("/p/{i:04}-{}", "x".repeat(120));
            let h = rig.open(MAKER, name.as_bytes(), p::WRITE | p::CREATE);
            rig.call(MAKER, |w| p::handle_call(p::Method::Close, h, w))
                .unwrap();
        }
        rig.fs.device().flush().unwrap();
        let pairs_before = rig.fs.metadata_pairs().unwrap().0;
        let relocations = rig.fs.relocations();
        let before = rig.fs.device().written;
        rig.fs.device().cut_after(cut);
        let path = self.path();
        let _ = if self.file {
            rig.call(MAKER, |w| {
                p::open(path.as_bytes(), p::WRITE | p::CREATE, 0o751, w)
            })
        } else {
            rig.call(MAKER, |w| p::mkdir(path.as_bytes(), 0o751, w))
        };
        let written = rig.fs.device().written - before;
        let mut made = Made {
            written,
            pairs_before,
            pairs_added: rig
                .fs
                .metadata_pairs()
                .map_or(0, |(pairs, _)| pairs - pairs_before),
            relocations: rig.fs.relocations() - relocations,
            pairs_after: 0,
        };
        let mut device = rig.fs.into_device();
        device.power_cycle(survive);
        let mut state = Storage::boxed();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().expect("the volume mounts after the cut");
        server::recover_orphans(&mut fs).expect("the recovery runs");
        let found = fs.stat(path.as_bytes()).ok().map(|_| {
            let mut raw = [0; ATTR_LEN];
            let size = fs.getattr(path.as_bytes(), ATTR_TYPE, &mut raw).ok()?;
            Attr::from_bytes(&raw[..size]).map(|a| a.mode & 0o7777)
        });
        // The next change repairs what the cut left, and the volume takes it.
        fs.mkdir(b"/after").expect("a mkdir after the cut");
        made.pairs_after = fs.metadata_pairs().expect("the pairs count").0;
        let entries = read_tree(&mut fs).expect("the tree reads").len();
        assert!(
            entries >= self.fill,
            "{entries} entries, {} files",
            self.fill
        );
        (found, made)
    }

    /// Every cut of the run: the name is gone, or it is there with its record.
    fn cut_everywhere(&self) {
        let (whole, made) = self.run(None, Survive::All);
        assert_eq!(whole, Some(Some(0o751)), "the run without a cut");
        assert!(made.written >= 1, "{} sectors", made.written);
        let mut gone = 0;
        for cut in 0..made.written {
            for survive in [
                Survive::None,
                Survive::All,
                Survive::Random(cut * 2 + 1),
                Survive::Prefix(cut as usize % 5),
            ] {
                let (found, after) = self.run(Some(cut), survive);
                // No pair of the directory of a name that is gone stays on the list.
                let named = if found.is_some() { made.pairs_added } else { 0 };
                assert_eq!(
                    after.pairs_after,
                    made.pairs_before + named + 1,
                    "cut {cut} {survive:?}, found {found:?}"
                );
                assert!(
                    matches!(found, None | Some(Some(0o751))),
                    "fill {}: cut {cut} {survive:?}: a name without its record",
                    self.fill
                );
                gone += usize::from(found.is_none());
            }
        }
        assert!(gone > 0, "no cut came before the name");
    }

    /// The first fill for which the run without a cut is `wanted`.
    fn first(cycles: i32, name: &'static str, file: bool, wanted: impl Fn(&Made) -> bool) -> Mkdir {
        (0..400)
            .map(|fill| Mkdir {
                fill,
                cycles,
                name,
                file,
            })
            .find(|m| wanted(&m.run(None, Survive::All).1))
            .expect("no fill gives this shape")
    }
}

#[test]
fn a_cut_of_a_mkdir_leaves_no_name_without_its_record() {
    Mkdir {
        fill: 0,
        cycles: -1,
        name: "n",
        file: false,
    }
    .cut_everywhere();
}

/// The commit of the name splits the parent: its pair and the pair of the new directory are added.
#[test]
fn a_cut_of_a_mkdir_that_splits_its_parent_leaves_no_name_without_its_record() {
    let m = Mkdir::first(-1, "z", false, |made| made.pairs_added >= 2);
    m.cut_everywhere();
}

/// The parent has several pairs and the name goes to the first: the commit that puts the new pair
/// on the list is apart from the commit of the name.
#[test]
fn a_cut_of_a_mkdir_in_a_parent_of_several_pairs_leaves_no_name_without_its_record() {
    let plain = Mkdir {
        fill: 0,
        cycles: -1,
        name: "0",
        file: false,
    };
    let base = plain.run(None, Survive::All).1.pairs_before;
    let m = Mkdir::first(-1, "0", false, |made| made.pairs_before > base);
    m.cut_everywhere();
}

#[test]
fn a_cut_of_a_mkdir_that_moves_a_pair_leaves_no_name_without_its_record() {
    let m = Mkdir::first(1, "z", false, |made| made.relocations > 0);
    m.cut_everywhere();
}

#[test]
fn a_cut_of_a_creation_leaves_no_file_without_its_record() {
    Mkdir {
        fill: 0,
        cycles: -1,
        name: "n",
        file: true,
    }
    .cut_everywhere();
}

/// The commit of the name splits the parent.
#[test]
fn a_cut_of_a_creation_that_splits_its_parent_leaves_no_file_without_its_record() {
    Mkdir::first(-1, "z", true, |made| made.pairs_added >= 1).cut_everywhere();
}

#[test]
fn a_cut_of_a_creation_that_moves_a_pair_leaves_no_file_without_its_record() {
    Mkdir::first(1, "z", true, |made| made.relocations > 0).cut_everywhere();
}

/// The name sorts before the files, so that it lands in the first pair of a parent of several.
#[test]
fn a_cut_of_a_creation_in_a_parent_of_several_pairs_leaves_no_file_without_its_record() {
    let shape = Mkdir {
        fill: 0,
        cycles: -1,
        name: "0",
        file: true,
    };
    let base = (1..400)
        .map(|fill| Mkdir { fill, ..shape })
        .find(|m| m.run(None, Survive::All).1.pairs_before > 3)
        .expect("a parent of several pairs");
    base.cut_everywhere();
}

/// The sync of a new file after a CHMOD: a cut at every sector of the write and the close leaves
/// the mode the CHMOD gave, never the record of the creation.
#[test]
fn a_cut_of_the_sync_of_a_new_file_leaves_the_mode_a_chmod_gave_it() {
    let run = |cut: Option<u64>, survive: Survive| -> (Option<u32>, u64) {
        let mut state = Storage::boxed();
        let fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
        let mut rig = Rig {
            server: Server::with_epoch(1),
            fs,
        };
        rig.fs.format().unwrap();
        rig.fs.mount().unwrap();
        server::ensure_orphans(&mut rig.fs).unwrap();
        let h = rig.open(MAKER, b"/f", p::WRITE | p::CREATE);
        rig.call(MAKER, |w| p::chmod(b"/f", 0o600, w)).unwrap();
        rig.fs.device().flush().unwrap();
        let before = rig.fs.device().written;
        rig.fs.device().cut_after(cut);
        let _ = rig.call(MAKER, |w| p::write(h, &[7; 900], w));
        let _ = rig.call(MAKER, |w| p::handle_call(p::Method::Close, h, w));
        let written = rig.fs.device().written - before;
        let mut device = rig.fs.into_device();
        device.power_cycle(survive);
        let mut state = Storage::boxed();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().expect("the volume mounts after the cut");
        server::recover_orphans(&mut fs).expect("the recovery runs");
        let mut raw = [0; ATTR_LEN];
        let mode = fs
            .getattr(b"/f", ATTR_TYPE, &mut raw)
            .ok()
            .and_then(|size| Attr::from_bytes(&raw[..size]))
            .map(|a| a.mode & 0o7777);
        (mode, written)
    };
    let (mode, written) = run(None, Survive::All);
    assert_eq!(mode, Some(0o600), "the run without a cut");
    assert!(written >= 2, "{written} sectors");
    for cut in 0..written {
        for survive in [
            Survive::None,
            Survive::All,
            Survive::Prefix(cut as usize % 5),
        ] {
            assert_eq!(
                run(Some(cut), survive).0,
                Some(0o600),
                "cut {cut} {survive:?}"
            );
        }
    }
}
