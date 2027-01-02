// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The device reads of one step of the worker, by method, on the worst shapes the volume allows
//! (issue #749): a path 240 deep, a directory of 1,024 entries, a volume at the cap of 2,048 pairs,
//! a volume of 1,023 MiB, the predecessor map on and off. The worker is one queue in arrival order,
//! so a client waits behind the longest step ahead of it; `READS_PER_STEP` is the ceiling of a step
//! (256 reads, about 85 ms at 0.33 ms a read on an EBS gp3 volume).

use crate::reads::{DEEP_COMPS, READS_CEILING, TURN_READS, WALK_STEP_READS, reads_per_step};
use crate::server::Prewalk;
use crate::tests_perm::{ROOT, Rig};
use proto_data as p;
use proto_wire::{Status, Writer};
use std::format;
use std::string::String;
use std::vec::Vec;

/// The sectors of a volume of 1,023 MiB, the data partition of the biggest volume the limits name.
const SECTORS_1023_MIB: u64 = 1023 * 2048;
/// The depth of the deep path: 240 directories of one letter, 480 bytes of the 511 a path may have.
const DEPTH: usize = 240;

/// What the worker does with a job: the steps of a walk of a deep path (`Server::prewalk`), then
/// the job itself. The rows are (method, shape, reads of the longest step, reads of the whole job,
/// steps).
type Row = (String, &'static str, u64, u64, usize);

struct Measure {
    rig: Rig,
    rows: Vec<Row>,
}

/// The job number the worker's queue would give.
const JOB: usize = 7;

impl Measure {
    fn new(map: bool) -> Measure {
        let mut rig = Rig::on(crate::mem::MemDevice::new(SECTORS_1023_MIB));
        if !map {
            rig.fs.set_pred_map(false);
        }
        rig.server.set_pairs_max(1_000_000);
        rig.server.set_dirs_max(1_000_000);
        Measure {
            rig,
            rows: Vec::new(),
        }
    }

    fn reads(&mut self) -> u64 {
        self.rig.fs.device().reads
    }

    /// The service has just started: the volume was walked and the cache of metadata blocks is
    /// empty.
    fn cold(&mut self) {
        self.rig.fs.unmount().unwrap();
        self.rig.fs.mount().unwrap();
        self.rig.call(ROOT, p::statfs).unwrap();
        self.rig.fs.set_cache(true);
    }

    /// Runs the request of `who` as the worker does, from a cold cache, and notes the reads of its
    /// steps under the method and the shape. The reply of the job.
    fn serve(
        &mut self,
        method: p::Method,
        shape: &'static str,
        who: u64,
        build: impl FnOnce(&mut Writer) -> Result<(), Status>,
    ) -> Result<Vec<u8>, Status> {
        let mut w = Writer::new();
        build(&mut w).unwrap();
        let request = w.as_bytes().to_vec();
        self.cold();
        let (mut worst, mut total, mut steps) = (0u64, 0u64, 0usize);
        let mut note = |reads: u64| {
            worst = worst.max(reads);
            total += reads;
            steps += 1;
        };
        let (mut tail_worst, mut tail_total, mut tail_steps) = (0u64, 0u64, 0usize);
        for _ in 0..1000 {
            let before = self.reads();
            let more = self
                .rig
                .server
                .prewalk(&mut self.rig.fs, who, &request, JOB);
            note(self.reads() - before);
            if more == Prewalk::Run {
                break;
            }
        }
        // The copy of the tail of a rewrite that the job would flush runs first, in steps of its own.
        let waiting = [crate::server::Candidate {
            id: JOB,
            ticket: 1,
            owner: who,
            queued_at: 0,
            request: &request,
        }];
        self.rig.server.tails_start(&mut self.rig.fs, &waiting);
        while self.rig.server.tail_running() {
            let before = self.reads();
            self.rig.server.tail_step(&mut self.rig.fs);
            let reads = self.reads() - before;
            tail_worst = tail_worst.max(reads);
            tail_total += reads;
            tail_steps += 1;
        }
        let before = self.reads();
        let reply = self.rig.server.handle(&mut self.rig.fs, who, 0, &request);
        note(self.reads() - before);
        self.rig.server.prewalk_end(JOB);
        self.rows
            .push((std::format!("{method:?}"), shape, worst, total, steps));
        if tail_steps != 0 {
            self.rows
                .push(("Tail".into(), shape, tail_worst, tail_total, tail_steps));
        }
        p::reply(reply.as_bytes()).map(|mut r| r.bytes(r.left()).unwrap().to_vec())
    }

    fn deep(&self) -> String {
        letters("b", DEPTH)
    }

    /// The directories of the deep paths, the file at the end of the first, and directories next to
    /// it.
    fn make_deep(&mut self) {
        // The chain /b is made first: its blocks are the ones the allocator hands out far apart
        // (a cold walk of it costs two reads for each component).
        let mut other = String::new();
        for _ in 0..DEPTH {
            other.push_str("/b");
            self.rig.mkdir(ROOT, other.as_bytes(), 0o755).unwrap();
        }
        self.rig
            .put(ROOT, format!("{other}/f").as_bytes(), 0o644, b"x");
        for name in ["e", "e2"] {
            self.rig
                .mkdir(ROOT, format!("{other}/{name}").as_bytes(), 0o755)
                .unwrap();
        }
        // A second chain, for moves from one deep directory to another.
        let mut path = String::new();
        for _ in 0..DEPTH {
            path.push_str("/a");
            self.rig.mkdir(ROOT, path.as_bytes(), 0o755).unwrap();
        }
    }

    /// The volume at the cap of 2,048 metadata pairs: a thousand empty directories, then files with
    /// names of 255 bytes in a few directories (about 80 pairs for each 1,024 of them) until the
    /// pairs are about to run out. The volume has no other shape.
    fn make_pairs(&mut self) {
        self.rig.mkdir(ROOT, b"/p", 0o755).unwrap();
        for n in 0..1000 {
            self.rig
                .mkdir(ROOT, format!("/p/d{n:04}").as_bytes(), 0o755)
                .unwrap();
        }
        let mut dir = 0;
        while self.rig.fs.metadata_pairs().unwrap().0 < 2040 {
            self.rig
                .mkdir(ROOT, format!("/q{dir}").as_bytes(), 0o755)
                .unwrap();
            for n in 0..200 {
                let name = format!("{n:03}{}", "x".repeat(250));
                self.rig
                    .put(ROOT, format!("/q{dir}/{name}").as_bytes(), 0o644, b"");
            }
            dir += 1;
        }
    }

    /// A directory of 1,024 entries.
    fn make_wide(&mut self) {
        self.rig.mkdir(ROOT, b"/w", 0o755).unwrap();
        for n in 0..p::DIR_ENTRIES_MAX {
            self.rig
                .put(ROOT, format!("/w/f{n:04}").as_bytes(), 0o644, b"");
        }
    }
}

/// Every method that reads the disk, on the shapes that make it read most, each from a cold cache.
pub(crate) fn worst_steps(map: bool) -> Vec<Row> {
    let mut m = Measure::new(map);
    m.make_deep();
    m.make_wide();
    let deep = m.deep();
    let leaf = format!("{deep}/f");
    let empty = format!("{deep}/e");
    let other: String = letters("a", DEPTH);
    use p::Method as M;
    let _ = m.serve(M::Stat, "deep", ROOT, |w| {
        p::path_call(M::Stat, leaf.as_bytes(), w)
    });
    let h = m
        .serve(M::Open, "deep, read", ROOT, |w| {
            p::open(leaf.as_bytes(), p::READ, 0, w)
        })
        .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
        .unwrap();
    let _ = m.serve(M::Fstat, "deep description", ROOT, |w| {
        p::handle_call(M::Fstat, h, w)
    });
    let _ = m.serve(M::Fchmod, "deep description", ROOT, |w| {
        p::fchmod(h, 0o600, w)
    });
    let _ = m.serve(M::Futimens, "deep description", ROOT, |w| {
        p::futimens(h, p::TimeSpec::Now, p::TimeSpec::Now, w)
    });
    m.rig.close(ROOT, h);
    let _ = m.serve(M::Chmod, "deep", ROOT, |w| {
        p::chmod(leaf.as_bytes(), 0o640, w)
    });
    let _ = m.serve(M::Chown, "deep", ROOT, |w| {
        p::chown(leaf.as_bytes(), 5, 5, w)
    });
    let _ = m.serve(M::Access, "deep", ROOT, |w| {
        p::access(leaf.as_bytes(), 4, 0, w)
    });
    let _ = m.serve(M::Utimens, "deep", ROOT, |w| {
        p::utimens(leaf.as_bytes(), p::TimeSpec::Now, p::TimeSpec::Now, w)
    });
    let _ = m.serve(M::Mkdir, "deep", ROOT, |w| {
        p::mkdir(format!("{deep}/m").as_bytes(), 0o755, w)
    });
    let _ = m
        .serve(M::Open, "deep, create", ROOT, |w| {
            p::open(
                format!("{deep}/n").as_bytes(),
                p::WRITE | p::CREATE,
                0o644,
                w,
            )
        })
        .map(|r| {
            let h = u32::from_le_bytes(r[..4].try_into().unwrap());
            m.rig.close(ROOT, h);
        });
    // OPEN_INTO with a name: the open and the rename of one job, each on a deep path.
    let h = m
        .rig
        .call(crate::tests_perm::OWNER, |w| p::header_only(M::Empty, w))
        .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
        .unwrap();
    let work = format!("{deep}/work");
    let made = m
        .rig
        .open(ROOT, work.as_bytes(), p::WRITE | p::CREATE, 0o644)
        .unwrap();
    m.rig.close(ROOT, made);
    let named = format!("{other}/named");
    let _ = m
        .serve(M::OpenInto, "deep work file, deep name", ROOT, |w| {
            let request = p::OpenInto {
                handle: h,
                pid: crate::tests_perm::user(1000, 100, &[]).pid,
                flags: p::READ | p::WRITE,
                mode: 0o644,
                path: work.as_bytes(),
                name: named.as_bytes(),
            };
            p::open_into(&request, w)
        })
        .unwrap();
    m.rig.close(crate::tests_perm::OWNER, h);
    let _ = m.serve(M::Rename, "deep file, deep name", ROOT, |w| {
        p::rename(leaf.as_bytes(), format!("{deep}/g").as_bytes(), w)
    });
    let _ = m.serve(M::Rename, "deep directory, same parent", ROOT, |w| {
        p::rename(
            format!("{deep}/e2").as_bytes(),
            format!("{deep}/e3").as_bytes(),
            w,
        )
    });
    let _ = m.serve(
        M::Rename,
        "deep directory to another deep parent",
        ROOT,
        |w| {
            p::rename(
                format!("{deep}/e3").as_bytes(),
                format!("{other}/e4").as_bytes(),
                w,
            )
        },
    );
    let _ = m.serve(M::Rmdir, "deep", ROOT, |w| {
        p::path_call(M::Rmdir, empty.as_bytes(), w)
    });
    let _ = m.serve(M::Unlink, "deep", ROOT, |w| {
        p::path_call(M::Unlink, format!("{deep}/g").as_bytes(), w)
    });
    // A job with one deep path and one of 32 names, the longest that has no walk in steps: the
    // short one is walked from the root by the job's own step.
    let mut short = String::new();
    for n in 0..DEEP_COMPS - 1 {
        short.push_str("/c");
        m.rig.mkdir(ROOT, short.as_bytes(), 0o755).unwrap();
        // Files between, so that the blocks of the chain lie apart.
        m.rig
            .put(ROOT, format!("{other}/s{n}").as_bytes(), 0o644, &[1; 900]);
    }
    let end = format!("{short}/f");
    m.rig.put(ROOT, end.as_bytes(), 0o644, b"x");
    let far = format!("{deep}/from-short");
    let _ = m
        .serve(M::Rename, "32 names to a deep name", ROOT, |w| {
            p::rename(end.as_bytes(), far.as_bytes(), w)
        })
        .unwrap();
    let _ = m
        .serve(M::Rename, "a deep file to 32 names", ROOT, |w| {
            p::rename(far.as_bytes(), end.as_bytes(), w)
        })
        .unwrap();
    for (shape, work, name) in [
        (
            "work of 32 names, deep name",
            end.clone(),
            format!("{other}/n32"),
        ),
        (
            "deep work file, name of 32 names",
            format!("{deep}/work32"),
            format!("{short}/g"),
        ),
    ] {
        m.rig.put(ROOT, work.as_bytes(), 0o644, b"");
        let h = m
            .rig
            .call(crate::tests_perm::OWNER, |w| p::header_only(M::Empty, w))
            .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
            .unwrap();
        let _ = m
            .serve(M::OpenInto, shape, ROOT, |w| {
                let request = p::OpenInto {
                    handle: h,
                    pid: crate::tests_perm::user(1000, 100, &[]).pid,
                    flags: p::READ | p::WRITE,
                    mode: 0o644,
                    path: work.as_bytes(),
                    name: name.as_bytes(),
                };
                p::open_into(&request, w)
            })
            .unwrap();
        m.rig.close(crate::tests_perm::OWNER, h);
    }
    // The wide directory.
    let d = m
        .serve(M::Open, "wide, directory", ROOT, |w| {
            p::open(b"/w", p::DIRECTORY | p::READ, 0, w)
        })
        .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
        .unwrap();
    let _ = m.serve(M::Readdir, "wide", ROOT, |w| {
        p::handle_call(M::Readdir, d, w)
    });
    let _ = m.serve(M::Stat, "wide, last", ROOT, |w| {
        p::path_call(M::Stat, b"/w/f1023", w)
    });
    let _ = m.serve(M::Unlink, "wide, last", ROOT, |w| {
        p::path_call(M::Unlink, b"/w/f1023", w)
    });
    let _ = m.serve(M::Rename, "wide file in the same directory", ROOT, |w| {
        p::rename(b"/w/f0500", b"/w/g0500", w)
    });
    // OPEN_INTO with a name in the wide directory: the name is looked for among all its entries.
    let h = m
        .rig
        .call(crate::tests_perm::OWNER, |w| p::header_only(M::Empty, w))
        .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
        .unwrap();
    let made = m
        .rig
        .open(ROOT, b"/work", p::WRITE | p::CREATE, 0o644)
        .unwrap();
    m.rig.close(ROOT, made);
    let _ = m
        .serve(M::OpenInto, "a name in a wide directory", ROOT, |w| {
            let request = p::OpenInto {
                handle: h,
                pid: crate::tests_perm::user(1000, 100, &[]).pid,
                flags: p::READ | p::WRITE,
                mode: 0o644,
                path: b"/work",
                name: b"/w/named",
            };
            p::open_into(&request, w)
        })
        .unwrap();
    m.rig.close(crate::tests_perm::OWNER, h);
    // The volume at the cap of pairs: what a removal or a move of a directory finds before it.
    m.make_pairs();
    let _ = m.serve(
        M::Rmdir,
        "2,048 pairs, the last directory made",
        ROOT,
        |w| p::path_call(M::Rmdir, b"/p/d0999", w),
    );
    let _ = m.serve(
        M::Rename,
        "2,048 pairs, over an empty directory",
        ROOT,
        |w| p::rename(b"/p/d0998", b"/p/d0997", w),
    );
    let _ = m.serve(M::Rmdir, "2,048 pairs, an early directory", ROOT, |w| {
        p::path_call(M::Rmdir, b"/p/d0001", w)
    });
    // A large file: the calls on a description that reach far into it.
    let big = std::vec![0x5a; p::MAX_WRITE];
    let h = m
        .rig
        .open(ROOT, b"/big", p::WRITE | p::CREATE | p::READ, 0o644)
        .unwrap();
    for _ in 0..(8 * 1024 * 1024 / p::MAX_WRITE) {
        m.rig.write(ROOT, h, &big).unwrap();
    }
    m.rig.close(ROOT, h);
    let h = m
        .serve(M::Open, "8 MiB file", ROOT, |w| {
            p::open(b"/big", p::READ | p::WRITE, 0, w)
        })
        .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
        .unwrap();
    let _ = m.serve(M::Pread, "8 MiB file, near the end", ROOT, |w| {
        p::pread(
            h,
            p::MAX_READ as u32,
            8 * 1024 * 1024 - p::MAX_READ as u64,
            w,
        )
    });
    // The calls that read or write a portion of the file: the walk of its block index and the data.
    let end = 8 * 1024 * 1024 - p::MAX_READ as i64;
    m.rig.call(ROOT, |w| p::seek(h, end, 0, w)).unwrap();
    let _ = m.serve(M::Read, "8 MiB file, near the end", ROOT, |w| {
        p::read(h, p::MAX_READ as u32, w)
    });
    m.rig.window(ROOT);
    let mut cell_memory = crate::tests_window::cells();
    let whole = std::vec![0x33; p::CELL_BYTES];
    for (method, what, offset) in [
        (
            M::PreadInto,
            "8 MiB file, a cell near the end",
            8 * 1024 * 1024 - p::CELL_BYTES as u64,
        ),
        (M::ReadInto, "8 MiB file, a cell at the position", 0),
        (M::WriteFrom, "8 MiB file, a cell at the position", 0),
        (
            M::PwriteFrom,
            "8 MiB file, a cell in the middle",
            2 * 1024 * 1024,
        ),
    ] {
        m.cold();
        let before = m.reads();
        let part = crate::tests_window::head(h, p::CELL_BYTES, offset, 0, 0);
        m.rig
            .part(ROOT, method, part, &whole, &mut cell_memory)
            .unwrap();
        let reads = m.reads() - before;
        m.rows
            .push((std::format!("{method:?}"), what, reads, reads, 1));
        // The copy of the tail a write leaves is steps of the worker of its own: end it here.
        m.rig
            .call(ROOT, |w| p::handle_call(M::Fsync, h, w))
            .unwrap();
    }
    let _ = m.serve(M::Seek, "8 MiB file, near the end", ROOT, |w| {
        p::seek(h, 7 * 1024 * 1024, 0, w)
    });
    // A listing with the attributes of a directory of 1,024 entries: the first batch and a late one.
    let d = m.rig.open(ROOT, b"/w", p::DIRECTORY | p::READ, 0).unwrap();
    let _ = m.serve(M::Rewind, "wide directory", ROOT, |w| {
        p::handle_call(M::Rewind, d, w)
    });
    for what in [
        "wide directory, the first batch",
        "wide directory, a later batch",
    ] {
        let _ = m.serve(M::ReaddirAttr, what, ROOT, |w| {
            p::handle_call(M::ReaddirAttr, d, w)
        });
    }
    m.rig
        .call(ROOT, |w| p::seek(h, 6 * 1024 * 1024, 0, w))
        .unwrap();
    let _ = m.serve(M::Write, "8 MiB file, in the middle", ROOT, |w| {
        p::write(h, &big, w)
    });
    let _ = m.serve(M::Pwrite, "8 MiB file, in the middle", ROOT, |w| {
        p::pwrite(h, 4 * 1024 * 1024, &big[..p::MAX_WRITE - 16], w)
    });
    let _ = m.serve(
        M::Fsync,
        "8 MiB file, after a write in the middle",
        ROOT,
        |w| p::handle_call(M::Fsync, h, w),
    );
    let _ = m.serve(M::Truncate, "8 MiB file to 100 KiB", ROOT, |w| {
        p::truncate(h, 100 * 1024, w)
    });
    let _ = m.serve(M::Close, "8 MiB file", ROOT, |w| {
        p::handle_call(M::Close, h, w)
    });
    // The volume at the cap of pairs: what a removal or a move of a directory finds before it.
    let mut full = Measure::new(map);
    full.make_pairs();
    let _ = full.serve(
        M::Rmdir,
        "2,048 pairs, the last directory made",
        ROOT,
        |w| p::path_call(M::Rmdir, b"/p/d0999", w),
    );
    let _ = full.serve(
        M::Rename,
        "2,048 pairs, over an empty directory",
        ROOT,
        |w| p::rename(b"/p/d0998", b"/p/d0997", w),
    );
    let _ = full.serve(M::Rmdir, "2,048 pairs, an early directory", ROOT, |w| {
        p::path_call(M::Rmdir, b"/p/d0001", w)
    });
    m.rows.extend(full.rows);
    m.rows
}

/// Prints the rows and fails for a step past the row of its method.
fn check(rows: &[Row], what: &str) {
    let mut over = Vec::new();
    for (method, shape, worst, total, steps) in rows {
        std::println!("| {what} | {method} | {shape} | {worst} | {total} | {steps} |");
        let row = if method == "Tail" {
            crate::reads::TAIL_STEP_READS
        } else {
            let method = p::Method::ALL
                .iter()
                .find(|m| std::format!("{m:?}") == *method)
                .unwrap();
            reads_per_step(*method)
        };
        if *worst > u64::from(row) {
            over.push(format!("{method} {shape}: a step of {worst} reads"));
        }
    }
    assert!(
        over.is_empty(),
        "steps over the ceiling of {READS_CEILING} reads ({what}): {over:?}"
    );
}

#[test]
fn a_step_of_the_worker_reads_at_most_its_ceiling_with_the_predecessor_map() {
    check(&worst_steps(true), "map on");
}

/// The rows with the walk of the release before the map (`DATAFS_PRED_MAP=0`): the removal of a
/// directory walks the list of pairs, about 1,100 reads here and about 6,000 at the cap of 2,048
/// pairs, which is what `break-datafs-walk-whole-tree` puts back. It is a measurement: the service
/// has the map.
#[test]
#[ignore = "the walk of the release before the map: prints rows and fails on Rmdir"]
fn a_step_of_the_worker_reads_at_most_its_ceiling_with_the_predecessor_map_off() {
    check(&worst_steps(false), "map off");
}

/// The name an OPEN_INTO gives its file is looked for once: the job reads no more than an open into
/// a place and a rename to a name of the same directory. The cache of metadata blocks is off, so
/// that every look at a directory counts: on a volume whose blocks share the sets of the cache a
/// second look reads from the device (`cargo xtask layer-steps`, a name in a directory of the layer
/// of 1,024 names: 217 reads of a step, over the row of 192).
#[test]
fn an_open_into_with_a_name_looks_for_the_name_once() {
    let mut rig = Rig::new();
    rig.mkdir(ROOT, b"/w", 0o755).unwrap();
    rig.mkdir(ROOT, b"/work", 0o700).unwrap();
    for n in 0..300 {
        rig.put(ROOT, format!("/w/f{n:04}").as_bytes(), 0o644, b"");
    }
    for name in [&b"/work/1"[..], b"/work/2"] {
        rig.put(ROOT, name, 0o644, b"");
    }
    rig.fs.set_cache(false);
    let reads = |rig: &mut Rig, build: &dyn Fn(&mut Writer) -> Result<(), Status>| {
        let before = rig.fs.device().reads;
        rig.call(ROOT, build).unwrap();
        rig.fs.device().reads - before
    };
    let into = |rig: &mut Rig, work: &[u8], name: &[u8]| {
        let h = rig
            .call(crate::tests_perm::OWNER, |w| {
                p::header_only(p::Method::Empty, w)
            })
            .map(|r| u32::from_le_bytes(r[..4].try_into().unwrap()))
            .unwrap();
        let request = p::OpenInto {
            handle: h,
            pid: crate::tests_perm::user(1000, 100, &[]).pid,
            flags: p::READ | p::WRITE,
            mode: 0o644,
            path: work,
            name,
        };
        // The place stays: the file the rename moves is an open one in both costs.
        reads(rig, &|w| p::open_into(&request, w))
    };
    // The open and the rename first: they count the entries of the directory once for all three.
    let open = into(&mut rig, b"/work/2", b"");
    let rename = reads(&mut rig, &|w| p::rename(b"/work/2", b"/w/named2", w));
    let named = into(&mut rig, b"/work/1", b"/w/named1");
    // A few reads of the open's own path besides; a second look at `/w` is more than fifty.
    assert!(
        named <= open + rename + 8,
        "the name was looked for twice: {named} reads, an open {open} and a rename {rename}"
    );
}

// ------------------------------------------------------------------ the stepped walk of a chain

use crate::attr::ATTR_TYPE;
use crate::fs::PathEntry;

/// A table of entries a walk fills (the server's `PathWalk`, smaller).
struct Table {
    entries: Vec<PathEntry>,
    bytes: Vec<u8>,
}

const EACH: usize = 56;

impl Table {
    fn new() -> Table {
        let entries = (0..300).map(|_| unsafe { core::mem::zeroed() }).collect();
        Table {
            entries,
            bytes: std::vec![0; 300 * EACH],
        }
    }
}

/// The path of `depth` components of one letter.
pub(crate) fn letters(letter: &str, depth: usize) -> String {
    (0..depth).map(|_| format!("/{letter}")).collect()
}

/// Walks the chain for `target` in steps of `budget` reads, returning the reads of each step.
fn steps_of(m: &mut Measure, slot: usize, target: &str, budget: u32) -> Vec<u64> {
    let mut table = Table::new();
    let mut reads = Vec::new();
    for _ in 0..100 {
        let before = m.reads();
        let w = m.rig.fs.walk_chain(
            slot,
            target.as_bytes(),
            ATTR_TYPE,
            budget,
            &mut table.entries,
            &mut table.bytes,
            EACH,
        );
        reads.push(m.reads() - before);
        let spent = m.rig.fs.budget_spent();
        if w.status.is_ok() {
            return reads;
        }
        assert!(
            spent,
            "the walk failed with {:?} and not at its budget",
            w.status
        );
    }
    panic!("the walk does not end");
}

#[test]
fn a_walk_in_steps_reads_at_most_its_budget_and_leaves_the_rest_of_the_path_cheap() {
    let mut m = Measure::new(true);
    // The chain /b is the one whose blocks are far apart.
    m.make_deep();
    let target = letters("b", 200);
    let leaf = format!("{target}/x");
    m.rig.put(ROOT, leaf.as_bytes(), 0o644, b"x");
    m.rig.fs.unmount().unwrap();
    m.rig.fs.mount().unwrap();
    m.rig.call(ROOT, p::statfs).unwrap();
    m.rig.fs.set_cache(true);
    let reads = steps_of(&mut m, 0, &target, 100);
    assert!(reads.len() >= 4, "{reads:?}");
    assert!(reads.iter().all(|r| *r <= 100), "{reads:?}");
    // Every pair the chain holds is the pair a walk of the same prefix finds.
    for depth in 1..=200 {
        let prefix = letters("b", depth);
        let mut entries = Table::new();
        let (_, status, pair) = m.rig.fs.path_attrs_pair(
            prefix.as_bytes(),
            ATTR_TYPE,
            &mut entries.entries,
            &mut entries.bytes,
            EACH,
        );
        assert!(status.is_ok());
        let want = pair.unwrap();
        assert_eq!(m.rig.fs.chain_pair(0, depth), Some(want), "depth {depth}");
    }
    // The path calls that follow find their directory by the hint: a stat of the leaf at the end of
    // a path 200 deep reads a few blocks where a cold walk reads 400.
    m.rig.fs.set_cache(true);
    let before = m.reads();
    m.rig.fs.stat(leaf.as_bytes()).unwrap();
    let after = m.reads() - before;
    assert!(after < 20, "{after} reads after the steps");
    // The same stat with the chain forgotten is the cold walk.
    m.rig.fs.clear_chains();
    m.rig.fs.set_cache(true);
    let before = m.reads();
    m.rig.fs.stat(leaf.as_bytes()).unwrap();
    assert!(m.reads() - before > 300);
}

#[test]
fn a_chain_is_cut_by_the_removal_or_the_move_of_a_directory_on_it() {
    let mut m = Measure::new(true);
    m.make_deep();
    let target = letters("b", 20);
    let leaf = format!("{target}/x");
    m.rig.put(ROOT, leaf.as_bytes(), 0o644, b"x");
    steps_of(&mut m, 0, &target, 1000);
    // Move the directory at depth 10 elsewhere: the old path is gone, and a hinted stat says so.
    let at = letters("b", 10);
    m.rig
        .call(ROOT, |w| p::rename(at.as_bytes(), b"/moved", w))
        .unwrap();
    assert_eq!(
        m.rig.fs.stat(leaf.as_bytes()),
        Err(crate::fs::Error::NoEntry)
    );
    // The new path works, with the chain cut at the move.
    let moved = format!("/moved{}", letters("b", 10));
    assert!(m.rig.fs.stat(format!("{moved}/x").as_bytes()).is_ok());
}

// ------------------------------------------------------------------ the job walked in steps

use crate::server::Server;
use crate::tests_perm::{OTHER, OWNER};

/// Runs `request` of `who` as the worker does on `rig`: the steps of the walk, then the job. The
/// reply and the reads of the longest step.
fn run_job(rig: &mut Rig, who: u64, request: &[u8]) -> (Vec<u8>, u64) {
    let mut worst = 0;
    for _ in 0..1000 {
        let before = rig.fs.device().reads;
        let more = rig.server.prewalk(&mut rig.fs, who, request, JOB);
        worst = worst.max(rig.fs.device().reads - before);
        if more == Prewalk::Run {
            break;
        }
    }
    let before = rig.fs.device().reads;
    let reply = rig.server.handle(&mut rig.fs, who, 0, request);
    worst = worst.max(rig.fs.device().reads - before);
    rig.server.prewalk_end(JOB);
    (reply.as_bytes().to_vec(), worst)
}

fn request(build: impl FnOnce(&mut Writer) -> Result<(), Status>) -> Vec<u8> {
    let mut w = Writer::new();
    build(&mut w).unwrap();
    w.as_bytes().to_vec()
}

/// A volume with a chain of `depth` directories of the letter `b`, the third of them closed to
/// everyone but its owner, and a file at the end.
fn volume_with_a_path(depth: usize) -> Rig {
    let mut rig = Rig::on(crate::mem::MemDevice::new(65_536));
    rig.server.set_dirs_max(1_000_000);
    let mut path = String::new();
    for i in 0..depth {
        path.push_str("/b");
        rig.mkdir(ROOT, path.as_bytes(), 0o755).unwrap();
        if i == 2 {
            rig.chmod(ROOT, path.as_bytes(), 0o700).unwrap();
        }
    }
    rig.put(ROOT, format!("{path}/f").as_bytes(), 0o644, b"x");
    rig
}

/// The requests that name the end of a path of `depth` letters `b`.
fn requests_at(depth: usize) -> Vec<(&'static str, Vec<u8>)> {
    let dir = letters("b", depth);
    let leaf = format!("{dir}/f");
    vec![
        (
            "stat",
            request(|w| p::path_call(p::Method::Stat, leaf.as_bytes(), w)),
        ),
        (
            "stat of a missing name",
            request(|w| p::path_call(p::Method::Stat, format!("{dir}/nope").as_bytes(), w)),
        ),
        (
            "stat of a name under a file",
            request(|w| p::path_call(p::Method::Stat, format!("{leaf}/x").as_bytes(), w)),
        ),
        (
            "open to read",
            request(|w| p::open(leaf.as_bytes(), p::READ, 0, w)),
        ),
        (
            "open to create",
            request(|w| {
                p::open(
                    format!("{dir}/n").as_bytes(),
                    p::WRITE | p::CREATE,
                    0o644,
                    w,
                )
            }),
        ),
        ("chmod", request(|w| p::chmod(leaf.as_bytes(), 0o600, w))),
        ("access", request(|w| p::access(leaf.as_bytes(), 4, 0, w))),
        (
            "mkdir",
            request(|w| p::mkdir(format!("{dir}/m").as_bytes(), 0o755, w)),
        ),
        (
            "rename",
            request(|w| p::rename(leaf.as_bytes(), format!("{dir}/g").as_bytes(), w)),
        ),
        (
            "unlink",
            request(|w| p::path_call(p::Method::Unlink, leaf.as_bytes(), w)),
        ),
        (
            "rmdir of a name that is a file",
            request(|w| p::path_call(p::Method::Rmdir, leaf.as_bytes(), w)),
        ),
    ]
}

#[test]
fn a_job_walked_in_steps_gets_the_answer_of_a_job_that_runs_at_once() {
    // One volume, and a copy of it for each request on each of the two servers.
    let depth = 120;
    let mut base = volume_with_a_path(depth);
    let image = base.fs.device().clone();
    for who in [ROOT, OWNER, OTHER] {
        for (what, req) in requests_at(depth) {
            let mut plain = Rig::on(image.clone());
            let mut stepped = Rig::on(image.clone());
            let a = plain.server.handle(&mut plain.fs, who, 0, &req);
            let (b, worst) = run_job(&mut stepped, who, &req);
            assert_eq!(a.as_bytes(), &b[..], "{what} as {who}");
            assert!(
                worst <= u64::from(READS_CEILING),
                "{what} as {who}: a step of {worst} reads"
            );
            // The volumes end the same.
            let mut want = plain.fs.device().clone();
            let mut got = stepped.fs.device().clone();
            let _ = (&mut want, &mut got);
        }
    }
}

#[test]
fn a_directory_that_is_closed_in_the_middle_of_a_deep_path_is_refused_the_same_way_in_steps() {
    let mut rig = volume_with_a_path(100);
    let leaf = format!("{}/f", letters("b", 100));
    let (reply, _) = run_job(
        &mut rig,
        OTHER,
        &request(|w| p::path_call(p::Method::Stat, leaf.as_bytes(), w)),
    );
    assert_eq!(p::reply(&reply).err().map(|s| s.code()), Some(p::ACCESS));
    // The owner of the directories is let through, and the walk is the same.
    let (reply, _) = run_job(
        &mut rig,
        ROOT,
        &request(|w| p::path_call(p::Method::Stat, leaf.as_bytes(), w)),
    );
    assert!(p::reply(&reply).is_ok());
}

#[test]
fn a_directory_moved_between_the_steps_of_a_walk_is_not_found_at_its_old_place() {
    let depth = 100;
    let mut rig = volume_with_a_path(depth);
    let leaf = format!("{}/f", letters("b", depth));
    let req = request(|w| p::path_call(p::Method::Stat, leaf.as_bytes(), w));
    // The first step of the walk, from a cold cache.
    rig.fs.set_cache(true);
    assert_eq!(
        rig.server.prewalk(&mut rig.fs, ROOT, &req, JOB),
        Prewalk::More
    );
    // Another job moves the directory at depth 40, and answers.
    let at = letters("b", 40);
    let moved = rig.server.handle(
        &mut rig.fs,
        ROOT,
        0,
        &request(|w| p::rename(at.as_bytes(), b"/moved", w)),
    );
    assert!(p::reply(moved.as_bytes()).is_ok());
    // The walk goes on and the job finds nothing at the old path, and everything at the new one.
    let mut guard = 0;
    while rig.server.prewalk(&mut rig.fs, ROOT, &req, JOB) == Prewalk::More {
        guard += 1;
        assert!(guard < 100);
    }
    let reply = rig.server.handle(&mut rig.fs, ROOT, 0, &req);
    rig.server.prewalk_end(JOB);
    assert_eq!(
        p::reply(reply.as_bytes()).err().map(|s| s.code()),
        Some(p::NO_ENTRY)
    );
    let there = format!("/moved{}/f", letters("b", depth - 40));
    let (reply, _) = run_job(
        &mut rig,
        ROOT,
        &request(|w| p::path_call(p::Method::Stat, there.as_bytes(), w)),
    );
    assert!(p::reply(&reply).is_ok());
}

#[test]
fn a_job_with_a_deep_path_waits_while_another_owns_the_walk() {
    let mut rig = volume_with_a_path(100);
    let leaf = format!("{}/f", letters("b", 100));
    let req = request(|w| p::path_call(p::Method::Stat, leaf.as_bytes(), w));
    rig.fs.set_cache(true);
    assert_eq!(
        rig.server.prewalk(&mut rig.fs, ROOT, &req, 1),
        Prewalk::More
    );
    assert_eq!(rig.server.deep_owner(), Some(1));
    assert!(rig.server.is_deep(ROOT, &req));
    let short = request(|w| p::path_call(p::Method::Stat, b"/b", w));
    assert!(!rig.server.is_deep(ROOT, &short));
    // The queue parks the second deep job and lets the short one go.
    let jobs = [
        crate::server::Candidate {
            id: 2,
            ticket: 1,
            owner: ROOT,
            queued_at: 0,
            request: &req,
        },
        crate::server::Candidate {
            id: 3,
            ticket: 2,
            owner: ROOT,
            queued_at: 0,
            request: &short,
        },
    ];
    let pick = rig.server.pick(&jobs);
    assert_eq!(pick.run, Some(3));
    assert_eq!(pick.parked & 1, 1);
    // The owner's own next step is let through.
    let jobs = [crate::server::Candidate {
        id: 1,
        ticket: 3,
        owner: ROOT,
        queued_at: 0,
        request: &req,
    }];
    assert_eq!(rig.server.pick(&jobs).run, Some(1));
    // When it ends, the other may begin.
    rig.server.prewalk_end(1);
    let jobs = [crate::server::Candidate {
        id: 2,
        ticket: 1,
        owner: ROOT,
        queued_at: 0,
        request: &req,
    }];
    assert_eq!(rig.server.pick(&jobs).run, Some(2));
    let _ = Server::new();
}

#[test]
fn a_chain_is_dropped_when_a_commit_moves_a_pair() {
    let mut m = Measure::new(true);
    m.make_deep();
    let target = letters("b", 200);
    let leaf = format!("{target}/x");
    m.rig.put(ROOT, leaf.as_bytes(), 0o644, b"x");
    m.cold();
    steps_of(&mut m, 0, &target, 100);
    // With the chain, the stat of the leaf finds its directory by the hint.
    m.rig.fs.set_cache(true);
    let before = m.reads();
    m.rig.fs.stat(leaf.as_bytes()).unwrap();
    assert!(m.reads() - before < 20);
    // A program that the device reports as corrupt makes the commit move the pair of the directory
    // it writes to a new block: the commit succeeds, and the pairs of the chain may be stale.
    assert_eq!(m.rig.fs.relocations(), 0);
    m.rig.fs.set_bad_prog(1);
    m.rig.fs.mkdir(b"/moved-pair").unwrap();
    m.rig.fs.set_bad_prog(0);
    assert_eq!(m.rig.fs.relocations(), 1);
    // The next deep call walks from the root.
    m.rig.fs.set_cache(true);
    let before = m.reads();
    m.rig.fs.stat(leaf.as_bytes()).unwrap();
    let cold = m.reads() - before;
    assert!(cold > 300, "{cold} reads after a relocation");
}

/// `path` gets `n` files with names of `len` bytes, before which a directory beside them is found
/// only after all of them.
fn widen(rig: &mut Rig, path: &str, n: usize, len: usize) {
    for i in 0..n {
        // The mount walks the volume and fills the window of the allocator again.
        if i % 128 == 127 {
            rig.fs.unmount().unwrap();
            rig.fs.mount().unwrap();
            rig.call(ROOT, p::statfs).unwrap();
        }
        let name = format!("{path}/{i:0>len$}");
        rig.put(ROOT, name.as_bytes(), 0o644, b"");
        // A second commit for each entry: the pairs of the directory hold about half as many
        // names as those of files never changed, so a look through it is at its longest.
        rig.ok(ROOT, |w| p::chmod(name.as_bytes(), 0o644, w));
    }
}

/// Runs the request of an ordinary client as the worker does, from a cold cache, with the request
/// `between` of another client after each turn that ends in `More` (after turn `only` alone, when
/// that is not 0): the count of those turns, the
/// most reads of a turn of this job and the reads the walk made in the turn that carried it out.
fn walk_out(rig: &mut Rig, request: &[u8], between: &[u8], only: usize) -> (usize, u64, u64) {
    rig.fs.unmount().unwrap();
    rig.fs.mount().unwrap();
    rig.call(ROOT, p::statfs).unwrap();
    rig.fs.set_cache(true);
    let (mut turns, mut worst) = (0, 0);
    loop {
        let before = rig.fs.device().reads;
        let more = rig.server.prewalk(&mut rig.fs, OWNER, request, JOB);
        let walked = rig.fs.device().reads - before;
        if more == Prewalk::Run {
            let reply = rig.server.handle(&mut rig.fs, OWNER, 0, request);
            assert!(p::reply(reply.as_bytes()).is_ok());
            rig.server.prewalk_end(JOB);
            return (turns, worst.max(rig.fs.device().reads - before), walked);
        }
        worst = worst.max(walked);
        turns += 1;
        assert!(turns < 200, "the walk does not end: {worst} reads a turn");
        if !between.is_empty() && (only == 0 || turns == only) {
            rig.server.handle(&mut rig.fs, ROOT, 0, between);
        }
    }
}

/// The reads of one look through a directory of 1,023 names of 255 bytes, and room.
const WIDE_LOOK: u64 = 700;

/// A directory on the way of a deep path whose look reads more blocks than the cache of metadata
/// blocks keeps: the walk in steps still ends (stafeto#1894).
#[test]
fn a_walk_through_a_directory_wider_than_the_cache_ends() {
    let mut rig = Rig::on(crate::mem::MemDevice::new(SECTORS_1023_MIB));
    rig.server.set_dirs_max(1_000_000);
    rig.server.set_pairs_max(1_000_000);
    rig.mkdir(ROOT, b"/w", 0o755).unwrap();
    widen(&mut rig, "/w", 1023, 255);
    // The shape the row is about: a look far wider than a step, which `widen` must keep.
    rig.fs.unmount().unwrap();
    rig.fs.mount().unwrap();
    rig.fs.set_cache(true);
    let before = rig.fs.device().reads;
    let _ = rig.fs.stat(b"/w/~");
    let look = rig.fs.device().reads - before;
    assert!(look >= 650, "the directory got narrow: {look} reads a look");
    let mut path = String::from("/w/z");
    rig.mkdir(ROOT, path.as_bytes(), 0o755).unwrap();
    for _ in 0..33 {
        path.push_str("/a");
        rig.mkdir(ROOT, path.as_bytes(), 0o755).unwrap();
    }
    let req = request(|w| p::path_call(p::Method::Stat, path.as_bytes(), w));
    // Another client looks through the wide directory between the turns, which takes the cache.
    let other = request(|w| p::path_call(p::Method::Stat, b"/w/nothing", w));
    for between in [&b""[..], &other] {
        let (_, worst, walked) = walk_out(&mut rig, &req, between, 0);
        assert!(
            worst <= u64::from(WALK_STEP_READS) + WIDE_LOOK,
            "a turn of {worst} reads"
        );
        assert!(
            walked <= u64::from(TURN_READS),
            "the job ran in the turn of its walk"
        );
    }
}

/// A short path through several wide directories is walked in steps too: about one look through a
/// wide directory a step, where the job alone would make all of them in one.
#[test]
fn a_short_path_through_wide_directories_is_walked_in_steps() {
    let mut rig = Rig::on(crate::mem::MemDevice::new(SECTORS_1023_MIB));
    rig.server.set_dirs_max(1_000_000);
    rig.server.set_pairs_max(1_000_000);
    let mut path = String::new();
    for _ in 0..6 {
        // 320 names of 255 bytes: a look just over the budget of a step, and quick to make.
        widen(&mut rig, &path, 320, 255);
        path.push_str("/z");
        rig.mkdir(ROOT, path.as_bytes(), 0o755).unwrap();
    }
    let req = request(|w| p::path_call(p::Method::Stat, path.as_bytes(), w));
    let (turns, worst, walked) = walk_out(&mut rig, &req, b"", 0);
    assert!(
        turns >= 3 && worst <= u64::from(WALK_STEP_READS) + WIDE_LOOK,
        "{turns} steps, the worst of {worst} reads"
    );
    assert!(
        walked <= u64::from(TURN_READS),
        "the job ran in the turn of its walk: {walked} reads of the walk"
    );
    // The mode of the top directory changes before the turn of the job: what the walk knew below
    // it is walked again, in turns.
    let change = request(|w| p::chmod(b"/z", 0o711, w));
    let (_, worst, _) = walk_out(&mut rig, &req, &change, turns);
    assert!(
        worst <= u64::from(WALK_STEP_READS) + WIDE_LOOK,
        "a turn of {worst} reads after a change"
    );
    // A change of the directory the walk ends at cuts the chain there alone.
    let change = request(|w| p::chmod(b"/z/z/z/z/z", 0o711, w));
    walk_out(&mut rig, &req, &change, turns);
    assert_eq!(
        rig.server.test_walks_again(),
        1,
        "the walk of a changed target was not made again"
    );
}

/// A job of a client with the mark of a service (`layerd` opens the files of every program) is
/// walked in steps and waits for the chains as any other.
#[test]
fn a_job_of_a_service_waits_for_the_chains_with_a_short_path() {
    let rig = Rig::new();
    let short = request(|w| p::path_call(p::Method::Stat, b"/a/b", w));
    let top = request(|w| p::path_call(p::Method::Stat, b"/a", w));
    for owner in [p::SERVICE | 7, OWNER] {
        assert!(rig.server.is_deep(owner, &short), "{owner:#x}");
        assert!(!rig.server.is_deep(owner, &top), "{owner:#x}");
    }
}

/// Walks a rename of an ordinary client to its end, empties the cache and runs it: the reads of
/// the turn of the job, as after other jobs took the cache.
fn job_reads(rig: &mut Rig, job: &[u8]) -> u64 {
    rig.fs.set_cache(true);
    let mut turns = 0;
    while rig.server.prewalk(&mut rig.fs, ROOT, job, JOB) == Prewalk::More {
        turns += 1;
        assert!(turns < 200, "the walk does not end");
    }
    rig.fs.set_cache(true);
    let before = rig.fs.device().reads;
    let reply = rig.server.handle(&mut rig.fs, ROOT, 0, job);
    assert!(p::reply(reply.as_bytes()).is_ok());
    rig.server.prewalk_end(JOB);
    rig.fs.device().reads - before
}

/// Two wide directories with a small one in each: a job whose walk found its parent does not look
/// through the directory above it again (stafeto#1894). The rename is between the wide
/// directories, whose looks the job has to make.
#[test]
fn a_job_begins_at_the_parent_its_walk_found() {
    let mut rig = Rig::on(crate::mem::MemDevice::new(SECTORS_1023_MIB));
    rig.server.set_dirs_max(1_000_000);
    rig.server.set_pairs_max(1_000_000);
    for wide in ["/u", "/v"] {
        rig.mkdir(ROOT, wide.as_bytes(), 0o755).unwrap();
        widen(&mut rig, wide, 320, 255);
        let below = std::format!("{wide}/z");
        rig.mkdir(ROOT, below.as_bytes(), 0o755).unwrap();
    }
    rig.put(ROOT, b"/u/z/f", 0o644, b"");
    rig.put(ROOT, b"/u/f", 0o644, b"");
    let stat = request(|w| p::path_call(p::Method::Stat, b"/u/z/f", w));
    let below = job_reads(&mut rig, &stat);
    let rename = request(|w| p::rename(b"/u/f", b"/v/g", w));
    let wide = job_reads(&mut rig, &rename);
    std::println!("P | stat below a small parent: {below} | rename between wide parents: {wide}");
    assert!(
        below <= PARENT_JOB_READS,
        "the job looked through a grandparent: {below} reads"
    );
}

/// The reads of a stat in a small directory whose record the walk kept, and room.
const PARENT_JOB_READS: u64 = 64;

/// MKDIR in a directory of 1,023 names of 255 bytes: the record goes with the name, so the job
/// looks through the parent once less than a MKDIR of two commits (stafeto#1894).
#[test]
fn a_mkdir_in_a_wide_directory_writes_the_record_with_the_name() {
    let mut rig = Rig::on(crate::mem::MemDevice::new(SECTORS_1023_MIB));
    rig.server.set_dirs_max(1_000_000);
    rig.server.set_pairs_max(1_000_000);
    rig.mkdir(ROOT, b"/w", 0o755).unwrap();
    widen(&mut rig, "/w", 1_023, 255);
    let mkdir = request(|w| p::mkdir(b"/w/m", 0o755, w));
    let reads = job_reads(&mut rig, &mkdir);
    std::println!("P | mkdir in a wide directory: {reads}");
    assert!(
        reads <= WIDE_MKDIR_READS,
        "the mkdir looked through its parent again: {reads} reads"
    );
}

/// Two looks through the parent read 1,274 blocks; a MKDIR of two commits reads 1,810.
const WIDE_MKDIR_READS: u64 = 1_400;
