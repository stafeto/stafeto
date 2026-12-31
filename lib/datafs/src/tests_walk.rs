// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The reads of the creates of a churn on volumes with a large part in use (stafeto#683): 200 small
//! files made and removed through the server, with the idle walk of the worker at work between the
//! jobs (a walk that a queued job stops at its first read), counted on the host.

use crate::fs::{Fs, Open, Storage};
use crate::mem::MemDevice;
use crate::server::Server;
use crate::{BLOCK_SECTORS, Device};
use proto_data as p;
use std::boxed::Box;
use std::cell::Cell;
use std::format;
use std::rc::Rc;
use std::string::String;
use std::vec;
use std::vec::Vec;

/// A device that gives a walk way to a queued job as the worker's disk does (`Disk::checkpoint`).
struct Gate {
    inner: MemDevice,
    queued: Rc<Cell<bool>>,
    may_yield: Rc<Cell<bool>>,
    /// The reads and cache hits a try makes before the queued job stops it.
    allow: Rc<Cell<u32>>,
}

impl Device for Gate {
    fn sectors(&self) -> u64 {
        self.inner.sectors()
    }
    fn checkpoint(&mut self) -> Result<(), crate::DeviceError> {
        if self.may_yield.get() && self.queued.get() {
            if self.allow.get() > 0 {
                self.allow.set(self.allow.get() - 1);
                return Ok(());
            }
            return Err(crate::DeviceError);
        }
        Ok(())
    }
    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), crate::DeviceError> {
        self.checkpoint()?;
        self.inner.read(sector, out)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), crate::DeviceError> {
        self.inner.write(sector, data)
    }
    fn flush(&mut self) -> Result<(), crate::DeviceError> {
        self.inner.flush()
    }
}

type Vol = Fs<'static, Gate>;

struct Rig {
    fs: Vol,
    server: Server,
    queued: Rc<Cell<bool>>,
    may_yield: Rc<Cell<bool>>,
    allow: Rc<Cell<u32>>,
}

fn gate(
    device: MemDevice,
    queued: &Rc<Cell<bool>>,
    may_yield: &Rc<Cell<bool>>,
) -> (Gate, Rc<Cell<u32>>) {
    let allow = Rc::new(Cell::new(0));
    (
        Gate {
            inner: device,
            queued: queued.clone(),
            may_yield: may_yield.clone(),
            allow: allow.clone(),
        },
        allow,
    )
}

fn leak() -> &'static mut Storage {
    Box::leak(Storage::boxed())
}

/// The volume as the service finds it after a start: mounted, window empty.
fn mount(device: MemDevice) -> Rig {
    let queued = Rc::new(Cell::new(false));
    let may_yield = Rc::new(Cell::new(false));
    let (gate, allow) = gate(device, &queued, &may_yield);
    let mut fs = Fs::new(gate, leak()).unwrap();
    fs.mount().unwrap();
    Rig {
        allow,
        fs,
        server: Server::with_epoch(1),
        queued,
        may_yield,
    }
}

fn put_file<D: Device>(fs: &mut Fs<'_, D>, path: &str, bytes: usize) {
    let f = fs
        .open(path.as_bytes(), Open::WRITE.with(Open::CREATE))
        .unwrap();
    let chunk = vec![0xA5u8; 64 << 10];
    let mut left = bytes;
    while left > 0 {
        let n = left.min(chunk.len());
        fs.write(f, &chunk[..n]).unwrap();
        left -= n;
    }
    fs.close(f).unwrap();
}

fn dirs_with_files(fs: &mut Vol, root: &str, dirs: usize, each: usize) {
    for d in 0..dirs {
        fs.mkdir(format!("{root}/d{d:02}").as_bytes()).unwrap();
        for k in 0..each {
            put_file(fs, &format!("{root}/d{d:02}/n{k:04}"), 0);
        }
    }
}

/// The volumes of the issue: `which` 0 is the one-layer scale volume (48,896 blocks, 8,192 names),
/// 1 the stack of three layers (the same names again in two frozen layers, a 1 MiB frozen file),
/// 2 the scale volume with one file of 64 MiB (98,048 blocks).
fn build(which: u32) -> MemDevice {
    let blocks: u64 = if which == 2 { 98_048 } else { 48_896 };
    let queued = Rc::new(Cell::new(false));
    let may_yield = Rc::new(Cell::new(false));
    let mut fs = Fs::new(
        gate(MemDevice::new(blocks * BLOCK_SECTORS), &queued, &may_yield).0,
        leak(),
    )
    .unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    match which {
        0 | 2 => {
            fs.mkdir(b"/live").unwrap();
            dirs_with_files(&mut fs, "/live", 64, 128);
        }
        _ => {
            fs.mkdir(b"/.layers").unwrap();
            for l in ["00", "01", "02"] {
                fs.mkdir(format!("/.layers/{l}").as_bytes()).unwrap();
            }
            // 8,192 names in the live layer, the same directories again in the frozen ones.
            for l in ["00", "01", "02"] {
                dirs_with_files(
                    &mut fs,
                    &format!("/.layers/{l}"),
                    64,
                    if l == "02" { 128 } else { 40 },
                );
            }
            put_file(&mut fs, "/.layers/00/frozenbig", 1 << 20);
        }
    }
    if which == 2 {
        put_file(&mut fs, "/big", 64 << 20);
    }
    fs.mkdir(b"/work").unwrap();
    fs.unmount().unwrap();
    let mut device = fs.into_device().inner;
    device.flush().unwrap();
    device
}

fn long_name(dir: &str, k: usize) -> Vec<u8> {
    format!("{dir}/{}{k:04}", "n".repeat(190)).into_bytes()
}

fn call(
    rig: &mut Rig,
    build: &dyn Fn(&mut proto_wire::Writer),
) -> Result<Vec<u8>, proto_wire::Status> {
    let mut w = proto_wire::Writer::new();
    build(&mut w);
    let reply = rig.server.handle(&mut rig.fs, 1, 0, w.as_bytes());
    p::reply(reply.as_bytes()).map(|mut r| r.bytes(r.left()).unwrap().to_vec())
}

fn create(rig: &mut Rig, name: &[u8]) {
    let h = call(rig, &|w| {
        p::open(name, p::READ | p::WRITE | p::CREATE, 0o644, w).unwrap()
    })
    .unwrap();
    let h = u32::from_le_bytes(h[..4].try_into().unwrap());
    call(rig, &|w| p::handle_call(p::Method::Close, h, w).unwrap()).unwrap();
}

fn unlink(rig: &mut Rig, name: &[u8]) {
    call(rig, &|w| p::path_call(p::Method::Unlink, name, w).unwrap()).unwrap();
}

fn reads(rig: &mut Rig) -> u64 {
    rig.fs.device().inner.reads
}

/// The numbers of one run of the churn.
#[derive(Debug, Default)]
struct Churn {
    /// The reads of the creates in all, and of the removes.
    create_reads: u64,
    remove_reads: u64,
    /// The creates that read more than 200 times: each had a walk inside it.
    walking_creates: u32,
    /// The most reads of one create.
    worst_create: u64,
    /// The tries of the idle walk the churn made and how many a job stopped.
    tries: u32,
    stopped: u32,
    /// The tries after which the window was not what it was before.
    window_lost: u32,
}

/// How the idle of the worker is played between the jobs.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Idle {
    /// No gap between the jobs: no try of a walk starts.
    Busy,
    /// A try of the walk before every job (a refresh is wanted all the time, as after the removal
    /// of a large file), stopped by the job that is queued after `allow` reads and cache hits.
    Try { allow: u32 },
}

fn churn(rig: &mut Rig, dir: &str, idle: Idle, n: usize) -> Churn {
    let mut c = Churn::default();
    let tick = |rig: &mut Rig, c: &mut Churn| {
        let Idle::Try { allow } = idle else {
            return;
        };
        let before = (rig.fs.window_state(), rig.fs.window_free());
        c.tries += 1;
        rig.queued.set(true);
        rig.may_yield.set(true);
        rig.allow.set(allow);
        let ended = rig.fs.walk();
        rig.queued.set(false);
        rig.may_yield.set(false);
        if ended.is_err() {
            c.stopped += 1;
        }
        // A stopped try leaves the window as it found it, whole: the state and the free bits alike.
        let after = (rig.fs.window_state(), rig.fs.window_free());
        if ended.is_err() && after != before {
            c.window_lost += 1;
        }
        // A walk that ends makes a window of the volume's size; this churn has no such try (the
        // job is always queued), and one would change the state.
        assert!(ended.is_err(), "a try ended");
    };
    for k in 0..n {
        tick(rig, &mut c);
        let before = reads(rig);
        create(rig, &long_name(dir, k));
        let r = reads(rig) - before;
        c.create_reads += r;
        c.worst_create = c.worst_create.max(r);
        if r > 200 {
            c.walking_creates += 1;
        }
    }
    for k in 0..n {
        tick(rig, &mut c);
        let before = reads(rig);
        unlink(rig, &long_name(dir, k));
        c.remove_reads += reads(rig) - before;
    }
    c
}

const CHURN: usize = 200;

/// One run: the volume `which` of `build`, mounted fresh, the first walk made or not (`warm`), then
/// the churn. The directory is in the live layer.
fn run(device: &MemDevice, which: u32, warm: bool, idle: Idle) -> (Churn, u64) {
    let mut rig = mount(device.clone());
    // The check of the map of predecessors adds reads, and this test counts them.
    rig.fs.set_pred_check(false);
    let dir = if which == 1 {
        "/.layers/02/d00"
    } else {
        "/work"
    };
    let mut first = 0;
    if warm {
        let before = reads(&mut rig);
        rig.fs.walk().unwrap();
        first = reads(&mut rig) - before;
    }
    (churn(&mut rig, dir, idle, CHURN), first)
}

fn line(which: u32, warm: bool, idle: Idle, c: &Churn, first: u64) -> String {
    format!(
        "volume {which} warm {warm} {idle:?} (first walk {first} reads): {:.2} reads per create, {:.2} per remove, worst create {}, creates with a walk {}, tries {} (stopped {}), windows lost {}",
        c.create_reads as f64 / CHURN as f64,
        c.remove_reads as f64 / CHURN as f64,
        c.worst_create,
        c.walking_creates,
        c.tries,
        c.stopped,
        c.window_lost,
    )
}

/// The churn on the three volumes of the issue, with a try of the worker's idle walk before every job
/// (a refresh wanted all the time, as after the removal of a large file) that a queued job stops at
/// its first read or after 50. Reads of the device per create (200 creates of names of 200 bytes in
/// the live layer, after the first walk): 0.91 on the one-layer scale volume, 0.98 on the three
/// layers, 0.91 with the 64 MiB file, the same as with no try at all. Before the fix a stopped try left
/// the window empty and the next create that took a block walked the volume inside its request:
/// 0.91, 40.1 and 1,601 reads per create, 8,212 for the worst create on the volume with the file.
/// The gate is twice the measurement (2.0), with no create that walks and no window lost.
#[test]
fn a_stopped_walk_leaves_the_creates_of_a_churn_with_no_walk_of_their_own() {
    for which in 0..3u32 {
        let device = build(which);
        for idle in [Idle::Busy, Idle::Try { allow: 0 }, Idle::Try { allow: 50 }] {
            let (c, first) = run(&device, which, true, idle);
            let text = line(which, true, idle, &c, first);
            std::println!("{text}");
            let per_create = c.create_reads as f64 / CHURN as f64;
            assert!(per_create <= 2.0, "{text}");
            assert_eq!(c.walking_creates, 0, "{text}");
            assert_eq!(c.window_lost, 0, "{text}");
            assert!(c.worst_create <= 200, "{text}");
            if idle != Idle::Busy {
                assert_eq!(c.stopped, c.tries, "{text}");
            }
        }
    }
}

/// The table of the churn on the three volumes, cold (the walk of the first create comes inside it)
/// and warm. Run by name in an optimised build:
/// `cargo test -p datafs --lib tests_walk -- --ignored --nocapture`.
#[test]
#[ignore]
fn scale_walk_churn() {
    for which in 0..3u32 {
        let device = build(which);
        for warm in [false, true] {
            for idle in [Idle::Busy, Idle::Try { allow: 0 }, Idle::Try { allow: 50 }] {
                let (c, first) = run(&device, which, warm, idle);
                std::println!("{}", line(which, warm, idle, &c, first));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// A window that is short, and a walk that wrote.
// ---------------------------------------------------------------------------------------------

/// A device that fails one write (the commit of a remove, say) and stops a walk at the first read
/// after the walk has written.
struct Flaky {
    inner: MemDevice,
    writes: u64,
    fail_at: Option<u64>,
    /// While a walk runs: the programs the inner device had when it began; a read after more of
    /// them stops the walk.
    stop_after_write: Option<u64>,
    /// Stops a walk at its first read.
    stop_now: bool,
}

impl Device for Flaky {
    fn sectors(&self) -> u64 {
        self.inner.sectors()
    }
    fn checkpoint(&mut self) -> Result<(), crate::DeviceError> {
        if self.stop_now {
            return Err(crate::DeviceError);
        }
        match self.stop_after_write {
            Some(at) if self.inner.programs > at => Err(crate::DeviceError),
            _ => Ok(()),
        }
    }
    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), crate::DeviceError> {
        self.checkpoint()?;
        self.inner.read(sector, out)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), crate::DeviceError> {
        self.writes += 1;
        if self.fail_at == Some(self.writes) {
            return Err(crate::DeviceError);
        }
        self.inner.write(sector, data)
    }
    fn flush(&mut self) -> Result<(), crate::DeviceError> {
        self.inner.flush()
    }
}

fn small_volume() -> MemDevice {
    let queued = Rc::new(Cell::new(false));
    let may_yield = Rc::new(Cell::new(false));
    let mut fs = Fs::new(
        gate(MemDevice::new(2048 * BLOCK_SECTORS), &queued, &may_yield).0,
        leak(),
    )
    .unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    for d in ["/a", "/b", "/empty"] {
        fs.mkdir(d.as_bytes()).unwrap();
    }
    for k in 0..20 {
        put_file(&mut fs, &format!("/a/f{k}"), 6000);
    }
    fs.unmount().unwrap();
    let mut device = fs.into_device().inner;
    device.flush().unwrap();
    device
}

/// The walk that stops after it has written: when a failed commit left a move or an orphan in memory,
/// the repair at the start of the walk commits and may take a block from the emptied window and make
/// it live. The window it saved does not know that block, so it must not come back: it is empty
/// after a stop that followed a write, and whole as it was after one that did not.
#[test]
fn a_walk_that_wrote_before_it_was_stopped_does_not_give_the_old_window_back() {
    type Op = fn(&mut Fs<'static, Flaky>) -> Result<(), crate::Error>;
    let ops: [(&str, Op); 3] = [
        ("rmdir", |fs| fs.remove(b"/empty")),
        ("rename", |fs| fs.rename(b"/a/f1", b"/b/g1")),
        ("mkdir", |fs| fs.mkdir(b"/b/new")),
    ];
    let device = small_volume();
    let (mut wrote, mut kept, mut stopped) = (0, 0, 0);
    for (name, op) in ops {
        for (fail, now) in (1..=12u64).flat_map(|f| [(f, false), (f, true)]) {
            let mut fs = Fs::new(
                Flaky {
                    inner: device.clone(),
                    writes: 0,
                    fail_at: None,
                    stop_after_write: None,
                    stop_now: false,
                },
                leak(),
            )
            .unwrap();
            fs.mount().unwrap();
            fs.walk().unwrap();
            fs.device().writes = 0;
            fs.device().fail_at = Some(fail);
            // A commit the device refused is the last one: the repair of the walk writes nothing then.
            let _ = op(&mut fs);
            let refused = fs.commit_failed();
            fs.device().fail_at = None;
            let before = (fs.window_state(), fs.window_free());
            let programs = fs.device().inner.programs;
            fs.device().stop_after_write = Some(programs);
            fs.device().stop_now = now;
            let ended = fs.walk();
            fs.device().stop_after_write = None;
            fs.device().stop_now = false;
            let wrote_in_walk = fs.device().inner.programs > programs;
            let after = (fs.window_state(), fs.window_free());
            if ended.is_ok() {
                continue;
            }
            if wrote_in_walk {
                wrote += 1;
                assert_eq!(
                    after.0.2, 0,
                    "{name} {fail}: the window came back after a write"
                );
            } else {
                kept += 1;
                assert_eq!(
                    after, before,
                    "{name} {fail}: the window changed with no write"
                );
            }
            if refused {
                assert!(
                    !wrote_in_walk,
                    "{name} {fail}: a write after a refused commit"
                );
                stopped += 1;
                continue;
            }
            // No block is handed out twice: the volume takes new files and reads them all back
            // after a remount.
            for k in 0..8 {
                put_file(&mut fs, &format!("/b/p{k}"), 9000);
            }
            fs.unmount().unwrap();
            let mut fs = Fs::new(
                Flaky {
                    inner: fs.into_device().inner,
                    writes: 0,
                    fail_at: None,
                    stop_after_write: None,
                    stop_now: false,
                },
                leak(),
            )
            .unwrap();
            fs.mount().unwrap();
            for k in 0..20 {
                if fs.stat(format!("/a/f{k}").as_bytes()).is_ok() {
                    let f = fs.open(format!("/a/f{k}").as_bytes(), Open::READ).unwrap();
                    let mut buf = vec![0u8; 6000];
                    assert_eq!(fs.read(f, &mut buf).unwrap(), 6000, "{name} {fail}");
                    assert!(
                        buf.iter().all(|&b| b == 0xA5),
                        "{name} {fail}: f{k} damaged"
                    );
                    fs.close(f).unwrap();
                }
            }
            for k in 0..8 {
                let f = fs.open(format!("/b/p{k}").as_bytes(), Open::READ).unwrap();
                let mut buf = vec![0u8; 9000];
                assert_eq!(fs.read(f, &mut buf).unwrap(), 9000, "{name} {fail}");
                assert!(
                    buf.iter().all(|&b| b == 0xA5),
                    "{name} {fail}: p{k} damaged"
                );
                fs.close(f).unwrap();
            }
        }
    }
    std::println!(
        "walks stopped after a write {wrote}, with no write {kept}, after a refused commit {stopped}"
    );
    assert!(kept > 0, "no case left the window to be given back");
    assert!(stopped > 0, "no commit was refused");
}

/// A window the allocator filled in the middle of a request is shorter than the volume
/// (`window_short`); a refresh is wanted for it. A try that a job stops puts it back as it was, so
/// the refresh stays wanted and the worker tries again after each 2 s of quiet.
#[test]
fn a_short_window_stays_short_and_the_refresh_stays_wanted_after_a_stopped_try() {
    let device = small_volume();
    let queued = Rc::new(Cell::new(false));
    let may_yield = Rc::new(Cell::new(false));
    let (g, allow) = gate(device, &queued, &may_yield);
    let mut fs = Fs::new(g, leak()).unwrap();
    // A window of 1,024 blocks on a volume of 2,048.
    fs.set_lookahead(Box::leak(vec![0u8; 128].into_boxed_slice()));
    fs.mount().unwrap();
    fs.walk().unwrap();
    assert!(fs.window_short());
    let wanted =
        |fs: &Vol| crate::idle::refresh_wanted(fs.blocks(), fs.freed_estimate(), fs.window_short());
    assert!(wanted(&fs));
    let before = (fs.window_state(), fs.window_free());
    for _ in 0..3 {
        queued.set(true);
        may_yield.set(true);
        allow.set(5);
        assert_eq!(fs.walk(), Err(crate::Error::Io));
        queued.set(false);
        may_yield.set(false);
        assert_eq!((fs.window_state(), fs.window_free()), before);
        assert!(fs.window_short() && wanted(&fs));
    }
    // The try that is let alone makes the window whole and ends the wish.
    fs.walk().unwrap();
    assert!(wanted(&fs) == fs.window_short());
}
