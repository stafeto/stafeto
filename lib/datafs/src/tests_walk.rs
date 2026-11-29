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

fn put_file(fs: &mut Vol, path: &str, bytes: usize) {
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
    let blocks = rig.fs.blocks();
    let tick = |rig: &mut Rig, c: &mut Churn| {
        let Idle::Try { allow } = idle else {
            return;
        };
        let before = rig.fs.window_state();
        let full = u64::from(before.2) == blocks;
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
        // A stopped try leaves the window as it found it; a walk that ends makes it whole.
        let after = rig.fs.window_state();
        if (ended.is_err() && full && after.2 != before.2) || (ended.is_ok() && after.2 == 0) {
            c.window_lost += 1;
        }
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
