// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The data volume (`lib/datafs`) over the card: the model of the controller and the card
//! (`sdhci::model`), the driver, and the service's queue and requests (`sd_blk`) between. The
//! power of the machine is cut at every point of a series of writes and flushes: at every command
//! the card takes and at every sector it programs. The card holds what it programmed until a
//! FLUSH, and at the cut it keeps none of that, all of it, all but its last writes, or a part in
//! any order. A new start mounts the volume, and the tree is the one before the call the cut fell in
//! or the one after it: nothing a call had answered is lost.
//!
//! The first life of a disk is swept too: a cut at every point of `volume::open` of a blank
//! partition, which writes the table, formats and marks the volume.
//!
//! A FLUSH goes to the queue right behind the writes, without waiting for their answers: the
//! order of the queue is what keeps it behind them.

use crate::{Kind, PLACES, Pending, Queue, Sent, send};
use datafs::fs::{File, Fs, Kind as Node, Open, Storage};
use datafs::volume::{self, Did, Refusal};
use datafs::{Device, DeviceError, SECTOR, Window};
use sd_window::{Extent, TYPE_STAFETO};
use sdhci::device::{CELL, CELLS};
use sdhci::model::{Model, Setup, Survive};
use sdhci::{Config, Event, Outcome, Sd};
use std::collections::BTreeMap;

/// The partition of this system on the card: 2 MiB.
const FIRST: u32 = 8192;
const SECTORS: u32 = 4096;
/// A partition that takes the table and the data partition of `volume::open`: 16 MiB.
const SECTORS_OPEN: u32 = 32_768;
const CELL_SECTORS: usize = CELL / SECTOR;
/// The files of the series.
const FILES: u32 = 8;
/// A file: more than one cell, so that several writes wait at a time.
const BYTES: usize = 40_000;

type Blocks = BTreeMap<u32, [u8; SECTOR]>;

/// The disk of the file system: the service's way to the card.
struct Disk<'m> {
    model: &'m Model,
    sd: Sd<&'m Model>,
    window: Extent,
    sectors: u32,
    queue: Queue,
    current: Option<usize>,
    /// The places of the protocol with a request that is not answered.
    busy: [bool; PLACES],
    failed: bool,
}

/// How the machine left the card, and what the service may do with its power.
#[derive(Clone, Copy)]
struct Machine {
    signal_18: bool,
    power_when_off: bool,
}

const QEMU: Machine = Machine {
    signal_18: false,
    power_when_off: true,
};
/// The settings of the board: the firmware leaves the lines at 1.8 V, and the power of the card
/// is not switched.
const BOARD: Machine = Machine {
    signal_18: true,
    power_when_off: false,
};

fn setup(machine: Machine, holds_writes: bool) -> Setup {
    Setup {
        signal_18: machine.signal_18,
        holds_writes,
        ..Setup::default()
    }
}

fn start(model: &Model, machine: Machine) -> Sd<&Model> {
    let config = Config {
        irq: true,
        power_when_off: machine.power_when_off,
    };
    let mut sd = Sd::new(model, config, model.table(), model.cells());
    for _ in 0..100_000 {
        match sd.poll() {
            Event::Up => return sd,
            Event::Idle => model.pass(sd.wake()),
            Event::Working => {}
            other => panic!("the start: {other:?} {:?}", model.log_lines()),
        }
    }
    panic!("the start does not end");
}

fn partition(model: &Model, sd: &mut Sd<&Model>, size: u32) -> Extent {
    let sectors = sd.info().expect("up").sectors;
    let window = sd_window::find(sd, sectors, &TYPE_STAFETO).expect("the partition");
    model.window(FIRST, FIRST + size - 1);
    window
}

impl<'m> Disk<'m> {
    fn new(model: &'m Model, machine: Machine, sectors: u32) -> Disk<'m> {
        let mut sd = start(model, machine);
        let window = partition(model, &mut sd, sectors);
        Disk {
            model,
            sd,
            window,
            sectors,
            queue: Queue::default(),
            current: None,
            busy: [false; PLACES],
            failed: false,
        }
    }

    fn answered(&mut self, place: usize, ok: bool) {
        self.busy[place] = false;
        self.failed |= !ok;
    }

    /// One step of the service: the next request when the driver is free, then the driver.
    fn step(&mut self) -> Result<(), DeviceError> {
        if self.model.is_cut() {
            return Err(DeviceError);
        }
        if self.current.is_none()
            && self.sd.is_free()
            && let Some(next) = self.queue.pop()
        {
            match send(&mut self.sd, &self.window, next) {
                Sent::Taken => self.current = Some(next.place),
                Sent::Answered(ok) => self.answered(next.place, ok),
            }
        }
        match self.sd.poll() {
            Event::Done(done) => {
                let place = self.current.take().expect("a request");
                self.answered(place, done.outcome == Outcome::Ok);
            }
            Event::Idle if self.current.is_some() || !self.sd.is_free() => {
                self.model.pass(self.sd.wake());
            }
            Event::Failed(_) => return Err(DeviceError),
            _ => {}
        }
        Ok(())
    }

    fn until(&mut self, done: impl Fn(&Disk<'m>) -> bool) -> Result<(), DeviceError> {
        for _ in 0..100_000 {
            if done(self) {
                // The cut may have come with the last answer.
                if self.failed || self.model.is_cut() {
                    return Err(DeviceError);
                }
                return Ok(());
            }
            self.step()?;
        }
        panic!("a request never ends");
    }

    fn push(&mut self, place: usize, kind: Kind, sector: u64, count: u32) {
        self.busy[place] = true;
        assert!(self.queue.push(Pending {
            place,
            kind,
            sector,
            count
        }));
    }

    /// A cell that no request has.
    fn cell(&mut self) -> Result<usize, DeviceError> {
        self.until(|d| d.busy[..CELLS].iter().any(|b| !b))?;
        Ok((0..CELLS).find(|&c| !self.busy[c]).expect("one is free"))
    }
}

impl Device for Disk<'_> {
    fn sectors(&self) -> u64 {
        u64::from(self.sectors)
    }

    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), DeviceError> {
        for (n, piece) in out.chunks_mut(CELL).enumerate() {
            let cell = self.cell()?;
            let at = sector + (n * CELL_SECTORS) as u64;
            self.push(cell, Kind::Read, at, (piece.len() / SECTOR) as u32);
            self.until(|d| !d.busy[cell])?;
            piece.copy_from_slice(&self.model.cell(cell as u8, piece.len()));
        }
        Ok(())
    }

    /// Writes are posted: each is answered later, at most one in each cell.
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DeviceError> {
        for (n, piece) in data.chunks(CELL).enumerate() {
            let cell = self.cell()?;
            self.model.fill(cell as u8, piece);
            let at = sector + (n * CELL_SECTORS) as u64;
            self.push(cell, Kind::Write, at, (piece.len() / SECTOR) as u32);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        let place = PLACES - 1;
        self.push(place, Kind::Flush, 0, 0);
        self.until(|d| d.busy.iter().all(|b| !b))
    }
}

/// Whether the power of the machine under a disk has gone.
trait Gone {
    fn gone(&self) -> bool;
}

impl Gone for Disk<'_> {
    fn gone(&self) -> bool {
        self.model.is_cut()
    }
}

impl Gone for Window<Disk<'_>> {
    fn gone(&self) -> bool {
        self.device.gone()
    }
}

/// The names of the root with their bytes.
type Tree = BTreeMap<String, Vec<u8>>;

#[derive(Clone, Copy)]
enum Call {
    Create(u32),
    Write(u32),
    Sync,
    Rename(u32),
}

fn name(file: u32) -> String {
    format!("/f{file}")
}

fn bytes(file: u32) -> Vec<u8> {
    (0..BYTES)
        .map(|i| (i as u32 * 7 + file * 31) as u8)
        .collect()
}

/// The series: files made, written and synced, and every second one renamed over `/last`.
fn series() -> Vec<Call> {
    (1..=FILES)
        .flat_map(|f| {
            let mut calls = vec![Call::Create(f), Call::Write(f), Call::Sync];
            if f % 2 == 0 {
                calls.push(Call::Rename(f));
            }
            calls
        })
        .collect()
}

/// The tree after `call`, on the disk.
fn after(tree: &Tree, call: Call, open: u32) -> Tree {
    let mut next = tree.clone();
    match call {
        Call::Create(f) => {
            next.insert(name(f), Vec::new());
        }
        Call::Write(_) => {}
        Call::Sync => {
            next.insert(name(open), bytes(open));
        }
        Call::Rename(f) => {
            let data = next.remove(&name(f)).expect("the file");
            next.insert("/last".into(), data);
        }
    }
    next
}

/// Runs the series until a call fails; the tree before that call and the one after it.
fn run<D: Device + Gone>(fs: &mut Fs<'_, D>) -> (Tree, Tree) {
    let mut tree = Tree::new();
    let (mut file, mut open): (Option<File>, u32) = (None, 0);
    for call in series() {
        if let Call::Create(f) = call {
            open = f;
        }
        let next = after(&tree, call, open);
        let done = match call {
            Call::Create(f) => fs
                .open(name(f).as_bytes(), Open::WRITE.with(Open::CREATE))
                .map(|h| file = Some(h)),
            Call::Write(f) => fs
                .write(file.expect("open"), &bytes(f))
                .map(|n| assert_eq!(n, BYTES)),
            Call::Sync => fs
                .sync(file.expect("open"))
                .and_then(|()| fs.close(file.take().expect("open"))),
            Call::Rename(f) => fs.rename(name(f).as_bytes(), b"/last"),
        };
        if done.is_err() || fs.device().gone() {
            return (tree, next);
        }
        tree = next;
    }
    (tree.clone(), tree)
}

/// The card with its table and a blank partition of `size` sectors, everything on it for good.
fn blank(size: u32) -> Blocks {
    let model = Model::new(setup(QEMU, false));
    {
        struct Raw<'a>(&'a Model, u64);
        impl gpt::Device for Raw<'_> {
            fn sectors(&self) -> u64 {
                self.1
            }
            fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), gpt::DeviceError> {
                for (i, block) in out.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
                    *block = self.0.block(sector as u32 + i as u32);
                }
                Ok(())
            }
            fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), gpt::DeviceError> {
                for (i, block) in data.as_chunks::<SECTOR>().0.iter().enumerate() {
                    self.0.put_block(sector as u32 + i as u32, *block);
                }
                Ok(())
            }
            fn flush(&mut self) -> Result<(), gpt::DeviceError> {
                Ok(())
            }
        }
        let parts = [gpt::New {
            kind: TYPE_STAFETO,
            first: u64::from(FIRST),
            last: u64::from(FIRST + size - 1),
            name: "stafeto",
        }];
        let sectors = u64::from(FIRST + size) + 64;
        gpt::create(&mut Raw(&model, sectors), &parts, 9).expect("a table");
    }
    model.survivors(Survive::All)
}

/// The card with its table and an empty volume, everything on it for good.
fn made() -> Blocks {
    let model = fresh(&blank(SECTORS), QEMU, false);
    let mut state = Storage::boxed();
    let mut fs = Fs::new(Disk::new(&model, QEMU, SECTORS), &mut state).expect("a volume");
    fs.format().expect("formatted");
    fs.device().flush().expect("flushed");
    fs.into_device();
    model.survivors(Survive::All)
}

fn fresh(card: &Blocks, machine: Machine, holds_writes: bool) -> Model {
    let model = Model::new(setup(machine, holds_writes));
    model.load(card);
    model
}

fn read_tree<D: Device>(fs: &mut Fs<'_, D>) -> Result<Tree, String> {
    let mut tree = Tree::new();
    let files = (1..=FILES).map(name).chain(["/last".to_string()]);
    for path in files {
        let Ok(info) = fs.stat(path.as_bytes()) else {
            continue;
        };
        assert_eq!(info.kind, Node::File, "{path}");
        let file = fs
            .open(path.as_bytes(), Open::READ)
            .map_err(|e| format!("open {path}: {e:?}"))?;
        let mut data = vec![0; BYTES + 1];
        let n = fs
            .read(file, &mut data)
            .map_err(|e| format!("read {path}: {e:?}"))?;
        data.truncate(n);
        fs.close(file).map_err(|e| format!("close {path}: {e:?}"))?;
        tree.insert(path, data);
    }
    Ok(tree)
}

/// The series with a cut at `point`; then a new start over what `survive` left.
fn cut(card: &Blocks, machine: Machine, point: u64, survive: Survive) -> Result<(), String> {
    let model = fresh(card, machine, true);
    let mut state = Storage::boxed();
    let disk = Disk::new(&model, machine, SECTORS);
    let mut fs = Fs::new(disk, &mut state).expect("a volume");
    fs.mount().expect("the volume made");
    model.cut_at(point);
    let (before, next) = run(&mut fs);
    assert!(model.is_cut(), "the cut at {point} never came");
    fs.into_device();
    let left = model.survivors(survive);
    let again = fresh(&left, machine, false);
    let mut state = Storage::boxed();
    let disk = Disk::new(&again, machine, SECTORS);
    let mut fs = Fs::new(disk, &mut state).expect("a volume");
    fs.mount()
        .map_err(|e| format!("the volume does not mount: {e:?}"))?;
    let found = read_tree(&mut fs)?;
    if found != before && found != next {
        let lengths = |t: &Tree| {
            t.iter()
                .map(|(p, d)| format!("{p} {}", d.len()))
                .collect::<Vec<_>>()
        };
        return Err(format!(
            "what was flushed is not there: {:?}, before {:?}, after {:?}",
            lengths(&found),
            lengths(&before),
            lengths(&next)
        ));
    }
    Ok(())
}

/// The points of the whole series.
fn points(card: &Blocks, machine: Machine) -> u64 {
    let model = fresh(card, machine, true);
    let mut state = Storage::boxed();
    let disk = Disk::new(&model, machine, SECTORS);
    let mut fs = Fs::new(disk, &mut state).expect("a volume");
    fs.mount().expect("the volume made");
    let before = model.points();
    let (done, _) = run(&mut fs);
    assert_eq!(done.len(), FILES as usize / 2 + 1, "the series: {done:?}");
    model.points() - before
}

/// Every point, with what `survive` says for it.
fn sweep(machine: Machine, survive: impl Fn(u64) -> Survive) {
    let card = made();
    let total = points(&card, machine);
    assert!(total > 100, "{total} points");
    for point in 0..total {
        if let Err(why) = cut(&card, machine, point, survive(point)) {
            panic!("cut at {point} of {total}, {:?}: {why}", survive(point));
        }
    }
}

#[test]
fn a_cut_at_any_point_with_every_held_write_lost_keeps_what_was_flushed() {
    sweep(QEMU, |_| Survive::None);
}

#[test]
fn a_cut_at_any_point_with_every_held_write_kept_keeps_what_was_flushed() {
    sweep(QEMU, |_| Survive::All);
}

#[test]
fn a_cut_at_any_point_with_the_last_writes_lost_keeps_what_was_flushed() {
    sweep(QEMU, |point| Survive::AllButLast(1 + point as usize % 7));
}

#[test]
fn a_cut_at_any_point_with_writes_lost_in_any_order_keeps_what_was_flushed() {
    sweep(QEMU, |point| Survive::Random(point * 2 + 1));
}

#[test]
fn a_cut_at_any_point_with_writes_lost_in_another_order_keeps_what_was_flushed() {
    sweep(QEMU, |point| Survive::Random(point * 977 + 12345));
}

#[test]
fn a_cut_at_any_point_on_the_settings_of_the_board_keeps_what_was_flushed() {
    sweep(BOARD, |point| Survive::Random(point * 31 + 7));
}

/// The five ways to lose held writes, one for each point in turn.
fn kind(point: u64) -> Survive {
    match point % 5 {
        0 => Survive::None,
        1 => Survive::All,
        2 => Survive::AllButLast(1 + (point / 5) as usize % 7),
        3 => Survive::Random(point * 2 + 1),
        _ => Survive::Random(point * 977 + 12345),
    }
}

/// Opens the volume of the card, as the data service does with its disk.
fn open<'s, 'm>(
    model: &'m Model,
    state: &'s mut Storage,
) -> Result<(Fs<'s, Window<Disk<'m>>>, Did), Refusal> {
    volume::open(Disk::new(model, QEMU, SECTORS_OPEN), state, 7).map(|(fs, did, _)| (fs, did))
}

/// A blank partition, a cut at any point of its first open: the next open makes a volume or
/// mounts one, never refuses the disk, and keeps a file written and synced then.
#[test]
fn a_cut_at_any_point_of_the_first_open_leaves_a_disk_that_opens() {
    let card = blank(SECTORS_OPEN);
    let total = {
        let model = fresh(&card, QEMU, true);
        let mut state = Storage::boxed();
        let disk = Disk::new(&model, QEMU, SECTORS_OPEN);
        let before = model.points();
        let (mut fs, did, _) = volume::open(disk, &mut state, 7).expect("opened");
        assert_eq!(did, Did::Partitioned);
        fs.device().flush().expect("flushed");
        model.points() - before
    };
    assert!(total > 1000, "{total} points");
    let data = bytes(1);
    for point in 0..total {
        let survive = kind(point);
        let fail = |why: String| -> ! { panic!("cut at {point} of {total}, {survive:?}: {why}") };
        let model = fresh(&card, QEMU, true);
        let mut state = Storage::boxed();
        let disk = Disk::new(&model, QEMU, SECTORS_OPEN);
        model.cut_at(point);
        if let Ok((mut fs, _, _)) = volume::open(disk, &mut state, 7) {
            let _ = fs.device().flush();
        }
        assert!(model.is_cut(), "the cut at {point} never came");
        let second = fresh(&model.survivors(survive), QEMU, false);
        let mut state = Storage::boxed();
        let (mut fs, _) = match open(&second, &mut state) {
            Ok(opened) => opened,
            Err(why) => fail(format!("the second open: {why:?}")),
        };
        let file = fs
            .open(b"/kept", Open::WRITE.with(Open::CREATE))
            .expect("made");
        assert_eq!(fs.write(file, &data).expect("written"), BYTES);
        fs.sync(file).expect("synced");
        fs.close(file).expect("closed");
        let third = fresh(&second.survivors(Survive::All), QEMU, false);
        let mut state = Storage::boxed();
        let (mut fs, _) = match open(&third, &mut state) {
            Ok(opened) => opened,
            Err(why) => fail(format!("the third open: {why:?}")),
        };
        let file = fs.open(b"/kept", Open::READ).expect("the file");
        let mut found = vec![0; BYTES];
        assert_eq!(fs.read(file, &mut found).expect("read"), BYTES);
        if found != data {
            fail("the file differs".into());
        }
    }
}

/// A card that lies: it answers a FLUSH and loses what it held anyway. The open of the next
/// start mounts the volume or says that it is damaged, and never makes a new one over it.
#[test]
fn a_card_that_loses_flushed_writes_never_gets_the_volume_made_again() {
    let made = {
        let model = fresh(&blank(SECTORS_OPEN), QEMU, false);
        let mut state = Storage::boxed();
        let (mut fs, _) = open(&model, &mut state).expect("opened");
        fs.device().flush().expect("flushed");
        model.survivors(Survive::All)
    };
    let total = {
        let model = fresh(&made, QEMU, true);
        let mut state = Storage::boxed();
        let (mut fs, _) = open(&model, &mut state).expect("opened");
        let before = model.points();
        run(&mut fs);
        model.points() - before
    };
    for point in (0..total).step_by(5) {
        let model = fresh(&made, QEMU, true);
        let mut state = Storage::boxed();
        let (mut fs, _) = open(&model, &mut state).expect("opened");
        model.cut_at(point);
        run(&mut fs);
        // Of everything written since the volume was made, a part.
        let held = model.survivors(Survive::All);
        let mut left = made.clone();
        let mut seed = point + 1;
        for (block, data) in held {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            if seed >> 33 & 1 == 1 {
                left.insert(block, data);
            }
        }
        let again = fresh(&left, QEMU, false);
        let mut state = Storage::boxed();
        match open(&again, &mut state) {
            Ok((mut fs, did)) => {
                assert!(
                    !matches!(did, Did::Partitioned | Did::Formatted),
                    "cut at {point}: the volume was made again: {did:?}"
                );
                let _ = read_tree(&mut fs);
            }
            Err(why) => assert_eq!(why, Refusal::Damaged, "cut at {point}"),
        }
    }
}
