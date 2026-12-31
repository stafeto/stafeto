// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The volume on the host: the operations, the partition table, and the property the service exists
//! for: a cut of the power at every sector written leaves the last whole state.

use crate::fs::{Fs, Kind, Open, Storage, Whence};

/// OPEN with a mode, for the tests that did not name one (a native client's session makes it).
pub(crate) fn opening(
    path: &[u8],
    flags: u32,
    w: &mut proto_wire::Writer,
) -> Result<(), proto_wire::Status> {
    proto_data::open(path, flags, 0o644, w)
}
use crate::gpt::{self, Class};
use crate::mem::{MemDevice, Survive};
use crate::{Device, Error, SECTOR};
use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::vec::Vec;
use std::{format, vec};

const SECTORS: u64 = 4096;

fn storage() -> std::boxed::Box<Storage> {
    Storage::boxed()
}

fn fresh() -> (MemDevice, std::boxed::Box<Storage>) {
    (MemDevice::new(SECTORS), storage())
}

#[test]
fn files_and_directories() {
    let (device, mut state) = fresh();
    let mut fs = Fs::new(device, &mut state).unwrap();
    assert_eq!(fs.mount(), Err(Error::Corrupt));
    fs.format().unwrap();
    fs.mount().unwrap();
    fs.mkdir(b"/d").unwrap();
    assert_eq!(fs.mkdir(b"/d"), Err(Error::Exists));
    let f = fs
        .open(b"/d/a", Open::READ_WRITE.with(Open::CREATE))
        .unwrap();
    assert_eq!(fs.write(f, b"hello world").unwrap(), 11);
    fs.sync(f).unwrap();
    assert_eq!(fs.seek(f, 6, Whence::Set).unwrap(), 6);
    let mut buf = [0u8; 16];
    let n = fs.read(f, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"world");
    assert_eq!(fs.size(f).unwrap(), 11);
    fs.truncate(f, 5).unwrap();
    assert_eq!(fs.size(f).unwrap(), 5);
    fs.close(f).unwrap();
    fs.rename(b"/d/a", b"/d/b").unwrap();
    assert_eq!(fs.stat(b"/d/a"), Err(Error::NoEntry));
    let info = fs.stat(b"/d/b").unwrap();
    assert_eq!((info.kind, info.size), (Kind::File, 5));
    assert_eq!(fs.stat(b"/d").unwrap().kind, Kind::Directory);
    assert_eq!(fs.remove(b"/d"), Err(Error::NotEmpty));
    let dir = fs.opendir(b"/d").unwrap();
    let mut names = Vec::new();
    while let Some(e) = fs.readdir(dir).unwrap() {
        names.push(String::from_utf8(e.name().to_vec()).unwrap());
    }
    fs.closedir(dir).unwrap();
    assert_eq!(names, [".", "..", "b"]);
    fs.remove(b"/d/b").unwrap();
    fs.remove(b"/d").unwrap();
    assert_eq!(
        fs.open(b"/nothing", Open::READ),
        Err(Error::NoEntry),
        "no such file"
    );
    fs.unmount().unwrap();
}

#[test]
fn every_slot_is_used_and_given_back() {
    let (device, mut state) = fresh();
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    let mut open = Vec::new();
    for i in 0..crate::FILES {
        open.push(
            fs.open(format!("/f{i}").as_bytes(), Open::WRITE.with(Open::CREATE))
                .unwrap(),
        );
    }
    assert_eq!(
        fs.open(b"/more", Open::WRITE.with(Open::CREATE)),
        Err(Error::NoMemory)
    );
    fs.close(open.pop().unwrap()).unwrap();
    let again = fs.open(b"/more", Open::WRITE.with(Open::CREATE)).unwrap();
    fs.close(again).unwrap();
    for f in open {
        fs.close(f).unwrap();
    }
}

#[test]
fn a_file_larger_than_a_block_round_trips() {
    let (device, mut state) = fresh();
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    let f = fs
        .open(b"/big", Open::READ_WRITE.with(Open::CREATE))
        .unwrap();
    for chunk in data.chunks(10_000) {
        assert_eq!(fs.write(f, chunk).unwrap(), chunk.len());
    }
    fs.close(f).unwrap();
    fs.unmount().unwrap();
    let device = fs.into_device();
    let mut state = storage();
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.mount().unwrap();
    let f = fs.open(b"/big", Open::READ).unwrap();
    let mut back = vec![0u8; data.len() + 10];
    let mut have = 0;
    loop {
        let n = fs.read(f, &mut back[have..]).unwrap();
        if n == 0 {
            break;
        }
        have += n;
    }
    assert_eq!(&back[..have], &data[..]);
}

#[test]
fn the_volume_fills_and_says_no_space() {
    let (device, mut state) = fresh();
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    let f = fs.open(b"/fill", Open::WRITE.with(Open::CREATE)).unwrap();
    let chunk = [0xA5u8; 4096];
    let mut written = 0usize;
    let error = loop {
        match fs.write(f, &chunk) {
            Ok(n) => written += n,
            Err(e) => break e,
        }
        assert!(written < 4096 * 600, "the volume has 512 blocks");
    };
    assert_eq!(error, Error::NoSpace);
    fs.close(f).ok();
    // The file system still mounts and deleting makes room.
    fs.remove(b"/fill").unwrap();
    let g = fs.open(b"/small", Open::WRITE.with(Open::CREATE)).unwrap();
    fs.write(g, b"x").unwrap();
    fs.close(g).unwrap();
}

#[test]
fn the_window_keeps_inside() {
    let mut whole = MemDevice::new(100);
    let mut window = crate::Window {
        device: &mut whole,
        first: 10,
        sectors: 20,
    };
    let mut sector = [0u8; SECTOR];
    assert!(window.read(19, &mut sector).is_ok());
    assert!(window.read(20, &mut sector).is_err());
    assert!(window.write(20, &sector).is_err());
    assert!(window.write(u64::MAX, &sector).is_err());
}

// A table, its classes and a copy that heals.

#[test]
fn gpt_is_made_read_and_set() {
    let mut dev = MemDevice::new(131_072);
    assert_eq!(gpt::classify(&mut dev), Ok(Class::Blank));
    let layout = gpt::default_layout(dev.sectors()).unwrap();
    let table = gpt::create(&mut dev, &layout, 7).unwrap();
    assert_eq!(table.total, 2);
    let store = table.find(&gpt::TYPE_STORE).unwrap();
    let data = table.find(&gpt::TYPE_DATA).unwrap();
    assert_eq!(store.first, 2048);
    assert_eq!(store.sectors() % 2048, 0);
    assert_eq!(data.first, store.last + 1);
    assert!(data.last <= table.last_usable);
    let mut name = [0u8; 36];
    let len = data.name_ascii(&mut name);
    assert_eq!(&name[..len], b"data");
    assert_eq!(data.attributes & gpt::FORMATTED, 0);
    // The attribute is set in both copies.
    let after = gpt::set_attributes(&mut dev, data.index, gpt::FORMATTED).unwrap();
    assert_eq!(
        after.find(&gpt::TYPE_DATA).unwrap().attributes,
        gpt::FORMATTED
    );
    assert_eq!(after.find(&gpt::TYPE_STORE).unwrap().attributes, 0);
    // A damaged primary header reads from the backup.
    dev.write(1, &[0xFFu8; SECTOR]).unwrap();
    let healed = gpt::read(&mut dev).unwrap();
    assert!(healed.from_backup);
    assert_eq!(
        healed.find(&gpt::TYPE_DATA).unwrap().attributes,
        gpt::FORMATTED
    );
    // A volume with anything else on it is foreign.
    let mut other = MemDevice::new(131_072);
    other.write(5, &[1u8; SECTOR]).unwrap();
    assert!(matches!(
        gpt::classify(&mut other),
        Ok(Class::Foreign(found)) if found.sector == 5 && found.offset == 0
    ));
    assert!(gpt::default_layout(2048).is_none());
}

#[test]
fn foreign_says_where_the_first_byte_that_is_not_zero_is() {
    let mut dev = MemDevice::new(131_072);
    let mut sector = [0u8; SECTOR];
    sector[300] = 9;
    dev.write(7, &sector).unwrap();
    // A later sector with other bytes does not change the answer.
    dev.write(9, &[0xEEu8; SECTOR]).unwrap();
    let Ok(Class::Foreign(found)) = gpt::classify(&mut dev) else {
        panic!("not foreign");
    };
    assert_eq!((found.sector, found.offset), (7, 300));
    assert!(found.lba1_zero && found.last_zero);
    // Sector 1 and the last sector say only whether they hold anything.
    dev.write(1, &[1u8; SECTOR]).unwrap();
    dev.write(131_071, &[2u8; SECTOR]).unwrap();
    let Ok(Class::Foreign(found)) = gpt::classify(&mut dev) else {
        panic!("not foreign");
    };
    assert_eq!((found.sector, found.offset), (1, 0));
    assert!(!found.lba1_zero && !found.last_zero);
}

#[test]
fn blank_and_a_valid_table_have_no_foreign_report() {
    let mut dev = MemDevice::new(131_072);
    assert_eq!(gpt::classify(&mut dev), Ok(Class::Blank));
    let layout = gpt::default_layout(dev.sectors()).unwrap();
    gpt::create(&mut dev, &layout, 7).unwrap();
    assert!(matches!(gpt::classify(&mut dev), Ok(Class::Gpt(_))));
}

#[test]
fn a_table_whose_usable_sectors_cover_the_table_is_refused() {
    // Both copies say the usable sectors reach over the entries (the end ones, or the start ones),
    // with valid checksums.
    let patch = |dev: &mut MemDevice, lba: u64, at: usize, value: u64| {
        let mut sector = [0u8; SECTOR];
        dev.read(lba, &mut sector).unwrap();
        sector[at..at + 8].copy_from_slice(&value.to_le_bytes());
        sector[16..20].fill(0);
        let crc = gpt::crc32(0, &sector[..92]);
        sector[16..20].copy_from_slice(&crc.to_le_bytes());
        dev.write(lba, &sector).unwrap();
    };
    for (at, value) in [(48usize, 131_072 - 5), (40, 2)] {
        let mut dev = MemDevice::new(131_072);
        let layout = gpt::default_layout(dev.sectors()).unwrap();
        gpt::create(&mut dev, &layout, 7).unwrap();
        assert!(gpt::read(&mut dev).is_ok());
        patch(&mut dev, 1, at, value);
        patch(&mut dev, 131_071, at, value);
        assert_eq!(gpt::read(&mut dev), Err(gpt::Error::NoTable), "{at}");
    }
}

#[test]
fn gpt_has_the_standard_crc() {
    assert_eq!(gpt::crc32(0, b"123456789"), 0xCBF4_3926);
}

#[test]
fn a_cut_while_the_table_is_made_leaves_blank_or_a_table() {
    let layout = gpt::default_layout(131_072).unwrap();
    let mut total = 0;
    {
        let mut dev = MemDevice::new(131_072);
        gpt::create(&mut dev, &layout, 1).unwrap();
        total = dev.written.max(total);
    }
    for cut in 0..total {
        for survive in [Survive::None, Survive::All, Survive::Random(cut)] {
            let mut dev = MemDevice::new(131_072);
            dev.cut_after(Some(cut));
            let _ = gpt::create(&mut dev, &layout, 1);
            dev.power_cycle(survive);
            match gpt::classify(&mut dev).unwrap() {
                Class::Gpt(table) => {
                    assert_eq!(table.total, 2, "cut {cut}: a table is whole or not there");
                }
                Class::Blank => {}
                Class::Foreign(_) => panic!("cut {cut} {survive:?}: neither a table nor blank"),
            }
        }
    }
}

/// A table made on a disk of 131072 sectors, on a disk of `to` sectors: the medium grown with
/// zeros, as a volume that is enlarged.
fn grown(disk: &mut MemDevice, to: u64) -> MemDevice {
    disk.power_cycle(Survive::All);
    let mut medium = disk.medium().to_vec();
    medium.resize(to as usize * SECTOR, 0);
    MemDevice::from_medium(medium)
}

fn two_partitions(sectors: u64) -> MemDevice {
    let mut dev = MemDevice::new(sectors);
    let layout = gpt::default_layout(sectors).unwrap();
    gpt::create(&mut dev, &layout, 11).unwrap();
    dev.power_cycle(Survive::All);
    dev
}

#[test]
fn a_grown_disk_opens_and_the_backup_moves_to_the_end() {
    let mut old = two_partitions(131_072);
    let before = gpt::read(&mut old).unwrap();
    assert!(!before.grown);
    let mut dev = grown(&mut old, 262_144);
    let table = gpt::read(&mut dev).unwrap();
    assert!(table.grown && !table.from_backup);
    assert_eq!(table.last, 262_143);
    let moved = gpt::relocate_backup(&mut dev).unwrap();
    assert!(!moved.grown);
    // The partitions keep their size and place, and the usable sectors and the disk GUID too.
    assert_eq!(moved.parts, before.parts);
    assert_eq!(moved.total, before.total);
    assert_eq!(
        (moved.disk, moved.first_usable, moved.last_usable),
        (before.disk, before.first_usable, before.last_usable)
    );
    // The copy at the new end is a table of its own: the primary header gone, it still reads.
    dev.write(1, &[0u8; SECTOR]).unwrap();
    let from_end = gpt::read(&mut dev).unwrap();
    assert!(from_end.from_backup && !from_end.grown);
    assert_eq!(from_end.parts, before.parts);
    // The CRCs of the copy at the new end, checked here with no help of the reader.
    let mut header = [0u8; SECTOR];
    dev.read(262_143, &mut header).unwrap();
    assert_eq!(&header[..8], b"EFI PART");
    let stored = u32::from_le_bytes(header[16..20].try_into().unwrap());
    header[16..20].fill(0);
    assert_eq!(gpt::crc32(0, &header[..92]), stored);
    assert_eq!(
        u64::from_le_bytes(header[24..32].try_into().unwrap()),
        262_143
    );
    assert_eq!(u64::from_le_bytes(header[32..40].try_into().unwrap()), 1);
    let at = u64::from_le_bytes(header[72..80].try_into().unwrap());
    assert_eq!(at, 262_143 - 32);
    let mut crc = 0;
    for i in 0..32 {
        let mut sector = [0u8; SECTOR];
        dev.read(at + i, &mut sector).unwrap();
        crc = gpt::crc32(crc, &sector);
    }
    assert_eq!(crc, u32::from_le_bytes(header[88..92].try_into().unwrap()));
    // The old backup header is cleared.
    let mut old_header = [1u8; SECTOR];
    dev.read(131_071, &mut old_header).unwrap();
    assert!(old_header.iter().all(|&b| b == 0));
}

#[test]
fn a_grown_disk_with_a_damaged_primary_is_not_a_table_and_not_blank() {
    let mut old = two_partitions(131_072);
    let mut dev = grown(&mut old, 262_144);
    // The primary header with one byte changed.
    let mut header = [0u8; SECTOR];
    dev.read(1, &mut header).unwrap();
    header[50] ^= 1;
    dev.write(1, &header).unwrap();
    dev.power_cycle(Survive::All);
    assert_eq!(gpt::read(&mut dev), Err(gpt::Error::NoTable));
    assert!(matches!(gpt::classify(&mut dev), Ok(Class::Foreign(_))));
    let before = dev.medium().to_vec();
    assert_eq!(gpt::relocate_backup(&mut dev), Err(gpt::Error::NoTable));
    assert_eq!(dev.medium(), &before[..]);
}

/// Rewrites a header sector with `change` applied and its checksum made again.
fn rehash(dev: &mut MemDevice, lba: u64, change: impl FnOnce(&mut [u8; SECTOR])) {
    let mut header = [0u8; SECTOR];
    dev.read(lba, &mut header).unwrap();
    change(&mut header);
    header[16..20].fill(0);
    let crc = gpt::crc32(0, &header[..92]);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    dev.write(lba, &header).unwrap();
    dev.power_cycle(Survive::All);
}

#[test]
fn the_old_backup_is_cleared_only_when_it_is_a_header_of_this_table() {
    let mut old = two_partitions(131_072);
    let mut dev = grown(&mut old, 262_144);
    // The primary names a sector inside the grown disk that holds other data.
    let odd = 200_000u64;
    dev.write(odd, &[0xABu8; SECTOR]).unwrap();
    rehash(&mut dev, 1, |h| {
        h[32..40].copy_from_slice(&odd.to_le_bytes())
    });
    assert!(gpt::read(&mut dev).unwrap().grown);
    let table = gpt::relocate_backup(&mut dev).unwrap();
    assert!(!table.grown);
    let mut sector = [0u8; SECTOR];
    dev.read(odd, &mut sector).unwrap();
    assert!(sector.iter().all(|&b| b == 0xAB), "the sector was changed");
}

#[test]
fn a_shrunk_disk_has_no_table_and_is_left_alone() {
    let mut old = two_partitions(131_072);
    let mut medium = old.medium().to_vec();
    medium.truncate((131_072 - 100) * SECTOR);
    let mut dev = MemDevice::from_medium(medium);
    assert_eq!(gpt::read(&mut dev), Err(gpt::Error::NoTable));
    assert!(matches!(gpt::classify(&mut dev), Ok(Class::Foreign(_))));
    let before = dev.medium().to_vec();
    let mut state = storage();
    assert!(matches!(
        crate::volume::open(&mut dev, &mut state, 1).err(),
        Some(crate::volume::Refusal::Foreign(_))
    ));
    assert_eq!(dev.written, 0);
    assert_eq!(dev.medium(), &before[..]);
    let _ = &mut old;
}

#[test]
fn a_primary_whose_entries_overlap_the_usable_sectors_is_not_taken() {
    let mut dev = two_partitions(131_072);
    // The entries of the start copy named at sector 40, which is past the first usable sector.
    rehash(&mut dev, 1, |h| {
        h[72..80].copy_from_slice(&40u64.to_le_bytes())
    });
    assert!(
        gpt::read(&mut dev).unwrap().from_backup,
        "the primary was taken"
    );
    rehash(&mut dev, 1, |h| {
        h[72..80].copy_from_slice(&1u64.to_le_bytes())
    });
    assert!(gpt::read(&mut dev).unwrap().from_backup);
}

#[test]
fn a_backup_that_overlaps_the_new_end_is_not_taken_as_grown() {
    // 131071 + 20 sectors: the new entries would cover the old backup header.
    let mut old = two_partitions(131_072);
    let mut dev = grown(&mut old, 131_072 + 20);
    assert_eq!(gpt::read(&mut dev), Err(gpt::Error::NoTable));
}

// The workload of the crash tests: a list of steps, each one call of the interface that is durable
// when it returns, so the state after a cut is the state of `done` steps or of `done + 1`.

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Node {
    Dir,
    File(Vec<u8>),
}

pub(crate) type Tree = BTreeMap<String, Node>;

#[derive(Clone, Debug)]
enum Step {
    Mkdir(&'static str),
    /// Create or replace the file with the contents, synced.
    Put(String, usize, u8),
    /// Append a record to the file, synced.
    Append(String, usize, u8),
    Rename(String, String),
    Remove(String),
}

pub(crate) fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(31)
                .wrapping_add(salt)
                .wrapping_add((i >> 8) as u8)
        })
        .collect()
}

fn steps() -> Vec<Step> {
    let mut s = vec![Step::Mkdir("/d"), Step::Mkdir("/d/e")];
    for i in 0..6u8 {
        s.push(Step::Put(
            format!("/d/tmp{i}"),
            100 + usize::from(i) * 2900,
            i,
        ));
        s.push(Step::Rename(format!("/d/tmp{i}"), format!("/d/f{i}")));
    }
    for i in 0..5u8 {
        s.push(Step::Append(
            "/log".to_string(),
            180 + usize::from(i) * 70,
            i,
        ));
    }
    s.push(Step::Remove("/d/f1".to_string()));
    s.push(Step::Put("/d/f2".to_string(), 9000, 99));
    s.push(Step::Rename("/d/f3".to_string(), "/d/e/f3".to_string()));
    s.push(Step::Put("/d/f4".to_string(), 10, 5));
    s.push(Step::Remove("/d/f0".to_string()));
    s
}

fn apply(model: &mut Tree, step: &Step) {
    match step {
        Step::Mkdir(path) => {
            model.insert((*path).to_string(), Node::Dir);
        }
        Step::Put(path, len, salt) => {
            model.insert(path.clone(), Node::File(pattern(*len, *salt)));
        }
        Step::Append(path, len, salt) => {
            let Node::File(bytes) = model
                .entry(path.clone())
                .or_insert_with(|| Node::File(Vec::new()))
            else {
                unreachable!()
            };
            bytes.extend(pattern(*len, *salt));
        }
        Step::Rename(from, to) => {
            let node = model.remove(from).unwrap();
            model.insert(to.clone(), node);
        }
        Step::Remove(path) => {
            model.remove(path);
        }
    }
}

fn run<D: Device>(fs: &mut Fs<'_, D>, step: &Step) -> Result<(), Error> {
    match step {
        Step::Mkdir(path) => fs.mkdir(path.as_bytes()),
        Step::Put(path, len, salt) => {
            let f = fs.open(
                path.as_bytes(),
                Open::WRITE.with(Open::CREATE).with(Open::TRUNCATE),
            )?;
            let data = pattern(*len, *salt);
            let mut at = 0;
            while at < data.len() {
                at += fs.write(f, &data[at..(at + 1000).min(data.len())])?;
            }
            fs.sync(f)?;
            fs.close(f)
        }
        Step::Append(path, len, salt) => {
            let f = fs.open(
                path.as_bytes(),
                Open::WRITE.with(Open::CREATE).with(Open::APPEND),
            )?;
            fs.write(f, &pattern(*len, *salt))?;
            fs.sync(f)?;
            fs.close(f)
        }
        Step::Rename(from, to) => fs.rename(from.as_bytes(), to.as_bytes()),
        Step::Remove(path) => fs.remove(path.as_bytes()),
    }
}

pub(crate) fn read_tree<D: Device>(fs: &mut Fs<'_, D>) -> Result<Tree, Error> {
    fn walk<D: Device>(fs: &mut Fs<'_, D>, dir: &str, out: &mut Tree) -> Result<(), Error> {
        let d = fs.opendir(if dir.is_empty() { b"/" } else { dir.as_bytes() })?;
        let mut entries = Vec::new();
        while let Some(e) = fs.readdir(d)? {
            let name = String::from_utf8(e.name().to_vec()).unwrap();
            if name != "." && name != ".." {
                entries.push((name, e.kind));
            }
        }
        fs.closedir(d)?;
        for (name, kind) in entries {
            let path = format!("{dir}/{name}");
            match kind {
                Kind::Directory => {
                    out.insert(path.clone(), Node::Dir);
                    walk(fs, &path, out)?;
                }
                Kind::File => {
                    let f = fs.open(path.as_bytes(), Open::READ)?;
                    let mut bytes = Vec::new();
                    let mut buf = [0u8; 1500];
                    loop {
                        let n = fs.read(f, &mut buf)?;
                        if n == 0 {
                            break;
                        }
                        bytes.extend_from_slice(&buf[..n]);
                    }
                    fs.close(f)?;
                    out.insert(path, Node::File(bytes));
                }
            }
        }
        Ok(())
    }
    let mut out = Tree::new();
    walk(fs, "", &mut out)?;
    Ok(out)
}

/// One run: the steps on a fresh volume with a cut after `cut` sectors (None: no cut), then the
/// power returns with `survive`, the volume mounts and its tree is read. Returns the steps that
/// returned before the cut and the tree found.
fn crashed(cut: Option<u64>, survive: Survive, steps: &[Step]) -> (usize, Tree, u64) {
    let mut state = storage();
    let device = MemDevice::new(SECTORS);
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    fs.device().flush().unwrap();
    let before = fs.device().written;
    fs.device().cut_after(cut);
    let mut done = 0;
    for step in steps {
        if run(&mut fs, step).is_err() {
            break;
        }
        done += 1;
    }
    let written = fs.device().written - before;
    let mut device = fs.into_device();
    device.power_cycle(survive);
    let mut state = storage();
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.mount().expect("the volume mounts after the cut");
    let tree = read_tree(&mut fs).expect("the tree reads after the cut");
    (done, tree, written)
}

/// The state a step that creates a file passes through: littlefs makes the (empty) file when it is
/// opened and gives it its contents at the sync, so a cut between them leaves the file empty.
fn created_empty(before: &Tree, step: &Step) -> Option<Tree> {
    match step {
        Step::Put(path, ..) | Step::Append(path, ..) if !before.contains_key(path) => {
            let mut tree = before.clone();
            tree.insert(path.clone(), Node::File(Vec::new()));
            Some(tree)
        }
        _ => None,
    }
}

/// The tree as paths and lengths, for a message.
fn outline(tree: &Tree) -> Vec<String> {
    tree.iter()
        .map(|(path, node)| match node {
            Node::Dir => format!("{path}/"),
            Node::File(bytes) => format!("{path} {}", bytes.len()),
        })
        .collect()
}

fn models(steps: &[Step]) -> Vec<Tree> {
    let mut all = vec![Tree::new()];
    for step in steps {
        let mut next = all.last().unwrap().clone();
        apply(&mut next, step);
        all.push(next);
    }
    all
}

#[test]
fn the_steps_make_the_tree_the_model_says() {
    let steps = steps();
    let (done, tree, written) = crashed(None, Survive::All, &steps);
    assert_eq!(done, steps.len());
    assert_eq!(&tree, models(&steps).last().unwrap());
    assert!(written > 100, "the workload writes {written} sectors");
}

/// Every sector of the workload is a place the power can fail, and for each, every one of four
/// things the cache can do. The tree found is the state after the steps that returned, or after one
/// more: no step is half applied, and no file shows bytes of a write that was not synced.
#[test]
fn a_cut_at_every_sector_leaves_a_whole_state() {
    let steps = steps();
    let states = models(&steps);
    let (_, _, total) = crashed(None, Survive::All, &steps);
    let mut worst = 0;
    for cut in 0..total {
        for survive in [
            Survive::None,
            Survive::All,
            Survive::Random(cut * 2 + 1),
            Survive::Prefix(cut as usize % 5),
        ] {
            let (done, tree, _) = crashed(Some(cut), survive, &steps);
            let ok = tree == states[done]
                || tree == states[(done + 1).min(steps.len())]
                || done < steps.len()
                    && created_empty(&states[done], &steps[done]).is_some_and(|t| t == tree);
            assert!(
                ok,
                "cut {cut} {survive:?}: {done} steps returned (the next is {:?}), the tree is {:?}, the model after them {:?}",
                steps.get(done),
                outline(&tree),
                outline(&states[done])
            );
            worst = worst.max(done);
        }
    }
    assert_eq!(
        worst + 1,
        steps.len(),
        "the last cuts come after the last steps but one"
    );
}

/// What `medium_after` found: the medium, the sectors written, and (when asked for) the tree read
/// after the cut over the memory that served the run and over a fresh memory, and the counters.
struct Medium {
    bytes: Vec<u8>,
    written: u64,
    reused: Option<Tree>,
    fresh: Option<Tree>,
    stats: crate::fs::CacheStats,
}

/// The medium the steps leave with the cache of metadata blocks on or off (and the cache of data
/// blocks `data` when the first is on), a cut after `cut` sectors and the power back with `survive`;
/// the sectors the steps wrote and, with the cache on (the walk of the tree before every step warms
/// it), the tree read through the cache after each step that returned, against the model. With
/// `after`, the volume is mounted again over the same `Storage` (the caches full of the run) and over a
/// new one, and both trees are read.
fn medium_after(
    cache: bool,
    data: bool,
    after: bool,
    cut: Option<u64>,
    survive: Survive,
    steps: &[Step],
    models: &[Tree],
) -> Medium {
    let mut state = storage();
    let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
    fs.set_cache(cache);
    fs.set_data_cache(cache && data);
    fs.format().unwrap();
    fs.mount().unwrap();
    fs.device().flush().unwrap();
    let before = fs.device().written;
    fs.device().cut_after(cut);
    for (i, step) in steps.iter().enumerate() {
        // The warm cache holds the pairs the step is about to rewrite.
        if read_tree(&mut fs).is_err() {
            break;
        }
        if run(&mut fs, step).is_err() {
            break;
        }
        if cut.is_none() {
            assert_eq!(
                read_tree(&mut fs).unwrap(),
                models[i + 1],
                "cache {cache}: the tree after step {i} ({step:?})"
            );
        }
    }
    let written = fs.device().written - before;
    let stats = fs.cache_stats();
    let mut device = fs.into_device();
    device.power_cycle(survive);
    let bytes = device.medium().to_vec();
    let (mut reused, mut fresh) = (None, None);
    if after {
        let mut fs = Fs::new(device.clone(), &mut state).unwrap();
        assert_eq!(
            fs.cache_held(),
            (0, 0),
            "the setup leaves blocks of the run in the caches"
        );
        fs.mount().expect("the volume mounts after the cut");
        reused = Some(read_tree(&mut fs).expect("the tree reads after the cut"));
        drop(fs);
        let mut other = storage();
        let mut fs = Fs::new(device, &mut other).unwrap();
        fs.mount().expect("the volume mounts after the cut");
        fresh = Some(read_tree(&mut fs).expect("the tree reads after the cut"));
    }
    Medium {
        bytes,
        written,
        reused,
        fresh,
        stats,
    }
}

/// The cache is written through: a cut at every sector of the workload leaves the same medium
/// with it as without it, whatever part of the volatile cache of the device survives, and with
/// the cache the tree read after each step is the model's (a block rewritten and still held in
/// the cache would show the old tree).
#[test]
fn a_cut_at_every_sector_leaves_the_same_medium_with_the_cache_of_metadata_blocks_and_without() {
    let steps = steps();
    let states = models(&steps);
    let total = medium_after(true, true, false, None, Survive::All, &steps, &states).written;
    assert_eq!(
        medium_after(false, false, false, None, Survive::All, &steps, &states).written,
        total,
        "the same sectors are written"
    );
    for cut in (0..total).step_by(3) {
        for survive in [Survive::None, Survive::All, Survive::Random(cut * 2 + 1)] {
            let with = medium_after(true, true, false, Some(cut), survive, &steps, &states);
            let without = medium_after(false, false, false, Some(cut), survive, &steps, &states);
            assert_eq!(
                with.written, without.written,
                "cut {cut} {survive:?}: sectors written"
            );
            assert!(
                with.bytes == without.bytes,
                "cut {cut} {survive:?}: the media differ"
            );
        }
    }
}

/// The same for the cache of file data blocks alone: the walk of the tree before every step reads
/// every file, so the cache holds the blocks of the files the step is about to rewrite. A cut at every
/// sector leaves the same medium with it as without it, and after the cut a volume mounted over the
/// memory that held the cache reads what a new memory reads: none of the old bytes come back.
#[test]
fn a_cut_at_every_sector_leaves_the_same_medium_with_the_data_cache_and_without() {
    let steps = steps();
    let states = models(&steps);
    let on = medium_after(true, true, false, None, Survive::All, &steps, &states);
    assert!(on.stats.data_hits > 0, "the cache of data answers no read");
    let total = on.written;
    for cut in 0..total {
        for survive in [Survive::None, Survive::All, Survive::Random(cut * 2 + 1)] {
            let with = medium_after(true, true, true, Some(cut), survive, &steps, &states);
            let without = medium_after(true, false, false, Some(cut), survive, &steps, &states);
            assert_eq!(
                with.written, without.written,
                "cut {cut} {survive:?}: sectors written"
            );
            assert!(
                with.bytes == without.bytes,
                "cut {cut} {survive:?}: the media differ"
            );
            assert!(
                with.reused == with.fresh,
                "cut {cut} {survive:?}: the memory that served the run reads another tree"
            );
        }
    }
}

/// A walk of a path that the cache has seen costs no read of the device, and a rewritten pair is
/// read new.
#[test]
fn a_path_walked_again_is_read_from_the_cache_and_a_rewritten_pair_is_read_new() {
    let mut state = storage();
    let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    let mut path = String::new();
    for _ in 0..12 {
        path.push_str("/a");
        fs.mkdir(path.as_bytes()).unwrap();
    }
    fs.stat(path.as_bytes()).unwrap();
    let reads = fs.device().reads;
    let hits = fs.cache_stats().meta_hits;
    fs.stat(path.as_bytes()).unwrap();
    assert_eq!(fs.device().reads, reads, "the second walk reads the device");
    assert!(fs.cache_stats().meta_hits > hits);
    // A new name in the deepest directory rewrites its pair; a stat of the name sees it.
    let file = format!("{path}/new");
    let f = fs
        .open(file.as_bytes(), Open::WRITE.with(Open::CREATE))
        .unwrap();
    fs.close(f).unwrap();
    assert_eq!(fs.stat(file.as_bytes()).unwrap().size, 0);
    fs.remove(file.as_bytes()).unwrap();
    assert_eq!(fs.stat(file.as_bytes()), Err(Error::NoEntry));
}

/// What the cut leaves is a volume that goes on working: the file system takes the next writes.
#[test]
fn the_volume_after_a_cut_takes_writes() {
    let steps = steps();
    let (_, _, total) = crashed(None, Survive::All, &steps);
    for cut in (0..total).step_by(37) {
        let mut state = storage();
        let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
        fs.format().unwrap();
        fs.mount().unwrap();
        fs.device().flush().unwrap();
        fs.device().cut_after(Some(cut));
        for step in &steps {
            if run(&mut fs, step).is_err() {
                break;
            }
        }
        let mut device = fs.into_device();
        device.power_cycle(Survive::Random(cut));
        let mut state = storage();
        let mut fs = Fs::new(device, &mut state).unwrap();
        fs.mount().unwrap();
        run(&mut fs, &Step::Put("/after".to_string(), 5000, 3)).unwrap();
        let f = fs.open(b"/after", Open::READ).unwrap();
        let mut buf = vec![0u8; 6000];
        assert_eq!(fs.read(f, &mut buf).unwrap(), 5000);
        assert_eq!(&buf[..5000], &pattern(5000, 3)[..]);
    }
}

/// A write that is not synced shows nothing after a cut: the file has the contents of its last sync
/// (empty for a file the open made).
#[test]
fn an_unsynced_write_is_lost_whole() {
    let mut state = storage();
    let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    run(&mut fs, &Step::Put("/keep".to_string(), 3000, 1)).unwrap();
    let f = fs.open(b"/keep", Open::WRITE.with(Open::TRUNCATE)).unwrap();
    fs.write(f, &pattern(20_000, 9)).unwrap();
    let g = fs.open(b"/new", Open::WRITE.with(Open::CREATE)).unwrap();
    fs.write(g, &pattern(10, 9)).unwrap();
    // No sync, no close: the power goes.
    let mut device = fs.into_device();
    device.power_cycle(Survive::All);
    let mut state = storage();
    let mut fs = Fs::new(device, &mut state).unwrap();
    fs.mount().unwrap();
    let tree = read_tree(&mut fs).unwrap();
    assert_eq!(tree.get("/keep"), Some(&Node::File(pattern(3000, 1))));
    // The file made by the open is there and empty: nothing of the unsynced write.
    assert_eq!(tree.get("/new"), Some(&Node::File(Vec::new())));
}

mod served {
    use super::*;
    use crate::server::Server;
    use proto_data as p;
    use proto_wire::{Reader, Status, Writer};

    struct Rig {
        server: Server,
        state: std::boxed::Box<Storage>,
    }

    fn call(
        server: &mut Server,
        fs: &mut Fs<'_, MemDevice>,
        owner: u64,
        build: impl FnOnce(&mut Writer) -> Result<(), Status>,
    ) -> Result<Vec<u8>, Status> {
        let mut w = Writer::new();
        build(&mut w).unwrap();
        let reply = server.handle(fs, owner, 0, w.as_bytes());
        p::reply(reply.as_bytes()).map(|mut r| r.bytes(r.left()).unwrap().to_vec())
    }

    fn word(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    /// A file written through the protocol with no sync and no close, its session still there when
    /// the service stops: `close_all`, the unmount and the flush of the stop put it on the medium
    /// whole, and a machine that starts again from that medium reads all of it.
    #[test]
    fn the_stop_puts_an_open_unsynced_file_on_the_medium_whole() {
        const BYTES: usize = 20_000;
        let fill = |k: usize| (k as u32).wrapping_mul(31).wrapping_add(7) as u8;
        let run = |stop: bool| -> Vec<u8> {
            let mut state = storage();
            let mut server = Server::new();
            let mut fs = Fs::new(MemDevice::new(SECTORS), &mut state).unwrap();
            fs.format().unwrap();
            fs.mount().unwrap();
            let opened = call(&mut server, &mut fs, 1, |w| {
                crate::tests::opening(b"/f", p::WRITE | p::CREATE | p::TRUNCATE, w)
            })
            .unwrap();
            let handle = word(&opened, 0);
            let mut at = 0;
            while at < BYTES {
                let n = (BYTES - at).min(900);
                let chunk: Vec<u8> = (at..at + n).map(fill).collect();
                call(&mut server, &mut fs, 1, |w| p::write(handle, &chunk, w)).unwrap();
                at += n;
            }
            if stop {
                assert_eq!(server.close_all(&mut fs, || true), 0);
                assert_eq!(server.open_count(), 0);
                fs.unmount().unwrap();
                fs.device().flush().unwrap();
            }
            // The machine starts again: what was not flushed is lost.
            let mut device = fs.into_device();
            device.power_cycle(Survive::None);
            let mut state = storage();
            let mut fs = Fs::new(device, &mut state).unwrap();
            if fs.mount().is_err() {
                return Vec::new();
            }
            let Ok(f) = fs.open(b"/f", Open::READ) else {
                return Vec::new();
            };
            let mut out = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = fs.read(f, &mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            out
        };
        let whole: Vec<u8> = (0..BYTES).map(fill).collect();
        assert_eq!(run(true), whole);
        // Without the stop, the same file is short or missing: the test can fail.
        assert_ne!(run(false), whole);
    }

    #[test]
    fn a_session_works_through_the_protocol() {
        let mut rig = Rig {
            server: Server::new(),
            state: storage(),
        };
        let mut fs = Fs::new(MemDevice::new(SECTORS), &mut rig.state).unwrap();
        // Not mounted yet.
        assert_eq!(
            call(&mut rig.server, &mut fs, 1, p::statfs),
            Err(p::code(p::NOT_READY))
        );
        fs.format().unwrap();
        fs.mount().unwrap();
        let s = &mut rig.server;
        call(s, &mut fs, 1, |w| p::mkdir(b"/ssh", 0o755, w)).unwrap();
        let opened = call(s, &mut fs, 1, |w| {
            crate::tests::opening(b"//ssh/./key", p::WRITE | p::READ | p::CREATE, w)
        })
        .unwrap();
        let handle = word(&opened, 0);
        assert_eq!(word(&opened, 4), p::KIND_FILE);
        call(s, &mut fs, 1, |w| p::write(handle, b"secret", w)).unwrap();
        call(s, &mut fs, 1, |w| {
            p::handle_call(p::Method::Fsync, handle, w)
        })
        .unwrap();
        // Another session cannot use the handle; a directory with a file in use cannot be renamed.
        assert_eq!(
            call(s, &mut fs, 2, |w| p::read(handle, 10, w)),
            Err(p::code(p::BAD_HANDLE))
        );
        assert_eq!(
            call(s, &mut fs, 2, |w| p::rename(b"/ssh", b"/other", w)),
            Err(p::code(p::BUSY))
        );
        call(s, &mut fs, 1, |w| p::seek(handle, 0, p::SEEK_SET, w)).unwrap();
        let read = call(s, &mut fs, 1, |w| p::read(handle, 100, w)).unwrap();
        assert_eq!((word(&read, 0), &read[4..]), (6, &b"secret"[..]));
        let stat = call(s, &mut fs, 2, |w| {
            p::path_call(p::Method::Stat, b"/ssh/key", w)
        })
        .unwrap();
        let st = p::Stat::from_bytes(&stat).unwrap();
        assert_eq!((st.kind, st.size), (p::KIND_FILE, 6));
        // The session goes: its files close, and the file can be renamed.
        s.gone(&mut fs, 1);
        assert_eq!(s.open_count(), 0);
        assert_eq!(
            call(s, &mut fs, 1, |w| p::read(handle, 10, w)),
            Err(p::code(p::BAD_HANDLE))
        );
        call(s, &mut fs, 2, |w| p::rename(b"/ssh/key", b"/ssh/key2", w)).unwrap();
        // A directory, listed.
        let dir = word(
            &call(s, &mut fs, 2, |w| {
                crate::tests::opening(b"/ssh", p::DIRECTORY | p::READ, w)
            })
            .unwrap(),
            0,
        );
        let mut names = Vec::new();
        loop {
            let e = call(s, &mut fs, 2, |w| {
                p::handle_call(p::Method::Readdir, dir, w)
            })
            .unwrap();
            let mut batch = p::read_dir_reply(Reader::new(&e)).unwrap();
            while let Some(entry) = batch.next_entry().unwrap() {
                names.push(String::from_utf8(entry.name.to_vec()).unwrap());
            }
            if !batch.more {
                break;
            }
        }
        assert_eq!(names, [".", "..", "key2"]);
        assert_eq!(
            call(s, &mut fs, 2, |w| p::path_call(
                p::Method::Rmdir,
                b"/ssh",
                w
            )),
            Err(p::code(p::BUSY))
        );
        call(s, &mut fs, 2, |w| p::handle_call(p::Method::Close, dir, w)).unwrap();
        assert_eq!(
            call(s, &mut fs, 2, |w| p::path_call(
                p::Method::Rmdir,
                b"/ssh",
                w
            )),
            Err(p::code(p::NOT_EMPTY))
        );
        assert_eq!(
            call(s, &mut fs, 2, |w| p::path_call(
                p::Method::Stat,
                b"/ssh/../x",
                w
            )),
            Err(p::code(p::INVALID))
        );
        let space = call(s, &mut fs, 2, p::statfs).unwrap();
        assert_eq!(word(&space, 0), (SECTORS / 8) as u32);
        let _ = Reader::new(&[]);
    }
}

mod volumes {
    use super::*;
    use crate::volume::{self, Did, Refusal};

    #[test]
    fn a_blank_disk_is_partitioned_formatted_and_then_only_mounted() {
        let mut state = storage();
        let (mut fs, did, part) = volume::open(MemDevice::new(131_072), &mut state, 5).unwrap();
        assert_eq!(did, Did::Partitioned);
        let f = fs.open(b"/x", Open::WRITE.with(Open::CREATE)).unwrap();
        fs.write(f, b"kept").unwrap();
        fs.sync(f).unwrap();
        fs.close(f).unwrap();
        let mut disk = fs.into_device().device;
        disk.power_cycle(Survive::None);
        let mut state = storage();
        let (mut fs, did, again) = volume::open(disk, &mut state, 6).unwrap();
        assert_eq!(did, Did::Mounted);
        assert_eq!(part.first, again.first);
        assert_eq!(fs.stat(b"/x").unwrap().size, 4);
        // The store partition before it is untouched: zeros.
        let store = gpt::read(&mut fs.device().device)
            .unwrap()
            .find(&gpt::TYPE_STORE)
            .unwrap();
        let mut sector = [0xFFu8; SECTOR];
        fs.device().device.read(store.first, &mut sector).unwrap();
        assert!(sector.iter().all(|&b| b == 0));
    }

    #[test]
    fn what_is_not_ours_is_left_alone() {
        // A disk with a boot sector.
        let mut disk = MemDevice::new(131_072);
        disk.write(0, &[0x55u8; SECTOR]).unwrap();
        disk.flush().unwrap();
        let before = disk.medium().to_vec();
        let mut state = storage();
        assert!(matches!(
            volume::open(&mut disk, &mut state, 1).err(),
            Some(Refusal::Foreign(found)) if found.sector == 0 && found.offset == 0
        ));
        assert_eq!(disk.medium(), &before[..]);
        // A table with no data partition.
        let mut disk = MemDevice::new(131_072);
        let only_store = [gpt::New {
            kind: gpt::TYPE_STORE,
            first: 2048,
            last: 4095,
            name: "store",
        }];
        gpt::create(&mut disk, &only_store, 3).unwrap();
        let before = disk.medium().to_vec();
        let mut state = storage();
        assert_eq!(
            volume::open(&mut disk, &mut state, 1).err(),
            Some(Refusal::NoPartition)
        );
        assert_eq!(disk.medium(), &before[..]);
    }

    /// A move that stopped between its two commits is finished by the mount, and the disk refuses that as
    /// well: the volume is not damaged, and the next try mounts it.
    #[test]
    fn a_disk_that_refuses_the_repair_of_the_mount_is_tried_again() {
        let mut waited = 0;
        for at in 0..40 {
            let mut state = storage();
            let (mut fs, ..) = volume::open(MemDevice::new(131_072), &mut state, 5).unwrap();
            for dir in [&b"/a"[..], b"/b", b"/a/x"] {
                fs.mkdir(dir).unwrap();
            }
            fs.device().device.fail_write_after(Some(at));
            let _ = fs.rename(b"/a/x", b"/b/x");
            let refused = fs.commit_failed();
            let mut disk = fs.into_device().device;
            if !refused {
                break;
            }
            disk.fail_write_after(Some(0));
            let mut state = storage();
            if let Err(refusal) = volume::open(&mut disk, &mut state, 1) {
                assert_eq!(refusal, Refusal::Failing, "write {at}");
                waited += 1;
            }
            // The same try goes on when the disk is well at its third look.
            let mut state = storage();
            let mut tries = 0;
            let (mut fs, ..) = volume::open_again(&mut disk, &mut state, 1, |disk| {
                tries += 1;
                if tries == 2 {
                    disk.fail_write_after(None);
                }
                tries < 5
            })
            .unwrap();
            fs.device().device.fail_write_after(None);
            assert!(
                fs.stat(b"/a/x").is_ok() != fs.stat(b"/b/x").is_ok(),
                "write {at}"
            );
        }
        assert!(waited > 0, "no mount met a repair");
    }

    #[test]
    fn a_formatted_partition_that_does_not_mount_is_not_formatted_again() {
        let mut state = storage();
        let (fs, _, part) = volume::open(MemDevice::new(131_072), &mut state, 5).unwrap();
        let mut disk = fs.into_device().device;
        disk.write(part.first, &[0u8; SECTOR * 16]).unwrap();
        disk.flush().unwrap();
        let before = disk.medium().to_vec();
        let mut state = storage();
        assert_eq!(
            volume::open(&mut disk, &mut state, 1).err(),
            Some(Refusal::Damaged)
        );
        assert_eq!(disk.medium(), &before[..]);
    }

    /// Opens the volume on boot `seed`; on the first call after a cut writes a file, later calls
    /// read it back.
    fn boot(disk: &mut MemDevice, seed: u64, write: bool) -> Result<volume::Did, String> {
        let mut state = storage();
        let (mut fs, did, part) = volume::open(&mut *disk, &mut state, seed)
            .map_err(|e| format!("boot {seed}: {e:?}"))?;
        if part.kind != gpt::TYPE_DATA {
            return Err(format!("boot {seed}: another partition"));
        }
        if write {
            let f = fs.open(b"/boot", Open::WRITE.with(Open::CREATE)).unwrap();
            fs.write(f, b"second boot").unwrap();
            fs.sync(f).unwrap();
            fs.close(f).unwrap();
        } else {
            let f = fs
                .open(b"/boot", Open::READ)
                .map_err(|e| format!("boot {seed}: {e:?}"))?;
            let mut out = [0u8; 16];
            let n = fs.read(f, &mut out).unwrap();
            fs.close(f).unwrap();
            if &out[..n] != b"second boot" {
                return Err(format!("boot {seed}: the data differs"));
            }
        }
        fs.unmount().unwrap();
        Ok(did)
    }

    fn three_boots(disk: &mut MemDevice) -> Result<(), String> {
        boot(disk, 2, true)?;
        boot(disk, 3, false)?;
        boot(disk, 4, false)?;
        Ok(())
    }

    #[test]
    fn a_cut_in_the_first_use_leaves_a_disk_that_opens() {
        let (_, _, total) = {
            let mut state = storage();
            let mut disk = MemDevice::new(131_072);
            let (fs, ..) = volume::open(&mut disk, &mut state, 1).unwrap();
            let _ = fs;
            (0, 0, disk.written)
        };
        for cut in 0..total {
            for survive in [
                Survive::None,
                Survive::All,
                Survive::Random(cut),
                Survive::Prefix(1),
            ] {
                let mut disk = MemDevice::new(131_072);
                disk.cut_after(Some(cut));
                {
                    let mut state = storage();
                    let _ = volume::open(&mut disk, &mut state, 1);
                }
                disk.power_cycle(survive);
                let result = three_boots(&mut disk);
                assert!(result.is_ok(), "cut {cut} {survive:?}: {result:?}");
            }
        }
    }

    /// A cut at every sector of `set_attributes` itself, in every way the cache can survive.
    #[test]
    fn a_cut_in_set_attributes_leaves_a_disk_that_opens() {
        // A formatted volume whose attribute is cleared, so that either answer of the sweep opens.
        let mut disk = MemDevice::new(131_072);
        let part = {
            let mut state = storage();
            let (_, _, part) = volume::open(&mut disk, &mut state, 1).unwrap();
            part
        };
        gpt::set_attributes(&mut disk, part.index, 0).unwrap();
        let base = disk.written;
        let mut whole = disk.clone();
        gpt::set_attributes(&mut whole, part.index, gpt::FORMATTED).unwrap();
        let writes = whole.written - base;
        assert!(writes >= 35, "{writes}");
        for cut in 0..=writes {
            for survive in [
                Survive::None,
                Survive::All,
                Survive::Random(cut),
                Survive::Prefix(1),
            ] {
                let mut d = disk.clone();
                d.cut_after(Some(cut));
                let _ = gpt::set_attributes(&mut d, part.index, gpt::FORMATTED);
                d.power_cycle(survive);
                let result = three_boots(&mut d);
                assert!(result.is_ok(), "cut {cut} {survive:?}: {result:?}");
            }
        }
    }

    #[test]
    fn a_grown_volume_is_relocated_then_mounted() {
        let mut disk = MemDevice::new(131_072);
        boot(&mut disk, 2, true).unwrap();
        let mut disk = grown(&mut disk, 262_144);
        assert_eq!(boot(&mut disk, 3, false), Ok(Did::Relocated));
        assert_eq!(boot(&mut disk, 4, false), Ok(Did::Mounted));
    }

    /// A cut at every sector of `relocate_backup`, in every way the cache can survive: three boots
    /// open the volume and read the file.
    #[test]
    fn a_cut_in_relocate_backup_leaves_a_disk_that_opens() {
        let mut small = MemDevice::new(131_072);
        boot(&mut small, 2, true).unwrap();
        let disk = grown(&mut small, 262_144);
        let base = disk.written;
        let mut whole = disk.clone();
        gpt::relocate_backup(&mut whole).unwrap();
        let writes = whole.written - base;
        assert!(writes >= 35, "{writes}");
        for cut in 0..=writes {
            for survive in [
                Survive::None,
                Survive::All,
                Survive::Random(cut),
                Survive::Prefix(1),
            ] {
                let mut d = disk.clone();
                d.cut_after(Some(cut));
                let _ = gpt::relocate_backup(&mut d);
                d.power_cycle(survive);
                // Whichever copy is read, the other one is whole too: with the primary header gone
                // the table still reads (a grown table has the old backup past the end of its
                // data and no copy at the new end yet, so only a moved one is checked).
                let table = gpt::read(&mut d).unwrap();
                if !table.grown {
                    let mut lost = d.clone();
                    lost.write(1, &[0u8; SECTOR]).unwrap();
                    lost.power_cycle(Survive::All);
                    let again = gpt::read(&mut lost);
                    assert!(again.is_ok(), "cut {cut} {survive:?}: no backup at the end");
                }
                for seed in 3..6 {
                    let result = boot(&mut d, seed, false);
                    assert!(
                        result.is_ok(),
                        "cut {cut} {survive:?} boot {seed}: {result:?}"
                    );
                }
                // The move is finished by now, and the table reads from the end copy alone.
                let done = gpt::read(&mut d).unwrap();
                assert!(
                    !done.grown,
                    "cut {cut} {survive:?}: still grown after three boots"
                );
                d.write(1, &[0u8; SECTOR]).unwrap();
                d.power_cycle(Survive::All);
                assert!(
                    gpt::read(&mut d).is_ok(),
                    "cut {cut} {survive:?}: no copy at the end"
                );
            }
        }
    }

    /// A grown volume whose first boot is cut inside `open` itself.
    #[test]
    fn a_cut_in_the_open_of_a_grown_volume_leaves_a_disk_that_opens() {
        let mut small = MemDevice::new(131_072);
        boot(&mut small, 2, true).unwrap();
        let disk = grown(&mut small, 262_144);
        let mut whole = disk.clone();
        let base = whole.written;
        {
            let mut state = storage();
            let _ = volume::open(&mut whole, &mut state, 1).unwrap();
        }
        for cut in 0..=(whole.written - base) {
            let mut d = disk.clone();
            d.cut_after(Some(cut));
            {
                let mut state = storage();
                let _ = volume::open(&mut d, &mut state, 1);
            }
            d.power_cycle(Survive::Random(cut));
            for seed in 3..6 {
                let result = boot(&mut d, seed, false);
                assert!(result.is_ok(), "cut {cut} boot {seed}: {result:?}");
            }
        }
    }

    /// A grown table with no data partition of ours is not ours: nothing is written.
    #[test]
    fn a_grown_foreign_table_is_not_written() {
        let mut small = MemDevice::new(131_072);
        let only_store = [gpt::New {
            kind: gpt::TYPE_STORE,
            first: 2048,
            last: 4095,
            name: "store",
        }];
        gpt::create(&mut small, &only_store, 3).unwrap();
        let mut disk = grown(&mut small, 262_144);
        let before = disk.medium().to_vec();
        let mut state = storage();
        assert_eq!(
            volume::open(&mut disk, &mut state, 1).err(),
            Some(Refusal::NoPartition)
        );
        assert_eq!(disk.medium(), &before[..]);
    }

    /// The shape a fresh volume of EC2 reads as: the first 4 KiB and the last 4 KiB zero, bytes
    /// that look random in between. It is foreign, and nothing is written.
    #[test]
    fn a_volume_shaped_like_a_fresh_one_of_ec2_is_left_alone() {
        let sectors = 131_072u64;
        let mut medium = vec![0u8; sectors as usize * SECTOR];
        let mut state = 0x1234_5678_9ABC_DEF1u64;
        for b in &mut medium[4096..(sectors as usize * SECTOR - 4096)] {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 24) as u8;
        }
        let mut disk = MemDevice::from_medium(medium);
        let before = disk.medium().to_vec();
        let mut storage = storage();
        assert!(matches!(
            volume::open(&mut disk, &mut storage, 1).err(),
            Some(Refusal::Foreign(found)) if found.sector == 8 && found.lba1_zero
        ));
        assert_eq!(disk.written, 0);
        assert_eq!(disk.medium(), &before[..]);
    }
}
