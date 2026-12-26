// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The data volume of the image of EC2, made offline: `cargo xtask data-image <path> [--size 2G]`.
//!
//! A fresh EBS volume does not read as zeros past its first 4 KiB, so on EC2 `datafs` never takes a
//! volume for blank and never formats one. The image carries the volume made: a sparse file with
//! the table of `datafs` (the partitions `store` and `data`) and an empty littlefs with the
//! attribute FORMATTED on the data partition, which `aws image` uploads as the second snapshot of
//! the AMI. The file is made by `datafs::volume::open` on a file-backed device, the code that runs
//! on the first boot of a blank disk, so no second formatter exists.
//!
//! The output is the same on every run: the GUIDs of the disk and of the partitions come from a
//! fixed seed (`SEED`), and neither the table nor littlefs holds a time.

use datafs::fs::Storage;
use datafs::volume::{self, Did};
use datafs::{Device, DeviceError, SECTOR};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

/// The size of the data volume of the image, in bytes (2 GiB: `DATA_VOLUME_GIB` of `aws.rs`).
pub const DEFAULT_SIZE: u64 = 2 << 30;

/// The seed of the GUIDs of the disk and of its partitions. Every image has the same ones.
const SEED: u64 = 0x5374_6166_6574_6f21;

/// A file as the sectors of a disk.
pub struct FileDevice {
    file: File,
    sectors: u64,
}

impl FileDevice {
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        Ok(Self {
            file,
            sectors: len / SECTOR as u64,
        })
    }
}

impl Device for FileDevice {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), DeviceError> {
        let end = sector + (out.len() / SECTOR) as u64;
        if end > self.sectors {
            return Err(DeviceError);
        }
        self.file
            .read_exact_at(out, sector * SECTOR as u64)
            .map_err(|_| DeviceError)
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DeviceError> {
        let end = sector + (data.len() / SECTOR) as u64;
        if end > self.sectors {
            return Err(DeviceError);
        }
        self.file
            .write_all_at(data, sector * SECTOR as u64)
            .map_err(|_| DeviceError)
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        self.file.sync_data().map_err(|_| DeviceError)
    }
}

/// The size in bytes of `4096`, `64M` or `2G` (M and G are MiB and GiB).
pub fn parse_size(text: &str) -> Result<u64, String> {
    let (digits, unit) = match text.char_indices().last() {
        Some((at, 'M')) => (&text[..at], 1u64 << 20),
        Some((at, 'G')) => (&text[..at], 1u64 << 30),
        _ => (text, 1),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|n| *n >= 16 << 20 && n % SECTOR as u64 == 0)
        .ok_or_else(|| format!("--size {text:?}: a size of at least 16M, such as 64M or 2G"))
}

/// Makes the file at `path` (replacing it): `size` bytes, sparse, with the table and the
/// file system. Returns what `datafs` did, which is `Did::Partitioned`.
pub fn make(path: &Path, size: u64) -> Result<Did, String> {
    let file = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.set_len(size)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    drop(file);
    let mut state = Storage::boxed();
    let device = FileDevice::open(path)?;
    let (mut fs, did, _) = volume::open(device, &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    fs.unmount()
        .map_err(|e| format!("{}: unmount: {e:?}", path.display()))?;
    fs.into_device()
        .device
        .flush()
        .map_err(|_| format!("{}: flush failed", path.display()))?;
    Ok(did)
}

/// The time every entry of the volume of the POSIX probe carries, in nanoseconds: 2023-11-14
/// 22:13:20 UTC. The C probe compares `st_mtime` with `1700000000`.
pub const POSIX_VOLUME_TIME_NS: i64 = 1_700_000_000_000_000_000;
/// The entries of the directory `/many` of the POSIX volume: several batches of a listing.
pub const POSIX_VOLUME_MANY: u32 = 300;

/// One entry of the POSIX volume: the path, the kind (None for a directory, the size and the salt of
/// the bytes for a file), the owner and the mode.
struct Entry {
    path: String,
    file: Option<(usize, u8)>,
    uid: u32,
    gid: u32,
    mode: u32,
}

/// The tree of the volume of the POSIX probe (tests/posix-data/data.c knows it by heart): the entries
/// in the order they are made. A file has `((i % 251) + salt) as u8` at byte `i`.
fn posix_volume_entries() -> Vec<Entry> {
    let e = |path: &str, file: Option<(usize, u8)>, (uid, gid): (u32, u32), mode: u32| Entry {
        path: path.to_owned(),
        file,
        uid,
        gid,
        mode,
    };
    let mut v = vec![
        e("/pub", Some((5000, 1)), (0, 0), 0o644),
        e("/secret", Some((100, 2)), (0, 0), 0o600),
        e("/mine", Some((64, 3)), (1000, 100), 0o640),
        e("/dir", None, (0, 0), 0o755),
        e("/dir/a", Some((10, 4)), (0, 0), 0o644),
        e("/dir/b", Some((11, 5)), (0, 0), 0o644),
        e("/dir/c", Some((12, 6)), (0, 0), 0o644),
        e("/hidden", None, (2000, 200), 0o700),
        e("/hidden/inside", Some((8, 9)), (2000, 200), 0o644),
        e("/many", None, (0, 0), 0o755),
    ];
    for n in 0..POSIX_VOLUME_MANY {
        v.push(e(&format!("/many/f{n:03}"), Some((0, 0)), (0, 0), 0o644));
    }
    v
}

/// The data volume of the POSIX probe, made offline: a volume with the mark 4 (every entry has its record, no file inline,
/// the root has the format mark and the counter of file numbers), so the service converts nothing
/// and the owners, the modes and the numbers are those the C probe knows. The record is written with
/// the format of `datafs::attr`, the one the service reads: the attribute 0x70 on every entry, the
/// mark 0x66 and the counter 0x69 on the root. A file number is the place of the entry in the order
/// of `posix_volume_entries` plus 2 (the root has 1); the counter starts above all of them.
pub fn make_posix_volume(path: &Path, size: u64) -> Result<(), String> {
    use datafs::attr::{ATTR_COUNTER_TYPE, ATTR_FORMAT_TYPE, ATTR_TYPE, Attr, VOLUME_FORMAT};
    make(path, size)?;
    let mut state = Storage::boxed();
    let (mut fs, _, _) = volume::open(FileDevice::open(path)?, &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    let record = |mode: u32, uid: u32, gid: u32, ino: u64| {
        Attr {
            uid,
            gid,
            mode,
            ino,
            atime: POSIX_VOLUME_TIME_NS,
            mtime: POSIX_VOLUME_TIME_NS,
            ctime: POSIX_VOLUME_TIME_NS,
        }
        .to_bytes()
    };
    let entries = posix_volume_entries();
    for (i, entry) in entries.iter().enumerate() {
        let ino = i as u64 + 2;
        let name = entry.path.as_bytes();
        match entry.file {
            None => fs
                .mkdir(name)
                .map_err(|e| format!("{}: mkdir {e:?}", entry.path))?,
            Some((bytes, salt)) => {
                let flags = datafs::Open::WRITE.with(datafs::Open::CREATE);
                let file = fs
                    .open(name, flags)
                    .map_err(|e| format!("{}: open {e:?}", entry.path))?;
                let data: Vec<u8> = (0..bytes)
                    .map(|k| ((k % 251) as u8).wrapping_add(salt))
                    .collect();
                if !data.is_empty() {
                    fs.write(file, &data)
                        .map_err(|e| format!("{}: write {e:?}", entry.path))?;
                }
                fs.close(file)
                    .map_err(|e| format!("{}: close {e:?}", entry.path))?;
            }
        }
        fs.setattr(
            name,
            ATTR_TYPE,
            &record(entry.mode, entry.uid, entry.gid, ino),
        )
        .map_err(|e| format!("{}: setattr {e:?}", entry.path))?;
    }
    fs.setattr(b"/", ATTR_TYPE, &record(0o755, 0, 0, 1))
        .map_err(|e| format!("/: setattr {e:?}"))?;
    fs.setattr(b"/", ATTR_FORMAT_TYPE, &VOLUME_FORMAT.to_le_bytes())
        .map_err(|e| format!("/: format mark {e:?}"))?;
    let counter = entries.len() as u64 + 100;
    fs.setattr(b"/", ATTR_COUNTER_TYPE, &counter.to_le_bytes())
        .map_err(|e| format!("/: counter {e:?}"))?;
    fs.unmount()
        .map_err(|e| format!("{}: unmount: {e:?}", path.display()))?;
    fs.into_device()
        .device
        .flush()
        .map_err(|_| format!("{}: flush failed", path.display()))
}

/// The bit of the number of a file the layer service creates (`proto_fs::names::UPPER_INO_TAG`).
const UPPER_INO_TAG: u64 = 1 << 62;

/// What the volume of `cargo xtask layer-names-probe` holds: the layer directory with the composition
/// and the live layer 00 of the probe (the lower set is the boot image of the probe: its files
/// `/lower/*`, `/lowdir/*` and `/etc/layer-*` are in `rootfs.rs`).
///
/// Under `/.layers/00`: `etc/.wh.layer-hidden` (a mark of deletion of a lower file), `etc/layer-note`
/// (a name the lower set does not have), `etc/layer-own` (0640, owner 1000:1000, the number
/// `UPPER_INO_TAG | 5`), `etc/layer-secret` (0600, owner 0), `lower/shadowed` (shadows the lower file of the same name) with
/// `lower/.wh.hidden`, `lowdir` (the marker `.wh..wh..opq` over a lower directory, and its own
/// `u1`) and `private` (0700, owner 0, with `f`).
pub const LAYER_VOLUME_ENTRIES: &[LayerEntry] = &[
    LayerEntry::dir("/.layers", 0o700, 0, 0),
    LayerEntry::dir("/.layers/00", 0o755, 0, 0),
    LayerEntry::dir("/.layers/work", 0o700, 0, 0),
    LayerEntry::file(
        "/.layers/COMPOSITION",
        0o600,
        0,
        0,
        b"STAFLAYR 1\nnext 01\nino 8\nlower -\nlayer 00 live unsealed - -\n",
    ),
    LayerEntry::dir("/.layers/00/etc", 0o755, 0, 0),
    LayerEntry::file("/.layers/00/etc/.wh.layer-hidden", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/etc/layer-note", 0o644, 0, 0, b"layer note\n"),
    LayerEntry::file(
        "/.layers/00/etc/layer-own",
        0o640,
        1000,
        1000,
        LAYER_OWN_BYTES,
    )
    .numbered(UPPER_INO_TAG | 5),
    LayerEntry::file("/.layers/00/etc/layer-secret", 0o600, 0, 0, b"secret\n"),
    LayerEntry::dir("/.layers/00/lower", 0o755, 0, 0),
    LayerEntry::file("/.layers/00/lower/.wh.hidden", 0o644, 0, 0, b""),
    LayerEntry::file(
        "/.layers/00/lower/shadowed",
        0o644,
        0,
        0,
        LAYER_SHADOW_BYTES,
    ),
    LayerEntry::dir("/.layers/00/lowdir", 0o755, 0, 0),
    LayerEntry::file("/.layers/00/lowdir/.wh..wh..opq", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/lowdir/u1", 0o644, 0, 0, b"u1\n"),
    LayerEntry::dir("/.layers/00/private", 0o700, 0, 0),
    LayerEntry::file("/.layers/00/private/f", 0o644, 0, 0, b"private\n"),
];

/// The volume of the probe of the POSIX layer on the layered root: the entries of the names probe,
/// and, under `/.layers/00`, `bin/.wh.layer-posix-gone` (a mark of deletion of a lower program) with
/// `bin/layer-upper-prog` (a program of the layer, which no one runs), `many` (the marks of
/// deletion of `f00` to `f15` of twenty lower files, and a file of its own), and `etc/layer-world`
/// (0644 for everyone, to read as another user).
pub const LAYER_POSIX_VOLUME_ENTRIES: &[LayerEntry] = &[
    LayerEntry::dir("/.layers", 0o700, 0, 0),
    LayerEntry::dir("/.layers/00", 0o755, 0, 0),
    LayerEntry::dir("/.layers/work", 0o700, 0, 0),
    LayerEntry::file(
        "/.layers/COMPOSITION",
        0o600,
        0,
        0,
        b"STAFLAYR 1\nnext 01\nino 8\nlower -\nlayer 00 live unsealed - -\n",
    ),
    LayerEntry::dir("/.layers/00/bin", 0o755, 0, 0),
    LayerEntry::file("/.layers/00/bin/.wh.layer-posix-gone", 0o644, 0, 0, b""),
    LayerEntry::file(
        "/.layers/00/bin/layer-upper-prog",
        0o755,
        0,
        0,
        b"a program of the layer\n",
    ),
    LayerEntry::dir("/.layers/00/etc", 0o755, 0, 0),
    LayerEntry::file("/.layers/00/etc/.wh.layer-hidden", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/etc/layer-note", 0o644, 0, 0, b"layer note\n"),
    LayerEntry::file(
        "/.layers/00/etc/layer-own",
        0o640,
        1000,
        1000,
        LAYER_OWN_BYTES,
    )
    .numbered(UPPER_INO_TAG | 5),
    LayerEntry::file("/.layers/00/etc/layer-secret", 0o600, 0, 0, b"secret\n"),
    LayerEntry::file(
        "/.layers/00/etc/layer-world",
        0o644,
        0,
        0,
        b"for everyone\n",
    ),
    LayerEntry::dir("/.layers/00/lower", 0o755, 0, 0),
    LayerEntry::file("/.layers/00/lower/.wh.hidden", 0o644, 0, 0, b""),
    LayerEntry::file(
        "/.layers/00/lower/shadowed",
        0o644,
        0,
        0,
        LAYER_SHADOW_BYTES,
    ),
    LayerEntry::dir("/.layers/00/lowdir", 0o755, 0, 0),
    LayerEntry::file("/.layers/00/lowdir/.wh..wh..opq", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/lowdir/u1", 0o644, 0, 0, b"u1\n"),
    LayerEntry::dir("/.layers/00/many", 0o755, 0, 0),
    LayerEntry::file("/.layers/00/many/.wh.f00", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f01", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f02", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f03", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f04", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f05", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f06", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f07", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f08", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f09", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f10", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f11", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f12", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f13", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f14", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/.wh.f15", 0o644, 0, 0, b""),
    LayerEntry::file("/.layers/00/many/own", 0o644, 0, 0, b"own of many\n"),
    LayerEntry::dir("/.layers/00/private", 0o700, 0, 0),
    LayerEntry::file("/.layers/00/private/f", 0o644, 0, 0, b"private\n"),
    // A sticky directory of everyone with a name of root's in it, for the write probe.
    LayerEntry::dir("/.layers/00/world", 0o1777, 0, 0),
    LayerEntry::file("/.layers/00/world/rootfile", 0o644, 0, 0, b"root's\n"),
    LayerEntry::dir("/.layers/00/world/rootdir", 0o755, 0, 0),
];

/// The bytes of `/etc/layer-own` of the layer and of `/lower/shadowed`, which the probe reads.
pub const LAYER_OWN_BYTES: &[u8] = b"owned bytes of the layer\n";
pub const LAYER_SHADOW_BYTES: &[u8] = b"upper shadow\n";

/// One entry of the volume of the layer probe.
#[derive(Clone, Copy, Debug)]
pub struct LayerEntry {
    pub path: &'static str,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// None for a directory.
    pub bytes: Option<&'static [u8]>,
    /// The number of the entry, or 0 for the next one of the order of the list.
    pub ino: u64,
}

impl LayerEntry {
    pub const fn dir(path: &'static str, mode: u32, uid: u32, gid: u32) -> LayerEntry {
        LayerEntry {
            path,
            mode,
            uid,
            gid,
            bytes: None,
            ino: 0,
        }
    }

    pub const fn file(
        path: &'static str,
        mode: u32,
        uid: u32,
        gid: u32,
        bytes: &'static [u8],
    ) -> LayerEntry {
        LayerEntry {
            path,
            mode,
            uid,
            gid,
            bytes: Some(bytes),
            ino: 0,
        }
    }

    pub const fn numbered(mut self, ino: u64) -> LayerEntry {
        self.ino = ino;
        self
    }
}

/// The volume of the layer probe (`LAYER_VOLUME_ENTRIES`), with the format mark 4 so that the data
/// service converts nothing. The numbers of the entries are their places in the list plus 2, but the
/// ones the list names, and the counter starts above all of them.
pub fn make_layer_volume(path: &Path, size: u64) -> Result<(), String> {
    make_layer_volume_of(path, size, LAYER_VOLUME_ENTRIES)
}

/// The volume of a layered root with nothing in its live layer (`cargo xtask open-posix
/// --layered`): the layers' directories and the composition of one live layer, with the format
/// mark 4 so that the data service converts nothing.
pub fn make_layer_blank_volume(path: &Path, size: u64) -> Result<(), String> {
    make_layer_volume_of(path, size, LAYER_BLANK_ENTRIES)
}

/// The entries of `make_layer_blank_volume`.
pub const LAYER_BLANK_ENTRIES: &[LayerEntry] = &[
    LayerEntry::dir("/.layers", 0o700, 0, 0),
    LayerEntry::dir("/.layers/00", 0o755, 0, 0),
    LayerEntry::dir("/.layers/work", 0o700, 0, 0),
    LayerEntry::file(
        "/.layers/COMPOSITION",
        0o600,
        0,
        0,
        b"STAFLAYR 1\nnext 01\nino 8\nlower -\nlayer 00 live unsealed - -\n",
    ),
];

/// The sizes of the volume of the scale probe (`make_layer_steps_volume`): the live layer holds
/// `STEPS_NAMES` names, the directory `/etc` of it `STEPS_LISTED` of them (the merged listing over
/// the lower `/etc`), the chain of directories `STEPS_CHAIN` deep with a file at its end (a path of
/// `STEPS_CHAIN + 1` components: the datafs path of the file, with the 11 bytes of `/.layers/00`
/// in front, is 505 of the 506 bytes the volume allows), and the rest is files in `d00`, `d01` and
/// on.
pub const STEPS_NAMES: usize = 8192;
/// The bytes of `/frozenbig` in the frozen layer 00 of the scale volume.
pub const STEPS_FROZEN_BYTES: usize = 1 << 20;
/// The marks of deletion of the scale volume: `STEPS_MARKS` of them (the build reaches
/// `STEPS_NAMES + STEPS_MARKS + STEPS_MK2_MARKS` entries, near the 10,240 the table takes), half in
/// `/marks` and half in `/marks2` (`STEPS_MARKS_DIR` each: a directory holds at most
/// `DIR_ENTRIES_MAX` entries, which the seal walk of the layer relies on), and `/mk2` holds
/// `STEPS_MK2_MARKS`, a layer directory of marks alone for a rename to land on. `/opq` is an opaque
/// directory.
pub const STEPS_MARKS: usize = 2000;
pub const STEPS_MARKS_DIR: usize = STEPS_MARKS / 2;
pub const STEPS_MK2_MARKS: usize = 5;
pub const STEPS_LISTED: usize = 1024;
pub const STEPS_CHAIN: usize = 246;
/// The letter of the 200-byte name of `/long/` and the bytes of its file.
pub const STEPS_LONG_NAME_CHAR: &str = "n";
pub const STEPS_LONG_BYTES: &[u8] = b"a long name\n";
/// The bytes of the file at the end of the chain.
pub const STEPS_DEEP_BYTES: &[u8] = b"the end of the chain\n";

/// The entries of the scale volume: exactly `STEPS_NAMES` names in the live layer (directories,
/// files and no mark of deletion), the chain, and a directory `/etc` of `STEPS_LISTED` files
/// `x0000` and on.
pub fn layer_steps_entries() -> Vec<LayerEntry> {
    layer_entries_with_listing(STEPS_LISTED)
}

/// The names of the boot in the directory `/etc` of the live layer that the volume of the
/// measurement leaves free: the boot script writes `passwd.new`, `group.new` and `shadow.new` there
/// and moves them over the image's files, and the data service answers NO_SPACE (ENOSPC) for a
/// name in a directory that holds `proto_data::DIR_ENTRIES_MAX` (1,024) entries. The scale probe
/// fills the directory on purpose (a merged listing of 1,024 names) and has no boot script.
pub const MEASURE_BOOT_ROOM: usize = 16;

/// The entries of the volume of the measurement of the layered root (`layer-time`, `aws image
/// --layered`): the scale volume with `MEASURE_BOOT_ROOM` fewer files in `/etc`, and the same
/// `STEPS_NAMES` names in all (the files of the directories `d00` and on make up the difference).
pub fn layer_measure_entries() -> Vec<LayerEntry> {
    layer_entries_with_listing(STEPS_LISTED - MEASURE_BOOT_ROOM)
}

fn layer_entries_with_listing(listed: usize) -> Vec<LayerEntry> {
    fn leak(text: String) -> &'static str {
        Box::leak(text.into_boxed_str())
    }
    let mut out = vec![
        LayerEntry::dir("/.layers", 0o700, 0, 0),
        LayerEntry::dir("/.layers/00", 0o755, 0, 0),
        LayerEntry::dir("/.layers/work", 0o700, 0, 0),
        LayerEntry::file(
            "/.layers/COMPOSITION",
            0o600,
            0,
            0,
            b"STAFLAYR 2\nnext 03\nino 9000\nlower -\n\
              layer 00 frozen unsealed - - - ok 100 0 -\n\
              layer 01 frozen unsealed - - 00 ok 200 0 -\n\
              layer 02 live unsealed - - 01 ok 0 0 -\n",
        ),
        LayerEntry::dir("/.layers/01", 0o755, 0, 0),
        LayerEntry::dir("/.layers/02", 0o755, 0, 0),
    ];
    let mut names = 0;
    let mut dir = String::from("/.layers/00");
    // A file of 1 MiB of the frozen layer 00, which the probe writes (the copy up from a frozen
    // layer): the byte at i is (i % 251) | 1.
    let big: &'static [u8] = Box::leak(
        (0..STEPS_FROZEN_BYTES)
            .map(|i| (i % 251) as u8 | 1)
            .collect::<Vec<u8>>()
            .into_boxed_slice(),
    );
    names += 1;
    for _ in 0..STEPS_CHAIN {
        dir.push_str("/a");
        out.push(LayerEntry::dir(leak(dir.clone()), 0o755, 0, 0));
        names += 1;
    }
    out.push(LayerEntry::file(
        leak(format!("{dir}/f")),
        0o644,
        0,
        0,
        STEPS_DEEP_BYTES,
    ));
    names += 1;
    // A name of 200 bytes at two slashes: a path over `names::SYNC_BYTES` that the count of its
    // slashes would let through.
    out.push(LayerEntry::dir("/.layers/00/long", 0o755, 0, 0));
    out.push(LayerEntry::file(
        leak(format!(
            "/.layers/00/long/{}",
            STEPS_LONG_NAME_CHAR.repeat(200)
        )),
        0o644,
        0,
        0,
        STEPS_LONG_BYTES,
    ));
    names += 2;
    out.push(LayerEntry::dir("/.layers/00/etc", 0o755, 0, 0));
    names += 1;
    // A directory of marks, an opaque directory and a directory of a few marks: the names count
    // in `STEPS_NAMES`, the marks and the marker of the opaque directory do not.
    for dir in ["marks", "marks2"] {
        out.push(LayerEntry::dir(
            leak(format!("/.layers/00/{dir}")),
            0o755,
            0,
            0,
        ));
        for k in 0..STEPS_MARKS_DIR {
            out.push(LayerEntry::file(
                leak(format!("/.layers/00/{dir}/.wh.m{k:04}")),
                0o644,
                0,
                0,
                b"",
            ));
        }
    }
    out.push(LayerEntry::dir("/.layers/00/opq", 0o755, 0, 0));
    out.push(LayerEntry::file(
        "/.layers/00/opq/.wh..wh..opq",
        0o644,
        0,
        0,
        b"",
    ));
    out.push(LayerEntry::dir("/.layers/00/mk2", 0o755, 0, 0));
    for k in 0..STEPS_MK2_MARKS {
        out.push(LayerEntry::file(
            leak(format!("/.layers/00/mk2/.wh.q{k}")),
            0o644,
            0,
            0,
            b"",
        ));
    }
    names += 4;
    for k in 0..listed {
        out.push(LayerEntry::file(
            leak(format!("/.layers/00/etc/x{k:04}")),
            0o644,
            0,
            0,
            b"",
        ));
        names += 1;
    }
    let mut d = 0;
    while names < STEPS_NAMES {
        let path = leak(format!("/.layers/00/d{d:02}"));
        out.push(LayerEntry::dir(path, 0o755, 0, 0));
        names += 1;
        let mut k = 0;
        while k < 1024 && names < STEPS_NAMES {
            out.push(LayerEntry::file(
                leak(format!("{path}/n{k:04}")),
                0o644,
                0,
                0,
                b"",
            ));
            names += 1;
            k += 1;
        }
        d += 1;
    }
    // The stack of layers (C5 part A): the live layer is 02, and the frozen layers 00 and 01 hold
    // the same names again (the chain of directories and the files of `/etc` in 00, the directories
    // `d00` and on with their files in 01), so the build reads three layers, the merged index has
    // the 8,192 names, and a path of 247 components, the listing of 1,024 names and the directories
    // `d00` and on lie in all three.
    let shadows: Vec<LayerEntry> = out
        .iter()
        .filter_map(|e| {
            let rest = e.path.strip_prefix("/.layers/00/")?;
            let first = rest.split('/').next()?;
            let layer = if first == "a" || rest.starts_with("etc") {
                "00"
            } else if first.starts_with('d')
                && first[1..].bytes().all(|b| b.is_ascii_digit())
                && !["d00", "d01", "d03"].contains(&first)
            {
                // The directories the probe renames stay in the live layer alone: a directory
                // with a frozen one below it is EXDEV for a rename.
                "01"
            } else {
                return None;
            };
            if e.path.ends_with("/f") && first == "a" {
                return None;
            }
            let mut copy = *e;
            copy.path = leak(format!("/.layers/{layer}/{rest}"));
            Some(copy)
        })
        .collect();
    for e in &mut out {
        if let Some(rest) = e.path.strip_prefix("/.layers/00/") {
            e.path = leak(format!("/.layers/02/{rest}"));
        }
    }
    out.extend(shadows);
    out.push(LayerEntry::file("/.layers/00/frozenbig", 0o644, 0, 0, big));
    // The frozen layers are sealed: their MANIFEST and INODES, and a COMPOSITION with the root and
    // the chain id of each, all made by the host's own code (`layer_seal`), so that the layer
    // service has to agree with it to build from the MANIFEST.
    use crate::layer_seal::{Row, chain, composition, hex, seal};
    let (s0, s1) = (seal(&out, 0), seal(&out, 1));
    let (chain0, chain1) = (s0.root, chain(Some(s0.root), s1.root));
    let rows = [
        Row {
            number: 0,
            state: "frozen",
            sealed: Some((hex(&s0.root), hex(&chain0), s0.bytes)),
            parent: None,
            time: 100,
        },
        Row {
            number: 1,
            state: "frozen",
            sealed: Some((hex(&s1.root), hex(&chain1), s1.bytes)),
            parent: Some(0),
            time: 200,
        },
        Row {
            number: 2,
            state: "live",
            sealed: None,
            parent: Some(1),
            time: 0,
        },
    ];
    assert_eq!(out[3].path, "/.layers/COMPOSITION");
    out[3] = LayerEntry::file(
        "/.layers/COMPOSITION",
        0o600,
        0,
        0,
        leak(composition(3, 9000, &rows)).as_bytes(),
    );
    let blob = |bytes: Vec<u8>| -> &'static [u8] { Box::leak(bytes.into_boxed_slice()) };
    for (n, s) in [(0, s0), (1, s1)] {
        out.push(LayerEntry::file(
            leak(format!("/.layers/{n:02}.MANIFEST")),
            0o600,
            0,
            0,
            blob(s.manifest),
        ));
        out.push(LayerEntry::file(
            leak(format!("/.layers/{n:02}.INODES")),
            0o600,
            0,
            0,
            blob(s.inodes),
        ));
    }
    out
}

/// The volume of `cargo xtask layer-load sealed`: the volume of the measurement
/// (`layer_measure_entries`) with no mark of deletion in the live layer. The marks leave the table
/// of the index (`ENTRIES_MAX`, 10,240 places) 43 free places, and the writers of the measurement
/// would end in ENOSPC.
pub fn make_layer_sealed_volume(path: &Path, size: u64) -> Result<(), String> {
    let mut entries = layer_measure_entries();
    entries.retain(|e| !e.path.contains("/.wh."));
    make_layer_volume_of(path, size, &entries)
}

/// The volume of the scale probe (`layer_steps_entries`).
pub fn make_layer_steps_volume(path: &Path, size: u64) -> Result<(), String> {
    make_layer_volume_of(path, size, &layer_steps_entries())
}

/// The volume of the measurement of the layered root (`layer_measure_entries`).
pub fn make_layer_measure_volume(path: &Path, size: u64) -> Result<(), String> {
    make_layer_volume_of(path, size, &layer_measure_entries())
}

/// The number of the entry before the first one of the bulk of the large layered volume.
const FILL_INO_BASE: u64 = 1_000_000;

/// The profile of the bulk the large layered volume carries in `/fill`: 256 MiB of 2,000 files of
/// 128 KiB and 512 MiB of 32 files of 16 MiB, so that the walk of the volume after a stop that was
/// not clean reads about 98,000 blocks. No empty and no listed directories: the volume holds the
/// 8,192 names of the measurement already, and the service caps pairs and directories.
pub const LAYER_FILL: Profile = Profile {
    small_dirs: 20,
    small_per: 100,
    small_bytes: 128 << 10,
    big: 32,
    big_bytes: 16 << 20,
    listed: 0,
    empty: 0,
};

/// The volume of the measurement of the layered root with `LAYER_FILL` under `/fill` (`/fill/small/d<N>/f<M>`,
/// `/fill/big/b<N>`), and the window of its free space saved as a clean stop leaves it, so that
/// the first boot of the image mounts it with no walk.
pub fn make_layer_measure_fill_volume(path: &Path, size: u64) -> Result<(), String> {
    make_layer_volume_of(path, size, &layer_measure_entries())?;
    add_fill_and_save_window(path)
}

/// The volume of the POSIX probe of the layered root with `LAYER_FILL` under `/fill` and the window
/// saved: the walk of it after a stop that was not clean takes seconds (`layer-posix walking`).
pub fn make_layer_posix_fill_volume(path: &Path, size: u64) -> Result<(), String> {
    // Two files of ten bytes in the live layer, which the probe truncates during the walk.
    let mut entries: Vec<LayerEntry> = LAYER_POSIX_VOLUME_ENTRIES.to_vec();
    for name in ["/.layers/00/walk-a", "/.layers/00/walk-b"] {
        entries.push(LayerEntry::file(name, 0o644, 0, 0, b"0123456789"));
    }
    make_layer_volume_of(path, size, &entries)?;
    add_fill_and_save_window(path)
}

/// The fill of `make_home_walk_volume`: a small part of `LAYER_FILL`, so the walk with its slowed steps
/// takes seconds and ends well inside the 20 s `datakey` waits for it, on a slow host too (five
/// directories and eight big files took 6.5 s on the Mac and 20 s on a runner of GitHub).
const HOME_WALK_FILL: Profile = Profile {
    small_dirs: 2,
    big: 3,
    ..LAYER_FILL
};

/// The volume of `cargo xtask net-try walk`: a layered root with nothing in its live layer, `homes`
/// (the state of `/home`), files under `/fill` and no saved window, as a stop that was not clean leaves a
/// volume: the first boot walks it.
pub fn make_home_walk_volume(path: &Path, homes: &[LayerEntry]) -> Result<(), String> {
    let mut entries = LAYER_BLANK_ENTRIES.to_vec();
    entries.extend_from_slice(homes);
    make_layer_volume_of(path, DEFAULT_SIZE, &entries)?;
    add_fill(path, HOME_WALK_FILL, false)
}

/// Puts `LAYER_FILL` under `/fill` on the volume at `path`, walks it and saves its window.
fn add_fill_and_save_window(path: &Path) -> Result<(), String> {
    add_fill(path, LAYER_FILL, true)
}

/// Puts the files of `profile` under `/fill` on the volume at `path`; with `clean` it is walked and
/// its window saved, as a clean stop leaves it.
fn add_fill(path: &Path, profile: Profile, clean: bool) -> Result<(), String> {
    use datafs::attr::{ATTR_COUNTER_TYPE, ATTR_TYPE, Attr};
    let mut state = Storage::boxed();
    let (mut fs, _, _) = volume::open(Quick(FileDevice::open(path)?), &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    // The numbers of the entries of the bulk start where the volume's own stop, and every entry has
    // its attribute record as the others of the volume do.
    let mut ino = FILL_INO_BASE;
    let mut mark = |fs: &mut datafs::Fs<'_, datafs::Window<Quick>>, p: &str, mode: u32| {
        ino += 1;
        let record = Attr {
            uid: 0,
            gid: 0,
            mode,
            ino,
            atime: POSIX_VOLUME_TIME_NS,
            mtime: POSIX_VOLUME_TIME_NS,
            ctime: POSIX_VOLUME_TIME_NS,
        }
        .to_bytes();
        fs.setattr(p.as_bytes(), ATTR_TYPE, &record)
            .map_err(|e| format!("{p}: setattr {e:?}"))
    };
    let dir = |fs: &mut datafs::Fs<'_, datafs::Window<Quick>>, p: &str| {
        fs.mkdir(p.as_bytes())
            .map_err(|e| format!("{p}: mkdir {e:?}"))
    };
    for top in ["/fill", "/fill/small", "/fill/big"] {
        dir(&mut fs, top)?;
        mark(&mut fs, top, 0o755)?;
    }
    for d in 0..profile.small_dirs {
        let name = format!("/fill/small/d{d}");
        dir(&mut fs, &name)?;
        mark(&mut fs, &name, 0o755)?;
        for f in 0..profile.small_per {
            let file = format!("{name}/f{f}");
            put(&mut fs, &file, profile.small_bytes, d * 977 + f)?;
            mark(&mut fs, &file, 0o644)?;
        }
    }
    for b in 0..profile.big {
        let file = format!("/fill/big/b{b}");
        put(&mut fs, &file, profile.big_bytes, b)?;
        mark(&mut fs, &file, 0o644)?;
    }
    fs.setattr(b"/", ATTR_COUNTER_TYPE, &(ino + 100).to_le_bytes())
        .map_err(|e| format!("/: counter {e:?}"))?;
    if clean {
        fs.walk_begin();
        fs.walk_steps_to_the_end()
            .map_err(|e| format!("{}: walk {e:?}", path.display()))?;
        if !fs
            .save_window()
            .map_err(|e| format!("{}: save window {e:?}", path.display()))?
        {
            return Err(format!("{}: the window was not saved", path.display()));
        }
    }
    fs.unmount()
        .map_err(|e| format!("{}: unmount: {e:?}", path.display()))?;
    fs.into_device()
        .device
        .0
        .flush()
        .map_err(|_| format!("{}: flush failed", path.display()))
}

/// The bytes of the file `name` on the data volume of the disk file `path` (the volume is mounted
/// as the data file service mounts it, and nothing is written to it by the caller).
pub fn read_volume_file(path: &Path, name: &[u8]) -> Result<Vec<u8>, String> {
    let mut state = Storage::boxed();
    let (mut fs, _, _) = volume::open(Quick(FileDevice::open(path)?), &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    let file = fs
        .open(name, datafs::Open::READ)
        .map_err(|e| format!("{}: open {e:?}", String::from_utf8_lossy(name)))?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = fs.read(file, &mut buf).map_err(|e| format!("read {e:?}"))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    let _ = fs.close(file);
    Ok(out)
}

/// Changes one byte of the file `name` on the data volume of the disk file `path` in place (the
/// byte at `at` is turned over), as a fault of the medium or a hand on the image would.
pub fn flip_volume_byte(path: &Path, name: &[u8], at: u32) -> Result<(), String> {
    let mut state = Storage::boxed();
    let (mut fs, _, _) = volume::open(Quick(FileDevice::open(path)?), &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    let shown = String::from_utf8_lossy(name).to_string();
    let file = fs
        .open(name, datafs::Open::READ.with(datafs::Open::WRITE))
        .map_err(|e| format!("{shown}: open {e:?}"))?;
    fs.seek(file, at as i32, datafs::Whence::Set)
        .map_err(|e| format!("{shown}: seek {e:?}"))?;
    let mut byte = [0u8; 1];
    if fs
        .read(file, &mut byte)
        .map_err(|e| format!("{shown}: read {e:?}"))?
        != 1
    {
        return Err(format!("{shown}: no byte at {at}"));
    }
    byte[0] ^= 1;
    fs.seek(file, at as i32, datafs::Whence::Set)
        .map_err(|e| format!("{shown}: seek {e:?}"))?;
    if fs
        .write(file, &byte)
        .map_err(|e| format!("{shown}: write {e:?}"))?
        != 1
    {
        return Err(format!("{shown}: a short write"));
    }
    fs.close(file)
        .map_err(|e| format!("{shown}: close {e:?}"))?;
    fs.unmount()
        .map_err(|e| format!("{}: unmount: {e:?}", path.display()))?;
    fs.into_device()
        .device
        .0
        .flush()
        .map_err(|_| format!("{}: flush failed", path.display()))
}

/// Whether the name `name` is on the data volume of the disk file `path`.
pub fn volume_has(path: &Path, name: &[u8]) -> Result<bool, String> {
    let mut state = Storage::boxed();
    let (mut fs, _, _) = volume::open(Quick(FileDevice::open(path)?), &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    Ok(fs.stat(name).is_ok())
}

/// The volume of the probe of the POSIX layer (`LAYER_POSIX_VOLUME_ENTRIES`).
pub fn make_layer_posix_volume(path: &Path, size: u64) -> Result<(), String> {
    make_layer_volume_of(path, size, LAYER_POSIX_VOLUME_ENTRIES)
}

/// Fails when a directory of the entries holds more than `DIR_ENTRIES_MAX` of them. The host builder
/// writes through the library of the data file service, which does not count them, but the service
/// that runs refuses a create past the maximum and the seal walk of `layerd` refuses a listing past
/// it, so a volume that has such a directory is no volume of the service.
fn directories_within_the_maximum(entries: &[LayerEntry]) -> Result<(), String> {
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for e in entries {
        if let Some((parent, _)) = e.path.rsplit_once('/') {
            let n = counts.entry(parent).or_default();
            *n += 1;
            if *n > proto_data::DIR_ENTRIES_MAX {
                return Err(format!(
                    "{parent} holds more than {} entries, the most a directory of the service holds",
                    proto_data::DIR_ENTRIES_MAX
                ));
            }
        }
    }
    Ok(())
}

fn make_layer_volume_of(path: &Path, size: u64, entries: &[LayerEntry]) -> Result<(), String> {
    use datafs::attr::{ATTR_COUNTER_TYPE, ATTR_FORMAT_TYPE, ATTR_TYPE, Attr, VOLUME_FORMAT};
    directories_within_the_maximum(entries)?;
    make(path, size)?;
    let mut state = Storage::boxed();
    let (mut fs, _, _) = volume::open(Quick(FileDevice::open(path)?), &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    let record = |mode: u32, uid: u32, gid: u32, ino: u64| {
        Attr {
            uid,
            gid,
            mode,
            ino,
            atime: POSIX_VOLUME_TIME_NS,
            mtime: POSIX_VOLUME_TIME_NS,
            ctime: POSIX_VOLUME_TIME_NS,
        }
        .to_bytes()
    };
    for (i, entry) in entries.iter().enumerate() {
        let ino = if entry.ino != 0 {
            entry.ino
        } else {
            i as u64 + 2
        };
        let name = entry.path.as_bytes();
        match entry.bytes {
            None => fs
                .mkdir(name)
                .map_err(|e| format!("{}: mkdir {e:?}", entry.path))?,
            Some(bytes) => {
                let flags = datafs::Open::WRITE.with(datafs::Open::CREATE);
                let file = fs
                    .open(name, flags)
                    .map_err(|e| format!("{}: open {e:?}", entry.path))?;
                for chunk in bytes.chunks(1 << 20) {
                    let done = fs
                        .write(file, chunk)
                        .map_err(|e| format!("{}: write {e:?}", entry.path))?;
                    if done != chunk.len() {
                        return Err(format!("{}: a short write", entry.path));
                    }
                }
                fs.close(file)
                    .map_err(|e| format!("{}: close {e:?}", entry.path))?;
            }
        }
        fs.setattr(
            name,
            ATTR_TYPE,
            &record(entry.mode, entry.uid, entry.gid, ino),
        )
        .map_err(|e| format!("{}: setattr {e:?}", entry.path))?;
    }
    fs.setattr(b"/", ATTR_TYPE, &record(0o755, 0, 0, 1))
        .map_err(|e| format!("/: setattr {e:?}"))?;
    fs.setattr(b"/", ATTR_FORMAT_TYPE, &VOLUME_FORMAT.to_le_bytes())
        .map_err(|e| format!("/: format mark {e:?}"))?;
    let counter = entries.len() as u64 + 100;
    fs.setattr(b"/", ATTR_COUNTER_TYPE, &counter.to_le_bytes())
        .map_err(|e| format!("/: counter {e:?}"))?;
    fs.unmount()
        .map_err(|e| format!("{}: unmount: {e:?}", path.display()))?;
    fs.into_device()
        .device
        .0
        .flush()
        .map_err(|_| format!("{}: flush failed", path.display()))
}

/// A file as a disk whose flush does nothing: the fill writes hundreds of MiB and syncs the file once
/// at the end, since a crash of the host during the fill leaves a file that is made again.
struct Quick(FileDevice);

impl Device for Quick {
    fn sectors(&self) -> u64 {
        self.0.sectors()
    }

    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), DeviceError> {
        self.0.read(sector, out)
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DeviceError> {
        self.0.write(sector, data)
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        Ok(())
    }
}

/// What the fill puts on the volume, the way an older release leaves a volume (no attribute on any
/// entry): `small_dirs` directories of `small_per` files of `small_bytes`, `big` files of
/// `big_bytes`, a directory `/rd` of `listed` empty files and a directory `/rm` of `empty` empty
/// directories (the probe removes one and lists the other).
#[derive(Clone, Copy, Debug)]
pub struct Profile {
    pub small_dirs: u32,
    pub small_per: u32,
    pub small_bytes: usize,
    pub big: u32,
    pub big_bytes: usize,
    pub listed: u32,
    pub empty: u32,
}

impl Profile {
    /// The bytes of file data the profile writes.
    #[cfg(test)]
    pub const fn data_bytes(&self) -> u64 {
        self.small_dirs as u64 * self.small_per as u64 * self.small_bytes as u64
            + self.big as u64 * self.big_bytes as u64
    }
}

/// The size of the disk file that holds a data partition of about 1 GiB: the layout gives `store`
/// 1 GiB or half the disk, whichever is less, so a disk of 1 GiB would hold a data partition of 511
/// MiB (the first fill ran out of space at the sixteenth large file). 2 GiB give `data` 1,023 MiB.
pub const FILL_DISK: u64 = 2 << 30;

/// The profile of the probe volume (a data partition of 1,023 MiB on a disk of `FILL_DISK`): 256 MiB of 2,000 files of 128 KiB, 512 MiB of 32 files of
/// 16 MiB, 1,000 files in one directory and 200 empty directories: 3,260 entries, under the 8,192 a
/// run of the conversion at mount writes, so that the first boot converts the volume whole.
pub const FILL_1G: Profile = Profile {
    small_dirs: 20,
    small_per: 100,
    small_bytes: 128 << 10,
    big: 32,
    big_bytes: 16 << 20,
    listed: 1000,
    empty: 200,
};

/// The bytes the fill writes: a pattern that is not zero, so that a block is never taken for blank.
fn pattern(out: &mut [u8], salt: u32) {
    for (i, b) in out.iter_mut().enumerate() {
        *b = (i as u32).wrapping_mul(31).wrapping_add(salt) as u8 | 1;
    }
}

fn put<D: Device>(
    fs: &mut datafs::Fs<'_, datafs::Window<D>>,
    path: &str,
    bytes: usize,
    salt: u32,
) -> Result<(), String> {
    let flags = datafs::Open::WRITE.with(datafs::Open::CREATE);
    let file = fs
        .open(path.as_bytes(), flags)
        .map_err(|e| format!("{path}: open {e:?}"))?;
    let mut chunk = vec![0u8; 64 << 10];
    let mut done = 0;
    while done < bytes {
        let n = (bytes - done).min(chunk.len());
        pattern(&mut chunk[..n], salt.wrapping_add(done as u32));
        let wrote = fs
            .write(file, &chunk[..n])
            .map_err(|e| format!("{path}: write {e:?}"))?;
        if wrote != n {
            return Err(format!("{path}: a short write"));
        }
        done += n;
    }
    fs.close(file).map_err(|e| format!("{path}: close {e:?}"))
}

/// Makes the file at `path` as `make` does and puts `profile` on it. The names: `/small/d<N>/f<M>`,
/// `/big/b<N>`, `/rd/r<N>`, `/rm/e<N>`.
pub fn make_filled(path: &Path, size: u64, profile: Profile) -> Result<(), String> {
    make(path, size)?;
    let mut state = Storage::boxed();
    let device = Quick(FileDevice::open(path)?);
    let (mut fs, _, _) = volume::open(device, &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    let dir = |fs: &mut datafs::Fs<'_, datafs::Window<Quick>>, p: &str| {
        fs.mkdir(p.as_bytes())
            .map_err(|e| format!("{p}: mkdir {e:?}"))
    };
    // The empty directories come first: the oldest pairs are at the far end of the list of pairs of
    // the volume, where RMDIR looks up the pair before the one it removes (its worst case, which the
    // probe measures on `/rm/e0`).
    dir(&mut fs, "/rm")?;
    for e in 0..profile.empty {
        dir(&mut fs, &format!("/rm/e{e}"))?;
    }
    for top in ["/small", "/big", "/rd"] {
        dir(&mut fs, top)?;
    }
    for d in 0..profile.small_dirs {
        dir(&mut fs, &format!("/small/d{d}"))?;
        for f in 0..profile.small_per {
            put(
                &mut fs,
                &format!("/small/d{d}/f{f}"),
                profile.small_bytes,
                d * 977 + f,
            )?;
        }
    }
    for b in 0..profile.big {
        put(&mut fs, &format!("/big/b{b}"), profile.big_bytes, b)?;
    }
    for r in 0..profile.listed {
        put(&mut fs, &format!("/rd/r{r}"), 0, 0)?;
    }
    fs.unmount()
        .map_err(|e| format!("{}: unmount: {e:?}", path.display()))?;
    fs.into_device()
        .device
        .0
        .flush()
        .map_err(|_| format!("{}: flush failed", path.display()))
}

/// The path and the bytes of the key the service of the host key keeps on the volume (datakey).
pub const KEY_PATH: &str = "/ssh/dropbear_ed25519_host_key";

/// A data volume as the 0.5.1 image's service left it after the host key was saved: the table and
/// the file system of `make`, a directory `/ssh` and the key file in it, made with the plain calls
/// of the file system and no attribute on any entry (the service of that release wrote none: its
/// root, directories and files read as the defaults of the first mount of version 3). A host test
/// shows no attribute of the version-3 service anywhere on it.
pub fn make_v051(path: &Path, size: u64, key: &[u8]) -> Result<(), String> {
    make(path, size)?;
    let mut state = Storage::boxed();
    let (mut fs, _, _) = volume::open(FileDevice::open(path)?, &mut state, SEED)
        .map_err(|r| format!("{}: datafs refused the file: {}", path.display(), r.text()))?;
    // The 0.5.1 service had littlefs's default: a small file lives inside the pair of its directory,
    // as the host key does on a volume that release made.
    fs.unmount()
        .map_err(|e| format!("{}: unmount: {e:?}", path.display()))?;
    fs.set_inline_max(0);
    fs.mount()
        .map_err(|e| format!("{}: mount: {e:?}", path.display()))?;
    fs.mkdir(b"/ssh")
        .map_err(|e| format!("/ssh: mkdir {e:?}"))?;
    let flags = datafs::Open::WRITE.with(datafs::Open::CREATE);
    let file = fs
        .open(KEY_PATH.as_bytes(), flags)
        .map_err(|e| format!("{KEY_PATH}: open {e:?}"))?;
    fs.write(file, key)
        .map_err(|e| format!("{KEY_PATH}: write {e:?}"))?;
    fs.sync(file)
        .map_err(|e| format!("{KEY_PATH}: sync {e:?}"))?;
    fs.close(file)
        .map_err(|e| format!("{KEY_PATH}: close {e:?}"))?;
    fs.unmount()
        .map_err(|e| format!("{}: unmount: {e:?}", path.display()))?;
    fs.into_device()
        .device
        .flush()
        .map_err(|_| format!("{}: flush failed", path.display()))
}

/// `cargo xtask data-image <path> [--size 2G] [--fill]`: with `--fill` the volume also holds the
/// files of `FILL_1G` (about 770 MiB: for a volume of 1 GiB or more), the layout an older release
/// leaves, for the measurement of a walk and of the first mount on a device (the first boot of this
/// release converts it).
pub fn run(args: &[String]) -> Result<(), String> {
    let usage = "usage: xtask data-image <path> [--size 2G] [--fill]";
    let path = args.first().filter(|a| !a.starts_with("--")).ok_or(usage)?;
    let mut size = DEFAULT_SIZE;
    let mut fill = false;
    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--size" => size = parse_size(rest.next().ok_or(usage)?)?,
            "--fill" => fill = true,
            _ => return Err(usage.to_string()),
        }
    }
    if fill {
        if size < FILL_DISK {
            return Err(
                "--fill needs --size 2G or more (the data partition is about 1 GiB)".to_string(),
            );
        }
        make_filled(Path::new(path), size, FILL_1G)?;
        println!("data-image: {path}, {size} bytes, filled: Partitioned");
        return Ok(());
    }
    let did = make(Path::new(path), size)?;
    println!("data-image: {path}, {size} bytes: {did:?}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("stafeto-data-image-{}-{name}", std::process::id()))
    }

    /// The large layered volume mounts with the window of a clean stop and no walk, holds the bulk
    /// and the layers of the measurement, and a walk of it reads about 98,000 blocks.
    #[test]
    fn the_large_layered_volume_mounts_with_its_saved_window_and_holds_the_bulk() {
        let path = temp("large-layered.raw");
        make_layer_measure_fill_volume(&path, DEFAULT_SIZE).unwrap();
        let mut state = Storage::boxed();
        let (mut fs, _, _) = volume::open(FileDevice::open(&path).unwrap(), &mut state, SEED)
            .map_err(|r| r.text().to_owned())
            .unwrap();
        assert_eq!(fs.restore_window().unwrap(), datafs::fs::Restored::Whole);
        assert!(fs.open(b"/fill/big/b31", datafs::Open::READ).is_ok());
        assert!(fs.open(b"/fill/small/d19/f99", datafs::Open::READ).is_ok());
        assert!(fs.open(b"/.layers/COMPOSITION", datafs::Open::READ).is_ok());
        // The true count by a walk: the bulk is about 770 MiB of the 1,023 of the partition.
        let used = fs.used_blocks().unwrap();
        assert!(
            (190_000..250_000).contains(&used),
            "{used} blocks used on the large volume"
        );
        drop(fs);
        let _ = std::fs::remove_file(&path);
    }

    /// A volume made offline keeps every directory within `DIR_ENTRIES_MAX`: the builder refuses a
    /// list that has one over it, and the volumes of the probes pass.
    #[test]
    fn a_layer_volume_with_a_directory_over_the_maximum_is_refused() {
        let max = proto_data::DIR_ENTRIES_MAX;
        let names: Vec<&'static str> = (0..=max)
            .map(|k| &*Box::leak(format!("/d/f{k:04}").into_boxed_str()))
            .collect();
        let mut list = vec![LayerEntry::dir("/d", 0o755, 0, 0)];
        list.extend(
            names[..max]
                .iter()
                .map(|n| LayerEntry::file(n, 0o644, 0, 0, b"")),
        );
        assert!(directories_within_the_maximum(&list).is_ok());
        list.push(LayerEntry::file(names[max], 0o644, 0, 0, b""));
        let why = directories_within_the_maximum(&list).unwrap_err();
        assert!(why.contains("/d holds more than 1024"), "{why}");
        let path = temp("over-the-maximum");
        let refused = make_layer_volume_of(&path, 8 << 20, &list);
        let _ = std::fs::remove_file(&path);
        assert!(refused.is_err());
        assert_eq!(
            directories_within_the_maximum(&layer_steps_entries()),
            Ok(())
        );
        assert_eq!(directories_within_the_maximum(LAYER_VOLUME_ENTRIES), Ok(()));
        assert_eq!(
            directories_within_the_maximum(LAYER_POSIX_VOLUME_ENTRIES),
            Ok(())
        );
    }

    /// The volumes of the probes of the layered root list each directory before what lies in it, no
    /// path twice, and a number of a file once.
    #[test]
    fn the_layer_volumes_are_lists_of_directories_before_their_entries() {
        for entries in [LAYER_VOLUME_ENTRIES, LAYER_POSIX_VOLUME_ENTRIES] {
            let mut seen: Vec<&str> = Vec::new();
            let mut numbers = Vec::new();
            for entry in entries {
                assert!(!seen.contains(&entry.path), "{} twice", entry.path);
                let parent = entry.path.rsplit_once('/').map_or("", |(p, _)| p);
                assert!(
                    parent.is_empty() || seen.contains(&parent),
                    "{}",
                    entry.path
                );
                seen.push(entry.path);
                if entry.ino != 0 {
                    assert!(!numbers.contains(&entry.ino), "{}", entry.path);
                    numbers.push(entry.ino);
                }
            }
        }
        // The probe of the POSIX layer has the layer's marks of the lower names it lists.
        for name in ["f00", "f07", "f15"] {
            let path = format!("/.layers/00/many/.wh.{name}");
            assert!(LAYER_POSIX_VOLUME_ENTRIES.iter().any(|e| e.path == path));
        }
        assert!(
            !LAYER_POSIX_VOLUME_ENTRIES
                .iter()
                .any(|e| e.path.ends_with(".wh.f16"))
        );
    }

    /// The scale volume has exactly the names the probe counts, directories before their entries and
    /// no path twice.
    #[test]
    fn the_scale_volume_has_8192_names_and_the_chain_the_volume_allows() {
        let entries = layer_steps_entries();
        let under = |dir: &str| entries.iter().filter(|e| e.path.starts_with(dir)).count();
        // The live layer is 02: the names (the opaque directory and its marker among them) and
        // the marks.
        assert_eq!(
            under("/.layers/02/"),
            STEPS_NAMES + STEPS_MARKS + STEPS_MK2_MARKS
        );
        // The frozen layers 00 and 01 hold the shadows and the frozen file, and nothing else.
        assert!(under("/.layers/00/") > 0 && under("/.layers/01/") > 0);
        assert!(entries.iter().any(|e| e.path == "/.layers/00/frozenbig"
            && e.bytes.map(|b| b.len()) == Some(STEPS_FROZEN_BYTES)));
        let mut seen = std::collections::HashSet::new();
        for e in &entries {
            assert!(seen.insert(e.path), "{} twice", e.path);
            let parent = e.path.rsplit_once('/').map_or("", |(p, _)| p);
            assert!(parent.is_empty() || seen.contains(parent), "{}", e.path);
            assert!(e.path.len() <= 506, "{}", e.path);
        }
        // The listing of `/etc` lies in the live layer and in 00, the directories in the live
        // layer, and the ones the probe does not rename in 01 too.
        assert_eq!(under("/.layers/02/etc/"), STEPS_LISTED);
        assert_eq!(under("/.layers/00/etc/"), STEPS_LISTED);
        for d in ["d00", "d01"] {
            assert_eq!(under(&format!("/.layers/02/{d}/")), 1024);
            assert_eq!(under(&format!("/.layers/01/{d}/")), 0);
        }
        assert_eq!(under("/.layers/01/d02/"), 1024);
        let deep = entries
            .iter()
            .find(|e| e.path.ends_with("/a/f"))
            .expect("the file at the end of the chain");
        assert_eq!(deep.path.len(), 11 + 2 * STEPS_CHAIN + 2);
        assert_eq!(deep.bytes, Some(STEPS_DEEP_BYTES));
    }

    /// The scale volume is made on a disk of the size of the probe's (`layer_steps::DISK_BYTES`),
    /// with the deepest path the volume holds and the directories at its limit of entries.
    #[test]
    fn the_scale_volume_is_made_on_a_disk_of_the_probes_size() {
        let path = temp("steps");
        let made = make_layer_steps_volume(&path, crate::layer_steps::DISK_BYTES);
        let _ = std::fs::remove_file(&path);
        made.unwrap();
    }

    /// The volume of the measurement keeps room in the live `/etc` for the names the boot script
    /// makes (issue 832) and the same number of names as the scale volume.
    #[test]
    fn the_measurement_volume_leaves_room_in_etc_for_the_boot() {
        let entries = layer_measure_entries();
        let under = |dir: &str| entries.iter().filter(|e| e.path.starts_with(dir)).count();
        assert_eq!(
            under("/.layers/02/etc/"),
            proto_data::DIR_ENTRIES_MAX - MEASURE_BOOT_ROOM
        );
        const _: () = assert!(MEASURE_BOOT_ROOM >= 6, "three .new files and three results");
        assert_eq!(
            under("/.layers/02/"),
            STEPS_NAMES + STEPS_MARKS + STEPS_MK2_MARKS
        );
    }

    #[test]
    fn sizes_are_parsed() {
        assert_eq!(parse_size("2G"), Ok(2 << 30));
        assert_eq!(parse_size("64M"), Ok(64 << 20));
        assert_eq!(parse_size("33554432"), Ok(32 << 20));
        assert!(parse_size("1M").is_err());
        assert!(parse_size("x").is_err());
        assert!(parse_size("20000001").is_err());
    }

    #[test]
    fn the_image_mounts_without_being_formatted_again_and_is_the_same_every_time() {
        let (a, b) = (temp("a"), temp("b"));
        assert_eq!(make(&a, 64 << 20), Ok(Did::Partitioned));
        assert_eq!(make(&b, 64 << 20), Ok(Did::Partitioned));
        assert!(
            std::fs::read(&a).unwrap() == std::fs::read(&b).unwrap(),
            "two runs differ"
        );
        // The first boot on EC2 runs `volume::open` on this file: it mounts, and nothing is formatted
        // or partitioned.
        let mut state = Storage::boxed();
        let (mut fs, did, part) =
            volume::open(FileDevice::open(&a).unwrap(), &mut state, 1).unwrap();
        assert_eq!(did, Did::Mounted);
        assert_eq!(part.kind, datafs::gpt::TYPE_DATA);
        assert!(part.attributes & datafs::gpt::FORMATTED != 0);
        // A file written and kept, as the key of the host is.
        let f = fs
            .open(b"/key", datafs::Open::WRITE.with(datafs::Open::CREATE))
            .unwrap();
        fs.write(f, b"kept").unwrap();
        fs.sync(f).unwrap();
        fs.close(f).unwrap();
        fs.unmount().unwrap();
        drop(fs);
        let mut state = Storage::boxed();
        let (mut fs, did, _) = volume::open(FileDevice::open(&a).unwrap(), &mut state, 2).unwrap();
        assert_eq!(did, Did::Mounted);
        assert_eq!(fs.stat(b"/key").unwrap().size, 4);
        fs.unmount().unwrap();
        drop(fs);
        let _ = (std::fs::remove_file(&a), std::fs::remove_file(&b));
    }

    #[test]
    fn a_filled_volume_has_what_the_profile_says_and_no_attribute_on_any_entry() {
        let path = temp("fill");
        let profile = Profile {
            small_dirs: 2,
            small_per: 3,
            small_bytes: 5000,
            big: 2,
            big_bytes: 200_000,
            listed: 7,
            empty: 4,
        };
        make_filled(&path, 64 << 20, profile).unwrap();
        let mut state = Storage::boxed();
        let (mut fs, did, _) =
            volume::open(FileDevice::open(&path).unwrap(), &mut state, 1).unwrap();
        assert_eq!(did, Did::Mounted);
        assert_eq!(fs.stat(b"/small/d1/f2").unwrap().size, 5000);
        assert_eq!(fs.stat(b"/big/b1").unwrap().size, 200_000);
        assert_eq!(fs.stat(b"/rd/r6").unwrap().size, 0);
        assert!(fs.stat(b"/rm/e3").is_ok());
        assert!(fs.stat(b"/rm/e4").is_err());
        // The layout of an older release: no attribute of the version-3 service (the record 0x70, the
        // format mark 0x66, the counter 0x69) on the root or on an entry.
        for path in [&b"/"[..], b"/small", b"/small/d0/f0", b"/big/b0", b"/rm/e0"] {
            for kind in [0x70u8, 0x66, 0x69] {
                let mut out = [0u8; 64];
                assert!(
                    fs.getattr(path, kind, &mut out).is_err(),
                    "{path:?} has attribute {kind:#x}"
                );
            }
        }
        fs.unmount().unwrap();
        drop(fs);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_volume_of_the_old_release_has_the_key_and_no_attribute_anywhere() {
        let path = temp("v051");
        let key = [0x42u8; 120];
        make_v051(&path, 64 << 20, &key).unwrap();
        let mut state = Storage::boxed();
        let (mut fs, did, _) =
            volume::open(FileDevice::open(&path).unwrap(), &mut state, 1).unwrap();
        assert_eq!(did, Did::Mounted);
        assert_eq!(fs.stat(KEY_PATH.as_bytes()).unwrap().size, 120);
        let file = fs.open(KEY_PATH.as_bytes(), datafs::Open::READ).unwrap();
        let mut back = [0u8; 200];
        assert_eq!(fs.read(file, &mut back).unwrap(), 120);
        assert_eq!(back[..120], key);
        fs.close(file).unwrap();
        // The key is inline (inside the pair of /ssh), as the 0.5.1 service left it: the move-out of
        // the mount work has to find it.
        assert_eq!(fs.outline(KEY_PATH.as_bytes(), true), Ok(true));
        for entry in [&b"/"[..], b"/ssh", KEY_PATH.as_bytes()] {
            for kind in [0x70u8, 0x66, 0x69] {
                let mut out = [0u8; 64];
                assert!(fs.getattr(entry, kind, &mut out).is_err());
            }
        }
        fs.unmount().unwrap();
        drop(fs);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_fill_profile_fits_the_data_partition_of_its_disk_with_a_margin() {
        // The partition the layout makes on the disk of the fill, in bytes.
        let layout = datafs::gpt::default_layout(FILL_DISK / SECTOR as u64).unwrap();
        let data = (layout[1].last - layout[1].first + 1) * SECTOR as u64;
        assert!(data > 1000 << 20, "the data partition is {data} bytes");
        // File data takes at most 80 % of the partition: the rest is the pairs of metadata, the
        // skip pointers of large files, the reserve of 64 blocks and the room the probe's own
        // writes (8 MiB) and removals need.
        let fill = FILL_1G.data_bytes();
        assert!(fill * 100 <= data * 80, "{fill} bytes of {data}");
        // And the probe's removals (24 files of 16 MiB) are over a sixteenth of the partition.
        assert!(24 * (16 << 20) > data / 16);
    }

    #[test]
    fn the_posix_volume_carries_the_records_the_c_probe_expects() {
        use datafs::attr::{ATTR_COUNTER_TYPE, ATTR_FORMAT_TYPE, ATTR_TYPE, Attr, VOLUME_FORMAT};
        let path = temp("posix");
        make_posix_volume(&path, 64 << 20).unwrap();
        let mut state = Storage::boxed();
        let (mut fs, did, _) =
            volume::open(FileDevice::open(&path).unwrap(), &mut state, 1).unwrap();
        assert_eq!(did, Did::Mounted);
        let record = |fs: &mut datafs::Fs<'_, datafs::Window<FileDevice>>, p: &[u8]| {
            let mut out = [0u8; 64];
            let n = fs.getattr(p, ATTR_TYPE, &mut out).unwrap();
            Attr::from_bytes(&out[..n]).unwrap()
        };
        let root = record(&mut fs, b"/");
        assert_eq!((root.mode, root.uid, root.ino), (0o755, 0, 1));
        let mut mark = [0u8; 4];
        assert_eq!(fs.getattr(b"/", ATTR_FORMAT_TYPE, &mut mark).unwrap(), 4);
        assert_eq!(u32::from_le_bytes(mark), VOLUME_FORMAT);
        let mut counter = [0u8; 8];
        assert_eq!(
            fs.getattr(b"/", ATTR_COUNTER_TYPE, &mut counter).unwrap(),
            8
        );
        let mine = record(&mut fs, b"/mine");
        assert_eq!((mine.uid, mine.gid, mine.mode), (1000, 100, 0o640));
        assert_eq!(record(&mut fs, b"/hidden").mode, 0o700);
        assert_eq!(record(&mut fs, b"/hidden/inside").uid, 2000);
        assert_eq!(fs.stat(b"/pub").unwrap().size, 5000);
        // The numbers are distinct and under the counter, every entry has one.
        let mut seen = std::collections::BTreeSet::new();
        for entry in posix_volume_entries() {
            let ino = record(&mut fs, entry.path.as_bytes()).ino;
            assert!(
                ino >= 2 && ino < u64::from_le_bytes(counter),
                "{}",
                entry.path
            );
            assert!(seen.insert(ino), "{} repeats {ino}", entry.path);
        }
        // The bytes are the pattern the C probe computes.
        let file = fs.open(b"/dir/b", datafs::Open::READ).unwrap();
        let mut got = [0u8; 16];
        assert_eq!(fs.read(file, &mut got).unwrap(), 11);
        assert_eq!(got[3], 3 + 5);
        fs.close(file).unwrap();
        fs.unmount().unwrap();
        drop(fs);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_file_that_grew_is_relocated_by_the_same_code() {
        let a = temp("grown");
        make(&a, 64 << 20).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&a).unwrap();
        file.set_len(128 << 20).unwrap();
        drop(file);
        let mut state = Storage::boxed();
        let (mut fs, did, _) = volume::open(FileDevice::open(&a).unwrap(), &mut state, 1).unwrap();
        assert_eq!(did, Did::Relocated);
        fs.unmount().unwrap();
        drop(fs);
        let mut state = Storage::boxed();
        let (_, did, _) = volume::open(FileDevice::open(&a).unwrap(), &mut state, 1).unwrap();
        assert_eq!(did, Did::Mounted);
        let _ = std::fs::remove_file(&a);
    }
}
