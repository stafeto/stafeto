// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The volume: littlefs behind a safe interface. Files and directories are slots of the volume's own
//! table (`File`, `Dir`); the error codes are littlefs's, which are the errno of Linux with a minus.

use crate::chain::{CHAIN_MAX, Chain, components, prefix_len};
use crate::{BLOCK, BLOCK_SECTORS, BLOCKS_MIN, DIRS, Device, FILES, NAME_MAX, SECTOR};
use core::ffi::{c_char, c_int, c_void};
use core::fmt;

/// The longest path the interface takes, in bytes (the file service's `MAX_PATH`).
pub const PATH_MAX: usize = 511;
/// The most blocks of a volume the allocator's window covers: one bit for each, in 128 KiB (4 GiB).
/// A larger volume would walk the tree on every STATFS and every wrap of the allocator, so
/// `volume::open` refuses it.
pub const BLOCKS_MAX: u64 = 1 << 20;
/// The blocks of the cache of metadata blocks (`csrc/glue.c`: 128 sets of 4 ways), each of 4 KiB.
pub const CACHE_BLOCKS: usize = 512;
/// The blocks of the cache of file data blocks (`csrc/glue.c`: 64 sets of 4 ways), each of 4 KiB.
pub const DATA_CACHE_BLOCKS: usize = 256;
/// The bytes of memory a volume uses at most (`Storage`); the C structure is checked against it.
/// The cache of metadata blocks is 2 MiB of it (512 pages) and the cache of file data blocks 1 MiB
/// (256 pages): the two terms with `CACHE_BLOCKS` and `DATA_CACHE_BLOCKS`. The last term, 8 KiB, is
/// the labels of both shares (a block number and a stamp of 4 bytes for each slot: 4 KiB for the 512
/// slots of metadata and 2 KiB for the 256 slots of data) and 2 KiB for the clocks, counters and flags
/// of the C side. Of the terms in KiB, the 448 are the open files and directories of the limits FILES
/// 128 and DIRS 32 (about 4.3 KiB for a file: the cache of 4 KiB, the littlefs file, its attribute; the
/// state of the C side grew by 187,016 bytes with them and the larger tables). The two 128 KiB are the
/// allocator's window and, for a walk that is stopped (stafeto#683), the second window it keeps while
/// the walk runs. The last 48 KiB are the map of predecessors of the list of metadata pairs
/// (`PRED_CELLS` cells of 12 bytes in `csrc/glue.c`).
pub const STORAGE_BYTES: usize = (56 + 68 + 128 + 128 + 48 + 448 + 48) * 1024
    + (CACHE_BLOCKS + DATA_CACHE_BLOCKS) * 4096
    + 8 * 1024;

/// What the two caches under littlefs have counted since the setup: the reads each answered, the
/// blocks each took in, and every call of the device's read function (the ones the caches answered
/// included), so `calls - meta_hits - data_hits` is the reads that reached the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub meta_hits: u32,
    pub meta_loads: u32,
    pub data_hits: u32,
    pub data_loads: u32,
    pub calls: u32,
}

impl CacheStats {
    /// The reads that went to the device.
    pub fn device_reads(&self) -> u32 {
        // The counters are 32 bits wide in the C code and wrap; the differences stay right.
        self.calls
            .wrapping_sub(self.meta_hits)
            .wrapping_sub(self.data_hits)
    }
}

unsafe extern "C" {
    fn datafs_create(
        d: *mut c_void,
        ctx: *mut c_void,
        path: *const c_char,
        flags: c_int,
        kind: u8,
        buffer: *const u8,
        size: u32,
    ) -> c_int;
    fn datafs_state_size() -> usize;
    fn datafs_state_align() -> usize;
    fn datafs_files() -> c_int;
    fn datafs_dirs() -> c_int;
    fn datafs_setup(d: *mut c_void, blocks: u32);
    fn datafs_format(d: *mut c_void, ctx: *mut c_void) -> c_int;
    fn datafs_mount(d: *mut c_void, ctx: *mut c_void) -> c_int;
    fn datafs_unmount(d: *mut c_void, ctx: *mut c_void) -> c_int;
    fn datafs_used(d: *mut c_void, ctx: *mut c_void) -> i64;
    fn datafs_pairs(d: *mut c_void, ctx: *mut c_void, out: *mut u32) -> c_int;
    fn datafs_outline(d: *mut c_void, ctx: *mut c_void, path: *const c_char, dry: c_int) -> c_int;
    fn datafs_set_inline(d: *mut c_void, max: u32);
    fn datafs_file_inline(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> c_int;
    fn datafs_open(d: *mut c_void, ctx: *mut c_void, path: *const c_char, flags: c_int) -> c_int;
    fn datafs_close(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> c_int;
    fn datafs_read(d: *mut c_void, ctx: *mut c_void, slot: c_int, buf: *mut u8, size: u32) -> i64;
    fn datafs_write(
        d: *mut c_void,
        ctx: *mut c_void,
        slot: c_int,
        buf: *const u8,
        size: u32,
    ) -> i64;
    fn datafs_sync(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> c_int;
    fn datafs_seek(
        d: *mut c_void,
        ctx: *mut c_void,
        slot: c_int,
        offset: i32,
        whence: c_int,
    ) -> i64;
    fn datafs_tail(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> i64;
    fn datafs_flush_step(d: *mut c_void, ctx: *mut c_void, slot: c_int, blocks: u32) -> c_int;
    fn datafs_commit_failed(d: *const c_void) -> c_int;
    fn datafs_attach(d: *mut c_void, ctx: *mut c_void, slot: c_int, path: *const c_char) -> c_int;
    fn datafs_truncate(d: *mut c_void, ctx: *mut c_void, slot: c_int, size: u32) -> c_int;
    fn datafs_size(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> i64;
    fn datafs_mkdir(d: *mut c_void, ctx: *mut c_void, path: *const c_char) -> c_int;
    fn datafs_mkdir_attr(
        d: *mut c_void,
        ctx: *mut c_void,
        path: *const c_char,
        kind: u8,
        data: *const u8,
        size: u32,
    ) -> c_int;
    fn datafs_remove(d: *mut c_void, ctx: *mut c_void, path: *const c_char) -> c_int;
    fn datafs_rename(
        d: *mut c_void,
        ctx: *mut c_void,
        from: *const c_char,
        to: *const c_char,
    ) -> c_int;
    fn datafs_stat(
        d: *mut c_void,
        ctx: *mut c_void,
        path: *const c_char,
        kind: *mut u8,
        size: *mut u32,
        name: *mut u8,
    ) -> c_int;
    fn datafs_opendir(d: *mut c_void, ctx: *mut c_void, path: *const c_char) -> c_int;
    fn datafs_opendir_pair(d: *mut c_void, ctx: *mut c_void, pair0: u32, pair1: u32) -> c_int;
    fn datafs_closedir(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> c_int;
    fn datafs_readdir(
        d: *mut c_void,
        ctx: *mut c_void,
        slot: c_int,
        kind: *mut u8,
        size: *mut u32,
        name: *mut u8,
    ) -> c_int;
    fn datafs_rewinddir(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> c_int;
    fn datafs_tell_dir(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> i64;
    fn datafs_seek_dir(d: *mut c_void, ctx: *mut c_void, slot: c_int, off: u32) -> c_int;
    fn datafs_getattr(
        d: *mut c_void,
        ctx: *mut c_void,
        path: *const c_char,
        kind: u8,
        buffer: *mut u8,
        size: u32,
    ) -> c_int;
    fn datafs_setattr(
        d: *mut c_void,
        ctx: *mut c_void,
        path: *const c_char,
        kind: u8,
        buffer: *const u8,
        size: u32,
    ) -> c_int;
    fn datafs_removeattr(d: *mut c_void, ctx: *mut c_void, path: *const c_char, kind: u8) -> c_int;
    fn datafs_walk(d: *mut c_void, ctx: *mut c_void) -> c_int;
    fn datafs_pred_pairs(d: *const c_void) -> i64;
    fn datafs_window_blocks(d: *const c_void) -> u32;
    fn datafs_window_state(d: *const c_void, out: *mut u32);
    fn datafs_window_free(d: *const c_void) -> i64;
    fn datafs_cache_stats(d: *const c_void, out: *mut u32);
    #[cfg(test)]
    fn datafs_cache_held(d: *const c_void, out: *mut u32);
}

#[cfg(any(test, feature = "pred-check"))]
unsafe extern "C" {
    fn datafs_set_pred_check(d: *mut c_void, on: i32) -> i32;
}

// The host measurements (`tests_scale`): the window of the allocator at another size, the erase
// count and a file opened with an attribute in its configuration.
#[cfg(any(test, feature = "break-datafs-create-record-kept"))]
unsafe extern "C" {
    fn datafs_open_attr(
        d: *mut c_void,
        ctx: *mut c_void,
        path: *const c_char,
        flags: c_int,
        kind: u8,
        buffer: *const u8,
        size: u32,
    ) -> c_int;
}

#[cfg(test)]
unsafe extern "C" {
    fn datafs_set_lookahead(d: *mut c_void, buffer: *mut u8, size: u32);
    fn datafs_set_orphan_table(d: *mut c_void, on: i32);
    fn datafs_set_pred_map(d: *mut c_void, on: i32);
    fn datafs_set_pred_cells(d: *mut c_void, cells: u32);
    fn datafs_pred_state(d: *const c_void, out: *mut u32);
    fn datafs_set_bad_prog(d: *mut c_void, n: u32);
    fn datafs_pred_poison(d: *mut c_void) -> i32;
    fn datafs_set_orphan_cells(d: *mut c_void, cells: u32);
    fn datafs_set_block_cycles(d: *mut c_void, cycles: i32);
    fn datafs_set_ctz_hints(d: *mut c_void, hints: u32);
    fn datafs_set_trust_prog(d: *mut c_void, on: u32);
    fn datafs_set_cache(d: *mut c_void, on: u32);
    fn datafs_set_data_cache(d: *mut c_void, on: u32);
    fn datafs_erases(d: *const c_void) -> u32;
}

/// The device of the volume as the C side calls back: `ctx` is a pointer to a `&mut dyn Device`
/// that `Fs::call` makes for the length of one call.
type Ctx = *mut c_void;

/// # Safety
/// Called by littlefs with the context of the running call and a buffer of `size` bytes.
#[unsafe(no_mangle)]
unsafe extern "C" fn datafs_rs_read(
    ctx: Ctx,
    block: u32,
    off: u32,
    buffer: *mut u8,
    size: u32,
) -> c_int {
    // SAFETY: `ctx` is the `&mut &mut dyn Device` of the call that is running; the buffer is the
    // size littlefs names.
    let (device, out) = unsafe {
        (
            &mut *(ctx as *mut &mut dyn Device),
            core::slice::from_raw_parts_mut(buffer, size as usize),
        )
    };
    if !(off as usize).is_multiple_of(SECTOR) || !(size as usize).is_multiple_of(SECTOR) {
        return Error::Io.code();
    }
    let sector = u64::from(block) * BLOCK_SECTORS + u64::from(off) / SECTOR as u64;
    match device.read(sector, out) {
        Ok(()) => 0,
        Err(_) => Error::Io.code(),
    }
}

/// # Safety
/// As `datafs_rs_read`.
#[unsafe(no_mangle)]
unsafe extern "C" fn datafs_rs_prog(
    ctx: Ctx,
    block: u32,
    off: u32,
    buffer: *const u8,
    size: u32,
) -> c_int {
    // SAFETY: as above.
    let (device, data) = unsafe {
        (
            &mut *(ctx as *mut &mut dyn Device),
            core::slice::from_raw_parts(buffer, size as usize),
        )
    };
    if !(off as usize).is_multiple_of(SECTOR) || !(size as usize).is_multiple_of(SECTOR) {
        return Error::Io.code();
    }
    let sector = u64::from(block) * BLOCK_SECTORS + u64::from(off) / SECTOR as u64;
    match device.write(sector, data) {
        Ok(()) => 0,
        Err(_) => Error::Io.code(),
    }
}

/// The stop and yield points of a walk for a read the cache answered (`Device::checkpoint`).
///
/// # Safety
/// As `datafs_rs_read`.
#[unsafe(no_mangle)]
unsafe extern "C" fn datafs_rs_check(ctx: Ctx) -> c_int {
    // SAFETY: as above.
    let device = unsafe { &mut *(ctx as *mut &mut dyn Device) };
    match device.checkpoint() {
        Ok(()) => 0,
        Err(_) => Error::Io.code(),
    }
}

/// # Safety
/// As `datafs_rs_read`.
#[unsafe(no_mangle)]
unsafe extern "C" fn datafs_rs_sync(ctx: Ctx) -> c_int {
    #[cfg(feature = "break-datafs-sync")]
    {
        let _ = ctx;
        return 0;
    }
    #[cfg(not(feature = "break-datafs-sync"))]
    {
        // SAFETY: as above.
        let device = unsafe { &mut *(ctx as *mut &mut dyn Device) };
        match device.flush() {
            Ok(()) => 0,
            Err(_) => Error::Io.code(),
        }
    }
}

/// The memory of a volume: littlefs's state, its caches and the buffers of the open files. Static in
/// the service; the volume takes it for as long as it lives.
#[repr(C, align(16))]
pub struct Storage([u8; STORAGE_BYTES]);

impl Storage {
    pub const fn new() -> Self {
        Self([0; STORAGE_BYTES])
    }
}

#[cfg(any(test, feature = "model"))]
extern crate std;

#[cfg(any(test, feature = "model"))]
impl Storage {
    /// A volume's memory on the heap, made in place (a `Storage` is large, and a host test thread
    /// has a small stack): for the tests and the host tools.
    pub fn boxed() -> std::boxed::Box<Storage> {
        let layout = core::alloc::Layout::new::<Storage>();
        // SAFETY: the layout is that of `Storage`, whose every bit pattern is valid (a zeroed
        // array), and the box owns the block the global allocator made for that layout.
        unsafe {
            let at = std::alloc::alloc_zeroed(layout).cast::<Storage>();
            if at.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            std::boxed::Box::from_raw(at)
        }
    }
}

impl Default for Storage {
    fn default() -> Self {
        Self::new()
    }
}

/// An error of the volume: the errno of Linux that littlefs's codes stand for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The device failed (EIO).
    Io,
    /// The volume is damaged, or holds no littlefs (EILSEQ in the files service; 84 here).
    Corrupt,
    NoEntry,
    /// No attribute of that kind (ENODATA).
    NoAttr,
    Exists,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    BadDescriptor,
    TooBig,
    Invalid,
    NoSpace,
    NoMemory,
    NameTooLong,
    /// Any other code of littlefs, with its value.
    Other(i32),
}

impl Error {
    pub const fn code(self) -> i32 {
        match self {
            Self::Io => -5,
            Self::Corrupt => -84,
            Self::NoEntry => -2,
            Self::NoAttr => -61,
            Self::Exists => -17,
            Self::NotDirectory => -20,
            Self::IsDirectory => -21,
            Self::NotEmpty => -39,
            Self::BadDescriptor => -9,
            Self::TooBig => -27,
            Self::Invalid => -22,
            Self::NoSpace => -28,
            Self::NoMemory => -12,
            Self::NameTooLong => -36,
            Self::Other(code) => code,
        }
    }

    pub const fn from_code(code: i32) -> Self {
        match code {
            -5 => Self::Io,
            -84 => Self::Corrupt,
            -2 => Self::NoEntry,
            -61 => Self::NoAttr,
            -17 => Self::Exists,
            -20 => Self::NotDirectory,
            -21 => Self::IsDirectory,
            -39 => Self::NotEmpty,
            -9 => Self::BadDescriptor,
            -27 => Self::TooBig,
            -22 => Self::Invalid,
            -28 => Self::NoSpace,
            -12 => Self::NoMemory,
            -36 => Self::NameTooLong,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "littlefs error {}", self.code())
    }
}

type Res<T> = Result<T, Error>;

fn check(code: c_int) -> Res<c_int> {
    if code < 0 {
        Err(Error::from_code(code))
    } else {
        Ok(code)
    }
}

fn check64(code: i64) -> Res<u64> {
    if code < 0 {
        Err(Error::from_code(code as i32))
    } else {
        Ok(code as u64)
    }
}

/// The flags of `open`, littlefs's (the values of `lfs_open_flags`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Open(pub u32);

impl Open {
    pub const READ: Open = Open(1);
    pub const WRITE: Open = Open(2);
    pub const READ_WRITE: Open = Open(3);
    pub const CREATE: Open = Open(0x0100);
    pub const EXCLUSIVE: Open = Open(0x0200);
    pub const TRUNCATE: Open = Open(0x0400);
    pub const APPEND: Open = Open(0x0800);

    pub const fn with(self, other: Open) -> Open {
        Open(self.0 | other.0)
    }

    pub const fn writes(self) -> bool {
        self.0 & 2 != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Whence {
    Set = 0,
    Current = 1,
    End = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    File,
    Directory,
}

/// What `stat` says of a path: its kind and, for a file, its size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    pub kind: Kind,
    pub size: u32,
}

/// One entry of a directory.
#[derive(Clone, Copy)]
pub struct Entry {
    pub kind: Kind,
    pub size: u32,
    name: [u8; NAME_MAX + 1],
    len: usize,
}

impl Entry {
    pub fn name(&self) -> &[u8] {
        &self.name[..self.len]
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("name", &core::str::from_utf8(self.name()).unwrap_or("?"))
            .finish()
    }
}

/// An open file: the slot in the volume's table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct File(pub u8);

/// The place of a step in the lists of an open file that the walk counts (`Fs::walk_file`), laid
/// out as `struct lfs_walk_cursor`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WalkCursor {
    started: u32,
    lists: u32,
    head: [u32; 2],
    index: [u32; 2],
}

/// An open directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dir(pub u8);

/// A path as the C string littlefs takes.
struct CPath {
    bytes: [u8; PATH_MAX + 1],
}

impl CPath {
    fn new(path: &[u8]) -> Res<Self> {
        if path.len() > PATH_MAX {
            return Err(Error::NameTooLong);
        }
        if path.contains(&0) {
            return Err(Error::Invalid);
        }
        let mut bytes = [0; PATH_MAX + 1];
        bytes[..path.len()].copy_from_slice(path);
        Ok(Self { bytes })
    }

    fn ptr(&self) -> *const c_char {
        self.bytes.as_ptr().cast()
    }
}

/// A volume over a device.
pub struct Fs<'a, D: Device> {
    device: D,
    state: &'a mut Storage,
    blocks: u32,
    mounted: bool,
    freed: u64,
    /// The pairs of the directories along the paths of a stepped walk (`chain`): two chains, one
    /// for each path of a job that names two.
    chains: [Chain; 2],
    /// The device reads the next call may make (`budget_reads`): a call that would read more ends
    /// with an I/O error (a walk that only reads leaves the volume as it was).
    budget: Option<u32>,
    /// Whether the last call stopped at the end of its budget.
    budget_spent: bool,
    /// The device reads of the last step of a walk in steps (`walk_chain`).
    walk_used: u32,
    /// The chain a walk of `path_attrs_chain` may take its hint from, and the deepest directory it
    /// may begin at.
    chain_slot: usize,
    chain_limit: usize,
    /// The count of relocations of pairs (`lfs->relocations`) the chains were made under: a chain is
    /// right only while the count is the same, since a commit that relocates a directory's pair
    /// succeeds and the chain would keep the pair that no longer holds the directory.
    chains_at: u32,
    /// Tests: STATFS walks the volume itself when the window is empty, as the tests written before the
    /// walk in steps expect; the tests of the walk in steps turn it off.
    #[cfg(test)]
    pub(crate) lazy_walk: bool,
    #[cfg(test)]
    pub(crate) fail_after_truncate: bool,
    /// The syncs of a file that answer NoSpace from now on, for the tests.
    #[cfg(test)]
    pub(crate) syncs_without_room: u32,
    /// The record of the window on the volume says it is clean (the window was saved at a clean
    /// stop and no change has been made since the mount): the first change marks it dirty first.
    window_clean: bool,
    /// A walk of the volume runs beside the changes (`walk_begin_live`): the window in use stays the
    /// allocator's until the walk ends, every block handed out is marked in the bits the walk builds,
    /// and the removals and moves of entries make the walk start its pass again.
    live_walk: bool,
    /// The times the live walk met a stale place and started its pass again, and the blocks freed
    /// when it began (what is freed meanwhile is counted after it).
    live_rewinds: u32,
    freed_at_live_begin: u64,
    /// What a walk could gain when the last walk beside the changes ended: the next one waits until
    /// the gain has grown by the threshold of an early start from there.
    live_gain_after: u64,
    /// The blocks free in the window when it was last made whole (a walk, a restore): what the
    /// allocator has handed out since is the difference, which `next` cannot say (it also counts the
    /// used blocks it skipped).
    free_at_window: Option<u64>,
    /// The restarts of the walk beside the changes, by cause: a rename (the whole pass), a stale
    /// place of the directory it stood in (that directory), a stale place after that again (the
    /// whole pass). `live_prep` holds the walk's first step back until the caller says the files
    /// that were open are synced. `live_dir_tries` counts the directory restarts in a row.
    live_restarts: [u32; 3],
    live_dir_tries: u32,
    live_prep: bool,
    last_restarts: [u32; 3],
}

/// The reads a look through a directory of one pair takes: a step of the walk with less of its
/// budget left begins no other directory (`Fs::walk_chain`).
const LOOK_SLACK: u32 = 4;

/// A device that lets `left` reads through and fails the next: the budget of a step.
struct Limited<'x> {
    inner: &'x mut dyn Device,
    left: &'x mut u32,
    spent: &'x mut bool,
}

impl Device for Limited<'_> {
    fn sectors(&self) -> u64 {
        self.inner.sectors()
    }
    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), crate::DeviceError> {
        if *self.left == 0 {
            *self.spent = true;
            return Err(crate::DeviceError);
        }
        *self.left -= 1;
        self.inner.read(sector, out)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), crate::DeviceError> {
        self.inner.write(sector, data)
    }
    fn flush(&mut self) -> Result<(), crate::DeviceError> {
        self.inner.flush()
    }
    fn walk_marks(&mut self, on: bool) {
        self.inner.walk_marks(on);
    }
    fn checkpoint(&mut self) -> Result<(), crate::DeviceError> {
        self.inner.checkpoint()
    }
}

#[cfg(any(test, feature = "pred-check"))]
impl<D: Device> Fs<'_, D> {
    /// The check of the map of predecessors against a walk of the list after every commit (a
    /// commit that finds a difference fails with CORRUPT), on or off; false when this build has no
    /// check (the release profile without the feature `pred-check`). It adds device reads.
    pub fn set_pred_check(&mut self, on: bool) -> bool {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_pred_check(self.state.0.as_mut_ptr().cast(), i32::from(on)) != 0 }
    }
}

impl<'a, D: Device> Fs<'a, D> {
    /// The volume over `device`, nothing read: `format` or `mount` comes next.
    pub fn new(device: D, state: &'a mut Storage) -> Res<Self> {
        // SAFETY: the functions only report constants of the C side.
        let ok = unsafe {
            datafs_state_size() <= STORAGE_BYTES
                && datafs_state_align() <= core::mem::align_of::<Storage>()
                && datafs_files() as usize == FILES
                && datafs_dirs() as usize == DIRS
        };
        let blocks = device.sectors() / BLOCK_SECTORS;
        if !ok || blocks < BLOCKS_MIN {
            return Err(Error::Invalid);
        }
        let blocks = u32::try_from(blocks).unwrap_or(u32::MAX);
        // SAFETY: `state` is writable memory of the size and alignment the checks above name.
        unsafe { datafs_setup(state.0.as_mut_ptr().cast(), blocks) };
        #[allow(unused_mut)]
        let mut fs = Self {
            device,
            state,
            blocks,
            mounted: false,
            freed: 0,
            chains: [Chain::EMPTY, Chain::EMPTY],
            budget: None,
            budget_spent: false,
            walk_used: 0,
            chain_slot: 0,
            chain_limit: 0,
            chains_at: 0,
            #[cfg(test)]
            lazy_walk: true,
            #[cfg(test)]
            fail_after_truncate: false,
            #[cfg(test)]
            syncs_without_room: 0,
            window_clean: false,
            live_walk: false,
            live_rewinds: 0,
            freed_at_live_begin: 0,
            live_gain_after: 0,
            free_at_window: None,
            live_restarts: [0; 3],
            live_dir_tries: 0,
            live_prep: false,
            last_restarts: [0; 3],
        };
        // The host tests check the map of predecessors against a walk after every commit when asked
        // (`DATAFS_PRED_CHECK=1 cargo test -p datafs`): the check adds device reads, so the tests that
        // count reads run without it by default.
        #[cfg(test)]
        if std::env::var_os("DATAFS_PRED_CHECK").is_some() {
            fs.set_pred_check(true);
        }
        // `DATAFS_PRED_MAP=0` runs the tests with the walk of the release (the figures of the
        // measurements before the map).
        #[cfg(test)]
        if std::env::var("DATAFS_PRED_MAP").is_ok_and(|v| v == "0") {
            fs.set_pred_map(false);
        }
        Ok(fs)
    }

    /// The blocks of the volume.
    pub fn blocks(&self) -> u64 {
        u64::from(self.blocks)
    }

    pub fn is_mounted(&self) -> bool {
        self.mounted
    }

    /// The device, for the tests that look at the medium.
    pub fn device(&mut self) -> &mut D {
        &mut self.device
    }

    pub fn into_device(self) -> D {
        self.device
    }

    /// The device and the memory of the volume, which a test sets up again for the next volume (a
    /// test that makes thousands of volumes would otherwise keep the memory of each).
    #[cfg(test)]
    pub(crate) fn into_parts(self) -> (D, &'a mut Storage) {
        (self.device, self.state)
    }

    fn call<R>(&mut self, f: impl FnOnce(*mut c_void, Ctx) -> R) -> R {
        if let Some(mut left) = self.budget {
            let mut spent = false;
            let mut limited = Limited {
                inner: &mut self.device,
                left: &mut left,
                spent: &mut spent,
            };
            let mut object: &mut dyn Device = &mut limited;
            let ctx = (&raw mut object).cast::<c_void>();
            let out = f(self.state.0.as_mut_ptr().cast(), ctx);
            self.budget = Some(left);
            self.budget_spent = spent;
            return out;
        }
        let mut object: &mut dyn Device = &mut self.device;
        let ctx = (&raw mut object).cast::<c_void>();
        f(self.state.0.as_mut_ptr().cast(), ctx)
    }

    /// The reads the next calls may make before one fails with an I/O error, or no limit (`None`);
    /// `budget_left` says how many are left. The calls that a budget ends are the walks that only
    /// read (`walk_chain`): a call that writes must run with no budget.
    pub fn set_budget(&mut self, reads: Option<u32>) {
        self.budget = reads;
        self.budget_spent = false;
    }

    /// The reads left of the budget, None with no budget.
    pub fn budget_left(&self) -> Option<u32> {
        self.budget
    }

    /// The device reads of the last step of a walk in steps (`walk_chain`).
    pub fn walk_used(&self) -> u32 {
        self.walk_used
    }

    /// Whether a call stopped at the end of the budget since it was set.
    pub fn budget_spent(&self) -> bool {
        self.budget_spent
    }

    /// Gives littlefs the hints for the next path calls: for each of `paths` (in the order of the
    /// calls) the deepest directory the chains know, at most `limit` deep. Clear them after the call.
    fn hints(&mut self, paths: &[&[u8]], limit: impl Fn(usize) -> usize) -> Option<usize> {
        self.hints_from(None, paths, limit)
    }

    /// `hints` from the chain `only`, when one is named, or from the deepest of all.
    fn hints_from(
        &mut self,
        only: Option<usize>,
        paths: &[&[u8]],
        limit: impl Fn(usize) -> usize,
    ) -> Option<usize> {
        self.unhint();
        self.check_relocations();
        let mut first = None;
        for (slot, path) in paths.iter().enumerate() {
            let comps = components(path);
            if comps < 2 || path.first() != Some(&b'/') {
                continue;
            }
            let best = self
                .chains
                .iter()
                .enumerate()
                .filter(|(i, _)| only.is_none_or(|only| only == *i))
                .filter_map(|(_, c)| c.hint(path, limit(comps)))
                .max_by_key(|h| h.0);
            let Some((depth, pair)) = best else {
                continue;
            };
            let Some(len) = prefix_len(path, depth) else {
                continue;
            };
            // SAFETY: the bytes are the path's and `len` is within them; the state is the one
            // `Fs::new` set up.
            unsafe {
                let hash = datafs_hint_hash(path.as_ptr().cast(), len as u32);
                datafs_set_hint(
                    self.state.0.as_mut_ptr().cast(),
                    slot as u32,
                    len as u32,
                    depth as u32,
                    hash,
                    pair[0],
                    pair[1],
                );
            }
            if slot == 0 {
                first = Some(depth);
            }
        }
        first
    }

    fn unhint(&mut self) {
        // SAFETY: as above.
        unsafe { datafs_clear_hints(self.state.0.as_mut_ptr().cast()) };
    }

    /// The pair the chain `slot` holds for the directory at `depth`, for the tests.
    #[cfg(test)]
    pub(crate) fn chain_pair(&self, slot: usize, depth: usize) -> Option<DirPair> {
        self.chains[slot].pair(depth).map(DirPair)
    }

    /// How many components of its path the chain `slot` still knows.
    pub fn chain_depth(&mut self, slot: usize) -> usize {
        self.check_relocations();
        self.chains[slot].known()
    }

    /// The chains made before a relocation of a pair are forgotten.
    fn check_relocations(&mut self) {
        // SAFETY: the state is the one `Fs::new` set up; the function reads a word.
        let now = unsafe { datafs_relocations(self.state.0.as_ptr().cast()) };
        if now != self.chains_at {
            self.clear_chains();
            self.chains_at = now;
        }
    }

    /// How many relocations of pairs the volume has made, for the tests.
    #[cfg(test)]
    pub(crate) fn relocations(&self) -> u32 {
        // SAFETY: as above.
        unsafe { datafs_relocations(self.state.0.as_ptr().cast()) }
    }

    /// Every chain is forgotten (a mount, a format, a failed change).
    pub fn clear_chains(&mut self) {
        for c in &mut self.chains {
            c.clear();
        }
    }

    /// No walk begins at the directory `path` or below it, for a directory whose record changed in
    /// a way a walk that begins below it would not see. `/` forgets every chain.
    pub(crate) fn forget_pairs_at(&mut self, path: &[u8]) {
        if path == b"/" {
            self.clear_chains();
        } else {
            self.cut_chains(path);
        }
    }

    /// The chains keep the directories above `path`: it was removed or moved.
    fn cut_chains(&mut self, path: &[u8]) {
        for c in &mut self.chains {
            c.cut(path);
        }
    }

    /// A call that changes the volume failed in a way that may have moved a pair (not a refusal
    /// of the name): the chains are not trusted.
    fn after_change<T>(&mut self, r: Res<T>) -> Res<T> {
        if matches!(r, Err(Error::Io | Error::Corrupt | Error::Other(_))) {
            self.clear_chains();
        }
        r
    }

    /// Writes an empty file system over the volume.
    pub fn format(&mut self) -> Res<()> {
        self.clear_chains();
        self.window_clean = false;
        self.live_walk = false;
        self.free_at_window = None;
        // SAFETY: the C side works inside `state`, calling back into the device `ctx` names.
        check(self.call(|d, ctx| unsafe { datafs_format(d, ctx) })).map(drop)
    }

    pub fn mount(&mut self) -> Res<()> {
        self.clear_chains();
        self.window_clean = false;
        self.live_walk = false;
        self.free_at_window = None;
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_mount(d, ctx) }))?;
        self.mounted = true;
        Ok(())
    }

    /// Closes the volume; the files must be closed first.
    pub fn unmount(&mut self) -> Res<()> {
        self.clear_chains();
        self.window_clean = false;
        self.live_walk = false;
        self.free_at_window = None;
        // SAFETY: as above.
        let result = check(self.call(|d, ctx| unsafe { datafs_unmount(d, ctx) }));
        self.mounted = false;
        result.map(drop)
    }

    /// The blocks in use.
    pub fn used_blocks(&mut self) -> Res<u64> {
        // SAFETY: as above.
        check64(self.call(|d, ctx| unsafe { datafs_used(d, ctx) }))
    }

    /// The metadata pairs of the volume and its directories (the pairs are the list `lfs_fs_pred` walks to find the pair before the one a
    /// removal takes out): about two reads for each pair.
    pub fn metadata_pairs(&mut self) -> Res<(u64, u64)> {
        let mut out = [0u32; 2];
        // SAFETY: as above; `out` holds the two words.
        check(self.call(|d, ctx| unsafe { datafs_pairs(d, ctx, out.as_mut_ptr()) }))?;
        Ok((u64::from(out[0]), u64::from(out[1])))
    }

    /// The metadata pairs of the volume from the map of predecessors, with no read of the device:
    /// `None` when the map is off or invalid (the count is then `metadata_pairs`, a walk of the
    /// list).
    pub fn pairs_from_map(&self) -> Option<u64> {
        // SAFETY: the state is the one `Fs::new` set up; the function reads three fields.
        u64::try_from(unsafe { datafs_pred_pairs(self.state.0.as_ptr().cast()) }).ok()
    }

    /// Whether the file at `path` is inline and not empty (`dry`), or, with `dry` false, moves such
    /// a file out to blocks of its own in one commit; true for such a file, false for any other (a
    /// file in a block, an empty file, a directory is an error).
    pub fn outline(&mut self, path: &[u8], dry: bool) -> Res<bool> {
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        // SAFETY: as above; the path is a C string that lives through the call.
        let r = self.call(|d, ctx| unsafe { datafs_outline(d, ctx, path.ptr(), c_int::from(dry)) });
        self.unhint();
        check(r).map(|n| n == 1)
    }

    /// Whether the open file is inline (its bytes inside the pair of its directory) and not empty.
    pub fn file_inline(&mut self, file: File) -> Res<bool> {
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_file_inline(d, ctx, c_int::from(file.0)) }))
            .map(|n| n == 1)
    }

    /// Walks the file system once and fills the allocator's window from it: every block the tree
    /// refers to is marked, the others are free. The walk reads, and writes only when it first repairs a half-done operation (a move or an orphan a failed commit left). A walk that ends with an error gives the window it found back, unless it wrote. The estimate of freed blocks
    /// starts again from 0. Make it where no operation is half done (between jobs).
    pub fn walk(&mut self) -> Res<()> {
        // A walk beside the changes keeps its bits where this one saves the window: it ends.
        self.walk_cancel();
        self.device.walk_marks(true);
        // SAFETY: as above.
        let done = check(self.call(|d, ctx| unsafe { datafs_walk(d, ctx) }));
        self.device.walk_marks(false);
        done?;
        self.freed = 0;
        self.live_gain_after = 0;
        self.free_at_window = Some(self.window_free());
        Ok(())
    }

    /// The allocator's window: its first block, the next block it hands out and its size in
    /// blocks. The next block goes back to 0 at each walk of the volume.
    pub fn window_state(&self) -> (u32, u32, u32) {
        let mut out = [0u32; 3];
        // SAFETY: reads fields of the state into three words.
        unsafe { datafs_window_state(self.state.0.as_ptr().cast(), out.as_mut_ptr()) };
        (out[0], out[1], out[2])
    }

    /// The free blocks the window still holds, counted from its bits: no device access.
    pub fn window_free(&self) -> u64 {
        // SAFETY: reads the window of the state.
        unsafe { datafs_window_free(self.state.0.as_ptr().cast()) as u64 }
    }

    /// The free blocks when the window knows them: it is filled with the whole volume and no walk
    /// is on; a short window would count too few. It reads no block and walks nothing, for the
    /// figures of STATS.
    pub fn free_known(&self) -> Option<u64> {
        // SAFETY: reads a field of the state.
        let capacity = u64::from(unsafe { datafs_window_blocks(self.state.0.as_ptr().cast()) });
        (capacity >= self.blocks()
            && u64::from(self.window_state().2) == self.blocks()
            && !self.walk_info().active)
            .then(|| self.window_free())
    }

    /// The blocks the volume is not using, without reading the device when the window holds the
    /// whole volume and has been filled by a walk: the bits of the window from the next block to
    /// its end. The count is exact right after a walk and after allocations; blocks given back
    /// since the walk are not seen, so it is never above the true free count. Before the first walk
    /// it makes the walk. A volume larger than the window (over 4 GiB) walks the tree on every
    /// call, as `used_blocks` does.
    pub fn free_blocks(&mut self) -> Res<u64> {
        // SAFETY: reads a field of the state.
        let capacity = u64::from(unsafe { datafs_window_blocks(self.state.0.as_ptr().cast()) });
        if capacity < self.blocks() {
            return Ok(self.blocks().saturating_sub(self.used_blocks()?));
        }
        // An empty window (after the mount, or after a walk that was stopped and had written) is
        // filled by the walk in steps, which the worker starts at once (`walk_begin`); until it ends
        // the free count is the lower bound of `walk_free`. The break
        // `break-datafs-statfs-walks` walks inside the call, as the service did.
        if self.window_state().2 == 0 {
            #[cfg(test)]
            let inside = self.lazy_walk;
            #[cfg(not(test))]
            let inside = false;
            if inside || cfg!(feature = "break-datafs-statfs-walks") {
                self.walk()?;
            } else {
                return Ok(self.walk_free());
            }
        }
        // A window that was filled in the middle of a request is as long as the checkpoint allowed
        // (shorter than the volume at times); its bits give a count that is low, never high, and the
        // worker walks again in the idle (`Fs::window_short`).
        Ok(self.window_free())
    }

    /// The free blocks while the window is empty: never more than there are. When the first pass of
    /// the walk in steps has ended it knows every block the tree claims (the pairs and the lists of
    /// the files, which the sizes of the files give with no read of their blocks), so the count is
    /// exact; before that nothing is known of the part of the tree not yet passed, and the count is
    /// total less used so far less everything not yet passed, which is 0.
    pub fn walk_free(&self) -> u64 {
        let info = self.walk_info();
        if info.active && info.pass == 0 {
            return 0;
        }
        if !info.active && self.window_state().2 == 0 {
            return 0;
        }
        self.blocks().saturating_sub(u64::from(info.claimed))
    }

    /// Saves the allocator's window in the record of the root, at a clean stop: the free runs of the
    /// window, with the blocks the allocator has handed out used and the next `SAVE_MARGIN` free
    /// blocks left out (the commit of the record takes its blocks from them), and the mark that
    /// the volume is clean. The longest `SAVE_RUNS` runs are kept when there are more, and the record
    /// says so (`Restored::truncated`). False when the window is not the whole volume (a walk is under
    /// way or none has been made): nothing is saved and the next mount walks.
    pub fn save_window(&mut self) -> Res<bool> {
        if self.window_state().2 as u64 != self.blocks() || self.walk_info().active {
            return Ok(false);
        }
        let mut record = [0u8; WINDOW_RECORD];
        let (mut runs, mut truncated) = ([0u32; 2 * SAVE_RUNS], 0u32);
        // SAFETY: `runs` holds `SAVE_RUNS` pairs of words; the state is the one `Fs::new` set up.
        let count = unsafe {
            datafs_window_extents(
                self.state.0.as_mut_ptr().cast(),
                runs.as_mut_ptr(),
                SAVE_RUNS as u32,
                SAVE_MARGIN,
                &mut truncated,
            )
        };
        if count < 0 {
            return Ok(false);
        }
        let count = count as usize;
        record[0] = WINDOW_VERSION;
        record[1] = 1;
        record[2] = u8::from(truncated != 0);
        record[3..7].copy_from_slice(&(self.blocks() as u32).to_le_bytes());
        record[7] = count as u8;
        for (k, word) in runs[..2 * count].iter().enumerate() {
            record[8 + 4 * k..12 + 4 * k].copy_from_slice(&word.to_le_bytes());
        }
        self.raw_setattr(b"/", ATTR_WINDOW, &record[..8 + 8 * count])?;
        self.window_clean = true;
        Ok(true)
    }

    /// Reads the record of the window the last clean stop left, and makes it the window when it is
    /// clean and fits this volume. `Restored::No` for a volume with no record, one that was not
    /// stopped clean (the mark is cleared by the first change after a mount) or a record that does
    /// not fit: the volume is then walked.
    pub fn restore_window(&mut self) -> Res<Restored> {
        let mut record = [0u8; WINDOW_RECORD];
        let n = match self.getattr(b"/", ATTR_WINDOW, &mut record) {
            Ok(n) => n,
            Err(Error::NoAttr | Error::NoEntry) => return Ok(Restored::No),
            Err(e) => return Err(e),
        };
        if n < 8 || record[0] != WINDOW_VERSION || record[1] != 1 {
            return Ok(Restored::No);
        }
        let blocks = u32::from_le_bytes(record[3..7].try_into().unwrap_or([0; 4]));
        let count = usize::from(record[7]);
        if u64::from(blocks) != self.blocks() || count > SAVE_RUNS || n != 8 + 8 * count {
            return Ok(Restored::No);
        }
        let mut runs = [0u32; 2 * SAVE_RUNS];
        for (k, word) in runs[..2 * count].iter_mut().enumerate() {
            *word = u32::from_le_bytes(record[8 + 4 * k..12 + 4 * k].try_into().unwrap_or([0; 4]));
        }
        // `break-datafs-window-ignored`: the whole volume is free whatever the record says.
        let (count, runs) = if cfg!(feature = "break-datafs-window-ignored") {
            let mut all = [0u32; 2 * SAVE_RUNS];
            all[1] = self.blocks() as u32;
            (1, all)
        } else {
            (count, runs)
        };
        // SAFETY: `runs` holds `count` pairs of words.
        let done = unsafe {
            datafs_window_import(
                self.state.0.as_mut_ptr().cast(),
                runs.as_ptr(),
                count as u32,
            )
        };
        if done != 0 {
            return Ok(Restored::No);
        }
        self.window_clean = true;
        self.free_at_window = Some(self.window_free());
        Ok(if record[2] != 0 {
            Restored::Truncated
        } else {
            Restored::Whole
        })
    }

    /// The record of the window is marked dirty before the first change after a mount that restored
    /// it: a stop that is not clean leaves the mark, and the next mount walks.
    fn ensure_dirty(&mut self) {
        if cfg!(feature = "break-datafs-window-clean-kept") {
            return;
        }
        if self.window_clean {
            self.window_clean = false;
            let _ = self.raw_setattr(b"/", ATTR_WINDOW, &[WINDOW_VERSION, 0]);
        }
    }

    /// `setattr` that marks nothing dirty.
    fn raw_setattr(&mut self, path: &[u8], kind: u8, data: &[u8]) -> Res<()> {
        let cpath = CPath::new(path)?;
        let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: as `setattr`.
        let r = self.call(|d, ctx| unsafe {
            datafs_setattr(d, ctx, cpath.ptr(), kind, data.as_ptr(), size)
        });
        check(r).map(drop)
    }

    /// Whether the record of the window is clean on the volume now.
    pub fn window_is_clean(&self) -> bool {
        self.window_clean
    }

    /// Starts the walk of the volume in steps (`walk_step`) for an empty window. The changes of the
    /// tree wait until it has ended.
    pub fn walk_begin(&mut self) {
        // SAFETY: the state is the one `Fs::new` set up.
        unsafe { datafs_walk_begin(self.state.0.as_mut_ptr().cast()) };
    }

    /// Starts a walk of the volume beside the changes (#632): the window in use stays the
    /// allocator's, the jobs go on between the steps (`walk_step`), every block handed out is marked
    /// in the bits the walk builds, and the window the walk makes replaces the old one when it ends.
    /// The files that are open must have been synced (`Server::begin_live_walk` does it): their
    /// blocks are in no entry of the tree yet.
    pub fn walk_begin_live(&mut self) {
        self.live_walk = true;
        self.live_rewinds = 0;
        self.live_restarts = [0; 3];
        self.live_dir_tries = 0;
        self.live_prep = true;
        self.freed_at_live_begin = self.freed;
        // SAFETY: the state is the one `Fs::new` set up.
        unsafe { datafs_walk_begin_live(self.state.0.as_mut_ptr().cast()) };
    }

    /// Counts the blocks of an open file that no entry names in the walk under way, with no
    /// commit, at most `reads` reads: whether more is left. `at` keeps the place between the calls.
    pub fn walk_file(&mut self, file: File, at: &mut WalkCursor, reads: u32) -> Res<bool> {
        // SAFETY: the state is the one `Fs::new` set up; the walk has begun; `at` is the layout of
        // `struct lfs_walk_cursor`.
        check(self.call(|d, ctx| unsafe {
            datafs_walk_file(d, ctx, c_int::from(file.0), core::ptr::from_mut(at), reads)
        }))
        .map(|more| more > 0)
    }

    /// Whether the device refused a part of a commit since the mount. What the disk has of that commit is
    /// known only to the next mount, so every later change answers `Io` and the tree in memory is not to be
    /// trusted: the volume has to be mounted again.
    pub fn commit_failed(&self) -> bool {
        // SAFETY: the state is the one `Fs::new` set up; only the flag is read.
        self.is_mounted() && unsafe { datafs_commit_failed(self.state.0.as_ptr().cast()) } != 0
    }

    /// Closes a file with nothing committed of what was written since its last sync.
    pub fn discard(&mut self, file: File) -> Res<()> {
        // SAFETY: the state is the one `Fs::new` set up.
        check(self.call(|d, ctx| unsafe { datafs_discard(d, ctx, c_int::from(file.0)) })).map(drop)
    }

    /// Ends a walk that is under way with no window made.
    pub fn walk_cancel(&mut self) {
        self.live_prep = false;
        if self.live_walk || self.walk_info().active {
            // SAFETY: as above.
            unsafe { datafs_walk_cancel(self.state.0.as_mut_ptr().cast()) };
        }
        self.live_walk = false;
    }

    /// What a walk could gain when the last walk beside the changes ended.
    pub fn live_gain_after(&self) -> u64 {
        self.live_gain_after
    }

    /// Whether a walk beside the changes is under way.
    pub fn walk_is_live(&self) -> bool {
        self.live_walk && self.walk_info().active
    }

    /// A rename: the live walk starts its pass again from the first pair (the blocks marked stay
    /// marked), since the entry may have moved from a part not yet walked into one that was.
    fn walk_entries_moved(&mut self) {
        if self.live_walk {
            self.live_restarts[0] += 1;
            // SAFETY: as above.
            unsafe { datafs_walk_rewind(self.state.0.as_mut_ptr().cast()) };
        }
    }

    /// The walk has restarted its pass for renames twice: a further rename waits for its end
    /// (WALKING), so that a steady stream of renames does not keep it from ending.
    pub fn walk_rename_blocked(&self) -> bool {
        self.live_walk && self.live_restarts[0] >= 2
    }

    /// The traversal of the walk may begin: the files that were open at its start are synced.
    pub fn walk_release(&mut self) {
        self.live_prep = false;
    }

    /// Whether the first step of the walk waits for the sync of the open files.
    pub fn walk_prepared(&self) -> bool {
        self.live_walk && self.live_prep
    }

    /// The restarts of the walk that ended last (or is under way), by cause: renames, directories,
    /// passes.
    pub fn walk_restarts(&self) -> [u32; 3] {
        if self.live_walk {
            self.live_restarts
        } else {
            self.last_restarts
        }
    }

    /// One step of the walk, reading at most `budget` blocks of the device.
    pub fn walk_step(&mut self, budget: u32) -> WalkStep {
        if self.live_walk && self.live_prep {
            return WalkStep::More;
        }
        self.set_budget(Some(budget));
        // SAFETY: as `walk`.
        let r = self.call(|d, ctx| unsafe { datafs_walk_step(d, ctx) });
        self.budget = None;
        match r {
            1 => {
                if self.live_walk {
                    self.last_restarts = self.live_restarts;
                    // What was freed while the walk ran is counted after it: a block freed after the
                    // walk marked it stays used until the next walk.
                    self.live_walk = false;
                    self.freed = self.freed.saturating_sub(self.freed_at_live_begin);
                    self.free_at_window = Some(self.window_free());
                    self.live_gain_after = self.walk_gain();
                } else {
                    self.live_gain_after = 0;
                    self.free_at_window = Some(self.window_free());
                }
                WalkStep::Done
            }
            0 => {
                self.live_dir_tries = 0;
                WalkStep::More
            }
            _ if self.budget_spent => WalkStep::More,
            // The walk beside the changes met a place a change rewrote under it (a pair gone, a list
            // that leads nowhere): it starts its pass again, a few times at most.
            _ if self.live_walk && self.live_rewinds < 16 => {
                self.live_rewinds += 1;
                if self.live_dir_tries == 0 {
                    // Only the directory it stood in is walked again first (a commit that
                    // rewrote that pair moved its entries); the same place failing twice in a row
                    // starts the pass again.
                    self.live_dir_tries = 1;
                    self.live_restarts[1] += 1;
                    // SAFETY: as above.
                    unsafe { datafs_walk_rewind_dir(self.state.0.as_mut_ptr().cast()) };
                } else {
                    self.live_restarts[2] += 1;
                    // SAFETY: as above.
                    unsafe { datafs_walk_rewind(self.state.0.as_mut_ptr().cast()) };
                }
                WalkStep::More
            }
            code => {
                if self.live_walk {
                    self.walk_cancel();
                }
                WalkStep::Failed(Error::from_code(code))
            }
        }
    }

    /// The walk to its end in one go, for the tests and the break.
    pub fn walk_steps_to_the_end(&mut self) -> Res<()> {
        loop {
            match self.walk_step(u32::MAX) {
                WalkStep::Done => return Ok(()),
                WalkStep::More => {}
                WalkStep::Failed(e) => return Err(e),
            }
        }
    }

    /// What the walk in steps has found.
    pub fn walk_info(&self) -> WalkInfo {
        let mut out = [0u32; 7];
        // SAFETY: the function writes seven words.
        unsafe { datafs_walk_info(self.state.0.as_ptr().cast(), out.as_mut_ptr()) };
        WalkInfo {
            active: out[0] != 0,
            pass: out[1],
            claimed: out[2],
            pairs: out[3],
            state: out[4],
            id: out[5],
            count: out[6],
        }
    }

    /// The most blocks a walk could add to the free count: twice the blocks the allocator has
    /// handed out since the last walk (each may have replaced a block of a copy-on-write rewrite),
    /// the blocks that removals and truncations gave back (`freed_estimate`) and the blocks the
    /// window does not hold. 0 for a volume larger than the window, where `free_blocks` walks the
    /// tree itself and is exact.
    pub fn walk_gain(&self) -> u64 {
        // SAFETY: reads a field of the state.
        let capacity = u64::from(unsafe { datafs_window_blocks(self.state.0.as_ptr().cast()) });
        if capacity < self.blocks() {
            return 0;
        }
        let (_, next, size) = self.window_state();
        let handed = match self.free_at_window {
            Some(free) => free.saturating_sub(self.window_free()),
            None => u64::from(next),
        };
        2 * handed + self.freed + self.blocks().saturating_sub(u64::from(size))
    }

    /// The window is filled and holds less than the volume: the allocator walked in the middle of a
    /// request and the checkpoint cut the window short. The free count from the bits is low until
    /// a walk fills it whole.
    pub fn window_short(&self) -> bool {
        let size = u64::from(self.window_state().2);
        size != 0 && size < self.blocks()
    }

    /// The blocks that removes, truncations and renames over a file gave back since the last walk,
    /// as far as the callers told (`note_freed_file`, `note_freed_blocks`) and truncation counts. The
    /// worker walks again in the idle when it is large and the window is low.
    pub fn freed_estimate(&self) -> u64 {
        self.freed
    }

    /// A file of `bytes` left the tree: its blocks come back at the next walk. A file small enough to
    /// live inside its directory's metadata (`INLINE_MAX` bytes or fewer) owns no block.
    pub fn note_freed_file(&mut self, bytes: u64) {
        // Each block of a file holds 8 bytes less than a block (the skip list).
        let blocks = file_blocks(bytes);
        self.freed += file_blocks(bytes + 8 * blocks).max(blocks);
    }

    /// `blocks` blocks came back (a directory's pair, for one).
    pub fn note_freed_blocks(&mut self, blocks: u64) {
        self.freed += blocks;
    }

    pub fn open(&mut self, path: &[u8], flags: Open) -> Res<File> {
        if flags.writes() {
            self.ensure_dirty();
        }
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        // SAFETY: as above; the path is a C string that lives through the call.
        let slot = self.call(|d, ctx| unsafe { datafs_open(d, ctx, path.ptr(), flags.0 as c_int) });
        self.unhint();
        let r = check(slot).map(|slot| File(slot as u8));
        self.after_change(r)
    }

    /// `open`, and when it makes the file, the attribute `kind` goes in the commit of the name,
    /// once: the open file does not keep it.
    pub fn create(&mut self, path: &[u8], flags: Open, kind: u8, data: &[u8]) -> Res<File> {
        self.ensure_dirty();
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        let size = data.len() as u32;
        // SAFETY: as `open`; `data` holds `size` bytes, which littlefs reads during the call only.
        let slot = self.call(|d, ctx| unsafe {
            datafs_create(
                d,
                ctx,
                path.ptr(),
                flags.0 as c_int,
                kind,
                data.as_ptr(),
                size,
            )
        });
        self.unhint();
        let r = check(slot).map(|slot| File(slot as u8));
        self.after_change(r)
    }

    pub fn close(&mut self, file: File) -> Res<()> {
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_close(d, ctx, c_int::from(file.0)) })).map(drop)
    }

    pub fn read(&mut self, file: File, out: &mut [u8]) -> Res<usize> {
        let size = u32::try_from(out.len()).unwrap_or(u32::MAX);
        // SAFETY: as above; `out` holds `size` bytes.
        let done = self.call(|d, ctx| unsafe {
            datafs_read(d, ctx, c_int::from(file.0), out.as_mut_ptr(), size)
        });
        check64(done).map(|n| n as usize)
    }

    pub fn write(&mut self, file: File, data: &[u8]) -> Res<usize> {
        let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: as above.
        let done = self.call(|d, ctx| unsafe {
            datafs_write(d, ctx, c_int::from(file.0), data.as_ptr(), size)
        });
        check64(done).map(|n| n as usize)
    }

    /// The file's data and the metadata that names them are on the medium when this returns.
    pub fn sync(&mut self, file: File) -> Res<()> {
        #[cfg(test)]
        if self.syncs_without_room > 0 {
            self.syncs_without_room -= 1;
            return Err(Error::NoSpace);
        }
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_sync(d, ctx, c_int::from(file.0)) })).map(drop)
    }

    /// The bytes the next flush of the file copies: what lies past the last byte written when the
    /// file was rewritten from the middle, 0 when there is nothing to copy. The flush runs in the
    /// first seek, read, sync or close of the file, in one call (`flush_step` makes it in parts).
    pub fn tail(&mut self, file: File) -> Res<u64> {
        // SAFETY: as above.
        check64(self.call(|d, ctx| unsafe { datafs_tail(d, ctx, c_int::from(file.0)) }))
    }

    /// One step of the flush: copies at most `blocks` blocks (at least 1) of the tail. True when
    /// more is left, false when the copy is done (the next sync commits it). Any other call on the
    /// file finishes a copy that is half done, in one call.
    pub fn flush_step(&mut self, file: File, blocks: u32) -> Res<bool> {
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_flush_step(d, ctx, c_int::from(file.0), blocks) }))
            .map(|more| more != 0)
    }

    /// Moves the offset of the file; the new offset from the start.
    pub fn seek(&mut self, file: File, offset: i32, whence: Whence) -> Res<u64> {
        // SAFETY: as above.
        let at = self.call(|d, ctx| unsafe {
            datafs_seek(d, ctx, c_int::from(file.0), offset, whence as c_int)
        });
        check64(at)
    }

    pub fn truncate(&mut self, file: File, size: u32) -> Res<()> {
        let before = self.size(file).unwrap_or(0);
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_truncate(d, ctx, c_int::from(file.0), size) }))?;
        self.freed += file_blocks(before).saturating_sub(file_blocks(u64::from(size)));
        // Exercise an error after littlefs has already changed the length.
        #[cfg(test)]
        if core::mem::take(&mut self.fail_after_truncate) {
            return Err(Error::Io);
        }
        Ok(())
    }

    pub fn size(&mut self, file: File) -> Res<u64> {
        // SAFETY: as above.
        check64(self.call(|d, ctx| unsafe { datafs_size(d, ctx, c_int::from(file.0)) }))
    }

    pub fn mkdir(&mut self, path: &[u8]) -> Res<()> {
        self.ensure_dirty();
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        // SAFETY: as above.
        let r = self.call(|d, ctx| unsafe { datafs_mkdir(d, ctx, path.ptr()) });
        self.unhint();
        self.after_change(check(r).map(drop))
    }

    /// `mkdir` and `setattr` of the new directory in one commit: a power cut leaves the name with
    /// the attribute or no name.
    pub fn mkdir_attr(&mut self, path: &[u8], kind: u8, data: &[u8]) -> Res<()> {
        self.ensure_dirty();
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        let size = u32::try_from(data.len()).map_err(|_| Error::NoSpace)?;
        // SAFETY: as above; `data` holds `size` bytes.
        let r = self.call(|d, ctx| unsafe {
            datafs_mkdir_attr(d, ctx, path.ptr(), kind, data.as_ptr(), size)
        });
        self.unhint();
        self.after_change(check(r).map(drop))
    }

    /// Removes a file or an empty directory.
    pub fn remove(&mut self, path: &[u8]) -> Res<()> {
        self.ensure_dirty();
        self.hints(&[path], |c| c - 1);
        let bytes = path;
        let path = CPath::new(path)?;
        // SAFETY: as above.
        let r = self.call(|d, ctx| unsafe { datafs_remove(d, ctx, path.ptr()) });
        self.unhint();
        // A directory that was removed is no place on a chain. The chains are cut after a failure
        // too: the commit that takes the pair of the directory off the list may fail with NO_SPACE
        // when the name is gone already.
        self.cut_chains(bytes);
        self.after_change(check(r).map(drop))
    }

    /// Renames, replacing a file or an empty directory at `to` of the same kind. One commit of the
    /// directories, so a cut of the power leaves the old name or the new.
    pub fn rename(&mut self, from: &[u8], to: &[u8]) -> Res<()> {
        self.ensure_dirty();
        self.hints(&[from, to], |c| c - 1);
        let (from_bytes, to_bytes) = (from, to);
        let (from, to) = (CPath::new(from)?, CPath::new(to)?);
        // SAFETY: as above.
        let r = self.call(|d, ctx| unsafe { datafs_rename(d, ctx, from.ptr(), to.ptr()) });
        self.unhint();
        // The directories under the two names are not where the chains say: the one moved and the
        // one it replaced. They are cut after a failure too, as in `remove`.
        self.cut_chains(from_bytes);
        self.cut_chains(to_bytes);
        // A move that failed half way has its entry at the new place as well.
        self.walk_entries_moved();
        self.after_change(check(r).map(drop))
    }

    /// The open file takes the entry at `path`, where `rename` moved the one it was opened at: nothing
    /// is written, and what the file holds since its last sync stays uncommitted. After an error it has
    /// no entry, and `discard` is all that is left for it.
    pub fn attach(&mut self, file: File, path: &[u8]) -> Res<()> {
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        // SAFETY: as above.
        let r =
            self.call(|d, ctx| unsafe { datafs_attach(d, ctx, c_int::from(file.0), path.ptr()) });
        self.unhint();
        check(r).map(drop)
    }

    pub fn stat(&mut self, path: &[u8]) -> Res<Info> {
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        let (mut kind, mut size, mut name) = (0u8, 0u32, [0u8; NAME_MAX + 1]);
        // SAFETY: as above; the outputs are as large as the C side writes.
        let r = self.call(|d, ctx| unsafe {
            datafs_stat(d, ctx, path.ptr(), &mut kind, &mut size, name.as_mut_ptr())
        });
        self.unhint();
        check(r)?;
        Ok(Info {
            kind: kind_of(kind)?,
            size,
        })
    }

    pub fn opendir(&mut self, path: &[u8]) -> Res<Dir> {
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        // SAFETY: as above.
        let slot = self.call(|d, ctx| unsafe { datafs_opendir(d, ctx, path.ptr()) });
        self.unhint();
        check(slot).map(|slot| Dir(slot as u8))
    }

    /// `opendir` of the directory a walk just named (the pair `path_attrs_pair` gave), with no walk
    /// of its path: nothing may have been written to the volume since the walk, so the pair is used
    /// in the call that got it and kept nowhere.
    pub fn opendir_pair(&mut self, pair: DirPair) -> Res<Dir> {
        // SAFETY: as above.
        let slot = self.call(|d, ctx| unsafe { datafs_opendir_pair(d, ctx, pair.0[0], pair.0[1]) });
        check(slot).map(|slot| Dir(slot as u8))
    }

    pub fn closedir(&mut self, dir: Dir) -> Res<()> {
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_closedir(d, ctx, c_int::from(dir.0)) })).map(drop)
    }

    /// The next entry, `.` and `..` first; None at the end.
    pub fn readdir(&mut self, dir: Dir) -> Res<Option<Entry>> {
        let (mut kind, mut size, mut name) = (0u8, 0u32, [0u8; NAME_MAX + 1]);
        // SAFETY: as above.
        let more = check(self.call(|d, ctx| unsafe {
            datafs_readdir(
                d,
                ctx,
                c_int::from(dir.0),
                &mut kind,
                &mut size,
                name.as_mut_ptr(),
            )
        }))?;
        if more == 0 {
            return Ok(None);
        }
        let len = name.iter().position(|&b| b == 0).unwrap_or(NAME_MAX);
        Ok(Some(Entry {
            kind: kind_of(kind)?,
            size,
            name,
            len,
        }))
    }

    /// The user attribute `kind` of `path` into `out`: its size, or NoAttr when there is none.
    pub fn getattr(&mut self, path: &[u8], kind: u8, out: &mut [u8]) -> Res<usize> {
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        let size = u32::try_from(out.len()).unwrap_or(u32::MAX);
        // SAFETY: as above; `out` holds `size` bytes.
        let n = self.call(|d, ctx| unsafe {
            datafs_getattr(d, ctx, path.ptr(), kind, out.as_mut_ptr(), size)
        });
        self.unhint();
        check(n).map(|n| n as usize)
    }

    /// Sets the attribute `kind` of `path` in one commit.
    pub fn setattr(&mut self, path: &[u8], kind: u8, data: &[u8]) -> Res<()> {
        self.ensure_dirty();
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: as above.
        let r = self.call(|d, ctx| unsafe {
            datafs_setattr(d, ctx, path.ptr(), kind, data.as_ptr(), size)
        });
        self.unhint();
        self.after_change(check(r).map(drop))
    }

    pub fn removeattr(&mut self, path: &[u8], kind: u8) -> Res<()> {
        self.ensure_dirty();
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        // SAFETY: as above.
        let r = self.call(|d, ctx| unsafe { datafs_removeattr(d, ctx, path.ptr(), kind) });
        self.unhint();
        self.after_change(check(r).map(drop))
    }

    /// The position of the iterator of `dir`: the entries it has gone past, `.` and `..` included.
    pub fn tell_dir(&mut self, dir: Dir) -> Res<u32> {
        // SAFETY: as above.
        check64(self.call(|d, ctx| unsafe { datafs_tell_dir(d, ctx, c_int::from(dir.0)) }))
            .map(|at| at as u32)
    }

    /// Moves the iterator of `dir` to a position `tell_dir` gave (from the start, so the cost
    /// grows with the position: it is for a read that failed).
    pub fn seek_dir(&mut self, dir: Dir, at: u32) -> Res<()> {
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_seek_dir(d, ctx, c_int::from(dir.0), at) }))
            .map(drop)
    }

    pub fn rewinddir(&mut self, dir: Dir) -> Res<()> {
        // SAFETY: as above.
        check(self.call(|d, ctx| unsafe { datafs_rewinddir(d, ctx, c_int::from(dir.0)) })).map(drop)
    }
}

fn kind_of(kind: u8) -> Res<Kind> {
    match kind {
        1 => Ok(Kind::File),
        2 => Ok(Kind::Directory),
        _ => Err(Error::Corrupt),
    }
}

/// The largest file littlefs keeps inside the metadata of its directory: the smaller of the cache
/// (4096), the attribute limit (1022) and an eighth of the block (512). Such a file owns no block.
pub const INLINE_MAX: u64 = 512;

/// The blocks a file of `bytes` owns: none when it is inline, else its bytes in blocks, rounded up.
pub const fn file_blocks(bytes: u64) -> u64 {
    if bytes <= INLINE_MAX {
        0
    } else {
        blocks_of(bytes)
    }
}

impl<D: Device> Fs<'_, D> {
    /// The slots of the two caches that hold a block (metadata, data), for the tests of a setup.
    #[cfg(test)]
    pub(crate) fn cache_held(&self) -> (u32, u32) {
        let mut out = [0u32; 2];
        // SAFETY: as `cache_stats`, and `out` has room for two words.
        unsafe { datafs_cache_held(self.state.0.as_ptr().cast(), out.as_mut_ptr()) };
        (out[0], out[1])
    }

    /// The counters of the two caches since the setup.
    pub fn cache_stats(&self) -> CacheStats {
        let mut out = [0u32; 5];
        // SAFETY: the state is the one `Fs::new` set up, and `out` has room for five words.
        unsafe { datafs_cache_stats(self.state.0.as_ptr().cast(), out.as_mut_ptr()) };
        CacheStats {
            meta_hits: out[0],
            meta_loads: out[1],
            data_hits: out[2],
            data_loads: out[3],
            calls: out[4],
        }
    }

    /// The inline limit of the configuration for the next mount: 0 for littlefs's default (small
    /// files inside the pair of their directory, the layout an older release made, which the makers
    /// of test volumes write), `u32::MAX` for none (the service's setting).
    pub fn set_inline_max(&mut self, max: u32) {
        // SAFETY: sets a word of the configuration of the state.
        unsafe { datafs_set_inline(self.state.0.as_mut_ptr().cast(), max) };
    }
}

/// The blocks of 4 KiB `bytes` take, rounded up.
pub const fn blocks_of(bytes: u64) -> u64 {
    bytes.div_ceil(BLOCK as u64)
}

/// An open file that keeps an attribute: the host measurements, and the break of the record of a
/// new file.
#[cfg(any(test, feature = "break-datafs-create-record-kept"))]
impl<D: Device> Fs<'_, D> {
    /// Opens a file with the attribute `kind` in its configuration: littlefs writes it at the
    /// sync of the file.
    pub fn open_with_attr(&mut self, path: &[u8], flags: Open, kind: u8, data: &[u8]) -> Res<File> {
        self.ensure_dirty();
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        let size = data.len() as u32;
        // SAFETY: as `open`; the C side copies the attribute (at most 64 bytes) into its state.
        let slot = self.call(|d, ctx| unsafe {
            datafs_open_attr(
                d,
                ctx,
                path.ptr(),
                flags.0 as c_int,
                kind,
                data.as_ptr(),
                size,
            )
        });
        self.unhint();
        let r = check(slot).map(|slot| File(slot as u8));
        self.after_change(r)
    }
}

/// Calls only the host measurements make: a test-only switch for the allocator's window (the
/// service's window is the size of its volume) and the counters.
#[cfg(test)]
impl<D: Device> Fs<'_, D> {
    /// Sets the allocator's window to `buffer` (a multiple of 8 bytes) before the next format or
    /// mount: the host measurements compare the window of 128 bytes the first release had with
    /// the window of the volume's size the service has now.
    pub fn set_lookahead(&mut self, buffer: &'static mut [u8]) {
        assert!(buffer.len().is_multiple_of(8) && !buffer.is_empty());
        // The copy a walk keeps (`datafs_walk`) holds the most the service's window does.
        assert!(buffer.len() <= 128 * 1024);
        // SAFETY: the buffer lives for the rest of the process, and littlefs reads the pointer
        // only at the next format or mount.
        unsafe {
            datafs_set_lookahead(
                self.state.0.as_mut_ptr().cast(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            )
        };
    }

    /// The table of the repair of orphans on (the service's) or off (the walk of the release),
    /// before the next mount: the tests compare the two.
    pub fn set_orphan_table(&mut self, on: bool) {
        // SAFETY: sets two fields of the configuration, which littlefs reads at the next mount.
        unsafe { datafs_set_orphan_table(self.state.0.as_mut_ptr().cast(), i32::from(on)) };
    }

    /// The map of predecessors of the list of metadata pairs on (the service's) or off (the walk of
    /// the release), before the next mount: the tests compare the two.
    pub fn set_pred_map(&mut self, on: bool) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_pred_map(self.state.0.as_mut_ptr().cast(), i32::from(on)) };
    }

    /// A map of predecessors of `cells` cells (0 is none; at most the service's 4,096), before the
    /// next mount: the tests of a map that does not fit.
    pub fn set_pred_cells(&mut self, cells: u32) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_pred_cells(self.state.0.as_mut_ptr().cast(), cells) };
    }

    /// The map of predecessors as of now: the state (0 off, 1 valid, 2 invalid), the pairs in it,
    /// and how many times a lookup built it again after a failure made it invalid.
    pub fn pred_state(&self) -> (u32, u32, u32) {
        let mut out = [0u32; 3];
        // SAFETY: the state is the one `Fs::new` set up, and `out` has room for three words.
        unsafe { datafs_pred_state(self.state.0.as_ptr().cast(), out.as_mut_ptr()) };
        (out[0], out[1], out[2])
    }

    /// The `n`-th program call of littlefs from now on (1 is the next) answers with a bad block
    /// (CORRUPT) once, which makes littlefs move the block; 0 is none.
    pub fn set_bad_prog(&mut self, n: u32) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_bad_prog(self.state.0.as_mut_ptr().cast(), n) };
    }

    /// Makes the map of predecessors wrong (two cells swap their pairs); false when it has fewer
    /// than two different ones.
    pub fn poison_pred_map(&mut self) -> bool {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_pred_poison(self.state.0.as_mut_ptr().cast()) != 0 }
    }

    /// Wear levelling (`block_cycles`) before the next mount; -1 is off, the service's setting.
    pub fn set_block_cycles(&mut self, cycles: i32) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_block_cycles(self.state.0.as_mut_ptr().cast(), cycles) };
    }

    /// The wayposts each open file keeps for finding the blocks of a read (0 is none, the walk of
    /// the release), before the next mount: the tests compare the two.
    pub fn set_ctz_hints(&mut self, hints: u32) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_ctz_hints(self.state.0.as_mut_ptr().cast(), hints) };
    }

    /// 1 (the service's setting) does not read a program back and keeps the block it wrote in the
    /// read cache, 0 is the release's read back, before the next mount: the tests compare the two.
    pub fn set_trust_prog(&mut self, on: u32) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_trust_prog(self.state.0.as_mut_ptr().cast(), on) };
    }

    /// The cache of metadata blocks on (the service's setting, from the setup) or off, for the
    /// measurements and the tests that compare the two.
    pub fn set_cache(&mut self, on: bool) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_cache(self.state.0.as_mut_ptr().cast(), u32::from(on)) };
    }

    /// The cache of file data blocks alone on or off (`set_cache` turns both), and both emptied.
    pub fn set_data_cache(&mut self, on: bool) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_data_cache(self.state.0.as_mut_ptr().cast(), u32::from(on)) };
    }

    /// A table of the repair of orphans of `cells` cells (0 is none), before the next mount.
    pub fn set_orphan_cells(&mut self, cells: u32) {
        // SAFETY: as `set_orphan_table`.
        unsafe { datafs_set_orphan_cells(self.state.0.as_mut_ptr().cast(), cells) };
    }

    /// The erases littlefs has asked for since the volume was set up.
    pub fn erases(&self) -> u64 {
        // SAFETY: reads a counter of the state.
        u64::from(unsafe { datafs_erases(self.state.0.as_ptr().cast()) })
    }
}

// The entries of a directory and the status of a path with a user attribute, in one read of the
// metadata pair (third-party/littlefs/STAFETO-CHANGES.md).
unsafe extern "C" {
    fn datafs_readdir_attr(
        d: *mut c_void,
        ctx: *mut c_void,
        slot: c_int,
        kind: *mut u8,
        size: *mut u32,
        name: *mut u8,
        attr: u8,
        buffer: *mut u8,
        bufsize: u32,
        attr_res: *mut i32,
    ) -> c_int;
    fn datafs_path_attrs(
        d: *mut c_void,
        ctx: *mut c_void,
        path: *const c_char,
        kind: *mut u8,
        size: *mut u32,
        name: *mut u8,
        attr: u8,
        out: *mut PathEntry,
        buffer: *mut u8,
        each: u32,
        capacity: u32,
        count: *mut u32,
        pair: *mut u32,
        pairs: *mut u32,
        pairs_capacity: u32,
    ) -> c_int;
    fn datafs_set_hint(
        d: *mut c_void,
        slot: u32,
        len: u32,
        depth: u32,
        hash: u32,
        pair0: u32,
        pair1: u32,
    );
    fn datafs_clear_hints(d: *mut c_void);
    fn datafs_window_extents(
        d: *mut c_void,
        out: *mut u32,
        max: u32,
        margin: u32,
        truncated: *mut u32,
    ) -> c_int;
    fn datafs_window_import(d: *mut c_void, runs: *const u32, count: u32) -> c_int;
    fn datafs_walk_file(
        d: *mut c_void,
        ctx: *mut c_void,
        slot: c_int,
        cursor: *mut WalkCursor,
        reads: u32,
    ) -> c_int;
    fn datafs_discard(d: *mut c_void, ctx: *mut c_void, slot: c_int) -> c_int;
    fn datafs_walk_begin(d: *mut c_void);
    fn datafs_walk_begin_live(d: *mut c_void);
    fn datafs_walk_cancel(d: *mut c_void);
    fn datafs_walk_rewind(d: *mut c_void);
    fn datafs_walk_rewind_dir(d: *mut c_void);
    fn datafs_walk_step(d: *mut c_void, ctx: *mut c_void) -> c_int;
    fn datafs_walk_info(d: *const c_void, out: *mut u32);
    fn datafs_relocations(d: *const c_void) -> u32;
    fn datafs_hint_hash(bytes: *const c_char, len: u32) -> u32;
    fn datafs_stat_attr(
        d: *mut c_void,
        ctx: *mut c_void,
        path: *const c_char,
        kind: *mut u8,
        size: *mut u32,
        name: *mut u8,
        attr: u8,
        buffer: *mut u8,
        bufsize: u32,
        attr_res: *mut i32,
    ) -> c_int;
}

/// The size of the attribute on disk, or None when the entry has none (the code of
/// `Error::NoAttr`).
fn attribute_size(found: i32) -> Res<Option<usize>> {
    match found {
        n if n == Error::NoAttr.code() => Ok(None),
        n if n >= 0 => Ok(Some(n as usize)),
        n => Err(Error::from_code(n)),
    }
}

impl<D: Device> Fs<'_, D> {
    /// The next entry of `dir` and its attribute `attr` (at most `out.len()` bytes into `out`):
    /// the entry and the size of the attribute on disk, which is None for an entry with no such
    /// attribute and always for `.` and `..`. None at the end of the directory.
    pub fn readdir_attr(
        &mut self,
        dir: Dir,
        attr: u8,
        out: &mut [u8],
    ) -> Res<Option<(Entry, Option<usize>)>> {
        let (mut kind, mut size, mut name) = (0u8, 0u32, [0u8; NAME_MAX + 1]);
        let mut found = Error::NoAttr.code();
        let room = u32::try_from(out.len()).unwrap_or(u32::MAX);
        // SAFETY: as `readdir`; `out` holds `room` bytes and `found` is a word.
        let more = check(self.call(|d, ctx| unsafe {
            datafs_readdir_attr(
                d,
                ctx,
                c_int::from(dir.0),
                &mut kind,
                &mut size,
                name.as_mut_ptr(),
                attr,
                out.as_mut_ptr(),
                room,
                &mut found,
            )
        }))?;
        if more == 0 {
            return Ok(None);
        }
        let len = name.iter().position(|&b| b == 0).unwrap_or(NAME_MAX);
        let entry = Entry {
            kind: kind_of(kind)?,
            size,
            name,
            len,
        };
        Ok(Some((entry, attribute_size(found)?)))
    }

    /// The status of `path` and its attribute `attr` (at most `out.len()` bytes into `out`): the
    /// size of the attribute on disk, or None for an entry with no such attribute.
    pub fn stat_attr(
        &mut self,
        path: &[u8],
        attr: u8,
        out: &mut [u8],
    ) -> Res<(Info, Option<usize>)> {
        self.hints(&[path], |c| c - 1);
        let path = CPath::new(path)?;
        let (mut kind, mut size, mut name) = (0u8, 0u32, [0u8; NAME_MAX + 1]);
        let mut found = Error::NoAttr.code();
        let room = u32::try_from(out.len()).unwrap_or(u32::MAX);
        // SAFETY: as `stat`; `out` holds `room` bytes and `found` is a word.
        let r = self.call(|d, ctx| unsafe {
            datafs_stat_attr(
                d,
                ctx,
                path.ptr(),
                &mut kind,
                &mut size,
                name.as_mut_ptr(),
                attr,
                out.as_mut_ptr(),
                room,
                &mut found,
            )
        });
        self.unhint();
        check(r)?;
        let info = Info {
            kind: kind_of(kind)?,
            size,
        };
        Ok((info, attribute_size(found)?))
    }

    /// The status of `path` and the attribute `attr` of the root and of every entry of the path,
    /// in one walk of it that repeats no lookup (about 3 reads for each component, what a `stat` costs). `entries`
    /// and `bytes` receive the root and each entry in path order, `each` bytes of attribute for
    /// an entry (`bytes` holds `entries.len() * each`); the first number returned is how many
    /// were filled, also when the walk fails. The result is the status of the last entry, or the
    /// error: `NoEntry` for a missing name and `NotDirectory` for a file in the middle of the path
    /// with the entries above it filled, and `NameTooLong` for a path with more entries than
    /// `entries` holds.
    pub fn path_attrs(
        &mut self,
        path: &[u8],
        attr: u8,
        entries: &mut [PathEntry],
        bytes: &mut [u8],
        each: usize,
    ) -> (usize, Res<Info>) {
        let (count, info, _) = self.path_attrs_pair(path, attr, entries, bytes, each);
        (count, info)
    }

    /// `path_attrs`, and the metadata pair of the directory the path names (None for a file and
    /// for a failed walk), for `opendir_pair`.
    pub fn path_attrs_pair(
        &mut self,
        path: &[u8],
        attr: u8,
        entries: &mut [PathEntry],
        bytes: &mut [u8],
        each: usize,
    ) -> (usize, Res<Info>, Option<DirPair>) {
        let w = self.path_walk(path, attr, entries, bytes, each, false, None);
        (w.count, w.status, w.pair)
    }

    /// `path_attrs_pair` that may begin at the deepest directory of the path the chain `slot` knows
    /// (the parent of the entry at the deepest, `max_depth` at the most): the places of `entries`
    /// and `bytes` before `start` are not written, and the caller has them from the walk that made
    /// that chain. No other chain gives the beginning: a change of a directory between two walks
    /// cuts both, and the later walk learns it again with its new record in its own table only.
    ///
    /// A walk that begins at the parent takes the record of the parent from the table, and that
    /// record is never stale where it counts: every change of a directory's mode, owner or access
    /// time (`forget_pairs_at`) and every rename and removal of one (`cut_chains`, whatever their
    /// result) cuts the chains at it, and a pair that moved clears them (`check_relocations`). The
    /// modification and change times may be old: `Server::touch` sets them anew. A cut chain gives no beginning at or below the cut. A
    /// change of a new kind to what a lookup reads of a directory has to cut the chains too.
    /// `break-datafs-chain-stale-mode` shows the guard of the mode, the owner and the access time
    /// (stafeto#1894).
    #[allow(clippy::too_many_arguments)]
    pub fn path_attrs_chain(
        &mut self,
        path: &[u8],
        attr: u8,
        entries: &mut [PathEntry],
        bytes: &mut [u8],
        each: usize,
        slot: usize,
        max_depth: usize,
    ) -> Walked {
        self.chain_slot = slot;
        self.chain_limit = max_depth;
        self.path_walk(path, attr, entries, bytes, each, true, None)
    }

    /// One step of the walk toward the directory `target` that fills the chain `slot`: it begins at
    /// the deepest directory the chain knows and looks through one directory after another while
    /// fewer than `budget` blocks came from the device. The budget is read between directories
    /// only, and the first is always looked through, so every step ends further down: a look that
    /// stopped within a directory would begin it again, and one wider than the cache of metadata
    /// blocks would never end (stafeto#1894). A step reads `budget` blocks and one look at the
    /// most. The places of `entries` before `start` are the caller's from the steps before. The
    /// step is over when `status` is Ok (the chain holds the pair of every directory of `target`),
    /// when the walk stopped at the end of its budget (`budget_spent`: the chain holds what it
    /// entered) or when the walk failed (a missing name, a file in the path).
    #[allow(clippy::too_many_arguments)]
    pub fn walk_chain(
        &mut self,
        slot: usize,
        target: &[u8],
        attr: u8,
        budget: u32,
        entries: &mut [PathEntry],
        bytes: &mut [u8],
        each: usize,
    ) -> Walked {
        self.check_relocations();
        self.chains[slot].aim(target);
        if cfg!(feature = "break-datafs-walk-cut-inside") {
            self.set_budget(Some(budget));
            let w = self.path_walk(target, attr, entries, bytes, each, false, Some(slot));
            // The budget is over; whether the walk ran into it stays to be read (`budget_spent`).
            self.budget = None;
            return w;
        }
        // The whole path in one call when the cache holds all of it: no read is let through.
        self.set_budget(Some(0));
        let w = self.path_walk(target, attr, entries, bytes, each, false, Some(slot));
        self.budget = None;
        if !self.budget_spent {
            self.walk_used = 0;
            return w;
        }
        self.budget_spent = false;
        let comps = components(target);
        // One directory more at each turn, from the deepest the chain knows.
        let mut depth = self.chains[slot].known().max(1).min(comps);
        let mut used = 0;
        loop {
            let len = prefix_len(target, depth).unwrap_or(target.len());
            let prefix = if depth == 0 { target } else { &target[..len] };
            // The budget only counts here: no read of the look fails.
            self.set_budget(Some(u32::MAX));
            let mut w = self.path_walk(prefix, attr, entries, bytes, each, false, Some(slot));
            used += u32::MAX - self.budget.take().unwrap_or(u32::MAX);
            self.budget_spent = false;
            self.walk_used = used;
            if w.status.is_err() || depth >= comps {
                return w;
            }
            if used.saturating_add(LOOK_SLACK) > budget {
                self.budget_spent = true;
                w.status = Err(Error::Io);
                return w;
            }
            depth += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn path_walk(
        &mut self,
        path: &[u8],
        attr: u8,
        entries: &mut [PathEntry],
        bytes: &mut [u8],
        each: usize,
        chain_hint: bool,
        learn: Option<usize>,
    ) -> Walked {
        let comps = components(path);
        self.check_relocations();
        let start = if let Some(slot) = learn {
            // The hint of the chain being made: its own deepest directory, one component short of
            // the end so that the last entry is walked and recorded.
            self.unhint();
            let depth =
                self.chains[slot]
                    .hint(path, comps.saturating_sub(1))
                    .map(|(depth, pair)| {
                        let len = prefix_len(path, depth).unwrap_or(0);
                        // SAFETY: as in `hints`.
                        unsafe {
                            let hash = datafs_hint_hash(path.as_ptr().cast(), len as u32);
                            datafs_set_hint(
                                self.state.0.as_mut_ptr().cast(),
                                0,
                                len as u32,
                                depth as u32,
                                hash,
                                pair[0],
                                pair[1],
                            );
                        }
                        depth
                    });
            depth.map_or(0, |d| d + 1)
        } else if chain_hint {
            let limit = self.chain_limit;
            let only = (!cfg!(feature = "break-datafs-hint-any-chain")).then_some(self.chain_slot);
            // The deliberate break `break-datafs-parent-looked` looks the parent up again.
            let above = if cfg!(feature = "break-datafs-parent-looked") {
                2
            } else {
                1
            };
            self.hints_from(only, &[path], |c| c.saturating_sub(above).min(limit))
                .map_or(0, |d| d + 1)
        } else {
            self.unhint();
            0
        };
        let cpath = match CPath::new(path) {
            Ok(path) => path,
            Err(e) => {
                self.unhint();
                return Walked {
                    count: 0,
                    start: 0,
                    status: Err(e),
                    pair: None,
                };
            }
        };
        let mut pair = [u32::MAX; 2];
        let capacity = entries
            .len()
            .min(bytes.len().checked_div(each).unwrap_or(usize::MAX));
        let (mut kind, mut size, mut name) = (0u8, 0u32, [0u8; NAME_MAX + 1]);
        let mut count = 0u32;
        let mut pairs = [u32::MAX; 2 * CHAIN_MAX];
        let (pairs_ptr, pairs_capacity) = if learn.is_some() {
            (pairs.as_mut_ptr(), CHAIN_MAX as u32)
        } else {
            (core::ptr::null_mut(), 0)
        };
        // SAFETY: as `stat`; `entries` holds `capacity` records and `bytes` holds `capacity * each`
        // bytes, which the C side fills for the entries it counts; `pairs` holds the places the C
        // side may fill for the directories it enters.
        let status = self.call(|d, ctx| unsafe {
            datafs_path_attrs(
                d,
                ctx,
                cpath.ptr(),
                &mut kind,
                &mut size,
                name.as_mut_ptr(),
                attr,
                entries.as_mut_ptr(),
                bytes.as_mut_ptr(),
                u32::try_from(each).unwrap_or(u32::MAX),
                u32::try_from(capacity).unwrap_or(u32::MAX),
                &mut count,
                pair.as_mut_ptr(),
                pairs_ptr,
                pairs_capacity,
            )
        });
        self.unhint();
        let count = count as usize;
        let status = check(status).and_then(|_| kind_of(kind));
        let pair = (status.is_ok() && pair[0] != u32::MAX).then_some(DirPair(pair));
        if let Some(slot) = learn {
            self.chains[slot].learn(&pairs);
            if let Some(DirPair(p)) = pair {
                self.chains[slot].put(comps, p);
            }
        }
        match status {
            Ok(kind) => Walked {
                count,
                start,
                status: Ok(Info { kind, size }),
                pair,
            },
            Err(e) => Walked {
                count,
                start,
                status: Err(e),
                pair: None,
            },
        }
    }
}

/// The attribute of the root that holds the record of the window (`Fs::save_window`).
pub const ATTR_WINDOW: u8 = 0x72;
const WINDOW_VERSION: u8 = 1;
/// The free runs a record holds, and the free blocks left out of them at the save.
const SAVE_RUNS: usize = 120;
const SAVE_MARGIN: u32 = 16;
const WINDOW_RECORD: usize = 8 + 8 * SAVE_RUNS;

/// What `Fs::restore_window` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restored {
    /// No clean record: the volume is walked.
    No,
    /// The window is the record's, which holds every free run.
    Whole,
    /// The window is the record's, which kept the longest runs only: the free count is low, and a
    /// walk in the quiet makes it whole.
    Truncated,
}

/// How a step of the walk of the volume ended.
#[derive(Debug, PartialEq, Eq)]
pub enum WalkStep {
    /// The walk is over and the window is the volume's.
    Done,
    /// The budget of reads was spent: the next step goes on.
    More,
    Failed(Error),
}

/// What the walk of the volume in steps has found so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkInfo {
    /// Whether a walk is under way.
    pub active: bool,
    /// Its pass: 0 counts the blocks the tree claims, 1 marks them.
    pub pass: u32,
    /// The blocks the tree claims so far (all of them from pass 1 on).
    pub claimed: u32,
    /// The pairs of the list passed in the pass.
    pub pairs: u32,
    /// Where the walk stands: 0 at a pair of the list, 1 in the entries of a directory, 2 in the
    /// list of a file; and the entry it will take next in the pair.
    pub state: u32,
    pub id: u32,
    /// The entries of the pair the walk stands in.
    pub count: u32,
}

/// What a walk of a path (`Fs::path_attrs_chain`, `Fs::walk_chain`) found.
pub struct Walked {
    /// The places of the entries filled, counting from the root, also when the walk failed.
    pub count: usize,
    /// The first place the walk wrote: the places before it are not its.
    pub start: usize,
    pub status: Res<Info>,
    pub pair: Option<DirPair>,
}

/// The blocks of the metadata pair of a directory (`Fs::path_attrs_pair`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirPair([u32; 2]);

/// One entry of a path as `Fs::path_attrs` gives it: its kind and the size of its attribute.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PathEntry {
    res: i32,
    kind: u8,
}

impl PathEntry {
    /// A record to fill an array with.
    pub const EMPTY: PathEntry = PathEntry { res: 0, kind: 0 };

    pub fn kind(&self) -> Res<Kind> {
        kind_of(self.kind)
    }

    /// The size of the attribute on disk, or None when the entry has none.
    pub fn attr_size(&self) -> Res<Option<usize>> {
        attribute_size(self.res)
    }
}
