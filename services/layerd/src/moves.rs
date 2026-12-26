// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of a thread of the service that works for the loop (the copy thread and the hasher):
//! its sessions with the RAM file service and the data file service, and its window of
//! `WINDOW_BYTES`, two cells of 64 KiB, which the data file service reads into and writes from. The
//! thread owns the sessions: the loop's own are in `Core`.

use crate::data::Data;
use layerd::volume::{BATCH_BYTES, Bulk, CELL, R, Volume};
use proto_data as p;
use proto_wire::Status;
use rt::fs::Files;
use rt::handle::{Channel, Memory, Timer};
use rt::{Handle, sys};

/// The pauses before WRITERS is asked again, summed since the loop last printed them (milliseconds).
#[cfg(feature = "hold-lines")]
pub static PAUSED_MS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The calls of a thread: the sessions, the window, and the two cells of the window.
pub struct Moves {
    /// The session with the RAM file service (None for the hasher, which reads no lower file).
    files: Option<Files>,
    data: Data,
    memory: Handle<Memory>,
    /// Where the window is mapped.
    window: usize,
    /// The channel of the thread and a timer of it, which `pause` waits with (None: the thread
    /// makes no pause).
    pauses: Option<(u64, Handle<Timer>)>,
}

impl Moves {
    /// Whether a call the data service answers WALKING waits for the end of the walk (the default)
    /// or comes back with the status (the write of COMPOSITION of the worker).
    pub fn walk_waits(&mut self, wait: bool) {
        Volume::walk_waits(&mut self.data, wait);
    }

    /// The thread pauses on `channel`, its own, with `timer`, which notifies it.
    pub fn pause_on(&mut self, channel: u64, timer: Handle<Timer>) {
        self.pauses = Some((channel, timer));
    }

    /// The calls from the raw handles a thread's `start` left: the RAM file service session, the
    /// data file service session, the window's memory and where it is mapped.
    pub fn from_raw(files: u64, data: u64, memory: u64, window: usize) -> Moves {
        Moves {
            files: (files != 0)
                .then(|| Files::from_sessions(Handle::from_raw(abi::Handle(files)), None)),
            data: Data::new(Handle::from_raw(abi::Handle(data))),
            memory: Handle::from_raw(abi::Handle(memory)),
            window,
            pauses: None,
        }
    }

    /// The part of the cell the data file service writes: one part with no lease.
    fn pwrite_cell(&mut self, handle: u32, offset: u64, count: usize) -> R<usize> {
        self.data.part(handle, offset, count)
    }
}

impl Bulk for Moves {
    fn open_lower(&mut self, path: &[u8]) -> R<u32> {
        self.files
            .as_mut()
            .ok_or(Status::Unknown(proto_layer::INVALID))?
            .open_marked_bytes(path, proto_fs::READ_ONLY)
            .map(|(fd, _)| fd)
    }

    fn read_lower(&mut self, fd: u32, offset: u64, at: usize, len: usize) -> R<usize> {
        self.files
            .as_mut()
            .ok_or(Status::Unknown(proto_layer::INVALID))?
            .read_into(fd, Some(offset), len, &self.memory, at as u64)
    }

    fn cut(&mut self, point: u8) {
        crate::data::stop(point)
    }

    fn cell(&self) -> &[u8] {
        // SAFETY: the window is mapped at `self.window` for `WINDOW_BYTES`; this thread reads the cell
        // between its calls, when neither service moves bytes of it.
        unsafe { core::slice::from_raw_parts(self.window as *const u8, CELL) }
    }

    fn second_cell(&self) -> &[u8] {
        // SAFETY: as `cell`: the second cell of the window, which no copy uses.
        unsafe { core::slice::from_raw_parts((self.window + CELL) as *const u8, CELL) }
    }

    fn close_lower(&mut self, fd: u32) {
        if let Some(files) = self.files.as_mut() {
            let _ = files.close(fd);
        }
    }

    fn open_frozen(&mut self, path: &[u8]) -> R<u32> {
        self.data.open(path, p::READ, 0)
    }

    fn read_frozen(&mut self, handle: u32, offset: u64, at: usize, len: usize) -> R<usize> {
        // The cell is the page `at` of the window: cell 0 is the first `CELL` bytes.
        debug_assert!(at == 0 || at == CELL);
        self.data
            .pread_cell(handle, offset, (at / CELL) as u32, len)
    }

    fn close_frozen(&mut self, handle: u32) {
        let _ = self.data.close(handle);
    }

    fn open_work(&mut self, path: &[u8], mode: u32, ino: u64) -> R<u32> {
        self.data
            .open_numbered(path, p::WRITE | p::CREATE | p::EXCLUSIVE, mode, ino)
    }

    fn write_cell(&mut self, handle: u32, offset: u64, count: usize) -> R<usize> {
        self.pwrite_cell(handle, offset, count)
    }

    fn fsync(&mut self, handle: u32) -> R<()> {
        self.data.fsync(handle)
    }

    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()> {
        self.data.chown(path, uid, gid)
    }

    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.data.chmod(path, mode)
    }

    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()> {
        self.data.utimens(path, atime, mtime)
    }

    fn close(&mut self, handle: u32) -> R<()> {
        self.data.close(handle)
    }

    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.data.mkdir(path, mode)
    }

    fn stat(&mut self, path: &[u8]) -> R<p::Stat> {
        self.data.stat(path)
    }

    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32> {
        self.data.open(path, flags, mode)
    }

    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize> {
        self.data.write(handle, bytes)
    }

    fn pause(&mut self, ms: u64) {
        let Some((channel, timer)) = &self.pauses else {
            return;
        };
        let channel = Handle::<Channel>::borrowed(abi::Handle(*channel));
        let due = sys::clock_now().unwrap_or(0) + ms * 1_000_000;
        if sys::timer_set(timer, due).is_err() {
            return;
        }
        #[cfg(feature = "hold-lines")]
        PAUSED_MS.fetch_add(ms as u32, core::sync::atomic::Ordering::Relaxed);
        // A kick of the loop that comes meanwhile is not lost: the thread looks at the orders before
        // it waits again.
        while sys::clock_now().unwrap_or(due) < due {
            if sys::receive(&channel).is_err() {
                break;
            }
        }
    }

    fn writers(&mut self, path: &[u8]) -> R<u32> {
        Volume::writers(&mut self.data, path)
    }

    fn read_only(&mut self, path: &[u8]) -> R<()> {
        Volume::read_only(&mut self.data, path)
    }

    fn read_write(&mut self, path: &[u8]) -> R<()> {
        Volume::read_write(&mut self.data, path)
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()> {
        self.data.rename(from, to)
    }

    fn unlink(&mut self, path: &[u8]) -> R<()> {
        self.data.unlink(path)
    }

    fn rmdir(&mut self, path: &[u8]) -> R<()> {
        self.data.rmdir(path)
    }

    fn read_dir_attr(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        Volume::read_dir_attr_raw(&mut self.data, handle, out)
    }

    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize> {
        Volume::read(&mut self.data, handle, out)
    }
}
