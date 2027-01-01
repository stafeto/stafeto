// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The volume of the loop over the table of orders (#663, slice 3). `Posted` makes the calls the
//! loop makes itself (the writes of the changes, the start) as its inner volume does, and the
//! reads of the build and of the jobs that open and stat, between `post_begin` and `post_end`, as
//! orders of the data thread (`orders`):
//!
//! - a read (STAT, OPEN, READDIR_ATTR, EXPORT) whose place holds an ended order with the same method
//!   and the same bytes, all of them, takes its answer and frees the place; an ended order with
//!   other bytes (the step went another way between its two passes: a rename of a neighbour, a
//!   build started again) is dropped, the handle its answer carried is closed, and the order is sent
//!   again; an order that is posted or at the thread, and a free place after the posting, give
//!   `wait()`, and the step stays in its stage and asks again when the thread has answered;
//! - a CLOSE goes out as an order with no reply, which the loop does not wait for.
//!
//! The reading is safe to ask again: it changes nothing on the volume. A call of the other methods
//! in the posting mode is counted in `strays` (a test fails on one): the changes of the volume are
//! not in the paths that post.

use crate::orders::{ENDED, FREE, Orders, Post};
use crate::volume::{BATCH_BYTES, LoadPoll, R, Visit, Volume, wait};
use proto_data as p;
use proto_data::Method;
use proto_wire::{Status, Writer};

pub struct Posted<'a, V: Volume> {
    /// The volume of the calls the loop makes itself.
    pub inner: V,
    orders: &'a Orders,
    /// The place the calls of the step post to, between `post_begin` and `post_end`.
    owner: Option<usize>,
    /// The level of the request the next orders are for (0 for the service's own work).
    pub level: u8,
    /// Wakes the data thread after a posting.
    kick: fn(),
    /// The table of the change thread and its kick (#910), when the loop has one; with it the
    /// calls between `post_begin_changes` and `post_end` are orders of that thread, the changes
    /// among them, each sent once.
    changes: Option<(&'a Orders, fn())>,
    /// The calls go to the change thread (`post_begin_changes`).
    in_changes: bool,
    /// The answers of changes that did not belong to the call that took them: a bug, never an order
    /// sent again.
    pub mismatched: u32,
    /// The highest level of the orders the loop posted since `take_posted_levels`, for the data
    /// thread and the change thread: the loop knows it without a look at the tables, which the
    /// threads write (a read of a line another CPU wrote costs more than the rest of the step's
    /// lend).
    posted_level: [u8; 2],
    /// The places of the change thread's table whose owner changed (a job took the place): the
    /// generation of the table is raised when the place posts, so a step that makes no change touches
    /// the table the thread writes not at all.
    owner_changed: [bool; crate::orders::PLACES],
    /// The calls of a method that does not post, made while posting.
    pub strays: u32,
    /// The orders posted, the answers taken, and the answers dropped for another order.
    pub posted: u32,
    pub taken: u32,
    pub dropped: u32,
}

impl<'a, V: Volume> Posted<'a, V> {
    pub fn new(inner: V, orders: &'a Orders, kick: fn()) -> Posted<'a, V> {
        Posted {
            inner,
            orders,
            owner: None,
            level: 0,
            kick,
            changes: None,
            in_changes: false,
            mismatched: 0,
            posted_level: [0; 2],
            owner_changed: [false; crate::orders::PLACES],
            strays: 0,
            posted: 0,
            taken: 0,
            dropped: 0,
        }
    }

    /// The loop has a change thread: its table and its kick.
    pub fn with_changes(mut self, orders: &'a Orders, kick: fn()) -> Posted<'a, V> {
        self.changes = Some((orders, kick));
        self
    }

    fn stray(&mut self) {
        if self.owner.is_some() {
            self.strays += 1;
        }
    }

    /// The highest levels posted since the last call, for the lend; they start again from 0.
    pub fn take_posted_levels(&mut self) -> [u8; 2] {
        core::mem::take(&mut self.posted_level)
    }

    /// Whether an order with a level was posted since the last `take_posted_levels`: the lend for
    /// it is still to be made.
    pub fn posted_waits(&self) -> bool {
        self.posted_level != [0; 2]
    }

    /// The levels the data thread and the change thread hold from a beat on: for each, the
    /// highest level of the orders of its table that are not free (`Orders::highest_level`). An
    /// order posted before the beat and still open keeps lending, so the thread stays at the level
    /// of the request it owes until the loop takes the answer.
    pub fn beat_levels(&self) -> [u8; 2] {
        if cfg!(feature = "break-layerd-beat-drops-lend") {
            return [0; 2];
        }
        [
            self.orders.highest_level(),
            self.changes.map_or(0, |(orders, _)| orders.highest_level()),
        ]
    }

    fn note_level(&mut self) {
        let k = usize::from(self.in_changes && self.changes.is_some());
        self.posted_level[k] = self.posted_level[k].max(self.level);
    }

    /// The table the calls of the step go to, and its kick.
    fn table(&self) -> (&'a Orders, fn()) {
        match self.changes {
            Some(changes) if self.in_changes => changes,
            _ => (self.orders, self.kick),
        }
    }

    /// Whether the changes of the step are orders of the change thread.
    fn changing(&self) -> bool {
        self.owner.is_some() && self.in_changes && self.changes.is_some()
    }

    /// The answer of the change `request` of the owner's place, decoded by `decode`; `wait()` while
    /// it is not there. A change is sent once: the order is posted when the place is free, and the
    /// answer is taken when the thread has written it, whatever else the step did meanwhile; the
    /// body of the order is compared with the request only to find a step that went another way,
    /// which is an error of the job (the change was made or not, and sending another would change
    /// the volume twice), never a new order. A step that makes more than one change must remember
    /// in its job how far it came: asked again it would post the first change again.
    fn change<T>(
        &mut self,
        build: impl FnOnce(&mut Writer) -> Result<(), Status>,
        decode: impl FnOnce(&[u8]) -> R<T>,
    ) -> R<T> {
        let Some(place) = self.owner else {
            return Err(Status::BadSize);
        };
        let (orders, kick) = self.table();
        // A job took the place since the last order: what an earlier owner left is no longer its.
        if core::mem::take(&mut self.owner_changed[place]) {
            orders.new_owner(place);
        }
        match orders.state(place) {
            FREE => {}
            ENDED if orders.orphaned(place) => {
                // The answer of an owner that is gone: no one's.
                orders.free(place);
                self.dropped += 1;
            }
            ENDED => {
                let t_take = crate::stamps::begin();
                // The tests look at the body of the order, and a step that went another way is an
                // error of the job (the service does not build the request again for it: the
                // jobs are checked by the tests that answer `wait()` once to every call).
                let built = if cfg!(test) || cfg!(feature = "break-layerd-change-resent") {
                    let mut w = Writer::new();
                    build(&mut w)?;
                    Some(w)
                } else {
                    None
                };
                let same = built
                    .as_ref()
                    .is_none_or(|w| orders.matches(place, w.as_bytes()));
                // The break `break-layerd-change-resent` sends the change again when the answer is
                // another's, so a step that went another way changes the volume twice.
                if cfg!(feature = "break-layerd-change-resent")
                    && !same
                    && let Some(w) = &built
                {
                    orders.free(place);
                    if orders.post(place, self.level, false, w.as_bytes()) == Post::Posted {
                        self.posted += 1;
                        kick();
                    }
                    return Err(wait());
                }
                let answer = orders.answer(place).map(|(b, _)| b);
                let done = match answer {
                    Some(answer) if same => decode(answer),
                    _ => {
                        self.mismatched += 1;
                        Err(Status::Unknown(p::IO))
                    }
                };
                orders.free(place);
                self.taken += 1;
                crate::stamps::end(crate::stamps::TAKE, t_take);
                return done;
            }
            _ => return Err(wait()),
        }
        let t_build = crate::stamps::begin();
        let mut w = Writer::new();
        build(&mut w)?;
        crate::stamps::end(crate::stamps::BUILD, t_build);
        let t_post = crate::stamps::begin();
        if orders.post(place, self.level, false, w.as_bytes()) == Post::Posted {
            self.posted += 1;
            self.note_level();
            kick();
        }
        crate::stamps::end(crate::stamps::POST, t_post);
        Err(wait())
    }

    /// The answer of the order `request` of the owner's place, decoded by `decode`; `wait()` while
    /// it is not there.
    fn read<T>(&mut self, request: &[u8], decode: impl FnOnce(&[u8], u64, &mut V) -> R<T>) -> R<T> {
        let Some(place) = self.owner else {
            return Err(Status::BadSize);
        };
        let (orders, kick) = self.table();
        if self.in_changes && core::mem::take(&mut self.owner_changed[place]) {
            orders.new_owner(place);
        }
        let t_take = crate::stamps::begin();
        match orders.state(place) {
            FREE => {}
            // The break `break-layerd-data-no-check` takes the answer of whatever order the place
            // holds, with no look at the method and the bytes.
            ENDED
                if cfg!(feature = "break-layerd-data-no-check")
                    || orders.matches(place, request) =>
            {
                let (bytes, handle) = orders.answer(place).ok_or_else(wait)?;
                let done = decode(bytes, handle, &mut self.inner);
                orders.free(place);
                self.taken += 1;
                crate::stamps::end(crate::stamps::TAKE, t_take);
                return done;
            }
            ENDED => {
                self.drop_answer(place);
            }
            _ => return Err(wait()),
        }
        let t_post = crate::stamps::begin();
        if orders.post(place, self.level, false, request) == Post::Posted {
            self.posted += 1;
            self.note_level();
            kick();
        }
        crate::stamps::end(crate::stamps::POST, t_post);
        Err(wait())
    }

    /// The ended order of `place` is no answer to the step: it goes, and what it carried is
    /// closed: the pass of an EXPORT (adopting it closes it when it drops), and the description a
    /// successful OPEN opened (a CLOSE goes out as an order with no reply).
    fn drop_answer(&mut self, place: usize) {
        let (orders, kick) = self.table();
        self.drop_answer_in(orders, kick, place);
    }

    fn drop_answer_in(&mut self, orders: &Orders, kick: fn(), place: usize) {
        let mut close = None;
        if let (Some((answer, handle)), Some(request)) =
            (orders.answer(place), orders.request_of(place))
        {
            if handle != 0 {
                drop(self.inner.adopt_pass(handle));
            } else if request.len() >= 2
                && matches!(
                    Method::from_number(u16::from_le_bytes([request[0], request[1]])),
                    Some(Method::Open | Method::OpenNumbered)
                )
                && let Ok(mut r) = p::reply(answer)
                && let Ok(opened) = r.u32()
            {
                close = Some(opened);
            }
        }
        orders.free(place);
        self.dropped += 1;
        if let Some(handle) = close
            && let Ok((bytes, len)) = request(|w| p::handle_call(Method::Close, handle, w))
            && orders.post(place, levels::LAYERD.level, true, &bytes[..len]) == Post::Posted
        {
            // The service's own work, at the level of its loop, noted for the table it went to.
            self.posted += 1;
            let changes = self.changes.is_some_and(|(c, _)| core::ptr::eq(c, orders));
            let noted = &mut self.posted_level[usize::from(changes)];
            *noted = (*noted).max(levels::LAYERD.level);
            kick();
        }
    }

    /// The answers that nobody will take: those of a place whose owner went (`owned` says no), and
    /// those of an owner that is not the present one. They are dropped, and a description a
    /// successful OPEN opened is closed. The loop calls it when a thread has answered.
    pub fn sweep(&mut self, owned: impl Fn(usize) -> bool) {
        self.sweep_both(&owned, &owned);
    }

    /// `sweep` with the owners of the places of each table: the places of the change thread are the
    /// jobs', the commit job's (the place of the build) and the reaper's.
    pub fn sweep_both(
        &mut self,
        owned_reads: &dyn Fn(usize) -> bool,
        owned_changes: &dyn Fn(usize) -> bool,
    ) {
        // The places a job took since the last order of the change thread: their old answers are
        // no one's.
        if let Some((orders, _)) = self.changes {
            for place in 0..crate::orders::JOBS {
                if core::mem::take(&mut self.owner_changed[place]) {
                    orders.new_owner(place);
                }
            }
        }
        let mut tables = [(self.orders, self.kick), (self.orders, self.kick)];
        if let Some(changes) = self.changes {
            tables[1] = changes;
        }
        for (k, (orders, kick)) in tables.into_iter().enumerate() {
            if k == 1 && self.changes.is_none() {
                break;
            }
            for place in 0..crate::orders::PLACES {
                let owned = if k == 0 {
                    owned_reads(place)
                } else {
                    owned_changes(place)
                };
                if orders.state(place) == ENDED && (orders.orphaned(place) || !owned) {
                    self.drop_answer_in(orders, kick, place);
                }
            }
        }
    }
}

fn request(
    build: impl FnOnce(&mut Writer) -> Result<(), Status>,
) -> R<([u8; abi::MESSAGE_MAX], usize)> {
    let mut w = Writer::new();
    build(&mut w)?;
    let mut out = [0u8; abi::MESSAGE_MAX];
    let bytes = w.as_bytes();
    out[..bytes.len()].copy_from_slice(bytes);
    Ok((out, bytes.len()))
}

impl<V: Volume> Volume for Posted<'_, V> {
    type Pass = V::Pass;

    fn post_begin(&mut self, owner: usize) {
        self.owner = Some(owner);
        self.in_changes = false;
    }

    fn post_begin_changes(&mut self, owner: usize) {
        self.owner = Some(owner);
        self.in_changes = self.changes.is_some();
    }

    fn post_end(&mut self) {
        self.owner = None;
        self.in_changes = false;
    }

    fn walk_waits(&mut self, wait: bool) {
        self.inner.walk_waits(wait);
    }

    fn new_owner(&mut self, owner: usize) {
        self.orders.new_owner(owner);
        // The build's place is the commit job's in the table of the change thread: only a job of the
        // table of jobs takes a place there.
        if owner < crate::orders::JOBS && self.changes.is_some() {
            self.owner_changed[owner] = true;
        }
    }

    fn adopt_pass(&mut self, raw: u64) -> Option<Self::Pass> {
        self.inner.adopt_pass(raw)
    }

    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32> {
        if self.owner.is_none() {
            return self.inner.open(path, flags, mode);
        }
        let (bytes, len) = request(|w| p::open(path, flags, mode, w))?;
        self.read(&bytes[..len], |answer, _, _| p::reply(answer)?.u32())
    }

    fn open_into(&mut self, place: u32, pid: u32, flags: u32, path: &[u8]) -> R<()> {
        if self.owner.is_none() {
            return self.inner.open_into(place, pid, flags, path);
        }
        let (bytes, len) = request(|w| {
            p::open_into(
                &p::OpenInto {
                    handle: place,
                    pid,
                    flags,
                    mode: 0,
                    path,
                },
                w,
            )
        })?;
        self.read(&bytes[..len], |answer, _, _| p::reply(answer).map(drop))
    }

    fn stat(&mut self, path: &[u8]) -> R<p::Stat> {
        if self.owner.is_none() {
            return self.inner.stat(path);
        }
        let (bytes, len) = request(|w| p::path_call(Method::Stat, path, w))?;
        self.read(&bytes[..len], |answer, _, _| {
            let mut r = p::reply(answer)?;
            p::Stat::from_bytes(r.bytes(p::STAT_LEN)?)
        })
    }

    fn close(&mut self, handle: u32) -> R<()> {
        let Some(place) = self.owner else {
            return self.inner.close(handle);
        };
        // The close of a change job is a change with an answer (the last flush of a written file
        // may fail), sent once like the others.
        if self.changing() {
            return self.change(
                |w| p::handle_call(Method::Close, handle, w),
                |a| p::reply(a).map(drop),
            );
        }
        // The place holds nothing of this step: an answer nobody took goes first.
        let (orders, kick) = self.table();
        if orders.state(place) == ENDED {
            self.drop_answer(place);
        }
        let (bytes, len) = request(|w| p::handle_call(Method::Close, handle, w))?;
        match orders.post(place, self.level, true, &bytes[..len]) {
            Post::Posted => {
                self.posted += 1;
                self.note_level();
                kick();
                Ok(())
            }
            Post::Busy => Err(wait()),
        }
    }

    fn read_dir_attr_raw(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        if self.owner.is_none() {
            return self.inner.read_dir_attr_raw(handle, out);
        }
        let (bytes, len) = request(|w| p::handle_call(Method::ReaddirAttr, handle, w))?;
        self.read(&bytes[..len], |answer, _, _| {
            let mut r = p::reply(answer)?;
            let more = match r.u32()? {
                0 => false,
                1 => true,
                _ => return Err(Status::BadSize),
            };
            let rest = r.bytes(r.left())?;
            out[..rest.len()].copy_from_slice(rest);
            Ok((rest.len(), more))
        })
    }

    fn export(&mut self, handle: u32) -> R<Self::Pass> {
        if self.owner.is_none() {
            return self.inner.export(handle);
        }
        let (bytes, len) = request(|w| p::handle_call(Method::Export, handle, w))?;
        self.read(&bytes[..len], |answer, raw, inner| {
            p::reply(answer)?;
            inner.adopt_pass(raw).ok_or(Status::BadSize)
        })
    }

    fn open_numbered(&mut self, path: &[u8], flags: u32, mode: u32, ino: u64) -> R<u32> {
        if self.changing() {
            return self.change(
                |w| p::open_numbered(path, flags, mode, ino, w),
                |answer| p::reply(answer)?.u32(),
            );
        }
        self.stray();
        self.inner.open_numbered(path, flags, mode, ino)
    }
    fn truncate(&mut self, handle: u32, size: u64) -> R<()> {
        if self.changing() {
            return self.change(|w| p::truncate(handle, size, w), |a| p::reply(a).map(drop));
        }
        self.stray();
        self.inner.truncate(handle, size)
    }
    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()> {
        if self.changing() {
            return self.change(|w| p::chmod(path, mode, w), |a| p::reply(a).map(drop));
        }
        self.stray();
        self.inner.chmod(path, mode)
    }
    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()> {
        if self.changing() {
            return self.change(|w| p::chown(path, uid, gid, w), |a| p::reply(a).map(drop));
        }
        self.stray();
        self.inner.chown(path, uid, gid)
    }
    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()> {
        if self.changing() {
            return self.change(
                |w| {
                    p::utimens(
                        path,
                        p::TimeSpec::from_word(atime)?,
                        p::TimeSpec::from_word(mtime)?,
                        w,
                    )
                },
                |a| p::reply(a).map(drop),
            );
        }
        self.stray();
        self.inner.utimens(path, atime, mtime)
    }
    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize> {
        if self.changing() {
            let max = out.len();
            let count = max.min(p::MAX_READ) as u32;
            let (bytes, len) = request(|w| p::read(handle, count, w))?;
            return self.read(&bytes[..len], |answer, _, _| {
                let mut r = p::reply(answer)?;
                let n = r.u32()? as usize;
                let data = r.bytes(n)?;
                let take = n.min(max);
                out[..take].copy_from_slice(&data[..take]);
                Ok(take)
            });
        }
        self.stray();
        self.inner.read(handle, out)
    }
    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize> {
        if self.changing() {
            return self.change(
                |w| p::write(handle, bytes, w),
                |answer| Ok(p::reply(answer)?.u32()? as usize),
            );
        }
        self.stray();
        self.inner.write(handle, bytes)
    }
    fn fsync(&mut self, handle: u32) -> R<()> {
        if self.changing() {
            return self.change(
                |w| p::handle_call(Method::Fsync, handle, w),
                |a| p::reply(a).map(drop),
            );
        }
        self.stray();
        self.inner.fsync(handle)
    }
    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()> {
        if self.changing() {
            return self.change(|w| p::mkdir(path, mode, w), |a| p::reply(a).map(drop));
        }
        self.stray();
        self.inner.mkdir(path, mode)
    }
    fn mkdir_numbered(&mut self, path: &[u8], mode: u32, ino: u64) -> R<()> {
        if self.changing() {
            return self.change(
                |w| p::mkdir_numbered(path, mode, ino, w),
                |a| p::reply(a).map(drop),
            );
        }
        self.stray();
        self.inner.mkdir_numbered(path, mode, ino)
    }
    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()> {
        if self.changing() {
            return self.change(|w| p::rename(from, to, w), |a| p::reply(a).map(drop));
        }
        self.stray();
        self.inner.rename(from, to)
    }
    fn writers(&mut self, path: &[u8]) -> R<u32> {
        self.stray();
        self.inner.writers(path)
    }
    fn read_only(&mut self, path: &[u8]) -> R<()> {
        self.stray();
        self.inner.read_only(path)
    }
    fn read_write(&mut self, path: &[u8]) -> R<()> {
        self.stray();
        self.inner.read_write(path)
    }
    fn cut(&mut self, point: u8) {
        self.inner.cut(point)
    }
    fn unlink(&mut self, path: &[u8]) -> R<()> {
        if self.changing() {
            return self.change(
                |w| p::path_call(Method::Unlink, path, w),
                |a| p::reply(a).map(drop),
            );
        }
        self.stray();
        self.inner.unlink(path)
    }
    fn rmdir(&mut self, path: &[u8]) -> R<()> {
        if self.changing() {
            return self.change(
                |w| p::path_call(Method::Rmdir, path, w),
                |a| p::reply(a).map(drop),
            );
        }
        self.stray();
        self.inner.rmdir(path)
    }
    fn read_dir(&mut self, handle: u32, visit: Visit<'_>) -> R<bool> {
        if self.changing() {
            // A listing moves the cursor of the description: sent once, like a change.
            return self.change(
                |w| p::handle_call(Method::Readdir, handle, w),
                |answer| {
                    let r = p::reply(answer)?;
                    let mut entries = p::read_dir_reply(r)?;
                    while let Some(e) = entries.next_entry()? {
                        visit(e.ino, e.kind, e.name);
                    }
                    Ok(entries.more)
                },
            );
        }
        self.stray();
        self.inner.read_dir(handle, visit)
    }
    fn read_dir_raw(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        self.stray();
        self.inner.read_dir_raw(handle, out)
    }
    fn load_begin(&mut self, layer: u8, root: &[u8; 32]) -> R<bool> {
        self.inner.load_begin(layer, root)
    }
    fn load_poll(&mut self) -> R<LoadPoll> {
        self.inner.load_poll()
    }
    fn load_chunk(&self) -> Option<&crate::feed::Chunk> {
        self.inner.load_chunk()
    }
    fn load_release(&mut self) {
        self.inner.load_release()
    }
    fn load_opaque(&self, line: u64) -> bool {
        self.inner.load_opaque(line)
    }
    fn load_root_opaque(&self) -> bool {
        self.inner.load_root_opaque()
    }
    fn load_cancel(&mut self) {
        self.inner.load_cancel()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orders::{BUILD, BYTES, POSTED, TAKEN};
    use crate::testkit::FakeVolume;

    fn kick() {}

    /// The thread's side by hand: takes the earliest order and answers it with `answer` (bytes
    /// after the status 0) and `handle`.
    fn serve(t: &Orders, answer: &[u8], handle: u64) -> Vec<u8> {
        let mut out = [0u8; BYTES];
        let (place, len, no_reply) = t.take(&mut out).expect("an order is posted");
        let mut reply = 0u32.to_le_bytes().to_vec();
        reply.extend_from_slice(answer);
        t.finish(place, if no_reply { b"" } else { &reply }, handle);
        out[..len].to_vec()
    }

    fn stat_answer() -> Vec<u8> {
        let stat = p::Stat {
            kind: p::KIND_FILE,
            mode: 0o644,
            uid: 3,
            gid: 4,
            size: 9,
            ino: 5,
            atime: 0,
            mtime: 0,
            ctime: 0,
            nlink: 1,
        };
        stat.to_bytes().to_vec()
    }

    #[test]
    fn every_posting_path_leaves_a_posted_level_for_the_lend() {
        let (data, changes) = (Orders::new(), Orders::new());
        let mut v = Posted::new(FakeVolume::default(), &data, kick).with_changes(&changes, kick);
        assert!(!v.posted_waits());
        // A change of a job or of the commit job, and one of the reaper in its own place.
        for (level, place) in [(30, 3), (levels::LAYERD.level, crate::orders::REAPER)] {
            v.level = level;
            v.post_begin_changes(place);
            assert_eq!(v.mkdir(b"/a", 0o755), Err(wait()));
            v.post_end();
            assert!(v.posted_waits(), "a change at {level}");
            assert_eq!(v.take_posted_levels(), [0, level]);
            assert!(!v.posted_waits());
        }
        // A read of a job (the step that goes on to wait).
        v.level = 31;
        v.post_begin(4);
        assert_eq!(v.stat(b"/a/b"), Err(wait()));
        v.post_end();
        assert!(v.posted_waits(), "a read");
        assert_eq!(v.take_posted_levels(), [31, 0]);
        // A close with no reply.
        v.post_begin(5);
        v.close(7).unwrap();
        v.post_end();
        assert!(v.posted_waits(), "a close");
        assert_eq!(v.take_posted_levels(), [31, 0]);
    }

    #[test]
    fn the_close_of_a_dropped_open_is_posted_at_the_level_of_the_service() {
        for in_changes in [false, true] {
            let (data, changes) = (Orders::new(), Orders::new());
            let mut v =
                Posted::new(FakeVolume::default(), &data, kick).with_changes(&changes, kick);
            let table = if in_changes { &changes } else { &data };
            v.new_owner(3);
            v.level = 30;
            if in_changes {
                v.post_begin_changes(3);
            } else {
                v.post_begin(3);
            }
            assert_eq!(v.open(b"/etc/f", p::READ, 0), Err(wait()));
            v.post_end();
            v.take_posted_levels();
            serve(table, &42u32.to_le_bytes(), 0);
            // Nobody owns the place any more.
            v.sweep(|place| place != 3);
            let want = if in_changes {
                [0, levels::LAYERD.level]
            } else {
                [levels::LAYERD.level, 0]
            };
            assert_eq!(table.highest_level(), levels::LAYERD.level);
            assert!(v.posted_waits(), "the close of the dropped answer");
            assert_eq!(v.take_posted_levels(), want);
        }
    }

    #[test]
    fn the_beat_keeps_the_level_of_an_order_that_is_still_open() {
        let (data, changes) = (Orders::new(), Orders::new());
        let mut v = Posted::new(FakeVolume::default(), &data, kick).with_changes(&changes, kick);
        v.level = 30;
        v.post_begin(2);
        assert_eq!(v.stat(b"/a/b"), Err(wait()));
        v.post_end();
        v.level = 31;
        v.post_begin_changes(3);
        assert_eq!(v.stat(b"/a/c"), Err(wait()));
        v.post_end();
        assert_eq!(v.take_posted_levels(), [30, 31]);
        // The beat comes while each order is posted, and again while its answer waits for the
        // loop: nothing was posted since the last look, and both threads keep their levels.
        assert_eq!(v.take_posted_levels(), [0, 0]);
        assert_eq!(v.beat_levels(), [30, 31], "with the orders posted");
        serve(&data, &stat_answer(), 0);
        serve(&changes, &stat_answer(), 0);
        assert_eq!(v.beat_levels(), [30, 31], "with the answers not taken");
        v.post_begin(2);
        v.stat(b"/a/b").unwrap();
        v.post_end();
        v.post_begin_changes(3);
        v.stat(b"/a/c").unwrap();
        v.post_end();
        assert_eq!(v.beat_levels(), [0, 0], "with nothing owed");
    }

    #[test]
    fn a_read_is_posted_waits_and_takes_its_answer_when_the_thread_has_it() {
        let t = Orders::new();
        let mut v = Posted::new(FakeVolume::default(), &t, kick);
        v.post_begin(2);
        assert_eq!(v.stat(b"/a/b"), Err(wait()));
        assert_eq!(t.state(2), POSTED);
        // Asked again before the thread has the order: still waiting, nothing posted twice.
        assert_eq!(v.stat(b"/a/b"), Err(wait()));
        assert_eq!(v.posted, 1);
        serve(&t, &stat_answer(), 0);
        let got = v.stat(b"/a/b").unwrap();
        assert_eq!((got.ino, got.uid, got.gid), (5, 3, 4));
        assert_eq!(t.state(2), FREE);
        assert_eq!((v.posted, v.taken, v.dropped, v.strays), (1, 1, 0, 0));
    }

    #[test]
    fn an_answer_to_another_order_is_dropped_and_the_order_is_sent_again() {
        let t = Orders::new();
        let mut v = Posted::new(FakeVolume::default(), &t, kick);
        v.post_begin(2);
        assert_eq!(v.stat(b"/a/b"), Err(wait()));
        serve(&t, &stat_answer(), 0);
        // The step went another way between its passes (a neighbour was renamed): another path.
        assert_eq!(v.stat(b"/a/c"), Err(wait()));
        assert_eq!(v.dropped, 1);
        assert_eq!(t.state(2), POSTED);
        let sent = serve(&t, &stat_answer(), 0);
        assert!(sent.windows(4).any(|w| w == b"/a/c"));
        assert!(v.stat(b"/a/c").is_ok());
        // The same path with a different method is no match either.
        assert_eq!(v.open(b"/a/c", 1, 0), Err(wait()));
        serve(&t, &7u32.to_le_bytes(), 0);
        assert_eq!(v.stat(b"/a/c"), Err(wait()));
        assert_eq!(v.dropped, 2);
    }

    #[test]
    fn the_body_is_compared_whole() {
        // Two opens that differ in the flags alone are two orders.
        let t = Orders::new();
        let mut v = Posted::new(FakeVolume::default(), &t, kick);
        v.post_begin(0);
        assert_eq!(v.open(b"/d", 1, 0), Err(wait()));
        serve(&t, &9u32.to_le_bytes(), 0);
        assert_eq!(v.open(b"/d", 2, 0), Err(wait()));
        assert_eq!(v.dropped, 1);
    }

    #[test]
    fn a_close_is_an_order_with_no_reply_and_the_step_does_not_wait() {
        let t = Orders::new();
        let mut v = Posted::new(FakeVolume::default(), &t, kick);
        v.post_begin(BUILD);
        assert_eq!(v.close(4), Ok(()));
        assert_eq!(t.state(BUILD), POSTED);
        // The place is busy until the thread has sent it: the next call of the step waits.
        assert_eq!(v.stat(b"/x"), Err(wait()));
        let sent = serve(&t, b"", 0);
        assert!(!sent.is_empty());
        assert_eq!(t.state(BUILD), FREE);
        assert_eq!(v.stat(b"/x"), Err(wait()));
        assert_eq!(t.state(BUILD), POSTED);
    }

    #[test]
    fn a_call_that_is_not_a_read_is_a_stray_and_the_calls_outside_posting_are_the_volumes_own() {
        let t = Orders::new();
        let mut v = Posted::new(FakeVolume::default(), &t, kick);
        // Outside the posting mode the volume answers itself and no order is made.
        let _ = v.stat(b"/nothing");
        assert_eq!(t.busy(), 0);
        assert_eq!(v.strays, 0);
        v.post_begin(1);
        let _ = v.mkdir(b"/d", 0o755);
        let _ = v.unlink(b"/d");
        assert_eq!(v.strays, 2);
        v.post_end();
        let _ = v.mkdir(b"/e", 0o755);
        assert_eq!(v.strays, 2);
        assert_eq!(t.state(1), FREE);
        assert_eq!(TAKEN, 2);
    }

    /// A change thread's table next to the data thread's, as the loop has them.
    fn tables() -> (Orders, Orders) {
        (Orders::new(), Orders::new())
    }

    fn status_answer(t: &Orders, code: u32) -> Vec<u8> {
        let mut out = [0u8; BYTES];
        let (place, len, _) = t.take(&mut out).expect("an order is posted");
        t.finish(place, &code.to_le_bytes(), 0);
        out[..len].to_vec()
    }

    #[test]
    fn a_change_is_sent_once_and_its_answer_is_applied_in_a_later_step() {
        let (reads, changes) = tables();
        let mut v = Posted::new(FakeVolume::default(), &reads, kick).with_changes(&changes, kick);
        v.post_begin_changes(3);
        assert_eq!(v.rename(b"/a", b"/b"), Err(wait()));
        assert_eq!(changes.state(3), POSTED);
        assert_eq!(reads.busy(), 0);
        // Asked again before the thread has the order, and while it has it: nothing is sent twice.
        assert_eq!(v.rename(b"/a", b"/b"), Err(wait()));
        let sent = status_answer(&changes, 0);
        assert!(sent.windows(2).any(|w| w == b"/a"));
        assert_eq!(v.posted, 1);
        // The answer is the step's: the rename is done, and the place is free for the next call.
        assert_eq!(v.rename(b"/a", b"/b"), Ok(()));
        assert_eq!(changes.state(3), FREE);
        assert_eq!((v.posted, v.taken, v.strays, v.mismatched), (1, 1, 0, 0));
    }

    #[test]
    fn a_change_that_met_the_walk_gives_the_status_back_and_is_sent_again_by_the_next_call() {
        let (reads, changes) = tables();
        let mut v = Posted::new(FakeVolume::default(), &reads, kick).with_changes(&changes, kick);
        v.post_begin_changes(0);
        assert_eq!(v.unlink(b"/x"), Err(wait()));
        status_answer(&changes, proto_data::WALKING);
        assert_eq!(v.unlink(b"/x"), Err(Status::Unknown(proto_data::WALKING)));
        assert_eq!(changes.state(0), FREE);
        // The job holds its stage and asks again after the walk: that is a new order.
        assert_eq!(v.unlink(b"/x"), Err(wait()));
        assert_eq!(v.posted, 2);
        status_answer(&changes, 0);
        assert_eq!(v.unlink(b"/x"), Ok(()));
    }

    #[test]
    fn an_answer_to_another_change_is_an_error_and_never_a_new_order() {
        let (reads, changes) = tables();
        let mut v = Posted::new(FakeVolume::default(), &reads, kick).with_changes(&changes, kick);
        v.post_begin_changes(1);
        assert_eq!(v.rmdir(b"/d"), Err(wait()));
        status_answer(&changes, 0);
        // The step went another way: the change was made or not, and another is not sent.
        assert_eq!(v.rmdir(b"/e"), Err(Status::Unknown(p::IO)));
        assert_eq!((v.mismatched, v.posted), (1, 1));
        assert_eq!(changes.state(1), FREE);
    }

    #[test]
    fn the_reads_of_a_change_job_go_to_the_change_thread_and_the_others_to_the_data_thread() {
        let (reads, changes) = tables();
        let mut v = Posted::new(FakeVolume::default(), &reads, kick).with_changes(&changes, kick);
        v.post_begin_changes(2);
        assert_eq!(v.stat(b"/a"), Err(wait()));
        assert_eq!((changes.state(2), reads.state(2)), (POSTED, FREE));
        serve(&changes, &stat_answer(), 0);
        assert!(v.stat(b"/a").is_ok());
        v.post_end();
        v.post_begin(2);
        assert_eq!(v.stat(b"/a"), Err(wait()));
        assert_eq!((changes.state(2), reads.state(2)), (FREE, POSTED));
        // In the reads' mode a change is a stray.
        let _ = v.rename(b"/a", b"/b");
        assert_eq!(v.strays, 1);
    }

    #[test]
    fn an_answer_of_a_change_whose_owner_went_is_dropped_and_a_description_it_opened_is_closed() {
        let (reads, changes) = tables();
        let mut v = Posted::new(FakeVolume::default(), &reads, kick).with_changes(&changes, kick);
        v.post_begin_changes(4);
        assert_eq!(v.open_numbered(b"/n", 0, 0o644, 9), Err(wait()));
        serve(&changes, &6u32.to_le_bytes(), 0);
        v.post_end();
        v.new_owner(4);
        v.sweep(|_| true);
        // The order of the old owner went, and its open file is closed by an order with no reply.
        assert_eq!(v.dropped, 1);
        assert_eq!(changes.state(4), POSTED);
        let closed = serve(&changes, b"", 0);
        assert_eq!(
            u16::from_le_bytes([closed[0], closed[1]]),
            Method::Close as u16
        );
    }
}
