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
            strays: 0,
            posted: 0,
            taken: 0,
            dropped: 0,
        }
    }

    fn stray(&mut self) {
        if self.owner.is_some() {
            self.strays += 1;
        }
    }

    /// The answer of the order `request` of the owner's place, decoded by `decode`; `wait()` while
    /// it is not there.
    fn read<T>(&mut self, request: &[u8], decode: impl FnOnce(&[u8], u64, &mut V) -> R<T>) -> R<T> {
        let Some(place) = self.owner else {
            return Err(Status::BadSize);
        };
        match self.orders.state(place) {
            FREE => {}
            // The break `break-layerd-data-no-check` takes the answer of whatever order the place
            // holds, with no look at the method and the bytes.
            ENDED
                if cfg!(feature = "break-layerd-data-no-check")
                    || self.orders.matches(place, request) =>
            {
                let (bytes, handle) = self.orders.answer(place).ok_or_else(wait)?;
                let done = decode(bytes, handle, &mut self.inner);
                self.orders.free(place);
                self.taken += 1;
                return done;
            }
            ENDED => {
                self.drop_answer(place);
            }
            _ => return Err(wait()),
        }
        if self.orders.post(place, self.level, false, request) == Post::Posted {
            self.posted += 1;
            (self.kick)();
        }
        Err(wait())
    }

    /// The ended order of `place` is no answer to the step: it goes, and what it carried is
    /// closed: the pass of an EXPORT (adopting it closes it when it drops), and the description a
    /// successful OPEN opened (a CLOSE goes out as an order with no reply).
    fn drop_answer(&mut self, place: usize) {
        let mut close = None;
        if let (Some((answer, handle)), Some(request)) =
            (self.orders.answer(place), self.orders.request_of(place))
        {
            if handle != 0 {
                drop(self.inner.adopt_pass(handle));
            } else if request.len() >= 2
                && u16::from_le_bytes([request[0], request[1]]) == Method::Open as u16
                && let Ok(mut r) = p::reply(answer)
                && let Ok(opened) = r.u32()
            {
                close = Some(opened);
            }
        }
        self.orders.free(place);
        self.dropped += 1;
        if let Some(handle) = close
            && let Ok((bytes, len)) = request(|w| p::handle_call(Method::Close, handle, w))
            && self.orders.post(place, 0, true, &bytes[..len]) == Post::Posted
        {
            self.posted += 1;
            (self.kick)();
        }
    }

    /// The answers that nobody will take: those of a place whose owner went (`owned` says no), and
    /// those of an owner that is not the present one. They are dropped, and a description a
    /// successful OPEN opened is closed. The loop calls it when the data thread has answered.
    pub fn sweep(&mut self, owned: impl Fn(usize) -> bool) {
        for place in 0..crate::orders::PLACES {
            if self.orders.state(place) == ENDED && (self.orders.orphaned(place) || !owned(place)) {
                self.drop_answer(place);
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
    }

    fn post_end(&mut self) {
        self.owner = None;
    }

    fn walk_waits(&mut self, wait: bool) {
        self.inner.walk_waits(wait);
    }

    fn new_owner(&mut self, owner: usize) {
        self.orders.new_owner(owner);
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
        // The place holds nothing of this step: an answer nobody took goes first.
        if self.orders.state(place) == ENDED {
            self.drop_answer(place);
        }
        let (bytes, len) = request(|w| p::handle_call(Method::Close, handle, w))?;
        match self.orders.post(place, self.level, true, &bytes[..len]) {
            Post::Posted => {
                self.posted += 1;
                (self.kick)();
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
        self.stray();
        self.inner.open_numbered(path, flags, mode, ino)
    }
    fn truncate(&mut self, handle: u32, size: u64) -> R<()> {
        self.stray();
        self.inner.truncate(handle, size)
    }
    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.stray();
        self.inner.chmod(path, mode)
    }
    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()> {
        self.stray();
        self.inner.chown(path, uid, gid)
    }
    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()> {
        self.stray();
        self.inner.utimens(path, atime, mtime)
    }
    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize> {
        self.stray();
        self.inner.read(handle, out)
    }
    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize> {
        self.stray();
        self.inner.write(handle, bytes)
    }
    fn fsync(&mut self, handle: u32) -> R<()> {
        self.stray();
        self.inner.fsync(handle)
    }
    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.stray();
        self.inner.mkdir(path, mode)
    }
    fn mkdir_numbered(&mut self, path: &[u8], mode: u32, ino: u64) -> R<()> {
        self.stray();
        self.inner.mkdir_numbered(path, mode, ino)
    }
    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()> {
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
        self.stray();
        self.inner.unlink(path)
    }
    fn rmdir(&mut self, path: &[u8]) -> R<()> {
        self.stray();
        self.inner.rmdir(path)
    }
    fn read_dir(&mut self, handle: u32, visit: Visit<'_>) -> R<bool> {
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
}
