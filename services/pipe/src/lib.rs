// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pipes of the pipe service (5e), apart from its loop: a pool of
//! PIPES rings of CAPACITY bytes, two descriptions for each, the
//! descriptions each session holds, and the operations that wait at each
//! end. A description counts the sessions that hold it (its references):
//! a pipe has no writer once its write end has none, and no reader once
//! its read end has none. A session that goes lets go of its descriptions
//! in steps of one description each (`gone`, `step`), so no step of the
//! service grows with what a session held; the loop wakes the operations
//! each change names (`Wakes`). Every operation here is O(1) or bounded
//! by WAITERS or HELD_MAX.

#![cfg_attr(not(test), no_std)]

pub mod admissions;
pub mod carry;
pub mod counters;
pub mod event;
pub mod ipc;
pub mod memfd;
pub mod named;
pub mod sockets;
pub mod verify;
pub mod watches;
pub use named::NamedInode;
use proto_pipe::event::{EVENT_END, EVENTFDS};
use proto_pipe::memfd::{MEMFD_END, MEMFDS};
use proto_pipe::sock::{PASS, SOCK_END, SOCKETS};
use proto_pipe::{Endpoint, NAMED_END, NAMED_MAX};

pub use proto_pipe::{
    AGAIN, ATOMIC, BAD_FD, BROKEN, CAPACITY, CREATED_MAX, HELD_MAX, INVALID, MFILE, NFILE,
    NONBLOCK, PIPES, WAITERS, WRITE_END,
};

/// The descriptions of the service: two for each pipe.
pub const DESCRIPTIONS: usize = 2 * PIPES;

/// An operation that waits: the label of its client and its key.
pub type Waiter = (u64, u64);

/// The descriptions a session holds, a bit for each.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    bits: u128,
    named: u128,
    socks: u64,
    events: u128,
    memfds: u64,
}

impl Held {
    pub fn holds(&self, description: u32) -> bool {
        // The numbers of passes (`PASS` and above) have bits 28 to 31 set: a number is told
        // from them before any of its bits is looked at.
        if description >= PASS {
            false
        } else if description & NAMED_END != 0 {
            let slot = (description & !NAMED_END) as usize;
            slot < NAMED_MAX && self.named & 1 << slot != 0
        } else if description & SOCK_END != 0 {
            let slot = (description & !SOCK_END) as usize;
            slot < SOCKETS && self.socks & 1 << slot != 0
        } else if description & EVENT_END != 0 {
            let slot = (description & !EVENT_END) as usize;
            slot < EVENTFDS && self.events & 1 << slot != 0
        } else if description & MEMFD_END != 0 {
            let slot = (description & !MEMFD_END) as usize;
            slot < MEMFDS && self.memfds & 1 << slot != 0
        } else {
            (description as usize) < DESCRIPTIONS && self.bits & 1 << description != 0
        }
    }

    pub fn count(&self) -> usize {
        (self.bits.count_ones()
            + self.named.count_ones()
            + self.socks.count_ones()
            + self.events.count_ones()
            + self.memfds.count_ones()) as usize
    }

    /// The exact subset of live descriptions this session already holds.
    /// A pipe place cannot be reused while any session holds either end.
    pub fn select(&self, descriptions: impl IntoIterator<Item = u32>) -> Result<Self, u32> {
        let mut selected = Self::default();
        for description in descriptions {
            if !self.holds(description) {
                return Err(BAD_FD);
            }
            selected.add(description as usize);
        }
        Ok(selected)
    }

    /// Each held end once. Original watch items retain their individual masks.
    pub fn descriptions(self) -> impl Iterator<Item = u32> {
        let mut bits = self.bits;
        let anonymous = core::iter::from_fn(move || {
            if bits == 0 {
                return None;
            }
            let description = bits.trailing_zeros();
            bits &= bits - 1;
            Some(description)
        });
        let mut named = self.named;
        let named = core::iter::from_fn(move || {
            if named == 0 {
                return None;
            }
            let slot = named.trailing_zeros();
            named &= named - 1;
            Some(NAMED_END | slot)
        });
        let mut socks = self.socks;
        let mut events = self.events;
        let mut memfds = self.memfds;
        anonymous
            .chain(named)
            .chain(core::iter::from_fn(move || {
                if socks == 0 {
                    return None;
                }
                let slot = socks.trailing_zeros();
                socks &= socks - 1;
                Some(SOCK_END | slot)
            }))
            .chain(core::iter::from_fn(move || {
                if events == 0 {
                    return None;
                }
                let slot = events.trailing_zeros();
                events &= events - 1;
                Some(EVENT_END | slot)
            }))
            .chain(core::iter::from_fn(move || {
                if memfds == 0 {
                    return None;
                }
                let slot = memfds.trailing_zeros();
                memfds &= memfds - 1;
                Some(MEMFD_END | slot)
            }))
    }

    fn add(&mut self, description: usize) {
        if description & NAMED_END as usize != 0 {
            self.named |= 1 << (description & !(NAMED_END as usize));
        } else if description & SOCK_END as usize != 0 {
            self.socks |= 1 << (description & !(SOCK_END as usize));
        } else if description & EVENT_END as usize != 0 {
            self.events |= 1 << (description & !(EVENT_END as usize));
        } else if description & MEMFD_END as usize != 0 {
            self.memfds |= 1 << (description & !(MEMFD_END as usize));
        } else {
            self.bits |= 1 << description;
        }
        counters::held(self.count());
    }

    fn remove(&mut self, description: usize) {
        if description & NAMED_END as usize != 0 {
            self.named &= !(1 << (description & !(NAMED_END as usize)));
        } else if description & SOCK_END as usize != 0 {
            self.socks &= !(1 << (description & !(SOCK_END as usize)));
        } else if description & EVENT_END as usize != 0 {
            self.events &= !(1 << (description & !(EVENT_END as usize)));
        } else if description & MEMFD_END as usize != 0 {
            self.memfds &= !(1 << (description & !(MEMFD_END as usize)));
        } else {
            self.bits &= !(1 << description);
        }
    }
}

/// The operations a change woke: those that wait at one end.
#[derive(Clone, Copy, Debug, Default)]
pub struct Wakes {
    list: [Option<Waiter>; WAITERS],
    /// A second list: a socket's change wakes its peer and itself.
    extra: [Option<Waiter>; WAITERS],
}

impl Wakes {
    pub fn iter(&self) -> impl Iterator<Item = Waiter> + '_ {
        self.list.iter().chain(self.extra.iter()).flatten().copied()
    }

    /// Adds the operations of `list` to the first of the two lists that is
    /// free; nothing to add adds nothing.
    fn add(&mut self, list: [Option<Waiter>; WAITERS]) {
        if list[0].is_none() {
            return;
        }
        if self.list[0].is_none() {
            self.list = list;
        } else {
            self.extra = list;
        }
    }

    /// Adds one operation to the first free place of the two lists; whether
    /// there was one.
    fn push(&mut self, waiter: Waiter) -> bool {
        match self
            .list
            .iter_mut()
            .chain(self.extra.iter_mut())
            .find(|place| place.is_none())
        {
            Some(place) => {
                *place = Some(waiter);
                true
            }
            None => false,
        }
    }

    fn merge(&mut self, other: &Wakes) {
        self.add(other.list);
        self.add(other.extra);
    }
}

/// One end of a pipe, its description.
#[derive(Clone, Copy, Debug)]
struct End {
    /// The sessions that hold it, the births of Clone among them.
    refs: u16,
    /// The opens of this end of a named pipe so far, wrapping: an open that
    /// waits for the other end sees one that came and went.
    opens: u32,
    nonblock: bool,
    waiters: [Option<Waiter>; WAITERS],
    /// Exactly the occupied FIFO prefix; all remaining places are free.
    count: u8,
}

/// A pipe: its creator's label and root, where its bytes start in the ring and how
/// many there are, and its ends, the read end first.
#[derive(Clone, Copy, Debug)]
struct Pipe {
    live: bool,
    creator: u64,
    root: u64,
    head: u16,
    len: u16,
    ends: [End; 2],
    named: Option<NamedInode>,
    grants: u16,
}

impl End {
    fn check(&self) {
        debug_assert!(usize::from(self.count) <= WAITERS);
        debug_assert!(
            self.waiters[..usize::from(self.count)]
                .iter()
                .all(Option::is_some)
        );
        debug_assert!(
            self.waiters[usize::from(self.count)..]
                .iter()
                .all(Option::is_none)
        );
    }

    /// Keep the live FIFO prefix; insertion then uses its exact free tail.
    #[inline]
    fn keep(&mut self, keep: impl Fn(Waiter) -> bool) {
        self.check();
        let previous = usize::from(self.count);
        let mut at = 0;
        for i in 0..previous {
            let w = self.waiters[i].expect("an occupied FIFO place");
            if keep(w) {
                if at != i {
                    self.waiters[at] = Some(w);
                }
                at += 1;
            }
        }
        self.waiters[at..previous].fill(None);
        self.count = at as u8;
        self.check();
    }

    #[inline]
    fn push(&mut self, waiter: Waiter) -> Result<(), u32> {
        self.check();
        let at = usize::from(self.count);
        if at == WAITERS {
            return Err(AGAIN);
        }
        self.waiters[at] = Some(waiter);
        self.count += 1;
        self.check();
        Ok(())
    }

    const NONE: End = End {
        refs: 0,
        opens: 0,
        nonblock: false,
        waiters: [None; WAITERS],
        count: 0,
    };
}

impl Pipe {
    const FREE: Pipe = Pipe {
        live: false,
        creator: 0,
        root: 0,
        head: 0,
        len: 0,
        ends: [End::NONE; 2],
        named: None,
        grants: 0,
    };
}

/// The pipes and descriptions of the service, their rings among them:
/// the service keeps them in its `.bss`.
pub struct Pipes {
    pipes: [Pipe; PIPES],
    rings: [[u8; CAPACITY]; PIPES],
    /// The references of each description that sessions which went let
    /// go of, and the descriptions that have some: `step` takes them back
    /// one description at a time.
    dropping: [u16; DESCRIPTIONS],
    dirty: u128,
    named_descriptions: [named::Description; NAMED_MAX],
    named_dropping: [u16; NAMED_MAX],
    named_dirty: u128,
    sockets: sockets::Sockets,
    events: event::Events,
    memfds: memfd::Memfds,
    ipc: ipc::Ipc,
}

/// The pipe and the end of `description`, a held one of the kind asked.
fn split(held: &Held, description: u32, write: Option<bool>) -> Result<(usize, usize), u32> {
    if !held.holds(description) {
        return Err(BAD_FD);
    }
    let (pipe, is_write) = proto_pipe::end_of(description);
    if write.is_some_and(|w| w != is_write) {
        return Err(BAD_FD);
    }
    Ok((pipe, is_write as usize))
}

/// Writes `value` into each element of the array at `array`.
///
/// # Safety
/// `array` is valid for writes, and nothing reads it before.
pub(crate) unsafe fn fill<T: Copy, const N: usize>(array: *mut [T; N], value: T) {
    let first = array.cast::<T>();
    for i in 0..N {
        // SAFETY: the element `i` of the array is in bounds.
        unsafe { first.add(i).write(value) };
    }
}

impl Default for Pipes {
    fn default() -> Self {
        Self::new()
    }
}

impl Pipes {
    /// What `new` makes, in place in zeroed memory: the service keeps its
    /// pipes in `.bss`, and only the places whose free state has a non-zero
    /// byte are written.
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    pub unsafe fn initialize_at(at: *mut Pipes) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once.
        unsafe {
            fill(addr_of_mut!((*at).pipes), Pipe::FREE);
            fill(
                addr_of_mut!((*at).named_descriptions),
                named::Description::FREE,
            );
            sockets::Sockets::initialize_at(addr_of_mut!((*at).sockets));
            ipc::Ipc::initialize_at(addr_of_mut!((*at).ipc));
        }
    }

    pub const fn new() -> Pipes {
        Pipes {
            pipes: [Pipe::FREE; PIPES],
            rings: [[0; CAPACITY]; PIPES],
            dropping: [0; DESCRIPTIONS],
            dirty: 0,
            named_descriptions: [named::Description::FREE; NAMED_MAX],
            named_dropping: [0; NAMED_MAX],
            named_dirty: 0,
            sockets: sockets::Sockets::new(),
            events: event::Events::new(),
            memfds: memfd::Memfds::new(),
            ipc: ipc::Ipc::new(),
        }
    }

    /// A new pipe of the session `held`, whose label is `creator` and the
    /// root of whose chain of clones is `root`: its read end and its write
    /// end, which the session holds. MFILE past CREATED_MAX live pipes of
    /// the session or HELD_MAX descriptions held ([pipe]: the process's
    /// own); NFILE past ROOT_PIPES live pipes of the root, a share of the
    /// pool that leaves the others' roots room, or with all pipes in use.
    pub fn create(
        &mut self,
        held: &mut Held,
        creator: u64,
        root: u64,
        flags: u32,
    ) -> Result<(u32, u32), u32> {
        if flags & !NONBLOCK != 0 {
            return Err(INVALID);
        }
        let live = |f: &dyn Fn(&Pipe) -> bool| self.pipes.iter().filter(|p| p.live && f(p)).count();
        if held.count() + 2 > HELD_MAX || live(&|p| p.creator == creator) >= CREATED_MAX {
            return Err(MFILE);
        }
        if live(&|p| p.root == root) >= ROOT_PIPES {
            return Err(NFILE);
        }
        let index = self.pipes.iter().position(|p| !p.live).ok_or(NFILE)?;
        let nonblock = flags & NONBLOCK != 0;
        let end = End {
            refs: 1,
            opens: 0,
            nonblock,
            waiters: [None; WAITERS],
            count: 0,
        };
        self.pipes[index] = Pipe {
            live: true,
            creator,
            root,
            head: 0,
            len: 0,
            ends: [end; 2],
            named: None,
            grants: 0,
        };
        held.add(2 * index);
        held.add(2 * index + 1);
        Ok((2 * index as u32, 2 * index as u32 + 1))
    }

    /// Up to `out.len()` bytes of the read end `description`: Some(n) when
    /// done, n = 0 at the end of the data (no writer); None when the read
    /// waits; AGAIN for an empty pipe with NONBLOCK. A read wakes the
    /// writers.
    pub fn read(
        &mut self,
        held: &Held,
        description: u32,
        out: &mut [u8],
        wakes: &mut Wakes,
    ) -> Result<Option<usize>, u32> {
        let (index, end) = split(held, description, Some(false))?;
        self.read_at(index, end, self.pipes[index].ends[end].nonblock, out, wakes)
    }

    fn read_at(
        &mut self,
        index: usize,
        _end: usize,
        nonblock: bool,
        out: &mut [u8],
        wakes: &mut Wakes,
    ) -> Result<Option<usize>, u32> {
        let pipe = &mut self.pipes[index];
        if pipe.len == 0 {
            if pipe.ends[1].refs == 0 {
                return Ok(Some(0));
            }
            if nonblock {
                return Err(AGAIN);
            }
            return Ok(None);
        }
        let n = out.len().min(usize::from(pipe.len));
        let ring = &self.rings[index];
        let head = usize::from(pipe.head);
        let first = n.min(CAPACITY - head);
        out[..first].copy_from_slice(&ring[head..head + first]);
        out[first..n].copy_from_slice(&ring[..n - first]);
        pipe.head = ((head + n) % CAPACITY) as u16;
        pipe.len -= n as u16;
        wakes.list = pipe.ends[1].waiters;
        Ok(Some(n))
    }

    /// `bytes` into the write end `description`: Some(n) for the bytes
    /// put, all of them up to ATOMIC, as many as there is room for past
    /// it; None when the write waits; BROKEN with no reader, AGAIN where
    /// it would wait with NONBLOCK. A write wakes the readers.
    pub fn write(
        &mut self,
        held: &Held,
        description: u32,
        bytes: &[u8],
        wakes: &mut Wakes,
    ) -> Result<Option<usize>, u32> {
        let (index, end) = split(held, description, Some(true))?;
        self.write_at(
            index,
            end,
            self.pipes[index].ends[end].nonblock,
            bytes,
            wakes,
        )
    }

    fn write_at(
        &mut self,
        index: usize,
        _end: usize,
        nonblock: bool,
        bytes: &[u8],
        wakes: &mut Wakes,
    ) -> Result<Option<usize>, u32> {
        let pipe = &mut self.pipes[index];
        if pipe.ends[0].refs == 0 {
            return Err(BROKEN);
        }
        let room = CAPACITY - usize::from(pipe.len);
        let n = if bytes.len() <= ATOMIC && !cfg!(feature = "break-split-write") {
            if room >= bytes.len() { bytes.len() } else { 0 }
        } else {
            room.min(bytes.len())
        };
        if n == 0 && !bytes.is_empty() {
            if nonblock {
                return Err(AGAIN);
            }
            return Ok(None);
        }
        let ring = &mut self.rings[index];
        let tail = (usize::from(pipe.head) + usize::from(pipe.len)) % CAPACITY;
        let first = n.min(CAPACITY - tail);
        ring[tail..tail + first].copy_from_slice(&bytes[..first]);
        ring[..n - first].copy_from_slice(&bytes[first..n]);
        pipe.len += n as u16;
        wakes.list = pipe.ends[0].waiters;
        Ok(Some(n))
    }

    /// The list of the operations that wait at the queue `queue` beyond the
    /// pipes' ends: a socket's, then an IPC object's.
    fn queue_of(&mut self, queue: u32) -> Result<&mut End, u32> {
        if (queue as usize) < DESCRIPTIONS + SOCKETS {
            self.sockets.queue(queue)
        } else if queue == memfd::QUEUE {
            Ok(self.memfds.queue())
        } else if queue >= event::QUEUE_BASE {
            self.events.queue(queue)
        } else {
            self.ipc_queue(queue)
        }
    }

    /// The operation `waiter` waits at `description`: FULL past WAITERS,
    /// after the operations `alive` says went are left out.
    pub fn wait(
        &mut self,
        description: u32,
        waiter: Waiter,
        alive: impl Fn(Waiter) -> bool,
    ) -> Result<(), u32> {
        if description as usize >= DESCRIPTIONS {
            let end = self.queue_of(description)?;
            if end.waiters[..usize::from(end.count)].contains(&Some(waiter)) {
                return Ok(());
            }
            end.keep(alive);
            return end.push(waiter);
        }
        let (index, is_write) = proto_pipe::end_of(description);
        let end = self
            .pipes
            .get_mut(index)
            .map(|p| &mut p.ends[is_write as usize])
            .ok_or(BAD_FD)?;
        if end.waiters[..usize::from(end.count)].contains(&Some(waiter)) {
            return Ok(());
        }
        end.keep(alive);
        end.push(waiter)
    }

    /// Register a freshly allocated generation key, once per description.
    /// Its caller canonicalizes the list, so this key cannot already be queued.
    pub fn wait_new(
        &mut self,
        description: u32,
        waiter: Waiter,
        alive: impl Fn(Waiter) -> bool,
    ) -> Result<(), u32> {
        if description as usize >= DESCRIPTIONS {
            let end = self.queue_of(description)?;
            end.keep(alive);
            return end.push(waiter);
        }
        let (index, is_write) = proto_pipe::end_of(description);
        let end = self
            .pipes
            .get_mut(index)
            .map(|p| &mut p.ends[is_write as usize])
            .ok_or(BAD_FD)?;
        end.keep(alive);
        end.push(waiter)
    }

    /// Readiness consumes no data and ignores the description's NONBLOCK.
    /// EOF is readable; peer closure is reported even with no requested events.
    pub fn readiness(&self, held: &Held, description: u32) -> u32 {
        use proto_wire::watch;
        let Ok((index, end)) = split(held, description, None) else {
            return watch::NVAL;
        };
        self.readiness_at(index, end)
    }

    /// The readiness of the canonical queue a watch element was resolved to
    /// (a ring end or a socket), with no session at hand.
    pub fn queue_readiness(&self, queue: u32) -> u32 {
        use proto_wire::watch;
        let queue = queue as usize;
        if queue < DESCRIPTIONS {
            let (index, is_write) = proto_pipe::end_of(queue as u32);
            self.readiness_at(index, usize::from(is_write))
        } else if queue < DESCRIPTIONS + SOCKETS {
            self.sock_readiness(queue - DESCRIPTIONS)
        } else if queue >= event::QUEUE_BASE as usize
            && queue < event::QUEUE_BASE as usize + EVENTFDS
        {
            self.event_readiness(queue - event::QUEUE_BASE as usize)
        } else if queue == memfd::QUEUE as usize {
            self.memfd_readiness()
        } else {
            watch::NVAL
        }
    }

    /// The write count of the queue if it is an eventfd's (`watch::SEQ`), None for any other.
    pub fn queue_count(&self, queue: u32) -> Option<u32> {
        let queue = queue as usize;
        let base = event::QUEUE_BASE as usize;
        (base..base + EVENTFDS)
            .contains(&queue)
            .then(|| self.events.writes(queue - base))
    }

    /// The events of the element of a watch (`asked`, with `watch::SINCE` and the count `since`
    /// the layer saw) that the canonical queue gives now.
    pub fn item_ready(&self, queue: u32, asked: u32, since: u32) -> u32 {
        use proto_wire::watch::{ALWAYS, READ, SINCE, WIRE_EVENTS};
        let events = self.queue_readiness(queue) & ((asked & WIRE_EVENTS) | ALWAYS);
        if asked & SINCE != 0 && self.queue_count(queue) == Some(since) {
            events & !READ
        } else {
            events
        }
    }

    /// Whether an operation could wait at `description` now: the live
    /// waiters (`alive` says which operations still are) leave a place. It
    /// subscribes nothing, and drops the waiters that went only when the
    /// queue is full, so a watch refused here is one that `wait_new` would
    /// have refused.
    pub fn has_room(&mut self, description: u32, alive: impl Fn(Waiter) -> bool) -> bool {
        let end = if description as usize >= DESCRIPTIONS {
            match self.queue_of(description) {
                Ok(end) => end,
                // The subscription itself reports what is wrong with it.
                Err(_) => return true,
            }
        } else {
            let (index, is_write) = proto_pipe::end_of(description);
            match self.pipes.get_mut(index) {
                Some(pipe) => &mut pipe.ends[usize::from(is_write)],
                None => return true,
            }
        };
        if usize::from(end.count) < WAITERS {
            return true;
        }
        end.keep(alive);
        usize::from(end.count) < WAITERS
    }

    /// How many operations wait at a ring end (the timing line of `steps`
    /// builds); 0 for a socket.
    #[cfg(feature = "steps")]
    pub fn queue_waiters(&self, queue: u32) -> usize {
        if (queue as usize) < DESCRIPTIONS {
            let (index, is_write) = proto_pipe::end_of(queue);
            usize::from(self.pipes[index].ends[usize::from(is_write)].count)
        } else {
            0
        }
    }

    fn readiness_at(&self, index: usize, end: usize) -> u32 {
        use proto_wire::watch;
        let pipe = &self.pipes[index];
        if end == 0 {
            let closed = pipe.ends[1].refs == 0;
            (if pipe.len != 0 || closed {
                watch::READ
            } else {
                0
            }) | (if closed { watch::HUP } else { 0 })
        } else {
            // A write of up to ATOMIC bytes goes whole or waits, so the end is
            // writable when ATOMIC bytes are free.
            (if CAPACITY - usize::from(pipe.len) >= ATOMIC
                || cfg!(feature = "break-pollout-one-byte") && usize::from(pipe.len) < CAPACITY
            {
                watch::WRITE
            } else {
                0
            }) | (if pipe.ends[0].refs == 0 {
                watch::ERR
            } else {
                0
            })
        }
    }

    /// The operation `waiter` waits at `description` no more.
    pub fn unwait(&mut self, description: u32, waiter: Waiter) {
        if description as usize >= DESCRIPTIONS {
            if let Ok(end) = self.queue_of(description) {
                end.keep(|w| w != waiter);
            }
            return;
        }
        let (index, is_write) = proto_pipe::end_of(description);
        if let Some(pipe) = self.pipes.get_mut(index) {
            pipe.ends[is_write as usize].keep(|w| w != waiter);
        }
    }

    /// CLOSE: the session lets go of `description`.
    pub fn close(
        &mut self,
        held: &mut Held,
        description: u32,
        wakes: &mut Wakes,
    ) -> Result<(), u32> {
        split(held, description, None)?;
        held.remove(description as usize);
        self.unref(description as usize, 1, wakes);
        Ok(())
    }

    /// `count` references of `description` go. Its last wakes the other
    /// end: the readers see the end of the data, the writers BROKEN; the
    /// pipe is free once neither end has any.
    fn unref(&mut self, description: usize, count: u16, wakes: &mut Wakes) {
        let (index, is_write) = proto_pipe::end_of(description as u32);
        let pipe = &mut self.pipes[index];
        let end = &mut pipe.ends[is_write as usize];
        debug_assert!(end.refs >= count, "the references of a description");
        end.refs = end.refs.saturating_sub(count);
        if end.refs != 0 {
            return;
        }
        end.waiters = [None; WAITERS];
        end.count = 0;
        end.check();
        wakes.list = pipe.ends[!is_write as usize].waiters;
        if pipe.ends.iter().all(|e| e.refs == 0)
            && pipe.grants == 0
            && self.dropping[2 * index] == 0
            && self.dropping[2 * index + 1] == 0
        {
            *pipe = Pipe::FREE;
        }
    }

    /// The session of `held` went: each description it held is to let go
    /// of by `step`. Whether a step is due. O(HELD_MAX).
    pub fn gone(&mut self, held: &mut Held) -> bool {
        let mut bits = held.bits;
        while bits != 0 {
            let d = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            self.dropping[d] += 1;
            self.dirty |= 1 << d;
        }
        let mut named = held.named;
        while named != 0 {
            let slot = named.trailing_zeros() as usize;
            named &= named - 1;
            self.named_dropping[slot] += 1;
            self.named_dirty |= 1 << slot;
        }
        let mut socks = held.socks;
        while socks != 0 {
            let slot = socks.trailing_zeros() as usize;
            socks &= socks - 1;
            self.sockets.dropping[slot] += 1;
            self.sockets.dirty |= 1 << slot;
        }
        let mut events = held.events;
        while events != 0 {
            let slot = events.trailing_zeros() as usize;
            events &= events - 1;
            self.events.dropping[slot] += 1;
            self.events.dirty |= 1 << slot;
        }
        held.bits = 0;
        held.named = 0;
        held.socks = 0;
        let mut memfds = held.memfds;
        while memfds != 0 {
            let slot = memfds.trailing_zeros() as usize;
            memfds &= memfds - 1;
            self.memfds.dropping[slot] += 1;
            self.memfds.dirty |= 1 << slot;
        }
        held.memfds = 0;
        held.events = 0;
        self.work_due()
    }

    /// One description that sessions which went let go of: its references
    /// go (`unref`). Whether another step is due.
    pub fn step(&mut self, wakes: &mut Wakes) -> bool {
        if self.dirty != 0 {
            let d = self.dirty.trailing_zeros() as usize;
            self.dirty &= !(1 << d);
            let count = core::mem::take(&mut self.dropping[d]);
            self.unref(d, count, wakes);
        } else if self.named_dirty != 0 {
            self.named_step(wakes);
        } else if self.sockets.due() {
            self.sock_step(wakes);
        } else if self.events.due() {
            self.event_step(wakes);
        } else if self.memfds.dirty != 0 {
            self.memfd_step();
        } else {
            self.ipc_step(wakes);
        }
        self.work_due()
    }

    /// Clone: a new session's holding of the descriptions `list` of
    /// `held`, each one more reference; BAD_FD for one it does not hold.
    pub fn clone_held(&mut self, held: &Held, list: &[u32]) -> Result<Held, u32> {
        let mut out = Held::default();
        for &d in list {
            if !held.holds(d) {
                return Err(BAD_FD);
            }
            out.add(d as usize);
        }
        let mut bits = out.bits;
        while bits != 0 {
            let d = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let (index, is_write) = proto_pipe::end_of(d as u32);
            self.pipes[index].ends[is_write as usize].refs += 1;
        }
        Ok(out)
    }

    /// GET_FLAGS of `description`.
    pub fn flags(&self, held: &Held, description: u32) -> Result<u32, u32> {
        let (index, end) = split(held, description, None)?;
        let nonblock = if self.pipes[index].ends[end].nonblock {
            NONBLOCK
        } else {
            0
        };
        Ok(nonblock | if end == 1 { WRITE_END } else { 0 })
    }

    /// SET_FLAGS of `description`: NONBLOCK alone.
    pub fn set_flags(&mut self, held: &Held, description: u32, flags: u32) -> Result<(), u32> {
        let (index, end) = split(held, description, None)?;
        if flags & !NONBLOCK != 0 {
            return Err(INVALID);
        }
        self.pipes[index].ends[end].nonblock = flags & NONBLOCK != 0;
        Ok(())
    }

    /// STAT of `description`: its pipe and the bytes in it.
    pub fn stat(&self, held: &Held, description: u32) -> Result<(u32, u32), u32> {
        let (index, _) = split(held, description, None)?;
        Ok((index as u32, u32::from(self.pipes[index].len)))
    }

    /// Whether `step` has work.
    pub fn work_due(&self) -> bool {
        self.dirty != 0
            || self.named_dirty != 0
            || self.sockets.due()
            || self.events.due()
            || self.memfds.due()
            || self.ipc.due()
    }

    /// The pipes in use.
    pub fn live(&self) -> usize {
        self.pipes.iter().filter(|p| p.live).count()
    }
}

/// The long operations that wait for the sessions of one root at most: a
/// client of init and the clones of its chain (the processes it forked
/// and spawned), three quarters of the service's 128, so that one process
/// tree cannot take them all from the others; past them, AGAIN.
pub const ROOT_OPERATIONS: u16 = 96;

/// The live pipes of one root at most: three quarters of the pool, so that
/// the other roots keep a quarter (NFILE past it).
pub const ROOT_PIPES: usize = 48;

/// The operations that wait, counted for each root that has some: N
/// places, one for each operation the service may keep at most, so a root
/// with an operation always finds its place. O(N).
pub struct Roots<const N: usize> {
    list: [Option<(u64, u16)>; N],
}

impl<const N: usize> Default for Roots<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Roots<N> {
    pub const fn new() -> Self {
        Self { list: [None; N] }
    }

    /// One operation more for `root`: AGAIN at ROOT_OPERATIONS or with
    /// every place taken.
    pub fn take(&mut self, root: u64) -> Result<(), u32> {
        if let Some((_, count)) = self.list.iter_mut().flatten().find(|(r, _)| *r == root) {
            if *count >= ROOT_OPERATIONS {
                return Err(AGAIN);
            }
            *count += 1;
            return Ok(());
        }
        let free = self.list.iter_mut().find(|e| e.is_none()).ok_or(AGAIN)?;
        *free = Some((root, 1));
        Ok(())
    }

    /// `n` operations of `root` are over.
    pub fn give(&mut self, root: u64, n: u16) {
        if n == 0 {
            return;
        }
        if let Some(entry) = self
            .list
            .iter_mut()
            .find(|e| e.is_some_and(|(r, _)| r == root))
        {
            let (_, count) = entry.as_mut().expect("a found entry");
            debug_assert!(*count >= n, "the operations of a root");
            *count = count.saturating_sub(n);
            if *count == 0 {
                *entry = None;
            }
        }
    }

    /// The operations `root` has that wait.
    pub fn of(&self, root: u64) -> u16 {
        self.list
            .iter()
            .flatten()
            .find(|(r, _)| *r == root)
            .map_or(0, |(_, c)| *c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `new` makes, as a constant evaluated at build time: its bytes of
    /// padding come from the image and are the same in each run, which a
    /// value copied through the stack does not give.
    static MADE: Pipes = Pipes::new();

    /// The tables written in place into zeroed memory (the service's
    /// `.bss`) hold the bytes `new` makes.
    #[test]
    fn initialize_at_in_zeroed_memory_equals_new() {
        let size = core::mem::size_of::<Pipes>();
        let mut place = std::vec![0u8; size + 16];
        let at = place
            .as_mut_ptr()
            .wrapping_add(place.as_ptr().align_offset(16))
            .cast::<Pipes>();
        // SAFETY: the place is zeroed, aligned and `size` bytes long.
        unsafe { Pipes::initialize_at(at) };
        // SAFETY: both are `size` bytes of one object each; the bytes of
        // padding in the place stay zero and those of `MADE` are zero in the
        // image.
        let (a, b) = unsafe {
            (
                core::slice::from_raw_parts(at.cast::<u8>(), size),
                core::slice::from_raw_parts(core::ptr::from_ref(&MADE).cast::<u8>(), size),
            )
        };
        let differs = a.iter().zip(b).filter(|(x, y)| x != y).count();
        assert_eq!(differs, 0);
    }

    fn pipes() -> Box<Pipes> {
        Box::new(Pipes::new())
    }

    fn woke(w: &Wakes) -> Vec<Waiter> {
        w.iter().collect()
    }

    #[test]
    fn selected_ends_deduplicate_and_cover_the_last_pipe_place() {
        let mut p = pipes();
        let mut owners = [Held::default(); 4];
        let mut last = (0, 0);
        for (index, held) in owners.iter_mut().enumerate() {
            for _ in 0..CREATED_MAX {
                last = p
                    .create(held, index as u64 + 1, index as u64 + 1, 0)
                    .unwrap();
            }
        }
        assert_eq!(last, (126, 127));
        let selected = owners[3].select([127, 126, 127]).unwrap();
        assert_eq!(selected.descriptions().collect::<Vec<_>>(), [126, 127]);
        assert_eq!(owners[3].select([128]), Err(BAD_FD));
        assert_eq!(owners[0].select([127]), Err(BAD_FD));
    }

    #[test]
    fn reused_pipe_place_keeps_the_new_generation_subscription() {
        let mut p = pipes();
        let mut held = Held::default();
        let old = (1, 0x100000001);
        let fresh = (1, 0x200000001);
        let (rd, wr) = p.create(&mut held, 1, 1, 0).unwrap();
        p.wait_new(rd, old, |_| true).unwrap();
        p.close(&mut held, rd, &mut Wakes::default()).unwrap();
        p.close(&mut held, wr, &mut Wakes::default()).unwrap();
        let (newrd, newwr) = p.create(&mut held, 1, 1, 0).unwrap();
        assert_eq!((newrd, newwr), (rd, wr));
        for end in held.select([newrd, newrd]).unwrap().descriptions() {
            p.wait_new(end, fresh, |key| key == fresh).unwrap();
        }
        p.unwait(rd, old);
        let mut wakes = Wakes::default();
        p.write(&held, newwr, b"x", &mut wakes).unwrap();
        assert_eq!(woke(&wakes), [fresh]);
    }

    #[test]
    fn writable_returns_when_the_last_byte_is_read() {
        let mut p = pipes();
        let mut held = Held::default();
        let (rd, wr) = p.create(&mut held, 1, 1, 0).unwrap();
        let mut wakes = Wakes::default();
        assert_eq!(p.write(&held, wr, b"x", &mut wakes), Ok(Some(1)));
        assert_eq!(p.readiness(&held, wr), 0);
        let page = [7; ATOMIC];
        assert_eq!(p.write(&held, wr, &page, &mut wakes), Ok(None));
        p.wait(wr, (7, 1), |_| true).unwrap();
        assert_eq!(p.read(&held, rd, &mut [0], &mut wakes), Ok(Some(1)));
        assert_eq!(woke(&wakes), [(7, 1)]);
        assert_eq!(p.readiness(&held, wr), proto_wire::watch::WRITE);
        assert_eq!(p.write(&held, wr, &page, &mut wakes), Ok(Some(ATOMIC)));
    }

    #[test]
    fn readiness_preserves_data_and_reports_peer_closure() {
        use proto_wire::watch;
        let mut p = pipes();
        let mut held = Held::default();
        let (rd, wr) = p.create(&mut held, 1, 1, NONBLOCK).unwrap();
        assert_eq!(p.readiness(&held, rd), 0);
        assert_eq!(p.readiness(&held, wr), watch::WRITE);
        let mut wakes = Wakes::default();
        p.write(&held, wr, b"x", &mut wakes).unwrap();
        assert_eq!(p.readiness(&held, rd), watch::READ);
        p.close(&mut held, wr, &mut wakes).unwrap();
        assert_eq!(p.readiness(&held, rd), watch::READ | watch::HUP);
        let mut out = [0];
        assert_eq!(p.read(&held, rd, &mut out, &mut wakes), Ok(Some(1)));
        assert_eq!(out, *b"x");
        assert_eq!(p.readiness(&held, rd), watch::READ | watch::HUP);
        let (rd2, wr2) = p.create(&mut held, 1, 1, 0).unwrap();
        p.close(&mut held, rd2, &mut wakes).unwrap();
        assert_eq!(p.readiness(&held, wr2), watch::WRITE | watch::ERR);
    }

    /// The writer in one session, the reader in another (a clone): the
    /// reader waits on an empty pipe, a write wakes it, and once the last
    /// writer closes it reads the end of the data.
    #[test]
    fn the_end_of_the_data_comes_after_the_last_writer_in_another_session() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, 0).unwrap();
        let mut b = p.clone_held(&a, &[rd, wr]).unwrap();
        // The parent keeps the write end alone.
        p.close(&mut a, rd, &mut Wakes::default()).unwrap();
        let mut w = Wakes::default();
        p.close(&mut b, wr, &mut w).unwrap();
        assert!(woke(&w).is_empty(), "a writer is left");
        let mut out = [0; 8];
        assert_eq!(p.read(&b, rd, &mut out, &mut Wakes::default()), Ok(None));
        p.wait(rd, (2, 5), |_| true).unwrap();
        let mut w = Wakes::default();
        assert_eq!(p.write(&a, wr, b"hi", &mut w), Ok(Some(2)));
        assert_eq!(woke(&w), [(2, 5)]);
        assert_eq!(p.read(&b, rd, &mut out, &mut Wakes::default()), Ok(Some(2)));
        assert_eq!(&out[..2], b"hi");
        let mut w = Wakes::default();
        p.close(&mut a, wr, &mut w).unwrap();
        assert_eq!(woke(&w), [(2, 5)], "the last writer wakes the reader");
        assert_eq!(p.read(&b, rd, &mut out, &mut Wakes::default()), Ok(Some(0)));
    }

    /// A session that goes lets go of its descriptions in steps: the
    /// reader's end of the data comes once the step of the write end ran.
    #[test]
    fn the_end_of_the_data_comes_in_steps_after_the_session_goes() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, 0).unwrap();
        let (rd2, wr2) = p.create(&mut a, 1, 1, 0).unwrap();
        let b = p.clone_held(&a, &[rd, rd2]).unwrap();
        p.close(&mut a, rd, &mut Wakes::default()).unwrap();
        p.close(&mut a, rd2, &mut Wakes::default()).unwrap();
        p.wait(rd, (2, 7), |_| true).unwrap();
        p.wait(rd2, (2, 8), |_| true).unwrap();
        assert!(p.gone(&mut a));
        assert_eq!(a.count(), 0);
        let mut out = [0; 4];
        assert_eq!(
            p.read(&b, rd, &mut out, &mut Wakes::default()),
            Ok(None),
            "no step yet"
        );
        let mut w = Wakes::default();
        assert!(p.step(&mut w), "one step for each description");
        assert_eq!(woke(&w), [(2, 7)]);
        assert_eq!(p.read(&b, rd, &mut out, &mut Wakes::default()), Ok(Some(0)));
        let mut w = Wakes::default();
        assert!(!p.step(&mut w));
        assert_eq!(woke(&w), [(2, 8)]);
        assert_eq!(
            p.read(&b, rd2, &mut out, &mut Wakes::default()),
            Ok(Some(0))
        );
        let _ = (wr, wr2);
    }

    /// No reader: BROKEN; the writer that waited is woken by the last
    /// reader's close.
    #[test]
    fn a_write_without_a_reader_is_broken() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, 0).unwrap();
        assert_eq!(
            p.write(&a, wr, &[1; 1000], &mut Wakes::default()),
            Ok(Some(1000))
        );
        assert_eq!(
            p.write(&a, wr, &[1; ATOMIC + 1], &mut Wakes::default()),
            Ok(Some(3096))
        );
        assert_eq!(p.write(&a, wr, b"x", &mut Wakes::default()), Ok(None));
        p.wait(wr, (1, 3), |_| true).unwrap();
        let mut w = Wakes::default();
        p.close(&mut a, rd, &mut w).unwrap();
        assert_eq!(woke(&w), [(1, 3)]);
        assert_eq!(p.write(&a, wr, b"x", &mut Wakes::default()), Err(BROKEN));
    }

    #[test]
    fn pipe_storage_and_record_boundaries() {
        let mut p = pipes();
        let mut held = Held::default();
        let mut wakes = Wakes::default();
        let (rd, wr) = p.create(&mut held, 1, 1, NONBLOCK).unwrap();
        let ring = core::mem::size_of_val(&p.rings[0]);
        let metadata = core::mem::size_of_val(&p.pipes[0]);
        std::println!("pipe bytes: {ring} ring + {metadata} metadata");
        assert_eq!(ring, 4096);
        for size in [1, 511, 512, 513, 4095, 4096, 4097] {
            let record = vec![0xa5; size];
            let fill = CAPACITY + 1 - size.min(CAPACITY);
            assert_eq!(
                p.write(&held, wr, &vec![7; fill], &mut wakes),
                Ok(Some(fill))
            );
            let put = p.write(&held, wr, &record, &mut wakes);
            let mut out = [0; CAPACITY];
            if size <= 4096 {
                assert_eq!(put, Err(AGAIN), "{size}");
                assert_eq!(p.read(&held, rd, &mut out, &mut wakes), Ok(Some(fill)));
                assert!(out[..fill].iter().all(|&v| v == 7));
            } else {
                assert_eq!(put, Ok(Some(CAPACITY - fill)));
                assert_eq!(p.read(&held, rd, &mut out, &mut wakes), Ok(Some(CAPACITY)));
                assert_eq!(out[0], 7);
                assert!(out[fill..].iter().all(|&v| v == 0xa5));
            }
        }
    }

    /// A write of ATOMIC bytes waits whole with ATOMIC - 1 free; one of
    /// ATOMIC + 1 goes in part.
    #[test]
    fn writes_up_to_atomic_go_whole() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, 0).unwrap();
        let fill = CAPACITY - (ATOMIC - 1);
        assert_eq!(
            p.write(&a, wr, &vec![1; fill], &mut Wakes::default()),
            Ok(Some(fill))
        );
        assert_eq!(
            p.write(&a, wr, &[2; ATOMIC], &mut Wakes::default()),
            Ok(None)
        );
        assert_eq!(
            p.write(&a, wr, &[3; ATOMIC + 1], &mut Wakes::default()),
            Ok(Some(ATOMIC - 1))
        );
        let mut out = vec![0; CAPACITY];
        let mut taken = 0;
        while taken < CAPACITY {
            let n = p
                .read(&a, rd, &mut out[taken..], &mut Wakes::default())
                .unwrap()
                .unwrap();
            taken += n;
        }
        assert!(out[..fill].iter().all(|&b| b == 1));
        assert!(out[fill..].iter().all(|&b| b == 3));
        // The ring wraps: bytes written across its end come back in order.
        let bytes: Vec<u8> = (0..ATOMIC as u32).map(|i| i as u8).collect();
        assert_eq!(
            p.write(&a, wr, &bytes, &mut Wakes::default()),
            Ok(Some(ATOMIC))
        );
        let mut back = [0; ATOMIC];
        assert_eq!(
            p.read(&a, rd, &mut back, &mut Wakes::default()),
            Ok(Some(ATOMIC))
        );
        assert_eq!(back.as_slice(), bytes.as_slice());
    }

    /// O_NONBLOCK ([write], [read]): an empty pipe AGAIN; up to ATOMIC
    /// whole or AGAIN; past it a part or AGAIN when full; the flag is the
    /// description's, shared by its sessions.
    #[test]
    fn nonblock_answers_again() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, NONBLOCK).unwrap();
        let b = p.clone_held(&a, &[rd, wr]).unwrap();
        let mut out = [0; 4];
        assert_eq!(p.read(&a, rd, &mut out, &mut Wakes::default()), Err(AGAIN));
        let fill = CAPACITY - 100;
        assert_eq!(
            p.write(&a, wr, &vec![1; fill], &mut Wakes::default()),
            Ok(Some(fill))
        );
        assert_eq!(
            p.write(&a, wr, &[1; 200], &mut Wakes::default()),
            Err(AGAIN)
        );
        assert_eq!(
            p.write(&a, wr, &[1; ATOMIC], &mut Wakes::default()),
            Err(AGAIN)
        );
        assert_eq!(
            p.write(&a, wr, &[1; ATOMIC + 1], &mut Wakes::default()),
            Ok(Some(100))
        );
        assert_eq!(
            p.write(&a, wr, &[1; 600], &mut Wakes::default()),
            Err(AGAIN)
        );
        p.set_flags(&b, wr, 0).unwrap();
        assert_eq!(p.flags(&a, wr), Ok(WRITE_END), "the description's flag");
        assert_eq!(p.write(&a, wr, &[1; 600], &mut Wakes::default()), Ok(None));
        assert_eq!(p.flags(&a, rd), Ok(NONBLOCK));
        assert_eq!(p.set_flags(&a, rd, 4), Err(INVALID));
    }

    /// Clone counts its references: the end of the data waits for the
    /// clone's writer too, and a description held by no session of the
    /// list is BAD_FD.
    #[test]
    fn clone_shares_the_counts() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, 0).unwrap();
        let mut b = p.clone_held(&a, &[wr]).unwrap();
        assert!(!b.holds(rd));
        assert_eq!(p.clone_held(&b, &[rd]), Err(BAD_FD));
        p.close(&mut a, wr, &mut Wakes::default()).unwrap();
        let mut out = [0; 2];
        assert_eq!(
            p.read(&a, rd, &mut out, &mut Wakes::default()),
            Ok(None),
            "the clone writes"
        );
        assert_eq!(p.write(&b, wr, b"ok", &mut Wakes::default()), Ok(Some(2)));
        assert_eq!(p.read(&b, rd, &mut out, &mut Wakes::default()), Err(BAD_FD));
        p.close(&mut b, wr, &mut Wakes::default()).unwrap();
        assert_eq!(p.read(&a, rd, &mut out, &mut Wakes::default()), Ok(Some(2)));
        assert_eq!(p.read(&a, rd, &mut out, &mut Wakes::default()), Ok(Some(0)));
        assert_eq!(p.close(&mut b, wr, &mut Wakes::default()), Err(BAD_FD));
    }

    /// The limits: PIPES pipes in the service (NFILE), CREATED_MAX live
    /// pipes of one creator and HELD_MAX descriptions of a session
    /// (MFILE), WAITERS operations at one end (AGAIN, after the ones that
    /// went are left out).
    #[test]
    fn the_limits_hold() {
        let mut p = pipes();
        let mut sessions = [Held::default(); 4];
        for (i, s) in sessions.iter_mut().enumerate() {
            for _ in 0..CREATED_MAX {
                let (rd, _) = p.create(s, i as u64, i as u64, 0).unwrap();
                // The write end keeps the pipe live; the session holds 16.
                p.close(s, rd, &mut Wakes::default()).unwrap();
            }
            assert_eq!(s.count(), CREATED_MAX);
            assert_eq!(
                p.create(s, i as u64, i as u64, 0),
                Err(MFILE),
                "the creator's 17th"
            );
        }
        assert_eq!(p.live(), PIPES);
        let mut more = Held::default();
        assert_eq!(p.create(&mut more, 9, 9, 0), Err(NFILE), "the 65th pipe");
        let mut w = Wakes::default();
        p.close(&mut sessions[0], 1, &mut w).unwrap();
        assert_eq!(p.live(), PIPES - 1);
        let (rd, _) = p.create(&mut more, 9, 9, 0).unwrap();
        for k in 0..WAITERS as u64 {
            p.wait(rd, (5, k + 1), |_| true).unwrap();
        }
        assert_eq!(p.wait(rd, (5, 99), |_| true), Err(AGAIN), "the 9th waiter");
        p.wait(rd, (5, 99), |w| w.1 != 1).unwrap();
        // HELD_MAX descriptions: the write ends of two sessions' pipes in
        // one clone, which may create no pipe.
        let mut c = p.clone_held(&sessions[1], &[]).unwrap();
        for s in &sessions[1..3] {
            let bits = p.clone_held(s, &(0..128).filter(|&d| s.holds(d)).collect::<Vec<_>>());
            c.bits |= bits.unwrap().bits;
        }
        assert_eq!(c.count(), HELD_MAX);
        assert_eq!(p.create(&mut c, 77, 77, 0), Err(MFILE));
    }

    /// Full queues reject a ninth waiter; removing a middle key leaves
    /// the remaining FIFO prefix intact and the next key joins its tail.
    #[test]
    fn a_full_queue_reuses_its_middle_place_at_the_tail() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, 0).unwrap();
        for key in 1..=WAITERS as u64 {
            p.wait_new(rd, (1, key), |_| true).unwrap();
        }
        assert_eq!(p.wait_new(rd, (1, 9), |_| true), Err(AGAIN));
        p.unwait(rd, (1, 4));
        p.wait_new(rd, (1, 9), |_| true).unwrap();
        let mut wakes = Wakes::default();
        p.write(&a, wr, b"x", &mut wakes).unwrap();
        assert_eq!(
            woke(&wakes),
            [
                (1, 1),
                (1, 2),
                (1, 3),
                (1, 5),
                (1, 6),
                (1, 7),
                (1, 8),
                (1, 9)
            ]
        );
        let end = &p.pipes[(rd / 2) as usize].ends[0];
        end.check();
        assert_eq!(end.count as usize, WAITERS);
        p.close(&mut a, rd, &mut Wakes::default()).unwrap();
        let end = &p.pipes[(rd / 2) as usize].ends[0];
        end.check();
        assert_eq!(end.count, 0);
    }

    /// The waiters of an end are a queue: after a read the writer that
    /// waited first is told first, and one that waits again (a part of
    /// its write went) queues behind the others.
    #[test]
    fn waiters_are_told_in_the_order_they_came() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, 0).unwrap();
        assert_eq!(
            p.write(&a, wr, &[0; CAPACITY], &mut Wakes::default()),
            Ok(Some(CAPACITY))
        );
        for k in 1..=3 {
            p.wait(wr, (7, k), |_| true).unwrap();
        }
        let mut w = Wakes::default();
        let mut out = [0; 100];
        p.read(&a, rd, &mut out, &mut w).unwrap();
        assert_eq!(woke(&w), [(7, 1), (7, 2), (7, 3)]);
        // The first went with a part, and waits again with a new key.
        p.unwait(wr, (7, 1));
        p.wait(wr, (7, 4), |_| true).unwrap();
        let mut w = Wakes::default();
        p.read(&a, rd, &mut out, &mut w).unwrap();
        assert_eq!(woke(&w), [(7, 2), (7, 3), (7, 4)]);
        // Those that went are left out, and the queue keeps its order.
        p.wait(wr, (7, 5), |k| k.1 != 3).unwrap();
        let mut w = Wakes::default();
        p.read(&a, rd, &mut out, &mut w).unwrap();
        assert_eq!(woke(&w), [(7, 2), (7, 4), (7, 5)]);
    }

    /// A session has CREATED_MAX live pipes (MFILE), a root ROOT_PIPES in
    /// all its sessions (NFILE), and another root takes the rest.
    #[test]
    fn a_root_takes_a_share_of_the_pool() {
        let mut p = pipes();
        let mut sessions = [Held::default(); 4];
        for (i, s) in sessions.iter_mut().enumerate().take(3) {
            for _ in 0..CREATED_MAX {
                let (rd, _) = p.create(s, 10 + i as u64, 5, 0).unwrap();
                p.close(s, rd, &mut Wakes::default()).unwrap();
            }
            assert_eq!(
                p.create(s, 10 + i as u64, 5, 0),
                Err(MFILE),
                "the session's 17th"
            );
        }
        assert_eq!(p.live(), ROOT_PIPES);
        assert_eq!(
            p.create(&mut sessions[3], 13, 5, 0),
            Err(NFILE),
            "the root's 49th"
        );
        let mut other = Held::default();
        assert!(p.create(&mut other, 20, 6, 0).is_ok(), "another root");
    }

    /// A root has ROOT_OPERATIONS that wait at most, others have theirs.
    #[test]
    fn roots_bound_the_operations_of_a_tree() {
        let mut r = Roots::<128>::new();
        for _ in 0..ROOT_OPERATIONS {
            r.take(5).unwrap();
        }
        assert_eq!(r.take(5), Err(AGAIN));
        assert_eq!(r.take(6), Ok(()));
        r.give(5, 2);
        assert_eq!(r.of(5), ROOT_OPERATIONS - 2);
        assert_eq!(r.take(5), Ok(()));
        r.give(5, ROOT_OPERATIONS - 1);
        r.give(6, 1);
        assert_eq!((r.of(5), r.of(6)), (0, 0));
        assert!(r.list.iter().all(Option::is_none), "places go back");
    }

    /// `dup` in a process and the close of one of its descriptors leave
    /// the description held: the process's table counts its descriptors,
    /// the service its sessions. A second close of the same session is
    /// BAD_FD and takes no reference of another session.
    #[test]
    fn a_session_is_one_reference() {
        let mut p = pipes();
        let mut a = Held::default();
        let (rd, wr) = p.create(&mut a, 1, 1, 0).unwrap();
        let mut b = p.clone_held(&a, &[wr]).unwrap();
        p.close(&mut b, wr, &mut Wakes::default()).unwrap();
        assert_eq!(p.close(&mut b, wr, &mut Wakes::default()), Err(BAD_FD));
        let mut out = [0; 1];
        assert_eq!(
            p.read(&a, rd, &mut out, &mut Wakes::default()),
            Ok(None),
            "a writer is left"
        );
        assert_eq!(p.stat(&a, wr), Ok((0, 0)));
    }

    /// The watch tests: 32 ring ends of 16 pipes, the write ends first
    /// (queues 0 to 15 of a portion) and the read ends after them.
    struct Rig {
        p: Box<Pipes>,
        held: Held,
        wr: Vec<u32>,
        rd: Vec<u32>,
        pool: watches::Pool<4>,
        at: usize,
    }

    const LABEL: u64 = 1;
    const KEY: u64 = 0x1_0000_0001;

    fn rig() -> Rig {
        let mut p = pipes();
        let mut held = Held::default();
        let (mut rd, mut wr) = (Vec::new(), Vec::new());
        for _ in 0..CREATED_MAX {
            let (r, w) = p.create(&mut held, LABEL, 1, 0).unwrap();
            rd.push(r);
            wr.push(w);
        }
        Rig {
            p,
            held,
            wr,
            rd,
            pool: watches::Pool::new(),
            at: 0,
        }
    }

    fn watch_of(elements: &[u32]) -> (proto_pipe::WatchSet, [u16; proto_wire::watch::MAX]) {
        let mut set = proto_pipe::WatchSet::new();
        let mut queues = [0u16; proto_wire::watch::MAX];
        set.len = elements.len();
        for (i, &queue) in elements.iter().enumerate() {
            set.items[i].description = queue;
            set.items[i].events = proto_wire::watch::READ;
            queues[i] = queue as u16;
        }
        (set, queues)
    }

    fn waiting_at(p: &Pipes, queue: u32) -> usize {
        let (index, is_write) = proto_pipe::end_of(queue);
        usize::from(p.pipes[index].ends[usize::from(is_write)].count)
    }

    fn portion(r: &mut Rig) -> watches::Portion {
        r.pool.portion(r.at, &mut r.p, |_| true, true).unwrap()
    }

    fn all_queues(r: &Rig) -> Vec<u32> {
        r.wr.iter().chain(&r.rd).copied().collect()
    }

    /// Subscribes the portions of the record in `r` up to the last, and
    /// returns what each one subscribed.
    fn portions(r: &mut Rig) -> Vec<watches::Portion> {
        let mut all = Vec::new();
        loop {
            let one = portion(r);
            all.push(one);
            if one.last {
                return all;
            }
            assert!(all.len() <= 32, "the portions end");
        }
    }

    #[test]
    fn a_set_of_32_queues_is_subscribed_in_portions_of_the_step_bound() {
        let mut r = rig();
        let queues = all_queues(&r);
        let (set, q) = watch_of(&queues);
        r.at = r.pool.insert(LABEL, KEY, &set, &q).unwrap();
        assert_eq!(r.pool.pending(), Some((LABEL, KEY, r.at)));
        let first = portion(&mut r);
        assert_eq!(
            (first.subscribed, first.last, first.ready),
            (watches::WATCH_STEP_QUEUES, false, false)
        );
        assert_eq!(
            queues.iter().filter(|&&q| waiting_at(&r.p, q) == 1).count(),
            watches::WATCH_STEP_QUEUES
        );
        assert_eq!(r.pool.pending(), Some((LABEL, KEY, r.at)));
        let rest = portions(&mut r);
        assert!(
            rest.iter()
                .all(|p| p.subscribed <= watches::WATCH_STEP_QUEUES)
        );
        assert_eq!(
            first.subscribed + rest.iter().map(|p| p.subscribed).sum::<usize>(),
            32
        );
        assert!(rest.iter().rev().skip(1).all(|p| !p.last && !p.ready));
        assert!(queues.iter().all(|&q| waiting_at(&r.p, q) == 1));
        assert_eq!(r.pool.pending(), None);
    }

    #[test]
    fn a_description_repeated_across_the_boundary_is_subscribed_once() {
        let mut r = rig();
        let q = all_queues(&r);
        // The queues of the first portion, repeats of the last and the
        // first of them, then 14 more distinct ones.
        let mut elements: Vec<u32> = q[..watches::WATCH_STEP_QUEUES].to_vec();
        elements.extend([q[watches::WATCH_STEP_QUEUES - 1], q[0]]);
        elements.extend(&q[watches::WATCH_STEP_QUEUES..watches::WATCH_STEP_QUEUES + 14]);
        let (set, queues) = watch_of(&elements);
        r.at = r.pool.insert(LABEL, KEY, &set, &queues).unwrap();
        assert_eq!(portion(&mut r).subscribed, watches::WATCH_STEP_QUEUES);
        let rest: usize = portions(&mut r).iter().map(|p| p.subscribed).sum();
        assert_eq!(rest, 14);
        assert_eq!(r.pool.pending(), None);
        for &queue in &q[..watches::WATCH_STEP_QUEUES + 14] {
            assert_eq!(waiting_at(&r.p, queue), 1, "queue {queue}");
        }
        assert_eq!(waiting_at(&r.p, q[watches::WATCH_STEP_QUEUES + 14]), 0);
    }

    #[test]
    fn cancel_and_retirement_before_the_continuation_leave_nothing() {
        for retire in [false, true] {
            let mut r = rig();
            let queues = all_queues(&r);
            let (set, q) = watch_of(&queues);
            r.at = r.pool.insert(LABEL, KEY, &set, &q).unwrap();
            portion(&mut r);
            if retire {
                r.pool.retire(LABEL);
                assert_eq!(r.pool.pending(), None);
                while let Some((label, key, end)) = r.pool.cleanup() {
                    r.p.unwait(end, (label, key));
                }
            } else {
                for &queue in &queues {
                    r.p.unwait(queue, (LABEL, KEY));
                }
                r.pool.remove(LABEL, KEY);
                assert_eq!(r.pool.pending(), None);
            }
            assert!(queues.iter().all(|&q| waiting_at(&r.p, q) == 0));
            // A turn with nothing pending subscribes nothing.
            assert_eq!(portion(&mut r).subscribed, 0);
            assert!(queues.iter().all(|&q| waiting_at(&r.p, q) == 0));
        }
    }

    #[test]
    fn a_write_between_the_two_turns_is_not_lost() {
        let mut r = rig();
        let queues = all_queues(&r);
        let (set, q) = watch_of(&queues);
        r.at = r.pool.insert(LABEL, KEY, &set, &q).unwrap();
        portion(&mut r);
        // The read ends are in the later portions: nobody is subscribed.
        let mut wakes = Wakes::default();
        let wr = r.wr[3];
        assert_eq!(r.p.write(&r.held, wr, &[7], &mut wakes), Ok(Some(1)));
        assert!(woke(&wakes).is_empty());
        let rest = portions(&mut r);
        let last = rest.last().unwrap();
        assert!(last.last);
        assert!(last.ready, "the waiter is told after the last portion");
    }

    #[test]
    fn a_refusal_in_a_later_portion_marks_the_record() {
        let mut r = rig();
        let queues = all_queues(&r);
        let (set, q) = watch_of(&queues);
        r.at = r.pool.insert(LABEL, KEY, &set, &q).unwrap();
        // Fill a read end, which a later portion subscribes to.
        assert!(queues.iter().position(|&q| q == r.rd[5]).unwrap() >= watches::WATCH_STEP_QUEUES);
        for i in 0..WAITERS as u64 {
            r.p.wait_new(r.rd[5], (9, i), |_| true).unwrap();
        }
        assert_eq!(portion(&mut r).subscribed, watches::WATCH_STEP_QUEUES);
        let refused = loop {
            match r.pool.portion(r.at, &mut r.p, |_| true, true) {
                Ok(p) => assert!(!p.last),
                Err(code) => break code,
            }
        };
        assert_eq!(refused, AGAIN);
        assert!(!r.pool.refused(LABEL, KEY));
        assert_eq!(r.pool.pending(), Some((LABEL, KEY, r.at)));
        r.pool.refuse(LABEL, KEY);
        assert!(r.pool.refused(LABEL, KEY));
        assert_eq!(r.pool.pending(), None);
        for &queue in &queues {
            r.p.unwait(queue, (LABEL, KEY));
        }
        r.pool.remove(LABEL, KEY);
        assert!(!r.pool.refused(LABEL, KEY));
        assert_eq!(r.pool.pending(), None);
        for &queue in &queues {
            let own = waiting_at(&r.p, queue);
            assert_eq!(own, if queue == r.rd[5] { WAITERS } else { 0 });
        }
    }

    #[test]
    fn a_set_within_one_portion_has_no_continuation() {
        for n in [1usize, 5, watches::WATCH_STEP_QUEUES] {
            let mut r = rig();
            let elements: Vec<u32> = all_queues(&r)[..n].to_vec();
            let (set, q) = watch_of(&elements);
            r.at = r.pool.insert(LABEL, KEY, &set, &q).unwrap();
            let only = portion(&mut r);
            assert_eq!((only.subscribed, only.last), (n, true));
            assert_eq!(r.pool.pending(), None);
        }
    }

    #[test]
    fn a_set_of_more_than_one_portion_is_subscribed_entirely_in_turns() {
        let mut r = rig();
        let queues = all_queues(&r);
        let elements = &queues[..watches::WATCH_STEP_QUEUES + 1];
        let (set, q) = watch_of(elements);
        r.at = r.pool.insert(LABEL, KEY, &set, &q).unwrap();
        // The request has subscribed nothing.
        assert!(elements.iter().all(|&e| waiting_at(&r.p, e) == 0));
        assert_eq!(r.pool.pending(), Some((LABEL, KEY, r.at)));
        let turns = portions(&mut r);
        assert_eq!(turns.len(), 2);
        assert_eq!(turns[0].subscribed, watches::WATCH_STEP_QUEUES);
        assert_eq!(turns[1].subscribed, 1);
        assert!(elements.iter().all(|&e| waiting_at(&r.p, e) == 1));
    }

    #[test]
    fn a_write_before_the_first_turn_wakes_through_the_last_check() {
        let mut r = rig();
        let queues = all_queues(&r);
        let (set, q) = watch_of(&queues);
        r.at = r.pool.insert(LABEL, KEY, &set, &q).unwrap();
        let mut wakes = Wakes::default();
        let wr = r.wr[0];
        assert_eq!(r.p.write(&r.held, wr, &[1], &mut wakes), Ok(Some(1)));
        assert!(woke(&wakes).is_empty(), "no queue is subscribed yet");
        let turns = portions(&mut r);
        assert!(turns[..turns.len() - 1].iter().all(|p| !p.ready));
        assert!(turns.last().unwrap().ready);
    }

    #[test]
    fn the_ninth_watch_on_a_full_queue_has_no_room_and_subscribes_nothing() {
        let mut r = rig();
        let queue = r.rd[0];
        for i in 0..WAITERS as u64 {
            assert!(r.p.has_room(queue, |_| true), "waiter {i}");
            r.p.wait_new(queue, (9, i), |_| true).unwrap();
        }
        assert!(!r.p.has_room(queue, |_| true), "the 9th watch");
        assert_eq!(waiting_at(&r.p, queue), WAITERS);
        // Waiters whose operations went leave room, and the check drops
        // them as the subscription would.
        assert!(r.p.has_room(queue, |(_, i)| i >= 4));
        assert_eq!(waiting_at(&r.p, queue), WAITERS - 4);
        // The check subscribes nothing: the same watch is still refused by
        // the subscription itself when the queue is full.
        let mut full = rig();
        for i in 0..WAITERS as u64 {
            full.p.wait_new(full.rd[0], (9, i), |_| true).unwrap();
        }
        assert_eq!(full.p.wait_new(full.rd[0], (1, 1), |_| true), Err(AGAIN));
        assert!(!full.p.has_room(full.rd[0], |_| true));
        assert!(full.p.has_room(full.rd[1], |_| true));
    }
}
