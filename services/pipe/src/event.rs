// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The eventfds of the pipe service (proto_pipe::event): a table of EVENTFDS descriptions, each
//! a counter of 64 bits with the operations that wait at it. Every operation is O(WAITERS) or
//! O(EVENTFDS) (the count of the live ones of a root at a create).

use crate::ipc::{QUEUE_BASE as IPC_QUEUE_BASE, WAIT_QUEUES};
use crate::{AGAIN, BAD_FD, End, Held, INVALID, MFILE, NFILE, NONBLOCK, Pipes, Wakes};
use proto_pipe::Endpoint;
use proto_pipe::RDWR;
use proto_pipe::event::{EVENT_END, EVENTFDS, EVENTFDS_PER_ROOT, MAX_COUNT, SEMAPHORE, WIDTH};
use proto_wire::watch;

/// An eventfd: the sessions that hold it, its counter and its flags, and who made it.
#[derive(Clone, Copy)]
pub(super) struct Event {
    live: bool,
    pub(super) refs: u16,
    nonblock: bool,
    semaphore: bool,
    count: u64,
    /// The writes of the eventfd, counted modulo 2^32 (`watch::SEQ` of a Watch): an
    /// edge-triggered watch of the layer is told of each one, and the count comes round after about
    /// 4 000 000 000 writes with no look.
    writes: u32,
    root: u64,
    waiters: End,
}

impl Event {
    const FREE: Event = Event {
        live: false,
        refs: 0,
        nonblock: false,
        semaphore: false,
        count: 0,
        writes: 0,
        root: 0,
        waiters: End::NONE,
    };
}

/// The eventfds and the work left after sessions went.
pub struct Events {
    pub(super) e: [Event; EVENTFDS],
    pub(super) dropping: [u16; EVENTFDS],
    pub(super) dirty: u128,
}

/// The number of the first queue of the eventfds, after the queues of the pipes' ends, the sockets
/// and the IPC objects.
pub const QUEUE_BASE: u32 = IPC_QUEUE_BASE + WAIT_QUEUES as u32;

/// The number of the queue of the eventfd `slot`.
pub const fn queue_number(slot: usize) -> u32 {
    QUEUE_BASE + slot as u32
}

impl Events {
    pub const fn new() -> Self {
        Self {
            e: [Event::FREE; EVENTFDS],
            dropping: [0; EVENTFDS],
            dirty: 0,
        }
    }

    /// Whether `step` has work.
    pub fn due(&self) -> bool {
        self.dirty != 0
    }

    /// The operations that wait at the queue `queue`.
    pub(super) fn queue(&mut self, queue: u32) -> Result<&mut End, u32> {
        let slot = (queue as usize)
            .checked_sub(QUEUE_BASE as usize)
            .filter(|&slot| slot < EVENTFDS)
            .ok_or(BAD_FD)?;
        let e = &mut self.e[slot];
        if !e.live {
            return Err(BAD_FD);
        }
        Ok(&mut e.waiters)
    }

    /// The readiness of the eventfd `slot`: readable while the counter is not 0, writable while a 1
    /// can be added.
    pub(super) fn readiness(&self, slot: usize) -> u32 {
        let e = &self.e[slot];
        if !e.live {
            return watch::NVAL;
        }
        (if e.count != 0 { watch::READ } else { 0 })
            | (if e.count < MAX_COUNT { watch::WRITE } else { 0 })
    }

    /// The write count of the eventfd `slot` (`watch::SEQ`).
    pub(super) fn writes(&self, slot: usize) -> u32 {
        self.e[slot].writes
    }
}

impl Default for Events {
    fn default() -> Self {
        Self::new()
    }
}

impl Pipes {
    /// The slot of the eventfd `endpoint`, which `held` holds.
    pub(super) fn event_slot(&self, held: &Held, endpoint: Endpoint) -> Result<usize, u32> {
        if !endpoint.is_event() || !held.holds(endpoint.id) {
            return Err(BAD_FD);
        }
        let slot = endpoint.slot();
        if !self.events.e[slot].live {
            return Err(BAD_FD);
        }
        Ok(slot)
    }

    /// EVENTFD_CREATE: a new eventfd of the session `held` whose chain of clones has the root
    /// `root`, with the counter `initial`: MFILE past HELD_MAX descriptions held, NFILE past
    /// EVENTFDS_PER_ROOT live ones of the root or with all of them in use.
    pub fn event_create(
        &mut self,
        held: &mut Held,
        root: u64,
        initial: u32,
        flags: u32,
    ) -> Result<u32, u32> {
        if flags & !(NONBLOCK | SEMAPHORE) != 0 {
            return Err(INVALID);
        }
        if held.count() + 1 > crate::HELD_MAX {
            return Err(MFILE);
        }
        let live =
            |f: &dyn Fn(&Event) -> bool| self.events.e.iter().filter(|e| e.live && f(e)).count();
        if live(&|e| e.root == root) >= EVENTFDS_PER_ROOT {
            return Err(NFILE);
        }
        let slot = self.events.e.iter().position(|e| !e.live).ok_or(NFILE)?;
        self.events.e[slot] = Event {
            live: true,
            refs: 1,
            nonblock: flags & NONBLOCK != 0,
            semaphore: flags & SEMAPHORE != 0,
            count: u64::from(initial),
            writes: 0,
            root,
            waiters: End::NONE,
        };
        self.events.dropping[slot] = 0;
        let id = EVENT_END | slot as u32;
        held.add(id as usize);
        Ok(id)
    }

    /// READ: the counter as 8 bytes (None to wait).
    pub(super) fn event_read(
        &mut self,
        held: &Held,
        endpoint: Endpoint,
        out: &mut [u8],
        wakes: &mut Wakes,
    ) -> Result<Option<usize>, u32> {
        let slot = self.event_slot(held, endpoint)?;
        if out.len() < WIDTH {
            return Err(INVALID);
        }
        let e = &mut self.events.e[slot];
        if e.count == 0 {
            return if e.nonblock { Err(AGAIN) } else { Ok(None) };
        }
        let value = if e.semaphore { 1 } else { e.count };
        e.count -= value;
        out[..WIDTH].copy_from_slice(&value.to_le_bytes());
        // The room for the writers that wait for it.
        wakes.add(e.waiters.waiters);
        Ok(Some(WIDTH))
    }

    /// WRITE: the first 8 bytes added to the counter (None to wait).
    pub(super) fn event_write(
        &mut self,
        held: &Held,
        endpoint: Endpoint,
        bytes: &[u8],
        wakes: &mut Wakes,
    ) -> Result<Option<usize>, u32> {
        let slot = self.event_slot(held, endpoint)?;
        let Some(word) = bytes.first_chunk::<WIDTH>() else {
            return Err(INVALID);
        };
        let add = u64::from_le_bytes(*word);
        if add == u64::MAX {
            return Err(INVALID);
        }
        let e = &mut self.events.e[slot];
        match e.count.checked_add(add) {
            Some(sum) if sum <= MAX_COUNT => {
                e.count = sum;
                if add != 0 {
                    if !cfg!(feature = "break-eventfd-no-sequence") {
                        e.writes = e.writes.wrapping_add(1);
                    }
                    wakes.add(e.waiters.waiters);
                }
                Ok(Some(WIDTH))
            }
            _ => {
                if e.nonblock {
                    Err(AGAIN)
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub(super) fn event_flags(&self, held: &Held, endpoint: Endpoint) -> Result<u32, u32> {
        let slot = self.event_slot(held, endpoint)?;
        Ok(RDWR
            | if self.events.e[slot].nonblock {
                NONBLOCK
            } else {
                0
            })
    }

    pub(super) fn event_set_flags(
        &mut self,
        held: &Held,
        endpoint: Endpoint,
        flags: u32,
    ) -> Result<(), u32> {
        let slot = self.event_slot(held, endpoint)?;
        if flags & !NONBLOCK != 0 {
            return Err(INVALID);
        }
        self.events.e[slot].nonblock = flags & NONBLOCK != 0;
        Ok(())
    }

    pub(super) fn event_stat(&self, held: &Held, endpoint: Endpoint) -> Result<(u32, u32), u32> {
        let slot = self.event_slot(held, endpoint)?;
        Ok((slot as u32, 0))
    }

    pub(super) fn event_close(
        &mut self,
        held: &mut Held,
        endpoint: Endpoint,
        wakes: &mut Wakes,
    ) -> Result<(), u32> {
        let slot = self.event_slot(held, endpoint)?;
        held.remove(endpoint.id as usize);
        self.event_unref(slot, 1, wakes);
        Ok(())
    }

    /// `count` references of the eventfd `slot` go; its last frees it.
    pub(super) fn event_unref(&mut self, slot: usize, count: u16, _wakes: &mut Wakes) {
        let e = &mut self.events.e[slot];
        debug_assert!(e.refs >= count, "the references of an eventfd");
        e.refs = e.refs.saturating_sub(count);
        if e.refs == 0 && e.live {
            // Nobody holds it, so no operation waits at it that is alive.
            *e = Event::FREE;
        }
    }

    /// One step of what sessions that went left: the references of an eventfd.
    pub(super) fn event_step(&mut self, wakes: &mut Wakes) {
        let slot = self.events.dirty.trailing_zeros() as usize;
        self.events.dirty &= !(1 << slot);
        let count = core::mem::take(&mut self.events.dropping[slot]);
        self.event_unref(slot, count, wakes);
    }

    pub(super) fn event_readiness(&self, slot: usize) -> u32 {
        self.events.readiness(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sockets::Cred;
    use proto_pipe::sock::{DONTWAIT, STREAM, UNIX};

    fn pipes() -> Box<Pipes> {
        Box::new(Pipes::new())
    }

    fn make(p: &mut Pipes, held: &mut Held, initial: u32, flags: u32) -> Endpoint {
        Endpoint::anonymous(p.event_create(held, 1, initial, flags).unwrap())
    }

    fn put(p: &mut Pipes, held: &Held, e: Endpoint, v: u64) -> Result<Option<usize>, u32> {
        p.event_write(held, e, &v.to_le_bytes(), &mut Wakes::default())
    }

    fn take(p: &mut Pipes, held: &Held, e: Endpoint) -> Result<Option<u64>, u32> {
        let mut out = [0; 8];
        p.event_read(held, e, &mut out, &mut Wakes::default())
            .map(|n| n.map(|_| u64::from_le_bytes(out)))
    }

    #[test]
    fn a_read_gives_the_counter_and_resets_it() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 5, NONBLOCK);
        assert_eq!(put(&mut p, &held, e, 7), Ok(Some(8)));
        assert_eq!(take(&mut p, &held, e), Ok(Some(12)));
        assert_eq!(take(&mut p, &held, e), Err(AGAIN));
        // A short buffer is INVALID, and so is a short write.
        let mut small = [0; 7];
        assert_eq!(
            p.event_read(&held, e, &mut small, &mut Wakes::default()),
            Err(INVALID)
        );
        assert_eq!(
            p.event_write(&held, e, &[1; 7], &mut Wakes::default()),
            Err(INVALID)
        );
        // A longer buffer is read and written as 8 bytes.
        let mut big = [0; 16];
        put(&mut p, &held, e, 3).unwrap();
        assert_eq!(
            p.event_read(&held, e, &mut big, &mut Wakes::default()),
            Ok(Some(8))
        );
        assert_eq!(p.event_stat(&held, e), Ok((e.slot() as u32, 0)));
    }

    #[test]
    fn a_semaphore_gives_one_at_a_time() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 3, NONBLOCK | SEMAPHORE);
        for _ in 0..3 {
            assert_eq!(take(&mut p, &held, e), Ok(Some(1)));
        }
        assert_eq!(take(&mut p, &held, e), Err(AGAIN));
    }

    #[test]
    fn the_counter_stops_at_its_greatest_value_and_a_write_past_it_waits() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0, 0);
        assert_eq!(put(&mut p, &held, e, MAX_COUNT), Ok(Some(8)));
        let queue = |p: &Pipes| p.event_readiness(e.slot());
        assert_eq!(queue(&p) & watch::WRITE, 0, "no room for 1");
        assert_ne!(queue(&p) & watch::READ, 0);
        // A write that would pass it waits (a description with NONBLOCK: AGAIN).
        assert_eq!(put(&mut p, &held, e, 1), Ok(None));
        p.event_set_flags(&held, e, NONBLOCK).unwrap();
        assert_eq!(put(&mut p, &held, e, 1), Err(AGAIN));
        // 0 is written at any time; the largest number is INVALID.
        assert_eq!(put(&mut p, &held, e, 0), Ok(Some(8)));
        assert_eq!(put(&mut p, &held, e, u64::MAX), Err(INVALID));
        // A read makes room and wakes the writers that wait.
        let mut w = Wakes::default();
        p.wait(event_queue(e), (9, 9), |_| true).unwrap();
        let mut out = [0; 8];
        assert_eq!(p.event_read(&held, e, &mut out, &mut w), Ok(Some(8)));
        assert_eq!(u64::from_le_bytes(out), MAX_COUNT);
        assert_eq!(w.iter().collect::<Vec<_>>(), [(9, 9)]);
        assert_ne!(queue(&p) & watch::WRITE, 0);
        assert_eq!(queue(&p) & watch::READ, 0);
        assert_eq!(put(&mut p, &held, e, MAX_COUNT), Ok(Some(8)));
    }

    fn event_queue(e: Endpoint) -> u32 {
        queue_number(e.slot())
    }

    #[test]
    fn the_flag_is_the_description_s_and_a_clone_shares_the_counter() {
        let mut p = pipes();
        let mut parent = Held::default();
        let e = make(&mut p, &mut parent, 0, 0);
        let mut child = p.clone_endpoints(&parent, &[e]).unwrap();
        assert!(child.holds(e.id));
        p.event_set_flags(&child, e, NONBLOCK).unwrap();
        assert_eq!(p.event_flags(&parent, e), Ok(RDWR | NONBLOCK));
        put(&mut p, &child, e, 4).unwrap();
        assert_eq!(take(&mut p, &parent, e), Ok(Some(4)));
        // The description lives until the last holder lets go.
        let mut w = Wakes::default();
        p.event_close(&mut parent, e, &mut w).unwrap();
        assert_eq!(p.event_close(&mut parent, e, &mut w), Err(BAD_FD));
        assert_eq!(put(&mut p, &child, e, 1), Ok(Some(8)));
        assert!(p.gone(&mut child));
        while p.step(&mut w) {}
        assert!(!p.events.e[e.slot()].live);
        assert!(!p.work_due());
    }

    #[test]
    fn a_reader_that_waits_is_woken_by_a_write_of_another_session() {
        let mut p = pipes();
        let mut reader = Held::default();
        let e = make(&mut p, &mut reader, 0, 0);
        let writer = p.clone_endpoints(&reader, &[e]).unwrap();
        let mut w = Wakes::default();
        let mut out = [0; 8];
        assert_eq!(p.event_read(&reader, e, &mut out, &mut w), Ok(None));
        p.wait(event_queue(e), (4, 17), |_| true).unwrap();
        let mut w = Wakes::default();
        assert_eq!(
            p.event_write(&writer, e, &5u64.to_le_bytes(), &mut w),
            Ok(Some(8))
        );
        assert_eq!(w.iter().collect::<Vec<_>>(), [(4, 17)]);
        assert_eq!(p.event_read(&reader, e, &mut out, &mut w), Ok(Some(8)));
        // A watch sees it: the canonical queue of an eventfd and its readiness.
        let (queue, ready) = p.watch_endpoint(&reader, e).unwrap();
        assert_eq!(queue, event_queue(e));
        assert_eq!(ready & watch::READ, 0);
        assert_eq!(p.queue_readiness(queue), ready);
    }

    #[test]
    fn each_write_changes_the_count_of_the_watch_and_a_read_does_not() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0, 0);
        let count = |p: &Pipes| p.queue_count(event_queue(e));
        assert_eq!(count(&p), Some(0));
        put(&mut p, &held, e, 1).unwrap();
        assert_eq!(count(&p), Some(1));
        // A write that finds the counter not 0 changes it too: the edge of Linux.
        put(&mut p, &held, e, 1).unwrap();
        assert_eq!(count(&p), Some(2));
        let mut set = proto_pipe::WatchSet::new();
        set.len = 1;
        set.items[0] = watch::Item {
            description: e.id,
            events: watch::IN | watch::SEQ | watch::SINCE,
        };
        set.set_since(0, 2);
        assert!(set.wants_seq());
        let ready = |p: &Pipes, set: &proto_pipe::WatchSet| {
            let mut counts = [0; watch::MAX];
            let ready = set.ready_counted(
                |endpoint| p.readiness_endpoint(&held, endpoint),
                |endpoint| p.queue_count(event_queue(endpoint)),
                &mut counts,
            );
            (ready, counts)
        };
        assert_eq!(ready(&p, &set).0.events[0], 0);
        put(&mut p, &held, e, 1).unwrap();
        let (answer, counts) = ready(&p, &set);
        assert_eq!((answer.events[0], counts[0]), (watch::IN, 3));
        // A read and a write of 0 leave it alone.
        assert_eq!(take(&mut p, &held, e), Ok(Some(3)));
        put(&mut p, &held, e, 0).unwrap();
        assert_eq!(count(&p), Some(3));
        // 256 writes make it 259: no round-trip at the old width, the wrap is that of a u32.
        for _ in 0..256 {
            put(&mut p, &held, e, 1).unwrap();
        }
        assert_eq!(count(&p), Some(259));
        // Without SINCE the events come as before and no count is asked.
        set.items[0].events = watch::IN;
        assert!(!set.wants_seq());
        assert_eq!(
            set.ready(|e| p.readiness_endpoint(&held, e)).events[0],
            watch::IN
        );
        // Items of a pipe end or a socket have no count: SINCE changes nothing there.
        assert_eq!(p.queue_count(0), None);
    }

    #[test]
    fn the_limits_of_a_root_and_of_the_service_hold() {
        let mut p = pipes();
        let mut held = Held::default();
        // The session holds at most HELD_MAX descriptions: MFILE.
        let mut made = 0;
        loop {
            match p.event_create(&mut held, 1, 0, 0) {
                Ok(_) => made += 1,
                Err(code) => {
                    assert_eq!(code, MFILE);
                    break;
                }
            }
        }
        assert_eq!(made, crate::HELD_MAX);
        // A root has EVENTFDS_PER_ROOT: sessions of one root past them get NFILE, another root
        // still gets its own.
        let mut sessions = Vec::new();
        for _ in 0..4 {
            sessions.push(Held::default());
        }
        let mut live = made;
        'fill: for h in &mut sessions {
            for _ in 0..crate::HELD_MAX {
                if live >= EVENTFDS_PER_ROOT {
                    break 'fill;
                }
                p.event_create(h, 1, 0, 0).unwrap();
                live += 1;
            }
        }
        assert_eq!(p.event_create(&mut sessions[3], 1, 0, 0), Err(NFILE));
        assert!(p.event_create(&mut sessions[3], 2, 0, 0).is_ok());
        // Every place of the service: NFILE for the roots that are left.
        let mut roots = 3;
        let mut extra = Vec::new();
        loop {
            let mut h = Held::default();
            match p.event_create(&mut h, roots, 0, 0) {
                Ok(_) => extra.push(h),
                Err(code) => {
                    assert_eq!(code, NFILE);
                    break;
                }
            }
            if extra.len() % EVENTFDS_PER_ROOT == 0 {
                roots += 1;
            }
        }
        assert_eq!(p.events.e.iter().filter(|e| e.live).count(), EVENTFDS);
        assert_eq!(
            p.event_create(&mut Held::default(), 9999, 8, 4),
            Err(INVALID)
        );
    }

    #[test]
    fn an_eventfd_goes_in_a_message_and_the_message_counts_for_the_root() {
        let mut p = pipes();
        let mut held = Held::default();
        let (a, b) = p
            .sock_pair(&mut held, 1, 1, UNIX, STREAM, 0, Cred::NONE)
            .unwrap();
        let (a, b) = (Endpoint::anonymous(a), Endpoint::anonymous(b));
        let e = make(&mut p, &mut held, 2, NONBLOCK);
        let mut w = Wakes::default();
        assert_eq!(
            p.sock_send(
                &held,
                1,
                a,
                DONTWAIT,
                &[e.id],
                &proto_pipe::sock::Addr::NONE,
                b"x",
                &mut w
            ),
            Ok(Some(1))
        );
        assert_eq!(p.in_flight(), 1);
        // The sender lets go; the message holds the description.
        p.event_close(&mut held, e, &mut w).unwrap();
        assert!(p.events.e[e.slot()].live);
        let mut out = [0; 1];
        let got = p
            .sock_recv(&mut held, b, 0, &mut out, 1, &mut w)
            .unwrap()
            .unwrap();
        assert_eq!(got.nfds, 1);
        assert_eq!(got.fds[0], e.id);
        assert!(held.holds(e.id));
        assert_eq!(take(&mut p, &held, e), Ok(Some(2)));
        assert_eq!(p.in_flight(), 0);
        // A socket that goes with the message unread lets the eventfd go.
        let e2 = make(&mut p, &mut held, 0, 0);
        p.sock_send(
            &held,
            1,
            a,
            DONTWAIT,
            &[e2.id],
            &proto_pipe::sock::Addr::NONE,
            b"y",
            &mut w,
        )
        .unwrap();
        p.event_close(&mut held, e2, &mut w).unwrap();
        p.sock_close(&mut held, b, &mut w).unwrap();
        while p.step(&mut w) {}
        assert!(!p.events.e[e2.slot()].live);
        assert_eq!(p.in_flight(), 0);
    }

    #[test]
    fn a_ninth_waiter_is_told_again_and_a_read_gets_its_value_when_a_place_is_free() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0, 0);
        let queue = queue_number(e.slot());
        let mut out = [0; 8];
        // Eight operations stand at the eventfd, as blocking reads do.
        for k in 0..crate::WAITERS as u64 {
            assert_eq!(
                p.event_read(&held, e, &mut out, &mut Wakes::default()),
                Ok(None)
            );
            p.wait(queue, (1, k + 1), |_| true).unwrap();
        }
        // The ninth is refused as at the ends of a pipe (the loop answers AGAIN).
        assert_eq!(
            p.event_read(&held, e, &mut out, &mut Wakes::default()),
            Ok(None)
        );
        assert_eq!(p.wait(queue, (1, 99), |_| true), Err(AGAIN));
        // A place goes free (an operation ends); the ninth, started again, stands and a write
        // wakes it, and its read gets the value.
        p.unwait(queue, (1, 1));
        p.wait(queue, (1, 99), |_| true).unwrap();
        let mut w = Wakes::default();
        assert_eq!(
            p.event_write(&held, e, &7u64.to_le_bytes(), &mut w),
            Ok(Some(8))
        );
        assert!(w.iter().any(|x| x == (1, 99)));
        assert_eq!(
            p.event_read(&held, e, &mut out, &mut Wakes::default()),
            Ok(Some(8))
        );
        assert_eq!(u64::from_le_bytes(out), 7);
    }
}
