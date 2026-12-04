// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
extern crate std;
use super::super::Range;
use super::*;
use crate::{Fds, Ram};
use proto_fs::{DataDescription, LockKind, WaitKey, WaitMode, WaitStart};
use std::boxed::Box;

struct Fixture {
    ram: Ram<'static>,
    locks: Box<SimpleLocks>,
    waits: Box<Waits<u32>>,
    queue: Box<Queue>,
    captured: Captured,
    wire: WaitStart,
}
impl Fixture {
    fn new() -> Self {
        let mut ram = Ram::default();
        let mut fds = Fds::default();
        let fd = ram
            .open(&mut fds, "/etc/motd", proto_fs::READ_ONLY)
            .unwrap();
        let (source, _) = ram.capture_description(&fds, fd).unwrap();
        let (inode, _) = ram.live_description(&fds, source).unwrap();
        let wire = WaitStart {
            key: WaitKey {
                slot: 0,
                generation: 1,
            },
            description: DataDescription {
                packed: ram.marked_open(&fds, source).unwrap(),
                generation: source.description.generation,
            },
            mode: WaitMode::Pid,
            kind: LockKind::Write,
            whence: 0,
            start: 0,
            length: 1,
            pid: 256,
        };
        let captured = Captured {
            request: Request {
                inode,
                owner: Owner::Process(256),
                root: 0,
                range: Range::relative(0, 0, 1).unwrap(),
                command: Command::Set(Some(Kind::Write)),
            },
            root: storage::BOOT_ROOT,
            source,
            unlocked_query: false,
        };
        let mut locks = Box::<SimpleLocks>::new_uninit();
        let mut waits = Box::<Waits<u32>>::new_uninit();
        let mut queue = Box::<Queue>::new_uninit();
        unsafe {
            SimpleLocks::initialize_at(locks.as_mut_ptr());
            Waits::initialize_at(waits.as_mut_ptr());
            Queue::initialize_at(queue.as_mut_ptr());
        }
        Self {
            ram,
            locks: unsafe { locks.assume_init() },
            waits: unsafe { waits.assume_init() },
            queue: unsafe { queue.assume_init() },
            captured,
            wire,
        }
    }
    fn hold(&mut self, pid: u32, byte: i64, kind: Kind) {
        self.hold_on(self.captured.request.inode, pid, byte, kind);
    }
    fn hold_on(&mut self, inode: Token, pid: u32, byte: i64, kind: Kind) {
        let mut request = self.captured.request;
        request.inode = inode;
        request.owner = Owner::Process(pid);
        request.range = Range::relative(0, byte, 1).unwrap();
        request.command = Command::Set(Some(kind));
        self.locks
            .set(&mut self.ram.storage, storage::BOOT_ROOT, request, |_| true)
            .unwrap();
    }
    fn wait(&mut self, place: usize, pid: u32, byte: i64) -> Id {
        self.wait_kind(place, pid, byte, Kind::Write)
    }
    fn wait_kind(&mut self, place: usize, pid: u32, byte: i64, kind: Kind) -> Id {
        self.wait_range(place, pid, byte, 1, kind)
    }
    fn wait_range(&mut self, place: usize, pid: u32, start: i64, length: i64, kind: Kind) -> Id {
        self.wait_at(self.captured.request.inode, place, pid, start, length, kind)
    }
    fn second_inode(&mut self) -> Token {
        let mut fds = Fds::default();
        let fd = self
            .ram
            .open(&mut fds, "/tmp/probe", proto_fs::READ_WRITE)
            .unwrap();
        let (source, _) = self.ram.capture_description(&fds, fd).unwrap();
        self.ram.live_description(&fds, source).unwrap().0
    }
    fn wait_at(
        &mut self,
        inode: Token,
        place: usize,
        pid: u32,
        start: i64,
        length: i64,
        kind: Kind,
    ) -> Id {
        let mut captured = self.captured;
        captured.request.inode = inode;
        captured.request.command = Command::Set(Some(kind));
        captured.request.owner = Owner::Process(pid);
        captured.request.range = Range::relative(0, start, length).unwrap();
        let wire = WaitStart {
            pid: pid as i32,
            kind: match kind {
                Kind::Read => LockKind::Read,
                Kind::Write => LockKind::Write,
            },
            start,
            length,
            ..self.wire
        };
        let id = self
            .queue
            .admit(
                place,
                41 + place as u64,
                wire,
                captured,
                &mut self.ram.storage,
            )
            .unwrap();
        self.waits.register(&mut self.queue, id).unwrap();
        id
    }
    fn query(&mut self, id: Id) -> WaitReply {
        self.waits
            .query(
                &mut self.queue,
                &mut self.locks,
                &mut self.ram.storage,
                id,
                true,
                |_| true,
            )
            .unwrap()
    }
    fn tick(&mut self) {
        self.waits.maintenance(
            &mut self.queue,
            &mut self.locks,
            &mut self.ram.storage,
            |_, _| true,
            |_| true,
            |_| {},
        );
    }
    fn settle(&mut self, id: Id) -> WaitReply {
        for _ in 0..4096 {
            self.tick();
            let reply = self.query(id);
            if reply.phase != WaitPhase::Queued {
                return reply;
            }
        }
        panic!("bounded graph did not settle");
    }
}

#[test]
fn all_reader_blockers_and_second_waiter_of_one_pid_are_followed() {
    let mut f = Fixture::new();
    f.hold(257, 0, Kind::Read);
    f.hold(258, 0, Kind::Read);
    f.hold(256, 1, Kind::Write);
    f.hold(259, 2, Kind::Write);
    let unrelated = f.wait(0, 258, 2);
    let cycle = f.wait(1, 258, 1);
    let target = f.wait(2, 256, 0);
    assert_eq!(f.query(target).phase, WaitPhase::Queued);
    assert_eq!(f.settle(target).result, proto_fs::LOCK_DEADLOCK);
    assert_ne!(f.queue.query(unrelated).unwrap().phase, WaitPhase::Complete);
    assert_ne!(f.queue.query(cycle).unwrap().phase, WaitPhase::Complete);
}

#[test]
fn cancel_between_cycle_validation_and_publication_discards_stale_edge() {
    let mut f = Fixture::new();
    f.hold(256, 0, Kind::Write);
    f.hold(257, 1, Kind::Write);
    let other = f.wait(0, 257, 0);
    let target = f.wait(1, 256, 1);
    f.query(target);
    for _ in 0..4096 {
        f.tick();
        if f.waits
            .check_ref()
            .is_some_and(|check| check.path_len == 2 && check.validation == 2)
        {
            break;
        }
    }
    assert!(
        f.waits
            .check_ref()
            .is_some_and(|check| check.path_len == 2 && check.validation == 2)
    );
    f.waits.cancel(&mut f.queue, other).unwrap();
    f.tick();
    assert_ne!(
        f.queue.query(target).unwrap().result,
        proto_fs::LOCK_DEADLOCK
    );
    assert_eq!(f.settle(target).phase, WaitPhase::NeedsArm);
}

#[test]
fn writer_fifo_prevents_reader_bypass_and_notification_never_grants() {
    let mut f = Fixture::new();
    f.hold(256, 0, Kind::Write);
    let first = f.wait(0, 257, 0);
    assert_eq!(f.settle(first).phase, WaitPhase::NeedsArm);
    let second = f.wait_kind(1, 258, 0, Kind::Read);
    let slot = f.waits.slot(second).unwrap();
    assert_eq!(f.settle(second).phase, WaitPhase::NeedsArm);
    f.hold(256, 0, Kind::Read);
    f.waits.changed(f.captured.request.inode);
    assert_eq!(f.settle(second).phase, WaitPhase::NeedsArm);
    let reader = f.waits.registrations[slot]
        .as_ref()
        .unwrap()
        .captured
        .request;
    assert!(
        f.waits
            .older_conflict(reader, Some(second), &f.locks, |_| true)
            .is_some()
    );
    f.waits.arm(&mut f.queue, first, 7).unwrap();
    f.locks
        .close(
            &mut f.ram.storage,
            f.captured.request.inode,
            Owner::Process(256),
        )
        .unwrap();
    f.waits.changed(f.captured.request.inode);
    let mut notifications = 0;
    for _ in 0..CAPACITY {
        f.waits.maintenance(
            &mut f.queue,
            &mut f.locks,
            &mut f.ram.storage,
            |_, _| true,
            |_| true,
            |_| notifications += 1,
        );
    }
    assert!(notifications > 0);
    assert_ne!(f.queue.query(first).unwrap().phase, WaitPhase::Complete);
    assert_eq!(
        f.query(first),
        WaitReply {
            phase: WaitPhase::Complete,
            result: 0
        }
    );
    assert_eq!(f.queue.query(first).unwrap(), f.query(first));
    f.waits.release_registration(first);
    f.queue.release(first, &mut f.ram.storage).unwrap();
}

#[test]
fn lost_source_completes_bad_fd_without_installing_lock() {
    let mut f = Fixture::new();
    let id = f.wait(0, 256, 0);
    let reply = f
        .waits
        .query(
            &mut f.queue,
            &mut f.locks,
            &mut f.ram.storage,
            id,
            false,
            |_| true,
        )
        .unwrap();
    assert_eq!(reply.result, proto_fs::BAD_FD);
    assert!(!f.locks.has_locks());
    f.waits.release_registration(id);
    f.queue.release(id, &mut f.ram.storage).unwrap();
    assert_eq!(f.waits.count(), 0);
}

#[test]
fn same_owner_replacement_does_not_wait_behind_its_own_fifo_entry() {
    let mut f = Fixture::new();
    let id = f.wait(0, 256, 0);
    let request = f.queue.snapshot(id).unwrap().0.request;
    assert!(
        f.waits
            .older_conflict(request, None, &f.locks, |_| true)
            .is_none()
    );
    let mut different = request;
    different.owner = Owner::Process(257);
    assert!(
        f.waits
            .older_conflict(different, None, &f.locks, |_| true)
            .is_some()
    );
    let slot = f.waits.slot(id).unwrap();
    let owner = Owner::Description {
        slot: 7,
        generation: 11,
    };
    f.waits.registrations[slot]
        .as_mut()
        .unwrap()
        .captured
        .request
        .owner = owner;
    different.owner = owner;
    assert!(
        f.waits
            .older_conflict(different, None, &f.locks, |_| true)
            .is_none()
    );
}

#[test]
fn older_waiter_blocked_by_requester_does_not_stall_lock_conversion() {
    let mut f = Fixture::new();
    f.hold(258, 5, Kind::Read);
    f.hold(259, 0, Kind::Read);
    let older = f.wait_range(0, 257, 0, 6, Kind::Write);
    assert_eq!(f.settle(older).phase, WaitPhase::NeedsArm);
    let younger = f.wait_range(1, 258, 0, 1, Kind::Write);
    assert_eq!(f.settle(younger).phase, WaitPhase::NeedsArm);
    f.waits.arm(&mut f.queue, younger, 71).unwrap();

    f.locks
        .close(
            &mut f.ram.storage,
            f.captured.request.inode,
            Owner::Process(259),
        )
        .unwrap();
    f.waits.changed(f.captured.request.inode);
    let younger_request = f.queue.snapshot(younger).unwrap().0.request;
    assert!(
        f.waits
            .older_conflict(younger_request, Some(younger), &f.locks, |_| true,)
            .is_none()
    );
    let mut notified = false;
    for _ in 0..CAPACITY {
        f.waits.maintenance(
            &mut f.queue,
            &mut f.locks,
            &mut f.ram.storage,
            |_, _| true,
            |_| true,
            |handle| notified |= *handle == 71,
        );
    }
    assert!(
        notified,
        "the younger waiter is notified after the direct cycle breaks"
    );
    assert_eq!(f.query(younger).result, 0);
    assert_ne!(f.queue.query(older).unwrap().phase, WaitPhase::Complete);
}

#[test]
fn three_owner_fifo_cycle_does_not_stall_lock_conversion() {
    // P3 and P5 hold readers, P4 holds a reader of byte 0. Waiters in order:
    // P2 write [0,6), P3 write [0,1), P5 write [10,11). When P4 closes, P3 is
    // ready; P2 is blocked by P5, P5 is blocked by P3. P3 must not queue
    // behind P2.
    let mut f = Fixture::new();
    f.hold(258, 10, Kind::Read);
    f.hold(260, 5, Kind::Read);
    f.hold(259, 0, Kind::Read);
    let p2 = f.wait_range(0, 257, 0, 6, Kind::Write);
    assert_eq!(f.settle(p2).phase, WaitPhase::NeedsArm);
    let p3 = f.wait_range(1, 258, 0, 1, Kind::Write);
    assert_eq!(f.settle(p3).phase, WaitPhase::NeedsArm);
    f.waits.arm(&mut f.queue, p3, 71).unwrap();
    let p5 = f.wait_range(2, 260, 10, 1, Kind::Write);
    assert_eq!(f.settle(p5).phase, WaitPhase::NeedsArm);

    f.locks
        .close(
            &mut f.ram.storage,
            f.captured.request.inode,
            Owner::Process(259),
        )
        .unwrap();
    f.waits.changed(f.captured.request.inode);
    let mut notified = false;
    for _ in 0..4096 {
        f.waits.maintenance(
            &mut f.queue,
            &mut f.locks,
            &mut f.ram.storage,
            |_, _| true,
            |_| true,
            |handle| notified |= *handle == 71,
        );
        if notified {
            break;
        }
    }
    assert!(notified, "P3 is ready and must not wait behind blocked P2");
    assert_eq!(
        f.query(p3),
        WaitReply {
            phase: WaitPhase::Complete,
            result: 0
        }
    );
    for id in [p2, p5] {
        assert_ne!(f.queue.query(id).unwrap().phase, WaitPhase::Complete);
    }
}

#[test]
fn recycled_pid_bucket_without_exact_waiter_is_not_a_depth_limit_error() {
    let mut f = Fixture::new();
    f.hold(513, 0, Kind::Write);
    f.wait(0, 257, 1); // Retained older generation in the same PID slot.
    f.wait(1, 769, 2); // A second generation makes this bucket mixed.
    let target = f.wait(2, 256, 0);
    f.query(target);
    f.waits.check_mut().unwrap().vertices[0].depth = 15;
    assert_eq!(f.settle(target).phase, WaitPhase::NeedsArm);
    assert_ne!(f.queue.query(target).unwrap().result, proto_fs::NO_LOCKS);
}

#[test]
fn queued_writer_is_not_a_held_graph_dependency() {
    let mut f = Fixture::new();
    f.hold(256, 0, Kind::Write);
    let older = f.wait(0, 257, 0);
    let target = f.wait(1, 258, 0);
    f.query(target);
    for _ in 0..4096 {
        if f.waits
            .check_ref()
            .is_some_and(|check| check.blockers_len == 1 && check.blocker == 0)
        {
            break;
        }
        f.tick();
    }
    assert!(
        f.waits
            .check_ref()
            .is_some_and(|check| check.blockers_len == 1 && check.blocker == 0)
    );
    f.waits.cancel(&mut f.queue, older).unwrap();
    f.waits.release_registration(older);
    f.queue.release(older, &mut f.ram.storage).unwrap();
    f.tick();
    assert_eq!(f.settle(target).phase, WaitPhase::NeedsArm);
}

#[test]
fn dead_pid_with_retained_source_cannot_publish_set_and_cancel_replays() {
    let mut f = Fixture::new();
    let id = f.wait(0, 256, 0);
    let reply = f
        .waits
        .query(
            &mut f.queue,
            &mut f.locks,
            &mut f.ram.storage,
            id,
            true,
            |_| false,
        )
        .unwrap();
    assert_eq!(reply.result, proto_fs::LOCK_CANCELLED);
    assert!(!f.locks.has_locks());
    assert_eq!(f.query(id), reply);
    f.waits.release_registration(id);
    f.queue.release(id, &mut f.ram.storage).unwrap();
}

#[test]
fn retained_wait_quiesces_own_work_and_timer_restarts_a_finite_sweep() {
    let mut f = Fixture::new();
    f.hold(257, 0, Kind::Write);
    let id = f.wait(0, 256, 0);
    assert_eq!(f.query(id).phase, WaitPhase::Queued);
    f.waits.arm(&mut f.queue, id, 19).unwrap();
    for _ in 0..4096 {
        if !f.waits.needs_work() {
            break;
        }
        f.tick();
    }
    assert!(
        f.waits.pending(),
        "retained receipt still requires periodic death polling"
    );
    assert!(
        !f.waits.needs_work(),
        "blocked custody cannot perpetually preempt the caller"
    );
    assert_eq!(f.queue.query(id).unwrap().phase, WaitPhase::Sleeping);
    f.waits.poll();
    assert!(f.waits.needs_work());
    for _ in 0..CAPACITY {
        f.waits.poll(); // Repeated timer hints cannot refill the active sweep.
        f.tick();
    }
    assert!(!f.waits.needs_work());
    f.locks
        .close(
            &mut f.ram.storage,
            f.captured.request.inode,
            Owner::Process(257),
        )
        .unwrap();
    f.waits.changed(f.captured.request.inode);
    for _ in 0..CAPACITY {
        f.tick();
    }
    assert!(!f.waits.needs_work());
    assert_eq!(f.query(id).result, 0);
    assert_eq!(f.queue.query(id).unwrap().phase, WaitPhase::Complete);
}

#[test]
fn initial_reader_and_holder_conversion_ignore_queued_writer() {
    let mut f = Fixture::new();
    f.hold(256, 0, Kind::Read);
    let writer = f.wait(0, 257, 0);
    assert_eq!(f.settle(writer).phase, WaitPhase::NeedsArm);
    let reader = f.wait_kind(1, 258, 0, Kind::Read);
    assert_eq!(
        f.query(reader),
        WaitReply {
            phase: WaitPhase::Complete,
            result: 0
        }
    );
    f.locks
        .close(
            &mut f.ram.storage,
            f.captured.request.inode,
            Owner::Process(258),
        )
        .unwrap();
    let upgrade = f.wait(2, 256, 0);
    assert_eq!(
        f.query(upgrade),
        WaitReply {
            phase: WaitPhase::Complete,
            result: 0
        }
    );
    assert_ne!(f.queue.query(writer).unwrap().phase, WaitPhase::Complete);
}

#[test]
fn sleeping_conversion_is_not_trapped_by_writer_waiting_on_its_hold() {
    let mut f = Fixture::new();
    f.hold(256, 0, Kind::Read);
    f.hold(258, 0, Kind::Read);
    let writer = f.wait(0, 257, 0);
    assert_eq!(f.settle(writer).phase, WaitPhase::NeedsArm);
    let upgrade = f.wait(1, 256, 0);
    assert_eq!(f.settle(upgrade).phase, WaitPhase::NeedsArm);
    f.waits.arm(&mut f.queue, upgrade, 71).unwrap();
    f.locks
        .close(
            &mut f.ram.storage,
            f.captured.request.inode,
            Owner::Process(258),
        )
        .unwrap();
    f.waits.changed(f.captured.request.inode);
    let mut notified = false;
    for _ in 0..2 * CAPACITY {
        f.waits.maintenance(
            &mut f.queue,
            &mut f.locks,
            &mut f.ram.storage,
            |_, _| true,
            |_| true,
            |handle| notified |= *handle == 71,
        );
    }
    assert!(
        notified,
        "holder conversion must receive its real readiness notification"
    );
    assert_eq!(
        f.query(upgrade),
        WaitReply {
            phase: WaitPhase::Complete,
            result: 0
        }
    );
    assert_ne!(f.queue.query(writer).unwrap().phase, WaitPhase::Complete);
}

#[test]
fn acyclic_seventeen_edge_chain_remains_waiting_without_resource_error() {
    let mut f = Fixture::new();
    for byte in 0..=17 {
        f.hold(256 + byte, byte as i64, Kind::Write);
    }
    let target = f.wait(0, 256, 1);
    for byte in 1..=16 {
        f.wait(byte as usize, 256 + byte, byte as i64 + 1);
    }
    assert_eq!(f.settle(target).phase, WaitPhase::NeedsArm);
    assert_eq!(f.queue.query(target).unwrap().result, 0);
}

#[test]
fn depth_limit_skips_one_blocker_and_follows_cycle_sibling() {
    let mut f = Fixture::new();
    for byte in 0..=15 {
        f.hold(256 + byte, byte as i64, Kind::Write);
    }
    f.hold(400, 16, Kind::Read);
    f.hold(256, 16, Kind::Read);
    let target = f.wait(0, 256, 1);
    for byte in 1..=15 {
        f.wait(byte as usize, 256 + byte, byte as i64 + 1);
    }
    f.hold(500, 18, Kind::Write);
    f.wait(16, 400, 18);
    let reply = f.settle(target);
    assert_eq!(reply.phase, WaitPhase::Complete);
    assert_eq!(reply.result, proto_fs::LOCK_DEADLOCK);
}

#[test]
fn holder_with_a_ready_older_waiter_in_front_is_not_stalled_in_a_four_party_cycle() {
    // T holds W[1], Q holds R[0], Y holds R[5]. O W[0,2), R R[1,2) and Y W[1,2)
    // wait behind T, then Q waits for W[5] behind Y. When T closes, a holder
    // that yielded to a "ready" older waiter would close the cycle
    // Y -> R -> O -> Q -> Y with no held-lock edge to detect.
    let mut f = Fixture::new();
    let (t, q, y, o, r) = (300, 301, 302, 303, 304);
    f.hold(t, 1, Kind::Write);
    f.hold(q, 0, Kind::Read);
    f.hold(y, 5, Kind::Read);
    let wo = f.wait_range(0, o, 0, 2, Kind::Write);
    let wr = f.wait_range(1, r, 1, 1, Kind::Read);
    let wy = f.wait_range(2, y, 1, 1, Kind::Write);
    let wq = f.wait_range(3, q, 5, 1, Kind::Write);
    for id in [wo, wr, wy, wq] {
        assert_eq!(f.settle(id).phase, WaitPhase::NeedsArm);
    }
    // A requester without locks queues behind the older writer, a holder does not.
    let request = |f: &Fixture, id| f.queue.snapshot(id).unwrap().0.request;
    assert!(
        f.waits
            .older_conflict(request(&f, wr), Some(wr), &f.locks, |_| true)
            .is_some()
    );
    assert!(
        f.waits
            .older_conflict(request(&f, wy), Some(wy), &f.locks, |_| true)
            .is_none()
    );
    f.locks
        .close(
            &mut f.ram.storage,
            f.captured.request.inode,
            Owner::Process(t),
        )
        .unwrap();
    f.waits.changed(f.captured.request.inode);
    assert_eq!(
        f.settle(wy),
        WaitReply {
            phase: WaitPhase::Complete,
            result: 0
        }
    );
    for id in [wo, wr, wq] {
        assert_eq!(f.settle(id).phase, WaitPhase::NeedsArm);
        assert_ne!(f.queue.query(id).unwrap().result, proto_fs::LOCK_DEADLOCK);
    }
}

#[test]
fn holder_on_another_inode_does_not_queue_behind_a_blocked_writer() {
    // X holds W[1] and Q holds R[0] on A; R holds W on B. O W[0,2) and R R[1,2)
    // wait on A behind X, and Q waits for W on B behind R. When X closes, a
    // requester that counted only locks on A would let R yield to O and close
    // the cycle R -> O -> Q -> R.
    let mut f = Fixture::new();
    let a = f.captured.request.inode;
    let b = f.second_inode();
    let (x, q, o, r) = (300, 301, 303, 304);
    f.hold_on(a, x, 1, Kind::Write);
    f.hold_on(a, q, 0, Kind::Read);
    f.hold_on(b, r, 0, Kind::Write);
    let wo = f.wait_at(a, 0, o, 0, 2, Kind::Write);
    let wr = f.wait_at(a, 1, r, 1, 1, Kind::Read);
    let wq = f.wait_at(b, 2, q, 0, 1, Kind::Write);
    for id in [wo, wr, wq] {
        assert_eq!(f.settle(id).phase, WaitPhase::NeedsArm);
    }
    f.locks
        .close(&mut f.ram.storage, a, Owner::Process(x))
        .unwrap();
    f.waits.changed(a);
    assert_eq!(
        f.settle(wr),
        WaitReply {
            phase: WaitPhase::Complete,
            result: 0
        }
    );
    for id in [wo, wq] {
        assert_ne!(f.queue.query(id).unwrap().result, proto_fs::LOCK_DEADLOCK);
    }
}

#[test]
fn first_lock_of_an_owner_marks_only_its_waits_dirty() {
    let mut f = Fixture::new();
    let a = f.captured.request.inode;
    let b = f.second_inode();
    f.hold_on(a, 300, 0, Kind::Write);
    let _ = f.locks.take_started();
    let other = f.wait_at(a, 0, 301, 0, 1, Kind::Write);
    let z = f.wait_at(a, 1, 302, 0, 1, Kind::Write);
    let (other_slot, z_slot) = (f.waits.slot(other).unwrap(), f.waits.slot(z).unwrap());
    let flags = |f: &Fixture, slot: usize| {
        let r = f.waits.registrations[slot].as_ref().unwrap();
        (r.dirty, r.invalidated)
    };
    for slot in [other_slot, z_slot] {
        let r = f.waits.registrations[slot].as_mut().unwrap();
        r.dirty = false;
        r.invalidated = false;
    }
    f.hold_on(b, 302, 0, Kind::Read);
    assert_eq!(f.locks.take_started(), Some(Owner::Process(302)));
    f.waits.owner_started(Owner::Process(302));
    assert_eq!(flags(&f, z_slot), (true, true));
    assert_eq!(flags(&f, other_slot), (false, false));
    // A second record of a holder is not a start.
    f.hold_on(b, 302, 4, Kind::Read);
    assert_eq!(f.locks.take_started(), None);
    // Closing the last record forgets the owner; the next lock starts it again.
    f.locks
        .close(&mut f.ram.storage, b, Owner::Process(302))
        .unwrap();
    assert!(!f.locks.holds(Owner::Process(302)));
    f.hold_on(b, 302, 0, Kind::Read);
    assert_eq!(f.locks.take_started(), Some(Owner::Process(302)));
}

#[test]
fn a_change_of_an_inode_wakes_the_waiters_on_it_at_once_and_only_once() {
    let mut f = Fixture::new();
    let a = f.captured.request.inode;
    let b = f.second_inode();
    f.hold_on(a, 300, 0, Kind::Write);
    let on_a = f.wait_at(a, 0, 301, 0, 1, Kind::Write);
    let on_b = f.wait_at(b, 1, 302, 0, 1, Kind::Write);
    for id in [on_a, on_b] {
        let slot = f.waits.slot(id).unwrap();
        let r = f.waits.registrations[slot].as_mut().unwrap();
        r.handle = Some(7);
        r.dirty = false;
    }
    f.waits.changed(a);
    let mut told = std::vec::Vec::new();
    let n = f.waits.wake_inode(a, 8, |h| told.push(*h));
    assert_eq!((n, told.len()), (1, 1));
    // The mark is spent, and the waiter on the other inode was not told.
    assert_eq!(f.waits.wake_inode(a, 8, |_| panic!("told twice")), 0);
    assert_eq!(f.waits.wake_all(8, |_| {}), 2);
}

#[test]
fn a_departure_tells_a_few_waiters_in_the_notice_and_leaves_the_rest_to_the_sweep() {
    let mut f = Fixture::new();
    let a = f.captured.request.inode;
    f.hold_on(a, 300, 0, Kind::Write);
    let first = f.wait_at(a, 0, 301, 0, 1, Kind::Write);
    let second = f.wait_at(a, 1, 302, 0, 1, Kind::Write);
    for id in [first, second] {
        let slot = f.waits.slot(id).unwrap();
        let r = f.waits.registrations[slot].as_mut().unwrap();
        r.handle = Some(7);
        r.dirty = false;
    }
    // One notice at most: the other waiter stays quiet and unmarked (the sweep of `poll`
    // finds it), and the next call goes on from there.
    let mut told = 0;
    assert_eq!(f.waits.wake_all(1, |_| told += 1), 1);
    assert_eq!(told, 1);
    let dirty = |f: &Fixture, id| {
        let slot = f.waits.slot(id).unwrap();
        f.waits.registrations[slot].as_ref().unwrap().dirty
    };
    assert!(!dirty(&f, first) && !dirty(&f, second));
    assert_eq!(f.waits.wake_all(1, |_| told += 1), 1);
    assert_eq!(told, 2);
    assert_eq!(f.waits.wake_all(0, |_| panic!("no notice allowed")), 0);
}

#[test]
fn two_sharers_that_both_ask_for_exclusive_flock_do_not_wait_for_each_other() {
    let mut f = Fixture::new();
    let inode = f.captured.request.inode;
    let owners = [
        Owner::Flock {
            slot: 5,
            generation: 1,
        },
        Owner::Flock {
            slot: 6,
            generation: 1,
        },
    ];
    let whole = |owner, kind| Request {
        inode,
        owner,
        root: 0,
        range: Range::relative(0, 0, 0).unwrap(),
        command: Command::Set(kind),
    };
    for owner in owners {
        f.locks
            .set(
                &mut f.ram.storage,
                storage::BOOT_ROOT,
                whole(owner, Some(Kind::Read)),
                |_| true,
            )
            .unwrap();
    }
    let mut ids = [None, None];
    for (place, owner) in owners.into_iter().enumerate() {
        let mut captured = f.captured;
        captured.request = whole(owner, Some(Kind::Write));
        let wire = WaitStart {
            mode: WaitMode::Flock,
            pid: 0,
            start: 0,
            length: 0,
            ..f.wire
        };
        let id = f
            .queue
            .admit(place, 41 + place as u64, wire, captured, &mut f.ram.storage)
            .unwrap();
        f.waits.register(&mut f.queue, id).unwrap();
        ids[place] = Some(id);
        if place == 0 {
            // The start of the first gives up its shared lock.
            f.waits
                .start_flock(&mut f.locks, &mut f.ram.storage, captured, |_| true);
        }
    }
    let [a, b] = ids.map(Option::unwrap);
    // The first waits without its shared lock, so the second one is granted.
    assert_ne!(f.query(a).phase, WaitPhase::Complete);
    assert!(!f.locks.holds(owners[0]));
    let second = f.query(b);
    assert_eq!((second.phase, second.result), (WaitPhase::Complete, 0));
    // The first waits for the unlock of the second and then holds the lock.
    assert_ne!(f.query(a).phase, WaitPhase::Complete);
    f.locks
        .set(
            &mut f.ram.storage,
            storage::BOOT_ROOT,
            whole(owners[1], None),
            |_| true,
        )
        .unwrap();
    f.waits.changed(inode);
    let first = f.query(a);
    assert_eq!((first.phase, first.result), (WaitPhase::Complete, 0));
    assert!(f.locks.holds(owners[0]));
}
