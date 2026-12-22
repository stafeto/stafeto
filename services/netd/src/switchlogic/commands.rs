// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The command rings between the stack thread and the switch thread: the
//! stack decides (sessions, the port registry, the blocks, the numbers of
//! consumers and groups) and asks; the switch writes the tables and
//! answers what the stack must know. One writer and one reader on each.

use super::ring::{ConsumerRing, Mem, Violation};
use super::tables::{MAX_CONSUMERS, MAX_GROUPS, Tables};
use crate::ports::Proto;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, Ordering};
use proto_net::switch::Layout;

pub const RING: usize = 64;
/// Commands one step applies at most.
pub const PER_STEP: usize = 4;

/// A ring of `N` values of `T` with one writing thread and one reading
/// thread, as `spsc::Spsc` is for words.
pub struct Queue<T: Copy, const N: usize> {
    head: AtomicU32,
    tail: AtomicU32,
    slots: UnsafeCell<[MaybeUninit<T>; N]>,
}

// SAFETY: one thread writes a slot before it publishes the tail, one reads it before it publishes the head.
unsafe impl<T: Copy + Send, const N: usize> Sync for Queue<T, N> {}

impl<T: Copy, const N: usize> Queue<T, N> {
    pub const fn new() -> Queue<T, N> {
        const { assert!(N.is_power_of_two()) };
        Queue {
            head: AtomicU32::new(0),
            tail: AtomicU32::new(0),
            slots: UnsafeCell::new([const { MaybeUninit::uninit() }; N]),
        }
    }

    /// False when the ring is full.
    pub fn push(&self, v: T) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        if tail.wrapping_sub(self.head.load(Ordering::Acquire)) as usize >= N {
            return false;
        }
        // SAFETY: the slot is the writer's until the tail passes it.
        unsafe {
            (self.slots.get() as *mut MaybeUninit<T>)
                .add(tail as usize % N)
                .write(MaybeUninit::new(v))
        };
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    pub fn len(&self) -> usize {
        self.tail
            .load(Ordering::Acquire)
            .wrapping_sub(self.head.load(Ordering::Acquire)) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn pop(&self) -> Option<T> {
        let head = self.head.load(Ordering::Relaxed);
        if head == self.tail.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: the writer filled the slot before it moved the tail.
        let v = unsafe {
            (self.slots.get() as *const MaybeUninit<T>)
                .add(head as usize % N)
                .read()
                .assume_init()
        };
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(v)
    }
}

impl<T: Copy, const N: usize> Default for Queue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Stack to switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// A consumer: its number, generation and block come from the stack's books; the
    /// ring object is mapped at `base` for `Layout::new(rx_slots, tx_slots).total()` bytes.
    Attach {
        consumer: u8,
        generation: u32,
        base: usize,
        rx_slots: u16,
        tx_slots: u16,
        block: u16,
        /// The longest frame of the consumer's interface (the Ethernet header and its MTU).
        frame_max: u16,
        /// The raw handle of the consumer's channel (NOTIFY) in the stack's handle table; the
        /// stack keeps it open until it hears `Back::Detached`.
        wake: u64,
    },
    Detach {
        consumer: u8,
    },
    /// Group `group` (1..=32) holds the ports, or has one more holder.
    Hold {
        group: u8,
        proto: Proto,
        first: u16,
        count: u8,
    },
    /// One holder less. When the last lets go, the group ends (at once, or after its flows
    /// when it has some) and the switch answers with `Back::Freed`.
    Release {
        group: u8,
    },
    Join {
        group: u8,
        consumer: u8,
    },
    Leave {
        group: u8,
        consumer: u8,
    },
    Address {
        ip: [u8; 4],
        prefix: u8,
    },
}

/// Switch to stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Back {
    /// The consumer is out of the tables (also an ATTACH that could not be carried out).
    /// `round` is the sweep's round counter at that moment: its flows are all gone when a
    /// later `Swept` says `round + 2` (`Blocks::detached`).
    Detached {
        consumer: u8,
        generation: u32,
        round: u32,
    },
    /// An ATTACH the switch could not carry out (bad ring memory, number in use): the stack
    /// unmaps the object and gives the number back at once, since no flow was ever made.
    Refused { consumer: u8, generation: u32 },
    /// A HOLD the tables refused (the stack's books and the tables disagree): `why` is
    /// `Tables::why_hold`'s number.
    Failed { group: u8, why: u8 },
    /// The switch is done with a JOIN: `why` is 0 when the consumer is a member of the group
    /// now, else `Tables::why_join`'s number (the consumer is not attached, the group is not
    /// there or is draining, no room for a member). One for each JOIN, in the order of the
    /// commands, so that the answer also says the ATTACH and the HOLD before the JOIN
    /// were applied or not.
    Joined { group: u8, consumer: u8, why: u8 },
    /// The sweep finished a pass over the flow table; sent when the round counter moved
    /// (it may skip numbers when the ring was full). The stack hands it to `Blocks::swept`.
    Swept { round: u32 },
    /// The consumer broke a rule of its ring; the stack detaches it.
    Broken { consumer: u8, violation: Violation },
    /// The group is gone from the tables and its ports are free. Exactly one per group that
    /// lost its last holder. The stack keeps the group number and the entry of its port
    /// registry until it hears this: flows of the port can outlive the last holder (a
    /// worker that closed its listening socket still serves its connections), and a new
    /// `bind` of the port before then would get their segments.
    Freed { group: u8 },
}

/// Answers to the stack: pushed, or kept in `Tables::owed` until the ring has room.
fn send(t: &mut Tables, back: &Queue<Back, RING>, b: Back) {
    if !back.push(b) {
        match t.owed.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some(b),
            // `drain` applies nothing while an answer is owed, and a ring breaks once.
            None => debug_assert!(false, "more answers owed than there are places"),
        }
    }
}

pub struct Commands {
    pub to_switch: Queue<Command, RING>,
    pub to_stack: Queue<Back, RING>,
}

impl Commands {
    pub const fn new() -> Commands {
        Commands {
            to_switch: Queue::new(),
            to_stack: Queue::new(),
        }
    }
}

impl Default for Commands {
    fn default() -> Commands {
        Commands::new()
    }
}

/// Applies at most `PER_STEP` commands; returns how many.
///
/// While an answer to the stack is owed (its ring was full) nothing is applied, so the
/// owed answers stay few.
pub fn drain(t: &mut Tables, q: &Commands) -> usize {
    t.guard.check();
    let mut n = 0;
    while n < PER_STEP && t.owed.iter().all(Option::is_none) {
        #[cfg(feature = "break-join-answers-early")]
        if let Some((cmd, due)) = t.late_join {
            // The break: the JOIN is applied 500 ms after it was popped, and nothing behind it
            // until then.
            if t.now_ms.wrapping_sub(due) > u32::MAX / 2 {
                break;
            }
            t.late_join = None;
            apply(t, cmd, &q.to_stack);
            n += 1;
            continue;
        }
        let Some(cmd) = q.to_switch.pop() else { break };
        #[cfg(feature = "break-join-answers-early")]
        if matches!(cmd, Command::Join { .. }) {
            t.late_join = Some((cmd, t.now_ms.wrapping_add(500)));
            n += 1;
            continue;
        }
        apply(t, cmd, &q.to_stack);
        n += 1;
    }
    n
}

fn apply(t: &mut Tables, cmd: Command, back: &Queue<Back, RING>) {
    match cmd {
        Command::Attach {
            consumer,
            generation,
            base,
            rx_slots,
            tx_slots,
            block,
            frame_max,
            wake,
        } => {
            let ring = Layout::new(u32::from(rx_slots), u32::from(tx_slots)).and_then(|l| {
                // SAFETY: the stack mapped the object at `base` for the whole layout, page aligned.
                ConsumerRing::new(unsafe { Mem::new(base as *mut u8, l.total()) }, l)
            });
            let ring = ring.map(|mut r| {
                r.set_max_frame(usize::from(frame_max));
                r.set_zc(&super::zc::TABLES[usize::from(consumer) % MAX_CONSUMERS]);
                r
            });
            if !ring.is_some_and(|r| t.attach(consumer, generation, r, block)) {
                send(
                    t,
                    back,
                    Back::Refused {
                        consumer,
                        generation,
                    },
                );
            } else if let Some(Some(c)) = t.consumers.get_mut(usize::from(consumer)) {
                c.wake = wake;
            }
        }
        Command::Detach { consumer } => {
            // The device reads cells of the consumer: the answer waits for its last frame.
            if let Some(Some(x)) = t.consumers.get_mut(usize::from(consumer))
                && x.ring.zc_in_flight() > 0
                && !cfg!(feature = "break-zc-unpin-in-flight")
            {
                x.ring.closing = true;
                t.zc_leaving |= 1 << consumer;
                return;
            }
            if let Some(generation) = t.detach(consumer) {
                let round = t.flows.rounds();
                send(
                    t,
                    back,
                    Back::Detached {
                        consumer,
                        generation,
                        round,
                    },
                );
            }
        }
        Command::Hold {
            group,
            proto,
            first,
            count,
        } => {
            if !t.hold(group, proto, first, count) {
                let why = t.why_hold(group, proto, first, count);
                send(t, back, Back::Failed { group, why });
            }
        }
        Command::Release { group } => t.release(group),
        Command::Join { group, consumer } => {
            let why = if t.join(group, consumer) {
                0
            } else {
                t.why_join(group, consumer).max(1)
            };
            send(
                t,
                back,
                Back::Joined {
                    group,
                    consumer,
                    why,
                },
            );
        }
        Command::Leave { group, consumer } => t.leave(group, consumer),
        Command::Address { ip, prefix } => t.set_address(ip, prefix),
    }
}

/// Reads every ring's indices once and tells the stack of the rings that broke.
pub fn poll(t: &mut Tables, q: &Commands) {
    // Answers the stack's ring had no room for go first.
    for slot in t.owed.iter_mut() {
        if let Some(b) = *slot
            && q.to_stack.push(b)
        {
            *slot = None;
        }
    }
    // A consumer that left with frames at the device goes once the device holds none.
    for c in 0..MAX_CONSUMERS as u8 {
        if t.zc_leaving & 1 << c == 0 {
            continue;
        }
        let busy = t
            .consumers
            .get(usize::from(c))
            .and_then(Option::as_ref)
            .is_some_and(|x| x.ring.zc_in_flight() > 0);
        if busy {
            continue;
        }
        t.zc_leaving &= !(1 << c);
        if let Some(generation) = t.detach(c) {
            let round = t.flows.rounds();
            send(
                t,
                &q.to_stack,
                Back::Detached {
                    consumer: c,
                    generation,
                    round,
                },
            );
        }
    }
    let mut broke = [None; MAX_CONSUMERS];
    t.poll_rings(|consumer, violation| broke[usize::from(consumer)] = Some(violation));
    for (consumer, v) in broke.iter().enumerate() {
        if let Some(violation) = *v {
            send(
                t,
                &q.to_stack,
                Back::Broken {
                    consumer: consumer as u8,
                    violation,
                },
            );
        }
    }
    let round = t.flows.rounds();
    if round != t.swept_told && q.to_stack.push(Back::Swept { round }) {
        t.swept_told = round;
    }
    // A bit stays until the stack's ring took the answer.
    for group in 1..=MAX_GROUPS as u8 {
        if t.freed & (1 << (group - 1)) != 0 && q.to_stack.push(Back::Freed { group }) {
            t.freed &= !(1 << (group - 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switchlogic::ring::tests::Rig;
    use crate::switchlogic::tables::tests::{with, with_flows};
    use proto_net::switch as sw;

    #[test]
    fn the_queue_keeps_order_and_refuses_when_full() {
        let q = Queue::<u32, 64>::new();
        assert!((0..64).all(|i| q.push(i)));
        assert!(!q.push(64));
        assert_eq!((q.pop(), q.pop()), (Some(0), Some(1)));
        assert!(q.push(64));
        assert_eq!(core::iter::from_fn(|| q.pop()).count(), 63);
    }

    #[test]
    fn a_step_applies_four_commands() {
        with(|t, _| {
            let q = Commands::new();
            for g in 3..=8 {
                assert!(q.to_switch.push(Command::Hold {
                    group: g,
                    proto: Proto::Tcp,
                    first: 100 + u16::from(g),
                    count: 1
                }));
            }
            assert_eq!(drain(t, &q), 4);
            assert!(t.group(6).is_some() && t.group(7).is_none());
            assert_eq!(drain(t, &q), 2);
            assert_eq!(drain(t, &q), 0);
        });
    }

    #[test]
    fn the_stack_changes_the_tables_only_through_the_ring() {
        with(|t, _| {
            let q = Commands::new();
            t.claim();
            q.to_switch.push(Command::Address {
                ip: [10, 1, 1, 1],
                prefix: 16,
            });
            q.to_switch.push(Command::Hold {
                group: 5,
                proto: Proto::Udp,
                first: 99,
                count: 2,
            });
            q.to_switch.push(Command::Join {
                group: 5,
                consumer: 2,
            });
            q.to_switch.push(Command::Leave {
                group: 5,
                consumer: 2,
            });
            q.to_switch.push(Command::Release { group: 5 });
            // A thread other than the switch pushes; the switch applies.
            std::thread::scope(|s| {
                s.spawn(|| {
                    q.to_switch.push(Command::Hold {
                        group: 6,
                        proto: Proto::Tcp,
                        first: 7,
                        count: 1,
                    })
                });
            });
            while drain(t, &q) > 0 {}
            assert_eq!((t.own.ip, t.own.prefix), ([10, 1, 1, 1], 16));
            assert!(t.group(5).is_none() && t.group(6).is_some());
        });
    }

    #[test]
    fn attach_and_detach_answer_with_the_generation() {
        with(|t, _| {
            let q = Commands::new();
            let rig = Rig::new(Layout::DEFAULT);
            let attach = |consumer, block, rx_slots| Command::Attach {
                consumer,
                generation: 9,
                base: rig.buf.as_ptr() as usize,
                rx_slots,
                tx_slots: 512,
                block,
                frame_max: 1514,
                wake: 0,
            };
            q.to_switch.push(attach(5, 52224, 2048));
            q.to_switch.push(attach(5, 52224, 2048));
            q.to_switch.push(attach(6, 0, 100));
            q.to_switch.push(Command::Detach { consumer: 5 });
            q.to_switch.push(Command::Detach { consumer: 5 });
            while drain(t, &q) > 0 {}
            let back: Vec<Back> = core::iter::from_fn(|| q.to_stack.pop()).collect();
            assert_eq!(
                back,
                [
                    Back::Refused {
                        consumer: 5,
                        generation: 9
                    },
                    Back::Refused {
                        consumer: 6,
                        generation: 9
                    },
                    Back::Detached {
                        consumer: 5,
                        generation: 9,
                        round: 0
                    },
                ]
            );
            assert_eq!(
                rig.mem().load(sw::SIZES + 4),
                2048,
                "the sizes are on line 0"
            );
        });
    }

    #[test]
    fn a_freed_group_is_told_once_and_kept_until_the_ring_has_room() {
        with(|t, _| {
            let q = Commands::new();
            q.to_switch.push(Command::Release { group: 1 });
            q.to_switch.push(Command::Release { group: 2 });
            while drain(t, &q) > 0 {}
            for _ in 0..RING - 1 {
                assert!(q.to_stack.push(Back::Freed { group: 9 }));
            }
            poll(t, &q);
            assert_eq!(t.freed, 0b10, "the second does not fit");
            assert_eq!(q.to_stack.pop(), Some(Back::Freed { group: 9 }));
            poll(t, &q);
            poll(t, &q);
            let back: Vec<Back> = core::iter::from_fn(|| q.to_stack.pop()).collect();
            assert_eq!(
                back.iter()
                    .filter(|b| **b == Back::Freed { group: 1 })
                    .count(),
                1
            );
            assert_eq!(
                back.iter()
                    .filter(|b| **b == Back::Freed { group: 2 })
                    .count(),
                1
            );
            assert_eq!(t.freed, 0);
        });
    }

    #[test]
    fn the_sweep_rounds_are_told_with_the_detached_round() {
        with_flows(512, |t, _| {
            let q = Commands::new();
            (0..512 / crate::switchlogic::tables::SWEEP_STEP).for_each(|_| t.sweep());
            poll(t, &q);
            assert_eq!(q.to_stack.pop(), Some(Back::Swept { round: 1 }));
            poll(t, &q);
            assert_eq!(q.to_stack.pop(), None, "told once");
            q.to_switch.push(Command::Detach { consumer: 1 });
            while drain(t, &q) > 0 {}
            assert_eq!(
                q.to_stack.pop(),
                Some(Back::Detached {
                    consumer: 1,
                    generation: 1,
                    round: 1
                })
            );
        });
    }

    #[test]
    fn a_broken_ring_is_told_to_the_stack_once() {
        with(|t, rigs| {
            let q = Commands::new();
            rigs[1].mem().store(sw::TX_HEAD, 9999);
            poll(t, &q);
            poll(t, &q);
            assert_eq!(
                q.to_stack.pop(),
                Some(Back::Broken {
                    consumer: 1,
                    violation: Violation::Tx
                })
            );
            assert_eq!(q.to_stack.pop(), None);
            assert!(!t.live(1, 1) && t.live(0, 1));
        });
    }

    #[test]
    fn answers_the_ring_could_not_take_are_kept_and_sent_later_and_nothing_applies_meanwhile() {
        with(|t, _| {
            let q = Commands::new();
            // The stack's ring is full of answers.
            for _ in 0..RING {
                assert!(q.to_stack.push(Back::Swept { round: 0 }));
            }
            let rig = Rig::new(Layout::DEFAULT);
            q.to_switch.push(Command::Attach {
                consumer: 1,
                generation: 4,
                base: rig.buf.as_ptr() as usize,
                rx_slots: 100,
                tx_slots: 512,
                block: 0,
                frame_max: 1514,
                wake: 0,
            });
            q.to_switch.push(Command::Hold {
                group: 9,
                proto: Proto::Tcp,
                first: 99,
                count: 1,
            });
            assert_eq!(drain(t, &q), 1);
            assert!(t.owed.iter().any(Option::is_some), "the refusal is owed");
            assert_eq!(drain(t, &q), 0, "nothing applies while an answer is owed");
            while q.to_stack.pop().is_some() {}
            poll(t, &q);
            assert_eq!(
                q.to_stack.pop(),
                Some(Back::Refused {
                    consumer: 1,
                    generation: 4
                })
            );
            assert_eq!(drain(t, &q), 1, "the hold goes now");
            assert!(t.group(9).is_some());
        });
    }

    #[test]
    fn a_hold_on_a_taken_port_and_a_join_of_nobody_are_told_to_the_stack() {
        with(|t, _| {
            let q = Commands::new();
            // 8080 is group 1's already.
            q.to_switch.push(Command::Hold {
                group: 9,
                proto: Proto::Tcp,
                first: 8080,
                count: 1,
            });
            q.to_switch.push(Command::Join {
                group: 31,
                consumer: 0,
            });
            while drain(t, &q) > 0 {}
            assert_eq!(q.to_stack.pop(), Some(Back::Failed { group: 9, why: 6 }));
            assert_eq!(
                q.to_stack.pop(),
                Some(Back::Joined {
                    group: 31,
                    consumer: 0,
                    why: 2
                })
            );
        });
    }

    fn member(t: &Tables<'_>, group: u8, c: u8) -> bool {
        t.group(group)
            .is_some_and(|g| g.members.iter().flatten().any(|m| m.0 == c))
    }

    /// The stack thread's side of a JOIN as `consumers.rs` runs it, over the books it uses
    /// (`JoinWaits`): the answers are the tags of the clients and whether each got OK.
    struct Stack<'a> {
        q: &'a Commands,
        waits: crate::books::JoinWaits<&'static str>,
        attached: [bool; 8],
        answers: Vec<(&'static str, bool)>,
    }

    impl<'a> Stack<'a> {
        fn new(q: &'a Commands) -> Stack<'a> {
            Stack {
                q,
                waits: crate::books::JoinWaits::new(),
                attached: [false; 8],
                answers: Vec::new(),
            }
        }

        /// The ATTACH goes into the ring (the ring is mapped), and a JOIN that waited follows it.
        fn give(&mut self, c: u8, rig: &Rig) {
            let base = rig.buf.as_ptr() as usize;
            assert!(self.q.to_switch.push(Command::Attach {
                consumer: c,
                generation: 9,
                base,
                rx_slots: 2048,
                tx_slots: 512,
                block: 52224,
                frame_max: 1514,
                wake: 0,
            }));
            self.attached[usize::from(c)] = true;
            self.step(c);
        }

        /// The JOIN of `c` that is due goes into the ring.
        fn step(&mut self, c: u8) {
            if let Some(group) = self.waits.unsent(c, self.attached[usize::from(c)]) {
                assert!(self.q.to_switch.push(Command::Join { group, consumer: c }));
                self.waits.sent(c);
            }
        }

        /// JOIN as the session of `c` asks for it; false is BUSY.
        fn join(&mut self, c: u8, group: u8, tag: &'static str) -> bool {
            let ok = self.waits.begin(c, group, tag).is_ok();
            self.step(c);
            ok
        }

        /// The description of `group` closed: an unsent JOIN to it ends with an error.
        fn close(&mut self, c: u8, group: u8) {
            if let Some(tag) = self.waits.end_unsent(c, group) {
                self.answers.push((tag, false));
            }
        }

        /// The consumer leaves: what waited is answered with an error, the switch is told.
        fn leave(&mut self, c: u8) {
            if let Some(tag) = self.waits.end(c) {
                self.answers.push((tag, false));
            }
            if self.attached[usize::from(c)] {
                assert!(self.q.to_switch.push(Command::Detach { consumer: c }));
                self.attached[usize::from(c)] = false;
            }
        }

        /// The switch step runs and the stack reads what it answered.
        fn run(&mut self, t: &mut Tables<'_>) {
            while drain(t, self.q) > 0 {}
            while let Some(back) = self.q.to_stack.pop() {
                if let Back::Joined {
                    group,
                    consumer,
                    why,
                } = back
                    && let Some(tag) = self.waits.answered(consumer, group)
                {
                    self.answers.push((tag, why == 0));
                }
            }
        }
    }

    #[test]
    fn a_join_is_answered_when_the_switch_applied_it_and_not_before() {
        with(|t, _| {
            let q = Commands::new();
            let rig = Rig::new(Layout::DEFAULT);
            let mut s = Stack::new(&q);
            q.to_switch.push(Command::Hold {
                group: 3,
                proto: Proto::Udp,
                first: 51820,
                count: 1,
            });
            assert!(s.join(5, 3, "a"));
            // The ring of the consumer is not given yet: no JOIN goes before its ATTACH.
            assert_eq!(q.to_switch.len(), 1);
            s.run(t);
            assert!(s.answers.is_empty() && !member(t, 3, 5));
            s.give(5, &rig);
            assert_eq!(q.to_switch.len(), 2, "the ATTACH and the JOIN behind it");
            assert!(s.answers.is_empty(), "queued is not in force");
            s.run(t);
            assert_eq!(s.answers, [("a", true)]);
            assert!(member(t, 3, 5), "the answer says member");
        });
    }

    #[test]
    fn a_join_after_a_pending_attach_sees_the_attach_and_the_hold() {
        with(|t, _| {
            let q = Commands::new();
            let rig = Rig::new(Layout::DEFAULT);
            let mut s = Stack::new(&q);
            s.give(5, &rig);
            q.to_switch.push(Command::Hold {
                group: 3,
                proto: Proto::Udp,
                first: 51820,
                count: 1,
            });
            assert!(s.join(5, 3, "a"));
            // All three in one ring: one step of the switch applies the four commands at most,
            // and the answer comes after the third.
            assert_eq!(q.to_switch.len(), 3);
            s.run(t);
            assert_eq!(s.answers, [("a", true)]);
        });
    }

    #[test]
    fn a_join_of_a_refused_hold_or_attach_is_answered_with_an_error() {
        with(|t, _| {
            let q = Commands::new();
            let rig = Rig::new(Layout::DEFAULT);
            let mut s = Stack::new(&q);
            // The HOLD is refused (8080 is group 1's), so the group is not there.
            q.to_switch.push(Command::Hold {
                group: 9,
                proto: Proto::Tcp,
                first: 8080,
                count: 1,
            });
            s.give(5, &rig);
            assert!(s.join(5, 9, "hold"));
            s.run(t);
            assert_eq!(s.answers, [("hold", false)]);
            // The ATTACH is refused (the number is in use): the consumer is not a member.
            q.to_switch.push(Command::Hold {
                group: 4,
                proto: Proto::Udp,
                first: 51821,
                count: 1,
            });
            let again = Rig::new(Layout::DEFAULT);
            q.to_switch.push(Command::Attach {
                consumer: 6,
                generation: 9,
                base: again.buf.as_ptr() as usize,
                rx_slots: 100,
                tx_slots: 512,
                block: 0,
                frame_max: 1514,
                wake: 0,
            });
            s.attached[6] = true;
            assert!(s.join(6, 4, "attach"));
            s.run(t);
            assert_eq!(s.answers, [("hold", false), ("attach", false)]);
            assert!(!member(t, 4, 6));
        });
    }

    #[test]
    fn a_detach_before_the_answer_ends_the_wait_and_the_late_word_is_dropped() {
        with(|t, _| {
            let q = Commands::new();
            let rig = Rig::new(Layout::DEFAULT);
            let mut s = Stack::new(&q);
            q.to_switch.push(Command::Hold {
                group: 3,
                proto: Proto::Udp,
                first: 51820,
                count: 1,
            });
            s.give(5, &rig);
            assert!(s.join(5, 3, "a"));
            // The client's session goes before the switch ran: its answer is an error at once.
            s.leave(5);
            assert_eq!(s.answers, [("a", false)]);
            s.run(t);
            assert_eq!(s.answers, [("a", false)], "answered once");
            // The number is a new consumer's now: the old word does not answer its JOIN.
            s.give(5, &rig);
            assert!(s.join(5, 3, "b"));
            s.run(t);
            assert_eq!(s.answers, [("a", false), ("b", true)]);
        });
    }

    #[test]
    fn a_consumer_has_one_join_waiting_and_a_second_comes_after_the_answer() {
        with(|t, _| {
            let q = Commands::new();
            let rig = Rig::new(Layout::DEFAULT);
            let mut s = Stack::new(&q);
            for (g, port) in [(3, 51820), (4, 51821)] {
                q.to_switch.push(Command::Hold {
                    group: g,
                    proto: Proto::Udp,
                    first: port,
                    count: 1,
                });
            }
            s.give(5, &rig);
            assert!(s.join(5, 3, "first"));
            assert!(!s.join(5, 4, "second"), "busy while the first waits");
            assert_eq!(q.to_switch.len(), 4);
            s.run(t);
            assert_eq!(s.answers, [("first", true)]);
            assert!(s.join(5, 4, "second"));
            s.run(t);
            assert_eq!(s.answers, [("first", true), ("second", true)]);
        });
    }

    #[test]
    fn the_answer_of_a_join_is_kept_when_the_ring_of_answers_is_full() {
        with(|t, _| {
            let q = Commands::new();
            let rig = Rig::new(Layout::DEFAULT);
            let mut s = Stack::new(&q);
            s.give(5, &rig);
            // Joins of a group nobody holds: each is one answer, and the ring of answers that
            // is full keeps them owed until the stack reads.
            for _ in 0..RING {
                assert!(q.to_stack.push(Back::Swept { round: 0 }));
            }
            q.to_switch.push(Command::Join {
                group: 20,
                consumer: 5,
            });
            assert_eq!(drain(t, &q), 2, "the ATTACH and the JOIN");
            assert!(t.owed.iter().any(Option::is_some));
            while q.to_stack.pop().is_some() {}
            poll(t, &q);
            assert_eq!(
                q.to_stack.pop(),
                Some(Back::Joined {
                    group: 20,
                    consumer: 5,
                    why: 2
                })
            );
        });
    }

    #[test]
    fn an_unsent_join_ends_when_its_description_closes() {
        with(|t, _| {
            let q = Commands::new();
            let rig = Rig::new(Layout::DEFAULT);
            let mut s = Stack::new(&q);
            let mut holds = crate::books::Holds::new();
            let (mut tcp, mut udp) = (crate::ports::PortMap::new(), crate::ports::PortMap::new());
            let h = |first| crate::books::Hold {
                proto: 17,
                count: 1,
                first,
                ..Default::default()
            };
            // The consumer asks to join while its ring is still being mapped.
            let g = holds.free_slot().unwrap() as u8 + 3; // 1 and 2 are the fixture's
            assert!(holds.add(g, h(6000), &mut udp));
            q.to_switch.push(Command::Hold {
                group: g,
                proto: Proto::Udp,
                first: 6000,
                count: 1,
            });
            assert!(s.join(5, g, "a"));
            // Its description closes: the books owe a LEAVE and a RELEASE (`drain_releases`).
            let mine = crate::books::Mine {
                number: 5,
                generation: 9,
            };
            assert!(holds.closed_by(g, Some(mine), core::iter::empty()));
            holds.closed(g);
            while let Some((g, m)) = holds.next_leave() {
                s.close(m.number, g);
                q.to_switch.push(Command::Leave {
                    group: g,
                    consumer: m.number,
                });
                holds.leave_told(g, m);
            }
            while let Some(g) = holds.next_due() {
                q.to_switch.push(Command::Release { group: g });
                holds.told(g);
            }
            assert_eq!(s.answers, [("a", false)]);
            while drain(t, &q) > 0 {}
            poll(t, &q);
            while let Some(b) = q.to_stack.pop() {
                if let Back::Freed { group } = b {
                    holds.freed(group, &mut tcp, &mut udp);
                }
            }
            assert!(!holds.switch_has(g), "the slot is free");
            // Another client takes the slot with its own port.
            assert!(holds.add(g, h(51820), &mut udp));
            q.to_switch.push(Command::Hold {
                group: g,
                proto: Proto::Udp,
                first: 51820,
                count: 1,
            });
            // The ring is mapped now: no JOIN is left to go.
            s.give(5, &rig);
            s.run(t);
            assert_eq!(s.answers, [("a", false)], "answered once");
            assert!(!member(t, g, 5));
        });
    }
}
