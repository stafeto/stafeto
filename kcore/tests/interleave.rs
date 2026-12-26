// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

#![cfg(loom)]

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use loom::thread;

const RING: usize = 2;
include!(env!("STAFETO_MODEL"));

// The queue of commands to one CPU (kernel/src/cmd.rs), two places here. A
// reader takes one value at a time.

fn queue() -> Arc<Queue> {
    Arc::new(Queue::new())
}

#[test]
fn command_fifo() {
    loom::model(|| {
        let queue = queue();
        let reader = queue.clone();
        let task = thread::spawn(move || reader.pop());
        queue.push(11);
        queue.push(22);
        let first = task.join().unwrap();
        assert_eq!(
            first.or_else(|| queue.pop()),
            Some(11),
            "control: command_fifo"
        );
        assert_eq!(queue.pop(), Some(22), "control: command_fifo");
        assert!(queue.is_empty());
    });
}

#[test]
fn command_publishes() {
    loom::model(|| {
        let queue = queue();
        let word = Arc::new(AtomicUsize::new(0));
        let reader = queue.clone();
        let seen = word.clone();
        let task = thread::spawn(move || {
            if reader.pop().is_some() {
                assert_eq!(
                    seen.load(Ordering::Relaxed),
                    42,
                    "control: command_publishes"
                );
            }
        });
        word.store(42, Ordering::Relaxed);
        queue.push(11);
        task.join().unwrap();
    });
}

#[test]
fn writers_race() {
    loom::model(|| {
        let queue = queue();
        let writers = [11, 22].map(|value| {
            let queue = queue.clone();
            thread::spawn(move || queue.push(value))
        });
        let mut got = [queue.pop(), None, None];
        for writer in writers {
            writer.join().unwrap();
        }
        got[1] = queue.pop();
        got[2] = queue.pop();
        let mut values: Vec<usize> = got.into_iter().flatten().collect();
        values.sort_unstable();
        assert_eq!(values, [11, 22], "control: writers_race");
    });
}

/// A writer stands between `claim` and `fill` while another writes after it.
#[test]
fn interrupted_writer() {
    loom::model(|| {
        let queue = queue();
        let at = queue.claim();
        let second = queue.clone();
        let task = thread::spawn(move || second.push(22));
        assert_eq!(queue.pop(), None, "control: interrupted_writer");
        task.join().unwrap();
        assert_eq!(queue.pop(), None, "control: interrupted_writer");
        queue.fill(at, 11);
        assert_eq!(queue.pop(), Some(11), "control: interrupted_writer");
        assert_eq!(queue.pop(), Some(22), "control: interrupted_writer");
    });
}

/// A sender that posts once gets its turn while another posts again after each
/// take: the order is that of the positions, whatever the sender's number.
#[test]
fn late_sender() {
    loom::model(|| {
        let queue = queue();
        queue.push(11);
        // The position of the sender that the CPU numbers put last, taken
        // before the busy sender posts again and filled at any time later.
        let at = queue.claim();
        let late = queue.clone();
        let task = thread::spawn(move || late.fill(at, 99));
        // The reader takes one command and the busy sender posts again.
        assert_eq!(queue.pop(), Some(11), "control: late_sender");
        queue.push(11);
        let early = queue.pop();
        assert!(early.is_none_or(|v| v == 99), "control: late_sender");
        task.join().unwrap();
        assert_eq!(
            early.or_else(|| queue.pop()),
            Some(99),
            "control: late_sender"
        );
        assert_eq!(queue.pop(), Some(11), "control: late_sender");
    });
}

#[test]
#[should_panic(expected = "a queue of commands is full")]
fn full_queue() {
    loom::model(|| {
        let queue = queue();
        queue.push(11);
        queue.push(22);
        queue.push(33);
        panic!("control: full_queue");
    });
}

#[test]
fn slot_reuse() {
    loom::model(|| {
        let queue = queue();
        queue.push(11);
        queue.push(22);
        // Initialize the witness before spawning, so lazy initialization
        // cannot synchronize the reader with the observation below.
        assert!(!READ.load(Ordering::Relaxed));
        let writer = queue.clone();
        let task = thread::spawn(move || {
            // Only push when there is room. The relaxed probe gives no ordering
            // to the slot access; fill rechecks head with Acquire.
            let reused = writer.head.0.load(Ordering::Relaxed) == 1;
            if reused {
                writer.push(33);
            }
            reused
        });
        assert_eq!(queue.pop(), Some(11));
        if !task.join().unwrap() {
            queue.push(33);
        }
        assert_eq!(queue.pop(), Some(22));
        assert_eq!(queue.pop(), Some(33));
        assert!(queue.is_empty());
    });
}

/// A full queue, then the thread of the oldest position posts again once its
/// flags are taken: the writer sees the place free.
#[test]
fn repost_after_take() {
    loom::model(|| {
        let queue = queue();
        let pending = Arc::new(AtomicU8::new(0));
        assert!(post(&pending, 1));
        queue.push(11);
        queue.push(22);
        let writer = queue.clone();
        let flags = pending.clone();
        let task = thread::spawn(move || {
            let fresh = post(&flags, 2);
            if fresh {
                writer.push(11);
            }
            fresh
        });
        assert_eq!(queue.pop(), Some(11));
        take(&pending);
        let fresh = task.join().unwrap();
        assert_eq!(queue.pop(), Some(22));
        assert_eq!(queue.pop(), fresh.then_some(11));
    });
}

/// The writer of the position that reuses a place never saw the reader itself:
/// what it knows of `head` comes down the chain of `tail` from the writer that
/// posted the taken thread again.
#[test]
fn chain_carries_head() {
    loom::model(|| {
        let queue = queue();
        let pending = Arc::new(AtomicU8::new(0));
        assert!(post(&pending, 1));
        queue.push(11);
        let writer = queue.clone();
        let flags = pending.clone();
        let again = thread::spawn(move || {
            if post(&flags, 2) {
                writer.push(11);
            }
        });
        let other = queue.clone();
        let next = thread::spawn(move || {
            // Only the third position reuses the first place.
            let wanted = other.tail.0.load(Ordering::Relaxed) == 2;
            if wanted {
                other.push(22);
            }
        });
        assert_eq!(queue.pop(), Some(11));
        take(&pending);
        again.join().unwrap();
        next.join().unwrap();
    });
}

// One target CPU. A pending SGI suffices even when it precedes poll entry.
struct Word(AtomicU32);
loom::lazy_static! {
    static ref READ: AtomicBool = AtomicBool::new(false);
    static ref IDLE: [Word; 1] = [Word(AtomicU32::new(0))];
    static ref SENT: AtomicBool = AtomicBool::new(false);
}
const SGI_CMD: u32 = 1;
fn on() -> bool {
    true
}
mod cpu {
    pub struct Cpu;
    pub fn this() -> Cpu {
        Cpu
    }
    impl Cpu {
        pub fn index(&self) -> usize {
            0
        }
    }
}
mod gic {
    pub fn send_sgi(_: usize, _: u32) {
        // Release, for the barrier the kernel has before an SGI, in a
        // read-modify-write: the owner that takes the interrupt sees what
        // every sender before it wrote.
        super::SENT.swap(true, super::Ordering::Release);
    }
}
mod stamps {
    pub fn sgi_sent(_: usize, _: bool) {}
}
mod arch {
    pub fn irq_pending() -> bool {
        false
    }
    pub mod timer {
        pub fn now() -> u64 {
            0
        }
        #[cfg(feature = "break-model-bell")]
        pub fn frequency() -> u64 {
            0
        }
    }
}
mod probe {
    #[cfg(feature = "break-model-bell")]
    /// The model of the split bell is the armed one.
    pub fn armed() -> bool {
        true
    }
    pub struct Judge;
    impl Judge {
        pub fn new() -> Self {
            Self
        }
        pub fn look(&mut self) {}
        pub fn end(&mut self, _: bool, _: bool) {}
    }
}

#[test]
fn idle_wake() {
    loom::model(|| {
        let writer = thread::spawn(|| ring(0));
        let result = poll(0);
        writer.join().unwrap();
        assert!(
            result.bell || SENT.load(Ordering::Relaxed),
            "control: idle_wake"
        );
    });
}

#[test]
fn bell_publishes_command() {
    loom::model(|| {
        let queue = Arc::new(Queue::new());
        let pending = Arc::new(AtomicU8::new(0));
        let reader = queue.clone();
        let flags = pending.clone();
        let task = thread::spawn(move || {
            if poll(0).bell {
                assert_eq!(reader.pop(), Some(11), "control: bell_publishes_command");
                assert_eq!(take(&flags), 3);
                true
            } else {
                false
            }
        });
        // cmd::post coalesces two flags for one thread before cmd::flush.
        assert!(post(&pending, 1));
        assert!(!post(&pending, 2));
        if cfg!(feature = "break-model-publish") {
            ring(0);
        }
        queue.push(11);
        if !cfg!(feature = "break-model-publish") {
            ring(0);
        }
        if !task.join().unwrap() {
            assert!(SENT.load(Ordering::Relaxed));
            assert_eq!(queue.pop(), Some(11));
            assert_eq!(take(&pending), 3);
        }
        assert!(queue.is_empty());
    });
}

/// A writer took a place and has not filled it, a second one fills the next and
/// rings: the owner finds the hole and goes idle. The first writer's ring,
/// after its fill, brings the owner back. After the poll the owner takes what
/// is left only when an SGI came.
#[test]
fn ring_after_a_hole() {
    fn drain(queue: &Queue, got: &mut Vec<usize>) {
        while let Some(value) = queue.pop() {
            got.push(value);
        }
    }
    fn on_sgi(queue: &Queue, got: &mut Vec<usize>) {
        if SENT.swap(false, Ordering::Acquire) {
            drain(queue, got);
        }
    }
    loom::model(|| {
        let queue = Arc::new(Queue::new());
        let at = queue.claim();
        let second = queue.clone();
        let writer = thread::spawn(move || {
            second.push(22);
            ring(0);
        });
        let reader = queue.clone();
        let owner = thread::spawn(move || {
            let mut got = Vec::new();
            if poll(0).bell {
                drain(&reader, &mut got);
            }
            on_sgi(&reader, &mut got);
            got
        });
        // The break: the ring comes between the take of the place and its fill.
        if cfg!(feature = "break-model-early-ring") {
            ring(0);
            queue.fill(at, 11);
        } else {
            queue.fill(at, 11);
            ring(0);
        }
        writer.join().unwrap();
        let mut got = owner.join().unwrap();
        on_sgi(&queue, &mut got);
        assert_eq!(got, [11, 22], "control: ring_after_a_hole");
    });
}

#[test]
fn racing_flags() {
    loom::model(|| {
        let queue = Arc::new(Queue::new());
        let pending = Arc::new(AtomicU8::new(0));
        let argument = Arc::new(AtomicUsize::new(0));
        assert!(post(&pending, 1));
        queue.push(11);
        let reader = queue.clone();
        let flags = pending.clone();
        let value = argument.clone();
        let drain = thread::spawn(move || {
            assert_eq!(reader.pop(), Some(11));
            let batch = take(&flags);
            if batch == 3 {
                // The first push predates this argument. Only the flags publish it.
                assert_eq!(value.load(Ordering::Relaxed), 42, "control: racing_flags");
            }
            batch
        });
        argument.store(42, Ordering::Relaxed);
        if post(&pending, 2) {
            queue.push(11);
        }
        match drain.join().unwrap() {
            1 => {
                // A post after the swap owns a fresh queue entry.
                assert_eq!(queue.pop(), Some(11));
                assert_eq!(take(&pending), 2);
            }
            3 => {}
            other => panic!("invalid first batch {other}"),
        }
        assert_eq!(take(&pending), 0);
        assert!(queue.is_empty());
    });
}

#[test]
fn grace_period() {
    loom::model(|| {
        let grace = Arc::new(Grace::<2>::new());
        let reader = grace.clone();
        let done = Arc::new(AtomicBool::new(false));
        let mark = done.clone();
        let task = thread::spawn(move || {
            mark.store(true, Ordering::Relaxed);
            reader.quiesce(1);
        });
        let epoch = grace.retire();
        grace.quiesce(0);
        if grace.passed(epoch, 2) {
            assert!(done.load(Ordering::Relaxed), "control: grace_period");
        }
        task.join().unwrap();
        grace.idle(1);
        assert!(grace.passed(epoch, 2));
    });
}

/// An entry and a second request race (kcore/src/upcall.rs), the first
/// request standing. Whichever comes first, the entry reads what the second
/// requester wrote, or that requester raised `pending` again and owes the
/// interrupt of the next entry.
#[test]
fn request_beside_an_entry() {
    loom::model(|| {
        let pending = Arc::new(AtomicBool::new(false));
        let signals = Arc::new(AtomicU8::new(1));
        assert!(raise_pending(&pending));
        let (flag, sent) = (pending.clone(), signals.clone());
        let requester = thread::spawn(move || {
            sent.fetch_or(2, Ordering::Release);
            raise_pending(&flag)
        });
        settle_pending(&pending);
        let read = signals.load(Ordering::Relaxed);
        let first = requester.join().unwrap();
        assert!(first || read & 2 != 0, "control: request_beside_an_entry");
    });
}

/// A request that is up after the entry came after it, and it owes the
/// interrupt: no request stands with nothing on the way.
#[test]
fn request_leaves_its_interrupt_owed() {
    loom::model(|| {
        let pending = Arc::new(AtomicBool::new(false));
        assert!(raise_pending(&pending));
        let flag = pending.clone();
        let requester = thread::spawn(move || raise_pending(&flag));
        settle_pending(&pending);
        let first = requester.join().unwrap();
        assert!(
            first || !pending.load(Ordering::Relaxed),
            "control: request_leaves_its_interrupt_owed"
        );
    });
}
