// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

#![cfg(loom)]

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use loom::thread;

const RING: usize = 2;
include!(env!("STAFETO_MODEL"));

#[test]
fn command_fifo() {
    loom::model(|| {
        let ring = Arc::new(Ring::new());
        let reader = ring.clone();
        let task = thread::spawn(move || reader.pop());
        ring.push(11);
        ring.push(22);
        let first = task.join().unwrap();
        assert_eq!(
            first.or_else(|| ring.pop()),
            Some(11),
            "control: command_fifo"
        );
        assert_eq!(ring.pop(), Some(22), "control: command_fifo");
        assert!(ring.is_empty());
    });
}

#[test]
fn slot_reuse() {
    loom::model(|| {
        let ring = Arc::new(Ring::new());
        ring.push(11);
        ring.push(22);
        // Initialize the witness before spawning, so lazy initialization
        // cannot synchronize the reader with the observation below.
        assert!(!READ.load(Ordering::Relaxed));
        let writer = ring.clone();
        let task = thread::spawn(move || {
            // Only push when there is room. The relaxed probe gives no ordering
            // to the slot access; push rechecks head with Acquire.
            let reused = writer.head.0.load(Ordering::Relaxed) == 1;
            if reused {
                writer.push(33);
            }
            reused
        });
        assert_eq!(ring.pop(), Some(11));
        if !task.join().unwrap() {
            ring.push(33);
        }
        assert_eq!(ring.pop(), Some(22));
        assert_eq!(ring.pop(), Some(33));
        assert!(ring.is_empty());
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
        super::SENT.store(true, super::Ordering::Relaxed);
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
    pub fn armed() -> bool {
        false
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
        let queue = Arc::new(Ring::new());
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

#[test]
fn racing_flags() {
    loom::model(|| {
        let queue = Arc::new(Ring::new());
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
