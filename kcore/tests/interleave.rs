// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

#![cfg(loom)]

use kcore::notify::{Queue, Slot};
use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use loom::sync::{Arc, Mutex};
use loom::thread;
use std::ptr::NonNull;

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

// One target CPU. A pending SGI suffices even when it precedes poll entry.
struct Word(AtomicU32);
loom::lazy_static! {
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

struct Channel {
    queue: Queue<()>,
    slot: Box<Slot<()>>,
}

// SAFETY: the only link points into the owned box. The mutex serializes
// both queue and slot access, and no pointer escapes the channel.
unsafe impl Send for Channel {}

impl Channel {
    fn post(&mut self, bits: u64) {
        if cfg!(feature = "break-model-notify") && !self.queue.is_empty() {
            return;
        }
        // SAFETY: the box stays alive and belongs to this queue alone.
        unsafe { self.queue.post(NonNull::from(&mut *self.slot), bits) };
    }

    fn take(&mut self) -> (u64, u32) {
        if self.queue.take_slot().is_some() {
            self.slot.take()
        } else {
            (0, 0)
        }
    }
}

#[test]
fn notification_union() {
    loom::model(|| {
        let channel = Arc::new(Mutex::new(Channel {
            queue: Queue::new(),
            slot: Box::new(Slot::new(1, ())),
        }));
        let sender = channel.clone();
        let task = thread::spawn(move || sender.lock().unwrap().post(1));
        channel.lock().unwrap().post(2);
        let (bits, count) = channel.lock().unwrap().take();
        task.join().unwrap();
        let mut c = channel.lock().unwrap();
        let (rest, more) = c.take();
        assert_eq!(
            (bits | rest, count + more),
            (3, 2),
            "control: notification_union"
        );
        assert!(c.queue.is_empty());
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
