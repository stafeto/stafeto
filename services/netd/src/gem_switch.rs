// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The switch thread of the Ethernet controller of the RP1 (stafeto#1230): the same place in the
//! service as `ena_switch.rs`, over the same lane of five rings of words (`switch::INNER.lanes`)
//! and the same wakes between the threads, with `netd::gemwire::GemWire` where the ENA has its
//! queue pair. No interrupt: the thread looks at the rings on a timer of 500 microseconds, and
//! at once when the stack wakes it. Steps 4 to 6 add the interrupt, the restart and the
//! narrow windows.

use crate::switch::INNER;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};
use gem::up::Up;
use gem_hw::{HwMem, Regs};
use netd::enawire::Rings;
use netd::gemwire::GemWire;
use netd::ring::{Stepper, drive};
use rt::handle::{Budget, Channel, Process, Thread, Timer};
use rt::{Handle, Stack, sys};

/// The label of the timer of the thread.
const TIMER_LABEL: u64 = 3;
/// The polling period.
const POLL_NS: u64 = 500_000;

/// The counters of the wire (`netd::gemwire::Counts`) as the switch thread last saw them: frames
/// received, sent, dropped on the way in, dropped on the way out, failed, buffers given back twice.
pub static WIRE: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

pub struct GemSwitch {
    wire: GemWire,
    mem: HwMem,
    regs: Regs,
    up: Up,
    channel: Handle<Channel>,
    timer: Handle<Timer>,
    _view: Handle<Channel>,
}

fn now_ns() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

impl GemSwitch {
    pub fn new(
        wire: GemWire,
        mem: HwMem,
        regs: Regs,
        up: Up,
        channel: Handle<Channel>,
        priority: u8,
    ) -> Option<GemSwitch> {
        let view = sys::handle_label(&channel, abi::Rights::RECEIVE, TIMER_LABEL, priority).ok()?;
        let timer = sys::timer_create(&view, priority).ok()?;
        Some(GemSwitch {
            wire,
            mem,
            regs,
            up,
            channel,
            timer,
            _view: view,
        })
    }

    fn step_once(&mut self) -> bool {
        let lane = &INNER.lanes[0];
        let rings = Rings {
            rx_ready: &lane.rx_ready,
            rx_back: &lane.rx_back,
            tx_sub: &lane.tx_sub,
            tx_supply: &lane.tx_supply,
            tx_back: &lane.tx_back,
            starved: &lane.starved,
        };
        let out = self.wire.step(&mut self.mem, &rings);
        if out.started {
            self.up.start_tx(&mut self.regs);
        }
        let c = self.wire.counts();
        for (cell, value) in WIRE.iter().zip([
            c.rx,
            c.tx,
            c.rx_dropped,
            c.tx_dropped,
            c.tx_failed,
            c.doubles,
        ]) {
            cell.store(value, Ordering::Relaxed);
        }
        if cfg!(feature = "probe-gem-die") && c.rx >= 1000 {
            rt::println!("net: gem probe: ending with frames arriving");
            sys::process_exit(crate::STOPPED)
        }
        if out.passed && lane.stack_told.tell() {
            lane.wake_stack(crate::RX);
        }
        if out.lent {
            lane.wake_stack(crate::TX);
        }
        if out.more {
            return true;
        }
        let _ = sys::timer_set(&self.timer, now_ns() + POLL_NS);
        false
    }
}

impl Stepper for GemSwitch {
    fn step(&mut self, _interrupt: bool) -> bool {
        self.step_once()
    }
}

struct Slot(UnsafeCell<MaybeUninit<GemSwitch>>);

// SAFETY: written once by the main thread before the switch thread starts, then used by that
// thread alone.
unsafe impl Sync for Slot {}

static SLOT: Slot = Slot(UnsafeCell::new(MaybeUninit::uninit()));
const STACK_BYTES: usize = 16 * 1024;
static STACK: Stack<STACK_BYTES> = Stack::new();
/// The message buffer of the thread: the page after the main thread's.
const BUFFER: usize = abi::INIT_MSGBUF as usize + 4096;

/// Why the thread did not start.
pub struct NotStarted;

/// Starts the thread at `priority` over `switch`; `wake` is the copy of the channel with NOTIFY
/// the stack wakes it with. The thread works under `budget` from its first instruction.
pub fn start(
    switch: GemSwitch,
    process: &Handle<Process>,
    priority: u8,
    wake: &Handle<Channel>,
    budget: Option<&Handle<Budget>>,
) -> Result<Handle<Thread>, NotStarted> {
    INNER.set_switch_channel(wake.raw().0);
    // SAFETY: the slot is empty and the thread that reads it does not exist yet.
    unsafe { (*SLOT.0.get()).write(switch) };
    // SAFETY: STACK is the thread's alone, and the page after the main thread's message buffer
    // is free.
    let thread = unsafe {
        sys::thread_create(
            process,
            run,
            STACK.top(),
            0,
            priority,
            abi::Policy::Fifo,
            BUFFER,
        )
    }
    .map_err(|_| NotStarted)?;
    crate::budgets::bind("the switch", budget, &thread).map_err(|()| NotStarted)?;
    sys::thread_start(&thread).map_err(|_| NotStarted)?;
    Ok(thread)
}

extern "C" fn run(_: u64) -> ! {
    // SAFETY: `start` wrote the slot before this thread was made, and this is its only user.
    let switch = unsafe { (*SLOT.0.get()).assume_init_mut() };
    drive(switch, false);
    loop {
        match sys::receive(&switch.channel) {
            Ok(sys::Received::Notification { .. }) => {
                INNER.switch_told.seen();
            }
            Ok(_) => continue,
            Err(error) => {
                rt::println!("gem: the switch cannot wait: {error:?}");
                sys::process_exit(crate::STOPPED)
            }
        }
        drive(switch, false);
    }
}
