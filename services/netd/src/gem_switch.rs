// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The switch thread of the Ethernet controller of the RP1 (stafeto#1230): the same place in the
//! service as `ena_switch.rs`, over the same lane of five rings of words (`switch::INNER.lanes`)
//! and the same wakes between the threads, with `netd::gemwire::GemWire` where the ENA has its
//! queue pair.
//!
//! The controller's interrupt comes through the RP1 (`gem::msix`, the service `rp1` set the path
//! up) as the binding of init's table, whose channel is the thread's. One run of an interrupt:
//! read the causes and write them back; steps until none is left; `irq_ack`; `IACK` to the RP1,
//! which sends the next message if the line is still up; one more look at the rings. Before the
//! causes are enabled the thread asks for a test message and waits for it. Without one (or with
//! no binding) the thread looks at the rings every 500 microseconds, as a fallback; so it does
//! when frames wait and no interrupt came for three periods of the timer of 100 ms.
//!
//! Probe features: `probe-gem-poll` (polls whatever the binding says), `probe-gem-no-iack` (never
//! acknowledges to the RP1: the interrupts stop after the first) and `probe-gem-die`.

use crate::switch::INNER;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};
use gem::Bus;
use gem::msix;
use gem::up::Up;
use gem_hw::{HwMem, Regs};
use netd::enawire::Rings;
use netd::gemwire::GemWire;
use netd::ring::{Stepper, drive};
use rt::handle::{Budget, Channel, Interrupt, Process, Thread, Timer};
use rt::{Handle, Stack, sys};

/// The label of the timer of the thread.
const TIMER_LABEL: u64 = 3;
/// The polling period.
const POLL_NS: u64 = 500_000;
/// The period of the look for frames that brought no interrupt.
const WATCH_NS: u64 = 100_000_000;
/// The periods with frames waiting and no interrupt after which the thread polls.
const MISSED_MAX: u32 = 3;
/// The longest wait for the test message at the start, and the quiet time after it.
const TEST_NS: u64 = 100_000_000;

/// The counters of the wire (`netd::gemwire::Counts`) as the switch thread last saw them: frames
/// received, sent, dropped on the way in, dropped on the way out, failed, buffers given back twice.
pub static WIRE: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// The wakes of the thread: interrupts, those with no cause, expiries of the timer, frames found
/// with no interrupt, all wakes, and the time spent working in microseconds.
pub static WAKES: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
pub const IRQS: usize = 0;
pub const SPURIOUS: usize = 1;
pub const TIMERS: usize = 2;
pub const MISSED: usize = 3;
pub const ALL: usize = 4;
pub const BUSY_US: usize = 5;

fn count(at: usize, n: u64) {
    WAKES[at].fetch_add(n, Ordering::Relaxed);
}

pub struct GemSwitch {
    wire: GemWire,
    mem: HwMem,
    regs: Regs,
    /// The page of the `MSIX_CFG` registers of the RP1.
    msix: Regs,
    up: Up,
    /// The binding of the line; `None` while the thread polls.
    irq: Option<Handle<Interrupt>>,
    /// An interrupt came and is not acknowledged.
    owed: bool,
    armed: bool,
    seen_irqs: u64,
    missed: u32,
    channel: Handle<Channel>,
    timer: Handle<Timer>,
    _view: Handle<Channel>,
}

fn now_ns() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

impl GemSwitch {
    // The parts the service maps and makes, each of another kind.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        wire: GemWire,
        mem: HwMem,
        regs: Regs,
        msix: Regs,
        up: Up,
        irq: Option<Handle<Interrupt>>,
        channel: Handle<Channel>,
        priority: u8,
    ) -> Option<GemSwitch> {
        let view = sys::handle_label(&channel, abi::Rights::RECEIVE, TIMER_LABEL, priority).ok()?;
        let timer = sys::timer_create(&view, priority).ok()?;
        Some(GemSwitch {
            wire,
            mem,
            regs,
            msix,
            up,
            irq,
            owed: false,
            armed: false,
            seen_irqs: 0,
            missed: 0,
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
        out.more
    }

    fn arm(&mut self) {
        if self.armed {
            return;
        }
        let period = if self.irq.is_some() {
            WATCH_NS
        } else {
            POLL_NS
        };
        self.armed = sys::timer_set(&self.timer, now_ns() + period).is_ok();
    }

    /// The acknowledgements of an interrupt, in this order: the line of the GIC, then the RP1.
    fn acknowledge(&mut self) {
        let Some(irq) = &self.irq else {
            return;
        };
        while let Err(abi::Error::WouldBlock) = sys::irq_ack(irq) {
            let _ = sys::yield_now();
        }
        if !cfg!(feature = "probe-gem-no-iack") {
            self.msix.write(msix::CFG_SET, msix::IACK);
        }
    }

    /// Waits until `deadline` for a notification of the binding.
    fn wait_interrupt(&mut self, deadline: u64) -> bool {
        let _ = sys::timer_set(&self.timer, deadline);
        loop {
            match sys::receive(&self.channel) {
                Ok(sys::Received::Notification { source, .. }) => {
                    if source == abi::Source::Interrupt {
                        return true;
                    }
                    if source == abi::Source::Timer && now_ns() >= deadline {
                        return false;
                    }
                }
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    }

    /// The first use of the path: the RP1 is asked for a message (`TEST`), which must reach the
    /// thread; after the acknowledgements no further one may come. Then the causes of the
    /// controller are enabled. A path that brings nothing leaves the thread polling.
    fn start_interrupts(&mut self) {
        if cfg!(feature = "probe-gem-poll") {
            self.irq = None;
        }
        if self.irq.is_none() {
            rt::println!("net: gem: no interrupt, polled");
            return;
        }
        self.msix.write(msix::CFG_SET, msix::TEST);
        let came = self.wait_interrupt(now_ns() + TEST_NS);
        self.msix.write(msix::CFG_CLR, msix::TEST);
        if !came {
            rt::println!("net: gem: the test message brought no interrupt, polled");
            self.irq = None;
            return;
        }
        self.acknowledge();
        let more = u32::from(self.wait_interrupt(now_ns() + TEST_NS));
        if more != 0 {
            self.acknowledge();
        }
        rt::println!("net: gem: interrupt 166 by test message, {more} more after it");
        self.up.enable_interrupts(&mut self.regs);
    }

    /// The look of the timer at frames that brought no interrupt.
    fn expired(&mut self) {
        self.armed = false;
        count(TIMERS, 1);
        if self.irq.is_none() {
            return;
        }
        let irqs = WAKES[IRQS].load(Ordering::Relaxed);
        if irqs == self.seen_irqs && self.wire.frames_waiting(&mut self.mem) {
            count(MISSED, 1);
            self.missed += 1;
            if self.missed >= MISSED_MAX {
                rt::println!("net: gem: frames wait with no interrupt: polled from here");
                self.irq = None;
                self.owed = false;
            }
        } else {
            self.missed = 0;
        }
        self.seen_irqs = irqs;
    }
}

impl Stepper for GemSwitch {
    fn step(&mut self, interrupt: bool) -> bool {
        if interrupt && self.irq.is_some() {
            count(IRQS, 1);
            // The first read of the handling.
            if self.up.take_interrupts(&mut self.regs) == 0 {
                count(SPURIOUS, 1);
            }
            self.owed = true;
        }
        if self.step_once() {
            return true;
        }
        if core::mem::take(&mut self.owed) {
            self.acknowledge();
            // One more look: what came between the last step and the acknowledgements.
            if self.step_once() {
                return true;
            }
        }
        self.arm();
        false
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
    switch.start_interrupts();
    drive(switch, false);
    loop {
        let interrupt = match sys::receive(&switch.channel) {
            Ok(sys::Received::Notification { source, .. }) => {
                INNER.switch_told.seen();
                if source == abi::Source::Timer {
                    switch.expired();
                }
                source == abi::Source::Interrupt
            }
            Ok(_) => continue,
            Err(error) => {
                rt::println!("gem: the switch cannot wait: {error:?}");
                sys::process_exit(crate::STOPPED)
            }
        };
        let began = now_ns();
        drive(switch, interrupt);
        count(ALL, 1);
        count(BUSY_US, (now_ns() - began) / 1000);
    }
}
