// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The switch thread of the ENA kind of device: the same place in the service
//! as `switch.rs` has for Virtio, over the same lane of five rings of words
//! (`switch::INNER.lanes`) and the same wakes between the threads, with the
//! pair of queues of the ENA (`netd::enawire::Wire`) where Virtio has its two
//! queues. `switch.rs` is not changed by it: the Virtio kinds take
//! no new work in their step.
//!
//! One lane. Without consumers (`switch N` absent from `netd.conf`) the stack sees every
//! frame. With them the tables and the rings of the consumers are `netd::routed`'s, over the
//! same wire and the same lane: the thread hands it the step, and takes from it the wakes of the
//! consumers, the answers owed the stack and the delay of its timer.
//!
//! Where the interrupts go. Init binds the two events of the function's MSI
//! device through this thread's channel, each with the label of its binding
//! (`proto_init::binding_label`): vector 0 is the admin one (events, keep-alive
//! once a second), which the thread passes on to the admin thread, and vector 1
//! is the pair's. The pair's vector is masked by the device after each
//! interrupt: the end of a run of steps acknowledges the binding (`irq_ack`,
//! `WOULD_BLOCK` until the ITS commands of the event have run: retried on a
//! timer, never in a loop), unmasks the vector with one write, and looks at the
//! queue once more. A thread whose device has no vectors (or whose table the
//! driver refused) polls on a timer of 500 microseconds.
//!
//! The admin side (`ena_service.rs`) makes the pair and tells this thread by an
//! epoch and a notification; the thread never calls the admin machine.

use crate::ena_service::{self as svc, Hw};
use crate::switch::{COMMANDS, INNER};
use crate::trace::{self, P_N_STEP, P_N_WAKE};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::Ordering;
use netd::books::Alarm;
use netd::enawire::{Ack, Rings, Step, Vector, Wire};
#[cfg(feature = "profile")]
use netd::profile::split_pack;
use netd::profile::{self, Counter};
use netd::ring::{BATCH_PERIOD_NS, Stepper, drive};
use netd::routed::Routed;
use rt::handle::{Budget, Channel, Interrupt, Process, Thread, Timer};
use rt::{GuardedStack, Handle, sys};

/// The labels of the timer of the thread.
const TIMER_LABEL: u64 = 3;
/// The polling period of a device without vectors, the safety period of one with,
/// and the retry of an acknowledgement that said not yet.
const POLL_NS: u64 = 500_000;
const SAFETY_NS: u64 = 100_000_000;
const RETRY_NS: u64 = 200_000;
/// The bit the admin side notifies this thread with when the pair changes.
pub const EPOCH_BIT: u64 = 1 << 4;

/// What woke the thread, for the counters that tell whether the interrupts do the
/// work.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wake {
    Interrupt,
    Timer,
    Other,
}

#[cfg(feature = "profile")]
mod probe {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    pub static THREAD: AtomicU64 = AtomicU64::new(0);
    pub static BUDGET: AtomicU64 = AtomicU64::new(0);
    pub static PEAK: AtomicU64 = AtomicU64::new(0);
    pub static VALID: AtomicU64 = AtomicU64::new(0);
    static PASS: AtomicU64 = AtomicU64::new(0);

    pub fn selected() -> bool {
        PASS.fetch_add(1, Relaxed).is_multiple_of(17)
    }

    pub fn read() -> Option<(u64, u64, u64, bool)> {
        let t = Handle::<Thread>::borrowed(abi::Handle(THREAD.load(Relaxed)));
        let b = Handle::<Budget>::borrowed(abi::Handle(BUDGET.load(Relaxed)));
        let (ran, pre) = sys::thread_ran_preempts(&t).ok()?;
        let info = sys::budget_info(&b).ok()?;
        Some((ran, pre, info.overruns, info.state == abi::BUDGET_GONE))
    }

    pub fn finish(wall: u64, (ran, pre, drops, low): (u64, u64, u64, bool)) {
        let Some((end, after, total, gone)) = read() else {
            return;
        };
        let Some(cpu) = end.checked_sub(ran) else {
            return;
        };
        let flags = split_pack::flags(split_pack::preempts(pre, after), total != drops, low, gone);
        #[cfg(feature = "timeline-tail")]
        {
            // Zero marks a successful sample with no budget flags.
            crate::timeline::point(
                0,
                rt::time::now(),
                ::trace::timeline::BUDGET,
                u32::from(total != drops) | u32::from(low) << 1 | u32::from(gone) << 2,
            );
        }
        PEAK.fetch_max(split_pack::pack(wall, cpu, flags), Relaxed);
        VALID.fetch_add(1, Relaxed);
    }
}

/// The handle of the switch thread (0 before it starts), for the admin thread that reads its time
/// from the kernel when it writes the cost lines.
#[cfg(feature = "profile")]
pub fn thread_raw() -> u64 {
    probe::THREAD.load(Ordering::Relaxed)
}

/// The overruns of the budget of the switch thread since it started (`BudgetInfo::overruns`),
/// when the thread has its budget: the count the bench report marks a run `switch` by (#969).
#[cfg(feature = "profile")]
pub fn overruns() -> Option<u64> {
    let raw = probe::BUDGET.load(Ordering::Relaxed);
    (raw != 0)
        .then(|| sys::budget_info(&Handle::<Budget>::borrowed(abi::Handle(raw))).ok())
        .flatten()
        .map(|i| i.overruns)
}

#[cfg(feature = "profile")]
pub fn say_peak() {
    let v = probe::PEAK.swap(0, Ordering::Relaxed);
    let n = probe::VALID.swap(0, Ordering::Relaxed);
    let (wall, cpu, flags) = split_pack::unpack(v);
    rt::println!("net: split {wall} {cpu} {flags} {n}");
}

pub struct EnaSwitch {
    wire: Wire<Hw>,
    channel: Handle<Channel>,
    irq: [Option<Handle<Interrupt>>; 2],
    vectors: [Vector; 2],
    timer: Handle<Timer>,
    _view: Handle<Channel>,
    /// The deadlines of the timer (`books::Alarm`).
    alarm: Alarm,
    /// The consumers of the switch, none without `switch N`.
    routed: Option<Routed>,
    /// The pair's vector is in use (the device has the table filled).
    msi: bool,
    /// The last pass left the interrupt closed (counted once for a run of passes).
    polled: bool,
    wake: Wake,
    rx_seen: u64,
    #[cfg(feature = "timeline")]
    prelude: ::trace::timeline::Prelude,
    said: [bool; 2],
}

/// The calls of the alarm: `Some(at)` sets the timer, `None` cancels it.
fn set_timer(timer: &Handle<Timer>) -> impl FnMut(Option<u64>) -> bool + '_ {
    move |at| match at {
        Some(at) => sys::timer_set(timer, at).is_ok(),
        None => sys::timer_cancel(timer).is_ok(),
    }
}

fn now_ns() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

impl EnaSwitch {
    pub fn new(
        wire: Wire<Hw>,
        channel: Handle<Channel>,
        irq: [Option<Handle<Interrupt>>; 2],
        msi: bool,
        priority: u8,
        routed: Option<Routed>,
    ) -> Option<EnaSwitch> {
        let view = sys::handle_label(&channel, abi::Rights::RECEIVE, TIMER_LABEL, priority).ok()?;
        let timer = sys::timer_create(&view, priority).ok()?;
        Some(EnaSwitch {
            wire,
            channel,
            irq,
            vectors: [Vector::new(); 2],
            timer,
            _view: view,
            alarm: Alarm::new(),
            routed,
            msi,
            polled: false,
            wake: Wake::Other,
            rx_seen: 0,
            #[cfg(feature = "timeline")]
            prelude: Default::default(),
            said: [false; 2],
        })
    }

    /// The timer fires `after` nanoseconds from now, unless it is set for an earlier time.
    fn arm(&mut self, after: u64) {
        let at = now_ns() + after;
        self.alarm.arm(at, &mut set_timer(&self.timer));
    }

    /// Acknowledges vector `v` when one is owed: true when the device's vector may be
    /// unmasked now. `NotYet` leaves it owed and arms the retry.
    fn acknowledge(&mut self, v: usize) -> bool {
        if !self.vectors[v].owed() {
            return true;
        }
        let Some(binding) = self.irq[v].as_ref() else {
            return true;
        };
        let began = profile::now();
        let answer = match sys::irq_ack(binding) {
            Ok(()) => Ack::Done,
            Err(abi::Error::WouldBlock) => Ack::NotYet,
            Err(_) => Ack::Gone,
        };
        profile::count(Counter::Acks);
        profile::add(Counter::AckTicks, profile::now().saturating_sub(began));
        let may = self.vectors[v].answered(answer);
        if answer == Ack::NotYet {
            self.arm(RETRY_NS);
        }
        may || answer == Ack::Gone
    }

    fn step(&mut self, interrupt: bool) -> bool {
        profile::count(Counter::StepSwitch);
        trace::point(P_N_STEP, 0);
        let _ = interrupt;
        // A change of the epoch is confirmed here, at the start of the step that follows the
        // last step with the old pair. The admin side does not touch the device or the rings
        // until then (`Stage::Quiet`), even when the budget of this thread ran out inside a
        // step and the admin thread ran meanwhile; the priorities and the CPUs do not matter.
        self.wire.follow(&svc::EPOCH, svc::io_info);
        // The admin vector: acknowledged here, handled by the admin thread.
        if self.vectors[0].owed() {
            self.acknowledge(0);
        }
        // One read of the clock for the step: the frames it submits carry this time.
        let now = now_ns();
        self.wire.tick(now);
        let lane = &INNER.lanes[0];
        // An interrupt of the pair came and is not acknowledged: a consumer that runs may keep
        // it closed (`Routed::step`).
        let may_poll = self.vectors[1].owed();
        let rings = Rings {
            rx_ready: &lane.rx_ready,
            rx_back: &lane.rx_back,
            tx_sub: &lane.tx_sub,
            tx_supply: &lane.tx_supply,
            tx_back: &lane.tx_back,
            starved: &lane.starved,
        };
        let s = match self.routed.as_mut() {
            None => self.wire.step(&rings),
            Some(routed) => {
                #[cfg(feature = "profile")]
                let before = self.wire.counts();
                let out = routed.step(
                    &mut self.wire,
                    &rings,
                    now,
                    &COMMANDS,
                    &INNER.stats,
                    may_poll,
                    &mut |handle| {
                        profile::count(Counter::ConsumerWake);
                        let channel = Handle::<Channel>::borrowed(rt::abi::Handle(handle));
                        let _ = sys::notify(&channel, proto_net::switch::WAKE_RING);
                    },
                );
                #[cfg(feature = "profile")]
                if before.rx == self.wire.counts().rx && before.tx == self.wire.counts().tx {
                    profile::count(Counter::EmptyPass);
                    if out.why.idle {
                        profile::count(Counter::EmptyIdle);
                    }
                }
                if out.back {
                    lane.tell_back();
                }
                if out.why.rx {
                    profile::count(Counter::MoreRx);
                }
                if out.why.consumers {
                    profile::count(Counter::MoreConsumers);
                }
                if out.why.rings {
                    profile::count(Counter::MoreRings);
                }
                if out.why.idle {
                    profile::count(Counter::MoreIdle);
                }
                if out.why.bells {
                    profile::count(Counter::MoreBells);
                }
                // The request stays with the alarm until this pass ends: the end of a polling
                // that cancels the timer of its period sets it again.
                self.alarm.begin();
                if let Some(after) = out.timer {
                    self.alarm
                        .request(now_ns() + after, &mut set_timer(&self.timer));
                }
                Step {
                    passed: out.passed,
                    lent: out.lent,
                    more: out.more,
                    broken: out.broken,
                }
            }
        };
        if s.broken {
            svc::ask_reset(self.wire.epoch(), ena::regs::RESET_DRIVER_INVALID_STATE);
        }
        // The watchdog for missing completions of sending: a bounded check, once in
        // `ena::txwd::CHECK_NS`, which this thread's own timer (`SAFETY_NS`) brings.
        if self.wire.watch(svc::link_up(), svc::tx_hints()) {
            rt::println!(
                "ena: {} frames of sending have no completion after the device's hint: reset",
                self.wire.counts().tx_missing
            );
            svc::ask_reset(self.wire.epoch(), ena::regs::RESET_MISS_TX_CMPL);
        }
        svc::STATS
            .tx_missing
            .store(self.wire.counts().tx_missing, Ordering::Relaxed);
        svc::STATS
            .tx_late
            .store(self.wire.counts().tx_late, Ordering::Relaxed);
        let rx = self.wire.counts().rx;
        profile::store(Counter::EnaRx, rx);
        profile::store(Counter::EnaTx, self.wire.counts().tx);
        let c = self.wire.counts();
        netd::wirestats::WIRE.publish(&netd::wirestats::Totals {
            rx_bytes: c.rx_bytes,
            tx_bytes: c.tx_bytes,
            rx_packets: c.rx,
            tx_packets: c.tx,
            rx_dropped: c.rx_dropped,
            tx_dropped: c.tx_dropped,
        });
        profile::store(Counter::EnaRxDropped, c.rx_dropped);
        profile::store(Counter::EnaTxDropped, c.tx_dropped);
        profile::store(Counter::EnaRxBig, c.rx_big);
        profile::store(Counter::EnaTxBig, c.tx_big);
        if let Some(routed) = self.routed.as_ref() {
            profile::store(Counter::EnaRefused, routed.refused());
        }
        let got = rx - self.rx_seen;
        self.rx_seen = rx;
        if got > 0 {
            let counter = match self.wake {
                Wake::Interrupt => &svc::STATS.rx_irq,
                Wake::Timer => &svc::STATS.rx_timer,
                Wake::Other => &svc::STATS.rx_other,
            };
            counter.fetch_add(got, Ordering::Relaxed);
        }
        self.wake = Wake::Other;
        if s.passed && lane.stack_told.tell() {
            lane.wake_stack(crate::RX);
        }
        if s.lent {
            lane.wake_stack(crate::TX);
        }
        if s.more {
            return true;
        }
        self.settle(&rings)
    }

    /// The end of a run: the interrupt of the pair is acknowledged and unmasked and the
    /// queue looked at once more; without vectors, or while the acknowledgement waits, a
    /// timer does the looking. True when a step must follow at once.
    fn settle(&mut self, rings: &Rings<'_>) -> bool {
        if !self.wire.is_up() {
            // The admin side's notification brings the next step.
            return false;
        }
        if !self.msi {
            self.arm(POLL_NS);
            return false;
        }
        // A consumer runs and takes the frames itself: the interrupt stays closed (not
        // acknowledged, not unmasked), and the next pass comes from the timer of the period,
        // from the consumer when it is about to sleep, or from the stack. The timer moves to
        // the deadline only when the pass was not the timer's own (`arm` keeps an earlier
        // deadline), so a pass costs no system call when one is armed.
        if self.routed.as_ref().is_some_and(Routed::polling) {
            if !core::mem::replace(&mut self.polled, true) {
                profile::count(Counter::PollBegun);
            }
            self.alarm
                .poll(now_ns() + BATCH_PERIOD_NS, &mut set_timer(&self.timer));
            return false;
        }
        self.polled = false;
        // The polling ended: the timer of its period would bring a pass for nothing.
        self.alarm.polling_ended(&mut set_timer(&self.timer));
        let began = profile::now();
        let ready = self.acknowledge(1);
        if !ready {
            profile::add(Counter::SettleTicks, profile::now().saturating_sub(began));
            return false;
        }
        let again = self.wire.settle(rings);
        profile::add(Counter::SettleTicks, profile::now().saturating_sub(began));
        if again {
            if let Some(routed) = self.routed.as_mut() {
                routed.clear_idle();
            }
            return true;
        }
        let after = if svc::POLL_FALLBACK.load(Ordering::Relaxed) {
            POLL_NS
        } else {
            SAFETY_NS
        };
        self.arm(after);
        false
    }

    /// An interrupt of the vector whose binding carries `label`.
    fn interrupted(&mut self, label: u64) {
        let v = usize::from(label == proto_init::binding_label(1));
        self.vectors[v].interrupted();
        svc::STATS.irq[v].fetch_add(1, Ordering::Relaxed);
        if !core::mem::replace(&mut self.said[v], true) {
            rt::println!("ena: first interrupt of vector {v}");
        }
        if v == 0 {
            svc::wake_admin();
        } else {
            self.wake = Wake::Interrupt;
        }
    }
}

impl Stepper for EnaSwitch {
    fn step(&mut self, interrupt: bool) -> bool {
        // The ticks of the clock one pass of the switch takes (the image of the measurement, the
        // feature `profile`): `step_switch` counts the passes, `switch_ticks` sums their time and
        // `switch_max` keeps the longest. Without the feature the calls are empty.
        #[cfg(feature = "profile")]
        let sample = probe::selected().then(probe::read).flatten();
        #[cfg(feature = "timeline")]
        let (rx, tx) = (self.wire.counts().rx, self.wire.counts().tx);
        let began = profile::now();
        #[cfg(feature = "timeline")]
        crate::timeline::point(0, began, ::trace::timeline::BEGIN, u32::from(interrupt));
        let more = EnaSwitch::step(self, interrupt);
        let spent = profile::now().saturating_sub(began);
        #[cfg(feature = "timeline")]
        {
            let counts = self.wire.counts();
            let key = counts.rx.saturating_sub(rx).min(32767) as u32
                | (counts.tx.saturating_sub(tx).min(32767) as u32) << 15
                | u32::from(more) << 30;
            crate::timeline::point(0, began + spent, ::trace::timeline::END, key);
            if self.prelude.observe(
                began + spent,
                rt::time::frequency(),
                counts.rx.saturating_sub(rx),
            ) {
                crate::timeline::mark(began + spent);
            }
        }
        #[cfg(feature = "profile")]
        if let Some(start) = sample {
            probe::finish(spent, start);
        }
        profile::add(Counter::SwitchTicks, spent);
        profile::max(Counter::SwitchMax, spent);
        more
    }
}

struct Slot(UnsafeCell<MaybeUninit<EnaSwitch>>);

// SAFETY: written once by the main thread before the switch thread starts, then used by that
// thread alone.
unsafe impl Sync for Slot {}

static SLOT: Slot = Slot(UnsafeCell::new(MaybeUninit::uninit()));
const STACK_BYTES: usize = 16 * 1024;
static STACK: GuardedStack<STACK_BYTES> = GuardedStack::new();
/// The message buffer of the thread: the page after the main thread's.
const BUFFER: usize = abi::INIT_MSGBUF as usize + 4096;

/// Why the thread did not start.
pub struct NotStarted;

/// Starts the thread at `priority` over `switch`, which waits on its channel for the
/// interrupts, the notifications of the stack and the admin side's; `wake` is the copy
/// of the channel with NOTIFY the instances and the admin side wake it with. The thread works
/// under `budget` from its first instruction (`budgets`).
pub fn start(
    switch: EnaSwitch,
    process: &Handle<Process>,
    priority: u8,
    wake: &Handle<Channel>,
    budget: Option<&Handle<Budget>>,
) -> Result<Handle<Thread>, NotStarted> {
    INNER.set_switch_channel(wake.raw().0);
    svc::SWITCH_RAW.store(wake.raw().0, Ordering::Release);
    // SAFETY: the slot is empty and the thread that reads it does not exist yet.
    unsafe { (*SLOT.0.get()).write(switch) };
    // SAFETY: STACK is the thread's alone, and the page after the main thread's message buffer
    // is free.
    let thread = unsafe {
        sys::thread_create(
            process,
            run,
            STACK.guard(process).map_err(|_| NotStarted)?,
            0,
            priority,
            abi::Policy::Fifo,
            BUFFER,
        )
    }
    .map_err(|_| NotStarted)?;
    crate::budgets::bind("the switch", budget, &thread).map_err(|()| NotStarted)?;
    #[cfg(feature = "profile")]
    if let Some(b) = budget {
        probe::BUDGET.store(b.raw().0, Ordering::Relaxed);
        probe::THREAD.store(thread.raw().0, Ordering::Relaxed);
    }
    sys::thread_start(&thread).map_err(|_| NotStarted)?;
    Ok(thread)
}

extern "C" fn run(_: u64) -> ! {
    #[cfg(feature = "timeline")]
    crate::timeline::role(0);
    // SAFETY: `start` wrote the slot before this thread was made, and this is its only user.
    let switch = unsafe { (*SLOT.0.get()).assume_init_mut() };
    // A first step: the pair may be up already.
    drive(switch, false);
    loop {
        let interrupt = match sys::receive(&switch.channel) {
            Ok(sys::Received::Notification { source, label, .. }) => {
                INNER.switch_told.seen();
                if source == abi::Source::Timer {
                    switch.alarm.fired();
                    switch.wake = Wake::Timer;
                    profile::count(Counter::WakeTimer);
                }
                if source == abi::Source::Interrupt {
                    switch.interrupted(label);
                    profile::count(Counter::WakeIrq);
                }
                source == abi::Source::Interrupt
            }
            Ok(_) => continue,
            Err(error) => {
                rt::println!("ena: the switch cannot wait: {error:?}");
                sys::process_exit(crate::STOPPED)
            }
        };
        trace::point(P_N_WAKE, 1 + u32::from(!interrupt));
        drive(switch, interrupt);
    }
}
